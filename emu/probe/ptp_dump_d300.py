#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ptp_dump_d300.py —— 通过 USB PTP 从尼康 D300 真机按地址读内存。

    python probe/ptp_dump_d300.py --list
    python probe/ptp_dump_d300.py --preflight-only --opcode 0x90E8
    python probe/ptp_dump_d300.py --opcode 0x90E8            # 读 Bootloader + 主固件
    python probe/ptp_dump_d300.py --opcode 0x90E8 --dump-a --a-opcode 0x90E9
    python probe/ptp_dump_d300.py --probe-opcodes            # 只读探测哪些厂商码可用

## 关于 --opcode：本脚本**不猜**

`scan_ptp_opcodes.py` 在 B3000111.bin 里定位到两张表：

  * 标准 PTP 分发表 0x1CA028（19 条 0x1001–0x101B，handler 0x1644E8–0x16886A）；
  * 厂商扩展表 0x1CADB0（16 条 0x90E8–0x90F8，handler 0x17BB5E–0x17D038）。

但**没有任何证据**表明其中某一条是"Param1=地址 / Param2=长度"的读内存命令 ——
handler 里只看到对 0x9F57xxxx 全局块的读写和普通函数调用。把某个码当成读内存
去写死，等于编造。所以本工具要求显式 `--opcode`，并建议先用 `--probe-opcodes`
在真机上做只读探测（每码只读 16 字节，不写任何东西）。

## 相机侧准备

1. 相机：设置 → USB → **MTP/PTP**（不是 Mass Storage）；
2. Windows：用 Zadig 把 `Nikon D300` 的 USB 接口绑定到 **WinUSB**（libusb 需要）；
   Linux 一般无需额外驱动，但要 udev 权限（或用 sudo）；
3. 关掉 Nikon Transfer / ViewNX / 资源管理器窗口 —— 它们会占用 PTP 会话。

## 安全边界

* 只发 **Data-In** 类命令，不写内存、不删文件、不改设置；
* 每次读取带超时与重试，失败就停，不重试到相机死机；
* 预检不过（0x40000 前 0x100 字节与本地镜像不符）直接退出，不做全量拉取。
"""

import argparse
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
EMU = os.path.dirname(HERE)
ROOT = os.path.dirname(EMU)
LOCAL_B = os.path.join(ROOT, "data", "B3000111.bin")
OUT_DIR = os.path.join(ROOT, "results")

VID_NIKON = 0x04B0
PID_D300 = 0x041A

# PTP 容器类型
CT_COMMAND = 1
CT_DATA = 2
CT_RESPONSE = 3

# 标准操作码
OP_GET_DEVICE_INFO = 0x1000
OP_OPEN_SESSION = 0x1002
OP_CLOSE_SESSION = 0x1003

# 常见响应码
RC_OK = 0x2001
RC_NAMES = {
    0x2001: "OK", 0x2002: "GeneralError", 0x2003: "SessionNotOpen",
    0x2004: "InvalidTransactionID", 0x2005: "OperationNotSupported",
    0x2006: "ParameterNotSupported", 0x2007: "IncompleteTransfer",
    0x2008: "InvalidStorageId", 0x2009: "InvalidObjectHandle",
    0x200A: "DevicePropNotSupported", 0x200B: "InvalidObjectFormatCode",
    0x200C: "StoreFull", 0x200D: "ObjectWriteProtected",
    0x200E: "StoreReadOnly", 0x200F: "AccessDenied",
    0x2010: "NoThumbnailPresent", 0x2011: "SelfTestFailed",
    0x2012: "PartialDeletion", 0x2013: "StoreNotAvailable",
    0x2014: "SpecificationByFormatUnsupported",
    0x2015: "NoValidObjectInfo", 0x2016: "InvalidCodeFormat",
    0x2017: "UnknownVendorCode", 0x2018: "CaptureAlreadyTerminated",
    0x2019: "DeviceBusy", 0x201A: "InvalidParentObject",
    0x201B: "InvalidDevicePropFormat", 0x201C: "InvalidDevicePropValue",
    0x201D: "InvalidParameter", 0x201E: "SessionAlreadyOpen",
    0x201F: "TransactionCancelled", 0x2020: "SpecificationOfDestinationUnsupported",
}


def rc_name(rc):
    return RC_NAMES.get(rc, "0x%04X" % rc)


# --------------------------------------------------------------------- USB 层
class PtpUsb:
    """最小 PTP-over-USB 实现：Bulk-OUT 命令，Bulk-IN 数据/响应。"""

    def __init__(self, vid, pid, timeout=5000, debug=False):
        try:
            import usb.core
            import usb.util
        except ImportError:
            raise SystemExit("缺 pyusb：pip install pyusb libusb-package")
        self.usb_core = usb.core
        self.usb_util = usb.util
        self.timeout = timeout
        self.debug = debug
        self.tid = 0

        dev = usb.core.find(idVendor=vid, idProduct=pid)
        if dev is None:
            raise SystemExit(
                "找不到相机 0x%04X:0x%04X。检查：USB 设为 MTP/PTP、"
                "Zadig 绑定 WinUSB、没有被 Nikon Transfer 占用。" % (vid, pid))
        self.dev = dev
        try:
            dev.set_configuration()
        except Exception as e:
            if debug:
                print("  set_configuration: %s（继续）" % e)

        cfg = dev.get_active_configuration()
        self.ep_in = self.ep_out = self.ep_evt = None
        for intf in cfg:
            for ep in intf:
                addr = ep.bEndpointAddress
                attr = ep.bmAttributes & 0x3
                if attr == 2 and addr & 0x80 and self.ep_in is None:
                    self.ep_in = ep
                elif attr == 2 and not addr & 0x80 and self.ep_out is None:
                    self.ep_out = ep
                elif attr == 3 and addr & 0x80 and self.ep_evt is None:
                    self.ep_evt = ep
            if self.ep_in and self.ep_out:
                try:
                    self.usb_util.claim_interface(dev, intf.bInterfaceNumber)
                except Exception:
                    pass
                break
        if not (self.ep_in and self.ep_out):
            raise SystemExit("没有找到 Bulk IN/OUT 端点；这台设备不是 PTP 接口？")
        if debug:
            print("  EP out=0x%02X in=0x%02X evt=%s" %
                  (self.ep_out.bEndpointAddress, self.ep_in.bEndpointAddress,
                   ("0x%02X" % self.ep_evt.bEndpointAddress) if self.ep_evt else "-"))

    # -- 容器收发 ---------------------------------------------------------
    def _send(self, ctype, code, params=(), data=b""):
        self.tid += 1
        hdr = struct.pack("<IHHI", 12 + 4 * len(params) + len(data),
                          ctype, code, self.tid)
        buf = hdr + b"".join(struct.pack("<I", p & 0xFFFFFFFF) for p in params) + data
        self.ep_out.write(buf, timeout=self.timeout)
        return self.tid

    def _read_container(self):
        head = self.ep_in.read(12, timeout=self.timeout)
        length, ctype, code, tid = struct.unpack("<IHHI", bytes(head))
        payload = b""
        remaining = length - 12
        while remaining > 0:
            chunk = self.ep_in.read(min(remaining, 1 << 20), timeout=self.timeout)
            payload += bytes(chunk)
            remaining -= len(chunk)
        return ctype, code, tid, payload

    def command(self, code, params=(), expect_data=False):
        """发一条命令，返回 (rc, params, data)。"""
        tid = self._send(CT_COMMAND, code, params)
        data = b""
        while True:
            ctype, rcode, rtid, payload = self._read_container()
            if self.debug:
                print("    <- type=%d code=0x%04X tid=%d len=%d"
                      % (ctype, rcode, rtid, len(payload)))
            if ctype == CT_DATA:
                data += payload
                continue
            if ctype == CT_RESPONSE:
                n = (len(payload) // 4)
                rparams = list(struct.unpack("<%dI" % n, payload)) if n else []
                return rcode, rparams, data
            # 其它类型忽略（事件等）

    def close(self):
        try:
            self.usb_util.dispose_resources(self.dev)
        except Exception:
            pass


# ------------------------------------------------------------------ 高层操作
def open_session(cam):
    rc, params, _ = cam.command(OP_OPEN_SESSION, [1])
    if rc == RC_OK:
        return True
    if rc == 0x201E:                       # SessionAlreadyOpen
        print("  会话已打开（0x201E），继续")
        return True
    print("  OpenSession 失败：0x%04X %s" % (rc, rc_name(rc)))
    return False


def read_memory(cam, opcode, addr, length, chunk=0x1000, retries=3):
    """按块读内存；opcode 由调用方给定（脚本不猜）。"""
    out = bytearray()
    off = 0
    while off < length:
        n = min(chunk, length - off)
        a = addr + off
        last = None
        for attempt in range(retries):
            try:
                rc, params, data = cam.command(opcode, [a, n], expect_data=True)
                if rc != RC_OK:
                    raise RuntimeError("rc=0x%04X %s" % (rc, rc_name(rc)))
                if len(data) != n:
                    raise RuntimeError("长度不符：要 %d 实得 %d" % (n, len(data)))
                out += data
                last = None
                break
            except Exception as e:
                last = e
                time.sleep(0.2 * (attempt + 1))
        if last is not None:
            raise SystemExit("读 0x%08X 失败（已重试 %d 次）：%s" % (a, retries, last))
        off += n
        pct = 100.0 * off / length
        sys.stdout.write("\r  读取 0x%08X..0x%08X  %5.1f%%" % (addr, addr + off, pct))
        sys.stdout.flush()
    sys.stdout.write("\n")
    return bytes(out)


def preflight(cam, opcode, local_path, addr=0x40000, n=0x100):
    """安全预检：读主固件开头 n 字节，与本地镜像逐字节比。"""
    if not os.path.exists(local_path):
        raise SystemExit("缺本地镜像 %s" % local_path)
    with open(local_path, "rb") as f:
        local = f.read(n)
    print("== 预检：读 0x%08X 起 %d 字节，与 %s 比对 ==" %
          (addr, n, os.path.basename(local_path)))
    got = read_memory(cam, opcode, addr, n, chunk=n)
    if got == local:
        print("  预检通过：%d 字节逐字节一致（地址与字节序都对）" % n)
        return True
    diff = [i for i in range(n) if got[i] != local[i]]
    print("  预检失败：%d/%d 字节不同，首个差异 @+0x%X（本地 0x%02X / 相机 0x%02X）"
          % (len(diff), n, diff[0], local[diff[0]], got[diff[0]]))
    print("  可能原因：地址不是物理地址、需要先解锁诊断模式、或该 opcode 不是读内存。")
    return False


def verify(path, local_path, length):
    with open(path, "rb") as f:
        got = f.read(length)
    with open(local_path, "rb") as f:
        want = f.read(length)
    if got == want:
        print("  校验通过：%d 字节与本地镜像完全一致" % len(want))
        return True
    diff = [i for i in range(min(len(got), len(want))) if got[i] != want[i]]
    print("  校验失败：%d 字节不同%s" %
          (len(diff), ("，首个 @+0x%X" % diff[0]) if diff else ""))
    return False


def probe_opcodes(cam, codes, addr=0x40000, n=16):
    """只读探测：对每个码试读 n 字节，报告 rc 与是否像内存数据。"""
    print("== 只读探测（每码读 0x%08X 起 %d 字节）==" % (addr, n))
    ok = []
    for code in codes:
        try:
            rc, params, data = cam.command(code, [addr, n], expect_data=True)
            tag = "OK  " if (rc == RC_OK and len(data) == n) else "rc=0x%04X" % rc
            head = data[:8].hex(" ") if data else "-"
            print("  0x%04X  %-12s len=%-3d %s" % (code, tag, len(data), head))
            if rc == RC_OK and len(data) == n:
                ok.append(code)
        except Exception as e:
            print("  0x%04X  异常：%s" % (code, e))
        time.sleep(0.05)
    print("  可用候选：%s" % (" ".join("0x%04X" % c for c in ok) if ok else "（无）"))
    return ok


# ---------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Nikon D300 PTP 内存 dump（只读）")
    ap.add_argument("--list", action="store_true", help="只枚举设备")
    ap.add_argument("--opcode", type=lambda s: int(s, 0), default=None,
                    help="读内存操作码（必填；脚本不猜）")
    ap.add_argument("--addr", type=lambda s: int(s, 0), default=0x40000)
    ap.add_argument("--length", type=lambda s: int(s, 0), default=0x100)
    ap.add_argument("--chunk", type=lambda s: int(s, 0), default=0x1000)
    ap.add_argument("--preflight-only", action="store_true")
    ap.add_argument("--probe-opcodes", action="store_true",
                    help="对一组厂商码做只读探测（不写任何东西）")
    ap.add_argument("--probe-list", default="0x90E8-0x90F8",
                    help="探测范围，如 0x90E8-0x90F8")
    ap.add_argument("--dump-a", action="store_true", help="同时 dump A 段")
    ap.add_argument("--a-opcode", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--a-addr", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--a-length", type=lambda s: int(s, 0), default=0x80000)
    ap.add_argument("--out-dir", default=OUT_DIR)
    ap.add_argument("--local", default=LOCAL_B)
    ap.add_argument("--vid", type=lambda s: int(s, 0), default=VID_NIKON)
    ap.add_argument("--pid", type=lambda s: int(s, 0), default=PID_D300)
    ap.add_argument("--timeout", type=int, default=5000)
    ap.add_argument("--retries", type=int, default=3)
    ap.add_argument("--debug", action="store_true")
    a = ap.parse_args()

    if a.list:
        try:
            import usb.core
        except ImportError:
            raise SystemExit("缺 pyusb：pip install pyusb")
        dev = usb.core.find(idVendor=a.vid, idProduct=a.pid)
        print("找到 0x%04X:0x%04X" % (a.vid, a.pid) if dev else "未找到相机")
        return 0

    if not a.opcode and not a.probe_opcodes:
        print("缺少 --opcode。本脚本不会猜操作码。\n")
        print("先用扫描器看镜像里有什么表：")
        print("  python probe/scan_ptp_opcodes.py")
        print("再用真机做只读探测：")
        print("  python probe/ptp_dump_d300.py --probe-opcodes")
        return 2

    os.makedirs(a.out_dir, exist_ok=True)
    cam = PtpUsb(a.vid, a.pid, timeout=a.timeout, debug=a.debug)
    try:
        if not open_session(cam):
            return 3

        if a.probe_opcodes:
            lo, _, hi = a.probe_list.partition("-")
            start = int(lo, 0)
            end = int(hi, 0) if hi else start + 0x10
            codes = [c for c in range(start, end + 1)
                     if c not in (0x90F2,)]     # 0x90F2 不在表里
            probe_opcodes(cam, codes, addr=a.addr, n=16)
            return 0

        if not preflight(cam, a.opcode, a.local):
            return 4
        if a.preflight_only:
            return 0

        boot = os.path.join(a.out_dir, "d300_b_bootloader.bin")
        print("== 读 Bootloader 0x00000000–0x0003FFFF（256 KB）==")
        data = read_memory(cam, a.opcode, 0, 0x40000, chunk=a.chunk,
                           retries=a.retries)
        with open(boot, "wb") as f:
            f.write(data)
        print("  写入 %s（%d 字节）" % (boot, len(data)))

        main_bin = os.path.join(a.out_dir, "d300_b_main_dumped.bin")
        print("== 读主固件 0x00040000–0x0073FFFF（7 MB）==")
        data = read_memory(cam, a.opcode, 0x40000, 0x700000, chunk=a.chunk,
                           retries=a.retries)
        with open(main_bin, "wb") as f:
            f.write(data)
        print("  写入 %s（%d 字节）" % (main_bin, len(data)))
        verify(main_bin, a.local, 0x700000)

        if a.dump_a:
            if not a.a_opcode:
                print("  --dump-a 需要 --a-opcode（A 段的读内存码尚未确认）")
            else:
                a_bin = os.path.join(a.out_dir, "d300_a_full.bin")
                print("== 读 A 段 0x%08X（0x%X 字节）==" % (a.a_addr, a.a_length))
                data = read_memory(cam, a.a_opcode, a.a_addr, a.a_length,
                                   chunk=a.chunk, retries=a.retries)
                with open(a_bin, "wb") as f:
                    f.write(data)
                print("  写入 %s（%d 字节）" % (a_bin, len(data)))
        return 0
    finally:
        try:
            cam.command(OP_CLOSE_SESSION)
        except Exception:
            pass
        cam.close()


if __name__ == "__main__":
    sys.exit(main())
