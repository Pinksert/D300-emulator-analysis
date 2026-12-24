#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ptp_dump_d300.py —— 通过 USB PTP 从尼康 D300 真机按地址读内存。

    python probe/ptp_dump_d300.py --list
    python probe/ptp_dump_d300.py --device-info               # 真机自报的能力表（先跑这个）
    python probe/ptp_dump_d300.py --preflight-only --opcode 0x90E8
    python probe/ptp_dump_d300.py --opcode 0x90E8            # 读 Bootloader + 主固件
    python probe/ptp_dump_d300.py --opcode 0x90E8 --dump-a --a-opcode 0x90E9
    python probe/ptp_dump_d300.py --probe-opcodes --probe-list auto   # 只探测真机声明的厂商码
    python probe/ptp_dump_d300.py --raw 0x90E8 --params 0x40000,0x10   # 手工发一条，看 rc

## 关于 --opcode：本脚本**不猜**

`scan_ptp_opcodes.py` 在 B3000111.bin 里定位到两张表：

  * 标准 PTP 分发表 0x1CA028（19 条 0x1001–0x101B，handler 0x1644E8–0x16886A）；
  * 厂商扩展表 0x1CADB0（16 条 0x90E8–0x90F8，handler 0x17BB5E–0x17D038）。

2026-12-06 在真机（D300 / V1.10 / SN 7019004）上实测的结论：

  * 本机是 **PTP 1.0（PIMA 15740:2000）编号**，GetDeviceInfo 在 0x1001，
    0x1000 是保留码 → 对 0x1000 一律 stall。这解释了为什么按 MTP 编号
    去问会失败，也说明 0x1CA028 那张表就是活表（它正好从 0x1001 起）。
  * 0x1CADB0 那张 0x90E8–0x90F8 表**不是活表**：16 条全部 stall，
    而且它们一条都不在真机 GetDeviceInfo 返回的 44 条 OperationsSupported 里。
  * 真机的厂商命令面只有 0x90C0–0x90CF、0x9200–0x9206、0x9801/02/03/05；
    其中没有任何一条表现出"Param1=地址 / Param2=长度 → 返回定长数据"的行为。

所以本工具仍要求显式 `--opcode`：把某个码当成读内存去写死，等于编造。
`--device-info` 打印真机自报的能力表，`--sweep` / `--probe-opcodes` 做只读探测
（每码只读 16 字节，不写任何东西），`--raw` 手工发一条看返回码。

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
OUT_DIR = os.path.join(ROOT, "results", "ptp")

VID_NIKON = 0x04B0
PID_D300 = 0x041A

# PTP 容器类型
CT_COMMAND = 1
CT_DATA = 2
CT_RESPONSE = 3

# 标准操作码 —— 注意：本机是 **PTP 1.0 / PIMA 15740:2000 编号**，
# 比 MTP(PTP 1.1) 整体 +1：GetDeviceInfo 在 0x1001 而不是 0x1000，
# OpenSession 在 0x1002 而不是 0x1001。0x1000 在 PTP 1.0 里是保留码，
# 真机对它 stall —— 这不是 bug，是规范差异。固件分发表从 0x1001 起
# （见 results/ptp/ptp_scan_report.txt 的 0x1CA028），与此完全一致。
OP_GET_DEVICE_INFO = 0x1001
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


class PtpStall(Exception):
    """设备 stall 了 bulk 端点 —— 在 PTP 里等价于「这条命令我不认」。"""


# 标准 PTP 1.0 操作码名字（只用于把 DeviceInfo 打得可读）
STD_OPS = {
    0x1001: "GetDeviceInfo", 0x1002: "OpenSession", 0x1003: "CloseSession",
    0x1004: "GetStorageIDs", 0x1005: "GetStorageInfo", 0x1006: "GetNumObjects",
    0x1007: "GetObjectHandles", 0x1008: "GetObjectInfo", 0x1009: "GetObject",
    0x100A: "GetThumb", 0x100B: "DeleteObject", 0x100C: "SendObjectInfo",
    0x100D: "SendObject", 0x100E: "InitiateCapture", 0x100F: "FormatStore",
    0x1010: "ResetDevice", 0x1011: "SelfTest", 0x1012: "SetObjectProtection",
    0x1013: "PowerDown", 0x1014: "GetDevicePropDesc",
    0x1015: "GetDevicePropValue", 0x1016: "SetDevicePropValue",
    0x1017: "ResetDevicePropValue", 0x1018: "TerminateOpenCapture",
    0x1019: "MoveObject", 0x101A: "CopyObject", 0x101B: "GetPartialObject",
    0x101C: "InitiateOpenCapture",
}

# 静态扫描在 B3000111.bin 里找到的厂商分发表（0x1CADB0，16 条）
VENDOR_TABLE = [0x90E8, 0x90E9, 0x90EA, 0x90EB, 0x90EC, 0x90ED, 0x90EE,
                0x90EF, 0x90F0, 0x90F1, 0x90F3, 0x90F4, 0x90F5, 0x90F6,
                0x90F7, 0x90F8]


def _usb_backend():
    """Windows 上 pyusb 不会自己找到 libusb-1.0.dll；用 libusb_package 兜底。"""
    try:
        import libusb_package
        import usb.backend.libusb1 as libusb1
        be = libusb1.get_backend(find_library=libusb_package.find_library)
        if be is not None:
            return be
    except Exception:
        pass
    return None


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

        dev = usb.core.find(idVendor=vid, idProduct=pid, backend=_usb_backend())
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
        try:
            self.ep_out.write(buf, timeout=self.timeout)
        except self.usb_core.USBError as e:
            self._recover()
            raise PtpStall("OUT 阶段被 stall：%s" % e)
        return self.tid

    def _recover(self):
        """清两个方向的 halt —— 设备拒绝一条命令后端点会停住，不清就全卡死。"""
        for ep in (self.ep_in, self.ep_out):
            if ep is None:
                continue
            try:
                self.dev.clear_halt(ep.bEndpointAddress)
            except Exception:
                pass

    def _read_container(self):
        """先读一大块再按头部长度补齐 —— 12 字节小读在 WinUSB 上更容易触发 stall。"""
        buf = bytearray()
        length = None
        while True:
            need = 4096 if length is None else max(length - len(buf), 512)
            try:
                part = bytes(self.ep_in.read(need, timeout=self.timeout))
            except self.usb_core.USBError as e:
                self._recover()
                raise PtpStall("IN 阶段被 stall：%s" % e)
            if not part:
                raise PtpStall("IN 返回 0 字节")
            buf += part
            if length is None and len(buf) >= 12:
                length = struct.unpack("<I", bytes(buf[:4]))[0]
                if length < 12 or length > (16 << 20):
                    raise PtpStall("容器长度异常：%d" % length)
            if length is not None and len(buf) >= length:
                break
        length, ctype, code, tid = struct.unpack("<IHHI", bytes(buf[:12]))
        return ctype, code, tid, bytes(buf[12:length])

    def command(self, code, params=(), expect_data=False):
        """发一条命令，返回 (rc, params, data)。响应按 TransactionID 对齐。"""
        tid = self._send(CT_COMMAND, code, params)
        data = b""
        for _ in range(8):
            ctype, rcode, rtid, payload = self._read_container()
            if self.debug:
                print("    <- type=%d code=0x%04X tid=%d len=%d"
                      % (ctype, rcode, rtid, len(payload)))
            if rtid != tid:
                if self.debug:
                    print("    （丢弃 tid=%d 的残留容器）" % rtid)
                continue
            if ctype == CT_DATA:
                data += payload
                continue
            if ctype == CT_RESPONSE:
                n = (len(payload) // 4)
                rparams = list(struct.unpack("<%dI" % n, payload)) if n else []
                return rcode, rparams, data
            # 其它类型忽略（事件等）
        raise PtpStall("等不到 tid=%d 的响应容器" % tid)

    def close(self):
        try:
            self.usb_util.dispose_resources(self.dev)
        except Exception:
            pass


# ------------------------------------------------------------------ 高层操作
class _Reader:
    """PTP DeviceInfo 数据集的小端游标（越界就抛，不静默返回 0）。"""

    def __init__(self, buf):
        self.b = buf
        self.o = 0

    def take(self, n):
        if self.o + n > len(self.b):
            raise ValueError("DeviceInfo 截断 @0x%X 要 %d 字节" % (self.o, n))
        v = self.b[self.o:self.o + n]
        self.o += n
        return v

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def string(self):
        # 注意：PTP 规范说长度是“字节数”，但 Nikon 这里填的是“字符数”，
        # 实测 microsoft.com: 1.0 长度字节为 0x13=19（18 字符 + NUL），
        # 按字符数取 2*n 字节才能把 321 字节的 DeviceInfo 正好消费完。
        n = self.u8()
        raw = self.take(2 * n)
        return raw.decode("utf-16-le", "replace").split("\x00")[0]

    def au16(self):
        n = self.u32()
        if n > 0x400:
            raise ValueError("AUINT16 计数异常：%d" % n)
        return [self.u16() for _ in range(n)]

    def au32(self):
        n = self.u32()
        if n > 0x400:
            raise ValueError("AUINT32 计数异常：%d" % n)
        return [self.u32() for _ in range(n)]


def parse_device_info(data):
    r = _Reader(data)
    d = {}
    d["standard_version"] = r.u16()
    d["vendor_ext_id"] = r.u32()
    d["vendor_ext_version"] = r.u16()
    d["vendor_ext_desc"] = r.string()
    d["functional_mode"] = r.u16()
    d["operations"] = r.au16()
    d["events"] = r.au16()
    d["device_props"] = r.au16()
    d["capture_formats"] = r.au16()
    d["image_formats"] = r.au16()
    d["manufacturer"] = r.string()
    d["model"] = r.string()
    d["device_version"] = r.string()
    d["serial"] = r.string()
    return d


def show_device_info(cam):
    data = None
    for code in (OP_GET_DEVICE_INFO, 0x1000):      # PTP 1.0 优先，再退 MTP 编号
        try:
            rc, _, payload = cam.command(code)
        except PtpStall:
            continue
        if rc == RC_OK and payload:
            print("== GetDeviceInfo @0x%04X（%d 字节）==" % (code, len(payload)))
            data = payload
            break
        print("  GetDeviceInfo @0x%04X 返回 0x%04X %s" % (code, rc, rc_name(rc)))
    if data is None:
        print("  两种编号都拿不到 DeviceInfo。")
        return None
    try:
        d = parse_device_info(data)
    except Exception as e:
        print("  解析失败：%s" % e)
        print("  原始前 64 字节：%s" % data[:64].hex(" "))
        return None

    print("  StandardVersion    : %d" % d["standard_version"])
    print("  VendorExtensionID  : 0x%08X  (%s)" %
          (d["vendor_ext_id"],
           {0x00000000: "无", 0x00000006: "Microsoft/MTP"}.get(
               d["vendor_ext_id"], "厂商私有")))
    print("  VendorExtVersion   : %d" % d["vendor_ext_version"])
    print("  VendorExtDesc      : %r" % d["vendor_ext_desc"])
    print("  FunctionalMode     : 0x%04X" % d["functional_mode"])
    print("  Manufacturer       : %r" % d["manufacturer"])
    print("  Model              : %r" % d["model"])
    print("  DeviceVersion      : %r" % d["device_version"])
    print("  SerialNumber       : %r" % d["serial"])

    ops = sorted(set(d["operations"]))
    print("  OperationsSupported: %d 条" % len(ops))
    std = [o for o in ops if o < 0x8000]
    ven = [o for o in ops if o >= 0x8000]
    print("    -- 标准 %d 条 --" % len(std))
    for o in std:
        print("      0x%04X %s" % (o, STD_OPS.get(o, "(未命名)")))
    print("    -- 厂商 %d 条 --" % len(ven))
    for o in ven:
        hit = "  [在固件表 0x1CADB0 内]" if o in VENDOR_TABLE else ""
        print("      0x%04X%s" % (o, hit))
    print("  EventsSupported    : %d 条 %s" %
          (len(d["events"]), " ".join("0x%04X" % e for e in sorted(set(d["events"])))))
    print("  DevicePropsSupported: %d 条" % len(d["device_props"]))
    print("  CaptureFormats     : %s" % " ".join("0x%04X" % c for c in d["capture_formats"]))
    print("  ImageFormats       : %s" % " ".join("0x%04X" % c for c in d["image_formats"]))

    # 固件表里有、真机没声明的码 —— 说明该码只在特定模式/固件版本下才挂出来
    missing = [o for o in VENDOR_TABLE if o not in ops]
    if missing:
        print("  固件表有但真机未声明：%s" %
              " ".join("0x%04X" % o for o in missing))
    return d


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


def _local_slice(local_path, addr, n):
    """B3000111.bin 覆盖 0x40000..0x73FFFF；能取到就返回参考字节。"""
    if not local_path or not os.path.exists(local_path):
        return b""
    size = os.path.getsize(local_path)
    if not (0x40000 <= addr and addr + n <= 0x40000 + size):
        return b""
    with open(local_path, "rb") as f:
        f.seek(addr - 0x40000)
        return f.read(n)


def probe_opcodes(cam, codes, addr=0x40000, n=16, local_path=None):
    """只读探测：每个码先空参、再 [addr, n]，两段都报。

    判据（唯一可信的一条）：第二段返回的 n 字节 == 本地镜像同偏移内容。
    长度对、rc=OK 都不算证据 —— 很多 getter 会返回任意 16 字节结构体。
    """
    ref = _local_slice(local_path, addr, n)
    print("== 只读探测 @0x%08X 长度 %d ==" % (addr, n))
    print("   参考：%s" % ("本地镜像同偏移 %d 字节（%s）" %
                        (len(ref), ref[:8].hex(" ")) if ref else "无（无法做内容比对）"))
    print("   %-8s %-10s %-6s %-26s %s" % ("code", "空参rc", "长度", "返回首 8 字节", "结论"))
    proven = []
    for code in codes:
        rc0 = None
        try:
            rc0, _, _ = cam.command(code, [])
        except PtpStall:
            print("  0x%04X  空参 stall（固件无此命令）" % code)
        except Exception as e:
            print("  0x%04X  空参异常：%s" % (code, e))
        try:
            rc1, _, data = cam.command(code, [addr, n], expect_data=True)
        except PtpStall:
            print("  0x%04X  %-10s -      stall（不接受这两个参数）" %
                  (code, ("%04X" % rc0) if rc0 is not None else "stall"))
            continue
        except Exception as e:
            print("  0x%04X  %-10s -      异常：%s" %
                  (code, ("%04X" % rc0) if rc0 is not None else "err", e))
            continue
        head = data[:8].hex(" ") if data else "-"
        verdict = "rc=%s" % rc_name(rc1)
        if rc1 == RC_OK and len(data) == n and ref and data == ref:
            verdict = "★ 内容与本地镜像一致 —— 这是读内存"
            proven.append(code)
        elif rc1 == RC_OK and len(data) == n:
            verdict = "rc=OK 且长度对，但内容不等于本地镜像"
        elif rc1 == RC_OK:
            verdict = "rc=OK 长度 %d（不是定长读）" % len(data)
        print("  0x%04X   %-10s %-6d %-26s %s" %
              (code, ("%04X" % rc0) if rc0 is not None else "stall",
               len(data), head, verdict))
        time.sleep(0.05)
    print("  可用候选：%s" %
          (" ".join("0x%04X" % c for c in proven) if proven else "（无）"))
    return proven


def sweep_opcodes(cam, codes, addr=0x40000, n=16, local_path=None, delay=0.03,
                  dry=False):
    """逐码扫描：先空参问「你认不认这条命令」，再对认的码问「你能不能按地址读」。

    空参先问是有意的：一条命令若存在但参数不对，固件会回 0x201D/0x2006，
    而不是执行副作用；未实现的码则 stall 或回 0x2005/0x2017。
    """
    ref = _local_slice(local_path, addr, n)
    print("== 逐码扫描 0x%04X–0x%04X（%d 条）==" % (codes[0], codes[-1], len(codes)))
    print("   第一轮：空参 → 只判断命令是否实现")
    rows = []
    for code in codes:
        try:
            rc, rp, data = cam.command(code, [])
            rows.append((code, "rc=0x%04X" % rc, rc_name(rc), len(data)))
        except PtpStall:
            rows.append((code, "stall", "未实现", 0))
        except Exception as e:
            rows.append((code, "err", str(e)[:28], 0))
        time.sleep(delay)

    live = []
    for code, tag, name, dlen in rows:
        mark = ""
        if tag == "stall":
            mark = "  <- 固件无此命令（stall）"
        elif tag in ("rc=0x2005", "rc=0x2017"):
            mark = "  <- 明确不支持"
        elif tag == "rc=0x200F":
            mark = "  ★ 存在，但被权限门挡住（AccessDenied）"
            live.append(code)
        elif tag in ("rc=0x201D", "rc=0x2006"):
            mark = "  ★ 存在，需要正确参数"
            live.append(code)
        elif tag == "rc=0x2001":
            mark = "  ★ 存在，无参就返回数据" if dlen else "  ★ 存在（无数据）"
            live.append(code)
        elif tag.startswith("rc="):
            mark = "  ? 其它返回码"
            live.append(code)
        print("   0x%04X  %-10s %-26s len=%-3d%s" % (code, tag, name, dlen, mark))

    print("\n   存在的命令：%s" % (" ".join("0x%04X" % c for c in live) or "（无）"))
    if not live or dry:
        return []

    print("\n   第二轮：对这些码发 [0x%08X, %d]，看返回内容是否等于本地镜像" % (addr, n))
    if not ref:
        print("   （无本地参考字节，只能看长度与返回码）")
    proven = []
    for code in live:
        try:
            rc, rp, data = cam.command(code, [addr, n])
            same = bool(ref) and data == ref
            note = ""
            if rc == RC_OK and len(data) == n:
                note = "★ 定长 %d 字节且内容与本地镜像一致 —— 读内存成立" % n if same \
                       else "定长 %d 字节，但内容不等于本地镜像" % n
            elif rc == RC_OK:
                note = "rc=OK 长度 %d" % len(data)
            else:
                note = rc_name(rc)
            print("   0x%04X  rc=0x%04X len=%-4d %-34s %s" %
                  (code, rc, len(data), data[:8].hex(" ") if data else "-", note))
            if same:
                proven.append(code)
        except PtpStall:
            print("   0x%04X  带参后 stall（该码不接受这两个参数）" % code)
        except Exception as e:
            print("   0x%04X  err %s" % (code, e))
        time.sleep(delay)
    print("\n   读内存候选：%s" %
          (" ".join("0x%04X" % c for c in proven) if proven else "（无）"))
    return proven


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
                    help="探测范围（如 0x90E8-0x90F8）或 auto=用真机 DeviceInfo 声明的厂商码")
    ap.add_argument("--probe-len", type=lambda s: int(s, 0), default=16,
                    help="探测时每次请求的字节数（默认 16）")
    ap.add_argument("--sweep", default=None, metavar="LO-HI",
                    help="逐码扫描范围（如 0x90C0-0x90FF）：先空参判存在，再带参试读")
    ap.add_argument("--sweep-dry", action="store_true",
                    help="只做第一轮（空参判存在），不对存在的码发参数")
    ap.add_argument("--device-info", action="store_true",
                    help="读并解析 GetDeviceInfo：真机自报的操作码/事件/属性表")
    ap.add_argument("--raw", type=lambda s: int(s, 0), default=None,
                    help="手工发一条操作码，看返回码与数据（只读用）")
    ap.add_argument("--params", default="",
                    help="--raw 的参数，逗号分隔，如 0x40000,0x10")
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
        dev = usb.core.find(idVendor=a.vid, idProduct=a.pid, backend=_usb_backend())
        print("找到 0x%04X:0x%04X" % (a.vid, a.pid) if dev else "未找到相机")
        return 0

    if not a.opcode and not a.probe_opcodes and not a.device_info \
            and a.raw is None and not a.sweep:
        print("缺少 --opcode。本脚本不会猜操作码。\n")
        print("先用扫描器看镜像里有什么表：")
        print("  python probe/scan_ptp_opcodes.py")
        print("再看真机自己声明了什么：")
        print("  python probe/ptp_dump_d300.py --device-info")
        print("最后做只读探测：")
        print("  python probe/ptp_dump_d300.py --probe-opcodes --probe-list auto")
        return 2

    os.makedirs(a.out_dir, exist_ok=True)
    cam = PtpUsb(a.vid, a.pid, timeout=a.timeout, debug=a.debug)
    try:
        if a.device_info:
            show_device_info(cam)
            return 0

        if not open_session(cam):
            return 3

        if a.raw is not None:
            params = [int(x, 0) for x in a.params.split(",") if x.strip()]
            print("== 手工命令 0x%04X params=%s ==" %
                  (a.raw, " ".join("0x%X" % p for p in params) or "（无）"))
            rc, rp, data = cam.command(a.raw, params, expect_data=True)
            print("  rc=0x%04X %s  响应参数=%s  数据=%d 字节" %
                  (rc, rc_name(rc), " ".join("0x%X" % p for p in rp) or "-", len(data)))
            if data:
                for i in range(0, min(len(data), 64), 16):
                    print("    %04X  %s" % (i, data[i:i + 16].hex(" ")))
            return 0

        if a.sweep:
            lo, _, hi = a.sweep.partition("-")
            start = int(lo, 0)
            end = int(hi, 0) if hi else start
            if end < start:
                print("范围写反了：%s" % a.sweep)
                return 2
            sweep_opcodes(cam, list(range(start, end + 1)), addr=a.addr,
                          n=a.probe_len, local_path=a.local, dry=a.sweep_dry)
            return 0

        if a.probe_opcodes:
            if a.probe_list.strip().lower() == "auto":
                d = show_device_info(cam)
                if not d:
                    return 5
                codes = sorted(o for o in set(d["operations"]) if o >= 0x8000)
                if not codes:
                    print("  真机没有声明任何厂商操作码 —— 探测无从下手。")
                    return 0
            else:
                lo, _, hi = a.probe_list.partition("-")
                start = int(lo, 0)
                end = int(hi, 0) if hi else start + 0x10
                codes = [c for c in range(start, end + 1) if c not in (0x90F2,)]
            probe_opcodes(cam, codes, addr=a.addr, n=a.probe_len,
                          local_path=a.local)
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
