#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_deviceinfo.py —— 用固件里的表复现真机的 DeviceInfo，并逐项比对。

    python emu/probe/verify_deviceinfo.py
    python emu/probe/verify_deviceinfo.py --bin data/B3000111.bin \
        --capture results/ptp/ptp_deviceinfo_raw.bin

## 为什么需要它

`results/ptp/ptp_probe_report.md` 里那份 321 字节 DeviceInfo 是从真机读回来的。
它到底是不是"这版固件能拼出来的那一份"？如果对得上，就说明：

  * 真机跑的就是这个镜像（或行为等价的镜像）；
  * 44 条操作码**全部**有出处，没有"未知来源"的条目；
  * 0x90E8–0x90F8 那 16 条**不在**任何被遍历的表里 —— 不是"权限没开"，
    是压根没被宣告。

## 三张表（都是从构造函数的调用点反推的，不是猜的）

构造函数在 `0x1644F0` 附近，Operations 那一段是 `0x16BC7E`：

    0x16BC84  ldi:32 #0x1CA028, r8      ; 第一段：标准 19 条
    0x16BCDE  ldi:32 #0x1C9F78, r8      ; 第二段：厂商 21 条
    0x16BD12  ldi:32 #0x1C9F50, r8      ; 第三段：厂商 4 条

每段都是 stride 8、大端 u16 opcode + 大端 u32 handler、遇 op==0 结束。
19 + 21 + 4 = 44，与真机条数一致。

另外两张：
    0x1731E6 → 0x1CA410 共 13 条        ; Events
    0x16CF54 → 0x1CA156 / 0x1CA15C     ; CaptureFormats（按模式字节二选一）
    0x16CF8A → 0x1CA13E / 0x1CA14A     ; ImageFormats（同上）

模式字节是 `0x9F59EF14`（BSS，boot 清零 → 默认 0）。真机实测的格式列表
落在 **B 表**，反过来说明真机上它就是 0。
"""

import argparse
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DEFAULT_BIN = os.path.join(ROOT, "data", "B3000111.bin")
DEFAULT_CAP = os.path.join(ROOT, "results", "ptp", "ptp_deviceinfo_raw.bin")

# 固件里 B 段镜像的装载基址
LOAD_BASE = 0x40000

# 三张操作码表 + 两张格式表 + 事件表
OPS_TABLES = [(0x1CA028, "标准"), (0x1C9F78, "厂商"), (0x1C9F50, "厂商")]
EVENTS_TABLE = 0x1CA410
CAPTURE_FORMATS = {1: 0x1CA156, 0: 0x1CA15C}      # 模式字节 → 表
IMAGE_FORMATS = {1: 0x1CA13E, 0: 0x1CA14A}


class Fw:
    def __init__(self, path):
        self.data = open(path, "rb").read()

    def u16(self, addr):
        return struct.unpack_from(">H", self.data, addr - LOAD_BASE)[0]

    def u32(self, addr):
        return struct.unpack_from(">I", self.data, addr - LOAD_BASE)[0]

    def table_ops(self, addr, limit=64):
        """stride 8 的 (u16 op, u16 aux, u32 handler) 表，遇 op==0 结束。"""
        out = []
        for i in range(limit):
            a = addr + i * 8
            op = self.u16(a)
            if op == 0:
                break
            out.append((op, self.u32(a + 4)))
        return out

    def table_u16(self, addr, n):
        return [self.u16(addr + i * 2) for i in range(n)]


# ------------------------------------------------------------ DeviceInfo 解析
class Reader:
    """Nikon 的字符串长度字段按**字符数**填（实测），所以取 2*n 字节。"""

    def __init__(self, buf):
        self.b = buf
        self.o = 0

    def take(self, n):
        if self.o + n > len(self.b):
            raise ValueError("DeviceInfo 截断 @0x%X" % self.o)
        v = self.b[self.o:self.o + n]
        self.o += n
        return v

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def string(self):
        n = self.take(1)[0]
        return self.take(2 * n).decode("utf-16-le", "replace").split("\x00")[0]

    def au16(self):
        n = self.u32()
        if n > 0x400:
            raise ValueError("AUINT16 计数异常 %d" % n)
        return [self.u16() for _ in range(n)]


def parse_device_info(data):
    r = Reader(data)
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
    d["consumed"] = r.o
    return d


# ---------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="用固件表复现真机 DeviceInfo")
    ap.add_argument("--bin", default=DEFAULT_BIN)
    ap.add_argument("--capture", default=DEFAULT_CAP)
    a = ap.parse_args()

    for p, what in ((a.bin, "固件镜像"), (a.capture, "DeviceInfo 抓包")):
        if not os.path.exists(p):
            print("缺%s：%s" % (what, p))
            return 2

    fw = Fw(a.bin)
    cap = parse_device_info(open(a.capture, "rb").read())

    print("== 真机 DeviceInfo ==")
    print("  %s %s / %s / SN %s，%d 条操作码（消费 %d 字节）"
          % (cap["manufacturer"], cap["model"], cap["device_version"],
             cap["serial"], len(cap["operations"]), cap["consumed"]))

    # ---- 操作码 ----
    print("\n== 操作码：固件三张表 vs 真机 ==")
    expect = []
    for addr, kind in OPS_TABLES:
        rows = fw.table_ops(addr)
        expect += [op for op, _ in rows]
        print("  0x%06X %-4s %2d 条：%s" % (addr, kind, len(rows),
              " ".join("0x%04X" % op for op, _ in rows)))
    print("  合计 %d 条" % len(expect))

    fail = 0
    if expect == cap["operations"]:
        print("  ✔ 与真机逐条同序，完全一致")
    else:
        fail = 1
        only_fw = [o for o in expect if o not in cap["operations"]]
        only_cam = [o for o in cap["operations"] if o not in expect]
        print("  ✘ 不一致")
        if only_fw:
            print("     只在固件里：%s" % " ".join("0x%04X" % o for o in only_fw))
        if only_cam:
            print("     只在真机上：%s" % " ".join("0x%04X" % o for o in only_cam))

    # ---- 0x90E8 那 16 条到底在不在 ----
    dead = fw.table_ops(0x1CADB0)
    print("\n== 0x1CADB0 那张表（0x90E8 块）==")
    print("  %d 条：%s" % (len(dead), " ".join("0x%04X" % op for op, _ in dead)))
    leaked = [op for op, _ in dead if op in cap["operations"]]
    if leaked:
        fail = 1
        print("  ✘ 有 %d 条被宣告了：%s" % (len(leaked),
              " ".join("0x%04X" % o for o in leaked)))
    else:
        print("  ✔ 一条都没出现在真机的 44 条里 —— 这张表对本通道是死表")

    # ---- 事件 ----
    print("\n== 事件 ==")
    ev_fw = fw.table_u16(EVENTS_TABLE, len(cap["events"]))
    print("  固件 0x%06X：%s" % (EVENTS_TABLE,
          " ".join("0x%04X" % v for v in ev_fw)))
    print("  真机        ：%s" % " ".join("0x%04X" % v for v in cap["events"]))
    if sorted(ev_fw) == sorted(cap["events"]):
        order = "（顺序不同，集合相同）" if ev_fw != cap["events"] else "（同序）"
        print("  ✔ 集合一致%s" % order)
    else:
        fail = 1
        print("  ✘ 集合不一致")

    # ---- 格式（顺带判定模式字节）----
    print("\n== 格式（同时验证模式字节 0x9F59EF14）==")
    for key, table, label in (("capture_formats", CAPTURE_FORMATS, "CaptureFormats"),
                              ("image_formats", IMAGE_FORMATS, "ImageFormats")):
        got = cap[key]
        hit = None
        for mode, addr in table.items():
            if fw.table_u16(addr, len(got)) == got:
                hit = mode
                break
        if hit is None:
            fail = 1
            print("  ✘ %s：真机列表 %s 对不上任何一张表"
                  % (label, " ".join("0x%04X" % v for v in got)))
        else:
            print("  ✔ %s 命中模式=%d 的表 0x%06X → 真机上模式字节为 %d"
                  % (label, hit, table[hit], hit))

    print("\n%s" % ("全部一致：这 44 条操作码全部有出处，无未知条目。"
                    if fail == 0 else "存在不一致，见上面的 ✘。"))
    return fail


if __name__ == "__main__":
    sys.exit(main())
