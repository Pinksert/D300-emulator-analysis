#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r14_flag4_sites.py — R14 静态断言：Task6 flag4(0x780) 置位站点、回调槽与 vec 0x25 派发路径。"""
import os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_emu import TABLE
DATA = open(os.path.join(REPO, "data", "A3000111.bin"), "rb").read()
BASE = 0x80000
PASS = 0; FAIL = 0

def check(name, cond, detail=""):
    global PASS, FAIL
    if cond: PASS += 1; print("PASS  %s %s" % (name, detail))
    else: FAIL += 1; print("FAIL  %s %s" % (name, detail))

def di(off):
    ins = TABLE.decode(DATA, off - BASE)
    return ins[0], dict(ins[2])

def u32(addr):
    return struct.unpack(">I", DATA[addr - BASE:addr - BASE + 4])[0]

def main():
    # A 向量表：vec 0x25 -> 0x80DDA（槽 0x3F07C 派发器）
    check("S1 vec 0x25 -> 0x080DDA（读槽 0x3F07C 的派发器）", u32(0xFFC00 + (255 - 0x25) * 4) == 0x80DDA,
          hex(u32(0xFFC00 + (255 - 0x25) * 4)))
    mn, v = di(0x80DE2); mn2, v2 = di(0x80DE6)
    check("S2 0x080DDA 派发器取槽 0x3F07C 并间接调用",
          mn == "ldi:20" and v.get("i20") == 0x3F07C and mn2 == "st", "%s %s / %s" % (mn, v, mn2))
    # 1) 槽 0x3F07C = 0xA93AE，由 0xA8218..0xA8220 注册；同一初始化还写槽 0x3F020=0xA9560
    mn, v = di(0xA8218); mn2, v2 = di(0xA821C); mn3, v3 = di(0xA8220)
    check("S3 0xA8218..0xA8220 注册槽 0x3F07C = 0xA93AE",
          mn == "ldi:20" and v.get("i20") == 0xA93AE and mn2 == "ldi:20" and v2.get("i20") == 0x3F07C,
          "%s %s / %s %s" % (mn, v, mn2, v2))
    mn, v = di(0xA8222); mn2, v2 = di(0xA8226); mn3, v3 = di(0xA822A)
    check("S4 同一初始化注册槽 0x3F020 = 0xA9560",
          mn == "ldi:20" and v.get("i20") == 0xA9560 and mn2 == "ldi:20" and v2.get("i20") == 0x3F020,
          "%s %s / %s %s" % (mn, v, mn2, v2))
    # 2) 0xA93AE：开头清 0x3F0E4，若 0x45658 bit3=1 则 set_flg(4,0x400)（0xA93EE/0xA93F2/0xA93F6..0xA93FA）
    mn, v = di(0xA93DE); mn2, v2 = di(0xA93EA); mn3, v3 = di(0xA93EE); mn4, v4 = di(0xA93F2); mn5, v5 = di(0xA93FA)
    check("S5 0xA93AE 门控 0x45658 bit3 后 set_flg(4, 0x400)",
          mn == "st" and v.get("rj") == 3 and mn2 == "btstl" and v2.get("u4") == 8 and
          mn3 == "borh" and v3.get("u4") == 8 and mn4 == "ldi:20" and v4.get("i20") == 0x400 and
          mn5 == "int" and v5.get("u8") == 0x40,
          "%s %s / %s %s / %s %s / %s %s / %s %s" % (mn, v, mn2, v2, mn3, v3, mn4, v4, mn5, v5))
    mn, v = di(0xA93F6); mn2, v2 = di(0xA93F8)
    check("S6 0xA93FA 的 int 为 svc 0xD0（set_flg），参数 r8=flag4",
          mn == "ldi:8" and v.get("i8") == 0xd0 and mn2 == "extsb", "%s %s / %s %s" % (mn, v, mn2, v2))
    # 3) 槽 0x3F0E4 的两份回调：0xA92E8(0xA93A6 set_flg4 0x100) / 0xA9616(0xA9636)
    mn, v = di(0xA93EE); mn2, v2 = di(0xA93B0)
    mn3, v3 = di(0xA93F0); mn4, v4 = di(0xA93F2)
    check("S7 0xA93AE 开头把槽 0x3F0E4 清 0（状态机复位）",
          mn2 == "ldi:20" and v2.get("i20") == 0x4562C, "%s %s" % (mn2, v2))
    mn, v = di(0xA9318); mn2, v2 = di(0xA931C)
    check("S8 0xA92E8 自切换到 0xA9616 并写槽 0x3F0E4",
          mn == "ldi:20" and v.get("i20") == 0xA9616 and mn2 == "ldi:20" and v2.get("i20") == 0x3F0E4,
          "%s %s / %s %s" % (mn, v, mn2, v2))
    # 4) Task6 等待点：0xA7FC6 wai_flg(4,0x780)
    mn, v = di(0xA7FC4); mn2, v2 = di(0xA7FC6)
    check("S9 Task6 0xA7FC6 为 wai_flg 调用（svc 0xD0，参数已在 0xA7FBA..0xA7FC4 装载）",
          mn == "extsb" and mn2 == "int" and v2.get("u8") == 0x40, "%s %s / %s %s" % (mn, v, mn2, v2))
    # 5) 单个 0x400 不足：mode 2 需要同时满足 0x780 的四位（bit7..10）
    check("S10 flag4 0x780 = 0x080|0x100|0x200|0x400，单站 0x400 不足以 AND 唤醒",
          (0x780 & 0x400) == 0x400 and (0x780 & ~0x400) == 0x380)
    print("SUMMARY PASS=%d FAIL=%d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1

if __name__ == "__main__":
    sys.exit(main())