#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r12_uart_rearm.py — R12 静态断言：UART1 RX 使能/重武装与 vec 0x1E 唤醒路径。"""
import os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_emu import TABLE
DATA = open(os.path.join(REPO, "data", "A3000111.bin"), "rb").read()
PASS = 0; FAIL = 0

def check(name, cond, detail=""):
    global PASS, FAIL
    if cond: PASS += 1; print("PASS  %s %s" % (name, detail))
    else: FAIL += 1; print("FAIL  %s %s" % (name, detail))

def di(off):
    ins = TABLE.decode(DATA, off - 0x80000)
    return ins[0], dict(ins[2])

def main():
    mn, v = di(0xA6954)
    mn2, v2 = di(0xA6958)
    check("S1 0xA6938 末尾写 UART 0x8f=0（关 RX 使能，rx_pending_irq 清零）",
          mn == "ldi:8" and v.get("i8") == 0 and mn2 == "dmovb" and v2.get("dir8") == 0x8f and v2.get("op1") == 1,
          "%s %s / %s %s" % (mn, v, mn2, v2))
    mn, v = di(0xA67C4)
    mn2, v2 = di(0xA67C6)
    check("S2 0xA67C2 重武装：先写 UART 0x8f=0x0c（bit2 FCR reset 清 FIFO 与 pending，bit0=0）",
          mn == "ldi:8" and v.get("i8") == 0xc and mn2 == "dmovb" and v2.get("dir8") == 0x8f and v2.get("op1") == 1,
          "%s %s / %s %s" % (mn, v, mn2, v2))
    mn, v = di(0xA67E6)
    mn2, v2 = di(0xA67E8)
    check("S3 0xA67C2 设接收阈值 reg 0x8c=2", mn == "ldi:8" and v.get("i8") == 2 and
          mn2 == "dmovb" and v2.get("dir8") == 0x8c, "%s %s / %s %s" % (mn, v, mn2, v2))
    mn, v = di(0xA67EA)
    mn2, v2 = di(0xA67EC)
    mn3, v3 = di(0xA67EE)
    mn4, v4 = di(0xA67F0)
    check("S4 0xA67C2 随后对 0x8f 执行 borl #1/#2（重新使能 RX 与 RX IRQ）",
          mn == "ldi:20" and v.get("i20") == 0x8f and mn3 == "borl" and v3.get("u4") == 1 and
          mn4 == "borl" and v4.get("u4") == 2,
          "%s %s / %s %s / %s %s" % (mn, v, mn3, v3, mn4, v4))
    mn, v = di(0xA64FC); mn2, v2 = di(0xA6500); mn3, v3 = di(0xA6504)
    check("S5 0xA64EA 写回调槽 0x3F054 = 0xA6A1A",
          mn == "ldi:20" and v.get("i20") == 0xA6A1A and mn2 == "ldi:20" and v2.get("i20") == 0x3F054 and
          mn3 == "st" and v3.get("ri") == 0, "%s %s / %s %s / %s %s" % (mn, v, mn2, v2, mn3, v3))
    mn, v = di(0xA6514); mn2, v2 = di(0xA6518); mn3, v3 = di(0xA651A); mn4, v4 = di(0xA6524)
    check("S6 0xA64EA 置 0x595 bit4 并使能 0x592 设备（写低 2 位=3）",
          mn == "ldi:20" and v.get("i20") == 0x595 and mn2 == "borh" and v2.get("u4") == 1 and
          mn3 == "ldi:20" and v3.get("i20") == 0x592 and mn4 == "sth",
          "%s %s / %s %s / %s %s" % (mn, v, mn2, v2, mn3, v3))
    mn, v = di(0xA6526); mn2, v2 = di(0xA652A)
    check("S7 0xA64EA 末尾 svc 0xDA slp_tsk（等 vec 0x1E）",
          mn == "ldi:8" and v.get("i8") == 0xda and mn2 == "int", "%s %s / %s %s" % (mn, v, mn2, v2))
    a = 0xFFC00 + (255 - 0x1e) * 4
    vec = struct.unpack(">I", DATA[a - 0x80000:a - 0x80000 + 4])[0]
    check("S8 A 段向量表 vec 0x1E -> 0x080C52", vec == 0x80C52, "0x%08X" % vec)
    mn, v = di(0x80C5C); mn2, v2 = di(0x80C64); mn3, v3 = di(0x80C6C); mn4, v4 = di(0x80C76)
    check("S9 vec0x1E ISR 读槽 0x3F054、btstl #1 @0x595 门控、清 bit0 后 call 槽",
          mn == "ldi:20" and v.get("i20") == 0x3F054 and mn2 == "btstl" and v2.get("u4") == 1 and
          mn3 == "bandl" and v3.get("u4") == 0xe and mn4 == "call", "%s %s" % (mn2, v2))
    mn, v = di(0xA6A26); mn2, v2 = di(0xA6A2C)
    check("S10 回调 0xA6A1A 调 svc 0xD9 唤醒 Task5（wup_tsk(5)）",
          mn == "ldi:8" and v.get("i8") == 5 and mn2 == "int", "%s %s / %s %s" % (mn, v, mn2, v2))
    mn, v = di(0xA64D8); mn2, v2 = di(0xA64E2)
    check("S11 0xA64D8 blt -10 回 0xA64C6；0xA64E2 borh #8 @0x3FF99",
          mn == "blt" and v.get("rel9") == 0xf6 and mn2 == "borh" and v2.get("u4") == 8,
          "%s %s / %s %s" % (mn, v, mn2, v2))
    print("PASS=%d FAIL=%d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1

if __name__ == "__main__":
    sys.exit(main())