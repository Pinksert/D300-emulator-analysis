#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把中断向量表里那 48 个真实处理程序"读懂一句话"：它到底给内核发了什么服务。

背景（docs §47）：内核区那一簇向量（0x429DE–0x42EEC）并不是驱动本体，而是
**REALOS 服务调用的壳**，形状非常固定：

    stm0 {r2,r3,r7}          ; 存现场
    stm1 {r10,r11}
    ldi:8  #0xFE, r13
    dmovb  #64               ; 直接读写设备寄存器（地址 0x40 一带）—— 应答/清中断
    ldi:20 #0x41, r0
    bandl  #0xE, r0          ; 清设备的中断屏蔽位
    ldi:8  #0x11, r4         ; ← 参数 1
    ldi:8  #0x80, r5         ; ← 参数 2
    ldi:8  #0xD0, r12        ; ← 服务号（0xD0 = set_flg）
    extsb  r12
    int    #0x40
    ...
    reti

所以只要把每个 handler 里"int #0x40 之前的 r4/r5/r12"读出来，就能得到
「vec N 到来 → 内核被要求做什么」，不用真跑。

用法：
    python3 tools/isr_map.py                # 48 个真实向量
    python3 tools/isr_map.py --all           # 连桩（0x404F8）一起统计
    python3 tools/isr_map.py --vec 0x10      # 只看一个

判据口径：TBR=0xEFC00、索引 `TBR + (255-vec)*4`（见 §42.1）；
服务号名字来自 data/realos-systemcalls.properties。
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                 # qemu-fr/
EMU = os.path.join(os.path.dirname(ROOT), "emu")
sys.path.insert(0, EMU)

import fr_dis                      # noqa: E402
from fr_emu import TABLE           # noqa: E402

FW = os.path.join(os.path.dirname(ROOT), "data", "B3000111.bin")
FW_BASE = 0x40000
TBR = 0xEFC00
STUB = 0x404F8
PROPS = os.path.join(os.path.dirname(ROOT), "data", "realos-systemcalls.properties")


def svc_names():
    out = {}
    if not os.path.exists(PROPS):
        return out
    for ln in open(PROPS, encoding="utf-8"):
        ln = ln.strip()
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        try:
            out[int(k, 16) & 0xFFFFFFFF] = v
        except ValueError:
            pass
    return out


def load():
    d = open(FW, "rb").read()
    return d, lambda a: d[a - FW_BASE]


def parse_handler(data, entry, limit=96):
    """扫一个 handler，返回 (vec 服务号, r4, r5) —— 取 `int #0x40` 之前那三个立即数。

    只认最近一次 `ldi:8 #imm, rN`：固件都是"先摆参数再 int"。
    """
    off = entry - FW_BASE
    regs = {}
    ins = None
    for _ in range(limit // 2):
        ins = TABLE.decode(data, off)
        if ins is None:
            break
        mn, bs, v, size, w = ins
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            ri = v.get("ri")
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if ri is not None and imm is not None:
                regs[ri] = imm
        elif mn == "extsb":
            pass
        elif mn == "int":
            vec_no = v.get("u8", v.get("i8"))
            return vec_no, regs.get(12), regs.get(4), regs.get(5)
        elif mn in ("ret", "ret:d", "reti", "jmp", "jmp:d", "bra", "bra:d"):
            break
        off += size
    return None, None, None, None


def main():
    ap = argparse.ArgumentParser(description="中断向量 → 内核服务 一览")
    ap.add_argument("--all", action="store_true", help="连指向桩的向量一起列")
    ap.add_argument("--vec", type=lambda s: int(s, 0), default=None)
    a = ap.parse_args()

    data = open(FW, "rb").read()
    names = svc_names()

    # 收集真实向量
    by_handler = {}
    for vec in range(256):
        ea = TBR + (255 - vec) * 4
        tgt = int.from_bytes(data[ea - FW_BASE:ea - FW_BASE + 4], "big")
        by_handler.setdefault(tgt, []).append(vec)

    print("%-6s %-10s %-24s %s" % ("vec", "handler", "服务", "参数"))
    print("-" * 78)
    stubbed = 0
    for tgt in sorted(by_handler):
        vecs = by_handler[tgt]
        if tgt == STUB:
            stubbed = len(vecs)
            if not a.all:
                continue
        if a.vec is not None and a.vec not in vecs:
            continue
        if tgt == STUB:
            print("%-6s %-10s %s" % ("…", "0x404F8", "桩：挂死（borh/bra *-2，§47.3）"))
            continue
        no, r12, r4, r5 = parse_handler(data, tgt)   # no = int 向量, r12 = 服务号
        if no is None:
            desc = "（未找到 int #0x40 —— 直接干活的 ISR）"
            args = ""
        else:
            svc = 0xFFFFFF00 | (r12 & 0xFF)
            nm = names.get(svc, "svc 0x%02X" % no).split("(")[0]
            desc = "%s (svc 0x%02X)" % (nm, r12 & 0xFF)
            args = "r4=%s r5=%s" % (
                "-" if r4 is None else ("0x%X" % r4),
                "-" if r5 is None else ("0x%X" % r5))
        vs = ",".join("0x%02X" % v for v in vecs)
        print("%-6s %-10s %-24s %s" % (vs, "0x%06X" % tgt, desc, args))
    print()
    print("真实目标 %d 个；指向桩 0x404F8 的 %d 个。" % (len(by_handler) - (1 if stubbed else 0), stubbed))


if __name__ == "__main__":
    main()
