#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""refs_batch.py —— 单次解码全镜像，批量打印目标地址的静态引用（只读）"""
import os
import struct
import sys

ROOT = "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
sys.path.insert(0, os.path.join(ROOT, "emu"))
from fr_emu import TABLE, sx  # noqa: E402

data = open(os.path.join(ROOT, "data", "B3000112.bin"), "rb").read()
n = len(data)
BASE = 0x40000

insns = []
off = 0
while off < n - 2:
    ins = TABLE.decode(data, off)
    if ins is None:
        off += 2
        continue
    mn, _bs, vals, size, _w = ins
    imm = None
    if "i20" in vals:
        imm = vals["i20"] & 0xFFFFF
    elif "i32" in vals:
        imm = vals["i32"]
    elif "i20h" in vals and "i20l" in vals:
        imm = (vals["i20h"] << 16) | vals["i20l"]
    insns.append({"pc": BASE + off, "mn": mn, "vals": vals, "size": size, "imm": imm})
    off += size

CALL = {"call", "call:d"}
BR = {"bra", "bra:d", "beq", "beq:d", "bne", "bne:d", "bge", "blt", "bgt",
      "ble", "bhi", "bls", "bnc", "bc", "bnv", "bv", "bn", "bp", "bz", "bnz",
      "jmp", "jmp:d"}


def tgt(ins):
    v = ins["vals"]
    if "rel12" in v:
        return ins["pc"] + 2 + sx(v["rel12"], 11) * 2
    if "rel9" in v:
        return ins["pc"] + 2 + sx(v["rel9"], 8) * 2
    return None


targets = [int(a, 16) for a in sys.argv[1:]]
by = {t: {"rel": [], "ldi": [], "u32": []} for t in targets}
for ins in insns:
    if ins["mn"] in (CALL | BR):
        t = tgt(ins)
        if t in by:
            by[t]["rel"].append((ins["pc"], ins["mn"]))
    if ins["imm"] in by:
        by[ins["imm"]]["ldi"].append((ins["pc"], ins["mn"]))
for o in range(0, n - 4, 2):
    w = struct.unpack_from(">I", data, o)[0]
    if w in by:
        by[w]["u32"].append(BASE + o)

for t in targets:
    r = by[t]
    print("0x%06X rel=%s ldi=%s u32=%s" % (t, r["rel"], r["ldi"], r["u32"]))
