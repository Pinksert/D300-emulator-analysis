#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""classify_a0284.py —— 分类所有引用 0x9F5A0284 的站点（只读）"""
import os
import struct
import sys

ROOT = "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
sys.path.insert(0, os.path.join(ROOT, "emu"))
from fr_emu import TABLE  # noqa: E402

data = open(os.path.join(ROOT, "data", "B3000112.bin"), "rb").read()
n = len(data)
BASE = 0x40000
TARGET = 0x9F5A0284

WRITE = {"borl", "borh", "bandl", "bandh", "stb", "sth", "st"}
READ = {"btstl", "btsth", "ldub", "lduh", "ld"}


def decode(off):
    ins = TABLE.decode(data, off)
    if ins is None:
        return None
    mn, _bs, vals, size, _w = ins
    return {"pc": BASE + off, "mn": mn, "vals": vals, "size": size}


insns = []
off = 0
while off < n - 2:
    ins = decode(off)
    if ins is None:
        off += 2
        continue
    insns.append(ins)
    off += ins["size"]

for i, ins in enumerate(insns):
    imm = ins["vals"].get("i32") or ins["vals"].get("i20")
    if imm != TARGET:
        continue
    nxt = insns[i + 1] if i + 1 < len(insns) else None
    op = nxt["mn"] if nxt else "?"
    kind = "WRITE" if op in WRITE else ("READ" if op in READ else "other")
    mask = None
    if nxt:
        for k in ("u4", "i8", "u8", "mask"):
            if k in nxt["vals"]:
                mask = nxt["vals"][k] & 0xFF
                break
    print("0x%06X  %-7s  %-5s mask=%s  next=0x%06X %s" %
          (ins["pc"], op, kind, ("0x%02X" % mask) if mask is not None else "-",
           nxt["pc"] if nxt else 0, nxt["mn"] if nxt else ""))
