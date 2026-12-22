# -*- coding: utf-8 -*-
"""反查目标函数向上调用链直到根（无 caller 的函数），输出层级树。"""
import bisect
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FW = os.path.join(ROOT, "data", "B3000112.bin")
BASE = 0x40000

data = open(FW, "rb").read()
calls = []
for off in range(0, len(data) - 8, 2):
    w = struct.unpack_from(">H", data, off)[0]
    if (w & 0xFFF0) == 0x9F80:
        reg = w & 0xF
        imm = struct.unpack_from(">I", data, off + 2)[0]
        nxt = struct.unpack_from(">H", data, off + 6)[0]
        if nxt == (0x9710 | reg) or nxt == (0x9F10 | reg):
            calls.append((BASE + off, imm))
        continue
    bad = False
    for back, span in ((2, 6), (4, 6), (2, 4)):
        if off - back < 0:
            continue
        wb = struct.unpack_from(">H", data, off - back)[0]
        if span == 6 and (wb & 0xFFF0) == 0x9F80:
            bad = True
        if span == 4 and (wb & 0xFFC0) == 0x9B40:
            bad = True
    if bad:
        continue
    if (w & 0xF000) == 0xD000:
        d = w & 0x0FFF
        if d & 0x800:
            d -= 0x1000
        t = BASE + off + 2 + d * 2
        if BASE <= t < BASE + len(data):
            calls.append((BASE + off, t))

starts = sorted(set(t for _, t in calls))


def fn_of(pc):
    i = bisect.bisect_right(starts, pc) - 1
    return starts[i] if i >= 0 else pc


def callers_of(target):
    return sorted({fn_of(pc) for pc, t in calls if t == target})


seen = set()


def walk(target, depth, max_depth=6):
    if depth > max_depth or target in seen:
        return
    seen.add(target)
    parents = callers_of(target)
    if not parents:
        print("%s0x%08X  <root>" % ("  " * depth, target))
        return
    for p in parents:
        print("%s0x%08X  <- caller 0x%08X" % ("  " * depth, target, p))
        walk(p, depth + 1, max_depth)


for t in (int(x, 0) for x in sys.argv[1:]):
    print("== target 0x%08X ==" % t)
    walk(t, 0)
    print()
