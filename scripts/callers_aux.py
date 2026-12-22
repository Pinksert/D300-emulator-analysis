# -*- coding: utf-8 -*-
"""针对 B3000112.bin 的 call 图：反查辅助 DMA 相关函数的调用者。

口径与 qemu-fr/tools/xref.py 一致：
  - ldi:32 #T,rN 紧跟 call rN/call:d rN → 直接 call 边；
  - 直接位移 call（0xDxxx）→ 目标 = pc+2+sxt12*2；
  - 函数入口取"不大于 pc 的最近 call 目标"。
用法：
  python3 callers_aux.py --callers 0x150DCE 0x150F66
  python3 callers_aux.py --entry 0x120CE2
"""
import argparse
import bisect
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FW = os.path.join(ROOT, "data", "B3000112.bin")
BASE = 0x40000


def load():
    data = open(FW, "rb").read()
    n = len(data)
    calls = []
    refs = []
    for off in range(0, n - 8, 2):
        w = struct.unpack_from(">H", data, off)[0]
        if (w & 0xFFF0) == 0x9F80:
            reg = w & 0xF
            imm = struct.unpack_from(">I", data, off + 2)[0]
            pc = BASE + off
            refs.append((pc, imm))
            nxt = struct.unpack_from(">H", data, off + 6)[0]
            if nxt == (0x9710 | reg) or nxt == (0x9F10 | reg):
                calls.append((pc, imm))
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
            if BASE <= t < BASE + n:
                calls.append((BASE + off, t))
    return data, calls, refs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--callers", type=lambda s: [int(x, 0) for x in s.split(",")],
                    default=[])
    ap.add_argument("--entry", type=lambda s: int(s, 0))
    ap.add_argument("--refs", type=lambda s: [int(x, 0) for x in s.split(",")],
                    default=[])
    a = ap.parse_args()

    data, calls, refs = load()
    starts = sorted(set(t for _, t in calls))

    def fn_of(pc):
        i = bisect.bisect_right(starts, pc) - 1
        return starts[i] if i >= 0 else pc

    if a.entry is not None:
        print("0x%08X 属于函数入口 0x%08X" % (a.entry, fn_of(a.entry)))
        callers = [(pc, t) for pc, t in calls if t == fn_of(a.entry)]
        for pc, _ in sorted(callers):
            print("    caller site=0x%08X  func=0x%08X" % (pc, fn_of(pc)))

    for target in a.callers:
        callers = [(pc, t) for pc, t in calls if t == target]
        print("\n0x%08X 直接调用者 %d 个" % (target, len(callers)))
        for pc, _ in sorted(callers):
            print("    site=0x%08X  func=0x%08X" % (pc, fn_of(pc)))
        # 上一层
        for pc, _ in sorted(callers):
            f = fn_of(pc)
            up = [(p, t) for p, t in calls if t == f]
            for p, _ in sorted(up):
                print("      上层 site=0x%08X func=0x%08X" % (p, fn_of(p)))

    for target in a.refs:
        hits = [(pc, imm) for pc, imm in refs if imm == target]
        print("\n引用 0x%08X：%d 处" % (target, len(hits)))
        for pc, _ in hits:
            print("    pc=0x%08X  func=0x%08X" % (pc, fn_of(pc)))


if __name__ == "__main__":
    main()
