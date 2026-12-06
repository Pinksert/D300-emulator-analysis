#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按 PC 取「首次执行到这里」的状态，用于和 QEMU 的 dump-at 逐点对齐。

    python3 tools/parity_steps.py 0xfc000 0xfc006 0x1015824 ...

QEMU 的 dump-at 探针插在「翻译到该 PC 的那条指令之前」，也就是首次执行到
这条指令的时刻；两边口径一致，steps 必须相等。
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def find_emu():
    for c in (os.path.join(ROOT, "..", "D300-emulator-analysis", "emu"),
              os.path.join(ROOT, "..", "emu"),
              os.path.join(ROOT, "emu")):
        if os.path.exists(os.path.join(c, "fr_emu.py")):
            return os.path.abspath(c)
    raise SystemExit("找不到 fr_emu.py")


def snapshot(c, fw, stop):
    return {
        "firmware": fw, "stop_pc": stop, "steps": c.steps,
        "pc": c.pc & 0xFFFFFFFF,
        "r": [x & 0xFFFFFFFF for x in c.r],
        "ps": {"c": c.c, "v": c.v, "z": c.z, "n": c.n, "i": c.i, "s": c.s,
               "t": c.t_, "d0": c.d0, "d1": c.d1, "ilm": c.ilm,
               "word": c.ps & 0xFFFFFFFF},
        "dr": {"tbr": c.dr[0] & 0xFFFFFFFF, "rp": c.dr[1] & 0xFFFFFFFF,
               "ssp": c.dr[2] & 0xFFFFFFFF, "usp": c.dr[3] & 0xFFFFFFFF,
               "mdh": c.mdh & 0xFFFFFFFF, "mdl": c.mdl & 0xFFFFFFFF},
        "halted": bool(c.halted), "halt_reason": c.halt_reason, "mnemonics": {},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcs", nargs="+")
    ap.add_argument("--machine", default="d300-a")
    ap.add_argument("--fw", default="A3000111.bin")
    ap.add_argument("--out", default=os.path.join(ROOT, "tests", "actual"))
    args = ap.parse_args()

    emu = find_emu()
    sys.path.insert(0, emu)
    from frbox.machine import create  # noqa: E402

    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(emu, "..", "data", args.fw)

    print(f"# emu = {emu}")
    for spec in args.pcs:
        stop = int(spec, 0)
        m = create(args.machine)
        m.load(path)
        c = m.reset()
        m.run(max_steps=400000, stop_pcs=[stop], spin_guard=False)
        snap = snapshot(c, args.fw, stop)
        dst = os.path.join(args.out, f"frbox-pc{stop:08x}.json")
        with open(dst, "w", encoding="utf-8", newline="\n") as f:
            json.dump(snap, f, indent=2)
            f.write("\n")
        hit = "hit" if c.pc == stop else f"MISS(0x{c.pc:08x})"
        print(f"PC 0x{stop:08x} {hit} steps={c.steps} {dst}")


if __name__ == "__main__":
    main()
