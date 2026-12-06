#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按步数取「检查点」，用来二分定位 QEMU 与 frbox 的第一处分歧。

    python3 tools/parity_steps.py 100 500 1000 2000 4000 8000 16000 30000 43000

输出一段 shell 片段：每个检查点给出 (步数, PC)，形如
    CHECK 100 0x000fc000
跟着就能对每个 PC 跑 qemu-system-fr 的 dump-at，比较 steps 是否一致。
只有「同一个 PC 上步数也相同」才说明前面完全对齐。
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("steps", nargs="+", type=int)
    ap.add_argument("--machine", default="d300-a")
    ap.add_argument("--fw", default="A3000111.bin")
    ap.add_argument("--out", default=os.path.join(ROOT, "tests", "actual"))
    args = ap.parse_args()

    emu = find_emu()
    sys.path.insert(0, emu)
    from frbox.machine import create  # noqa: E402

    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(emu, "..", "data", args.fw)
    m = create(args.machine)
    m.load(path)
    c = m.reset()

    want = sorted(set(args.steps))
    print(f"# emu = {emu}")
    print(f"# out = {args.out}")
    idx = 0
    while idx < len(want):
        target = want[idx]
        # 必须走 Machine.step()：它每 256 步 tick 一次设备，
        # 裸 cpu.step() 收不到时钟设备，会永远卡在 PLL 自旋里。
        while c.steps < target and not c.halted:
            m.step(1)
        snap = {
            "firmware": args.fw,
            "stop_pc": c.pc,
            "steps": c.steps,
            "pc": c.pc & 0xFFFFFFFF,
            "r": [x & 0xFFFFFFFF for x in c.r],
            "ps": {"c": c.c, "v": c.v, "z": c.z, "n": c.n, "i": c.i,
                   "s": c.s, "t": c.t_, "d0": c.d0, "d1": c.d1,
                   "ilm": c.ilm, "word": c.ps & 0xFFFFFFFF},
            "dr": {"tbr": c.dr[0] & 0xFFFFFFFF, "rp": c.dr[1] & 0xFFFFFFFF,
                   "ssp": c.dr[2] & 0xFFFFFFFF, "usp": c.dr[3] & 0xFFFFFFFF,
                   "mdh": c.mdh & 0xFFFFFFFF, "mdl": c.mdl & 0xFFFFFFFF},
            "halted": bool(c.halted),
            "halt_reason": c.halt_reason,
            "mnemonics": {},
        }
        dst = os.path.join(args.out, f"frbox-step{target:06d}.json")
        with open(dst, "w", encoding="utf-8", newline="\n") as f:
            json.dump(snap, f, indent=2)
            f.write("\n")
        print(f"CHECK {target} 0x{c.pc:08x} {dst}")
        idx += 1
        if c.halted:
            break


if __name__ == "__main__":
    main()
