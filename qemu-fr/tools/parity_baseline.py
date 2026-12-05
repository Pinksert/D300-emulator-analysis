#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 frbox 采集「黄金快照」，作为 QEMU 版的验收基准。

QEMU 取代 frbox 成为唯一运行时之后，frbox 只剩一个用途：**出题**。
本脚本把 A/B 两段各跑到固定断点，记录：

  - 步数、PC、R0-R15、PS 每一位、TBR/RP/SSP/USP/MDH/MDL
  - 这趟执行里出现过的助记符直方图（决定阶段 2 的移植优先级）

输出到 tests/golden/*.json。QEMU 侧只要跑到同一个 PC，把同一批字段 diff 一遍，
差异必须为 0 —— 这就是「完全使用 QEMU」的可执行定义。

用法：
    python3 tools/parity_baseline.py [--emu PATH] [--out DIR]
"""

import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "tests", "golden")

# (机器名, 固件, 停机 PC, 步数上限)
CASES = (
    ("d300-a", "A3000111.bin", 0x000FE50C, 200000),
    ("d300-b", "B3000111.bin", 0x000407D8, 400000),
)


def find_emu(explicit):
    cands = []
    if explicit:
        cands.append(explicit)
    if os.environ.get("FRBOX_EMU"):
        cands.append(os.environ["FRBOX_EMU"])
    cands += [
        os.path.join(ROOT, "..", "D300-emulator-analysis", "emu"),
        os.path.join(ROOT, "..", "emu"),
        os.path.join(ROOT, "emu"),
    ]
    for c in cands:
        c = os.path.abspath(c)
        if os.path.exists(os.path.join(c, "fr_emu.py")):
            return c
    raise SystemExit("找不到 fr_emu.py；用 --emu 指定 D300-emulator-analysis/emu")


def snapshot(cpu, steps, stop_pc, fw, hist):
    return {
        "firmware": fw,
        "stop_pc": stop_pc,
        "steps": steps,
        "pc": cpu.pc & 0xFFFFFFFF,
        "r": [x & 0xFFFFFFFF for x in cpu.r],
        "ps": {
            "c": cpu.c, "v": cpu.v, "z": cpu.z, "n": cpu.n,
            "i": cpu.i, "s": cpu.s,
            "t": cpu.t_, "d0": cpu.d0, "d1": cpu.d1,
            "ilm": cpu.ilm,
            "word": cpu.ps & 0xFFFFFFFF,
        },
        "dr": {
            "tbr": cpu.dr[0] & 0xFFFFFFFF,
            "rp": cpu.dr[1] & 0xFFFFFFFF,
            "ssp": cpu.dr[2] & 0xFFFFFFFF,
            "usp": cpu.dr[3] & 0xFFFFFFFF,
            "mdh": cpu.mdh & 0xFFFFFFFF,
            "mdl": cpu.mdl & 0xFFFFFFFF,
        },
        "halted": bool(cpu.halted),
        "halt_reason": cpu.halt_reason,
        "mnemonics": dict(sorted(hist.items(), key=lambda kv: (-kv[1], kv[0]))),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--emu")
    ap.add_argument("--out", default=OUT)
    args = ap.parse_args()

    emu = find_emu(args.emu)
    sys.path.insert(0, emu)
    from frbox.machine import create   # noqa: E402

    os.makedirs(args.out, exist_ok=True)
    print(f"emu = {emu}")
    print(f"out = {args.out}")

    for name, fw, stop, max_steps in CASES:
        path = os.path.join(emu, "..", "data", fw)
        if not os.path.exists(path):
            print(f"[skip] {name}: 缺固件 {path}")
            continue
        m = create(name)
        m.reset()
        m.load(path)
        cpu = m.cpu
        cpu.trace_on = True
        m.run(max_steps=max_steps, stop_pcs=[stop], spin_guard=False)
        hist = collections.Counter(t[3] for t in cpu.trace)
        snap = snapshot(cpu, cpu.steps, stop, fw, hist)
        dst = os.path.join(args.out, f"{name}.{stop:08x}.json")
        with open(dst, "w", encoding="utf-8", newline="\n") as f:
            json.dump(snap, f, indent=2, ensure_ascii=False)
            f.write("\n")
        reached = "命中" if cpu.pc == stop else "未命中"
        print(f"[{name}] {reached} 0x{cpu.pc:08X} / 目标 0x{stop:08X}，"
              f"{cpu.steps} 步，{len(hist)} 个助记符 -> {dst}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
