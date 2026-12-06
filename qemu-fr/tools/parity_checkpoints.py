#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成"多点检查"黄金快照：让回归闸门不止两个终点。

    python3 tools/parity_checkpoints.py            # 生成到 tests/golden/checkpoints/
    python3 tools/parity_checkpoints.py --list     # 只看会采哪些点

每个点 = (机器, 已执行指令数)。取的是 Oracle（frbox）在**执行完 N 条之后**的
35 个字段，和 QEMU 侧 `-global fr-cpu.dump-at-step=N` 的口径完全一致。

为什么需要它：终点快照只能证明"最后一步对"，中间走了哪条路完全没约束。
阶段 3 要动外设/中断，路径一变终点也可能碰巧对上；多点检查把这种"蒙对"
挡掉。
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "tests", "golden", "checkpoints")

# 机器 -> (固件, 检查点步数)
# 最后两个点落在固件的 idle 自旋里（A: 0xFE510、B: 0x407DC，都是 bra 到自己），
# 用来确认"跑到停机之后两边仍然同步"——阶段 3 注入中断前，这是基线。
CASES = {
    "d300-a": ("A3000111.bin", [100, 1000, 5000, 20000, 43445, 300000]),
    "d300-b": ("B3000111.bin", [100, 1000, 10000, 50000, 100000, 191519, 300000]),
}


def find_emu():
    for c in (os.path.join(ROOT, "..", "D300-emulator-analysis", "emu"),
              os.path.join(ROOT, "..", "emu"),
              os.path.join(ROOT, "emu")):
        if os.path.exists(os.path.join(c, "fr_emu.py")):
            return os.path.abspath(c)
    raise SystemExit("找不到 fr_emu.py")


def snapshot(c, fw):
    return {
        "firmware": fw,
        "stop_pc": c.pc & 0xFFFFFFFF,
        "steps": c.steps,
        "pc": c.pc & 0xFFFFFFFF,
        "r": [x & 0xFFFFFFFF for x in c.r],
        "ps": {"c": c.c, "v": c.v, "z": c.z, "n": c.n, "i": c.i, "s": c.s,
               "t": c.t_, "d0": c.d0, "d1": c.d1, "ilm": c.ilm,
               "word": c.ps & 0xFFFFFFFF},
        "dr": {"tbr": c.dr[0] & 0xFFFFFFFF, "rp": c.dr[1] & 0xFFFFFFFF,
               "ssp": c.dr[2] & 0xFFFFFFFF, "usp": c.dr[3] & 0xFFFFFFFF,
               "mdh": c.mdh & 0xFFFFFFFF, "mdl": c.mdl & 0xFFFFFFFF},
        "halted": bool(c.halted),
        "halt_reason": c.halt_reason,
        "mnemonics": {},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--out", default=OUT)
    args = ap.parse_args()

    if args.list:
        for name, (fw, steps) in CASES.items():
            print(f"{name}  {fw}  " + ", ".join(str(s) for s in steps))
        return 0

    emu = find_emu()
    sys.path.insert(0, emu)
    from frbox.machine import create  # noqa: E402

    os.makedirs(args.out, exist_ok=True)
    index = []
    for name, (fw, steps) in CASES.items():
        path = os.path.join(emu, "..", "data", fw)
        if not os.path.exists(path):
            print(f"[skip] {name}: 缺固件 {path}")
            continue
        m = create(name)
        m.load(path)
        c = m.reset()
        want = sorted(set(steps))
        i = 0
        while i < len(want) and not c.halted:
            while c.steps < want[i] and not c.halted:
                m.step(1)           # 必须走 Machine.step：它每 256 步 tick 设备
            snap = snapshot(c, fw)
            dst = os.path.join(args.out, f"{name}-{want[i]:06d}.json")
            with open(dst, "w", encoding="utf-8", newline="\n") as f:
                json.dump(snap, f, indent=2)
                f.write("\n")
            index.append({"machine": name, "steps": want[i], "file": os.path.basename(dst)})
            print(f"[{name}] step {want[i]:6d}  pc=0x{c.pc:08X}  -> {dst}")
            i += 1

    with open(os.path.join(args.out, "index.json"), "w", encoding="utf-8",
              newline="\n") as f:
        json.dump(index, f, indent=2)
        f.write("\n")
    print(f"\n共 {len(index)} 个检查点，索引：{os.path.join(args.out, 'index.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
