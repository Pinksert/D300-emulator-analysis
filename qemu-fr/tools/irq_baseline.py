#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""中断注入的黄金快照：让「注入后固件怎么反应」变成可逐字段比对的基准。

    python3 tools/irq_baseline.py            # 生成 tests/golden/irq/
    python3 tools/irq_baseline.py --list     # 只看会采哪些点

每个用例 = (机器, 注入步数, vec, level, 采样偏移)：

  - 机器跑到 idle 自旋（A `0x000FE510`@43,446 / B `0x000407DC`@191,520），
    此刻 PS=0x01F0030：ILM=0x1F、I=1、S=1（任务上下文）；
  - 调 `request_irq(vec, level)`；下一次 `step()` 会在指令边界受理（如果
    I=1 且 level < ILM），`steps += 1`，PC 跳到向量槽（TBR + (255-vec)*4）；
  - 再执行 delta 条，把 35 个字段写出来。

关键口径：**受理中断本身算一步**（fr_emu.step 的 `steps += 1; return`），
QEMU 侧在 `fr_cpu_exec_interrupt` 里补同样的 +1，否则注入后所有步数会偏 1。

两类用例各有意义：
  - level < ILM（0x1E < 0x1F）→ 应当受理，PC 进调度器；
  - level >= ILM（0x1F）→ 应当被挡掉，两边都继续在 idle 里转，
    用来验证"仲裁条件"而不只是"跳转动作"。

用法：
    python3 tools/irq_baseline.py [--emu PATH] [--out DIR]
"""

import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "tests", "golden", "irq")

sys.path.insert(0, HERE)
from parity_baseline import find_emu, snapshot      # noqa: E402

# 机器 -> (固件, idle 步数, [(vec, level, [delta...])])
CASES = {
    "d300-a": ("A3000111.bin", 43446, [
        (0x3F, 0x1E, [1, 2, 5, 20, 100]),   # 调度器中断：应当受理
        (0x3F, 0x1F, [50]),                 # level >= ILM：应当被挡掉
    ]),
    "d300-b": ("B3000111.bin", 191520, [
        (0x3F, 0x1E, [1, 2, 5, 20, 100]),
        (0x3F, 0x1F, [50]),
    ]),
}


def fname(machine, vec, level, delta):
    return "%s.v%02x.l%02x.d%03d.json" % (machine, vec, level, delta)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--emu")
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    if args.list:
        for name, (fw, idle, groups) in CASES.items():
            for vec, level, deltas in groups:
                for d in deltas:
                    print("%s  idle=%d  vec=0x%02X lvl=0x%02X  +%d"
                          % (name, idle, vec, level, d))
        return 0

    emu = find_emu(args.emu)
    sys.path.insert(0, emu)
    from frbox.machine import create   # noqa: E402

    os.makedirs(args.out, exist_ok=True)
    index = []
    print("emu = %s" % emu)

    for name, (fw, idle, groups) in CASES.items():
        path = os.path.join(emu, "..", "data", fw)
        if not os.path.exists(path):
            # 有的布局把固件放在仓库的 data/，这里再试一次
            path = os.path.join(ROOT, "..", "data", fw)
        if not os.path.exists(path):
            print("[skip] %s: 缺固件 %s" % (name, fw))
            continue

        for vec, level, deltas in groups:
            for delta in deltas:
                m = create(name)
                m.reset()
                m.load(path)
                cpu = m.cpu
                # 跑到 idle：此时 steps == idle，PC 在自旋指令上
                m.run(max_steps=idle, stop_pcs=[], spin_guard=False)
                if cpu.steps != idle:
                    print("[skip] %s: 只跑到 %d 步（要 %d）"
                          % (name, cpu.steps, idle))
                    continue
                before = len(cpu.irq_log)
                cpu.request_irq(vec, level)
                # run(n) 是"再跑 n 步"，不是"跑到第 n 步"——写成 idle+delta
                # 会让两段都跑满，步数直接翻倍。
                m.run(max_steps=delta, stop_pcs=[], spin_guard=False)
                accepted = len(cpu.irq_log) > before

                snap = snapshot(cpu, cpu.steps, cpu.pc, fw, collections.Counter())
                snap["inject"] = {"at": idle, "vec": vec, "level": level,
                                  "delta": delta, "accepted": accepted}
                dst = os.path.join(args.out, fname(name, vec, level, delta))
                with open(dst, "w", encoding="utf-8", newline="\n") as f:
                    json.dump(snap, f, indent=2, ensure_ascii=False)
                    f.write("\n")
                index.append({"machine": name, "inject_at": idle, "vec": vec,
                              "level": level, "delta": delta,
                              "steps": cpu.steps,
                              "file": os.path.basename(dst)})
                print("[%s] vec=0x%02X lvl=0x%02X +%d -> steps=%d pc=0x%08X "
                      "ilm=%d 受理=%s"
                      % (name, vec, level, delta, cpu.steps, cpu.pc, cpu.ilm,
                         snap["inject"]["accepted"]))

    with open(os.path.join(args.out, "index.json"), "w",
              encoding="utf-8", newline="\n") as f:
        json.dump(index, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print("%d 个用例 -> %s" % (len(index), args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
