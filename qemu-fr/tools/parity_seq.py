#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""逐条比对「执行过的 PC 序列」：QEMU 的 `trace-insn` vs Oracle（frbox）的 `cpu.trace`。

## 它比 `mnem_parity.py` 强在哪

| 维度 | 比什么 | 能发现 |
|---|---|---|
| 35 字段（`parity_run.sh`） | 停在同一 PC 时的**终态** | 状态错 |
| 指令分布（`parity_mnem.sh`） | 各助记符**次数** | 指令实现错 / 少走一段 |
| **本工具** | **逐条 PC 序列** | **控制流不同**（跳错目标、延迟槽顺序、少走/多走一次分支）—— 前两者都可能"次数凑巧相同"而序列不同 |

## 口径

两侧都是"每条**执行完**一条指令记一个 PC"：

* QEMU：`-global fr-cpu.trace-insn=N -global fr-cpu.trace-file=F`，
  每行 `insn_count pc env->pc seq`（**第 2 列是 PC**）；
* Oracle：`frbox.machine.create(name)` 的 `cpu.trace`，每个元素 `(pc, w, size, mnem, vals)`。

`dump-at` 的探针在 `insn_count` 自增之前，`frbox.run(stop_pcs=...)` 也在执行前停，
所以两侧**长度与内容都应逐条相等**。

## 用法

```bash
# 轨迹由 parity_mnem.sh 产出（或自己给 -global fr-cpu.trace-file）
python3 tools/parity_seq.py d300-b --trace ~/d300work/mnem/d300-b.tr
python3 tools/parity_seq.py d300-a --trace /tmp/a.tr --limit 0    # 0 = 不截断长度校验
```

退出码：0 = 逐条相同；1 = 有分歧；2 = 用法/环境错误。
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)                    # qemu-fr/
ROOT = os.path.dirname(SRC)
EMU = os.path.join(ROOT, "emu")
sys.path.insert(0, EMU)
sys.path.insert(0, HERE)

try:
    from mnem_parity import load_trace
except ImportError as e:                       # pragma: no cover
    sys.stderr.write("找不到 tools/mnem_parity.py（%s）\n" % e)
    sys.exit(2)


def golden_for(machine):
    import glob
    hits = sorted(glob.glob(os.path.join(SRC, "tests", "golden", machine + ".*.json")))
    if not hits:
        sys.stderr.write("缺黄金快照 tests/golden/%s.*.json\n" % machine)
        return None
    return hits[0]


def find_fw(fw_name):
    for d in (os.path.join(ROOT, "data"), os.path.join(SRC, "..", "data"),
              os.path.join(SRC, "data")):
        p = os.path.join(d, fw_name)
        if os.path.isfile(p):
            return p
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("machine", help="d300-a / d300-b")
    ap.add_argument("--trace", required=True, help="QEMU 的 trace-file 产出")
    ap.add_argument("--context", type=int, default=3, help="分歧点前后各打印几条")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    gpath = golden_for(args.machine)
    if gpath is None:
        return 2
    g = json.load(open(gpath, encoding="utf-8"))
    steps, stop = g["steps"], g["stop_pc"]
    fw_path = find_fw(g.get("firmware") or "")
    if fw_path is None:
        sys.stderr.write("找不到固件 %s\n" % g.get("firmware"))
        return 2

    if not os.path.isfile(args.trace):
        sys.stderr.write("读不了轨迹 %s\n" % args.trace)
        return 2
    qpcs = load_trace(args.trace)

    sys.path.insert(0, EMU)
    from frbox.machine import create
    m = create(args.machine)
    m.reset()
    m.load(fw_path)
    cpu = m.cpu
    cpu.trace_on = True
    m.run(max_steps=steps, stop_pcs=[stop], spin_guard=False)
    opcs = [t[0] for t in cpu.trace]

    if not args.quiet:
        print("黄金 %s：steps=%d stop_pc=0x%08X" % (os.path.basename(gpath), steps, stop))
        print("  Oracle %d 条 / QEMU %d 条（轨迹 %s）" % (len(opcs), len(qpcs), args.trace))

    n = min(len(opcs), len(qpcs))
    bad = [i for i in range(n) if opcs[i] != qpcs[i]]

    if not bad and len(opcs) == len(qpcs):
        if not args.quiet:
            print("\n逐条一致：%d 条 PC 序列完全相同（含延迟槽顺序、每次分支方向）。"
                  % len(opcs))
        print("PASS：PC 序列与 Oracle 逐条相同")
        return 0

    # 有分歧：把第一处连同上下文一起打出来，并给出该 PC 的助记符
    idx = bad[0] if bad else n
    print("\nFAIL：第 %d 条起分歧" % idx)
    if bad:
        print("  Oracle 0x%08X   QEMU 0x%08X" % (opcs[idx], qpcs[idx]))
    else:
        print("  前 %d 条相同，但长度不同（Oracle %d / QEMU %d）" % (n, len(opcs), len(qpcs)))
    k = max(0, args.context)
    lo, hi = max(0, idx - k), min(n, idx + k + 1)
    print("  上下文（i: Oracle / QEMU）")
    for i in range(lo, hi):
        mark = " <-- 第一处" if i == idx else ""
        print("    %6d: 0x%08X / 0x%08X%s" % (i, opcs[i], qpcs[i], mark))
    print("  分歧总数 %d（长度差 %d）" % (len(bad), len(opcs) - len(qpcs)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
