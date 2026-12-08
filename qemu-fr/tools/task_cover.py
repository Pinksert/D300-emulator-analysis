#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""任务覆盖：trace 里跑到了 REALOS 任务表里的哪几条任务。

    python3 tools/task_cover.py 旧.tr [新.tr ...] [--table 0x54BFC] [--n 13]

表地址**是参数不是常量**，条数也一样：2026-12-08 实测 `0x54BFC` 起是
**连续 28 条**（先用 13 条算过一次，那是照 frbox 的旧口径，结果是截断的）。
判据（入口地址是否被执行）不随表变。

任务表在固件 ROM 的 `0x54BFC`，13 条 × 28 字节，第 5 个 32 位字是**入口地址**
（另一个字是 TCB 地址，一个含 id）。表是 `0x408B6` 那段初始化循环逐条读的：
`ldi:32 #0x54BFC, r2` → 每条 +4 → `call 0x41566` 建 TCB。

判据：**入口地址出现在 trace 的 pc 列里**就是"这条任务跑过"。
为什么用入口而不是 TCB 状态位：状态位要读内核 RAM、还得知道编码；
入口地址是"它的代码被执行了"的直接证据，不需要解释内核数据结构。

输出每个 trace 跑到的任务下标，以及"两条 trace 之间的差集"。
"""
import os
import sys

TASK_TABLE = 0x54BFC
TASK_REC = 28
TASK_N = 28          # 实测 0x54BFC 起连续 28 条（frbox 的 13 条是截断的）
ENTRY_FIELD = 5          # 第 5 个 32 位字（0 起）
FW_BASE = 0x40000


def load_task_entries(fw_path, table=TASK_TABLE, n=TASK_N):
    data = open(fw_path, "rb").read()
    off = table - FW_BASE
    out = []
    for i in range(n):
        rec = data[off + i * TASK_REC: off + (i + 1) * TASK_REC]
        if len(rec) < TASK_REC:
            break
        words = [int.from_bytes(rec[j:j + 4], "big") for j in range(0, TASK_REC, 4)]
        out.append((words[1], words[ENTRY_FIELD], words[2] & 0xFFFF))
    return out


def load_pcs(path):
    s = set()
    with open(path, encoding="utf-8") as f:
        for ln in f:
            parts = ln.split()
            if len(parts) >= 2:
                try:
                    s.add(int(parts[1], 16))
                except ValueError:
                    pass
    return s


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2

    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(here))     # D300-emulator-analysis
    fw = None
    for c in (os.path.join(root, "data", "B3000111.bin"),
              os.path.join(os.path.dirname(root), "data", "B3000111.bin")):
        if os.path.exists(c):
            fw = c
            break
    if fw is None:
        print("找不到 B3000111.bin")
        return 2

    table, n = TASK_TABLE, TASK_N
    traces = []
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        if argv[i] == "--table":
            table = int(argv[i + 1], 0); i += 2; continue
        if argv[i] == "--n":
            n = int(argv[i + 1], 0); i += 2; continue
        traces.append(argv[i]); i += 1
    tasks = load_task_entries(fw, table, n)
    print("任务表 @0x%06X：%d 条" % (table, len(tasks)))
    print("  %-3s %-10s %-10s %s" % ("idx", "TCB", "entry", "id"))
    for i, (tcb, ent, tid) in enumerate(tasks):
        print("  %-3d %08X   %08X   %d" % (i, tcb, ent, tid))

    results = {}
    for path in traces:
        pcs = load_pcs(path)
        ran = [i for i, (_, ent, _) in enumerate(tasks) if ent in pcs]
        results[path] = ran
        print("\n%s" % path)
        print("  跑到 %d / %d 条：下标 %s" % (len(ran), len(tasks), ran))
        print("  入口：%s" % ["%08X" % tasks[i][1] for i in ran])

    if len(results) == 2:
        a, b = traces[0], traces[1]
        print("\n差集（%s → %s）：新增 %s，丢失 %s"
              % (os.path.basename(a), os.path.basename(b),
                 sorted(set(results[b]) - set(results[a])),
                 sorted(set(results[a]) - set(results[b]))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
