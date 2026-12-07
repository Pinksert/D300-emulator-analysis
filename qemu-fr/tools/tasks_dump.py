#!/usr/bin/env python3
"""导出 D300 固件的任务表，并可对照一份 trace 统计每个任务的启动次数。

## 表结构（实测修正版）

表头在 `0x54BFC`，两个 16 位大端值：`count` 与 `stride`。
实测值 `0x001C001C` → 28 条 / 步长 0x1C（两个数恰好相等，无法从中区分）。

记录从 **`0x54C00`** 起，每条 7 个 32 位大端字：

    +0x00  tcb     控制块指针（0x68000xxx，逐条 +0x2C）
    +0x04  ids     两个 16 位 id（语义仍未定论，见文档 §12.4）
    +0x08  (0)
    +0x0C  flags   首条 0x40000000，其后 0xC0000000 / 0x40000000 / 0x80000000
    +0x10  entry   任务入口地址
    +0x14  stack   栈顶
    +0x18  (0)

> 早期版本把记录起点当成 0x54C10、字段按 `[entry, stack, 0, tcb, ids, 0, flags]`
> 读。由于 0x10 的错位恰好让 entry 与 stack 仍成对出现，读数"看起来自洽"，
> 但 ids/flags 都被错误地归到了相邻记录上。**已按上面的布局修正。**

查找函数在 `0x41840`：

    addr = 0x54BFC + 4 + (id - 1) * stride

最后一条（id 29）entry = 0x0407DC，就是 idle 任务的 `bra *-2` 自旋。

用法：
    python3 tools/tasks_dump.py                      # 只列表
    python3 tools/tasks_dump.py --trace /tmp/t.txt   # 附带启动次数
"""

import argparse
import struct

HDR = 0x54BFC
BASE = 0x54C00
FW_BASE = 0x40000
FW_LO = 0x40000
FW_HI = 0x740000
FIELDS = 7

# 字段下标（相对记录起点）
F_TCB, F_IDS, F_FLAGS, F_ENTRY, F_STACK = 0, 1, 3, 4, 5


def load_tasks(path):
    data = open(path, "rb").read()
    off = HDR - FW_BASE
    words = struct.unpack_from(">HH", data, off)
    count, stride = words[0], words[1]

    tasks = []
    for i in range(count + 4):          # +4 给哨兵/idle 留余量
        roff = BASE - FW_BASE + i * stride
        if roff + stride > len(data):
            break
        w = [struct.unpack_from(">I", data, roff + j * 4)[0] for j in range(FIELDS)]
        entry = w[F_ENTRY]
        if entry == 0 or not (FW_LO <= entry < FW_HI):
            break
        tasks.append({
            "idx": i,
            "addr": BASE + i * stride,
            "tcb": w[F_TCB],
            "ids": w[F_IDS],
            "flags": w[F_FLAGS],
            "entry": entry,
            "stack": w[F_STACK],
        })
    return count, stride, tasks


def count_pcs(path):
    counts = {}
    with open(path, "r", errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                pc = int(parts[1], 16)
            except ValueError:
                continue
            counts[pc] = counts.get(pc, 0) + 1
    return counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fw", default="data/B3000111.bin")
    ap.add_argument("--trace", default=None)
    a = ap.parse_args()

    count, stride, tasks = load_tasks(a.fw)
    counts = count_pcs(a.trace) if a.trace else None

    print("表头 @0x%05X：count=%d stride=0x%X；记录从 0x%05X 起，共 %d 条"
          % (HDR, count, stride, BASE, len(tasks)))
    if counts is not None:
        print("trace: %s" % a.trace)
    print()

    hdr = " id  记录地址  entry      stack      tcb        ids        flags      启动"
    print(hdr)
    print("-" * len(hdr))

    started = 0
    for t in tasks:
        n = "-" if counts is None else str(counts.get(t["entry"], 0))
        if counts is not None and counts.get(t["entry"], 0):
            started += 1
        print(" %3d  0x%05X  0x%06X   0x%08X 0x%08X 0x%08X 0x%08X  %s"
              % (t["idx"] + 1, t["addr"], t["entry"], t["stack"],
                 t["tcb"], t["ids"], t["flags"], n))

    if counts is not None:
        print()
        print("启动过：%d / %d" % (started, len(tasks)))


if __name__ == "__main__":
    main()
