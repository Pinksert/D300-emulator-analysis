#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""任务覆盖：trace 里跑到了 REALOS 任务表里的哪几条任务。

    python3 tools/task_cover.py 旧.tr [新.tr ...] [--table 0x54BFC]

## 表结构（2026-12-08 用初始化循环读出来的，不是猜的）

`0x408AE` 起的循环逐条读这张表建 TCB：

```
0x408AE  ldi:32 #0x54BFC, r2
0x408B4  mov    r2, r14        ; 记录指针
0x408B6  lduh   #0, r0         ; r0 = 表头[0..2)  = 条数
0x408B8  lduh   #2, r1         ; r1 = 表头[2..4)  = 记录步长
0x408BC  add    #0x4, r2       ; 记录从表头之后开始
0x408CA  call   0x41566        ; 建 TCB
0x408EE  add    r1, r2         ; 下一条
```

实测表头 `00 1C 00 1C` → **28 条 × 28 字节，记录从 `0x54C00` 开始**。

每条记录（28 字节 = 7 个字）：

| 字 | 含义 |
|---|---|
| r0 | TCB 地址（内核 RAM，`0x6800013C` 起，步长 `0x2C`） |
| r1 | **高半字 = 任务 id，低半字 = 优先级** |
| r2 | 0（未用/保留） |
| r3 | 属性：`0x40000000` 普通，`0xC0000000` 只有 id 1 |
| r4 | **入口地址** |
| r5 | 栈顶（`0x9F8xxxxx`） |
| r6 | 0 |

> 两处历史坑，都记在这里免得再踩：
> 1. 表头占 4 字节，**记录不是从 `0x54BFC` 开始**。上一版把表头当第一条记录，
>    于是每个字段都错开一个字、id 也从 r1 的低半字（优先级）读，得出一堆
>    "id 只到 7"的假结论。
> 2. id **不需要反推**——记录里就写着（r1 高半字 = 1..28，正好 28 条无缺号）。
>    所以 `sta_tsk(N)` 的 N 就是这里的 id，一一对应。

## 判据

**入口地址出现在 trace 的 pc 列里** = "这条任务跑过"。
不用 TCB 状态位：状态位要读内核 RAM、还得知道编码；入口地址是"它的代码被
执行了"的直接证据。
"""
import os
import sys

TASK_TABLE = 0x54BFC
FW_BASE = 0x40000


def load_tasks(fw_path, table=TASK_TABLE):
    """按表头读整张表，返回 [(id, prio, tcb, entry, attr), ...]。"""
    data = open(fw_path, "rb").read()
    off = table - FW_BASE
    n = int.from_bytes(data[off:off + 2], "big")
    stride = int.from_bytes(data[off + 2:off + 4], "big")
    if not (0 < n <= 256 and 8 <= stride <= 128):
        raise SystemExit("表头不像表头：n=%d stride=%d @0x%06X" % (n, stride, table))
    out = []
    base = off + 4
    for i in range(n):
        rec = data[base + i * stride: base + (i + 1) * stride]
        if len(rec) < stride:
            break
        w = [int.from_bytes(rec[j:j + 4], "big") for j in range(0, stride, 4)]
        tid, prio = w[1] >> 16, w[1] & 0xFFFF
        out.append((tid, prio, w[0], w[4], w[3]))
    return out, stride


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
              os.path.join(root, "qemu-fr", "data", "B3000111.bin")):
        if os.path.exists(c):
            fw = c
            break
    if fw is None:
        print("找不到 B3000111.bin")
        return 2

    table = TASK_TABLE
    traces = []
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        if argv[i] == "--table":
            table = int(argv[i + 1], 0)
            i += 2
            continue
        traces.append(argv[i])
        i += 1

    tasks, stride = load_tasks(fw, table)
    print("任务表 @0x%06X：%d 条 × %d 字节，记录从 0x%06X 开始"
          % (table, len(tasks), stride, table + 4))
    print("  %-3s %-4s %-6s %-10s %-10s %s"
          % ("#", "id", "prio", "TCB", "entry", "attr"))
    for i, (tid, prio, tcb, ent, attr) in enumerate(tasks):
        print("  %-3d %-4d %-6d %08X   %08X   %08X" % (i, tid, prio, tcb, ent, attr))

    results = {}
    for path in traces:
        pcs = load_pcs(path)
        ran = [i for i, t in enumerate(tasks) if t[3] in pcs]
        results[path] = ran
        ids = [tasks[i][0] for i in ran]
        print("\n%s" % path)
        print("  跑到 %d / %d 条" % (len(ran), len(tasks)))
        print("  记录下标 %s" % ran)
        print("  任务 id  %s" % ids)

    if len(results) == 2:
        a, b = traces[0], traces[1]
        print("\n差集（%s → %s）：新增 id %s，丢失 id %s"
              % (os.path.basename(a), os.path.basename(b),
                 sorted(set(tasks[i][0] for i in results[b]) -
                        set(tasks[i][0] for i in results[a])),
                 sorted(set(tasks[i][0] for i in results[a]) -
                        set(tasks[i][0] for i in results[b]))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
