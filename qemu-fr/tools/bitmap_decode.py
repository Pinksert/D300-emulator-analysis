#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""解码 `logw` 采到的就绪位图日志（REALOS，地址 0x68000004）。

    python3 tools/bitmap_decode.py bitmap.log

日志来自：

    ./qemu-system-fr ... -global fr-cpu.logw-on-pc=0x4068a \
        -global fr-cpu.logw-addr=0x68000004 -d unimp -D bitmap.log

## 编码（用入队代码 0x4185A 和实测样本两头对出来的）

`0x68000004` 的那个 32 位字，**高 16 位**是就绪位图：

    位 = 16 - 优先级      （bit15 = prio 1，bit0 = prio 16）

同一块内存里 `0x68000004 + prio*8` 是该优先级的**就绪队列头**（prio ≥ 1 时
最小是 0x6800000C，所以偏移 4 这个字空出来当位图）。

输出每个变化点的「就绪优先级集合」和「最高的那一级」—— 后者是判断
"低优先级任务为什么排不上队"的直接依据（见 docs/realos-dispatch.md §30）。
"""
import re
import sys


def decode(word):
    """把 32 位字解成就绪优先级列表（升序）。"""
    hi = word >> 16
    return sorted(16 - b for b in range(16) if hi & (1 << b))


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2

    rows = []
    pat = re.compile(r"观察 0x([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+).*steps=(\d+)")
    for ln in open(sys.argv[1], encoding="utf-8", errors="ignore"):
        m = pat.search(ln)
        if m:
            rows.append((int(m.group(3)), int(m.group(2), 16)))
    if not rows:
        print("没找到样本（日志里没有「观察」行）")
        return 2

    print("%-9s %-10s %-44s %s" % ("steps", "word", "就绪优先级", "最高的"))
    for st, w in rows:
        ps = decode(w)
        # 最高那一级 = 数值最小的那个优先级（REALOS 里数字越小越高）
        top = ps[0] if ps else None
        print("%-9d 0x%08X %-44s %s" % (st, w, ps, top if top else "空"))

    tops = [decode(w)[0] for _, w in rows if decode(w)]
    print()
    print("样本 %d 个；最高的就绪优先级范围 %d..%d"
          % (len(rows), min(tops), max(tops)))
    print("=> 若某个低优先级任务一直没跑，先看这里的最大值是不是始终小于它。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
