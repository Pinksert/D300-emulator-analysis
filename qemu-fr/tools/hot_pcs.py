#!/usr/bin/env python3
"""hot_pcs.py —— 轨迹热点统计：谁占用了最多的指令。

用法：python3 tools/hot_pcs.py k40.tr [前N]
轨迹格式（trace-insn 产物）：`insn_count pc env->pc seq`，**第 2 列才是执行 PC**。
"""
import collections
import sys

path = sys.argv[1]
topn = int(sys.argv[2]) if len(sys.argv) > 2 else 24

cnt = collections.Counter()
first = {}
last = {}
n = 0
for line in open(path, errors="ignore"):
    p = line.split()
    if len(p) < 2:
        continue
    try:
        pc = int(p[1], 16)
        idx = int(p[0])
    except ValueError:
        continue
    n += 1
    cnt[pc] += 1
    first.setdefault(pc, idx)
    last[pc] = idx

print("轨迹 %d 条，不同 PC %d 个" % (n, len(cnt)))
print("%-10s %8s %6s  %-10s %-10s" % ("PC", "次数", "占比", "首次", "末次"))
for pc, c in cnt.most_common(topn):
    print("%08X %8d %5.2f%%  %-10d %-10d" % (pc, c, 100.0 * c / max(n, 1),
                                              first[pc], last[pc]))
