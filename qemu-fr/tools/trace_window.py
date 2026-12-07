#!/usr/bin/env python3
"""trace 窗口 / 区域热点分析。

用法：
  python3 trace_window.py TRACE --around 0x125812 --before 8 --after 30
  python3 trace_window.py TRACE --region 0x120000 0x130000 --top 12
  python3 trace_window.py TRACE --pc 0x12cf12 --pc 0x1262ec

trace 每行格式（由 fr-cpu.trace-file 产出）：`step pc ...`，第二列是 PC。
"""

import argparse
import collections


def load(path):
    rows = []
    with open(path, "r", errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                step = int(parts[0])
                pc = int(parts[1], 16)
            except ValueError:
                continue
            rows.append((step, pc))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("trace")
    ap.add_argument("--around", action="append", default=[], metavar="PC")
    ap.add_argument("--before", type=int, default=8)
    ap.add_argument("--after", type=int, default=30)
    ap.add_argument("--pc", action="append", default=[], metavar="PC")
    ap.add_argument("--region", nargs=2, metavar=("LO", "HI"))
    ap.add_argument("--top", type=int, default=10)
    a = ap.parse_args()

    rows = load(a.trace)
    print("总指令 %d，唯一 PC %d" % (len(rows), len({pc for _, pc in rows})))

    for want in a.pc:
        target = int(want, 16)
        n = sum(1 for _, pc in rows if pc == target)
        print("  %-12s %d 次" % (want, n))

    for want in a.around:
        target = int(want, 16)
        idx = [i for i, (_, pc) in enumerate(rows) if pc == target]
        print("\n=== %s 命中 %d 次 ===" % (want, len(idx)))
        for k in idx[:3]:
            lo = max(0, k - a.before)
            hi = min(len(rows), k + a.after + 1)
            print("  --- 第 %d 条起（step %d）---" % (lo, rows[lo][0]))
            for i in range(lo, hi):
                mark = " ←" if i == k else ""
                print("    %7d  0x%08X%s" % (rows[i][0], rows[i][1], mark))

    if a.region:
        lo, hi = int(a.region[0], 16), int(a.region[1], 16)
        cnt = collections.Counter(pc for _, pc in rows if lo <= pc < hi)
        total = sum(cnt.values())
        print("\n=== 0x%06X–0x%06X 共 %d 条（%.1f%%），唯一 PC %d ==="
              % (lo, hi, total, 100.0 * total / max(1, len(rows)), len(cnt)))
        for pc, n in cnt.most_common(a.top):
            print("  0x%08X  %6d" % (pc, n))


if __name__ == "__main__":
    main()
