#!/usr/bin/env python3
"""给 `fr-cpu.trace-file` 的输出做统计。

格式：`step pc delay_pc <step>`（每行一条执行的指令）。

用法：
    python3 tools/trace_stats.py /tmp/full.txt
    python3 tools/trace_stats.py /tmp/full.txt --pc 0x125812 --pc 0x407DC
"""

import argparse
import collections


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--pc", action="append", default=[],
                    help="关心某几个 PC 被执行的次数，可重复")
    ap.add_argument("--top", type=int, default=12)
    ap.add_argument("--region", type=int, default=0x10000,
                    help="按多大粒度聚合代码区（默认 64KB）")
    a = ap.parse_args()

    want = {int(p, 0): 0 for p in a.pc}
    pcs = collections.Counter()
    regions = collections.Counter()
    total = 0

    with open(a.path, "r", errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                pc = int(parts[1], 16)
            except ValueError:
                continue
            total += 1
            pcs[pc] += 1
            regions[pc // a.region * a.region] += 1
            if pc in want:
                want[pc] += 1

    print("指令总数 %d，唯一 PC %d" % (total, len(pcs)))

    if want:
        print("\n关心的 PC：")
        for pc, n in want.items():
            print("  0x%06X  %6d 次%s" % (pc, n, "" if n else "   ← 从未执行"))

    print("\n执行最多的 %d 个 PC：" % a.top)
    for pc, n in pcs.most_common(a.top):
        print("  0x%06X  %6d 次  (%.1f%%)" % (pc, n, 100.0 * n / total))

    print("\n按 0x%X 区聚合：" % a.region)
    for base, n in regions.most_common(10):
        print("  0x%06X 区  %6d 次  (%.1f%%)" % (base, n, 100.0 * n / total))


if __name__ == "__main__":
    main()
