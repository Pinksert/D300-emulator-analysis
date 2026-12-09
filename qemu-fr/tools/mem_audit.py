#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mem_audit.py —— 把 QEMU 的 `-d guest_errors` 日志变成"地址空洞清单"。

为什么要这个（docs §64）：

    这台机器的地址图是靠"固件实际访问过哪些地址"一点点补出来的（kern 64→128KB、
    节点区 0x9F550000、EXPEED 0x70000000 都是这么做出来的）。以前判据只有
    `parity_audit.sh` 的"未映射读 / 未映射写"两个总数，看不出**是哪块地址、读还是写**。
    这个脚本把 759 条写 / 77 条读按 64KB 块分开统计，并且给出每块的**不同地址数**
    与最热地址 —— 判据是：

      * 只写不读（reads == 0）→ 丢弃无害，可以先不建模（例如 0x4001xxxx 的 604 条）；
      * 有读 → 读回 0 会改变分支，必须建模（例如 0x70000000）。

用法：

    # 1) 让 QEMU 把未映射访问记下来
    qemu-system-fr -M d300-b -bios B3000111.bin -d guest_errors -D ge.log …

    # 2) 出清单
    python3 tools/mem_audit.py ge.log
    python3 tools/mem_audit.py ge.log --block 0x40010000     # 看某块的全部地址
    python3 tools/mem_audit.py ge.log --top 30

日志行格式（QEMU 6.x softmmu）：

    Invalid write at addr 0x40080000, size 2, region '(null)', reason: rejected

退出码：0 = 解析成功（哪怕有空洞）；2 = 日志里一条都没解析到。
"""

import argparse
import collections
import re
import sys

LINE = re.compile(r"Invalid (read|write) at addr (0x[0-9a-f]+), size (\d+)")


def parse(path):
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = LINE.search(ln)
            if m:
                rows.append((m.group(1), int(m.group(2), 16), int(m.group(3))))
    return rows


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--block", help="只列这一块（如 0x40010000）的全部地址")
    ap.add_argument("--top", type=int, default=12, help="最热地址条数（默认 12）")
    a = ap.parse_args(argv)

    rows = parse(a.log)
    if not rows:
        print("日志里没有 'Invalid read/write at addr …' 行："
              "确认跑的时候带了 -d guest_errors", file=sys.stderr)
        return 2

    if a.block:
        want = int(a.block, 0) & ~0xFFFF
        hits = collections.Counter((addr, sz)
                                   for kind, addr, sz in rows
                                   if (addr & ~0xFFFF) == want)
        kinds = collections.Counter(kind for kind, addr, _ in rows
                                    if (addr & ~0xFFFF) == want)
        print("== 0x%08X 块：%d 个不同地址（读 %d / 写 %d）=="
              % (want, len(hits), kinds["read"], kinds["write"]))
        for (addr, sz), n in sorted(hits.items()):
            print("  0x%08X size=%d  %d 次" % (addr, sz, n))
        return 0

    kinds = collections.Counter(kind for kind, _, _ in rows)
    print("== 未映射访问合计：读 %d / 写 %d ==" % (kinds["read"], kinds["write"]))

    per = collections.defaultdict(lambda: {"r": 0, "w": 0, "addrs": set()})
    for kind, addr, _sz in rows:
        d = per[(addr >> 16) << 16]
        d["r" if kind == "read" else "w"] += 1
        d["addrs"].add(addr)

    print("\n%-12s %6s %6s %8s  %s" % ("块", "读", "写", "不同地址", "判据"))
    for blk in sorted(per, key=lambda b: -(per[b]["r"] + per[b]["w"])):
        d = per[blk]
        verdict = "必须建模（有读）" if d["r"] else "只写不读，丢弃无害"
        print("0x%08X %6d %6d %8d  %s"
              % (blk, d["r"], d["w"], len(d["addrs"]), verdict))

    print("\n== 最热的 %d 个地址 ==" % a.top)
    for addr, n in collections.Counter(addr for _, addr, _ in rows).most_common(a.top):
        kind = "读" if any(k == "read" and ad == addr for k, ad, _ in rows) else "写"
        print("  0x%08X  %5d 次（%s）" % (addr, n, kind))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
