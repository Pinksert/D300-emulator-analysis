#!/usr/bin/env python3
"""find_taken_branch.py —— 从执行轨迹里找"**被执行且被取**的条件分支"。

用途：给 A3（注入中断的返回地址）补一格真实用例。
`parity_irq.sh` 的 12 个用例注入点都落在普通指令上，覆盖不到
"注入点恰好是一条被取的条件分支"——而那正是 A3 修的场景：
返回地址若写成 pc+len（fall-through），分支就被吞掉了。

判据（FR 有延迟槽，所以看 **i+2**）：
    pcs[i]    = 条件分支
    pcs[i+1]  = 它的延迟槽
    pcs[i+2]  == 分支目标   ⇒ 被取
    pcs[i+2]  != 分支目标   ⇒ 未取

用法：
    python3 tools/find_taken_branch.py ~/d300work/b191.tr [--top 12]
"""
import argparse
import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
sys.path.insert(0, os.path.join(ROOT, "emu"))

try:
    from fr_emu import TABLE
    from fr_dis import target_of
except ImportError as e:                        # pragma: no cover
    sys.stderr.write("找不到 emu/fr_emu.py 或 fr_dis.py（%s）\n" % e)
    sys.exit(2)

FW = os.path.join(ROOT, "data", "B3000111.bin")
FW_BASE = 0x40000

#: 条件分支（不含 bra / bsr / call / jmp / ret）
COND = {"beq", "bne", "bge", "blt", "bgt", "ble", "bhi", "bls",
        "bnc", "bc", "bnv", "bv", "bn", "bp", "bz", "bnz"}


def load_pcs(path):
    out = []
    for line in open(path, errors="ignore"):
        p = line.split()
        if len(p) < 2:
            continue
        try:
            out.append(int(p[1], 16))
        except ValueError:
            pass
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("trace")
    ap.add_argument("--top", type=int, default=12)
    args = ap.parse_args()

    fw = open(FW, "rb").read()
    cache = {}

    def decode(pc):
        if pc in cache:
            return cache[pc]
        off = pc - FW_BASE
        r = None
        if 0 <= off < len(fw) - 5:
            r = TABLE.decode(fw, off)
        if r is None:
            cache[pc] = (None, 2, None)
            return cache[pc]
        mnem, _base, vals, size, _word = r
        base = mnem.split(":")[0]
        tgt = target_of(pc, vals) if base in COND else None
        cache[pc] = (base, size, tgt)
        return cache[pc]

    pcs = load_pcs(args.trace)
    n = len(pcs)
    hits = collections.Counter()
    taken_ok = collections.Counter()
    first = {}

    for i in range(n - 2):
        base, size, tgt = decode(pcs[i])
        if base not in COND or tgt is None:
            continue
        hits[pcs[i]] += 1
        first.setdefault(pcs[i], i)
        if pcs[i + 1] == pcs[i] + size and pcs[i + 2] == tgt:
            taken_ok[pcs[i]] += 1

    print("轨迹 %d 条；条件分支不同 PC %d 个；其中「被取」过的 %d 个"
          % (n, len(hits), len(taken_ok)))
    once = [(pc, c, first[pc]) for pc, c in hits.items()
            if c == 1 and taken_ok.get(pc) == 1]
    once.sort(key=lambda t: t[2])
    print("\n「只执行一次且被取」的候选（前 %d）：" % args.top)
    for pc, _c, idx in once[:args.top]:
        base, _size, tgt = decode(pc)
        print("  pc=0x%08X %-6s -> 0x%08X   第 %d 条" % (pc, base, tgt, idx))
    if not once:
        sys.stderr.write("没有单次执行的被取分支；把 --top 调大或换更长轨迹\n")
        return 1

    # 再给一个"多次执行里也有被取"的清单，便于挑注入点
    many = [(pc, c, first[pc]) for pc, c in taken_ok.items() if c > 1]
    many.sort(key=lambda t: -t[1])
    print("\n（参考）被执行多次且被取过的分支（前 5）：")
    for pc, c, idx in many[:5]:
        base, _size, tgt = decode(pc)
        print("  pc=0x%08X %-6s -> 0x%08X   被取 %d 次，首见于第 %d 条"
              % (pc, base, tgt, c, idx))
    return 0


sys.exit(main())
