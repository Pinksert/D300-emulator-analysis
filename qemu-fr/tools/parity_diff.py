#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""逐字段比对两份 CPU 状态快照，用于「QEMU 是否真的替代了 frbox」。

输入是 tests/golden/*.json 那种 schema（由 parity_baseline.py 用 frbox 生成，
或将来由 qemu-system-fr 的状态 dump 生成）。字段缺失也报错，不做"没读到就算过"。

用法：
    python3 tools/parity_diff.py tests/golden/d300-a.000fe50c.json /tmp/qemu-a.json
    python3 tools/parity_diff.py golden.json qemu.json --ignore steps

退出码：0 = 完全一致；1 = 有差异；2 = 用法/schema 错误。
"""

import argparse
import sys

# 参与比对的标量字段（点号路径）
SCALARS = [
    "pc", "steps",
    "ps.word", "ps.c", "ps.v", "ps.z", "ps.n", "ps.i", "ps.s",
    "ps.t", "ps.d0", "ps.d1", "ps.ilm",
    "dr.tbr", "dr.rp", "dr.ssp", "dr.usp", "dr.mdh", "dr.mdl",
]


def get(obj, path):
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(path)
        cur = cur[part]
    return cur


def diff(a, b, ignore):
    rows, bad = [], 0
    for path in SCALARS:
        if path in ignore:
            continue
        try:
            va, vb = get(a, path), get(b, path)
        except KeyError as e:
            rows.append((path, "MISSING", str(e), "FAIL"))
            bad += 1
            continue
        ok = va == vb
        if not ok:
            bad += 1
        rows.append((path, va, vb, "OK" if ok else "DIFF"))

    ra, rb = a.get("r"), b.get("r")
    if not (isinstance(ra, list) and isinstance(rb, list) and
            len(ra) == 16 and len(rb) == 16):
        rows.append(("r[0..15]", "MISSING", "MISSING", "FAIL"))
        bad += 1
    else:
        for i in range(16):
            ok = ra[i] == rb[i]
            if not ok:
                bad += 1
            rows.append((f"r{i}", ra[i], rb[i], "OK" if ok else "DIFF"))
    return rows, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("golden")
    ap.add_argument("actual")
    ap.add_argument("--ignore", nargs="*", default=[],
                    help="不参与比对的字段路径，例如 steps")
    ap.add_argument("--quiet", action="store_true", help="只打印差异行")
    args = ap.parse_args()

    import json
    try:
        with open(args.golden, encoding="utf-8") as f:
            golden = json.load(f)
        with open(args.actual, encoding="utf-8") as f:
            actual = json.load(f)
    except (OSError, ValueError) as e:
        print(f"读不了输入：{e}", file=sys.stderr)
        return 2

    rows, bad = diff(golden, actual, set(args.ignore))
    if not args.quiet:
        for path, va, vb, tag in rows:
            print(f"  {tag:4s}  {path:12s} golden={va!r:>12}  actual={vb!r:>12}")
    else:
        for path, va, vb, tag in rows:
            if tag != "OK":
                print(f"  {tag:4s}  {path:12s} golden={va!r:>12}  actual={vb!r:>12}")

    print(f"\n{len(rows) - bad}/{len(rows)} 字段一致，差异 {bad}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
