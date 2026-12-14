#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 `-d in_asm,exec,nochain` 日志统计**助记符执行直方图**，并列出从未被执行的指令。

## 为什么需要它

`tools/parity_diff.py` 的 SCALARS 只有 19 标量 + 16 寄存器 = 35 个字段，
**不比对 `mnemonics`**；而 QEMU 侧 `target/fr/helper.c` 的 dump 把
`"mnemonics": {}` 硬编码成空（FR target 没注册 `print_insn` 回调，
`target_disas` 退化成 `OBJD-T:` hex dump，`-d in_asm` 拿不到助记符）。
`tests/golden/checkpoints/*.json` 的 mnemonics 也全是 `{}`。

⇒ "35/35"从来没覆盖过**指令分布**这一维度。2026-12-15 实测：A/B 各 30 万步
**并集只覆盖 58/168 条编码**，全部除法、全部乘法、进位链、20 条条件分支变体
都在未覆盖区 —— 而已发现的两处除法 bug（div0s 掩码、div1/div2 有符号借位）
正好落在里面。这不是巧合。

## 为什么不直接改 QEMU

三个方案：
  A. 补 `print_insn` 回调 —— 要给 168 条编码写反汇编器，且只让 `-d in_asm`
     可读，**不产出可进 parity 的直方图**。
  B. 让 dump 产出直方图 —— 要在 translate 里插运行期计数器，但助记符名
     decodetree 不给（`decode_insn16()` 只返回 `trans_xxx()` 的 bool），
     除非改 `tools/gen_decodetree.py` 或给 138 个 trans_ 逐个插桩。
  C. **本工具** —— 复用 Oracle（`emu/fr_emu.py` 的 `TABLE.decode`，与出
     黄金快照的是同一张解码表）反解 `OBJD-T:` 的 hex，零 QEMU 改动风险。

选 C：立刻可用、可重复、且与 Oracle 同源。

## 用法

```bash
# 1) 抓日志（nochain 让每次 TB 执行都留痕；不加则同 TB 连续执行会被合并）
qemu-system-fr -M d300-b -bios B3000111.bin \\
    -global fr-cpu.dump-at-step=300000 -global fr-cpu.dump-file=/tmp/x.json \\
    -display none -serial none -monitor none \\
    -d in_asm,exec,nochain -D ~/d300work/mnem.log

# 2) 统计
python3 tools/mnem_hist.py ~/d300work/mnem.log --out /tmp/hist.json

# 3) 与黄金快照对比（格式相同，可直接喂 parity_diff 的后续改造）
python3 -c "import json;print(json.load(open('/tmp/hist.json'))['mnemonics'])"
```

退出码：0 = 正常；2 = 用法/输入错误。
"""

import argparse
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)                    # qemu-fr/
ROOT = os.path.dirname(SRC)                    # D300-emulator-analysis/
sys.path.insert(0, os.path.join(ROOT, "emu"))

try:
    from fr_emu import TABLE                   # noqa: E402
except ImportError as e:                       # pragma: no cover
    sys.stderr.write(f"找不到 emu/fr_emu.py（{e}）；本工具复用它的解码表。\n")
    sys.exit(2)

# `Trace 0: 0x712510000100 [00000000/0000000000040000/00000000/ff000200]`
RE_TRACE = re.compile(r"^Trace \d+: 0x[0-9a-f]+ \[[0-9a-f]+/([0-9a-f]+)/")
# `0x00040000:` （IN: 块里 TB 的起始 PC）
RE_IN_PC = re.compile(r"^0x([0-9a-f]+):\s*$")
# `OBJD-T: 9b000481c00116019b...`（TB 字节，大端，可能跨多行）
RE_OBJD = re.compile(r"^OBJD-T:\s*([0-9a-f]+)\s*$")


def parse_log(path):
    """返回 (tb_bytes, exec_count)。

    tb_bytes   : {tb_pc: bytes}       —— 每个 TB 的机器码（后翻译的覆盖先前的）
    exec_count : {tb_pc: 执行次数}    —— 来自 `-d exec` 的 Trace 行
    """
    tb_bytes = {}
    exec_count = collections.Counter()
    cur_pc = None
    cur_hex = []

    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = RE_TRACE.match(line)
            if m:
                exec_count[int(m.group(1), 16)] += 1
                continue

            m = RE_IN_PC.match(line)
            if m:
                if cur_pc is not None and cur_hex:
                    tb_bytes[cur_pc] = bytes.fromhex("".join(cur_hex))
                cur_pc = int(m.group(1), 16)
                cur_hex = []
                continue

            m = RE_OBJD.match(line)
            if m and cur_pc is not None:
                cur_hex.append(m.group(1))

    if cur_pc is not None and cur_hex:
        tb_bytes[cur_pc] = bytes.fromhex("".join(cur_hex))

    return tb_bytes, exec_count


def decode_tb(data):
    """把一个 TB 的字节解成 [(助记符, 长度), ...]。

    TB 末尾可能不完整（dump 截断在分支/延迟槽处），解码失败就停，
    已解出的部分照常计入 —— 漏的是尾部一两条，不影响"哪些指令出现过"。
    """
    out = []
    off = 0
    while off + 2 <= len(data):
        r = TABLE.decode(data, off)
        if r is None:
            break
        mnem, _base, _vals, size, _word = r
        out.append((mnem, size))
        off += size
    return out, off


def norm(name):
    """`ldi:8` / `ldi8` / `ret:d` / `ret_d` 归一，便于与 implemented.txt 对比。"""
    return name.replace(":", "").replace("_", "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log", help="-d in_asm,exec,nochain 的日志")
    ap.add_argument("--out", help="把直方图写成 JSON（与 golden 的 mnemonics 同格式）")
    ap.add_argument("--quiet", action="store_true", help="只打未覆盖清单")
    args = ap.parse_args()

    if not os.path.isfile(args.log):
        sys.stderr.write(f"读不了 {args.log}\n")
        return 2

    tb_bytes, exec_count = parse_log(args.log)
    if not tb_bytes:
        sys.stderr.write("日志里没有 IN:/OBJD-T: 块 —— 是不是忘了加 -d in_asm？\n")
        return 2
    if not exec_count:
        sys.stderr.write("日志里没有 Trace 行 —— 是不是忘了加 -d exec？"
                         "（只有 in_asm 只能得到『翻译过』而非『执行过』的分布）\n")
        return 2

    hist = collections.Counter()
    seen = set()
    truncated = 0
    for pc, data in tb_bytes.items():
        insns, consumed = decode_tb(data)
        if consumed < len(data):
            truncated += 1
        n = exec_count.get(pc, 0)
        for mnem, _size in insns:
            seen.add(norm(mnem))
            if n:
                hist[mnem] += n

    impl_path = os.path.join(SRC, "target", "fr", "implemented.txt")
    declared = []
    if os.path.isfile(impl_path):
        with open(impl_path, encoding="utf-8") as f:
            declared = [ln.strip() for ln in f
                        if ln.strip() and not ln.startswith("#")]

    uncovered = sorted({norm(d) for d in declared} - seen) if declared else []

    if not args.quiet:
        print(f"TB 数 {len(tb_bytes)}，有执行记录的 {len(exec_count)} 个，"
              f"尾部截断 {truncated} 个")
        print(f"解出不同助记符 {len(seen)} 个"
              + (f"，已实现 {len(declared)} 条" if declared else ""))
        if hist:
            print("\n执行次数 Top 15：")
            for mnem, n in hist.most_common(15):
                print(f"  {mnem:12s} {n}")

    if declared:
        print(f"\n从未被翻译/执行的已实现指令：{len(uncovered)} / {len(declared)}")
        for i in range(0, len(uncovered), 8):
            print("  " + " ".join(uncovered[i:i + 8]))

    if args.out:
        payload = {
            "mnemonics": dict(sorted(hist.items(), key=lambda kv: (-kv[1], kv[0]))),
            "tb_count": len(tb_bytes),
            "tb_executed": len(exec_count),
            "tb_truncated": truncated,
            "distinct_mnemonics": len(seen),
            "declared": len(declared),
            "uncovered": uncovered,
        }
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        print(f"\n已写 {args.out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
