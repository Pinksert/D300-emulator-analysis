#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""比对「指令分布」：QEMU 执行轨迹 vs 黄金快照的 `mnemonics` 直方图。

## 为什么需要它

`tests/golden/*.json` 里其实**一直带着完整的助记符直方图**（`parity_baseline.py`
用 `Counter(t[3] for t in cpu.trace)` 写进去的），次数总和**恰好等于 `steps`**：

| 用例 | steps | 助记符种类 | 次数总和 |
|---|---|---|---|
| d300-a | 43,445 | 45 | 43,445 |
| d300-b | 191,519 | 55 | 191,519 |

但 `parity_diff.py` 的 SCALARS 只比 19 标量 + 16 寄存器 = 35 个字段，
**从来没比过 `mnemonics`**；而 QEMU 侧 dump 把 `"mnemonics": {}` 硬编码成空
（FR target 没注册 `print_insn`，`target_disas` 退化），所以那份 Oracle 一直空转。

## 怎么比

QEMU 侧不需要改 dump：用 `-global fr-cpu.trace-insn=N -global fr-cpu.trace-file=F`
拿到**逐条执行的 PC**，再用 Oracle 的解码表（`emu/fr_emu.py` 的 `TABLE`，
与出黄金快照**同一张表**）反解每条 PC 的助记符，就得到 QEMU 的直方图。

三个前提都已被实测钉住：

1. `trace-insn=N` 的产出行数**恰好 = N**（d300-b：191,519 行 / steps=191,519）；
2. `dump-at` 的探针在 `insn_count` 自增之前，所以两侧都停在同一位置
   （parity_run.sh 的注释与 35/35 的 `steps` 相等即证据）；
3. **两台机器的 ROM 基址不同**：`d300-a` 在 `0x00080000`、`d300-b` 在 `0x00040000`
   （`hw/fr/nikon_d300.c:50/56` 的 `D300A_ROM_BASE` / `D300B_ROM_BASE`）。
   按 PC 反解必须先减去正确基址 —— 用错基址不会报错，只会静默解出另一批助记符
   （实测 A 段用 0x40000：7388 条解码失败、49 种、与黄金 8 项不符）。
   本工具因此**自动判定基址**：按候选列表取解码失败最少者，并打印判定依据。

⇒ 两侧的直方图**必须逐项相等**。任何一项不等都说明：QEMU 执行的指令流
与 Oracle 不同 —— 这是 35 个标量字段看不出来的维度（寄存器可能被后续指令
覆盖回同一个值，而中间走了完全不同的路）。

## 用法

```bash
# 1) 抓轨迹（配置必须与 parity_run.sh 一致：不设任何 D300_* 环境变量）
qemu-system-fr -M d300-b -bios B3000111.bin \\
    -global fr-cpu.trace-insn=191519 -global fr-cpu.trace-file=/tmp/x.tr \\
    -global fr-cpu.dump-at=0x407D8 -global fr-cpu.dump-file=/tmp/x.json \\
    -display none -serial none -monitor none

# 2) 比对
python3 tools/mnem_parity.py tests/golden/d300-b.000407d8.json /tmp/x.tr

# 也可以直接吃 `-d in_asm,exec,nochain` 日志（复用 mnem_hist 的解析）
python3 tools/mnem_parity.py tests/golden/d300-b.000407d8.json --log mnem.log
```

退出码：0 = 逐项一致；1 = 有差异；2 = 用法/输入错误。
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
    from fr_emu import TABLE
except ImportError as e:                       # pragma: no cover
    sys.stderr.write("找不到 emu/fr_emu.py（%s）；本工具复用它的解码表。\n" % e)
    sys.exit(2)


def decode_pcs(pcs, base):
    """PC 列表 -> (Counter{助记符: 次数}, 解码失败数, 失败样例)。

    解码用的是**固件**（TABLE.decode 按 ROM 偏移取指），与黄金同源；
    因此这一列不是"猜"，是"同一张表看同一条指令"。
    """
    hist = collections.Counter()
    bad = 0
    samples = []
    for pc in pcs:
        off = pc - base
        r = TABLE.decode(FW, off) if 0 <= off < len(FW) - 5 else None
        if r is None:
            bad += 1
            if len(samples) < 5:
                samples.append(pc)
            continue
        hist[r[0]] += 1
    return hist, bad, samples


# 诊断用候选（**不参与判定**，只打印依据）
BASE_CANDS = (0x00040000, 0x00080000, 0x00000000)


def model_bases():
    """从**模型源码**读两台机器的 ROM 基址 —— 权威来源，与黄金快照无关。

    为什么要这样：按"解码失败最少"挑基址**不够**。d300-b 用基址 0 也是
    0 条解码失败（PC 0x40000 落在 7 MB 镜像内部，照样解得动），但解出来的
    是 `bhi:d 190936` 这种完全不同的结果（与黄金 66 项不符）。所以基址必须
    来自"模型把固件装在哪"，不能用测试结果去反推 —— 否则就是自证。

    失败时返回 {}，调用方退回 --base 或报错。
    """
    src = os.path.join(SRC, "hw", "fr", "nikon_d300.c")
    out = {}
    if not os.path.isfile(src):
        return out
    pat = re.compile(r"#define\s+D300([AB])_ROM_BASE\s+(0x[0-9a-fA-F]+)")
    with open(src, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = pat.search(line)
            if m:
                out[m.group(1)] = int(m.group(2), 16)
    return out


def base_for(fw_name, forced=None):
    """固件文件名 -> ROM 基址。A3000111 -> D300A_ROM_BASE，B3000111 -> D300B_ROM_BASE。"""
    if forced is not None:
        return forced, "命令行 --base"
    m = re.match(r"([AB])3000111", os.path.basename(fw_name))
    if not m:
        return None, "固件名不以 A3000111/B3000111 开头，无法判定机器"
    bases = model_bases()
    if m.group(1) not in bases:
        return None, "hw/fr/nikon_d300.c 里没有 D300%s_ROM_BASE" % m.group(1)
    return bases[m.group(1)], "hw/fr/nikon_d300.c 的 D300%s_ROM_BASE" % m.group(1)


def coverage(seen_mnems, list_all=False):
    """执行覆盖度：target/fr/implemented.txt 里有多少条真的被执行过。

    注意区分三个口径，别混：
      * `implemented.txt` = QEMU **已实现语义**的清单（声明）；
      * 本函数算的是**执行过**（从 trace 的 PC 反解），比"翻译过"更严；
      * 35 字段验收只比状态，对"没执行过的指令"零覆盖 —— 这正是本工具存在的理由。
    """
    path = os.path.join(SRC, "target", "fr", "implemented.txt")
    if not os.path.isfile(path):
        return None
    declared = [ln.strip() for ln in open(path, encoding="utf-8")
                if ln.strip() and not ln.startswith("#")]

    def norm(s):
        return s.replace(":", "").replace("_", "")

    dmap = {norm(x): x for x in declared}
    seen = {norm(x) for x in seen_mnems}
    unc = sorted(set(dmap) - seen)
    return len(declared), len(dmap) - len(unc), unc


def load_trace(path):
    """`insn_count pc env->pc seq` —— **第 2 列才是执行 PC**，小写补零 %08x。"""
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.split()
            if len(p) < 2:
                continue
            try:
                out.append(int(p[1], 16))
            except ValueError:
                continue
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("golden", help="tests/golden/*.json（带 mnemonics 直方图）")
    ap.add_argument("trace", nargs="?", help="-global fr-cpu.trace-file 产出的轨迹")
    ap.add_argument("--log", help="改用 -d in_asm,exec,nochain 的日志")
    ap.add_argument("--firmware", default=None, help="固件路径（默认按 json 的 firmware 字段找）")
    ap.add_argument("--top", type=int, default=12, help="差异明细最多打印几行")
    ap.add_argument("--base", default=None,
                    help="ROM 基址（默认自动判定；A=0x80000 / B=0x40000）")
    ap.add_argument("--cov", action="store_true",
                    help="额外打印执行覆盖度（与 target/fr/implemented.txt 比）")
    ap.add_argument("--cov-list", action="store_true", help="列出全部未执行指令")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    global FW, FW_NAME
    g = json.load(open(args.golden, encoding="utf-8"))
    want = g.get("mnemonics") or {}
    if not want:
        sys.stderr.write("黄金快照里没有 mnemonics（是不是旧的？重跑 parity_baseline.py）\n")
        return 2

    fw_name = args.firmware or g.get("firmware") or "B3000111.bin"
    cands = [fw_name,
             os.path.join(ROOT, "data", os.path.basename(fw_name)),
             os.path.join(SRC, "..", "data", os.path.basename(fw_name))]
    fw_path = next((c for c in cands if os.path.isfile(c)), None)
    if fw_path is None:
        sys.stderr.write("找不到固件 %s\n" % fw_name)
        return 2
    FW = open(fw_path, "rb").read()
    FW_NAME = os.path.basename(fw_path)

    qtrace = []
    if args.log:
        sys.path.insert(0, HERE)
        from mnem_hist import parse_log, decode_tb   # noqa: E402
        tb_bytes, exec_count = parse_log(args.log)
        hist = collections.Counter()
        for pc, data in tb_bytes.items():
            insns, _ = decode_tb(data)
            for mnem, _size in insns:
                hist[mnem] += exec_count.get(pc, 0)
        bad, samples = 0, []
        got = hist
        src_desc = "日志 %s（%d 个 TB）" % (args.log, len(tb_bytes))
    else:
        if not args.trace:
            sys.stderr.write("要么给 trace 文件，要么用 --log\n")
            return 2
        qtrace = load_trace(args.trace)
        forced = int(args.base, 0) if args.base else None
        base, why = base_for(fw_name, forced)
        if base is None:
            sys.stderr.write("判不出 ROM 基址：%s（用 --base 指定）\n" % why)
            return 2
        got, bad, samples = decode_pcs(qtrace, base)
        # 诊断：各候选基址的解码失败数（只打印，不参与判定）
        scored = [(b, decode_pcs(qtrace, b)[1]) for b in BASE_CANDS]
        base_why = why
        src_desc = "轨迹 %s（%d 条）" % (args.trace, len(qtrace))

    g_total = sum(want.values())
    q_total = sum(got.values())
    only_g = sorted(set(want) - set(got))
    only_q = sorted(set(got) - set(want))
    differs = [(k, want[k], got[k]) for k in sorted(set(want) & set(got))
               if want[k] != got[k]]

    if not args.quiet:
        print("QEMU 侧：%s" % src_desc)
        print("  ROM 基址 0x%05X（来源：%s）" % (base, base_why))
        if scored:
            print("    诊断·各候选解码失败数：%s"
                  % "，".join("0x%05X=%d" % (b, n) for b, n in scored))
        print("  解码失败 %d 条%s" % (bad, "" if not samples else
                                   "，样例 " + " ".join("0x%08X" % s for s in samples)))
        print("  助记符种类 %d，次数总和 %d（黄金 %d / %d）"
              % (len(got), q_total, len(want), g_total))

        if only_g or only_q or differs:
            print("\n差异明细（最多 %d 行）：" % args.top)
            n = 0
            for k in only_g:
                print("  仅黄金有  %-12s 次数 %d" % (k, want[k]))
                n += 1
                if n >= args.top:
                    break
            for k in only_q:
                print("  仅 QEMU 有 %-12s 次数 %d" % (k, got[k]))
                n += 1
                if n >= args.top:
                    break
            for k, a, b in differs:
                print("  次数不同  %-12s 黄金 %-8d QEMU %-8d 差 %+d"
                      % (k, a, b, b - a))
                n += 1
                if n >= args.top:
                    break
            if n > args.top:
                print("  …")
        else:
            print("\n指令分布逐项一致：%d 种助记符、%d 次执行全部对上。" % (len(want), g_total))

        if args.cov:
            cov = coverage(got.keys(), args.cov_list)
            if cov is None:
                print("  （找不到 target/fr/implemented.txt，跳过覆盖度）")
            else:
                total, hit, unc = cov
                print("\n执行覆盖度：%d / %d 条已实现指令在本窗口内被执行（未执行 %d 条）"
                      % (hit, total, len(unc)))
                if unc:
                    if args.cov_list:
                        for i in range(0, len(unc), 8):
                            print("  " + " ".join(unc[i:i + 8]))
                    else:
                        tail = " …" if len(unc) > 12 else ""
                        print("  未执行（前 12）：" + " ".join(unc[:12]) + tail)

    ok = not (only_g or only_q or differs or bad)
    print("PASS：指令分布与黄金快照逐项一致" if ok else "FAIL：指令分布有差异")
    return 0 if ok else 1


FW = b""
FW_NAME = ""

if __name__ == "__main__":
    sys.exit(main())
