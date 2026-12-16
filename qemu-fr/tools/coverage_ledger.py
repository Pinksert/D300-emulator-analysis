#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""coverage_ledger.py —— 168 条已实现指令的**覆盖总账**：谁验过、谁还没验。

## 为什么需要它

`target/fr/implemented.txt` 声明了 168 条语义，但"验过"有三种完全不同的方式，
分散在四个工具里，没有任何一处能回答"还剩多少条从来没验过"：

| 方式 | 工具 | 强度 |
|---|---|---|
| 黄金窗口**真的执行过** | `parity_run.sh` / `parity_mnem.sh`（35 字段 + 分布 + PC 序列） | 最强（真路径） |
| **单指令差分**（非控制流） | `insn_diff.py` | 强（同初态两侧比 34 字段） |
| **条件分支差分** | `branch_diff.py` | 强（方向 + 护栏） |
| **控制流差分**（jmpd/callr/callrd） | `ctrl4_diff.py` | 强（返回地址写 RP、延迟槽副作用、护栏） |
| 还没验过 | —— | **这是本工具要数的** |

## 口径

* `executed`：从 `trace-insn` 轨迹按 PC 反解（复用 `mnem_parity`，基址从模型源码读）。
  轨迹缺失时会先跑一次 `parity_mnem.sh` 生成。
* `differential`：把两个差分工具用 `--cases 1` 跑一遍，**解析它们的逐助记符表**。
  注意：解析的是"实际列出的助记符"，不看 PASS/FAIL —— 有 FAIL 也说明"验过了（并发现了问题）"。
* `remaining = declared - executed - differential`，按类别标注原因（cop* / 控制流 / 其它）。

## 用法

```bash
python3 tools/coverage_ledger.py            # 全量（会自动生成轨迹）
python3 tools/coverage_ledger.py --no-run   # 不跑工具，只用现有轨迹与缓存
```

退出码：0 = 有剩余项也正常返回 0（这是账本不是闸门）；2 = 环境错误。
"""

import argparse
import collections
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)                    # qemu-fr/
ROOT = os.path.dirname(SRC)
sys.path.insert(0, os.path.join(ROOT, "emu"))
sys.path.insert(0, HERE)

WORK = os.path.expanduser("~/d300work/mnem")
CASES = (("d300-a", "A3000111.bin"), ("d300-b", "B3000111.bin"))


def norm(s):
    return s.replace(":", "").replace("_", "")


def declared_list():
    path = os.path.join(SRC, "target", "fr", "implemented.txt")
    return [ln.strip() for ln in open(path, encoding="utf-8")
            if ln.strip() and not ln.startswith("#")]


def executed_set(no_run=False):
    """黄金窗口内真正执行过的助记符（两个 case 的并集）。"""
    import mnem_parity as MP

    traces = []
    for name, fw in CASES:
        tr = os.path.join(WORK, name + ".tr")
        if not os.path.exists(tr) and not no_run:
            print("（轨迹缺失，先跑 tools/parity_mnem.sh 生成…）")
            subprocess.run(["bash", os.path.join(HERE, "parity_mnem.sh")],
                           cwd=SRC, capture_output=True, text=True)
        if os.path.exists(tr):
            traces.append((name, fw, tr))

    got = set()
    for name, fw, tr in traces:
        p = next((c for c in (os.path.join(ROOT, "data", fw),
                              os.path.join(SRC, "..", "data", fw)) if os.path.isfile(c)), None)
        if p is None:
            continue
        MP.FW = open(p, "rb").read()
        MP.FW_NAME = os.path.basename(p)
        base, _why = MP.base_for(os.path.basename(p))
        hist, _bad, _s = MP.decode_pcs(MP.load_trace(tr), base)
        got |= set(hist)
    return got, [t[0] for t in traces]


def parse_tool(cmd, cwd):
    """跑一个差分工具，解析它的逐助记符表。

    表行长这样（两个工具都带两空格缩进）：
        insn_diff  : "  addc          8/8   PASS"
        branch_diff: "  bcd    taken  8/8   PASS"
    ⇒ 取第 1 个 token 作名字；带方向的行会重复出现，去重即可。
    """
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=1800)
    names = set()
    for line in (r.stdout or "").splitlines():
        m = re.match(r"^\s{2}(\S+)\s+.*\d+/\d+\s+(PASS|FAIL)\b", line)
        if m:
            names.add(m.group(1))
    return names, r.returncode, (r.stdout or "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-run", action="store_true", help="不跑工具，只用现有轨迹/缓存")
    args = ap.parse_args()

    declared = declared_list()
    dmap = {norm(x): x for x in declared}

    exec_names, traces = executed_set(args.no_run)
    executed = {norm(x) for x in exec_names}

    diff = {}
    if not args.no_run:
        for tool, cmd in (
            ("insn_diff", [sys.executable, "tools/insn_diff.py", "--cases", "1"]),
            ("branch_diff", [sys.executable, "tools/branch_diff.py", "--cases", "1"]),
            ("ctrl4_diff", [sys.executable, "tools/ctrl4_diff.py", "--cases", "1"]),
            ("cop_diff", [sys.executable, "tools/cop_diff.py", "--cases", "1"]),
        ):
            path = os.path.join(SRC, cmd[1])   # cmd[1] 是相对 qemu-fr/ 的路径
            if not os.path.exists(path):
                print("跳过 %s（找不到 %s）" % (tool, cmd[1]))
                continue
            names, rc, out = parse_tool(cmd, SRC)
            diff[tool] = names
            print("%-12s 解析到 %3d 条助记符（rc=%d）" % (tool, len(names), rc))
    diff_all = {norm(x) for s in diff.values() for x in s}

    covered = executed | diff_all
    remaining = sorted(set(dmap) - covered)

    n_dec = len(dmap)
    print()
    print("=" * 66)
    print("已实现指令 %d 条" % n_dec)
    print("  黄金窗口真的执行过   %3d" % len(executed & set(dmap)))
    print("  差分工具验过（并集） %3d" % len(diff_all - executed))
    print("  ───────────────────────")
    print("  合计已覆盖           %3d  (%.1f%%)" % (len(covered & set(dmap)),
                                                   100.0 * len(covered & set(dmap)) / n_dec))
    print("  仍无任何验收         %3d" % len(remaining))
    print("=" * 66)

    if remaining:
        cats = collections.defaultdict(list)
        for k in remaining:
            name = dmap[k]
            if name.startswith("cop"):
                cats["协处理器（固件 0 实例）"].append(name)
            elif name in ("callr", "callrd", "jmpd", "inte"):
                cats["控制流（需返回地址/异常入口判据）"].append(name)
            else:
                cats["其它"].append(name)
        print("\n仍无验收的清单：")
        for cat, names in cats.items():
            print("  [%s] %d 条" % (cat, len(names)))
            for i in range(0, len(names), 10):
                print("     " + " ".join(names[i:i + 10]))
    else:
        print("\n全部 168 条都有至少一种验收。")

    if traces:
        print("\n（executed 来自：%s）" % "、".join(traces))
    # 最后一行给 gate_all.sh 抓（它只取 tail -2）
    cov = len(covered & set(dmap))
    print("覆盖 %d/%d（%.1f%%），仍无验收 %d 条" % (cov, n_dec, 100.0 * cov / n_dec, len(remaining)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
