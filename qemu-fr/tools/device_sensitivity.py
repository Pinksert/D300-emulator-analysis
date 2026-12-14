#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""device_sensitivity.py —— 每个设备模型「35/35 能不能看见」的实证矩阵。

## 要回答的问题

`parity_run.sh` 的 35 字段只在**黄金窗口**（A 43,445 步 / B 191,519 步）里成立，而这段是
**纯启动路径**：实测加上 `D300_DISPATCH=1`，两段的指令分布**一字不变**（`docs/insn-coverage.md` §4.3）。
⇒ 设备模型改了、35/35 照样绿 —— 不是闸门失灵，是**窗口里根本没走到那些设备**。

本工具量化它：**在黄金窗口真的执行过的指令里**，有多少条把立即数（`ldi:32/20/8` 的 `i32/i20/i8`，
或直接页的 `dir8`）落在该设备的地址范围。有 ⇒ 35/35 对该设备**敏感**；0 ⇒ **盲**。

## 为什么不用"扫固件找引用"

第一版那样做，两个方向都会骗人（都实测过）：

* `0x9F 8x` 只覆盖 `ldi:32`，而 `d300_clk`(0x480) / `d300_disp`(0x3F4) 是 `ldi:20`/`ldi:8` 载入的
  ⇒ 被误判成"连引用都没有"；
* `0A 6x`（`dmovb #0x6x`）在数据区有 **1,690** 个伪命中（同 `insn-coverage.md` §5.2 对 `cop*` 的分析）
  ⇒ `d300_evt` 被误判成"1,690 个引用"。

改成"只看执行过的 PC、再用 Oracle 解码表取立即数"，两个问题一起消失：数据区不会被执行，
且立即数字段是解码器给的，不是我们猜的。

## 局限（如实）

* 只认**立即数直接载入**。用 `add #imm` / 寄存器传递算出来的设备地址扫不到 ⇒ 本表是**下界**。
* "执行过一条载入该基址的指令" ≠ "那一笔访问发生了"（可能同函数里被分支跳过）；
  但反过来"0 条"是**强结论**：窗口里连地址都没构造过。

## 用法

```bash
python3 tools/device_sensitivity.py              # 用现有轨迹（$HOME/d300work/mnem/*.tr）
python3 tools/device_sensitivity.py --run-traces  # 轨迹缺失时自动生成
```
"""

import argparse
import collections
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
sys.path.insert(0, os.path.join(ROOT, "emu"))
sys.path.insert(0, HERE)
WORK = os.path.expanduser("~/d300work/mnem")

try:
    from fr_emu import TABLE
except ImportError as e:                       # pragma: no cover
    sys.stderr.write("找不到 emu/fr_emu.py（%s）\n" % e)
    sys.exit(2)

# (设备, 基址, 范围, 建它的开关)
DEVICES = [
    ("d300_clk      时钟/PLL",      0x00000480, 0x20,   "（默认建）"),
    ("d300_evt      0x60 事件通道",  0x00000060, 0x08,   "D300_EVT=1"),
    ("d300_disp     调度器",        0x000003F4, 0x0C,   "D300_DISPATCH=1"),
    ("d300_done     完成通道",      0x401C0000, 0x1000, "D300_DONE=1"),
    ("d300_ser50    位串行 50",     0x50000000, 0x200,  "（默认建）"),
    ("d300_dev5c    0x5C002000",    0x5C002000, 0x1000, "D300_DEV5C=1"),
    ("d300_ctr5c    0x5C003000",    0x5C003000, 0x1000, "（默认建）"),
    ("dual60        双通道位串行",   0x60000000, 0x2000, "D300_DUAL60_RAM=1"),
    ("d300_expeed   位串行 GPIO",   0x70000000, 0x100,  "D300_EXPEED=1"),
    ("d300_lcd      显示控制器",    0x40040000, 0x1000, "D300_LCD=1"),
]

IMM_KEYS = ("i32", "i20", "i8", "dir8")


def load_executed(no_run=False):
    import mnem_parity as MP

    per = {}
    for name, fw_name in (("d300-a", "A3000111.bin"), ("d300-b", "B3000111.bin")):
        tr = os.path.join(WORK, name + ".tr")
        if not os.path.exists(tr) and not no_run:
            subprocess.run(["bash", os.path.join(HERE, "parity_mnem.sh")],
                           cwd=SRC, capture_output=True, text=True)
        if os.path.exists(tr):
            p = next((c for c in (os.path.join(ROOT, "data", fw_name),
                                  os.path.join(SRC, "..", "data", fw_name))
                      if os.path.isfile(c)), None)
            if p is None:
                continue
            MP.FW = open(p, "rb").read()
            MP.FW_NAME = os.path.basename(p)
            base, _why = MP.base_for(os.path.basename(p))
            per[name] = (base, set(MP.load_trace(tr)), MP.FW)
    return per


def imm_of(vals):
    for k in IMM_KEYS:
        v = vals.get(k)
        if v is not None:
            return v
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-traces", action="store_true")
    args = ap.parse_args()

    per = load_executed(not args.run_traces)
    if not per:
        sys.stderr.write("没有轨迹（先跑 bash tools/parity_mnem.sh，或加 --run-traces）\n")
        return 2

    hits = collections.defaultdict(list)     # 设备下标 -> [(case, pc, mnem, imm)]
    for name, (base, pcs, fw) in per.items():
        for pc in pcs:
            off = pc - base
            if not (0 <= off < len(fw) - 5):
                continue
            r = TABLE.decode(fw, off)
            if not r:
                continue
            mnem, _b, vals, _size, _w = r
            imm = imm_of(vals)
            if imm is None:
                continue
            for i, (_label, dbase, size, _env) in enumerate(DEVICES):
                if dbase <= imm < dbase + size:
                    hits[i].append((name, pc, mnem, imm))

    print("黄金窗口实际执行过的指令：%s"
          % "、".join("%s %d 条（去重 PC）" % (n, len(v[1])) for n, v in per.items()))
    print()
    print("%-26s %-16s %8s  %s" % ("设备", "建它的开关", "窗口内引用", "35/35 敏感性"))
    print("-" * 92)
    rows = []
    for i, (label, _db, sz, env) in enumerate(DEVICES):
        ev = hits.get(i, [])
        kinds = {m for _n, _p, m, _i in ev}
        if not ev:
            verdict = "**盲**（窗口内连立即数都没构造）"
        elif sz <= 0x10 and kinds <= {"ldi:8"}:
            # 8 字节以内的小范围 + 只有 ldi:8 ⇒ 8 位立即数可能是常量巧合，不是地址
            verdict = "存疑（小范围 + 只有 ldi:8，可能是常量巧合）"
        else:
            verdict = "**敏感**（窗口内会执行到）"
        print("%-26s %-16s %8d  %s" % (label, env, len(ev), verdict))
        rows.append((label, env, ev, verdict))

    sens = [r for r in rows if r[3].startswith("**敏感")]
    blind = [r for r in rows if r[3].startswith("**盲")]
    doubt = [r for r in rows if r[3].startswith("存疑")]

    print()
    print("敏感设备的窗口内引用明细（各前 4 条）：")
    for label, _env, ev, _v in sens:
        print("  %s" % label.split()[0])
        for name, pc, mnem, imm in ev[:4]:
            print("     %-6s 0x%08X  %-8s 立即数 0x%X" % (name, pc, mnem, imm))
    if not sens:
        print("  （无）")

    print()
    print("结论：%d 个设备里，%d 个对 35/35 敏感、%d 个盲%s。"
          % (len(rows), len(sens), len(blind),
             ("" if not doubt else "、%d 个存疑" % len(doubt))))
    if doubt:
        print("  存疑的：%s —— 需要人工看上下文再定（可能只是常量落在同一数值范围）"
              % "、".join(r[0].split()[0] for r in doubt))
    if blind:
        print("  盲的：%s" % "、".join(r[0].split()[0] for r in blind))
        print("  ⇒ 它们的行为变化 35/35 一定看不见，只能靠定向 gate：")
        print("     parity_irq（中断注入）/ probe_vec1b（vec 0x1B）/ expeed_ab（位串行 A-B）/")
        print("     probe_ser50_hw2b（应答字）/ parity_boot（boot stub）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
