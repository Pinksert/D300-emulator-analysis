#!/usr/bin/env python3
"""probe_a3_branch.py —— A3 的定向用例：中断注入点恰好落在一个**被取的条件分支**上。

## 为什么需要它

`parity_irq.sh` 的 12 个用例注入点都在普通指令上，覆盖不到 A3 修的场景：
`translate.c` 原来无条件把 `pc_next` 当返回地址，于是条件分支被取时，
中断帧返回的是 fall-through/延迟槽，**分支被吞掉**（延迟槽还会被重跑）。
修法：`is_jmp == DISAS_NEXT ? pc_next : 0`（传 0 时 helper 用 `env->pc`）。

## 注入点怎么选的（都经实测，别凭感觉改）

* 必须落在**应用区**：内核侧 `PS.I=0`，中断只挂起、不受理。
  实测 191k 窗口里的条件分支全在 `0x40xxxx`，注入一律不生效（轨迹逐条相同）。
* 30 万步轨迹里应用区被取的条件分支：`0x1A4DF8 bne -> 0x1A4E00`，
  `insn_count=191621`（**轨迹第 1 列**口径，不是行号 —— 行号差 1，踩过）。
* 向量用 `0x18`（节拍）：`0x3F` 的处理器不返回，trace 里看不到 `reti`。
* 必须带同一组 `D300_*` 环境，否则指令流与轨迹对不上（`a3_accept.sh` 曾因此假阴性）。

## 判据

注入后：`0x1A4DF8 -> 延迟槽 0x1A4DFA -> 处理器 -> reti -> **0x1A4E00**`，
且延迟槽只执行 **1** 次。旧写法会回到 `0x1A4DFA`、延迟槽执行 3 次
（反向对照见 `tools/a3_negctl.sh`）。

用法：
    python3 tools/probe_a3_branch.py
退出码：0 通过；1 判据不成立；2 环境问题。
"""
import argparse
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
sys.path.insert(0, os.path.join(ROOT, "emu"))

try:
    from fr_emu import TABLE
except ImportError as e:                        # pragma: no cover
    sys.stderr.write("找不到 emu/fr_emu.py（%s）\n" % e)
    sys.exit(2)

FW = os.path.join(ROOT, "data", "B3000111.bin")
FW_BASE = 0x40000

BRANCH_PC = 0x1A4DF8
DELAY_PC = 0x1A4DFA
BRANCH_TGT = 0x1A4E00
BRANCH_AT = 191621          # insn_count（轨迹第 1 列）
ENV = {"D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1",
       "D300_SER50_RDY7": "1", "D300_SER50_STS104": "0x30", "D300_EXPEED": "1"}


def run(qemu, extra, tag, steps):
    tr = os.path.join(tempfile.gettempdir(), "a3_%s.tr" % tag)
    if os.path.exists(tr):
        os.unlink(tr)
    cmd = [qemu, "-M", "d300-b", "-bios", FW,
           "-global", "fr-cpu.trace-insn=%d" % steps,
           "-global", "fr-cpu.trace-file=%s" % tr,
           # trace-insn 只停"记录"，不停机器 —— 必须配 dump-at-step 才退出
           "-global", "fr-cpu.dump-at-step=%d" % (steps + 8),
           "-global", "fr-cpu.dump-file=%s.json" % tr,
           "-display", "none", "-serial", "none", "-monitor", "none"] + extra
    env = dict(os.environ)
    env.update(ENV)
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if not os.path.exists(tr):
        sys.stderr.write("qemu 没生成轨迹 rc=%d\n%s\n"
                         % (r.returncode, r.stderr[-500:]))
        return []
    out = []
    for line in open(tr, errors="ignore"):
        p = line.split()
        if len(p) >= 2:
            try:
                out.append(int(p[1], 16))
            except ValueError:
                pass
    return out


def mnem(pc, fw):
    off = pc - FW_BASE
    r = TABLE.decode(fw, off) if 0 <= off < len(fw) - 5 else None
    return r[0].split(":")[0] if r else "?"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default=os.path.expanduser(
        "~/qemu/build-fr/qemu-system-fr"))
    ap.add_argument("--steps", type=int, default=205000)
    args = ap.parse_args()

    if not os.path.exists(args.qemu):
        sys.stderr.write("找不到 %s\n" % args.qemu)
        return 2
    fw = open(FW, "rb").read()

    base = run(args.qemu, [], "base", args.steps)
    inj = run(args.qemu, ["-global", "fr-cpu.inject-at-step=%d" % BRANCH_AT,
                          "-global", "fr-cpu.inject-vec=0x18",
                          "-global", "fr-cpu.inject-level=0x1E"], "inj",
              args.steps)
    if not base or not inj:
        return 2
    if BRANCH_PC not in base:
        sys.stderr.write("基线里没有 0x%08X（配置不一致？）\n" % BRANCH_PC)
        return 2
    i = base.index(BRANCH_PC)
    if base[i + 1:i + 3] != [DELAY_PC, BRANCH_TGT]:
        sys.stderr.write("基线不是「延迟槽→目标」：%s\n" % base[i:i + 3])
        return 2
    print("基线：0x%08X -> 0x%08X -> 0x%08X  OK"
          % (BRANCH_PC, DELAY_PC, BRANCH_TGT))

    j = inj.index(BRANCH_PC)
    print("注入：分支后序列 %s" % " ".join("%05X" % x for x in inj[j:j + 5]))
    after = None
    for k in range(j, len(inj)):
        if mnem(inj[k], fw) == "reti":
            after = inj[k + 1] if k + 1 < len(inj) else None
            break
    if after is None:
        sys.stderr.write("注入后窗口内没有 reti —— 没受理或向量不返回\n")
        return 1

    ndelay = inj.count(DELAY_PC)
    print("reti 之后第一条 = 0x%08X；延迟槽执行 %d 次" % (after, ndelay))
    if after == BRANCH_TGT and ndelay == 1:
        print("PASS：中断返回到**分支目标**，延迟槽没有重跑（A3 生效）")
        return 0
    if after == DELAY_PC:
        print("FAIL：返回延迟槽 —— 分支被吞（A3 没生效）")
        return 1
    print("FAIL：落在非预期地址 0x%08X" % after)
    return 1


sys.exit(main())
