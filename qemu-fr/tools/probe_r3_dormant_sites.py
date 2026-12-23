#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r3_dormant_sites.py —— R3 11 个 dormant 任务启动站点静态清单的运行期对照。

本探针在 `probe_natural_boot_tasks.py` 的同一推荐自然启动组合上独立复现：
  - 导出 11 个 dormant 任务（8,12,13,14,15,18,19,22,23,24,25）的入口 / TCB /
    状态字（TCB+8）；
  - 对照 trace 统计入口 PC 与候选启动站点（sta_tsk 字面量站点、starter/wrapper、
    上游分发函数、T24 入链链）的命中次数；
  - 读取 SDRAM 记录链头与 T24 前置门控字，作为静态链的运行期旁证。

口径与边界：
  - 候选站点 0 命中只记为 INFO 观测：本次自然启动没走到，不等于站点无效或已确认；
  - 不注入任务状态 / flag，不写任务控制块；
  - 静态可达性（函数级 call 图）不在本探针内，见 results/analysis/r3_dormant_sites.md。

用法：
    QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
        python3 qemu-fr/tools/probe_r3_dormant_sites.py

退出码：0=PASS，1=FAIL，2=环境/用法错误。
"""

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]

FW = os.environ.get("BIOS", str(REPO / "data" / "B3000111.bin"))
QEMU = os.environ.get("QEMU", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))

TASK_HDR = 0x54BFC
TASK_BASE = 0x54C00
FW_BASE = 0x40000
KERN_BASE = 0x68000000
KERN_LEN = 0xC00
SDRAM_BASE = 0x9F580000
SDRAM_LEN = 0x30000
STATE_DORMANT = 0x10

# 基线（probe_natural_boot_tasks_round2.md 实测）：11 个从未进入入口的 dormant 任务 id
BASELINE_DORMANT = {8, 12, 13, 14, 15, 18, 19, 22, 23, 24, 25}

# 推荐自然启动组合（与 probe_natural_boot_18.sh / probe_natural_boot_tasks.py 一致）
NATURAL_ENV = {
    "D300_DISPATCH": "1",
    "D300_EXPEED_PORTS": "1",
    "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1",
    "D300_DUAL60_STATUS": "0x8C",
}

# 候选站点表：tid -> [(label, pc, evidence_kind)]
# evidence_kind:
#   literal   = sta_tsk 字面量 int #0x40 站点（r4=tid 已静态读出）
#   starter   = 启动封装 / starter 函数入口
#   caller    = 上游调用 / 分发函数入口
#   enqueue   = T24 生产端入链链函数 / 站点
CANDIDATES = {
    8: [
        ("sta_tsk(8) 站点", 0x170866, "literal"),
        ("starter 函数", 0x17066E, "starter"),
        ("上游调用函数(T7 等待/分发)", 0x17525A, "caller"),
    ],
    12: [
        ("表驱动分发器", 0x130B2C, "starter"),
        ("sta_tsk 站点(tid=0x1BD070[0]=12)", 0x130B5E, "literal"),
    ],
    13: [
        ("表驱动分发器", 0x130B2C, "starter"),
        ("sta_tsk 站点(tid=0x1BD070[1]=13)", 0x130B5E, "literal"),
    ],
    14: [
        ("表驱动分发器", 0x130B2C, "starter"),
        ("sta_tsk 站点(tid=0x1BD068[0]=14)", 0x130B8E, "literal"),
    ],
    15: [
        ("表驱动分发器", 0x130B2C, "starter"),
        ("sta_tsk 站点(tid=0x1BD068[1]=15)", 0x130B8E, "literal"),
    ],
    18: [
        ("starter 函数", 0x173038, "starter"),
        ("sta_tsk(18) 站点", 0x17306A, "literal"),
        ("上游调用函数(T8 starter)", 0x17066E, "caller"),
    ],
    19: [
        ("starter 函数", 0x19636A, "starter"),
        ("sta_tsk(19) 站点", 0x1963AE, "literal"),
        ("上游分发函数", 0x1961E0, "caller"),
    ],
    22: [
        ("wrapper 函数", 0x242B8A, "starter"),
        ("sta_tsk(22) 站点", 0x242B92, "literal"),
        ("上游分发函数", 0x1961E0, "caller"),
    ],
    23: [
        ("starter 函数 a", 0x1F4D58, "starter"),
        ("sta_tsk(23) 站点 a", 0x1F4E32, "literal"),
        ("starter 函数 b", 0x1F51EC, "starter"),
        ("sta_tsk(23) 站点 b", 0x1F51FA, "literal"),
        ("starter 函数 c", 0x1F53A8, "starter"),
        ("sta_tsk(23) 站点 c", 0x1F5468, "literal"),
        ("上游分发函数", 0x1F0A10, "caller"),
    ],
    24: [
        ("wrapper 函数", 0x198548, "starter"),
        ("sta_tsk(24) 站点", 0x1985B2, "literal"),
        ("入链链函数 0x198670", 0x198670, "enqueue"),
        ("入链链函数 0x1987F6", 0x1987F6, "enqueue"),
        ("入链链函数 0x19894E", 0x19894E, "enqueue"),
        ("唯一入链站点 0x198B88", 0x198B88, "enqueue"),
        ("wrapper 调用函数(显示管理器)", 0x13832C, "caller"),
        ("wrapper 调用函数 0x1FBB66", 0x1FBB66, "caller"),
    ],
    25: [
        ("starter 函数", 0x195F92, "starter"),
        ("sta_tsk(25) 站点", 0x19600E, "literal"),
        ("上游调用函数 0x14520A", 0x14520A, "caller"),
        ("上游调用函数 0x145910", 0x145910, "caller"),
    ],
}

# T24 记录链头 / 前置门控字（SDRAM 内）
T24_QUEUE_HEADS = [0x9F5A0CC0, 0x9F5A0CE0, 0x9F5A0CE8, 0x9F5A0CF0]
T24_GATE_BYTES = [
    (0x9F5A0D51, "mode ∈{3,2}"),
    (0x9F5A106A, "gate106A"),
    (0x9F5A3110, "gate3110"),
    (0x9F5A0CBC, "gateCBC"),
]

PASSES = []
FAILS = []
INFOS = []


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASSES if cond else FAILS).append(name)


def info(name, detail=""):
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def load_tasks(fw):
    data = open(fw, "rb").read()
    off = TASK_HDR - FW_BASE
    count, stride = struct.unpack_from(">HH", data, off)
    tasks = []
    for i in range(count + 4):
        roff = TASK_BASE - FW_BASE + i * stride
        if roff + stride > len(data):
            break
        w = [struct.unpack_from(">I", data, roff + j * 4)[0] for j in range(7)]
        entry = w[4]
        if entry == 0 or not (0x40000 <= entry < 0x740000):
            break
        tasks.append({
            "tid": i + 1,
            "tcb": w[0],
            "prio": w[1] & 0xFFFF,
            "flags": w[3],
            "entry": entry,
            "stack": w[5],
        })
    return tasks


def parse_trace_pcs(path):
    counts = {}
    if not path or not Path(path).exists():
        return counts
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            parts = ln.split()
            if len(parts) < 2:
                continue
            try:
                pc = int(parts[1], 16)
            except ValueError:
                continue
            counts[pc] = counts.get(pc, 0) + 1
    return counts


def run_qemu(tmp, membase, memlen, tag, steps=10_000_000, trace_limit=3_000_000):
    env = dict(os.environ)
    env.update(NATURAL_ENV)
    mem = str(Path(tmp) / ("%s.bin" % tag))
    trace = str(Path(tmp) / ("%s.tr" % tag))
    log = str(Path(tmp) / ("%s.unimp.log" % tag))
    args = [
        QEMU, "-M", "d300-b", "-bios", FW, "-display", "none", "-nographic",
        "-d", "unimp", "-D", log,
        "-global", "fr-cpu.tick-every=10000",
        "-global", "fr-cpu.dump-at-step=%d" % steps,
        "-global", "fr-cpu.dump-file=%s" % str(Path(tmp) / ("%s.json" % tag)),
        "-global", "fr-cpu.memdump-addr=0x%X" % membase,
        "-global", "fr-cpu.memdump-len=%d" % memlen,
        "-global", "fr-cpu.memdump-file=%s" % mem,
        "-global", "fr-cpu.trace-insn=%d" % trace_limit,
        "-global", "fr-cpu.trace-file=%s" % trace,
    ]
    proc = subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=180)
    return mem, trace, log, proc.returncode


def main():
    ap = argparse.ArgumentParser(description="R3 dormant 任务启动站点运行期对照")
    ap.add_argument("--steps", type=int, default=10_000_000)
    ap.add_argument("--trace-limit", type=int, default=3_000_000)
    a = ap.parse_args()

    if not Path(FW).exists():
        print("FAIL: firmware not found: %s" % FW)
        return 2
    if not Path(QEMU).exists():
        print("FAIL: qemu-system-fr not found: %s" % QEMU)
        return 2

    tasks = load_tasks(FW)
    tmp = tempfile.mkdtemp(prefix="d300_r3_sites_")

    kern, trace, log, rc_kern = run_qemu(tmp, KERN_BASE, KERN_LEN, "kern",
                                         a.steps, a.trace_limit)
    info("qemu rc(kern)", str(rc_kern))
    sdram, _, _, rc_sdram = run_qemu(tmp, SDRAM_BASE, SDRAM_LEN, "sdram",
                                     a.steps, a.trace_limit)
    info("qemu rc(sdram)", str(rc_sdram))

    kdata = open(kern, "rb").read() if Path(kern).exists() else b""
    sdata = open(sdram, "rb").read() if Path(sdram).exists() else b""
    pcs = parse_trace_pcs(trace)

    def k32(addr):
        o = addr - KERN_BASE
        if 0 <= o + 4 <= len(kdata):
            return int.from_bytes(kdata[o:o + 4], "big")
        return None

    def s32(addr):
        o = addr - SDRAM_BASE
        if 0 <= o + 4 <= len(sdata):
            return int.from_bytes(sdata[o:o + 4], "big")
        return None

    def s8(addr):
        o = addr - SDRAM_BASE
        return sdata[o] if 0 <= o < len(sdata) else None

    rows = []
    for t in tasks:
        tcb = t["tcb"]
        state = k32(tcb + 8)
        hit = pcs.get(t["entry"], 0)
        sites = [(lab, pc, pcs.get(pc, 0), kind)
                 for lab, pc, kind in CANDIDATES.get(t["tid"], [])]
        rows.append({**t, "state": state, "hit": hit, "sites": sites})

    dormant = [r for r in rows if r["tid"] in BASELINE_DORMANT]
    dormant_ids = {r["tid"] for r in dormant}

    # ---- 基线一致性断言（可失败比较，不写 TCB / flag）----
    check("29 条任务记录全部解析", len(rows) == 29, "n=%d" % len(rows))
    check("dormant 集合与基线一致", dormant_ids == BASELINE_DORMANT,
          "diff=%s" % sorted(dormant_ids ^ BASELINE_DORMANT))
    bad_state = {r["tid"]: hex(r["state"] or 0)
                 for r in dormant if r["state"] != STATE_DORMANT}
    check("dormant 任务 TCB+8 均为 0x10", not bad_state, "states=%s" % bad_state)
    bad_hit = {r["tid"]: r["hit"] for r in dormant if r["hit"] != 0}
    check("dormant 任务入口均未被进入", not bad_hit, "hits=%s" % bad_hit)

    # ---- INFO 观测：候选站点命中（0 命中不等于站点无效）----
    print()
    hdr = ("id  entry     state     hit  候选站点(标签/地址/命中)")
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        if r["tid"] not in BASELINE_DORMANT:
            continue
        print("%3d  %06X  %08X %4d" % (r["tid"], r["entry"],
                                       r["state"] or 0, r["hit"]))
        for lab, pc, hit, kind in r["sites"]:
            info("  T%-2d [%s] %s 0x%06X 命中=%d" % (r["tid"], kind, lab, pc, hit),
                 "本次自然启动未走到；站点是否有效需真实事件链复核")

    # ---- INFO 观测：T24 记录链头与前置门控字 ----
    print()
    for a in T24_QUEUE_HEADS:
        info("T24 记录链头 0x%06X" % a, "u32=0x%08X" % (s32(a) or 0))
    for a, lab in T24_GATE_BYTES:
        info("T24 前置字 %s 0x%06X" % (lab, a), "u8=0x%02X" % (s8(a) or 0))

    print("\n断言：PASS=%d FAIL=%d  INFO=%d" % (len(PASSES), len(FAILS), len(INFOS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
