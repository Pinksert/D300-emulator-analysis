#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r4_a_task8.py —— R4：A 协议任务 8（0x0ACC32）创建/唤醒链自然启动定位。

背景（KNOWN_ISSUES.md §一.1、results/analysis/r3_a_dispatch.md、r3_a_task1_entry.md）：
  Task 8 入口 0x0ACC32（任务表 0xFE0E4，TCB 0x4699C，自然运行全 0）；
  RX ISR 0x0AD28E 在 0xAD396/0xAD3FC 调 sys_wup_tsk(8)；
  sys_sta_tsk(8,0) 位于 0x0ACB28（回调 0x0ACAFE 内）与 0x0ACC12（回调 0x0ACBDA 内）；
  回调 0x0ACAFE 经 0x3F040 表由 vec 0x19 分发，0x0ACBDA 经 0x3F028/0x3F02C 表由
  vec 0x13/0x14 分发（静态见 r4_a_task8.md §2）。本探针在自然启动的几组 env 组合下
  核对链上各 PC 命中、寄存器/位图取值与 TCB 状态，并给开/关 dispatch 对照。

场景（全部自然启动；诊断场景只翻已有 env 旋钮，不注入帧、不写任务状态冒充自然）：
  nat_base    D300_A_TICK=1 D300_A_UART=1 D300_A_ADC=1
              D300_TIMER_VEC=0x2B D300_TIMER_MS=2（dispatch 关、tick2 关）
  nat_dispatch nat_base + D300_A_DISPATCH=1（0x44 请求调度，vec 0x3F）
  nat_tick2   nat_base + D300_A_TICK2=1（第二周期替身，vec 0x3F）
  nat_full    nat_base + D300_A_DISPATCH=1 + D300_A_TICK2=1
  diag_uart3  nat_base + D300_A_UART3=1 D300_A_UART3_IRQ=1（vec 0x24；无对端帧）

观察点（地址来自既有静态校准，非本探针猜测）：
  PC：0x0ACAFE / 0x0ACBDA / 0x0ACB28 / 0x0ACC12 / 0x0AD1F2 / 0x0AD4CC /
      0x0AD4F2 / 0x0AD28E / 0x0ACC32。
  RAM：0x41A57（1B）、0x41A5F（1B）、0x3F8C6..0x3F8CF（10B 待发命令位图）。
  TCB：0x4699C（Task 8，6 u32）。

口径：可确定事实用 check() 硬断言；未闭环项只 INFO。诊断场景不与自然场景混算。

用法：
    python3 -u qemu-fr/tools/probe_r4_a_task8.py [--secs 1.5]

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import probe_natural_fat32 as pnf   # noqa: E402
import probe_fw_update_full as pf   # noqa: E402

REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU",
                       "/home/poohfch/d300work/qemu-system-fr-r3")
FWA = os.environ.get("FWA", os.path.join(REPO, "data", "A3000111.bin"))

TRACE_LIMIT = 2_000_000

# 待观察 PC（标签, 地址）
WATCH_PCS = [
    ("cb_acafe", 0x0ACAFE),
    ("cb_acbda", 0x0ACBDA),
    ("sta_tsk_a", 0x0ACB28),
    ("sta_tsk_b", 0x0ACC12),
    ("reg_acbda_ad112", 0x0AD1F2),
    ("func_ad4cc", 0x0AD4CC),
    ("ad4f2", 0x0AD4F2),
    ("rx_isr_ad28e", 0x0AD28E),
    ("task8_entry", 0x0ACC32),
]

# RAM 状态块（标签, 起始, 长度）
RAM_BLOCKS = [
    ("reg_41A57", 0x41A57, 1),
    ("reg_41A5F", 0x41A5F, 1),
    ("bitmap_3F8C6", 0x3F8C6, 10),
]

# TCB 快照（标签, 起始, 字数）
TCBS = [
    ("task8_tcb_4699C", 0x4699C, 6),
]

# RAM 数据区（跑飞可疑区间；ROM=0x80000+，RealOS ROM=0xFE000..0xFF000）
RAM_LO, RAM_HI = 0x1000, 0x7FFFF

PASSED = []
FAILED = []
INFOS = []


def check(name, cond, detail=""):
    print("%s  %-66s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASSED if cond else FAILED).append(name)


def info(name, detail=""):
    print("INFO  %-66s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def hx(v):
    return hex(v) if isinstance(v, int) else str(v)


def parse_trace(path):
    """返回 (steps, {pc: count}, unique_pc_count)。trace 行：insn_count pc pc seq。"""
    counts = {}
    steps = 0
    if not os.path.exists(path):
        return 0, counts, 0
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
            steps += 1
    return steps, counts, len(counts)


def parse_regs(text):
    out = {}
    m = re.search(r"PC=([0-9a-fA-F]+)", text)
    if m:
        out["pc"] = int(m.group(1), 16)
    m = re.search(r"PS=([0-9a-fA-F]+)", text)
    if m:
        out["ps"] = int(m.group(1), 16)
    m = re.search(r"SSP=([0-9a-fA-F]+)", text)
    if m:
        out["ssp"] = int(m.group(1), 16)
    return out


def parse_log_vects(log_path):
    """统计 qemu.log 中“受理中断 vec=0xNN”与 FR-A-TICK vec 次数。"""
    accepted = {}
    ticks = {}
    if not os.path.exists(log_path):
        return accepted, ticks
    with open(log_path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+)", ln)
            if m:
                v = int(m.group(1), 16)
                accepted[v] = accepted.get(v, 0) + 1
                continue
            m = re.search(r"FR-A-TICK: vec=0x([0-9A-Fa-f]+)", ln)
            if m:
                v = int(m.group(1), 16)
                ticks[v] = ticks.get(v, 0) + 1
    return accepted, ticks


def snapshot(g, counts):
    snap = {"hits": {}, "ram": {}, "tcbs": {}}
    for label, addr in WATCH_PCS:
        snap["hits"][label] = counts.get(addr, 0)
    for label, addr, n in RAM_BLOCKS:
        snap["ram"][label] = list(g.read(addr, n))
    for label, addr, nwords in TCBS:
        words = [pf.read_u32(g, addr + i * 4) for i in range(nwords)]
        snap["tcbs"][label] = words
    return snap


def run_scenario(tag, dispatch, tick2, uart3irq, run_secs, diagnostic=False):
    tmp = tempfile.mkdtemp(prefix="r4_a_task8_")
    trace = os.path.join(tmp, "trace.tr")
    log = os.path.join(tmp, "qemu.log")
    mon = os.path.join(tmp, "mon.sock")
    port = pnf.free_port()

    env = pnf.base_env(
        D300_A_ADC="1",
        D300_A_TICK="1",
        D300_A_UART="1",
        D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2",
    )
    if dispatch:
        env["D300_A_DISPATCH"] = "1"
    if tick2:
        env["D300_A_TICK2"] = "1"
    if uart3irq:
        env["D300_A_UART3"] = "1"
        env["D300_A_UART3_IRQ"] = "1"

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none",
           "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace]

    p = g = None
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        g = pnf.Gdb(port)
        hmp = pf.Hmp(mon)
        g.cont()
        time.sleep(run_secs)

        g.interrupt()
        time.sleep(0.1)
        mtree = hmp.cmd("info mtree")
        regs_txt = hmp.cmd("info registers")
        regs = parse_regs(regs_txt)

        steps, counts, tb = parse_trace(trace)
        snap = snapshot(g, counts)
        accepted, ticks = parse_log_vects(log)

        req_hits = mtree.count("d300.disp.req")
        prio_hits = mtree.count("d300.disp.prio")
        pc = regs.get("pc")
        runaway = pc is not None and RAM_LO <= pc < RAM_HI

        diag_tag = "诊断" if diagnostic else "自然"
        info("%s[%s] 轨迹" % (diag_tag, tag),
             "steps=%d TB(唯一PC)=%d" % (steps, tb))
        info("%s[%s] 终态" % (diag_tag, tag),
             "PC=%s SSP=%s PS=%s" % (hx(pc), hx(regs.get("ssp")), hx(regs.get("ps"))))
        info("%s[%s] 跑飞判定" % (diag_tag, tag),
             "PC 落入 RAM 数据区 0x1000..0x7FFFF=%s" % ("是" if runaway else "否"))
        info("%s[%s] 受理中断 vec 计数" % (diag_tag, tag),
             " ".join("0x%02X=%d" % (v, n) for v, n in sorted(accepted.items()))
             or "无")
        info("%s[%s] TICK 替身 vec 计数" % (diag_tag, tag),
             " ".join("0x%02X=%d" % (v, n) for v, n in sorted(ticks.items())) or "无")
        for label, addr in WATCH_PCS:
            info("%s[%s] 命中 %s @0x%06X" % (diag_tag, tag, label, addr),
                 "cnt=%d" % snap["hits"][label])
        for label, addr, _ in RAM_BLOCKS:
            info("%s[%s] RAM %s @0x%X" % (diag_tag, tag, label, addr),
                 " ".join("%02x" % b for b in snap["ram"][label]))
        for label, _, _ in TCBS:
            info("%s[%s] TCB %s" % (diag_tag, tag, label),
                 " ".join("%08x" % w for w in snap["tcbs"][label]))

        # ---- 硬断言（可确定事实）----
        check("%s[%s] QEMU 实际执行了指令（steps>0）" % (diag_tag, tag),
              steps > 0, "steps=%d" % steps)
        check("%s[%s] 终态 PC 非 0 / 非 -1" % (diag_tag, tag),
              pc is not None and pc not in (0, 0xFFFFFFFF), "pc=%s" % hx(pc))
        if dispatch:
            check("%s[%s] 开时 mtree 含 d300.disp.req @0x44" % (diag_tag, tag),
                  req_hits == 1, "req_hits=%d" % req_hits)
            check("%s[%s] 开时 mtree 含 d300.disp.prio @0x3F4" % (diag_tag, tag),
                  prio_hits == 1, "prio_hits=%d" % prio_hits)
        else:
            check("%s[%s] 关时 mtree 无 d300.disp.req/prio 窗口" % (diag_tag, tag),
                  req_hits == 0 and prio_hits == 0,
                  "req=%d prio=%d" % (req_hits, prio_hits))
        # 负对照：自然基线无 RX 刺激时，RX ISR 与 Task8 入口应保持 0 命中。
        if not diagnostic and not dispatch and not tick2:
            check("%s[%s] 负对照：RX ISR 0x0AD28E 自然无帧=0 命中" % (diag_tag, tag),
                  snap["hits"]["rx_isr_ad28e"] == 0,
                  "cnt=%d" % snap["hits"]["rx_isr_ad28e"])
            check("%s[%s] 负对照：Task8 入口 0x0ACC32 自然未进入" % (diag_tag, tag),
                  snap["hits"]["task8_entry"] == 0,
                  "cnt=%d" % snap["hits"]["task8_entry"])
            tcb_zero = all(w == 0 for w in snap["tcbs"]["task8_tcb_4699C"])
            check("%s[%s] 负对照：Task8 TCB 0x4699C 全 0" % (diag_tag, tag),
                  tcb_zero,
                  " ".join("%08x" % w for w in snap["tcbs"]["task8_tcb_4699C"]))

        return {
            "tag": tag, "diagnostic": diagnostic,
            "dispatch": dispatch, "tick2": tick2, "uart3irq": uart3irq,
            "steps": steps, "tb": tb, "hits": snap["hits"],
            "ram": snap["ram"], "tcbs": snap["tcbs"], "regs": regs,
            "runaway_ram": runaway,
            "accepted_vec": {("0x%02X" % k): v for k, v in accepted.items()},
            "tick_vec": {("0x%02X" % k): v for k, v in ticks.items()},
            "mtree_req": req_hits, "mtree_prio": prio_hits,
            "trace": trace, "log": log,
        }
    except Exception as e:
        check("%s[%s] 执行异常: %s" % (tag, e), False)
        return None
    finally:
        if g is not None:
            g.close()
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()
        keep = os.path.join(REPO, "results", "analysis", "artifacts",
                            "r4_a_task8", tag)
        try:
            shutil.rmtree(keep, ignore_errors=True)
            os.makedirs(keep, exist_ok=True)
            if os.path.exists(trace):
                shutil.copy2(trace, os.path.join(keep, "trace.tr"))
            if os.path.exists(log):
                shutil.copy2(log, os.path.join(keep, "qemu.log"))
        except OSError:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secs", type=float, default=1.5,
                    help="每个场景自然运行秒数")
    a = ap.parse_args()

    if not os.path.exists(QEMU):
        print("FAIL  缺少 QEMU: %s" % QEMU, flush=True)
        return 2
    if not os.path.exists(FWA):
        print("FAIL  缺少固件: %s" % FWA, flush=True)
        return 2

    print("INFO  QEMU=%s FWA=%s" % (QEMU, FWA), flush=True)
    results = []
    scenarios = (
        ("nat_base",    False, False, False, False),
        ("nat_dispatch", True, False, False, False),
        ("nat_tick2",   False, True, False, False),
        ("nat_full",    True,  True, False, False),
        ("diag_uart3",  False, False, True, True),
    )
    for tag, dispatch, tick2, uart3irq, diagnostic in scenarios:
        print("\n==== %s ====" % tag, flush=True)
        r = run_scenario(tag, dispatch, tick2, uart3irq, a.secs, diagnostic)
        if r is not None:
            results.append(r)

    out_dir = os.path.join(REPO, "results", "analysis", "artifacts",
                           "r4_a_task8")
    os.makedirs(out_dir, exist_ok=True)
    summary = os.path.join(out_dir, "r4_a_task8.json")
    with open(summary, "w", encoding="utf-8") as f:
        json.dump([{k: v for k, v in r.items() if k not in ("trace", "log")}
                   for r in results], f, ensure_ascii=False, indent=2)
    print("\nINFO  JSON 摘要: %s" % summary, flush=True)

    if FAILED:
        print("\nFAIL：%d PASS / %d FAIL" % (len(PASSED), len(FAILED)), flush=True)
        for name in FAILED:
            print("  - %s" % name, flush=True)
        return 1
    print("\nPASS：%d 项断言通过，%d 条 INFO（未闭环项）" %
          (len(PASSED), len(INFOS)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
