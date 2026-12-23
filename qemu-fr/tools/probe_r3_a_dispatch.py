#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r3_a_dispatch.py —— R3：A-CPU 0x44 请求调度模型（D300_A_DISPATCH=1）对
Task 1 / Task 8 唤醒链的实测对比。

背景（KNOWN_ISSUES.md §一.1 与 5a7f04d）：B 侧 d300_b_init 已接
`D300_DISPATCH=1` → `d300_add_disp()`（0x44 写 1 挂 vec 0x3F、写 0 撤销；
0x3F4 写位图 / 0x3FC 读优先级编码器）。本探针在 A 侧 d300_a_init 新增的
默认关闭 `D300_A_DISPATCH=1` 分支上做自然运行 / 诊断注入对比，观察它能否
拉起 Task 1（0x08133A）与协议任务 8（0x0ACC32），以及是否再次跑飞。

场景：
  A  natural_baseline : D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B
                        D300_TIMER_MS=2（dispatch 关，默认行为不变）
  B  natural_dispatch : A + D300_A_DISPATCH=1（0x44 请求调度 + 0x3F4/0x3FC）
  C  diag_inject      : B 之上，自然启动 INJECT_DELAY 秒后经 gdbstub 注入
                        0x3F40C=0x02、0x045A04=0x10（仅诊断，不冒充自然启动）

观察点（地址来自既有静态校准，非本探针猜测）：
  PC 命中：0x08133A Task1 入口；0x082334 / 0x082380 / 0x0823B4 Task1
           触发函数 / 两处 sys_sta_tsk(1,1)；0x0ACC32 Task8 入口。
  RAM 块：0x41844..0x4184F；0x41A56..0x41A64；0x3F8C6..0x3F8CF。
  TCB：0x0459FC（Task1）、0x045A28（相邻块）、0x4699C（Task8）；curr_tcb 0x045980。
  终态：PC / SSP / PS；跑飞判定：PC 落入 RAM 数据区 0x1000..0x7FFFF。

口径：可确定事实用 check() 硬断言；未闭环项只 INFO。诊断注入只写指定字节，
不回写任务状态冒充自然启动。

用法：
    python3 -u qemu-fr/tools/probe_r3_a_dispatch.py [--secs 1.5]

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
QEMU = os.environ.get("QEMU", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
FWA = os.environ.get("FWA", os.path.join(REPO, "data", "A3000111.bin"))

TRACE_LIMIT = 2_000_000
INJECT_DELAY = 0.6          # 场景 C：先自然跑 0.6s 再注入

# 待观察 PC（标签, 地址）
WATCH_PCS = [
    ("task1_entry", 0x08133A),
    ("t1_trigger", 0x082334),
    ("t1_sta_a", 0x082380),
    ("t1_sta_b", 0x0823B4),
    ("task8_entry", 0x0ACC32),
]

# RAM 状态块（标签, 起始, 长度）
RAM_BLOCKS = [
    ("proto_len_41844", 0x41844, 12),
    ("proto_state_41A56", 0x41A56, 15),
    ("cmd_bitmap_3F8C6", 0x3F8C6, 10),
]

# TCB 快照（标签, 起始, 字数）
TCBS = [
    ("task1_tcb_0459FC", 0x0459FC, 8),
    ("adj_block_045A28", 0x045A28, 6),
    ("task8_tcb_4699C", 0x4699C, 6),
]
CURR_TCB = 0x045980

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


def snapshot(g, counts):
    snap = {"hits": {}, "ram": {}, "tcbs": {}, "curr_tcb": None}
    for label, addr in WATCH_PCS:
        snap["hits"][label] = counts.get(addr, 0)
    for label, addr, n in RAM_BLOCKS:
        snap["ram"][label] = list(g.read(addr, n))
    for label, addr, nwords in TCBS:
        words = [pf.read_u32(g, addr + i * 4) for i in range(nwords)]
        snap["tcbs"][label] = words
    snap["curr_tcb"] = pf.read_u32(g, CURR_TCB)
    return snap


def run_scenario(tag, dispatch, inject, run_secs):
    tmp = tempfile.mkdtemp(prefix="r3_a_dispatch_")
    trace = os.path.join(tmp, "trace.tr")
    log = os.path.join(tmp, "qemu.log")
    mon = os.path.join(tmp, "mon.sock")
    port = pnf.free_port()

    env = pnf.base_env(
        D300_A_ADC="1",
        D300_A_TICK="1",
        D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2",
    )
    if dispatch:
        env["D300_A_DISPATCH"] = "1"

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

        injected = {}
        if inject:
            # 先自然跑 INJECT_DELAY 秒；gdbstub 写内存必须在停止态，先 interrupt。
            time.sleep(INJECT_DELAY)
            g.interrupt()
            time.sleep(0.1)
            pf.write_mem(g, 0x3F40C, bytes([0x02]))
            pf.write_u32(g, 0x045A04, 0x10)
            injected["3F40C"] = g.read(0x3F40C, 1)[0]
            injected["045A04"] = pf.read_u32(g, 0x045A04)
            info("%s 诊断注入读回" % tag,
                 "0x3F40C=0x%02x 0x045A04=0x%08x" %
                 (injected["3F40C"], injected["045A04"]))
            g.cont()
            time.sleep(max(0.0, run_secs - INJECT_DELAY))
        else:
            time.sleep(run_secs)

        g.interrupt()
        time.sleep(0.1)
        mtree = hmp.cmd("info mtree")
        regs_txt = hmp.cmd("info registers")
        regs = parse_regs(regs_txt)

        steps, counts, tb = parse_trace(trace)
        snap = snapshot(g, counts)

        req_hits = mtree.count("d300.disp.req")
        prio_hits = mtree.count("d300.disp.prio")
        pc = regs.get("pc")
        runaway = pc is not None and RAM_LO <= pc < RAM_HI

        info("%s 轨迹" % tag, "steps=%d TB(唯一PC)=%d" % (steps, tb))
        info("%s 终态" % tag,
             "PC=%s SSP=%s PS=%s" % (hx(pc), hx(regs.get("ssp")), hx(regs.get("ps"))))
        info("%s 跑飞判定" % tag,
             "PC 落入 RAM 数据区 0x1000..0x7FFFF=%s" % ("是" if runaway else "否"))
        for label, addr in WATCH_PCS:
            info("%s 命中 %s @0x%06X" % (tag, label, addr), "cnt=%d" % snap["hits"][label])
        for label, addr, _ in RAM_BLOCKS:
            info("%s RAM %s @0x%X" % (tag, label, addr),
                 " ".join("%02x" % b for b in snap["ram"][label]))
        for label, _, _ in TCBS:
            info("%s TCB %s" % (tag, label),
                 " ".join("%08x" % w for w in snap["tcbs"][label]))
        info("%s curr_tcb 0x045980" % tag, "0x%08x" % snap["curr_tcb"])

        # ---- 硬断言（可确定事实）----
        check("%s QEMU 实际执行了指令（steps>0）" % tag, steps > 0,
              "steps=%d" % steps)
        check("%s 终态 PC 非 0 / 非 -1" % tag,
              pc is not None and pc not in (0, 0xFFFFFFFF), "pc=%s" % hx(pc))
        if dispatch:
            check("%s 开时 mtree 含 d300.disp.req @0x44" % tag, req_hits == 1,
                  "req_hits=%d" % req_hits)
            check("%s 开时 mtree 含 d300.disp.prio @0x3F4" % tag, prio_hits == 1,
                  "prio_hits=%d" % prio_hits)
        else:
            check("%s 关时 mtree 无 d300.disp.req/prio 窗口" % tag,
                  req_hits == 0 and prio_hits == 0,
                  "req=%d prio=%d" % (req_hits, prio_hits))
        if inject:
            check("%s 注入 0x3F40C=0x02 读回一致" % tag,
                  injected["3F40C"] == 0x02, "readback=0x%02x" % injected["3F40C"])
            check("%s 注入 0x045A04=0x10 读回一致" % tag,
                  injected["045A04"] == 0x10,
                  "readback=0x%08x" % injected["045A04"])

        return {
            "tag": tag, "dispatch": dispatch, "inject": inject,
            "steps": steps, "tb": tb, "hits": snap["hits"],
            "ram": snap["ram"], "tcbs": snap["tcbs"],
            "curr_tcb": snap["curr_tcb"], "regs": regs,
            "runaway_ram": runaway,
            "mtree_req": req_hits, "mtree_prio": prio_hits,
            "trace": trace, "log": log,
        }
    except Exception as e:
        check("%s 执行异常: %s" % (tag, e), False)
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
        # 保留轨迹/日志到 artifacts，便于报告复核
        keep = os.path.join(REPO, "results", "analysis", "artifacts",
                            "r3_a_dispatch", tag)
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
                    help="每个自然场景运行秒数（场景 C 注入前先自然跑 INJECT_DELAY）")
    a = ap.parse_args()

    if not os.path.exists(QEMU):
        print("FAIL  缺少 QEMU: %s" % QEMU, flush=True)
        return 2
    if not os.path.exists(FWA):
        print("FAIL  缺少固件: %s" % FWA, flush=True)
        return 2

    print("INFO  QEMU=%s FWA=%s" % (QEMU, FWA), flush=True)
    results = []
    for tag, dispatch, inject in (
        ("natural_baseline", False, False),
        ("natural_dispatch", True, False),
        ("diag_inject", True, True),
    ):
        print("\n==== %s ====" % tag, flush=True)
        r = run_scenario(tag, dispatch, inject, a.secs)
        if r is not None:
            results.append(r)

    out_dir = os.path.join(REPO, "results", "analysis", "artifacts",
                           "r3_a_dispatch")
    os.makedirs(out_dir, exist_ok=True)
    summary = os.path.join(out_dir, "r3_a_dispatch.json")
    with open(summary, "w", encoding="utf-8") as f:
        json.dump([{k: v for k, v in r.items() if k not in ("trace", "log")}
                   for r in results], f, ensure_ascii=False, indent=2)
    print("\nINFO  JSON 摘要: %s" % summary, flush=True)

    if FAILED:
        print("\nFAIL：%d PASS / %d FAIL" % (len(PASSED), len(FAILED)), flush=True)
        for name, _ in [(n, None) for n in FAILED]:
            print("  - %s" % name, flush=True)
        return 1
    print("\nPASS：%d 项断言通过，%d 条 INFO（未闭环项）" %
          (len(PASSED), len(INFOS)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
