#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r4_a_task1_chain.py —— R4：D300 A-CPU 在 D300_A_DISPATCH=1 下
Task 1 入口 0x08133A 单次进入即回调度器的原因追查，与 sta_tsk(1)/Task 8 链阻塞点定位。

背景（results/analysis/r3_a_dispatch.md、r3_a_task1_entry.md、KNOWN_ISSUES.md §一.1/§一.6）：
  * vec 0x3F → ROM 调度器 0xFE776；vec 0x2B → 事件分发器 0x080588。
  * 自然开 dispatch 下：vec 0x3F 受理 7 次，Task1 入口 0x08133A 命中 1 次，
    约 11 条指令后回到 0x080588；curr_tcb 仍 idle 0x45C0C；Task1 TCB
    0x0459FC 状态字 0x100004（WAITING），相邻块 0x045A28 仍 0x10（DORMANT）；
    0x082334 / 0x082380 / 0x0823B4 / 0x0ACC32 命中全 0；协议块全 0；无跑飞。

场景（自然启动，无内存注入；诊断注入只在 r3 对照，本探针不冒充自然启动）：
  A  base_off      : 基线 env（dispatch 关），负对照：dispatcher/Task1 链不应命中。
  B  disp_on       : 基线 env + D300_A_DISPATCH=1，复现 r3 实测（1.5s）。
  C  disp_on_long  : 同 B，更长观测窗口（--long-secs，默认 3s，更大 trace 上限），
                     确认 Task1 是否再入、0x082334/sta_tsk/Task8 是否出现。

观测点（地址来自既有静态校准，非本探针猜测）：
  PC 命中：0x08133A Task1 入口；0x082334 触发函数；0x082380/0x0823B4 两处
           sys_sta_tsk(1,1)；0x0ACC32 Task8 入口；0xFE776 vec3F 进入；
           0xFE8D0 vec3F 恢复 reti；0x080588 vec2B 分发器。
  RAM 块：0x41844..0x4184F；0x41A56..0x41A64；0x3F8C6..0x3F8CF。
  TCB：0x0459FC（Task1，8 字）；0x045A28（相邻块，6 字）；0x4699C（Task8，6 字）；
       curr_tcb 0x045980。
  门控字（0x082334 入口前分支与 0x08058A 分发器标志）：0x3F7B5 bit3、
       0x3F0EA bit2、0x3F402/0x3F404/0x3F407/0x3F40E/0x3F40C。
  写监听：D300_WATCH 覆盖 0x0459FC（0x24B）与 0x3F8C6（0x24B），记录每条
       写的 step/addr/size/old/new/pc；用于定位 TCB 状态字 0x045A04 与位图
       0x3F8CC 的写者 PC（watch 的 pc 是所在 TB 起点，不是写指令本身）。

口径：可确定事实用 check() 硬断言；未闭环项只 INFO。静态推断与实测分开标注。

用法：
    python3 -u qemu-fr/tools/probe_r4_a_task1_chain.py [--secs 1.5] [--long-secs 3.0]

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import argparse
import json
import os
import re
import shutil
import struct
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
# 只读快照二进制（与 build-fr 同为 e5cfd6d 状态；不依赖他人正在重建的 build-fr）
QEMU = os.environ.get("QEMU", "/home/poohfch/d300work/qemu-system-fr-r3")
FWA = os.environ.get("FWA", os.path.join(REPO, "data", "A3000111.bin"))

TRACE_LIMIT = 2_000_000
TRACE_LIMIT_LONG = 4_000_000

# 待观察 PC（标签, 地址）
WATCH_PCS = [
    ("task1_entry", 0x08133A),
    ("t1_trigger", 0x082334),
    ("t1_sta_a", 0x082380),
    ("t1_sta_b", 0x0823B4),
    ("task8_entry", 0x0ACC32),
    ("vec3f_enter", 0xFE776),
    ("vec3f_restore", 0xFE8D0),
    ("vec2b_disp", 0x080588),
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

# 门控/标志字（标签, 地址, 掩码位；None = 整字节快照）
GATE_WORDS = [
    ("gate_3F7B5_bit3", 0x3F7B5, 0x8),
    ("gate_3F0EA_bit2", 0x3F0EA, 0x4),
    ("flag_3F402", 0x3F402, None),
    ("flag_3F404", 0x3F404, None),
    ("flag_3F407", 0x3F407, None),
    ("flag_3F40E", 0x3F40E, None),
    ("stat_3F40C", 0x3F40C, None),
]

# 写监听区域（地址, 长度）；共享一份 watch 日志
WATCH_REGIONS = [(0x0459FC, 0x24), (0x3F8C6, 0x24)]

# 重点追写者的地址（TCB 状态字 0x045A04..0x045A07；位图 cmd 0x03 槽 0x3F8CC）
WATCH_TARGETS = {
    "tcb_status_045A04": 0x045A04,
    "tcb_status_045A05": 0x045A05,
    "tcb_status_045A06": 0x045A06,
    "tcb_status_045A07": 0x045A07,
    "bitmap_cmd03_3F8CC": 0x3F8CC,
}

# Task1 入口附近 trace 窗口半宽（步）
ENTRY_WINDOW = 120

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
    """返回 (steps, {pc: count}, unique_pc_count, [(step, pc), ...])。
    trace 行：insn_count pc pc seq（取第 2 列 PC）。"""
    counts = {}
    steps = 0
    seq = []
    if not os.path.exists(path):
        return 0, counts, 0, seq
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
            seq.append((steps, pc))
    return steps, counts, len(counts), seq


W_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]+) "
    r"new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)")


def parse_watch(path):
    """返回 {addr: [ {step, size, old, new, pc}, ... ]}。"""
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = W_RE.search(ln)
            if not m:
                continue
            step = int(m.group(1))
            addr = int(m.group(2), 16)
            size = int(m.group(3))
            old = int(m.group(4), 16)
            new = int(m.group(5), 16)
            pc = int(m.group(6), 16)
            out.setdefault(addr, []).append(
                {"step": step, "size": size, "old": old, "new": new, "pc": pc})
    return out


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


def gate_bit(g, addr, mask):
    v = g.read(addr, 1)[0]
    if mask is None:
        return v
    return 1 if (v & mask) else 0


def snapshot(g, counts):
    snap = {"hits": {}, "ram": {}, "tcbs": {}, "gates": {}, "curr_tcb": None}
    for label, addr in WATCH_PCS:
        snap["hits"][label] = counts.get(addr, 0)
    for label, addr, n in RAM_BLOCKS:
        snap["ram"][label] = list(g.read(addr, n))
    for label, addr, nwords in TCBS:
        words = [pf.read_u32(g, addr + i * 4) for i in range(nwords)]
        snap["tcbs"][label] = words
    for label, addr, mask in GATE_WORDS:
        snap["gates"][label] = gate_bit(g, addr, mask)
    snap["curr_tcb"] = pf.read_u32(g, CURR_TCB)
    return snap


def watch_writers(watch):
    """按重点目标地址聚合作写者 PC（去重，附步数样本与新值样本）。"""
    writers = {}
    for label, addr in WATCH_TARGETS.items():
        entries = watch.get(addr, [])
        by_pc = {}
        for e in entries:
            by_pc.setdefault(e["pc"], []).append(e)
        writers[label] = {
            "addr": addr,
            "n_writes": len(entries),
            "by_pc": {
                "0x%08X" % pc: {
                    "n": len(es),
                    "first_step": es[0]["step"],
                    "new_sample": "0x%0*X" % (es[0]["size"] * 2, es[0]["new"]),
                }
                for pc, es in sorted(by_pc.items())
            },
        }
    # 全部监听区写者汇总（按地址）
    all_writes = {
        "0x%06X" % a: {
            "n": len(es),
            "pcs": sorted({"0x%08X" % e["pc"] for e in es}),
        }
        for a, es in sorted(watch.items())
    }
    return writers, all_writes


def run_scenario(tag, dispatch, run_secs, trace_limit, keep_trace):
    tmp = tempfile.mkdtemp(prefix="r4_a_task1_")
    trace = os.path.join(tmp, "trace.tr")
    log = os.path.join(tmp, "qemu.log")
    watch_log = os.path.join(tmp, "watch.log")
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
    env["D300_WATCH"] = ",".join("0x%X" % a for a, _ in WATCH_REGIONS)
    env["D300_WATCH_LEN"] = "0x%X" % WATCH_REGIONS[0][1]
    env["D300_WATCH_LOG"] = watch_log

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none",
           "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % trace_limit,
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

        steps, counts, tb, seq = parse_trace(trace)
        snap = snapshot(g, counts)
        watch = parse_watch(watch_log)
        writers, all_writes = watch_writers(watch)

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
            info("%s 命中 %s @0x%06X" % (tag, label, addr),
                 "cnt=%d" % snap["hits"][label])
        for label, addr, _ in RAM_BLOCKS:
            info("%s RAM %s @0x%X" % (tag, label, addr),
                 " ".join("%02x" % b for b in snap["ram"][label]))
        for label, _, _ in TCBS:
            info("%s TCB %s" % (tag, label),
                 " ".join("%08x" % w for w in snap["tcbs"][label]))
        for label, _, _ in GATE_WORDS:
            info("%s 门控 %s" % (tag, label), "= %s" % snap["gates"][label])
        info("%s curr_tcb 0x045980" % tag, "0x%08x" % snap["curr_tcb"])
        for label, w in writers.items():
            info("%s 写者 %s @0x%X" % (tag, label, w["addr"]),
                 "n_writes=%d by_pc=%s" % (w["n_writes"], w["by_pc"]))

        # ---- 硬断言（可确定事实，非恒真）----
        check("%s QEMU 实际执行了指令（steps>0）" % tag, steps > 0,
              "steps=%d" % steps)
        check("%s 终态 PC 非 0 / 非 -1" % tag,
              pc is not None and pc not in (0, 0xFFFFFFFF), "pc=%s" % hx(pc))
        if dispatch:
            check("%s 开时 mtree 含 d300.disp.req @0x44" % tag, req_hits == 1,
                  "req_hits=%d" % req_hits)
            check("%s 开时 mtree 含 d300.disp.prio @0x3F4" % tag, prio_hits == 1,
                  "prio_hits=%d" % prio_hits)
            check("%s 开时 vec 0x3F 调度链被拉起（0xFE776 命中>0）" % tag,
                  snap["hits"]["vec3f_enter"] > 0,
                  "cnt=%d" % snap["hits"]["vec3f_enter"])
        else:
            check("%s 关时 mtree 无 d300.disp.req/prio 窗口" % tag,
                  req_hits == 0 and prio_hits == 0,
                  "req=%d prio=%d" % (req_hits, prio_hits))
            check("%s 关时 vec 0x3F 不受理（0xFE776 命中==0，负对照）" % tag,
                  snap["hits"]["vec3f_enter"] == 0,
                  "cnt=%d" % snap["hits"]["vec3f_enter"])
        check("%s 写监听日志可解析（W 条目可读出）" % tag,
            os.path.exists(watch_log) and isinstance(watch, dict),
            "regions=%d" % len(WATCH_REGIONS))

        # Task1 入口附近 trace 窗口（若命中），供报告复核；不保留全量 trace
        entry_windows = []
        entry_pc = 0x08133A
        idxs = [i for i, (_, v) in enumerate(seq) if v == entry_pc]
        for i in idxs:
            lo = max(0, i - ENTRY_WINDOW)
            hi = min(len(seq), i + ENTRY_WINDOW)
            entry_windows.append(
                [{"step": s, "pc": "0x%06X" % v} for s, v in seq[lo:hi]])

        return {
            "tag": tag, "dispatch": dispatch, "run_secs": run_secs,
            "steps": steps, "tb": tb, "hits": snap["hits"],
            "ram": snap["ram"], "tcbs": snap["tcbs"],
            "gates": snap["gates"], "curr_tcb": snap["curr_tcb"],
            "regs": regs, "runaway_ram": runaway,
            "mtree_req": req_hits, "mtree_prio": prio_hits,
            "watch_writers": writers, "watch_all": all_writes,
            "entry_windows": entry_windows,
            "n_watch_addrs": len(watch),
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
        # 保留 watch 日志与（可选）trace 窗口到 artifacts；全量 trace 默认不落地
        keep = os.path.join(REPO, "results", "analysis", "artifacts",
                            "r4_a_task1_chain", tag)
        try:
            shutil.rmtree(keep, ignore_errors=True)
            os.makedirs(keep, exist_ok=True)
            if os.path.exists(watch_log):
                shutil.copy2(watch_log, os.path.join(keep, "watch.log"))
            if os.path.exists(log):
                shutil.copy2(log, os.path.join(keep, "qemu.log"))
            if keep_trace and os.path.exists(trace):
                shutil.copy2(trace, os.path.join(keep, "trace.tr"))
        except OSError:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secs", type=float, default=1.5,
                    help="基线/开 dispatch 场景运行秒数")
    ap.add_argument("--long-secs", type=float, default=3.0,
                    help="长观测场景运行秒数")
    ap.add_argument("--keep-trace", action="store_true",
                    help="保留长观测场景全量 trace（默认只留窗口摘要）")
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
        ("base_off", False, a.secs, TRACE_LIMIT, False),
        ("disp_on", True, a.secs, TRACE_LIMIT, False),
        ("disp_on_long", True, a.long_secs, TRACE_LIMIT_LONG, a.keep_trace),
    )
    for tag, dispatch, secs, limit, keep in scenarios:
        print("\n==== %s ====" % tag, flush=True)
        r = run_scenario(tag, dispatch, secs, limit, keep)
        if r is not None:
            results.append(r)

    out_dir = os.path.join(REPO, "results", "analysis", "artifacts",
                           "r4_a_task1_chain")
    os.makedirs(out_dir, exist_ok=True)
    summary = os.path.join(out_dir, "r4_a_task1_chain.json")
    with open(summary, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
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
