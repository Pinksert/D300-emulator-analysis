#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r5_a_vec13.py —— R5：A-CPU vec 0x13/0x14/0x19/0x1A 通道中断来源与模型可达性核对。

背景（KNOWN_ISSUES.md §一.1、results/analysis/r4_a_task8.md、r3_a_dispatch.md）：
  两套通道回调表经 vec 0x13/0x14（表 0x3F028/0x3F02C，门控端口 0x41/0x43）与
  vec 0x19/0x1A（表 0x3F040/0x3F044，门控端口 0x56/0x57）分发；注册助手
  0x0AD58E / 0x0AD67C；回调 0x0ACBDA / 0x0ACAFE；空表跳板落默认桩 0x081336。

本探针分两层：
  【静态，不依赖 QEMU】读 A 镜像 ROM 向量槽，核对四个 vec 的跳板入口与回调槽地址；
    回调槽在 RAM 段，镜像内应为 0（注册代码尚未运行）。
  【动态诊断，只读快照 qemu-system-fr-r4】在 D300_A_TICK=1 下把 D300_TIMER_VEC
    分别拨到 0x13/0x14/0x19/0x1A（单通道、D300_TIMER_MS=1），观测：
      - 模型是否受理该 vec（日志「受理中断 vec=0xNN」/ FR-A-TICK 记录）；
      - 跳板 0x080A54/0x080A86/0x080B78/0x080BA6 是否命中；
      - 空表时是否落默认桩 0x081336；回调 0x0ACBDA/0x0ACAFE 是否保持 0 命中。
    负对照：关 TICK / 基线 vec 0x2B 时，目标 vec 受理计数与回调命中均为 0。

口径：可确定事实用 check() 硬断言；未闭环项只 INFO。诊断场景是模型刺激/诊断实验，
不冒充自然启动；「向量能进」与「回调表非空才有意义」分开记录。

用法：
    python3 -u qemu-fr/tools/probe_r5_a_vec13.py [--secs 1.5]

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件（静态核对仍会先跑）。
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
QEMU = os.environ.get("QEMU",
                       "/home/poohfch/d300work/qemu-system-fr-r4")
FWA = os.environ.get("FWA", os.path.join(REPO, "data", "A3000111.bin"))
FW_BASE = 0x080000
TBR = 0xFFC00

TRACE_LIMIT = 2_000_000

# vec -> (跳板入口, 回调槽, 注册助手, 门控端口, 回调)
TARGETS = [
    {"vec": 0x13, "stub": 0x080A54, "slot": 0x3F028,
     "helper": 0x0AD58E, "ports": "0x41/0x43", "cb": 0x0ACBDA},
    {"vec": 0x14, "stub": 0x080A86, "slot": 0x3F02C,
     "helper": 0x0AD58E, "ports": "0x41/0x43", "cb": 0x0ACBDA},
    {"vec": 0x19, "stub": 0x080B78, "slot": 0x3F040,
     "helper": 0x0AD67C, "ports": "0x56/0x57", "cb": 0x0ACAFE},
    {"vec": 0x1A, "stub": 0x080BA6, "slot": 0x3F044,
     "helper": 0x0AD67C, "ports": "0x56/0x57", "cb": 0x0ACAFE},
]
DEFAULT_STUB = 0x081336
CB_PCS = [("cb_acbda", 0x0ACBDA), ("cb_acafe", 0x0ACAFE)]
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


# ---------------------------------------------------------------- 静态核对
def static_checks():
    """不依赖 QEMU：ROM 向量槽入口 + RAM 回调槽镜像值。"""
    fw_ok = os.path.exists(FWA)
    check("静态：固件镜像存在", fw_ok, FWA)
    if not fw_ok:
        return None
    data = open(FWA, "rb").read()
    out = {"rom_slots": {}, "ram_slots": {}}
    for t in TARGETS:
        vec = t["vec"]
        slot_rom = TBR + (255 - vec) * 4
        off = slot_rom - FW_BASE
        entry = struct.unpack_from(">I", data, off)[0] if 0 <= off + 4 <= len(data) else 0
        off_slot = t["slot"] - FW_BASE
        ram_val = (struct.unpack_from(">I", data, off_slot)[0]
                   if 0 <= off_slot + 4 <= len(data) else None)
        out["rom_slots"]["0x%02X" % vec] = {"slot": slot_rom, "entry": entry,
                                            "expected": t["stub"]}
        out["ram_slots"]["0x%02X" % vec] = {"slot": t["slot"], "value": ram_val}
        check("静态：vec 0x%02X 槽 0x%06X 跳板=0x%06X" % (vec, slot_rom, t["stub"]),
              entry == t["stub"], "实得 0x%06X" % entry)
        if ram_val is not None:
            check("静态：回调槽 0x%06X 镜像内为 0（注册未运行）" % t["slot"],
                  ram_val == 0, "实得 0x%08X" % ram_val)
            info("静态：vec 0x%02X 回调槽 0x%06X=0x%08X" % (vec, t["slot"], ram_val))
    return out


# ---------------------------------------------------------------- 动态解析
def parse_trace(path):
    counts, steps = {}, 0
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
    accepted, ticks = {}, {}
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


def run_scenario(tag, timer_vec, tick_on, run_secs, diagnostic=False):
    tmp = tempfile.mkdtemp(prefix="r5_a_vec13_")
    trace = os.path.join(tmp, "trace.tr")
    log = os.path.join(tmp, "qemu.log")
    mon = os.path.join(tmp, "mon.sock")
    port = pnf.free_port()

    env = pnf.base_env(D300_A_ADC="1", D300_A_UART="1", D300_TIMER_MS="1")
    if tick_on:
        env["D300_A_TICK"] = "1"
        env["D300_TIMER_VEC"] = "0x%02X" % timer_vec
    else:
        env.pop("D300_A_TICK", None)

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
        regs = parse_regs(hmp.cmd("info registers"))
        steps, counts, tb = parse_trace(trace)
        accepted, ticks = parse_log_vects(log)

        pc = regs.get("pc")
        runaway = pc is not None and RAM_LO <= pc < RAM_HI

        stub_hits = {("0x%02X" % t["vec"]): counts.get(t["stub"], 0) for t in TARGETS}
        default_hits = counts.get(DEFAULT_STUB, 0)
        cb_hits = {label: counts.get(addr, 0) for label, addr in CB_PCS}
        slot_vals = {("0x%02X" % t["vec"]): pf.read_u32(g, t["slot"])
                     for t in TARGETS}

        diag_tag = "诊断" if diagnostic else "自然/对照"
        info("%s[%s] 轨迹" % (diag_tag, tag),
             "steps=%d TB(唯一PC)=%d" % (steps, tb))
        info("%s[%s] 终态" % (diag_tag, tag),
             "PC=%s SSP=%s PS=%s" % (hx(pc), hx(regs.get("ssp")), hx(regs.get("ps"))))
        info("%s[%s] 跑飞判定" % (diag_tag, tag),
             "PC 落入 RAM 数据区=%s" % ("是" if runaway else "否"))
        info("%s[%s] 受理中断 vec" % (diag_tag, tag),
             " ".join("0x%02X=%d" % (v, n) for v, n in sorted(accepted.items())) or "无")
        info("%s[%s] TICK 替身 vec" % (diag_tag, tag),
             " ".join("0x%02X=%d" % (v, n) for v, n in sorted(ticks.items())) or "无")
        info("%s[%s] 跳板命中" % (diag_tag, tag),
             " ".join("%s=%d" % (k, n) for k, n in stub_hits.items()))
        info("%s[%s] 默认桩 0x081336 命中" % (diag_tag, tag), "cnt=%d" % default_hits)
        info("%s[%s] 回调命中" % (diag_tag, tag),
             " ".join("%s=%d" % (k, n) for k, n in cb_hits.items()))
        info("%s[%s] 回调槽值" % (diag_tag, tag),
             " ".join("%s=0x%08X" % (k, v) for k, v in slot_vals.items()))

        check("%s[%s] QEMU 实际执行了指令（steps>0）" % (diag_tag, tag),
              steps > 0, "steps=%d" % steps)
        check("%s[%s] 终态 PC 非 0 / 非 -1" % (diag_tag, tag),
              pc is not None and pc not in (0, 0xFFFFFFFF), "pc=%s" % hx(pc))

        if diagnostic:
            # 模型能力：D300_TIMER_VEC 旋钮透传任意 vec（源码 strtoul 无白名单）。
            check("%s[%s] 模型受理被拨到的 vec 0x%02X" % (diag_tag, tag, timer_vec),
                  accepted.get(timer_vec, 0) > 0 or ticks.get(timer_vec, 0) > 0,
                  "accepted=%d tick=%d" % (accepted.get(timer_vec, 0),
                                           ticks.get(timer_vec, 0)))
            # 空表：回调必须保持 0；跳板/默认桩是否命中记 INFO（受 I 位/ILM 时序影响）。
            check("%s[%s] 空表下回调 0x0ACBDA/0x0ACAFE 保持 0 命中" % (diag_tag, tag),
                  all(n == 0 for n in cb_hits.values()),
                  " ".join("%s=%d" % (k, n) for k, n in cb_hits.items()))
        else:
            # 负对照：不开目标 vec 时，四个目标 vec 受理与回调均为 0。
            target_acc = sum(accepted.get(t["vec"], 0) for t in TARGETS)
            check("%s[%s] 负对照：目标 vec 受理计数=0" % (diag_tag, tag),
                  target_acc == 0, "target_acc=%d" % target_acc)
            check("%s[%s] 负对照：回调 0 命中" % (diag_tag, tag),
                  all(n == 0 for n in cb_hits.values()),
                  " ".join("%s=%d" % (k, n) for k, n in cb_hits.items()))

        return {"tag": tag, "diagnostic": diagnostic, "timer_vec": timer_vec,
                "tick_on": tick_on, "steps": steps, "tb": tb,
                "accepted": {("0x%02X" % k): v for k, v in accepted.items()},
                "tick_vec": {("0x%02X" % k): v for k, v in ticks.items()},
                "stub_hits": stub_hits, "default_hits": default_hits,
                "cb_hits": cb_hits, "slot_vals": slot_vals,
                "regs": regs, "runaway_ram": runaway,
                "trace": trace, "log": log}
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
                            "r5_a_vec13", tag)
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
                    help="每个场景运行秒数")
    a = ap.parse_args()

    static = static_checks()

    if not os.path.exists(QEMU):
        print("INFO  缺少只读快照 QEMU：%s（动态场景跳过；静态核对已完成）" % QEMU,
              flush=True)
        return 2
    if not os.path.exists(FWA):
        print("FAIL  缺少固件: %s" % FWA, flush=True)
        return 2

    print("INFO  QEMU=%s FWA=%s" % (QEMU, FWA), flush=True)
    results = []
    # (tag, timer_vec, tick_on, diagnostic)
    scenarios = [
        ("neg_off",   0x2B, False, False),   # 关 TICK：负对照
        ("nat_2b",    0x2B, True,  False),   # 既有基线替身 vec 0x2B
        ("diag_13",   0x13, True,  True),
        ("diag_14",   0x14, True,  True),
        ("diag_19",   0x19, True,  True),
        ("diag_1A",   0x1A, True,  True),
    ]
    for tag, vec, tick_on, diag in scenarios:
        print("\n==== %s ====" % tag, flush=True)
        r = run_scenario(tag, vec, tick_on, a.secs, diag)
        if r is not None:
            results.append(r)

    out_dir = os.path.join(REPO, "results", "analysis", "artifacts",
                           "r5_a_vec13")
    os.makedirs(out_dir, exist_ok=True)
    summary = os.path.join(out_dir, "r5_a_vec13.json")
    payload = {"static": static,
               "scenarios": [{k: v for k, v in r.items()
                              if k not in ("trace", "log")} for r in results]}
    with open(summary, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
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
