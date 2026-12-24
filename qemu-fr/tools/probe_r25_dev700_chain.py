#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r25_dev700_chain.py — Round 25 工作包 B（tag=dev700_chain）。

链路定位：B 侧 0x40070000（vec 0x37/0x38，D300_B_DEV700）完成中断 →
helper 0x4049E → 锚块 0x9F59EF50/70/B0 → tid8 启动（0x170672 / sta_tsk(8)）→
GP 收帧循环 0x1641B0/0x1641C4 的阻塞点。

口径（与 R22/R23/R24 一致）：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，TBR 0xEFC00，大端）；
    探针不向 RAM/flag 强写；gdbstub 全程只读快照，不挂内核 RAM watchpoint。
  * 静态 ROM 可证 → check；观测/零命中 → info；动态不可用 → PENDING，不计 FAIL。
  * trace 必须确认 steps < limit 未截断后才写"零命中"结论。
  * 诊断注入用例（inj37/inj38）走既有 inject-vec 口，属人为激励，观测只记 INFO，
    不作为自然启动/真机行为证明。

用法：
  D300_QEMU=/path/to/qemu-system-fr python3 probe_r25_dev700_chain.py [--keep]
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))
from fr_emu import TABLE, sx  # noqa: E402

import probe_natural_fat32 as pnf  # noqa: E402

FW = REPO / "data" / "B3000112.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r25_dev700_chain"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r25_dev700_chain"))
BASE = 0x40000
TRACE_LIMIT = 15_000_000

TBR = 0xEFC00
TCB_T8 = 0x68000270
EE68 = 0x9F59EE68
EE64 = 0x9F59EE64
A106B = 0x9F5A106B
ANCHOR = 0x9F59EF50
ANCHOR70 = 0x9F59EF70
ANCHORB0 = 0x9F59EFB0
GATE5AB0 = 0x9F595AB0
STATE_BLOCK = 0x65000000
STATE184 = 0x65000184
ICR37 = 0x467
ICR38 = 0x468

SITES = {
    "vec37_isr_0x172E9E": 0x172E9E,
    "vec38_isr_0x172F2A": 0x172F2A,
    "helper_0x4049E": 0x4049E,
    "setup_func_0x170672": 0x170672,
    "cleanup_func_0x170882": 0x170882,
    "sta_tsk8_0x170866": 0x170866,
    "ter_tsk8_0x1708F6": 0x1708F6,
    "tid8_entry_0x170A64": 0x170A64,
    "frame_loop_A_0x1641B0": 0x1641B0,
    "frame_loop_top_0x1641C4": 0x1641C4,
    "frame_loop_B_0x17383C": 0x17383C,
    "isr37_helper_chain_0x172E42": 0x172E42,
    "isr37_report_0x172D12": 0x172D12,
    "isr38_helper_chain_0x172E70": 0x172E70,
}

GATES = {
    "EE68": EE68,
    "EE64": EE64,
    "A106B": A106B,
    "anchor_0x9F59EF50": ANCHOR,
    "anchor70_0x9F59EF70": ANCHOR70,
    "anchorB0_0x9F59EFB0": ANCHORB0,
    "gate5AB0": GATE5AB0,
    "dp4F": 0x4F,
    "dp482": 0x482,
    "sb00_0x65000000": STATE_BLOCK,
    "sb184_0x65000184": STATE184,
}

PASS, FAIL, INFOS, STATIC = [], [], [], []


def check(name, cond, detail=""):
    print("%s  %-70s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def info(name, detail=""):
    print("INFO  %-70s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def static_info(name, detail=""):
    print("STATIC  %-68s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    STATIC.append(name)


def decode(data):
    pcs, mns, vals, sizes = [], [], [], []
    off = 0
    while off < len(data) - 2:
        r = TABLE.decode(data, off)
        if r is None:
            off += 2
            continue
        mn, _b, v, size, _w = r
        pcs.append(BASE + off)
        mns.append(mn)
        vals.append(v)
        sizes.append(size)
        off += size
    return pcs, mns, vals, sizes


def u32(data, va):
    return struct.unpack_from(">I", data, va - BASE)[0]


def recover(pcs, mns, vals, idx, lookback=24):
    regs = {}
    i = idx
    while i >= 0 and idx - i <= lookback:
        v = vals[i]
        mn = mns[i]
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            dst = next(("r%d" % v[k] for k in
                        ("ri", "rj", "rs1", "rs2") if k in v), None)
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if dst and imm is not None:
                regs.setdefault(dst, imm & 0xFFFFFFFF)
        elif mn == "mov":
            dst = "r%d" % v.get("ri", -1)
            src = "r%d" % v.get("rj", -1)
            if src in regs:
                regs.setdefault(dst, regs[src])
        i -= 1
    return regs


def branch_target(pc, v):
    for k in ("rel9", "rel12"):
        if k in v:
            disp = sx(v[k], 8) * 2 if k == "rel9" else sx(v[k], 11) * 2
            return (pc + 2 + disp) & 0xFFFFFFFF
    return None


def classify_writes(pcs, mns, vals, target, look=8):
    """ldi:32 #target 后 look 条内的 store/bitop 写者（仅 INFO 普查，不做精确断言）。"""
    writes = []
    for i, mn in enumerate(mns):
        if mn != "ldi:32" or vals[i].get("i32") != target:
            continue
        r = vals[i].get("ri")
        for j in range(i + 1, min(i + look, len(mns))):
            if vals[j].get("rj") == r and mns[j] in (
                    "stb", "sth", "st", "bor", "band", "borh", "bandh"):
                writes.append((pcs[i], pcs[j], mns[j], vals[j].get("ri", -1)))
    return writes


def store_at(idx, pcs, mns, vals, pc, expect_mn, val_reg, expect_val):
    """显式站点核验：PC 处为预期存储指令，且源寄存器可恢复为期望值。"""
    if pc not in idx:
        return False, "站点未解码"
    j = idx[pc]
    if mns[j] != expect_mn:
        return False, "mn=%s" % mns[j]
    regs = recover(pcs, mns, vals, j)
    got = regs.get(val_reg)
    return got == expect_val, "got=%s expect=0x%X" % (hex(got) if got is not None else None, expect_val)


def static_checks(data, pcs, mns, vals):
    idx = {pc: i for i, pc in enumerate(pcs)}

    # S1. 向量表
    ent37 = u32(data, TBR + (255 - 0x37) * 4)
    ent38 = u32(data, TBR + (255 - 0x38) * 4)
    check("S1 vec 0x37 handler==0x172E9E", ent37 == 0x172E9E, "0x%06X" % ent37)
    check("S1 vec 0x38 handler==0x172F2A", ent38 == 0x172F2A, "0x%06X" % ent38)

    # S2. helper 0x4049E 门控极性 + 写序列
    g = idx[0x404A2]
    bne = idx[0x404A4]
    check("S2 helper 门控 btstl #2 [0x4F]",
          mns[g] == "btstl" and vals[g].get("u4") == 0x2,
          "ins=%s" % vals[g])
    tgt = branch_target(pcs[bne], vals[bne])
    check("S2 bne 早退分支目标==0x404AA（bit1=1 跳过写块）",
          mns[bne].startswith("bne") and tgt == 0x404AA,
          "target=0x%06X" % (tgt or 0))
    seq = {pcs[j]: (mns[j], vals[j]) for j in range(idx[0x4049E], idx[0x4049E] + 22)}
    w12 = seq.get(0x404B8)
    w0E = seq.get(0x404C4)
    w482 = seq.get(0x404CC)
    check("S2 helper 写 0x40070012=0xC0",
          w12 is not None and w12[0] == "sth" and
          recover(pcs, mns, vals, idx[0x404B6]).get("r1") == 0xC0,
          "ins=%s" % (w12[1] if w12 else None))
    check("S2 helper 写 0x4007000E=0x2083",
          w0E is not None and w0E[0] == "sth" and
          recover(pcs, mns, vals, idx[0x404C0]).get("r1") == 0x2083,
          "ins=%s" % (w0E[1] if w0E else None))
    check("S2 helper 写直页 0x482=0x23",
          w482 is not None and w482[0] == "stb" and
          recover(pcs, mns, vals, idx[0x404C6]).get("r0") == 0x23,
          "ins=%s" % (w482[1] if w482 else None))

    # S3. 0x40070012 / 0x4007000E 直接写者（启动初始化表 + helper，逐站点核验）
    ok, d = store_at(idx, pcs, mns, vals, 0x401DC, "sth", "r1", 0x0808)
    check("S3 init 写 0x40070012=0x0808 @0x401DC", ok, d)
    ok, d = store_at(idx, pcs, mns, vals, 0x404B8, "sth", "r1", 0xC0)
    check("S3 helper 写 0x40070012=0xC0 @0x404B8", ok, d)
    ok, d = store_at(idx, pcs, mns, vals, 0x40246, "sth", "r1", 0x0083)
    check("S3 init 写 0x4007000E=0x0083 @0x40246", ok, d)
    ok, d = store_at(idx, pcs, mns, vals, 0x404C4, "sth", "r1", 0x2083)
    check("S3 helper 写 0x4007000E=0x2083 @0x404C4", ok, d)
    s12 = {0x401DC, 0x404B8}
    s0E = {0x40246, 0x404C4}

    # S4. 轮询/驱动站点静态存在
    poll = [0x136040, 0x1A506A, 0x1A52AA, 0x1A53BA, 0x1A540E,
            0x1A7368, 0x1A747C, 0x1A50A6, 0x1A53EA]
    missing = [p for p in poll if p not in idx]
    check("S4 全部轮询站点可解码", not missing,
          "missing=%s" % [hex(x) for x in missing])

    # S5. 0x482 写者（ldi:20 基址，逐站点核验）
    ok, d = store_at(idx, pcs, mns, vals, 0x400EE, "stb", "r1", 3)
    check("S5 init 写 0x482=0x03 @0x400EE", ok, d)
    ok, d = store_at(idx, pcs, mns, vals, 0x404CC, "stb", "r0", 0x23)
    check("S5 helper 写 0x482=0x23 @0x404CC", ok, d)
    s482 = {0x400EE, 0x404CC}

    # S6. EE68 写者：R22 口径 8 处清零 + 0x1706D2 条件置 1（逐站点核验）
    clears = [0x16C29A, 0x16CE30, 0x16CE58, 0x16F18A,
              0x173850, 0x17399E, 0x1739C4, 0x176FA0]
    miss_clear = [c for c in clears
                  if c not in idx or mns[idx[c]] not in ("stb", "sth", "st")]
    check("S6 EE68 8 处清零站点全部为存储指令", not miss_clear,
          "missing=%s" % [hex(x) for x in miss_clear])
    d2 = "站点未解码"
    if 0x1706D2 in idx:
        j = idx[0x1706D2]
        d2 = "mn=%s rj=%s" % (mns[j], vals[j].get("rj"))
        ok6 = mns[j] == "stb" and vals[j].get("rj") == 8
    else:
        ok6 = False
    check("S6 EE68 条件置 1 站点==0x1706D2（r8 基址 stb）", ok6, d2)
    ee68_w = classify_writes(pcs, mns, vals, EE68, look=16)
    ee68_pcs = {w[1] for w in ee68_w}

    # S7. gate5AB0 写者（RMW stb 候选 0x178BE8）与 bit1 消费门控
    gate_w = classify_writes(pcs, mns, vals, GATE5AB0, look=12)
    gate_pcs = {w[1] for w in gate_w}
    static_info("S7 gate5AB0 写者候选",
                "writes=%s" % sorted(hex(x) for x in gate_pcs))
    check("S7 gate5AB0 RMW 写者 0x178BE8 存在", 0x178BE8 in gate_pcs)
    g6 = idx[0x1706C4]
    check("S7 0x1706D2 前置门控 btstl #1 [0x9F595AB0]",
          mns[g6] == "btstl" and vals[g6].get("u4") == 0x1)

    # S8. 0x170672 / 0x170882 派发者：无相对 call、无 ROM u32 指针
    rel_call = []
    for i, mn in enumerate(mns):
        if mn.startswith("call"):
            t = branch_target(pcs[i], vals[i])
            if t in (0x170672, 0x170882, 0x170866, 0x1708F6):
                rel_call.append(pcs[i])
    check("S8 0x170672/0x170882 无 ROM 相对调用者", rel_call == [],
          "callers=%s" % [hex(x) for x in rel_call])
    ptr = []
    for off in range(0, len(data) - 3, 4):
        w = struct.unpack_from(">I", data, off)[0]
        if w in (0x170672, 0x170882):
            ptr.append(BASE + off)
    check("S8 ROM 内无 0x170672/0x170882 32 位函数指针", ptr == [],
          "ptr=%s" % [hex(x) for x in ptr])

    # S9. C 模型默认关门控
    hw_dir = REPO / "qemu-fr" / "hw" / "fr"
    c_text = (hw_dir / "nikon_d300.c").read_text(errors="replace")
    check("S9 nikon_d300.c 含 D300_B_DEV700 默认关门控",
          'd300_env_on("D300_B_DEV700")' in c_text)
    check("S9 nikon_d300.c 含 dev700 定时器回调/武装路径",
          "dev700_timer_cb" in c_text and "D300_DEV700_CH7" in c_text)

    return {
        "vec37": hex(ent37), "vec38": hex(ent38),
        "reg12_writers": sorted(hex(x) for x in s12),
        "reg0E_writers": sorted(hex(x) for x in s0E),
        "dp482_writers": sorted(hex(x) for x in s482),
        "ee68_writers": sorted(hex(x) for x in ee68_pcs),
        "gate5AB0_writers": sorted(hex(x) for x in gate_pcs),
        "rel_callers_170672_882": [hex(x) for x in rel_call],
        "rom_ptr_170672_882": [hex(x) for x in ptr],
    }


def find_qemu():
    cands = [os.environ.get("D300_QEMU"), os.environ.get("QEMU"),
             "/home/poohfch/qemu/build-fr/qemu-system-fr"]
    for c in cands:
        if c and Path(c).is_file():
            try:
                r = subprocess.run([c, "-version"], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=5)
                if r.returncode == 0:
                    return Path(c)
            except OSError as e:
                info("QEMU 二进制不可执行", "%s: %s" % (c, e))
                continue
    return None


def run_case(qemu, work, tag, enable_dev700, inject=None):
    """inject: None | {"vec": int, "level": int, "at": int} 诊断注入口。"""
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    trace = rd / "trace.tr"
    pnf.build_fat32_image(str(img), pnf.GEOM4)

    kw = dict(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C", D300_KEY="1")
    if enable_dev700:
        kw["D300_B_DEV700"] = "1"
        kw["D300_B_DEV700_LOG"] = "1"
    env = pnf.base_env(**kw)

    port = pnf.free_port()
    args = [str(qemu), "-M", "d300-b", "-bios", str(FW), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf),
            "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]
    if inject:
        args += ["-global", "fr-cpu.inject-at-step=%d" % inject["at"],
                 "-global", "fr-cpu.inject-vec=0x%x" % inject["vec"],
                 "-global", "fr-cpu.inject-level=0x%x" % inject["level"]]

    p = g = None
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        g.cont()
        time.sleep(6.0)
        g.interrupt()

        vals = {"bytes": {}, "tcbs": {}, "hits": {}, "icr": {},
                "state_block": None, "trace_steps": 0, "truncated": None}
        for name, a in GATES.items():
            vals["bytes"][name] = g.read(a, 1)[0]
        blob = g.read(TCB_T8, 0x20)
        vals["tcbs"]["T8"] = {
            "backptr": struct.unpack_from(">I", blob, 0)[0],
            "state": struct.unpack_from(">I", blob, 8)[0],
            "wfmode": struct.unpack_from(">H", blob, 0x0E)[0],
            "waiptn": struct.unpack_from(">I", blob, 0x14)[0],
        }
        vals["icr"]["vec37"] = g.read(ICR37, 1)[0]
        vals["icr"]["vec38"] = g.read(ICR38, 1)[0]
        vals["state_block"] = list(g.read(STATE_BLOCK, 0x10))
        vals["state184"] = list(g.read(STATE184, 0x10))

        wanted = {v: k for k, v in SITES.items()}
        counts = {k: 0 for k in SITES}
        if trace.exists():
            with open(trace, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    parts = ln.split()
                    if len(parts) < 2:
                        continue
                    try:
                        pc = int(parts[1], 16)
                    except ValueError:
                        continue
                    vals["trace_steps"] += 1
                    if pc in wanted:
                        counts[wanted[pc]] += 1
        vals["hits"] = counts
        vals["truncated"] = vals["trace_steps"] >= TRACE_LIMIT

        dev_lines = []
        if logf.exists():
            txt = logf.read_text(encoding="utf-8", errors="replace")
            for ln in txt.splitlines():
                if "FR-DEV700" in ln:
                    dev_lines.append(ln)
        vals["dev700_log"] = dev_lines
        return vals
    finally:
        if g:
            g.close()
        if p:
            p.terminate()
            try:
                p.wait(timeout=5)
            except OSError:
                p.kill()
            if p.poll() is None:
                p.kill()


def summarize(tag, vals):
    info("%s trace 步数" % tag, "steps=%d truncated=%s" %
         (vals["trace_steps"], vals["truncated"]))
    for name, b in vals["bytes"].items():
        info("%s 快照 %s" % (tag, name), "u8=0x%02X" % b)
    t8 = vals["tcbs"]["T8"]
    info("%s T8 TCB" % tag, "state=0x%08X wfmode=0x%04X waiptn=0x%08X" %
         (t8["state"], t8["wfmode"], t8["waiptn"]))
    info("%s ICR" % tag, "vec37=0x%02X vec38=0x%02X" %
         (vals["icr"]["vec37"], vals["icr"]["vec38"]))
    for k, n in vals["hits"].items():
        info("%s PC 命中 %s" % (tag, k), "n=%d" % n)
    info("%s 设备日志行数" % tag, "n=%d" % len(vals["dev700_log"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    if not FW.is_file():
        print("环境错误：固件不存在: %s" % FW, flush=True)
        return 2

    data = FW.read_bytes()
    pcs, mns, vals, _ = decode(data)
    static_result = static_checks(data, pcs, mns, vals)

    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r25_chain_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    dynamic = {"status": "PENDING", "reason": "",
               "off": None, "on": None, "inj37": None, "inj38": None}

    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))

        off = run_case(qemu, work, "off", False)
        summarize("off", off)
        dynamic["off"] = off
        check("默认关 trace 未截断", off["truncated"] is False,
              "steps=%d limit=%d" % (off["trace_steps"], TRACE_LIMIT))
        check("默认关 vec 0x37 ISR 0 命中",
              off["hits"]["vec37_isr_0x172E9E"] == 0)
        check("默认关 vec 0x38 ISR 0 命中",
              off["hits"]["vec38_isr_0x172F2A"] == 0)
        check("默认关 tid8 dormant state==0x10",
              off["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % off["tcbs"]["T8"]["state"])
        check("默认关 EE68==0", off["bytes"]["EE68"] == 0)
        check("默认关 设备日志为空（未建窗口）", off["dev700_log"] == [])

        on = run_case(qemu, work, "on", True)
        summarize("on", on)
        dynamic["on"] = on
        check("默认开 trace 未截断", on["truncated"] is False,
              "steps=%d limit=%d" % (on["trace_steps"], TRACE_LIMIT))
        n_arm = sum("武装" in x for x in on["dev700_log"])
        n_done = sum("完成" in x for x in on["dev700_log"])
        info("默认开 设备武装/完成计数", "arm=%d done=%d" % (n_arm, n_done))
        check("默认开 自然 idle 无忙位上升沿（武装 0）", n_arm == 0,
              "arm=%d" % n_arm)
        check("默认开 tid8 仍 dormant", on["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % on["tcbs"]["T8"]["state"])

        # 诊断注入（人为激励，仅观测，不作为自然证明）：vec 0x37 / 0x38 各一次。
        inj37 = run_case(qemu, work, "inj37", True,
                         inject={"vec": 0x37, "level": 0x18, "at": 2_000_000})
        summarize("inj37", inj37)
        dynamic["inj37"] = inj37
        info("诊断 inj37 ISR 命中",
             "n37=%d n38=%d helper=%d" % (
                 inj37["hits"]["vec37_isr_0x172E9E"],
                 inj37["hits"]["vec38_isr_0x172F2A"],
                 inj37["hits"]["helper_0x4049E"]))
        info("诊断 inj37 tid8/链推进",
             "setup=%d entry=%d loopA=%d sta8=%d EE68=0x%02X" % (
                 inj37["hits"]["setup_func_0x170672"],
                 inj37["hits"]["tid8_entry_0x170A64"],
                 inj37["hits"]["frame_loop_A_0x1641B0"],
                 inj37["hits"]["sta_tsk8_0x170866"],
                 inj37["bytes"]["EE68"]))

        inj38 = run_case(qemu, work, "inj38", True,
                         inject={"vec": 0x38, "level": 0x18, "at": 2_000_000})
        summarize("inj38", inj38)
        dynamic["inj38"] = inj38
        info("诊断 inj38 ISR 命中",
             "n37=%d n38=%d helper=%d" % (
                 inj38["hits"]["vec37_isr_0x172E9E"],
                 inj38["hits"]["vec38_isr_0x172F2A"],
                 inj38["hits"]["helper_0x4049E"]))
        info("诊断 inj38 tid8/链推进",
             "setup=%d entry=%d loopA=%d sta8=%d EE68=0x%02X" % (
                 inj38["hits"]["setup_func_0x170672"],
                 inj38["hits"]["tid8_entry_0x170A64"],
                 inj38["hits"]["frame_loop_A_0x1641B0"],
                 inj38["hits"]["sta_tsk8_0x170866"],
                 inj38["bytes"]["EE68"]))
        dynamic["status"] = "RUN"

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R25-B",
        "tag": "dev700_chain",
        "date": "2026-12-24",
        "scope": "0x40070000（vec 0x37/0x38）完成中断→helper→锚块→tid8→GP 收帧链阻塞定位",
        "model_changed": False,
        "static": static_result,
        "dynamic": dynamic,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFOS), "STATIC": len(STATIC)},
    }
    (ART / "r25_dev700_chain.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
