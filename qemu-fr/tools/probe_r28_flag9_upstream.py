#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r28_flag9_upstream.py —— R28-C：flag9 `0x8000` 计数回调链上游门控取证。

背景（KNOWN_ISSUES §一.1；R27-C `r27_flag9_8000.md`）：
  链 B 注册 `0x081514 → 0x081858`，计数 `0x417F8=8`，回调槽 `0x417F4=0x0822F2`，
  递减包装 `0x0822CE`（回写站点 `0x0822D8`），归零经槽 call `0x0822F2 → 0x08231A
  set_flg(9,0x8000)`。派发点位于 timer ISR `0x080588`（vec 0x2B）的位测试 cascade，
  门控字节 `0x3F402..0x3F40D`。R27 遗留：
    ① 各门控字节每个 bit 的上游写站点与外设寄存器位未追溯；
    ② 长窗口第 6–8 次 `cb_dec_B` 派发由何事件驱动未定位；
    ③ 自然基线为何只 5 次派发、与全激励差异归因未明；
    ④ 缺失事件身份未定（证据中等，静态不足，不臆断）。

本轮静态 + 动态只读：
  1) 静态：反汇编 ISR `0x080588` cascade，把 `0x3F402..0x3F40D` 每一位映射到
     测试站点 PC、分支语义与通过条件；全镜像普查这些字节的立即数/基址+Disp/RMW/
     间接写站点，按 ROM 段归类；追踪链 B 派发点（`0x3F40D` bit2）的上游条件。
  2) 动态（PC 探针/锚点 dumpmem，不挂内核 RAM 字节 watch）：
     - `natural_xfer`：R20/R27 既定 A 侧基线环境，统计各 bit 测试站点命中、
       `cb_dec_B/0x0822D8` 命中、计数快照、受理向量直方图；
     - `diag_full_long`：R27 全诊断激励长窗口（RLT50 vec 0x19 + TICK2 vec 0x13 +
       UART1 七对 `55 57` + UART3 帧 `01 00 FE`），同项对照。

边界声明：本轮未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` C/H，未重建，未做 git
操作，未改 KNOWN_ISSUES/README/既有报告。除既有诊断 helper 外，不对 A 侧内核 RAM 挂
字节 watch、不写 RAM 伪造事件/IRQ。`diag_full_long` 的动态结论来自 QEMU 诊断激励替身
（RLT50/TICK2/手工 UART 帧），不等同真实 D300 硬件时序、自然启动路径或真机行为。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r28_flag9_upstream.py
"""
import argparse
import collections
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
if os.path.join(REPO, "emu") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "emu"))

import probe_natural_fat32 as pnf          # Gdb / base_env / free_port 复用
import probe_fw_update_full as pf          # Hmp 复用

QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r28_flag9_upstream"
WORK = os.environ.get("D300_R28_WORK", "/home/poohfch/d300work/r28_flag9_upstream")

BASE = 0x80000
TBR = 0xFFC00
PAIRS = 7
INTERVAL = 0.20
TRACE_LIMIT = 40_000_000

# ---- 链 B 锚点（R20/R26/R27 已反汇编复核）----
REG_B_CALL = 0x081514
ISR_2B = 0x080588
BLOCK_A4 = 0x0808A4
CB_DEC_B = 0x0822CE
DEC_WRITEBACK = 0x0822D8
CB_F4 = 0x0822F2
SETFLG_8000 = 0x08231A
CB_24F8 = 0x0824F8
CB_DDE0C = 0x0DDE0C
WAI_E000 = 0x0815C6
RET_E000 = 0x0815C8

CB_B = 0x417F4
CNT_B = 0x417F8
FLAG9 = 0x45CB8
GATE_LO = 0x3F402
GATE_HI = 0x3F40D

ANCHORS = {
    REG_B_CALL: "regB_call",
    ISR_2B: "isr_2b",
    BLOCK_A4: "block_a4",
    CB_DEC_B: "cb_dec_b",
    DEC_WRITEBACK: "dec_writeback",
    CB_F4: "cb_f4",
    SETFLG_8000: "setflg_8000",
    CB_24F8: "cb_24f8",
    CB_DDE0C: "cb_dde0c",
    WAI_E000: "wai_e000",
    RET_E000: "ret_e000",
}

ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")

PASS = 0
FAIL = 0
STATIC = 0
INFOS = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS  %s %s" % (name, detail), flush=True)
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, detail), flush=True)


def check_static(name, cond, detail=""):
    global STATIC, FAIL
    if cond:
        STATIC += 1
        print("STATIC %s %s" % (name, detail), flush=True)
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, detail), flush=True)


def info(tag, msg):
    INFOS.append([tag, msg])
    print("INFO  [%s] %s" % (tag, msg), flush=True)


# --------------------------------------------------------------------------- #
# 静态复核
# --------------------------------------------------------------------------- #
WRITE_MN = {"stb", "sth", "st"}
READ_MN = {"ldub", "lduh", "ld"}
RMW_MN = {"bandl", "bandh", "borl", "borh", "beorl", "beorh"}
TEST_MN = {"btstl", "btsth"}
TRACK_BRK = {"ldi:20", "ldi:32", "ldi:8", "mov", "ldub", "lduh", "ld"}


def bit_index(mn, u4):
    """btstl/btsth 的 u4 是掩码；btsth 作用于高 nibble（R27 §fr_emu 语义）。"""
    b = (u4 or 0).bit_length() - 1
    if mn == "btsth":
        b += 4
    return b


def decode_fw():
    from fr_emu import InsnTable
    fw = open(FWA, "rb").read()
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    ins = []
    off = 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            break
        mn, _bs, v, size, _w = d
        ins.append((BASE + off, mn, v, size))
        off += size
    return fw, ins


def call_target(pc, v):
    rel = v.get("rel12", v.get("rel9"))
    if rel is None:
        return None
    return (pc + 2 + rel * 2) & 0xFFFFFFFF


def classify_site(ins, i):
    pc, mn, v, _ = ins[i]
    reg = v.get("ri")
    out = {"pc": "0x%06X" % pc, "load": mn, "reg": reg,
           "writes": [], "reads": [], "rmw": [], "tests": []}
    if reg is None:
        return out
    for j in range(i + 1, min(i + 16, len(ins))):
        pc2, mn2, v2, _ = ins[j]
        dest = v2.get("ri", v2.get("rj"))
        if mn2 in TRACK_BRK and dest == reg:
            break
        if mn2 in WRITE_MN and v2.get("rj") == reg:
            out["writes"].append("0x%06X" % pc2)
        elif mn2 in READ_MN and v2.get("rj") == reg:
            out["reads"].append("0x%06X" % pc2)
        elif mn2 in RMW_MN and v2.get("ri") == reg:
            out["rmw"].append({"pc": "0x%06X" % pc2, "mn": mn2,
                                "u4": v2.get("u4")})
        elif mn2 in TEST_MN and v2.get("ri") == reg:
            out["tests"].append({"pc": "0x%06X" % pc2, "mn": mn2,
                                 "u4": v2.get("u4")})
        if mn2 in ("ret", "ret:d", "enter", "leave"):
            break
    return out


def enclosing_func(ins, i):
    """向上回溯到最近函数边界（ret:d/reti/ret 之后），返回起始 PC 字符串。"""
    lo = ins[i][0]
    for k in range(i - 1, -1, -1):
        if ins[k][1] in ("ret:d", "reti", "ret"):
            lo = ins[k][0]
            break
    return "0x%06X" % lo


def static_census():
    fw, ins = decode_fw()

    # 1) ISR cascade 位映射：跟踪 ldi 装载门控字节到寄存器，再到后续位测试
    gate_addrs = list(range(GATE_LO, GATE_HI + 1))
    reg_load = {}   # reg -> (gate_addr, load_pc)
    tests = {g: [] for g in gate_addrs}
    k = 0
    while k < len(ins):
        pc, mn, v, _ = ins[k]
        if ISR_2B <= pc <= 0x0809C0:
            imm = v.get("i20", v.get("i32", v.get("i8")))
            if mn == "ldi:20" and v.get("ri") is not None:
                if imm in gate_addrs:
                    reg_load[v.get("ri")] = (imm, pc)
                elif v.get("ri") in reg_load:
                    del reg_load[v.get("ri")]
            elif mn in TEST_MN and v.get("ri") in reg_load:
                g, _lp = reg_load[v.get("ri")]
                u4 = v.get("u4")
                # 向前找分支与随后间接调用 handler（ldi r12=imm / call r12）
                branch = None
                handler = None
                pending_ldi = None
                for j in range(k + 1, min(k + 7, len(ins))):
                    p2, m2, v2, _ = ins[j]
                    if m2 in ("beq", "bne", "beq:d", "bne:d"):
                        branch = m2
                    elif m2 == "ldi:20":
                        pending_ldi = v2.get("i20")
                    elif m2 in ("call", "call:d"):
                        handler = pending_ldi if v2.get("ri") is not None else call_target(p2, v2)
                        break
                tests[g].append({
                    "test_pc": "0x%06X" % pc,
                    "mn": mn, "u4": u4,
                    "bit": bit_index(mn, u4),
                    "branch": branch,
                    "pass_when": ("bit_set" if branch in ("bne", "bne:d")
                                  else "bit_set"),
                    "handler": ("0x%06X" % handler) if handler else None,
                })
        k += 1

    # 2) 全镜像普查门控字节写者/读者/位测试站点
    refs = {g: [] for g in gate_addrs}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in refs:
            refs[imm].append(classify_site(ins, i))

    writers = {g: [] for g in gate_addrs}
    readers = {g: [] for g in gate_addrs}
    for g in gate_addrs:
        for s in refs[g]:
            for w in s["writes"]:
                writers[g].append({"pc": w, "kind": "direct_store",
                                   "mn": "st", "func": enclosing_func(ins, 0)})
            for r in s["reads"]:
                readers[g].append({"pc": r, "kind": "load"})
            for rw in s["rmw"]:
                writers[g].append({
                    "pc": rw["pc"], "kind": "rmw", "mn": rw["mn"],
                    "u4": rw["u4"], "bit": bit_index(rw["mn"], rw["u4"]),
                    "func": enclosing_func(ins,
                        next(q for q, x in enumerate(ins)
                             if x[0] == int(rw["pc"], 16)))})

    # 3) 链 B 派发点上下文（0x08088E..0x0808C6）
    def seg(lo, hi):
        rows = []
        o = lo - BASE
        while o < hi - BASE:
            d = [x for x in ins if x[0] == BASE + o]
            if not d:
                break
            pc, mn, v, size = d[0]
            imm = v.get("i20", v.get("i32", v.get("i8")))
            tgt = call_target(pc, v) if mn in ("call", "call:d") else None
            rows.append({"pc": "0x%06X" % pc, "mn": mn,
                         "imm": ("0x%X" % imm) if imm is not None else None,
                         "u4": v.get("u4"), "ri": v.get("ri"),
                         "rj": v.get("rj"),
                         "target": ("0x%06X" % tgt) if tgt else None})
            o += size
        return rows

    cb_context = seg(0x08088E, 0x0808C6)
    cb_dec = seg(CB_DEC_B, 0x0822F2)

    # 4) 计数/槽写者复核（R27 结论回归）
    def ref_sites(addr):
        ws, rs = [], []
        for i, (pc, mn, v, _) in enumerate(ins):
            imm = v.get("i20", v.get("i32", v.get("i8")))
            if imm == addr:
                s = classify_site(ins, i)
                ws += s["writes"]
                rs += s["reads"]
        return sorted(set(ws)), sorted(set(rs))

    cnt_b_w, cnt_b_r = ref_sites(CNT_B)
    cb_b_w, cb_b_r = ref_sites(CB_B)

    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "gate_map": {("0x%X" % g): tests[g] for g in gate_addrs},
        "writers": {("0x%X" % g): writers[g] for g in gate_addrs},
        "readers": {("0x%X" % g): readers[g] for g in gate_addrs},
        "cb_context": cb_context, "cb_dec": cb_dec,
        "summary": {
            "cnt_b_writers": cnt_b_w, "cnt_b_readers": cnt_b_r,
            "cb_b_writers": cb_b_w, "cb_b_readers": cb_b_r,
        },
    }


# --------------------------------------------------------------------------- #
# 动态用例
# --------------------------------------------------------------------------- #
def parse_trace(path, targets):
    counts = collections.Counter()
    first = {}
    total = 0
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) < 2:
                    continue
                try:
                    step = int(parts[0])
                    pc = int(parts[1], 16)
                except ValueError:
                    continue
                total += 1
                lab = targets.get(pc)
                if lab is None:
                    continue
                counts[lab] += 1
                if lab not in first:
                    first[lab] = step
    return dict(counts), first, total


def wait_trace_pcs(trace, pcs, timeout):
    t0 = time.time()
    f = None
    while f is None and time.time() - t0 < timeout:
        if os.path.exists(trace):
            f = open(trace, "rb")
            break
        time.sleep(0.01)
    if f is None:
        return None, 0, 0
    tail = b""
    last = 0
    total = 0
    try:
        while time.time() - t0 < timeout:
            chunk = f.read(1 << 20)
            if chunk:
                lines = (tail + chunk).split(b"\n")
                tail = lines[-1]
                for ln in lines[:-1]:
                    p = ln.split()
                    if len(p) >= 2:
                        total += 1
                        try:
                            last = int(p[0])
                            if int(p[1], 16) in pcs:
                                return int(p[1], 16), last, total
                        except ValueError:
                            pass
            else:
                time.sleep(0.01)
    finally:
        f.close()
    return None, last, total


def parse_case(tag, env_kw, duration, trace_limit, gate_tests,
               u3_frames=None, stop_pcs=None, wait_timeout=25.0):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r28_%s_" % tag, dir=WORK)
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    err_path = os.path.join(tmp, "err.txt")
    port = pnf.free_port()
    servers, conns = {}, {}
    stop_ev = threading.Event()
    sent = {"u1": 0, "u3": 0}
    threads = []

    env_kw = dict(env_kw)
    for name in ("D300_A_UART1", "D300_A_UART3"):
        if env_kw.get(name) == "1":
            sp = os.path.join(tmp, name.lower() + ".sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sp)
            srv.listen(1)
            servers[sp] = srv
            env_kw[name + "_SOCK"] = sp

    env = pnf.base_env(**env_kw)

    def accept_loop():
        while not stop_ev.is_set():
            for path, srv in servers.items():
                if path in conns:
                    continue
                try:
                    srv.settimeout(0.2)
                    c, _ = srv.accept()
                    conns[path] = c
                except socket.timeout:
                    pass
                except OSError:
                    return

    def feed_u1():
        path = env_kw.get("D300_A_UART1_SOCK")
        if not path:
            return
        dl = time.time() + 8.0
        while path not in conns and time.time() < dl:
            time.sleep(0.02)
        c = conns.get(path)
        if c is None:
            return
        time.sleep(1.2)
        for _ in range(PAIRS):
            if stop_ev.is_set():
                return
            try:
                c.sendall(b"\x55\x57")
                sent["u1"] += 1
            except OSError:
                return
            time.sleep(INTERVAL)

    def feed_u3():
        path = env_kw.get("D300_A_UART3_SOCK")
        if not path or not u3_frames:
            return
        dl = time.time() + 8.0
        while path not in conns and time.time() < dl:
            time.sleep(0.02)
        c = conns.get(path)
        if c is None:
            return
        dl = time.time() + 20.0
        frames = list(u3_frames)
        while time.time() < dl and not stop_ev.is_set():
            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            if "受理中断 vec=0x13" in txt or "受理中断 vec=0x24" in txt:
                time.sleep(0.15)
                while frames and not stop_ev.is_set():
                    try:
                        c.sendall(bytes(frames[0]))
                        sent["u3"] += 1
                    except OSError:
                        return
                    frames.pop(0)
                    if frames:
                        time.sleep(0.4)
                return
            time.sleep(0.03)

    if servers:
        threading.Thread(target=accept_loop, daemon=True).start()
    if "D300_A_UART1" in env_kw:
        t = threading.Thread(target=feed_u1, daemon=True)
        t.start()
        threads.append(t)
    if "D300_A_UART3" in env_kw and u3_frames:
        t = threading.Thread(target=feed_u3, daemon=True)
        t.start()
        threads.append(t)

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % trace_limit,
           "-global", "fr-cpu.trace-file=%s" % trace]

    ef = open(err_path, "w")
    p = None
    g = None
    stopped_by = "duration"
    hit_pc = None
    result = {"tag": tag,
              "env": {k: v for k, v in env_kw.items()
                      if k.startswith("D300_") and not k.endswith("_SOCK")},
              "trace_limit": trace_limit, "u3_frames": u3_frames,
              "stopped_by": stopped_by,
              "hit_pc": ("0x%06X" % hit_pc) if hit_pc else None}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()
        if stop_pcs:
            hit_pc, _last, _tot = wait_trace_pcs(trace, stop_pcs, wait_timeout)
            stopped_by = "pc" if hit_pc is not None else "timeout"
            if hit_pc is not None:
                time.sleep(0.15)
        else:
            time.sleep(duration)
        g.interrupt()
        time.sleep(0.15)

        # 只读快照：计数/槽/门控字节/flag9
        cb_b = struct.unpack(">I", bytes(g.read(CB_B, 4)))[0]
        cnt_b = struct.unpack(">H", bytes(g.read(CNT_B, 2)))[0]
        gates = list(g.read(GATE_LO, GATE_HI - GATE_LO + 1))
        fl9 = g.read(FLAG9, 16)
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None

        # 动态目标表：锚点 + ISR 位测试站点 + handler 站点
        targets = dict(ANCHORS)
        for gaddr, entries in gate_tests.items():
            for e in entries:
                tpc = int(e["test_pc"], 16)
                targets[tpc] = "tst_%s" % e["test_pc"]
                if e["handler"] and int(e["handler"], 16) not in targets:
                    targets[int(e["handler"], 16)] = "hnd_%s" % e["handler"]

        counts, first, total = parse_trace(trace, targets)
        lines = []
        try:
            lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            pass
        accepts = collections.Counter()
        for ln in lines:
            am = ACCEPT_RE.search(ln)
            if am:
                accepts[am.group(1).upper()] += 1

        result["mem"] = {
            "cb_B_417F4": "0x%08X" % cb_b,
            "cnt_B_417F8": cnt_b,
            "gate_bytes": ["%02X" % b for b in gates],
            "gate_map_addr": "0x%X" % GATE_LO,
            "flag9": bytes(fl9).hex(),
            "flag9_value": "0x%08X" % struct.unpack(">I", bytes(fl9[8:12]))[0],
            "pc_final": ("0x%06X" % pc_final) if pc_final else None,
        }
        result["sent"] = dict(sent)
        result["accepts"] = dict(accepts)
        result["trace"] = {"total_steps": total,
                           "truncated": total >= trace_limit,
                           "counts": counts, "first": first}
        info("case_%s" % tag,
             "steps=%d truncated=%s accepts=%s sent=%s" % (
                 total, result["trace"]["truncated"], dict(accepts),
                 "u1=%d/u3=%d" % (sent["u1"], sent["u3"])))
        info("case_%s" % tag,
             "cnt_B=%d cb_B=%s gate_D=%02X flag9=%s cb_dec_b=%d block_a4=%d "
             "dec_writeback=%d cb_f4=%d setflg=%d" % (
                 cnt_b, result["mem"]["cb_B_417F4"], gates[GATE_HI - GATE_LO],
                 result["mem"]["flag9_value"],
                 counts.get("cb_dec_b", 0), counts.get("block_a4", 0),
                 counts.get("dec_writeback", 0), counts.get("cb_f4", 0),
                 counts.get("setflg_8000", 0)))
    finally:
        stop_ev.set()
        try:
            if g is not None:
                g.close()
        except OSError:
            pass
        try:
            if p is not None:
                p.terminate()
                p.wait(timeout=5)
        except (OSError, ProcessLookupError, subprocess.TimeoutExpired):
            pass
        try:
            ef.close()
        except OSError:
            pass
        for srv in servers.values():
            try:
                srv.close()
            except OSError:
                pass
        for c in conns.values():
            try:
                c.close()
            except OSError:
                pass
        keep = os.environ.get("D300_R28_KEEP", "0") == "1"
        if not keep:
            for f in (trace, log, err_path):
                try:
                    os.remove(f)
                except OSError:
                    pass
            shutil.rmtree(tmp, ignore_errors=True)
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--extra-secs", type=float, default=1.0)
    args = ap.parse_args()
    if args.keep:
        os.environ["D300_R28_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言 ----
    check_static("static: ISR 0x080588 存在且为链 B 父 ISR",
                 census["gate_map"].get("0x3F40D") is not None)
    d_bit2 = [e for e in census["gate_map"]["0x3F40D"] if e["bit"] == 2]
    check_static("static: 0x3F40D bit2 测试站点为 0x0808A0",
                 len(d_bit2) == 1 and d_bit2[0]["test_pc"] == "0x0808A0",
                 "site=%s" % d_bit2)
    check_static("static: bit2 派发 handler = cb_dec_B 0x0822CE",
                 len(d_bit2) == 1 and d_bit2[0]["handler"] == "0x0822CE",
                 "handler=%s" % (d_bit2[0]["handler"] if d_bit2 else None))
    check_static("static: 0x417F8 写者仅 0x081864(初值)/0x0822D8(递减回写)",
                 census["summary"]["cnt_b_writers"] == ["0x081864", "0x0822D8"],
                 "w=%s" % census["summary"]["cnt_b_writers"])
    check_static("static: 0x417F4 写者仅注册/自清站点",
                 census["summary"]["cb_b_writers"] ==
                 ["0x08186A", "0x08230E", "0x082326"],
                 "w=%s" % census["summary"]["cb_b_writers"])

    # 门控位映射落盘前统计
    for g in sorted(census["gate_map"]):
        info("static", "gate %s: %d 个位测试站点" % (g, len(census["gate_map"][g])))

    base = dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1",
        D300_A_D592="1", D300_A_AF="1",
        D300_A_XFER524="1", D300_A_XFER534="1")
    full = dict(base)
    full.update(D300_A_UART3="1", D300_A_UART3_IRQ="1",
                D300_A_RLT50="1", D300_A_TICK2="1",
                D300_TIMER2_VEC="0x13", D300_TIMER2_MS="2400")

    duration = 1.2 + PAIRS * INTERVAL + args.extra_secs
    gate_tests = {int(k, 16): v for k, v in census["gate_map"].items()}
    cases = {}

    # 1) 自然基线（R20/R27 既定 A 侧环境，只读快照 + PC 探针）
    cases["natural_xfer"] = parse_case(
        "natural_xfer", base, duration, TRACE_LIMIT, gate_tests)

    # 2) 全诊断激励长窗口（RLT50/TICK2/手工 UART；stop 于 0x08231A 或 25s 超时）
    cases["diag_full_long"] = parse_case(
        "diag_full_long", full, duration, TRACE_LIMIT, gate_tests,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[SETFLG_8000], wait_timeout=25.0)

    # ---- 动态断言 ----
    nat = cases["natural_xfer"]
    check("natural_xfer: trace 未截断",
          nat["trace"]["truncated"] is False,
          "steps=%d" % nat["trace"]["total_steps"])
    nc = nat["trace"]["counts"]
    check("natural_xfer: regB_call 命中 1（槽 0x417F4 注册发生）",
          nc.get("regB_call", 0) == 1, "n=%d" % nc.get("regB_call", 0))
    check("natural_xfer: 终态槽 0x417F4 保持 0x0822F2（未自注销）",
          int(nat["mem"]["cb_B_417F4"], 16) == 0x0822F2,
          "cb_B=%s" % nat["mem"]["cb_B_417F4"])
    check("natural_xfer: cb_dec_B 命中 5（R20/R27 复现 8→3）",
          nc.get("cb_dec_b", 0) == 5, "n=%d" % nc.get("cb_dec_b", 0))
    check("natural_xfer: 计数 0x417F8 终态 = 3",
          nat["mem"]["cnt_B_417F8"] == 3, "cnt=%d" % nat["mem"]["cnt_B_417F8"])
    check("natural_xfer: cb_f4/0x08231A 0 命中（0x8000 未置位）",
          nc.get("cb_f4", 0) == 0 and nc.get("setflg_8000", 0) == 0,
          "cb_f4=%d setflg=%d" % (nc.get("cb_f4", 0), nc.get("setflg_8000", 0)))
    check("natural_xfer: 自然基线无 0x19/0x13 替身受理",
          nat["accepts"].get("19", 0) == 0 and nat["accepts"].get("13", 0) == 0,
          "accepts=%s" % json.dumps(nat["accepts"]))
    info("natural_xfer", "gate 终态字节=%s" % nat["mem"]["gate_bytes"])

    long = cases["diag_full_long"]
    check("diag_full_long: trace 未截断",
          long["trace"]["truncated"] is False,
          "steps=%d" % long["trace"]["total_steps"])
    lc = long["trace"]["counts"]
    check("diag_full_long: 计数 0x417F8 归零",
          long["mem"]["cnt_B_417F8"] == 0, "cnt=%d" % long["mem"]["cnt_B_417F8"])
    check("diag_full_long: cb_f4/0x08231A 各命中 1（0x8000 置位）",
          lc.get("cb_f4", 0) == 1 and lc.get("setflg_8000", 0) == 1,
          "cb_f4=%d setflg=%d" % (lc.get("cb_f4", 0), lc.get("setflg_8000", 0)))
    info("diag_full_long", "gate 终态字节=%s accepts=%s" % (
        long["mem"]["gate_bytes"], json.dumps(long["accepts"])))

    # 第 6–8 次递减归属：长例 cb_dec_b 次数 vs 自然基线差值
    delta_dec = lc.get("cb_dec_b", 0) - nc.get("cb_dec_b", 0)
    info("upstream", "cb_dec_b 差值(长-自然)=%d；长例 0x19=%d 0x13=%d 0x2B=%d" % (
        delta_dec, long["accepts"].get("19", 0), long["accepts"].get("13", 0),
        long["accepts"].get("2B", 0)))
    info("boundary", "diag_full_long 结论来自诊断激励替身（RLT50 vec 0x19 / "
         "TICK2 vec 0x13 / 手工 UART 帧），不等同真机或自然启动；门控字节写者的"
         "外设寄存器身份本轮静态未闭环，不臆断器件模型")

    out = {
        "meta": {
            "probe": "probe_r28_flag9_upstream.py",
            "round": "28-C",
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R28_KEEP", "0") == "1",
            "note": "诊断激励/PC 探针下的 QEMU 仿真结论；不等同真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }
    out_path = ART / "r28_flag9_upstream.json"
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R28_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s" % (
        PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
