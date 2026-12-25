#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r30_flag9_tail_bit7.py —— R30-C：A 侧 flag9 链尾部 3 次递减身份、
0x3F407 bit7 上游静态闭环、助手 0x0B03E4/0x0B05E2 与 handler 0x0AF6C8 语义。

背景（R27/R28/R29 `r27_flag9_8000.md`、`r28_flag9_upstream.md`、
`r29_flag9_upstream.md`，KNOWN_ISSUES §1 第 1 条末尾）：
  链 B 注册 `0x081514→0x081858`，计数 `0x417F8=8`，回调槽 `0x417F4=0x0822F2`，
  递减包装 `0x0822CE`（回写站点 `0x0822D8`），归零经槽 call `0x0822F2→0x08231A
  set_flg(9,0x8000)`。自然例计数 8→3（cb_dec_B=5），全激励长例 `diag_full_long`
  归零（cb_dec_B=8）。R29 遗留：① 长例 23M–40M 尾部多出的 3 次递减（6–8）
  事件身份未定位（对照窗仅 18–22M）；② `0x3F407` bit7 上游函数/指针表未解析；
  ③ 助手 `0x0B03E4`/`0x0B05E2` 查表语义与 `0x458FF` 初值、flag10 三掩码条件未拆。

本轮只读：静态反汇编 + trace PC 命中计数 + logw 只读采样（不写 RAM/IRQ，不挂 gdb
软断点——软断点会迫使单步并屏蔽中断，扭曲时序）。
边界：未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` C/H；未重建；未做 git 写操作；
未改 KNOWN_ISSUES/README/既有报告。诊断激励例（RLT50 vec 0x19、TICK2 vec 0x13、
手工 UART3 帧）不等同真实 D300 硬件时序、自然启动路径或真机行为。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r30_flag9_tail_bit7.py
    --keep  保留 WORK 临时目录（默认结束 rmtree）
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r30_flag9_tail_bit7"
WORK = os.environ.get("D300_R30_WORK", "/home/poohfch/d300work/r30_flag9_tail_bit7")

BASE = 0x80000
TBR = 0xFFC00
PAIRS = 7
INTERVAL = 0.20
TRACE_LIMIT = 40_000_000

# ---- 链 B 锚点（R20/R26/R27/R28/R29 已复核）----
REG_B_CALL = 0x081514
ISR_2B = 0x080588
BIT2_TEST = 0x0808A0
CB_DEC_B = 0x0822CE
DEC_WRITEBACK = 0x0822D8
CB_F4 = 0x0822F2
SETFLG_8000 = 0x08231A
HND_0AF6C8 = 0x0AF6C8

CB_B = 0x417F4
CNT_B = 0x417F8
FLAG9 = 0x45CB8
GATE_LO = 0x3F402
GATE_HI = 0x3F40D
GATE_7 = 0x3F407
GATE_D = 0x3F40D
CNT_BIT7 = 0x458FF
STATE_458F0 = 0x458F0
STATE_458D9 = 0x458D9
STATE_458F1 = 0x458F1

# bit7 上游/助手静态目标（R29 普查站点）
TARGET_FUNCS = {
    "0x0AD7BE": 0x0AD7BE,   # 成对 set 0x0AD7FC / clear 0x0AD816
    "0x0AEBC4": 0x0AEBC4,   # ROM 指针 0x0E6CC8
    "0x0AEC84": 0x0AEC84,   # ROM 指针 0x0E6CCC
    "0x0AED1E": 0x0AED1E,   # ROM 指针 0x0E6CE0
    "0x0AF436": 0x0AF436,   # set 0x0AF45C
    "0x0B7F6C": 0x0B7F6C,   # set 0x0B7FE2
    "0x0AE08A": 0x0AE08A,   # clear helper (0x0AE124)
    "0x0B03E4": 0x0B03E4,   # helper A
    "0x0B05E2": 0x0B05E2,   # helper B
    "0x0AF6C8": 0x0AF6C8,   # bit7 事件 handler
}

ANCHORS = {
    REG_B_CALL: "regB_call",
    ISR_2B: "isr_2b",
    BIT2_TEST: "bit2_test",
    CB_DEC_B: "cb_dec_b",
    DEC_WRITEBACK: "dec_writeback",
    CB_F4: "cb_f4",
    SETFLG_8000: "setflg_8000",
    0x0AD7BE: "func_AD7BE",
    0x0AD7FC: "set_AD7FC",
    0x0AD816: "clr_AD816",
    0x0AF45C: "set_AF45C",
    0x0AF72C: "clr_AF72C",
    HND_0AF6C8: "hnd_0af6c8",
}

ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
LOGW_RE = re.compile(
    r"FR: 观察 0x([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+)（pc=0x([0-9A-Fa-f]+) "
    r"steps=(\d+)）")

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
# 静态反汇编
# --------------------------------------------------------------------------- #
WRITE_MN = {"stb", "sth", "st"}
RMW_MN = {"bandl", "bandh", "borl", "borh", "beorl", "beorh"}
TRACK_BRK = {"ldi:20", "ldi:32", "ldi:8", "mov", "ldub", "lduh", "ld"}


def rmw_bits(mn, u4):
    """按 fr30 语义返回 (置位 bits, 清位 bits)。"""
    if u4 is None:
        return [], []
    if mn == "bandl":
        mask = u4 | 0xF0
        return [], [b for b in range(8) if not (mask >> b & 1)]
    if mn == "bandh":
        mask = ((u4 << 4) | 0x0F) & 0xFF
        return [], [b for b in range(8) if not (mask >> b & 1)]
    if mn == "borl":
        return [b for b in range(4) if u4 >> b & 1], []
    if mn == "borh":
        return [b + 4 for b in range(4) if u4 >> b & 1], []
    return [], []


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


def func_start(ins, i):
    for k in range(i, -1, -1):
        if ins[k][1] in ("ret:d", "reti", "ret"):
            return ins[k + 1][0]
    return ins[0][0]


def dump_body(ins, entry, maxn=240):
    rows = []
    for i, (pc, mn, v, _) in enumerate(ins):
        if pc == entry:
            for k in range(i, min(i + maxn, len(ins))):
                p, m, vv, _ = ins[k]
                rows.append((p, m, vv))
                if m in ("ret", "ret:d", "reti"):
                    break
            break
    return rows


def callers_of(ins, fw, func):
    direct, indirect, loaded = [], [], {}
    for pc, mn, v, _ in ins:
        if mn == "ldi:20" and v.get("i20") == func:
            loaded[v.get("ri")] = pc
        elif mn in ("call", "call:d"):
            t = call_target(pc, v)
            if t == func:
                direct.append("0x%06X" % pc)
            elif v.get("ri") in loaded:
                indirect.append("0x%06X(ldi@0x%06X)" % (pc, loaded.pop(v.get("ri"))))
    ptrs = []
    for o in range(0, len(fw) - 3):
        if struct.unpack(">I", fw[o:o + 4])[0] == func:
            ptrs.append("0x%06X" % (BASE + o))
    return {"direct": direct, "indirect": indirect, "ptrs": ptrs}


def static_census(ins, fw):
    gate_addrs = list(range(GATE_LO, GATE_HI + 1))
    refs = {g: [] for g in gate_addrs}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in refs:
            refs[imm].append(i)

    writers = {g: [] for g in gate_addrs}
    for g in gate_addrs:
        for i in refs[g]:
            pc0, mn0, v0, _ = ins[i]
            reg = v0.get("ri")
            if reg is None:
                continue
            for j in range(i + 1, min(i + 20, len(ins))):
                pc2, mn2, v2, _ = ins[j]
                dest = v2.get("ri", v2.get("rj"))
                if mn2 in TRACK_BRK and dest == reg:
                    break
                if mn2 in RMW_MN and v2.get("ri") == reg:
                    si = next(q for q, x in enumerate(ins) if x[0] == pc2)
                    fs = func_start(ins, si)
                    d, ind, ptr = callers_of(ins, fw, fs)
                    setb, clrb = rmw_bits(mn2, v2.get("u4"))
                    writers[g].append({
                        "pc": "0x%06X" % pc2, "kind": "rmw", "mn": mn2,
                        "u4": v2.get("u4"), "set_bits": setb,
                        "clear_bits": clrb, "func": "0x%06X" % fs,
                        "callers_direct": d, "callers_indirect": ind,
                        "ptrs": ptr,
                    })
                if mn2 in ("ret", "ret:d", "enter", "leave", "reti"):
                    break

    # 目标函数体 + 调用者 + int 0x40 子码/掩码
    funcs = {}
    for label, entry in TARGET_FUNCS.items():
        rows = dump_body(ins, entry)
        body = []
        syscalls = []
        for p, m, vv in rows:
            imm = vv.get("i20", vv.get("i32", vv.get("i8")))
            tgt = call_target(p, vv) if m in ("call", "call:d") else None
            body.append({
                "pc": "0x%06X" % p, "mn": m,
                "imm": ("0x%X" % imm) if imm is not None else None,
                "u4": vv.get("u4"), "ri": vv.get("ri"), "rj": vv.get("rj"),
                "target": ("0x%06X" % tgt) if tgt else None,
            })
            if m == "int":
                syscalls.append({"pc": "0x%06X" % p, "u8": vv.get("u8")})
        funcs[label] = {
            "entry": label,
            "callers": callers_of(ins, fw, entry),
            "rows": body, "syscalls": syscalls,
        }

    # ROM 指针表 0x0E6CC0 .. 0x0E6CF0
    rom_table = {}
    for a in range(0x0E6CC0, 0x0E6CF0, 4):
        w = struct.unpack(">I", fw[a - BASE:a - BASE + 4])[0]
        rom_table["0x%06X" % a] = "0x%08X" % w

    # 助手调用者
    helpers = {}
    for f in (0x0B03E4, 0x0B05E2):
        helpers["0x%06X" % f] = callers_of(ins, fw, f)

    # 0x458FF 初值载入站点
    cnt_writers = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20")
        if imm == CNT_BIT7:
            cnt_writers.append({"pc": "0x%06X" % pc, "mn": mn, "ri": v.get("ri")})

    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "writers": {("0x%X" % g): writers[g] for g in gate_addrs},
        "funcs": funcs, "rom_table": rom_table, "helpers": helpers,
        "cnt_bit7_writers": cnt_writers,
    }


# --------------------------------------------------------------------------- #
# 动态用例（trace PC 计数 + logw 只读采样；gdb 仅用于恢复执行与终态读 RAM）
# --------------------------------------------------------------------------- #
def parse_trace(path, targets):
    counts = collections.Counter()
    first = {}
    ordered = collections.defaultdict(list)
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
                ordered[pc].append(step)
    return dict(counts), first, total, dict(ordered)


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


def parse_logw(log):
    rows = []
    try:
        with open(log, encoding="utf-8", errors="replace") as f:
            for ln in f:
                m = LOGW_RE.search(ln)
                if m:
                    rows.append({"addr": "0x%s" % m.group(1).upper(),
                                 "val": "0x%s" % m.group(2).upper(),
                                 "pc": "0x%s" % m.group(3).upper(),
                                 "steps": int(m.group(4))})
    except OSError:
        pass
    return rows


def run_case(tag, env_kw, duration, targets, u3_frames=None,
             stop_pcs=None, wait_timeout=25.0,
             logw_pc=None, logw_addr=None, diagnostic=False):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r30_%s_" % tag, dir=WORK)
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
           "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace]
    if logw_pc is not None:
        cmd += ["-global", "fr-cpu.logw-on-pc=0x%X" % logw_pc,
                "-global", "fr-cpu.logw-addr=0x%X" % logw_addr]

    ef = open(err_path, "w")
    p = None
    g = None
    stopped_by = "duration"
    hit_pc = None
    result = {"tag": tag, "diagnostic": diagnostic,
              "env": {k: v for k, v in env_kw.items()
                      if k.startswith("D300_") and not k.endswith("_SOCK")},
              "u3_frames": u3_frames, "logw": {"pc": logw_pc, "addr": logw_addr}}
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

        cb_b = struct.unpack(">I", bytes(g.read(CB_B, 4)))[0]
        cnt_b = struct.unpack(">H", bytes(g.read(CNT_B, 2)))[0]
        gates = list(g.read(GATE_LO, GATE_HI - GATE_LO + 1))
        fl9 = g.read(FLAG9, 16)
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None

        counts, first, total, ordered = parse_trace(trace, targets)
        logw_rows = parse_logw(log)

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
            "gate_D_3F40D": gates[GATE_HI - GATE_LO],
            "gate_7_3F407": gates[GATE_7 - GATE_LO],
            "flag9": bytes(fl9).hex(),
            "flag9_value": "0x%08X" % struct.unpack(">I", bytes(fl9[8:12]))[0],
            "pc_final": ("0x%06X" % pc_final) if pc_final else None,
        }
        result["sent"] = dict(sent)
        result["accepts"] = dict(accepts)
        result["logw"] = logw_rows
        result["trace"] = {"total_steps": total,
                           "truncated": total >= TRACE_LIMIT,
                           "counts": counts, "first": first,
                           "cb_dec_b_steps": ordered.get(CB_DEC_B, []),
                           "dec_writeback_steps": ordered.get(DEC_WRITEBACK, [])}
        result["stopped_by"] = stopped_by
        info("case_%s" % tag,
             "steps=%d truncated=%s accepts=%s sent=%s stopped=%s" % (
                 total, result["trace"]["truncated"], dict(accepts),
                 "u1=%d/u3=%d" % (sent["u1"], sent["u3"]), stopped_by))
        info("case_%s" % tag,
             "cnt_B=%d cb_B=%s gate_D=%02X gate_7=%02X flag9=%s "
             "cb_dec_b=%d dec_wb=%d cb_f4=%d setflg=%d" % (
                 cnt_b, result["mem"]["cb_B_417F4"],
                 gates[GATE_HI - GATE_LO], gates[GATE_7 - GATE_LO],
                 result["mem"]["flag9_value"],
                 counts.get("cb_dec_b", 0), counts.get("dec_writeback", 0),
                 counts.get("cb_f4", 0), counts.get("setflg_8000", 0)))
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
        keep = os.environ.get("D300_R30_KEEP", "0") == "1"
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
    ap.add_argument("--ctl-extra-secs", type=float, default=4.0)
    args = ap.parse_args()
    if args.keep:
        os.environ["D300_R30_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    fw, ins = decode_fw()
    census = static_census(ins, fw)

    # ---- 静态断言 ----
    g7 = census["writers"]["0x3F407"]
    bit7_set = [w["pc"] for w in g7 if 7 in w.get("set_bits", [])]
    bit7_clr = [w["pc"] for w in g7 if 7 in w.get("clear_bits", [])]
    check_static("static: 0x3F407 bit7 置位站点共 6 处（R29 复现）",
                 len(bit7_set) == 6, "set=%s" % bit7_set)
    check_static("static: 0x3F407 bit7 清位站点共 6 处（R29 复现）",
                 len(bit7_clr) == 6, "clr=%s" % bit7_clr)

    ad7be = census["funcs"]["0x0AD7BE"]
    set_row = [r for r in ad7be["rows"] if r["pc"] == "0x0AD7FC"]
    clr_row = [r for r in ad7be["rows"] if r["pc"] == "0x0AD816"]
    check_static("static: 0x0AD7FC borh u4=8 置 0x3F407 bit7",
                 bool(set_row) and set_row[0]["mn"] == "borh"
                 and set_row[0]["u4"] == 8, "row=%s" % set_row)
    check_static("static: 0x0AD816 bandh u4=7 清 0x3F407 bit7",
                 bool(clr_row) and clr_row[0]["mn"] == "bandh"
                 and clr_row[0]["u4"] == 7, "row=%s" % clr_row)

    for f in ("0x0AEBC4", "0x0AEC84", "0x0AED1E"):
        rows = census["funcs"][f]["rows"]
        fa = [r for r in rows if r["imm"] == "0xFA" and r["mn"] == "ldi:8"]
        check_static("static: %s 向 0x458FF 写 0xFA=250（重武装倒计时）" % f,
                     len(fa) >= 1, "fa_rows=%d" % len(fa))

    check_static("static: 助手 0x0B03E4 直接调用者 3 处（0x0AF674/E8/7C0）",
                 census["helpers"]["0x0B03E4"]["direct"] ==
                 ["0x0AF674", "0x0AF6E8", "0x0AF7C0"],
                 "direct=%s" % census["helpers"]["0x0B03E4"]["direct"])
    check_static("static: 助手 0x0B05E2 直接调用者 1 处（0x0AF6EA）",
                 census["helpers"]["0x0B05E2"]["direct"] == ["0x0AF6EA"],
                 "direct=%s" % census["helpers"]["0x0B05E2"]["direct"])

    # ---- 动态用例 ----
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
    ctl_duration = 1.2 + PAIRS * INTERVAL + args.ctl_extra_secs
    cases = {}

    cases["natural_xfer"] = run_case(
        "natural_xfer", base, duration, ANCHORS,
        logw_pc=CB_DEC_B, logw_addr=GATE_D)

    cases["diag_full_long"] = run_case(
        "diag_full_long", full, duration, ANCHORS,
        u3_frames=[[0x01, 0x00, 0xFE]], stop_pcs=[SETFLG_8000],
        wait_timeout=25.0, logw_pc=CB_DEC_B, logw_addr=GATE_D,
        diagnostic=True)

    no_rlt = dict(full)
    no_rlt.pop("D300_A_RLT50")
    cases["diag_no_rlt50"] = run_case(
        "diag_no_rlt50", no_rlt, ctl_duration, ANCHORS,
        logw_pc=CB_DEC_B, logw_addr=GATE_D, diagnostic=True)

    no_t2 = dict(full)
    no_t2.pop("D300_A_TICK2")
    no_t2.pop("D300_TIMER2_VEC", None)
    no_t2.pop("D300_TIMER2_MS", None)
    cases["diag_no_tick2"] = run_case(
        "diag_no_tick2", no_t2, ctl_duration, ANCHORS,
        logw_pc=CB_DEC_B, logw_addr=GATE_D, diagnostic=True)

    no_both = dict(full)
    no_both.pop("D300_A_RLT50")
    no_both.pop("D300_A_TICK2")
    no_both.pop("D300_TIMER2_VEC", None)
    no_both.pop("D300_TIMER2_MS", None)
    cases["diag_no_both"] = run_case(
        "diag_no_both", no_both, ctl_duration, ANCHORS,
        logw_pc=CB_DEC_B, logw_addr=GATE_D, diagnostic=True)

    # ---- 动态断言 ----
    nat = cases["natural_xfer"]
    check("natural_xfer: trace 未截断",
          nat["trace"]["truncated"] is False,
          "steps=%d" % nat["trace"]["total_steps"])
    nc = nat["trace"]["counts"]
    check("natural_xfer: cb_dec_B 命中 5（R27/R28/R29 复现 8→3）",
          nc.get("cb_dec_b", 0) == 5, "n=%d" % nc.get("cb_dec_b", 0))
    check("natural_xfer: 计数 0x417F8 终态 = 3",
          nat["mem"]["cnt_B_417F8"] == 3,
          "cnt=%d" % nat["mem"]["cnt_B_417F8"])

    long = cases["diag_full_long"]
    check("diag_full_long: trace 未截断",
          long["trace"]["truncated"] is False,
          "steps=%d" % long["trace"]["total_steps"])
    lc = long["trace"]["counts"]
    check("diag_full_long: 计数 0x417F8 归零",
          long["mem"]["cnt_B_417F8"] == 0,
          "cnt=%d" % long["mem"]["cnt_B_417F8"])
    check("diag_full_long: cb_dec_B 命中 8",
          lc.get("cb_dec_b", 0) == 8, "n=%d" % lc.get("cb_dec_b", 0))
    check("diag_full_long: 0x08231A setflg 0x8000 命中 1",
          lc.get("setflg_8000", 0) == 1,
          "n=%d" % lc.get("setflg_8000", 0))

    for tag in ("diag_no_rlt50", "diag_no_tick2", "diag_no_both"):
        c = cases[tag]
        check("%s: trace 未截断" % tag, c["trace"]["truncated"] is False,
              "steps=%d" % c["trace"]["total_steps"])
        cc = c["trace"]["counts"]
        n_dec = cc.get("cb_dec_b", 0)
        info(tag, "cnt_B=%d cb_dec_b=%d 第6次及以后=%d accepts=%s" % (
            c["mem"]["cnt_B_417F8"], n_dec, max(0, n_dec - 5),
            json.dumps(c["accepts"])))

    # 尾部递减归属对照（INFO）
    for tag in ("diag_no_rlt50", "diag_no_tick2", "diag_no_both",
                "diag_full_long"):
        cc = cases[tag]["trace"]["counts"]
        info("upstream", "%s cb_dec_b=%d accepts19=%d accepts13=%d accepts2B=%d "
             "first=%d last=%d" % (
                 tag, cc.get("cb_dec_b", 0), cases[tag]["accepts"].get("19", 0),
                 cases[tag]["accepts"].get("13", 0),
                 cases[tag]["accepts"].get("2B", 0),
                 cases[tag]["trace"]["first"].get("cb_dec_b", 0),
                 cases[tag]["trace"]["total_steps"]))

    out = {
        "meta": {
            "probe": "probe_r30_flag9_tail_bit7.py",
            "round": "30-C",
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R30_KEEP", "0") == "1",
            "note": "诊断激励/PC 探针/logw 只读采样下的 QEMU 仿真结论；不等同"
                    "真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }
    out_path = ART / "r30_flag9_tail_bit7.json"
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R30_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s" % (
        PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
