#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r27_flag9_8000.py —— R27-C：flag9 `0x8000` 计数回调链（槽 0x417F4 / 计数 0x417F8）取证。

背景（KNOWN_ISSUES §一.1；R20 `r20_task1_flag9.md`、R21 `r21_task1_40100.md`、
R26 `r26_task8_gate.md`）：
  Task1 `wai_flg(9,0xE000,2)` @ `0x0815C6` 三位写者中，`0x2000/0x4000` 位于
  cmd1 handler `0x082572`（仅经 Task8 派发器 `0x0AD112` 到达，自然运行 0 命中）；
  第三位 `0x8000` 的唯一已知站点是 `0x08231A set_flg(9,0x8000)`，位于计数回调
  `0x0822F2`（槽 `0x417F4`）内。R20 xfer_both 自然组实测：regB_call `0x081514`
  注册计数 8，`cb_dec_B 0x0822CE` 命中 5 次、计数 `0x417F8` 8→3，块 `0x0808A4`
  5 次，`cbF4 0x0822F2` / `0x08231A` 0 命中。

本轮静态 + 动态查清这条 `0x8000` 计数回调链：
  1) 静态：反汇编 registrar B `0x081858`、递减包装 `0x0822CE`、回调 `0x0822F2`、
     派发块 `0x0808A4`；全镜像普查 `0x417F4/0x417F8/0x417EC/0x417F0/0x417FA`
     与门控字节 `0x3F40D/0x3F404` 的直接写/读/RMW/位测试站点；普查 `0x0822F2`、
     `0x0822CE`、`0x0808A4` 的直接调用者与 ROM 内函数指针引用；确认 `0x08231A`
     的调用入口与可达性。
  2) 动态：
     - `natural_xfer`：R20/R21 既定 A 侧 xfer_both 基线环境，只读快照 + 指令 trace，
       复现计数 8→3、槽保持 `0x0822F2`、`0x8000` 站点 0 命中；
     - `diag_full` / `diag_pregate`：R26-A 全诊断激励（RLT50 + TICK2 vec 0x13 +
       UART1 七对 `55 57` + UART3 帧 `01 00 FE`，pregate 挂 `0x0ACC84` 清位放行）
       对照，记录同项计数/槽/flag9/受理向量；
     - `cfa_count`：诊断反事实（gdbstub 直写计数 `0x417F8=1`），观察回调是否被
       递减到 0、`0x08231A` 是否置位 flag9 bit15、Task1 是否被 `0xE000` 唤醒。
       该例所有结论均属诊断激励/内存反事实，不等同自然启动或真机。

边界声明：本轮未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` C/H，未重建，未做 git
操作；除 `cfa_count` 一例的 gdbstub 直写计数外，不对内核 RAM 挂字节 watch、不写 RAM
伪造事件/IRQ。动态诊断激励例（RLT50 替身、TICK2、手工 UART 帧、poke/gdb 直写）
不等同真实 D300 硬件时序、自然启动路径或真机行为。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r27_flag9_8000.py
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
import probe_fw_update_full as pf          # Hmp / write_mem 复用

QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
PROPS = os.path.join(REPO, "data", "realos-systemcalls.properties")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r27_flag9_8000"
WORK = os.environ.get("D300_R27_WORK", "/home/poohfch/d300work/r27_flag9_8000")

BASE = 0x80000
TBR = 0xFFC00
PAIRS = 7
INTERVAL = 0.20
TRACE_LIMIT = 40_000_000

# ---- 地址常量（R20/R21/R26 已反汇编复核）----
T1_INIT = 0x081400
REG_A_CALL = 0x081462      # 0x81744 注册槽 0x417EC / 计数 0x417F0
REG_B_CALL = 0x081514      # 0x81858 注册槽 0x417F4 / 计数 0x417F8
ISR_2B = 0x080588          # timer ISR（R20 动态：vec 0x2B 受理）
BLOCK_A4 = 0x0808A4        # ISR 内位派发片段 → call cb_dec_B
CB_DEC_A = 0x08223A        # 递减 0x417F0 → 调槽 0x417EC
CB_DEC_B = 0x0822CE        # 递减 0x417F8 → 调槽 0x417F4
CB_EC = 0x08225E           # 0x417EC 链头回调
CB_F4 = 0x0822F2           # 0x417F4 回调（置 flag9 0x8000）
SETFLG_8000 = 0x08231A     # cbF4 内 set_flg(9,0x8000) int 站点
CB_24F8 = 0x0824F8         # 派发块 0x0808A4 兄弟回调（0x3F40D bit3 门控）
CB_DDE0C = 0x0DDE0C        # 派发块兄弟回调（0x3F40D bit5 门控）
WAI_E000 = 0x0815C6
RET_E000 = 0x0815C8
DISP = 0x0AD112
CMD1 = 0x082572
ENTRY8 = 0x0ACC32
PREGATE = 0x0ACC84         # R26 放行反事实锚点（0x41A56 bit3 清位）

# 槽 / 计数 / 门控 RAM
CB_B = 0x417F4
CNT_B = 0x417F8
CB_A = 0x417EC
CNT_A = 0x417F0
CNT_C = 0x417FA
GATE_D = 0x3F40D
GATE_4 = 0x3F404
FLAG_EA = 0x3F0EA
HAND_SLOT1 = 0x3F160
TCB1 = 0x459FC
FLAG9 = 0x45CB8

TARGETS = {
    T1_INIT: "t1_init",
    REG_A_CALL: "regA_call",
    REG_B_CALL: "regB_call",
    ISR_2B: "isr_2b",
    BLOCK_A4: "block_a4",
    CB_DEC_A: "cb_dec_a",
    CB_DEC_B: "cb_dec_b",
    CB_EC: "cb_ec",
    CB_F4: "cb_f4",
    SETFLG_8000: "setflg_8000",
    CB_24F8: "cb_24f8",
    CB_DDE0C: "cb_dde0c",
    WAI_E000: "wai_e000",
    RET_E000: "ret_e000",
    DISP: "disp",
    CMD1: "cmd1",
    ENTRY8: "entry8",
}

ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
REG_RE = re.compile(
    r"FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)"
    r" r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+) "
    r"r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+) "
    r"r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+) "
    r"r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+) "
    r"r12=0x([0-9A-Fa-f]+)")

PASS = 0
FAIL = 0
INFOS = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS  %s %s" % (name, detail), flush=True)
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, detail), flush=True)


def info(tag, msg):
    INFOS.append([tag, msg])
    print("INFO  [%s] %s" % (tag, msg), flush=True)


# --------------------------------------------------------------------------- #
# 静态复核
# --------------------------------------------------------------------------- #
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


WRITE_MN = {"stb", "sth", "st"}
READ_MN = {"ldub", "lduh", "ld"}
RMW_MN = {"bandl", "bandh", "borl", "borh", "beorl", "beorh"}
TEST_MN = {"btstl", "btsth"}
TRACK_BRK = {"ldi:20", "ldi:32", "ldi:8", "mov", "ldub", "lduh", "ld"}


def classify_site(ins, i):
    pc, mn, v, _ = ins[i]
    reg = v.get("ri")
    out = {"pc": "0x%06X" % pc, "load_mn": mn, "reg": reg,
           "writes": [], "reads": [], "rmw": [], "tests": []}
    if reg is None:
        return out
    for j in range(i + 1, min(i + 14, len(ins))):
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


def static_census():
    from fr_emu import TABLE as _T
    TABLE_decode = _T.decode
    fw, ins = decode_fw()
    by_pc = {pc: (mn, v, size) for pc, mn, v, size in ins}

    # 1) 槽 / 计数 / 门控 RAM 立即数引用普查
    targets = {CB_B: "cb_B_417F4", CNT_B: "cnt_B_417F8", CB_A: "cb_A_417EC",
               CNT_A: "cnt_A_417F0", CNT_C: "cnt_C_417FA", GATE_D: "gate_D_3F40D",
               GATE_4: "gate_4_3F404", FLAG_EA: "flag_EA_3F0EA",
               HAND_SLOT1: "hand_slot1_3F160"}
    refs = {k: [] for k in targets}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in refs:
            refs[imm].append(classify_site(ins, i))

    # 2) 直接调用者普查
    reg_b_entry = call_target(REG_B_CALL, by_pc[REG_B_CALL][1])
    funcs = {reg_b_entry: "registrar_B",
             0x081744: "registrar_A", CB_DEC_B: "cb_dec_B",
             CB_DEC_A: "cb_dec_A", CB_F4: "cb_f4", BLOCK_A4: "block_a4",
             CB_24F8: "cb_24f8", CB_DDE0C: "cb_dde0c"}
    callers = {k: [] for k in funcs}
    for pc, mn, v, _ in ins:
        if mn in ("call", "call:d"):
            t = call_target(pc, v)
            if t in callers:
                callers[t].append(pc)

    # 3) ROM 内 BE u32 函数指针引用（代码目标）
    code_targets = {0x0808A4, CB_F4, CB_DEC_B, CB_DEC_A, 0x081858, 0x081744,
                    CB_24F8, CB_DDE0C, 0x082320}
    ptrs = []
    for o in range(0, len(fw) - 3, 2):
        w = struct.unpack_from(">I", fw, o)[0]
        if w in code_targets:
            ptrs.append({"rom": "0x%06X" % (BASE + o), "target": "0x%06X" % w})

    # 4) 关键片段反汇编（记录立即数/调用目标/位掩码）
    def seg(lo, hi):
        rows = []
        o = lo - BASE
        while o < hi - BASE:
            d = TABLE_decode(fw, o)
            if d is None:
                break
            mn, _bs, v, size, _w = d
            imm = v.get("i20", v.get("i32", v.get("i8")))
            tgt = call_target(BASE + o, v) if mn in ("call", "call:d") else None
            rows.append({"pc": "0x%06X" % (BASE + o), "mn": mn,
                         "imm": ("0x%X" % imm) if imm is not None else None,
                         "u4": v.get("u4"), "ri": v.get("ri"),
                         "rj": v.get("rj"),
                         "target": ("0x%06X" % tgt) if tgt else None})
            o += size
        return rows

    segments = {
        "registrar_B_081858": seg(0x081858, 0x081874),
        "registrar_A_081744": seg(0x081744, 0x08175E),
        "cb_dec_B_0822CE": seg(0x0822CE, 0x0822F2),
        "cb_f4_0822F2": seg(0x0822F2, 0x082320),
        "block_a4_0808A4": seg(0x08089C, 0x0808C6),
        "cb_dec_A_08223A": seg(0x08223A, 0x08225C),
    }

    # 5) 0x08231A 站点核验：cbF4 内 int 0xD0，前置 r5=0x8000、r4=9
    s8000 = None
    for pc, mn, v, _ in ins:
        if pc == SETFLG_8000 and mn == "int":
            s8000 = {"pc": "0x%06X" % pc, "mn": mn}
            break

    # 6) 0x417F8 写者/递减站点汇总（供断言）
    cnt_b_refs = refs[CNT_B]
    cnt_b_writers = sorted({w for s in cnt_b_refs for w in s["writes"]})
    cnt_b_reads = sorted({r for s in cnt_b_refs for r in s["reads"]})
    # 初始值写者：registrar B 0x081864；递减回写：cb_dec_B 0x0822D8
    cnt_b_initial = [w for w in cnt_b_writers if w == "0x081864"]
    cnt_b_writeback = [w for w in cnt_b_writers if w != "0x081864"]
    cb_b_refs = refs[CB_B]
    cb_b_writers = sorted({w for s in cb_b_refs for w in s["writes"]})
    cb_b_readers = sorted({r for s in cb_b_refs for r in s["reads"]})

    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "refs": {("0x%X" % k): v for k, v in refs.items()},
        "callers": {("0x%06X" % k): ["0x%06X" % x for x in cs]
                    for k, cs in callers.items()},
        "rom_pointers": ptrs,
        "segments": segments,
        "site_8000": s8000,
        "summary": {
            "cnt_b_writers": cnt_b_writers,
            "cnt_b_initial_writer": cnt_b_initial,
            "cnt_b_dec_writeback": cnt_b_writeback,
            "cnt_b_reads": cnt_b_reads,
            "cb_b_writers": cb_b_writers,
            "cb_b_readers": cb_b_readers,
            "registrar_B_entry": "0x%06X" % reg_b_entry,
        },
    }


# --------------------------------------------------------------------------- #
# 动态用例
# --------------------------------------------------------------------------- #
def parse_trace(path):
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
                lab = TARGETS.get(pc)
                if lab is None:
                    continue
                counts[lab] += 1
                if lab not in first:
                    first[lab] = step
    return dict(counts), first, total


def wait_trace_pcs(trace, pcs, timeout):
    """轮询 trace 文件，直到命中任一 PC 或超时；返回 (hit_pc, last_step, total)。"""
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


def parse_case(tag, env_kw, duration, trace_limit, u3_frames=None,
               poke_on_pc=None, poke_set=None, poke_max=1,
               cfa_write=None, stop_pcs=None, wait_timeout=25.0):
    """运行一例。cfa_write: {addr: bytes} —— gdbstub 直写（诊断反事实，标注 INFO）。"""
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r27_%s_" % tag, dir=WORK)
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    err_path = os.path.join(tmp, "err.txt")
    port = pnf.free_port()
    servers = {}
    conns = {}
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
    if poke_on_pc is not None:
        cmd += ["-global", "fr-cpu.poke-on-pc=0x%X" % poke_on_pc,
                "-global", "fr-cpu.poke-set=%s" % poke_set,
                "-global", "fr-cpu.poke-max=%d" % poke_max]

    ef = open(err_path, "w")
    p = None
    g = None
    stopped_by = "duration"
    hit_pc = None
    result = {"tag": tag,
              "env": {k: v for k, v in env_kw.items()
                      if k.startswith("D300_") and not k.endswith("_SOCK")},
              "poke": {"on_pc": ("0x%06X" % poke_on_pc) if poke_on_pc else None,
                       "set": poke_set, "max": poke_max},
              "cfa_write": {("0x%08X" % a): list(d)
                            for a, d in cfa_write.items()} if cfa_write else None,
              "trace_limit": trace_limit, "u3_frames": u3_frames,
              "stopped_by": stopped_by, "hit_pc": ("0x%06X" % hit_pc) if hit_pc else None}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()
        stopped_by = "duration"
        hit_pc = None
        if stop_pcs:
            hit_pc, _last, _tot = wait_trace_pcs(trace, stop_pcs, wait_timeout)
            stopped_by = "pc" if hit_pc is not None else "timeout"
            if hit_pc is not None:
                time.sleep(0.15)
        else:
            time.sleep(duration)
        g.interrupt()
        time.sleep(0.15)

        # 诊断反事实：gdbstub 直写 RAM（仅 cfa_count 例；标注诊断激励）
        cfa_applied = []
        if cfa_write:
            for addr, data in cfa_write.items():
                pf.write_mem(g, addr, data)
                cfa_applied.append({"addr": "0x%08X" % addr,
                                     "bytes": list(data)})
            info("cfa_count", "gdbstub 直写计数（诊断反事实）：%s；继续观测窗口"
                 % json.dumps(cfa_applied, ensure_ascii=False))
            g.cont()
            time.sleep(2.0)
            g.interrupt()
            time.sleep(0.15)

        def rd(a, n):
            return list(g.read(a, n))

        cb_b = struct.unpack(">I", bytes(rd(CB_B, 4)))[0]
        cnt_b = struct.unpack(">H", bytes(rd(CNT_B, 2)))[0]
        cb_a = struct.unpack(">I", bytes(rd(CB_A, 4)))[0]
        cnt_a = struct.unpack(">H", bytes(rd(CNT_A, 2)))[0]
        cnt_c = struct.unpack(">H", bytes(rd(CNT_C, 2)))[0]
        neighbor = rd(CNT_B - 2, 8)  # 0x417F6..0x417FD，邻址原始字节复核
        tcb1 = rd(TCB1, 0x30)
        fl9 = rd(FLAG9, 16)
        gate_d = rd(GATE_D, 1)[0]
        gate_4 = rd(GATE_4, 1)[0]
        flag_ea = rd(FLAG_EA, 1)[0]
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None

        counts, first, total = parse_trace(trace)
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
            "cb_A_417EC": "0x%08X" % cb_a,
            "cnt_A_417F0": cnt_a,
            "cnt_C_417FA": cnt_c,
            "neighbor_417F6_417FD": ["%02X" % b for b in neighbor],
            "gate_D_3F40D": "0x%02X" % gate_d,
            "gate_4_3F404": "0x%02X" % gate_4,
            "flag_EA_3F0EA": "0x%02X" % flag_ea,
            "tcb1": ["%02X" % b for b in tcb1],
            "tcb1_state": "0x%08X" % struct.unpack(">I", bytes(tcb1[8:12]))[0],
            "tcb1_wait_mask": "0x%08X" % struct.unpack(">I", bytes(tcb1[12:16]))[0],
            "flag9": bytes(fl9).hex(),
            "flag9_value": "0x%08X" % struct.unpack(">I", bytes(fl9[8:12]))[0],
            "pc_final": ("0x%06X" % pc_final) if pc_final else None,
        }
        result["cfa_applied"] = cfa_applied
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
             "cb_B=0x%08X cnt_B=%d cb_A=0x%08X cnt_A=%d cnt_C=%d gate_D=0x%02X "
             "flag9=%s tcb1_state=%s wait=%s" % (
                 cb_b, cnt_b, cb_a, cnt_a, cnt_c, gate_d,
                 result["mem"]["flag9_value"], result["mem"]["tcb1_state"],
                 result["mem"]["tcb1_wait_mask"]))
        info("case_%s" % tag, "counts=%s" % json.dumps(counts, ensure_ascii=False))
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
        keep = os.environ.get("D300_R27_KEEP", "0") == "1"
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
    ap.add_argument("--keep", action="store_true", help="保留大 trace（调试用）")
    ap.add_argument("--extra-secs", type=float, default=1.0)
    args = ap.parse_args()
    if args.keep:
        os.environ["D300_R27_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言 ----
    callers_b = census["callers"].get(census["summary"]["registrar_B_entry"], [])
    check("static: registrar B 0x081858 唯一直接调用者为 0x081514",
          callers_b == ["0x081514"], "got=%s" % callers_b)
    check("static: 0x417F8 初始值写者仅 registrar B 站点 0x081864",
          census["summary"]["cnt_b_initial_writer"] == ["0x081864"],
          "initial=%s" % census["summary"]["cnt_b_initial_writer"])
    check("static: 0x417F8 递减回写站点仅 cb_dec_B 0x0822D8",
          census["summary"]["cnt_b_dec_writeback"] == ["0x0822D8"],
          "writeback=%s" % census["summary"]["cnt_b_dec_writeback"])
    check("static: cbF4 0x0822F2 无直接调用者（仅槽 0x417F4 间接调用）",
          census["callers"].get("0x0822F2", []) == [],
          "callers=%s" % census["callers"].get("0x0822F2", []))
    check("static: 0x08231A 为 cbF4 内 int 站点",
          census["site_8000"] is not None and census["site_8000"]["mn"] == "int",
          "site=%s" % census["site_8000"])
    info("static", "ROM 内指向链上代码目标的 BE u32 指针：%s"
         % json.dumps(census["rom_pointers"], ensure_ascii=False))
    info("static", "0x417F4 写者=%s 读者=%s" % (
        census["summary"]["cb_b_writers"], census["summary"]["cb_b_readers"]))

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
    cases = {}

    # 1) 自然 xfer_both 基线（R20/R21 既定 A 侧环境，只读快照）
    cases["natural_xfer"] = parse_case(
        "natural_xfer", base, duration, TRACE_LIMIT)

    # 2) R26-A 全诊断激励基线（对照：同项计数/槽/flag9/受理向量）
    cases["diag_full"] = parse_case(
        "diag_full", full, duration, TRACE_LIMIT,
        u3_frames=[[0x01, 0x00, 0xFE]])

    # 2b) 长窗口对照：同 full 激励，按 R27-A baseline 方式等到 0x08231A/0x0815C6
    #     命中或 25s 超时，观测链 B 是否在更长虚拟步数内归零（时间敏感性复核）
    cases["diag_full_long"] = parse_case(
        "diag_full_long", full, duration, TRACE_LIMIT,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[SETFLG_8000], wait_timeout=25.0)

    # 3) R26-A 放行反事实例（pregate 清位；对照放行例计数是否变化）
    cases["diag_pregate"] = parse_case(
        "diag_pregate", full, duration, TRACE_LIMIT,
        u3_frames=[[0x01, 0x00, 0xFE]],
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1)

    # 4) 诊断反事实：自然环境下 gdbstub 直写计数 0x417F8=1，观察回调是否归零触发
    cfa_cnt1 = struct.pack(">H", 1)
    cases["cfa_count"] = parse_case(
        "cfa_count", base, duration, TRACE_LIMIT,
        cfa_write={CNT_B: cfa_cnt1})

    # ---- 动态断言 / 观测 ----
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
    check("natural_xfer: Task8 派发器/handler 仍 0 命中",
          nc.get("disp", 0) == 0 and nc.get("cmd1", 0) == 0,
          "disp=%d cmd1=%d" % (nc.get("disp", 0), nc.get("cmd1", 0)))
    info("natural_xfer",
         "cb_dec_b=%d block_a4=%d cb_f4=%d setflg_8000=%d cnt_B=%d "
         "flag9=%s" % (nc.get("cb_dec_b", 0), nc.get("block_a4", 0),
                       nc.get("cb_f4", 0), nc.get("setflg_8000", 0),
                       nat["mem"]["cnt_B_417F8"], nat["mem"]["flag9_value"]))

    for tag in ("diag_full", "diag_full_long", "diag_pregate"):
        r = cases[tag]
        check("%s: trace 未截断" % tag, r["trace"]["truncated"] is False,
              "steps=%d" % r["trace"]["total_steps"])
        rc = r["trace"]["counts"]
        info(tag, "stopped=%s hit=%s cb_dec_b=%d block_a4=%d cb_f4=%d "
             "setflg_8000=%d cnt_B=%d neighbor=%s cb_B=%s flag9=%s accepts=%s" % (
                 r.get("stopped_by"), r.get("hit_pc"),
                 rc.get("cb_dec_b", 0), rc.get("block_a4", 0),
                 rc.get("cb_f4", 0), rc.get("setflg_8000", 0),
                 r["mem"]["cnt_B_417F8"],
                 " ".join(r["mem"]["neighbor_417F6_417FD"]),
                 r["mem"]["cb_B_417F4"], r["mem"]["flag9_value"],
                 json.dumps(r["accepts"])))

    cfa = cases["cfa_count"]
    check("cfa_count: trace 未截断", cfa["trace"]["truncated"] is False,
          "steps=%d" % cfa["trace"]["total_steps"])
    cc = cfa["trace"]["counts"]
    info("cfa_count", "诊断反事实（gdb 直写 cnt_B=1）：cb_dec_b=%d cb_f4=%d "
         "setflg_8000=%d ret_e000=%d cnt_B=%d cb_B=%s flag9=%s" % (
             cc.get("cb_dec_b", 0), cc.get("cb_f4", 0),
             cc.get("setflg_8000", 0), cc.get("ret_e000", 0),
             cfa["mem"]["cnt_B_417F8"], cfa["mem"]["cb_B_417F4"],
             cfa["mem"]["flag9_value"]))
    info("boundary", "diag_full/diag_pregate/cfa_count 的动态结论均来自 QEMU "
         "诊断激励/内存反事实（RLT50 替身、TICK2 vec 0x13、手工 UART 帧、"
         "poke/gdb 直写 RAM），不等同真实硬件、自然启动或真机行为")

    out = {
        "meta": {
            "probe": "probe_r27_flag9_8000.py",
            "round": "27-C",
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R27_KEEP", "0") == "1",
            "note": "诊断激励/内存反事实下的 QEMU 仿真结论；不等同真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS)},
        "infos": INFOS,
    }
    out_path = ART / "r27_flag9_8000.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R27_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
