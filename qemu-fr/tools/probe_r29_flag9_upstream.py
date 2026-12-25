#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r29_flag9_upstream.py —— R29-C：0x3F40D bit2 / 0x3F407 bit7 上游取证。

背景（KNOWN_ISSUES §1.1 Round 27-C/28-C；R27 `r27_flag9_8000.md`、
R28 `r28_flag9_upstream.md`）：
  链 B 注册 `0x081514 → 0x081858`，计数 `0x417F8=8`，回调槽 `0x417F4=0x0822F2`，
  递减包装 `0x0822CE`（回写 `0x0822D8`），归零经槽 call `0x0822F2 → 0x08231A
  set_flg(9,0x8000)`。派发唯一入口是 timer ISR `0x080588`（vec 0x2B）内
  `0x0808A0` 测试 `0x3F40D` bit2。自然 `natural_xfer` 计数 8→3（cb_dec_B=5），
  全激励长例 `diag_full_long` 归零（cb_dec_B=8）。R28 遗留：
    ① 0x3F40D 清位 RMW 站点上下游、替身 handler 是否间接抬门控未闭环；
    ② 0x3F407 bit7（终态 0x80）置/清站点与 handler 0x0AF6C8 语义未拆；
    ③ 基址+Disp/间接写扫描未补；
    ④ 第 6–8 次递减是替身自周期还是外部真实事件未判定。

本轮静态 + 动态只读：
  1) 静态：全量定位 0x3F40D / 0x3F407 的直接写 / 位 RMW / 位测试站点，
     按 fr30 掩码语义（bandl/bandh 为 AND 保留另一半字节；borl/borh 为 OR）
     分类 set/clear bits，列所属函数、直接/间接调用者、ROM 数据指针；
     反汇编 handler 0x0AF6C8 函数体与两个助手；补 dmov 绝对地址写、
     基址+Disp/R13+Rj 可达性普查。
  2) 动态：沿用 R28 `natural_xfer` / `diag_full_long` 配置，PC 探针 + gdb 只读
     快照；三组最小对照（去 RLT50 / 去 TICK2 / 两者皆去）判断第 6–8 次递减归属；
     `cfa_hold_bit2` 为诊断反事实（poke 强制门控 bit2），结论不充自然证明。

边界声明：未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` C/H，未重建，未做 git
操作，未改 KNOWN_ISSUES/README/既有报告。除 `cfa_hold_bit2` 的 poke 反事实外，
不对 A 侧内核 RAM 挂字节 watch、不写 RAM 伪造事件/IRQ。诊断激励例（RLT50 vec
0x19、TICK2 vec 0x13、手工 UART 帧、poke）不等同真实 D300 硬件时序、自然启动
路径或真机行为。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r29_flag9_upstream.py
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r29_flag9_upstream"
WORK = os.environ.get("D300_R29_WORK", "/home/poohfch/d300work/r29_flag9_upstream")

BASE = 0x80000
TBR = 0xFFC00
PAIRS = 7
INTERVAL = 0.20
TRACE_LIMIT = 40_000_000

# ---- 链 B 锚点（R20/R26/R27/R28 已反汇编复核）----
REG_B_CALL = 0x081514
ISR_2B = 0x080588
BIT2_TEST = 0x0808A0
BLOCK_A4 = 0x0808A4
CB_DEC_B = 0x0822CE
DEC_WRITEBACK = 0x0822D8
CB_F4 = 0x0822F2
SETFLG_8000 = 0x08231A
CB_24F8 = 0x0824F8
CB_DDE0C = 0x0DDE0C
CB_A9822 = 0x0A9822
HND_0AF6C8 = 0x0AF6C8
WAI_E000 = 0x0815C6
RET_E000 = 0x0815C8

CB_B = 0x417F4
CNT_B = 0x417F8
FLAG9 = 0x45CB8
GATE_LO = 0x3F402
GATE_HI = 0x3F40D
GATE_D = 0x3F40D
GATE_7 = 0x3F407

# 0x13 / 0x19 替身 handler（R23 槽位表复核：0x13→0x3F028=0x0ACBDA，
# 0x19→0x3F040=0x0ACAFE）
PROXY_HANDLERS = {0x0ACBDA: "proxy_0ACBDA_vec13",
                  0x0ACAFE: "proxy_0ACAFE_vec19"}

ANCHORS = {
    REG_B_CALL: "regB_call",
    ISR_2B: "isr_2b",
    BIT2_TEST: "bit2_test",
    BLOCK_A4: "block_a4",
    CB_DEC_B: "cb_dec_b",
    DEC_WRITEBACK: "dec_writeback",
    CB_F4: "cb_f4",
    SETFLG_8000: "setflg_8000",
    CB_24F8: "cb_24f8",
    CB_DDE0C: "cb_dde0c",
    CB_A9822: "cb_a9822",
    HND_0AF6C8: "hnd_0af6c8",
    WAI_E000: "wai_e000",
    RET_E000: "ret_e000",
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
# 静态复核
# --------------------------------------------------------------------------- #
WRITE_MN = {"stb", "sth", "st"}
READ_MN = {"ldub", "lduh", "ld"}
RMW_MN = {"bandl", "bandh", "borl", "borh", "beorl", "beorh"}
TEST_MN = {"btstl", "btsth"}
TRACK_BRK = {"ldi:20", "ldi:32", "ldi:8", "mov", "ldub", "lduh", "ld"}

DMOV = {"dmov", "dmovh", "dmovb"}
DIRK = {"dmov": "dir10", "dmovh": "dir9", "dmovb": "dir8"}
SC = {"dmov": 4, "dmovh": 2, "dmovb": 1}


def rmw_bits(mn, u4):
    """按 fr30 语义返回 (置位 bits, 清位 bits)。

    bandl: mask = u4|0xF0，old & mask → 清低 nibble 中 u4=0 的位，高 nibble 保留；
    bandh: mask = (u4<<4)|0x0F，old & mask → 清高 nibble 中 u4=0 的位，低保留；
    borl:  old | u4（低 nibble 置位）；borh: old | (u4<<4)（高 nibble 置位）。
    """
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


def classify(ins, i):
    pc, mn, v, _ = ins[i]
    reg = v.get("ri")
    out = {"pc": "0x%06X" % pc, "load": mn, "reg": reg,
           "writes": [], "reads": [], "rmw": [], "tests": []}
    if reg is None:
        return out
    for j in range(i + 1, min(i + 20, len(ins))):
        pc2, mn2, v2, _ = ins[j]
        dest = v2.get("ri", v2.get("rj"))
        if mn2 in TRACK_BRK and dest == reg:
            break
        if mn2 in WRITE_MN and v2.get("rj") == reg:
            out["writes"].append("0x%06X" % pc2)
        elif mn2 in READ_MN and v2.get("rj") == reg:
            out["reads"].append("0x%06X" % pc2)
        elif mn2 in RMW_MN and v2.get("ri") == reg:
            out["rmw"].append(("0x%06X" % pc2, mn2, v2.get("u4")))
        elif mn2 in TEST_MN and v2.get("ri") == reg:
            out["tests"].append(("0x%06X" % pc2, mn2, v2.get("u4")))
        if mn2 in ("ret", "ret:d", "enter", "leave", "reti"):
            break
    return out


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
                indirect.append("0x%06X(ldi@0x%06X)" % (pc,
                                                      loaded.pop(v.get("ri"))))
    ptrs = []
    for o in range(0, len(fw) - 3):
        if struct.unpack(">I", fw[o:o + 4])[0] == func:
            ptrs.append("0x%06X" % (BASE + o))
    return direct, indirect, ptrs


def dump_body(ins, entry, maxn=160):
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


def static_census(ins, fw):
    gate_addrs = list(range(GATE_LO, GATE_HI + 1))
    refs = {g: [] for g in gate_addrs}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in refs:
            refs[imm].append(i)

    writers = {g: [] for g in gate_addrs}
    readers = {g: [] for g in gate_addrs}
    tests = {g: [] for g in gate_addrs}
    for g in gate_addrs:
        for i in refs[g]:
            c = classify(ins, i)
            for w in c["writes"]:
                writers[g].append({"pc": w, "kind": "direct_store"})
            for r in c["reads"]:
                readers[g].append(r)
            for rpc, rmn, u4 in c["rmw"]:
                si = next(q for q, x in enumerate(ins) if x[0] == int(rpc, 16))
                fs = func_start(ins, si)
                d, ind, ptr = callers_of(ins, fw, fs)
                setb, clrb = rmw_bits(rmn, u4)
                writers[g].append({
                    "pc": rpc, "kind": "rmw", "mn": rmn, "u4": u4,
                    "set_bits": setb, "clear_bits": clrb,
                    "func": "0x%06X" % fs,
                    "callers_direct": d, "callers_indirect": ind, "ptrs": ptr,
                })
            for tpc, tmn, u4 in c["tests"]:
                tbit = (u4 or 0).bit_length() - 1
                if tmn == "btsth":
                    tbit += 4
                tests[g].append({"pc": tpc, "mn": tmn, "u4": u4, "bit": tbit})

    # dmov 绝对地址写扫描（0x3F402..D）
    dmov_writes = []
    for pc, mn, v, _ in ins:
        if mn in DMOV:
            a = v[DIRK[mn]] * SC[mn]
            if GATE_LO <= a <= GATE_HI:
                dmov_writes.append({"pc": "0x%06X" % pc, "mn": mn,
                                     "addr": "0x%X" % a})

    # 门控常量载入的寄存器分布（判断 R13+Rj / R14+disp / R15+udisp6 可达性）
    loaded_regs = collections.Counter()
    for pc, mn, v, _ in ins:
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if isinstance(imm, int) and GATE_LO <= imm <= GATE_HI:
            loaded_regs[v.get("ri")] += 1
    disp_regs = {r: n for r, n in loaded_regs.items() if r in (13, 14, 15)}

    # ROM 数据指针指向门控 RAM / 计数槽
    rom_ptrs = {"gate": [], "cnt_cb": []}
    for o in range(0, len(fw) - 3):
        w = struct.unpack(">I", fw[o:o + 4])[0]
        if GATE_LO <= w <= GATE_HI:
            rom_ptrs["gate"].append("0x%06X" % (BASE + o))
        if 0x417F0 <= w <= 0x417FA:
            rom_ptrs["cnt_cb"].append("0x%06X" % (BASE + o))

    # 替身 handler 是否引用门控字节
    proxy_gate_refs = {}
    for f, label in PROXY_HANDLERS.items():
        body = dump_body(ins, f)
        hits = []
        for p, m, vv in body:
            imm = vv.get("i20", vv.get("i32", vv.get("i8")))
            if isinstance(imm, int) and GATE_LO <= imm <= GATE_HI:
                hits.append({"pc": "0x%06X" % p, "mn": m,
                             "addr": "0x%X" % imm})
        proxy_gate_refs[label] = {"entry": "0x%06X" % f, "gate_refs": hits}

    # 0x0AF6C8 函数体拆解
    hnd = dump_body(ins, HND_0AF6C8)
    hnd_rows, hnd_ldi, hnd_calls, hnd_sys = [], [], [], []
    for p, m, vv in hnd:
        imm = vv.get("i20", vv.get("i32", vv.get("i8")))
        tgt = call_target(p, vv) if m in ("call", "call:d") else None
        hnd_rows.append({"pc": "0x%06X" % p, "mn": m,
                         "imm": ("0x%X" % imm) if imm is not None else None,
                         "u4": vv.get("u4"), "ri": vv.get("ri"),
                         "rj": vv.get("rj"),
                         "target": ("0x%06X" % tgt) if tgt else None})
        if m == "ldi:20":
            hnd_ldi.append({"pc": "0x%06X" % p, "reg": vv.get("ri"),
                            "val": "0x%X" % vv.get("i20")})
        if m in ("call", "call:d"):
            hnd_calls.append({"pc": "0x%06X" % p,
                              "target": ("0x%06X" % tgt) if tgt else None})
        if m == "int":
            hnd_sys.append({"pc": "0x%06X" % p, "u8": vv.get("u8")})

    # 助手 0x0B03E4 / 0x0B05E2 调用者
    helpers = {}
    for f in (0x0B03E4, 0x0B05E2):
        d, ind, ptr = callers_of(ins, fw, f)
        helpers["0x%06X" % f] = {"callers_direct": d,
                                 "callers_indirect": ind, "ptrs": ptr}

    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "writers": {("0x%X" % g): writers[g] for g in gate_addrs},
        "readers": {("0x%X" % g): readers[g] for g in gate_addrs},
        "tests": {("0x%X" % g): tests[g] for g in gate_addrs},
        "dmov_writes": dmov_writes,
        "loaded_regs": {str(k): v for k, v in loaded_regs.items()},
        "disp_reachable_regs": disp_regs,
        "rom_ptrs": rom_ptrs,
        "proxy_gate_refs": proxy_gate_refs,
        "handler_0AF6C8": {"entry": "0x%06X" % HND_0AF6C8,
                           "rows": hnd_rows, "ldi": hnd_ldi,
                           "calls": hnd_calls, "syscalls": hnd_sys},
        "helpers": helpers,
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


def parse_logw(log):
    """解析 logw 只读采样序列（地址/值/pc/步数）。"""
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


def parse_case(tag, env_kw, duration, trace_limit, targets,
               u3_frames=None, stop_pcs=None, wait_timeout=25.0,
               logw_pc=None, logw_addr=None,
               poke_on_pc=None, poke_set=None, poke_max=1,
               diagnostic=False):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r29_%s_" % tag, dir=WORK)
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
    if logw_pc is not None:
        cmd += ["-global", "fr-cpu.logw-on-pc=0x%X" % logw_pc,
                "-global", "fr-cpu.logw-addr=0x%X" % logw_addr]
    if poke_on_pc is not None:
        cmd += ["-global", "fr-cpu.poke-on-pc=0x%X" % poke_on_pc,
                "-global", "fr-cpu.poke-set=%s" % poke_set,
                "-global", "fr-cpu.poke-max=%d" % poke_max]

    ef = open(err_path, "w")
    p = None
    g = None
    stopped_by = "duration"
    hit_pc = None
    result = {"tag": tag, "diagnostic": diagnostic,
              "env": {k: v for k, v in env_kw.items()
                      if k.startswith("D300_") and not k.endswith("_SOCK")},
              "poke": {"on_pc": ("0x%06X" % poke_on_pc) if poke_on_pc else None,
                       "set": poke_set, "max": poke_max},
              "logw": {"pc": ("0x%06X" % logw_pc) if logw_pc else None,
                       "addr": ("0x%X" % logw_addr) if logw_addr else None},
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

        cb_b = struct.unpack(">I", bytes(g.read(CB_B, 4)))[0]
        cnt_b = struct.unpack(">H", bytes(g.read(CNT_B, 2)))[0]
        gates = list(g.read(GATE_LO, GATE_HI - GATE_LO + 1))
        fl9 = g.read(FLAG9, 16)
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None

        counts, first, total = parse_trace(trace, targets)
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
            "flag9": bytes(fl9).hex(),
            "flag9_value": "0x%08X" % struct.unpack(">I", bytes(fl9[8:12]))[0],
            "pc_final": ("0x%06X" % pc_final) if pc_final else None,
        }
        result["sent"] = dict(sent)
        result["accepts"] = dict(accepts)
        result["logw"] = logw_rows
        result["trace"] = {"total_steps": total,
                            "truncated": total >= trace_limit,
                            "counts": counts, "first": first}
        info("case_%s" % tag,
             "steps=%d truncated=%s accepts=%s sent=%s" % (
                 total, result["trace"]["truncated"], dict(accepts),
                 "u1=%d/u3=%d" % (sent["u1"], sent["u3"])))
        info("case_%s" % tag,
             "cnt_B=%d cb_B=%s gate_D=%02X gate_7=%02X flag9=%s "
             "cb_dec_b=%d block_a4=%d bit2_test=%d cb_f4=%d setflg=%d" % (
                 cnt_b, result["mem"]["cb_B_417F4"],
                 gates[GATE_HI - GATE_LO], gates[GATE_7 - GATE_LO],
                 result["mem"]["flag9_value"],
                 counts.get("cb_dec_b", 0), counts.get("block_a4", 0),
                 counts.get("bit2_test", 0), counts.get("cb_f4", 0),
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
        keep = os.environ.get("D300_R29_KEEP", "0") == "1"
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
        os.environ["D300_R29_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    fw, ins = decode_fw()
    census = static_census(ins, fw)

    # ---- 静态断言 ----
    d_writers = census["writers"]["0x3F40D"]
    bit2_set = [w["pc"] for w in d_writers if 2 in w.get("set_bits", [])]
    bit2_clr = [w["pc"] for w in d_writers if 2 in w.get("clear_bits", [])]
    check_static("static: 0x3F40D bit2 置位站点唯一为 0x08186C",
                 bit2_set == ["0x08186C"], "set=%s" % bit2_set)
    check_static("static: 0x3F40D bit2 清位站点为 0x081870/0x0822E4",
                 sorted(bit2_clr) == ["0x081870", "0x0822E4"],
                 "clr=%s" % bit2_clr)

    g7_writers = census["writers"]["0x3F407"]
    bit7_set = [w["pc"] for w in g7_writers if 7 in w.get("set_bits", [])]
    bit7_clr = [w["pc"] for w in g7_writers if 7 in w.get("clear_bits", [])]
    check_static("static: 0x3F407 bit7 置位站点共 6 处",
                 len(bit7_set) == 6, "set=%s" % bit7_set)
    check_static("static: 0x3F407 bit7 清位站点共 6 处",
                 len(bit7_clr) == 6, "clr=%s" % bit7_clr)
    hnd = census["handler_0AF6C8"]
    ack = [r for r in hnd["rows"] if r["pc"] == "0x0AF72C"]
    check_static("static: 0x0AF6C8 尾部 0x0AF72C bandh u4=7 清 0x3F407 bit7",
                 bool(ack) and ack[0]["mn"] == "bandh" and ack[0]["u4"] == 7,
                 "row=%s" % ack)

    for label, ref in census["proxy_gate_refs"].items():
        check_static("static: %s 不引用门控字节 0x3F402..D" % label,
                     ref["gate_refs"] == [], "refs=%s" % ref["gate_refs"])

    check_static("static: dmov 绝对地址直写门控字节为 0",
                 census["dmov_writes"] == [], "dmov=%s" % census["dmov_writes"])
    check_static("static: 门控常量未载入 R13/R14/R15（disp 形态不可静态直达）",
                 not census["disp_reachable_regs"],
                 "disp_regs=%s" % census["disp_reachable_regs"])

    # 动态目标表：锚点 + 门控 RMW 站点 + 测试站点 + 替身 handler（锚点标签优先）
    targets = {}
    for g, entries in census["tests"].items():
        for e in entries:
            targets[int(e["pc"], 16)] = "tst_%s" % e["pc"]
    for g, ws in census["writers"].items():
        for w in ws:
            if w["kind"] == "rmw":
                targets[int(w["pc"], 16)] = "rmw_%s" % w["pc"]
    for f, lab in PROXY_HANDLERS.items():
        targets[f] = lab
    targets.update(ANCHORS)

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

    # 1) 自然基线
    cases["natural_xfer"] = parse_case(
        "natural_xfer", base, duration, TRACE_LIMIT, targets,
        logw_pc=BIT2_TEST, logw_addr=GATE_D)

    # 2) 全激励长窗口（stop 于 0x08231A）
    cases["diag_full_long"] = parse_case(
        "diag_full_long", full, duration, TRACE_LIMIT, targets,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[SETFLG_8000], wait_timeout=25.0,
        logw_pc=BIT2_TEST, logw_addr=GATE_D)

    # 3) 对照：去 RLT50（保留 TICK2）
    no_rlt = dict(full)
    no_rlt.pop("D300_A_RLT50")
    cases["diag_no_rlt50"] = parse_case(
        "diag_no_rlt50", no_rlt, duration, TRACE_LIMIT, targets)

    # 4) 对照：去 TICK2（保留 RLT50）
    no_t2 = dict(full)
    no_t2.pop("D300_A_TICK2")
    no_t2.pop("D300_TIMER2_VEC", None)
    no_t2.pop("D300_TIMER2_MS", None)
    cases["diag_no_tick2"] = parse_case(
        "diag_no_tick2", no_t2, duration, TRACE_LIMIT, targets)

    # 5) 对照：两者皆去
    no_both = dict(full)
    no_both.pop("D300_A_RLT50")
    no_both.pop("D300_A_TICK2")
    no_both.pop("D300_TIMER2_VEC", None)
    no_both.pop("D300_TIMER2_MS", None)
    cases["diag_no_both"] = parse_case(
        "diag_no_both", no_both, duration, TRACE_LIMIT, targets)

    # 6) 诊断反事实：自然基线 + poke 强制 0x3F40D bit2 置位（不等同自然证明）
    cases["cfa_hold_bit2"] = parse_case(
        "cfa_hold_bit2", base, duration, TRACE_LIMIT, targets,
        poke_on_pc=ISR_2B, poke_set="0x3F40D:04", poke_max=64,
        diagnostic=True)

    # ---- 动态断言 ----
    nat = cases["natural_xfer"]
    check("natural_xfer: trace 未截断",
          nat["trace"]["truncated"] is False,
          "steps=%d" % nat["trace"]["total_steps"])
    nc = nat["trace"]["counts"]
    check("natural_xfer: regB_call 命中 1（注册发生）",
          nc.get("regB_call", 0) == 1, "n=%d" % nc.get("regB_call", 0))
    check("natural_xfer: cb_dec_B 命中 5（R20/R27/R28 复现 8→3）",
          nc.get("cb_dec_b", 0) == 5, "n=%d" % nc.get("cb_dec_b", 0))
    check("natural_xfer: 计数 0x417F8 终态 = 3",
          nat["mem"]["cnt_B_417F8"] == 3,
          "cnt=%d" % nat["mem"]["cnt_B_417F8"])
    check("natural_xfer: cb_f4/0x08231A 0 命中（0x8000 未置位）",
          nc.get("cb_f4", 0) == 0 and nc.get("setflg_8000", 0) == 0,
          "cb_f4=%d setflg=%d" % (nc.get("cb_f4", 0), nc.get("setflg_8000", 0)))
    check("natural_xfer: 自然基线无 0x19/0x13 替身受理",
          nat["accepts"].get("19", 0) == 0 and nat["accepts"].get("13", 0) == 0,
          "accepts=%s" % json.dumps(nat["accepts"]))

    long = cases["diag_full_long"]
    check("diag_full_long: trace 未截断",
          long["trace"]["truncated"] is False,
          "steps=%d" % long["trace"]["total_steps"])
    lc = long["trace"]["counts"]
    check("diag_full_long: 计数 0x417F8 归零",
          long["mem"]["cnt_B_417F8"] == 0,
          "cnt=%d" % long["mem"]["cnt_B_417F8"])
    check("diag_full_long: cb_f4/0x08231A 各命中 1（0x8000 置位）",
          lc.get("cb_f4", 0) == 1 and lc.get("setflg_8000", 0) == 1,
          "cb_f4=%d setflg=%d" % (lc.get("cb_f4", 0), lc.get("setflg_8000", 0)))

    # 对照例：未截断 + 计数/派发/受理记录（INFO，期望值由对照读数判定）
    for tag in ("diag_no_rlt50", "diag_no_tick2", "diag_no_both"):
        c = cases[tag]
        check("%s: trace 未截断" % tag, c["trace"]["truncated"] is False,
              "steps=%d" % c["trace"]["total_steps"])
        cc = c["trace"]["counts"]
        info(tag, "cnt_B=%d cb_dec_b=%d block_a4=%d accepts=%s" % (
            c["mem"]["cnt_B_417F8"], cc.get("cb_dec_b", 0),
            cc.get("block_a4", 0), json.dumps(c["accepts"])))

    cfa = cases["cfa_hold_bit2"]
    check("cfa_hold_bit2: trace 未截断（诊断反事实例）",
          cfa["trace"]["truncated"] is False,
          "steps=%d" % cfa["trace"]["total_steps"])
    info("cfa_hold_bit2",
         "诊断反事实：poke 在 ISR 入口强制 0x3F40D bit2；cb_dec_b=%d isr_2b=%d "
         "cnt_B=%d。该例结论不充自然证明" % (
             cfa["trace"]["counts"].get("cb_dec_b", 0),
             cfa["trace"]["counts"].get("isr_2b", 0),
             cfa["mem"]["cnt_B_417F8"]))

    # 第 6–8 次递减归属：对照差值
    for tag in ("diag_no_rlt50", "diag_no_tick2", "diag_no_both",
                "diag_full_long"):
        cc = cases[tag]["trace"]["counts"]
        info("upstream", "%s cb_dec_b=%d accepts19=%d accepts13=%d accepts2B=%d" % (
            tag, cc.get("cb_dec_b", 0), cases[tag]["accepts"].get("19", 0),
            cases[tag]["accepts"].get("13", 0),
            cases[tag]["accepts"].get("2B", 0)))

    out = {
        "meta": {
            "probe": "probe_r29_flag9_upstream.py",
            "round": "29-C",
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R29_KEEP", "0") == "1",
            "note": "诊断激励/PC 探针/poke 反事实下的 QEMU 仿真结论；不等同"
                    "真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }
    out_path = ART / "r29_flag9_upstream.json"
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R29_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s" % (
        PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
