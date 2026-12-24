#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r24_rlt50.py —— R24 A 侧 0x0050..0x0057 重载定时器（RLT50，vec 0x19）模型验证

背景（交接文档 §三 + R22-A/R23-A）：
  - A 固件 `data/A3000111.bin`（基址 0x80000，TBR 0xFFC00）的 Task8 创建回调 A
    `0x0ACAFE` 经注册器 `0x0AD67C` 挂 vec 0x19/0x1A（槽 `0x3F040/0x3F044`），RMW
    直页 `0x56/0x57` 并按 subtype 把 `0x04E1/0x1869/0x61A7/0xC34F` 写入 `0x50`。
  - 交接文档 §三记录：把 `0x0050..0x0057` 建成默认关的 `D300_A_RLT50`（TMRLR
    `0x0050..0x0051`、TMCSR `0x0056..0x0057`，默认 vec 0x19 / lvl 0x10，
    delay=(TMRLR+1)*1000ns，写 TRG bit0 自清）后，只开该模型即可周期触发 vec
    0x19，CB_A 命中 0x41A56 bit7=0 分支并按 0x1869 重装，反复进入 `0x0ACAFE`。
  - 配合 `D300_A_TICK2=1`（vec 0x13，周期 2400ms）可走 CB_B `0x0ACBDA` 的
    `sta_tsk(8,0)` 拉起 Task8；Task8 在 `0x0ACE84 int #0x40`（sys_slp_tsk）阻塞，
    TCB `0x45B30` 状态 `0x10→0`、SP 字段 `0→0x4699C`、栈块非零。
  - UART3（vec 0x24）喂 3 字节 `01 00 FE` 后，RX ISR 走到 `0x0AD394`
    `sys_wup_tsk(8)`，Task8 返回 `0x0ACC72`，后续 Task1 侧 flag9 链路
    `0x08231A set_flg(9,0x8000)` → `0x0815C8/0x0815E0/0x081622` 被观测到。

边界声明：本探针所有动态结论均来自 QEMU 仿真的**诊断激励**（`D300_A_RLT50=1`、
`D300_A_TICK2=1` + 手工 UART1/UART3 字节帧），不代表真实 D300 硬件时序或自然启动
路径；`D300_A_RLT50` 是“重载定时器”最小替身而非硅级周期精确模型。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r24_rlt50.py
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
FWB = os.path.join(REPO, "data", "B3000112.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r24_rlt50"
WORK = os.environ.get("D300_R24_WORK", "/home/poohfch/d300work/r24_rlt50")

BASE = 0x80000
TBR = 0xFFC00
PAIRS = 7
INTERVAL = 0.20

# ---- 地址常量（交接文档 §三 / R22-A / R23-A）----
ENTRY8 = 0x0ACC32
CB_A = 0x0ACAFE
CB_B = 0x0ACBDA
STA_A = 0x0ACB28
STA_B = 0x0ACC12
DISP = 0x0AD112
RET8 = 0x0ACC72
SLP_FN = 0x0ACE4A
SLP_INT = 0x0ACE84
INIT = 0x0AD144
REG1314 = 0x0AD58E
REG191A = 0x0AD67C
T8_RX = 0x0AD408
T8_TMR = 0x0AD56C
U3_ISR = 0x0AD28E
WUP8 = 0x0AD394
TASK1_SETFLG = 0x08231A
T1_RET_A = 0x0815C8
T1_RET_B = 0x0815E0
T1_WAI = 0x081622
CMD1 = 0x082572

SLOTS = {0x13: 0x3F028, 0x14: 0x3F02C, 0x19: 0x3F040, 0x1A: 0x3F044}
TCB8 = 0x45B30
STACK8 = 0x4699C
CURR_TCB = 0x45980
FLAG4 = 0x45C68
FLAG9 = 0x45CB8

TARGETS = {
    INIT: "init", CB_A: "cb_a", CB_B: "cb_b", STA_A: "sta_a",
    STA_B: "sta_b", ENTRY8: "entry8", RET8: "ret8", SLP_FN: "slp_fn",
    SLP_INT: "slp_int", REG1314: "reg1314", REG191A: "reg191A",
    T8_RX: "t8_rx", T8_TMR: "t8_tmr", U3_ISR: "u3_isr", WUP8: "wup8",
    DISP: "disp", CMD1: "cmd1", TASK1_SETFLG: "t1_setflg",
    T1_RET_A: "t1_ret_a", T1_RET_B: "t1_ret_b", T1_WAI: "t1_wai",
}

ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
BANNER_RE = re.compile(
    r"FR-A-RLT50: 0x0050\.\.0x0057 TMRLR/TMCSR 已建模 "
    r"\(vec=0x([0-9a-f]+) lvl=0x([0-9a-f]+) delay=(-?\d+)ns log=(\d+)\)")
OBS_RE = re.compile(
    r"FR: 观察 0x([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+)（pc=0x([0-9A-Fa-f]+) steps=(\d+)）")
DUMP_RE = re.compile(r"FR: 转储 0x([0-9A-Fa-f]+) \+(\d+)（pc=0x([0-9A-Fa-f]+)")
ROW_RE = re.compile(r"^  \+([0-9a-fA-F]+) ((?:[0-9a-fA-F]{2} ?)+)$")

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
def decode_fw(path, base):
    from fr_emu import InsnTable
    fw = open(path, "rb").read()
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    ins = []
    off = 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            break
        mn, _bs, v, size, _w = d
        ins.append((base + off, mn, v, size))
        off += size
    return fw, ins


def call_target(pc, v):
    rel = v.get("rel12")
    if rel is None:
        rel = v.get("rel9")
    if rel is None:
        return None
    return (pc + 2 + rel * 2) & 0xFFFFFFFF


def static_census():
    fw, ins = decode_fw(FWA, BASE)
    # 1) 向量表
    vectors = {}
    for v, exp in {0x13: 0x080A54, 0x14: 0x080A86, 0x19: 0x080B78,
                   0x1A: 0x080BA6}.items():
        slot = TBR + (255 - v) * 4
        got = struct.unpack(">I", fw[slot - BASE:slot - BASE + 4])[0]
        vectors["0x%02X" % v] = {
            "slot": "0x%06X" % slot, "tramp": "0x%06X" % got,
            "exp": "0x%06X" % exp, "match": got == exp,
        }
    # 2) Task8 状态机区间内对两个注册器的直接 call 与 ldi 载入点
    lo, hi = 0x0ACAFE, 0x0AD558
    direct = {REG1314: [], REG191A: []}
    loads = {REG1314: [], REG191A: []}
    for pc, mn, v, _s in ins:
        if not (lo <= pc < hi):
            continue
        if mn in ("call", "call:d"):
            tgt = call_target(pc, v)
            if tgt in direct:
                direct[tgt].append(pc)
        if mn.startswith("ldi"):
            imm = v.get("i20", v.get("i32", v.get("i8")))
            if imm in loads:
                loads[imm].append(pc)
    # 3) init 尾部三处直接 call
    init_calls = []
    for pc in (0x0AD1F8, 0x0AD1FC, 0x0AD20A):
        rec = next((x for x in ins if x[0] == pc), None)
        if rec is not None:
            _pc, mn, v, _s = rec
            init_calls.append({"pc": "0x%06X" % pc, "mn": mn,
                               "target": ("0x%06X" % call_target(pc, v))
                               if call_target(pc, v) is not None else None})
    # 4) 注册器 0x0AD67C 附近四个重装常量（dmovh 立即数）
    consts = []
    for pc, mn, v, _s in ins:
        if 0x0AD67C <= pc < 0x0AD6DC and "i20" in v:
            imm = v["i20"]
            if imm in (0x04E1, 0x1869, 0x61A7, 0xC34F):
                consts.append({"pc": "0x%06X" % pc, "mn": mn,
                               "imm": "0x%04X" % imm})
    # 5) B 侧 0x04049E..0x0404B8 helper 门控极性
    fwb, insb = decode_fw(FWB, 0x40000)
    bdec = {}
    for pc in (0x04049E, 0x0404A2, 0x0404A4, 0x0404B0, 0x0404B6, 0x0404B8):
        rec = next((x for x in insb if x[0] == pc), None)
        if rec is not None:
            _pc, mn, v, _s = rec
            tgt = call_target(pc, v)
            if mn == "btstl":
                imm = v.get("u4")
            else:
                imm = v.get("i20", v.get("i32", v.get("i8")))
            bdec["0x%06X" % pc] = {
                "mn": mn,
                "imm": ("0x%X" % imm) if isinstance(imm, int) else None,
                "target": ("0x%06X" % tgt) if tgt is not None else None,
            }
    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "vectors": vectors,
        "range": "0x%06X..0x%06X" % (lo, hi),
        "registrars": {
            "reg1314": {"entry": "0x%06X" % REG1314,
                        "direct_calls": ["0x%06X" % x for x in direct[REG1314]],
                        "ldi_sites": ["0x%06X" % x for x in loads[REG1314]]},
            "reg191A": {"entry": "0x%06X" % REG191A,
                        "direct_calls": ["0x%06X" % x for x in direct[REG191A]],
                        "ldi_sites": ["0x%06X" % x for x in loads[REG191A]]},
        },
        "init_tail_calls": init_calls,
        "rlt_consts": consts,
        "b_gate": {"file": os.path.basename(FWB), "decode": bdec},
    }


# --------------------------------------------------------------------------- #
# 动态用例
# --------------------------------------------------------------------------- #
def _accept_loop(servers, conns, stop):
    while not stop.is_set():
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


def wait_trace_pc(trace, pc, timeout):
    """增量扫描 trace，返回 (found, last_step, total_lines)。"""
    t0 = time.time()
    f = None
    while f is None and time.time() - t0 < timeout:
        if os.path.exists(trace):
            f = open(trace, "rb")
            break
        time.sleep(0.01)
    if f is None:
        return False, 0, 0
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
                            if int(p[1], 16) == pc:
                                return True, last, total
                        except ValueError:
                            pass
            else:
                time.sleep(0.01)
    finally:
        f.close()
    return False, last, total


def parse_trace(path):
    counts = collections.Counter()
    first = {}
    total = 0
    if not os.path.exists(path):
        return {}, {}, 0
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
            if lab is not None:
                counts[lab] += 1
                if lab not in first:
                    first[lab] = step
    return dict(counts), first, total


def parse_dump(log_text):
    """解析 QEMU 内置只读钩子 dumpmem-on-pc 的转储。"""
    obs = None
    m = OBS_RE.search(log_text)
    if m:
        obs = {"addr": int(m.group(1), 16), "value": int(m.group(2), 16),
               "pc": int(m.group(3), 16), "step": int(m.group(4))}
    dumps = []
    lines = log_text.splitlines()
    i = 0
    while i < len(lines):
        dm = DUMP_RE.search(lines[i])
        if not dm:
            i += 1
            continue
        base = int(dm.group(1), 16)
        length = int(dm.group(2))
        pc = int(dm.group(3), 16)
        rows = {}
        i += 1
        while i < len(lines):
            rm = ROW_RE.match(lines[i])
            if not rm:
                break
            off = int(rm.group(1), 16)
            data = bytes.fromhex(rm.group(2))
            rows[off] = data
            i += 1
        if rows:
            chunks = []
            for off in sorted(rows):
                expect = len(b"".join(chunks))
                if off > expect:
                    chunks.append(bytes(off - expect))
                elif off < expect:
                    continue
                chunks.append(rows[off])
            dumps.append({"base": base, "pc": pc,
                          "len": len(b"".join(chunks)),
                          "bytes": list(b"".join(chunks))})
    return obs, dumps


def parse_case(tag, env_kw, duration, trace_limit, u3_bytes=None,
               stop_pc=None, need_dump=False):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r24_%s_" % tag, dir=WORK)
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    err_path = os.path.join(tmp, "err.txt")
    port = pnf.free_port()
    servers = {}
    conns = {}
    stop_ev = threading.Event()
    sent_flags = {"u1": 0, "u3": 0}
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
        time.sleep(1.0)
        for _ in range(PAIRS):
            if stop_ev.is_set():
                return
            try:
                c.sendall(b"\x55\x57")
                sent_flags["u1"] += 1
            except OSError:
                return
            time.sleep(INTERVAL)

    def feed_u3():
        path = env_kw.get("D300_A_UART3_SOCK")
        if not path:
            return
        dl = time.time() + 8.0
        while path not in conns and time.time() < dl:
            time.sleep(0.02)
        c = conns.get(path)
        if c is None:
            return
        dl = time.time() + 20.0
        while time.time() < dl and not stop_ev.is_set():
            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            if "受理中断 vec=0x13" in txt:
                time.sleep(0.15)
                try:
                    c.sendall(bytes(u3_bytes))
                    sent_flags["u3"] += 1
                except OSError:
                    pass
                return
            time.sleep(0.03)

    if servers:
        threading.Thread(target=_accept_loop,
                         args=(servers, conns, stop_ev), daemon=True).start()
    if "D300_A_UART1" in env_kw:
        t = threading.Thread(target=feed_u1, daemon=True)
        t.start()
        threads.append(t)
    if "D300_A_UART3" in env_kw and u3_bytes:
        t = threading.Thread(target=feed_u3, daemon=True)
        t.start()
        threads.append(t)

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % trace_limit,
           "-global", "fr-cpu.trace-file=%s" % trace,
           "-global", "fr-cpu.logw-on-pc=0x0ACE84",
           "-global", "fr-cpu.logw-addr=0x45980",
           "-global", "fr-cpu.dumpmem-on-pc=0x0ACE84",
           "-global", "fr-cpu.dumpmem-addr=0x45B30",
           "-global", "fr-cpu.dumpmem-len=0x1000"]
    ef = open(err_path, "w")
    p = None
    g = None
    result = {"tag": tag, "env": {k: v for k, v in env_kw.items()
                                  if k.startswith("D300_") and
                                  not k.endswith("_SOCK")},
              "trace_limit": trace_limit}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()
        stopped_by = "duration"
        if stop_pc is not None:
            found, last, _tot = wait_trace_pc(trace, stop_pc, 25.0)
            stopped_by = "pc" if found else "timeout"
            if found:
                if need_dump:
                    dl = time.time() + 2.0
                    while time.time() < dl:
                        try:
                            txt = open(log, encoding="utf-8",
                                       errors="replace").read()
                        except OSError:
                            txt = ""
                        if "转储 0x00045b30" in txt:
                            break
                        time.sleep(0.02)
                time.sleep(0.15)
        else:
            time.sleep(duration)
        stop_ev.set()
        g.interrupt()
        time.sleep(0.15)

        def ru32(a):
            return struct.unpack(">I", g.read(a, 4))[0]

        tcb8 = list(g.read(TCB8, 0x30))
        stack = list(g.read(STACK8, 0x40))
        flag4 = list(g.read(FLAG4, 16))
        flag9 = list(g.read(FLAG9, 16))
        data50 = list(g.read(0x50, 8))
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        m2 = re.search(r"SSP=([0-9a-fA-F]+)", rr)
        result["mem"] = {
            "curr_tcb": "0x%08X" % ru32(CURR_TCB),
            "data50": bytes(data50).hex(),
            "tcb8": ["%02X" % b for b in tcb8],
            "tcb8_state": "0x%08X" % struct.unpack(">I", bytes(tcb8[8:12]))[0],
            "tcb8_sp": "0x%08X" % struct.unpack(">I", bytes(tcb8[24:28]))[0],
            "stack8_nonzero": sum(1 for b in stack if b),
            "flag4": bytes(flag4).hex(),
            "flag9": bytes(flag9).hex(),
            "flag9_value": "0x%08X" % struct.unpack(">I", bytes(flag9[8:12]))[0],
            "slot_13": "0x%08X" % ru32(SLOTS[0x13]),
            "slot_19": "0x%08X" % ru32(SLOTS[0x19]),
            "slot_1a": "0x%08X" % ru32(SLOTS[0x1A]),
            "pc_final": ("0x%06X" % int(m.group(1), 16)) if m else None,
            "ssp": ("0x%06X" % int(m2.group(1), 16)) if m2 else None,
        }
        result["stopped_by"] = stopped_by
        result["sent"] = dict(sent_flags)

        # trace
        counts, first, total = parse_trace(trace)
        result["trace"] = {"total_steps": total, "truncated": total >= trace_limit,
                           "counts": counts, "first": first}

        # log
        log_lines = []
        try:
            log_lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            pass
        rlt = [ln for ln in log_lines if "FR-A-RLT50" in ln]
        arms = [ln for ln in rlt if "FR-A-RLT50: arm " in ln]
        fires = [ln for ln in rlt if " fire #" in ln]
        writes = [ln for ln in rlt if "FR-A-RLT50: wr " in ln]
        reads = [ln for ln in rlt if "FR-A-RLT50: rd " in ln]
        tmrlr_wr = [ln for ln in rlt if "FR-A-RLT50: TMRLR <-" in ln]
        accepts = collections.Counter()
        for ln in log_lines:
            am = ACCEPT_RE.search(ln)
            if am:
                accepts[am.group(1).upper()] += 1
        banner = None
        bm = BANNER_RE.search("\n".join(log_lines))
        if bm:
            banner = {"vec": int(bm.group(1), 16),
                      "lvl": int(bm.group(2), 16),
                      "delay_ns": int(bm.group(3)),
                      "log": int(bm.group(4))}
        obs, dumps = parse_dump("\n".join(log_lines))
        dump0 = dumps[0] if dumps else None
        result["log"] = {
            "lines": len(log_lines),
            "rlt_lines": len(rlt),
            "arms": len(arms),
            "fires": len(fires),
            "writes": len(writes),
            "reads": len(reads),
            "tmrlr_writes": len(tmrlr_wr),
            "first_arm": arms[0] if arms else None,
            "first_fire": fires[0] if fires else None,
            "first_write": writes[0] if writes else None,
            "first_read": reads[0] if reads else None,
            "banner": banner,
            "accepts": dict(accepts),
            "obs": obs,
            "dumps": len(dumps),
            "dump0_state": (struct.unpack(">I", bytes(dump0["bytes"][8:12]))[0]
                            if dump0 and dump0["len"] >= 12 else None),
            "dump0_sp": (struct.unpack(">I", bytes(dump0["bytes"][24:28]))[0]
                         if dump0 and dump0["len"] >= 28 else None),
            "dump0_head": ("".join("%02X" % b for b in dump0["bytes"][:48])
                           if dump0 else None),
        }
        info("case_%s" % tag,
             "stop=%s sent=%s steps=%d truncated=%s accepts=%s"
             % (stopped_by, posted_summary(sent_flags), total,
                result["trace"]["truncated"], dict(accepts)))
        info("case_%s" % tag,
             "mem curr_tcb=%s tcb_state=%s sp=%s stack_nz=%d data50=%s slots=%s/%s"
             % (result["mem"]["curr_tcb"], result["mem"]["tcb8_state"],
                result["mem"]["tcb8_sp"], result["mem"]["stack8_nonzero"],
                result["mem"]["data50"], result["mem"]["slot_13"],
                result["mem"]["slot_19"]))
        info("case_%s" % tag,
             "rlt lines=%d arms=%d fires=%d wr=%d rd=%d banner=%s obs=%s dump_state=%s dump_sp=%s"
             % (len(rlt), len(arms), len(fires), len(writes), len(reads),
                banner, obs, result["log"]["dump0_state"],
                result["log"]["dump0_sp"]))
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
        keep = os.environ.get("D300_R24_KEEP", "0") == "1"
        if not keep:
            for f in (trace, log, err_path):
                try:
                    os.remove(f)
                except OSError:
                    pass
            shutil.rmtree(tmp, ignore_errors=True)
    return result


def posted_summary(sent):
    return "u1=%d/u3=%d" % (sent.get("u1", 0), sent.get("u3", 0))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留大 trace（调试用）")
    args = ap.parse_args()
    if args.keep:
        os.environ["D300_R24_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言 ----
    for v, d in census["vectors"].items():
        check("static: vec %s 跳板 = %s" % (v, d["exp"]), d["match"],
              "got=%s" % d["tramp"])
    for key, exp in (("reg1314", 0x0AD58E), ("reg191A", 0x0AD67C)):
        r = census["registrars"][key]
        check("static: %s 在 Task8 状态机区间内存在直接 call" % r["entry"],
              len(r["direct_calls"]) >= 1, "n=%d" % len(r["direct_calls"]))
        check("static: %s 在 Task8 状态机区间内存在 ldi 载入点" % r["entry"],
              len(r["ldi_sites"]) >= 1, "n=%d" % len(r["ldi_sites"]))
        info("static", "%s 调用点：直接 call=%s；ldi=%s"
             % (r["entry"], r["direct_calls"], r["ldi_sites"]))
    ic = {c["pc"]: c["target"] for c in census["init_tail_calls"]}
    check("static: init 尾部 0x0AD1F8 call 0x0AD58E",
          ic.get("0x0AD1F8") == "0x0AD58E", "got=%s" % ic.get("0x0AD1F8"))
    check("static: init 尾部 0x0AD1FC call 0x0AD56C",
          ic.get("0x0AD1FC") == "0x0AD56C", "got=%s" % ic.get("0x0AD1FC"))
    check("static: init 尾部 0x0AD20A call 0x0AD67C",
          ic.get("0x0AD20A") == "0x0AD67C", "got=%s" % ic.get("0x0AD20A"))
    cmap = {c["pc"]: c["imm"] for c in census["rlt_consts"]}
    exp_consts = {"0x0AD6B6": "0x04E1", "0x0AD6C0": "0x1869",
                  "0x0AD6CA": "0x61A7", "0x0AD6D4": "0xC34F"}
    check("static: 0x0AD67C 按 subtype 载入四个重装常量 0x04E1/0x1869/0x61A7/0xC34F",
          all(cmap.get(pc) == imm for pc, imm in exp_consts.items()),
          "got=%s" % cmap)
    bg = census["b_gate"]["decode"]
    check("static: B 侧 0x0404A2 = btstl #0x2（0x4F bit1 门控）",
          bg.get("0x0404A2", {}).get("mn") == "btstl" and
          bg.get("0x0404A2", {}).get("imm") == "0x2",
          "got=%s" % bg.get("0x0404A2"))
    check("static: B 侧 0x0404A4 bne 目标 = 0x0404AA（早退）",
          bg.get("0x0404A4", {}).get("mn") == "bne" and
          bg.get("0x0404A4", {}).get("target") == "0x0404AA",
          "got=%s" % bg.get("0x0404A4"))
    check("static: B 侧 0x0404B0/+0x12 写块与 0x0404B6=0xC0 存在",
          bg.get("0x0404B0", {}).get("imm") == "0x40070012" and
          bg.get("0x0404B6", {}).get("imm") == "0xC0" and
          bg.get("0x0404B8", {}).get("mn") == "sth",
          "got=%s/%s/%s" % (bg.get("0x0404B0"), bg.get("0x0404B6"),
                            bg.get("0x0404B8")))
    info("static", "B 侧门控极性：0x0404A4 bne→0x0404AA（bit1=1 早退分支，"
         "跳过后续 0x40070012=0xC0 写块）；bit1=0 沿 0x0404A6.. 路径")

    base = dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1",
        D300_A_D592="1", D300_A_AF="1")
    full = dict(base)
    full.update(D300_A_UART3="1", D300_A_UART3_IRQ="1",
                D300_A_XFER524="1", D300_A_XFER534="1")

    cases = {}
    cases["off"] = parse_case("off", base, duration=3.2, trace_limit=20_000_000)

    rlt_env = dict(base)
    rlt_env["D300_A_RLT50"] = "1"
    cases["rlt_only"] = parse_case("rlt_only", rlt_env, duration=3.2,
                                   trace_limit=20_000_000)

    knob_env = dict(base)
    knob_env.update(D300_A_RLT50="1", D300_A_RLT50_VEC="0x1A",
                    D300_A_RLT50_LVL="0x11", D300_A_RLT50_DELAY_US="300",
                    D300_A_RLT50_LOG="1")
    cases["knob"] = parse_case("knob", knob_env, duration=3.2,
                               trace_limit=20_000_000)

    t8_env = dict(full)
    t8_env["D300_A_RLT50"] = "1"
    t8_env["D300_A_TICK2"] = "1"
    t8_env["D300_TIMER2_VEC"] = "0x13"
    t8_env["D300_TIMER2_MS"] = "2400"
    cases["task8"] = parse_case("task8", t8_env, duration=0.0,
                                trace_limit=20_000_000,
                                stop_pc=SLP_INT, need_dump=True)

    full_env = dict(t8_env)
    cases["full"] = parse_case("full", full_env, duration=0.0,
                               trace_limit=36_000_000,
                               u3_bytes=[0x01, 0x00, 0xFE],
                               stop_pc=TASK1_SETFLG)

    # ---- 动态断言 ----
    # 1) 默认关：与 R23 基线一致，RLT50 日志 0 行，Task8 保持休眠
    r = cases["off"]
    check("off: RLT50 日志 0 行（默认关不建模型）", r["log"]["rlt_lines"] == 0,
          "got=%d" % r["log"]["rlt_lines"])
    check("off: trace 未截断", r["trace"]["truncated"] is False,
          "steps=%d" % r["trace"]["total_steps"])
    for lab in ("cb_a", "cb_b", "entry8", "slp_int", "u3_isr", "wup8"):
        n = r["trace"]["counts"].get(lab, 0)
        check("off: %s 自然 idle 未命中" % lab, n == 0, "n=%d" % n)
    check("off: Task8 TCB 状态字保持 0x10 休眠",
          int(r["mem"]["tcb8_state"], 16) == 0x10, r["mem"]["tcb8_state"])
    check("off: Task8 SP 字段仍为 0", int(r["mem"]["tcb8_sp"], 16) == 0,
          r["mem"]["tcb8_sp"])
    check("off: Task8 栈块全 0", r["mem"]["stack8_nonzero"] == 0,
          "nz=%d" % r["mem"]["stack8_nonzero"])
    check("off: 槽 0x3F028=0x0ACBDA / 0x3F040=0x0ACAFE",
          int(r["mem"]["slot_13"], 16) == 0x0ACBDA and
          int(r["mem"]["slot_19"], 16) == 0x0ACAFE,
          "%s/%s" % (r["mem"]["slot_13"], r["mem"]["slot_19"]))
    check("off: 0x50..0x57 保持固件 RAM 末态 186900000000000b",
          r["mem"]["data50"] == "186900000000000b", r["mem"]["data50"])
    check("off: 位图 vec 0x13/0x19 未受理",
          r["log"]["accepts"].get("13", 0) == 0 and
          r["log"]["accepts"].get("19", 0) == 0, str(r["log"]["accepts"]))
    check("off: UART1 基线 7×RX(vec 0x23) 与 7×D592(vec 0x1E)",
          r["log"]["accepts"].get("23", 0) == 7 and
          r["log"]["accepts"].get("1E", 0) == 7, str(r["log"]["accepts"]))

    # 2) 仅开 RLT50：周期武装/触发，TRG 自清后可重新武装，Task8 仍休眠
    r = cases["rlt_only"]
    check("rlt_only: 模型 banner vec=0x19 lvl=0x10 delay=0 log=0",
          r["log"]["banner"] == {"vec": 0x19, "lvl": 0x10, "delay_ns": 0,
                                 "log": 0}, str(r["log"]["banner"]))
    check("rlt_only: 周期 arm 次数 >= 20", r["log"]["arms"] >= 20,
          "arms=%d" % r["log"]["arms"])
    check("rlt_only: 周期 fire 次数 >= 20", r["log"]["fires"] >= 20,
          "fires=%d" % r["log"]["fires"])
    check("rlt_only: 首条 arm = 6250000ns → vec=0x19 lvl=0x10",
          bool(r["log"]["first_arm"]) and
          "arm 6250000ns → vec=0x19 lvl=0x10" in r["log"]["first_arm"],
          str(r["log"]["first_arm"]))
    check("rlt_only: 首条 fire TMRLR=0x1869 → vec=0x19 lvl=0x10",
          bool(r["log"]["first_fire"]) and
          "TMRLR=0x1869 fire #" in r["log"]["first_fire"] and
          "→ vec=0x19 lvl=0x10" in r["log"]["first_fire"],
          str(r["log"]["first_fire"]))
    check("rlt_only: vec 0x19 被 CPU 受理 >= 20 次",
          r["log"]["accepts"].get("19", 0) >= 20,
          "n=%d" % r["log"]["accepts"].get("19", 0))
    check("rlt_only: 重新武装次数与 TMRLR 重写次数一致",
          r["log"]["tmrlr_writes"] >= r["log"]["arms"] - 1,
          "tmrlr_wr=%d arms=%d" % (r["log"]["tmrlr_writes"], r["log"]["arms"]))
    check("rlt_only: trace CB_A 命中 >= 1", r["trace"]["counts"].get("cb_a", 0) >= 1,
          "n=%d" % r["trace"]["counts"].get("cb_a", 0))
    check("rlt_only: TMCSR 末态 TRG bit0 自清（0x0B→0x0A）",
          r["mem"]["data50"] == "186900000000000a", r["mem"]["data50"])
    check("rlt_only: Task8 未被拉起（TCB 仍 0x10，栈全 0）",
          int(r["mem"]["tcb8_state"], 16) == 0x10 and
          r["mem"]["stack8_nonzero"] == 0,
          "%s nz=%d" % (r["mem"]["tcb8_state"], r["mem"]["stack8_nonzero"]))
    check("rlt_only: vec 0x13/0x24 未受理，entry8 0 命中",
          r["log"]["accepts"].get("13", 0) == 0 and
          r["log"]["accepts"].get("24", 0) == 0 and
          r["trace"]["counts"].get("entry8", 0) == 0,
          "acc13=%d acc24=%d entry8=%d" % (
              r["log"]["accepts"].get("13", 0),
              r["log"]["accepts"].get("24", 0),
              r["trace"]["counts"].get("entry8", 0)))

    # 3) 旋钮覆盖：_VEC/_LVL/_DELAY_US/_LOG
    r = cases["knob"]
    check("knob: banner 反映覆盖 vec=0x1a lvl=0x11 delay=300000ns log=1",
          r["log"]["banner"] == {"vec": 0x1A, "lvl": 0x11,
                                 "delay_ns": 300000, "log": 1},
          str(r["log"]["banner"]))
    check("knob: LOG=1 产生逐访问 wr/rd 日志",
          r["log"]["writes"] >= 1 and r["log"]["reads"] >= 1,
          "wr=%d rd=%d" % (r["log"]["writes"], r["log"]["reads"]))
    check("knob: arm 使用覆盖后的 300000ns/vec 0x1a/lvl 0x11",
          bool(r["log"]["first_arm"]) and
          "arm 300000ns → vec=0x1a lvl=0x11" in r["log"]["first_arm"],
          str(r["log"]["first_arm"]))
    check("knob: fire 使用覆盖后的 vec 0x1a/lvl 0x11",
          bool(r["log"]["first_fire"]) and
          "fire #" in r["log"]["first_fire"] and
          "→ vec=0x1a lvl=0x11" in r["log"]["first_fire"],
          str(r["log"]["first_fire"]))
    check("knob: vec 0x1A 被受理 >= 1 次",
          r["log"]["accepts"].get("1A", 0) >= 1,
          "n=%d" % r["log"]["accepts"].get("1A", 0))
    check("knob: 改 vec 后 vec 0x19 不再由 RLT50 触发",
          r["log"]["accepts"].get("19", 0) == 0,
          "n=%d" % r["log"]["accepts"].get("19", 0))

    # 4) RLT50 + TICK2 零注入拉起 Task8
    r = cases["task8"]
    check("task8: QEMU 内置只读观测到 0x45980 = 0x45B30（pc=0x0ACE84）",
          bool(r["log"]["obs"]) and r["log"]["obs"].get("addr") == 0x45980 and
          r["log"]["obs"].get("value") == 0x45B30 and
          r["log"]["obs"].get("pc") == SLP_INT, str(r["log"]["obs"]))
    check("task8: 0x0ACE84 处 TCB+8 状态字 = 0（由 0x10 置为运行态）",
          r["log"]["dump0_state"] == 0, str(r["log"]["dump0_state"]))
    check("task8: 0x0ACE84 处 TCB+24 SP 字段 = 0x4699C",
          r["log"]["dump0_sp"] == 0x4699C, str(r["log"]["dump0_sp"]))
    for lab, min_n in (("cb_b", 1), ("cb_a", 1), ("entry8", 1),
                       ("slp_fn", 1), ("slp_int", 1)):
        n = r["trace"]["counts"].get(lab, 0)
        check("task8: trace %s 命中 >= %d" % (lab, min_n), n >= min_n,
              "n=%d" % n)
    check("task8: UART3 未喂帧时 u3_isr/wup8 0 命中",
          r["trace"]["counts"].get("u3_isr", 0) == 0 and
          r["trace"]["counts"].get("wup8", 0) == 0,
          "u3_isr=%d wup8=%d" % (r["trace"]["counts"].get("u3_isr", 0),
                                 r["trace"]["counts"].get("wup8", 0)))
    check("task8: 终态 Task8 已离开休眠（state != 0x10）且栈非零",
          int(r["mem"]["tcb8_state"], 16) != 0x10 and
          r["mem"]["stack8_nonzero"] > 0,
          "state=%s nz=%d" % (r["mem"]["tcb8_state"],
                              r["mem"]["stack8_nonzero"]))
    check("task8: 终态 Task8 SP 字段非 0",
          int(r["mem"]["tcb8_sp"], 16) != 0, r["mem"]["tcb8_sp"])
    check("task8: vec 0x13 与 vec 0x19 均被受理",
          r["log"]["accepts"].get("13", 0) >= 1 and
          r["log"]["accepts"].get("19", 0) >= 1,
          str(r["log"]["accepts"]))
    info("task8", "dump0 head=%s stack_final_nz=%d/%d"
         % (r["log"]["dump0_head"], r["mem"]["stack8_nonzero"], 0x40))

    # 5) UART3 诊断链路完整闭环
    r = cases["full"]
    check("full: UART3 诊断帧已发送（u3=1）", r["sent"].get("u3", 0) == 1,
          str(r["sent"]))
    check("full: vec 0x24 被受理 >= 1 次",
          r["log"]["accepts"].get("24", 0) >= 1,
          "n=%d" % r["log"]["accepts"].get("24", 0))
    for lab in ("u3_isr", "wup8", "ret8", "t1_setflg", "t1_ret_a",
                "t1_ret_b", "t1_wai"):
        n = r["trace"]["counts"].get(lab, 0)
        check("full: trace %s 命中 >= 1" % lab, n >= 1, "n=%d" % n)
    check("full: 派发器 0x0AD112 与 cmd1 handler 0x82572 仍 0 命中",
          r["trace"]["counts"].get("disp", 0) == 0 and
          r["trace"]["counts"].get("cmd1", 0) == 0,
          "disp=%d cmd1=%d" % (r["trace"]["counts"].get("disp", 0),
                               r["trace"]["counts"].get("cmd1", 0)))
    f9v = int(r["mem"]["flag9_value"], 16)
    check("full: flag9 值已置 0x8000 位", (f9v & 0x8000) != 0,
          r["mem"]["flag9_value"])
    check("full: Task8 栈块非零且 SP 字段非 0",
          r["mem"]["stack8_nonzero"] > 0 and
          int(r["mem"]["tcb8_sp"], 16) != 0,
          "nz=%d sp=%s" % (r["mem"]["stack8_nonzero"], r["mem"]["tcb8_sp"]))
    info("full", "trace key counts=%s" % json.dumps(
        {k: r["trace"]["counts"].get(k, 0) for k in
         ("ad144", "cb_a", "cb_b", "entry8", "slp_fn", "slp_int", "t8_rx",
          "t8_tmr", "u3_isr", "wup8", "ret8", "disp", "cmd1", "t1_setflg",
          "t1_ret_a", "t1_ret_b", "t1_wai")}, ensure_ascii=False))
    info("full", "mem flag4=%s flag9=%s slots=%s/%s samples(0x3F028/0x3F040)"
         % (r["mem"]["flag4"], r["mem"]["flag9"], r["mem"]["slot_13"],
            r["mem"]["slot_19"]))
    info("boundary", "所有动态结论均来自 QEMU 诊断激励（D300_A_RLT50=1、"
         "D300_A_TICK2=1 与手工 UART1/UART3 帧），不等同真实 D300 硬件或自然启动")

    out = {
        "meta": {
            "probe": "probe_r24_rlt50.py",
            "round": 24,
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R24_KEEP", "0") == "1",
            "note": "诊断激励下的 QEMU 仿真结论；不等同真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS)},
        "infos": INFOS,
    }
    out_path = ART / "r24_rlt50.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R24_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()