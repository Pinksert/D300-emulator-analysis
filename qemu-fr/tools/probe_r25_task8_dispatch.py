#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r25_task8_dispatch.py —— R25 A 侧 Task8 唤醒后派发链定位

背景（R24 full 组 / R22-A / R20 / R21）：
  - R24 full 配置（D300_A_RLT50=1 + D300_A_TICK2=1 / vec 0x13 / 2400ms + UART3
    帧 `01 00 FE`）下：u3_isr=3、wup8=3、ret8=1（Task8 返回 0x0ACC72），
    Task1 侧 0x08231A set_flg(9,0x8000) 命中 1；但派发器 0x0AD112 与 cmd1
    handler 0x082572 仍 0 命中。
  - 本探针静态复核 Task8 返回路径（0x0ACC32 入口 / 0x0ACE4A 休眠包装 / 0x0ACFEA
    二次休眠包装 / 0x0ACC9C 派发调用点 / 0x0AD112 派发器），普查命令号字节
    [0x41A5E] 与帧头 0x41A66..68 的写者/读者；动态以 R24 full 为基线，扩展
    只读观测（返回后 PC 命中、TCB8/TCB1/flag9/帧区/协议块快照），并做第二轮
    UART3 帧 / 换字节 / 延长运行三组诊断对照，定位“还差什么条件”。

边界声明：所有动态结论均来自 QEMU 仿真的**诊断激励**（RLT50 替身模型、TICK2
vec 0x13、手工 UART1/UART3 字节帧），不等同真实 D300 硬件时序或自然启动路径。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r25_task8_dispatch.py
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
PROPS = os.path.join(REPO, "data", "realos-systemcalls.properties")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r25_task8_dispatch"
WORK = os.environ.get("D300_R25_WORK", "/home/poohfch/d300work/r25_task8_dispatch")

BASE = 0x80000
TBR = 0xFFC00
PAIRS = 7
INTERVAL = 0.20

# ---- 地址常量（R22-A / R20 / R24）----
ENTRY8 = 0x0ACC32
RET8 = 0x0ACC72
H_ACEAC = 0x0ACEAC
H_AD726 = 0x0AD726
H_ACEF2 = 0x0ACEF2
H_ACFEA = 0x0ACFEA
PATH_B = 0x0ACD58
V_AD030 = 0x0AD030
CHGPRI_INT = 0x0ACC9A
DISP = 0x0AD112
CMD1 = 0x082572
SLP_FN = 0x0ACE4A
SLP_INT = 0x0ACE84
INIT_REG = 0x0AD5EA
REG1314 = 0x0AD58E
REG191A = 0x0AD67C
T8_RX = 0x0AD408
T8_TMR = 0x0AD56C
U3_ISR = 0x0AD28E
WUP8 = 0x0AD394
CB_A = 0x0ACAFE
CB_B = 0x0ACBDA
T1_SETFLG = 0x08231A
T1_RET_A = 0x0815C8
T1_RET_B = 0x0815E0
T1_WAI = 0x081622

TCB8 = 0x45B30
STACK8 = 0x4699C
TCB1 = 0x459FC
FLAG9 = 0x45CB8
CURR_TCB = 0x45980
FRAME = 0x41A56          # 帧/位图区 0x41A56..0x41A68
FRAME_LEN = 0x13
PROTO = 0x41844         # 协议块 0x41844..0x4184E
PROTO_LEN = 0x0B

SLP2_INT = 0x0AD028     # 0x0ACFEA 二次休眠包装内的 slp_tsk
P_AD4CC = 0x0AD4CC
P_AD0F4 = 0x0AD0F4
P_AD700 = 0x0AD700
GATE1 = 0x0ACC72        # 唤醒后第一道 btstl 闸门
GATE2 = 0x0ACC8C        # 路径分支闸门（bit3=1 → path_b）

# 注：RET8 == GATE1（0x0ACC72 同一 PC），标签归并到 ret8；gate1 在报告中作为别名引用。
TARGETS = {
    ENTRY8: "entry8", RET8: "ret8", H_ACEAC: "h_aceac",
    H_AD726: "h_ad726", H_ACEF2: "h_acef2", H_ACFEA: "h_acfea",
    PATH_B: "path_b", V_AD030: "v_ad030", CHGPRI_INT: "chgpri_int",
    DISP: "disp", CMD1: "cmd1", SLP_FN: "slp_fn", SLP_INT: "slp_int",
    SLP2_INT: "slp2_int", P_AD4CC: "p_ad4cc", P_AD0F4: "p_ad0f4",
    P_AD700: "p_ad700", GATE2: "gate2",
    INIT_REG: "init_reg", REG1314: "reg1314", REG191A: "reg191A",
    T8_RX: "t8_rx", T8_TMR: "t8_tmr", U3_ISR: "u3_isr", WUP8: "wup8",
    CB_A: "cb_a", CB_B: "cb_b", T1_SETFLG: "t1_setflg",
    T1_RET_A: "t1_ret_a", T1_RET_B: "t1_ret_b", T1_WAI: "t1_wai",
}

REG_RE = re.compile(
    r"FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)"
    r" r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+) "
    r"r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+) "
    r"r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+) "
    r"r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+) "
    r"r12=0x([0-9A-Fa-f]+)")

ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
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


def load_props():
    names = {}
    try:
        for line in open(PROPS, encoding="utf-8", errors="replace"):
            m = re.match(r"\s*(0x[0-9a-fA-F]+)\s*=\s*(\w+)", line)
            if not m:
                continue
            key = int(m.group(1), 16)
            num = key - 0x100000000 if key >= 0x80000000 else key
            names[num] = m.group(2)
    except FileNotFoundError:
        pass
    return names


def classify_site(ins, i, write_mn, read_mn, test_mn):
    """跟踪 ldi 载入目标地址的寄存器，找首次实际访问（存/读/位测试）。

    寄存器在被下一条 ldi/访存目的寄存器改写后即停止跟踪，避免把随后
    写其它缓冲区的存储站点误标成目标地址写者（0x0A1760 簇即此形态）。
    """
    pc, mn, v, _s = ins[i]
    reg = v.get("ri")
    out = {"pc": "0x%06X" % pc, "load_mn": mn, "reg": reg,
           "writes": [], "reads": [], "tests": []}
    if reg is None:
        return out
    tracked = reg
    for j in range(i + 1, min(i + 20, len(ins))):
        pc2, mn2, v2, _s2 = ins[j]
        dest = v2.get("ri")
        if mn2 in ("ldi:20", "ldi:32", "ldi:8", "mov", "ldub", "lduh", "ld"):
            if dest == tracked:
                break  # 跟踪寄存器被改写，停止跟踪
        # FR 访存：rj = 地址寄存器，ri = 数据/目的寄存器
        if mn2 in write_mn and v2.get("rj") == tracked:
            out["writes"].append(pc2)
        elif mn2 in test_mn and v2.get("rj") == tracked:
            out["tests"].append(pc2)
        elif mn2 in read_mn and v2.get("rj") == tracked:
            out["reads"].append(pc2)
        if mn2 in ("ret", "ret:d", "enter", "leave"):
            break
    out["writes"] = ["0x%06X" % x for x in out["writes"]]
    out["reads"] = ["0x%06X" % x for x in out["reads"]]
    out["tests"] = ["0x%06X" % x for x in out["tests"]]
    return out


def static_census():
    fw, ins = decode_fw(FWA, BASE)
    props = load_props()

    # 1) 命令号字节 0x41A5E / 帧头 0x41A66..68 站点普查
    targets = {0x41A5E: "cmd_byte", 0x41A66: "fb66", 0x41A67: "fb67",
               0x41A68: "fb68"}
    write_mn = {"stb", "sth", "st"}
    read_mn = {"ldub", "lduh", "ld"}
    test_mn = {"btstl", "btsth", "bandl", "bandh", "borl", "borh",
               "beorl", "beorh"}
    sites = {k: [] for k in targets}
    for i, (pc, mn, v, _s) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in targets:
            sites[imm].append(classify_site(ins, i, write_mn, read_mn, test_mn))

    # 2) 派发器直接调用者普查
    callers = []
    for pc, mn, v, _s in ins:
        if mn in ("call", "call:d"):
            tgt = call_target(pc, v)
            if tgt == DISP:
                callers.append(pc)

    # 3) 命令表 0xE6908 项 1（cmd1）抽样：b1/b3/b8
    cmd_table = []
    for i in range(16):
        off = 0xE6908 - BASE + i * 12
        b = fw[off:off + 12]
        cmd_table.append({"idx": i, "b1": b[1], "b3": b[3],
                          "b8": "0x%08X" % struct.unpack(">I", b[8:12])[0],
                          "hex": b.hex(" ")})

    # 4) Task8 状态机区间内 syscall 服务号普查
    svc_hits = {}
    lo, hi = 0x0ACAFE, 0x0AD558
    for i, (pc, mn, v, _s) in enumerate(ins):
        if not (lo <= pc < hi):
            continue
        if mn == "int" and v.get("u8") == 0x40:
            # 向前找 ldi:8 #服务号, r12（中间可能隔 extsb）
            for j in range(i - 1, max(i - 5, -1), -1):
                pcj, mnj, vj, _sj = ins[j]
                if mnj == "ldi:8" and "i8" in vj and vj.get("ri") == 12:
                    num = vj["i8"]
                    # extsb 后为负号补码
                    signed = num - 0x100 if num >= 0x80 else num
                    svc_hits.setdefault("0x%02X" % num, []).append(
                        {"pc": "0x%06X" % pcj,
                         "svc": "0x%X" % signed,
                         "name": props.get(signed, "?")})
                    break

    # 5) 派发器入口反汇编要点（静态记录）
    disp_decode = {}
    for pc in (DISP, 0x0AD118, 0x0AD11C, 0x0AD128, 0x0AD12E, 0x0AD130,
               0x0AD13E):
        rec = next((x for x in ins if x[0] == pc), None)
        if rec is not None:
            _pc, mn, v, _s = rec
            disp_decode["0x%06X" % pc] = {"mn": mn,
                                          "imm": v.get("i20", v.get("i8"))}

    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "props_loaded": len(props),
        "frame_sites": {("0x%X" % k): v for k, v in sites.items()},
        "dispatcher": {"entry": "0x%06X" % DISP,
                       "direct_callers": ["0x%06X" % x for x in callers],
                       "decode": disp_decode},
        "cmd_table": cmd_table,
        "svc_in_task8": svc_hits,
        "cluster_range": "0x%06X..0x%06X" % (lo, hi),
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


def wait_trace_pcs(trace, pcs, timeout):
    """增量扫描 trace，返回 (hit_pc, last_step, total_lines)。"""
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


def parse_trace(path, pcs):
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


def parse_case(tag, env_kw, duration, trace_limit, u3_frames=None,
               stop_pcs=None, dump_pc=None, reglog_pc=None):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r25_%s_" % tag, dir=WORK)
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
        sent = 0
        while time.time() < dl and not stop_ev.is_set():
            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            if "受理中断 vec=0x13" in txt:
                time.sleep(0.15)
                while frames and not stop_ev.is_set():
                    try:
                        c.sendall(bytes(frames[0]))
                        sent_flags["u3"] += 1
                        sent += 1
                    except OSError:
                        return
                    frames.pop(0)
                    if frames:
                        time.sleep(0.4)
                return
            time.sleep(0.03)

    if servers:
        threading.Thread(target=_accept_loop,
                         args=(servers, conns, stop_ev), daemon=True).start()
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
    if dump_pc is not None:
        cmd += ["-global", "fr-cpu.dumpmem-on-pc=0x%X" % dump_pc,
                "-global", "fr-cpu.dumpmem-addr=0x%X" % FRAME,
                "-global", "fr-cpu.dumpmem-len=0x%X" % FRAME_LEN]
    if reglog_pc is not None:
        cmd += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reglog_pc,
                "-global", "fr-cpu.reglog-max=4"]
    ef = open(err_path, "w")
    p = None
    g = None
    result = {"tag": tag,
              "env": {k: v for k, v in env_kw.items()
                      if k.startswith("D300_") and not k.endswith("_SOCK")},
              "trace_limit": trace_limit, "u3_frames": u3_frames}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()
        stopped_by = "duration"
        hit_pc = None
        if stop_pcs:
            hit_pc, last, _tot = wait_trace_pcs(trace, stop_pcs, 25.0)
            stopped_by = "pc" if hit_pc is not None else "timeout"
            if hit_pc is not None:
                time.sleep(0.15)
        else:
            time.sleep(duration)
        stop_ev.set()
        g.interrupt()
        time.sleep(0.15)

        def ru32(a):
            return struct.unpack(">I", g.read(a, 4))[0]

        def rd_range(a, n):
            return list(g.read(a, n))

        tcb8 = rd_range(TCB8, 0x30)
        tcb1 = rd_range(TCB1, 0x30)
        flag9 = rd_range(FLAG9, 16)
        frame = rd_range(FRAME, FRAME_LEN)
        proto = rd_range(PROTO, PROTO_LEN)
        stack8 = rd_range(STACK8, 0x40)
        extra = {
            "0x3F8C6": rd_range(0x3F8C6, 10),
            "0x3F5D4": rd_range(0x3F5D4, 4),
            "0x3F0EA": rd_range(0x3F0EA, 4),
            "0x41952": rd_range(0x41952, 4),
            "0x41A5B": rd_range(0x41A5B, 10),
        }
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        m2 = re.search(r"SSP=([0-9a-fA-F]+)", rr)
        result["mem"] = {
            "curr_tcb": "0x%08X" % ru32(CURR_TCB),
            "tcb8": ["%02X" % b for b in tcb8],
            "tcb8_state": "0x%08X" % struct.unpack(">I", bytes(tcb8[8:12]))[0],
            "tcb8_sp": "0x%08X" % struct.unpack(">I", bytes(tcb8[24:28]))[0],
            "stack8_nonzero": sum(1 for b in stack8 if b),
            "tcb1": ["%02X" % b for b in tcb1],
            "tcb1_state": "0x%08X" % struct.unpack(">I", bytes(tcb1[8:12]))[0],
            "tcb1_wait_mask": "0x%08X" % struct.unpack(">I", bytes(tcb1[12:16]))[0],
            "flag9": bytes(flag9).hex(),
            "flag9_value": "0x%08X" % struct.unpack(">I", bytes(flag9[8:12]))[0],
            "frame": bytes(frame).hex(),
            "proto": bytes(proto).hex(),
            "extra": {k: bytes(v).hex() for k, v in extra.items()},
            "pc_final": ("0x%06X" % int(m.group(1), 16)) if m else None,
            "ssp": ("0x%06X" % int(m2.group(1), 16)) if m2 else None,
        }
        result["stopped_by"] = stopped_by
        result["hit_pc"] = ("0x%06X" % hit_pc) if hit_pc else None
        result["sent"] = dict(sent_flags)

        counts, first, total = parse_trace(trace, stop_pcs or [])
        result["trace"] = {"total_steps": total,
                           "truncated": total >= trace_limit,
                           "counts": counts, "first": first}

        log_lines = []
        try:
            log_lines = open(log, encoding="utf-8",
                             errors="replace").read().splitlines()
        except OSError:
            pass
        accepts = collections.Counter()
        for ln in log_lines:
            am = ACCEPT_RE.search(ln)
            if am:
                accepts[am.group(1).upper()] += 1
        obs, dumps = parse_dump("\n".join(log_lines))
        regs = []
        for ln in log_lines:
            rm = REG_RE.search(ln)
            if rm:
                regs.append({
                    "pc": "0x%06X" % int(rm.group(1), 16),
                    "ps": "0x%08X" % int(rm.group(2), 16),
                    "r8": "0x%08X" % int(rm.group(11), 16),
                    "r10": "0x%08X" % int(rm.group(13), 16),
                    "r12": "0x%08X" % int(rm.group(15), 16),
                })
        result["log"] = {"lines": len(log_lines),
                         "accepts": dict(accepts), "obs": obs,
                         "dumps": len(dumps), "dump0": dumps[0] if dumps else None,
                         "reglog": regs}
        info("case_%s" % tag,
             "stop=%s hit=%s sent=%s steps=%d truncated=%s accepts=%s"
             % (stopped_by, result["hit_pc"], posted_summary(sent_flags),
                total, result["trace"]["truncated"], dict(accepts)))
        info("case_%s" % tag,
             "tcb8 state=%s sp=%s tcb1 state=%s wait=%s flag9=%s"
             % (result["mem"]["tcb8_state"], result["mem"]["tcb8_sp"],
                result["mem"]["tcb1_state"], result["mem"]["tcb1_wait_mask"],
                result["mem"]["flag9_value"]))
        info("case_%s" % tag,
             "frame=%s proto=%s" % (result["mem"]["frame"], result["mem"]["proto"]))
        info("case_%s" % tag, "key counts=%s" % json.dumps(
            {k: counts.get(k, 0) for k in
             ("entry8", "ret8", "gate2", "h_aceac", "h_ad726",
              "h_acef2", "h_acfea", "slp2_int", "path_b", "p_ad4cc",
              "p_ad0f4", "p_ad700", "v_ad030", "chgpri_int", "disp", "cmd1",
              "slp_fn", "slp_int", "t8_rx", "t8_tmr", "u3_isr", "wup8",
              "t1_setflg", "t1_ret_a", "t1_ret_b", "t1_wai")},
            ensure_ascii=False))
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
        keep = os.environ.get("D300_R25_KEEP", "0") == "1"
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
        os.environ["D300_R25_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言 ----
    callers = census["dispatcher"]["direct_callers"]
    check("static: 派发器 0x0AD112 唯一直接调用者 = 0x0ACC9C",
          callers == ["0x0ACC9C"], "got=%s" % callers)
    cmd1 = next(c for c in census["cmd_table"] if c["idx"] == 1)
    check("static: 命令表 cmd1 b3=0x01 → handler idx1(0x082572)，b8=0x41A66",
          cmd1["b3"] == 0x01 and cmd1["b8"] == "0x00041A66",
          "got=%s" % cmd1)
    fb = census["frame_sites"]["0x41A66"] + census["frame_sites"]["0x41A67"] \
        + census["frame_sites"]["0x41A68"]
    fb_writers = [w for s in fb for w in s["writes"]]
    check("static: 帧头 0x41A66/67/68 全 ROM 无直接存储站点",
          len(fb_writers) == 0, "writers=%s" % fb_writers)
    cmd_sites = census["frame_sites"]["0x41A5E"]
    cmd_writers = [w for s in cmd_sites for w in s["writes"]]
    check("static: 命令号字节 0x41A5E 存在清零/helper 写站点",
          len(cmd_writers) >= 1, "writers=%s" % cmd_writers)
    svc = census["svc_in_task8"]
    for num, names in (("0xD8", "sys_can_wup"), ("0xDA", "sys_slp_tsk"),
                       ("0xD9", "sys_wup_tsk"), ("0xE5", "sys_chg_pri")):
        hit = svc.get(num, [])
        check("static: Task8 簇内 %s = %s 有站点" % (num, names),
              len(hit) >= 1, "sites=%s" % [h["pc"] for h in hit])
    info("static", "0x41A5E 站点：%s" % [s["pc"] for s in cmd_sites])
    info("static", "帧头站点：%s" % [s["pc"] for s in fb])
    info("static", "Task8 簇 syscall 普查：%s" % json.dumps(
        {k: [h["name"] for h in v] for k, v in svc.items()}, ensure_ascii=False))

    base = dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1",
        D300_A_D592="1", D300_A_AF="1")
    full = dict(base)
    full.update(D300_A_UART3="1", D300_A_UART3_IRQ="1",
                D300_A_XFER524="1", D300_A_XFER534="1",
                D300_A_RLT50="1", D300_A_TICK2="1",
                D300_TIMER2_VEC="0x13", D300_TIMER2_MS="2400")

    cases = {}
    # 1) R24 full 基线复现
    cases["full"] = parse_case(
        "full", full, duration=0.0, trace_limit=36_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[T1_SETFLG], dump_pc=RET8, reglog_pc=GATE2)

    # 2) 第二轮 UART3 帧对照（首帧后 0.4s 再喂一帧）
    cases["second_frame"] = parse_case(
        "second_frame", full, duration=0.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00]],
        stop_pcs=[DISP, CMD1, T1_SETFLG], dump_pc=RET8, reglog_pc=GATE2)

    # 3) 延长运行对照（不喂第二帧，观察 Task8 终态/二次休眠）
    cases["long"] = parse_case(
        "long", full, duration=6.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]], dump_pc=RET8, reglog_pc=GATE2)

    # ---- 动态断言 ----
    r = cases["full"]
    check("full: trace 未截断", r["trace"]["truncated"] is False,
          "steps=%d" % r["trace"]["total_steps"])
    for lab, min_n in (("u3_isr", 1), ("wup8", 1), ("ret8", 1)):
        n = r["trace"]["counts"].get(lab, 0)
        check("full: %s 命中 >= %d" % (lab, min_n), n >= min_n, "n=%d" % n)
    check("full: 派发器 0x0AD112 仍 0 命中",
          r["trace"]["counts"].get("disp", 0) == 0,
          "n=%d" % r["trace"]["counts"].get("disp", 0))
    check("full: cmd1 handler 0x082572 仍 0 命中",
          r["trace"]["counts"].get("cmd1", 0) == 0,
          "n=%d" % r["trace"]["counts"].get("cmd1", 0))
    check("full: Task8 栈块非零且 SP 字段非 0（已运行过）",
          r["mem"]["stack8_nonzero"] > 0 and
          int(r["mem"]["tcb8_sp"], 16) != 0,
          "nz=%d sp=%s" % (r["mem"]["stack8_nonzero"], r["mem"]["tcb8_sp"]))
    check("full: vec 0x24 被受理 >= 1 次",
          r["log"]["accepts"].get("24", 0) >= 1,
          "n=%d" % r["log"]["accepts"].get("24", 0))
    info("full", "gate2 reglog=%s" % json.dumps(r["log"].get("reglog", []),
                                               ensure_ascii=False))

    r = cases["second_frame"]
    check("second_frame: trace 未截断", r["trace"]["truncated"] is False,
          "steps=%d" % r["trace"]["total_steps"])
    check("second_frame: 两帧均已发送", r["sent"].get("u3", 0) == 2,
          "sent=%d" % r["sent"].get("u3", 0))
    check("second_frame: ret8 命中 >= 1",
          r["trace"]["counts"].get("ret8", 0) >= 1,
          "n=%d" % r["trace"]["counts"].get("ret8", 0))
    info("second_frame",
         "disp=%d cmd1=%d h_acfea=%d path_b=%d v_ad030=%d gate2=%s reglog=%s"
         % (r["trace"]["counts"].get("disp", 0),
            r["trace"]["counts"].get("cmd1", 0),
            r["trace"]["counts"].get("h_acfea", 0),
            r["trace"]["counts"].get("path_b", 0),
            r["trace"]["counts"].get("v_ad030", 0),
            r["trace"]["counts"].get("gate2", 0),
            json.dumps(r["log"].get("reglog", []), ensure_ascii=False)))

    r = cases["long"]
    check("long: trace 未截断", r["trace"]["truncated"] is False,
          "steps=%d" % r["trace"]["total_steps"])
    check("long: ret8 命中 >= 1",
          r["trace"]["counts"].get("ret8", 0) >= 1,
          "n=%d" % r["trace"]["counts"].get("ret8", 0))
    info("long",
         "终态 tcb8 state=%s sp=%s nz=%d disp=%d cmd1=%d h_acfea=%d h_aceac=%d gate2=%s"
         % (r["mem"]["tcb8_state"], r["mem"]["tcb8_sp"],
            r["mem"]["stack8_nonzero"],
            r["trace"]["counts"].get("disp", 0),
            r["trace"]["counts"].get("cmd1", 0),
            r["trace"]["counts"].get("h_acfea", 0),
            r["trace"]["counts"].get("h_aceac", 0),
            r["trace"]["counts"].get("gate2", 0)))
    info("boundary", "所有动态结论均来自 QEMU 诊断激励（RLT50 替身/TICK2 vec 0x13/"
         "手工 UART1/UART3 帧），不等同真实 D300 硬件或自然启动")

    out = {
        "meta": {
            "probe": "probe_r25_task8_dispatch.py",
            "round": 25,
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R25_KEEP", "0") == "1",
            "note": "诊断激励下的 QEMU 仿真结论；不等同真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS)},
        "infos": INFOS,
    }
    out_path = ART / "r25_task8_dispatch.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R25_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
