#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r26_task8_gate.py —— R26-A Task8 闸门 bit3 清位反事实：放行后第一道新阻塞定位

背景（R25-A `results/analysis/r25_task8_dispatch.md`）：
  - R24/R25 full 诊断激励（D300_A_RLT50=1 + D300_A_TICK2=1 / vec 0x13 / 2400ms
    + UART1 七对 55 57 + UART3 帧 01 00 FE）下：Task8 经 UART3 ISR 唤醒返回
    0x0ACC72；两道 `btstl #8, r8`（r8=0x41A56）。本轮实测基线：gate1(0x0ACC72)
    现场 0x41A56=0x20（bit3=0），gate1 bne 未 taken；bit3 由向前 helper 0xACEAC
    （borl 0xA）在两道闸门之间置位，gate2(0x0ACC8C) 现场 0x41A56=0x2C/终态 0x0C，
    bne 跳 path_b 0x0ACD58；向前校验段 0x0AD030、sys_chg_pri 0x0ACC9A、派发器
    0x0AD112、cmd1 handler 0x082572 全部 0 命中。

本轮：
  1) 静态普查全 A 镜像 0x41A56/0x41A57 的直接写/RMW/位测试站点（含邻址宽写覆盖
     范围），复核 helper 0x0ACEAC 的 `borl #0xA`；反汇编 0x0AD030 校验段及被调函数；
     追 0x3F8FB/FC/FD 写者与 0x0A1760/6C/78 拷贝链方向。
  2) 动态：先复现 R25 full 无 poke 基线（负对照：仍被闸门挡住）。诊断 helper 在
     指令本体生成之后才 emit，运行期也是先跑指令本体再跑 poke/reglog/dumpmem：
     挂在 gate2(0x0ACC8C) 的 poke 清位发生在 btstl 判定之后，属 post-instruction
     负对照（不释放）。真正的放行反事实把 poke 挂 gate2 前一条普通指令 0x0ACC8A
     （ldi:8 #2,r4），在 btstl 之前清位（偶地址 16 位大端字，高字节即 0x41A56，
     清 bit3 掩码 0x0800）。观测 0x0ACC90/0x0AD030/0x0ACC9A/9C/0x0AD112/
     0x082572 命中与关键内存快照，定位放行后的第一道新阻塞。

边界声明：所有动态结论均来自 QEMU 仿真的**诊断激励/内存反事实**（RLT50 替身模型、
TICK2 vec 0x13、手工 UART1/UART3 帧、poke 直接改 RAM 位图），不等同真实 D300
硬件时序、自然启动路径或真机行为。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r26_task8_gate.py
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r26_task8_gate"
WORK = os.environ.get("D300_R26_WORK", "/home/poohfch/d300work/r26_task8_gate")

BASE = 0x80000
TBR = 0xFFC00
PAIRS = 7
INTERVAL = 0.20

# ---- 地址常量（R22-A / R24 / R25）----
ENTRY8 = 0x0ACC32
GATE1 = 0x0ACC72        # 第一道 btstl 闸门（=R25 ret8）
FWD_HELPER = 0x0ACC76  # bit3=0 时执行的向前 helper
FWD_CALL = 0x0ACC90    # gate2 放行后第一条 call（0x0AD030 校验段）
REREG = 0x0AD5EA       # 0x0ACC84 重注册器
GATE2 = 0x0ACC8C       # 第二道 btstl 闸门
PREGATE = 0x0ACC84     # gate2 前一条非延迟槽普通指令（ldi:20 r12,0xAD5EA，size4）；
                       # poke 在此执行后、0x0ACC88 call:d 延迟槽 / 0x0ACC8C btstl 前
                       # 生效。0x0ACC8A 是 0x0ACC88 call:d 的延迟槽，实测 poke 未命中
                       # （groups=0），故锚定 0x0ACC84。
PATH_B = 0x0ACD58
V_AD030 = 0x0AD030     # 向前校验段
CHGPRI_INT = 0x0ACC9A
DISP_CALL = 0x0ACC9C
DISP = 0x0AD112
CMD1 = 0x082572
H_ACEAC = 0x0ACEAC
H_AD726 = 0x0AD726
H_ACEF2 = 0x0ACEF2
H_ACFEA = 0x0ACFEA
SLP_FN = 0x0ACE4A
SLP_INT = 0x0ACE84
SLP2_INT = 0x0AD028
T8_RX = 0x0AD408
T8_TMR = 0x0AD56C
U3_ISR = 0x0AD28E
WUP8 = 0x0AD394
P_AD4CC = 0x0AD4CC
P_AD0F4 = 0x0AD0F4
P_AD700 = 0x0AD700
T1_SETFLG = 0x08231A
T1_RET_A = 0x0815C8
T1_RET_B = 0x0815E0
T1_WAI = 0x081622
HELP_AE = 0x0AD0AE    # 0x0AD030 段内位域抽取 helper
HELP_CE = 0x0AD0CE
HELP_F4 = 0x0AD0F4

TCB8 = 0x45B30
STACK8 = 0x4699C
TCB1 = 0x459FC
FLAG9 = 0x45CB8
CURR_TCB = 0x45980
FRAME = 0x41A56
FRAME_LEN = 0x13
CMD_BYTE = 0x41A5E
FB66 = 0x41A66
CMDTBL = 0xE6908
HANDTBL = 0x3F15C
MIRROR = 0x3F8FB
PROTO = 0x41844
PROTO_LEN = 0x0B

TARGETS = {
    ENTRY8: "entry8", GATE1: "gate1", FWD_HELPER: "fwd_helper",
    FWD_CALL: "fwd_call", REREG: "rereg", GATE2: "gate2", PREGATE: "pregate",
    PATH_B: "path_b",
    V_AD030: "v_ad030",
    CHGPRI_INT: "chgpri_int", DISP_CALL: "disp_call", DISP: "disp", CMD1: "cmd1",
    H_ACEAC: "h_aceac", H_AD726: "h_ad726", H_ACEF2: "h_acef2",
    H_ACFEA: "h_acfea", SLP_FN: "slp_fn", SLP_INT: "slp_int",
    SLP2_INT: "slp2_int", P_AD4CC: "p_ad4cc", P_AD0F4: "p_ad0f4",
    P_AD700: "p_ad700", T8_RX: "t8_rx", T8_TMR: "t8_tmr", U3_ISR: "u3_isr",
    WUP8: "wup8", T1_SETFLG: "t1_setflg", T1_RET_A: "t1_ret_a",
    T1_RET_B: "t1_ret_b", T1_WAI: "t1_wai", HELP_AE: "help_ae",
    HELP_CE: "help_ce", HELP_F4: "help_f4",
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
POKE_SET_RE = re.compile(
    r"FR: poke-set (\d+) 组（本拍改了 (\d+) 组）pc=0x([0-9A-Fa-f]+) 第 (\d+) 次")
POKE_ONE_RE = re.compile(
    r"FR: poke \[0x([0-9A-Fa-f]+)\] 0x([0-9A-Fa-f]+) -> 0x([0-9A-Fa-f]+)"
    r"（pc=0x([0-9A-Fa-f]+) 第 (\d+) 次")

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


WRITE_MN = {"stb", "sth", "st"}
READ_MN = {"ldub", "lduh", "ld"}
RMW_MN = {"bandl", "bandh", "borl", "borh", "beorl", "beorh"}
TEST_MN = {"btstl", "btsth"}
TRACK_BRK = {"ldi:20", "ldi:32", "ldi:8", "mov", "ldub", "lduh", "ld"}


def rmw_effect(mn, u4):
    """返回 (掩码, 对 bit3=0x08 的作用: set/clear/toggle/untouched)。"""
    if mn == "borl":
        return u4, "set" if u4 & 8 else "untouched"
    if mn == "borh":
        return (u4 << 4) & 0xFF, "untouched"
    if mn == "bandl":
        return (u4 | 0xF0) & 0xFF, "untouched" if u4 & 8 else "clear"
    if mn == "bandh":
        return ((u4 << 4) | 0x0F) & 0xFF, "clear"
    if mn == "beorl":
        return u4, "toggle" if u4 & 8 else "untouched"
    if mn == "beorh":
        return (u4 << 4) & 0xFF, "untouched"
    return 0, "?"


def classify_site(ins, i):
    pc, mn, v, _ = ins[i]
    reg = v.get("ri")
    out = {"pc": "0x%06X" % pc, "load_mn": mn, "reg": reg,
           "writes": [], "rmw": [], "reads": [], "tests": []}
    if reg is None:
        return out
    for j in range(i + 1, min(i + 24, len(ins))):
        pc2, mn2, v2, _ = ins[j]
        dest = v2.get("ri")
        if mn2 in TRACK_BRK and dest == reg:
            break
        if mn2 in WRITE_MN and v2.get("rj") == reg:
            out["writes"].append(pc2)
        elif mn2 in READ_MN and v2.get("rj") == reg:
            out["reads"].append(pc2)
        elif mn2 in RMW_MN and v2.get("ri") == reg:
            mask, eff = rmw_effect(mn2, v2.get("u4", 0))
            out["rmw"].append({"pc": "0x%06X" % pc2, "mn": mn2,
                               "u4": v2.get("u4", 0), "mask": "0x%02X" % mask,
                               "bit3": eff})
        elif mn2 in TEST_MN and v2.get("ri") == reg:
            out["tests"].append({"pc": "0x%06X" % pc2, "mn": mn2,
                                 "u4": v2.get("u4", 0)})
        if mn2 in ("ret", "ret:d", "enter", "leave"):
            break
    out["writes"] = ["0x%06X" % x for x in out["writes"]]
    out["reads"] = ["0x%06X" % x for x in out["reads"]]
    return out


def static_census():
    fw, ins = decode_fw(FWA, BASE)
    props = load_props()

    # 1) 0x41A56 / 0x41A57 直接站点普查（含邻址 0x41A50..0x41A70 宽写覆盖线索）
    targets = {0x41A56: "byte56", 0x41A57: "byte57"}
    sites = {k: [] for k in targets}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in targets:
            sites[imm].append(classify_site(ins, i))

    bit3_setters, bit3_clearers = [], []
    for s in sites[0x41A56]:
        for r in s["rmw"]:
            if r["bit3"] == "set":
                bit3_setters.append(r["pc"])
            elif r["bit3"] == "clear":
                bit3_clearers.append(r["pc"])
        for w in s["writes"]:
            bit3_clearers.append(w + "(byte-write)")

    # 2) 帧头 0x41A66..68 / 命令号 0x41A5E 站点（复核 R25）
    fb = {0x41A66: [], 0x41A67: [], 0x41A68: [], 0x41A5E: []}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in fb:
            fb[imm].append(classify_site(ins, i))
    fb_writers = {("0x%X" % k): [w for s in v for w in s["writes"]]
                  for k, v in fb.items()}

    # 3) 0x0AD030 校验段反汇编（解析立即数/调用目标）
    seg = []
    for pc, mn, v, _ in ins:
        if V_AD030 <= pc < 0x0AD112:
            imm = v.get("i20", v.get("i32", v.get("i8")))
            tgt = call_target(pc, v) if mn in ("call", "call:d") else None
            seg.append({"pc": "0x%06X" % pc, "mn": mn,
                        "imm": ("0x%X" % imm) if imm is not None else None,
                        "target": ("0x%06X" % tgt) if tgt else None,
                        "indirect": mn == "call:d"})

    # 4) 派发器直接调用者普查
    callers = [pc for pc, mn, v, _ in ins
               if mn in ("call", "call:d") and call_target(pc, v) == DISP]

    # 5) 命令表 / handler 表抽样（ROM 原始快照；handler 表索引映射 R25 未闭环，
    #    这里只记录原始字，不把推断的 handler 入口当作 ROM 事实断言）
    cmd_table = []
    for i in range(16):
        off = CMDTBL - BASE + i * 12
        b = fw[off:off + 12]
        cmd_table.append({"idx": i, "b1": b[1], "b3": b[3],
                          "b8": "0x%08X" % struct.unpack(">I", b[8:12])[0],
                          "hex": b.hex(" ")})
    h_words = []
    for i in range(4):
        off = HANDTBL - BASE + i * 4
        h_words.append("0x%08X" % struct.unpack(">I", fw[off:off + 4])[0])
    handler1 = h_words[1]

    # 6) 0x3F8FB/FC/FD 写者普查（拷贝链方向）
    mirror = {}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in (0x3F8FB, 0x3F8FC, 0x3F8FD):
            mirror.setdefault(imm, []).append(classify_site(ins, i))
    mirror_writers = {("0x%X" % k): [w for s in v for w in s["writes"]]
                      for k, v in mirror.items()}

    # 7) Task8 簇 syscall 普查（区间 0x0ACAFE..0x0AD558）
    svc_hits = {}
    lo, hi = 0x0ACAFE, 0x0AD558
    for i, (pc, mn, v, _) in enumerate(ins):
        if not (lo <= pc < hi):
            continue
        if mn == "int" and v.get("u8") == 0x40:
            for j in range(i - 1, max(i - 5, -1), -1):
                pcj, mnj, vj, _ = ins[j]
                if mnj == "ldi:8" and "i8" in vj and vj.get("ri") == 12:
                    num = vj["i8"]
                    signed = num - 0x100 if num >= 0x80 else num
                    svc_hits.setdefault("0x%02X" % num, []).append(
                        {"pc": "0x%06X" % pcj, "svc": "0x%X" % signed,
                         "name": props.get(signed, "?")})
                    break

    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "props_loaded": len(props),
        "bitmap_sites": {("0x%X" % k): v for k, v in sites.items()},
        "bit3_setters": sorted(set(bit3_setters)),
        "bit3_clearers": sorted(set(bit3_clearers)),
        "frame_sites": fb_writers,
        "validator_segment": seg,
        "dispatcher": {"entry": "0x%06X" % DISP,
                       "direct_callers": ["0x%06X" % x for x in callers]},
        "cmd_table": cmd_table,
        "handler_table": {"words": h_words, "addr": "0x%06X" % HANDTBL,
                           "note": "原始 ROM 字；handler 索引映射未闭环"},
        "mirror_writers": mirror_writers,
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
               stop_pcs=None, dump_pc=None, reglog_pc=None,
               poke_on_pc=None, poke_set=None, poke_max=1):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r26_%s_" % tag, dir=WORK)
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
    if poke_on_pc is not None:
        cmd += ["-global", "fr-cpu.poke-on-pc=0x%X" % poke_on_pc,
                "-global", "fr-cpu.poke-set=%s" % poke_set,
                "-global", "fr-cpu.poke-max=%d" % poke_max]
    ef = open(err_path, "w")
    p = None
    g = None
    result = {"tag": tag,
              "env": {k: v for k, v in env_kw.items()
                      if k.startswith("D300_") and not k.endswith("_SOCK")},
              "poke": {"on_pc": ("0x%06X" % poke_on_pc) if poke_on_pc else None,
                       "set": poke_set, "max": poke_max},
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

        def rd_range(a, n):
            return list(g.read(a, n))

        tcb8 = rd_range(TCB8, 0x30)
        tcb1 = rd_range(TCB1, 0x30)
        flag9 = rd_range(FLAG9, 16)
        frame = rd_range(FRAME, FRAME_LEN)
        proto = rd_range(PROTO, PROTO_LEN)
        stack8 = rd_range(STACK8, 0x40)
        cmd_entry = rd_range(CMDTBL + 12, 12)
        hand_entry = rd_range(HANDTBL + 4, 4)
        mirror = rd_range(MIRROR, 3)
        extra = {
            "0x41A5B": rd_range(0x41A5B, 10),
            "0x3F8FB": mirror,
        }
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        m2 = re.search(r"SSP=([0-9a-fA-F]+)", rr)
        result["mem"] = {
            "curr_tcb": "0x%08X" % struct.unpack(">I", g.read(CURR_TCB, 4))[0],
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
            "cmd_byte": "0x%02X" % frame[CMD_BYTE - FRAME],
            "fb_header": bytes(frame[FB66 - FRAME:FB66 - FRAME + 3]).hex(),
            "proto": bytes(proto).hex(),
            "cmd_entry1": bytes(cmd_entry).hex(),
            "hand_entry1": bytes(hand_entry).hex(),
            "mirror_3F8FB": bytes(mirror).hex(),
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
        poke = {"groups": 0, "changed": 0, "pc": None, "nth": 0,
                "one": None}
        for ln in log_lines:
            am = ACCEPT_RE.search(ln)
            if am:
                accepts[am.group(1).upper()] += 1
            pm = POKE_SET_RE.search(ln)
            if pm:
                poke["groups"] = int(pm.group(1))
                poke["changed"] = int(pm.group(2))
                poke["pc"] = "0x%06X" % int(pm.group(3), 16)
                poke["nth"] = int(pm.group(4))
            pm1 = POKE_ONE_RE.search(ln)
            if pm1:
                poke["one"] = {"addr": "0x%08X" % int(pm1.group(1), 16),
                               "old": "0x%04X" % int(pm1.group(2), 16),
                               "new": "0x%04X" % int(pm1.group(3), 16),
                               "pc": "0x%06X" % int(pm1.group(4), 16)}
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
                         "reglog": regs, "poke": poke}
        info("case_%s" % tag,
             "stop=%s hit=%s sent=%s steps=%d truncated=%s poke=%s accepts=%s"
             % (stopped_by, result["hit_pc"],
                "u1=%d/u3=%d" % (sent_flags["u1"], sent_flags["u3"]),
                total, result["trace"]["truncated"],
                json.dumps(poke, ensure_ascii=False), dict(accepts)))
        info("case_%s" % tag,
             "tcb8 state=%s sp=%s tcb1 state=%s wait=%s flag9=%s"
             % (result["mem"]["tcb8_state"], result["mem"]["tcb8_sp"],
                result["mem"]["tcb1_state"], result["mem"]["tcb1_wait_mask"],
                result["mem"]["flag9_value"]))
        info("case_%s" % tag,
             "frame=%s cmd_byte=%s fb=%s mirror=%s"
             % (result["mem"]["frame"], result["mem"]["cmd_byte"],
                result["mem"]["fb_header"], result["mem"]["mirror_3F8FB"]))
        info("case_%s" % tag, "key counts=%s" % json.dumps(
            {k: counts.get(k, 0) for k in
             ("entry8", "gate1", "fwd_helper", "fwd_call", "rereg", "gate2",
              "path_b", "v_ad030", "chgpri_int", "disp_call", "disp", "cmd1",
              "h_aceac", "h_ad726", "h_acef2", "h_acfea", "slp2_int",
              "p_ad4cc", "p_ad0f4", "p_ad700", "slp_fn", "slp_int",
              "t8_rx", "t8_tmr", "u3_isr", "wup8", "help_ae", "help_ce",
              "help_f4", "t1_setflg", "t1_ret_a", "t1_ret_b", "t1_wai")},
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
        keep = os.environ.get("D300_R26_KEEP", "0") == "1"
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
    args = ap.parse_args()
    if args.keep:
        os.environ["D300_R26_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言 ----
    callers = census["dispatcher"]["direct_callers"]
    check("static: 派发器 0x0AD112 唯一直接调用者 = 0x0ACC9C",
          callers == ["0x0ACC9C"], "got=%s" % callers)
    cmd1 = next(c for c in census["cmd_table"] if c["idx"] == 1)
    check("static: 命令表 cmd1 b3=0x01、b8=0x41A66",
          cmd1["b3"] == 0x01 and cmd1["b8"] == "0x00041A66",
          "got=%s" % cmd1)
    info("static", "handler 表 0x3F15C 原始 ROM 字=%s（索引映射未闭环，0x082572 为读者簇函数入口推断）"
         % census["handler_table"]["words"])
    fb = census["frame_sites"]
    fb_writers = fb["0x41A66"] + fb["0x41A67"] + fb["0x41A68"]
    check("static: 帧头 0x41A66/67/68 全 ROM 无直接存储站点",
          len(fb_writers) == 0, "writers=%s" % fb_writers)
    check("static: helper 0x0ACEAC 内 0x0ACEDA 为 bit3 置位者（borl 0xA）",
          "0x0ACEDA" in census["bit3_setters"],
          "setters=%s" % census["bit3_setters"])
    check("static: 0x41A56 存在入口清零/bandh 类清位站点",
          len(census["bit3_clearers"]) >= 1,
          "clearers=%s" % census["bit3_clearers"])
    mirror = census["mirror_writers"]
    check("static: 0x3F8FB/FC/FD 仅由 0x0A1760 簇拷贝（41A66→3F8FB 方向）",
          len(mirror["0x3F8FB"]) == 1 and mirror["0x3F8FB"][0] == "0x0A176A",
          "got=%s" % mirror)
    info("static", "0x41A56 bit3 置位者=%s" % census["bit3_setters"])
    info("static", "0x41A56 bit3 清位者=%s" % census["bit3_clearers"])
    info("static", "帧头站点写者=%s" % fb_writers)
    info("static", "0x3F8FB 写者=%s" % mirror)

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
    # 1) 负对照：R25 full 基线，无 poke，闸门仍应挡住
    cases["baseline"] = parse_case(
        "baseline", full, duration=0.0, trace_limit=36_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[T1_SETFLG], dump_pc=GATE1, reglog_pc=GATE2)

    # 2) post-instruction 负对照：poke 挂 gate2 0x0ACC8C。诊断 helper 在指令本体
    #    生成之后才 emit，运行期也是先执行 btstl 再跑 poke，所以清位发生在 btstl
    #    判定之后，该次闸门仍看到 bit3=1 → bne taken（复现上一轮“写 RAM 但未放行”）。
    cases["poke_gate2_post"] = parse_case(
        "poke_gate2_post", full, duration=0.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[DISP, CMD1, V_AD030, FWD_CALL, PATH_B, T1_SETFLG],
        dump_pc=GATE2, reglog_pc=GATE2,
        poke_on_pc=GATE2, poke_set="0x41A56:!800", poke_max=1)

    # 3) 闸门放行反事实：poke 挂 gate2 前一条非延迟槽普通指令 0x0ACC84
    #    （ldi:20 r12,0xAD5EA）。该指令执行后、0x0ACC88 call:d 延迟槽与 0x0ACC8C
    #    btstl 前清位；dumpmem 挂 gate2 读取 post-poke、btstl 未改内存的现场字节。
    #    0x41A56 偶地址 16 位大端字，高字节即 0x41A56，清 bit3 掩码 0x0800。
    #    注：0x0ACC8A 是 0x0ACC88 call:d 的延迟槽，实测 poke 钩子在该 PC 未命中
    #    （groups=0/changed=0/pc=null），不能用作清位锚点。
    cases["poke_pregate"] = parse_case(
        "poke_pregate", full, duration=0.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[DISP, CMD1, V_AD030, FWD_CALL, PATH_B, T1_SETFLG],
        dump_pc=GATE2, reglog_pc=GATE2,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1)

    # ---- 动态断言：负对照 baseline ----
    r = cases["baseline"]
    check("baseline: trace 未截断", r["trace"]["truncated"] is False,
          "steps=%d" % r["trace"]["total_steps"])
    for lab, min_n in (("u3_isr", 1), ("wup8", 1), ("gate1", 1)):
        n = r["trace"]["counts"].get(lab, 0)
        check("baseline: %s 命中 >= %d" % (lab, min_n), n >= min_n, "n=%d" % n)
    check("baseline: 无 poke 仍走 path_b（第二道闸门挡住）",
          r["trace"]["counts"].get("path_b", 0) == 1,
          "path_b=%d" % r["trace"]["counts"].get("path_b", 0))
    check("baseline: 向前校验段 0x0AD030 仍 0 命中",
          r["trace"]["counts"].get("v_ad030", 0) == 0,
          "n=%d" % r["trace"]["counts"].get("v_ad030", 0))
    check("baseline: 派发器 0x0AD112 仍 0 命中",
          r["trace"]["counts"].get("disp", 0) == 0,
          "n=%d" % r["trace"]["counts"].get("disp", 0))
    check("baseline: cmd1 handler 0x082572 仍 0 命中",
          r["trace"]["counts"].get("cmd1", 0) == 0,
          "n=%d" % r["trace"]["counts"].get("cmd1", 0))
    b56 = int(r["mem"]["frame"][0:2], 16)
    check("baseline: 终态 0x41A56 bit3 仍置位（0x0C）",
          b56 & 0x08 == 0x08, "byte=0x%02X" % b56)
    check("baseline: 帧头 0x41A66..68 仍全 0",
          r["mem"]["fb_header"] == "000000", "fb=%s" % r["mem"]["fb_header"])
    check("baseline: Task8 栈块非零且 SP 字段非 0",
          r["mem"]["stack8_nonzero"] > 0 and
          int(r["mem"]["tcb8_sp"], 16) != 0,
          "nz=%d sp=%s" % (r["mem"]["stack8_nonzero"], r["mem"]["tcb8_sp"]))
    info("baseline", "gate2 reglog=%s" % json.dumps(
        r["log"].get("reglog", []), ensure_ascii=False))

    # ---- 动态断言：poke 对照两组 ----
    poke_pc = {"poke_gate2_post": "0x0ACC8C", "poke_pregate": "0x0ACC84"}
    for tag in ("poke_gate2_post", "poke_pregate"):
        r = cases[tag]
        check("%s: trace 未截断" % tag, r["trace"]["truncated"] is False,
              "steps=%d" % r["trace"]["total_steps"])
        poke = r["log"]["poke"]
        check("%s: poke 在 %s 触发且改写了位图" % (tag, poke_pc[tag]),
              poke["changed"] >= 1 and poke["pc"] == poke_pc[tag],
              "poke=%s" % json.dumps(poke, ensure_ascii=False))
        dump0 = r["log"]["dump0"]
        b56_final = int(r["mem"]["frame"][0:2], 16)
        # 可失败断言：poke 写确实落到了 CPU 可见 RAM（终态 0x41A56 bit3=0，
        # 与负对照基线 bit3=1 对照）。放行结果本身只做观测，不预设结论。
        check("%s: poke 已把 0x41A56 bit3 写 0（终态 RAM 可见）" % tag,
              b56_final & 0x08 == 0, "byte=0x%02X" % b56_final)
        if tag == "poke_pregate":
            # pregate 清位发生在 btstl 之前；gate2 dumpmem 读到 post-poke、btstl
            # 未改内存的现场字节，应已 bit3=0。
            check("%s: gate2 现场转储已产生（pre-poke 清位后）" % tag,
                  dump0 is not None, "dump0=%s" % (dump0,))
            if dump0 is not None:
                b56_pre = dump0["bytes"][0]
                check("%s: gate2 判定前 0x41A56 bit3 已为 0" % tag,
                      b56_pre & 0x08 == 0, "byte=0x%02X" % b56_pre)
        else:
            if dump0 is not None:
                info(tag, "gate2 现场 0x41A56=0x%02X（post-instruction 负对照："
                     "dumpmem 先于 poke，bit3 仍置位）" % dump0["bytes"][0])
        fwd = {k: r["trace"]["counts"].get(k, 0) for k in
               ("fwd_call", "v_ad030", "chgpri_int", "disp_call", "disp", "cmd1")}
        info(tag, "forward=%s counts=%s" % (
            json.dumps(fwd), json.dumps(r["trace"]["counts"], ensure_ascii=False)))
        info(tag, "frame=%s cmd_byte=%s fb=%s mirror=%s tcb8=%s/%s"
             % (r["mem"]["frame"], r["mem"]["cmd_byte"], r["mem"]["fb_header"],
                r["mem"]["mirror_3F8FB"], r["mem"]["tcb8_state"],
                r["mem"]["tcb8_sp"]))

    # ---- pregate 放行反事实：向前链路应被逐条命中（可失败真断言）----
    pg = cases["poke_pregate"]
    pc = pg["trace"]["counts"]
    for lab in ("fwd_call", "v_ad030", "chgpri_int", "disp_call", "disp", "cmd1"):
        check("poke_pregate: 放行后 %s 命中" % lab,
              pc.get(lab, 0) >= 1, "n=%d" % pc.get(lab, 0))
    check("poke_pregate: gate2 未走 path_b 0x0ACD58",
          pc.get("path_b", 0) == 0, "path_b=%d" % pc.get("path_b", 0))

    # ---- 放行后第一道阻塞判定（观测，不做恒真断言）----
    blocker = []
    if pc.get("gate2", 0) >= 1 and pc.get("fwd_call", 0) == 0:
        blocker.append("gate2 仍挡住：0x0ACC8C 之后向前 call 0x0AD030 未进入")
    if pc.get("v_ad030", 0) >= 1 and pc.get("disp", 0) == 0:
        blocker.append("0x0AD030 校验段返回后未到派发器（校验段内失败/命令号空）")
    if pc.get("disp", 0) >= 1 and pc.get("cmd1", 0) == 0:
        blocker.append("派发器 0x0AD112 进入但 cmd1 handler 0x082572 未命中"
                       "（命令号/帧头/handler 表落空）")
    if pc.get("cmd1", 0) >= 1:
        fb = pg["mem"]["fb_header"]
        blocker.append("cmd1 handler 0x082572 已进入；帧头 0x41A66..68=%s（校验 "
                       "0xAA 模式）、镜像 0x3F8FB=%s、终态命令号=%s，handler 帧头/"
                       "命令校验未通过后回到睡眠/定时器轮询"
                       % (fb, pg["mem"]["mirror_3F8FB"], pg["mem"]["cmd_byte"]))
    if pc.get("disp", 0) == 0:
        blocker.append("派发器 0x0AD112 未进入")
    info("blocker", "poke_pregate 观测到的候选第一道阻塞：%s" % blocker)
    # post-instruction 负对照：挂 gate2 的 poke 不应放行向前路径
    pc_post = cases["poke_gate2_post"]["trace"]["counts"]
    check("poke_gate2_post: post-instruction poke 未放行向前路径",
          pc_post.get("fwd_call", 0) == 0 and pc_post.get("v_ad030", 0) == 0 and
          pc_post.get("disp", 0) == 0,
          "forward=%s" % json.dumps({k: pc_post.get(k, 0) for k in
          ("fwd_call", "v_ad030", "disp", "cmd1")}))
    info("boundary", "poke 写 RAM 后 gate2 未放行的现象属于当前 QEMU 模型观测；"
         "可能涉及 btstl 操作数/位解码或模型侧另一状态，不能据此推断真机闸门行为")
    info("boundary", "所有动态结论均来自 QEMU 诊断激励/内存反事实（RLT50 替身/"
         "TICK2 vec 0x13/手工 UART 帧/poke 直改 RAM），不等同真实硬件、自然启动或真机")

    out = {
        "meta": {
            "probe": "probe_r26_task8_gate.py",
            "round": 26,
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R26_KEEP", "0") == "1",
            "note": "诊断激励/内存反事实下的 QEMU 仿真结论；不等同真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS)},
        "infos": INFOS,
    }
    out_path = ART / "r26_task8_gate.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R26_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
