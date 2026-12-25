#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r30_task8_nextgate.py —— R30-B Task8 链 nextgate 取证（只读取证：
不改 C/H、不重建、不做 git 写操作）。

背景（R25/R26/R27/R28/R29 继承）：
  - Task8 入口 0x0ACC32 → gate1 0x0ACC72 → pregate 0x0ACC84 → gate2 0x0ACC8C
    → fwd_call 0x0ACC90 → 校验段 0x0AD030 → chg_pri 0x0ACC9A → disp_call 0x0ACC9C
    → 派发器 0x0AD112 → cmd1 handler 0x082572。
  - 位图 0x41A56/57；proto 计数 0x4184A；状态 0x41A5B；命令号 0x41A5E；
    长度 0x41A62；帧头 0x41A66；RX 0x41952；镜像门控 0x3F8D0；镜像 0x3F8FB。
  - 镜像簇 0x0A1758：0x3F8D0 bit1=1 时把 0x41A66..68 拷到 0x3F8FB..FD；
    唯一直接调用者 0x0A157C（簇 0x0A156C，ROM 内无调用者/指针，运行时间接槽）。

本轮（R30-B）目标：
  1) 0x3F8D0 bit1(0x02) 置位者：静态扩大写形态普查（bor/borh/borl、dmov、
     st/stb/sth 立即数/寄存器值、基址+位移、0x3F8xx 邻近基址、直页/相对访问、
     ROM 半字/u32 指针）；动态在 pregate_repro 场景用 D300_WATCH 抓 0x3F8D0
     每次写（PC、旧值→新值、step），watch vs 无 watch 等价性对照。
  2) 多帧仅消费一次：多点入口快照（0x0ACC32/0x0ACC72/0x0ACC8C/0x0AD030/
     0x0AD112/0x0ACC9C）区分第二/三次唤醒是否进入任务体、卡在哪。
  3) 位图 0x41A56/57 位语义：静态回溯各置位/清位站点归属函数与条件；动态记录
     pregate/aa_5b 场景命中次数与位图前后值；逐位给证据级别。
  4) 0x0A156C 运行期槽注册：ROM 表项/立即数装载入槽站点静态普查；终态只读扫描
     A 侧 RAM（0x1000..0x7FFFF）是否存在指向 0x0A15xx/0x0A16xx 的函数指针。

边界声明：所有动态结论均来自 QEMU 仿真的诊断激励（RLT50 替身模型、
TICK2 vec 0x13/2400ms、手工 UART3 帧、poke 直改 RAM 位图、D300_WATCH 影子区），
不等同真实 D300 硬件时序、自然启动路径或真机行为；探针未刷写任何机身固件。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r30_task8_nextgate.py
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
PROPS = os.path.join(REPO, "data", "realos-systemcalls.properties")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r30_task8_nextgate"
WORK = os.environ.get("D300_R30_WORK", "/home/poohfch/d300work/r30_task8_nextgate")

BASE = 0x80000
TBR = 0xFFC00

# ---- 入口/闸门锚点（R22..R29 继承）----
ENTRY8 = 0x0ACC32
GATE1 = 0x0ACC72
PREGATE = 0x0ACC84
GATE2 = 0x0ACC8C
FWD_CALL = 0x0ACC90
V_AD030 = 0x0AD030
CHGPRI_INT = 0x0ACC9A
DISP_CALL = 0x0ACC9C
DISP = 0x0AD112
CMD1 = 0x082572
ISR = 0x0AD28E
WUP8 = 0x0AD394
T8_RX = 0x0AD408
SLP2 = 0x0AD028
CANWUP = 0x0AD010
PATH_B = 0x0ACD58
P_AD700 = 0x0AD700
SUCC_A = 0x0825AC
SUCC_B = 0x0825AE
FLG2000 = 0x0825BA
FAIL_BE = 0x0825BE
FLG4000 = 0x0825D4
# ---- 镜像回填链 ----
MIRROR_FN = 0x0A1758
MIRROR_CALL = 0x0A157C
MIRROR_CALLER = 0x0A156C
MIRROR_STB1 = 0x0A176A
MIRROR_STB2 = 0x0A1776
MIRROR_STB3 = 0x0A1782
MIRROR_CLR = 0x0A1794

# ---- 位图 RMW 站点（R28 普查继承，本轮静态复核掩码/归属函数）----
BMP_SITES = {
    "0x41A56_bit1_set_A": 0x0ACEA2,
    "0x41A56_bit1_set_B": 0x0ACEDA,
    "0x41A56_bit12_clr": 0x0ACC50,
    "0x41A56_bit2_set": 0x0AD442,
    "0x41A56_bit5_set_A": 0x0ACB20,
    "0x41A56_bit5_set_B": 0x0ACC0A,
    "0x41A57_bit5_set": 0x0AD204,
    "0x41A57_bit5_clr": 0x0AD566,
    "0x41A57_bit6_set": 0x0AD076,
}
HELPER_ACEAC = 0x0ACEAC

# ---- 状态/缓冲地址 ----
TCB8 = 0x45B30
STACK8 = 0x4699C
FRAME = 0x41A56
FRAME_LEN = 0x13
PROTO = 0x4184A
STATE = 0x41A5B
CMD = 0x41A5E
LEN = 0x41A62
FB66 = 0x41A66
RXBUF = 0x41952
RXBUF_LEN = 16
CMDTBL = 0xE6908
HANDTBL = 0x3F15C
MIRROR = 0x3F8FB
GATE = 0x3F8D0

TARGETS = {
    ENTRY8: "entry8", GATE1: "gate1", PREGATE: "pregate", GATE2: "gate2",
    FWD_CALL: "fwd_call", V_AD030: "v_ad030", CHGPRI_INT: "chgpri_int",
    DISP_CALL: "disp_call", DISP: "disp", CMD1: "cmd1", ISR: "u3_isr",
    WUP8: "wup8", T8_RX: "t8_rx", SLP2: "slp2", CANWUP: "canwup",
    PATH_B: "path_b",
    SUCC_A: "succ_a", SUCC_B: "succ_b", FLG2000: "flg2000",
    FAIL_BE: "fail_be", FLG4000: "flg4000",
    MIRROR_FN: "mirror_fn", MIRROR_CALL: "mirror_call",
    MIRROR_STB1: "mirror_stb1", MIRROR_STB2: "mirror_stb2",
    MIRROR_STB3: "mirror_stb3",
}
for _lab, _pc in BMP_SITES.items():
    TARGETS.setdefault(_pc, "bmp_" + _lab)

REG_RE = re.compile(
    r"FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)"
    r" r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+) "
    r"r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+) "
    r"r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+) "
    r"r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+) "
    r"r12=0x([0-9A-Fa-f]+)")
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
DUMP_RE = re.compile(r"FR: 转储 0x([0-9A-Fa-f]+) \+(\d+)（pc=0x([0-9A-Fa-f]+)")
ROW_RE = re.compile(r"^  \+([0-9a-fA-F]+) ((?:[0-9a-fA-F]{2} ?)+)$")
POKE_SET_RE = re.compile(
    r"FR: poke-set (\d+) 组（本拍改了 (\d+) 组）pc=0x([0-9A-Fa-f]+) 第 (\d+) 次")
POKE_ONE_RE = re.compile(
    r"FR: poke \[0x([0-9A-Fa-f]+)\] 0x([0-9A-Fa-f]+) -> 0x([0-9A-Fa-f]+)"
    r"（pc=0x([0-9A-Fa-f]+) 第 (\d+) 次")
WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9a-f]+) "
    r"new=([0-9a-f]+)( \(同值\))? pc=0x([0-9A-Fa-f]+)")

PASS = 0
FAIL = 0
INFOS = []
STATIC = 0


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


def static_info(tag, msg):
    global STATIC
    STATIC += 1
    INFOS.append([tag, msg])
    print("STATIC [%s] %s" % (tag, msg), flush=True)


# --------------------------------------------------------------------------- #
# 静态解码
# --------------------------------------------------------------------------- #
def decode_fw(path):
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
        ins.append((BASE + off, mn, v, size))
        off += size
    return fw, ins


def call_target(pc, v):
    rel = v.get("rel12") or v.get("rel9")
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
LOAD_IMM_MN = {"ldi:20", "ldi:32", "ldi:8", "mov"}


def rmw_mask(mn, u4):
    if mn in ("borl", "beorl", "btstl"):
        return u4 & 0x0F
    if mn in ("borh", "beorh", "btsth"):
        return (u4 << 4) & 0xFF
    if mn == "bandl":
        return u4 | 0xF0
    if mn == "bandh":
        return (u4 << 4) | 0x0F
    return None


def bits_of(mask):
    return [b for b in range(8) if mask & (1 << b)]


def classify_site(ins, i):
    pc, mn, v, _ = ins[i]
    reg = v.get("ri")
    out = {"pc": "0x%06X" % pc, "load_mn": mn, "reg": reg,
           "writes": [], "reads": [], "rmw": [], "tests": []}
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
            u4 = v2.get("u4")
            out["rmw"].append({"pc": "0x%06X" % pc2, "mn": mn2, "u4": u4,
                               "mask": ("0x%02X" % rmw_mask(mn2, u4)) if u4 is not None else None,
                               "bits": bits_of(rmw_mask(mn2, u4)) if u4 is not None else None})
        elif mn2 in TEST_MN and v2.get("ri") == reg:
            u4 = v2.get("u4")
            out["tests"].append({"pc": "0x%06X" % pc2, "mn": mn2, "u4": u4,
                                  "mask": ("0x%02X" % rmw_mask(mn2, u4)) if u4 is not None else None,
                                  "bits": bits_of(rmw_mask(mn2, u4)) if u4 is not None else None})
        if mn2 in ("ret", "ret:d", "enter", "leave"):
            break
    out["writes"] = ["0x%06X" % x for x in out["writes"]]
    out["reads"] = ["0x%06X" % x for x in out["reads"]]
    return out


def enclosing_fn(ins, i):
    """向前找最近的 ret/ret:d 边界作为函数起点近似。"""
    for j in range(i, max(i - 120, -1), -1):
        _pc, mn, _v, _ = ins[j]
        if mn in ("ret", "ret:d"):
            return "0x%06X" % ins[j + 1][0]
    return "0x%06X" % ins[0][0]


def seg_decode(ins, lo, hi):
    out = []
    for pc, mn, v, _ in ins:
        if not (lo <= pc < hi):
            continue
        imm = v.get("i20", v.get("i32", v.get("i8")))
        tgt = call_target(pc, v) if mn in ("call", "call:d", "bra", "beq",
                                            "bne", "bge", "blt", "bgt",
                                            "ble", "bhi", "bls") else None
        out.append({"pc": "0x%06X" % pc, "mn": mn,
                    "imm": ("0x%X" % imm) if imm is not None else None,
                    "target": ("0x%06X" % tgt) if tgt else None,
                    "v": {k: v[k] for k in v if k not in ("op1", "op2", "op3")}})
    return out


def raw_ptr_scan(fw, lo, hi, width):
    """ROM 内大端半字/u32 等于 [lo,hi) 的表项位置。"""
    hits = []
    for i in range(len(fw) - width + 1):
        val = int.from_bytes(fw[i:i + width], "big")
        if lo <= val < hi:
            hits.append({"addr": "0x%06X" % (BASE + i), "val": "0x%06X" % val,
                         "width": width})
    return hits


def static_census():
    fw, ins = decode_fw(FWA)
    props = load_props()

    # ---- 命令表 16 项（沿用 R29）----
    cmd_table = []
    for i in range(16):
        off = CMDTBL - BASE + i * 12
        b = fw[off:off + 12]
        cmd_table.append({"idx": i, "b1": b[1], "b3": b[3],
                          "p1": "0x%08X" % struct.unpack(">I", b[4:8])[0],
                          "p2": "0x%08X" % struct.unpack(">I", b[8:12])[0],
                          "hex": b.hex(" ")})

    # ---- 1) 0x3F8D0 静态写形态普查 ----
    gate_sites = []
    nearby = {}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm == GATE:
            site = classify_site(ins, i)
            site["mn"] = mn
            gate_sites.append(site)
        elif imm is not None and 0x3F8C0 <= imm <= 0x3F8FF and imm != GATE:
            nearby.setdefault("0x%X" % imm, []).append(classify_site(ins, i))

    # 寄存器相对写：装载 0x3F000..0x3FFFF 进寄存器后 store/rmw
    rel_writers = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if mn not in LOAD_IMM_MN or imm is None:
            continue
        if not (0x3F000 <= imm <= 0x3FFFF):
            continue
        reg = v.get("ri")
        if reg is None:
            continue
        site = classify_site(ins, i)
        if site["writes"] or site["rmw"]:
            rel_writers.append({"load_pc": "0x%06X" % pc, "load_mn": mn,
                                 "imm": "0x%X" % imm, "reg": reg,
                                 "writes": site["writes"], "rmw": site["rmw"]})

    # ROM 原始指针扫描（u32 / u16）指向 0x3F8D0 邻近
    gate_ptr_u32 = raw_ptr_scan(fw, GATE, GATE + 0x10, 4)
    gate_ptr_u16 = raw_ptr_scan(fw, GATE & 0xFFFF, (GATE & 0xFFFF) + 0x10, 2)

    # ---- 3) 位图站点静态复核 ----
    bmp = {}
    for lab, pc in BMP_SITES.items():
        idx = next((k for k, (p, _m, _v, _) in enumerate(ins) if p == pc), None)
        if idx is None:
            bmp[lab] = {"pc": "0x%06X" % pc, "found": False}
            continue
        _p, mn, v, _ = ins[idx]
        u4 = v.get("u4")
        mask = rmw_mask(mn, u4) if u4 is not None else None
        bmp[lab] = {"pc": "0x%06X" % pc, "found": True, "mn": mn,
                    "u4": u4, "mask": ("0x%02X" % mask) if mask is not None else None,
                    "bits": bits_of(mask) if mask is not None else None,
                    "fn": enclosing_fn(ins, idx)}

    # ---- 4) 0x0A156C 槽注册静态普查 ----
    def callers(fn):
        return ["0x%06X" % pc for pc, mn, v, _ in ins
                if mn in ("call", "call:d") and call_target(pc, v) == fn]

    caller_map = {
        "0x0A156C": callers(MIRROR_CALLER),
        "0x0A1758": callers(MIRROR_FN),
        "0x082572": callers(CMD1),
    }
    mirror_cluster = seg_decode(ins, MIRROR_CALLER, 0x0A15D0)
    mirror_fn_seg = seg_decode(ins, MIRROR_FN, 0x0A17A0)

    # ROM 内指向 0x0A15xx/0x0A16xx 的 u32/u16 表项
    ptr_a15_u32 = raw_ptr_scan(fw, 0x0A1500, 0x0A1700, 4)
    ptr_a15_u16 = raw_ptr_scan(fw, 0x1500, 0x1700, 2)

    # 立即数装载 0x0A15xx/0x0A16xx 后入槽（间接 call / store 到表）
    imm_slot = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if mn not in LOAD_IMM_MN or imm is None:
            continue
        if not (0x0A1500 <= imm <= 0x0A16FF):
            continue
        reg = v.get("ri")
        tail = []
        for j in range(i + 1, min(i + 12, len(ins))):
            _p2, mn2, v2, _ = ins[j]
            if v2.get("ri") == reg or v2.get("rj") == reg:
                tail.append({"pc": "0x%06X" % _p2, "mn": mn2,
                             "v": {k: v2[k] for k in v2 if k not in ("op1", "op2", "op3")}})
            if mn2 in ("call", "call:d"):
                break
        imm_slot.append({"load_pc": "0x%06X" % pc, "load_mn": mn,
                         "imm": "0x%X" % imm, "reg": reg, "tail": tail})

    # 0x0A156C 簇内间接调用站点（call r12/r13 等）
    indirect_calls = []
    for i, (pc, mn, v, _) in enumerate(ins):
        if not (MIRROR_CALLER <= pc < 0x0A15D0):
            continue
        if mn in ("call", "call:d") and v.get("rj") is not None:
            indirect_calls.append({"pc": "0x%06X" % pc, "mn": mn,
                                   "reg": v.get("rj"), "v": {k: v[k] for k in v if k not in ("op1", "op2", "op3")}})

    # 全 ROM 间接调用普查：call rN，目标由前 1..3 条 ldi 立即数装载（ROM 区间）
    rom_indirect = []
    for i, (pc, mn, v, _) in enumerate(ins):
        if mn not in ("call", "call:d"):
            continue
        reg = v.get("ri") or v.get("rj")
        if reg is None:
            continue
        loaded = None
        load_pc = None
        for j in range(i - 1, max(i - 4, -1), -1):
            _p2, mn2, v2, _ = ins[j]
            if mn2 in LOAD_IMM_MN and v2.get("ri") == reg:
                loaded = v2.get("i20", v2.get("i32", v2.get("i8")))
                load_pc = _p2
                break
        if loaded is not None and 0x080000 <= loaded <= 0x0FFFFF:
            rom_indirect.append({"call_pc": "0x%06X" % pc, "reg": reg,
                                 "load_pc": ("0x%06X" % load_pc) if load_pc else None,
                                 "target": "0x%06X" % loaded,
                                 "fn": enclosing_fn(ins, i)})

    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "props_loaded": len(props),
        "cmd_table": cmd_table,
        "gate_3f8d0": {"direct_sites": gate_sites, "nearby": nearby,
                       "rel_writers": rel_writers,
                       "ptr_u32": gate_ptr_u32, "ptr_u16": gate_ptr_u16},
        "bitmap": bmp,
        "callers": caller_map,
        "mirror_cluster": mirror_cluster,
        "mirror_fn_seg": mirror_fn_seg,
        "ptr_a15_u32": ptr_a15_u32, "ptr_a15_u16": ptr_a15_u16,
        "imm_slot_a15": imm_slot,
        "indirect_calls_a156c": indirect_calls,
        "rom_indirect": rom_indirect,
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


def parse_trace_counts(path):
    counts = collections.Counter()
    first = {}
    total = 0
    step_pc = {}
    if not os.path.exists(path):
        return counts, first, total, step_pc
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
            step_pc[step] = pc
            lab = TARGETS.get(pc)
            if lab is not None:
                counts[lab] += 1
                if lab not in first:
                    first[lab] = step
    return counts, first, total, step_pc


def parse_dumps(log_text):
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
            rows[off] = bytes.fromhex(rm.group(2))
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
            dumps.append({"base": base, "pc": pc, "len": len(b"".join(chunks)),
                          "bytes": list(b"".join(chunks))})
    return dumps


def parse_case(tag, env_kw, duration, trace_limit, u3_frames=None,
               stop_pcs=None, dump_pc=None, reglog_pc=None, reglog_max=16,
               poke_on_pc=None, poke_set=None, poke_max=1,
               watch_addrs=None, watch_len=4, watch_log=None,
               frame_spacing=1.4):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r30_%s_" % tag, dir=WORK)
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
    if watch_addrs:
        env["D300_WATCH"] = ",".join(watch_addrs)
        env["D300_WATCH_LEN"] = str(watch_len)
        env["D300_WATCH_LOG"] = watch_log or ""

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
        for _ in range(7):
            if stop_ev.is_set():
                return
            try:
                c.sendall(b"\x55\x57")
                sent_flags["u1"] += 1
            except OSError:
                return
            time.sleep(0.20)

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
        armed = False
        while time.time() < dl and not stop_ev.is_set():
            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            if "受理中断 vec=0x13" in txt:
                armed = True
            if armed and frames:
                try:
                    c.sendall(bytes(frames[0]))
                    sent_flags["u3"] += 1
                except OSError:
                    return
                frames.pop(0)
                if frames:
                    time.sleep(frame_spacing)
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
                "-global", "fr-cpu.reglog-max=%d" % reglog_max]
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
              "watch": {"addrs": watch_addrs, "len": watch_len},
              "trace_limit": trace_limit, "u3_frames": u3_frames}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()

        stopped_by = "duration"
        if stop_pcs:
            t0 = time.time()
            hit = None
            while time.time() - t0 < 25.0:
                if os.path.exists(trace):
                    with open(trace, "rb") as f:
                        tail = f.read()
                    for ln in tail.splitlines():
                        pp = ln.split()
                        if len(pp) >= 2:
                            try:
                                if int(pp[1], 16) in stop_pcs:
                                    hit = int(pp[1], 16)
                                    break
                            except ValueError:
                                pass
                    if hit is not None:
                        break
                time.sleep(0.05)
            if hit is not None:
                stopped_by = "pc"
                time.sleep(0.15)
            elif duration > 0:
                time.sleep(duration)
        else:
            time.sleep(duration)
        stop_ev.set()
        g.interrupt()
        time.sleep(0.15)

        def rd_range(a, n):
            return list(g.read(a, n))

        frame = rd_range(FRAME, FRAME_LEN)
        proto = rd_range(PROTO, 4)
        rxbuf = rd_range(RXBUF, RXBUF_LEN)
        mirror = rd_range(MIRROR, 3)
        gate_state = rd_range(GATE, 4)
        tcb8 = rd_range(TCB8, 0x30)
        stack8 = rd_range(STACK8, 0x40)
        hand_words = []
        for i in range(25):
            w = struct.unpack(">I", bytes(rd_range(HANDTBL + i * 4, 4)))[0]
            hand_words.append("0x%08X" % w)

        # 任务 4：终态只读扫描 A 侧 RAM 找指向 0x0A15xx/0x0A16xx 的指针。
        # ROM 函数指针为 32 位大端（0x000A156C）；u16 命中仅作数据噪声记录，
        # 不作为函数指针候选。
        ram = bytes(rd_range(0x1000, 0x80000 - 0x1000))
        ptr_hits = []
        ptr_hits_u16 = []
        for i in range(0, len(ram) - 3, 1):
            v32 = int.from_bytes(ram[i:i + 4], "big")
            if 0x0A1500 <= v32 <= 0x0A16FF:
                ptr_hits.append({"addr": "0x%06X" % (0x1000 + i),
                                 "val": "0x%06X" % v32, "width": 4})
        for i in range(0, len(ram) - 1, 1):
            v16 = int.from_bytes(ram[i:i + 2], "big")
            if 0x1500 <= v16 <= 0x16FF:
                ptr_hits_u16.append({"addr": "0x%06X" % (0x1000 + i),
                                     "val": "0x%04X" % v16, "width": 2})

        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        m2 = re.search(r"SSP=([0-9a-fA-F]+)", rr)
        result["mem"] = {
            "tcb8_state": "0x%08X" % struct.unpack(">I", bytes(tcb8[8:12]))[0],
            "tcb8_sp": "0x%08X" % struct.unpack(">I", bytes(tcb8[24:28]))[0],
            "frame": bytes(frame).hex(),
            "bitmap": bytes(frame[:2]).hex(),
            "proto": bytes(proto).hex(),
            "proto_u16": "0x%04X" % struct.unpack(">H", bytes(proto[:2]))[0],
            "rxbuf": bytes(rxbuf).hex(),
            "state_41A5B": "0x%02X" % frame[STATE - FRAME],
            "cmd_41A5E": "0x%02X" % frame[CMD - FRAME],
            "len_41A62": "0x%02X" % frame[LEN - FRAME],
            "fb_header": bytes(frame[FB66 - FRAME:FB66 - FRAME + 3]).hex(),
            "mirror_3F8FB": bytes(mirror).hex(),
            "gate_3F8D0": bytes(gate_state).hex(),
            "handler_table": hand_words,
            "handler_nonnull": sum(1 for w in hand_words if w != "0x00000000"),
            "stack8_nonzero": sum(1 for b in stack8 if b),
            "pc_final": ("0x%06X" % int(m.group(1), 16)) if m else None,
            "ssp": ("0x%06X" % int(m2.group(1), 16)) if m2 else None,
            "ram_ptr_a15": ptr_hits,
            "ram_ptr_a15_u16_noise": ptr_hits_u16,
        }
        result["stopped_by"] = stopped_by

        counts, first, total, step_pc = parse_trace_counts(trace)
        result["trace"] = {"total_steps": total,
                           "truncated": total >= trace_limit,
                           "counts": dict(counts), "first": dict(first)}

        log_lines = []
        try:
            log_lines = open(log, encoding="utf-8",
                             errors="replace").read().splitlines()
        except OSError:
            pass
        accepts = collections.Counter()
        poke = {"groups": 0, "changed": 0, "pc": None, "nth": 0, "one": None}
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
        dumps = parse_dumps("\n".join(log_lines))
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
                         "accepts": dict(accepts), "dumps": len(dumps),
                         "dump0": dumps[0] if dumps else None,
                         "reglog": regs, "poke": poke}

        # watch 日志解析：step → 精确写指令 PC（trace 第 1 列 insn_count）
        watch_writes = []
        if watch_log and os.path.exists(watch_log):
            for ln in open(watch_log, encoding="utf-8", errors="replace"):
                wm = WATCH_RE.search(ln)
                if not wm:
                    continue
                step = int(wm.group(1))
                wpc = step_pc.get(step)
                watch_writes.append({
                    "step": step, "addr": "0x%06X" % int(wm.group(2), 16),
                    "size": int(wm.group(3)),
                    "old": wm.group(4), "new": wm.group(5),
                    "same": wm.group(6) is not None,
                    "watch_pc": "0x%08X" % int(wm.group(7), 16),
                    "insn_pc": ("0x%06X" % wpc) if wpc is not None else None,
                })
        result["watch_writes"] = watch_writes

        info("case_%s" % tag,
             "stop=%s sent=u3:%d steps=%d truncated=%s accepts=%s"
             % (stopped_by, sent_flags["u3"], total,
                result["trace"]["truncated"], dict(accepts)))
        info("case_%s" % tag,
             "bitmap=%s proto=%s rxbuf=%s state=%s cmd=%s len=%s"
             % (result["mem"]["bitmap"], result["mem"]["proto"],
                result["mem"]["rxbuf"], result["mem"]["state_41A5B"],
                result["mem"]["cmd_41A5E"], result["mem"]["len_41A62"]))
        info("case_%s" % tag,
             "fb=%s mirror=%s gate3F8D0=%s tcb8=%s watch_writes=%d"
             % (result["mem"]["fb_header"], result["mem"]["mirror_3F8FB"],
                result["mem"]["gate_3F8D0"], result["mem"]["tcb8_state"],
                len(watch_writes)))
        info("case_%s" % tag, "key counts=%s" % json.dumps(
            {k: counts.get(k, 0) for k in
             ("entry8", "gate1", "gate2", "fwd_call", "path_b", "v_ad030",
              "disp_call", "disp", "cmd1", "slp2", "wup8", "t8_rx",
              "u3_isr", "succ_a", "succ_b", "flg2000", "fail_be",
              "flg4000", "mirror_fn")}, ensure_ascii=False))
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
    ap.add_argument("--keep", action="store_true", help="保留大 trace（调试用）")
    args = ap.parse_args()
    if args.keep:
        os.environ["D300_R30_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言：镜像链 / 位图掩码复核 ----
    ms = census["mirror_fn_seg"]
    e = next((d for d in ms if d["pc"] == "0x%06X" % MIRROR_FN), None)
    check("static: 镜像簇 0x0A1758 入口 r0=0x3F8D0（门控字）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x3F8D0",
          "got=%s" % e)
    e = next((d for d in ms if d["pc"] == "0x%06X" % 0x0A175C), None)
    check("static: 0x0A175C btstl #2（0x3F8D0 bit1 门控）",
          e is not None and e["mn"] == "btstl" and e["v"].get("u4") == 2,
          "got=%s" % e)
    e = next((d for d in ms if d["pc"] == "0x%06X" % MIRROR_CLR), None)
    check("static: 0x0A1794 bandl #13（清 0x3F8D0 bit1/bit3）",
          e is not None and e["mn"] == "bandl" and e["v"].get("u4") == 13,
          "got=%s" % e)
    check("static: 0x0A1758 唯一直接调用者=0x0A157C",
          census["callers"]["0x0A1758"] == ["0x0A157C"],
          "callers=%s" % census["callers"]["0x0A1758"])
    check("static: 0x0A156C 在 ROM 内无直接 call 调用者",
          census["callers"]["0x0A156C"] == [],
          "callers=%s" % census["callers"]["0x0A156C"])
    ri = census["rom_indirect"]
    a156c = [x for x in ri if x["target"] == "0x0A156C"]
    static_info("static", "全 ROM 立即数装载间接调用(ROM 目标)=%d；指向 0x0A156C=%d"
                % (len(ri), len(a156c)))
    check("static: 0x0A156C 经内联 r12 分派表被间接调用",
          len(a156c) >= 1, "sites=%s" % a156c)

    b = census["bitmap"]
    check("static: 0x0ACEA2 borl #0xA 置 0x41A56 bit1/bit3",
          b["0x41A56_bit1_set_A"]["found"] and
          b["0x41A56_bit1_set_A"]["mn"] == "borl" and
          b["0x41A56_bit1_set_A"]["bits"] == [1, 3],
          "got=%s" % b["0x41A56_bit1_set_A"])
    check("static: 0x0ACEDA borl #0xA 置 0x41A56 bit1/bit3",
          b["0x41A56_bit1_set_B"]["found"] and
          b["0x41A56_bit1_set_B"]["mn"] == "borl" and
          b["0x41A56_bit1_set_B"]["bits"] == [1, 3],
          "got=%s" % b["0x41A56_bit1_set_B"])
    check("static: 0x0AD442 borl #0xC 置 0x41A56 bit2/bit3",
          b["0x41A56_bit2_set"]["found"] and
          b["0x41A56_bit2_set"]["mn"] == "borl" and
          b["0x41A56_bit2_set"]["bits"] == [2, 3],
          "got=%s" % b["0x41A56_bit2_set"])
    check("static: 0x0AD204 borh #0x2 置 0x41A57 bit5",
          b["0x41A57_bit5_set"]["found"] and
          b["0x41A57_bit5_set"]["mn"] == "borh" and
          b["0x41A57_bit5_set"]["bits"] == [5],
          "got=%s" % b["0x41A57_bit5_set"])
    check("static: 0x0AD566 bandh #0xD 清 0x41A57 bit5",
          b["0x41A57_bit5_clr"]["found"] and
          b["0x41A57_bit5_clr"]["mn"] == "bandh" and
          5 not in (b["0x41A57_bit5_clr"]["bits"] or []),
          "got=%s" % b["0x41A57_bit5_clr"])

    gs = census["gate_3f8d0"]
    n_direct = len(gs["direct_sites"])
    n_rel = len(gs["rel_writers"])
    static_info("static", "0x3F8D0 直接立即数站点=%d；0x3F000..0x3FFFF 基址相对写者=%d；"
                 "ROM u32 指针=%d；u16 指针=%d"
                 % (n_direct, n_rel, len(gs["ptr_u32"]), len(gs["ptr_u16"])))
    static_info("static", "0x0A15xx/0x0A16xx ROM u32 表项=%d；u16 候选=%d；"
                 "立即数装载入槽站点=%d"
                 % (len(census["ptr_a15_u32"]), len(census["ptr_a15_u16"]),
                    len(census["imm_slot_a15"])))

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
    STOP_MAIN = [DISP, CMD1, SUCC_A, FAIL_BE, FLG2000, FLG4000,
                 PATH_B, SLP2, WUP8, MIRROR_FN]

    # 1) 放行复现（watch 关）：等价性基线 + 多帧阻塞观测
    cases["pregate_repro"] = parse_case(
        "pregate_repro", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, dump_pc=V_AD030, reglog_pc=GATE1, reglog_max=16,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        frame_spacing=1.4)

    # 2) watch 开：抓 0x3F8D0 每次写（同三帧）
    watch_log = os.path.join(WORK, "watch_3f8d0.log")
    cases["pregate_watch"] = parse_case(
        "pregate_watch", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, reglog_pc=GATE1, reglog_max=16,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=["0x3F8D0"], watch_len=4, watch_log=watch_log,
        frame_spacing=1.4)

    # 3) AA 五字节帧（成功路径对照）：镜像拷贝 + 0x0A1794 清 bit1
    cases["aa_5b"] = parse_case(
        "aa_5b", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xAA, 0xAA, 0xAA]],
        stop_pcs=STOP_MAIN, dump_pc=V_AD030,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1)

    # ---- 动态断言：pregate_repro ----
    pg = cases["pregate_repro"]
    check("pregate_repro: trace 未截断", pg["trace"]["truncated"] is False,
          "steps=%d" % pg["trace"]["total_steps"])
    poke = pg["log"]["poke"]
    check("pregate_repro: poke 在 0x0ACC84 触发并改写位图",
          poke["changed"] >= 1 and poke["pc"] == "0x0ACC84",
          "poke=%s" % json.dumps(poke, ensure_ascii=False))
    pc = pg["trace"]["counts"]
    for lab in ("v_ad030", "disp", "cmd1"):
        check("pregate_repro: 放行后 %s 命中" % lab, pc.get(lab, 0) >= 1,
              "n=%d" % pc.get(lab, 0))
    check("pregate_repro: 自然帧头 FE 00 00 走失败块",
          pc.get("fail_be", 0) >= 1 and pc.get("flg4000", 0) >= 1,
          "counts=%s" % pc)

    # ---- watch 等价性对照 ----
    pw = cases["pregate_watch"]
    check("pregate_watch: trace 未截断", pw["trace"]["truncated"] is False,
          "steps=%d" % pw["trace"]["total_steps"])
    eq_keys = ("u3_isr", "wup8", "v_ad030", "disp", "cmd1", "entry8", "gate1")
    eq = {k: {"watch_off": pc.get(k, 0),
              "watch_on": pw["trace"]["counts"].get(k, 0)} for k in eq_keys}
    info("equivalence", "watch 开/关计数对照=%s" % json.dumps(eq, ensure_ascii=False))
    info("equivalence", "watch 终态 gate=%s 对照 off=%s；bitmap watch=%s off=%s"
         % (pw["mem"]["gate_3F8D0"], pg["mem"]["gate_3F8D0"],
            pw["mem"]["bitmap"], pg["mem"]["bitmap"]))

    # ---- 0x3F8D0 写者观测（INFO，按实际命中）----
    ww = pw["watch_writes"]
    info("gate_writes", "watch 记录 0x3F8D0 写 %d 笔（详见 JSON watch_writes）" % len(ww))
    for w in ww:
        info("gate_writes", "step=%d addr=%s old=%s new=%s insn_pc=%s watch_pc=%s"
             % (w["step"], w["addr"], w["old"], w["new"], w["insn_pc"], w["watch_pc"]))

    # ---- aa_5b 成功路径对照 ----
    aa = cases["aa_5b"]
    check("aa_5b: trace 未截断", aa["trace"]["truncated"] is False,
          "steps=%d" % aa["trace"]["total_steps"])
    apc = aa["trace"]["counts"]
    check("aa_5b: 成功站点 flg2000 命中",
          apc.get("flg2000", 0) >= 1, "n=%d" % apc.get("flg2000", 0))
    check("aa_5b: 镜像 0x3F8FB..FD=aaaaaa",
          aa["mem"]["mirror_3F8FB"] == "aaaaaa",
          "mirror=%s" % aa["mem"]["mirror_3F8FB"])
    info("aa_5b", "gate 0x3F8D0=%s 镜像簇命中=%d"
         % (aa["mem"]["gate_3F8D0"], apc.get("mirror_fn", 0)))

    # ---- 任务 2：多帧阻塞定位观测 ----
    for tag, c in cases.items():
        cc = c["trace"]["counts"]
        info("multiframe_%s" % tag,
             "entry8=%d gate1=%d gate2=%d fwd_call=%d path_b=%d v_ad030=%d "
             "disp_call=%d disp=%d cmd1=%d slp2=%d wup8=%d t8_rx=%d u3_isr=%d"
             % tuple(cc.get(k, 0) for k in
                     ("entry8", "gate1", "gate2", "fwd_call", "path_b",
                      "v_ad030", "disp_call", "disp", "cmd1", "slp2",
                      "wup8", "t8_rx", "u3_isr")))
        info("multiframe_%s" % tag,
             "终态 proto_u16=%s state=%s cmd=%s len=%s bitmap=%s rxbuf=%s"
             % (c["mem"]["proto_u16"], c["mem"]["state_41A5B"],
                c["mem"]["cmd_41A5E"], c["mem"]["len_41A62"],
                c["mem"]["bitmap"], c["mem"]["rxbuf"]))

    # ---- 任务 3：位图站点动态命中 ----
    for tag, c in cases.items():
        cc = c["trace"]["counts"]
        info("bitmap_%s" % tag, json.dumps(
            {lab: cc.get("bmp_%s" % lab, 0) for lab in BMP_SITES},
            ensure_ascii=False))

    # ---- 任务 4：RAM 指针扫描观测 ----
    for tag, c in cases.items():
        info("slot_%s" % tag, "RAM u32 指向 0x0A15xx/0x0A16xx 的指针=%d 条；"
             "u16 数据噪声=%d 条；handler 表非空槽=%d"
             % (len(c["mem"]["ram_ptr_a15"]),
                len(c["mem"]["ram_ptr_a15_u16_noise"]),
                c["mem"]["handler_nonnull"]))

    info("boundary", "poke 清位 / D300_WATCH 影子区 / 手工 UART3 帧均为诊断激励；"
         "不等同自然协议帧、真机行为或自然启动")
    info("boundary", "所有动态结论来自 QEMU 仿真（RLT50 替身/TICK2 vec 0x13/"
         "手工 UART3/poke/watch）；探针未刷写机身固件")

    out = {
        "meta": {
            "probe": "probe_r30_task8_nextgate.py",
            "round": "30-B",
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R30_KEEP", "0") == "1",
            "note": "诊断激励/内存反事实下的 QEMU 仿真结论；不等同真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }
    out_path = ART / "r30_task8_nextgate.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R30_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
