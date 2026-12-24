#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r27_task8_cmd1.py —— R27-A Task8 派发链闭环：派发器/handler/帧头反事实

背景（R26-A `results/analysis/r26_task8_gate.md`，闸门 66/70）：
  - R26 用 poke-on-pc=0x0ACC84 / poke-set=0x41A56:!800 在第二道闸门之前清 bit3，
    放行后链路逐条命中：0x0ACC90→0x0AD030(校验段)→0x0ACC9A(sys_chg_pri)→
    0x0ACC9C→0x0AD112(派发器)→0x082572(cmd1 handler)。
  - R26 未闭环：① 派发器 0x0AD112 的命令号→命令表→handler 表索引公式；
    ② 0x41A66..68=FE 00 00 的写入来源；③ 0x082572 内三条 0xAA 比较的地址/偏移
    与成败分支；④ 0x0AD030 校验段与 0x0AD700 作用；⑤ 帧编解码帧头格式。

本轮（只读取证：不改 C/H、不重建、不做 git）：
  1) 静态：fr_emu/fr_dis 逐条反汇编派发器、调用上下文、校验段、填表函数 0x0AD144、
     cmd1 handler、UART3 ISR、校验 helper 0x0ACFA0、memcpy 0x0AD700；扩大普查
     0x41A66..68 的直接/宽写/位 RMW/块操作/索引间接写入站点。
  2) 动态：复现 R26 放行例（poke 清位）；锚点 dumpmem 观察 0x41A66..68 何时由
     00 00 00 变为 FE 00 00；dumpmem 派发器现场寄存器；快照 25 项 handler 表。
  3) 反事实（诊断反事实，仅 INFO/PASS 限定）：经 live-cmd-file W8 直写 0x41A66..68
     为 AA AA AA（poke 通道只能 OR/清 16b 字，赋不了任意字节），观察成功路径
     0x0825AC/0x0825AE 与 set_flg(9,0x2000) 站点 0x0825BA 是否命中、失败路径
     0x0825BE/0x0825D4 是否未命中；该结果不等同自然完成或真机行为。

边界声明：所有动态结论均来自 QEMU 仿真的诊断激励/内存反事实（RLT50 替身模型、
TICK2 vec 0x13、手工 UART1/UART3 帧、poke 直改 RAM 位图、live-cmd 直写帧缓冲），
不等同真实 D300 硬件时序、自然启动路径或真机行为。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r27_task8_cmd1.py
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r27_task8_cmd1"
WORK = os.environ.get("D300_R27_WORK", "/home/poohfch/d300work/r27_task8_cmd1")

BASE = 0x80000
TBR = 0xFFC00
PAIRS = 7
INTERVAL = 0.20

# ---- 地址常量（R22-A / R24 / R25 / R26 继承）----
ENTRY8 = 0x0ACC32
GATE1 = 0x0ACC72
FWD_HELPER = 0x0ACC76
FWD_CALL = 0x0ACC90
REREG = 0x0AD5EA
GATE2 = 0x0ACC8C
PREGATE = 0x0ACC84
PATH_B = 0x0ACD58
V_AD030 = 0x0AD030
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
P_AD700 = 0x0AD700
T1_SETFLG = 0x08231A
T1_RET_A = 0x0815C8
T1_WAI = 0x0815C6
HELP_AE = 0x0AD0AE
HELP_CE = 0x0AD0CE

# ---- R27 新增：cmd1 handler 成败分支与标志站点 ----
SUCC_A = 0x0825AC      # 成功：borl #8 r8
SUCC_B = 0x0825AE      # 成功：borh #8 r10
FLG2000 = 0x0825BA     # 成功：set_flg(9,0x2000) int 0x40
FAIL_BE = 0x0825BE     # 失败块入口
FLG4000 = 0x0825D4     # 失败：set_flg(9,0x4000) int 0x40
FILLER = 0x0AD144      # handler 表填表函数
CODEC = 0x0ACFA0       # 校验 helper：(0xFF - sum(body)) & 0xFF
HANDTBL_LEN = 25

TCB8 = 0x45B30
STACK8 = 0x4699C
TCB1 = 0x459FC
FLAG9 = 0x45CB8        # flag9 对象基址（R20/R21）
FLAG9B = 0x40704       # R27 任务点名的位图/模式字地址（INFO 快照）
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
RXBUF = 0x41952

TARGETS = {
    ENTRY8: "entry8", GATE1: "gate1", FWD_HELPER: "fwd_helper",
    FWD_CALL: "fwd_call", REREG: "rereg", GATE2: "gate2", PREGATE: "pregate",
    PATH_B: "path_b",
    V_AD030: "v_ad030",
    CHGPRI_INT: "chgpri_int", DISP_CALL: "disp_call", DISP: "disp", CMD1: "cmd1",
    H_ACEAC: "h_aceac", H_AD726: "h_ad726", H_ACEF2: "h_acef2",
    H_ACFEA: "h_acfea", SLP_FN: "slp_fn", SLP_INT: "slp_int",
    SLP2_INT: "slp2_int", P_AD700: "p_ad700", T8_RX: "t8_rx",
    T8_TMR: "t8_tmr", U3_ISR: "u3_isr", WUP8: "wup8",
    T1_SETFLG: "t1_setflg", T1_RET_A: "t1_ret_a", T1_WAI: "t1_wai",
    HELP_AE: "help_ae", HELP_CE: "help_ce",
    SUCC_A: "succ_a", SUCC_B: "succ_b", FLG2000: "flg2000",
    FAIL_BE: "fail_be", FLG4000: "flg4000",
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
LIVE_RE = re.compile(r"FR-LIVE: .*")

# R20 静态填表期望值（0x0AD144 运行时装填；探针快照与之对照）
EXPECT_TABLE = {
    1: 0x082572, 2: 0x0825DC, 3: 0x0825FC, 4: 0x08261C, 5: 0x082632,
    6: 0x082650, 7: 0x0880AC, 8: 0x09EBE0, 9: 0x089A26, 10: 0x089ABC,
    11: 0x0A1FF0, 12: 0x0A200C, 13: 0x0E2578, 14: 0x0A2098, 15: 0x0D5876,
    16: 0x0D5884, 17: 0x0D588C, 21: 0x0E25BC, 22: 0x0A4534, 24: 0x088712,
}
EMPTY_IDX = (0, 18, 19, 20, 23)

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
BLOCK_STORE = {"stm0", "stm1", "dmov", "dmovh", "dmovb"}
BLOCK_LOAD = {"ldm0", "ldm1"}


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
            out["rmw"].append({"pc": "0x%06X" % pc2, "mn": mn2})
        elif mn2 in TEST_MN and v2.get("ri") == reg:
            out["tests"].append({"pc": "0x%06X" % pc2, "mn": mn2})
        if mn2 in ("ret", "ret:d", "enter", "leave"):
            break
    out["writes"] = ["0x%06X" % x for x in out["writes"]]
    out["reads"] = ["0x%06X" % x for x in out["reads"]]
    return out


def seg_decode(ins, lo, hi):
    """输出区间内逐条指令（带目标/立即数），供静态断言与报告引用。"""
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


def static_census():
    fw, ins = decode_fw(FWA, BASE)
    props = load_props()

    # 1) 0x41A66/67/68 直接立即数站点普查（含邻址宽写覆盖 0x41A64..0x41A68）
    fb_targets = {0x41A66, 0x41A67, 0x41A68}
    fb = {k: [] for k in fb_targets}
    wide = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in fb_targets:
            fb[imm].append(classify_site(ins, i))
        # 邻址宽写：stb@65 / sth@65 / sth@66 / st@64..66 可能覆盖 0x66
        if mn in WRITE_MN and imm in (0x41A65, 0x41A64, 0x41A66):
            wide.append({"pc": "0x%06X" % pc, "mn": mn, "imm": "0x%X" % imm})
    fb_writers = {("0x%X" % k): [w for s in v for w in s["writes"]]
                  for k, v in fb.items()}

    # 2) 块操作 / 寄存器间接写入普查（目标基址由寄存器持有，静态不可解析，只计数）
    block_store = collections.Counter()
    block_load = collections.Counter()
    indirect_stores = []
    for pc, mn, v, _ in ins:
        if mn in BLOCK_STORE:
            block_store[mn] += 1
        elif mn in BLOCK_LOAD:
            block_load[mn] += 1
        elif mn in WRITE_MN and v.get("rj") is not None and v.get("ri") is not None:
            indirect_stores.append(pc)
    block_summary = {"store": dict(block_store), "load": dict(block_load),
                      "indirect_store_count": len(indirect_stores),
                      "note": "块操作/寄存器间接写入的目标地址由运行时寄存器持有，"
                              "静态无法解析；0x41A66..68 是否被覆盖需动态锚点观测"}

    # 3) 关键段反汇编
    disp_seg = seg_decode(ins, DISP, 0x0AD144)
    validator_seg = seg_decode(ins, V_AD030, 0x0AD112)
    handler_seg = seg_decode(ins, CMD1, 0x0825DC)
    isr_seg = seg_decode(ins, U3_ISR, 0x0AD340)
    codec_seg = seg_decode(ins, CODEC, 0x0ACFC2)
    memcpy_seg = seg_decode(ins, P_AD700, 0x0AD726)
    filler_seg = seg_decode(ins, FILLER, 0x0AD212)

    # 4) 派发器直接调用者
    callers = [pc for pc, mn, v, _ in ins
               if mn in ("call", "call:d") and call_target(pc, v) == DISP]

    # 5) 命令表 16 项（cmd 0x00..0x0F）
    cmd_table = []
    for i in range(16):
        off = CMDTBL - BASE + i * 12
        b = fw[off:off + 12]
        cmd_table.append({"idx": i, "b1": b[1], "b3": b[3],
                          "p1": "0x%08X" % struct.unpack(">I", b[4:8])[0],
                          "p2": "0x%08X" % struct.unpack(">I", b[8:12])[0],
                          "hex": b.hex(" ")})

    # 6) 填表函数 0x0AD144：静态解码 (idx, handler) 对（r13=idx*4, st r4,r0）
    filler_map = {}
    pending_r0 = None
    pending_idx = None
    for d in filler_seg:
        if d["mn"] == "ldi:20" and d["v"].get("ri") == 0:
            pending_r0 = int(d["imm"], 16)
        elif d["mn"] == "ldi:8" and d["v"].get("ri") == 13:
            pending_idx = int(d["v"].get("i8", 0)) // 4
            filler_map[pending_idx] = pending_r0
        elif d["mn"] == "st" and pending_r0 is not None:
            filler_map.setdefault(pending_idx, pending_r0)
            pending_r0 = None

    # 7) 0x3F8FB/FC/FD 拷贝链（复核 R26）
    mirror = {}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in (0x3F8FB, 0x3F8FC, 0x3F8FD):
            mirror.setdefault(imm, []).append(classify_site(ins, i))
    mirror_writers = {("0x%X" % k): [w for s in v for w in s["writes"]]
                      for k, v in mirror.items()}

    # 8) Task8 簇 syscall 普查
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
        "frame_sites": fb_writers,
        "wide_writes": wide,
        "block_summary": block_summary,
        "dispatcher_seg": disp_seg,
        "validator_seg": validator_seg,
        "handler_seg": handler_seg,
        "isr_seg": isr_seg,
        "codec_seg": codec_seg,
        "memcpy_seg": memcpy_seg,
        "filler_seg": filler_seg,
        "dispatcher": {"entry": "0x%06X" % DISP,
                       "direct_callers": ["0x%06X" % x for x in callers]},
        "cmd_table": cmd_table,
        "filler_map": filler_map,
        "mirror_writers": mirror_writers,
        "svc_in_task8": svc_hits,
    }


def ins_at(seg, addr):
    for d in seg:
        if d["pc"] == "0x%06X" % addr:
            return d
    return None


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
               poke_on_pc=None, poke_set=None, poke_max=1, live_cmd=None):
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
    live_path = None
    if live_cmd:
        live_path = os.path.join(tmp, "live.cmd")
        with open(live_path, "w", encoding="utf-8") as f:
            f.write("# init: 空命令，等待后续内容变化\n")
        cmd += ["-global", "fr-cpu.live-cmd-file=%s" % live_path,
                "-global", "fr-cpu.live-cmd-pc=0x%X" % live_cmd["pc"],
                "-global", "fr-cpu.live-cmd-poll-ms=0"]

    ef = open(err_path, "w")
    p = None
    g = None
    result = {"tag": tag,
              "env": {k: v for k, v in env_kw.items()
                      if k.startswith("D300_") and not k.endswith("_SOCK")},
              "poke": {"on_pc": ("0x%06X" % poke_on_pc) if poke_on_pc else None,
                       "set": poke_set, "max": poke_max},
              "live_cmd": live_cmd,
              "trace_limit": trace_limit, "u3_frames": u3_frames}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()

        # 反事实直写：QEMU 起来后写入 live-cmd 内容（内容变化后在 live-cmd-pc 命中时执行）
        if live_path and live_cmd and live_cmd.get("write"):
            time.sleep(1.0)
            with open(live_path, "w", encoding="utf-8") as f:
                f.write("# r27 反事实：帧头置 AA AA AA\n")
                f.write("\n".join(live_cmd["write"]) + "\n")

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
        mirror = rd_range(MIRROR, 3)
        hand_words = []
        for i in range(HANDTBL_LEN):
            w = struct.unpack(">I", bytes(rd_range(HANDTBL + i * 4, 4)))[0]
            hand_words.append("0x%08X" % w)
        flag9b = rd_range(FLAG9B, 4)
        extra = {"0x41A5B": rd_range(0x41A5B, 10), "0x3F8FB": mirror}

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
            "flag9_40704": bytes(flag9b).hex(),
            "frame": bytes(frame).hex(),
            "cmd_byte": "0x%02X" % frame[CMD_BYTE - FRAME],
            "fb_header": bytes(frame[FB66 - FRAME:FB66 - FRAME + 3]).hex(),
            "proto": bytes(proto).hex(),
            "cmd_entry1": bytes(cmd_entry).hex(),
            "mirror_3F8FB": bytes(mirror).hex(),
            "handler_table": hand_words,
            "handler_nonnull": sum(1 for w in hand_words if w != "0x00000000"),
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
        poke = {"groups": 0, "changed": 0, "pc": None, "nth": 0, "one": None}
        live_msgs = []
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
            if LIVE_RE.search(ln):
                live_msgs.append(ln)
        obs, dumps = parse_dump("\n".join(log_lines))
        regs = []
        for ln in log_lines:
            rm = REG_RE.search(ln)
            if rm:
                regs.append({
                    "pc": "0x%06X" % int(rm.group(1), 16),
                    "ps": "0x%08X" % int(rm.group(2), 16),
                    "r0": "0x%08X" % int(rm.group(3), 16),
                    "r1": "0x%08X" % int(rm.group(4), 16),
                    "r4": "0x%08X" % int(rm.group(7), 16),
                    "r5": "0x%08X" % int(rm.group(8), 16),
                    "r8": "0x%08X" % int(rm.group(11), 16),
                    "r9": "0x%08X" % int(rm.group(12), 16),
                    "r10": "0x%08X" % int(rm.group(13), 16),
                    "r12": "0x%08X" % int(rm.group(15), 16),
                })
        result["log"] = {"lines": len(log_lines),
                         "accepts": dict(accepts), "obs": obs,
                         "dumps": len(dumps), "dump0": dumps[0] if dumps else None,
                         "reglog": regs, "poke": poke, "live_msgs": live_msgs}
        info("case_%s" % tag,
             "stop=%s hit=%s sent=%s steps=%d truncated=%s poke=%s live=%s accepts=%s"
             % (stopped_by, result["hit_pc"],
                "u1=%d/u3=%d" % (sent_flags["u1"], sent_flags["u3"]),
                total, result["trace"]["truncated"],
                json.dumps(poke, ensure_ascii=False),
                "cmd=%s" % (bool(live_path),), dict(accepts)))
        info("case_%s" % tag,
             "tcb8 state=%s sp=%s tcb1 state=%s wait=%s flag9=%s"
             % (result["mem"]["tcb8_state"], result["mem"]["tcb8_sp"],
                result["mem"]["tcb1_state"], result["mem"]["tcb1_wait_mask"],
                result["mem"]["flag9_value"]))
        info("case_%s" % tag,
             "frame=%s cmd_byte=%s fb=%s mirror=%s hand_nonnull=%d"
             % (result["mem"]["frame"], result["mem"]["cmd_byte"],
                result["mem"]["fb_header"], result["mem"]["mirror_3F8FB"],
                result["mem"]["handler_nonnull"]))
        info("case_%s" % tag, "key counts=%s" % json.dumps(
            {k: counts.get(k, 0) for k in
             ("entry8", "gate1", "fwd_helper", "fwd_call", "rereg", "gate2",
              "path_b", "v_ad030", "chgpri_int", "disp_call", "disp", "cmd1",
              "succ_a", "succ_b", "flg2000", "fail_be", "flg4000",
              "u3_isr", "wup8", "t1_setflg", "t1_wai")},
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
    args = ap.parse_args()
    if args.keep:
        os.environ["D300_R27_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言：派发器 0x0AD112 索引公式 ----
    disp = census["dispatcher_seg"]
    e = ins_at(disp, DISP)
    check("static: 派发器首指令 ldi:20 r12,0x41A5E（命令号地址）",
          e is not None and e["mn"] == "ldi:20" and e["v"].get("ri") == 12
          and e["imm"] == "0x41A5E", "got=%s" % e)
    e = ins_at(disp, 0x0AD11E)
    check("static: 派发器 ldi:20 r4,0xE6908（命令表基址）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0xE6908",
          "got=%s" % e)
    e = ins_at(disp, 0x0AD128)
    check("static: 派发器 ldub r13,[r4]（项内 b3 = handler 索引）",
          e is not None and e["mn"] == "ldub" and e["v"].get("rj") == 4
          and e["v"].get("ri") == 13, "got=%s" % e)
    e = ins_at(disp, 0x0AD12A)
    check("static: 派发器 ldi:20 r5,0x3F15C（handler 表基址）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x3F15C",
          "got=%s" % e)
    e = ins_at(disp, 0x0AD130)
    check("static: 派发器 ld r0,[r5+r13]（索引×4 取 handler 槽）",
          e is not None and e["mn"] == "ld" and e["v"].get("rj") == 5
          and e["v"].get("ri") == 0, "got=%s" % e)
    e = ins_at(disp, 0x0AD13E)
    check("static: 派发器 call r0（槽位非空才跳转）",
          e is not None and e["mn"] == "call" and e["v"].get("ri") == 0,
          "got=%s" % e)
    callers = census["dispatcher"]["direct_callers"]
    check("static: 派发器 0x0AD112 唯一直接调用者 = 0x0ACC9C",
          callers == ["0x0ACC9C"], "got=%s" % callers)

    cmd1 = next(c for c in census["cmd_table"] if c["idx"] == 1)
    check("static: 命令表 cmd1 b1=0x03 b3=0x01 p1=0x3F8FB p2=0x41A66",
          cmd1["b1"] == 0x03 and cmd1["b3"] == 0x01 and
          cmd1["p1"] == "0x0003F8FB" and cmd1["p2"] == "0x00041A66",
          "got=%s" % cmd1)

    # ---- 静态断言：填表函数 0x0AD144 idx1=0x082572 ----
    fm = census["filler_map"]
    check("static: 填表函数 idx1 槽 = 0x082572",
          fm.get(1) == 0x082572, "got=%s" % fm)
    mism = {i: (fm[i], exp) for i, exp in EXPECT_TABLE.items() if fm.get(i) != exp}
    if mism:
        info("static", "填表函数静态解码 handler 映射与 R20 EXPECT_TABLE 不符项=%s" % mism)
    else:
        info("static", "填表函数 21 个非空槽与 R20 EXPECT_TABLE 全部一致")

    # ---- 静态断言：cmd1 handler 三条 0xAA 比较与成败分支 ----
    h = census["handler_seg"]
    e = ins_at(h, 0x082586)
    check("static: handler ldi:20 r9,0x41A66（帧缓冲基址）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x41A66",
          "got=%s" % e)
    cmp_sites = [(0x082590, 0, 0x082596), (0x08259A, 1, 0x0825A0),
                 (0x0825A4, 2, 0x0825AA)]
    for pc, off, bne in cmp_sites:
        e = ins_at(h, pc)
        check("static: handler 0x%06X ldub 读 0x41A66+%d" % (pc, off),
              e is not None and e["mn"] == "ldub" and e["v"].get("rj") == 9,
              "got=%s" % e)
        b = ins_at(h, bne)
        check("static: handler 0x%06X bne 失败块 0x0825BE" % bne,
              b is not None and b["mn"] == "bne" and b["target"] == "0x0825BE",
              "got=%s" % b)
    e = ins_at(h, SUCC_A)
    check("static: 成功路径 0x0825AC borl #8 r8",
          e is not None and e["mn"] == "borl" and e["v"].get("ri") == 8,
          "got=%s" % e)
    e = ins_at(h, FLG2000)
    check("static: 成功 set_flg(9,0x2000) 站点 0x0825BA int 0x40",
          e is not None and e["mn"] == "int" and e["v"].get("u8") == 0x40,
          "got=%s" % e)
    e = ins_at(h, FLG4000)
    check("static: 失败 set_flg(9,0x4000) 站点 0x0825D4 int 0x40",
          e is not None and e["mn"] == "int" and e["v"].get("u8") == 0x40,
          "got=%s" % e)

    # ---- 静态断言：校验段 0x0AD030 调 memcpy 0x0AD700；0x0AD700 为字节拷贝循环 ----
    v = census["validator_seg"]
    e = ins_at(v, 0x0AD0A2)
    check("static: 校验段 0x0AD0A2 call:d 0x0AD700（载荷拷贝）",
          e is not None and e["mn"] == "call:d" and e["target"] == "0x0AD700",
          "got=%s" % e)
    m = census["memcpy_seg"]
    e = ins_at(m, 0x0AD716)
    check("static: 0x0AD700 循环体 stb r0,[r1]（逐字节拷贝）",
          e is not None and e["mn"] == "stb", "got=%s" % e)

    # ---- 静态断言：RX 缓冲 0x41952（非 0x41A66..68） ----
    isr = census["isr_seg"]
    e = ins_at(isr, 0x0AD2B0)
    check("static: U3 ISR stb 写 RX 缓冲（0x41952 索引，非 0x41A66..68）",
          e is not None and e["mn"] == "stb", "got=%s" % e)

    # ---- 静态普查：帧头无直接存储；块/间接写不可静态解析 ----
    fb = census["frame_sites"]
    fb_writers = fb["0x41A66"] + fb["0x41A67"] + fb["0x41A68"]
    check("static: 帧头 0x41A66/67/68 全 ROM 无直接立即数存储站点",
          len(fb_writers) == 0, "writers=%s" % fb_writers)
    info("static", "邻址宽写站点=%s" % census["wide_writes"])
    info("static", "块操作/间接写普查=%s" % json.dumps(
        census["block_summary"], ensure_ascii=False))
    info("static", "0x3F8FB/FC/FD 写者=%s" % census["mirror_writers"])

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
                 PATH_B, T1_SETFLG, T1_WAI]

    # 1) 负对照：full 基线，无 poke，闸门仍挡住
    cases["baseline"] = parse_case(
        "baseline", full, duration=0.0, trace_limit=36_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[T1_SETFLG, U3_ISR, GATE1], dump_pc=GATE1, reglog_pc=GATE2)

    # 2) 放行反事实：poke 挂 0x0ACC84 清 bit3；dump cmd1 入口；reglog 派发器
    cases["pregate"] = parse_case(
        "pregate", full, duration=0.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=STOP_MAIN, dump_pc=CMD1, reglog_pc=DISP,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1)

    # 3) 帧头反事实（诊断反事实）：live-cmd W8 直写 AA AA AA；锚点 = handler 入口
    #    0x082572（指令执行后语义，早于 0x082590 首条 ldub 比较）。
    cases["cf_aa"] = parse_case(
        "cf_aa", full, duration=0.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=STOP_MAIN, dump_pc=CMD1, reglog_pc=DISP,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        live_cmd={"pc": CMD1,
                  "write": ["W8 41A66 AA", "W8 41A67 AA", "W8 41A68 AA"]})

    # 4) 锚点矩阵：基线侧两个锚点（ISR、唤醒返回）
    cases["anchor_isr"] = parse_case(
        "anchor_isr", full, duration=0.0, trace_limit=36_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[U3_ISR, GATE1, T1_SETFLG], dump_pc=U3_ISR)
    cases["anchor_ret8"] = parse_case(
        "anchor_ret8", full, duration=0.0, trace_limit=36_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[GATE1, T1_SETFLG], dump_pc=GATE1)

    # 5) 锚点矩阵：放行侧五个锚点
    anchor_pc = {"anchor_pregate": PREGATE, "anchor_fwd": FWD_CALL,
                 "anchor_valid": V_AD030, "anchor_disp": DISP,
                 "anchor_cmd1": CMD1}
    for tag, apc in anchor_pc.items():
        cases[tag] = parse_case(
            tag, full, duration=0.0, trace_limit=40_000_000,
            u3_frames=[[0x01, 0x00, 0xFE]],
            stop_pcs=STOP_MAIN, dump_pc=apc,
            poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1)

    # ---- 动态断言：基线负对照 ----
    r = cases["baseline"]
    check("baseline: trace 未截断", r["trace"]["truncated"] is False,
          "steps=%d" % r["trace"]["total_steps"])
    pc = r["trace"]["counts"]
    for lab, min_n in (("u3_isr", 1), ("wup8", 1), ("gate1", 1)):
        check("baseline: %s 命中 >= %d" % (lab, min_n), pc.get(lab, 0) >= min_n,
              "n=%d" % pc.get(lab, 0))
    check("baseline: 仍走 path_b（第二道闸门挡住）",
          pc.get("path_b", 0) == 1, "path_b=%d" % pc.get("path_b", 0))
    check("baseline: 校验段/派发器/cmd1 均 0 命中",
          pc.get("v_ad030", 0) == 0 and pc.get("disp", 0) == 0 and
          pc.get("cmd1", 0) == 0, "counts=%s" % pc)
    check("baseline: 终态帧头 0x41A66..68 仍全 0",
          r["mem"]["fb_header"] == "000000", "fb=%s" % r["mem"]["fb_header"])

    # ---- 动态断言：放行例 pregate ----
    pg = cases["pregate"]
    check("pregate: trace 未截断", pg["trace"]["truncated"] is False,
          "steps=%d" % pg["trace"]["total_steps"])
    poke = pg["log"]["poke"]
    check("pregate: poke 在 0x0ACC84 触发并改写位图",
          poke["changed"] >= 1 and poke["pc"] == "0x0ACC84",
          "poke=%s" % json.dumps(poke, ensure_ascii=False))
    pc = pg["trace"]["counts"]
    for lab in ("fwd_call", "v_ad030", "chgpri_int", "disp_call", "disp", "cmd1"):
        check("pregate: 放行后 %s 命中" % lab, pc.get(lab, 0) >= 1,
              "n=%d" % pc.get(lab, 0))
    check("pregate: gate2 未走 path_b 0x0ACD58",
          pc.get("path_b", 0) == 0, "path_b=%d" % pc.get("path_b", 0))
    dump0 = pg["log"]["dump0"]
    if dump0 is not None:
        info("pregate", "cmd1 入口现场帧=%s" % " ".join(
            "%02X" % b for b in dump0["bytes"]))
    info("pregate", "handler 表非空=%d 快照=%s"
         % (pg["mem"]["handler_nonnull"], pg["mem"]["handler_table"]))
    reg0 = pg["log"]["reglog"]
    info("pregate", "派发器现场 reglog=%s" % json.dumps(reg0, ensure_ascii=False))

    # handler 表快照对照 EXPECT_TABLE（观测，不做恒真断言）
    hb = pg["mem"]["handler_table"]
    hmap = {i: int(w, 16) for i, w in enumerate(hb)}
    h_mism = {i: (hmap[i], exp) for i, exp in EXPECT_TABLE.items()
              if hmap[i] != exp}
    if h_mism:
        info("pregate", "handler 表快照与 EXPECT_TABLE 不符项=%s" % h_mism)
    else:
        info("pregate", "handler 表快照非空槽与 EXPECT_TABLE 一致（含运行时被清空槽位的偏差另记）")

    # ---- 动态反事实：cf_aa（诊断反事实，结论限定）----
    cf = cases["cf_aa"]
    check("cf_aa: trace 未截断（反事实用例）", cf["trace"]["truncated"] is False,
          "steps=%d" % cf["trace"]["total_steps"])
    cpc = cf["trace"]["counts"]
    info("cf_aa", "成败站点计数：succ_a=%d succ_b=%d flg2000=%d fail_be=%d flg4000=%d"
         % (cpc.get("succ_a", 0), cpc.get("succ_b", 0), cpc.get("flg2000", 0),
            cpc.get("fail_be", 0), cpc.get("flg4000", 0)))
    info("cf_aa", "live-cmd 消息=%s" % cf["log"]["live_msgs"])
    info("cf_aa", "终态帧头=%s flag9=%s flag9_40704=%s"
         % (cf["mem"]["fb_header"], cf["mem"]["flag9_value"],
            cf["mem"]["flag9_40704"]))
    # 成功路径命中为可失败真断言（反事实激励下）；失败路径是否未命中只观测
    check("cf_aa: 反事实帧头 AA AA AA 下成功路径 0x0825AC 命中",
          cpc.get("succ_a", 0) >= 1, "n=%d" % cpc.get("succ_a", 0))
    check("cf_aa: 反事实帧头 AA AA AA 下 set_flg(9,0x2000) 站点命中",
          cpc.get("flg2000", 0) >= 1, "n=%d" % cpc.get("flg2000", 0))
    if cpc.get("fail_be", 0) == 0 and cpc.get("flg4000", 0) == 0:
        info("cf_aa", "反事实下失败块 0x0825BE / set_flg(9,0x4000) 未命中")
    else:
        info("cf_aa", "反事实下失败块仍命中（帧头被重填或比较路径另有条件），需复查")

    # ---- 锚点矩阵：0x41A66..68 变化时点 ----
    matrix = []
    for tag in ("anchor_isr", "anchor_ret8", "anchor_pregate", "anchor_fwd",
                "anchor_valid", "anchor_disp", "anchor_cmd1"):
        c = cases[tag]
        d = c["log"].get("dump0")
        fb = None
        if d is not None and len(d["bytes"]) >= 19:
            fb = "".join("%02X" % b for b in d["bytes"][16:19])
        matrix.append({"tag": tag, "anchor_pc": c["hit_pc"],
                       "fb_header": fb, "frame": c["mem"]["frame"],
                       "counts": {k: c["trace"]["counts"].get(k, 0) for k in
                                  ("u3_isr", "v_ad030", "disp", "cmd1")}})
    info("anchor_matrix", "0x41A66..68 锚点快照=%s" % json.dumps(
        matrix, ensure_ascii=False))

    info("boundary", "poke 通道只能 OR/清 16b 字；AA AA AA 反事实经 live-cmd-file "
         "W8 直写帧缓冲，属诊断反事实，不等同自然完成或真机行为")
    info("boundary", "所有动态结论均来自 QEMU 诊断激励/内存反事实（RLT50 替身/"
         "TICK2 vec 0x13/手工 UART 帧/poke 直改 RAM/live-cmd 直写帧缓冲），"
         "不等同真实硬件、自然启动或真机")

    out = {
        "meta": {
            "probe": "probe_r27_task8_cmd1.py",
            "round": 27,
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R27_KEEP", "0") == "1",
            "note": "诊断激励/内存反事实下的 QEMU 仿真结论；不等同真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "anchor_matrix": matrix,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS)},
        "infos": INFOS,
    }
    out_path = ART / "r27_task8_cmd1.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R27_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
