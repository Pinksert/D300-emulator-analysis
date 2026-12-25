#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r31_task8_tail.py —— R31-A Task8 收尾取证（只读取证：
不改 C/H、不重建 QEMU、不做 git 写操作）。

四问（继承 R29/R30 事实为起点，不重复推翻）：
  1) 0x0AD0B0 通用置位 helper 的入口位号 R4 来源：静态反汇编 0x0AD030 校验段
     中 0x0AD0A6 调用前后的实参准备；动态 reglog 挂 0x0AD0A6 / 0x0AD0B0 /
     0x0AD0C8，记录 R4（位号）与 R5/R6 等实参及载入指令。
  2) 第二帧阻塞钉死：三帧配方 watch 覆盖 0x41A56..59、0x4184A(u16)、0x41A5B、
     0x41A5E、0x41A60..65；在 0x0ACC32/0x0ACC72/0x0ACC8C/0x0ACD58/0x0AD028
     抓第二遍现场（reglog/dumpmem），判定第二遍走 gate1/gate2 哪条分支、失败
     条件与字段现值/上一写者；核对 0x4184A 是否重装、0x41A56 位在两闸门间谁置/清。
  3) 0x0988DE 簇入口：静态完整调用者枚举（相对 call、u32/u16 指针/表项、
     ldi:20/32 恢复、call rN 间接、B 段 16B/8B 表 0x1C4000/0x1C1240、向量槽）；
     动态长窗自然启动与 Task8 诊断例统计 0x0988DE/0x0988E2/0x098924/0x098990/
     0x0A156C/0x0A157C/0x0A1758/0x0A176A 命中。
  4) 位图 0x3F8C6..0x3F8CF 事件源：静态解读各置位/清位站点门控依赖；动态 watch
     这 9 字节在上述用例里的每次变化（pc/step/old→new）。

边界声明：所有动态结论来自 QEMU 仿真诊断激励（RLT50 替身、TICK2 vec 0x13/2400ms、
手工 UART3 帧、poke 直改 RAM 位图、D300_WATCH 影子区），不等同自然启动、真机时序或
真机行为；探针未刷写任何机身固件。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r31_task8_tail.py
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r31_task8_tail"
WORK = os.environ.get("D300_R31_WORK", "/home/poohfch/d300work/r31_task8_tail")

BASE = 0x80000
TBR = 0xFFC00
B_BASE = 0x40000

# ---- Task8 锚点（R22..R30 继承）----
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
HELPER_CALL = 0x0AD0A6
HELPER_SET = 0x0AD0B0
HELPER_ORB = 0x0AD0C8
HELPER_CLR = 0x0AD0CE

# ---- 0x0988DE 簇（Q3）----
CLUSTER = {
    0x0988DE: "c_0988DE", 0x0988E2: "c_0988E2", 0x098924: "c_098924",
    0x098990: "c_098990", 0x0A156C: "c_0A156C", 0x0A157C: "c_0A157C",
    0x0A1758: "c_0A1758", 0x0A176A: "c_0A176A",
}

# ---- 帧区字段 ----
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
BMP = 0x3F8C6
BMP_LEN = 9

TARGETS = {
    ENTRY8: "entry8", GATE1: "gate1", PREGATE: "pregate", GATE2: "gate2",
    FWD_CALL: "fwd_call", V_AD030: "v_ad030", CHGPRI_INT: "chgpri_int",
    DISP_CALL: "disp_call", DISP: "disp", CMD1: "cmd1", ISR: "u3_isr",
    WUP8: "wup8", T8_RX: "t8_rx", SLP2: "slp2", CANWUP: "canwup",
    PATH_B: "path_b", HELPER_CALL: "helper_call", HELPER_SET: "helper_set",
    HELPER_ORB: "helper_orb", HELPER_CLR: "helper_clr",
}
for _pc, _lab in CLUSTER.items():
    TARGETS.setdefault(_pc, _lab)

REG_RE = re.compile(
    r"FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)"
    r" r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+) "
    r"r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+) "
    r"r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+) "
    r"r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+) "
    r"r12=0x([0-9A-Fa-f]+) r13=0x([0-9A-Fa-f]+) r14=0x([0-9A-Fa-f]+) "
    r"r15=0x([0-9A-Fa-f]+)")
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


def enclosing_fn(ins, i):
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
        tgt = call_target(pc, v) if mn in ("call", "call:d", "bra", "beq",
              "bne", "bge", "blt", "bgt", "ble", "bhi", "bls") else None
        imm = v.get("i20", v.get("i32", v.get("i8")))
        out.append({"pc": "0x%06X" % pc, "mn": mn,
                    "imm": ("0x%X" % imm) if imm is not None else None,
                    "target": ("0x%06X" % tgt) if tgt else None,
                    "v": {k: v[k] for k in v if k not in ("op1", "op2", "op3")}})
    return out


def classify_site(ins, i):
    """装载 imm 后向前 12 条归类读/写/RMW/测试站点。"""
    pc, mn, v, _ = ins[i]
    reg = v.get("ri")
    out = {"pc": "0x%06X" % pc, "load_mn": mn, "reg": reg,
           "writes": [], "reads": [], "rmw": [], "tests": []}
    if reg is None:
        return out
    for j in range(i + 1, min(i + 12, len(ins))):
        pc2, mn2, v2, _ = ins[j]
        dest = v2.get("ri")
        if mn2 in LOAD_IMM_MN and dest == reg:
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


def raw_ptr_scan(fw, lo, hi, width, base=BASE):
    hits = []
    for i in range(len(fw) - width + 1):
        val = int.from_bytes(fw[i:i + width], "big")
        if lo <= val < hi:
            hits.append({"addr": "0x%06X" % (base + i), "val": "0x%06X" % val,
                         "width": width})
    return hits


def static_census():
    fw, ins = decode_fw(FWA)
    props = load_props()

    # ---- 命令表 0xE6908（16 项 x 12B）----
    cmd_table = []
    for i in range(16):
        off = CMDTBL - BASE + i * 12
        b = fw[off:off + 12]
        cmd_table.append({"idx": i, "b1": b[1], "b3": b[3],
                           "w0": "0x%08X" % struct.unpack(">I", b[0:4])[0],
                           "w1": "0x%08X" % struct.unpack(">I", b[4:8])[0],
                           "w2": "0x%08X" % struct.unpack(">I", b[8:12])[0],
                           "hex": b.hex(" ")})

    # ---- Q1: 校验段 0x0AD030 / helper 0x0AD0B0 / 清位兄弟 0x0AD0CE 段 ----
    verify_seg = seg_decode(ins, V_AD030, 0x0AD0B0)
    set_helper = seg_decode(ins, HELPER_SET, 0x0AD0CE)
    clr_helper = seg_decode(ins, HELPER_CLR, 0x0AD0F4)
    task8_seg = seg_decode(ins, ENTRY8, 0x0ACD60)

    # ---- Q3: 0x0988DE 簇调用者枚举 ----
    def callers(fn):
        return ["0x%06X" % pc for pc, mn, v, _ in ins
                if mn in ("call", "call:d") and call_target(pc, v) == fn]

    anchor_list = list(CLUSTER.keys())
    caller_map = {CLUSTER[a]: callers(a) for a in anchor_list}

    # ROM 内 u32/u16 原始指针指向锚点区间
    ptr_u32 = raw_ptr_scan(fw, 0x098000, 0x0A1800, 4)
    ptr_u16 = raw_ptr_scan(fw, 0x1800, 0x1800, 2)  # 占位（噪声）
    anchor_u32 = [h for h in ptr_u32 if any(h["val"] == "0x%06X" % a for a in anchor_list)]
    anchor_u16 = []
    for i in range(0, len(fw) - 1):
        v = int.from_bytes(fw[i:i + 2], "big")
        if v in anchor_list:
            anchor_u16.append({"addr": "0x%06X" % (BASE + i), "val": "0x%04X" % v})

    # 立即数装载锚点地址后入槽（call rN / store 到表）
    imm_slot = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if mn not in LOAD_IMM_MN or imm is None:
            continue
        if imm not in anchor_list:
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

    # 全 ROM 间接调用普查：call rN，目标由前 1..3 条 ldi 装入 ROM 区间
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
    indirect_to_anchor = [x for x in rom_indirect
                          if any(x["target"] == "0x%06X" % a for a in anchor_list)]

    # B 段表 0x1C4000（16B：+4 handler）/ 0x1C1240（8B：+0/+4）指针扫描
    b_tables = {"t_1c4000": {"addr": 0x1C4000, "entry": 16, "fields": [4]},
                "t_1c1240": {"addr": 0x1C1240, "entry": 8, "fields": [0, 4]}}
    b_hits = {}
    if os.path.exists(FWB):
        b = open(FWB, "rb").read()
        for tname, td in b_tables.items():
            off = td["addr"] - B_BASE
            rows = []
            k = 0
            while off + td["entry"] <= len(b) and k < 4096:
                rec = b[off:off + td["entry"]]
                for f in td["fields"]:
                    if len(rec) >= f + 4:
                        v = int.from_bytes(rec[f:f + 4], "big")
                        if v in anchor_list:
                            rows.append({"entry": k, "field": f,
                                          "val": "0x%06X" % v,
                                          "addr": "0x%06X" % (td["addr"] + k * td["entry"] + f)})
                off += td["entry"]
                k += 1
            b_hits[tname] = rows
    else:
        b_hits = {"note": "B3000112.bin 不存在，跳过 B 段表扫描"}

    # 向量槽：TBR + (255-vec)*4
    vec_slots = []
    for vec in range(0, 256):
        slot = TBR + (255 - vec) * 4
        if slot - BASE + 4 <= len(fw):
            v = int.from_bytes(fw[slot - BASE:slot - BASE + 4], "big")
            if v in anchor_list:
                vec_slots.append({"vec": "0x%02X" % vec, "slot": "0x%06X" % slot,
                                  "val": "0x%06X" % v})

    # ---- Q4: 位图 0x3F8C6..CF 站点普查 ----
    bmp_sites = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm is None or not (0x3F8C6 <= imm <= 0x3F8CF):
            continue
        site = classify_site(ins, i)
        site["mn"] = mn
        site["imm"] = "0x%X" % imm
        site["fn"] = enclosing_fn(ins, i)
        bmp_sites.append(site)

    # ---- 0x4184A/4C/4E 写入站点（proto 计数族）----
    proto_writers = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm is None or not (0x41846 <= imm <= 0x4184E):
            continue
        site = classify_site(ins, i)
        proto_writers.append({"pc": "0x%06X" % pc, "imm": "0x%X" % imm,
                              "writes": site["writes"], "rmw": site["rmw"],
                              "reads": site["reads"],
                              "fn": enclosing_fn(ins, i)})

    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "props_loaded": len(props),
        "cmd_table": cmd_table,
        "verify_seg": verify_seg,
        "set_helper": set_helper,
        "clr_helper": clr_helper,
        "task8_seg": task8_seg,
        "callers": caller_map,
        "anchor_u32": anchor_u32, "anchor_u16": anchor_u16,
        "imm_slot": imm_slot,
        "rom_indirect": rom_indirect,
        "indirect_to_anchor": indirect_to_anchor,
        "b_tables": b_hits,
        "vec_slots": vec_slots,
        "bmp_sites": bmp_sites,
        "proto_writers": proto_writers,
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


def parse_trace(path):
    counts = collections.Counter()
    first = {}
    steps = collections.defaultdict(list)
    total = 0
    step_pc = {}
    if not os.path.exists(path):
        return counts, first, total, step_pc, steps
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
                steps[lab].append(step)
                if lab not in first:
                    first[lab] = step
    return counts, first, total, step_pc, steps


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
               stop_pcs=None, dump_pc=None, dump_after=0, dump_addr=None,
               dump_len=None, reglog_pc=None, reglog_max=16,
               poke_on_pc=None, poke_set=None, poke_max=1,
               watch_addrs=None, watch_len=4, watch_log=None,
               frame_spacing=1.4):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r31_%s_" % tag, dir=WORK)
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
                "-global", "fr-cpu.dumpmem-after=%d" % dump_after,
                "-global", "fr-cpu.dumpmem-addr=0x%X" % (dump_addr or FRAME),
                "-global", "fr-cpu.dumpmem-len=0x%X" % (dump_len or FRAME_LEN)]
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
              "trace_limit": trace_limit, "u3_frames": u3_frames,
              "dump": {"pc": ("0x%06X" % dump_pc) if dump_pc else None,
                       "after": dump_after}}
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
        bmp = rd_range(BMP, BMP_LEN)
        tcb8 = rd_range(TCB8, 0x30)
        stack8 = rd_range(STACK8, 0x40)
        hand_words = []
        for i in range(25):
            w = struct.unpack(">I", bytes(rd_range(HANDTBL + i * 4, 4)))[0]
            hand_words.append("0x%08X" % w)

        ram = bytes(rd_range(0x1000, 0x80000 - 0x1000))
        ptr_hits = []
        for i in range(0, len(ram) - 3, 1):
            v32 = int.from_bytes(ram[i:i + 4], "big")
            if 0x0A1500 <= v32 <= 0x0A16FF:
                ptr_hits.append({"addr": "0x%06X" % (0x1000 + i),
                                 "val": "0x%06X" % v32, "width": 4})

        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        m2 = re.search(r"SSP=([0-9a-fA-F]+)", rr)
        result["mem"] = {
            "frame": bytes(frame).hex(),
            "bitmap_41A56": bytes(frame[:2]).hex(),
            "proto": bytes(proto).hex(),
            "proto_u16": "0x%04X" % struct.unpack(">H", bytes(proto[:2]))[0],
            "rxbuf": bytes(rxbuf).hex(),
            "state_41A5B": "0x%02X" % frame[STATE - FRAME],
            "cmd_41A5E": "0x%02X" % frame[CMD - FRAME],
            "len_41A62": "0x%02X" % frame[LEN - FRAME],
            "fb_header": bytes(frame[FB66 - FRAME:FB66 - FRAME + 3]).hex(),
            "mirror_3F8FB": bytes(mirror).hex(),
            "gate_3F8D0": bytes(gate_state).hex(),
            "bmp_3F8C6": bytes(bmp).hex(),
            "tcb8_state": "0x%08X" % struct.unpack(">I", bytes(tcb8[8:12]))[0],
            "tcb8_sp": "0x%08X" % struct.unpack(">I", bytes(tcb8[24:28]))[0],
            "handler_table": hand_words,
            "handler_nonnull": sum(1 for w in hand_words if w != "0x00000000"),
            "stack8_nonzero": sum(1 for b in stack8 if b),
            "pc_final": ("0x%06X" % int(m.group(1), 16)) if m else None,
            "ssp": ("0x%06X" % int(m2.group(1), 16)) if m2 else None,
            "ram_ptr_a15": ptr_hits,
        }
        result["stopped_by"] = stopped_by

        counts, first, total, step_pc, steps = parse_trace(trace)
        result["trace"] = {"total_steps": total,
                            "truncated": total >= trace_limit,
                            "counts": dict(counts), "first": dict(first),
                            "steps": {k: v for k, v in steps.items()}}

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
                    "r0": "0x%08X" % int(rm.group(3), 16),
                    "r1": "0x%08X" % int(rm.group(4), 16),
                    "r2": "0x%08X" % int(rm.group(5), 16),
                    "r3": "0x%08X" % int(rm.group(6), 16),
                    "r4": "0x%08X" % int(rm.group(7), 16),
                    "r5": "0x%08X" % int(rm.group(8), 16),
                    "r6": "0x%08X" % int(rm.group(9), 16),
                    "r7": "0x%08X" % int(rm.group(10), 16),
                    "r8": "0x%08X" % int(rm.group(11), 16),
                    "r9": "0x%08X" % int(rm.group(12), 16),
                    "r10": "0x%08X" % int(rm.group(13), 16),
                    "r11": "0x%08X" % int(rm.group(14), 16),
                    "r12": "0x%08X" % int(rm.group(15), 16),
                    "r13": "0x%08X" % int(rm.group(16), 16),
                    "r14": "0x%08X" % int(rm.group(17), 16),
                    "r15": "0x%08X" % int(rm.group(18), 16),
                })
        result["log"] = {"lines": len(log_lines),
                         "accepts": dict(accepts), "dumps": len(dumps),
                         "dump0": dumps[0] if dumps else None,
                         "dump_all": dumps, "reglog": regs, "poke": poke}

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
             "bitmap=%s proto=%s rxbuf=%s state=%s cmd=%s len=%s bmp=%s"
             % (result["mem"]["bitmap_41A56"], result["mem"]["proto"],
                result["mem"]["rxbuf"], result["mem"]["state_41A5B"],
                result["mem"]["cmd_41A5E"], result["mem"]["len_41A62"],
                result["mem"]["bmp_3F8C6"]))
        info("case_%s" % tag,
             "key counts=%s" % json.dumps(
                 {k: counts.get(k, 0) for k in
                  ("entry8", "gate1", "gate2", "fwd_call", "path_b", "v_ad030",
                   "disp_call", "disp", "cmd1", "slp2", "wup8", "t8_rx",
                   "u3_isr", "helper_call", "helper_set", "helper_orb")},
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
        keep = os.environ.get("D300_R31_KEEP", "0") == "1"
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
        os.environ["D300_R31_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言：校验段 / helper 实参准备 ----
    vs = {d["pc"]: d for d in census["verify_seg"]}
    hs = {d["pc"]: d for d in census["set_helper"]}
    t8 = {d["pc"]: d for d in census["task8_seg"]}
    e = hs.get("0x%06X" % HELPER_SET)
    check("static: 0x0AD0B0 入口 R5=0x3F8D0（门控字基址）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x3F8D0",
          "got=%s" % e)
    e = next((d for d in census["verify_seg"] if d["pc"] == "0x%06X" % HELPER_CALL), None)
    check("static: 0x0AD0A6 call:d 目标=0x0AD0B0",
          e is not None and e["target"] == "0x%06X" % HELPER_SET,
          "got=%s" % e)
    e = next((d for d in census["verify_seg"] if d["pc"] == "0x0AD09C"), None)
    check("static: 0x0AD09C ld R4,[R5]（实参 R4 载入命令表项 +0）",
          e is not None and e["mn"] == "ld" and e["v"].get("rj") == 5,
          "got=%s" % e)
    e = next((d for d in census["verify_seg"] if d["pc"] == "0x0AD03A"), None)
    check("static: 0x0AD03A R6=0x4184A（proto 计数）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x4184A",
          "got=%s" % e)
    e = next((d for d in census["verify_seg"] if d["pc"] == "0x0AD032"), None)
    check("static: 0x0AD032 R8=0x41A5E（命令号）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x41A5E",
          "got=%s" % e)
    g1 = t8.get("0x%06X" % GATE1)
    check("static: gate1 0x0ACC72 btstl #8 R8",
          g1 is not None and g1["mn"] == "btstl" and g1["v"].get("u4") == 8,
          "got=%s" % g1)
    g2 = t8.get("0x%06X" % GATE2)
    check("static: gate2 0x0ACC8C btstl #8 R8",
          g2 is not None and g2["mn"] == "btstl" and g2["v"].get("u4") == 8,
          "got=%s" % g2)

    static_info("static", "0x0988DE 簇直接调用者=%s" % json.dumps(census["callers"], ensure_ascii=False))
    static_info("static", "ROM u32 指向锚点=%d；u16=%d；立即数入槽=%d；间接调用到锚点=%d"
                % (len(census["anchor_u32"]), len(census["anchor_u16"]),
                   len(census["imm_slot"]), len(census["indirect_to_anchor"])))
    static_info("static", "B 段表命中=%s；向量槽命中=%s"
                % (json.dumps(census["b_tables"], ensure_ascii=False),
                   json.dumps(census["vec_slots"], ensure_ascii=False)))
    static_info("static", "0x3F8C6..CF 立即数站点=%d；0x41846..4E 站点=%d"
                % (len(census["bmp_sites"]), len(census["proto_writers"])))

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

    WATCH_FIELDS = ["0x41A56", "0x4184A", "0x41A5B", "0x41A5E", "0x41A60", "0x3F8C6"]
    STOP_MAIN = [DISP, CMD1, PATH_B, SLP2, WUP8]
    STOP_MAIN += [V_AD030, GATE1, GATE2, ENTRY8]

    cases = {}
    watch_log = os.path.join(WORK, "watch_repro.log")

    # 1) 基线三帧配方：watch 全字段 + reglog helper_set，先取锚点命中步序
    cases["repro_base"] = parse_case(
        "repro_base", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, reglog_pc=HELPER_SET, reglog_max=8,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=WATCH_FIELDS, watch_len=4, watch_log=watch_log,
        frame_spacing=1.4)

    def second_step(case, lab):
        st = case["trace"]["steps"].get(lab, [])
        return st[1] if len(st) >= 2 else 0

    rb = cases["repro_base"]
    # 2) entry8 第二遍现场
    after_e8 = second_step(rb, "entry8") - 1
    cases["entry8_snap"] = parse_case(
        "entry8_snap", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, dump_pc=ENTRY8, dump_after=after_e8,
        reglog_pc=ENTRY8, reglog_max=4,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=WATCH_FIELDS, watch_len=4,
        watch_log=os.path.join(WORK, "watch_e8.log"), frame_spacing=1.4)
    # 3) gate1 第二遍现场
    after_g1 = second_step(rb, "gate1") - 1
    cases["gate1_snap"] = parse_case(
        "gate1_snap", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, dump_pc=GATE1, dump_after=after_g1,
        reglog_pc=GATE1, reglog_max=4,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=WATCH_FIELDS, watch_len=4,
        watch_log=os.path.join(WORK, "watch_g1.log"), frame_spacing=1.4)
    # 4) gate2 第二遍现场
    after_g2 = second_step(rb, "gate2") - 1
    cases["gate2_snap"] = parse_case(
        "gate2_snap", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, dump_pc=GATE2, dump_after=after_g2,
        reglog_pc=GATE2, reglog_max=4,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=WATCH_FIELDS, watch_len=4,
        watch_log=os.path.join(WORK, "watch_g2.log"), frame_spacing=1.4)
    # 5) path_b 现场
    cases["pathb_snap"] = parse_case(
        "pathb_snap", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, dump_pc=PATH_B,
        reglog_pc=PATH_B, reglog_max=4,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=WATCH_FIELDS, watch_len=4,
        watch_log=os.path.join(WORK, "watch_pb.log"), frame_spacing=1.4)
    # 6) slp2 现场
    cases["slp2_snap"] = parse_case(
        "slp2_snap", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, dump_pc=SLP2,
        reglog_pc=SLP2, reglog_max=4,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=WATCH_FIELDS, watch_len=4,
        watch_log=os.path.join(WORK, "watch_slp.log"), frame_spacing=1.4)
    # 7) helper 调用点 0x0AD0A6 实参
    cases["helper_a6"] = parse_case(
        "helper_a6", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, reglog_pc=HELPER_CALL, reglog_max=4,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=WATCH_FIELDS, watch_len=4,
        watch_log=os.path.join(WORK, "watch_a6.log"), frame_spacing=1.4)
    # 8) helper 入口 0x0AD0B0 实参
    cases["helper_b0"] = parse_case(
        "helper_b0", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, dump_pc=HELPER_SET,
        reglog_pc=HELPER_SET, reglog_max=4,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=WATCH_FIELDS, watch_len=4,
        watch_log=os.path.join(WORK, "watch_b0.log"), frame_spacing=1.4)
    # 9) helper orb 0x0AD0C8 现场
    cases["helper_c8"] = parse_case(
        "helper_c8", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, reglog_pc=HELPER_ORB, reglog_max=4,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=WATCH_FIELDS, watch_len=4,
        watch_log=os.path.join(WORK, "watch_c8.log"), frame_spacing=1.4)
    # 10) 自然长窗（无手工 UART3 帧）：簇命中统计
    cases["natural_long"] = parse_case(
        "natural_long", base, duration=12.0, trace_limit=40_000_000,
        stop_pcs=STOP_MAIN,
        watch_addrs=["0x3F8C6"], watch_len=9,
        watch_log=os.path.join(WORK, "watch_nat.log"))
    # 11) AA 五字节帧（成功路径对照）：位图 watch
    cases["aa_5b"] = parse_case(
        "aa_5b", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xAA, 0xAA, 0xAA]],
        stop_pcs=STOP_MAIN,
        poke_on_pc=PREGATE, poke_set="0x41A56:!800", poke_max=1,
        watch_addrs=["0x3F8C6"], watch_len=9,
        watch_log=os.path.join(WORK, "watch_aa.log"))

    # ---- 动态断言：基线未截断 ----
    check("repro_base: trace 未截断", rb["trace"]["truncated"] is False,
          "steps=%d" % rb["trace"]["total_steps"])
    poke = rb["log"]["poke"]
    check("repro_base: poke 在 0x0ACC84 触发并改写位图",
          poke["changed"] >= 1 and poke["pc"] == "0x0ACC84",
          "poke=%s" % json.dumps(poke, ensure_ascii=False))

    # ---- Q1: helper 实参观测 ----
    for tag in ("helper_a6", "helper_b0", "helper_c8"):
        c = cases[tag]
        for r in c["log"]["reglog"]:
            info("Q1_reg_%s" % tag,
                 "pc=%s R4=%s R5=%s R6=%s R7=%s R8=%s R10=%s R12=%s"
                 % (r["pc"], r["r4"], r["r5"], r["r6"], r["r7"], r["r8"],
                    r["r10"], r["r12"]))

    # ---- Q2: 第二遍现场与分支 ----
    for tag, pc in (("entry8_snap", ENTRY8), ("gate1_snap", GATE1),
                    ("gate2_snap", GATE2), ("pathb_snap", PATH_B),
                    ("slp2_snap", SLP2)):
        c = cases[tag]
        d = c["log"]["dump0"]
        info("Q2_snap_%s" % tag,
             "dump=%s counts=%s" % (
                 json.dumps(d, ensure_ascii=False) if d else None,
                 json.dumps({k: c["trace"]["counts"].get(k, 0) for k in
                             ("entry8", "gate1", "gate2", "path_b", "slp2")},
                            ensure_ascii=False)))
        for r in c["log"]["reglog"]:
            info("Q2_reg_%s" % tag,
                 "pc=%s R4=%s R5=%s R6=%s R8=%s R9=%s R10=%s R11=%s R12=%s"
                 % (r["pc"], r["r4"], r["r5"], r["r6"], r["r8"], r["r9"],
                    r["r10"], r["r11"], r["r12"]))

    # ---- Q2: 目标字段写者观测 ----
    for tag, c in cases.items():
        ww = c["watch_writes"]
        info("Q2_watch_%s" % tag, "watch 记录写 %d 笔" % len(ww))
        for w in ww:
            info("Q2_watch_%s" % tag,
                 "step=%d addr=%s old=%s new=%s insn_pc=%s watch_pc=%s"
                 % (w["step"], w["addr"], w["old"], w["new"], w["insn_pc"],
                    w["watch_pc"]))

    # ---- Q3: 簇命中统计（观测）----
    for tag, c in cases.items():
        cc = c["trace"]["counts"]
        info("Q3_cluster_%s" % tag, json.dumps(
            {CLUSTER[a]: cc.get(CLUSTER[a], 0) for a in CLUSTER},
            ensure_ascii=False))

    # ---- Q4: 位图 0x3F8C6..CF 终态与写者 ----
    for tag, c in cases.items():
        info("Q4_bmp_%s" % tag, "bmp_3F8C6=%s" % c["mem"]["bmp_3F8C6"])

    # ---- 终态汇总 ----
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
                c["mem"]["bitmap_41A56"], c["mem"]["rxbuf"]))

    info("boundary", "poke 清位 / D300_WATCH 影子区 / 手工 UART3 帧均为诊断激励；"
         "不等同自然协议帧、真机行为或自然启动")
    info("boundary", "所有动态结论来自 QEMU 仿真（RLT50 替身/TICK2 vec 0x13/"
         "手工 UART3/poke/watch）；探针未刷写机身固件")

    out = {
        "meta": {
            "probe": "probe_r31_task8_tail.py",
            "round": "31-A",
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R31_KEEP", "0") == "1",
            "note": "诊断激励/内存反事实下的 QEMU 仿真结论；不等同真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }
    out_path = ART / "r31_task8_tail.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R31_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
