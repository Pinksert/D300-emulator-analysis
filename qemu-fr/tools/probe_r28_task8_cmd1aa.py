#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r28_task8_cmd1aa.py —— R28-A cmd1 handler 全解码 / 0xAA 自然来源普查 /
帧区位图写者站点 / 第二帧未消费链路（只读取证：不改 C/H、不重建、不做 git 写操作）。

背景（R27-A `results/analysis/r27_task8_cmd1.md`）：
  - 派发器 0x0AD112 索引公式已闭环；cmd1 handler 0x082572 比较帧缓冲
    0x41A66..68 三字节 == 0xAA：成功 0x0825BA set_flg(9,0x2000)，失败
    0x0825C4 清 idx1 handler 槽 + 0x0825D4 set_flg(9,0x4000)。
  - 帧头由校验段 0x0AD030 经 0x0AD0A2 call:d 0x0AD700 从 RX 缓冲 0x41954
    逐字节拷入命令表 p2=0x41A66；诊断反事实 live-cmd W8 直写 AA AA AA 才走成功。

本轮（R28-A）目标：
  1) 静态逐条全解码 cmd1 handler 0x082572：读/写/调用/分支、r9=0x41A66+r13
     偏移比较、槽清写、两个 set_flg、其余帧数据处理与后续动作。
  2) 普查 0xAA AA AA 的自然来源：全镜像 0xAA 立即数站点、邻址写、帧编解码簇、
     UART3 TX/ACK 组帧路径、其它 handler 对 0x41952/0x41A66 的写入；核对 RX
     缓冲写者与校验段对帧头的要求，按证据强度列候选。
  3) 帧区位图 0x41A56/57 的 bit1(0x02)/bit2(0x04)/bit5(0x20) 静态写者/清者
     站点列表（含 RMW、宽写、不可解析间接/索引写口径）。
  4) 第二帧未被消费：静态看 UART3 RX ISR（vec 0x24，簇 0x0AD28E/0x0AD408）与
     Task8 等待对象（0x0ACFEA → 0x0AD028 slp_tsk）；动态补一例多帧快照。

边界声明：所有动态结论均来自 QEMU 仿真的诊断激励/内存反事实（RLT50 替身模型、
TICK2 vec 0x13/2400ms、手工 UART1/UART3 帧、poke 直改 RAM 位图、live-cmd 直写
帧缓冲），不等同真实 D300 硬件时序、自然启动路径或真机行为。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r28_task8_cmd1aa.py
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r28_task8_cmd1aa"
WORK = os.environ.get("D300_R28_WORK", "/home/poohfch/d300work/r28_task8_cmd1aa")

BASE = 0x80000
TBR = 0xFFC00

# ---- 地址常量（R22/R24/R25/R26/R27 继承）----
ENTRY8 = 0x0ACC32
GATE1 = 0x0ACC72
FWD_CALL = 0x0ACC90
PREGATE = 0x0ACC84
PATH_B = 0x0ACD58
V_AD030 = 0x0AD030
CHGPRI_INT = 0x0ACC9A
DISP_CALL = 0x0ACC9C
DISP = 0x0AD112
CMD1 = 0x082572
ISR = 0x0AD28E
WUP8 = 0x0AD394
T8_RX = 0x0AD408
SLP2 = 0x0AD028          # Task8 二次休眠 slp_tsk int 0x40 @0x0AD028
CANWUP = 0x0AD010        # Task8 体内 can_wup int 0x40 @0x0AD010
P_AD700 = 0x0AD700
CODEC = 0x0ACFA0
HELPER_ACEAC = 0x0ACEAC
TX_CLUSTER = 0x0ACEF2
SUCC_A = 0x0825AC
SUCC_B = 0x0825AE
FLG2000 = 0x0825BA
FAIL_BE = 0x0825BE
FLG4000 = 0x0825D4
MEMCPY_STB = 0x0AD716
ISR_STB = 0x0AD2B0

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
PROTO = 0x4184A
PROTO2 = 0x4184C
PROTO3 = 0x41844
RXBUF = 0x41952
RXBUF_LEN = 16

TARGETS = {
    ENTRY8: "entry8", GATE1: "gate1", FWD_CALL: "fwd_call", PREGATE: "pregate",
    PATH_B: "path_b", V_AD030: "v_ad030", CHGPRI_INT: "chgpri_int",
    DISP_CALL: "disp_call", DISP: "disp", CMD1: "cmd1", ISR: "u3_isr",
    WUP8: "wup8", T8_RX: "t8_rx", SLP2: "slp2", CANWUP: "canwup",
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


def rmw_mask(mn, u4):
    """位操作掩码（对照 qemu-fr/target/fr/insns-impl.c fr_bit_rmw）。"""
    if mn in ("borl", "beorl", "btstl"):
        return u4 & 0x0F
    if mn in ("borh", "beorh", "btsth"):
        return (u4 << 4) & 0xFF
    if mn == "bandl":
        return u4 | 0xF0          # 保留位（清位掩码取反口径另记）
    if mn == "bandh":
        return (u4 << 4) | 0x0F
    return None


def bits_of(mask):
    return [b for b in range(8) if mask & (1 << b)]


def static_census():
    fw, ins = decode_fw(FWA)
    props = load_props()

    # 1) cmd1 handler / 校验段 / ISR / memcpy / TX 组帧 / Task8 体 逐条反汇编
    handler_seg = seg_decode(ins, CMD1, 0x0825DC)
    validator_seg = seg_decode(ins, V_AD030, DISP)
    isr_seg = seg_decode(ins, ISR, 0x0AD360)
    memcpy_seg = seg_decode(ins, P_AD700, 0x0AD726)
    tx_seg = seg_decode(ins, TX_CLUSTER, 0x0ACFA0)
    task8_seg = seg_decode(ins, 0x0ACFEA, 0x0AD030)
    helper_seg = seg_decode(ins, HELPER_ACEAC, 0x0ACEF2)

    # 2) 全镜像 0xAA 立即数站点（ldi:8 / ldi:20 / cmp 立即数）
    aa_sites = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i8", v.get("i20", v.get("i32")))
        if imm == 0xAA:
            aa_sites.append({"pc": "0x%06X" % pc, "mn": mn,
                             "v": {k: x for k, x in v.items()},
                             "ctx": classify_site(ins, i)})
    # 原始字节 0xAAAAAA 连续三字节普查
    aa_raw = ["0x%06X" % (BASE + i) for i in range(len(fw) - 2)
              if fw[i] == 0xAA and fw[i + 1] == 0xAA and fw[i + 2] == 0xAA]

    # 3) 帧区位图 0x41A56/57 立即数站点普查（RMW/测试/读/写分类）
    bitmap = {"0x41A56": [], "0x41A57": []}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm not in (0x41A56, 0x41A57):
            continue
        site = classify_site(ins, i)
        u4 = v.get("u4")
        mask = rmw_mask(mn, u4) if u4 is not None else None
        kind = None
        if mn in ("borl", "borh"):
            kind = "set"
        elif mn in ("bandl", "bandh"):
            kind = "clear(keep-mask)"
        elif mn in ("btstl", "btsth"):
            kind = "test"
        elif mn in WRITE_MN:
            kind = "store"
        elif mn in READ_MN:
            kind = "read"
        entry = {"pc": "0x%06X" % pc, "mn": mn, "ri": v.get("ri"),
                 "u4": u4, "mask": ("0x%02X" % mask) if mask is not None else None,
                 "bits": bits_of(mask) if mask is not None else None,
                 "kind": kind,
                 "writes": site["writes"], "reads": site["reads"],
                 "rmw": site["rmw"], "tests": site["tests"]}
        bitmap["0x%X" % imm].append(entry)

    # 3b) 位级汇总：bit1(0x02)/bit2(0x04)/bit5(0x20) 置位/清位/测试站点
    def _blank():
        return {k: [] for k in ("bit1_set", "bit1_clear", "bit1_test",
                                "bit2_set", "bit2_clear", "bit2_test",
                                "bit5_set", "bit5_clear", "bit5_test")}
    bit_summary = {"0x41A56": _blank(), "0x41A57": _blank()}
    for byte, sites in bitmap.items():
        for e in sites:
            for r in e["rmw"]:
                mask = int(r["mask"], 16) if r["mask"] else 0
                if r["mn"] in ("borl", "borh"):
                    for bit, key in ((1, "bit1"), (2, "bit2"), (5, "bit5")):
                        if mask & (1 << bit):
                            bit_summary[byte][key + "_set"].append(r["pc"])
                elif r["mn"] in ("bandl", "bandh"):
                    cleared = mask ^ 0xFF
                    for bit, key in ((1, "bit1"), (2, "bit2"), (5, "bit5")):
                        if cleared & (1 << bit):
                            bit_summary[byte][key + "_clear"].append(r["pc"])
            for t in e["tests"]:
                mask = int(t["mask"], 16) if t["mask"] else 0
                for bit, key in ((1, "bit1"), (2, "bit2"), (5, "bit5")):
                    if mask & (1 << bit):
                        bit_summary[byte][key + "_test"].append(t["pc"])

    # 4) 派发器直接调用者 / 命令表 16 项
    callers = [pc for pc, mn, v, _ in ins
               if mn in ("call", "call:d") and call_target(pc, v) == DISP]
    cmd_table = []
    for i in range(16):
        off = CMDTBL - BASE + i * 12
        b = fw[off:off + 12]
        cmd_table.append({"idx": i, "b1": b[1], "b3": b[3],
                          "p1": "0x%08X" % struct.unpack(">I", b[4:8])[0],
                          "p2": "0x%08X" % struct.unpack(">I", b[8:12])[0],
                          "hex": b.hex(" ")})

    # 5) Task8 簇内 svc（int 0x40）登记：r12 立即数 → properties 名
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

    # 6) RX 缓冲 0x41952 / 帧缓冲 0x41A66 直接立即数站点复核
    fb_targets = {0x41A66: [], 0x41A67: [], 0x41A68: [], 0x41952: [],
                  0x41953: [], 0x41954: [], 0x41955: []}
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm in fb_targets:
            fb_targets[imm].append(classify_site(ins, i))

    return {
        "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
        "props_loaded": len(props),
        "handler_seg": handler_seg,
        "validator_seg": validator_seg,
        "isr_seg": isr_seg,
        "memcpy_seg": memcpy_seg,
        "tx_seg": tx_seg,
        "task8_seg": task8_seg,
        "helper_seg": helper_seg,
        "aa_sites": aa_sites,
        "aa_raw": aa_raw,
        "bitmap": bitmap,
        "bitmap_bits": bit_summary,
        "dispatcher": {"entry": "0x%06X" % DISP,
                       "direct_callers": ["0x%06X" % x for x in callers]},
        "cmd_table": cmd_table,
        "svc_in_task8": svc_hits,
        "frame_sites": {("0x%X" % k): [w for s in v for w in s["writes"]]
                        for k, v in fb_targets.items()},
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
               poke_on_pc=None, poke_set=None, poke_max=1, live_cmd=None,
               frame_spacing=1.2):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r28_%s_" % tag, dir=WORK)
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

        if live_path and live_cmd and live_cmd.get("write"):
            time.sleep(1.0)
            with open(live_path, "w", encoding="utf-8") as f:
                f.write("# r28 反事实：帧头置 AA AA AA\n")
                f.write("\n".join(live_cmd["write"]) + "\n")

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

        tcb8 = rd_range(TCB8, 0x30)
        tcb1 = rd_range(TCB1, 0x30)
        flag9 = rd_range(FLAG9, 16)
        frame = rd_range(FRAME, FRAME_LEN)
        proto = rd_range(PROTO, 12)
        rxbuf = rd_range(RXBUF, RXBUF_LEN)
        bitmap = rd_range(FRAME, 2)
        stack8 = rd_range(STACK8, 0x40)
        cmd_entry = rd_range(CMDTBL + 12, 12)
        mirror = rd_range(MIRROR, 3)
        hand_words = []
        for i in range(25):
            w = struct.unpack(">I", bytes(rd_range(HANDTBL + i * 4, 4)))[0]
            hand_words.append("0x%08X" % w)

        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        m2 = re.search(r"SSP=([0-9a-fA-F]+)", rr)
        result["mem"] = {
            "curr_tcb": "0x%08X" % struct.unpack(">I", g.read(CURR_TCB, 4))[0],
            "tcb8": ["%02X" % b for b in tcb8],
            "tcb8_state": "0x%08X" % struct.unpack(">I", bytes(tcb8[8:12]))[0],
            "tcb8_sp": "0x%08X" % struct.unpack(">I", bytes(tcb8[24:28]))[0],
            "tcb1": ["%02X" % b for b in tcb1],
            "tcb1_state": "0x%08X" % struct.unpack(">I", bytes(tcb1[8:12]))[0],
            "tcb1_wait_mask": "0x%08X" % struct.unpack(">I", bytes(tcb1[12:16]))[0],
            "flag9": bytes(flag9).hex(),
            "flag9_value": "0x%08X" % struct.unpack(">I", bytes(flag9[8:12]))[0],
            "frame": bytes(frame).hex(),
            "bitmap": bytes(bitmap).hex(),
            "proto": bytes(proto).hex(),
            "rxbuf": bytes(rxbuf).hex(),
            "cmd_byte": "0x%02X" % frame[CMD_BYTE - FRAME],
            "fb_header": bytes(frame[FB66 - FRAME:FB66 - FRAME + 3]).hex(),
            "cmd_entry1": bytes(cmd_entry).hex(),
            "mirror_3F8FB": bytes(mirror).hex(),
            "handler_table": hand_words,
            "handler_nonnull": sum(1 for w in hand_words if w != "0x00000000"),
            "stack8_nonzero": sum(1 for b in stack8 if b),
            "pc_final": ("0x%06X" % int(m.group(1), 16)) if m else None,
            "ssp": ("0x%06X" % int(m2.group(1), 16)) if m2 else None,
        }
        result["stopped_by"] = stopped_by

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
             "stop=%s sent=u1:%d/u3:%d steps=%d truncated=%s accepts=%s"
             % (stopped_by, sent_flags["u1"], sent_flags["u3"], total,
                result["trace"]["truncated"], dict(accepts)))
        info("case_%s" % tag,
             "tcb8 state=%s sp=%s bitmap=%s proto=%s rxbuf=%s frame=%s"
             % (result["mem"]["tcb8_state"], result["mem"]["tcb8_sp"],
                result["mem"]["bitmap"], result["mem"]["proto"],
                result["mem"]["rxbuf"], result["mem"]["frame"]))
        info("case_%s" % tag, "key counts=%s" % json.dumps(
            {k: counts.get(k, 0) for k in
             ("entry8", "gate1", "fwd_call", "v_ad030", "disp", "cmd1",
              "succ_a", "succ_b", "flg2000", "fail_be", "flg4000",
              "u3_isr", "wup8", "slp2", "canwup", "t8_rx", "path_b")},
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
    ap.add_argument("--keep", action="store_true", help="保留大 trace（调试用）")
    args = ap.parse_args()
    if args.keep:
        os.environ["D300_R28_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言：cmd1 handler 全解码 ----
    h = census["handler_seg"]
    e = ins_at(h, 0x082574)
    check("static: handler r8=0x3F0EA（命令状态字 A）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x3F0EA",
          "got=%s" % e)
    e = ins_at(h, 0x082578)
    check("static: handler r10=0x3F5D4（命令状态字 B）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x3F5D4",
          "got=%s" % e)
    e = ins_at(h, 0x082586)
    check("static: handler r9=0x41A66（帧缓冲基址）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x41A66",
          "got=%s" % e)
    e = ins_at(h, 0x08258E)
    check("static: handler call r12=0x81858（注册/状态回调链）",
          e is not None and e["mn"] == "call" and e["v"].get("ri") == 12,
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
          e is not None and e["mn"] == "borl" and e["v"].get("u4") == 8,
          "got=%s" % e)
    e = ins_at(h, SUCC_B)
    check("static: 成功路径 0x0825AE borh #8 r10",
          e is not None and e["mn"] == "borh" and e["v"].get("u4") == 8,
          "got=%s" % e)
    e = ins_at(h, FLG2000)
    check("static: 成功 set_flg(9,0x2000) 站点 0x0825BA int 0x40",
          e is not None and e["mn"] == "int" and e["v"].get("u8") == 0x40,
          "got=%s" % e)
    e = ins_at(h, 0x0825C0)
    check("static: 失败块 r12=0x3F160（idx1 handler 槽）",
          e is not None and e["mn"] == "ldi:20" and e["imm"] == "0x3F160",
          "got=%s" % e)
    e = ins_at(h, 0x0825C4)
    check("static: 失败块 0x0825C4 st r0,[r12]（清槽写）",
          e is not None and e["mn"] == "st" and e["v"].get("rj") == 12,
          "got=%s" % e)
    e = ins_at(h, 0x0825C6)
    check("static: 失败块 bandl #7 r8（清低半字节 bit0/1/2）",
          e is not None and e["mn"] == "bandl" and e["v"].get("u4") == 7,
          "got=%s" % e)
    e = ins_at(h, 0x0825C8)
    check("static: 失败块 bandh #7 r10（清高半字节 bit0/1/2）",
          e is not None and e["mn"] == "bandh" and e["v"].get("u4") == 7,
          "got=%s" % e)
    e = ins_at(h, FLG4000)
    check("static: 失败 set_flg(9,0x4000) 站点 0x0825D4 int 0x40",
          e is not None and e["mn"] == "int" and e["v"].get("u8") == 0x40,
          "got=%s" % e)
    e = ins_at(h, 0x0825DA)
    check("static: handler 出口 ret（0x0825D6 ldr1/ldm1/ret）",
          e is not None and e["mn"] == "ret", "got=%s" % e)

    cmd1 = next(c for c in census["cmd_table"] if c["idx"] == 1)
    check("static: 命令表 cmd1 b1=0x03 b3=0x01 p1=0x3F8FB p2=0x41A66",
          cmd1["b1"] == 0x03 and cmd1["b3"] == 0x01 and
          cmd1["p1"] == "0x0003F8FB" and cmd1["p2"] == "0x00041A66",
          "got=%s" % cmd1)

    v = census["validator_seg"]
    e = ins_at(v, 0x0AD0A2)
    check("static: 校验段 0x0AD0A2 call:d 0x0AD700（载荷拷贝）",
          e is not None and e["mn"] == "call:d" and e["target"] == "0x0AD700",
          "got=%s" % e)
    m = census["memcpy_seg"]
    e = ins_at(m, MEMCPY_STB)
    check("static: 0x0AD700 循环体 stb r1,[r4]（逐字节拷贝）",
          e is not None and e["mn"] == "stb", "got=%s" % e)

    isr = census["isr_seg"]
    e = ins_at(isr, ISR_STB)
    check("static: U3 ISR stb 写 RX 缓冲（0x41952 索引）",
          e is not None and e["mn"] == "stb", "got=%s" % e)

    # ---- 静态断言：0xAA 站点普查 ----
    aa = census["aa_sites"]
    check("static: 全镜像 0xAA 立即数站点总数=9（3 处 handler 比较 + 6 处无关缓冲）",
          len(aa) == 9, "n=%d" % len(aa))
    aa_in_handler = [s["pc"] for s in aa if 0x082572 <= int(s["pc"], 16) < 0x0825DC]
    check("static: handler 内 3 处 ldi:8 r1,0xAA 比较站点",
          len(aa_in_handler) == 3, "sites=%s" % aa_in_handler)
    fb_writers = census["frame_sites"]
    hit = [w for w in fb_writers.get("0x41A66", []) + fb_writers.get("0x41952", [])]
    check("static: 0x41A66/0x41952 无立即数直接存储站点", len(hit) == 0,
          "writers=%s" % hit)
    info("static", "0xAA 其它 6 处站点目标缓冲（非 0x41A66/0x41952/0x3F8FB）：%s"
         % json.dumps([{"pc": s["pc"], "mn": s["mn"],
                        "writes": s["ctx"]["writes"]} for s in aa
                       if s["pc"] not in aa_in_handler], ensure_ascii=False))
    info("static", "原始字节 0xAAAAAA 连续三字节命中：%s" % census["aa_raw"])

    # ---- 静态断言：位图写者站点 ----
    bmap = census["bitmap"]
    ace = census["helper_seg"]
    e = ins_at(ace, 0x0ACEDA)
    check("static: helper 0x0ACEAC @0x0ACEDA borl #0xA 置 0x41A56 bit1/bit3",
          e is not None and e["mn"] == "borl" and e["v"].get("u4") == 0xA,
          "got=%s" % e)
    info("static", "0x41A56 站点数=%d；0x41A57 站点数=%d"
         % (len(bmap["0x41A56"]), len(bmap["0x41A57"])))

    # ---- 静态断言：Task8 休眠/唤醒 svc 登记 ----
    svc = census["svc_in_task8"]
    check("static: Task8 簇内含 slp_tsk(0xDA) / wup_tsk(0xD9) / can_wup(0xD8) 登记",
          "0xDA" in svc and "0xD9" in svc and "0xD8" in svc,
          "svc=%s" % list(svc.keys()))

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
                 PATH_B, SLP2, WUP8]

    # 1) 负对照：full 基线，单帧，闸门仍挡住
    cases["baseline"] = parse_case(
        "baseline", full, duration=0.0, trace_limit=36_000_000,
        u3_frames=[[0x01, 0x00, 0xFE]],
        stop_pcs=[ISR, GATE1, 0x08231A])

    # 2) 放行例 + 多帧：poke 清位后补发第 2/3 帧，观察是否再次受理
    cases["pregate_2f"] = parse_case(
        "pregate_2f", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, poke_on_pc=PREGATE, poke_set="0x41A56:!800",
        poke_max=1, frame_spacing=1.4)

    # 3) 反事实 + 多帧：live-cmd 直写 AA AA AA；补发第 2/3 帧
    cases["cf_aa_2f"] = parse_case(
        "cf_aa_2f", full, duration=5.0, trace_limit=40_000_000,
        u3_frames=[[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]],
        stop_pcs=STOP_MAIN, poke_on_pc=PREGATE, poke_set="0x41A56:!800",
        poke_max=1, frame_spacing=1.4,
        live_cmd={"pc": CMD1,
                  "write": ["W8 41A66 AA", "W8 41A67 AA", "W8 41A68 AA"]})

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

    # ---- 动态断言：放行多帧例 ----
    pg = cases["pregate_2f"]
    check("pregate_2f: trace 未截断", pg["trace"]["truncated"] is False,
          "steps=%d" % pg["trace"]["total_steps"])
    poke = pg["log"]["poke"]
    check("pregate_2f: poke 在 0x0ACC84 触发并改写位图",
          poke["changed"] >= 1 and poke["pc"] == "0x0ACC84",
          "poke=%s" % json.dumps(poke, ensure_ascii=False))
    pc = pg["trace"]["counts"]
    for lab in ("v_ad030", "disp", "cmd1"):
        check("pregate_2f: 放行后 %s 命中" % lab, pc.get(lab, 0) >= 1,
              "n=%d" % pc.get(lab, 0))
    check("pregate_2f: 自然帧头 FE 00 00 走失败块 fail_be/flg4000",
          pc.get("fail_be", 0) >= 1 and pc.get("flg4000", 0) >= 1,
          "counts=%s" % pc)
    info("pregate_2f", "多帧后快照：proto=%s rxbuf=%s bitmap=%s tcb8_state=%s"
         % (pg["mem"]["proto"], pg["mem"]["rxbuf"], pg["mem"]["bitmap"],
            pg["mem"]["tcb8_state"]))
    info("pregate_2f", "受理向量=%s；wup8=%d slp2=%d u3_isr=%d"
         % (json.dumps(pg["log"]["accepts"], ensure_ascii=False),
            pc.get("wup8", 0), pc.get("slp2", 0), pc.get("u3_isr", 0)))

    # ---- 动态反事实：cf_aa_2f（诊断反事实，结论限定）----
    cf = cases["cf_aa_2f"]
    check("cf_aa_2f: trace 未截断（反事实用例）", cf["trace"]["truncated"] is False,
          "steps=%d" % cf["trace"]["total_steps"])
    cpc = cf["trace"]["counts"]
    check("cf_aa_2f: 反事实帧头 AA AA AA 下成功路径 0x0825AC 命中",
          cpc.get("succ_a", 0) >= 1, "n=%d" % cpc.get("succ_a", 0))
    check("cf_aa_2f: 反事实下 set_flg(9,0x2000) 站点命中",
          cpc.get("flg2000", 0) >= 1, "n=%d" % cpc.get("flg2000", 0))
    info("cf_aa_2f", "成败站点：succ_a=%d succ_b=%d flg2000=%d fail_be=%d flg4000=%d"
         % (cpc.get("succ_a", 0), cpc.get("succ_b", 0), cpc.get("flg2000", 0),
            cpc.get("fail_be", 0), cpc.get("flg4000", 0)))
    info("cf_aa_2f", "多帧后快照：proto=%s rxbuf=%s bitmap=%s tcb8_state=%s"
         % (cf["mem"]["proto"], cf["mem"]["rxbuf"], cf["mem"]["bitmap"],
            cf["mem"]["tcb8_state"]))
    info("cf_aa_2f", "受理向量=%s；wup8=%d slp2=%d u3_isr=%d live=%s"
         % (json.dumps(cf["log"]["accepts"], ensure_ascii=False),
            cpc.get("wup8", 0), cpc.get("slp2", 0), cpc.get("u3_isr", 0),
            len(cf["log"]["live_msgs"])))

    info("boundary", "poke 通道只能 OR/清 16b 字；AA AA AA 反事实经 live-cmd-file "
         "W8 直写帧缓冲，属诊断反事实，不等同自然完成或真机行为")
    info("boundary", "所有动态结论均来自 QEMU 诊断激励/内存反事实（RLT50 替身/"
         "TICK2 vec 0x13/手工 UART 帧/poke 直改 RAM/live-cmd 直写帧缓冲），"
         "不等同真实硬件、自然启动或真机")

    out = {
        "meta": {
            "probe": "probe_r28_task8_cmd1aa.py",
            "round": 28,
            "fw": census["fw"], "base": BASE, "tbr": TBR,
            "keep_trace": os.environ.get("D300_R28_KEEP", "0") == "1",
            "note": "诊断激励/内存反事实下的 QEMU 仿真结论；不等同真实硬件或自然启动",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS)},
        "infos": INFOS,
    }
    out_path = ART / "r28_task8_cmd1aa.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R28_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
