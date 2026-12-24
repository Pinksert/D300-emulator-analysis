#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r22_flag4_560.py — R22-C：Task6 `[0x560]`/低 4K 端口外设身份与触发向量
静态对照（oracle 器件表 / 模型 MMIO 与 IRQ / B 固件交叉）+ 动态只读短窗口复核
（KNOWN_ISSUES §1.1 Task6 段；R21-B `results/analysis/r21_flag4_560.md` 的遗留项）。

本轮只做本工作包，不改 C/H、不 rebuild、不跑 gate_all；动态为 GDB 只读快照 +
D300_WATCH 只读观测，不写 RAM 伪造自然事件、不注入 STUB 中断（自然组 base /
xfer_on 两组；trace 上限 24M，截断即 FAIL）。

静态口径：
  a) oracle `emu/frbox/` 器件基址普查：确认 `dev_ctrl40.py` 的 `0x40000000` 是
     高位窗口、与低 4K 端口 `0x40` 同名巧合；DirectPage(0x0000-0x0FFF) 仅挂
     timer 0x10-0x18 / serial 0x60-0x68，候选低端口无 oracle 器件。
  b) A 侧已手工反汇编站点逐点译码复核（cb_SH/cb25/cb11/cb12 ×2/init ×2），
     登记端口、读写宽度、RMW 位操作与所属回调/槽位。
  c) 模型 `qemu-fr/hw/fr/*.c` MMIO 基址与字面量 IRQ 向量普查：候选低端口无 IO
     覆盖；A 侧模型不请求 vec 0x11/0x12/0x25/0x26。
  d) B 固件 `data/B3000112.bin`（基址 0x40000）交叉：0x5xx 直接页外设块在
     B 侧无立即数引用；低端口 0x56/0xBE 仅在 B 段一处同构例程内出现。

用法：
    python3 -u qemu-fr/tools/probe_r22_flag4_560.py [--extra-secs 1.0]

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件/探针异常。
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
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))

QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000112.bin")
ORACLE_DIR = os.path.join(REPO, "emu", "frbox")
MODEL_DIR = os.path.join(REPO, "qemu-fr", "hw", "fr")
ART = os.path.join(REPO, "results", "analysis", "artifacts", "r22_flag4_560")
WORKDIR = "/home/poohfch/d300work/r22_c"

BASE_A = 0x80000
TBR_A = 0xFFC00
FW_END = BASE_A + 0x80002

BLOCK_LO, BLOCK_HI = 0x550, 0x57F
BLOCK_LEN = BLOCK_HI - BLOCK_LO + 1

# 低 4K / 0x5xx 候选端口（R20/R21 已列 + 本轮反汇编新登记 0x43/0x561/0x562/0x563）
CANDIDATES = [0x06, 0x40, 0x41, 0x43, 0x56, 0x57, 0xB0, 0xB1, 0xBE,
              0x560, 0x561, 0x562, 0x563, 0x570, 0x572, 0x576,
              0x590, 0x592, 0x595]
# oracle DirectPage 已挂载的子器件区间
DP_CHILDREN_KNOWN = {0x10: "timer", 0x60: "serial"}

TRACE_LIMIT = 24_000_000
PAIRS = 7
INTERVAL = 0.20

PASS = 0
FAIL = 0
INFOS = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS %s %s" % (name, detail))
    else:
        FAIL += 1
        print("FAIL %s %s" % (name, detail))


def info(name, detail):
    INFOS.append({"name": name, "detail": str(detail)})
    print("INFO %s %s" % (name, detail))


# ---------------------------------------------------------------------------
# 静态反汇编侧
# ---------------------------------------------------------------------------

def load_pkl(path):
    if not os.path.isfile(path):
        return None
    import pickle
    with open(path, "rb") as f:
        return pickle.load(f)


def mem_role(v):
    op1, op2 = v.get("op1"), v.get("op2")
    if op1 == 0:
        if op2 in (4, 5, 6):
            return ("rj", "ld-abs")
        if op2 in (0, 1, 2):
            return ("rj", "ld-r13")
    elif op1 == 1:
        if op2 in (4, 5, 6):
            return ("rj", "st-abs")
        if op2 in (0, 1, 2):
            return ("rj", "st-r13")
    elif op1 == 8 and op2 in (0, 1, 8, 9):
        return ("ri", "rmw")
    elif op1 == 9 and op2 in (0, 1, 8, 9, 0xC, 0xD, 0xE):
        return ("ri", "rmw")
    return None


def load_a_ins():
    pkl = os.environ.get("INS_A_PKL") or "/home/poohfch/d300work/ins_A.pkl"
    return load_pkl(pkl)


def load_b_ins():
    pkl = os.path.join(WORKDIR, "ins_B.pkl")
    ins = load_pkl(pkl)
    if ins is not None:
        return ins
    if not os.path.isfile(FWB):
        info("fw_b", "B 固件缺失，跳过 B 侧交叉")
        return None
    sys.path.insert(0, os.path.join(REPO, "emu"))
    from fr_emu import TABLE
    data = open(FWB, "rb").read()
    out = []
    pc = 0x40000
    end = pc + len(data)
    while pc < end - 1:
        r = TABLE.decode(data, pc - 0x40000)
        if r is None:
            out.append((pc, "??", 2, {}))
            pc += 2
            continue
        mn, _, v, nb, _ = r
        out.append((pc, mn, nb, v))
        pc += nb
    os.makedirs(WORKDIR, exist_ok=True)
    import pickle
    with open(pkl, "wb") as f:
        pickle.dump(out, f)
    return out


def oracle_census():
    """扫描 emu/frbox/*.py：器件基址常量与 DirectPage 子区间挂载。"""
    out = {"base_consts": {}, "dp_children": []}
    base_re = re.compile(r"BASE\s*=\s*0x([0-9A-Fa-f]+)")
    for fn in sorted(os.listdir(ORACLE_DIR)):
        if not fn.endswith(".py"):
            continue
        src = open(os.path.join(ORACLE_DIR, fn), encoding="utf-8",
                   errors="replace").read()
        for m in base_re.finditer(src):
            out["base_consts"].setdefault(fn, []).append(
                "0x%s" % m.group(1).upper())
    mp = os.path.join(ORACLE_DIR, "machine.py")
    if os.path.isfile(mp):
        msrc = open(mp, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r"dp\.attach\((0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+),\s*self\.(\w+)", msrc):
            out["dp_children"].append(
                {"lo": m.group(1).upper(), "hi": m.group(2).upper(),
                 "dev": m.group(3)})
    return out


# 已手工反汇编复核的 A 侧站点：(入口, pc, 期望助记, 期望角色, 期望端口)。
# 端口由入口起的寄存器别名跟踪解析；角色 rmw=位操作 RMW，ld/st-abs=绝对寄存器间址。
VERIFIED_SITES = [
    # cb_SH 入口 0xA92E8（槽 0x3F0E4 状态机回调）
    (0xA92E8, 0xA9300, "bandl", "rmw", 0x41),
    (0xA92E8, 0xA9306, "bandl", "rmw", 0x40),
    (0xA92E8, 0xA930C, "bandh", "rmw", 0xB1),
    (0xA92E8, 0xA9312, "bandl", "rmw", 0xB1),
    (0xA92E8, 0xA9322, "lduh", "ld-abs", 0xBE),
    (0xA92E8, 0xA9330, "borh", "rmw", 0xB1),
    (0xA92E8, 0xA9336, "borl", "rmw", 0xB1),
    (0xA92E8, 0xA9338, "lduh", "ld-abs", 0xBE),
    (0xA92E8, 0xA933A, "lduh", "ld-abs", 0xBE),
    (0xA92E8, 0xA9348, "lduh", "ld-abs", 0xBE),
    (0xA92E8, 0xA935A, "btstl", "rmw", 0x06),
    (0xA92E8, 0xA9362, "bandl", "rmw", 0x41),
    (0xA92E8, 0xA9368, "borh", "rmw", 0x562),
    (0xA92E8, 0xA936E, "borl", "rmw", 0x562),
    (0xA92E8, 0xA9374, "borl", "rmw", 0x562),
    (0xA92E8, 0xA938E, "bandh", "rmw", 0xB1),
    (0xA92E8, 0xA9392, "bandl", "rmw", 0xB1),
    # cb25 入口 0xA93AE（槽 0x3F07C = vec 0x25）
    (0xA93AE, 0xA93D4, "bandh", "rmw", 0xB1),
    (0xA93AE, 0xA93DA, "bandl", "rmw", 0xB1),
    (0xA93AE, 0xA93E2, "ldub", "ld", 0x560),
    (0xA93AE, 0xA93E8, "stb", "st", 0x560),
    (0xA93AE, 0xA93EA, "btstl", "rmw", 0x560),
    (0xA93AE, 0xA93EE, "borh", "rmw", 0x560),
    (0xA93AE, 0xA941C, "borl", "rmw", 0x41),
    # cb11 入口 0xA9560（槽 0x3F020 = vec 0x11）
    (0xA9560, 0xA9570, "bandh", "rmw", 0xB1),
    (0xA9560, 0xA9574, "bandl", "rmw", 0xB1),
    (0xA9560, 0xA9582, "bandl", "rmw", 0x41),
    (0xA9560, 0xA959C, "bandl", "rmw", 0x562),
    (0xA9560, 0xA95A2, "bandl", "rmw", 0x562),
    (0xA9560, 0xA95AE, "sth", "st-abs", 0x560),
    (0xA9560, 0xA95BA, "borh", "rmw", 0x562),
    (0xA9560, 0xA95C0, "borl", "rmw", 0x562),
    (0xA9560, 0xA95C4, "borl", "rmw", 0x562),
    # cb12a 入口 0x8E87E（槽 0x3F024 = vec 0x12）
    (0x8E87E, 0x8E890, "btstl", "rmw", 0x06),
    (0x8E87E, 0x8E898, "bandl", "rmw", 0x593),
    (0x8E87E, 0x8E89E, "bandl", "rmw", 0x593),
    (0x8E87E, 0x8E8A2, "bandh", "rmw", 0x595),
    (0x8E87E, 0x8E8A8, "bandl", "rmw", 0x41),
    (0x8E87E, 0x8E8DE, "ldub", "ld", 0x43),
    (0x8E87E, 0x8E8EA, "stb", "st", 0x43),
    # cb12b 入口 0x8E91A（槽 0x3F024 卸载/回退）
    (0x8E91A, 0x8E922, "btstl", "rmw", 0x06),
    (0x8E91A, 0x8E92A, "bandl", "rmw", 0x593),
    (0x8E91A, 0x8E930, "bandl", "rmw", 0x593),
    (0x8E91A, 0x8E934, "bandh", "rmw", 0x595),
    (0x8E91A, 0x8E93A, "bandl", "rmw", 0x41),
    # init 0xA81A6（vec 0x11/0x25 槽位登记）
    (0xA81A6, 0xA81CC, "bandl", "rmw", 0x562),
    (0xA81A6, 0xA81D2, "bandl", "rmw", 0x562),
    (0xA81A6, 0xA81D8, "bandh", "rmw", 0x562),
    (0xA81A6, 0xA81DE, "bandl", "rmw", 0x562),
    (0xA81A6, 0xA81E4, "borh", "rmw", 0x562),
    (0xA81A6, 0xA81EA, "ldub", "ld", 0x563),
    (0xA81A6, 0xA81F8, "stb", "st", 0x563),
    (0xA81A6, 0xA81FE, "bandl", "rmw", 0x563),
    (0xA81A6, 0xA8204, "bandl", "rmw", 0x563),
    (0xA81A6, 0xA820A, "borl", "rmw", 0x563),
    (0xA81A6, 0xA8210, "borl", "rmw", 0x563),
    (0xA81A6, 0xA822E, "stb", "st", 0x560),
    (0xA81A6, 0xA8248, "bandl", "rmw", 0x41),
    (0xA81A6, 0xA8262, "borl", "rmw", 0x43),
    # init 0xA8270（卸载/状态机复位）
    (0xA8270, 0xA8290, "bandh", "rmw", 0xB1),
    (0xA8270, 0xA8296, "bandh", "rmw", 0xB1),
    (0xA8270, 0xA829A, "bandl", "rmw", 0xB1),
    (0xA8270, 0xA82A2, "bandl", "rmw", 0x41),
    (0xA8270, 0xA82A8, "bandl", "rmw", 0x40),
    (0xA8270, 0xA82B4, "stb", "st", 0x560),
    (0xA8270, 0xA82BA, "borh", "rmw", 0x562),
]


def verify_sites(ins):
    """逐站点复核：助记必须一致；端口由入口起的别名跟踪在站点处快照解析。"""
    idx = {t[0]: i for i, t in enumerate(ins)}
    rows, bad = [], []
    by_entry = {}
    for entry, pc, mn, role, port in VERIFIED_SITES:
        by_entry.setdefault(entry, []).append((pc, mn, role, port))
    for entry, targets in by_entry.items():
        start = idx[entry]
        reg = {}
        end = min(len(ins), start + 0x300 // 2)
        target_pc = {tup[0]: tup[1:] for tup in targets}
        ti = start
        for k in range(start, end):
            pc, mn, _, v = ins[k]
            ri, rj = v.get("ri"), v.get("rj")
            if mn in ("ldi:20", "ldi:8", "ldi:32"):
                reg[ri] = v.get("i20", v.get("i8", v.get("i32")))
            elif mn == "mov":
                reg[ri] = reg.get(rj)
            elif mn == "add" and isinstance(v.get("u4"), int):
                reg[ri] = reg[ri] + v["u4"] if isinstance(reg.get(ri), int) else None
            elif mn == "add2":
                reg[ri] = reg[ri] + 2 if isinstance(reg.get(ri), int) else None
            elif mn == "add" and rj is not None:
                reg[ri] = reg[ri] + reg.get(rj) if isinstance(reg.get(ri), int) else None
            if pc in target_pc:
                exp_mn, exp_role, exp_port = target_pc[pc]
                mr = mem_role(v)
                regf = ri if exp_role == "rmw" else rj
                resolved = reg.get(regf)
                mn_ok = mn == exp_mn
                port_ok = (resolved == exp_port) if isinstance(resolved, int) else None
                ok = mn_ok and (port_ok is not False)
                if not ok:
                    bad.append((pc, "mn=%s port=%s" % (mn, port_ok)))
                rows.append({"entry": "0x%06X" % entry, "pc": "0x%06X" % pc,
                             "port": "0x%02X" % exp_port, "mn": mn,
                             "role": mr[1] if mr else None, "u4": v.get("u4"),
                             "resolved": hex(resolved) if isinstance(resolved, int) else None,
                             "ok": ok})
    return rows, bad


def low4k_census(ins, tag):
    """立即数 0x000-0xFFF 的绝对/RMW 访问普查（含寄存器复用误报，仅作上界）。"""
    n = len(ins)
    entry = [0] * n
    last = ins[0][0]
    for i, (pc, mn, _, _) in enumerate(ins):
        if mn in ("stm1", "enter"):
            last = pc
        entry[i] = last
    port = collections.defaultdict(list)
    for i, (pc, mn, nb, v) in enumerate(ins):
        if mn not in ("ldi:20", "ldi:8", "ldi:32"):
            continue
        val = v.get("i20", v.get("i8", v.get("i32")))
        if not isinstance(val, int) or not (0 <= val <= 0xFFF):
            continue
        reg = v.get("ri")
        ent = entry[i]
        for k in range(i, min(n, i + 40)):
            p2, m2, _, v2 = ins[k]
            if p2 > ent + 0x400:
                break
            mr = mem_role(v2)
            if mr and v2.get(mr[0]) == reg and mr[1] in ("ld-abs", "st-abs", "rmw"):
                port[val].append((p2, m2, mr[1]))
    return {"tag": tag,
            "by_port": {"0x%03X" % p: {"sites": len({x[0] for x in rows}),
                                        "rows": len(rows)}
                        for p, rows in sorted(port.items()) if p in CANDIDATES},
            "high5xx": {"0x%03X" % p: len(port.get(p, []))
                        for p in (0x524, 0x534, 0x560, 0x562, 0x570,
                                  0x572, 0x576, 0x582, 0x590, 0x592, 0x595)}}


def model_census():
    bases = set()
    vecs = set()
    per_file = {}
    for fn in sorted(os.listdir(MODEL_DIR)):
        if not fn.endswith(".c"):
            continue
        src = open(os.path.join(MODEL_DIR, fn), encoding="utf-8",
                   errors="replace").read()
        fb = [int(m, 16) for m in re.findall(
            r"memory_region_add_subregion(?:_overlap)?\([^,]+,\s*(0x[0-9a-fA-F]+)",
            src)]
        bases.update(fb)
        fv = set()
        for ln in src.splitlines():
            m = re.search(r"fr_request_irq\([^,]+,\s*0x([0-9A-Fa-f]+)", ln)
            if m:
                fv.add(int(m.group(1), 16))
            m = re.search(r"rx_vec\s*=\s*0x([0-9A-Fa-f]+)", ln)
            if m:
                fv.add(int(m.group(1), 16))
        vecs.update(fv)
        per_file[fn] = {"bases": ["0x%X" % b for b in fb],
                        "vecs": ["0x%X" % v for v in sorted(fv)]}
    return {"bases": sorted("0x%X" % b for b in bases),
            "literal_vecs": sorted("0x%X" % v for v in vecs),
            "by_file": per_file,
            "bases_int": sorted(bases)}


def static_analysis(ins_a, ins_b):
    out = {"oracle": {}, "verified_sites": [], "model": {},
           "census_a": {}, "census_b": {}}

    fwb = open(FWA, "rb").read()
    check("S1_fw_size", len(fwb) == 0x80002, "A len=0x%X" % len(fwb))

    # --- S2 oracle 器件表 ---
    oracle = oracle_census()
    out["oracle"] = oracle
    base_ints = []
    for lst in oracle["base_consts"].values():
        for b in lst:
            base_ints.append(int(b, 16))
    cand_set = set(CANDIDATES)
    oracle_hit = [hex(b) for b in base_ints if b in cand_set]
    check("S2_oracle_no_candidate_base", oracle_hit == [],
          "oracle 基址命中候选=%s" % oracle_hit)
    dp_lo = [int(c["lo"], 16) for c in oracle["dp_children"]]
    dp_hit = [hex(b) for b in cand_set if any(lo <= b < lo + 0x10 for lo in dp_lo)]
    check("S2_dp_child_no_candidate", dp_hit == [],
          "DirectPage 子区间命中候选=%s" % dp_hit)
    info("oracle_bases", "oracle 基址常量=%s" % oracle["base_consts"])
    info("oracle_dp", "DirectPage 子挂载=%s" % oracle["dp_children"])

    # --- S3 dev_ctrl40 命名巧合：0x40000000 是高位窗口，不是端口 0x40 ---
    ctrl40 = os.path.join(ORACLE_DIR, "dev_ctrl40.py")
    csrc = open(ctrl40, encoding="utf-8", errors="replace").read()
    m = re.search(r"BASE\s*=\s*0x([0-9A-Fa-f]+)", csrc)
    ctrl40_base = int(m.group(1), 16) if m else None
    out["oracle"]["ctrl40_base"] = hex(ctrl40_base) if ctrl40_base else None
    check("S3_ctrl40_high_window", ctrl40_base is not None and ctrl40_base > 0x1000,
          "dev_ctrl40 BASE=0x%X（高位窗口，非低 4K 端口 0x40）"
          % (ctrl40_base or 0))

    # --- S4 手工反汇编站点复核 ---
    if ins_a is not None:
        rows, bad = verify_sites(ins_a)
        out["verified_sites"] = rows
        check("S4_verified_sites_decode", len(bad) == 0,
              "不符站点=%s" % bad)
        ok_n = sum(1 for r in rows if r["ok"])
        info("verified_n", "站点复核 %d/%d 一致" % (ok_n, len(rows)))

    # --- S5 模型 MMIO / IRQ 普查 ---
    model = model_census()
    out["model"] = model
    # 已建模器件基址（D592 0x590 簇、AF 0xAF、ADC 0x174、CLZ 0x3F4、
    # XFER 0x524/0x534）属于既有模型，不计入缺口；只检查未建模候选。
    MODELED = {0xAF, 0x174, 0x3F4, 0x524, 0x534, 0x590, 0x592, 0x595,
               0x60, 0x80, 0x90}
    unmodeled = cand_set - MODELED
    overlap = [hex(b) for b in model["bases_int"] if b in unmodeled]
    check("S5_model_no_candidate_region", overlap == [],
          "未建模候选被模型覆盖=%s" % overlap)
    modeled_hit = [hex(b) for b in model["bases_int"] if b in cand_set]
    info("model_modeled_hit", "既有模型覆盖的候选端口=%s" % modeled_hit)
    main_c = os.path.join(MODEL_DIR, "nikon_d300.c")
    msrc = open(main_c, encoding="utf-8", errors="replace").read()
    main_vecs = {int(m, 16) for m in re.findall(
        r"fr_request_irq\([^,]+,\s*0x([0-9A-Fa-f]+)", msrc)}
    wanted = {0x11, 0x12, 0x25, 0x26}
    check("S5_main_no_wanted_vec", not (wanted & main_vecs),
          "nikon_d300.c 字面量 vec=%s" % sorted(hex(v) for v in main_vecs))
    info("model_vec", "全模型字面量 IRQ vec=%s" % model["literal_vecs"])
    info("model_bases", "全模型 MMIO 基址=%s" % model["bases"])

    # --- S6 A 侧低 4K 普查上界 ---
    if ins_a is not None:
        out["census_a"] = low4k_census(ins_a, "A")
        info("census_a", "A 候选端口站点上界=%s" % out["census_a"]["by_port"])

    # --- S7 B 固件交叉 ---
    if ins_b is not None:
        cb = low4k_census(ins_b, "B")
        out["census_b"] = cb
        high5 = cb["high5xx"]
        b_high_hit = [k for k, v in high5.items() if v > 0]
        check("S7_b_no_5xx_directpage", b_high_hit == [],
              "B 侧 0x5xx 直接页块引用=%s" % b_high_hit)
        info("census_b", "B 低端口普查=%s" % cb["by_port"])
    else:
        info("census_b", "B 固件未译码，跳过交叉")

    return out


# ---------------------------------------------------------------------------
# 动态对照（只读快照 + watch 观测）
# ---------------------------------------------------------------------------

TARGETS = [
    ("dispatcher11", 0x0809F0), ("dispatcher12", 0x080A22),
    ("dispatcher25", 0x080DDA), ("dispatcher26", 0x080E02),
    ("cb25", 0xA93AE), ("cb11", 0xA9560), ("cb_SH", 0xA92E8),
    ("cb12_a", 0x8E87E), ("cb12_b", 0x8E91A),
    ("cb26_a", 0x859A0), ("task6_wai", 0xA7FC6),
]
TGT = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]*)"
    r" new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)")

EXTRA_MEM = [0x06, 0x40, 0x41, 0x43, 0x56, 0x57, 0xB0, 0xB1, 0xBE]


def parse_trace(path):
    counts = {lbl: 0 for lbl, _ in TARGETS}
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
                lbl = TGT.get(pc)
                if lbl:
                    counts[lbl] += 1
                    if lbl not in first:
                        first[lbl] = step
    return counts, first, total


def parse_watch(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = WATCH_RE.search(ln)
            if not m:
                continue
            step, addr, size, old, new, pc = m.groups()
            rows.append({"step": int(step), "addr": int(addr, 16),
                         "size": int(size), "old": int(old, 16) if old else None,
                         "new": int(new, 16), "pc": int(pc, 16)})
    return rows


def run_case(tag, extra_secs, env_extra, workdir):
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf
    env_extra = env_extra or {}

    tmp = os.path.join(workdir, tag)
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    sock_path = os.path.join(tmp, "u1.sock")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    watch = os.path.join(tmp, "watch.log")
    port = pnf.free_port()
    payload = bytes([0x55, 0x57]) * PAIRS

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    srv.settimeout(10.0)

    def srv_run():
        c = None
        try:
            c, _ = srv.accept()
            time.sleep(1.2)
            for i in range(PAIRS):
                try:
                    c.sendall(payload[i * 2:i * 2 + 2])
                except (OSError, BrokenPipeError):
                    break
                time.sleep(INTERVAL)
            end = time.time() + extra_secs + 1.0
            while time.time() < end:
                try:
                    c.settimeout(0.1)
                    if not c.recv(256):
                        break
                except socket.timeout:
                    pass
                except (OSError, BrokenPipeError):
                    break
        except Exception as exc:
            info("srv", "%s: %s" % (tag, exc))
        finally:
            try:
                if c is not None:
                    c.close()
            except OSError:
                pass
            srv.close()

    threading.Thread(target=srv_run, daemon=True).start()

    base_kw = dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path,
        D300_A_D592="1", D300_A_AF="1")
    base_kw.update(env_extra)
    env = pnf.base_env(**base_kw)
    # 双窗口：低 4K 候选字节 0x40..0xFE；0x550..0x57F（含 0x560/0x562/0x570）
    env["D300_WATCH"] = "0x40,0x550"
    env["D300_WATCH_LEN"] = "0xBF"
    env["D300_WATCH_LOG"] = watch

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    g = None
    try:
        g = pnf.Gdb(port)
        g.cont()
        time.sleep(1.2 + PAIRS * INTERVAL + extra_secs)
        g.interrupt()
        time.sleep(0.15)

        def words(addr, n):
            return list(struct.unpack(">%dI" % n, g.read(addr, n * 4)))

        block = list(g.read(BLOCK_LO, BLOCK_LEN))
        b0560 = block[0x560 - BLOCK_LO]
        slots = {h: words(a, 1)[0] for h, a in
                 (("3F020", 0x3F020), ("3F024", 0x3F024), ("3F07C", 0x3F07C),
                  ("3F080", 0x3F080), ("3F0E4", 0x3F0E4))}
        t6 = words(0x045AD8, 8)
        pat4 = words(0x45C70, 1)[0]
        extra = {hex(a): g.read(a, 1)[0] for a in EXTRA_MEM}

        counts, first, steps = parse_trace(trace)
        for lbl, cnt in counts.items():
            if cnt:
                info("hit", "%s %s %d(first=%s)" % (tag, lbl, cnt, first.get(lbl)))

        lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        accepts = {}
        for ln in lines:
            am = ACCEPT_RE.search(ln)
            if am:
                v = am.group(1).upper()
                accepts[v] = accepts.get(v, 0) + 1
        info("accepts", "%s accepts=%s" % (tag, accepts))

        watch_rows = parse_watch(watch)
        w560 = [r for r in watch_rows if r["addr"] == 0x560]
        w560_pcs = sorted({hex(r["pc"]) for r in w560})
        w560_bit3 = [hex(r["pc"]) for r in w560 if r["new"] & 0x08]
        w_by_addr = collections.Counter(hex(r["addr"]) for r in watch_rows)
        w_cand = {hex(c): w_by_addr.get(hex(c), 0) for c in CANDIDATES}
        info("watch", "%s W 事件 %d 笔；0x560 %d 笔，写者 PC=%s；bit3 置位=%d；"
                      "候选写计数=%s"
             % (tag, len(watch_rows), len(w560), w560_pcs, len(w560_bit3), w_cand))

        pc_final = pf.Hmp(mon).pc()
        info("final", "%s PC=%s" % (tag, hex(pc_final) if pc_final is not None else None))
        info("snapshot", "%s 0x560=0x%02X slots=%s pat4=0x%08X"
             % (tag, b0560, {k: "0x%06X" % v for k, v in slots.items()}, pat4))

        return {
            "case": tag, "qemu": QEMU, "env_extra": env_extra,
            "final_pc": ("0x%06X" % pc_final) if pc_final is not None else None,
            "mem": {
                "block_550_57f": ["%02X" % b for b in block],
                "b0560": "0x%02X" % b0560,
                "slots": {k: "0x%06X" % v for k, v in slots.items()},
                "t6_45AD8": ["%08X" % x for x in t6],
                "flag4_pattern_45C70": "0x%08X" % pat4,
                "extra_bytes": extra,
            },
            "log": {"accepts_by_vec": accepts},
            "watch": {"writes": len(watch_rows), "by_addr": dict(w_by_addr),
                      "w560_count": len(w560), "w560_pcs": w560_pcs,
                      "w560_bit3_sites": w560_bit3,
                      "candidate_writes": w_cand},
            "trace": {"steps": steps, "limit": TRACE_LIMIT,
                      "truncated": steps >= TRACE_LIMIT,
                      "counts": counts, "first_steps": first},
        }
    finally:
        if g is not None:
            try:
                g.close()
            except OSError:
                pass
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()


def dynamic_checks(cases):
    by = {c["case"]: c for c in cases}
    base = by.get("base")
    check("D_base_present", base is not None, "基线组=%s" % list(by))
    if base is None:
        return

    for c in cases:
        tag = c["case"]
        check("D1_%s_trace_not_truncated" % tag,
              not c["trace"]["truncated"],
              "steps=%d/%d" % (c["trace"]["steps"], TRACE_LIMIT))
        acc = c["log"]["accepts_by_vec"]
        counts = c["trace"]["counts"]
        t6 = c["mem"]["t6_45AD8"]
        booted = c["watch"]["writes"] > 0
        waiting = (int(t6[2], 16) & 0x00100004) != 0 and int(t6[5], 16) == 0x780

        check("D2_%s_no_vec11_12_25_26" % tag,
              all(acc.get(v, 0) == 0 for v in ("11", "12", "25", "26")),
              "accepts=%s" % acc)
        # task6_wai 是 Task6 自身park等待点（预期必然命中），不计入回调链热站点
        CHAIN = [lbl for lbl, _ in TARGETS if lbl != "task6_wai"]
        hot = [lbl for lbl in CHAIN if counts.get(lbl, 0)]
        check("D3_%s_chain_sites_cold" % tag, not hot, "命中=%s" % hot)

        pat4_val = int(c["mem"]["flag4_pattern_45C70"], 16)
        check("D4_%s_task6_waiting" % tag, waiting or not booted,
              "t6[2]=%s t6[5]=%s booted=%s" % (t6[2], t6[5], booted))
        check("D4b_%s_pat4_zero" % tag, pat4_val == 0,
              "pat4=%s" % c["mem"]["flag4_pattern_45C70"])
        pc = int(c["final_pc"], 16) if c["final_pc"] else 0
        check("D5_%s_pc_in_a_rom" % tag, BASE_A <= pc < FW_END,
              "PC=%s" % c["final_pc"])
        check("D6_%s_560_bit3_clear" % tag,
              (int(c["mem"]["b0560"], 16) & 0x08) == 0,
              "[0x560]=%s" % c["mem"]["b0560"])
        check("D7_%s_watch_no_bit3" % tag,
              not c["watch"]["w560_bit3_sites"],
              "bit3 写者=%s" % c["watch"]["w560_bit3_sites"])

    natural = cases
    booted = [c for c in natural if c["watch"]["writes"] > 0]
    b560 = {c["case"]: c["mem"]["b0560"] for c in booted}
    check("D8_560_stable_natural", len(set(b560.values())) <= 1,
          "自然组 0x560=%s" % b560)
    block_sig = {c["case"]: tuple(c["mem"]["block_550_57f"]) for c in booted}
    check("D8b_block_stable_natural", len(set(block_sig.values())) <= 1,
          "自然组 48 字节签名数=%d" % len(set(block_sig.values())))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extra-secs", type=float, default=1.0)
    args = ap.parse_args()

    if not os.path.isfile(FWA):
        print("SKIP 固件缺失: %s" % FWA)
        return 2
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU 缺失: %s" % QEMU)
        return 2

    ins_a = load_a_ins()
    if ins_a is None:
        info("ins_a", "A 反汇编 pkl 缺失，静态站点复核降级为 INFO")
    ins_b = load_b_ins()
    static = static_analysis(ins_a, ins_b)

    cases = []
    os.makedirs(WORKDIR, exist_ok=True)
    cases.append(run_case("base", args.extra_secs, {}, WORKDIR))
    cases.append(run_case("xfer_on", args.extra_secs,
                          {"D300_A_XFER524": "1", "D300_A_XFER534": "1"},
                          WORKDIR))
    dynamic_checks(cases)

    os.makedirs(ART, exist_ok=True)
    result = {"pass": PASS, "fail": FAIL, "infos": INFOS,
              "static": static, "dynamic": cases}
    with open(os.path.join(ART, "r22_flag4_560.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print("== R22-C 结果: PASS=%d FAIL=%d ==" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
