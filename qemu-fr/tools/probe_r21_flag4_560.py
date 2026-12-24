#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r21_flag4_560.py — R21-B：Task6 `[0x560]`/`0x570..0x57F` ROM 例程簇、
兄弟槽（vec 0x12/0x26）登记、高 ROM 槽位清站点与低 4K 候选字节静态普查 +
动态只读对照（KNOWN_ISSUES §1.1 Task6 段）。

紧接 R20（`results/analysis/r20_flag4_560.md`）：R20 已证实阻塞点
`wai_flg(4,0x780,2)` @ `0x0A7FC6`、vec 0x11/0x25 槽位派发、缺口位 0x80/0x100/0x200
上游全在固件自身 RAM 状态机内。本轮展开 R20 遗留项：

  a) `0x570..0x57F` 在 ROM 例程簇 `0x839xx/0x841xx/0x85xxx/0x86xxx` 中的引用：
     逐站点登记入口、关联 RAM 块、端口访问，判定与 Task6/0x560 簇/flag4 是否相关。
  b) 兄弟槽 `0x3F024`(vec 0x12) / `0x3F080`(vec 0x26) 写者与回调归属；
     高 ROM `0xF37CA/0xF87D6/0xFB7CA` 对 `0x3F0E4` 的登记：固件边界内定位、
     判定是否为另一核/静态噪声。
  c) 低 4K 候选字节 `0x40/0x41/0x06/0xB0/0xB1/0xBE` 全量 xref 普查（立即数/指针/
     绝对访问），汇总访问模式与所属簇，判断是否具备落地默认关模型器件的静态依据。
  d) 0x3F0E4 状态机 RAM 字节 `0x4561C..0x45627`（及 0x45658/0x4565E/0x4562C）
     写者归属复核。

动态（GDB 只读快照 + D300_WATCH 只读观测，不改 RAM、不伪造 IRQ）：
  - base / xfer_on 自然组；diag_vec25 / diag_vec11 为 **STUB/诊断对照**（第二定时器
    TICK2 改投 0x25/0x11），仅观察已填槽回调在 bit3=0 时的回退路径；不冒充自然事件。

用法：
    python3 -u qemu-fr/tools/probe_r21_flag4_560.py [--extra-secs 1.0]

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
MODEL_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
ART = os.path.join(REPO, "results", "analysis", "artifacts", "r21_flag4_560")

BASE_A = 0x80000
TBR_A = 0xFFC00
FW_END = BASE_A + 0x80002  # A 镜像 524290 B = 0x80002，末尾 0x100002

BLOCK_LO = 0x550
BLOCK_HI = 0x57F
BLOCK_LEN = BLOCK_HI - BLOCK_LO + 1

# 低 4K 候选状态/配置字节（R20 §2.4 候选；本轮做全量 xref 普查）
CANDIDATES = [0x40, 0x41, 0x06, 0xB0, 0xB1, 0xBE]

# 0x3F0E4 状态机 RAM 字节（R20 §2.4 / §2.3）
STATE_BYTES = [0x4561C, 0x4561D, 0x45622, 0x45623, 0x45625, 0x45626,
               0x45627, 0x45658, 0x4565E, 0x4562C]

TRACE_LIMIT = 40_000_000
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

def load_ins():
    pkl = os.environ.get("INS_A_PKL") or "/home/poohfch/d300work/ins_A.pkl"
    if not os.path.isfile(pkl):
        info("ins_pkl", "未找到 %s（静态反汇编降级为 INFO）" % pkl)
        return None
    import pickle
    with open(pkl, "rb") as f:
        return pickle.load(f)


def mem_role(v):
    """返回 (地址寄存器字段, 访问形态)；非访存指令返回 None。

    FR 编码（fr30.cpu / fr_emu.py:679-760）：
      basic-ld  绝对寄存器间址：op1=0 op2=4/5/6，a=r[rj]
      r13-ld    帧相对：       op1=0 op2=0/1/2，a=r13+rj
      basic-st  绝对寄存器间址：op1=1 op2=4/5/6，a=r[rj]
      r13-st    帧相对：       op1=1 op2=0/1/2，a=r13+rj
      位操作 RMW：op1=8/9 op2=0/1/8/9/0xC/0xD/0xE，a=r[ri]
    """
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


def func_entry(ins, pc):
    idx = {t[0]: i for i, t in enumerate(ins)}
    i = idx[pc]
    for k in range(i, max(0, i - 100), -1):
        if ins[k][1] in ("stm1", "enter"):
            return ins[k][0]
    return ins[max(0, i - 30)][0]


def slot_writers(ins, slot):
    """ldi:20 #slot, rj → 其后 st/stb/sth @rj 为写者；取值回看同寄存器的 ldi。"""
    writers = []
    for i, (pc, mn, nb, v) in enumerate(ins):
        if mn == "ldi:20" and v.get("i20") == slot:
            reg = v.get("ri")
            for j in range(i + 1, min(len(ins), i + 4)):
                p2, m2, _, v2 = ins[j]
                if m2 in ("st", "stb", "sth") and v2.get("rj") == reg:
                    val = None
                    for k in range(max(0, i - 4), i):
                        _, m3, _, v3 = ins[k]
                        if m3 in ("ldi:20", "ldi:8", "ldi:32") and v3.get("ri") == v2.get("ri"):
                            val = v3.get("i20", v3.get("i8", v3.get("i32")))
                    writers.append((p2, val))
                    break
    return sorted(writers)


# 槽位写者期望（site -> 注册值，None=清槽 0）
SLOT_WRITERS = {
    0x3F020: {  # vec 0x11 槽（0x560 簇回调）
        0xA7FFA: 0, 0xA822A: 0xA9560, 0xA82B0: 0, 0xA9416: 0xA9560,
        0xA958A: 0, 0xA9646: 0,
    },
    0x3F024: {  # vec 0x12 兄弟槽（D592 邻近簇）
        0x8E7B8: 0x8E87E, 0x8E8FC: 0x8E91A, 0x8E942: 0, 0xF8678: 0,
    },
    0x3F07C: {  # vec 0x25 槽（0x560 簇回调）
        0xA8220: 0xA93AE, 0xA82C2: 0,
    },
    0x3F080: {  # vec 0x26 兄弟槽（0x570/0x572/0x576 端口簇）
        0x8390A: 0x859A0, 0x841E8: 0x859A0, 0x85644: 0x859A0,
        0x856E4: 0x859A0, 0x8577E: 0x859A0, 0x85AA0: 0x85AAC,
        0x85B1E: 0, 0x86156: 0x86508, 0x8655E: 0x8656C, 0x865CE: 0x865EA,
        0x866AC: 0,
    },
    0x3F0E4: {  # 状态机槽（A 侧低块 + 高 ROM 三份清槽副本）
        0xA7F82: 0xA92E8, 0xA80F0: 0xA9616, 0xA813C: 0, 0xA8188: 0,
        0xA8F7A: 0xA95F2, 0xA9320: 0xA9616, 0xA939A: 0, 0xA957C: 0,
        0xA9606: 0, 0xA962A: 0, 0xF37CA: 0, 0xF87D6: 0, 0xFB7CA: 0,
    },
}

DISPATCHERS = {
    0x11: (0x0809F0, 0x3F020),
    0x12: (0x080A22, 0x3F024),
    0x25: (0x080DDA, 0x3F07C),
    0x26: (0x080E02, 0x3F080),
}

# 0x560 状态机簇代码区间（init/cb 副本，R20 §2.2）
CLUSTER_560_LO, CLUSTER_560_HI = 0xA8000, 0xAA000
# 派发桩/向量存根区间（静态译码 32/16 位分组易误判，普查端口时单列剔除）
DISPATCH_STUB_LO, DISPATCH_STUB_HI = 0x080000, 0x081400


def static_analysis(ins):
    out = {"fw": {}, "vec_table": {}, "slots": {}, "refs_57x": {},
           "census_low4k": {}, "state_bytes": {}, "model_regions": {},
           "model_irq": {}, "high_rom": {}}
    if ins is None:
        return out

    fwb = open(FWA, "rb").read()
    fv = len(fwb)

    def u32(ea):
        return struct.unpack(">I", fwb[ea - BASE_A:ea - BASE_A + 4])[0]

    def vec_entry(vec):
        return u32(TBR_A + (255 - vec) * 4)

    # --- S1 固件边界与高 ROM 站点归属 ---
    msrc = open(MODEL_C, encoding="utf-8", errors="replace").read()
    mb = int(re.search(r"D300A_ROM_BASE\s+(0x[0-9A-Fa-f]+)", msrc).group(1), 16)
    ms = int(re.search(r"D300A_ROM_SIZE\s+(0x[0-9A-Fa-f]+)", msrc).group(1), 16)
    out["fw"] = {"size": fv, "size_hex": "0x%X" % fv,
                 "base": hex(BASE_A), "end": hex(BASE_A + fv),
                 "model_rom_base": hex(mb), "model_rom_size": hex(ms),
                 "model_rom_end": hex(mb + ms)}
    check("S1_fw_size", fv == 0x80002, "len=0x%X" % fv)
    check("S1_model_rom_matches", mb == BASE_A and ms == 0x80002,
          "模型 ROM 0x%X+0x%X" % (mb, ms))
    high_sites = [0xF37CA, 0xF87D6, 0xFB7CA, 0xF8678]
    inside = {hex(a): BASE_A <= a < BASE_A + fv for a in high_sites}
    out["high_rom"]["sites"] = inside
    check("S1_high_sites_inside_a_image", all(inside.values()),
          "高 ROM 站点边界=%s" % inside)

    # 高 ROM 站点译码应为 `ldi 0x3F0E4/0x3F024, r12; st r12, r0`（清槽 0）
    high_decode = {}
    for a in high_sites:
        row = next((t for t in ins if t[0] == a), None)
        high_decode[hex(a)] = None if row is None else {"mn": row[1], "v": row[3]}
    out["high_rom"]["decode"] = high_decode
    high_clear = all(
        row and row[1] == "st" and row[3].get("rj") == 12
        for a in high_sites for row in [next((t for t in ins if t[0] == a), None)]
    )
    check("S1_high_sites_clear_slot_st", high_clear,
          "高站点为清槽 st r12,r0")

    # --- S2 向量表 ---
    for vec, (entry, slot) in DISPATCHERS.items():
        ent = vec_entry(vec)
        out["vec_table"][hex(vec)] = {"entry": hex(ent), "slot": hex(slot)}
        check("S2_vec%02x_entry" % vec, ent == entry,
              "vec 0x%02X -> 0x%06X" % (vec, ent))

    # --- S3 槽位写者与注册值 ---
    slot_rows = {}
    for slot, exp in SLOT_WRITERS.items():
        got = slot_writers(ins, slot)
        got_map = {pc: val for pc, val in got}
        slot_rows[hex(slot)] = {
            "writers": ["%06X=%s" % (p, ("0x%X" % v) if v else "0") for p, v in got],
            "expected": ["%06X=%s" % (p, ("0x%X" % v) if v else "0")
                         for p, v in sorted(exp.items())],
        }
        missing = [p for p in exp if p not in got_map]
        check("S3_slot_%05X_writers" % slot, not missing,
              "缺写者=%s" % missing)
        mism = ["%06X got=%s exp=%s" % (p, got_map.get(p), v)
                for p, v in exp.items() if got_map.get(p) != v]
        check("S3b_slot_%05X_values" % slot, not mism, "不符=%s" % mism)
    out["slots"] = slot_rows

    # --- S4 0x570..0x57F 立即数引用普查 ---
    ref57 = collections.defaultdict(list)
    for pc, mn, nb, v in ins:
        for k in ("i32", "i20", "i8"):
            x = v.get(k)
            if isinstance(x, int) and 0x570 <= x <= 0x57F:
                ref57[x].append((pc, mn, k))
    ref57_rows = {}
    pc_57 = []
    for a, rows in sorted(ref57.items()):
        pcs = sorted(pc for pc, _, _ in rows)
        pc_57.extend(pcs)
        ref57_rows[hex(a)] = ["%06X" % p for p in pcs]
    out["refs_57x"] = {
        "imm_refs": ref57_rows,
        "pcs": ["%06X" % p for p in sorted(pc_57)],
        "count": len(pc_57),
    }
    # 0x560 状态机簇内不得出现 0x57x 立即数
    in_cluster = [p for p in pc_57 if CLUSTER_560_LO <= p <= CLUSTER_560_HI]
    check("S4_57x_not_in_560_cluster", not in_cluster,
          "0x560 簇内 0x57x 引用=%s" % [hex(p) for p in in_cluster])
    # 0x57x 站点应落在 0x83xxx/0x841xx/0x85xxx/0x86xxx 例程簇
    outside = [p for p in pc_57 if not (0x83000 <= p <= 0x87000)]
    check("S4_57x_in_rom_cluster", not outside,
          "簇外站点=%s" % [hex(p) for p in outside])

    # 0x57x 站点关联 RAM 块（函数内 ldi 0x45xxx）
    def ram_block(pc):
        entry = func_entry(ins, pc)
        blk = set()
        for p2, _, _, v2 in ins:
            if entry <= p2 <= entry + 0x400:
                for k in ("i20", "i8", "i32"):
                    x = v2.get(k)
                    if isinstance(x, int) and 0x45500 <= x <= 0x456FF:
                        blk.add(x)
        return sorted(blk)
    assoc = {}
    for p in sorted(set(pc_57)):
        blk = ram_block(p)
        assoc[hex(p)] = [hex(x) for x in blk if 0x45580 <= x <= 0x455FF]
    out["refs_57x"]["ram_block_vec26"] = assoc

    # --- S5 低 4K 候选字节普查 ---
    census = {}
    for cand in CANDIDATES:
        ldi_sites = []
        for i, (pc, mn, nb, v) in enumerate(ins):
            if mn in ("ldi:20", "ldi:8", "ldi:32"):
                val = v.get("i20", v.get("i8", v.get("i32")))
                if val != cand:
                    continue
                reg = v.get("ri")
                entry = func_entry(ins, pc)
                j = i
                while j < len(ins) and ins[j][0] <= entry + 0x400:
                    if ins[j][1] in ("ret", "ret:d", "leave") and j > i:
                        break
                    j += 1
                abs_ops = []
                for k in range(i, min(len(ins), j + 1)):
                    p2, m2, _, v2 = ins[k]
                    role = mem_role(v2)
                    if role and v2.get(role[0]) == reg:
                        if role[1] in ("ld-abs", "st-abs", "rmw"):
                            mask = v2.get("u4")
                            abs_ops.append(
                                (p2, m2, role[1],
                                 ("0x%X" % mask) if mask is not None else ""))
                # 剔除派发桩译码噪声区间
                abs_real = [r for r in abs_ops
                            if not (DISPATCH_STUB_LO <= r[0] <= DISPATCH_STUB_HI)]
                ldi_sites.append({
                    "site": hex(pc), "entry": hex(entry),
                    "abs_ops": ["%06X %s %s mask=%s" % r for r in abs_real],
                    "abs_ops_in_stub": len(abs_ops) - len(abs_real),
                })
        census[hex(cand)] = {
            "ldi_sites": len(ldi_sites),
            "abs_sites": [s for s in ldi_sites if s["abs_ops"]],
        }
    out["census_low4k"] = census
    for cand in CANDIDATES:
        row = census[hex(cand)]
        info("cand_0x%02X" % cand,
             "ldi 站点 %d，绝对/RMW 站点 %d" % (row["ldi_sites"], len(row["abs_sites"])))

    # --- S6 状态机 RAM 字节写者归属 ---
    state_rows = {}
    for t in STATE_BYTES:
        writers = []
        readers = []
        for i, (pc, mn, nb, v) in enumerate(ins):
            if mn in ("ldi:20", "ldi:8", "ldi:32"):
                val = v.get("i20", v.get("i8", v.get("i32")))
                if val != t:
                    continue
                reg = v.get("ri")
                entry = func_entry(ins, pc)
                j = i
                while j < len(ins) and ins[j][0] <= entry + 0x400:
                    if ins[j][1] in ("ret", "ret:d", "leave") and j > i:
                        break
                    j += 1
                for k in range(i, min(len(ins), j + 1)):
                    p2, m2, _, v2 = ins[k]
                    role = mem_role(v2)
                    if role and v2.get(role[0]) == reg:
                        if role[1] in ("st-abs", "rmw") and m2 not in ("btstl", "btsth"):
                            writers.append((p2, entry, m2))
                        elif role[1] in ("ld-abs",):
                            readers.append((p2, entry))
        state_rows[hex(t)] = {
            "writers": ["%06X(entry~%06X) %s" % (p, e, m) for p, e, m in writers],
            "n_writers": len(writers), "n_readers": len(readers),
        }
    out["state_bytes"] = state_rows
    check("S6_4565E_no_writer",
          state_rows[hex(0x4565E)]["n_writers"] == 0,
          "0x4565E 写者=%d" % state_rows[hex(0x4565E)]["n_writers"])
    # 状态字节写者站点都在 0xA6000..0xA9FFF 固件状态机簇内（静态口径）
    for t in STATE_BYTES:
        w = state_rows[hex(t)]["writers"]
        bad = [x for x in w if not (0xA6000 <= int(x[:6], 16) <= 0xAA000)]
        check("S6_state_%x_writer_cluster" % t, not bad,
              "簇外写者=%s" % bad)

    # --- S7 模型侧 MMIO 覆盖与中断请求普查 ---
    src = open(MODEL_C, encoding="utf-8", errors="replace").read()
    region_re = re.compile(
        r"memory_region_add_subregion(?:_overlap)?\([^,]+,\s*(0x[0-9a-fA-F]+)")
    bases = sorted(set(int(m, 16) for m in region_re.findall(src)))
    in_cand = [hex(b) for b in bases if b in CANDIDATES]
    out["model_regions"] = {"add_subregion_bases": [hex(b) for b in bases],
                            "overlaps_candidate": in_cand}
    check("S7_no_io_region_on_candidate", in_cand == [],
          "候选字节 IO 覆盖=%s" % in_cand)

    model_vecs = set()
    for ln in src.splitlines():
        m = re.search(r"fr_request_irq\([^,]+,\s*0x([0-9A-Fa-f]+)", ln)
        if m:
            model_vecs.add(int(m.group(1), 16))
        m = re.search(r"rx_vec\s*=\s*0x([0-9A-Fa-f]+)", ln)
        if m:
            model_vecs.add(int(m.group(1), 16))
    out["model_irq"] = {"literal_vecs": sorted(hex(v) for v in model_vecs)}
    check("S7_no_literal_11_12_25_26",
          not ({0x11, 0x12, 0x25, 0x26} & model_vecs),
          "字面量 vec=%s" % sorted(hex(v) for v in model_vecs))
    info("S7_model_vec", "A 侧已建模请求源=%s"
         % sorted(hex(v) for v in model_vecs))
    return out


# ---------------------------------------------------------------------------
# 动态对照
# ---------------------------------------------------------------------------

TARGETS = [
    ("dispatcher11", 0x0809F0), ("slot11_reader", 0x0809FA),
    ("dispatcher12", 0x080A22), ("dispatcher25", 0x080DDA),
    ("slot25_reader", 0x080DE2), ("dispatcher26", 0x080E02),
    ("cb25", 0xA93AE), ("cb11", 0xA9560), ("cb_SH", 0xA92E8),
    ("cb_sh_tail", 0xA9392), ("cb11b", 0xA95F2), ("sm_0xA9616", 0xA9616),
    ("cb25_fallback", 0xA9402), ("cb25_bit3_branch", 0xA93EC),
    ("cb12_a", 0x8E87E), ("cb12_b", 0x8E91A),
    ("cb26_a", 0x859A0), ("cb26_b", 0x85AAC), ("cb26_c", 0x86508),
    ("set400_a", 0xA93FA), ("set400_b", 0xA9444),
    ("set100", 0xA93A6), ("set80_a", 0xA9474), ("set80_b", 0xA953E),
    ("set200_a", 0xA9612), ("set200_b", 0xA9636), ("set200_c", 0xA9652),
    ("set200_task", 0xA8158), ("task6_wai", 0xA7FC6),
]
TGT = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]*)"
    r" new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)")

EXTRA_MEM = [0x40, 0x41, 0x06, 0xB0, 0xB1, 0xBE,
             0x4561C, 0x4561D, 0x45622, 0x45623, 0x45625, 0x45626,
             0x45627, 0x45658, 0x4565E]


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


def run_case(tag, extra_secs, env_extra=None, diag=False, workdir=None):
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
    # 双窗口：低 4K 候选字节 0x40..0xFE；0x550..0x57F（含 0x560 状态机）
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
        info("watch", "%s W 事件 %d 笔；0x560 %d 笔，写者 PC=%s；bit3 置位笔=%d；"
                      "候选字节写计数=%s"
             % (tag, len(watch_rows), len(w560), w560_pcs, len(w560_bit3), w_cand))

        pc_final = pf.Hmp(mon).pc()
        info("final", "%s PC=%s" % (tag, hex(pc_final) if pc_final is not None else None))
        info("snapshot", "%s 0x560=0x%02X slots=%s pat4=0x%08X"
             % (tag, b0560, {k: "0x%06X" % v for k, v in slots.items()}, pat4))

        return {
            "case": tag, "diag": diag, "qemu": QEMU, "env_extra": env_extra,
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
        diag = c["diag"]
        check("D1_%s_trace_not_truncated" % tag,
              not c["trace"]["truncated"],
              "steps=%d/%d" % (c["trace"]["steps"], TRACE_LIMIT))
        acc = c["log"]["accepts_by_vec"]
        counts = c["trace"]["counts"]
        t6 = c["mem"]["t6_45AD8"]
        booted = c["watch"]["writes"] > 0
        waiting = (int(t6[2], 16) & 0x00100004) != 0 and int(t6[5], 16) == 0x780

        if not diag:
            check("D2_%s_no_vec11_12_25_26" % tag,
                  all(acc.get(v, 0) == 0 for v in ("11", "12", "25", "26")),
                  "accepts=%s" % acc)
            hot = [lbl for lbl in ("dispatcher11", "slot11_reader", "dispatcher12",
                   "dispatcher25", "slot25_reader", "dispatcher26", "cb25", "cb11",
                   "cb_SH", "cb_sh_tail", "cb11b", "sm_0xA9616", "cb12_a", "cb12_b",
                   "cb26_a", "cb26_b", "cb26_c", "set400_a", "set400_b", "set100",
                   "set80_a", "set80_b", "set200_a", "set200_b", "set200_c",
                   "set200_task") if counts.get(lbl, 0)]
            check("D3_%s_chain_sites_cold" % tag, not hot, "命中=%s" % hot)
        else:
            vec = "25" if "25" in tag else "11"
            cb = "cb25" if vec == "25" else "cb11"
            disp = "dispatcher25" if vec == "25" else "dispatcher11"
            check("D2d_%s_accepts_vec" % tag, acc.get(vec, 0) > 0,
                  "accepts=%s" % acc)
            check("D3d_%s_dispatcher_hit" % tag, counts.get(disp, 0) > 0,
                  "%s hits=%d" % (disp, counts.get(disp, 0)))
            check("D3d_%s_cb_hit" % tag, counts.get(cb, 0) > 0,
                  "%s hits=%d" % (cb, counts.get(cb, 0)))
            info("diag_fallback", "%s fallback 0xA9402=%d bit3 分支 0xA93EC=%d"
                 % (tag, counts.get("cb25_fallback", 0),
                    counts.get("cb25_bit3_branch", 0)))

        pat4_val = int(c["mem"]["flag4_pattern_45C70"], 16)
        if diag:
            info("diag_state", "%s T6[2]=%s T6[5]=%s pat4=0x%08X"
                 % (tag, t6[2], t6[5], pat4_val))
            check("D4d_%s_gap_bits_clear" % tag, (pat4_val & 0x380) == 0,
                  "pat4=0x%08X（缺口位 0x80/0x100/0x200）" % pat4_val)
            check("D4d_%s_task6_waiting_flag" % tag,
                  (int(t6[2], 16) & 0x00100004) != 0 or not booted,
                  "t6[2]=%s booted=%s" % (t6[2], booted))
        else:
            check("D4_%s_task6_waiting" % tag, waiting or not booted,
                  "t6[2]=%s t6[5]=%s booted=%s" % (t6[2], t6[5], booted))
            check("D4b_%s_pat4_zero" % tag, pat4_val == 0,
                  "pat4=%s" % c["mem"]["flag4_pattern_45C70"])
        pc = int(c["final_pc"], 16) if c["final_pc"] else 0
        check("D5_%s_pc_in_a_rom" % tag, BASE_A <= pc < BASE_A + 0x80002,
              "PC=%s" % c["final_pc"])
        check("D6_%s_560_bit3_clear" % tag,
              (int(c["mem"]["b0560"], 16) & 0x08) == 0,
              "[0x560]=%s" % c["mem"]["b0560"])
        check("D7_%s_watch_no_bit3" % tag, not c["watch"]["w560_bit3_sites"],
              "bit3 写者=%s" % c["watch"]["w560_bit3_sites"])

    natural = [c for c in cases if not c["diag"]]
    booted = [c for c in natural if c["watch"]["writes"] > 0]
    degraded = [c["case"] for c in natural if c["watch"]["writes"] == 0]
    b560 = {c["case"]: c["mem"]["b0560"] for c in booted}
    check("D8_560_stable_natural", len(set(b560.values())) == 1,
          "自然组 0x560=%s；退化组=%s" % (b560, degraded))
    block_sig = {c["case"]: tuple(c["mem"]["block_550_57f"]) for c in booted}
    check("D8b_block_stable_natural", len(set(block_sig.values())) == 1,
          "自然组 48 字节签名数=%d" % len(set(block_sig.values())))
    info("D8_degraded", "未跑到块初始化的自然组=%s" % degraded)
    if booted:
        info("D8_block", "已初始化自然组 0x550..0x57F 终态=%s"
             % booted[0]["mem"]["block_550_57f"])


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

    ins = load_ins()
    static = static_analysis(ins)

    cases = []
    if os.path.isfile(QEMU):
        workdir = "/home/poohfch/d300work/r21_b"
        shutil.rmtree(workdir, ignore_errors=True)
        os.makedirs(workdir, exist_ok=True)
        cases.append(run_case("base", args.extra_secs, {}, False, workdir))
        cases.append(run_case("xfer_on", args.extra_secs,
                              {"D300_A_XFER524": "1", "D300_A_XFER534": "1"},
                              False, workdir))
        # STUB/诊断：主 tick 仍走 vec 0x2B 保启动；第二定时器 TICK2 改投
        # vec 0x25 / 0x11，打到已填槽，仅观察 bit3=0 回退路径行为。
        cases.append(run_case("diag_vec25", args.extra_secs,
                              {"D300_A_TICK2": "1", "D300_TIMER2_VEC": "0x25",
                               "D300_TIMER2_MS": "200", "D300_TIMER2_MAX": "5"},
                              True, workdir))
        cases.append(run_case("diag_vec11", args.extra_secs,
                              {"D300_A_TICK2": "1", "D300_TIMER2_VEC": "0x11",
                               "D300_TIMER2_MS": "200", "D300_TIMER2_MAX": "5"},
                              True, workdir))
        dynamic_checks(cases)

    os.makedirs(ART, exist_ok=True)
    result = {"pass": PASS, "fail": FAIL, "infos": INFOS,
              "static": static, "dynamic": cases}
    with open(os.path.join(ART, "r21_flag4_560.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print("== R21 结果: PASS=%d FAIL=%d ==" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
