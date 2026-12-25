#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r31_dev700_entry.py — Round 31-B（tag=dev700_entry）。

承接 R30-A（r30_dev700_gate_writers.md / probe_r30_dev700_gate_writers.py）。
本轮只读取证，回答三问：

  1. 入口普查：`0x17827E`（T1 续点候选）与 `0x178B92`（T2 手工序言入口候选）
     分别是续点还是入口；相对 call、寄存器间接 call（前序 ldi:32/20 恢复）、
     B/A 段 u32 指针、任务描述表、TBR 向量槽、16B/8B 登记表、8B 描述符表各有多少命中。
  2. gate5AB0（`0x9F595AB0`）bit0（掩码 0x01）上游置位者普查：绝对 RMW 写者、
     btst 只读测试者、邻字节 AE/AF/B1/B2/B3/AB4；复核 `0x21A228`（字节 RMW）、
     `0x242B96`（svc 包装）、`0x175A82`/`0x175AE2`（兄弟函数）、`0x1706BE..D2`
     （bit0 采样 + EE68 镜像）的真实语义；计算/相对基址站点单列未回收。
  3. 动态：D300_B_DEV700=1 自然启动一例（15M 基线，可加 40M 长窗）只读快照；
     诊断反事实（poke AB0 bit0）显式标注，不充自然/真机。

口径：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，TBR 0xEFC00，大端）；对照 A3000111.bin。
  * 位操作立即数是掩码（见 emu/frbox/bits.py 与 qemu-fr/target/fr/insns-impl.c）：
    bandl mask=u4|0xF0；bandh mask=(u4<<4)|0x0F；borl/beorl mask=u4；
    borh/beorh mask=(u4<<4)&0xFF；btstl 只读测试 mask=u4；btsth 只读测试 mask=(u4<<4)。
  * btstl/btsth 只动 Z/N 标志，不回写内存（fr_bit_test，无 store）。
  * 静态 ROM 可证 → check；观测 / 零命中 → info；静态证据记 STATIC；动态不可用 → PENDING，不计 FAIL。
  * 零命中结论均以 trace steps < limit 未截断为前提；诊断激励/反事实不充自然/真机。
  * 本轮不改 qemu-fr/hw/fr/*、qemu-fr/target/fr/* C/H，不重建，不做 git 写操作。

用法：
  D300_QEMU=/path/to/qemu-system-fr python3 -u probe_r31_dev700_entry.py [--keep] [--no-long]
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))
from fr_emu import TABLE, sx  # noqa: E402

import probe_natural_fat32 as pnf  # noqa: E402


class Gdb(pnf.Gdb):
    """只读快照 gdbstub；M 包写仅用于显式标注的诊断 poke。"""

    def write(self, addr, data):
        body = "M%x,%x:" % (addr, len(data)) + data.hex()
        return self.xfer(body.encode())


FW_B = REPO / "data" / "B3000112.bin"
FW_A = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r31_dev700_entry"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r31_dev700_entry"))
BASE_B = 0x40000
BASE_A = 0x80000
TBR = 0xEFC00
TRACE_LIMIT = 15_000_000
LONG_LIMIT = 40_000_000

GATE_AB0 = 0x9F595AB0
GATE_LO = 0x9F595AAE
GATE_HI = 0x9F595AB5          # AE AF B0 B1 B2 B3 B4
SRC_D0 = 0x9F59EED0
SRC_D4 = 0x9F59EED4
SRC_D8 = 0x9F59EED8
SRC_E64 = 0x9F59EE64
SRC_E68 = 0x9F59EE68
SRC_E6C = 0x9F59EE6C
STATE_BLOCK = 0x65000000
STATE_HI = 0x65000190
TCB_T8 = 0x68000270

T1 = 0x17827E          # 续点候选（enter #7 处）
T1R = 0x17827A        # T1 所在函数真正序言起点
T2 = 0x178B92         # 手工序言入口候选
TARGETS = {T1: "T1_continue_0x17827E", T1R: "T1_prologue_0x17827A",
           T2: "T2_entry_0x178B92"}

HELPERS = {
    0x21A228: "gate5AB0_byte_rmw",
    0x242B96: "svc_0x40_wrapper",
    0x175A82: "brother_A_waiter",
    0x175AE2: "brother_B_continuation",
    0x16F25A: "shared_helper_16F25A",
}

# 动态 PC 命中站点
SITES = {
    "T1_0x17827E": T1,
    "T1R_0x17827A": T1R,
    "T2_0x178B92": T2,
    "isr_shared_BEA_0x172BEA": 0x172BEA,
    "isr_DAA_0x172DAA": 0x172DAA,
    "isr_D12_0x172D12": 0x172D12,
    "helper_21A228": 0x21A228,
    "svc_wrapper_242B96": 0x242B96,
    "brother_A_175A82": 0x175A82,
    "bit0_mirror_1706D2": 0x1706D2,
    "ab0_writer_178010": 0x178010,
    "ab0_writer_21A814": 0x21A814,
}

BANDL, BANDH, BORL, BORH, BEORL, BEORH = ("bandl", "bandh", "borl", "borh", "beorl", "beorh")
HIGH = {BANDH, BORH, BEORH, "btsth"}
RMW_WRITE = {BANDL, BANDH, BORL, BORH, BEORL, BEORH, "st", "sth", "stb"}
READ_TEST = {"btstl", "btsth"}

PASS, FAIL, INFOS, STATIC = [], [], [], []


def check(name, cond, detail=""):
    print("%s  %-70s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def info(name, detail=""):
    print("INFO  %-70s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def static_info(name, detail=""):
    print("STATIC  %-68s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    STATIC.append(name)


def decode(data, base):
    pcs, mns, vals, bses = [], [], [], []
    off = 0
    while off < len(data) - 2:
        r = TABLE.decode(data, off)
        if r is None:
            off += 2
            continue
        mn, bs, v, size, _w = r
        pcs.append(base + off)
        mns.append(mn)
        vals.append(v)
        bses.append(bs)
        off += size
    return pcs, mns, vals, bses


def branch_target(pc, v):
    for k in ("rel9", "rel12"):
        if k in v:
            disp = sx(v[k], 8) * 2 if k == "rel9" else sx(v[k], 11) * 2
            return (pc + 2 + disp) & 0xFFFFFFFF
    return None


def recover_base(pcs, mns, vals, idx, reg, look=12):
    k = idx - 1
    while k >= 0 and idx - k <= look:
        v = vals[k]
        if mns[k] == "ldi:32" and v.get("ri") == reg:
            return v.get("i32"), "ldi:32@0x%06X" % pcs[k]
        if mns[k] == "ldi:20" and v.get("ri") == reg:
            return sx(v.get("i20", 0), 20) & 0xFFFFFFFF, "ldi:20@0x%06X" % pcs[k]
        k -= 1
    return None, None


def recover_r13(mns, vals, idx, look=4):
    k = idx - 1
    while k >= 0 and idx - k <= look:
        v = vals[k]
        if mns[k] == "ldi:8" and v.get("ri") == 13:
            return sx(v.get("i8", 0), 8) & 0xFF
        k -= 1
    return None


def func_of(pcs, mns, idx):
    k = idx - 1
    while k >= 0:
        if mns[k] in ("enter", "ret", "ret:d"):
            return pcs[k]
        k -= 1
    return None


def bit_mask(mn, imm):
    """位操作立即数 → 真实字节掩码（见 qemu-fr/target/fr/insns-impl.c:726-801）。"""
    imm = int(imm) & 0xF
    if mn == BANDL:
        return imm | 0xF0
    if mn == BANDH:
        return (imm << 4) | 0x0F
    if mn in (BORH, BEORH, "btsth"):
        return (imm << 4) & 0xFF
    return imm


def mask_touches_bit0(mask):
    return bool(mask & 0x01)


def mem_ref(pcs, mns, vals, i):
    v = vals[i]
    rj = v.get("rj")
    if rj is None:
        rj = v.get("ri")
    disp = v.get("disp10") if "disp10" in v else recover_r13(mns, vals, i)
    base, how = recover_base(pcs, mns, vals, i, rj)
    return rj, disp, base, how


def static_census():
    data = FW_B.read_bytes()
    pcs, mns, vals, _ = decode(data, BASE_B)
    a_data = FW_A.read_bytes() if FW_A.is_file() else b""

    out = {"entry": {("0x%06X" % t): {"name": n, "direct": [], "indirect": [],
           "u32_b": [], "u32_a": [], "task": [], "tbr": [], "desc8": [],
           "halfword_low16": 0} for t, n in TARGETS.items()},
           "prologue": {}, "gate": {"ab0": {"writes": [], "read_tests": [],
           "bit0_setters": [], "neighbor": []}, "unrecovered": [],
           "helpers": {}}, "summary": {}}

    # ---------- 1. 入口普查 ----------
    for i, pc in enumerate(pcs):
        if mns[i] in ("call", "call:d", "bra", "jmp", "jmp:d"):
            t = branch_target(pc, vals[i])
            if t in TARGETS:
                out["entry"]["0x%06X" % t]["direct"].append({
                    "site": "0x%06X" % pc, "mn": mns[i],
                    "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None})
        if mns[i] in ("call", "call:d", "jmp", "jmp:d"):
            v = vals[i]
            if "rel12" in v or "rel9" in v:
                continue
            reg = v.get("ri")
            base, how = recover_base(pcs, mns, vals, i, reg)
            if base in TARGETS:
                out["entry"]["0x%06X" % base]["indirect"].append({
                    "site": "0x%06X" % pc, "mn": mns[i], "r": "r%s" % reg,
                    "base": how,
                    "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None})

    def u32_scan(blob, base):
        hits = []
        for o in range(0, len(blob) - 3, 4):
            w = struct.unpack_from(">I", blob, o)[0]
            if w in TARGETS:
                hits.append({"addr": "0x%08X" % (base + o), "val": "0x%08X" % w})
        return hits

    for h in out["entry"].values():
        pass
    for t in TARGETS:
        key = "0x%06X" % t
        out["entry"][key]["u32_b"] = [x for x in u32_scan(data, BASE_B) if x["val"] == "0x%08X" % t]
        out["entry"][key]["u32_a"] = [x for x in u32_scan(a_data, BASE_A) if x["val"] == "0x%08X" % t] if a_data else []
        lo = t & 0xFFFF
        out["entry"][key]["halfword_low16"] = sum(
            1 for o in range(0, len(data) - 1, 2)
            if struct.unpack_from(">H", data, o)[0] == lo)

    # 任务描述表：表头 0x54BFC count/stride；记录 0x54C00，entry 字 +0x10，栈顶 +0x14
    hdr = 0x54BFC - BASE_B
    count, stride = struct.unpack_from(">HH", data, hdr)
    for i in range(count + 4):
        roff = 0x54C00 - BASE_B + i * stride
        if roff + 0x1C > len(data):
            break
        w = struct.unpack_from(">I", data, roff + 0x10)[0]
        if w in TARGETS:
            out["entry"]["0x%06X" % w]["task"].append({"task": "id#%d" % (i + 1),
                "addr": "0x%08X" % (0x54C00 + i * stride + 0x10)})

    # TBR 向量槽：vec v → TBR + (255-v)*4
    for vec in range(256):
        addr = TBR + (255 - vec) * 4
        o = addr - BASE_B
        if 0 <= o <= len(data) - 4:
            val = struct.unpack_from(">I", data, o)[0]
            if val in TARGETS:
                out["entry"]["0x%06X" % val]["tbr"].append(
                    {"vec": "0x%02X" % vec, "slot": "0x%08X" % addr})

    # 8B 描述符表（key u32 @+0，指针 u32 @+4），窗口 0x1CA6B0..0x1CA720
    DESC_LO, DESC_HI = 0x1CA6B0, 0x1CA720
    desc_entries = []
    for o in range(DESC_LO - BASE_B, DESC_HI - BASE_B, 8):
        if 0 <= o <= len(data) - 8:
            key = struct.unpack_from(">I", data, o)[0]
            ptr = struct.unpack_from(">I", data, o + 4)[0]
            desc_entries.append({"addr": "0x%08X" % (BASE_B + o),
                                  "key": "0x%08X" % key, "ptr": "0x%06X" % ptr})
            if ptr in TARGETS:
                out["entry"]["0x%06X" % ptr]["desc8"].append(
                    {"addr": "0x%08X" % (BASE_B + o), "key": "0x%08X" % key})
    out["gate"]["desc8_table"] = desc_entries

    # ---------- 序言窗口反汇编 ----------
    def window(lo, hi):
        rec = []
        for pc, mn, v in zip(pcs, mns, vals):
            if lo <= pc < hi:
                rec.append({"pc": "0x%06X" % pc, "mn": mn, "vals": v})
        return rec

    out["prologue"]["T1R_0x17827A"] = window(0x17827A, 0x178280)
    out["prologue"]["T2_0x178B92"] = window(0x178B90, 0x178BA8)
    out["prologue"]["brother_A_0x175A82"] = window(0x175A80, 0x175A88)
    out["prologue"]["brother_B_0x175AE0"] = window(0x175AE0, 0x175AE6)

    # ---------- 2. gate5AB0 普查 ----------
    UNREC_LO, UNREC_HI = 0x170000, 0x174000
    unrec_total = 0
    for i, pc in enumerate(pcs):
        mn = mns[i]
        if mn not in RMW_WRITE and mn not in READ_TEST:
            continue
        rj, disp, base, how = mem_ref(pcs, mns, vals, i)
        if mn not in ("st", "sth", "stb"):
            disp = 0  # 位操作为 @Ri 直接寻址，无位移（fr_bit_rmw / fr_bit_test）
        if base is None:
            unrec_total += 1
            if UNREC_LO <= pc < UNREC_HI:
                out["gate"]["unrecovered"].append({
                    "pc": "0x%06X" % pc, "mn": mn, "addr_reg": "r%s" % rj,
                    "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None,
                    "note": "基址为计算/传递寄存器，静态不可回收"})
            continue
        addr = (base + (disp or 0)) & 0xFFFFFFFF
        if not (GATE_LO <= addr < GATE_HI):
            continue
        mask = bit_mask(mn, vals[i].get("u4", 0))
        side = ("test" if mn in READ_TEST else
                "set" if mn in (BORL, BORH, BEORL, BEORH)
                else "clear" if mn in (BANDL, BANDH) else "store")
        entry = {"pc": "0x%06X" % pc, "mn": mn, "addr": "0x%08X" % addr,
                 "base": "0x%08X" % base, "disp": disp, "how": how, "side": side,
                 "mask": "0x%02X" % mask, "mask_bit0": mask_touches_bit0(mask),
                 "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None}
        if addr == GATE_AB0:
            if mn in READ_TEST:
                out["gate"]["ab0"]["read_tests"].append(entry)
            else:
                out["gate"]["ab0"]["writes"].append(entry)
                # 置位侧：bor/beor 置位掩码；stb 源值静态不可判，单列
                if mn in (BORL, BORH, BEORL, BEORH) and mask_touches_bit0(mask):
                    out["gate"]["ab0"]["bit0_setters"].append(entry)
        else:
            entry["neighbor_byte"] = "0x%02X" % (addr - GATE_AB0)
            out["gate"]["ab0"]["neighbor"].append(entry)

    # 手工解码挂账：0x21A228 体内 0x21A24C stb 回写 AB0（基址 r0=r4+4 计算，
    # 回溯窗口内无 ldi，静态不可直接恢复；语义见 helpers.0x21A228.decode）。
    out["gate"]["ab0"]["writes"].append({
        "pc": "0x21A24C", "mn": "stb", "addr": "0x9F595AB0", "base": "computed r0=r4+4",
        "disp": 4, "how": "hand-decoded", "side": "store", "mask": "0x08",
        "mask_bit0": False, "func": "0x21A228",
        "note": "RMW 回写 AB0：保留 bits0-2(0x87)、置 bit3(0x08)、清 bits4-7；前置 [AAC] 高半字节<15"})

    # 手工解码挂账：0x1204AC borl u4=1，r10=0x9F595AAC（0x120484 ldi:32），
    # 0x1204AA add r10,r10,4 → 0x9F595AB0；mask 0x01 置位 bit0。计算基址，静态回溯不可直接恢复。
    e_bit0 = {
        "pc": "0x1204AC", "mn": "borl", "addr": "0x9F595AB0",
        "base": "computed r10=0x9F595AAC+4", "disp": 4, "how": "hand-decoded",
        "side": "set", "mask": "0x01", "mask_bit0": True, "func": "0x120476",
        "note": "r10=0x9F595AAC（0x120484 ldi:32），+4 → AB0；borl #1 置 bit0(0x01)"}
    out["gate"]["ab0"]["writes"].append(e_bit0)
    out["gate"]["ab0"]["bit0_setters"].append(e_bit0)

    # 相对/计算基址、无法归因到 AB0 的候选站点（仅挂账，不计入 AB0 写者）。
    out["gate"]["relative_unresolved"] = [
        {"pc": "0x14E6E2", "mn": "borl", "func": "0x14E620", "mask": "0x01",
         "note": "r0 来自 ldub/ld 缓冲指针链（r4/r5 计算），回溯窗口内无固定基址；"
                 "静态不可归因到 AB0，不在 AB0 写者清单内"},
    ]

    # ---------- 3. 助手调用者（静态） ----------
    helper_calls = {t: {"direct": [], "indirect": []} for t in HELPERS}
    for i, pc in enumerate(pcs):
        if mns[i] in ("call", "call:d", "bra", "jmp", "jmp:d"):
            t = branch_target(pc, vals[i])
            if t in HELPERS:
                helper_calls[t]["direct"].append({
                    "site": "0x%06X" % pc, "mn": mns[i],
                    "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None})
        if mns[i] in ("call", "call:d", "jmp", "jmp:d"):
            v = vals[i]
            if "rel12" in v or "rel9" in v:
                continue
            reg = v.get("ri")
            base, how = recover_base(pcs, mns, vals, i, reg)
            if base in HELPERS:
                helper_calls[base]["indirect"].append({
                    "site": "0x%06X" % pc, "mn": mns[i], "r": "r%s" % reg,
                    "base": how,
                    "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None})

    out["gate"]["helpers"] = {
        "0x21A228": {
            "role": "gate5AB0 字节 RMW",
            "decode": [
                "0x21A228 ldi r4=0x9F595AAC",
                "0x21A232 ldub r0,[r4]（读 0x9F595AAC 高半字节）",
                "0x21A23A blt 0x21A245：高半字节 <15 跳过写",
                "0x21A23E add r0=r0+4 → 0x9F595AB0",
                "0x21A240 ldub r1,[AB0]；0x21A242 and r1,0x87（保留 bits0-2）",
                "0x21A248 or r1,0x08（置 bit3）；0x21A24C stb [AB0],r1（回写 AB0，清 bits4-7）",
                "0x21A264 间接 call 0x19C3A4；0x21A266 lduh 返回",
            ],
            "note": "回写目标是 AB0（不是邻字节 AB4）；掩码 0x87|0x08，保留 bit0，不置位 bit0。",
            "callers": helper_calls[0x21A228],
        },
        "0x242B96": {
            "role": "int 0x40 svc 包装（任务引用/终结）",
            "note": "三段 int #0x40；名表取自 svc_table.py + realos-systemcalls.properties。",
            "callers": helper_calls[0x242B96],
        },
        "0x175A82": {
            "role": "兄弟函数 A（gate 等待叶子）",
            "decode": ["0x175A82 st Rs2,[r15-]", "0x175A84 enter #1"],
            "note": "入口为 0x175A82；T2 体内 0x178BA4 间接 call 目标即此地址。",
            "callers": helper_calls[0x175A82],
        },
        "0x175AE2": {
            "role": "兄弟函数 B 的续点（非入口）",
            "decode": ["0x175AE0 stm1 #0xC0", "0x175AE2 st Rs2,[r15-]",
                       "0x175AE4 enter #1"],
            "note": "0x175AE2 是 0x175AE0 序言第二字节，ROM 内无直接/间接调用者、无 u32 指针。",
            "callers": helper_calls[0x175AE2],
        },
        "0x1706BE_0x1706D2": {
            "role": "AB0 bit0 采样 + EE68 镜像（只读 AB0）",
            "decode": [
                "0x1706BE ldi r0=0x9F595AB0",
                "0x1706C4 btstl #1（test mask 0x01，只读 bit0，不写 AB0）",
                "0x1706C6 bne:d；旧 bit0=1 → r4=1，否则 r4=0",
                "0x1706CC ldi r0=0x9F59EE68；0x1706D2 stb [EE68],r4（镜像到 EE68）",
            ],
            "note": "本站点不写 AB0；bit0 的上游触发任务/事件/外设静态未闭环。",
        },
    }

    out["summary"] = {
        "ab0_write_sites": len(out["gate"]["ab0"]["writes"]),
        "ab0_read_tests": len(out["gate"]["ab0"]["read_tests"]),
        "ab0_bit0_setters": len(out["gate"]["ab0"]["bit0_setters"]),
        "ab0_neighbor_refs": len(out["gate"]["ab0"]["neighbor"]),
        "unrecovered_sites": len(out["gate"]["unrecovered"]),
        "unrecovered_firmware_total": unrec_total,
        "task_count": count, "task_stride": "0x%X" % stride,
        "targets": {("0x%06X" % t): n for t, n in TARGETS.items()},
    }
    return out


def find_qemu():
    cands = [os.environ.get("D300_QEMU"), os.environ.get("QEMU"),
             "/home/poohfch/qemu/build-fr/qemu-system-fr"]
    for c in cands:
        if c and Path(c).is_file():
            try:
                r = subprocess.run([c, "-version"], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=5)
                if r.returncode == 0:
                    return Path(c)
            except OSError as e:
                info("QEMU 二进制不可执行", "%s: %s" % (c, e))
                continue
    return None


def run_case(qemu, work, tag, limit, sleep_s, poke_diag=False):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    trace = rd / "trace.tr"
    pnf.build_fat32_image(str(img), pnf.GEOM4)

    kw = dict(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C", D300_KEY="1",
        D300_B_DEV700="1", D300_B_DEV700_LOG="1", D300_B_STAT6500="1")
    env = pnf.base_env(**kw)

    port = pnf.free_port()
    args = [str(qemu), "-M", "d300-b", "-bios", str(FW_B), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf),
            "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.trace-insn=%d" % limit,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]

    p = g = None
    diag = {"performed": False, "note": ""}
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        g = Gdb(port, timeout=10.0)
        g.cont()
        time.sleep(sleep_s)
        g.interrupt()

        vals = {"gate": list(g.read(GATE_LO, GATE_HI - GATE_LO)),
                "src": {"D0": list(g.read(SRC_D0, 4)), "D4": list(g.read(SRC_D4, 4)),
                        "D8": list(g.read(SRC_D8, 4)), "E64": list(g.read(SRC_E64, 4)),
                        "E68": list(g.read(SRC_E68, 1)), "E6C": list(g.read(SRC_E6C, 4))},
                "state6500": list(g.read(STATE_BLOCK, STATE_HI - STATE_BLOCK)),
                "tcbs": {}, "hits": {}, "trace_steps": 0, "truncated": None}
        blob = g.read(TCB_T8, 0x20)
        vals["tcbs"]["T8"] = {"state": struct.unpack_from(">I", blob, 8)[0]}

    # 诊断反事实：poke AB0 bit0（仅基线一例；显式标注，不代表自然/真机）
        if poke_diag:
            old = g.read(GATE_AB0, 1)[0]
            try:
                resp = g.write(GATE_AB0, bytes([old | 0x01]))
                new = g.read(GATE_AB0, 1)[0]
                diag = {"performed": True, "old": "0x%02X" % old,
                        "new": "0x%02X" % new, "m_resp": resp.decode(errors="replace"),
                        "note": "诊断激励：poke AB0 bit0=1；非自然启动、非真机观测"}
            except OSError as e:
                diag = {"performed": False, "note": "M 包写失败: %s" % e}

        wanted = {v: k for k, v in SITES.items()}
        counts = {k: 0 for k in SITES}
        if trace.exists():
            with open(trace, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    parts = ln.split()
                    if len(parts) < 2:
                        continue
                    try:
                        pc = int(parts[1], 16)
                    except ValueError:
                        continue
                    vals["trace_steps"] += 1
                    if pc in wanted:
                        counts[wanted[pc]] += 1
        vals["hits"] = counts
        vals["truncated"] = vals["trace_steps"] >= limit
        vals["diagnostic"] = diag
        return vals
    finally:
        if g:
            g.close()
        if p:
            p.terminate()
            try:
                p.wait(timeout=5)
            except OSError:
                p.kill()
            if p.poll() is None:
                p.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--no-long", action="store_true")
    a = ap.parse_args()

    if not FW_B.is_file():
        print("环境错误：固件不存在: %s" % FW_B, flush=True)
        return 2

    check("固件夹具大小为 7,340,032 字节",
          FW_B.stat().st_size == 7_340_032, "size=%d" % FW_B.stat().st_size)

    static_result = static_census()

    # ---- 静态证据汇总（STATIC 口径，不作为自然运行断言） ----
    for t, e in static_result["entry"].items():
        static_info("入口普查 %s %s" % (t, e["name"]),
                    "相对 call n=%d；间接 call n=%d；B/A u32 n=%d/%d；任务表 n=%d；"
                    "TBR n=%d；8B 描述符表 n=%d；低 16 位 u16 n=%d" % (
                        len(e["direct"]), len(e["indirect"]), len(e["u32_b"]),
                        len(e["u32_a"]), len(e["task"]), len(e["tbr"]),
                        len(e["desc8"]), e["halfword_low16"]))
    g = static_result["gate"]
    static_info("AB0 绝对 RMW 写者", "n=%d" % len(g["ab0"]["writes"]))
    abs_bit0 = [w for w in g["ab0"]["writes"]
                if w["side"] == "set" and w["mask_bit0"] and w.get("how") != "hand-decoded"]
    static_info("AB0 绝对(ldi 直接恢复) bit0(0x01) 置位站点", "n=%d" % len(abs_bit0))
    static_info("AB0 计算基址 bit0(0x01) 置位站点", "n=%d" % len(g["ab0"]["bit0_setters"]))
    static_info("AB0 btst 只读测试者", "n=%d" % len(g["ab0"]["read_tests"]))
    static_info("AB0 邻字节引用", "n=%d" % len(g["ab0"]["neighbor"]))
    static_info("基址未回收站点", "窗口 0x170000..0x174000 n=%d；固件全量 n=%d" % (
        len(g["unrecovered"]), static_result["summary"]["unrecovered_firmware_total"]))
    for h, hg in g["helpers"].items():
        static_info("助手 %s 语义复核" % h, hg["role"])

    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r31_dyn_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    dynamic = {"status": "PENDING", "reason": "", "cases": {}}

    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))
        base = run_case(qemu, work, "baseline_natural", TRACE_LIMIT, 6.0, poke_diag=True)
        dynamic["cases"]["baseline_natural"] = base

        check("基线 trace 未截断", base["truncated"] is False,
              "steps=%d limit=%d" % (base["trace_steps"], TRACE_LIMIT))
        zero = all(base["hits"][k] == 0 for k in
                   ("T1_0x17827E", "T1R_0x17827A", "T2_0x178B92"))
        check("基线 T1/T1R/T2 0 命中", zero,
              "T1=%d T1R=%d T2=%d" % (base["hits"]["T1_0x17827E"],
                                      base["hits"]["T1R_0x17827A"],
                                      base["hits"]["T2_0x178B92"]))
        check("基线 tid8 仍 dormant", base["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % base["tcbs"]["T8"]["state"])

        info("基线 gate 邻字节快照", json.dumps(
            {"gate": ["0x%02X" % b for b in base["gate"]],
             "AB0": "0x%02X" % base["gate"][GATE_AB0 - GATE_LO]}, ensure_ascii=False))
        info("基线源块快照", json.dumps(base["src"], ensure_ascii=False))
        info("基线 6500 块", "前16=%s 全0=%s" % (
            base["state6500"][:16], all(b == 0 for b in base["state6500"])))
        for k, n in base["hits"].items():
            info("基线 PC 命中 %s" % k, "n=%d" % n)
        if base["diagnostic"]["performed"]:
            info("诊断 poke AB0 bit0", json.dumps(base["diagnostic"], ensure_ascii=False))

        if not a.no_long:
            long = run_case(qemu, work, "long_natural", LONG_LIMIT, 18.0)
            dynamic["cases"]["long_natural"] = long
            check("长窗 trace 未截断", long["truncated"] is False,
                  "steps=%d limit=%d" % (long["trace_steps"], LONG_LIMIT))
            info("长窗 gate 快照", "AB0=0x%02X" % long["gate"][GATE_AB0 - GATE_LO])
            for k, n in long["hits"].items():
                info("长窗 PC 命中 %s" % k, "n=%d" % n)

        dynamic["status"] = "RUN"

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R31-B",
        "tag": "dev700_entry",
        "date": "2026-12-25",
        "firmware": {"B": "data/B3000112.bin base=0x40000 TBR=0xEFC00 big-endian",
                     "A": "data/A3000111.bin base=0x80000 (对照)"},
        "scope": "0x17827E/0x178B92 入口普查、gate5AB0 bit0 上游置位者普查、助手语义复核、自然基线/长窗只读快照",
        "model_changed": False,
        "qemu_rebuilt": False,
        "qemu_changed_ch": False,
        "boundary": "动态为 QEMU 只读快照，不等同自然启动真机；静态结论基于固件反汇编；"
                    "零命中结论均以 trace 未截断为前提；poke 为诊断激励，不充自然/真机；"
                    "未回收间接调用/运行期回调槽见遗留清单。",
        "static": static_result,
        "dynamic": dynamic,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFOS), "STATIC": len(STATIC)},
        "pass_names": PASS,
        "fail_names": FAIL,
    }
    (ART / "r31_dev700_entry.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    print("JSON: %s" % (ART / "r31_dev700_entry.json"))
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
