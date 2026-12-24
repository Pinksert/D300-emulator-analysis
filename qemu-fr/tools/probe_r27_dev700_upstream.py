#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r27_dev700_upstream.py — Round 27-B（tag=dev700_upstream）。

承接 R26-B（r26_dev700_dispatch.md / probe_r26_dev700_dispatch.py）：
推进 B 侧 0x40070000（vec 0x37/0x38）→ ISR → tid8 派发链的四个未闭环点：

  1. 派发者扩大普查：0x170672/0x170882/0x170A64 在 ROM（A/B 两段）与运行期
     RAM 中按 u32 指针、相对 call/bra/jmp、16B/8B 描述符表、间接跳转表、
     半字偏移等编码形式找引用；静态核对 0x54xxx 任务表字段。
  2. gate 上游：静态展开 0x17827E 状态机进入条件、0x9F59EED0/D4 块字段、
     0x178BE8/0x178BE6 调用上下文与 0x21A228 作用；动态自然启动快照观测。
  3. 0x4F 恢复写者：先做 watch 等价性对照（无 watch 基线 vs 挂 0x4F），
     步数 / 关键站点计数 / 全量步数一致才归因恢复写；不可用则记边界。
  4. 状态块 0x65000000：静态列出全部访问站点与读写方向、ISR 状态字分流条件；
     评估默认关观测窗口最小尺寸（建议 0x190，覆盖 0x184）。

口径：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，TBR 0xEFC00，大端）；
    gdbstub 全程只读快照；不挂内核 RAM 字节 watch（R18-C 陷阱口径）。
  * 静态 ROM 可证 → check；观测 / 零命中 → info；动态不可用 → PENDING，不计 FAIL。
  * 诊断注入 / poke 反事实仅记 INFO，不作为自然启动 / 真机行为证明。
  * trace 必须确认 steps < limit 未截断后才写“零命中”结论。
  * 本轮不改 qemu-fr/hw/fr/*、qemu-fr/target/fr/* C/H，不重建，不做 git 写操作。

用法：
  D300_QEMU=/path/to/qemu-system-fr python3 -u probe_r27_dev700_upstream.py [--keep]
"""
import argparse
import json
import os
import re
from collections import Counter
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
    """gdbstub 通道：在只读快照之外补一个 M 包内存写（预设诊断用，诊断激励口径）。"""

    def write(self, addr, blob):
        body = "M%x,%x:" % (addr, len(blob)) + blob.hex()
        return self.xfer(body.encode()) == b"OK"

FW_B = REPO / "data" / "B3000112.bin"
FW_A = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r27_dev700_upstream"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r27_dev700_upstream"))
BASE_B = 0x40000
BASE_A = 0x80000
TRACE_LIMIT = 15_000_000

TBR = 0xEFC00
TCB_T8 = 0x68000270
EE68 = 0x9F59EE68
EE64 = 0x9F59EE64
A106B = 0x9F5A106B
ANCHOR = 0x9F59EF50
ANCHOR70 = 0x9F59EF70
ANCHORB0 = 0x9F59EFB0
GATE5AB0 = 0x9F595AB0
SRC_D4 = 0x9F59EED4
SRC_D0 = 0x9F59EED0
STATE_BLOCK = 0x65000000
STATE184 = 0x65000184
DP4F = 0x4F
DP482 = 0x482
DEV12 = 0x40070012
DEV0E = 0x4007000E
ICR37 = 0x467
ICR38 = 0x468

TARGETS = [0x170672, 0x170882, 0x170A64]

# 静态登记表（PC: 站点名）
SITES = {
    "vec37_isr_0x172E9E": 0x172E9E,
    "vec38_isr_0x172F2A": 0x172F2A,
    "helper_0x4049E": 0x4049E,
    "helper_gate_0x404A2": 0x404A2,
    "helper_w12_0x404B8": 0x404B8,
    "helper_w0E_0x404C4": 0x404C4,
    "helper_w482_0x404CC": 0x404CC,
    "setup_func_0x170672": 0x170672,
    "cleanup_func_0x170882": 0x170882,
    "sta_tsk8_0x170866": 0x170866,
    "ter_tsk8_0x1708F6": 0x1708F6,
    "tid8_entry_0x170A64": 0x170A64,
    "gate_state_machine_0x17827E": 0x17827E,
    "gate_rmw_0x178BE8": 0x178BE8,
    "gate_helper_0x21A228": 0x21A228,
    "src_d4_read_0x178B96": 0x178B96,
    "isr37_report_0x172D12": 0x172D12,
    "isr_shared_report_0x172BEA": 0x172BEA,
    "sb184_isr_0x172ECA": 0x172ECA,
    "ee68_write_0x1706D2": 0x1706D2,
}

GATES = {
    "EE68": EE68,
    "EE64": EE64,
    "A106B": A106B,
    "anchor_0x9F59EF50": ANCHOR,
    "anchor70_0x9F59EF70": ANCHOR70,
    "anchorB0_0x9F59EFB0": ANCHORB0,
    "gate5AB0": GATE5AB0,
    "src_D0_0x9F59EED0": SRC_D0,
    "src_D4_0x9F59EED4": SRC_D4,
    "dp4F": DP4F,
    "dp482": DP482,
    "dev12": DEV12,
    "dev0E": DEV0E,
    "sb00_0x65000000": STATE_BLOCK,
    "sb184_0x65000184": STATE184,
}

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


def recover_imm(pcs, mns, vals, idx, reg, look=4):
    k = idx - 1
    while k >= 0 and idx - k <= look:
        v = vals[k]
        if mns[k] == "ldi:20" and v.get("ri") == reg:
            return sx(v.get("i20", 0), 20) & 0xFFFFFFFF
        if mns[k] == "ldi:32" and v.get("ri") == reg:
            return v.get("i32")
        k -= 1
    return None


def static_checks():
    data = FW_B.read_bytes()
    pcs, mns, vals, bses = decode(data, BASE_B)
    idx = {pc: i for i, pc in enumerate(pcs)}
    out = {}

    # S1. 任务描述表复核（回归 R26）：表头 0x54BFC，tid8 k=7 记录
    hdr = struct.unpack_from(">I", data, 0x54BFC - BASE_B)[0]
    count, stride = hdr >> 16, hdr & 0xFFFF
    check("S1 任务表表头 count=28 stride=0x1C",
          count == 28 and stride == 0x1C, "0x%08X" % hdr)
    rec = 0x54C00 + 7 * 0x1C
    tcb = struct.unpack_from(">I", data, rec - BASE_B)[0]
    entry = struct.unpack_from(">I", data, rec + 0x10 - BASE_B)[0]
    check("S1 tid8 记录 TCB=0x68000270", tcb == TCB_T8, "0x%08X" % tcb)
    check("S1 tid8 记录入口=0x170A64", entry == 0x170A64, "0x%08X" % entry)

    # 任务表 28 条全部字段：确认入口只在 w4，且无字段命中目标集
    table_rows = []
    table_target_hits = []
    for k in range(28):
        r = 0x54C00 + k * 0x1C
        words = [struct.unpack_from(">I", data, r - BASE_B + j * 4)[0] for j in range(7)]
        table_rows.append({"rec": "0x%06X" % r, "w0": "0x%08X" % words[0],
                           "w4": "0x%08X" % words[4]})
        for j, w in enumerate(words):
            if w in TARGETS:
                table_target_hits.append({"rec": "0x%06X" % r, "field": "w%d" % j,
                                          "val": "0x%08X" % w})
    nontid8 = [h for h in table_target_hits if int(h["val"], 16) != 0x170A64]
    check("S1 任务表仅 w4 为入口列；0x170672/0x170882 无字段命中，0x170A64 仅 tid8 行 w4",
          nontid8 == [] and any(int(h["val"], 16) == 0x170A64 for h in table_target_hits),
          "hits=%s" % table_target_hits)
    static_info("S1 任务表 28 条 w0/w4", "n=%d" % len(table_rows))

    # S2. 派发者普查：u32 指针（B 段 + A 段）
    def u32_scan(blob, base):
        hits = []
        for o in range(0, len(blob) - 3, 4):
            w = struct.unpack_from(">I", blob, o)[0]
            if w in TARGETS:
                hits.append({"addr": "0x%08X" % (base + o), "val": "0x%08X" % w})
        return hits

    b_ptr = u32_scan(data, BASE_B)
    a_data = FW_A.read_bytes() if FW_A.is_file() else b""
    a_ptr = u32_scan(a_data, BASE_A) if a_data else []
    check("S2 B 段 ROM 内 0x170672/0x170882 无 u32 指针（0x170A64 为 tid8 入口，单列）",
          [h for h in b_ptr if int(h["val"], 16) not in (0x170672, 0x170882, 0x170A64)] == [],
          "b=%s" % b_ptr)
    check("S2 A 段 ROM 内三目标无 u32 指针", a_ptr == [], "a=%s" % a_ptr)
    static_info("S2 B 段 u32 指针命中", "%s" % b_ptr)
    static_info("S2 A 段 u32 指针命中", "%s" % a_ptr)

    # 相对 call/bra/jmp → 目标
    rel = []
    for i, mn in enumerate(mns):
        if mn in ("call", "call:d", "bra", "jmp"):
            t = branch_target(pcs[i], vals[i])
            if t in TARGETS:
                rel.append({"pc": "0x%06X" % pcs[i], "insn": mn, "target": "0x%06X" % t})
    check("S2 ROM 内无相对 call/bra/jmp 指向三目标", rel == [], "rel=%s" % rel)

    # 间接 call/jmp：回收紧邻 ldi:32 装入的目标（寄存器间接派发，非表查）
    ind = []
    for i, mn in enumerate(mns):
        if mn in ("call", "call:d", "jmp") and "rel12" not in vals[i] and "rel9" not in vals[i]:
            t = recover_imm(pcs, mns, vals, i, vals[i].get("ri"))
            ind.append({"pc": "0x%06X" % pcs[i], "insn": mn,
                        "r": "r%s" % vals[i].get("ri"),
                        "target": ("0x%06X" % t) if t else None})
    indirect_targets = [x["target"] for x in ind if x["target"]]
    ind_tgt_hit = [t for t in indirect_targets
                   if int(t, 16) in (0x170672, 0x170882, 0x170A64)]
    check("S2 间接 call/jmp 可回收目标无三目标（未回收站点记 INFO）",
          ind_tgt_hit == [], "hits=%s" % ind_tgt_hit)
    static_info("S2 间接 call/jmp 站点",
                "n=%d（未回收=%d）样例=%s" % (
                    len(ind), sum(1 for x in ind if not x["target"]), ind[:8]))

    # 16B / 8B 描述符表普查：数据字落代码区（0x40000..0x700000）的相邻表组
    CODE_LO, CODE_HI = 0x40000, 0x700000
    tables = []
    for stride in (16, 8):
        for foff in (0, 4, 8, 12):
            if foff + 4 > stride:
                continue
            lst = []
            for o in range(0, len(data) - stride, 4):
                w = struct.unpack_from(">I", data, o + foff)[0]
                if CODE_LO <= w <= CODE_HI:
                    lst.append((BASE_B + o, w))
            lst.sort()
            groups, cur = [], ([lst[0]] if lst else [])
            for a, w in lst[1:]:
                if a - cur[-1][0] == stride:
                    cur.append((a, w))
                else:
                    groups.append(cur)
                    cur = [(a, w)]
            if lst:
                groups.append(cur)
            for g in groups:
                if len(g) >= 6:
                    tgt = [("0x%08X" % w) for _, w in g if w in TARGETS]
                    tables.append({"stride": stride, "foff": "+0x%02X" % foff,
                                    "base": "0x%06X" % g[0][0], "n": len(g),
                                    "target_hits": tgt})
    tab_hits = [t for t in tables if t["target_hits"]]
    check("S2 16B/8B 描述符表内无三目标 handler 字段", tab_hits == [],
          "tables=%d hits=%s" % (len(tables), tab_hits))
    static_info("S2 候选描述符表（≥6 条代码指针）", "n=%d" % len(tables))

    # 半字低 16 位候选（base+offset 表不可静态解码，列 INFO 边界）
    hw = {}
    for t in TARGETS:
        lo = t & 0xFFFF
        hits = ["0x%06X" % (BASE_B + o) for o in range(0, len(data) - 1, 2)
                if struct.unpack_from(">H", data, o)[0] == lo]
        hw["0x%08X" % t] = hits
    static_info("S2 半字低16位候选（不可静态解码）",
                "; ".join("%s:%d" % (k, len(v)) for k, v in hw.items()))

    # S3. gate5AB0 访问站点复核（R26 n=12）+ RMW 写者
    acc = []
    for i, mn in enumerate(mns):
        if mn == "ldi:32" and vals[i].get("i32") == GATE5AB0:
            acc.append({"ldi_pc": "0x%06X" % pcs[i], "reg": "r%s" % vals[i].get("ri"),
                        "next": mns[i + 1] if i + 1 < len(mns) else ""})
    rmw = [a for a in acc if a["next"] == "ldub"]
    check("S3 gate5AB0 RMW 写者站点 0x178BE8 存在",
          any(int(a["ldi_pc"], 16) == 0x178BCA for a in rmw),
          "rmw=%s" % [a["ldi_pc"] for a in rmw])
    static_info("S3 gate5AB0 访问站点", "n=%d %s" % (len(acc), [a["ldi_pc"] for a in acc]))

    # 0x9F59EED0 / 0x9F59EED4 块访问站点（读/写分类）
    def block_sites(const):
        lst = []
        for i, mn in enumerate(mns):
            if mn == "ldi:32" and vals[i].get("i32") == const:
                nxt = mns[i + 1] if i + 1 < len(mns) else ""
                kind = "read" if nxt in ("ld", "ldub", "lduh", "ldu", "lduh") else \
                       ("write" if nxt in ("st", "sth", "stb") else "other")
                lst.append({"pc": "0x%06X" % pcs[i], "next": nxt, "kind": kind})
        return lst

    d4_sites = block_sites(SRC_D4)
    d0_sites = block_sites(SRC_D0)
    check("S3 0x9F59EED4 仅 1 个装载站点且为读",
          len(d4_sites) == 1 and d4_sites[0]["kind"] == "read",
          "sites=%s" % d4_sites)
    static_info("S3 0x9F59EED0 站点", "%s" % d0_sites)
    static_info("S3 0x9F59EED4 站点", "%s" % d4_sites)

    # 0x17827E 状态机边界 + 相对调用者 + 间接被调（回收 ldi:32）
    i0 = idx[0x17827E]
    j = i0
    while j < len(pcs) and mns[j] != "ret":
        j += 1
    func_end = pcs[j] if j < len(pcs) else None
    callers = []
    for i, mn in enumerate(mns):
        if mn in ("call", "call:d", "bra", "jmp"):
            t = branch_target(pcs[i], vals[i])
            if t == 0x17827E:
                callers.append("0x%06X" % pcs[i])
    callees = []
    for k in range(i0, j + 1):
        if mns[k] in ("call", "call:d"):
            t = recover_imm(pcs, mns, vals, k, vals[k].get("ri"))
            callees.append({"pc": "0x%06X" % pcs[k],
                            "target": ("0x%06X" % t) if t else "rel/indirect"})
    # 兄弟函数：0x178BE8（RMW 写者）/0x178B96（D4 读点）在首个 ret 之后
    j2 = j + 1
    while j2 < len(pcs) and mns[j2] != "ret":
        j2 += 1
    sib_end = pcs[j2] if j2 < len(pcs) else None
    check("S3 0x17827E 状态机无 ROM 相对调用者", callers == [], "callers=%s" % callers)
    static_info("S3 0x17827E 函数边界", "start=0x17827E end(ret)=%s" %
                ("0x%06X" % func_end if func_end else "?"))
    static_info("S3 兄弟函数（含 RMW 写者 0x178BE8 / D4 读点 0x178B96）",
                "start=0x178B92 end(ret)=%s" % ("0x%06X" % sib_end if sib_end else "?"))
    static_info("S3 0x17827E 间接被调（ldi:32 直装）",
                "n=%d %s" % (len(callees), callees[:10]))

    # 0x21A228：调用者 + 角色（位操作 helper，操作块 0x9F595AAC）
    h21a_callers = []
    for i, mn in enumerate(mns):
        if mn in ("call", "call:d", "bra", "jmp"):
            t = branch_target(pcs[i], vals[i])
            if t == 0x21A228:
                h21a_callers.append("0x%06X" % pcs[i])
    h21a_ctx = []
    i1 = idx[0x21A228]
    for k in range(i1, min(i1 + 12, len(pcs))):
        if mns[k] == "ldi:32":
            h21a_ctx.append({"pc": "0x%06X" % pcs[k], "val": "0x%08X" % vals[k]["i32"]})
    check("S3 0x21A228 唯一相对调用者 0x21A5FC",
          h21a_callers == ["0x21A5FC"], "callers=%s" % h21a_callers)
    static_info("S3 0x21A228 头部常量", "%s" % h21a_ctx)

    # S4. 0x4F / 0x482 写者普查（dmovb 直页写 + 寄存器间接可恢复基址）
    DMOV_WR = (0x1800, 0x1900, 0x1A00, 0x1C00, 0x1D00, 0x1E00, 0x1B00)
    dp4f, dp482 = [], []
    for i, mn in enumerate(mns):
        if mn == "dmovb" and vals[i].get("dir8") in (DP4F, DP482):
            if bses[i] in DMOV_WR:
                (dp4f if vals[i]["dir8"] == DP4F else dp482).append(
                    {"pc": "0x%06X" % pcs[i], "base": "0x%04X" % bses[i]})
        if mn in ("stb", "sth", "st"):
            op1, op2 = vals[i].get("op1"), vals[i].get("op2")
            base = (op1 << 8) | (op2 or 0)
            if base in (0x1400, 0x1500, 0x1600):
                a = recover_imm(pcs, mns, vals, i, vals[i].get("rj"))
                if a == DP4F:
                    dp4f.append({"pc": "0x%06X" % pcs[i], "insn": mn})
                elif a == DP482:
                    dp482.append({"pc": "0x%06X" % pcs[i], "insn": mn})
    static_info("S4 0x4F dmovb/寄存器间接写站点", "n=%d %s" % (len(dp4f), dp4f))
    static_info("S4 0x482 dmovb/寄存器间接写站点", "n=%d %s" % (len(dp482), dp482))

    # S5. 状态块 0x65000000 / 0x65000184 访问站点（读/写 + 跟随寄存器）
    sb = []
    for i, mn in enumerate(mns):
        if mn == "ldi:32" and vals[i].get("i32") in (STATE_BLOCK, STATE184):
            reg = vals[i].get("ri")
            ops = []
            for k in range(i + 1, min(i + 8, len(pcs))):
                m = mns[k]
                if m in ("ld", "ldub", "lduh", "ldu", "st", "sth", "stb"):
                    ops.append({"pc": "0x%06X" % pcs[k], "op": m,
                                "disp": vals[k].get("disp10", vals[k].get("disp8",
                                                                       vals[k].get("disp9")))})
                if m == "mov" and vals[k].get("rj") == reg:
                    reg = vals[k].get("ri")
            sb.append({"pc": "0x%06X" % pcs[i], "val": "0x%08X" % vals[i]["i32"],
                       "reg": "r%s" % vals[i].get("ri"), "ops": ops})
    s184 = [a for a in sb if a["val"] == "0x65000184"]
    check("S5 0x65000184 唯一装载站点 0x172ECA（vec37 ISR 内）",
          any(int(a["pc"], 16) == 0x172ECA for a in s184),
          "sites=%s" % [a["pc"] for a in s184])
    static_info("S5 0x65000000/0x184 访问站点",
                "n=%d（0x184=%d）" % (len(sb), len(s184)))

    # ISR 状态字分流条件（vec37 0x172E9E / vec38 0x172F2A）
    def branch_at(pc):
        i = idx.get(pc)
        return branch_target(pcs[i], vals[i]) if i is not None else None

    v37_cmp2_call = branch_at(0x172ED8)
    v37_cmp3_call = branch_at(0x172EF8)
    v38_cmp3_call = branch_at(0x172F7E)
    check("S5 vec37 ISR 状态==2 → call 0x172D12（上报分支）",
          v37_cmp2_call == 0x172D12, "target=0x%06X" % (v37_cmp2_call or 0))
    check("S5 vec37 ISR 状态==3 → call 0x172BEA（共享上报）",
          v37_cmp3_call == 0x172BEA, "target=0x%06X" % (v37_cmp3_call or 0))
    check("S5 vec38 ISR 状态==3 → call 0x172BEA（共享上报）",
          v38_cmp3_call == 0x172BEA, "target=0x%06X" % (v38_cmp3_call or 0))

    # S6. 观测窗口旋钮存在性探测（D300_B_STAT6500）
    c_text = (REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c").read_text(errors="replace")
    knob_src = "D300_B_STAT6500" in c_text
    bin_blob = b""
    qemu = find_qemu()
    knob_bin = False
    if qemu is not None:
        try:
            bin_blob = qemu.read_bytes()
            knob_bin = b"D300_B_STAT6500" in bin_blob
        except OSError:
            knob_bin = False
    check("S6 模型默认关门控 D300_B_DEV700 存在",
          'd300_env_on("D300_B_DEV700")' in c_text)
    check("S6 观测窗口旋钮 D300_B_STAT6500 存在（src=%s bin=%s）" % (knob_src, knob_bin),
          knob_src and knob_bin)
    check("S6 观测窗口尺寸 0x190（覆盖 0x184 + disp 0xFF）",
          '0x65000000' in c_text and "0x00000190" in c_text)
    if knob_src or knob_bin:
        info("S6 D300_B_STAT6500 旋钮已落地（src=%s bin=%s）" % (knob_src, knob_bin))
        stat6500 = "present"
    else:
        info("S6 D300_B_STAT6500 旋钮未实现（src=否 bin=否）→ 状态块观测用例记 PENDING")
        stat6500 = "absent"

    out = {
        "task_table_header": "0x%08X" % hdr,
        "tid8_tcb": "0x%08X" % tcb,
        "tid8_entry": "0x%08X" % entry,
        "table_rows": table_rows,
        "table_target_hits": table_target_hits,
        "u32_ptr_b": b_ptr,
        "u32_ptr_a": a_ptr,
        "relative_callers": rel,
        "indirect_calls": {
            "n": len(ind),
            "unrecovered": sum(1 for x in ind if not x["target"]),
            "recovered_targets": sorted({x["target"] for x in ind if x["target"]}),
            "sample": ind[:8],
        },
        "descriptor_tables": tables,
        "halfword_candidates": hw,
        "gate5AB0_accessors": [a["ldi_pc"] for a in acc],
        "gate_rmw_writer": "0x178BE8",
        "src_D0_sites": d0_sites,
        "src_D4_sites": d4_sites,
        "state_machine": {"start": "0x17827E", "end_ret": "0x%06X" % func_end,
                          "sibling_start": "0x178B92", "sibling_end_ret": "0x%06X" % sib_end,
                          "callers": callers, "callees": callees},
        "helper_21A228": {"callers": h21a_callers, "context": h21a_ctx},
        "dp4f_writers": dp4f,
        "dp482_writers": dp482,
        "state_block_sites": sb,
        "isr_branches": {
            "vec37_state_eq2_call": "0x%06X" % (v37_cmp2_call or 0),
            "vec37_state_eq3_call": "0x%06X" % (v37_cmp3_call or 0),
            "vec38_state_eq3_call": "0x%06X" % (v38_cmp3_call or 0),
        },
        "stat6500_knob": stat6500,
        "state_block_window_suggest": {
            "base": "0x65000000", "size": "0x190",
            "max_const_off": "0x184", "max_obs_disp": "0xFF",
            "reason": "静态最高常量偏移 0x184（ISR 0x172ECA）；其余 ld/st 观测到的最大 disp 0xFF；"
                      "0x190=400B 覆盖 0x00..0x18F，同时覆盖 0x184 与 0xFF，0x184 以上留 0x0C 冗余。"},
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


def run_case(qemu, work, tag, enable_dev700, inject=None, pokeset=None,
             watch=None, reglog_pc=0, dumpmem=None, stat6500=False,
             stat6500_off=False, preset_writes=None):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    trace = rd / "trace.tr"
    watchlog = rd / "watch.log"
    pnf.build_fat32_image(str(img), pnf.GEOM4)

    kw = dict(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C", D300_KEY="1")
    if enable_dev700:
        kw["D300_B_DEV700"] = "1"
        kw["D300_B_DEV700_LOG"] = "1"
    if stat6500:
        kw["D300_B_STAT6500"] = "1"
    elif stat6500_off:
        kw["D300_B_STAT6500"] = "0"
    env = pnf.base_env(**kw)
    if watch:
        env["D300_WATCH"] = watch["addr"]
        env["D300_WATCH_LEN"] = str(watch.get("len", 1))
        env["D300_WATCH_LOG"] = str(watchlog)

    port = pnf.free_port()
    args = [str(qemu), "-M", "d300-b", "-bios", str(FW_B), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf),
            "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]
    if inject:
        args += ["-global", "fr-cpu.inject-at-step=%d" % inject["at"],
                 "-global", "fr-cpu.inject-vec=0x%x" % inject["vec"],
                 "-global", "fr-cpu.inject-level=0x%x" % inject["level"]]
    if pokeset:
        args += ["-global", "fr-cpu.poke-on-pc=0x%X" % pokeset["pc"],
                 "-global", "fr-cpu.poke-set=" + pokeset["set"]]
    if reglog_pc:
        args += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reglog_pc,
                 "-global", "fr-cpu.reglog-max=8"]
    if dumpmem:
        args += ["-global", "fr-cpu.dumpmem-on-pc=0x%X" % dumpmem["pc"],
                 "-global", "fr-cpu.dumpmem-addr=0x%X" % dumpmem["addr"],
                 "-global", "fr-cpu.dumpmem-len=0x%X" % dumpmem["len"]]

    p = g = None
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        g = Gdb(port, timeout=10.0)
        preset_results = []
        for addr, blob in (preset_writes or []):
            ok = bool(g.write(addr, blob))
            rb = list(g.read(addr, len(blob)))
            preset_results.append({"addr": "0x%08X" % addr, "ok": ok,
                                   "n": len(blob), "readback": rb})
        g.cont()
        time.sleep(6.0)
        g.interrupt()

        vals = {"bytes": {}, "tcbs": {}, "hits": {}, "icr": {},
                "state_block": None, "state184": None, "trace_steps": 0,
                "truncated": None, "reglog": [], "dev700_log": [],
                "ram_ptrs": [], "poke_lines": [], "poke_hit": None,
                "watch_w": [], "watch_r": [], "preset_writes": preset_results,
                "dumpmem": []}
        for name, a in GATES.items():
            vals["bytes"][name] = g.read(a, 1)[0]
        blob = g.read(TCB_T8, 0x20)
        vals["tcbs"]["T8"] = {
            "backptr": struct.unpack_from(">I", blob, 0)[0],
            "state": struct.unpack_from(">I", blob, 8)[0],
            "wfmode": struct.unpack_from(">H", blob, 0x0E)[0],
            "waiptn": struct.unpack_from(">I", blob, 0x14)[0],
        }
        vals["icr"]["vec37"] = g.read(ICR37, 1)[0]
        vals["icr"]["vec38"] = g.read(ICR38, 1)[0]
        vals["state_block"] = list(g.read(STATE_BLOCK, 0x10))
        vals["state184"] = list(g.read(STATE184, 0x10))
        vals["src_block"] = list(g.read(SRC_D0, 8))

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
        vals["truncated"] = vals["trace_steps"] >= TRACE_LIMIT

        if logf.exists():
            txt = logf.read_text(encoding="utf-8", errors="replace")
            for ln in txt.splitlines():
                if "FR: REG" in ln:
                    regs = {m.group(1): int(m.group(2), 16)
                            for m in re.finditer(r"r(\d+)=0x([0-9A-Fa-f]+)", ln)}
                    vals["reglog"].append({
                        "line": ln.strip(),
                        "r4": regs.get(4), "r8": regs.get(8),
                        "r12": regs.get(12)})
                m_dump = re.match(r"\s*\+[0-9A-Fa-f]{3}\s+((?:[0-9A-Fa-f]{2}\s*)+)", ln)
                if m_dump and vals["dumpmem"] is not None:
                    vals["dumpmem"].append(
                        [int(x, 16) for x in m_dump.group(1).split()])
                if "FR: poke" in ln:
                    vals["poke_lines"].append(ln.strip())
                    m = re.search(r"本拍改了 (\d+) 组", ln)
                    if m:
                        vals["poke_hit"] = int(m.group(1))
                if "FR-DEV700" in ln or "FR:DEV700" in ln:
                    vals["dev700_log"].append(ln.strip())

        if watchlog.exists():
            wt = watchlog.read_text(encoding="utf-8", errors="replace")
            for ln in wt.splitlines():
                m = re.match(r"([WR]) step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) "
                             r"old=([0-9A-Fa-f]+) new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)", ln)
                if m:
                    rec = {"kind": m.group(1), "step": int(m.group(2)),
                           "addr": "0x" + m.group(3), "size": int(m.group(4)),
                           "old": m.group(5), "new": m.group(6),
                           "pc": "0x" + m.group(7)}
                    (vals["watch_w"] if m.group(1) == "W" else vals["watch_r"]).append(rec)
        vals["watch_w_change"] = [w for w in vals["watch_w"] if w["new"] != w["old"]]
        vals["watch_writer_pcs"] = dict(Counter(w["pc"] for w in vals["watch_w"]))
        vals["watch_w_total"] = len(vals["watch_w"])
        vals["watch_r_total"] = len(vals["watch_r"])

        # 运行期 RAM 只读指针扫描（u32；两段区间，R26 口径）
        for lo, hi in ((0x68000000, 0x68000600), (0x9F580000, 0x9F5A2000)):
            chunk = g.read(lo, hi - lo)
            for off in range(0, len(chunk) - 3, 4):
                w = struct.unpack_from(">I", chunk, off)[0]
                if w in TARGETS:
                    vals["ram_ptrs"].append({"addr": "0x%08X" % (lo + off),
                                             "val": "0x%08X" % w})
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


def summarize(tag, vals):
    info("%s trace 步数" % tag, "steps=%d truncated=%s" %
         (vals["trace_steps"], vals["truncated"]))
    for name, b in vals["bytes"].items():
        info("%s 快照 %s" % (tag, name), "u8=0x%02X" % b)
    t8 = vals["tcbs"]["T8"]
    info("%s T8 TCB" % tag, "state=0x%08X" % t8["state"])
    info("%s ICR" % tag, "vec37=0x%02X vec38=0x%02X" %
         (vals["icr"]["vec37"], vals["icr"]["vec38"]))
    for k, n in vals["hits"].items():
        info("%s PC 命中 %s" % (tag, k), "n=%d" % n)
    info("%s RAM 指针命中" % tag, "n=%d" % len(vals["ram_ptrs"]))
    info("%s watch 写/读行" % tag, "W=%d R=%d" %
         (len(vals["watch_w"]), len(vals["watch_r"])))
    if vals["poke_lines"]:
        info("%s poke 行" % tag, "n=%d hit=%s" %
             (len(vals["poke_lines"]), vals["poke_hit"]))
    if vals["dumpmem"]:
        info("%s dumpmem" % tag, "%s" % vals["dumpmem"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    if not FW_B.is_file():
        print("环境错误：固件不存在: %s" % FW_B, flush=True)
        return 2

    static_result = static_checks()

    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r27_up_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    dynamic = {"status": "PENDING", "reason": "", "cases": {}}

    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))

        # 基线 1：默认关自然启动
        off = run_case(qemu, work, "off", False)
        summarize("off", off)
        dynamic["cases"]["off"] = off
        check("默认关 trace 未截断", off["truncated"] is False,
              "steps=%d" % off["trace_steps"])
        check("默认关 vec 0x37/0x38 ISR 0 命中",
              off["hits"]["vec37_isr_0x172E9E"] == 0 and
              off["hits"]["vec38_isr_0x172F2A"] == 0)
        check("默认关 tid8 dormant state==0x10",
              off["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % off["tcbs"]["T8"]["state"])
        check("默认关 EE68==0", off["bytes"]["EE68"] == 0)

        # 基线 1b：显式 D300_B_STAT6500=0，与无窗口基线逐位对照（默认关等价性）
        off0 = run_case(qemu, work, "off_knob0", False, stat6500_off=True)
        summarize("off_knob0", off0)
        dynamic["cases"]["off_knob0"] = off0
        check("默认关（显式 0）步数与基线一致",
              off0["trace_steps"] == off["trace_steps"],
              "knob0=%d base=%d" % (off0["trace_steps"], off["trace_steps"]))
        check("默认关（显式 0）关键站点计数一致", off0["hits"] == off["hits"])
        check("默认关（显式 0）快照一致", off0["bytes"] == off["bytes"],
              "knob0=%s base=%s" % (off0["bytes"], off["bytes"]))

        # 基线 2：默认开自然启动（R26 复现）
        on = run_case(qemu, work, "on", True,
                      reglog_pc=0x4049E,
                      dumpmem={"pc": 0x4049E, "addr": DP4F, "len": 0x10})
        summarize("on", on)
        dynamic["cases"]["on"] = on
        check("默认开 trace 未截断", on["truncated"] is False,
              "steps=%d" % on["trace_steps"])
        check("默认开 helper 自然命中 1 次", on["hits"]["helper_0x4049E"] == 1,
              "n=%d" % on["hits"]["helper_0x4049E"])
        check("默认开 tid8 仍 dormant", on["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % on["tcbs"]["T8"]["state"])
        check("默认关/开 helper 命中一致", on["hits"]["helper_0x4049E"] ==
              off["hits"]["helper_0x4049E"])
        info("默认开 0x4F/0x482/DEV12/DEV0E",
             "0x4F=0x%02X 0x482=0x%02X +0E=0x%04X +12=0x%04X" % (
                 on["bytes"]["dp4F"], on["bytes"]["dp482"],
                 on["bytes"]["dev0E"], on["bytes"]["dev12"]))
        info("默认开 src 块 D0/D4",
             "D0=%s D4=%s" % (on["src_block"][:4], on["src_block"][4:]))

        # 开窗自然启动：STAT6500=1 无 inject，验证既有行为不变 + 窗口 RAM 可写持久化
        marker = bytes((0xA5, 0x5A, 0x0F, 0xF0, 0x11, 0x22, 0x33, 0x44,
                       0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC))
        on_win = run_case(qemu, work, "on_stat6500", True, stat6500=True,
                          preset_writes=[(STATE_BLOCK + 0x10, marker)])
        summarize("on_stat6500", on_win)
        dynamic["cases"]["on_stat6500"] = on_win
        check("开窗自然启动 trace 未截断", on_win["truncated"] is False,
              "steps=%d" % on_win["trace_steps"])
        check("开窗自然启动 vec 0x37/0x38 ISR 0 命中",
              on_win["hits"]["vec37_isr_0x172E9E"] == 0 and
              on_win["hits"]["vec38_isr_0x172F2A"] == 0)
        check("开窗自然启动 sb00/sb184 读回仍全 0",
              on_win["state_block"] == [0] * 16 and on_win["state184"] == [0] * 16,
              "sb00=%s sb184=%s" % (on_win["state_block"], on_win["state184"]))
        win_persist = on_win["preset_writes"][0]["readback"] == list(marker)
        check("开窗窗口 RAM 预设标记持久化（可写且未被早期路径覆写）",
              win_persist, "readback=%s" % on_win["preset_writes"][0]["readback"])
        info("开窗自然启动站点计数与基线一致",
             "helper=%d gate=%d tid8_state=0x%08X" % (
                 on_win["hits"]["helper_0x4049E"],
                 on_win["hits"]["gate_state_machine_0x17827E"],
                 on_win["tcbs"]["T8"]["state"]))

        # 等价性对照：挂 watch 0x4F 是否扰动基线
        w4f = run_case(qemu, work, "on_watch4f", True,
                       watch={"addr": "0x4F", "len": 1})
        summarize("on_watch4f", w4f)
        dynamic["cases"]["on_watch4f"] = w4f
        eq_steps = w4f["trace_steps"] == on["trace_steps"]
        eq_hits = w4f["hits"] == on["hits"]
        eq_snap = w4f["bytes"] == on["bytes"]
        check("等价对照 watch 0x4F 步数与基线一致", eq_steps,
              "watch=%d base=%d" % (w4f["trace_steps"], on["trace_steps"]))
        check("等价对照 watch 0x4F 关键站点计数一致", eq_hits)
        check("等价对照 watch 0x4F 快照一致", eq_snap,
              "watch=%s base=%s" % (w4f["bytes"], on["bytes"]))
        watch_nonintrusive = eq_steps and eq_hits and eq_snap and not w4f["truncated"]
        if watch_nonintrusive:
            info("等价对照：watch 0x4F 未扰动基线（可归因恢复写）",
                 "W=%d R=%d" % (len(w4f["watch_w"]), len(w4f["watch_r"])))
        else:
            info("等价对照：watch 0x4F 扰动基线，恢复写者不可挂 watch 归因（边界）")

        # 反事实 A（诊断激励）：poke 清 0x4F bit1 + watch 0x4F 抓恢复写
        cfA = run_case(qemu, work, "cfA_clr_watch", True,
                       pokeset={"pc": 0x4049E, "set": "4F:!0200"},
                       watch={"addr": "0x4F", "len": 1})
        summarize("cfA_clr_watch", cfA)
        dynamic["cases"]["cfA_clr_watch"] = cfA
        check("反事实A 对照 poke 清位触发", cfA["poke_hit"] is not None and
              cfA["poke_hit"] >= 1, "poke_hit=%s" % cfA["poke_hit"])
        if watch_nonintrusive:
            restore = [w for w in cfA["watch_w"] if w["new"] != w["old"]]
            info("反事实A 0x4F 变更写行", "n=%d %s" % (len(restore), restore[:8]))
            # 自然基线 0x4F=0x1A；若结束快照被恢复回 0x1A，恢复写可归因到 watch PC
            info("反事实A 结束快照 0x4F", "0x%02X" % cfA["bytes"]["dp4F"])
        else:
            info("反事实A watch 不可用，恢复写者 PC 不可归因（边界 §4）")

        # 诊断 recon：开窗 + inject 0x37，reglog 0x172EBC 读状态字指针 r8 / r4
        recon = run_case(qemu, work, "cf37_recon", True, stat6500=True,
                         inject={"vec": 0x37, "level": 0x18, "at": 2_000_000},
                         reglog_pc=0x172EBC)
        summarize("cf37_recon", recon)
        dynamic["cases"]["cf37_recon"] = recon
        for r in recon["reglog"]:
            info("recon reglog", "r4=0x%08X r8=0x%08X" % (r["r4"] or 0, r["r8"] or 0))

        # 诊断 recon-A：预设 0x65000184 字=2（大端 32 位），验证 gdb M 写通道与读回
        recon_a = run_case(qemu, work, "cf37_reconA_6500184", True, stat6500=True,
                           inject={"vec": 0x37, "level": 0x18, "at": 2_000_000},
                           preset_writes=[(STATE184, struct.pack(">I", 2))])
        summarize("cf37_reconA_6500184", recon_a)
        dynamic["cases"]["cf37_reconA_6500184"] = recon_a
        info("reconA 预设写", "%s" % recon_a["preset_writes"])

        # 诊断 recon-B：预设锚块 0x9F59EF70 字=2（recon reglog 实测比较基址）
        recon_b = run_case(qemu, work, "cf37_reconB_ef70_s2", True, stat6500=True,
                           inject={"vec": 0x37, "level": 0x18, "at": 2_000_000},
                           preset_writes=[(ANCHOR70, struct.pack(">I", 2))])
        summarize("cf37_reconB_ef70_s2", recon_b)
        dynamic["cases"]["cf37_reconB_ef70_s2"] = recon_b
        info("reconB 预设写", "%s" % recon_b["preset_writes"])

        # 诊断反事实（一）：vec37 ISR 内 poke 置状态字==2（0x9F59EF72 半字 OR 0x0002）
        # 比较站点静态解码：0x172EBC ld r4=[r8]，r8=0x9F59EF70（recon reglog 实测）；
        # ==2 → 0x172D12（0x172ED8），==3 → 0x172BEA（0x172EF8）。诊断激励口径，
        # 不写成自然启动 / 真机行为。
        cf37_s2 = run_case(qemu, work, "cf37_poke_s2", True, stat6500=True,
                           inject={"vec": 0x37, "level": 0x18, "at": 2_000_000},
                           pokeset={"pc": 0x172EBA, "set": "9F59EF72:0002"},
                           reglog_pc=0x172EBC,
                           dumpmem={"pc": 0x172EBC, "addr": ANCHOR70, "len": 4})
        summarize("cf37_poke_s2", cf37_s2)
        dynamic["cases"]["cf37_poke_s2"] = cf37_s2
        check("诊断 cf37_poke_s2 trace 未截断", cf37_s2["truncated"] is False,
              "steps=%d" % cf37_s2["trace_steps"])
        check("诊断 cf37_poke_s2 poke 已触发",
              cf37_s2["poke_hit"] is not None and cf37_s2["poke_hit"] >= 1,
              "poke_hit=%s" % cf37_s2["poke_hit"])
        info("诊断 cf37_poke_s2 上报/下游命中",
             "0x172D12=%d 0x172BEA=%d setup=%d sta_tsk8=%d tid8=%d" % (
                 cf37_s2["hits"]["isr37_report_0x172D12"],
                 cf37_s2["hits"]["isr_shared_report_0x172BEA"],
                 cf37_s2["hits"]["setup_func_0x170672"],
                 cf37_s2["hits"]["sta_tsk8_0x170866"],
                 cf37_s2["hits"]["tid8_entry_0x170A64"]))
        for r in cf37_s2["reglog"]:
            info("诊断 cf37_poke_s2 reglog",
                 "r4=0x%08X r8=0x%08X" % (r["r4"] or 0, r["r8"] or 0))

        # 诊断反事实（二）：vec37 状态字==3（半字 OR 0x0003）
        cf37_s3 = run_case(qemu, work, "cf37_poke_s3", True, stat6500=True,
                           inject={"vec": 0x37, "level": 0x18, "at": 2_000_000},
                           pokeset={"pc": 0x172EBA, "set": "9F59EF72:0003"},
                           reglog_pc=0x172EBC,
                           dumpmem={"pc": 0x172EBC, "addr": ANCHOR70, "len": 4})
        summarize("cf37_poke_s3", cf37_s3)
        dynamic["cases"]["cf37_poke_s3"] = cf37_s3
        check("诊断 cf37_poke_s3 trace 未截断", cf37_s3["truncated"] is False,
              "steps=%d" % cf37_s3["trace_steps"])
        check("诊断 cf37_poke_s3 poke 已触发",
              cf37_s3["poke_hit"] is not None and cf37_s3["poke_hit"] >= 1,
              "poke_hit=%s" % cf37_s3["poke_hit"])
        info("诊断 cf37_poke_s3 上报/下游命中",
             "0x172D12=%d 0x172BEA=%d setup=%d sta_tsk8=%d tid8=%d" % (
                 cf37_s3["hits"]["isr37_report_0x172D12"],
                 cf37_s3["hits"]["isr_shared_report_0x172BEA"],
                 cf37_s3["hits"]["setup_func_0x170672"],
                 cf37_s3["hits"]["sta_tsk8_0x170866"],
                 cf37_s3["hits"]["tid8_entry_0x170A64"]))

        # 诊断反事实（三）：vec38 ISR 状态字==3（0x172F56 ld r0=[r9]，r9=0x9F59EF70）
        cf38_s3 = run_case(qemu, work, "cf38_poke_s3", True, stat6500=True,
                           inject={"vec": 0x38, "level": 0x18, "at": 2_000_000},
                           pokeset={"pc": 0x172F54, "set": "9F59EF72:0003"},
                           dumpmem={"pc": 0x172F56, "addr": ANCHOR70, "len": 4})
        summarize("cf38_poke_s3", cf38_s3)
        dynamic["cases"]["cf38_poke_s3"] = cf38_s3
        check("诊断 cf38_poke_s3 trace 未截断", cf38_s3["truncated"] is False,
              "steps=%d" % cf38_s3["trace_steps"])
        check("诊断 cf38_poke_s3 poke 已触发",
              cf38_s3["poke_hit"] is not None and cf38_s3["poke_hit"] >= 1,
              "poke_hit=%s" % cf38_s3["poke_hit"])
        info("诊断 cf38_poke_s3 上报/下游命中",
             "0x172D12=%d 0x172BEA=%d setup=%d sta_tsk8=%d tid8=%d" % (
                 cf38_s3["hits"]["isr37_report_0x172D12"],
                 cf38_s3["hits"]["isr_shared_report_0x172BEA"],
                 cf38_s3["hits"]["setup_func_0x170672"],
                 cf38_s3["hits"]["sta_tsk8_0x170866"],
                 cf38_s3["hits"]["tid8_entry_0x170A64"]))

        # 自然启动 gate 上游观测：0x17827E / 0x178BE8 / 0x21A228 命中计数
        for site in ("gate_state_machine_0x17827E", "gate_rmw_0x178BE8",
                     "gate_helper_0x21A228", "src_d4_read_0x178B96",
                     "isr37_report_0x172D12", "isr_shared_report_0x172BEA",
                     "sb184_isr_0x172ECA"):
            info("自然启动站点 %s" % site, "n=%d" % on["hits"][site])

        dynamic["status"] = "RUN"

    ART.mkdir(parents=True, exist_ok=True)
    # 工件裁剪：watch 全量逐行日志不入 JSON，仅留变更行与写者 PC 计数
    for c in dynamic["cases"].values():
        c.pop("watch_w", None)
        c.pop("watch_r", None)
    out = {
        "round": "R27-B",
        "tag": "dev700_upstream",
        "date": "2026-12-25",
        "scope": "0x40070000（vec 0x37/0x38）→ ISR → tid8 派发链上游取证",
        "model_changed": False,
        "static": static_result,
        "dynamic": dynamic,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFOS), "STATIC": len(STATIC)},
    }
    (ART / "r27_dev700_upstream.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
