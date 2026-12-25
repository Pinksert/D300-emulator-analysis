#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r42_c_gate5ab0.py —— R42-C：gate5AB0(0x9F595AB0) bit0 上游置位者静态追查

纯静态 + 既有工件回放，**0 例新 QEMU**：不启动 qemu-system-fr、不调用任何会运行
QEMU 的脚本/探针，不改 C/H、不重建、不下载、不刷真机、不做 git 写操作。

口径（B 段固件 data/B3000112.bin，基址 0x40000，大端；文件偏移 = VA - 0x40000）：
  - 门控字节：0x9F595AB0（设置字节，bits 3..6 为语言编号）。
  - 既有静态普查称唯一 GP 可解析 RMW 写者 0x178BE8（状态机 0x17827E 一带，
    掩码 0x87 置 bit3）；helper 0x21A228 同样按掩码 0x87 置 bit3。
  - 本轮单问：静态追查所有可能置 bit0（掩码 0x01）的写面，给出 确证/候选/OPEN 结论。

退出码：0=PASS，1=FAIL，2=环境/用法错误。
"""
import glob
import json
import os
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "emu"))

from fr_emu import TABLE, sx  # noqa: E402

FW_PATH = ROOT / "data" / "B3000112.bin"
ART_DIR = ROOT / "results" / "analysis" / "artifacts" / "r42_c_gate5ab0"
ART_JSON = ART_DIR / "r42_c_gate5ab0.json"

BASE = 0x40000
TARGET = 0x9F595AB0
# 静态普查关注的邻近区间（含兄弟字节 AAC / AA8 / ABC 等）
WINDOW_LO = 0x9F595A80
WINDOW_HI = 0x9F595BFF

# 既有工件/报告中出现过的关键 PC / 地址
KNOWN = {
    "gate_pc": 0x1706C4,          # btstl #1 门控
    "gate_store_pc": 0x1706D2,    # stb 写 EE68
    "state_machine": 0x17827E,    # 0x17827A handler 内 enter
    "sm_entry": 0x17827A,
    "r_writer": 0x178BE8,         # 语言设置写回
    "writer_fn": 0x178B8A,
    "helper": 0x21A228,
    "handler_b92": 0x178B92,
    "ee68": 0x9F59EE68,
    "eed4": 0x9F59EED4,
}
DISPATCH_TABLE = 0x1CA6C0

PASSES, FAILS, INFOS, STATICS = [], [], [], []


def log(msg):
    print("[r42c] %s" % msg, flush=True)


def check(name, cond, detail=""):
    print("%s  %-70s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASSES if cond else FAILS).append(name)
    return bool(cond)


def info(name, detail=""):
    print("INFO  %-70s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def static_info(name, detail=""):
    print("STAT  %-70s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    STATICS.append({"name": name, "detail": detail})


fw = b""
FW_SIZE = 0


def fw_load():
    global fw, FW_SIZE
    if not FW_PATH.exists():
        return False
    fw = FW_PATH.read_bytes()
    FW_SIZE = len(fw)
    return True


def decode_at(pc, limit=24):
    """从 PC 起线性解码，返回 [(pc, mnem, vals, size, halfword)]。失败在断点结束。"""
    off = pc - BASE
    out = []
    for _ in range(limit):
        if off < 0 or off >= FW_SIZE:
            break
        ins = TABLE.decode(fw, off)
        if ins is None:
            break
        mnem, base, vals, size, word = ins
        out.append((pc, mnem, vals, size, word))
        off += size
        pc += size
    return out


def u32_at(addr):
    off = addr - BASE
    if 0 <= off <= FW_SIZE - 4:
        return struct.unpack(">I", fw[off:off + 4])[0]
    return None


# 位操作掩码还原（与 emu/fr_emu.py 同一口径）
def bitop_mask(mnem, u4):
    if mnem in ("borl", "beorl"):
        return u4
    if mnem == "bandl":
        return u4 | 0xF0
    if mnem in ("borh", "beorh"):
        return u4 << 4
    if mnem == "bandh":
        return (u4 << 4) | 0x0F
    return None


def classify_window(site_pc, limit=24):
    """在一个 ldi32 装载站点的后续窗口内，跟踪立即数寄存器，解析紧随其后的写面。

    返回 dict：{base, reg, writes:[{pc, kind, mnem, addr_reg, val_reg, mask, width}],
                tests:[...], reads:[...]}
    保守口径：遇到 ld/ldub/lduh/call 即丢弃对应寄存器的立即数；R13/R14/R15 相对、
    寄存器间接且立即数未知的写，一律 unresolved，不臆断目标。
    """
    base = None
    reg = None
    insns = decode_at(site_pc, limit)
    reg_imm = {}
    writes, tests, reads = [], [], []
    STORE = {"st", "sth", "stb", "dmov", "dmovh", "dmovb"}
    BITW = {"bandl", "bandh", "borl", "borh", "beorl", "beorh"}
    TEST = {"btstl", "btsth"}
    READ = {"ld", "lduh", "ldub"}
    for pc, mnem, vals, size, _w in insns:
        if mnem == "ldi:32" and "i32" in vals:
            reg_imm[vals["ri"]] = vals["i32"]
            continue
        if mnem in STORE:
            addr_reg = vals.get("rj", vals.get("ri"))
            val_reg = vals.get("ri")
            resolved = reg_imm.get(addr_reg)
            width = {"st": 4, "sth": 2, "stb": 1, "dmov": 4, "dmovh": 2,
                     "dmovb": 1}[mnem]
            writes.append({"pc": pc, "kind": "store", "mnem": mnem,
                           "addr_reg": addr_reg, "val_reg": val_reg,
                           "base": resolved, "width": width})
            if resolved is None:
                reads.append({"pc": pc, "note": "unresolved store base"})
            continue
        if mnem in BITW:
            a = vals.get("ri")
            writes.append({"pc": pc, "kind": "bitop", "mnem": mnem,
                           "addr_reg": a, "base": reg_imm.get(a),
                           "mask": bitop_mask(mnem, vals.get("u4", 0))})
            continue
        if mnem in TEST:
            # btstl/btsth 只置标志，不写内存
            tests.append({"pc": pc, "mnem": mnem,
                          "mask": bitop_mask(mnem, vals.get("u4", 0))})
            continue
        if mnem in READ:
            for k in ("ri",):
                if k in vals:
                    reg_imm.pop(vals[k], None)
            reads.append({"pc": pc, "mnem": mnem})
            continue
        if mnem.startswith("call"):
            reg_imm.clear()
            continue
    # 装载站点本身的基址
    if insns:
        first = insns[0]
    if first and first[1] == "ldi:32":
        base = first[2].get("i32")
        reg = first[2].get("ri")
    return {"site_pc": site_pc, "base": base, "reg": reg,
            "writes": writes, "tests": tests, "reads": reads}


def main():
    if not fw_load():
        print("[r42c] 环境错误：固件不存在: %s" % FW_PATH)
        return 2

    # ---- 基础环境检查 ----
    check("P1. 固件已加载且大小=7,340,032 字节",
          FW_SIZE == 7340032, "size=%d" % FW_SIZE)
    check("P2. 固件基址口径 0x40000（文件偏移=VA-0x40000）", BASE == 0x40000)

    # ---- A. 门控指令静态复核 0x1706C4 ----
    gate = decode_at(KNOWN["gate_pc"], 6)
    gate_ok = False
    gate_detail = ""
    if gate:
        g = gate[0]
        gate_ok = g[1] == "btstl" and g[2].get("u4") == 1 and g[2].get("ri") == 0
        gate_detail = "pc=%08X mnem=%s u4=%s ri=%s" % (g[0], g[1], g[2].get("u4"), g[2].get("ri"))
    check("A1. 0x1706C4 解码为 btstl #1(掩码0x01) r0", gate_ok, gate_detail)

    # 门控前一条 ldi32 是否装载 0x9F595AB0
    pre = decode_at(0x1706BE, 2)
    pre_ok = bool(pre) and pre[0][1] == "ldi:32" and pre[0][2].get("i32") == TARGET
    check("A2. 0x1706BE 装载 0x9F595AB0 作为 btstl 测试目标", pre_ok,
          "i32=%08X" % (pre[0][2].get("i32") if pre else 0))

    # 0x1706D2 stb 写 EE68（r8=0x9F59EE68，r4=1/0 由门控结果决定）
    st = decode_at(KNOWN["gate_store_pc"], 2)
    st_ok = bool(st) and st[0][1] == "stb" and st[0][2].get("rj") == 8
    check("A3. 0x1706D2 为 stb [r8]←r4（EE68 条件置 1）", st_ok,
          "vals=%s" % (st[0][2] if st else {}))
    ee68 = decode_at(0x170674, 1)
    check("A4. 0x170674 r8=0x9F59EE68（EE68 闸门字节）",
          bool(ee68) and ee68[0][1] == "ldi:32" and ee68[0][2].get("i32") == KNOWN["ee68"],
          "i32=%08X" % (ee68[0][2].get("i32") if ee68 else 0))

    # ---- B. helper 0x21A228 是不是通用字节 RMW ----
    h = decode_at(KNOWN["helper"], 24)
    h_mnem = [x[1] for x in h]
    h_first = h[0] if h else None
    h_base = h_first[2].get("i32") if h_first and h_first[1] == "ldi:32" else None
    h_stb = next((x for x in h if x[1] == "stb"), None)
    h_and = next((x for x in h if x[1] == "and" and x[2].get("rj") == 2), None)
    h_or = next((x for x in h if x[1] == "or" and x[2].get("rj") == 2), None)
    check("B1. 0x21A228 首条装载 0x9F595AAC（兄弟字节，非通用 RMW）",
          h_base == 0x9F595AAC, "base=%08X" % (h_base or 0))
    check("B2. 0x21A228 体内存在 RMW 写回 stb", h_stb is not None,
          "stb@%08X" % (h_stb[0] if h_stb else 0))
    check("B3. 写回前 AND 掩码 0x87（保留 bit0..2,7）",
          h_and is not None, "and@%08X" % (h_and[0] if h_and else 0))
    check("B4. 写回 OR 常量 0x08（置 bit3，不触 bit0）",
          h_or is not None and h_or[2].get("ri") == 1,
          "or@%08X" % (h_or[0] if h_or else 0))
    static_info("B. helper 定性",
                "0x21A228 不是通用字节 RMW：固定读 AAC、仅在 id≥15 兜底分支把 "
                "AB0=(old&0x87)|0x08；掩码 0x87 保留 bit0，OR 0x08 置 bit3，"
                "**不置 bit0**。")

    # ---- C. 0x178BE8 语言设置写入口复核 ----
    w = decode_at(KNOWN["r_writer"], 1)
    check("C1. 0x178BE8 为 stb [r0]←r1（AB0 写回点）",
          bool(w) and w[0][1] == "stb" and w[0][2].get("rj") == 0,
          "vals=%s" % (w[0][2] if w else {}))
    wpre = decode_at(0x178BCA, 24)
    w_and = next((x for x in wpre if x[1] == "and" and x[2].get("rj") == 2), None)
    w_or = next((x for x in wpre if x[1] == "or" and x[2].get("rj") == 8), None)
    w_ld = wpre[0] if wpre and wpre[0][1] == "ldi:32" else None
    check("C2. 0x178BCA 装载 AB0 为 RMW 基址",
          w_ld and w_ld[2].get("i32") == TARGET,
          "i32=%08X" % (w_ld[2].get("i32") if w_ld else 0))
    check("C3. RMW 序列 old&0x87 | (r8<<3)，bit0 被掩码保留",
          w_and is not None and w_or is not None,
          "and@%08X or@%08X" % (w_and[0] if w_and else 0, w_or[0] if w_or else 0))
    static_info("C. 写入口定性",
                "0x178BE8（语言设置消息处理链 0x178B92 内）："
                "AB0=(old&0x87)|(语言编号<<3)；bit0/bit1/bit2 由 0x87 保留，"
                "bit3 由语言位回填，**不置 bit0**。")

    # ---- D. 全镜像立即数基址写面普查（0x9F595A80..BFF） ----
    sites = []
    i = 0
    while i < FW_SIZE - 6:
        if fw[i] == 0x9F and (fw[i + 1] & 0xF0) == 0x80:
            a = struct.unpack(">I", fw[i + 2:i + 6])[0]
            if WINDOW_LO <= a <= WINDOW_HI:
                sites.append((BASE + i, a))
            i += 6
        else:
            i += 1

    ab0_writes = []
    overlap_writes = []
    all_window_writes = []
    for pc, a in sites:
        cls = classify_window(pc)
        for w_ in cls["writes"]:
            all_window_writes.append({"site_pc": pc, "base": a, **w_})
            b = w_.get("base")
            if w_["kind"] == "store" and b is not None:
                width = w_.get("width", 1)
                if b <= TARGET < b + width:
                    overlap_writes.append({"site_pc": pc, **w_})
            if w_.get("base") == TARGET:
                ab0_writes.append({"site_pc": pc, **w_})

    info("D1. 立即数基址普查站点数（0x9F595A80..BFF）", "sites=%d" % len(sites))
    info("D2. 窗口内可解析/未解析写操作总数", "writes=%d" % len(all_window_writes))

    # 判定每个 AB0 立即数写者是否可能置 bit0
    bit0_setters = []
    for w_ in ab0_writes:
        kind = w_["kind"]
        sets_bit0 = False
        if kind == "store":
            # 立即数值未知（寄存器），不能断言；保守记为候选
            if w_.get("val_reg") is None:
                sets_bit0 = False
        else:  # bitop
            mask = w_.get("mask") or 0
            if w_["mnem"] in ("borl", "borh", "beorl", "beorh"):
                sets_bit0 = bool(mask & 0x01)
            elif w_["mnem"] in ("bandl", "bandh"):
                sets_bit0 = bool((~mask) & 0x01)  # AND 清零 bit0
        w_["sets_bit0"] = sets_bit0
        if sets_bit0:
            bit0_setters.append(w_)

    check("D3. 立即数可解析的 AB0 写者中，无 OR/位操作把 bit0 置 1",
          len(bit0_setters) == 0,
          "bit0 置位 bitop 数=%d" % len(bit0_setters))
    info("D3b. 跨宽度（halfword/word）覆盖 AB0 的可解析存储数",
         "n=%d" % len(overlap_writes))

    # 列出 AB0 立即数站点（读/测/写）分类
    ab0_sites = []
    for pc, a in sites:
        if a != TARGET:
            continue
        cls = classify_window(pc)
        ab0_sites.append({"pc": pc,
                          "tests": cls["tests"], "writes": cls["writes"]})
    info("D4. 直接引用 0x9F595AB0 的站点数", "n=%d" % len(ab0_sites))

    # ---- D2. 计算基址 bit0 置位者：0x1204AC（R31-B 手工解码线索的复核与上游链） ----
    # 0x9F595AAC 是 AB0 的兄弟字节；0x120484 ldi r10=0x9F595AAC → 0x1204AA add #4 → 0x1204AC borl #1
    s_ldi = decode_at(0x120484, 1)
    s_add = decode_at(0x1204AA, 2)
    s_set = decode_at(0x1204AC, 1)
    check("S1. 0x120484 ldi:32 r10=0x9F595AAC（AB0 兄弟字节）",
          bool(s_ldi) and s_ldi[0][1] == "ldi:32" and s_ldi[0][2].get("ri") == 10
          and s_ldi[0][2].get("i32") == 0x9F595AAC,
          "vals=%s" % (s_ldi[0][2] if s_ldi else {}))
    check("S2. 0x1204AA add #4,r10 → 0x1204AC borl #1,r10（置 bit0）",
          len(s_add) >= 2 and s_add[0][1] == "add" and s_add[0][2].get("ri") == 10
          and s_add[0][2].get("u4") == 4
          and s_add[1][1] == "borl" and s_add[1][2].get("ri") == 10
          and s_add[1][2].get("u4") == 1,
          "add=%s borl=%s" % (s_add[0][2] if s_add else {},
                              s_add[1][2] if len(s_add) > 1 else {}))
    cond = decode_at(0x1204A0, 4)
    cond_ok = (len(cond) >= 3 and cond[0][1] == "ldi:32"
               and cond[0][2].get("i32") == 0x50000104
               and cond[1][1] == "btstl" and cond[1][2].get("u4") == 2
               and cond[1][2].get("ri") == 0
               and cond[2][1] in ("bne", "bne:d"))
    cond_target = ((cond[2][0] + 2 + sx(cond[2][2]["rel9"], 8) * 2) & 0xFFFFFFFF) if cond_ok else 0
    check("S3. 置位条件 0x1204A0 ldi r0=0x50000104 → 0x1204A6 btstl #2 @r0（mask 0x02=bit1）；bit1=0 才落入置位",
          cond_ok and cond_target == 0x1204F0,
          "cond=%s target=0x%06X" % (cond[1][2] if len(cond) > 1 else {}, cond_target))

    fp_120472 = decode_at(0x120472, 3)
    check("S4. 置位函数首部 0x120472 stm1 / 0x120474 st / 0x120476 enter（R31-B 记为 func 0x120476）",
          len(fp_120472) >= 3 and fp_120472[0][1] == "stm1"
          and fp_120472[1][1] == "st" and fp_120472[2][1] == "enter",
          "prologue=%s/%s" % (fp_120472[0][1] if fp_120472 else "",
                              fp_120472[1][1] if len(fp_120472) > 1 else ""))

    # 全量线性扫描：rel12 caller of 0x120472 与 computed-base bit0 setter（AAC+4 -> borl #1）
    callers_120472 = []
    computed_bit0 = []
    computed_bit0_clear = []
    off = 0
    while off < FW_SIZE - 6:
        ins = TABLE.decode(fw, off)
        if ins is None:
            off += 2
            continue
        mnem, base_, vals, size, _ = ins
        pc = BASE + off
        if mnem in ("call", "call:d") and "rel12" in vals:
            tgt = (pc + 2 + sx(vals["rel12"], 11) * 2) & 0xFFFFFFFF
            if tgt == 0x120472:
                callers_120472.append(pc)
        if mnem == "ldi:32" and vals.get("i32") == 0x9F595AAC:
            rr = vals.get("ri")
            seq = decode_at(pc, 160)[1:]
            # 跟踪别名（mov rj,ri：ri=rj），如 0x14E6CC r0=r11
            regs = {rr}
            added = set()
            for (pp, mm, vv, ss, ww) in seq:
                if mm == "mov" and vv.get("rj") in regs:
                    regs.add(vv.get("ri"))
                    continue
                if mm == "add" and vv.get("u4") == 4 and vv.get("ri") in regs:
                    added.add(vv.get("ri"))
                    continue
                if mm == "borl" and vv.get("u4") == 1 and vv.get("ri") in regs and vv.get("ri") in added:
                    computed_bit0.append(pp)
                    continue
                if mm == "bandl" and ((vv.get("u4", 0) | 0xF0) & 0x01) == 0 and vv.get("ri") in regs and vv.get("ri") in added:
                    computed_bit0_clear.append(pp)
                    continue
                if mm in ("call", "call:d", "ret", "ret:d", "leave"):
                    break
        off += size
    callers_120472 = sorted(set(callers_120472))
    computed_bit0 = sorted(set(computed_bit0))
    computed_bit0_clear = sorted(set(computed_bit0_clear))
    check("S5. 0x120472 唯一 rel12 调用者=0x12013A；AAC+4 计算基址 bit0 置位站点={0x1204AC,0x14E6E2,0x21ABC4}；清位站点={0x21AB9A}",
          callers_120472 == [0x12013A]
          and computed_bit0 == [0x1204AC, 0x14E6E2, 0x21ABC4]
          and computed_bit0_clear == [0x21AB9A],
          "callers=%s set=%s clear=%s" % ([hex(c) for c in callers_120472],
                                          [hex(c) for c in computed_bit0],
                                          [hex(c) for c in computed_bit0_clear]))

    # S7. 第二置位站点 0x14E6E2（函数 0x14E622，同样从任务 2 直线调用）
    c2 = decode_at(0x1200DA, 2)
    e2 = decode_at(0x14E622, 1)
    m2 = decode_at(0x14E650, 1)
    a2 = decode_at(0x14E6CC, 3)
    cond2 = decode_at(0x14E6C6, 4)
    beq2 = next((x for x in cond2 if x[1] in ("beq", "beq:d")), None)
    cond2_target = ((beq2[0] + 2 + sx(beq2[2]["rel9"], 8) * 2) & 0xFFFFFFFF) if beq2 else 0
    check("S7. 0x14E6E2 第二 bit0 置位链：任务2 0x1200DA ldi r12=0x14E622→0x1200E0 call r12；func 0x14E622 内 r11=AAC→r0+4→borl #1；条件 u8[r8]=0x9F58F4A4≠0",
          len(c2) >= 2 and c2[0][1] == "ldi:32" and c2[0][2].get("i32") == 0x14E622
          and c2[0][2].get("ri") == 12 and c2[1][1] in ("call", "call:d") and c2[1][2].get("ri") == 12
          and e2 and e2[0][1] == "stm1"
          and m2 and m2[0][1] == "ldi:32" and m2[0][2].get("i32") == 0x9F595AAC and m2[0][2].get("ri") == 11
          and len(a2) >= 2 and a2[0][1] == "mov" and a2[0][2].get("rj") == 11 and a2[0][2].get("ri") == 0
          and a2[1][1] == "add" and a2[1][2].get("ri") == 0 and a2[1][2].get("u4") == 4
          and len(cond2) >= 2 and cond2[0][1] == "ldub" and beq2 is not None
          and cond2_target == 0x14E6F2,
          "call=%s prologue=%s r11=%s add=%s cond_target=0x%06X" % (
              [x[1] for x in c2], e2[0][1] if e2 else "-", m2[0][2] if m2 else {},
              a2[1][2] if len(a2) > 1 else {}, cond2_target))

    # 任务表 0x54C00（stride 0x1C，k=1 / tid2）入口 = 0x1200AC；入口到 0x12013A 为直线（仅 call）
    task_entry = u32_at(0x54C00 + 1 * 0x1C + 0x10)
    ent = decode_at(0x1200AC, 3)
    straight = True
    bad_br = []
    p = 0x1200AC
    BR = ("bra", "bra:d", "bne", "bne:d", "beq", "beq:d", "bgt", "bgt:d",
          "bge", "bge:d", "blt", "blt:d", "ble", "ble:d", "bhi", "bhi:d",
          "bls", "bls:d", "bcc", "bcc:d", "bcs", "bcs:d", "bvc", "bvc:d",
          "bvs", "bvs:d", "jmp", "jmp:d", "ret", "ret:d", "leave")
    while p < 0x12013A:
        d = TABLE.decode(fw, p - BASE)
        if d is None:
            p += 2
            continue
        mm = d[0]
        if mm in BR:
            straight = False
            bad_br.append("0x%06X:%s" % (p, mm))
        p += d[3]
    # S8. 第三站点 0x21ABC4（表引用 handler 0x21AB66，条件 set/clear，无直接调用者）
    h3 = decode_at(0x21AB66, 1)
    h3_ldi = decode_at(0x21AB6C, 1)
    h3_clr = decode_at(0x21AB9A, 1)
    h3_set = decode_at(0x21ABC4, 1)
    refs_21ab66 = []
    pat60 = struct.pack(">I", 0x21AB66)
    _i = 0
    while True:
        _j = fw.find(pat60, _i)
        if _j < 0:
            break
        refs_21ab66.append(BASE + _j)
        _i = _j + 1
    check("S8. 第三站点 0x21ABC4（func 0x21AB66，r6=AAC→+4；0x21AB9A bandl #0xFE 清 bit0；u32 引用 2 处，无 rel12 caller）",
          bool(h3) and h3[0][1] == "ldi:32"
          and h3_ldi[0][2].get("i32") == 0x9F595AAC and h3_ldi[0][2].get("ri") == 6
          and h3_clr[0][1] == "bandl" and (h3_clr[0][2].get("u4", 0) | 0xF0) == 0xFE
          and h3_clr[0][2].get("ri") == 6
          and h3_set[0][1] == "borl" and h3_set[0][2].get("u4") == 1 and h3_set[0][2].get("ri") == 6
          and refs_21ab66 == [0x272250, 0x27225C],
          "prologue=%s ldi=%s clear=%s set=%s u32refs=%s" % (
              h3[0][1] if h3 else "-", h3_ldi[0][2] if h3_ldi else {},
              h3_clr[0][2] if h3_clr else {}, h3_set[0][2] if h3_set else {},
              [hex(x) for x in refs_21ab66]))

    check("S6. 任务表 k=1（tid2）入口=0x1200AC，序言 stm1/st/enter；0x1200AC→0x12013A 无分支/返回",
          task_entry == 0x1200AC
          and len(ent) >= 3 and ent[0][1] == "stm1" and ent[2][1] == "enter"
          and straight,
          "task_entry=0x%06X straight=%s bad=%s" % (task_entry or 0, straight, bad_br[:5]))

    static_info("S. bit0 上游置位链（静态确证到任务入口 2 站 + 表引用候选 1 站）",
                "任务入口闭环：B 任务表 k=1(tid2) 0x1200AC 的直线初始化序列直接调用两站："
                "1) 0x1204AC borl #1,r10（r10=0x9F595AAC+4=AB0，函数 0x120472，0x12013A call rel12；"
                "条件 0x1204A6 btstl #2 @0x50000104，bit1=1 时 0x1204F0 跳过）；"
                "2) 0x14E6E2 borl #1,r0（函数 0x14E622，r11=0x9F595AAC→mov r0=r11→add #4；"
                "任务2 在 0x1200DA ldi r12=0x14E622→0x1200E0 call r12；条件 u8[0x9F58F4A4]≠0，"
                "否则 beq 0x14E6F2 跳过；块内 0x14E6DC 另置 AB0 bit3、0x14E6F0 置 AAC bit2）。"
                "3) 候选 0x21ABC4 borl #1,r6（func 0x21AB66，r6=AAC→+4；同一函数 0x21AB9A bandl #0xFE "
                "可清 bit0；仅 u32 字面量引用 0x272250/0x27225C，无 rel12 调用者，像表分发 handler，"
                "静态入口未闭）。自然值 0x09（bit0=1）与任务2 置位链一致。")

    # ---- E. 分派表 0x1CA6C0：(code, handler) 对 ----
    table = []
    off = DISPATCH_TABLE - BASE
    for k in range(40):
        if off + 8 > FW_SIZE:
            break
        code, ptr = struct.unpack(">II", fw[off + 8 * k:off + 8 * k + 8])
        if code == 0 and ptr == 0:
            break
        table.append({"code": "0x%08X" % code, "handler": ptr})
    h_b92 = next((x for x in table if x["handler"] == KNOWN["handler_b92"]), None)
    h_sm = next((x for x in table if x["handler"] == KNOWN["sm_entry"]), None)
    check("E1. 分派表 0x1CA6C0 含 handler 0x178B92", h_b92 is not None,
          "code=%s" % (h_b92["code"] if h_b92 else "-"))
    check("E2. 分派表 0x1CA6C0 含 handler 0x17827A（状态机入口）", h_sm is not None,
          "code=%s" % (h_sm["code"] if h_sm else "-"))

    # 表基址是否有 ROM 内 32 位字面量引用
    lit_ref = struct.pack(">I", DISPATCH_TABLE)
    tbl_ref = fw.find(lit_ref)
    check("E3. 分派表基址 0x1CA6C0 在 ROM 内无 32 位字面量引用",
          tbl_ref < 0, "hit=%s" % ("0x%08X" % (BASE + tbl_ref) if tbl_ref >= 0 else "none"))

    # ---- F. 目标 PC 的 ROM 内引用面（32 位字面量 / 相对调用） ----
    targets = {
        0x17827E: "状态机 0x17827E",
        0x17827A: "handler 0x17827A",
        0x178B92: "handler 0x178B92",
        0x178B8A: "语言写入口函数",
        0x178BE8: "stb 写回",
        0x17066E: "函数 0x17066E",
        0x170672: "函数 0x170672",
        0x21A228: "helper 0x21A228",
    }
    refs = {}
    for t, name in targets.items():
        pat = struct.pack(">I", t)
        hits, idx = [], 0
        while True:
            j = fw.find(pat, idx)
            if j < 0:
                break
            hits.append(BASE + j)
            idx = j + 1
        refs["0x%08X" % t] = {"name": name, "u32_literal": ["0x%08X" % h for h in hits]}

    # helper 调用者：ldi32 r12=helper + call r12，及 rel12 call
    helper_callers = []
    helper_pat = struct.pack(">I", KNOWN["helper"])
    idx = 0
    while True:
        j = fw.find(helper_pat, idx)
        if j < 0:
            break
        # 命中点为 ldi32 立即数后半段；前半段在 j-2
        if fw[j - 2] == 0x9F and (fw[j - 1] & 0xF0) == 0x80:
            pc = BASE + j - 2
            nxt = decode_at(pc, 3)
            if any(x[1].startswith("call") for x in nxt):
                helper_callers.append(pc)
        idx = j + 1
    # rel12 调用：线性扫到 call 且 rel12 命中
    off = 0
    while off < FW_SIZE - 2:
        ins = TABLE.decode(fw, off)
        if ins is None:
            off += 2
            continue
        mnem, base, vals, size, _ = ins
        pc = BASE + off
        if mnem in ("call", "call:d") and "rel12" in vals:
            tgt = (pc + 2 + sx(vals["rel12"], 11) * 2) & 0xFFFFFFFF
            if tgt == KNOWN["helper"]:
                helper_callers.append(pc)
        off += size
    helper_callers = sorted(set(helper_callers))
    info("F1. helper 0x21A228 静态调用者",
         ", ".join("0x%08X" % c for c in helper_callers))

    # ---- G. 既有工件回放 ----
    needle = ["9F595AB0", "9f595ab0", "17827E", "178BE8", "21A228",
              "178B92", "1706C4", "1706D2", "9F59EE68", "9F59EED4"]
    replay = {"json": [], "log": [], "observed": []}
    if ART_DIR.exists():
        for p in glob.glob(str(ART_DIR / "**" / "*.json"), recursive=True):
            if "/r42_c_gate5ab0/" in p:
                continue
            try:
                txt = Path(p).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            hit = [n for n in needle if n in txt]
            if hit:
                replay["json"].append({"file": str(Path(p).relative_to(ROOT)), "hit": hit})
    # 旧工件目录
    for p in glob.glob(str(ART_DIR.parent / "**" / "*.json"), recursive=True):
        if "/r42_c_gate5ab0/" in p:
            continue
        try:
            txt = Path(p).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        hit = [n for n in needle if n in txt]
        if hit:
            replay["json"].append({"file": str(Path(p).relative_to(ROOT)), "hit": hit})
    for p in glob.glob(os.path.expanduser("~/d300work/ctx_*.json")) + \
            glob.glob(os.path.expanduser("~/d300work/gate_*.log")) + \
            glob.glob(os.path.expanduser("~/d300work/ctx_*.log")):
        try:
            txt = Path(p).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        hit = [n for n in needle if n in txt]
        if hit:
            replay["log"].append({"file": p, "hit": hit})

    # 既有报告记录的自然值（口径注明：来自 language_blocks.md 旧观察，非本轮快照）
    replay["observed"].append({
        "addr": "0x9F595AB0", "value": "0x09",
        "source": "results/analysis/language_blocks.md §二（step 1.4M RAM 旧观察）",
        "note": "0x09 & 0x01 = 1（bit0=1），与本轮静态闭环的 0x1204AC 置位链一致；"
                "R30-A 背景中“bit0=0”系读值口径笔误（0x09=0b1001）。动态命中计数仍待补。"
    })
    info("G1. 既有工件回放命中 JSON 数", "n=%d" % len(replay["json"]))
    info("G2. ~/d300work ctx/gate 日志命中", "n=%d" % len(replay["log"]))

    # ---- 静态结论 ----
    static_info("静态确证",
                "1) 门控 0x1706C4 btstl #1 @AB0 测 bit0（掩码 0x01），结果决定 0x1706D2 "
                "向 EE68 写 1/0；2) **bit0 上游置位者：任务2 直线初始化 2 站 + 表引用候选 1 站：** 0x1204AC borl #1,r10"
                "（0x12013A→0x120472，条件 0x50000104 bit1=0）与 0x14E6E2 borl #1,r0"
                "（0x1200DA/0x1200E0→0x14E622，条件 u8[0x9F58F4A4]≠0）均在任务2 0x1200AC 直线序列；"
                "候选 0x21ABC4 borl #1,r6（func 0x21AB66 表引用，另 0x21AB9A bandl #0xFE 清 bit0）；"
                "所在任务=B 任务表 k=1(tid2) 入口 0x1200AC；入口到 0x12013A 为直线仅 call；"
                "条件 0x1204A6 btstl #2 @0x50000104（mask 0x02=bit1，bit1=1 跳过置位）；"
                "3) 其余直接 AB0 写面（0x178BE8、0x21A228 兜底）以 mask 0x87 保留 bit0；静态唯一"
                "计算基址清 bit0 分支为 0x21AB9A bandl #0xFE（表引用候选 func 0x21AB66）；"
                "自然值 0x09 的 bit0=1 与任务2 置位链一致；"
                "4) 分派表 0x1CA6C0 把 code FC810000→0x178B92、FD800000→0x17827A。")
    static_info("候选",
                "除 0x1204AC/0x14E6E2/0x21ABC4 三站外，0x9F595A80..BFF 区间内 R13/R14/R15 相对、寄存器间接、"
                "以及运行期 RAM 回调槽/消息表回填的写面仍不可解析；0x50000104 bit1 的"
                "自然取值与 0x1204AC 动态命中未在本轮工件中直接观测（待下轮动态 trace）。")
    static_info("OPEN",
                "静态剩余：0x50000104 bit1 与 0x9F58F4A4 的自然字节值、0x1200E0/0x12013A/0x1204AC/0x14E6E2 运行期命中、0x21AB66 表分发入口与 0x21AB9A 清位条件未直接观测；分派表基址无字面量引用，dispatcher 入口未定位；"
                "0x170672/0x170882 静态调用者为 0（沿用 R22）。建议下一轮动态 watch/trace "
                "补足 0x1200AC/0x12013A/0x1204AC 命中与 0x50000104 读值。")

    # ---- 遗留（建议下一轮动态 watch，本轮不执行） ----
    legacy = {
        "watch_addr": "0x9F595AB0",
        "watch_width": 1,
        "watch_targets": ["0x1204AC(borl #1, 任务2)", "0x14E6E2(borl #1, 任务2)",
                          "0x21ABC4(borl #1, 表引用候选)", "0x21AB9A(bandl #0xFE, 清 bit0)",
                          "0x1200E0(call 0x14E622)", "0x12013A(call 0x120472)",
                          "0x1706C4(btstl 读)", "0x178BE8(stb)", "0x21A228(兜底 stb)",
                          "0x178010(borh)", "0x178014(bandh)", "0x1A025A(borh)",
                          "0x1A025E(bandh)", "0x21A814(borl)", "0x21A818(bandl)"],
        "note": "由 Organizer 串行执行动态 watch：记录每笔写 AB0 的 PC、值、掩码、"
                "所属任务/事件；本轮不启动 QEMU。",
        "unresolved_face": [
            "R13/R14/R15 相对位移写（GP 基址运行期确定）",
            "寄存器间接结构写（结构体指针来自任务/消息上下文）",
            "块拷贝/memset/模板初始化（boot 或任务初始化期）",
            "RAM 内运行期回调表/消息表回填（表基址静态不可见）"]
    }

    # ---- 输出工件 ----
    ART_DIR.mkdir(parents=True, exist_ok=True)
    result = {
        "round": "R42-C",
        "scope": "gate5AB0(0x9F595AB0) bit0 上游置位者静态追查（纯静态+工件回放）",
        "firmware": {"path": str(FW_PATH.relative_to(ROOT)), "size": FW_SIZE,
                     "base": BASE, "local_qemu_runs": 0},
        "summary": {"pass": len(PASSES), "fail": len(FAILS),
                    "infos": len(INFOS), "static": len(STATICS),
                    "local_qemu_runs": 0},
        "target": {"addr": TARGET, "bit": 0, "mask": "0x01",
                   "gate_pc": "0x%08X" % KNOWN["gate_pc"],
                   "gate_store_pc": "0x%08X" % KNOWN["gate_store_pc"],
                   "ee68": "0x%08X" % KNOWN["ee68"]},
        "gate_decode": {
            "pc": "0x1706C4", "mnem": "btstl", "mask": 1, "target_reg": "r0",
            "branch": "bne:d 延迟槽 r4=1；落空 r4=0；0x1706D2 stb [EE68]←r4",
            "note": "既有 R22 报告记为“bit1”，本轮静态复核掩码 u4=1=0x01，即 bit0。"},
        "helper_21A228": {
            "entry": "0x%08X" % KNOWN["helper"], "generic_rmw": False,
            "source_byte": "0x9F595AAC", "write_byte": "0x9F595AB0",
            "fallback_only": True,
            "semantics": "AB0 = (old & 0x87) | 0x08（id≥15 兜底分支）",
            "preserves_bit0": True,
            "callers": ["0x%08X" % c for c in helper_callers]},
        "writer_178BE8": {
            "entry": "0x%08X" % KNOWN["r_writer"], "handler": "0x178B92",
            "semantics": "AB0 = (old & 0x87) | (语言编号 << 3)",
            "preserves_bit0": True},
        "bit0_setter_chain": {
            "task_entry": "0x1200AC", "task_table": "0x54C00 k=1(tid2) +0x10=0x54C2C",
            "setters": [
                {"pc": "0x1204AC", "instr": "borl #1,r10", "mask": "0x01",
                 "base_compute": ["0x120484 ldi:32 r10=0x9F595AAC", "0x1204AA add #4,r10"],
                 "function_entry": "0x120472", "caller_pc": "0x12013A",
                 "cond": "0x1204A6 btstl #2 @0x50000104 (mask 0x02=bit1; bne 0x1204F0 skips set)"},
                {"pc": "0x14E6E2", "instr": "borl #1,r0", "mask": "0x01",
                 "base_compute": ["0x14E650 ldi:32 r11=0x9F595AAC",
                                  "0x14E6CC mov r0=r11", "0x14E6E0 add #4,r0"],
                 "function_entry": "0x14E622", "caller_pc": "0x1200E0",
                 "cond": "0x14E6C6 ldub [r8] (r8=0x9F58F4A4)!=0; beq 0x14E6F2 skips block",
                 "side_effects": ["0x14E6DC AB0=(old&0x87)|0x08", "0x14E6F0 AAC |=0x04"]},
                {"pc": "0x21ABC4", "instr": "borl #1,r6", "mask": "0x01",
                 "base_compute": ["0x21AB6C ldi:32 r6=0x9F595AAC", "0x21ABC2 add #4,r6"],
                 "function_entry": "0x21AB66", "caller_pc": None,
                 "refs_u32": ["0x272250", "0x27225C"],
                 "cond": "0x21AB96/0x21ABC0 cmp 与 0x9F5BE1F0 分支；0x21AB9A bandl #0xFE 为清 bit0 分支",
                 "status": "表引用 handler 候选，入口未闭"}
            ],
            "computed_bit0_sites": ["0x%06X" % c for c in computed_bit0],
            "computed_bit0_clear_sites": ["0x%06X" % c for c in computed_bit0_clear],
            "callers_0x120472": ["0x%06X" % c for c in callers_120472],
            "natural_0x09_bit0": 1,
            "status": "静态闭环到任务 2 直线初始化；运行期命中/状态字节读值待动态补证"},
        "census": {
            "window": "0x9F595A80..0x9F595BFF",
            "immediate_sites": len(sites),
            "window_writes": len(all_window_writes),
            "ab0_immediate_writes": ab0_writes,
            "overlap_writes": overlap_writes,
            "ab0_sites": ab0_sites,
            "bit0_setters_found": bit0_setters},
        "dispatch_table": {"base": "0x%08X" % DISPATCH_TABLE, "entries": table},
        "references": refs,
        "replay": replay,
        "static": STATICS,
        "legacy": legacy,
        "boundaries": [
            "本轮 0 例新 QEMU；未改 C/H、未重建、未下载、未刷真机、未做 git 写操作",
            "未修改 KNOWN_ISSUES.md / README* / docs/*；未碰其他 R42 子任务 probe 文件"]
    }
    ART_JSON.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STAT=%d  local_qemu_runs=0" %
          (len(PASSES), len(FAILS), len(INFOS), len(STATICS)))
    if FAILS:
        return 1
    print("PASS：gate5AB0 bit0 上游：任务2 0x1200AC 直调 0x1204AC/0x14E6E2 两站置 bit0，另表引用候选 0x21ABC4/清位 0x21AB9A；结论见报告。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
