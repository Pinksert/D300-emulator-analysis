#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r29_dev700_state3_dyn.py — Round 29-A（tag=dev700_state3_dyn）。

承接 R28-B（r28_dev700_state3.md / probe_r28_dev700_state3.py）：R28 只完成静态，
四个动态用例未运行；本轮在 QEMU 内补跑 vec37/vec38 状态字 ==3 分支的动态取证，
并继续追 tid8 派发者。

本轮任务：
  1. 跑 4 个动态用例（D300_B_DEV700=1 D300_B_STAT6500=1，自然启动基线，trace limit
     15M，注入 vec37/vec38 level 0x18 @2,000,000）：on_stat6500 / cf37_poke_s2 /
     cf37_poke_s3 / cf38_poke_s3；reglog/dumpmem 实测比较基址与内层计数字/字节字段，
     若 R28 预置未令 0x172BEA 命中，按 reglog 实测地址再跑一版 v2 反事实。
  2. 记录每例 trace steps（确认未截断）、ISR 命中、0x172EBC/0x172F56 现场寄存器、
     0x172BEA/0x172DAA/0x172D12/0x172ECA 命中、0x170672/0x170866/0x170A64 命中、
     T8 TCB 状态、0x65000000/0x65000184 状态块前后快照、STATE6500 观测痕迹。
  3. 静态追 0x172BEA / 0x172DAA 函数体：指令/调用/内存写清单；判断是否有路径到
     0x170672/0x170882（tid8 派发/清理）。
  4. 继续验证半字候选：ROM 表 16B/8B 表项、半字/偏移编码；运行期 RAM 快照扫描
     0x68000000..0x68000600、0x9F580000..0x9F5A2000 的 u32 指针与低 16 位半字。

口径：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，TBR 0xEFC00，大端）；
    gdbstub 全程只读快照；不挂内核 RAM 字节 watchpoint。
  * 静态 ROM 可证 → check；观测 / 零命中 → info；动态不可用 → PENDING，不计 FAIL。
  * 诊断注入 / poke 反事实仅记 INFO，不作为自然启动 / 真机行为证明。
  * trace 必须确认 steps < limit 未截断后才写“零命中”结论。
  * 本轮不改 qemu-fr/hw/fr/*、qemu-fr/target/fr/* C/H，不重建，不做 git 写操作。

用法：
  D300_QEMU=/path/to/qemu-system-fr python3 -u probe_r29_dev700_state3_dyn.py [--keep]
"""
import argparse
import json
import os
import re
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
ART = REPO / "results" / "analysis" / "artifacts" / "r29_dev700_state3_dyn"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r29_dev700_state3_dyn"))
BASE_B = 0x40000
BASE_A = 0x80000
TRACE_LIMIT = 15_000_000

TBR = 0xEFC00
TCB_T8 = 0x68000270
ANCHOR50 = 0x9F59EF50
ANCHOR70 = 0x9F59EF70
ANCHOR74 = 0x9F59EF74
ANCHOR78 = 0x9F59EF78
ANCHOR94 = 0x9F59EF94
ANCHORA4 = 0x9F59EFA4
ANCHORB4 = 0x9F59EFB4
ANCHORC4 = 0x9F59EFC4
GATE5AB0 = 0x9F595AB0
SRC_D4 = 0x9F59EED4
SRC_D0 = 0x9F59EED0
STATE_BLOCK = 0x65000000
STATE184 = 0x65000184
LOW_BLOCK = 0xC00
ICR37 = 0x467
ICR38 = 0x468

TARGETS = [0x170672, 0x170882, 0x170A64]
TARGET_LO = {t: t & 0xFFFF for t in TARGETS}

# 静态字段模型（r13 基址寻址：地址 = Rj + R13；R28 先验值见 prior_*）
#   vec37: r9=EF50, r8=EF70；update [r8+4]=EF74，neighbor [r9+0x44]=EF94，gate [r8+8]=EF78
#   vec38: r8=EF50, r9=EF70；byte [r8+0x54]=EFA4，update [r9+4]=EF74，
#          neighbor [r8+0x44]=EF94，gate [r9+8]=EF78
STATIC_FIELD_MODEL = {
    "vec37": {"state_word": ANCHOR70, "update_word": ANCHOR74,
              "neighbor_word": ANCHOR94, "gate_word": ANCHOR78},
    "vec38": {"state_word": ANCHOR70, "byte_field": ANCHORA4,
              "update_word": ANCHOR74, "neighbor_word": ANCHOR94,
              "gate_word": ANCHOR78},
}
# R28 先验（静态推断，待动态复核）
PRIOR = {"gate_word": ANCHOR74, "byte_field": ANCHORC4}

SITES = {
    "vec37_isr_0x172E9E": 0x172E9E,
    "vec38_isr_0x172F2A": 0x172F2A,
    "helper_0x4049E": 0x4049E,
    "helper_v37_0x172E42": 0x172E42,
    "helper_v38_0x172E70": 0x172E70,
    "setup_func_0x170672": 0x170672,
    "cleanup_func_0x170882": 0x170882,
    "sta_tsk8_0x170866": 0x170866,
    "ter_tsk8_0x1708F6": 0x1708F6,
    "tid8_entry_0x170A64": 0x170A64,
    "gp_loop_0x1641B0": 0x1641B0,
    "gp_alt_0x17383C": 0x17383C,
    "gate_state_machine_0x17827E": 0x17827E,
    "gate_rmw_0x178BE8": 0x178BE8,
    "gate_helper_0x21A228": 0x21A228,
    "src_d4_read_0x178B96": 0x178B96,
    "isr37_report_0x172D12": 0x172D12,
    "isr38_report_0x172DAA": 0x172DAA,
    "isr_shared_report_0x172BEA": 0x172BEA,
    "sb184_isr_0x172ECA": 0x172ECA,
}

GATES = {
    "anchor50_0x9F59EF50": ANCHOR50,
    "anchor54_0x9F59EF54": 0x9F59EF54,
    "anchor58_0x9F59EF58": 0x9F59EF58,
    "anchor70_0x9F59EF70": ANCHOR70,
    "anchor74_0x9F59EF74": ANCHOR74,
    "anchor78_0x9F59EF78": ANCHOR78,
    "anchor94_0x9F59EF94": ANCHOR94,
    "anchorA4_0x9F59EFA4": ANCHORA4,
    "anchorB4_0x9F59EFB4": ANCHORB4,
    "anchorC4_0x9F59EFC4": ANCHORC4,
    "gate5AB0": GATE5AB0,
    "src_D0_0x9F59EED0": SRC_D0,
    "src_D4_0x9F59EED4": SRC_D4,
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
    out = {"isr_decode": {}, "report_body": {}, "gate": {}, "census": {}}

    def insn(pc):
        i = idx[pc]
        return mns[i], bses[i], vals[i], branch_target(pc, vals[i])

    # ---- S1. vec37 ISR 状态字分流解码 ----
    mn, bs, v, t = insn(0x172EBC)
    check("S1 vec37 比较装载为字 ld（bs=0x400 rj=8 ri=4）",
          mn == "ld" and bs == 0x400 and v.get("rj") == 8 and v.get("ri") == 4,
          "mn=%s bs=0x%03X v=%s" % (mn, bs, v))
    mn, bs, v, t = insn(0x172EBE)
    check("S1 vec37 首路 cmp #2, r4", mn == "cmp" and v.get("u4") == 2 and v.get("ri") == 4,
          "mn=%s v=%s" % (mn, v))
    mn, bs, v, t = insn(0x172EC0)
    check("S1 vec37 !=2 分支 → 0x172EDE", t == 0x172EDE, "→0x%06X" % (t or 0))
    mn, bs, v, t = insn(0x172EDE)
    check("S1 vec37 次路 cmp #3, r4", mn == "cmp" and v.get("u4") == 3 and v.get("ri") == 4,
          "mn=%s v=%s" % (mn, v))
    mn, bs, v, t = insn(0x172EE0)
    check("S1 vec37 !=3 分支 → 0x172F0E（默认 int 0x40）", t == 0x172F0E,
          "→0x%06X" % (t or 0))
    mn, bs, v, t = insn(0x172ED8)
    check("S1 vec37 ==2 调用 → 0x172D12", mn == "call:d" and t == 0x172D12,
          "mn=%s →0x%06X" % (mn, t or 0))
    mn, bs, v, t = insn(0x172EF4)
    inner_cmp = (mn == "cmp" and v.get("u4") == 0 and v.get("ri") == 0)
    mn2, bs2, v2, t2 = insn(0x172EF6)
    inner_ble = mn2 == "ble" and t2 == 0x172EFC
    check("S1 vec37 ==3 内层计数门控：cmp #0,r0; ble 跳过 0x172BEA",
          inner_cmp and inner_ble, "cmp=%s ble→0x%06X" % (inner_cmp, t2 or 0))
    mn, bs, v, t = insn(0x172EF8)
    check("S1 vec37 ==3 计数>0 调用 → 0x172BEA", mn == "call" and t == 0x172BEA,
          "mn=%s →0x%06X" % (mn, t or 0))
    # r13 基址寻址复核：EF0 ldi r13=8 → EF2 ld [r8+r13]，gate 字 = r8+8
    mn, bs, v, t = insn(0x172EF0)
    check("S1 vec37 门控读前 r13=8（r13 基址位移）",
          mn == "ldi:8" and v.get("ri") == 13 and v.get("i8") == 8,
          "mn=%s v=%s" % (mn, v))
    out["isr_decode"]["v37"] = {
        "status_word": "0x9F59EF70（r8=0x9F59EF70，0x172EBC ld r4←[r8]）",
        "load": "word ld @[r8] → r4；无符号扩展、无掩码",
        "branch": [
            {"value": 2, "target": "0x172D12（==2 上报）", "site": "0x172ED8"},
            {"value": 3, "target": "0x172BEA（共享上报），前置：内层门控字 > 0",
             "site": "0x172EF8"},
            {"value": "other", "target": "int 0x40 默认异常（0x172EFC/0x172F0E）"},
        ],
        "inner_gate": {"cmp": "0x172EF4 cmp #0,r0", "skip": "0x172EF6 ble → 0x172EFC",
                       "gate_word": "0x9F59EF78（r8+8，r13=8）；update 字 0x9F59EF74（r8+4）",
                       "note": "R28 先验记 gate=EF74；本轮按 r13 基址寻址复核为 EF78，动态 reglog 落值确认"},
    }

    # ---- S2. vec38 ISR 状态字分流解码 ----
    mn, bs, v, t = insn(0x172F56)
    check("S2 vec38 比较装载为字 ld（bs=0x400 rj=9 ri=0）",
          mn == "ld" and bs == 0x400 and v.get("rj") == 9 and v.get("ri") == 0,
          "mn=%s bs=0x%03X v=%s" % (mn, bs, v))
    mn, bs, v, t = insn(0x172F58)
    check("S2 vec38 首路 cmp #3, r0", mn == "cmp" and v.get("u4") == 3 and v.get("ri") == 0,
          "mn=%s v=%s" % (mn, v))
    mn, bs, v, t = insn(0x172F5A)
    check("S2 vec38 !=3 分支 → 0x172FCA（默认 int 0x40）", t == 0x172FCA,
          "→0x%06X" % (t or 0))
    mn, bs, v, t = insn(0x172F5E)
    check("S2 vec38 内层字节装载 ldub（bs=0x200 rj=8，r13=0x54）",
          mn == "ldub" and bs == 0x200 and v.get("rj") == 8,
          "mn=%s v=%s" % (mn, v))
    mn, bs, v, t = insn(0x172F5C)
    check("S2 vec38 字节位移 r13=0x54",
          mn == "ldi:8" and v.get("ri") == 13 and v.get("i8") == 0x54,
          "mn=%s v=%s" % (mn, v))
    mn, bs, v, t = insn(0x172F64)
    check("S2 vec38 内层字段 cmp #1", mn == "cmp" and v.get("u4") == 1, "mn=%s v=%s" % (mn, v))
    mn, bs, v, t = insn(0x172F66)
    check("S2 vec38 内层 !=1 分支 → 0x172F9A", t == 0x172F9A, "→0x%06X" % (t or 0))
    mn, bs, v, t = insn(0x172F7E)
    check("S2 vec38 字段==1 计数>0 调用 → 0x172BEA", mn == "call" and t == 0x172BEA,
          "mn=%s →0x%06X" % (mn, t or 0))
    mn, bs, v, t = insn(0x172F9C)
    mn2, bs2, v2, t2 = insn(0x172FA2)
    mn3, bs3, v3, t3 = insn(0x172FB2)
    check("S2 vec38 字段==2 调用 → 0x172DAA",
          mn == "ldub" and mn2 == "cmp" and v2.get("u4") == 2 and mn3 == "call:d"
          and t3 == 0x172DAA,
          "ldub=%s cmp=%s call→0x%06X" % (mn, mn2, t3 or 0))
    mn, bs, v, t = insn(0x172F76)
    check("S2 vec38 门控读前 r13=8（r13 基址位移）",
          mn == "ldi:8" and v.get("ri") == 13 and v.get("i8") == 8,
          "mn=%s v=%s" % (mn, v))
    out["isr_decode"]["v38"] = {
        "status_word": "0x9F59EF70（r9=0x9F59EF70，0x172F56 ld r0←[r9]）",
        "load": "word ld @[r9] → r0；无符号扩展、无掩码",
        "inner_byte": {"addr": "0x9F59EFA4（r8+0x54，r13=0x54；R28 先验记 EFC4，待 reglog 确认）",
                        "field": "(byte>>1)&3：lsl2 #13(amt=29) 后 lsr2 #14(amt=30)，取字节 bit2:1"},
        "branch": [
            {"value": "status==3, field==1", "target": "0x172BEA，前置：内层门控字 > 0",
             "site": "0x172F7E"},
            {"value": "status==3, field==2", "target": "0x172DAA 上报", "site": "0x172FB2"},
            {"value": "other", "target": "int 0x40 默认异常（0x172F82/0x172FB8/0x172FDC）"},
        ],
        "inner_gate": {"gate_word": "0x9F59EF78（r9+8，r13=8）",
                       "update_word": "0x9F59EF74（r9+4）"},
    }

    # ---- S3. 上报函数体：调用 / 写 / 内核中断 / 目标可达性 ----
    def body_census(lo, hi):
        calls, ints, stores = [], [], []
        for pc in range(lo, hi):
            if pc not in idx:
                continue
            i = idx[pc]
            mn, v = mns[i], vals[i]
            if mn in ("call", "call:d", "jmp"):
                calls.append({"pc": "0x%06X" % pc, "insn": mn,
                              "target": ("0x%06X" % t) if (t := branch_target(pc, v)) else None})
            if mn == "int":
                ints.append({"pc": "0x%06X" % pc, "vec": v.get("u8")})
            if mn in ("st", "sth", "stb"):
                stores.append({"pc": "0x%06X" % pc, "insn": mn})
        return calls, ints, stores

    bea_c, bea_i, bea_s = body_census(0x172BEA, 0x172D12)
    daa_c, daa_i, daa_s = body_census(0x172DAA, 0x172E42)
    d12_c, d12_i, d12_s = body_census(0x172D12, 0x172DA8)
    e70_c, e70_i, _ = body_census(0x172E70, 0x172E9E)
    e42_c, e42_i, _ = body_census(0x172E42, 0x172E9E)

    check("S3 BEA 体内调用全部 → 0x172DAA，无 int 0x40",
          [c["target"] for c in bea_c] == ["0x172DAA"] * len(bea_c) and bea_i == [],
          "calls=%s ints=%d" % (bea_c, len(bea_i)))
    check("S3 DAA 体内唯一调用 → 0x172E70，无 int 0x40",
          [c["target"] for c in daa_c] == ["0x172E70"] and daa_i == [],
          "calls=%s ints=%d" % (daa_c, len(daa_i)))
    check("S3 D12 体内唯一调用 → 0x172E42，无 int 0x40",
          [c["target"] for c in d12_c] == ["0x172E42"] and d12_i == [],
          "calls=%s ints=%d" % (d12_c, len(d12_i)))
    check("S3 E70/E42 叶子函数无调用、无 int 0x40",
          e70_c == [] and e70_i == [] and e42_c == [] and e42_i == [],
          "e70=%s e42=%s" % (e70_c, e42_c))

    # 本链直接/二层内是否出现 tid8 派发/清理目标
    chain_callees = {c["target"] for c in bea_c + daa_c + d12_c if c["target"]}
    chain_hits = [t for t in TARGETS if ("0x%06X" % t) in chain_callees]
    check("S3 BEA/DAA/D12 链直接调用不含 0x170672/0x170882/0x170A64",
          chain_hits == [], "hits=%s" % chain_hits)
    static_info("S3 BEA 写存储", "n=%d %s" % (len(bea_s), [s["pc"] for s in bea_s]))
    static_info("S3 DAA 写存储", "n=%d %s" % (len(daa_s), [s["pc"] for s in daa_s]))
    static_info("S3 D12 写存储", "n=%d %s" % (len(d12_s), [s["pc"] for s in d12_s]))
    out["report_body"] = {
        "BEA": {"calls": bea_c, "ints": bea_i, "stores": len(bea_s),
                "note": "独立函数入口（自有 prologue）；三处 call:d 均回 DAA。"},
        "DAA": {"calls": daa_c, "ints": daa_i, "stores": len(daa_s),
                "note": "唯一调用 E70 帧槽清零；填本地帧槽（r8=0xC00 + r13 偏移）。"},
        "D12": {"calls": d12_c, "ints": d12_i, "stores": len(d12_s),
                "note": "唯一调用 E42 帧槽清零；填本地帧槽；无间接调用、无内核系统调用。"},
        "E70": {"calls": e70_c, "ints": e70_i},
        "E42": {"calls": e42_c, "ints": e42_i},
        "chain_direct_target_hits": chain_hits,
        "conclusion": "静态一层调用链 BEA→DAA→E70、D12→E42 均为帧槽填写/清零叶子，"
                     "无 int 0x40、无间接调用、无直达 tid8 派发/清理目标；二层及未回收间接调用见边界。",
    }

    # ---- S4. gate 上游状态机 / 兄弟函数（沿用 R28 静态结论，复核站点存在） ----
    mn, bs, v, t = insn(0x17828C)
    static_info("S4 状态机 0x17827E 源块装载", "r12=0x%08X（0x9F59EED4）" % v.get("i32", 0))
    mn, bs, v, t = insn(0x178B96)
    static_info("S4 兄弟函数 0x178B92 D0 块装载", "r12=0x%08X（0x9F59EED0）" % v.get("i32", 0))
    out["gate"]["state_machine"] = {
        "entry": "0x17827E（ROM 无相对调用者，R26/R27 口径；进入路径待运行期回调表定位）",
        "set_path": "兄弟函数 0x178B92：call 0x175AE2 返回 r4==0 → r8=[D0] <15 → "
                    "call 0x242B96 → 读 0x9F595AB0 字节、掩 0x87、并入 D0 提取字段 → "
                    "call 0x21A228 → stb 回写 0x9F595AB0（0x178BE8）",
    }

    # ---- S5. 派发者普查（u32 指针 / 相对分支 / 间接 / 半字低16 / 16B/8B 表） ----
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
    rel = []
    for i, mn in enumerate(mns):
        if mn in ("call", "call:d", "bra", "jmp"):
            t = branch_target(pcs[i], vals[i])
            if t in TARGETS:
                rel.append({"pc": "0x%06X" % pcs[i], "insn": mn, "target": "0x%06X" % t})
    ind = []
    for i, mn in enumerate(mns):
        if mn in ("call", "call:d", "jmp") and "rel12" not in vals[i] and "rel9" not in vals[i]:
            t = recover_imm(pcs, mns, vals, i, vals[i].get("ri"))
            ind.append({"pc": "0x%06X" % pcs[i], "insn": mn,
                        "r": "r%s" % vals[i].get("ri"),
                        "target": ("0x%06X" % t) if t else None})
    unrecovered = sum(1 for x in ind if not x["target"])

    # 16B/8B 描述符表：数据字落代码区（0x40000..0x700000）的相邻成组表项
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

    # 半字低 16 位候选（base+offset 表项静态不可解码，列地址清单）
    hw = {}
    for t in TARGETS:
        lo = t & 0xFFFF
        hits = ["0x%06X" % (BASE_B + o) for o in range(0, len(data) - 1, 2)
                if struct.unpack_from(">H", data, o)[0] == lo]
        hw["0x%08X" % t] = {"lo16": "0x%04X" % lo, "n": len(hits), "addrs": hits}
    check("S5 B/A 段 u32 指针与相对分支仍无 0x170672/0x170882（0x170A64 为 tid8 入口单列）",
          [h for h in b_ptr if int(h["val"], 16) != 0x170A64] == [] and a_ptr == [] and rel == [],
          "b=%s a=%s rel=%s" % (b_ptr, a_ptr, rel))
    check("S5 16B/8B 描述符表内无三目标 handler 字段", tab_hits == [],
          "tables=%d hits=%s" % (len(tables), tab_hits))
    static_info("S5 间接调用站点", "n=%d（未回收=%d）" % (len(ind), unrecovered))
    static_info("S5 半字低16位候选（不可静态解码）",
                "; ".join("%s:n=%d" % (k, v["n"]) for k, v in hw.items()))
    out["census"] = {
        "u32_b": b_ptr, "u32_a": a_ptr, "relative": rel,
        "indirect_total": len(ind), "indirect_unrecovered": unrecovered,
        "descriptor_tables": tables, "descriptor_table_target_hits": tab_hits,
        "halfword_low16": hw,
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
             reglog_pc=0, dumpmem=None, stat6500=False, preset_writes=None):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    trace = rd / "trace.tr"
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
    env = pnf.base_env(**kw)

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
                "state_block": None, "state184": None, "anchor": None,
                "low_block": None, "trace_steps": 0, "truncated": None,
                "reglog": [], "dev700_log": [], "poke_lines": [], "poke_hit": None,
                "dumpmem": [], "ram_ptrs": [], "ram_half": [],
                "preset_writes": preset_results}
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
        vals["state_block"] = list(g.read(STATE_BLOCK, 0x20))
        vals["state184"] = list(g.read(STATE184, 0x10))
        vals["anchor"] = list(g.read(ANCHOR50, 0xA0))
        try:
            vals["low_block"] = list(g.read(LOW_BLOCK, 0x40))
        except OSError:
            vals["low_block"] = None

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
                    regs = {int(m.group(1)): int(m.group(2), 16)
                            for m in re.finditer(r"r(\d+)=0x([0-9A-Fa-f]+)", ln)}
                    m_pc = re.search(r"pc=0x([0-9A-Fa-f]+)", ln)
                    m_ps = re.search(r"ps=0x([0-9A-Fa-f]+)", ln)
                    vals["reglog"].append({
                        "pc": int(m_pc.group(1), 16) if m_pc else reglog_pc,
                        "ps": int(m_ps.group(1), 16) if m_ps else None,
                        "line": ln.strip(),
                        "r0": regs.get(0), "r1": regs.get(1), "r4": regs.get(4),
                        "r5": regs.get(5), "r6": regs.get(6),
                        "r8": regs.get(8), "r9": regs.get(9),
                        "r12": regs.get(12), "r13": regs.get(13)})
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

        # 运行期 RAM 只读扫描：u32 精确指针 + 低 16 位半字候选
        for lo, hi in ((0x68000000, 0x68000600), (0x9F580000, 0x9F5A2000)):
            chunk = g.read(lo, hi - lo)
            for off in range(0, len(chunk) - 3, 4):
                w = struct.unpack_from(">I", chunk, off)[0]
                if w in TARGETS:
                    vals["ram_ptrs"].append({"addr": "0x%08X" % (lo + off),
                                             "val": "0x%08X" % w})
            for off in range(0, len(chunk) - 1, 2):
                h = struct.unpack_from(">H", chunk, off)[0]
                for t in TARGETS:
                    if h == TARGET_LO[t]:
                        vals["ram_half"].append({
                            "addr": "0x%08X" % (lo + off),
                            "lo16": "0x%04X" % h,
                            "target": "0x%08X" % t})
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
    t8 = vals["tcbs"]["T8"]
    info("%s T8 TCB" % tag, "state=0x%08X" % t8["state"])
    for k, n in vals["hits"].items():
        info("%s PC 命中 %s" % (tag, k), "n=%d" % n)
    if vals["poke_lines"]:
        info("%s poke 行" % tag, "n=%d hit=%s" % (len(vals["poke_lines"]), vals["poke_hit"]))
    if vals["ram_ptrs"]:
        info("%s RAM u32 指针命中" % tag, "%s" % vals["ram_ptrs"])
    if vals["ram_half"]:
        info("%s RAM 半字候选命中" % tag, "n=%d" % len(vals["ram_half"]))


def reg0(vals, key):
    return vals["reglog"][0][key] if vals["reglog"] else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    if not FW_B.is_file():
        print("环境错误：固件不存在: %s" % FW_B, flush=True)
        return 2

    static_result = static_checks()

    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r29_dyn_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    dynamic = {"status": "PENDING", "reason": "", "cases": {}}

    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))
        INJ = {"level": 0x18, "at": 2_000_000}

        # 基线：dev700 开窗 + STAT6500 观测窗口自然启动，无 inject/poke
        on_win = run_case(qemu, work, "on_stat6500", True, stat6500=True)
        summarize("on_stat6500", on_win)
        dynamic["cases"]["on_stat6500"] = on_win
        check("基线开窗 trace 未截断", on_win["truncated"] is False,
              "steps=%d" % on_win["trace_steps"])
        check("基线开窗 vec37/vec38 ISR 0 命中",
              on_win["hits"]["vec37_isr_0x172E9E"] == 0 and
              on_win["hits"]["vec38_isr_0x172F2A"] == 0)
        check("基线开窗 tid8 仍 dormant", on_win["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % on_win["tcbs"]["T8"]["state"])
        info("基线状态块", "sb00=%s sb184=%s" % (on_win["state_block"][:16], on_win["state184"]))

        # 反事实（一）：vec37 状态字==2（R27 已复现路径复核），观测上报写
        cf37_s2 = run_case(
            qemu, work, "cf37_poke_s2", True, stat6500=True,
            inject=dict(INJ, vec=0x37),
            pokeset={"pc": 0x172EBA, "set": "9F59EF72:0002"},
            reglog_pc=0x172EBC,
            dumpmem={"pc": 0x172EBC, "addr": ANCHOR50, "len": 0x90})
        summarize("cf37_poke_s2", cf37_s2)
        dynamic["cases"]["cf37_poke_s2"] = cf37_s2
        check("cf37_s2 trace 未截断", cf37_s2["truncated"] is False,
              "steps=%d" % cf37_s2["trace_steps"])
        check("cf37_s2 poke 已触发",
              cf37_s2["poke_hit"] is not None and cf37_s2["poke_hit"] >= 1,
              "poke_hit=%s" % cf37_s2["poke_hit"])
        info("cf37_s2 上报/下游命中",
             "D12=%d BEA=%d DAA=%d setup=%d sta_tsk8=%d tid8=%d" % (
                 cf37_s2["hits"]["isr37_report_0x172D12"],
                 cf37_s2["hits"]["isr_shared_report_0x172BEA"],
                 cf37_s2["hits"]["isr38_report_0x172DAA"],
                 cf37_s2["hits"]["setup_func_0x170672"],
                 cf37_s2["hits"]["sta_tsk8_0x170866"],
                 cf37_s2["hits"]["tid8_entry_0x170A64"]))
        for r in cf37_s2["reglog"]:
            info("cf37_s2 reglog", "r0=0x%08X r4=0x%08X r8=0x%08X r9=0x%08X r13=0x%08X" % (
                r["r0"] or 0, r["r4"] or 0, r["r8"] or 0, r["r9"] or 0, r["r13"] or 0))

        # 反事实（二）：vec37 状态字==3 + R28 先验计数字 EF74=1（reglog 门控 PC 复核地址）
        cf37_s3 = run_case(
            qemu, work, "cf37_poke_s3", True, stat6500=True,
            inject=dict(INJ, vec=0x37),
            pokeset={"pc": 0x172EBA,
                     "set": "9F59EF72:0003,9F59EF76:0001"},
            reglog_pc=0x172EF2,
            dumpmem={"pc": 0x172EF2, "addr": ANCHOR50, "len": 0x90})
        summarize("cf37_poke_s3", cf37_s3)
        dynamic["cases"]["cf37_poke_s3"] = cf37_s3
        check("cf37_s3 trace 未截断", cf37_s3["truncated"] is False,
              "steps=%d" % cf37_s3["trace_steps"])
        check("cf37_s3 poke 已触发",
              cf37_s3["poke_hit"] is not None and cf37_s3["poke_hit"] >= 1,
              "poke_hit=%s" % cf37_s3["poke_hit"])
        info("cf37_s3 共享上报/下游命中",
             "BEA=%d D12=%d setup=%d sta_tsk8=%d tid8=%d" % (
                 cf37_s3["hits"]["isr_shared_report_0x172BEA"],
                 cf37_s3["hits"]["isr37_report_0x172D12"],
                 cf37_s3["hits"]["setup_func_0x170672"],
                 cf37_s3["hits"]["sta_tsk8_0x170866"],
                 cf37_s3["hits"]["tid8_entry_0x170A64"]))
        for r in cf37_s3["reglog"]:
            info("cf37_s3 reglog", "r0=0x%08X r8=0x%08X r9=0x%08X r13=0x%08X" % (
                r["r0"] or 0, r["r8"] or 0, r["r9"] or 0, r["r13"] or 0))

        # 反事实（三）：vec38 状态字==3 + R28 先验字节 EFC4 字段==1 + 计数 EF74=1
        cf38_s3 = run_case(
            qemu, work, "cf38_poke_s3", True, stat6500=True,
            inject=dict(INJ, vec=0x38),
            pokeset={"pc": 0x172F54,
                     "set": "9F59EF72:0003,9F59EF76:0001,9F59EFC4:0200"},
            reglog_pc=0x172F78,
            dumpmem={"pc": 0x172F78, "addr": ANCHOR50, "len": 0x90})
        summarize("cf38_poke_s3", cf38_s3)
        dynamic["cases"]["cf38_poke_s3"] = cf38_s3
        check("cf38_s3 trace 未截断", cf38_s3["truncated"] is False,
              "steps=%d" % cf38_s3["trace_steps"])
        check("cf38_s3 poke 已触发",
              cf38_s3["poke_hit"] is not None and cf38_s3["poke_hit"] >= 1,
              "poke_hit=%s" % cf38_s3["poke_hit"])
        info("cf38_s3 共享上报/下游命中",
             "BEA=%d DAA=%d setup=%d sta_tsk8=%d tid8=%d" % (
                 cf38_s3["hits"]["isr_shared_report_0x172BEA"],
                 cf38_s3["hits"]["isr38_report_0x172DAA"],
                 cf38_s3["hits"]["setup_func_0x170672"],
                 cf38_s3["hits"]["sta_tsk8_0x170866"],
                 cf38_s3["hits"]["tid8_entry_0x170A64"]))
        for r in cf38_s3["reglog"]:
            info("cf38_s3 reglog", "r0=0x%08X r8=0x%08X r9=0x%08X r13=0x%08X" % (
                r["r0"] or 0, r["r8"] or 0, r["r9"] or 0, r["r13"] or 0))

        # ---- 字段地址复核：先按 v1 reglog 实测基址推门控字/字节字段；
        #      v1 未达门控 PC 时回退静态模型，v2 跑完后再用 v2 reglog 复核覆盖 ----
        v37_r8 = reg0(cf37_s3, "r8")
        v37_gate = (v37_r8 + 8) if v37_r8 else STATIC_FIELD_MODEL["vec37"]["gate_word"]
        v37_gate_half = v37_gate + 2
        v38_r8 = reg0(cf38_s3, "r8")
        v38_r9 = reg0(cf38_s3, "r9")
        v38_gate = (v38_r9 + 8) if v38_r9 else STATIC_FIELD_MODEL["vec38"]["gate_word"]
        v38_gate_half = v38_gate + 2
        v38_byte = (v38_r8 + 0x54) if v38_r8 else STATIC_FIELD_MODEL["vec38"]["byte_field"]

        # v2 仅在 v1 未命中 BEA 时才有对照意义；仍按规程各跑一例（诊断反事实）
        cf37_s3_v2 = run_case(
            qemu, work, "cf37_poke_s3_v2", True, stat6500=True,
            inject=dict(INJ, vec=0x37),
            pokeset={"pc": 0x172EBA,
                     "set": "9F59EF72:0003,%08X:0001" % v37_gate_half},
            reglog_pc=0x172EF2,
            dumpmem={"pc": 0x172EF2, "addr": ANCHOR50, "len": 0x90})
        summarize("cf37_poke_s3_v2", cf37_s3_v2)
        dynamic["cases"]["cf37_poke_s3_v2"] = cf37_s3_v2
        check("cf37_s3_v2 trace 未截断", cf37_s3_v2["truncated"] is False,
              "steps=%d" % cf37_s3_v2["trace_steps"])
        info("cf37_s3_v2 共享上报/下游命中",
             "BEA=%d D12=%d setup=%d sta_tsk8=%d tid8=%d" % (
                 cf37_s3_v2["hits"]["isr_shared_report_0x172BEA"],
                 cf37_s3_v2["hits"]["isr37_report_0x172D12"],
                 cf37_s3_v2["hits"]["setup_func_0x170672"],
                 cf37_s3_v2["hits"]["sta_tsk8_0x170866"],
                 cf37_s3_v2["hits"]["tid8_entry_0x170A64"]))

        cf38_s3_v2 = run_case(
            qemu, work, "cf38_poke_s3_v2", True, stat6500=True,
            inject=dict(INJ, vec=0x38),
            pokeset={"pc": 0x172F54,
                     "set": "9F59EF72:0003,%08X:0001,%08X:0200" %
                     (v38_gate_half, v38_byte)},
            reglog_pc=0x172F78,
            dumpmem={"pc": 0x172F78, "addr": ANCHOR50, "len": 0x90})
        summarize("cf38_poke_s3_v2", cf38_s3_v2)
        dynamic["cases"]["cf38_poke_s3_v2"] = cf38_s3_v2
        check("cf38_s3_v2 trace 未截断", cf38_s3_v2["truncated"] is False,
              "steps=%d" % cf38_s3_v2["trace_steps"])
        info("cf38_s3_v2 共享上报/下游命中",
             "BEA=%d DAA=%d setup=%d sta_tsk8=%d tid8=%d" % (
                 cf38_s3_v2["hits"]["isr_shared_report_0x172BEA"],
                 cf38_s3_v2["hits"]["isr38_report_0x172DAA"],
                 cf38_s3_v2["hits"]["setup_func_0x170672"],
                 cf38_s3_v2["hits"]["sta_tsk8_0x170866"],
                 cf38_s3_v2["hits"]["tid8_entry_0x170A64"]))

        # 反事实（五）：vec38 状态字==3、字节字段==2（(byte>>1)&3==2 → byte=0x04），
        # 静态解码该路径不经 EF78 门控，直接 call:d 0x172DAA；reglog 抓 r4/r5/r6 实参。
        cf38_s3_v3 = run_case(
            qemu, work, "cf38_poke_s3_v3", True, stat6500=True,
            inject=dict(INJ, vec=0x38),
            pokeset={"pc": 0x172F54,
                     "set": "9F59EF72:0003,%08X:0400" % v38_byte},
            reglog_pc=0x172FB2,
            dumpmem={"pc": 0x172FB2, "addr": ANCHOR50, "len": 0x90})
        summarize("cf38_poke_s3_v3", cf38_s3_v3)
        dynamic["cases"]["cf38_poke_s3_v3"] = cf38_s3_v3
        check("cf38_s3_v3 trace 未截断", cf38_s3_v3["truncated"] is False,
              "steps=%d" % cf38_s3_v3["trace_steps"])
        info("cf38_s3_v3 共享上报/下游命中",
             "BEA=%d DAA=%d setup=%d sta_tsk8=%d tid8=%d" % (
                 cf38_s3_v3["hits"]["isr_shared_report_0x172BEA"],
                 cf38_s3_v3["hits"]["isr38_report_0x172DAA"],
                 cf38_s3_v3["hits"]["setup_func_0x170672"],
                 cf38_s3_v3["hits"]["sta_tsk8_0x170866"],
                 cf38_s3_v3["hits"]["tid8_entry_0x170A64"]))
        for r in cf38_s3_v3["reglog"]:
            info("cf38_s3_v3 reglog",
                 "r4=0x%08X r5=0x%08X r6=0x%08X r8=0x%08X r9=0x%08X" % (
                     r["r4"] or 0, r["r5"] or 0, r["r6"] or 0,
                     r["r8"] or 0, r["r9"] or 0))

        # 用 v2/v3 reglog 实测基址复核字段模型（v1 未达门控 PC 时 v2 为实测来源）
        v37_r8_f = reg0(cf37_s3_v2, "r8") or v37_r8
        v38_r8_f = reg0(cf38_s3_v2, "r8") or v38_r8
        v38_r9_f = reg0(cf38_s3_v2, "r9") or v38_r9
        field_model = {
            "v37_gate_word": "0x%08X" % ((v37_r8_f + 8) if v37_r8_f else v37_gate),
            "v37_gate_half": "0x%08X" % (((v37_r8_f + 8) if v37_r8_f else v37_gate) + 2),
            "v38_gate_word": "0x%08X" % ((v38_r9_f + 8) if v38_r9_f else v38_gate),
            "v38_gate_half": "0x%08X" % (((v38_r9_f + 8) if v38_r9_f else v38_gate) + 2),
            "v38_byte_field": "0x%08X" % ((v38_r8_f + 0x54) if v38_r8_f else v38_byte),
            "v37_r8": ("0x%08X" % v37_r8_f) if v37_r8_f else None,
            "v38_r8": ("0x%08X" % v38_r8_f) if v38_r8_f else None,
            "v38_r9": ("0x%08X" % v38_r9_f) if v38_r9_f else None,
            "source": "reglog 实测基址" if (v37_r8_f and v38_r8_f and v38_r9_f)
            else "部分 reglog 缺失，回退静态模型",
        }
        static_info("字段地址复核", json.dumps(field_model, ensure_ascii=False))
        dynamic["field_model"] = field_model
        dynamic["status"] = "RUN"

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R29-A",
        "tag": "dev700_state3_dyn",
        "date": "2026-12-25",
        "scope": "vec37/vec38 ISR 状态字 ==3 分支动态取证、0x172BEA/0x172DAA 下游静态链、tid8 派发者复核",
        "model_changed": False,
        "boundary": "动态 inject/poke 为 QEMU 诊断激励/内存反事实，不等同自然启动或真机；"
                    "静态结论基于固件反汇编；零命中结论均以 trace 未截断为前提。",
        "static": static_result,
        "dynamic": dynamic,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFOS), "STATIC": len(STATIC)},
        "pass_names": PASS,
        "fail_names": FAIL,
    }
    (ART / "r29_dev700_state3_dyn.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
