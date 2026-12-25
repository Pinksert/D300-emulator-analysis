#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r30_dev700_gate_writers.py — Round 30-A（tag=dev700_gate_writers）。

承接 R29-A（r29_dev700_state3_dyn.md / probe_r29_dev700_state3_dyn.py）。
本轮只读取证，三条静态普查线 + 一例自然基线动态复核：

  1. 锚块 0x9F59EF50..0x9F59EFC8 字段自然写者普查：
     EF70(+0x20) 状态字 / EF74(+0x24) 累加字 / EF78(+0x28) 门控字 /
     EF94(+0x44) 邻接字 / EF98(+0x48) 邻接字 / EFA4(+0x54) 字节字段。
     口径：立即数基址装载 + 位移、RMW 位操作/字节掩码、r13 基址+位移、
     寄存器计算基址（回溯窗口内未回收者单列不可静态回收类别）。
  2. gate 状态机 0x17827E 与兄弟 0x178B92 进入路径复核：相对 call、
     寄存器间接 call（前序 ldi:32/ldi:20 恢复）、u32 指针表、半字低 16 位候选；
     解析助手 0x242B96（svc 包装）/0x21A228（gate5AB0 字节 RMW）语义；
     记录 0x1706BE..0x1706D2 对 gate5AB0 bit0 与 EE68 的置位条件。
  3. 0x65000000..0x65000190 状态块全部引用普查：写/读站点、偏移分布、
     所在函数；复核 vec37/vec38 ISR 上报链 0x172D12/0x172DAA/0x172BEA 体内
     是否存在写 0x6500 的代码。
  4. 动态（可选）：D300_B_DEV700=1 D300_B_STAT6500=1 自然启动一例，
     只读快照锚块/gate/源块/6500 块，复核自然运行字段全 0；不挂 watchpoint。

口径：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，TBR 0xEFC00，大端）；
    gdbstub 全程只读快照；不挂内核 RAM 0x68000xxx watchpoint。
  * 静态 ROM 可证 → check；观测 / 零命中 → info；静态证据记 STATIC；
    动态不可用 → PENDING，不计 FAIL。
  * 零命中结论均以 trace steps < limit 未截断为前提；诊断激励/反事实不充自然/真机。
  * 本轮不改 qemu-fr/hw/fr/*、qemu-fr/target/fr/* C/H，不重建，不做 git 写操作。

用法：
  D300_QEMU=/path/to/qemu-system-fr python3 -u probe_r30_dev700_gate_writers.py [--keep]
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
    """只读快照 gdbstub；本轮不做 M 包内存写。"""


FW_B = REPO / "data" / "B3000112.bin"
FW_A = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r30_dev700_gate_writers"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r30_dev700_gate_writers"))
BASE_B = 0x40000
BASE_A = 0x80000
TRACE_LIMIT = 15_000_000

ANCHOR50 = 0x9F59EF50
ANCHOR_HI = 0x9F59EFC8
ANCHOR_FIELDS = {
    "EF70_state_word": 0x20,
    "EF74_accum_word": 0x24,
    "EF78_gate_word": 0x28,
    "EF94_neighbor_word": 0x44,
    "EF98_neighbor_word": 0x48,
    "EFA4_byte_field": 0x54,
}
GATE5AB0 = 0x9F595AB0
SRC_D0 = 0x9F59EED0
SRC_D4 = 0x9F59EED4
SRC_D8 = 0x9F59EED8
SRC_E64 = 0x9F59EE64
SRC_E68 = 0x9F59EE68
SRC_E6C = 0x9F59EE6C
STATE_BLOCK = 0x65000000
STATE_HI = 0x65000190
TCB_T8 = 0x68000270

KEY_FUNCS = {
    0x17827E: "state_machine",
    0x178B92: "sibling_set_clear",
    0x175A82: "gate_waiter_A",
    0x16F25A: "gate_waiter_B",
    0x175C60: "helper_175C60",
    0x175CA8: "helper_175CA8",
    0x242B96: "svc_wrapper",
    0x21A228: "gate5AB0_rmw",
    0x170672: "setup_func",
    0x170882: "cleanup_func",
    0x170C88: "helper_170C88",
}

SITES = {
    "vec37_isr_0x172E9E": 0x172E9E,
    "vec38_isr_0x172F2A": 0x172F2A,
    "isr37_report_0x172D12": 0x172D12,
    "isr38_report_0x172DAA": 0x172DAA,
    "isr_shared_report_0x172BEA": 0x172BEA,
    "state_machine_0x17827E": 0x17827E,
    "sibling_0x178B92": 0x178B92,
    "gate_bit0_store_0x1706D2": 0x1706D2,
}

# R27 口径记录过、本轮静态回溯未能恢复基址的 6500 候选站点（如实挂账）
PRIOR_6500_SITES = {
    "0x170AF8": "R27 记录写站点；本轮回溯窗口内未恢复基址",
    "0x170FEA": "R27 记录写站点；本轮回溯窗口内未恢复基址",
    "0x171186": "R27 记录写站点；本轮回溯窗口内未恢复基址",
    "0x1718D8": "R27 记录写站点；本轮回溯窗口内未恢复基址",
    "0x1727DC": "R27 记录写站点；本轮回溯窗口内未恢复基址",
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


STORE_MN = {"st", "sth", "stb", "bandl", "bandh", "borl", "borh", "btstl",
            "bandor", "xchb", "dmovb", "dmovh", "dmov"}
READ_MN = {"ld", "ldub", "lduh", "ldres"}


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


def field_of(addr):
    off = addr - ANCHOR50
    if 0 <= off < ANCHOR_HI - ANCHOR50:
        for name, foff in ANCHOR_FIELDS.items():
            if off == foff:
                return name
        return "anchor_other_+0x%02X" % off
    return None


def static_census():
    data = FW_B.read_bytes()
    pcs, mns, vals, bses = decode(data, BASE_B)
    idx = {pc: i for i, pc in enumerate(pcs)}
    out = {"anchor": {"writes": [], "reads": [], "by_field": {}, "unrecovered": []},
           "gate": {"relative": {}, "indirect": {}, "u32_b": [], "u32_a": [],
                    "halfword_low16": {}, "helpers": {}},
           "state6500": {"writes": [], "reads": [], "offsets": {}, "isr_chain_writes": []},
           "caller_targets": {}}

    def mem_ref(i):
        v = vals[i]
        rj = v.get("rj")
        if rj is None:
            rj = v.get("ri")  # 位操作/部分 RMW 寻址编码在 ri
        disp = v.get("disp10") if "disp10" in v else recover_r13(mns, vals, i)
        base, how = recover_base(pcs, mns, vals, i, rj)
        return rj, disp, base, how

    # ---------- 1. 锚块写/读普查 ----------
    writes, reads, unrecovered = [], [], []
    for i, pc in enumerate(pcs):
        mn = mns[i]
        rj, disp, base, how = mem_ref(i)
        if base is None:
            continue
        addr = (base + (disp or 0)) & 0xFFFFFFFF
        fld = field_of(addr)
        if fld is None:
            continue
        entry = {
            "pc": "0x%06X" % pc, "mn": mn, "field": fld,
            "addr": "0x%08X" % addr, "base": "0x%08X" % base, "how": how,
            "disp": disp, "src_reg": "r%s" % vals[i].get("ri"),
            "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None,
        }
        if mn in STORE_MN:
            writes.append(entry)
        elif mn in READ_MN:
            reads.append(entry)

    # 寄存器计算基址（回溯内未回收）的写站点：全固件计数，清单仅列 gate/译码/ISR 窗口
    UNREC_LO, UNREC_HI = 0x170000, 0x174000
    unrec_total = 0
    for i, pc in enumerate(pcs):
        mn = mns[i]
        if mn not in STORE_MN:
            continue
        rj = vals[i].get("rj") or vals[i].get("ri")
        base, how = recover_base(pcs, mns, vals, i, rj)
        if base is not None:
            continue
        unrec_total += 1
        if UNREC_LO <= pc < UNREC_HI:
            unrecovered.append({
                "pc": "0x%06X" % pc, "mn": mn, "addr_reg": "r%s" % rj,
                "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None,
                "note": "基址为计算/传递寄存器，回溯窗口内无 ldi:32/20，静态不可回收",
            })

    by_field = {name: [] for name in ANCHOR_FIELDS}
    by_field["anchor_other"] = []
    for w in writes:
        tgt = w["field"] if w["field"] in ANCHOR_FIELDS else "anchor_other"
        by_field[tgt].append(w)
    out["anchor"]["writes"] = writes
    out["anchor"]["reads"] = reads
    out["anchor"]["by_field"] = by_field
    out["anchor"]["unrecovered"] = unrecovered

    # ISR RMW 回写点（基址为 ISR 内计算寄存器，静态回溯不可回收，手工解码挂账）
    out["anchor"]["isr_rmw_hand_decoded"] = [
        {"pc": "0x172EEE", "vec": "vec37", "field": "EF74_accum_word",
         "operation": "EF74 = EF74 + EF94（r0=[r8+4], r1=[r9+0x44], add, st [r8+4]←r0）",
         "func": "0x172E9E ISR", "gate": "状态字==3 且内层门控字 EF78>0 之前的累加回写"},
        {"pc": "0x172F74", "vec": "vec38", "field": "EF74_accum_word",
         "operation": "EF74 = EF74 + EF94（r0=[r9+4], r1=[r8+0x44], add, st [r9+4]←r0）",
         "func": "0x172F2A ISR", "gate": "状态字==3 且内层门控字 EF78>0 之前的累加回写"},
        {"pc": "0x171640", "vec": "decoder 0x171184", "field": "EFA4_byte_field",
         "operation": "btstl 位操作置位（addr=0x9F59EFA4，u4 位号 8）",
         "func": "0x171184", "gate": "译码器叶子分支，前置条件见函数体 0x17163A"},
        {"pc": "0x1715E8", "vec": "decoder 0x171184", "field": "EFA4_byte_field",
         "operation": "btsth 读测试（addr=0x9F59EFA4，u4 位号 4，只读不写）",
         "func": "0x171184", "gate": "译码器叶子分支"},
    ]

    # ---------- 2. gate 进入路径 ----------
    rel, ind = {}, {}
    for t in KEY_FUNCS:
        rel["0x%06X" % t] = []
        ind["0x%06X" % t] = []
    for i, pc in enumerate(pcs):
        if mns[i] in ("call", "call:d", "bra", "jmp", "jmp:d"):
            t = branch_target(pc, vals[i])
            if t in KEY_FUNCS:
                rel["0x%06X" % t].append({
                    "site": "0x%06X" % pc, "mn": mns[i],
                    "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None})
        if mns[i] in ("call", "call:d", "jmp", "jmp:d"):
            v = vals[i]
            if "rel12" in v or "rel9" in v:
                continue
            reg = v.get("ri")
            base, how = recover_base(pcs, mns, vals, i, reg)
            if base in KEY_FUNCS:
                ind["0x%06X" % base].append({
                    "site": "0x%06X" % pc, "mn": mns[i], "r": "r%s" % reg,
                    "base": how,
                    "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None})

    def u32_scan(blob, base):
        hits = []
        for o in range(0, len(blob) - 3, 4):
            w = struct.unpack_from(">I", blob, o)[0]
            if w in KEY_FUNCS:
                hits.append({"addr": "0x%08X" % (base + o), "val": "0x%08X" % w})
        return hits

    out["gate"]["relative"] = rel
    out["gate"]["indirect"] = ind
    out["gate"]["u32_b"] = u32_scan(data, BASE_B)
    a_data = FW_A.read_bytes() if FW_A.is_file() else b""
    out["gate"]["u32_a"] = u32_scan(a_data, BASE_A) if a_data else []
    for t, name in KEY_FUNCS.items():
        lo = t & 0xFFFF
        n = sum(1 for o in range(0, len(data) - 1, 2)
                if struct.unpack_from(">H", data, o)[0] == lo)
        out["gate"]["halfword_low16"]["0x%06X" % t] = {"name": name, "lo16": "0x%04X" % lo,
                                                        "n": n}

    # 助手语义静态解码（站点存在性 + 操作记录）
    out["gate"]["helpers"] = {
        "0x242B96": {
            "role": "svc 0x40 包装（任务引用/终结）",
            "svc_sequence": [
                {"svc": 0xEC, "name": "sys_ref_tsk", "note": "r4=调用方实参"},
                {"svc": 0x0A, "name": "未知名表条目", "note": "r4 实参，r5=0x16"},
                {"svc": 0xE7, "name": "sys_ter_tsk", "note": "r4 实参，r5=0xE7"},
            ],
            "preset_regs": {"r8": "0x9F595092", "r9": "0x9F595C18",
                            "r10": "0x9F595AAC", "r11": "0x9F59FEBD"},
            "note": "svc 号在 r12；名表取自 svc_table.py + realos-systemcalls.properties。"},
        "0x21A228": {
            "role": "gate5AB0 字节 RMW",
            "operation": "r4=0x9F595AAC；读 [r4+4]=0x9F595AB0；提取高半字节（bits4-7）<15 跳过写；"
                         "保留 bits0-2（掩 0x87），置 bit3（OR 0x08），stb 回写 0x9F595AB0；"
                         "后调 0x19C3A4，lduh 返回",
            "called_from": ["0x178BE6（兄弟置位路径）", "0x21D730", "0x242E9A",
                            "相对 call 0x21A5FC（func 0x219F82）"],
        },
        "0x1706BE_0x1706D2": {
            "role": "gate5AB0 bit0 采样 + 置位，EE68 镜像",
            "decode": [
                "0x1706BE ldi r0=0x9F595AB0",
                "0x1706C4 btstl #1, r0：测试并置位 bit0（btstl 无条件把 bit0 置 1）",
                "0x1706C6 bne:d 跳 0x1706CC；r4=1 当旧 bit0=1，否则 r4=0",
                "0x1706CC ldi r0=0x9F59EE68",
                "0x1706D2 stb [EE68]←r4",
            ],
            "condition": "EE68 = gate5AB0 bit0 旧值；本站点自身把 bit0 置 1。"
                         "bit0 的上游触发任务/事件/外设本轮未定位（见遗留清单）。",
        },
        "sibling_0x178B92": {
            "set_path": "r8=[ED0] → call 0x175A82（gate 等待；r4≠0 退出）→ "
                        "r4==0 且 r8<15 → call 0x242B96 → 读 5AB0 掩 0x87 并入 ED0 提取字段 → "
                        "call 0x21A228 → stb 回写 5AB0（0x178BE8）→ call 0x16F25A(r4=0x2001)",
            "clear_path": "r8≥15 → call 0x16F25A(r4=0x201D)",
            "internal_indirect_calls": ["0x178BA4 → 0x175A82", "0x178BBC → 0x16F25A",
                                        "0x178BC8 → 0x242B96", "0x178BE6 → 0x21A228"],
        },
        "state_machine_0x17827E": {
            "body": "r10=0x9F595AAC, r11=0x9F595DAC, r12=ED4, r8=[ED4]；"
                    "两段字节数组扫描填充（r1=0x1CB1E8 / 0x1CB1E0，r13=5）；"
                    "call 0x175C60 → 按 r4 尾跳 0x178B92 或继续 → "
                    "r5=[EE6C] → call 0x175CA8 → call 0x242B96 → call 0x170C88",
            "internal_indirect_targets": ["0x175C60", "0x178B92", "0x175CA8",
                                          "0x242B96", "0x170C88"],
        },
    }

    # ---------- 3. 0x6500 状态块普查 ----------
    w65, r65 = [], []
    for i, pc in enumerate(pcs):
        mn = mns[i]
        rj, disp, base, how = mem_ref(i)
        if base is None:
            continue
        addr = (base + (disp or 0)) & 0xFFFFFFFF
        if not (STATE_BLOCK <= addr < STATE_HI):
            continue
        entry = {
            "pc": "0x%06X" % pc, "mn": mn, "offset": "0x%03X" % (addr - STATE_BLOCK),
            "addr": "0x%08X" % addr, "base": "0x%08X" % base, "how": how,
            "disp": disp, "src_reg": "r%s" % vals[i].get("ri"),
            "func": ("0x%06X" % f) if (f := func_of(pcs, mns, i)) else None,
        }
        if mn in STORE_MN:
            w65.append(entry)
        elif mn in READ_MN:
            r65.append(entry)

    offs = {}
    for e in w65 + r65:
        offs.setdefault(e["offset"], []).append(e["pc"] + ":" + e["mn"])
    out["state6500"]["writes"] = w65
    out["state6500"]["reads"] = r65
    out["state6500"]["offsets"] = offs

    # ISR 上报链体内是否写 0x6500
    chain = {"0x172BEA": (0x172BEA, 0x172D12), "0x172DAA": (0x172DAA, 0x172E70),
             "0x172D12": (0x172D12, 0x172DA8)}
    for name, (lo, hi) in chain.items():
        body_w = [w for w in w65 if lo <= int(w["pc"], 16) < hi]
        out["state6500"]["isr_chain_writes"].append({"chain": name, "writes": body_w})

    out["state6500"]["prior_unrecovered_sites"] = PRIOR_6500_SITES
    out["state6500"]["model_note"] = "QEMU 侧 D300_B_STAT6500 为默认关纯 RAM 窗口（size 0x190），" \
                                    "无器件语义/中断；R29-A 开窗 7 例终态全 0。"

    # 汇总计数供报告引用
    out["summary"] = {
        "anchor_write_sites": len(writes),
        "anchor_read_sites": len(reads),
        "anchor_unrecovered_window_sites": len(unrecovered),
        "anchor_unrecovered_firmware_total": unrec_total,
        "6500_write_sites": len(w65),
        "6500_read_sites": len(r65),
        "6500_distinct_offsets": len(offs),
        "key_funcs": {("0x%06X" % t): n for t, n in KEY_FUNCS.items()},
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


def run_case(qemu, work, tag):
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
            "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]

    p = g = None
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        g = Gdb(port, timeout=10.0)
        g.cont()
        time.sleep(6.0)
        g.interrupt()

        vals = {"anchor": list(g.read(ANCHOR50, ANCHOR_HI - ANCHOR50)),
                "gate5AB0": g.read(GATE5AB0, 1)[0],
                "src": {"D0": list(g.read(SRC_D0, 4)), "D4": list(g.read(SRC_D4, 4)),
                        "D8": list(g.read(SRC_D8, 4)), "E64": list(g.read(SRC_E64, 4)),
                        "E68": list(g.read(SRC_E68, 1)), "E6C": list(g.read(SRC_E6C, 4))},
                "state6500": list(g.read(STATE_BLOCK, STATE_HI - STATE_BLOCK)),
                "tcbs": {}, "hits": {}, "trace_steps": 0, "truncated": None}
        blob = g.read(TCB_T8, 0x20)
        vals["tcbs"]["T8"] = {"state": struct.unpack_from(">I", blob, 8)[0]}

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
    a = ap.parse_args()

    if not FW_B.is_file():
        print("环境错误：固件不存在: %s" % FW_B, flush=True)
        return 2

    static_result = static_census()

    # ---- 静态证据汇总（STATIC 口径，不作为自然运行断言） ----
    anch = static_result["anchor"]
    by = anch["by_field"]
    for name, foff in ANCHOR_FIELDS.items():
        static_info("锚块字段写者普查 %s (+0x%02X)" % (name, foff),
                    "直接恢复站点 n=%d" % len(by.get(name, [])))
    static_info("锚块其他字段写者", "n=%d（EF50/EF60/EF90/EFA8/EFAF/EFB0/EFB4/EFB8/EFB9 等）"
                % len(by.get("anchor_other", [])))
    static_info("锚块未回收写站点", "窗口 0x170000..0x174000 n=%d；固件全量 n=%d（计算/传递寄存器基址）"
                % (static_result["summary"]["anchor_unrecovered_window_sites"],
                   static_result["summary"]["anchor_unrecovered_firmware_total"]))
    s65 = static_result["state6500"]
    static_info("6500 状态块写站点", "n=%d，偏移 %s" % (len(s65["writes"]),
                sorted(e["offset"] for e in s65["writes"])))
    static_info("6500 状态块读站点", "n=%d，偏移 %s" % (len(s65["reads"]),
                sorted(set(e["offset"] for e in s65["reads"]))))
    for x in s65["isr_chain_writes"]:
        static_info("ISR 上报链 %s 体内 6500 写" % x["chain"],
                    "n=%d %s" % (len(x["writes"]),
                                 [(e["pc"], e["offset"]) for e in x["writes"]]))
    g = static_result["gate"]
    for t in ("0x17827E", "0x178B92"):
        static_info("gate 目标 %s 进入路径" % t,
                    "相对 call n=%d；间接 call 恢复 n=%d；B/A u32 指针 n=%d/%d"
                    % (len(g["relative"][t]), len(g["indirect"][t]),
                       len([p for p in g["u32_b"] if p["val"] == t]),
                       len([p for p in g["u32_a"] if p["val"] == t])))

    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r30_dyn_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    dynamic = {"status": "PENDING", "reason": "", "cases": {}}

    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))
        base = run_case(qemu, work, "baseline_natural")
        dynamic["cases"]["baseline_natural"] = base

        check("基线 trace 未截断", base["truncated"] is False,
              "steps=%d" % base["trace_steps"])
        check("基线 vec37/vec38 ISR 0 命中",
              base["hits"]["vec37_isr_0x172E9E"] == 0 and
              base["hits"]["vec38_isr_0x172F2A"] == 0,
              "v37=%d v38=%d" % (base["hits"]["vec37_isr_0x172E9E"],
                                 base["hits"]["vec38_isr_0x172F2A"]))
        check("基线 tid8 仍 dormant", base["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % base["tcbs"]["T8"]["state"])

        # 锚块字段自然快照（R29 基线：全 0；本轮复核）
        anchor = base["anchor"]
        def fword(foff):
            return struct.unpack(">I", bytes(anchor[foff:foff + 4]))[0]
        zeros = {name: fword(foff) for name, foff in ANCHOR_FIELDS.items()}
        info("基线锚块字段快照", json.dumps({k: "0x%08X" % v for k, v in zeros.items()}))
        check("基线锚块 EF70/EF74/EF78/EF94/EF98 自然全 0",
              all(v == 0 for k, v in zeros.items() if k != "EFA4_byte_field"),
              json.dumps(zeros, ensure_ascii=False))
        efA4 = anchor[ANCHOR_FIELDS["EFA4_byte_field"]]
        info("基线 EFA4 字节字段", "0x%02X" % efA4)
        info("基线 gate5AB0", "0x%02X" % base["gate5AB0"])
        info("基线源块", json.dumps(base["src"], ensure_ascii=False))
        info("基线 6500 块", "前 16 字节=%s 全0=%s" % (
            base["state6500"][:16], all(b == 0 for b in base["state6500"])))
        check("基线 6500 状态块自然全 0", all(b == 0 for b in base["state6500"]),
              "前16=%s" % base["state6500"][:16])
        for k, n in base["hits"].items():
            info("基线 PC 命中 %s" % k, "n=%d" % n)
        dynamic["status"] = "RUN"

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R30-A",
        "tag": "dev700_gate_writers",
        "date": "2026-12-25",
        "firmware": {"B": "data/B3000112.bin base=0x40000 TBR=0xEFC00 big-endian",
                     "A": "data/A3000111.bin base=0x80000 (对照)"},
        "scope": "锚块字段写者普查、gate 状态机/兄弟进入路径与助手语义、0x6500 状态块引用普查、基线动态复核",
        "model_changed": False,
        "boundary": "动态为 QEMU 只读快照，不等同自然启动真机；静态结论基于固件反汇编；"
                    "零命中结论均以 trace 未截断为前提；未回收间接调用/运行期回调槽见遗留清单。",
        "static": static_result,
        "dynamic": dynamic,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFOS), "STATIC": len(STATIC)},
        "pass_names": PASS,
        "fail_names": FAIL,
    }
    (ART / "r30_dev700_gate_writers.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
