#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r19_flag4_560.py — R19-C：Task6 flag4 等待链 `[0x560]` bit3 置位主体与
A 侧 vec 0x11 / 0x25 请求源定位（KNOWN_ISSUES §1.1 Task6 段）。

背景（R14–R18 已证实，本轮沿用）：
  - Task6 在 0x0A7FC6 执行 wai_flg(4, 0x780, AND/OR 模式见报告)；
    Task6 TCB 0x45AD8 state=0x00100004(WAITING)、等待掩码 0x780；
    flag4 掩码字 0x45C70=0。
  - vec 0x25 槽 0x3F07C=0xA93AE 仅 2 写者（0xA8220 注册 / 0xA82C2 清槽）；
    vec 0x11 槽 0x3F020=0xA9560 6 写者；回调 0xA93AE / 0xA93FA 门控是
    低 4K MMIO `[0x560]` bit3（不是 0x45658）。
  - R18 末态 `[0x560]`=0x80：固件只配置/清低 nibble/置 bit7，未找到 mask 0x08
    的低字节写者；本轮把观测窗口从 0x560 扩到整块 0x550..0x57F。

本轮静态结论（A3000111.bin 基址 0x80000，ins_A.pkl 已反汇编）：
  1. A 侧 TBR=0xFFC00（模型常量 D300A_TBR）；vec 0x11 入口 0x0809F0、
     vec 0x25 入口 0x080DDA。任务书所写 TBR=0xEFC00 为 B 侧 TBR（0xEFC00 区间
     读出 0x2021F0B / 0x2020B0B 非合法入口），本轮以模型常量为准并在报告注明。
  2. 模型侧低 4K 窗口：基址 0x0000..0x0FFF 是普通零初始化 RAM（d300-a.mmio）；
     0x500..0x57F 邻近只有 0x524（XFER524）/0x534（XFER534）两个 env 门控
     （默认关）的 1 字节覆盖区；0x550..0x57F 内没有任何 IO 覆盖区。
  3. 0x560 的位操作（5 个相关函数内）：固件只置 bit7(0x80)、清低 nibble、置
     0xA95C4 处 bit1(0x02)；bit3(0x08) 没有任何固件 BOR/BEOR/STR 置位站点。
  4. 0x400 之后仍缺 0x80 / 0x100 / 0x200 三位：set_flg(4,mask) 站点静态逐一
     核对；0x100 挂在 vec 0x25 回调 0xA93AE 的共享尾部，0x80 / 0x200 挂在
     0x3F0E4 状态机回调与 Task 路径上，均依赖未建模外设事件。

本轮动态（GDB 只读快照 + D300_WATCH 只读观测，不改 RAM、不伪造 IRQ）：
  6 组对照：base / base_rep（R18 基线）、xfer_on（+XFER524/534）、af_off、
  d592_off、adc_off。采样 0x550..0x57F 全部 48 字节终态与写事件，核对是否有
  已建模器件自然触碰 0x560 bit3；开关差异是否改变 `[0x560]`。

用法：
    python3 -u qemu-fr/tools/probe_r19_flag4_560.py [--extra-secs 1.0]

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
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))

QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
MODEL_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
ART = os.path.join(REPO, "results", "analysis", "artifacts", "r19_flag4_560")

BASE_A = 0x80000
TBR_A = 0xFFC00
TBR_B = 0xEFC00  # B 侧，仅作对照说明，不作为 A 侧向量表基准

BLOCK_LO = 0x550
BLOCK_HI = 0x57F
BLOCK_LEN = BLOCK_HI - BLOCK_LO + 1  # 48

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


def slot_sites(ins, slot):
    """R18 口径：ldi:20 把槽位载入 ri；后 4 条内 st[rj==ri]=写者、ld[rj==ri]=读者、
    其余记死引用。返回 (writers, readers, dead)，PC 均为整数。"""
    writers, readers, dead = [], [], []
    for i, (pc, mn, nb, v) in enumerate(ins):
        if mn == "ldi:20" and v.get("i20") == slot:
            ri = v.get("ri")
            kind = None
            for j in range(i + 1, min(len(ins), i + 4)):
                p2, m2, n2, v2 = ins[j]
                if m2 in ("st", "stb", "sth") and v2.get("rj") == ri:
                    writers.append(p2); kind = "w"; break
                if m2 in ("ld", "ldub", "lduh") and v2.get("rj") == ri:
                    readers.append(pc); kind = "r"; break
            if kind is None:
                dead.append(pc)
    return sorted(writers), sorted(readers), sorted(dead)


# 0x560 相关 5 个函数（与 R18 S5 一致）：起点 -> (终点, 该函数内承载 0x560 的基址寄存器)
FUNCS_560 = {
    0xA81A6: (0xA826E, 4),
    0xA8270: (0xA82CE, 8),
    0xA92E8: (0xA9392, 10),
    0xA93AE: (0xA944C, 5),
    0xA9560: (0xA95F0, 4),
}

# 缺位点 set_flg(4, mask) 站点：site -> (mask, 归属)
SETFLG_SITES = {
    0xA93FA: (0x400, "vec25 回调 0xA93AE 分支后置位"),
    0xA9444: (0x400, "回调 0xA93AE fallback RAM 门控"),
    0xA93A6: (0x100, "回调 0xA93AE 共享尾部"),
    0xA9474: (0x80, "0x3F0E4 状态机回调 A"),
    0xA953E: (0x80, "0x3F0E4 状态机回调 B"),
    0xA9612: (0x200, "回调 0xA96xx 站点 A"),
    0xA9636: (0x200, "回调 0xA96xx 站点 B"),
    0xA9652: (0x200, "回调 0xA96xx 站点 C"),
    0xA8158: (0x200, "Task 路径站点"),
}


def static_analysis(ins):
    out = {"vec_table": {}, "slots": {}, "block_550_57f": {}, "setflg_sites": {},
           "model_regions": {}, "model_irq": {}}
    if ins is None:
        return out

    import struct
    fwb = open(FWA, "rb").read()

    def u32(img, base, ea):
        o = ea - base
        return struct.unpack(">I", img[o:o + 4])[0]

    def vec_entry(tbr, vec):
        return u32(fwb, BASE_A, tbr + (255 - vec) * 4)

    # --- S1 向量表：A 侧 TBR=0xFFC00，倒序 TBR+(255-n)*4 ---
    ent11 = vec_entry(TBR_A, 0x11)
    ent25 = vec_entry(TBR_A, 0x25)
    ent11_b = vec_entry(TBR_B, 0x11)
    ent25_b = vec_entry(TBR_B, 0x25)
    out["vec_table"] = {"tbr_a": hex(TBR_A), "tbr_b_ref": hex(TBR_B),
                        "vec_11_entry": hex(ent11), "vec_25_entry": hex(ent25),
                        "vec_11_entry_b_tbr": hex(ent11_b),
                        "vec_25_entry_b_tbr": hex(ent25_b)}
    check("S1_vec11_entry", ent11 == 0x0809F0, "vec 0x11 -> 0x%06X" % ent11)
    check("S1b_vec25_entry", ent25 == 0x080DDA, "vec 0x25 -> 0x%06X" % ent25)
    info("S1_tbr", "0xEFC00(B 侧 TBR) 读出 0x%06X/0x%06X 非合法 A 侧入口；A 侧以 "
         "D300A_TBR=0xFFC00 为准" % (ent11_b, ent25_b))

    # --- S2/S3 槽位写/读者（R18 口径） ---
    w25, r25, d25 = slot_sites(ins, 0x3F07C)
    w11, r11, d11 = slot_sites(ins, 0x3F020)
    out["slots"] = {"3F07C": {"writers": [hex(x) for x in w25],
                              "readers": [hex(x) for x in r25],
                              "dead": [hex(x) for x in d25]},
                    "3F020": {"writers": [hex(x) for x in w11],
                              "readers": [hex(x) for x in r11],
                              "dead": [hex(x) for x in d11]}}
    check("S2_slot25_writers", w25 == [0xA8220, 0xA82C2],
          "writers=%s" % [hex(x) for x in w25])
    check("S2b_slot25_reader", r25 == [0x080DE2],
          "readers=%s" % [hex(x) for x in r25])
    exp_w11 = [0xA7FFA, 0xA822A, 0xA82B0, 0xA9416, 0xA958A, 0xA9646]
    check("S3_slot11_writers", w11 == exp_w11,
          "writers=%s" % [hex(x) for x in w11])
    check("S3b_slot11_reader", r11 == [0x0809FA],
          "readers=%s" % [hex(x) for x in r11])
    check("S3c_slot11_dead", d11 == [0xA802E],
          "dead=%s" % [hex(x) for x in d11])

    # --- S4 块内立即数引用（0x550..0x57F 全普查；0x560 主核对） ---
    imm_refs = collections.defaultdict(list)
    for pc, mn, nb, v in ins:
        for k in ("i32", "i20", "i8", "dir10", "dir9", "dir8"):
            x = v.get(k)
            if isinstance(x, int) and BLOCK_LO <= x <= BLOCK_HI:
                imm_refs[x].append((pc, mn, k))
    out["block_550_57f"]["immediate_refs"] = {
        hex(a): [{"pc": hex(p), "mn": m, "kind": k} for p, m, k in v]
        for a, v in sorted(imm_refs.items())}
    refs_560 = sorted(pc for pc, _, _ in imm_refs.get(0x560, []))
    check("S4_560_imm_refs",
          refs_560 == [0xA81A8, 0xA8274, 0xA92F4, 0xA93B8, 0xA9560],
          "0x560 ldi 引用=%s" % [hex(x) for x in refs_560])
    middle = {hex(a): [hex(p) for p, _, _ in v]
              for a, v in imm_refs.items() if 0x561 <= a <= 0x56F}
    check("S4b_561_56f_no_imm", middle == {}, "0x561..0x56F 引用=%s" % middle)

    # S9 直接寻址 dmov：dir8/9/10 落在块内
    dmov_hits = []
    for pc, mn, nb, v in ins:
        if mn not in ("dmov", "dmovh", "dmovb"):
            continue
        for k, sc in (("dir10", 4), ("dir9", 2), ("dir8", 1)):
            x = v.get(k)
            if isinstance(x, int) and BLOCK_LO <= x * sc <= BLOCK_HI:
                dmov_hits.append((hex(pc), mn, k, hex(x * sc)))
    out["block_550_57f"]["dmov_direct"] = dmov_hits
    check("S9_no_dmov_in_block", dmov_hits == [], "dmov 命中=%s" % dmov_hits)

    # --- S5 0x560 基址 RMW（按函数基址寄存器过滤；R18 口径） ---
    RMW = ("bandl", "bandh", "borl", "borh", "beorl", "beorh")
    rmw_sites = []
    for start, (end, bri) in FUNCS_560.items():
        for pc, mn, nb, v in ins:
            if start <= pc < end and mn in RMW and v.get("ri") == bri:
                rmw_sites.append((pc, mn, v.get("u4")))
    low_set = sorted({u for _, m, u in rmw_sites
                      if m in ("borl", "beorl") and u is not None})
    high_set = sorted({u for _, m, u in rmw_sites
                       if m in ("borh", "beorh") and u is not None})
    out["block_550_57f"]["rmw_560_funcs"] = {
        "sites": ["%08X %s u4=%s" % (p, m, u) for p, m, u in rmw_sites],
        "low_set_mask": [hex(x) for x in low_set],
        "high_set_mask": [hex(x) for x in high_set]}
    check("S5_no_fw_set_bit3_560", 8 not in low_set,
          "低字节置位 u4=%s（bit3 0x08 应为空）" % [hex(x) for x in low_set])
    info("S5_560_rmw", "RMW=%s；低位置位 %s，高位置位 %s"
         % (["%08X %s u4=%s" % (p, m, u) for p, m, u in rmw_sites],
            [hex(x) for x in low_set], [hex(x) for x in high_set]))

    # --- 线性前向追踪：块内寄存器相对访问普查（近似，口径见报告） ---
    tracker = tracker_census(ins)
    out["block_550_57f"]["tracker_access"] = {
        hex(a): [{"pc": hex(pc), "mn": m} for pc, m, _ in v]
        for a, v in sorted(tracker.items())}

    # --- S7 set_flg 站点核对：r12=0xD0、r4=4、r5=mask ---
    idx = {t[0]: i for i, t in enumerate(ins)}
    site_rows = []
    for site, (mask, note) in sorted(SETFLG_SITES.items()):
        if site not in idx:
            site_rows.append({"site": hex(site), "present": False, "note": note})
            continue
        i = idx[site]
        reg = {}
        for j in range(max(0, i - 6), i):
            _, m2, _, v2 = ins[j]
            if m2 in ("ldi:8", "ldi:20", "ldi:32"):
                reg[v2["ri"]] = (v2.get("i8") if v2.get("i8") is not None
                                 else v2.get("i20") if v2.get("i20") is not None
                                 else v2.get("i32"))
        ok = reg.get(4) == 4 and reg.get(5) == mask and reg.get(12) == 0xD0
        site_rows.append({"site": hex(site), "present": True, "mask": hex(mask),
                          "r4": reg.get(4), "r5": reg.get(5), "r12": reg.get(12),
                          "ok": ok, "note": note})
    out["setflg_sites"] = site_rows
    missing = [r for r in site_rows if r["present"] and not r["ok"]]
    check("S7_setflg_sites_ok", not missing, "不符站点=%s" % missing)

    # --- S6 模型侧 MMIO 覆盖普查（读 nikon_d300.c 源码） ---
    src = open(MODEL_C, encoding="utf-8", errors="replace").read()
    region_re = re.compile(
        r"memory_region_add_subregion(?:_overlap)?\([^,]+,\s*(0x[0-9a-fA-F]+)")
    bases = sorted(set(int(m, 16) for m in region_re.findall(src)))
    in_block = [hex(b) for b in bases if BLOCK_LO <= b <= BLOCK_HI]
    out["model_regions"] = {"add_subregion_bases": [hex(b) for b in bases],
                            "overlays_in_550_57f": in_block,
                            "base_ram": "0x0000..0x0FFF 普通零初始化 RAM (d300-a.mmio)"}
    check("S6_no_io_region_in_block", in_block == [],
          "0x550..0x57F 内 IO 覆盖区=%s" % in_block)
    for label, base in (("XFER524", 0x524), ("XFER534", 0x534), ("ADC", 0x174),
                        ("CLZ", 0x3F4), ("AF", 0xAF), ("D592", 0x590)):
        check("S6_region_%s" % label, base in bases, "%s @ 0x%X" % (label, base))

    # --- S8 模型侧中断请求：无 vec 0x11 / 0x25 字面量 ---
    model_vecs = set()
    for ln in src.splitlines():
        m = re.search(r"fr_request_irq\([^,]+,\s*0x([0-9A-Fa-f]+)", ln)
        if m:
            model_vecs.add(int(m.group(1), 16))
        m = re.search(r"rx_vec\s*=\s*0x([0-9A-Fa-f]+)", ln)
        if m:
            model_vecs.add(int(m.group(1), 16))
    out["model_irq"] = {"literal_vecs": sorted(hex(v) for v in model_vecs)}
    check("S8_no_literal_11_25", 0x11 not in model_vecs and 0x25 not in model_vecs,
          "字面量 vec=%s" % sorted(hex(v) for v in model_vecs))
    info("S8_model_vec", "A 侧已建模请求源=%s"
         % sorted(hex(v) for v in model_vecs))
    return out


def tracker_census(ins):
    """线性前向寄存器追踪，返回 {addr: [(pc, mn, v)]}。近似口径：仅跟踪 ldi/mov/add
    传播，跨函数传入的寄存器不追溯；用于块内访问普查，不作为逐字节精确结论。"""
    TR = {}
    access = collections.defaultdict(list)
    drop = {"and", "andb", "andh", "asr", "asr2", "eor", "eorb", "eorh",
            "extsb", "extsh", "extub", "extuh", "lsl", "lsl2", "lsr", "lsr2",
            "mul", "mulh", "mulu", "muluh", "or", "orb", "orh", "sub", "sub2",
            "div", "div1", "div2", "div3", "enter", "leave", "ld", "ldub", "lduh",
            "dmov", "dmovh", "dmovb", "cmp", "cmp2"}
    for pc, mn, nb, v in ins:
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            TR[v["ri"]] = (v.get("i8") if v.get("i8") is not None
                           else v.get("i20") if v.get("i20") is not None
                           else v.get("i32"))
            continue
        if mn == "mov":
            if v.get("rj") in TR:
                TR[v["ri"]] = TR[v["rj"]]
            else:
                TR.pop(v["ri"], None)
            continue
        if mn == "add":
            if v.get("rj") in TR and isinstance(TR.get(v["ri"]), int):
                TR[v["ri"]] = (TR[v["ri"]] + TR[v["rj"]]) & 0xFFFFFFFF
            elif v.get("rj") in TR:
                TR[v["ri"]] = TR[v["rj"]]
            elif isinstance(TR.get(v["ri"]), int) and v.get("u4") is not None:
                TR[v["ri"]] = (TR[v["ri"]] + v["u4"]) & 0xFFFFFFFF
            else:
                TR.pop(v["ri"], None)
            continue
        base = None
        if mn in ("bandl", "bandh", "borl", "borh", "beorl", "beorh",
                  "btstl", "btsth"):
            base = v.get("ri")
        elif mn in ("ld", "ldub", "lduh", "st", "sth", "stb"):
            base = v.get("rj")
        if base is not None and isinstance(TR.get(base), int) and \
                BLOCK_LO <= TR[base] <= BLOCK_HI:
            access[TR[base]].append((pc, mn, v))
        d = v.get("ri")
        if d is not None and mn in drop:
            TR.pop(d, None)
    return access


# ---------------------------------------------------------------------------
# 动态对照
# ---------------------------------------------------------------------------

TARGETS = [
    ("dispatcher25", 0x080DDA), ("slot25_reader", 0x080DE2),
    ("dispatcher11", 0x0809F0), ("slot11_reader", 0x0809FA),
    ("slot25_cb", 0xA93AE), ("slot11_cb", 0xA9560),
    ("set400_a", 0xA93FA), ("set400_b", 0xA9444),
    ("set100", 0xA93A6), ("set80_a", 0xA9474), ("set80_b", 0xA953E),
    ("set200_a", 0xA9612), ("set200_b", 0xA9636), ("set200_c", 0xA9652),
    ("set200_task", 0xA8158),
    ("task6_wai", 0xA7FC6), ("routine_A", 0xA81A6), ("routine_B", 0xA8270),
    ("chain_wait", 0xA7F14),
    ("ce0d6_entry", 0x0CE0D6), ("poll524_check", 0x0CE134),
    ("poll524_exit", 0x0CE138),
    ("xfer_loop_a", 0x0CA8F2), ("xfer_loop_b", 0x0CAABC),
    ("xfer_final", 0x0CAA9C),
]
TGT = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]*)"
    r" new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)")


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


def run_case(tag, extra_secs, env_extra=None, qemu=QEMU, workdir=None):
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
    env["D300_WATCH"] = "0x%X" % BLOCK_LO
    env["D300_WATCH_LEN"] = str(BLOCK_LEN)
    env["D300_WATCH_LOG"] = watch

    cmd = [qemu, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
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
        slot_25 = words(0x3F07C, 1)[0]
        slot_11 = words(0x3F020, 1)[0]
        slot_sh = words(0x3F0E4, 1)[0]
        t6 = words(0x045AD8, 8)
        pat4 = words(0x45C70, 1)[0]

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
        info("watch", "%s W 事件 %d 笔；0x560 %d 笔，写者 PC=%s；bit3 置位笔=%d"
             % (tag, len(watch_rows), len(w560), w560_pcs, len(w560_bit3)))

        pc_final = pf.Hmp(mon).pc()
        info("final", "%s PC=%s" % (tag, hex(pc_final) if pc_final is not None else None))
        info("snapshot", "%s 0x560=0x%02X slot25=0x%06X slot11=0x%06X slotSH=0x%06X "
             "pat4=0x%08X" % (tag, b0560, slot_25, slot_11, slot_sh, pat4))

        return {
            "case": tag,
            "qemu": qemu,
            "env_extra": env_extra,
            "final_pc": ("0x%06X" % pc_final) if pc_final is not None else None,
            "mem": {
                "block_550_57f": ["%02X" % b for b in block],
                "b0560": "0x%02X" % b0560,
                "slot_3F07C": "0x%06X" % slot_25,
                "slot_3F020": "0x%06X" % slot_11,
                "slot_3F0E4": "0x%06X" % slot_sh,
                "t6_45AD8": ["%08X" % x for x in t6],
                "flag4_pattern_45C70": "0x%08X" % pat4,
            },
            "log": {"accepts_by_vec": accepts},
            "watch": {"writes": len(watch_rows), "by_addr": dict(w_by_addr),
                      "w560_count": len(w560), "w560_pcs": w560_pcs,
                      "w560_bit3_sites": w560_bit3},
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
        check("D2_%s_no_vec11_25" % tag,
              acc.get("11", 0) == 0 and acc.get("25", 0) == 0,
              "accepts=%s" % acc)
        hot = [lbl for lbl in ("dispatcher25", "slot25_reader", "dispatcher11",
               "slot11_reader", "slot25_cb", "slot11_cb", "set400_a",
               "set400_b", "set100", "set80_a", "set80_b", "set200_a",
               "set200_b", "set200_c", "set200_task")
               if c["trace"]["counts"].get(lbl, 0)]
        check("D3_%s_chain_sites_cold" % tag, not hot, "命中=%s" % hot)
        t6 = c["mem"]["t6_45AD8"]
        # TCB 0x45AD8 布局：[2]=state 0x00100004，[5]=等待掩码 0x780（R18 JSON 复核）
        waiting = (int(t6[2], 16) & 0x00100004) != 0 and int(t6[5], 16) == 0x780
        booted = c["watch"]["writes"] > 0
        check("D4_%s_task6_waiting" % tag, waiting or not booted,
              "t6[2]=%s t6[5]=%s booted=%s" % (t6[2], t6[5], booted))
        check("D4b_%s_pat4_zero" % tag, int(c["mem"]["flag4_pattern_45C70"], 16) == 0,
              "pat4=%s" % c["mem"]["flag4_pattern_45C70"])
        pc = int(c["final_pc"], 16) if c["final_pc"] else 0
        check("D5_%s_pc_in_a_rom" % tag, BASE_A <= pc < BASE_A + 0x80000,
              "PC=%s" % c["final_pc"])
        check("D6_%s_560_bit3_clear" % tag,
              (int(c["mem"]["b0560"], 16) & 0x08) == 0,
              "[0x560]=%s" % c["mem"]["b0560"])
        check("D7_%s_watch_no_bit3" % tag,
              not c["watch"]["w560_bit3_sites"],
              "bit3 写者=%s" % c["watch"]["w560_bit3_sites"])

    # 开关差异：固件初始化跑过（watch 有写事件）的组，0x560 与整块 48 字节一致；
    # 未跑到初始化的退化组（如 adc_off，watch 0 写）单列 INFO，不参与一致性比对。
    booted = [c for c in cases if c["watch"]["writes"] > 0]
    degraded = [c["case"] for c in cases if c["watch"]["writes"] == 0]
    b560 = {c["case"]: c["mem"]["b0560"] for c in booted}
    check("D8_560_stable_booted", len(set(b560.values())) == 1,
          "已初始化组 0x560=%s；退化组=%s" % (b560, degraded))
    block_sig = {c["case"]: tuple(c["mem"]["block_550_57f"]) for c in booted}
    check("D8b_block_stable_booted", len(set(block_sig.values())) == 1,
          "已初始化组 48 字节签名数=%d" % len(set(block_sig.values())))
    info("D8_degraded", "未跑到块初始化的组=%s（watch 0 写，0x560=0x00）" % degraded)
    info("D8_block", "0x550..0x57F 终态=%s" % booted[0]["mem"]["block_550_57f"]
         if booted else "无已初始化组")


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
        workdir = "/home/poohfch/d300work/r19_c"
        shutil.rmtree(workdir, ignore_errors=True)
        os.makedirs(workdir, exist_ok=True)
        cases.append(run_case("base", args.extra_secs, {}, QEMU, workdir))
        cases.append(run_case("base_rep", args.extra_secs, {}, QEMU, workdir))
        cases.append(run_case("xfer_on", args.extra_secs,
                              {"D300_A_XFER524": "1", "D300_A_XFER534": "1"},
                              QEMU, workdir))
        cases.append(run_case("af_off", args.extra_secs,
                              {"D300_A_AF": "0"}, QEMU, workdir))
        cases.append(run_case("d592_off", args.extra_secs,
                              {"D300_A_D592": "0"}, QEMU, workdir))
        cases.append(run_case("adc_off", args.extra_secs,
                              {"D300_A_ADC": "0"}, QEMU, workdir))
        dynamic_checks(cases)

    os.makedirs(ART, exist_ok=True)
    result = {"pass": PASS, "fail": FAIL, "infos": INFOS,
              "static": static, "dynamic": cases}
    with open(os.path.join(ART, "r19_flag4_560.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print("== R19-C 结果: PASS=%d FAIL=%d ==" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
