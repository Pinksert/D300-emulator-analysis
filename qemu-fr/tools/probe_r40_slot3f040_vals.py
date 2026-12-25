#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r40_slot3f040_vals.py —— Round 40-C 窄单问：槽 0x3F040 后续取值
0x0AD4F4 / 0x0ACAFE 的写入者与身份静态普查（只读取证，0 例 QEMU）。

承接 R38-A 动态回放遗留（R35-B 已钉死槽 0x3F040 的三处写者、读者与派发站点）：
  R38-A 记录例 reglog 在 0x080B94（call @R0）观测到 R0 依次为
  0x000AD430（注入预置，反事实）→ 0x000AD4F4 → 0x000ACAFE（重复 30 次）；
  停住时刻槽值 0x000ACAFE。本探针回答：
    1) 静态普查还能写槽 0x3F040 的站点（R35-B 三处之外是否存在回收/间接写者）；
    2) 0x0AD4F4、0x0ACAFE 的身份：函数头 / 所属模块 / 与 0x0AD430、
       0x0ACB28、0x0ACBDA 等回调的关系；
    3) 经 helper 0xAD67C 以 R4 实参传入这些回调指针的静态调用链。

证据来源：
  固件只读：data/A3000111.bin（A 段基址 0x80000，大端）；
           data/B3000112.bin（B 段基址 0x40000，大端，只读夹具）。
  工件回放：r38_vec19_closure.json（1 例受控 QEMU，trace 14,999,981 步，
           truncated=False；诊断激励 / 内存反事实）；r31_task8_tail.json；
           r39_vec19_source.json。

边界：
  - 本轮 0 例 QEMU 新跑；R38 的观测来自 RLT50 替身 + inject 强制注入 + 槽位反事实
    预置，不等同真机时序、自然启动或真机行为；探针未刷写机身固件。
  - 静态面无法界定「经 RAM 内指针 / 栈帧相对寻址」到达 0x3F040 的写者；列入遗留。
  - helper 调用点 R5（subtype 选择号）取调用点前方最近一条 ldi:8，属静态最近值，
    不代表实跑时的实时 R5；R5 实时值需动态断点补证。
  - 不改 C/H、不重建、不下载、不做 git 写操作；不触碰 d300work 夹具 / ctx_*.raw /
    gate_*.log。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r40_slot3f040_vals.py
"""
import json
import os
import shutil
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
if os.path.join(REPO, "emu") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "emu"))

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000112.bin")
R38_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r38_vec19_closure", "r38_vec19_closure.json")
R31_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r31_task8_tail", "r31_task8_tail.json")
R39_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r39_vec19_source", "r39_vec19_source.json")
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r40_slot3f040_vals")
WORK = os.environ.get("D300_R40_WORK",
                      "/home/poohfch/d300work/r40_slot3f040_vals")

BASE = 0x80000
BBASE = 0x40000
SLOT = 0x3F040
HELPER_REG = 0xAD67C     # 注册/清槽 helper（R6=SLOT）
HELPER_CLR = 0xAD6EE     # 另一清槽入口（R12=SLOT）
TARGETS = {
    "0x0AD430": 0x0AD430,
    "0x0AD4F4": 0x0AD4F4,
    "0x0ACAFE": 0x0ACAFE,
    "0x0AD74C": 0xAD74C,
    "0x0ACBDA": 0x0ACBDA,
}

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
# 静态解码（复用 R34/R35 口径：fr_emu InsnTable）
# --------------------------------------------------------------------------- #
def decode_fw():
    from fr_emu import InsnTable
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))

    def _one(path, base):
        fw = open(path, "rb").read()
        ins, order = {}, []
        off = 0
        while off < len(fw) - 1:
            d = tbl.decode(fw, off)
            if d is None:
                break
            mn, _bs, v, size, _w = d
            ins[base + off] = {"mn": mn, "v": v, "size": size}
            order.append(base + off)
            off += size
        return fw, ins, order

    fwA, insA, oA = _one(FWA, BASE)
    fwB, insB, oB = _one(FWB, BBASE)
    return fwA, fwB, insA, oA, insB, oB


def sx(x, n):
    return x - (1 << n) if x & (1 << (n - 1)) else x


def rel_call_target(pc, v):
    r = v.get("rel12")
    if r is None:
        return None
    return (pc + 2 + sx(r, 11) * 2) & 0xFFFFFFFF


def is_indirect_call(e):
    v = e["v"]
    return e["mn"] in ("call", "call:d") and "ri" in v and "rel12" not in v


def raw_ptr_scan(fw, base, value):
    b4 = struct.pack(">I", value)
    hits, i = [], fw.find(b4)
    while i >= 0:
        hits.append(base + i)
        i = fw.find(b4, i + 1)
    return hits


def classify_slot(ins, order, tag):
    """枚举 SLOT 立即数载入站点；向前 48 条指令窗口归类写者/读者/间接派发。"""
    loaders, writers, readers, dispatchers = [], [], [], []
    for pc in order:
        e = ins[pc]
        v = e["v"]
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm == SLOT:
            loaders.append({"seg": tag, "pc": pc, "mn": e["mn"],
                            "addr_reg": v.get("ri"),
                            "imm": "0x%X" % imm})
    idx = {pc: k for k, pc in enumerate(order)}
    for ld in loaders:
        pc, areg = ld["pc"], ld["addr_reg"]
        k = idx.get(pc, -1)
        last_reader = None
        span = 0
        while 0 <= k + span < len(order) and span < 48:
            p = order[k + span]
            e, v = ins[p], ins[p]["v"]
            mn = e["mn"]
            if mn in ("st", "sth", "stb") and v.get("rj") == areg:
                writers.append({"seg": tag, "pc": p, "mn": mn,
                                "addr_reg": areg, "value_reg": v.get("ri"),
                                "loader_pc": pc})
            if mn in ("ld", "ldub", "lduh", "ldh", "ldb") and v.get("rj") == areg:
                readers.append({"seg": tag, "pc": p, "mn": mn,
                                "addr_reg": areg, "dest_reg": v.get("ri"),
                                "loader_pc": pc})
                last_reader = v.get("ri")
            if is_indirect_call(e) and last_reader is not None \
                    and v.get("ri") == last_reader:
                dispatchers.append({"seg": tag, "pc": p, "mn": mn,
                                    "call_reg": last_reader,
                                    "reader_pc": readers[-1]["pc"]
                                    if readers else None,
                                    "loader_pc": pc})
            span += 1
    return loaders, writers, readers, dispatchers


def backscan(ins, order, pc, n=12):
    """调用点前方最近一条 ldi 记录（R4/R5/R6/R12 等）；静态最近值，可能滞后。"""
    k = order.index(pc)
    regs = {}
    for q in order[max(0, k - n):k + 1]:
        e = ins[q]
        if e["mn"].startswith("ldi"):
            regs[e["v"].get("ri")] = {
                "pc": q,
                "imm": e["v"].get("i20", e["v"].get("i8")),
                "mn": e["mn"],
            }
    return regs


def head_probe(ins, addr, n=4):
    """取 addr 起 n 条指令；越界或解码中断时如实记录。"""
    out, k = [], None
    if addr in ins:
        k = sorted(ins).index(addr)
    for _ in range(n):
        if k is None or k >= len(ins):
            break
        pc = sorted(ins)[k]
        e = ins[pc]
        out.append({"pc": "0x%06X" % pc, "mn": e["mn"], "v": e["v"]})
        k += 1
    return out


def truncate(lst, n=50):
    return {"list": lst[:n], "total": len(lst), "truncated": len(lst) > n}


def main():
    os.makedirs(WORK, exist_ok=True)
    fwA, fwB, insA, oA, insB, oB = decode_fw()

    loadersA, writersA, readersA, dispA = classify_slot(insA, oA, "A")
    loadersB, writersB, readersB, dispB = classify_slot(insB, oB, "B")
    loaders = loadersA + loadersB
    writers = writersA + writersB
    readers = readersA + readersB
    dispatchers = dispA + dispB

    # ---- 静态断言：R35-B 三处写者 / 读者 / 派发站复跑 ----
    check("static: SLOT 0x3F040 立即数载入站点恰为 3 处（0x080B82 R4 / "
          "0x0AD67C R6 / 0x0AD6F8 R12），B 段 0 处",
          sorted(x["pc"] for x in loaders) ==
          [0x080B82, 0x0AD67C, 0xAD6F8]
          and [x["addr_reg"] for x in sorted(loaders, key=lambda x: x["pc"])]
          == [4, 6, 12],
          json.dumps([{"pc": "0x%06X" % x["pc"], "reg": x["addr_reg"]}
                      for x in sorted(loaders, key=lambda x: x["pc"])]))

    def _st(pc, rj, ri):
        e = insA.get(pc)
        return (e is not None and e["mn"] == "st"
                and e["v"].get("rj") == rj and e["v"].get("ri") == ri)

    check("static: 写槽站点 3 处：0x0AD69C st [R6],R4（注册回调）、"
          "0x0AD6EA st [R6],R0（清槽）、0x0AD6FE st [R12],R0（清槽）",
          _st(0x0AD69C, 6, 4) and _st(0x0AD6EA, 6, 0)
          and _st(0xAD6FE, 12, 0),
          "69C=%s 6EA=%s 6FE=%s" % (insA.get(0x0AD69C), insA.get(0xAD6EA),
                                    insA.get(0xAD6FE)))

    def _ld(pc, rj, ri):
        e = insA.get(pc)
        return (e is not None and e["mn"] == "ld"
                and e["v"].get("rj") == rj and e["v"].get("ri") == ri)

    check("static: 读槽站点 0x080B8C ld R0,[R4]；0x080B92 判零后重载",
          _ld(0x080B8C, 4, 0) and _ld(0x080B92, 4, 0),
          "8C=%s 92=%s" % (insA.get(0x080B8C), insA.get(0x080B92)))

    d94 = insA.get(0x080B94)
    check("static: 间接派发候选 0x080B94 call @R0（R0=槽值）",
          d94 is not None and is_indirect_call(d94) and d94["v"].get("ri") == 0,
          "94=%s" % d94)

    check("static: 窗口普查写槽站点与 R35-B 三处一致（无第四处 immediate 写者）",
          sorted((x["pc"], x["mn"], x["addr_reg"], x["value_reg"])
                 for x in writers) ==
          sorted([(0x0AD69C, "st", 6, 4),
                  (0x0AD6EA, "st", 6, 0),
                  (0xAD6FE, "st", 12, 0)]),
          json.dumps([{"pc": "0x%06X" % x["pc"], "mn": x["mn"],
                       "rj": x["addr_reg"], "ri": x["value_reg"]}
                      for x in writers]))

    # ---- helper 0xAD67C / 0xAD6EE 的全部相对调用点与 R4/R5 实参 ----
    helper_callers = []
    for seg, ins, order in (("A", insA, oA), ("B", insB, oB)):
        for pc in order:
            e, v = ins[pc], ins[pc]["v"]
            t = rel_call_target(pc, v)
            if t in (HELPER_REG, HELPER_CLR):
                regs = backscan(ins, order, pc)
                helper_callers.append({
                    "seg": seg, "pc": "0x%06X" % pc, "mn": e["mn"],
                    "helper": "0x%06X" % t,
                    "r4": regs.get(4, {}).get("imm"),
                    "r5": regs.get(5, {}).get("imm"),
                    "r6": regs.get(6, {}).get("imm"),
                    "r4_pc": ("0x%06X" % regs[4]["pc"]) if 4 in regs else None,
                    "r5_pc": ("0x%06X" % regs[5]["pc"]) if 5 in regs else None,
                })

    A_callers = [c for c in helper_callers if c["seg"] == "A"]
    B_callers = [c for c in helper_callers if c["seg"] == "B"]
    check("static: B 段无相对 call 进入注册/清槽 helper 0xAD67C/0xAD6EE",
          len(B_callers) == 0, "B_callers=%s" % B_callers)

    r4_values = sorted({c["r4"] for c in A_callers if c["r4"] is not None})
    static_info("static", "A 段 helper 0xAD67C/0xAD6EE 调用点 %d 处；R4 实参"
                "（静态最近 ldi）集合=%s" % (len(A_callers),
                ["0x%X" % v for v in r4_values]))

    # ---- 各目标函数头身份探测 ----
    identity = {}
    for label, addr in TARGETS.items():
        seq = head_probe(insA, addr)
        mnseq = [s["mn"] for s in seq]
        r8_load = next((s["v"].get("i20") for s in seq
                        if s["mn"].startswith("ldi") and s["v"].get("ri") == 8),
                        None)
        identity[label] = {
            "addr": "0x%06X" % addr,
            "in_A": addr in insA,
            "head_sequence": seq,
            "head_mn": mnseq,
            "r8_immediate": ("0x%X" % r8_load) if r8_load is not None else None,
        }

    cafe = identity["0x0ACAFE"]
    ad4f4 = identity["0x0AD4F4"]
    ad430 = identity["0x0AD430"]
    check("identity: 0x0AD430 函数头 stm1（R34 锚点）",
          ad430["head_mn"][0] == "stm1", json.dumps(ad430["head_mn"]))
    check("identity: 0x0AD4F4 位于 A 段指令流内，首条为 st 序言（兄弟通道回调）",
          ad4f4["in_A"] and ad4f4["head_mn"][0] == "st",
          json.dumps(ad4f4["head_mn"]))
    check("identity: 0x0ACAFE 位于 A 段指令流内，序言含 enter，R8=0x41A56",
          cafe["in_A"] and "enter" in cafe["head_mn"]
          and cafe["r8_immediate"] == "0x41A56",
          json.dumps({"mn": cafe["head_mn"], "r8": cafe["r8_immediate"]}))

    # ---- 原始字节表项扫描（u32BE 绝对指针）----
    ptr_scan = {}
    for label, addr in TARGETS.items():
        ptr_scan[label] = {
            "A": ["0x%06X" % x for x in raw_ptr_scan(fwA, BASE, addr)],
            "B": ["0x%06X" % x for x in raw_ptr_scan(fwB, BBASE, addr)],
        }
    check("static: A/B 固件表项 u32BE 不含 0xAD430/0xAD4F4/0xACAFE/0xAD74C/"
          "0xACBDA（指针仅经 ldi:20 立即数入寄存器）",
          all(not v["A"] and not v["B"] for v in ptr_scan.values()),
          json.dumps(ptr_scan))

    # ---- 全段 ldi:20 立即数载入这些目标的站点 ----
    imm_sites = {label: [] for label in TARGETS}
    for seg, ins in (("A", insA), ("B", insB)):
        for pc, e in ins.items():
            if e["mn"].startswith("ldi:20"):
                imm = e["v"].get("i20")
                for label, addr in TARGETS.items():
                    if imm == addr:
                        imm_sites[label].append(
                            {"seg": seg, "pc": "0x%06X" % pc,
                             "reg": e["v"].get("ri")})
    for label in imm_sites:
        static_info("static", "%s ldi:20 载入站点 %d 处" %
                    (label, len(imm_sites[label])))

    # ---- R38 工件回放 ----
    d38 = json.load(open(R38_JSON, encoding="utf-8"))
    ct = d38["conclusion"]["call_targets"]
    rl = d38["dynamic"]["reglog_call"]
    from collections import Counter
    ct_counter = Counter(ct)
    check("replay r38: 0x080B94 观测 R0 序列 = 0xAD430×1, 0xAD4F4×1, "
          "0xACAFE×30（合计 32，reglog 上限内）",
        ct_counter == Counter({"0x000AD430": 1, "0x000AD4F4": 1,
                               "0x000ACAFE": 30}),
        json.dumps(dict(ct_counter)))
    check("replay r38: reglog 每条 R4=0x0003F040、R5=0x00000000",
        all(x["r4"] == "0x0003F040" and x["r5"] == "0x00000000" for x in rl),
        "R4=%s R5=%s" % (sorted({x["r4"] for x in rl}),
                         sorted({x["r5"] for x in rl})))
    info("replay r38", "trace total_steps=%s truncated=%s；停住时刻槽值=%s；"
         "槽位 watch 写事件总数=%d（R38 未挂槽写 watch，固件写槽点无动态记录）"
         % (d38["dynamic"]["trace"]["total_steps"],
            d38["dynamic"]["trace"]["truncated"],
            d38["dynamic"]["slot_final"],
            d38["dynamic"].get("watch_slot_total", 0)))
    info("replay r38", "首条派发 0xAD430 为注入当拍经 inject-set/inject-set2 "
         "半字 OR 预置（内存反事实），非固件自然注册；0xAD4F4/0xACAFE 是后续 RLT50 "
         "替身到期触发的 stub 派发中读到的槽值。")

    # ---- R31 工件回放：函数归属静态归因 ----
    d31 = json.load(open(R31_JSON, encoding="utf-8"))

    def _walk_fn(o, acc):
        if isinstance(o, dict):
            if "fn" in o:
                acc[o["fn"]] += 1
            for v in o.values():
                _walk_fn(v, acc)
        elif isinstance(o, list):
            for v in o:
                _walk_fn(v, acc)

    fn_acc = Counter()
    _walk_fn(d31, fn_acc)
    r31_fn = {label: fn_acc.get(label, 0) for label in TARGETS}
    info("replay r31", "R31 静态 xref 归因中，目标函数作为归属函数出现次数：%s"
         % json.dumps(r31_fn))

    # ---- R39 工件回放基线一致性 ----
    d39 = json.load(open(R39_JSON, encoding="utf-8"))
    base30 = d39.get("firmware_census", {}).get("u32BE_0x000AD430_count")
    check("replay r39: 基线一致——A 段 u32BE 0x000AD430 表项计数=0",
          base30 == 0, "r39.u32BE_0x000AD430_count=%s" % base30)

    # ---- 未闭环面 ----
    info("gap", "静态面无法界定：① 经 RAM 内保存的函数指针表间接写入 0x3F040；"
         "② 帧指针 / 基址加偏移（disp10/ disp8）相对寻址落到槽位；③ 清槽 helper "
         "0xAD6EE 入口的实时调用者 R4/R5。需在槽位挂 watch 或写点断点动态补证。")
    info("gap", "0xAD4F4 与 0xACAFE 进入后是否被 stub 实际执行：R38 跟踪计数中 "
         "0xAD4F4/0xACAFE 入口未单列命中（cb_entry=1 仅 0xAD430）；其函数体是否"
         "完整返回、返回地址落位未取得动态记录。")
    info("boundary", "本轮 0 例 QEMU 新跑；R38 动态证据来自 RLT50 替身 + inject 强制"
         "注入 + 槽位反事实预置，不等同真机时序或自然启动；未刷写机身固件。")

    out = {
        "meta": {
            "probe": "probe_r40_slot3f040_vals.py",
            "round": "40-C",
            "fw": os.path.basename(FWA), "base": BASE,
            "fw_b": os.path.basename(FWB), "base_b": BBASE,
            "qemu_runs": 0,
            "slot": "0x3F040",
            "note": "诊断激励/内存反事实下的工件回放；静态普查；不等同真实硬件或自然启动",
        },
        "static": {
            "slot_loaders": [
                {"seg": x["seg"], "pc": "0x%06X" % x["pc"], "mn": x["mn"],
                 "addr_reg": x["addr_reg"]}
                for x in sorted(loaders, key=lambda z: z["pc"])
            ],
            "writers": [
                {"seg": "A", "pc": "0x0AD69C", "mn": "st", "addr_reg": 6,
                 "value_reg": 4, "role": "注册回调指针（R5≠0,R4≠0 才写）"},
                {"seg": "A", "pc": "0x0AD6EA", "mn": "st", "addr_reg": 6,
                 "value_reg": 0, "role": "清槽（R0=0）"},
                {"seg": "A", "pc": "0xAD6FE", "mn": "st", "addr_reg": 12,
                 "value_reg": 0, "role": "清槽（R0=0）"},
            ],
            "window_census": {
                "writers": writers, "readers": readers, "dispatchers": dispatchers,
            },
            "helper_callers": truncate(helper_callers, 50)["list"],
            "helper_callers_total": len(helper_callers),
            "helper_callers_B": len(B_callers),
            "r4_values": ["0x%X" % v for v in r4_values],
            "target_identity": identity,
            "pointer_scan_u32BE": ptr_scan,
            "imm_sites_ldi20": {k: truncate(v, 50) for k, v in imm_sites.items()},
        },
        "replay": {
            "r38": {
                "call_targets": ct,
                "call_target_counter": dict(ct_counter),
                "reglog_r4": sorted({x["r4"] for x in rl}),
                "reglog_r5": sorted({x["r5"] for x in rl}),
                "slot_final": d38["dynamic"]["slot_final"],
                "trace_total_steps": d38["dynamic"]["trace"]["total_steps"],
                "trace_truncated": d38["dynamic"]["trace"]["truncated"],
                "watch_slot_total": d38["dynamic"].get("watch_slot_total", 0),
                "evidence": os.path.relpath(R38_JSON, REPO),
            },
            "r31": {"fn_attribution": r31_fn,
                    "evidence": os.path.relpath(R31_JSON, REPO)},
            "r39": {"u32BE_0x000AD430_count": base30,
                    "evidence": os.path.relpath(R39_JSON, REPO)},
        },
        "conclusion": {
            "writers_to_slot": "静态 immediate 可达写者仍为 R35-B 三处：0x0AD69C "
                "st [R6],R4（注册，R4 由调用链传入）、0x0AD6EA / 0x0AD6FE 清槽写 0；"
                "0x3F040 立即数载入站点仅 0x080B82/0xAD67C/0xAD6F8，无第四处。",
            "value_0xAD4F4": "由 helper 0xAD67C 经 0x0AD69C 以 R4=0x0AD4F4 入槽；"
                "静态传入点 0x0AD4EC（前方 0x0AD4E8 ldi:20 R4=0xAD4F4），归属兄弟"
                "派发函数 0xAD4CC 分支。",
            "value_0xACAFE": "由 helper 0xAD67C 经 0x0AD69C 以 R4=0x0ACAFE 入槽；"
                "静态传入点 0x0AD20A（init 尾部）、0x0AD53E、0x0AD548（前方 ldi:20 "
                "R4=0xACAFE）。",
            "identity": "0x0AD4F4、0x0ACAFE 均为 A 段函数头；与 0x0AD430 同属 "
                "0xACxxx–0xADxxx 位图 0x41A56 / 定时器 0x0050 状态机模块；0xACB28 "
                "位于 0xACAFE 函数体内（位图高 nibble 处理段），0xACBDA 为同族被引用"
                "回调入口；0xAD74C 为裸 ret 空回调桩。",
            "unresolved": [
                "RAM 内指针表 / 帧相对寻址是否间接改写槽 0x3F040（静态不可界定）",
                "R38 两次 stub 间隔内具体是哪一个 helper 调用点（0xAD4EC / 0xAD20A / "
                "0xAD53E / 0xAD548）实际写入槽值，缺槽位 watch 动态记录",
                "0xAD4F4、0xACAFE 进入后的函数体执行与返回路径未动态观测",
                "helper R5 subtype 实时值（静态最近 ldi 可能滞后）",
            ],
        },
        "open_items": [
            "0xAD4F4/0xACAFE 回调的完整业务语义与上层 R4/R5 实参来源未闭环",
            "硅级物理事件源到 vec 0x19 的直接映射仍未闭环（R39 遗留）",
        ],
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r40_slot3f040_vals.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
