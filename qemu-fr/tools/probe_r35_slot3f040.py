#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r35_slot3f040.py —— R35-B 回调槽 0x3F040 写者/读者普查与间接派发定位（只读取证）。

单问：
  R34-B 已定位 Task8 第二遍 0x0AD442（func 0x0AD430，borl #0xC R8，R8=0x41A56，
  step 27,340,602）的调用者经槽 0x3F040 间接派发：0x0AD408 R4≠2 支把 R4=0xAD430
  经 helper 0xAD67C 写入槽 0x3F040；但读槽后间接调用 0xAD430 的派发站点未定位。
  本探针静态枚举 A/B 段立即数 0x3F040 的 ldi/ld/st/ldb 及相对 xref；回放 R31/R34
  保留工件核对动态观测；定位是否存在「读 0x3F040 → 寄存器间接 call/call:d」站点。

证据来源：
  results/analysis/artifacts/r31_task8_tail/r31_task8_tail.json（repro_base，
  trace 39,995,520 步，truncated=False）；
  results/analysis/artifacts/r34_task8_ad430/r34_task8_ad430.json。
本轮 0 例 QEMU 新跑：repro_base 第二遍 gate2 在 step 27.34M，超出 15M 步/例上限，
重跑只会截断。不改 C/H、不重建、不下载、不做 git 写；不触碰 d300work 夹具/ctx/gate。

边界：工件动态结论来自 QEMU 仿真诊断激励（RLT50 替身、TICK2 vec、手工 UART3 三帧、
poke 直改 RAM、D300_WATCH 影子区），不等同自然启动、真机时序或真机行为；未刷写机身固件。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r35_slot3f040.py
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
R31_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r31_task8_tail", "r31_task8_tail.json")
R34_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                         "r34_task8_ad430", "r34_task8_ad430.json")
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r35_slot3f040")
WORK = os.environ.get("D300_R35_WORK",
                      "/home/poohfch/d300work/r35_slot3f040")

BASE = 0x80000
BBASE = 0x40000
SLOT = 0x3F040
SLOT_FAMILY = [SLOT + i for i in range(4)]
GATE1_SECOND = 27208398
GATE2_SECOND = 27341271
AD442_SECOND_STEP = 27340602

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
# 静态解码（复用 R34 口径：fr_emu InsnTable）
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


def is_indirect_call(e):
    v = e["v"]
    return e["mn"] in ("call", "call:d") and "ri" in v and "rel12" not in v


def classify(ins, order, tag):
    """枚举槽地址立即数载入；向前窗口内归类写者/读者/间接派发（描述性普查）。"""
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
        pc = ld["pc"]
        areg = ld["addr_reg"]
        k = idx.get(pc, -1)
        last_reader = None
        span = 0
        while 0 <= k + span < len(order) and span < 48:
            p = order[k + span]
            e = ins[p]
            v = e["v"]
            mn = e["mn"]
            # 不按 ret 截断：0xAD6FE 属另一入口 fall-through，仍以 R12=槽地址写槽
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


def raw_ptr_scan(fw, base, value):
    hits = []
    b4 = struct.pack(">I", value)
    i = fw.find(b4)
    while i >= 0:
        hits.append(base + i)
        i = fw.find(b4, i + 1)
    return hits


def main():
    os.makedirs(WORK, exist_ok=True)
    fwA, fwB, insA, oA, insB, oB = decode_fw()

    loadersA, writersA, readersA, dispA = classify(insA, oA, "A")
    loadersB, writersB, readersB, dispB = classify(insB, oB, "B")
    loaders = loadersA + loadersB
    writers = writersA + writersB
    readers = readersA + readersB
    dispatchers = dispA + dispB

    # ---- 静态断言（直接解码已知候选 PC，避免窗口噪声造成误判）----
    check("static: 立即数载入槽 0x3F040 的站点恰为 3 处（0x080B82 R4 / "
          "0x0AD67C R6 / 0x0AD6F8 R12）",
          sorted(x["pc"] for x in loaders) ==
          [0x080B82, 0x0AD67C, 0x0AD6F8]
          and [x["addr_reg"] for x in
               sorted(loaders, key=lambda x: x["pc"])] == [4, 6, 12],
          json.dumps([{"pc": "0x%06X" % x["pc"], "reg": x["addr_reg"]}
                      for x in sorted(loaders, key=lambda x: x["pc"])]))

    def _st(pc, rj, ri):
        e = insA.get(pc)
        return (e is not None and e["mn"] == "st"
                and e["v"].get("rj") == rj and e["v"].get("ri") == ri)

    check("static: 写槽站点 3 处：0x0AD69C st [R6],R4（注册回调）、"
          "0x0AD6EA st [R6],R0（清槽）、0x0AD6FE st [R12],R0（清槽）",
          _st(0x0AD69C, 6, 4) and _st(0x0AD6EA, 6, 0)
          and _st(0x0AD6FE, 12, 0),
          "69C=%s 6EA=%s 6FE=%s" % (insA.get(0x0AD69C), insA.get(0x0AD6EA),
                                    insA.get(0xAD6FE)))

    def _ld(pc, rj, ri):
        e = insA.get(pc)
        return (e is not None and e["mn"] == "ld"
                and e["v"].get("rj") == rj and e["v"].get("ri") == ri)

    check("static: 读槽站点 0x080B8C ld R0,[R4]（R4=0x3F040）；"
          "0x080B92 为判零后再次重载 R0,[R4]",
          _ld(0x080B8C, 4, 0) and _ld(0x080B92, 4, 0),
          "8C=%s 92=%s" % (insA.get(0x080B8C), insA.get(0x080B92)))

    d94 = insA.get(0x080B94)
    check("static: 读槽后间接派发候选 0x080B94 call @R0（R0=槽值）",
          d94 is not None and is_indirect_call(d94) and d94["v"].get("ri") == 0,
          "94=%s" % d94)

    ptrA = raw_ptr_scan(fwA, BASE, SLOT)
    ptrB = raw_ptr_scan(fwB, BBASE, SLOT)
    check("static: A/B 固件表项 u32BE 0x0003F040 = 0 命中",
          len(ptrA) == 0 and len(ptrB) == 0,
          "A=%s B=%s" % ([hex(x) for x in ptrA], [hex(x) for x in ptrB]))

    indirect_total = sum(1 for ins, order in ((insA, oA), (insB, oB))
                         for pc in order if is_indirect_call(ins[pc]))
    static_info("static", "A/B 段寄存器间接 call/call:d 共 %d 处；其中以槽 0x3F040 "
                "读出值为调用寄存器的派发点静态面内仅 0x080B94 一处。" % indirect_total)

    h67c_cmp5 = insA.get(0x0AD694)
    h67c_cmp4 = insA.get(0x0AD698)
    h67c_st = insA.get(0x0AD69C)
    check("static: 0xAD67C 写槽门前置 cmp R5,0 / cmp R4,0（R5≠0 且 R4≠0 才注册）",
          h67c_cmp5 is not None and h67c_cmp5["mn"] == "cmp"
          and h67c_cmp5["v"].get("ri") == 5
          and h67c_cmp4 is not None and h67c_cmp4["mn"] == "cmp"
          and h67c_cmp4["v"].get("ri") == 4
          and h67c_st is not None and h67c_st["mn"] == "st"
          and h67c_st["v"].get("rj") == 6 and h67c_st["v"].get("ri") == 4,
          "cmp5=%s cmp4=%s st=%s" % (h67c_cmp5, h67c_cmp4, h67c_st))

    # ---- R31 工件回放 ----
    d31 = json.load(open(R31_JSON, encoding="utf-8"))
    rb = d31["cases"]["repro_base"]
    ww = rb["watch_writes"]
    watch_addrs = {w["addr"] for w in ww}
    slot_strs = {"0x%05X" % a for a in SLOT_FAMILY}
    check("r31 工件: watch 地址集合不含槽 0x3F040 家族（0x3F040..0x3F043）",
          not (watch_addrs & slot_strs),
          "watch=%s" % sorted(watch_addrs))

    second_rows = [w for w in ww
                   if GATE1_SECOND <= w["step"] <= GATE2_SECOND]
    slot_rows = [w for w in second_rows if w["addr"] in slot_strs]
    check("回放: 第二遍窗口 [27,208,398, 27,341,271] 内无槽 0x3F040 家族读写事件",
          len(slot_rows) == 0,
          "window_events=%d slot_events=%d" % (len(second_rows), len(slot_rows)))

    ad442 = [w for w in ww if w["watch_pc"] == "0x000AD442"
             and w["step"] == AD442_SECOND_STEP]
    check("回放: 锚点保留——第二遍 0x0AD442 step 27,340,602 0x41A56 20→2c",
          len(ad442) == 1 and ad442[0]["old"] == "20"
          and ad442[0]["new"] == "2c",
          json.dumps(ad442, ensure_ascii=False))

    trace = rb["trace"]
    info("replay", "R31 repro_base trace total_steps=%d truncated=%s；watch 仅覆盖 "
         "0x41A56 家族/0x4184A 家族/0x3F8C6 等诊断影子区，槽 0x3F040 未挂 watch；"
         "log.reglog 仅 1 条（0x0AD0B0），未记录 0x080B94/0xAD430 入口现场。"
         % (trace["total_steps"], trace["truncated"]))

    d34 = json.load(open(R34_JSON, encoding="utf-8"))
    reg = d34["static"]["registration"]
    check("r34 工件: 注册链与静态一致（0xAD408 R4≠2 支 → 0xAD67C → 槽 0x3F040）",
          reg["callback_slot"] == "0x3F040" and "0xAD430" in reg["branch"],
          json.dumps(reg, ensure_ascii=False))

    info("gap", "动态未能钉死派发：工件未在 0x080B94（call @R0）读槽点挂断点，未记录槽值 "
         "R0；亦未在 0x0AD430 入口挂断点抓返回地址/调用 PC。缺少观测：①第二遍窗口内 "
         "0x080B8C 读到的槽值是否=0x0AD430；②进入 0x0AD430 时栈上返回地址是否=0x080B94 "
         "之后；③0xAD67C 写槽时 R4=0xAD430、R5 选择号的现场。")
    info("boundary", "本轮 0 例 QEMU 新跑：repro_base 第二遍在 27.3M 步，超 15M 步/例上限，"
         "重跑必然截断；动态结论仅来自 R31/R34 保留工件。诊断激励/内存反事实下的仿真回放，"
         "不等同真实硬件或自然启动；探针未刷写机身固件。")

    out = {
        "meta": {
            "probe": "probe_r35_slot3f040.py",
            "round": "35-B",
            "fw": os.path.basename(FWA), "base": BASE,
            "r31_evidence": os.path.relpath(R31_JSON, REPO),
            "r34_evidence": os.path.relpath(R34_JSON, REPO),
            "qemu_runs": 0,
            "note": "诊断激励/内存反事实下的 QEMU 仿真回放；不等同真实硬件或自然启动",
        },
        "static": {
            "callback_slot": "0x3F040",
            "target_func": "0x0AD430",
            "set_site": "0x0AD442 borl #0xC R8",
            "slot_loaders": [
                {"seg": x["seg"], "pc": "0x%06X" % x["pc"],
                 "mn": x["mn"], "addr_reg": x["addr_reg"]}
                for x in sorted(loaders, key=lambda z: z["pc"])
            ],
            "writers": [
                {"seg": "A", "pc": "0x0AD69C", "mn": "st",
                 "addr_reg": 6, "value_reg": 4,
                 "role": "注册回调指针（R5≠0,R4≠0）"},
                {"seg": "A", "pc": "0x0AD6EA", "mn": "st",
                 "addr_reg": 6, "value_reg": 0, "role": "清槽（R0=0）"},
                {"seg": "A", "pc": "0x0AD6FE", "mn": "st",
                 "addr_reg": 12, "value_reg": 0, "role": "清槽（R0=0）"},
            ],
            "readers": [
                {"seg": "A", "pc": "0x080B8C", "mn": "ld",
                 "addr_reg": 4, "dest_reg": 0, "role": "读槽值到 R0"},
                {"seg": "A", "pc": "0x080B92", "mn": "ld",
                 "addr_reg": 4, "dest_reg": 0, "role": "判零后再次重载 R0,[R4]"},
            ],
            "dispatchers": [
                {"seg": "A", "pc": "0x080B94", "mn": "call",
                 "call_reg": 0, "reader_pc": "0x080B8C",
                 "loader_pc": "0x080B82",
                 "role": "读槽后寄存器间接调用（静态唯一候选）"},
            ],
            "window_scan_writers": writers,
            "window_scan_readers": readers,
            "table_ptr_u32BE": {"A": [hex(x) for x in ptrA],
                                 "B": [hex(x) for x in ptrB]},
            "indirect_call_total": indirect_total,
        },
        "replay": {
            "total_steps": trace["total_steps"],
            "truncated": trace["truncated"],
            "gate1_second": GATE1_SECOND,
            "gate2_second": GATE2_SECOND,
            "second_pass_window_events": len(second_rows),
            "slot_family_events_in_window": len(slot_rows),
            "watch_addrs": sorted(watch_addrs),
            "ad442_second_pass": ad442,
        },
        "conclusion": {
            "writers": "0x0AD69C st [R6],R4（R5≠0,R4≠0 注册回调指针）；"
                      "0x0AD6EA st [R6],R0（清槽）；0x0AD6FE st [R12],R0（清槽）",
            "readers": "0x080B8C ld R0,[R4]（R4=0x3F040）；0x080B92 判零后重载",
            "indirect_dispatch_candidate": "0x080B94 call @R0（读槽后间接调用；静态唯一候选）",
            "confirmed_dispatch_to_0x0AD430": "未确认：工件未挂槽 watch/读槽点断点，"
                                             "动态无法证明 R0=0x0AD430 或返回地址落 0x080B94",
            "missing_observations": [
                "第二遍窗口 0x080B8C 读出的槽值（R0）是否=0x0AD430",
                "进入 0x0AD430 时栈上返回地址是否为 0x080B94 后续",
                "0xAD67C 写槽时 R4=0xAD430、R5 选择号的现场",
            ],
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r35_slot3f040.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
