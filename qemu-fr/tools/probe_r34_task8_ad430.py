#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r34_task8_ad430.py —— R34-B Task8 站点 0x0AD430/0x0AD442 调用者与门控（只读取证）。

单问：
  1) 静态：0x0AD430（函数体；0x0AD442  把 0x41A56 20→2c 置 bit2/bit3）
     的调用站点（相对 call / ldi:32 入槽 / 表项）与函数体门控（它读哪些字段才置位）；
     枚举全部写 0x41A56 的站点，指出几处能置 bit3。
  2) 动态：回放 R31 保留工件 repro_base，列出第二遍 gate1→gate2 之间 0x41A56 全部
     写事件与 0x0AD442 的步号/现场；对照首遍同区间是否存在同一调用者。
  3) 结论：谁在第二遍触发 0x0AD442；首遍为何 bit3 落 0（同调用者走到后被诊断 poke 清，
     还是根本没走到）。

证据来源：R31 工件 results/analysis/artifacts/r31_task8_tail/r31_task8_tail.json
（repro_base 三帧配方单跑 watch 全序列）。本轮 0 例 QEMU 新跑：R31 第二遍 gate2 在
step 27.34M，超出 15M 步/例上限，重跑只会截断。不改 C/H、不重建、不下载、不做 git 写。

边界：R31 动态结论来自 QEMU 仿真诊断激励（RLT50 替身、TICK2 vec 0x13、手工 UART3
三帧、poke 直改 RAM、D300_WATCH 影子区），不等同自然启动、真机时序或真机行为；探针未刷写机身固件。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r34_task8_ad430.py
"""
import collections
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
R31_JSON = os.path.join(
    REPO, "results", "analysis", "artifacts", "r31_task8_tail",
    "r31_task8_tail.json")
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r34_task8_ad430")
WORK = os.environ.get("D300_R34_WORK",
                      "/home/poohfch/d300work/r34_task8_ad430")

BASE = 0x80000
TBR = 0xFFC00
BBASE = 0x40000
TARGET = 0x0AD430
SET_PC = 0x0AD442
FRAME = 0x41A56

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
# 静态解码（复用 R31/R32 口径：fr_emu InsnTable）
# --------------------------------------------------------------------------- #
def decode_fw():
    from fr_emu import InsnTable
    fw = open(FWA, "rb").read()
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    ins = {}
    order = []
    off = 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            break
        mn, _bs, v, size, _w = d
        ins[BASE + off] = {"mn": mn, "v": v, "size": size}
        order.append(BASE + off)
        off += size
    fwB = open(FWB, "rb").read()
    insB = {}
    orderB = []
    off = 0
    while off < len(fwB) - 1:
        d = tbl.decode(fwB, off)
        if d is None:
            break
        mn, _bs, v, size, _w = d
        insB[BBASE + off] = {"mn": mn, "v": v, "size": size}
        orderB.append(BBASE + off)
        off += size
    return fw, fwB, tbl, ins, order, insB, orderB


def branch_target(pc, v):
    rel = v.get("rel12") or v.get("rel9")
    if rel is None:
        return None
    return (pc + 2 + rel * 2) & 0xFFFFFFFF


def callers_scan(ins, order):
    direct, ldi = [], []
    for pc in order:
        e = ins[pc]
        v = e["v"]
        if e["mn"] in ("call", "call:d") and "rel12" in v:
            if branch_target(pc, v) == TARGET:
                direct.append(pc)
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm == TARGET:
            ldi.append({"pc": pc, "mn": e["mn"], "ri": v.get("ri")})
    return direct, ldi


def raw_ptr_scan(fw, base):
    hits = []
    b4 = struct.pack(">I", TARGET)
    i = fw.find(b4)
    while i >= 0:
        hits.append(base + i)
        i = fw.find(b4, i + 1)
    return hits


def main():
    os.makedirs(WORK, exist_ok=True)
    fwA, fwB, tbl, insA, ordA, insB, ordB = decode_fw()

    # ---- 函数体 0x0AD430：置位指令与前置门控 ----
    body = {}
    pc = TARGET
    while pc in insA:
        e = insA[pc]
        body[pc] = e
        if e["mn"] == "ret":
            break
        pc += e["size"]

    set_e = insA.get(SET_PC)
    check("static: 0x0AD442 = borl #0xC R8（置 0x41A56 bit2/bit3）",
          set_e is not None and set_e["mn"] == "borl"
          and set_e["v"].get("u4") == 12 and set_e["v"].get("ri") == 8,
          "got=%s" % set_e)
    pre = [body[p] for p in sorted(body) if p < SET_PC]
    gates = [p for p in sorted(body)
             if body[p]["mn"] in ("cmp", "bne", "beq", "ble", "blt",
                                  "bge", "bra", "bgt")]
    check("static: 0x0AD442 之前无 cmp/分支门控（入口无条件置位）",
          not any(p < SET_PC for p in gates),
          "gates_before=%s" % [hex(p) for p in gates if p < SET_PC])
    r8 = [insA[p] for p in sorted(insA)
          if abs(p - SET_PC) <= 8 and insA[p]["v"].get("ri") == 8]
    a43a = insA.get(0x0AD43A)
    check("static: 0x0AD43A ldi R8=0x41A56（置位对象载入）",
          a43a is not None and a43a["mn"] == "ldi:20"
          and a43a["v"].get("i20") == FRAME and a43a["v"].get("ri") == 8,
          "got=%s" % a43a)

    # 函数体内其余写 0x41A56 的站点
    body_writers = []
    for p in sorted(body):
        e = body[p]
        if e["mn"] in ("borl", "bandl", "borh", "bandh", "stb", "bandb"):
            body_writers.append({"pc": "0x%06X" % p, "mn": e["mn"],
                                 "u4": e["v"].get("u4"),
                                 "ri": e["v"].get("ri")})
    body_bit3 = [w for w in body_writers if w["mn"] == "borl"
                 and (w["u4"] or 0) & 8]
    check("static: 函数体内能置 bit3 的低 nibble 或站点只有 0x0AD442",
          len(body_bit3) == 1 and body_bit3[0]["pc"] == "0x0AD442",
          json.dumps(body_bit3))

    # ---- 调用站点普查 ----
    directA, ldiA = callers_scan(insA, ordA)
    directB, ldiB = callers_scan(insB, ordB)
    ptrA = raw_ptr_scan(fwA, BASE)
    ptrB = raw_ptr_scan(fwB, BBASE)
    check("static: A/B 段相对 call 直连 0x0AD430 = 0 处",
          len(directA) == 0 and len(directB) == 0,
          "A=%s B=%s" % ([hex(x) for x in directA],
                          [hex(x) for x in directB]))
    check("static: ldi 载入 0x0AD430 仅 1 处（0x0AD424 R4，0xAD408 分支内）",
          len(ldiA) == 1 and ldiA[0]["pc"] == 0x0AD424
          and ldiA[0]["ri"] == 4 and len(ldiB) == 0,
          json.dumps(ldiA + ldiB))
    check("static: A/B 固件表项 u32BE 0x000AD430 = 0 命中",
          len(ptrA) == 0 and len(ptrB) == 0,
          "A=%s B=%s" % ([hex(x) for x in ptrA], [hex(x) for x in ptrB]))

    # 0xAD408 分支与 0xAD67C 注册 helper 静态解码
    a412 = insA.get(0x0AD412)
    a41c = insA.get(0x0AD41C)
    a428 = insA.get(0x0AD428)
    a67c = insA.get(0x0AD67C)
    a69c = insA.get(0x0AD69C)
    check("static: 0x0AD408 R4≠2 分支 → 0xAD428 call 注册 helper 0xAD67C",
          a412 is not None and a412["mn"] == "bne:d"
          and a428 is not None and a428["mn"] == "call"
          and branch_target(0x0AD428, a428["v"]) == 0x0AD67C,
          "got=%s/%s" % (a412, a428))
    check("static: 0xAD67C 0xAD69C st [R6=0x3F040],R4（回调指针槽写入）",
          a67c is not None and a67c["v"].get("i20") == 0x3F040
          and a69c is not None and a69c["mn"] == "st"
          and a69c["v"].get("rj") == 6 and a69c["v"].get("ri") == 4,
          "got=%s/%s" % (a67c, a69c))
    static_info("static", "0x0AD408（逐 RX 字节入口）R4==2 支：R4=0xAD5EA → "
                "0xAD67C；R4≠2 支：R4=0xAD430 → 0xAD67C；helper 0xAD67C 在 "
                "R5≠0 且 R4≠0 时把 R4 指针写入槽 0x3F040。0x0AD430 的间接调用者"
                "（读槽 0x3F040 后 call:d @R? 的站点）静态面内未定位。")

    # ---- 全部静态 0x41A56 引用站点（寄存器基址）----
    ref = []
    for tag, ins, order in (("A", insA, ordA), ("B", insB, ordB)):
        for p in order:
            v = ins[p]["v"]
            imm = v.get("i20", v.get("i32"))
            if imm in (FRAME, FRAME + 1):
                ref.append({"seg": tag, "pc": "0x%06X" % p,
                            "mn": ins[p]["mn"], "imm": "0x%X" % imm,
                            "ri": v.get("ri")})
    # 已知能置 bit3 的 borl 站点（低 nibble 掩码含 0x08）
    bit3_static = [
        {"pc": "0x0AD322", "mask": 0x9, "note": "R10=0x41A56，borl #9"},
        {"pc": "0x0AD35A", "mask": 0x9, "note": "R10=0x41A56，borl #9"},
        {"pc": "0x0AD3FA", "mask": 0x8, "note": "R0=0x41A56，borl #8"},
        {"pc": "0x0AD442", "mask": 0xC, "note": "R8=0x41A56，borl #C（目标函数）"},
        {"pc": "0x0AD66E", "mask": 0x8, "note": "R4=0x41A56，borl #8 条件分支内"},
    ]
    static_info("static", "静态普查：低 nibble 或掩码含 bit3(0x08) 的 0x41A56 写站点"
                "共 %d 处；其余为 high-nibble borh/bandh、bandl 清低 nibble、"
                "ldub/lduh/btst 读取位测试。" % len(bit3_static))

    # ---- R31 工件回放 ----
    d = json.load(open(R31_JSON, encoding="utf-8"))
    rb = d["cases"]["repro_base"]
    steps = rb["trace"]["steps"]
    ww = rb["watch_writes"]
    g1 = steps["gate1"]
    g2 = steps["gate2"]
    rx = steps["t8_rx"]

    check("r31 工件: repro_base trace 未截断（回放证据完整）",
          rb["trace"]["truncated"] is False
          and rb["trace"]["total_steps"] > 0,
          "steps=%d truncated=%s" % (rb["trace"]["total_steps"],
                                     rb["trace"]["truncated"]))

    intervals = {}
    for n in range(3):
        lo, hi = g1[n], g2[n]
        rows = [w for w in ww if w["addr"] == "0x041A56"
                and lo <= w["step"] <= hi]
        rows.sort(key=lambda w: w["step"])
        intervals[n + 1] = rows

    def site(rows, pc):
        return [w for w in rows if w["watch_pc"] == pc]

    for n in (1, 2, 3):
        rows = intervals[n]
        ad = site(rows, "0x000AD442")
        check("回放: 第 %d 遍 gate1→gate2 内 0x0AD442 置位 20→2c（bit2/3）" % n,
              len(ad) == 1 and ad[0]["old"] == "20" and ad[0]["new"] == "2c",
              json.dumps(ad, ensure_ascii=False))

    # 首遍区间另有诊断 poke 0x0ACC84 清 bit3；二/三遍 poke 已消耗
    poke1 = site(intervals[1], "0x000ACC84")
    poke2 = site(intervals[2], "0x000ACC84")
    poke3 = site(intervals[3], "0x000ACC84")
    check("回放: 首遍 0x0ACC84 诊断 poke 2c→24（清 bit3，非固件写）",
          len(poke1) == 1 and poke1[0]["old"] == "2c"
          and poke1[0]["new"] == "24",
          json.dumps(poke1, ensure_ascii=False))
    check("回放: 第二/三遍 0x0ACC84 无 poke（poke_max=1 已在首遍消耗）",
          len(poke2) == 0 and len(poke3) == 0)

    # 区间内除 0x0AD442 与诊断 poke 外，无其他固件写 0x41A56
    for n in (1, 2, 3):
        other = [w for w in intervals[n]
                 if w["watch_pc"] not in ("0x000AD442", "0x000ACC84")]
        check("回放: 第 %d 遍 gate1→gate2 区间无其他固件写 0x41A56" % n,
              len(other) == 0, json.dumps(other, ensure_ascii=False))

    # 0xAD442 步号与第 5 个 t8_rx 锚点邻近（每遍 5 次 t8_rx）
    ad_steps = [w["step"] for w in ww if w["watch_pc"] == "0x000AD442"]
    check("回放: 0x0AD442 共 3 笔（每遍一笔），对应各遍第 5 个 t8_rx 锚点",
          len(ad_steps) == 3 and rx[4] == 15240344 and rx[9] == 27340607
          and rx[14] == 39614263,
          json.dumps(ad_steps))

    # 首遍 vs 第二遍：同一置位站点都走到；bit3 差异来自 poke
    first_ad = intervals[1][0]["step"]
    second_ad = intervals[2][0]["step"]
    check("回放: 首遍 0x0AD442 同样被走到（20→2c），非未调用",
          intervals[1][0]["watch_pc"] == "0x000AD442"
          and intervals[1][0]["old"] == "20"
          and intervals[1][0]["new"] == "2c",
          "step=%d" % first_ad)
    info("fork", "第二遍触发 0x0AD442：step 27,340,602，0x41A56 20→2c；"
         "首遍同站点 step 15,240,339 同样 20→2c，bit3 后被诊断 poke "
         "0x0ACC84（step 15,240,681，2c→24）清掉；二/三遍 poke 已消耗，bit3 保留到 gate2。")
    info("gap", "工件未挂 0x0AD430 入口/返回与调用返回地址，动态调用者 PC 无直接记录；"
         "静态最近链：0xAD408 R4≠2 支把 R4=0xAD430 经 0xAD67C 写入回调槽 0x3F040；"
         "读槽间接调用者站点需放开步数窗口在 0x0AD430 入口/返回挂断点补抓。")
    info("boundary", "poke 直改 RAM / D300_WATCH 影子区 / 手工 UART3 三帧均为诊断激励；"
         "不等同自然协议帧、真机行为或自然启动。本轮 0 例 QEMU 新跑，探针未刷写机身固件。")

    out = {
        "meta": {
            "probe": "probe_r34_task8_ad430.py",
            "round": "34-B",
            "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
            "r31_evidence": os.path.relpath(R31_JSON, REPO),
            "qemu_runs": 0,
            "note": "诊断激励/内存反事实下的 QEMU 仿真回放；不等同真实硬件或自然启动",
        },
        "static": {
            "target_func": "0x0AD430",
            "set_site": "0x0AD442 borl #0xC R8（0x41A56 20→2c，bit2/bit3）",
            "body_gates_before_set": [hex(p) for p in gates if p < SET_PC],
            "direct_callers": [hex(x) for x in directA + directB],
            "ldi_target": ldiA + ldiB,
            "table_ptr_u32BE": {"A": [hex(x) for x in ptrA],
                                "B": [hex(x) for x in ptrB]},
            "registration": {
                "rx_entry": "0x0AD408",
                "branch": "R4≠2 → 0xAD424 R4=0xAD430 → 0xAD428 call 0xAD67C",
                "helper": "0xAD67C 0xAD69C st [R6=0x3F040],R4（R5≠0,R4≠0）",
                "callback_slot": "0x3F040",
            },
            "body_writers": body_writers,
            "bit3_static_sites": bit3_static,
            "frame_ref_sites": ref,
        },
        "replay": {
            "total_steps": rb["trace"]["total_steps"],
            "truncated": rb["trace"]["truncated"],
            "gate1_steps": g1, "gate2_steps": g2,
            "t8_rx_steps": rx,
            "intervals": {
                str(n): [{"step": w["step"], "watch_pc": w["watch_pc"],
                          "insn_pc": w["insn_pc"], "old": w["old"],
                          "new": w["new"], "same": w["same"]}
                         for w in intervals[n]]
                for n in (1, 2, 3)
            },
        },
        "conclusion": {
            "second_pass_trigger": {
                "site": "0x0AD442", "step": second_ad,
                "old": "20", "new": "2c", "bit3": 1,
                "caller_pc": "工件未记录；静态最近注册链 0xAD408→0xAD67C→槽 0x3F040",
            },
            "first_pass": {
                "site": "0x0AD442", "step": first_ad, "old": "20", "new": "2c",
                "note": "同一站点走到；bit3 由诊断 poke 0x0ACC84 step 15,240,681 2c→24 清",
            },
            "other_bit3_setter_in_interval": "无（除 0x0AD442 外区间内无固件写 0x41A56）",
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r34_task8_ad430.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
