#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r32_task8_frame2.py —— R32-A Task8 第二帧未被消费的精确阻塞（只读取证）。

单问：首帧成功消费 vs 第二帧不消费的分岔点在哪。
  - 并列第一遍 / 第二遍 / 第三遍的 0x41A56（bit0..bit3）写事件序列与
    0x4184A/0x4184B proto 计数序列（含 0x0AD360、0x0ACC50、0x0AD442、
    0x0ACE5E 的 step/PC/旧值→新值）；
  - 指出第二遍中第一个与首遍不同的判定（PC/字段/当时值/期望值）及直接来源站点
    （谁清的、谁没重装）。

证据来源：复用 R31 保留工件 results/analysis/artifacts/r31_task8_tail/
r31_task8_tail.json（repro_base 三帧配方单跑 watch 全序列），本轮不重复启动 QEMU：
R31 第二遍 gate2 现场在 step 27.34M，超出本轮 15M 步上限，重跑只会截断；故本轮
0 例 QEMU 动态运行，仅做静态解码 + R31 工件回放比对。不改 C/H、不重建 QEMU、
不做 git 写操作。

边界声明：R31 动态结论来自 QEMU 仿真诊断激励（RLT50 替身、TICK2 vec 0x13、
手工 UART3 三帧、poke 直改 RAM、D300_WATCH 影子区），不等同自然启动、真机时序
或真机行为；探针未刷写任何机身固件。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r32_task8_frame2.py
"""
import collections
import json
import os
import shutil
import sys
import tempfile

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
                   "r32_task8_frame2")
WORK = os.environ.get("D300_R32_WORK",
                      "/home/poohfch/d300work/r32_task8_frame2")

BASE = 0x80000
TBR = 0xFFC00

ENTRY8 = 0x0ACC32
GATE1 = 0x0ACC72
GATE1_BNE = 0x0ACC74
GATE2 = 0x0ACC8C
GATE2_BNE = 0x0ACC8E
VERIFY = 0x0ACC90
PATH_B = 0x0ACD58
FRAME = 0x41A56
PROTO = 0x4184A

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
# 静态解码（复用 R31 口径：fr_emu InsnTable）
# --------------------------------------------------------------------------- #
def decode_fw():
    from fr_emu import InsnTable
    fw = open(FWA, "rb").read()
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    ins = {}
    off = 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            break
        mn, _bs, v, size, _w = d
        ins[BASE + off] = {"mn": mn, "v": v, "size": size}
        off += size
    return fw, ins


def branch_target(pc, v):
    rel = v.get("rel12") or v.get("rel9")
    if rel is None:
        return None
    return (pc + 2 + rel * 2) & 0xFFFFFFFF


def static_census(ins):
    out = {}
    for pc in (ENTRY8, GATE1, GATE1_BNE, GATE2, GATE2_BNE, VERIFY, PATH_B):
        e = ins.get(pc)
        if e is None:
            out["0x%06X" % pc] = None
            continue
        immv = e["v"].get("i20", e["v"].get("i32", e["v"].get("i8")))
        out["0x%06X" % pc] = {
            "mn": e["mn"],
            "imm": ("0x%X" % immv) if immv is not None else None,
            "target": ("0x%06X" % branch_target(pc, e["v"]))
                      if e["mn"] in ("call", "call:d", "bra", "bne", "beq")
                      else None,
            "v": {k: e["v"][k] for k in e["v"] if k not in ("op1", "op2", "op3")},
        }
    # 校验段入口：proto u16 0x4184A 为 0 时早退
    vs = {}
    for pc in (0x0AD030, 0x0AD03A, 0x0AD040, 0x0AD042, 0x0AD046, 0x0AD048):
        e = ins.get(pc)
        if e:
            vs["0x%06X" % pc] = {
                "mn": e["mn"],
                "target": ("0x%06X" % branch_target(pc, e["v"]))
                          if e["mn"] in ("ble", "blt", "beq", "bne") else None,
                "v": {k: e["v"][k] for k in e["v"]
                      if k not in ("op1", "op2", "op3")}}
    return {"gate_dec": out, "verify_dec": vs}


# --------------------------------------------------------------------------- #
# R31 工件回放
# --------------------------------------------------------------------------- #
def load_r31():
    d = json.load(open(R31_JSON, encoding="utf-8"))
    rb = d["cases"]["repro_base"]
    steps = rb["trace"]["steps"]
    e8 = steps["entry8"]
    g1 = steps["gate1"]
    g2 = steps["gate2"]
    bounds = [(1, e8[0], g2[0]), (2, e8[1], g2[1]), (3, e8[2], g2[2])]

    def pass_of(step):
        for n, lo, hi in bounds:
            if lo - 200000 <= step <= hi + 200000:
                return n
        return 0

    by = collections.defaultdict(list)
    for w in rb["watch_writes"]:
        by[pass_of(w["step"])].append(w)
    for n in by:
        by[n].sort(key=lambda w: w["step"])
    return rb, steps, bounds, by


def last_write(seq, addr, upto):
    wr = [w for w in seq if w["addr"] == addr and w["step"] <= upto]
    return wr[-1] if wr else None


def main():
    os.makedirs(WORK, exist_ok=True)
    fw, ins = decode_fw()
    census = static_census(ins)

    # ---- 静态断言：两道闸门与成功分支 ----
    g1 = census["gate_dec"]["0x%06X" % GATE1]
    check("static: gate1 0x0ACC72 btstl #8 R8（测 0x41A56 bit3）",
          g1 is not None and g1["mn"] == "btstl"
          and g1["v"].get("u4") == 8 and g1["v"].get("ri") == 8,
          "got=%s" % g1)
    g1b = census["gate_dec"]["0x%06X" % GATE1_BNE]
    check("static: gate1 bne 目标=0x0ACC84",
          g1b is not None and g1b["mn"] == "bne"
          and g1b["target"] == "0x0ACC84",
          "got=%s" % g1b)
    g2 = census["gate_dec"]["0x%06X" % GATE2]
    check("static: gate2 0x0ACC8C btstl #8 R8（测 0x41A56 bit3）",
          g2 is not None and g2["mn"] == "btstl"
          and g2["v"].get("u4") == 8 and g2["v"].get("ri") == 8,
          "got=%s" % g2)
    g2b = census["gate_dec"]["0x%06X" % GATE2_BNE]
    check("static: gate2 bne 目标=0x0ACD58（path_b）",
          g2b is not None and g2b["mn"] == "bne"
          and g2b["target"] == "0x%06X" % PATH_B,
          "got=%s" % g2b)
    vf = census["gate_dec"]["0x%06X" % VERIFY]
    check("static: 0x0ACC90 call 0x0AD030（校验段，成功消费入口）",
          vf is not None and vf["mn"] == "call"
          and vf["target"] == "0x0AD030",
          "got=%s" % vf)
    v40 = census["verify_dec"].get("0x0AD040")
    v48 = census["verify_dec"].get("0x0AD048")
    check("static: 校验段 0x0AD040 lduh [0x4184A]；0x0AD048 ble 早退",
          v40 is not None and v40["mn"] == "lduh"
          and v40["v"].get("rj") == 6 and v48 is not None
          and v48["mn"] == "ble",
          "got=%s/%s" % (v40, v48))

    static_info("static", "Task8 入口 R8=0x41A56、R10=0x41A5E、R11=0x41A60；"
                "0x0ACC50 bandl #0 清 0x41A56 低 nibble")

    # ---- R31 工件回放 ----
    rb, steps, bounds, by = load_r31()
    trace = rb["trace"]
    check("r31 工件: repro_base trace 未截断（回放证据完整）",
          trace["truncated"] is False and trace["total_steps"] > 0,
          "steps=%d" % trace["total_steps"])

    g1_steps = steps["gate1"]
    g2_steps = steps["gate2"]
    e8_steps = steps["entry8"]

    # 各遍闸门入场时 0x41A56 / 4184B 的上一笔写
    gate_snap = {}
    for n, lo, hi in bounds:
        seq = by[n]
        w56_g1 = last_write(seq, "0x041A56", g1_steps[n - 1])
        w56_g2 = last_write(seq, "0x041A56", g2_steps[n - 1])
        w4b_g1 = last_write(seq, "0x04184B", g1_steps[n - 1])
        w4b_g2 = last_write(seq, "0x04184B", g2_steps[n - 1])
        gate_snap[n] = {
            "entry8_step": e8_steps[n - 1],
            "gate1_step": g1_steps[n - 1],
            "gate2_step": g2_steps[n - 1],
            "gate1_41A56": None if w56_g1 is None else {
                "old": w56_g1["old"], "new": w56_g1["new"],
                "pc": w56_g1["insn_pc"], "watch_pc": w56_g1["watch_pc"],
                "step": w56_g1["step"], "same": w56_g1["same"]},
            "gate2_41A56": None if w56_g2 is None else {
                "old": w56_g2["old"], "new": w56_g2["new"],
                "pc": w56_g2["insn_pc"], "watch_pc": w56_g2["watch_pc"],
                "step": w56_g2["step"], "same": w56_g2["same"]},
            "gate1_4184B": None if w4b_g1 is None else w4b_g1["new"],
            "gate2_4184B": None if w4b_g2 is None else w4b_g2["new"],
        }

    def bit3_of(hexval):
        return (int(hexval, 16) >> 3) & 1

    s1, s2, s3 = gate_snap[1], gate_snap[2], gate_snap[3]

    # 闸门 1：两遍现场应同为 0x20（bit3=0），bne 都不命中
    check("回放: 第一遍 gate1 现场 0x41A56=0x20（bit3=0）",
          s1["gate1_41A56"] is not None and s1["gate1_41A56"]["new"] == "20",
          json.dumps(s1["gate1_41A56"], ensure_ascii=False))
    check("回放: 第二遍 gate1 现场 0x41A56=0x20（bit3=0）",
          s2["gate1_41A56"] is not None and s2["gate1_41A56"]["new"] == "20",
          json.dumps(s2["gate1_41A56"], ensure_ascii=False))
    check("回放: gate1 两遍 bit3 判定一致（均 0）",
          bit3_of(s1["gate1_41A56"]["new"]) == 0
          and bit3_of(s2["gate1_41A56"]["new"]) == 0)

    # 闸门 2：第一遍 0x24（bit3=0）落校验段；第二遍 0x2C（bit3=1）走 path_b
    check("回放: 第一遍 gate2 现场 0x41A56=0x24（bit3=0，落校验段）",
          s1["gate2_41A56"] is not None and s1["gate2_41A56"]["new"] == "24",
          json.dumps(s1["gate2_41A56"], ensure_ascii=False))
    check("回放: 第二遍 gate2 现场 0x41A56=0x2C（bit3=1，走 path_b）",
          s2["gate2_41A56"] is not None and s2["gate2_41A56"]["new"] == "2c",
          json.dumps(s2["gate2_41A56"], ensure_ascii=False))
    check("回放: gate2 两遍 bit3 判定不同（0 vs 1）——首个分岔闸门",
          bit3_of(s1["gate2_41A56"]["new"]) == 0
          and bit3_of(s2["gate2_41A56"]["new"]) == 1)

    # 站点序列：0x0AD442 置 bit2/3；0x0ACC50 清低 nibble；0x0ACC84 诊断 poke
    def site_writes(seq, watch_pc, addr):
        return [w for w in seq if w["watch_pc"] == watch_pc
                and w["addr"] == addr]

    sites = {}
    for n, lo, hi in bounds:
        seq = by[n]
        sites[n] = {
            "AD442_set": site_writes(seq, "0x000AD442", "0x041A56"),
            "ACC50_clr": site_writes(seq, "0x000ACC50", "0x041A56"),
            "ACC84_poke": site_writes(seq, "0x000ACC84", "0x041A56"),
            "ACE5E_proto": site_writes(seq, "0x000ACE5E", "0x04184B"),
            "AD360_inc": [w for w in seq if w["watch_pc"] == "0x000AD360"
                          and w["addr"] == "0x04184B"],
        }

    check("回放: 第二遍 0x0AD442 置位 20→2c（bit2/3 置位者）",
          len(sites[2]["AD442_set"]) == 1
          and sites[2]["AD442_set"][0]["old"] == "20"
          and sites[2]["AD442_set"][0]["new"] == "2c",
          json.dumps(sites[2]["AD442_set"], ensure_ascii=False))
    check("回放: 第一遍 0x0ACC84 诊断 poke 2c→24（bit3 被清，硬件站点非固件）",
          len(sites[1]["ACC84_poke"]) == 1
          and sites[1]["ACC84_poke"][0]["old"] == "2c"
          and sites[1]["ACC84_poke"][0]["new"] == "24",
          json.dumps(sites[1]["ACC84_poke"], ensure_ascii=False))
    check("回放: 第二遍/第三遍 0x0ACC84 无 poke 写（poke_max=1 已在第一遍消耗）",
          len(sites[2]["ACC84_poke"]) == 0 and len(sites[3]["ACC84_poke"]) == 0)

    # proto 计数：高字节全程 00；低字节每遍 0x0ACE5E 清零后 0x0AD360 +1 三次
    hb = [w for w in rb["watch_writes"] if w["addr"] == "0x04184A"]
    hb_nz = [w for w in hb if w["old"] != "00" or w["new"] != "00"]
    check("回放: 0x4184A 高字节无任何非零重装（old/new 全 00）",
          len(hb_nz) == 0, "high-byte writes=%d" % len(hb))

    for n in (1, 2, 3):
        seq = by[n]
        inc = sites[n]["AD360_inc"]
        clr = sites[n]["ACE5E_proto"]
        info("proto_pass%d" % n,
             "4184B: 清零笔=%s 增量笔=%d 序列=%s" % (
                 [(w["old"], "->", w["new"], w["step"]) for w in clr],
                 len(inc), [(w["old"], "->", w["new"], w["step"]) for w in inc]))
        check("回放: 第 %d 遍 0x0AD360 增量 3 笔（00→01→02→03）" % n,
              len(inc) == 3 and inc[0]["new"] == "01"
              and inc[1]["new"] == "02" and inc[2]["new"] == "03",
              json.dumps([(w["old"], w["new"]) for w in inc],
                         ensure_ascii=False))

    # 校验段/派发器/cmd1 只在第一遍命中（成功消费只发生一次）
    cc = trace["counts"]
    check("回放: v_ad030/disp/cmd1 仅第一遍命中（计数各 1）",
          cc.get("v_ad030", 0) == 1 and cc.get("disp", 0) == 1
          and cc.get("cmd1", 0) == 1,
          json.dumps({k: cc.get(k, 0) for k in
                      ("v_ad030", "disp", "cmd1", "path_b", "gate1", "gate2")}))

    # ---- 序列落表（供报告引用）----
    seq_tables = {}
    for n, lo, hi in bounds:
        seq = by[n]
        rows = []
        for w in seq:
            if w["addr"] in ("0x041A56", "0x041A57", "0x04184A", "0x04184B"):
                rows.append({"step": w["step"], "addr": w["addr"],
                             "old": w["old"], "new": w["new"],
                             "same": w["same"], "insn_pc": w["insn_pc"],
                             "watch_pc": w["watch_pc"]})
        seq_tables[n] = rows

    # ---- INFO 汇总 ----
    for n in (1, 2, 3):
        info("gate_snap_pass%d" % n, json.dumps(gate_snap[n],
             ensure_ascii=False))
    info("fork", "首个分岔判定 PC=0x0ACC8C（gate2 btstl #8 R8=0x41A56 bit3）："
         "第一遍现场 0x24 bit3=0 → bne 不命中 → 0x0ACC90 校验段；"
         "第二遍现场 0x2C bit3=1 → bne 命中 → 0x0ACD58 path_b。")
    info("source", "bit3 置位站点=0x0AD442（函数 0x0AD430 borl #0xC，20→2c）；"
         "bit3 常规清站点=0x0ACC50（bandl #0xF0）仅在入口 gate1 前运行一次；"
         "gate1→gate2 区间第一遍 bit3 由诊断 poke（0x0ACC84，2c→24）清掉，"
         "第二遍该区间无固件清位站点、poke 已消耗 → bit3 未再被清。")
    info("boundary", "poke 直改 RAM / D300_WATCH 影子区 / 手工 UART3 三帧均为"
         "诊断激励；不等同自然协议帧、真机行为或自然启动。")
    info("boundary", "本轮 0 例 QEMU 动态运行；动态证据为 R31 保留工件回放；"
         "探针未刷写机身固件。")

    out = {
        "meta": {
            "probe": "probe_r32_task8_frame2.py",
            "round": "32-A",
            "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
            "r31_evidence": os.path.relpath(R31_JSON, REPO),
            "qemu_runs": 0,
            "note": "诊断激励/内存反事实下的 QEMU 仿真回放；不等同真实硬件或自然启动",
        },
        "static": census,
        "gate_snap": gate_snap,
        "sites": sites,
        "sequences": seq_tables,
        "r31_case": {
            "total_steps": trace["total_steps"],
            "truncated": trace["truncated"],
            "counts": cc,
            "steps": {k: v for k, v in steps.items()},
        },
        "fork": {
            "first_diff_pc": "0x0ACC8C",
            "field": "0x41A56 bit3（btstl #8 R8，R8=0x41A56）",
            "pass1": {"value": s1["gate2_41A56"]["new"], "bit3": 0,
                      "branch": "0x0ACC90 校验段（成功消费）"},
            "pass2": {"value": s2["gate2_41A56"]["new"], "bit3": 1,
                      "branch": "0x0ACD58 path_b（不消费）"},
            "set_site": "0x0AD442（borl #0xC，20→2c）",
            "clear_site_normal": "0x0ACC50（bandl #0xF0，入口 gate1 前一次）",
            "clear_site_pass1": "诊断 poke 0x0ACC84（2c→24，非固件）",
            "proto_high_byte": "0x4184A 全程 00，无重装",
            "proto_low_byte": "0x0ACE5E 清零；0x0AD360 逐 RX 字节 +1",
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r32_task8_frame2.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
