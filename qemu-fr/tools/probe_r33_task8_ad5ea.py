#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r33_task8_ad5ea.py —— R33-A Task8：helper 0x0AD5EA 是否被调用、是否清 0x41A56 bit3（只读取证）。

单问：gate2 前 0x0ACC88 `call:d R12`（R12=0xAD5EA）helper
  1) 在首遍 / 第二遍是否被调用、入参/返回值与 0x41A56 前后值；
  2) 静态解码 0x0AD5EA 函数体（入口到 ret），判断它是否读/清 0x41A56 bit3；
  3) 结论：第二遍 bit3 未清是「helper 没被调用/门控跳过」还是「helper 被调但不负责 bit3」。

证据来源：复用 R31 保留工件 results/analysis/artifacts/r31_task8_tail/r31_task8_tail.json
（repro_base 三帧配方 + gate2_snap/pathb_snap 寄存器转储），本轮不重复启动 QEMU。
R31 第二遍 gate2 现场在 step 27.34M，超出本轮 15M 步/例上限；故 0 例新 QEMU 动态运行。
不改 C/H、不重建 QEMU、不做 git 写操作。

边界：R31 动态结论来自 QEMU 仿真诊断激励（RLT50 替身、TICK2 vec 0x13、手工 UART3 三帧、
poke 直改 RAM、D300_WATCH 影子区），不等同自然启动、真机时序或真机行为；探针未刷写机身固件。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r33_task8_ad5ea.py
"""
import collections
import json
import os
import shutil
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
                   "r33_task8_ad5ea")
WORK = os.environ.get("D300_R33_WORK",
                      "/home/poohfch/d300work/r33_task8_ad5ea")

BASE = 0x80000
TBR = 0xFFC00

CALL_SITE = 0x0ACC88          # call:d R12
LOAD_R12 = 0x0ACC84          # ldi:20 R12=0xAD5EA
GATE2 = 0x0ACC8C
HELPER = 0x0AD5EA
FRAME = 0x41A56
HELPER_R5 = 0x3F078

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
# 静态解码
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


def decode_helper(ins, entry, max_ins=120):
    """从 entry 顺序解码到 ret，返回指令列表与引用的立即数地址集合。"""
    body = []
    addrs = set()
    pc = entry
    for _ in range(max_ins):
        e = ins.get(pc)
        if e is None:
            break
        v = e["v"]
        for k in ("i20", "i32"):
            if k in v and isinstance(v[k], int):
                addrs.add(v[k])
        body.append({"pc": "0x%06X" % pc, "mn": e["mn"],
                     "v": {k: v[k] for k in v if k not in ("op1", "op2", "op3")}})
        if e["mn"] == "ret":
            break
        pc += e["size"]
    return body, addrs


def main():
    os.makedirs(WORK, exist_ok=True)
    _fw, ins = decode_fw()

    # ---- 调用站点静态解码 ----
    site = {}
    for pc in (LOAD_R12, CALL_SITE, GATE2):
        e = ins.get(pc)
        if e is None:
            site["0x%06X" % pc] = None
            continue
        v = e["v"]
        site["0x%06X" % pc] = {
            "mn": e["mn"],
            "ri": v.get("ri"),
            "imm": ("0x%X" % v["i20"]) if v.get("i20") is not None else
                   ("0x%X" % v["i32"]) if v.get("i32") is not None else None,
            "target": (("0x%06X" % branch_target(pc, v))
                       if branch_target(pc, v) is not None else None)
                       if e["mn"] in ("call", "call:d", "bra", "bne", "beq")
                       else None,
            "v": {k: v[k] for k in v if k not in ("op1", "op2", "op3")},
        }

    l12 = site["0x%06X" % LOAD_R12]
    check("static: 0x0ACC84 ldi:20 R12=0xAD5EA（载入 helper 入口）",
          l12 is not None and l12["mn"] == "ldi:20" and l12["ri"] == 12
          and l12["imm"] == "0xAD5EA", "got=%s" % l12)
    cs = site["0x%06X" % CALL_SITE]
    check("static: 0x0ACC88 call:d R12（间接调用 helper 0xAD5EA）",
          cs is not None and cs["mn"] == "call:d" and cs["ri"] == 12,
          "got=%s" % cs)
    g2 = site["0x%06X" % GATE2]
    check("static: 0x0ACC8C btstl #8 R8（gate2 测 0x41A56 bit3，紧随 helper 返回）",
          g2 is not None and g2["mn"] == "btstl"
          and g2["v"].get("u4") == 8 and g2["v"].get("ri") == 8,
          "got=%s" % g2)

    # ---- helper 函数体静态解码 ----
    body, addrs = decode_helper(ins, HELPER)
    first = body[0] if body else None
    last = body[-1] if body else None
    check("static: helper 0x0AD5EA 入口 ldi:20 R5=0x3F078（唯一指针槽）",
          first is not None and first["mn"] == "ldi:20"
          and first["v"].get("ri") == 5 and first["v"].get("i20") == HELPER_R5,
          "got=%s" % first)
    check("static: helper 函数体末尾为 ret（0x0AD64C）",
          last is not None and last["mn"] == "ret"
          and last["pc"] == "0x0AD64C", "got=%s" % last)

    # 分支：0x0AD5F0 bne（R4!=1）→ 0x0AD63A
    bne = next((b for b in body if b["pc"] == "0x0AD5F0"), None)
    check("static: helper 0x0AD5F0 bne（R4!=1 分支）目标=0x0AD63A",
          bne is not None and bne["mn"] == "bne"
          and branch_target(0x0AD5F0, bne["v"]) == 0x0AD63A,
          "got=%s" % bne)

    # helper 全程引用的立即数地址集合不得含 0x41A56
    check("static: helper 体内立即数地址不含 0x41A56（不引用帧状态字段）",
          FRAME not in addrs,
          "addrs=%s" % sorted("0x%X" % a for a in addrs))

    # helper 内写内存指令：st/stb 的基址寄存器（R5=0x3F078 / R0 掩码槽）
    mem_writes = [b for b in body if b["mn"] in ("st", "stb", "sth")]
    info("helper_mem_writes", "helper 内存储指令=%s；R5 槽=0x3F078，R0 为 0x90..0x93 掩码槽"
         % json.dumps(mem_writes, ensure_ascii=False))

    static_info("static", "helper 0xAD5EA 职责：按 R4==1 / !=1 向 *R5(0x3F078) "
               "写入 0xAD28E 或 0；位运算作用于 R0 局部掩码，全程不加载、不清位 0x41A56。")

    # ------------------------------------------------------------------ #
    # R31 工件回放
    # ------------------------------------------------------------------ #
    d = json.load(open(R31_JSON, encoding="utf-8"))
    rb = d["cases"]["repro_base"]
    trace = rb["trace"]
    check("r31 工件: repro_base trace 未截断（回放证据完整）",
          trace["truncated"] is False and trace["total_steps"] > 0,
          "steps=%d truncated=%s" % (trace["total_steps"], trace["truncated"]))

    counts = trace["counts"]
    watch = rb["watch_writes"]

    # 工件里没有任何针对 0x0ACC88 调用站点或 0x0AD5EA 入口/返回的挂点记录
    def hit_pc(pc):
        h = 0
        for w in watch:
            if w.get("insn_pc") == ("0x%06X" % pc) or w.get("watch_pc") == ("0x%08X" % pc):
                h += 1
        return h

    n_site = hit_pc(CALL_SITE)
    n_helper = hit_pc(HELPER)
    check("回放: R31 工件无 0x0ACC88 调用站点写事件记录", n_site == 0,
          "hits=%d" % n_site)
    check("回放: R31 工件无 0x0AD5EA 入口/返回写事件记录", n_helper == 0,
          "hits=%d" % n_helper)
    info("replay", "R31 挂点计数 labels=%s；未挂 0x0ACC88 / 0x0AD5EA，故工件不含该 helper "
         "入口/返回步号、R4/R8 实参与返回值的直接快照。" %
         json.dumps(sorted(counts.keys()), ensure_ascii=False))

    # gate2_snap 寄存器转储：三遍 gate2 入口 PC=0x0ACC8C 的 R5/R12/R8
    g2_snap = d["cases"]["gate2_snap"]["log"]["reglog"]
    pathb = d["cases"]["pathb_snap"]["log"]["reglog"]
    check("回放: gate2_snap 共 3 条寄存器转储（三遍）", len(g2_snap) == 3,
          "n=%d" % len(g2_snap))
    ok_reg = all(e["r5"] == "0x%08X" % HELPER_R5 and
                 e["r12"] == "0x%08X" % HELPER and
                 e["r8"] == "0x%08X" % FRAME for e in g2_snap)
    check("回放: 三遍 gate2 入口 R5=0x3F078、R12=0xAD5EA、R8=0x41A56",
          ok_reg, json.dumps(g2_snap, ensure_ascii=False))
    info("gate2_reglog", json.dumps(g2_snap, ensure_ascii=False))
    info("pathb_reglog", json.dumps(pathb, ensure_ascii=False))

    # 继承 R32 锚点：gate2 现场值（首遍 0x24 bit3=0，第二遍 0x2C bit3=1）
    steps = trace["steps"]
    e8, g1, g2s = steps["entry8"], steps["gate1"], steps["gate2"]
    bounds = [(1, e8[0], g2s[0]), (2, e8[1], g2s[1]), (3, e8[2], g2s[2])]

    def pass_of(step):
        for n, lo, hi in bounds:
            if lo - 200000 <= step <= hi + 200000:
                return n
        return 0

    by = collections.defaultdict(list)
    for w in watch:
        by[pass_of(w["step"])].append(w)
    for n in by:
        by[n].sort(key=lambda w: w["step"])

    def last56(seq, upto):
        wr = [w for w in seq if w["addr"] == "0x041A56" and w["step"] <= upto]
        return wr[-1] if wr else None

    s1 = last56(by[1], g2s[0])
    s2 = last56(by[2], g2s[1])
    check("回放: 第一遍 gate2 现场 0x41A56=0x24（bit3=0）",
          s1 is not None and s1["new"] == "24", json.dumps(s1, ensure_ascii=False))
    check("回放: 第二遍 gate2 现场 0x41A56=0x2C（bit3=1）",
          s2 is not None and s2["new"] == "2c", json.dumps(s2, ensure_ascii=False))

    conclusion = {
        "site": "0x0ACC84 ldi:20 R12=0xAD5EA；0x0ACC88 call:d R12；0x0ACC8C gate2 btstl",
        "helper_entry": "0x0AD5EA",
        "helper_pointer_slot": "0x3F078（R5）",
        "helper_touches_frame": False,
        "helper_clears_bit3": False,
        "direct_call_entry_return_observed": False,
        "replay_note": "R31 未挂 0x0ACC88/0xAD5EA，无入口/返回步号、入参 R4/R8、返回值快照；"
                       "gate2 入口 R5=0x3F078 与 R12=0xAD5EA 为 helper 残留寄存器状态，"
                       "属间接旁证，不等于直接调用/返回观测。",
        "pass1_gate2": {"step": g2s[0], "frame": s1["new"], "bit3": 0},
        "pass2_gate2": {"step": g2s[1], "frame": s2["new"], "bit3": 1},
        "verdict": "第二遍 bit3 未清：静态上 helper 0xAD5EA 不引用、不清 0x41A56（不负责 bit3）；"
                   "固件侧 gate1→gate2 区间亦无清 bit3 站点（R32 锚点）。"
                   "是否第二遍跳过 helper 本身，工件无直接快照，不能据 R5 残留下结论。",
    }
    info("verdict", conclusion["verdict"])

    out = {
        "meta": {
            "probe": "probe_r33_task8_ad5ea.py",
            "round": "33-A",
            "fw": os.path.basename(FWA), "base": BASE, "tbr": TBR,
            "r31_evidence": os.path.relpath(R31_JSON, REPO),
            "qemu_runs": 0,
            "note": "诊断激励/内存反事实下的 QEMU 仿真回放；不等同真实硬件或自然启动",
        },
        "static": {"call_site": site, "helper_body": body,
                    "helper_referenced_addrs":
                        ["0x%X" % a for a in sorted(addrs)],
                    "helper_mem_writes": mem_writes},
        "replay": {
            "total_steps": trace["total_steps"],
            "truncated": trace["truncated"],
            "counts": counts,
            "site_pc_hits": n_site, "helper_pc_hits": n_helper,
            "gate2_reglog": g2_snap, "pathb_reglog": pathb,
            "gate2_steps": g2s,
        },
        "conclusion": conclusion,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r33_task8_ad5ea.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
