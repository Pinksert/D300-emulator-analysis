#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r41_3f5cd_candidates.py —— Round 41-A 窄单问闭环：
0x3F5CD=0x06 的 5 个非立即数候选写者：函数/调用者/触发条件静态还原、
与 TX 读者链（0x0ACE44/0x0ACF26/0x0ACF2A）相交性、既有 trace 命中回放。

候选（承接 R40-A §3，非立即数，可承载长度值）：
  computed  0x08859E、0x089CFE；loaded 0x089E8E、0x089F50、0x08AEEC。

边界：只读静态反汇编 + 既有工件/快照回放；不新起受控实跑（R40 已用 1 例 15M
步窗口复跑，未见 0x3F5CD 变值写；本轮无新的动态依据，不再长运行）。不改 C/H、
不重建、不下载、不做 git 写操作、不刷真机。

断言策略：可失败比较走 check()；观测/计数/快照走 info()；静态反汇编结论走
static_info()。退出码：0=PASS，1=FAIL，2=环境错误。
"""
import glob
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
if os.path.join(REPO, "emu") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "emu"))

from fr_emu import InsnTable

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000112.bin")
R37_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r37_proto_window_fullwatch",
                        "r37_proto_window_fullwatch.json")
ART_ROOT = os.path.join(REPO, "results", "analysis", "artifacts")
WORK = "/home/poohfch/d300work"
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                    "r41_3f5cd_candidates")

BASE_A = 0x80000
BASE_B = 0x40000
TARGET = 0x3F5CD
PAYLOAD = 0x3F4C8          # cmd 0x20 变长帧载荷源缓冲（R27 §2.7 / IPC §1.2.4）
LOW_LO, LOW_HI = 0x3F000, 0x3F9FF

CANDIDATES = [0x08859E, 0x089CFE, 0x089E8E, 0x089F50, 0x08AEEC]
READER_ANCHORS = [0x0ACE44, 0x0ACE7C, 0x0ACF22, 0x0ACF26,
                   0x0ACF2A, 0x0ACFB0]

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
def decode_segment(fw, base):
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    ins = []
    off = 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            off += 2
            continue
        mn, fmt, v, size, _w = d
        ins.append({"pc": base + off, "mn": mn, "v": v, "size": size,
                    "fmt": fmt})
        off += size
    return ins


def imm_of(v):
    return v.get("i32", v.get("i20", v.get("i8", v.get("u4"))))


def sx(val, bits):
    return val - (1 << bits) if val >> (bits - 1) else val


def rel_target(pc, v):
    if "rel12" in v:
        return (pc + 2 + sx(v["rel12"], 11) * 2) & 0xFFFFFFFF
    if "rel9" in v:
        return (pc + 2 + sx(v["rel9"], 8) * 2) & 0xFFFFFFFF
    return None


def recover(ins, i, reg, look=12):
    k = i - 1
    while k >= 0 and i - k <= look:
        v = ins[k]["v"]
        if v.get("ri") == reg:
            mn = ins[k]["mn"]
            if mn in ("ldi:32", "ldi:20", "ldi:8"):
                val = v.get("i32", v.get("i20", v.get("i8")))
                return val & 0xFFFFFFFF, "%s@0x%06X" % (mn, ins[k]["pc"])
            if mn == "mov":
                return None, "mov@0x%06X" % ins[k]["pc"]
            return None, "%s@0x%06X" % (mn, ins[k]["pc"])
        k -= 1
    return None, None


def recover_src_kind(ins, i, reg, look=24):
    k = i - 1
    while k >= 0 and i - k <= look:
        v = ins[k]["v"]
        if v.get("ri") == reg:
            mn = ins[k]["mn"]
            immv = imm_of(v)
            if mn in ("ldi:8", "ldi:20", "ldi:32"):
                return "immediate", "%s imm=%s@0x%06X" % (mn, immv, ins[k]["pc"])
            if mn in ("ldub", "lduh", "ld"):
                return "loaded", "%s [r%s]@0x%06X" % (mn, v.get("rj"), ins[k]["pc"])
            if mn == "mov":
                return "reg_move", "mov r%s@0x%06X" % (v.get("rj"), ins[k]["pc"])
            return "computed", "%s@0x%06X" % (mn, ins[k]["pc"])
        k -= 1
    return "unknown", "no producer in window"


ENT = {"enter", "stm1"}
RET = {"ret", "ret:d", "leave"}


def func_bounds(ins, idx):
    """返回 (入口PC, 收尾PC, 入口序言mn, 收尾mn, 入口前紧邻收尾PC)。
    向后先找最近的 enter/stm1；若中间先遇到 ret/ret:d/leave，则把帧起点收到
    该收尾之后（兼容 FR30 无边框帮助例程）；向前找最近的收尾。"""
    hi = idx
    while hi < len(ins) and ins[hi]["mn"] not in RET:
        hi += 1
    end, end_mn = ins[hi]["pc"], ins[hi]["mn"]

    lo = idx
    prev_ep = None
    while lo > 0:
        if ins[lo]["mn"] in RET:
            prev_ep = ins[lo]["pc"]
            lo += 1
            break
        if ins[lo]["mn"] in ENT:
            break
        lo -= 1
    start, start_mn = ins[lo]["pc"], ins[lo]["mn"]
    return start, end, start_mn, end_mn, prev_ep


def func_slots(ins, lo, hi):
    """函数窗口内引用的低 RAM 槽/载荷缓冲等可回收立即数地址。"""
    slots = []
    for e in ins:
        if lo <= e["pc"] <= hi:
            immv = imm_of(e["v"])
            if isinstance(immv, int) and (LOW_LO <= immv <= LOW_HI or
                                          immv in (0x3FC90, 0x3FE6A, 0x3F7C8)):
                slots.append(immv)
    return sorted(set(slots))


def self_reads_target(ins, lo, hi):
    """帧窗口内是否存在 ldub/lduh 以可回收基址 TARGET 读取。"""
    for j, e in enumerate(ins):
        if lo <= e["pc"] <= hi and e["mn"] in ("ldub", "lduh", "ld"):
            base, _how = recover(ins, j, e["v"].get("rj"))
            if base == TARGET:
                return e["pc"]
    return None


def raw_ptr_hits(fw, base, value):
    hits = []
    b = struct.pack(">I", value)
    j = fw.find(b)
    while j >= 0:
        hits.append(base + j)
        j = fw.find(b, j + 1)
    return hits


HEX_RE = re.compile(r"0[xX]([0-9A-Fa-f]{6,8})")
WATCH_KEYS = ("watch_pc", "insn_pc")


def classify(kind, payload_ref, tgt_read, slots):
    if kind == "loaded" and payload_ref:
        return ("payload_byte_to_length",
                "静态旁证：源为运行期加载且所在例程引用载荷缓冲 0x3F4C8，"
                "形态与 RX/帧解析侧把载荷字节写入长度字段 0x3F5CD 一致；"
                "但静态不能证明该站点专门/仅服务 cmd 0x20，既有 trace 亦未命中。")
    if tgt_read:
        return ("read_modify_write",
                "静态旁证弱：例程内先读回 0x3F5CD 再写回（读改写），"
                "不是从载荷缓冲 0x3F4C8 直取字节；与长度写入路径相关性弱于 loaded 站点。")
    return ("computed_arith",
            "静态旁证弱：源寄存器由算术运算（sub/add2 等）合成，"
            "不直接来自载荷缓冲 0x3F4C8；与载荷长度提取路径不直接相符。")


def main():
    if not os.path.isfile(FWA):
        print("环境错误：固件 A 不存在: %s" % FWA)
        return 2
    if not os.path.isfile(FWB):
        print("环境错误：固件 B 不存在: %s" % FWB)
        return 2
    if not os.path.isfile(R37_JSON):
        print("环境错误：R37 工件不存在: %s" % R37_JSON)
        return 2

    fwA = open(FWA, "rb").read()
    fwB = open(FWB, "rb").read()
    insA = decode_segment(fwA, BASE_A)
    insB = decode_segment(fwB, BASE_B)
    idxA = {e["pc"]: i for i, e in enumerate(insA)}

    in_a = BASE_A <= TARGET < BASE_A + len(fwA)
    in_b = BASE_B <= TARGET < BASE_B + len(fwB)
    check("静态: 0x3F5CD 不在 A 固件镜像区间", not in_a)
    check("静态: 0x3F5CD 不在 B 固件镜像区间", not in_b)
    static_info("segments",
                "A 段 %d 指令 @[0x%06X,0x%06X)；B 段 %d 指令 @[0x%06X,0x%06X)。"
                % (len(insA), BASE_A, BASE_A + len(fwA), len(insB), BASE_B,
                   BASE_B + len(fwB)))

    # ---- 5 个候选站点静态还原 ----
    cand_out = []
    for pc in CANDIDATES:
        i = idxA.get(pc)
        check("静态: 候选站点 0x%06X 存在于 A 段译码流" % pc, i is not None)
        if i is None:
            continue
        e = insA[i]
        check("静态: 候选站点 0x%06X 为 stb 存储" % pc, e["mn"] == "stb",
              "mn=%s" % e["mn"])
        lo, hi, pl, ep, prev_ep = func_bounds(insA, i)
        kind, detail = recover_src_kind(insA, i, e["v"].get("ri"))
        slots = func_slots(insA, lo, hi)
        payload_ref = PAYLOAD in slots
        tgt_read = self_reads_target(insA, lo, hi)

        callers = []
        for x in insA:
            if x["mn"] in ("call", "call:d") and "rel12" in x["v"]:
                t = rel_target(x["pc"], x["v"])
                if t == lo:
                    callers.append({"pc": "0x%06X" % x["pc"],
                                    "kind": "rel12_call"})
        ldi_refs = ["0x%06X" % x["pc"] for x in insA
                    if imm_of(x["v"]) == lo]
        rawA = ["0x%06X" % x for x in raw_ptr_hits(fwA, BASE_A, lo)]
        rawB = ["0x%06X" % x for x in raw_ptr_hits(fwB, BASE_B, lo)]

        role, verdict = classify(kind, payload_ref, tgt_read, slots)
        rec = {
            "pc": "0x%06X" % pc,
            "seg": "A",
            "mn": e["mn"],
            "src": "r%s" % e["v"].get("ri"),
            "base_reg": "r%s" % e["v"].get("rj"),
            "src_kind": kind,
            "src_detail": detail,
            "func": "0x%06X" % lo,
            "func_end": "0x%06X" % hi,
            "prev_epilogue": ("0x%06X" % prev_ep) if prev_ep else None,
            "prologue": pl,
            "epilogue": ep,
            "low_ram_slots": ["0x%05X" % s for s in slots],
            "payload_ref_0x3F4C8": payload_ref,
            "self_read_target": ("0x%06X" % tgt_read) if tgt_read else None,
            "direct_callers": callers,
            "ldi_entry_refs": ldi_refs,
            "rawptr_A": rawA,
            "rawptr_B": rawB,
            "role": role,
            "verdict": verdict,
        }
        cand_out.append(rec)
        static_info("candidate",
                    "0x%06X func=0x%06X..0x%06X src=%s(%s) slots=%s role=%s"
                    % (pc, lo, hi, rec["src"], kind,
                       [hex(s) for s in slots], role))
        info("caller", "0x%06X 入口 0x%06X：直接 call=%s；ldi 载入入口=%s；"
             "ROM 指针 A=%s B=%s"
             % (pc, lo, callers, ldi_refs, rawA, rawB))

    # ---- TX 读者链锚点函数归属 ----
    anchor_out = []
    for pc in READER_ANCHORS:
        i = idxA.get(pc)
        if i is None:
            anchor_out.append({"pc": "0x%06X" % pc, "func": None})
            continue
        lo, hi, pl, ep, prev_ep = func_bounds(insA, i)
        slots = func_slots(insA, lo, hi)
        anchor_out.append({
            "pc": "0x%06X" % pc, "func": "0x%06X" % lo,
            "func_end": "0x%06X" % hi,
            "prev_epilogue": ("0x%06X" % prev_ep) if prev_ep else None,
            "prologue": pl, "epilogue": ep,
            "low_ram_slots": ["0x%05X" % s for s in slots]})
        static_info("reader_anchor",
                    "读者站点 0x%06X 位于函数 [0x%06X..0x%06X]" % (pc, lo, hi))

    cand_entries = {c["func"] for c in cand_out}
    anchor_entries = {a["func"] for a in anchor_out if a["func"]}
    check("静态: 候选函数入口与 TX 读者链函数入口无同名交集",
          cand_entries.isdisjoint(anchor_entries),
          "cand=%s anchor=%s" % (sorted(cand_entries), sorted(anchor_entries)))

    # ---- 双向直接调用相交性 ----
    def direct_calls(lo, hi):
        out = []
        for x in insA:
            if lo <= x["pc"] <= hi and x["mn"] in ("call", "call:d") \
                    and "rel12" in x["v"]:
                t = rel_target(x["pc"], x["v"])
                out.append(("0x%06X" % x["pc"], "0x%06X" % t))
        return out

    cross = []
    for c in cand_out:
        lo, hi = int(c["func"], 16), int(c["func_end"], 16)
        for pc, t in direct_calls(lo, hi):
            if int(t, 16) in anchor_entries:
                cross.append({"side": "cand->anchor", "from": pc, "to": t})
    for a in anchor_out:
        if not a["func"]:
            continue
        lo, hi = int(a["func"], 16), int(a["func_end"], 16)
        for pc, t in direct_calls(lo, hi):
            if int(t, 16) in cand_entries:
                cross.append({"side": "anchor->cand", "from": pc, "to": t})
    check("静态: 候选例程与 TX 读者链之间无相对 call 直接相交",
          len(cross) == 0, "cross=%s" % cross)

    # ---- 既有工件/快照回放：动态 PC 命中 ----
    targets = set(CANDIDATES)
    for c in cand_out:
        targets.add(int(c["func"], 16))
    dynamic = {("0x%06X" % t): [] for t in targets}
    mention = {("0x%06X" % t): [] for t in targets}

    def walk_json(o, src):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in WATCH_KEYS and isinstance(v, str) and \
                        re.fullmatch(r"0x[0-9A-Fa-f]+", v):
                    iv = int(v, 16)
                    if iv in targets:
                        dynamic["0x%06X" % iv].append([src, k, v])
                elif isinstance(v, str) and re.fullmatch(r"0x[0-9A-Fa-f]+", v):
                    iv = int(v, 16)
                    if iv in targets:
                        mention["0x%06X" % iv].append([src, k, v])
                else:
                    walk_json(v, src)
        elif isinstance(o, list):
            for x in o:
                walk_json(x, src)

    my_artifact = os.path.join(ART, "r41_3f5cd_candidates.json")
    for p in glob.glob(os.path.join(ART_ROOT, "**", "*.json"),
                       recursive=True):
        if os.path.abspath(p) == os.path.abspath(my_artifact):
            continue
        bn = os.path.basename(p)
        try:
            d = json.load(open(p, encoding="utf-8"))
        except Exception:
            continue
        walk_json(d, bn)

    # ctx 快照 JSON：pc/stop_pc 为单步整数快照（非 watch 事件）
    for p in glob.glob(os.path.join(WORK, "ctx_*.json")):
        bn = os.path.basename(p)
        try:
            d = json.load(open(p, encoding="utf-8"))
        except Exception:
            continue
        for k in ("pc", "stop_pc"):
            v = d.get(k)
            if isinstance(v, int) and v in targets:
                dynamic["0x%06X" % v].append([bn, k, "0x%06X" % v])

    # 文本日志：仅作静态/旁证扫描，不视为 watch_pc 事件
    for p in glob.glob(os.path.join(WORK, "gate_*.log")) + \
            glob.glob(os.path.join(WORK, "ctx_*.log")):
        bn = os.path.basename(p)
        try:
            txt = open(p, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        for m in HEX_RE.finditer(txt):
            iv = int(m.group(1), 16)
            if iv in targets:
                mention["0x%06X" % iv].append([bn, "log", m.group(0)])

    dyn_total = sum(len(v) for v in dynamic.values())
    check("回放: 既有工件/快照中候选站点或函数入口无动态 PC 命中",
          dyn_total == 0, "dynamic_hits=%d" % dyn_total)
    mention_total = sum(len(v) for v in mention.values())
    static_info("replay",
                "工件 JSON/watch_pc/insn_pc 与 ctx 快照 pc 的动态命中 n=%d；"
                "其余静态字段/日志中的站点提及 n=%d（静态普查引用，非执行事件）。"
                % (dyn_total, mention_total))

    # ---- R37 回放复核：0x4184F=06 读者链锚点 ----
    r37 = json.load(open(R37_JSON, encoding="utf-8"))
    writes = r37["live_run"]["writes"]
    rec4f = [w for w in writes if w["addr"] == "0x04184F"]
    var4f = [w for w in rec4f if not w["same"]]
    check("回放: R37 工件 0x4184F 共 4 笔写记录", len(rec4f) == 4,
          "n=%d" % len(rec4f))
    check("回放: 0x4184F 变值写仅 1 笔且 new=06",
          len(var4f) == 1 and var4f[0]["new"] == "06",
          "var=%s" % json.dumps(var4f, ensure_ascii=False))
    check("回放: 0x4184F 变值写 watch_pc=0x0ACF2A",
          len(var4f) == 1 and var4f[0]["watch_pc"] == "0x000ACF2A",
          "watch_pc=%s" % (var4f[0]["watch_pc"] if var4f else None))

    # ---- 工件 ----
    def trunc(seq, n=50):
        return seq[:n], len(seq)

    cand_out, cand_total = trunc(cand_out)
    out = {
        "meta": {
            "probe": "probe_r41_3f5cd_candidates.py",
            "round": "41-A",
            "fw_a": os.path.basename(FWA), "base_a": BASE_A,
            "fw_b": os.path.basename(FWB), "base_b": BASE_B,
            "qemu_runs": 0,
            "target": "0x%06X" % TARGET,
            "payload": "0x%06X" % PAYLOAD,
            "boundary": "只读静态反汇编 + 既有工件/快照回放；不新起受控实跑（R40 "
                        "1 例 15M 步窗口未见 0x3F5CD 变值写）。诊断激励下观测，"
                        "不等同自然启动/真机时序；未刷写机身固件。",
        },
        "static": {
            "target_in_firmware": {"in_a": in_a, "in_b": in_b},
            "candidates": cand_out, "candidates_total": cand_total,
            "reader_anchors": anchor_out,
            "cand_entries": sorted(cand_entries),
            "anchor_entries": sorted(anchor_entries),
            "cross_direct_calls": cross,
        },
        "replay": {
            "dynamic_hits": dynamic,
            "static_mentions": mention,
            "dynamic_hits_total": dyn_total,
            "static_mentions_total": mention_total,
            "note": "保留工件不含逐步指令 trace（R31 keep_trace=False）；ctx_*.raw "
                    "为 RAM 快照、ctx_*.json 为单步 pc/寄存器快照；watch 事件仅含 "
                    "watch_pc/insn_pc。",
        },
        "conclusion": {
            "payload_extract": [c["pc"] for c in cand_out
                                if c["role"] == "payload_byte_to_length"],
            "read_modify_write": [c["pc"] for c in cand_out
                                  if c["role"] == "read_modify_write"],
            "computed_arith": [c["pc"] for c in cand_out
                               if c["role"] == "computed_arith"],
            "chain_intersection": "候选例程与 TX 读者链（0xACE44/0xACE7C/"
                                  "0xACF22/0xACF26/0xACF2A/0xACFB0）静态上既无同函数 "
                                  "入口交集，也无相对 call 直接相交；两侧经共享低 RAM "
                                  "字段 0x3F5CD/0x3F4C8 间接相连（RX 写字段 → TX 读字段）。",
            "unresolved": [
                "三个 loaded 站点中哪一个在 cmd 0x20（或其它变长命令）下实际把 "
                "0x3F5CD 置成 06：静态不可判定，既有 trace 未命中。",
                "0x89CF2/0x89E6E/0x89F0A/0x8AEB4 经哪张调度表/向量/回调槽间接进入（R38 "
                "已记 TX 簇入口直接 call=0、ROM 指针=0）。",
                "0x8859E 计算差值的原始来源字段（0x3F7C8 族）语义未还原。",
                "寄存器间接、基址不可回收的写站点仍未覆盖，本清单为下界。"],
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r41_3f5cd_candidates.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    sys.exit(main())
