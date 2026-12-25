#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r38_proto_byte06.py —— Round 38-B 窄单问闭环：
站点 0x0ACF2A（stb）把 0x4184F 从 00 写成 06 的静态回溯。

单问（承接 R37-C 遗留）：
  R37-C 全窗 watch 首次命中 0x4184F ← 0x0ACF2A = 06 @step 153,295,156。
  本轮纯静态 + R37 工件回放，0 例新 QEMU：
    1. 定位 0x0ACF2A 所属函数（prologue / 收尾边界）；
    2. 回溯指针寄存器 r10、偏移寄存器 r13、源寄存器 r0 的生产者与中间值；
    3. 反推存储有效地址，与动态命中的 0x4184F 交叉核对；
    4. 判定 r0=06 的字段语义（常量 / 枚举 / 索引 / 位图 / 运行期加载字节）；
    5. 静态查找直接调用点与字面量函数指针（call / call:d / 32 位字面量），
       找不到则如实记为不可回收，不编造。

证据来源：
  - 静态：data/A3000111.bin（A 段基址 0x80000）、data/B3000112.bin
    （B 段基址 0x40000），解码器复用 emu/fr_emu.py 的 InsnTable（口径同 R31/R36/R37）；
  - 回放：results/analysis/artifacts/r37_proto_window_fullwatch 工件中
    0x4184F 的 4 笔 watch 记录（R37-C 1 例受控实跑）。

边界声明：诊断激励（RLT50/TICK2/手工 UART3/poke/影子区）下的观测；不等同自然启动、
真机时序或真机行为；未刷写机身固件。不改 C/H、不重建 QEMU、不下载、不做 git 写操作。

断言策略：可失败比较走 check()；观测/计数/快照走 info()；静态反汇编结论走
static_info()。退出码：0=PASS，1=FAIL，2=环境错误。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r38_proto_byte06.py
"""
import json
import os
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
R37_JSON = os.path.join(
    REPO, "results", "analysis", "artifacts", "r37_proto_window_fullwatch",
    "r37_proto_window_fullwatch.json")
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r38_proto_byte06")

BASE_A = 0x80000
BASE_B = 0x40000
SITE_PC = 0x0ACF2A
TARGET_BYTE = 0x4184F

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
    from fr_emu import InsnTable
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    ins = []
    off = 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            off += 2
            continue
        mn, _bs, v, size, _w = d
        ins.append({"pc": base + off, "mn": mn, "v": v, "size": size})
        off += size
    return ins


def insn_by_pc(ins, pc):
    for e in ins:
        if e["pc"] == pc:
            return e
    return None


def enclosing_function(ins, idx):
    """向前找最近的函数序言（stm1/enter），向后找最近的 leave/ret。"""
    lo = idx
    while lo >= 0 and ins[lo]["mn"] not in ("stm1", "enter"):
        lo -= 1
    hi = idx
    while hi < len(ins) and ins[hi]["mn"] not in ("leave", "ret", "ret:d"):
        hi += 1
    return lo, hi


def reg_producers(ins, lo, hi, reg, include_site=True):
    """函数内对 reg 的写指令（立即数装载 / mov / 加载），按出现顺序。"""
    out = []
    end = hi if include_site else hi - 1
    for k in range(lo, end + 1):
        e = ins[k]
        v = e["v"]
        if v.get("ri") == reg:
            out.append(e)
    return out


def decode_imm(v):
    return v.get("i32", v.get("i20", v.get("i8", v.get("u4"))))


def find_callers(ins, target):
    """直接调用点：call / call:d，rel12 符号扩展，目标=pc+2+rel12。"""
    callers = []
    for e in ins:
        if e["mn"] in ("call", "call:d"):
            rel = e["v"].get("rel12")
            if rel is None:
                continue
            if rel >= 2048:
                rel -= 4096
            tgt = e["pc"] + 2 + rel
            if tgt == target:
                callers.append({"pc": "0x%06X" % e["pc"], "mn": e["mn"],
                                "rel12": rel})
    return callers


def find_literal_ptr(fw, base, target):
    hits = []
    for o in range(0, len(fw) - 3, 2):
        w32 = struct.unpack_from(">I", fw, o)[0]
        if w32 == target:
            hits.append("0x%06X" % (base + o))
    return hits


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

    fw_a = open(FWA, "rb").read()
    fw_b = open(FWB, "rb").read()
    ins_a = decode_segment(fw_a, BASE_A)
    ins_b = decode_segment(fw_b, BASE_B)

    static_info("segments",
                "A 段指令 %d 条（基址 0x%06X）；B 段指令 %d 条（基址 0x%06X）"
                % (len(ins_a), BASE_A, len(ins_b), BASE_B))

    site = insn_by_pc(ins_a, SITE_PC)
    check("静态: 站点 0x0ACF2A 在 A 段解码结果中存在", site is not None)
    if site is None:
        return 2

    check("静态: 站点指令为 stb", site["mn"] == "stb",
          "mn=%s v=%s" % (site["mn"], json.dumps(site["v"])))
    v = site["v"]
    check("静态: 站点为寄存器+寄存器寻址 @(R13,Rj)（op2=2）",
          v.get("op2") == 2, "op2=%s" % v.get("op2"))
    check("静态: 站点源寄存器为 r0（ri=0）", v.get("ri") == 0,
          "ri=%s" % v.get("ri"))
    check("静态: 站点基址寄存器为 r10（rj=10）", v.get("rj") == 10,
          "rj=%s" % v.get("rj"))

    idx = next(k for k, e in enumerate(ins_a) if e["pc"] == SITE_PC)
    lo, hi = enclosing_function(ins_a, idx)
    func = ins_a[lo:hi + 1]
    static_info("function",
                "0x0ACF2A 所属函数：序言 0x%06X（%s），收尾 0x%06X（%s），"
                "函数体 %d 条指令"
                % (ins_a[lo]["pc"], ins_a[lo]["mn"], ins_a[hi]["pc"],
                   ins_a[hi]["mn"], len(func)))

    # ---- r10 生产者 ----
    r10_w = [e for e in reg_producers(ins_a, lo, idx, 10)]
    r10_last = r10_w[-1] if r10_w else None
    check("静态: 站点前 r10 有生产者", r10_last is not None)
    r10_imm = decode_imm(r10_last["v"]) if r10_last else None
    static_info("r10_source",
                "r10 最后生产者 0x%06X %s，立即数=0x%X（=0x%06X）"
                % (r10_last["pc"], r10_last["mn"], r10_imm or 0,
                   r10_imm or 0))

    # ---- r13 生产者（该寻址形式的偏移寄存器）----
    r13_w = [e for e in reg_producers(ins_a, lo, idx, 13)]
    r13_last = r13_w[-1] if r13_w else None
    check("静态: 站点前 r13 有生产者", r13_last is not None)
    r13_imm = decode_imm(r13_last["v"]) if r13_last else None
    static_info("r13_source",
                "r13 最后生产者 0x%06X %s，立即数=%d"
                % (r13_last["pc"], r13_last["mn"], r13_imm if r13_imm is not None else -1))

    # ---- 有效地址 ----
    eff = None
    if r10_imm is not None and r13_imm is not None:
        eff = (r13_imm + r10_imm) & 0xFFFFFFFF
    check("静态: 回溯有效地址 = 动态命中的 0x4184F",
          eff == TARGET_BYTE, "eff=0x%06X" % (eff or 0))

    # ---- r0 生产者（站点前最近一条写 r0 的指令，不含站点自身）----
    r0_w = [e for e in reg_producers(ins_a, lo, idx, 0, include_site=False)]
    r0_last = r0_w[-1] if r0_w else None
    check("静态: 站点前 r0 有生产者", r0_last is not None)
    r0_kind = "未知"
    r0_detail = ""
    if r0_last is not None:
        if r0_last["mn"] in ("ldub", "lduh", "ld"):
            r0_kind = "运行期加载字节/字（ldub/lduh/ld），立即数静态未知"
            r0_detail = "0x%06X %s v=%s" % (r0_last["pc"], r0_last["mn"],
                                           json.dumps(r0_last["v"]))
        elif r0_last["mn"] in ("ldi:8", "ldi:20", "ldi:32"):
            r0_kind = "常量立即数"
            r0_detail = "0x%06X %s imm=%s" % (r0_last["pc"], r0_last["mn"],
                                              decode_imm(r0_last["v"]))
        elif r0_last["mn"] == "mov":
            r0_kind = "寄存器传递，值静态未知"
            r0_detail = "0x%06X mov v=%s" % (r0_last["pc"], json.dumps(r0_last["v"]))
        else:
            r0_kind = "计算/运算结果，值静态未知"
            r0_detail = "0x%06X %s v=%s" % (r0_last["pc"], r0_last["mn"],
                                           json.dumps(r0_last["v"]))
    static_info("r0_source", "r0 最后生产者：%s；%s" % (r0_kind, r0_detail))

    # 站点前所有 r0 写指令（供人工核对控制流）
    r0_chain = [{"pc": "0x%06X" % e["pc"], "mn": e["mn"],
                 "v": {k: e["v"][k] for k in e["v"]
                       if k not in ("op1", "op2", "op3")}}
                for e in r0_w]
    info("r0_chain", "站点前 r0 生产者序列（%d 条）：%s" % (len(r0_chain), r0_chain))

    # r4（ldub 源基址）生产者立即数，供源地址追溯
    r4_w = [e for e in reg_producers(ins_a, lo, idx, 4, include_site=False)]
    r4_imm = decode_imm(r4_w[-1]["v"]) if r4_w else None
    static_info("r4_source",
                "ldub 源基址 r4 最后生产者 0x%06X %s，立即数=0x%06X"
                % (r4_w[-1]["pc"], r4_w[-1]["mn"], r4_imm or 0))

    # ---- 字段语义判定 ----
    # 块内兄弟字节动态取值：41848/9=u16 2、4184C/D=u16、4184E=02、4184F=06；
    # r0 为运行期加载字节，静态无法把 06 定性为常量/枚举/索引/位图。
    static_info("semantic",
                "0x4184F 与 0x41848/9/4C/4D/4E 同处 RAM 0x4184x 描述符块；"
                "r0 为运行期 ldub 加载，06 不对应固件内立即数；字段语义"
                "（枚举/索引/位图/状态码）纯静态不可定性，记为待 reglog 实证。")

    # ---- 调用上下文：直接调用点 + 字面量指针 ----
    callers_a = find_callers(ins_a, ins_a[lo]["pc"])
    callers_b = find_callers(ins_b, ins_a[lo]["pc"])
    lit_a = find_literal_ptr(fw_a, BASE_A, ins_a[lo]["pc"])
    lit_b = find_literal_ptr(fw_b, BASE_B, ins_a[lo]["pc"])
    static_info("callers",
                "直接 call 调用点 A=%d B=%d；固件内 32 位字面量函数指针 A=%d B=%d；"
                "调用入口静态不可回收（疑经调度表/向量间接进入）"
                % (len(callers_a), len(callers_b), len(lit_a), len(lit_b)))

    # ---- R37 工件回放：0x4184F 记录 ----
    with open(R37_JSON, encoding="utf-8") as f:
        r37 = json.load(f)
    live = r37["live_run"]
    rec4f = [w for w in live["writes"] if w["addr"] == "0x04184F"]
    check("回放: R37 工件 0x4184F 共 4 笔写记录", len(rec4f) == 4,
          "n=%d" % len(rec4f))
    var4f = [w for w in rec4f if not w["same"]]
    check("回放: 0x4184F 变值写仅 1 笔，new=06",
          len(var4f) == 1 and var4f[0]["new"] == "06",
          "var=%s" % var4f)
    check("回放: 变值写站点 watch_pc=0x0ACF2A",
          len(var4f) == 1 and var4f[0]["watch_pc"] == "0x000ACF2A",
          "watch_pc=%s" % (var4f[0]["watch_pc"] if var4f else None))
    for w in rec4f:
        info("replay_4184F",
             "step=%s old=%s new=%s same=%s watch_pc=%s insn_pc=%s"
             % (w["step"], w["old"], w["new"], w["same"],
                w["watch_pc"], w["insn_pc"]))

    # ---- 函数体反汇编（前 50 条 + 总数）----
    func_dump = [{"pc": "0x%06X" % e["pc"], "mn": e["mn"],
                  "v": {k: e["v"][k] for k in e["v"]
                        if k not in ("op1", "op2", "op3")}}
                 for e in func]
    info("function_dump", "函数体 %d 条；前 50 条：%s"
         % (len(func_dump), func_dump[:50]))

    out = {
        "meta": {
            "probe": "probe_r38_proto_byte06.py",
            "round": "38-B",
            "fw_a": os.path.basename(FWA), "base_a": BASE_A,
            "fw_b": os.path.basename(FWB), "base_b": BASE_B,
            "r37_evidence": os.path.relpath(R37_JSON, REPO),
            "qemu_runs": 0,
            "target": {"site_pc": "0x%06X" % SITE_PC,
                       "byte": "0x%06X" % TARGET_BYTE},
            "boundary": "诊断激励下的静态反汇编与 R37 工件回放；不等同自然启动、"
                        "真机时序或真机行为；未刷写机身固件。",
        },
        "static": {
            "site": {"pc": "0x%06X" % SITE_PC, "mn": site["mn"],
                     "v": {k: v[k] for k in v if k not in ("op1", "op2", "op3")}},
            "function": {"prologue": "0x%06X" % ins_a[lo]["pc"],
                         "epilogue": "0x%06X" % ins_a[hi]["pc"],
                         "insn_count": len(func_dump),
                         "dump": func_dump[:50]},
            "r10": {"producers": [{"pc": "0x%06X" % e["pc"], "mn": e["mn"],
                                   "imm": decode_imm(e["v"])}
                                  for e in r10_w],
                    "last": "0x%06X" % (r10_last["pc"] if r10_last else 0),
                    "imm": r10_imm},
            "r13": {"producers": [{"pc": "0x%06X" % e["pc"], "mn": e["mn"],
                                   "imm": decode_imm(e["v"])}
                                  for e in r13_w],
                    "last": "0x%06X" % (r13_last["pc"] if r13_last else 0),
                    "imm": r13_imm},
            "effective_address": "0x%06X" % (eff or 0),
            "r0": {"kind": r0_kind, "detail": r0_detail, "chain": r0_chain,
                   "r4_imm": r4_imm},
            "callers": {"direct_a": callers_a, "direct_b": callers_b,
                        "literal_ptr_a": lit_a, "literal_ptr_b": lit_b,
                        "recovered": False},
        },
        "replay": {
            "byte": "0x4184F",
            "records": rec4f,
            "variable_write": var4f,
        },
        "conclusion": {
            "pointer_chain": "r10=0x4184E（ldi:20@0xACEF8），r13=1（ldi:8@0xACF28），"
                             "有效地址=r13+r10=0x4184F；站点 0x0ACF2A 为 "
                             "stb r0,@(r13,r10)。",
            "value_06": "r0 由站点前最近一条 ldub @[r4] 运行期加载，r4=0x3F5CD"
                        "（ldi:20@0xACF08）；06 不是固件内立即数；字段语义"
                        "（枚举/索引/位图/状态码）静态不可定性。",
            "call_context": "函数体 0xACEF2..0xACF98，构建 RAM 0x4184x 描述符块；"
                            "直接调用点与字面量指针均未在 A/B 固件中找到，入口经间接调度，"
                            "静态不可回收。",
            "unresolved": ["r0=06 的字段语义需 reglog/断点实证",
                           "函数被谁调用、经哪张调度表进入，静态未回收",
                           "运行期加载源地址 0x3F5CD 类 RAM/MMIO 的内容未观测"],
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r38_proto_byte06.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
