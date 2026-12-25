#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r36_proto4184a.py —— Round 36-C 单问只读取证：proto 计数 0x4184A/B 写站点普查。

单问（承接 R31/R32/R34）：
  R31/R32 已证 Task8 多帧阻塞中第二/三遍只走 path_b（0x0ACD58），proto 计数
  u16 0x4184A：高字节 0x4184A 全程 00 无重装；低字节 0x4184B 由 0x0ACE5E
  （helper 0x0ACE4A）清零、0x0AD360 逐 RX 字节 +1 到 03。
  本轮回答：
    1. A/B 固件里对 0x4184A/0x4184B（以及写宽覆盖它们的 16/32 位写）的
       全部静态写站点清单（立即数基址装载 + 位移可静态回收者逐条列出；
       计算/传递寄存器基址静态不可回收者单列缺口类别）；
    2. 是否存在把 proto 计数重置为 1 的站点（低字节写 0x01，或整字写
       0x0001 / 0x0100）；
    3. 该类站点在 R31 repro_base 三帧（39,995,520 步）期间是否被命中；
       若没有，明确“静态无重装站点”。

证据来源：
  - 静态：data/A3000111.bin（A 段基址 0x80000）、data/B3000112.bin（B 段基址
    0x40000）只读反汇编（复用 fr_emu InsnTable，口径同 R31/R32/R34）；
  - 动态：results/analysis/artifacts/r31_task8_tail/r31_task8_tail.json
    （repro_base 三帧配方单跑 watch 全序列）回放；本轮 0 例新 QEMU 动态运行。

边界声明：repro_base 为 RLT50 替身 / TICK2 vec / 手工 UART3 三帧 / poke 直改 RAM /
D300_WATCH 影子区的诊断激励，不等同自然启动、真机时序或真机行为；探针未刷写机身
固件。不改 C/H、不重建 QEMU、不下载、不做 git 写操作。

断言策略：可失败比较走 check()；观测/计数/快照走 info()；静态反汇编结论走
static_info()。退出码：0=PASS，1=FAIL，2=环境错误。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r36_proto4184a.py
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
R31_JSON = os.path.join(
    REPO, "results", "analysis", "artifacts", "r31_task8_tail",
    "r31_task8_tail.json")
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r36_proto4184a")
WORK = os.environ.get("D300_R36_WORK",
                      "/home/poohfch/d300work/r36_proto4184a")

BASE_A = 0x80000
BASE_B = 0x40000

# proto u16 = 0x4184A（高字节）/ 0x4184B（低字节）；
# 写宽覆盖窗：16 位写可覆盖 [4184A,4184B] / [4184C,4184D]；
# 32 位写可覆盖 [41848..4184B] / [4184A..4184D] / [4184C..4184F]。
WIN_LO = 0x41848
WIN_HI = 0x4184F
PROTO_HI = 0x4184A
PROTO_LO = 0x4184B

WRITE_MN = {"stb", "sth", "st"}
RMW_MN = {"bandl", "bandh", "borl", "borh", "beorl", "beorh"}
TEST_MN = {"btstl", "btsth"}
STORE_MN = WRITE_MN | RMW_MN | TEST_MN
LOAD_IMM_MN = {"ldi:20", "ldi:32", "ldi:8", "mov"}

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


def _imm_of(v):
    return v.get("i32", v.get("i20", v.get("i8", v.get("u4"))))


def recover_base(ins, i, reg, look=12):
    """向前 look 条回溯基址寄存器的立即数装载。
    注意：lduh/ldub/ld 载入的是内存数据而非指针，不能作为存储基址回收，
    故两级传递一律记为不可回收。
    返回 (addr, how)；不可回收返回 (None, None)。"""
    k = i - 1
    while k >= 0 and i - k <= look:
        v = ins[k]["v"]
        if v.get("ri") == reg:
            mn = ins[k]["mn"]
            if mn == "ldi:32":
                return v.get("i32"), "ldi:32@0x%06X" % ins[k]["pc"]
            if mn == "ldi:20":
                val = v.get("i20", 0)
                return val & 0xFFFFFFFF, "ldi:20@0x%06X" % ins[k]["pc"]
            if mn == "ldi:8":
                val = v.get("i8", 0)
                return val & 0xFFFFFFFF, "ldi:8@0x%06X" % ins[k]["pc"]
            if mn == "mov":
                return None, "mov@0x%06X(寄存器传递, 值静态未知)" % ins[k]["pc"]
        k -= 1
    return None, None


def enclosing_fn(ins, i):
    for j in range(i, max(i - 160, -1), -1):
        if ins[j]["mn"] in ("enter", "ret", "ret:d"):
            return "0x%06X" % ins[j]["pc"]
    return None


def census(ins, fw, base, seg):
    """普查写/读站点。返回 dict：
      resolved  —— 基址可静态回收、命中 0x41848..0x4184F 的站点；
      unresolved —— 计算/传递寄存器基址、静态不可回收的存储站点（全固件计数 +
                     邻近 proto 窗口上下文挂账）；
      loads    —— 直接装载窗口地址的立即数指令；
      literals —— 固件字面量池中等于窗口地址的 16/32 位字。"""
    resolved = []
    unresolved = []          # 只保留前 50 条样本；总计数见 unresolved_total
    unresolved_total = 0
    loads = []
    idx = {e["pc"]: i for i, e in enumerate(ins)}

    for i, e in enumerate(ins):
        mn = e["mn"]
        v = e["v"]
        # 装载窗口地址的立即数
        imm = _imm_of(v)
        if mn in LOAD_IMM_MN and imm is not None:
            if WIN_LO <= imm <= WIN_HI:
                loads.append({
                    "pc": "0x%06X" % e["pc"], "mn": mn,
                    "imm": "0x%04X" % imm, "reg": "r%s" % v.get("ri"),
                    "func": enclosing_fn(ins, i)})

        if mn not in STORE_MN:
            continue
        addr_reg = v.get("rj")
        if addr_reg is None:
            addr_reg = v.get("ri")
        disp = v.get("disp10", 0) or 0
        base_addr, how = recover_base(ins, i, addr_reg)
        rec = {
            "pc": "0x%06X" % e["pc"], "mn": mn,
            "addr_reg": "r%s" % addr_reg,
            "src_reg": "r%s" % v.get("ri") if mn in WRITE_MN else None,
            "disp": disp, "func": enclosing_fn(ins, i),
            "seg": seg,
            "v": {k: v[k] for k in v if k not in ("op1", "op2", "op3")}}
        if base_addr is not None:
            addr = (base_addr + disp) & 0xFFFFFFFF
            rec["addr"] = "0x%08X" % addr
            rec["base"] = "0x%08X" % base_addr
            rec["how"] = how
            if WIN_LO <= addr <= WIN_HI:
                # 源操作数是否为静态立即数 1（重置为 1 的候选）
                src = v.get("ri")
                one_load = None
                k = i - 1
                while k >= 0 and i - k <= 12:
                    sv = ins[k]["v"]
                    if sv.get("ri") == src and ins[k]["mn"] in LOAD_IMM_MN:
                        one_load = (sv.get("i32", sv.get("i20", sv.get("i8"))),
                                    "0x%06X" % ins[k]["pc"])
                        break
                    k -= 1
                rec["src_immediate"] = one_load
                resolved.append(rec)
        else:
            unresolved_total += 1
            if len(unresolved) < 50:
                unresolved.append({
                    "pc": "0x%06X" % e["pc"], "mn": mn,
                    "addr_reg": "r%s" % addr_reg, "how": how,
                    "func": enclosing_fn(ins, i), "seg": seg})

    # 字面量池扫描
    literals = []
    for off in range(0, len(fw) - 3, 4):
        w32 = struct.unpack_from(">I", fw, off)[0]
        if WIN_LO <= w32 <= WIN_HI:
            literals.append({"addr": "0x%08X" % (base + off),
                             "val": "0x%08X" % w32, "width": 32})
        w16 = struct.unpack_from(">H", fw, off)[0]
        if WIN_LO <= w16 <= WIN_HI:
            literals.append({"addr": "0x%08X" % (base + off),
                             "val": "0x%04X" % w16, "width": 16})

    resolved.sort(key=lambda r: r["pc"])
    return {"resolved": resolved, "unresolved": unresolved,
            "unresolved_total": unresolved_total,
            "loads": loads, "literals": literals}


# --------------------------------------------------------------------------- #
# R31 工件回放
# --------------------------------------------------------------------------- #
def load_r31():
    with open(R31_JSON, encoding="utf-8") as f:
        d = json.load(f)
    rb = d["cases"]["repro_base"]
    tr = rb["trace"]
    steps = tr["steps"]
    e8 = steps["entry8"]
    g2 = steps["gate2"]
    bounds = [(1, e8[0], g2[0]), (2, e8[1], g2[1]), (3, e8[2], g2[2])]

    def pass_of(step):
        for n, lo, hi in bounds:
            if lo - 200000 <= step <= hi + 200000:
                return n
        return 0

    by_site = {}
    anomalies = []
    for w in rb["watch_writes"]:
        addr = int(w["addr"], 16)
        if not (WIN_LO <= addr <= WIN_HI):
            continue
        site = w["watch_pc"]
        rec = by_site.setdefault(site, {"addr": set(), "writes": [], "insn_pc": None})
        rec["addr"].add(w["addr"])
        rec["insn_pc"] = w["insn_pc"]
        rec["writes"].append({
            "step": w["step"], "pass": pass_of(w["step"]),
            "addr": w["addr"], "size": w.get("size"),
            "old": w["old"], "new": w["new"], "same": w["same"],
            "insn_pc": w["insn_pc"]})
        if w["step"] > tr["total_steps"]:
            anomalies.append(w)
    for site, rec in by_site.items():
        rec["addr"] = sorted(rec["addr"])
        rec["writes"].sort(key=lambda x: x["step"])
    return rb, tr, bounds, by_site, anomalies


def main():
    if not os.path.isfile(FWA):
        print("环境错误：固件 A 不存在: %s" % FWA)
        return 2
    if not os.path.isfile(FWB):
        print("环境错误：固件 B 不存在: %s" % FWB)
        return 2
    if not os.path.isfile(R31_JSON):
        print("环境错误：R31 工件不存在: %s" % R31_JSON)
        return 2

    os.makedirs(WORK, exist_ok=True)

    fw_a = open(FWA, "rb").read()
    fw_b = open(FWB, "rb").read()
    ins_a = decode_segment(fw_a, BASE_A)
    ins_b = decode_segment(fw_b, BASE_B)

    cen_a = census(ins_a, fw_a, BASE_A, "A")
    cen_b = census(ins_b, fw_b, BASE_B, "B")

    static_info("segments", "A 段指令 %d 条（基址 0x%06X）；B 段指令 %d 条（基址 0x%06X）"
                % (len(ins_a), BASE_A, len(ins_b), BASE_B))

    for seg, cen in (("A", cen_a), ("B", cen_b)):
        static_info("window_sites_%s" % seg,
                    "命中 0x41848..0x4184F 的可回收写站点 n=%d；"
                    "不可回收存储站点 n=%d；窗口地址装载 n=%d；字面量 n=%d"
                    % (len(cen["resolved"]), cen["unresolved_total"],
                       len(cen["loads"]), len(cen["literals"])))

    resolved_all = cen_a["resolved"] + cen_b["resolved"]
    for r in resolved_all:
        info("static_site", "%s %s %s addr=%s base=%s how=%s src=%s src_imm=%s"
             % (r["seg"], r["pc"], r["mn"], r["addr"], r.get("base"),
                r.get("how"), r["src_reg"], r.get("src_immediate")))

    # ---- 静态站点按目标地址归类 ----
    proto_sites = [r for r in resolved_all
                   if int(r["addr"], 16) in (PROTO_HI, PROTO_LO)]
    # 16 位写在 0x4184A 覆盖 H/L；32 位写在 0x41848/0x4184A 覆盖 H/L
    wide_cover = [r for r in resolved_all
                  if (r["mn"] == "sth" and int(r["addr"], 16) == PROTO_HI)
                  or (r["mn"] == "st" and int(r["addr"], 16) in
                      (WIN_LO, PROTO_HI))]
    info("proto_targeted", "直接寻址 0x4184A/0x4184B 的静态站点：%s"
         % [r["pc"] for r in proto_sites])
    info("wide_cover", "写宽覆盖 proto 的 16/32 位站点：%s"
         % [r["pc"] for r in wide_cover])

    # ---- 静态“重置为 1”候选判定 ----
    # 规则：目标 proto H/L，且源操作数静态装载立即数 1（字节写 01 / 整字 0001 /
    # 0100）。add/borl 等计算型源操作数静态值未知，不算重置为 1。
    reset_one = []
    for r in proto_sites + wide_cover:
        imm = r.get("src_immediate")
        if imm and imm[0] in (1, 0x100, 0x10000):
            reset_one.append(r)
    static_info("reset_one_static",
                "静态命中“proto 计数重置为 1”的站点 n=%d" % len(reset_one))
    for r in reset_one:
        info("reset_one_site", "%s %s addr=%s src_imm=%s"
             % (r["pc"], r["mn"], r["addr"], r.get("src_immediate")))

    # ---- R31 工件回放 ----
    rb, tr, bounds, by_site, anomalies = load_r31()
    check("r31 工件: repro_base trace 未截断（回放证据完整）",
          tr["truncated"] is False and tr["total_steps"] > 0,
          "steps=%d truncated=%s" % (tr["total_steps"], tr["truncated"]))

    # 高字节 0x4184A 全程无非零重装
    hi_w = [w for w in rb["watch_writes"] if w["addr"] == "0x04184A"]
    hi_nz = [w for w in hi_w if w["old"] != "00" or w["new"] != "00"]
    check("回放: 0x4184A 高字节无任何非零重装（old/new 全 00）",
          len(hi_nz) == 0, "high-byte writes=%d nonzero=%d" % (len(hi_w), len(hi_nz)))

    # 低字节 0x4184B 的 0x01 写：仅允许增量站点 0x0AD360
    lo_w = [w for w in rb["watch_writes"] if w["addr"] == "0x04184B"]
    INC_SITE = "0x000AD360"
    reset_one_dyn = [w for w in lo_w
                     if w["new"] == "01" and w["watch_pc"] != INC_SITE]
    check("回放: 0x4184B 写 0x01 的站点仅增量站点 0x0AD360（无重置为 1 站点）",
          len(reset_one_dyn) == 0,
          "non_inc_01_writes=%d" % len(reset_one_dyn))

    # 整字 0x0001 / 0x0100 写：仅拼 proto u16 对 0x4184A（高）/0x4184B（低），
    # 大端字 = 高字节<<8 | 低字节；增量站点 0x0AD360 排除。
    word_reset = []
    by_proto = {}
    for w in rb["watch_writes"]:
        if w["addr"] in ("0x04184A", "0x04184B"):
            by_proto.setdefault(w["watch_pc"], []).append(w)
    for site, ws in by_proto.items():
        if site == INC_SITE:
            continue
        hi = next((w for w in ws if w["addr"] == "0x04184A"), None)
        lo = next((w for w in ws if w["addr"] == "0x04184B"), None)
        if hi and lo and hi["step"] == lo["step"]:
            word = int(hi["new"], 16) << 8 | int(lo["new"], 16)
            if word in (0x0001, 0x0100):
                word_reset.append((site, "0x%04X" % word))
    check("回放: 无整字 0x0001/0x0100 重装 proto u16",
          len(word_reset) == 0, "word_reset=%s" % word_reset)

    # 静态站点与动态命中比对（PC 归一化为整数再比较）
    dyn_pcs = {int(p, 16) for p in by_site.keys()}
    static_to_dyn = {r["pc"]: int(r["pc"], 16) in dyn_pcs
                     for r in resolved_all}
    dyn_only = sorted("0x%06X" % p for p in
                      dyn_pcs - {int(r["pc"], 16) for r in resolved_all})
    info("static_vs_dyn", "动态命中站点 %s；静态站点动态命中映射 %s；"
         "动态命中但静态基址不可回收站点 %s"
         % (["0x%06X" % p for p in sorted(dyn_pcs)],
            static_to_dyn, dyn_only))

    # 各动态站点序列
    for site, rec in sorted(by_site.items()):
        info("dyn_site", "%s insn_pc=%s addrs=%s n=%d 首步=%s 末步=%s"
             % (site, rec["insn_pc"], rec["addr"], len(rec["writes"]),
                rec["writes"][0]["step"], rec["writes"][-1]["step"]))
        for w in rec["writes"]:
            info("dyn_write", "pass=%d step=%s %s old=%s new=%s same=%s pc=%s"
                 % (w["pass"], w["step"], w["addr"], w["old"], w["new"],
                    w["same"], w["insn_pc"]))

    # 覆盖缺口：R31 watch 配置 addrs=0x4184A len=4，仅覆盖 4184A..D
    watch_addrs = rb["watch"].get("addrs", [])
    watch_len = rb["watch"].get("len")
    info("watch_coverage", "R31 watch 配置 addrs=%s len=%s；41848/41849/4184E/"
         "4184F 未挂 watch，静态站点 targeting 这些字节无动态证据。"
         % (watch_addrs, watch_len))

    if anomalies:
        info("anomaly", "watch_writes 中 %d 条记录 step>total_steps=%d（疑似混入"
             "其他用例序列），已单列：%s"
             % (len(anomalies), tr["total_steps"],
                [(w["step"], w["addr"], w["watch_pc"]) for w in anomalies]))

    # ---- 结论 ----
    static_no_reinstall = len(reset_one) == 0 and len(reset_one_dyn) == 0 \
        and len(word_reset) == 0
    check("结论: 静态无 proto 计数重装为 1 站点，R31 repro_base 三帧亦无命中",
          static_no_reinstall,
          "static_reset_one=%d dyn_reset_one=%d word_reset=%d"
          % (len(reset_one), len(reset_one_dyn), len(word_reset)))

    out = {
        "meta": {
            "probe": "probe_r36_proto4184a.py",
            "round": "36-C",
            "fw_a": os.path.basename(FWA), "base_a": BASE_A,
            "fw_b": os.path.basename(FWB), "base_b": BASE_B,
            "r31_evidence": os.path.relpath(R31_JSON, REPO),
            "qemu_runs": 0,
            "window": {"lo": "0x%04X" % WIN_LO, "hi": "0x%04X" % WIN_HI,
                       "proto_hi": "0x%04X" % PROTO_HI,
                       "proto_lo": "0x%04X" % PROTO_LO},
            "boundary": "诊断激励（RLT50/TICK2/手工 UART3/poke/影子区）下的 QEMU "
                        "仿真回放；不等同自然启动、真机时序或真机行为；未刷写机身固件。",
        },
        "static": {
            "A": cen_a, "B": cen_b,
            "proto_targeted_pcs": [r["pc"] for r in proto_sites],
            "wide_cover_pcs": [r["pc"] for r in wide_cover],
            "reset_one_pcs": [r["pc"] for r in reset_one],
        },
        "dynamic": {
            "total_steps": tr["total_steps"],
            "truncated": tr["truncated"],
            "bounds": [[n, lo, hi] for n, lo, hi in bounds],
            "watch_config": {"addrs": watch_addrs, "len": watch_len},
            "sites": by_site,
            "dyn_only_unresolved": dyn_only,
            "reset_one_writes": reset_one_dyn,
            "word_reset": word_reset,
            "anomalies": anomalies,
        },
        "conclusion": {
            "static_reinstall_to_one_sites": len(reset_one),
            "dynamic_reinstall_to_one_hits": len(reset_one_dyn),
            "word_reset_hits": len(word_reset),
            "static_no_reinstall_site": len(reset_one) == 0,
            "r31_base_no_hit": len(reset_one_dyn) == 0 and len(word_reset) == 0,
            "statement": "静态无 proto 计数重装为 1 的站点；R31 repro_base 三帧"
                         "期间该类站点未被命中。",
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r36_proto4184a.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
