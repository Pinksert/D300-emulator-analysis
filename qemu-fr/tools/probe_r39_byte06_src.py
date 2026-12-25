#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r39_byte06_src.py —— Round 39-B 窄单问闭环（承接 R38-B 遗留）。

三问（R38-B 已证 0x0ACF2A stb r0,@(r13,r10) 把 06 写入 0x4184F，
r0 来自 0x0ACF26 ldub r0,[r4]，r4=0x3F5CD）：
  1. 0x3F5CD 在内存地图里属哪块/哪个结构（静态定位 + 固件内对 0x3F5CD
     或其所在块基址的写者站点清单）；
  2. 值 06 从哪来（哪个指令/事件写它；枚举/状态码/计数/索引）；
  3. 0x4184F 写入 06 后谁读它、怎么用（读者清单/位测试）。

口径：静态反汇编 + R37-C/R38 工件回放 + R27/IPC 审计既有结论交叉核对；
本轮 0 例新 QEMU。诊断激励下观测，不等同自然启动/真机时序/真机行为；
未刷写机身固件；不改 C/H、不重建、不下载、不做 git 写操作。

断言策略：可失败比较走 check()；观测/计数/快照走 info()；静态反汇编结论
走 static_info()。退出码：0=PASS，1=FAIL，2=环境错误。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r39_byte06_src.py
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
R38_JSON = os.path.join(
    REPO, "results", "analysis", "artifacts", "r38_proto_byte06",
    "r38_proto_byte06.json")
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r39_byte06_src")

BASE_A = 0x80000
BASE_B = 0x40000
SRC = 0x3F5CD            # r4 在 0x0ACF08 装载，ldub 源字节
DST = 0x4184F            # 被写目标字节
DST_BASE = 0x4184E       # r10 在 0x0ACEF8 装载（cmd 号字节）
SRC_PC = 0x0ACF26        # ldub r0,[r4]
SITE_PC = 0x0ACF2A       # stb r0,@(r13,r10)
FUNC_LO, FUNC_HI = 0x0ACEF2, 0x0ACF98
LOW_LO, LOW_HI = 0x3F000, 0x3F9FF   # 低 RAM 抓样范围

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
# 静态解码（口径同 R31/R36/R37/R38）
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


def decode_imm(v):
    return v.get("i32", v.get("i20", v.get("i8", v.get("u4"))))


def find_literal_ptr(fw, base, target):
    hits = []
    for o in range(0, len(fw) - 3, 2):
        w32 = struct.unpack_from(">I", fw, o)[0]
        if w32 == target:
            hits.append("0x%06X" % (base + o))
    return hits


def imm_sites(ins, targets):
    """找出立即数等于 targets 的 ldi 站点。"""
    out = []
    for e in ins:
        imm = decode_imm(e["v"])
        if imm is not None and imm in targets:
            out.append(e)
    return out


def classify_reg_use(ins, idx, reg, window=6):
    """向前看 window 条，判断 reg 被装载后用于加载还是存储。"""
    for k in range(idx + 1, min(idx + 1 + window, len(ins))):
        v = ins[k]["v"]
        if v.get("rj") == reg or v.get("ri") == reg:
            if ins[k]["mn"] in ("ldub", "lduh", "ld", "ldub", "ldb"):
                return "read"
            if ins[k]["mn"] in ("stb", "sth", "st", "stb"):
                return "write"
    return "unknown"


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

    rng_a = (BASE_A, BASE_A + len(fw_a))
    rng_b = (BASE_B, BASE_B + len(fw_b))
    static_info("segments",
                "A 段 %d 指令 @[0x%06X,0x%06X)（%d 字节）；"
                "B 段 %d 指令 @[0x%06X,0x%06X)（%d 字节）"
                % (len(ins_a), rng_a[0], rng_a[1], len(fw_a),
                   len(ins_b), rng_b[0], rng_b[1], len(fw_b)))

    # ---- 1. 0x3F5CD 内存地图归属 ----
    def in_range(addr, rng):
        return rng[0] <= addr < rng[1]

    in_a = in_range(SRC, rng_a)
    in_b = in_range(SRC, rng_b)
    check("静态: 0x3F5CD 不在 A 固件镜像区间", not in_a)
    check("静态: 0x3F5CD 不在 B 固件镜像区间", not in_b)
    static_info("src_map",
                "0x3F5CD=0x%06X 位于 A 区间[0x%06X,0x%06X)与 B 区间"
                "[0x%06X,0x%06X)之外，属低 RAM/MMIO 运行期结构块，"
                "固件镜像内无静态初值；与 0x3F15C(handler 表)/0x3F4C8"
                "(载荷源缓冲)/0x3F5D4(命令位图)/0x3F8C6(发送位图)/"
                "0x3F8FB..0x3F9A3(TX 载荷镜像)同处低 RAM 抓样带。"
                % (SRC, rng_a[0], rng_a[1], rng_b[0], rng_b[1]))

    # 低 RAM 抓样带内立即数站点普查（A/B）
    low_sites = []
    for tag, ins in (("A", ins_a), ("B", ins_b)):
        for e in ins:
            imm = decode_imm(e["v"])
            if imm is not None and LOW_LO <= imm <= LOW_HI:
                low_sites.append({
                    "seg": tag, "pc": "0x%06X" % e["pc"],
                    "mn": e["mn"], "imm": "0x%05X" % imm,
                    "reg": ("r%d" % e["v"].get("ri", -1)
                            if e["v"].get("ri") is not None else None)})
    low_by_addr = {}
    for s in low_sites:
        low_by_addr.setdefault(s["imm"], []).append(s)
    static_info("low_census",
                "低 RAM 带[0x%05X,0x%05X)立即数站点共 %d 条，覆盖 %d 个地址；"
                "站点明细入工件" % (LOW_LO, LOW_HI, len(low_sites),
                                   len(low_by_addr)))

    # ---- 2. 0x3F5CD 写者/读者站点静态清单 ----
    src_sites_a = imm_sites(ins_a, {SRC})
    src_sites_b = imm_sites(ins_b, {SRC})
    src_lit_a = find_literal_ptr(fw_a, BASE_A, SRC)
    src_lit_b = find_literal_ptr(fw_b, BASE_B, SRC)
    static_info("src_refs",
                "立即数=0x3F5CD 站点：A=%d B=%d；固件内 32 位字面量：A=%d B=%d"
                % (len(src_sites_a), len(src_sites_b),
                   len(src_lit_a), len(src_lit_b)))

    # 函数体内对 r4=0x3F5CD 的使用链
    idx = next(k for k, e in enumerate(ins_a) if e["pc"] == SITE_PC)
    func = ins_a[[k for k, e in enumerate(ins_a)
                  if FUNC_LO <= e["pc"] <= FUNC_HI][0]:
                 [k for k, e in enumerate(ins_a)
                  if FUNC_LO <= e["pc"] <= FUNC_HI][-1] + 1]
    func_src = [e for e in func if decode_imm(e["v"]) == SRC]
    r4_ld = next((e for e in func if e["mn"] == "ldi:20"
                  and decode_imm(e["v"]) == SRC), None)
    check("静态: 函数体内存在 ldi:20 r4,0x3F5CD", r4_ld is not None,
          "pc=0x%06X" % (r4_ld["pc"] if r4_ld else 0))

    ldub = insn_by_pc(ins_a, SRC_PC)
    check("静态: 0x0ACF26 为 ldub r0,[r4]",
          ldub is not None and ldub["mn"] == "ldub",
          "mn=%s" % (ldub["mn"] if ldub else None))
    site = insn_by_pc(ins_a, SITE_PC)
    check("静态: 0x0ACF2A 为 stb", site is not None and site["mn"] == "stb",
          "mn=%s" % (site["mn"] if site else None))

    r10 = next((e for e in func if e["mn"] == "ldi:20"
                and decode_imm(e["v"]) == DST_BASE), None)
    check("静态: 函数体内存在 ldi:20 r10,0x4184E", r10 is not None)
    r13 = next((e for e in func if e["mn"] == "ldi:8"
                and e["v"].get("i8") == 1), None)
    check("静态: 函数体内存在 ldi:8 r13,1", r13 is not None)
    eff = (decode_imm(r10["v"]) + (r13["v"].get("i8") or 0)) & 0xFFFFFFFF
    check("静态: 回溯有效地址=0x4184F", eff == DST, "eff=0x%06X" % eff)

    # 源缓冲 0x3F4C8 在函数体内的引用（R27 审计：cmd 0x20 变长特例源）
    src_buf = next((e for e in func if decode_imm(e["v"]) == 0x3F4C8), None)
    static_info("src_buf",
                "函数体内 0x3F4C8（变长特例载荷源缓冲）引用：%s"
                % ("0x%06X %s" % (src_buf["pc"], src_buf["mn"])
                   if src_buf else "无直接立即数站点（寄存器间接持有）"))

    # 写者判定：立即数直达 0x3F5CD 的 store 站点
    src_writers = []
    src_readers = []
    for tag, ins in (("A", ins_a), ("B", ins_b)):
        for e in imm_sites(ins, {SRC}):
            idx_e = next(k for k, x in enumerate(ins) if x["pc"] == e["pc"])
            use = classify_reg_use(ins, idx_e, e["v"].get("ri"))
            rec = {"seg": tag, "pc": "0x%06X" % e["pc"], "mn": e["mn"],
                   "imm": "0x%06X" % SRC, "use": use}
            (src_writers if use == "write" else src_readers).append(rec)
    static_info("src_writers",
                "立即数 0x3F5CD 站点中可静态判为写目标=%d、读目标=%d、"
                "用途未知=%d；寄存器间接 store 的目标基址静态不可解析，"
                "0x3F5CD 运行期写者站点本轮未闭环"
                % (len(src_writers), len(src_readers),
                   len(src_sites_a) + len(src_sites_b)
                   - len(src_writers) - len(src_readers)))

    # ---- 3. 0x4184F 读者/写者站点静态清单 ----
    dst_sites_a = imm_sites(ins_a, {DST, DST_BASE})
    dst_sites_b = imm_sites(ins_b, {DST, DST_BASE})
    dst_lit_a = find_literal_ptr(fw_a, BASE_A, DST)
    dst_lit_b = find_literal_ptr(fw_b, BASE_B, DST)
    dst_base_lit_a = find_literal_ptr(fw_a, BASE_A, DST_BASE)
    dst_base_lit_b = find_literal_ptr(fw_b, BASE_B, DST_BASE)

    dst_refs = []
    for tag, ins in (("A", ins_a), ("B", ins_b)):
        for e in dst_sites_a if tag == "A" else dst_sites_b:
            idx_e = next(k for k, x in enumerate(ins) if x["pc"] == e["pc"])
            imm = decode_imm(e["v"])
            use = classify_reg_use(ins, idx_e, e["v"].get("ri"))
            dst_refs.append({"seg": tag, "pc": "0x%06X" % e["pc"],
                              "mn": e["mn"], "imm": "0x%06X" % imm,
                              "reg": "r%d" % e["v"].get("ri", -1),
                              "use": use})
    readers = [r for r in dst_refs if r["use"] == "read"]
    writers = [r for r in dst_refs if r["use"] == "write"]
    static_info("dst_refs",
                "立即数命中 0x4184E/0x4184F 站点：A=%d B=%d；可判读者=%d、"
                "写者=%d、未知=%d；32 位字面量 0x4184F A=%d/B=%d，"
                "0x4184E A=%d/B=%d"
                % (len(dst_sites_a), len(dst_sites_b), len(readers),
                   len(writers), len(dst_refs) - len(readers) - len(writers),
                   len(dst_lit_a), len(dst_lit_b),
                   len(dst_base_lit_a), len(dst_base_lit_b)))

    # ---- 4. R37 工件回放：0x4184F 与 0x4184E 写记录 ----
    with open(R37_JSON, encoding="utf-8") as f:
        r37 = json.load(f)
    live = r37["live_run"]
    rec4f = [w for w in live["writes"] if w["addr"] == "0x04184F"]
    rec4e = [w for w in live["writes"] if w["addr"] == "0x04184E"]
    check("回放: R37 工件 0x4184F 共 4 笔写记录", len(rec4f) == 4,
          "n=%d" % len(rec4f))
    var4f = [w for w in rec4f if not w["same"]]
    check("回放: 0x4184F 变值写仅 1 笔，new=06",
          len(var4f) == 1 and var4f[0]["new"] == "06",
          "var=%s" % json.dumps(var4f, ensure_ascii=False))
    check("回放: 变值写站点 watch_pc=0x0ACF2A",
          len(var4f) == 1 and var4f[0]["watch_pc"] == "0x000ACF2A",
          "watch_pc=%s" % (var4f[0]["watch_pc"] if var4f else None))
    info("replay_4184E", "0x4184E 写记录 %d 笔：%s"
         % (len(rec4e), json.dumps(rec4e, ensure_ascii=False)))
    for w in rec4f:
        info("replay_4184F",
             "step=%s old=%s new=%s same=%s watch_pc=%s insn_pc=%s"
             % (w["step"], w["old"], w["new"], w["same"],
                w["watch_pc"], w["insn_pc"]))
    static_info("replay_bounds",
                "R37 watch 仅记录写事件（writes），不捕获读事件；"
                "0x4184F 的读者无法从该工件回放，需断点/reglog 实证。")

    # ---- 5. 既有结论交叉核对（R27 报告 / IPC 审计，静态可证引用）----
    semantic_src = ("据 R27 报告 §2.7 与 A↔B IPC 静态审计 §1.2.4："
                    "0x0ACEF2..0x0ACF9E 为 A 侧 TX 组帧簇；cmd 0x20 为变长特例，"
                    "len=u8[0x3F5CD]、src=0x3F4C8。故 0x3F5CD 语义=变长帧载荷"
                    "长度字节（计数/长度），不是枚举/状态码/索引/位图位；"
                    "其运行期值 06=载荷长度 6。")
    static_info("semantic_src", semantic_src)
    semantic_dst = ("0x4184E 由 0x0ACE00..0x0ACE48 位图扫描写入选中命令号"
                    "（审计 §1.2.1）；0x4184F 由本站点把 0x3F5CD 的长度字节"
                    "拷入同一块 TX 描述符（0x4184x），语义=该帧载荷长度字段；"
                    "后续 TX 启动段 0x0ACFEA..0x0AD02E 与校验段 0x0ACFA0 按"
                    "描述符字段组帧/求和，但 0x4184F 具体被哪条指令读取，"
                    "本轮静态未定位到直达站点，记遗留。")
    static_info("semantic_dst", semantic_dst)

    # ---- 工件 ----
    func_dump = [{"pc": "0x%06X" % e["pc"], "mn": e["mn"],
                  "v": {k: e["v"][k] for k in e["v"]
                        if k not in ("op1", "op2", "op3")}}
                 for e in func]
    out = {
        "meta": {
            "probe": "probe_r39_byte06_src.py",
            "round": "39-B",
            "fw_a": os.path.basename(FWA), "base_a": BASE_A,
            "fw_b": os.path.basename(FWB), "base_b": BASE_B,
            "evidence": ["R37-C 全窗 watch 工件", "R38-B byte06 工件",
                         "R27 报告 §2.7", "A↔B IPC 静态审计 §1.2"],
            "qemu_runs": 0,
            "target": {"src": "0x%06X" % SRC, "dst": "0x%06X" % DST,
                       "site_pc": "0x%06X" % SITE_PC},
            "boundary": "诊断激励下的静态反汇编与既有工件回放；不等同自然启动、"
                        "真机时序或真机行为；未刷写机身固件。",
        },
        "static": {
            "src_map": {"addr": "0x%06X" % SRC, "in_a": in_a, "in_b": in_b,
                        "range_a": "[0x%06X,0x%06X)" % rng_a,
                        "range_b": "[0x%06X,0x%06X)" % rng_b,
                        "class": "低 RAM/MMIO 运行期结构块（无固件静态初值）",
                        "neighbors": ["0x3F15C handler 表", "0x3F4C8 载荷源缓冲",
                                      "0x3F5D4 命令位图", "0x3F8C6 发送位图",
                                      "0x3F8FB..0x3F9A3 TX 载荷镜像"]},
            "low_census": {"range": "[0x%05X,0x%05X)" % (LOW_LO, LOW_HI),
                           "site_count": len(low_sites),
                           "addr_count": len(low_by_addr),
                           "sites": low_sites[:50],
                           "total": len(low_sites)},
            "src_refs": {
                "immediate_sites_a": [{"pc": "0x%06X" % e["pc"],
                                       "mn": e["mn"]} for e in src_sites_a],
                "immediate_sites_b": [{"pc": "0x%06X" % e["pc"],
                                       "mn": e["mn"]} for e in src_sites_b],
                "literal_a": src_lit_a, "literal_b": src_lit_b,
                "writers_static": src_writers, "readers_static": src_readers,
                "writers_recovered": False},
            "dst_refs": {
                "immediate_sites": dst_refs,
                "readers": readers, "writers": writers,
                "literal_dst_a": dst_lit_a, "literal_dst_b": dst_lit_b,
                "literal_dst_base_a": dst_base_lit_a,
                "literal_dst_base_b": dst_base_lit_b,
                "readers_recovered": len(readers) > 0},
            "function": {"prologue": "0x%06X" % FUNC_LO,
                          "epilogue": "0x%06X" % FUNC_HI,
                          "insn_count": len(func_dump),
                          "dump": func_dump[:50]},
            "site_chain": {
                "r4_ld": "0x%06X" % (r4_ld["pc"] if r4_ld else 0),
                "ldub": "0x%06X" % SRC_PC,
                "stb": "0x%06X" % SITE_PC,
                "r10_ld": "0x%06X" % (r10["pc"] if r10 else 0),
                "r13_ld": "0x%06X" % (r13["pc"] if r13 else 0),
                "effective_address": "0x%06X" % eff},
        },
        "replay": {
            "byte_4184F": {"records": rec4f, "variable_write": var4f},
            "byte_4184E": rec4e,
            "note": "watch 仅写事件，读事件未捕获。"},
        "conclusion": {
            "src_belonging": "0x3F5CD 属 A 侧低 RAM 运行期结构块（TX 组帧簇使用），"
                             "不在 A/B 固件镜像区间；静态初值不存在。",
            "value_06_source": "06 由 0x0ACF26 ldub r0,[r4] 从 0x3F5CD 运行期读出；"
                               "据 R27/IPC 审计，0x3F5CD 是 cmd 0x20 变长帧的载荷"
                               "长度字节（计数/长度），06=长度 6；其自身由哪条"
                               "指令/事件写入，静态未闭环。",
            "dst_reader": "0x4184F 为 TX 描述符 0x4184x 内的载荷长度字段；"
                          "直达读者站点本轮静态未定位（R37 工件无读事件），"
                          "疑由 TX 启动段/校验段按描述符读取，待断点实证。",
            "evidence_levels": {
                "static_proven": ["站点指令与有效地址链（R38 复核）",
                                  "0x3F5CD 不在固件镜像区间",
                                  "0x3F5CD=长度字节、0x4184F=长度字段（引 R27/审计）"],
                "inferred": ["0x4184F 由 TX 启动/校验段消费"],
                "unresolved": ["0x3F5CD 运行期写者站点与写入事件",
                               "0x4184F 直达读者指令与位测试/用法",
                               "函数经哪张调度表/向量被间接进入"]},
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r39_byte06_src.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
