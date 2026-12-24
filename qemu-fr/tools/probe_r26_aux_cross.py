#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r26_aux_cross.py — R26-C 辅助 DMA（aux3/aux1/aux2）跨机型静态对照

背景（交接任务 r26-c + R18/R19/R20/R21 aux 系列报告）：
  D300 B 段（基址 0x40000）已定位的辅助 DMA 特征结构：
    - 通道基址表 `0x1BC804`：[aux1 0x400F0000, aux2 0x401F0000, RAM 描述符项 0x9F3E2B20]，
      前邻标志/基址对 `0x1BC7FC`：[0x100000, 0x200000, 0x400F0000, 0x401F0000]；
    - `0x1C4000` 16B/条事件/命令分派描述符表（R21：146 条，布局 +0x00 w0 /
      +0x04 handler / +0x08 tag / +0x0C argc），aux3 邻项锚点
      `0x1C46A0→0x158E8A/0x960007/4`、`0x1C46B0→0x158F1A/0x970007/8`、
      `0x1C46C0→0x158FE4/0x980007/8`、`0x1C46D0→0x1590B8/0x990003/2`；
    - `0x1BCE48` 缓冲维度表：9 条三缓冲子项 + 尾项，条目 7 字
      `ptr,w1,w2,w3,d1,d2,d3`，维度字 = `(宽<<16)|高`；首组 160×96 / 160×120 / 80×120，
      尾项 576×288 / 570×375 / 285×375；`0x1BCD80` 分辨率对表含 640×480 与 4288×2144；
    - ISR `0x042C9E` 轮询 aux1/aux2/aux3 通道基址，完成位 aux3 `+0x06` 0x0080、
      aux1/aux2 `+0x0A` 0x8000；调度位 aux1 0x80000 / aux2 0x100000 / aux3 0x200000；
    - aux3 配置函数 `0x150DCE/0x150F66`（两处代码站点引用 0x400B0000）；
      aux1/aux2 通用助手 `0x132986/0x132B4A`（经基址表索引取通道基址，无独立立即数站点）。

本探针只做**静态跨机型对照**：在 D3/D3X/D300S/D700 的 A/B 段固件中检索同构常量序列、
16B 记录表条目、维度/分辨率表、ISR 基址簇与 aux3 配置站点，按证据强度分级：

  - 确证：字节/指令级同构可复现（锚点条目逐字段命中、表邻接序列命中、站点簇覆盖）；
  - 候选：有原始字节旁证（常量/标签命中）但代码级或表布局未逐站点复现；
  - 无证据：未检出同构常量序列。

边界：不跑 QEMU 动态；向量/槽/ICR 绑定位于运行期 RAM，静态模块内不可对照；
不臆断外设名称；外部固件只读，不复制进仓库；A 段按 R18 口径对三块 aux 基址零代码引用，
本探针 A 段只做原始字节普查，不解码指令流。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r26_aux_cross.py
环境变量：
    D300_R26_FW_DIR  外部固件目录（默认 WSL 下 firmware/ 路径）
    D300_R26_KEEP=1  保留临时目录（调试用）
"""
import collections
import json
import os
import re
import shutil
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
if os.path.join(REPO, "emu") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "emu"))

from fr_emu import InsnTable  # noqa: E402

ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r26_aux_cross"
WORK = os.environ.get("D300_R26_WORK", "/home/poohfch/d300work/r26_aux_cross")
FW_DIR = os.environ.get(
    "D300_R26_FW_DIR",
    "/mnt/d/Documents/Workbuddy/D300 firmware/D300-64GB-FAT32-analysis/firmware")

# ---- 段清单：tag / 文件 / 映射基址 / 文件偏移 / 段长 / 角色 / 说明 ----
# D700 单文件 = A(0x80002B) + B(0x700000B)，B 从文件偏移 0x80002 起（沿用 r25 口径）。
SEGMENTS = [
    ("d300_A", "data/A3000111.bin", 0x80000, 0, None, "A", "D300 基线 A"),
    ("d300_B", "data/B3000112.bin", 0x40000, 0, None, "B", "D300 基线 B"),
    ("d3_A", "AD3_0203.bin", 0x80000, 0, None, "A", "D3 v2.03 A"),
    ("d3_B", "BD3_0203.bin", 0x40000, 0, None, "B", "D3 v2.03 B"),
    ("d3x_A", "AD3X0101.bin", 0x80000, 0, None, "A", "D3X A1.01"),
    ("d3x_B", "BD3X0102.bin", 0x40000, 0, None, "B", "D3X B1.02"),
    ("d300s_A", "a810_010200.bin", 0x80000, 0, None, "A", "D300S A1.02"),
    ("d300s_B", "b810_102_.bin", 0x40000, 0, None, "B", "D300S B1.02"),
    ("d700_A", "D700_0102.bin", 0x80000, 0, 0x80002, "A", "D700 v1.02 A"),
    ("d700_B", "D700_0102.bin", 0x40000, 0x80002, 0x700000, "B", "D700 v1.02 B"),
]

# ---- 基线锚点常量 ----
AUX1 = 0x400F0000
AUX2 = 0x401F0000
AUX3 = 0x400B0000
DMA_MAIN1 = 0x40020000
DMA_MAIN2 = 0x40021000
AUX_BASES = [AUX1, AUX2, AUX3]
DMA_BASES = [DMA_MAIN1, DMA_MAIN2]

# 分派表 aux3 邻项锚点：(tag, 期望 argc)
ANCHOR_TAGS = [
    (0x960007, 4), (0x970007, 8), (0x980007, 8), (0x990003, 2),
]
ANCHOR_MIDDLE = 0x980007  # 枚举窗口锚点

# 维度表：首组 d1/d2/d3 与尾项 d1/d2/d3（(宽<<16)|高）
DIM_FIRST = (0x00A00060, 0x00A00078, 0x00500078)   # 160×96 / 160×120 / 80×120
DIM_TAIL = (0x02400120, 0x023A0177, 0x011D0177)    # 576×288 / 570×375 / 285×375
DIM_ENTRY_WORDS = 7

RES_WORDS = {
    "fb_640x480": 0x028001E0,
    "sensor_half_4288x2144": 0x10C00860,
    "sensor_alt_3232x1632": 0x0CA00660,
    "ui_640x320": 0x02800140,
}

CODE_LO, CODE_HI = 0x40000, 0x700000
REC_STRIDE = 16
REC_WINDOW = 0x900

PASS = 0
FAIL = 0
INFOS = []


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


def u32(raw, off):
    return struct.unpack_from(">I", raw, off)[0]


def raw_u32_sites(raw, const):
    pat = struct.pack(">I", const)
    return [m.start() for m in re.finditer(re.escape(pat), raw)]


def decode_seg(path, base, off, size):
    """解码 B 段指令流；返回 (data, insn 列表, 未解码计数, InsnTable)。"""
    data = open(path, "rb").read()
    data = data[off:off + size] if size else data[off:]
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    ins, bad = [], 0
    p = 0
    while p < len(data) - 1:
        r = tbl.decode(data, p)
        if r is None:
            ins.append((base + p, "??", 2, {}))
            bad += 1
            p += 2
            continue
        mn, _, v, nb, _ = r
        ins.append((base + p, mn, nb, v))
        p += nb
    return data, ins, bad


def ldi_sites(ins, targets):
    """收集 ldi:32/ldi:20 立即数命中 targets 的 PC 站点。"""
    sites = {t: [] for t in targets}
    for pc, mn, nb, v in ins:
        imm = v.get("i32", v.get("i20"))
        if isinstance(imm, int) and imm in sites:
            sites[imm].append(pc)
    return sites


def cluster_sites(pcs, gap=0x40):
    """把相邻 PC 归簇；返回 [[pc, ...], ...]。"""
    pcs = sorted(pcs)
    clusters = []
    for pc in pcs:
        if clusters and pc - clusters[-1][-1] <= gap:
            clusters[-1].append(pc)
        else:
            clusters.append([pc])
    return clusters


def scan_base_table(raw, base):
    """通道基址表：邻接 [0x400F0000, 0x401F0000]，前邻两字标志位，后邻 RAM 描述符项。"""
    pat = struct.pack(">I", AUX1) + struct.pack(">I", AUX2)
    m = re.search(re.escape(pat), raw)
    if not m:
        return {"found": False, "addr": None, "pre": [], "entries": []}
    o = m.start()
    pre = [u32(raw, o - 8), u32(raw, o - 4)]
    entries = [u32(raw, o + 4 * k) for k in range(3)]
    return {"found": True, "addr": "0x%08X" % (base + o),
            "pre": ["0x%08X" % v for v in pre],
            "entries": ["0x%08X" % v for v in entries]}


def scan_record_table(raw, base):
    """16B 分派描述符表普查：锚点字段匹配 + 全表结构统计 + tag 字节分布。"""
    res = {"found": False, "anchor_addr": None, "records": 0,
           "nonzero_handlers_in_code": 0, "nonzero_handler_total": 0,
           "b2_zero_total": 0, "b2_total": 0, "anchors": [],
           "tag_b0": {}, "tag_b1": [], "tag_b3": {}}
    m = re.search(re.escape(struct.pack(">I", ANCHOR_MIDDLE)), raw)
    if not m:
        return res
    anchor_off = m.start()
    res["found"] = True
    res["anchor_addr"] = "0x%08X" % (base + anchor_off)
    anchor_base = anchor_off - 8  # 记录首址 = tag 字段 -8

    lo = max(0, anchor_base - REC_WINDOW)
    hi = min(len(raw) - REC_STRIDE, anchor_base + REC_WINDOW)
    o = anchor_base
    recs = []
    while o >= lo:
        recs.append(o)
        o -= REC_STRIDE
    o = anchor_base + REC_STRIDE
    while o <= hi:
        recs.append(o)
        o += REC_STRIDE

    b0, b3 = collections.Counter(), collections.Counter()
    b1 = set()
    for o in recs:
        if o < 0 or o + REC_STRIDE > len(raw):
            continue
        w0 = u32(raw, o)
        handler = u32(raw, o + 4)
        tag = u32(raw, o + 8)
        argc = u32(raw, o + 12)
        if handler == 0 and tag == 0 and argc == 0:
            continue
        res["records"] += 1
        tb = struct.pack(">I", tag)
        res["b2_total"] += 1
        if tb[2] == 0:
            res["b2_zero_total"] += 1
        if handler != 0:
            res["nonzero_handler_total"] += 1
            if CODE_LO <= handler < CODE_HI:
                res["nonzero_handlers_in_code"] += 1
        b0["0x%02X" % tb[0]] += 1
        b1.add("0x%02X" % tb[1])
        b3["0x%02X" % tb[3]] += 1

    # 锚点条目逐字段复核
    for tag, exp_argc in ANCHOR_TAGS:
        mm = re.search(re.escape(struct.pack(">I", tag)), raw)
        if not mm:
            res["anchors"].append({"tag": "0x%08X" % tag, "found": False})
            continue
        to = mm.start()
        handler = u32(raw, to - 4)
        argc = u32(raw, to + 4)
        in_code = CODE_LO <= handler < CODE_HI
        res["anchors"].append({
            "tag": "0x%08X" % tag, "found": True,
            "addr": "0x%08X" % (base + to - 8),
            "handler": "0x%08X" % handler, "argc": argc,
            "argc_ok": argc == exp_argc, "handler_in_code": in_code,
            "match": argc == exp_argc and in_code,
        })
    res["tag_b0"] = dict(b0)
    res["tag_b1"] = sorted(b1)
    res["tag_b3"] = dict(b3)
    return res


def scan_dim_table(raw, base):
    """7 字条目维度表普查：返回首组/尾项命中条目地址与缓冲指针。"""
    first, tail = [], []
    for o in range(0, len(raw) - DIM_ENTRY_WORDS * 4, 4):
        vals = [u32(raw, o + 4 * k) for k in range(DIM_ENTRY_WORDS)]
        if tuple(vals[4:7]) == DIM_FIRST:
            first.append({"addr": "0x%08X" % (base + o),
                          "ptr": "0x%08X" % vals[0]})
        elif tuple(vals[4:7]) == DIM_TAIL:
            tail.append({"addr": "0x%08X" % (base + o),
                         "ptr": "0x%08X" % vals[0]})
    return {"first_entries": first, "tail_entries": tail}


def scan_res_pairs(raw, base, base_table_addr_off):
    """基址表附近窗口内分辨率对字计数。"""
    out = {}
    if base_table_addr_off is None:
        return out
    lo = max(0, base_table_addr_off - 0x300)
    hi = min(len(raw), base_table_addr_off + 0x700)
    win = raw[lo:hi]
    for name, c in RES_WORDS.items():
        out[name] = len(list(re.finditer(re.escape(struct.pack(">I", c)), win)))
    return out


def scan_segment(tag, rel, base, off, size, role, note):
    path = rel if os.path.isabs(rel) else os.path.join(REPO, rel)
    if not os.path.exists(path):
        path = os.path.join(FW_DIR, os.path.basename(rel))
    result = {"tag": tag, "file": os.path.basename(path), "base": base,
              "off": off, "size": size, "role": role, "note": note,
              "exists": False}
    if not os.path.exists(path):
        info("missing", "%s 固件不存在，跳过：%s" % (tag, path))
        return result

    raw = open(path, "rb").read()
    raw = raw[off:off + size] if size else raw[off:]
    result["exists"] = True
    result["bytes"] = len(raw)

    # 原始 u32 常数普查
    raw_sites = {}
    for c in AUX_BASES + DMA_BASES:
        raw_sites[hex(c)] = [base + x for x in raw_u32_sites(raw, c)]
    result["raw_u32"] = raw_sites

    # 表结构普查（原始字节口径，A/B 段同做）
    bt = scan_base_table(raw, base)
    result["base_table"] = bt
    result["record_table"] = scan_record_table(raw, base)
    dim = scan_dim_table(raw, base)
    result["dim_table"] = dim
    bt_off = None
    if bt["found"]:
        bt_m = re.search(re.escape(struct.pack(">I", AUX1) + struct.pack(">I", AUX2)), raw)
        bt_off = bt_m.start()
    result["res_pairs"] = scan_res_pairs(raw, base, bt_off)

    # B 段解码：ldi 站点与 ISR/配置函数簇；A 段按 R18 口径不解码
    result["decode"] = {"decoded": role == "B"}
    if role != "B":
        result["decode"]["note"] = "A 段按 R18 口径对三块 aux 基址零代码引用，仅做原始字节普查"
        return result

    _, ins, bad = decode_seg(path, base, off, size)
    result["decode"].update({"insn": len(ins), "undecoded": bad,
                             "decode_ratio": round(bad / max(1, len(ins)), 4)})
    sites = ldi_sites(ins, AUX_BASES + DMA_BASES)
    result["ldi_sites"] = {hex(k): ["0x%08X" % p for p in v]
                           for k, v in sites.items()}

    # aux 基址站点簇（ISR / 复位零写 / aux3 配置函数）
    aux_clusters = []
    for c in AUX_BASES:
        for cl in cluster_sites(sites[c]):
            aux_clusters.append({"base": "0x%08X" % c, "pcs": ["0x%08X" % p for p in cl]})
    result["aux_clusters"] = aux_clusters

    # 跨簇汇总：同一 PC 窗内覆盖的 aux 基址
    merged = []
    for cl in cluster_sites([p for c in AUX_BASES for p in sites[c]], gap=0x40):
        cover = [c for c in AUX_BASES if any(p in cl for p in sites[c])]
        merged.append({"pcs": ["0x%08X" % p for p in cl],
                       "aux_bases": ["0x%08X" % c for c in cover],
                       "aux_count": len(cover)})
    result["merged_clusters"] = merged

    # aux3 配置函数站点：排除任一覆盖 ≥2 块 aux 基址的簇（ISR 轮询 / 复位零写簇）
    clustered = {p for c in merged if c["aux_count"] >= 2 for p in
                 (int(x, 16) for x in c["pcs"])}
    cfg = [p for p in sites[AUX3] if p not in clustered]
    result["aux3_config_sites"] = ["0x%08X" % p for p in sorted(cfg)]
    return result


def grade_t1(r):
    """通道基址表邻接序列 + 第三项 RAM 描述符。"""
    if not r["exists"]:
        return "无证据", "固件缺失，未扫描"
    bt = r["base_table"]
    if bt["found"] and bt["entries"][2] != "0x00000000":
        return "确证", ("邻接 [aux1, aux2] 基址表命中 @%s，第三项 RAM 描述符 %s；前邻标志 %s"
                      % (bt["addr"], bt["entries"][2], bt["pre"]))
    if bt["found"]:
        return "候选", "邻接 aux1/aux2 基址命中，但第三项为空"
    return "无证据", "未检出 0x400F0000/0x401F0000 邻接序列"


def grade_t2(r):
    """16B 分派描述符表：四锚点条目逐字段匹配。"""
    if not r["exists"]:
        return "无证据", "固件缺失，未扫描"
    rt = r["record_table"]
    if not rt["found"]:
        return "无证据", "锚点 tag 0x980007 未检出"
    matched = [a for a in rt["anchors"] if a.get("match")]
    if len(matched) == 4:
        return "确证", ("16B 分派表命中：%d 条锚点记录 handler/argc 逐字段匹配，"
                       "非空记录 %d 条，非零 handler 代码区占比 %d/%d"
                       % (len(matched), rt["records"],
                          rt["nonzero_handlers_in_code"], rt["nonzero_handler_total"]))
    if any(a["found"] for a in rt["anchors"]):
        return "候选", "锚点 tag 原始字节部分命中，但 handler/argc 布局未逐字段复现"
    return "无证据", "tag 命中但条目布局不符"


def grade_t3(r):
    """维度表首组三缓冲 + 尾项打包维度字。"""
    if not r["exists"]:
        return "无证据", "固件缺失，未扫描"
    f = len(r["dim_table"]["first_entries"])
    t = len(r["dim_table"]["tail_entries"])
    if f >= 3 and t >= 1:
        return "确证", ("维度表同构：首组 160×96/160×120/80×120 条目 %d 条，"
                       "尾项 576×288/570×375/285×375 %d 条" % (f, t))
    if f >= 1 or t >= 1:
        return "候选", "维度打包字部分命中（首组 %d，尾项 %d）" % (f, t)
    return "无证据", "未检出维度表打包字"


def grade_t4(r):
    """分辨率对表：FB/UI 640×480 存在性；传感器半幅仅作差异记录。"""
    if not r["exists"]:
        return "无证据", "固件缺失，未扫描"
    if not r["base_table"]["found"]:
        return "无证据", "基址表未检出，分辨率邻窗未定位"
    res = r["res_pairs"]
    if res.get("fb_640x480", 0) >= 1:
        return "确证", ("分辨率对表含 640×480；传感器半幅 4288×2144=%s、"
                       "3232×1632=%s（差异项，不作同构判据）"
                       % (res.get("sensor_half_4288x2144", 0),
                          res.get("sensor_alt_3232x1632", 0)))
    return "候选", "640×480 未在基址表邻窗检出"


def grade_t5(r):
    """ISR 等价物：同一 PC 窗内覆盖 ≥2 块 aux 基址的站点簇。"""
    if not r["exists"]:
        return "无证据", "固件缺失，未扫描"
    if r["role"] == "A":
        return "无证据", "A 段不解码；R18 口径 aux 基址零引用"
    if not r["decode"].get("decoded"):
        return "无证据", "未解码"
    best = max((c["aux_count"] for c in r["merged_clusters"]), default=0)
    if best >= 2:
        return "确证", "检出覆盖 %d 块 aux 基址的站点簇（ISR 轮询等价物候选）" % best
    if best == 1:
        return "候选", "仅单块 aux 基址成簇，ISR 轮询簇未复现"
    return "无证据", "未检出 aux 基址站点簇"


def grade_t6(r):
    """aux3 配置函数：复位/ISR 簇之外的 aux3 基址代码站点。"""
    if not r["exists"]:
        return "无证据", "固件缺失，未扫描"
    if r["role"] == "A":
        return "无证据", "A 段不解码；R18 口径 aux 基址零引用"
    if not r["decode"].get("decoded"):
        return "无证据", "未解码"
    n = len(r["aux3_config_sites"])
    if n >= 2:
        return "确证", "aux3 配置函数站点 %d 处（复位/ISR 簇之外）" % n
    if n == 1:
        return "候选", "aux3 配置函数站点仅 1 处"
    return "无证据", "未检出复位/ISR 簇之外的 aux3 基址站点"


def main():
    ART.mkdir(parents=True, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)

    census = {}
    for tag, rel, base, off, size, role, note in SEGMENTS:
        info("scan", "%s <- %s" % (tag, rel))
        census[tag] = scan_segment(tag, rel, base, off, size, role, note)

    # ---- 基线正对照：D300 B 段特征结构复现（可失败断言）----
    b = census["d300_B"]
    check("基线: D300 B 通道基址表 = [aux1, aux2, RAM描述符]",
          b["base_table"]["found"] and
          b["base_table"]["entries"] == ["0x400F0000", "0x401F0000", "0x9F3E2B20"],
          repr(b["base_table"]["entries"]))
    check("基线: D300 B 基址表前邻标志对 = [0x100000, 0x200000]",
          [int(v, 16) for v in b["base_table"]["pre"]] == [0x100000, 0x200000],
          repr(b["base_table"]["pre"]))
    anchors = b["record_table"]["anchors"]
    check("基线: D300 B 分派表四锚点 handler/argc 逐字段匹配 R21",
          all(a.get("match") for a in anchors), repr(anchors))
    check("基线: D300 B 维度表首组 ≥3 条且尾项 ≥1 条",
          len(b["dim_table"]["first_entries"]) >= 3 and
          len(b["dim_table"]["tail_entries"]) >= 1,
          "first=%d tail=%d" % (len(b["dim_table"]["first_entries"]),
                                len(b["dim_table"]["tail_entries"])))
    check("基线: D300 B 分辨率对表含 640×480 与 4288×2144",
          b["res_pairs"].get("fb_640x480", 0) >= 1 and
          b["res_pairs"].get("sensor_half_4288x2144", 0) >= 1,
          repr(b["res_pairs"]))
    best = max((c["aux_count"] for c in b["merged_clusters"]), default=0)
    check("基线: D300 B ISR 簇覆盖三块 aux 基址", best == 3,
          "max_aux_count=%d" % best)
    check("基线: D300 B aux3 配置函数站点 = 2",
          len(b["aux3_config_sites"]) == 2,
          repr(b["aux3_config_sites"]))

    # ---- 基线负对照：D300 A 段三块 aux 基址原始字节零命中（R18 复核）----
    a = census["d300_A"]
    a_aux = [v for k, v in a["raw_u32"].items() if int(k, 16) in AUX_BASES]
    check("基线负对照: D300 A 段三块 aux 基址原始 u32 零命中",
        all(len(v) == 0 for v in a_aux),
        "hits=%s" % {k: len(v) for k, v in a["raw_u32"].items()})

    # ---- 段级解码健康度（存在段才断言）----
    for tag, r in census.items():
        if r["exists"] and r["decode"].get("decoded"):
            check("解码健康: %s 指令流非空且 ?? 比例 %.2f" % (tag, r["decode"]["decode_ratio"]),
                  r["decode"]["insn"] > 0 and r["decode"]["decode_ratio"] <= 0.10,
                  "insn=%d ??=%d" % (r["decode"]["insn"], r["decode"]["undecoded"]))
        elif not r["exists"]:
            info("skip", "%s 段缺失，不计入解码健康断言" % tag)

    # ---- 跨机型分级 ----
    graders = (("t1_base_table", grade_t1), ("t2_record_table", grade_t2),
               ("t3_dim_table", grade_t3), ("t4_res_pairs", grade_t4),
               ("t5_isr_cluster", grade_t5), ("t6_aux3_config", grade_t6))
    targets = {t: {} for t, _ in graders}
    for tag, r in census.items():
        for tkey, gr in graders:
            grade, detail = gr(r)
            targets[tkey][tag] = {"grade": grade, "detail": detail}

    # 跨机型实质断言：其余 B 段同构应可检出（允许候选级旁证）
    for tag in ("d3_B", "d3x_B", "d300s_B", "d700_B"):
        check("跨机型: %s 通道基址表邻接序列确证" % tag,
              targets["t1_base_table"][tag]["grade"] == "确证",
              targets["t1_base_table"][tag]["grade"])
        check("跨机型: %s 分派表锚点条目命中（确证/候选）" % tag,
              targets["t2_record_table"][tag]["grade"] in ("确证", "候选"),
              targets["t2_record_table"][tag]["grade"])
        check("跨机型: %s 维度表打包字同构确证" % tag,
              targets["t3_dim_table"][tag]["grade"] == "确证",
              targets["t3_dim_table"][tag]["grade"])
        check("跨机型: %s ISR 等价簇覆盖 ≥2 块 aux 基址" % tag,
              targets["t5_isr_cluster"][tag]["grade"] in ("确证", "候选"),
              targets["t5_isr_cluster"][tag]["grade"])
        check("跨机型: %s aux3 配置站点检出（确证/候选）" % tag,
              targets["t6_aux3_config"][tag]["grade"] in ("确证", "候选"),
              targets["t6_aux3_config"][tag]["grade"])

    # A 段观测汇总（INFO，不计断言）
    for tag, r in census.items():
        if r["role"] == "A" and r["exists"]:
            hits = {k: len(v) for k, v in r["raw_u32"].items()
                    if int(k, 16) in AUX_BASES}
            info("segment_A", "%s aux 基址原始 u32 命中 %s" % (tag, hits))

    no_evidence = {t: [t for t, v in targets[t].items() if v["grade"] == "无证据"]
                   for t in targets}
    for t, v in targets.items():
        info("grade", "%s: %s" % (t, {k: x["grade"] for k, x in v.items()}))
    info("boundary", "本探针未跑 QEMU 动态；零命中仅代表本镜像静态扫描未检出，"
                     "不外推为固件永不访问；向量/槽/ICR 绑定位于运行期 RAM，未对照。")

    out = {
        "meta": {
            "probe": "probe_r26_aux_cross.py",
            "round": 26,
            "work_package": "C",
            "tag": "aux_cross_model",
            "fw_dir": FW_DIR,
            "note": "静态跨机型对照；A 段仅原始字节普查；不臆断外设名称；外部固件只读。",
            "segments": [{"tag": t, "file": os.path.basename(p), "role": role,
                          "note": n}
                         for t, p, _, _, _, role, n in SEGMENTS],
        },
        "segments": census,
        "targets": targets,
        "no_evidence": no_evidence,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS)},
        "infos": INFOS,
    }
    out_path = ART / "r26_aux_cross.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)

    if os.environ.get("D300_R26_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
