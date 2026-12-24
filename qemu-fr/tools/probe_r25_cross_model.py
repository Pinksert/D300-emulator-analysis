#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r25_cross_model.py — R25 工作包 C：跨机型固件静态对照（tag=cross_model）

背景（交接任务 r25-c + R22/R23/R24 报告）：
  - D300 A 侧 RLT50（直页 0x0050..0x0057，vec 0x13/0x19 通道）：注册器
    `0x0AD67C` 按子类型载入重装常量 `0x04E1/0x1869/0x61A7/0xC34F`，对
    直页 `0x56/0x57` 做 RMW；另一路 `0x0AD58E` RMW `0x41/0x43`。
  - D300 B 侧 `0x40070000` 设备（vec 0x37/0x38）：helper `0x4049E` 先由直页
    `0x4F` bit1 门控，随后写 `0x40070012=0xC0`、`0x4007000E=0x2083`、直页
    `0x482=0x23`；启动期半字初始化表写 `0x400700xx`。
  - D300 A 侧 0x560..0x563 簇（Task6 flag4，vec 0x11/0x25）伴生
    `0x40/0x41/0x06/0xB0/0xB1/0xBE`，独立簇 `0x570/0x572/0x576`（vec 0x26）。

本探针只做**静态跨机型对照**：在 D3/D3X/D300S/D700 的 A/B 段固件中检索同构常量、
RMW 序列、`0x40070000` 引用与 helper 写序列，按证据强度分级：

  - 确证：字节/指令级同构可复现（解码后立即数/写序列逐站点命中）；
  - 候选：有旁证（原始字节命中 / 端口簇部分重合）但代码级同构未复现；
  - 无证据：未检出同构代码或常量。

边界：不跑 QEMU 动态；向量/槽/ICR 绑定位于运行期 RAM，静态模块内不可对照；
不臆断外设名称；外部固件只读，不复制进仓库。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r25_cross_model.py
环境变量：
    D300_R25_FW_DIR  外部固件目录（默认 WSL 下 firmware/ 路径）
    D300_R25_KEEP=1  保留临时目录（调试用）
"""
import collections
import json
import os
import re
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
if os.path.join(REPO, "emu") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "emu"))

from fr_emu import InsnTable  # noqa: E402

ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r25_cross_model"
WORK = os.environ.get("D300_R25_WORK", "/home/poohfch/d300work/r25_cross_model")
FW_DIR = os.environ.get(
    "D300_R25_FW_DIR",
    "/mnt/d/Documents/Workbuddy/D300 firmware/D300-64GB-FAT32-analysis/firmware")

# ---- 段清单：tag / 文件 / 映射基址 / 文件偏移 / 段长 / 角色 ----
# D700 单文件 = A(0x80002B) + B(0x700000B)，B 从文件偏移 0x80002 开始
# （依据外部固件 README 与 D3_D3X_D300S_64GB_analysis.md §映射说明）。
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

RLT_CONSTS = [0x04E1, 0x1869, 0x61A7, 0xC34F]
T1_PORTS = [0x41, 0x43, 0x56, 0x57]
T3_PORTS = [0x560, 0x562, 0x563, 0x40, 0x41, 0x06, 0xB0, 0xB1, 0xBE,
            0x570, 0x572, 0x576]
DEV_BASE = 0x40070000
DEV_MASK = 0xFFFF0000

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


def track(reg, mn, v):
    """复刻 r22 探针口径的寄存器别名传播（立即数 / mov / add）。"""
    ri, rj = v.get("ri"), v.get("rj")
    if mn in ("ldi:20", "ldi:8", "ldi:32"):
        reg[ri] = v.get("i20", v.get("i8", v.get("i32")))
    elif mn == "mov":
        reg[ri] = reg.get(rj)
    elif mn == "add" and isinstance(v.get("u4"), int):
        reg[ri] = reg[ri] + v["u4"] if isinstance(reg.get(ri), int) else None
    elif mn == "add2":
        reg[ri] = reg[ri] + 2 if isinstance(reg.get(ri), int) else None
    elif mn == "add" and rj is not None:
        rv = reg.get(rj)
        reg[ri] = reg[ri] + rv if isinstance(reg.get(ri), int) \
            and isinstance(rv, int) else None


def mem_role(v):
    """复刻 r22 探针口径：返回 (地址寄存器字段, 访存角色) 或 None。"""
    op1, op2 = v.get("op1"), v.get("op2")
    if op1 == 0:
        if op2 in (4, 5, 6):
            return ("rj", "ld-abs")
        if op2 in (0, 1, 2):
            return ("rj", "ld-r13")
    elif op1 == 1:
        if op2 in (4, 5, 6):
            return ("rj", "st-abs")
        if op2 in (0, 1, 2):
            return ("rj", "st-r13")
    elif op1 == 8 and op2 in (0, 1, 8, 9):
        return ("ri", "rmw")
    elif op1 == 9 and op2 in (0, 1, 8, 9, 0xC, 0xD, 0xE):
        return ("ri", "rmw")
    return None


def decode_seg(path, base, off, size):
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


def scan_segment(tag, path, base, off, size, role, note):
    """返回该段静态普查结果。文件缺失时 exists=False，不抛异常。"""
    result = {"tag": tag, "file": os.path.basename(path), "base": base,
              "off": off, "size": size, "role": role, "note": note,
              "exists": False}
    if not os.path.exists(path):
        info("missing", "%s 固件不存在，跳过：%s" % (tag, path))
        return result
    data, ins, bad = decode_seg(path, base, off, size)
    result.update({"exists": True, "bytes": len(data), "insn": len(ins),
                   "undecoded": bad,
                   "decode_ratio": round(bad / max(1, len(ins)), 4)})

    # ---- RLT 常量（目标 1）----
    i20, i32, raw = [], [], {}
    for c in RLT_CONSTS:
        raw[hex(c)] = len(list(
            re.finditer(re.escape(struct.pack(">H", c)), data)))
    for pc, mn, nb, v in ins:
        i20v, i32v = v.get("i20"), v.get("i32")
        if i20v in RLT_CONSTS:
            i20.append([hex(pc), mn, hex(i20v)])
        if i32v in RLT_CONSTS:
            i32.append([hex(pc), mn, hex(i32v)])
    result["rlt"] = {"decoded_i20": i20, "decoded_i32": i32, "raw_be16": raw}

    # ---- 直页端口普查（目标 1 / 目标 3）----
    reg = {}
    dp = collections.defaultdict(list)
    for pc, mn, nb, v in ins:
        ri, rj = v.get("ri"), v.get("rj")
        track(reg, mn, v)
        mr = mem_role(v)
        if mr:
            pr = reg.get(rj if mr[0] == "rj" else ri)
            if isinstance(pr, int) and pr in T1_PORTS + T3_PORTS:
                val = reg.get(ri) if mr[1] in ("st-abs", "rmw") else None
                dp[pr].append([hex(pc), mn, mr[1],
                               hex(val) if isinstance(val, int) else None])
    result["dp"] = {"0x%03X" % p: {"sites": len({r[0] for r in rows}),
                                   "rows": rows}
                    for p, rows in sorted(dp.items())}

    # ---- B 侧 0x40070000 设备（目标 2）----
    refs, init_table = [], []
    helper = {"w_0x40070012": [], "w_0x4007000E": [],
              "dp_0x482": [], "gate_0x4F": []}
    reg = {}
    for pc, mn, nb, v in ins:
        ri, rj = v.get("ri"), v.get("rj")
        track(reg, mn, v)
        i32 = v.get("i32")
        if isinstance(i32, int) and 0x40070000 <= i32 <= 0x4007002F:
            refs.append([hex(pc), mn, hex(i32)])
        mr = mem_role(v)
        if mr:
            pr = reg.get(rj if mr[0] == "rj" else ri)
            val = reg.get(ri) if mr[1] in ("st-abs", "rmw") else None
            if isinstance(pr, int) and 0x40070000 <= pr <= 0x4007002F:
                if mn in ("sth", "stb"):
                    init_table.append([hex(pc), hex(pr),
                                       hex(val) if isinstance(val, int) else None])
                if pr == 0x40070012 and mn == "sth":
                    helper["w_0x40070012"].append(
                        [hex(pc), mn, hex(val) if isinstance(val, int) else None])
                elif pr == 0x4007000E and mn == "sth":
                    helper["w_0x4007000E"].append(
                        [hex(pc), mn, hex(val) if isinstance(val, int) else None])
            elif pr == 0x482 and mn == "stb":
                helper["dp_0x482"].append(
                    [hex(pc), mn, hex(val) if isinstance(val, int) else None])
            if mn == "btstl" and reg.get(ri) == 0x4F and v.get("u4") == 2:
                helper["gate_0x4F"].append(hex(pc))
    result["b_dev"] = {"refs": refs, "helper": helper,
                        "init_table": init_table}
    return result


def grade_t1(r):
    """目标 1：RLT50 重装常量 + 0x56/0x57 RMW 簇（A 侧端口面）。"""
    if not r["exists"]:
        return "无证据", "固件缺失，未扫描"
    if r["role"] == "B":
        return "无证据", "目标 1 为 A 侧端口面；B 段不适用，未检出同构"
    decoded = {int(x[2], 16) for x in r["rlt"]["decoded_i20"]}
    n56 = r["dp"].get("0x056", {}).get("sites", 0)
    n57 = r["dp"].get("0x057", {}).get("sites", 0)
    n41 = r["dp"].get("0x041", {}).get("sites", 0)
    n43 = r["dp"].get("0x043", {}).get("sites", 0)
    aligned = r["decode_ratio"] <= 0.05
    if len(decoded) == 4:
        return "确证", ("四个子类型重装常量在 ldi:20 立即数形态同构（站点 %s）；"
                       "0x56/0x57 RMW 站点 n=%d/%d，0x41/0x43 n=%d/%d"
                       % ([x[0] for x in r["rlt"]["decoded_i20"]],
                          n56, n57, n41, n43))
    if not aligned:
        return "候选", ("指令流解码未对齐（?? 比例 %.2f），未获代码级同构；"
                       "原始 BE16 字节计数=%s" % (r["decode_ratio"],
                                                  r["rlt"]["raw_be16"]))
    if any(v > 0 for v in r["rlt"]["raw_be16"].values()):
        return "候选", "原始字节部分命中；解码后未复现四个常量的同构表"
    return "无证据", "未检出重装常量同构"


def grade_t2(r):
    """目标 2：0x40070000 helper 写序列 + 门控 + 初始化表（B 段设备）。"""
    if not r["exists"]:
        return "无证据", "固件缺失，未扫描"
    if r["role"] == "A":
        return "无证据", "目标 2 为 B 段设备；A 段不适用，未检出 0x4007xxxx 引用"
    h = r["b_dev"]["helper"]
    has_w12 = any(x[2] == "0xc0" for x in h["w_0x40070012"])
    has_w0e = any(x[2] == "0x2083" for x in h["w_0x4007000E"])
    has_dp = any(x[2] == "0x23" for x in h["dp_0x482"])
    has_gate = len(h["gate_0x4F"]) > 0
    if has_w12 and has_w0e and has_dp and has_gate:
        return "确证", ("helper 写序列同构：+0x12=0xC0、+0x0E=0x2083、直页 0x482=0x23，"
                       "前置直页 0x4F bit1 门控；初始化表 0x400700xx 站点 n=%d"
                       % len(r["b_dev"]["init_table"]))
    if len(r["b_dev"]["refs"]) > 0:
        return "候选", ("检出 0x4007xxxx 引用 n=%d，但 helper 写序列/门控未逐站点命中"
                       % len(r["b_dev"]["refs"]))
    return "无证据", "未检出 0x40070000 寄存器面引用"


def grade_t3(r):
    """目标 3：0x560 簇 + 伴生端口 census（A 侧低 4K）。"""
    if not r["exists"]:
        return "无证据", "固件缺失，未扫描"
    if r["role"] == "B":
        return "无证据", "目标 3 为 A 侧低 4K 簇；B 段不适用"
    n560 = r["dp"].get("0x560", {}).get("sites", 0)
    companions = {p: r["dp"].get(p, {}).get("sites", 0)
                  for p in ("0x040", "0x041", "0x006", "0x0B0", "0x0B1",
                            "0x0BE", "0x570", "0x572", "0x576")}
    aligned = r["decode_ratio"] <= 0.05
    if n560 >= 1 and aligned:
        return "候选", ("0x560 簇 census 命中 n=%d，伴生端口站点=%s；"
                       "vec 0x11/0x25/0x26 绑定位于运行期 RAM，静态未对照"
                       % (n560, companions))
    if n560 >= 1:
        return "候选", ("0x560 字节命中但指令流解码未对齐（?? 比例 %.2f），"
                       "簇形态未代码级复现" % r["decode_ratio"])
    return "无证据", "未检出 0x560 簇同构端口引用"


def main():
    ART.mkdir(parents=True, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)

    census = {}
    for tag, rel, base, off, size, role, note in SEGMENTS:
        path = rel if os.path.isabs(rel) else os.path.join(REPO, rel)
        if not os.path.exists(path):
            # 外部固件目录下再找一次
            path = os.path.join(FW_DIR, os.path.basename(rel))
        info("scan", "%s <- %s" % (tag, path))
        census[tag] = scan_segment(tag, path, base, off, size, role, note)

    # ---- 静态断言：基线复现（流水线自检，条件可失败）----
    a = census["d300_A"]
    check("基线: D300 A 解码出四个重装常量 0x04E1/0x1869/0x61A7/0xC34F",
          len({x[2] for x in a["rlt"]["decoded_i20"]}) == 4,
          "hits=%s" % [x[0] for x in a["rlt"]["decoded_i20"]])
    b = census["d300_B"]
    hb = b["b_dev"]["helper"]
    check("基线: D300 B helper 0xC0→+0x12 / 0x2083→+0x0E / 0x23→0x482 / 门控 0x4F",
          any(x[2] == "0xc0" for x in hb["w_0x40070012"]) and
          any(x[2] == "0x2083" for x in hb["w_0x4007000E"]) and
          any(x[2] == "0x23" for x in hb["dp_0x482"]) and
          len(hb["gate_0x4F"]) > 0,
          "w12=%s w0e=%s dp482=%s gate=%s" % (
              hb["w_0x40070012"], hb["w_0x4007000E"], hb["dp_0x482"],
              hb["gate_0x4F"]))
    check("基线: D300 A 0x560 簇 census ≥1 站点",
          a["dp"].get("0x560", {}).get("sites", 0) >= 1,
          "n=%d" % a["dp"].get("0x560", {}).get("sites", 0))

    # ---- 段级解码健康度（缺失仅 INFO）----
    for tag, r in census.items():
        if r["exists"]:
            check("解码健康: %s 指令流非空且 ?? 比例 %.2f" % (tag, r["decode_ratio"]),
                  r["insn"] > 0 and r["decode_ratio"] <= 0.10,
                  "insn=%d ??=%d" % (r["insn"], r["undecoded"]))
        else:
            info("skip", "%s 段缺失，不计入解码健康断言" % tag)

    # ---- 跨机型分级结论 ----
    targets = {"t1_rlt50": {}, "t2_dev70000": {}, "t3_flag4_560": {}}
    graders = (("t1_rlt50", grade_t1), ("t2_dev70000", grade_t2),
               ("t3_flag4_560", grade_t3))
    for tag, r in census.items():
        for tkey, gr in graders:
            grade, detail = gr(r)
            targets[tkey][tag] = {"grade": grade, "detail": detail}

    # 跨机型实质断言：D3/D3X/D300S 预期与基线同构（可失败）
    for tag in ("d3_A", "d3x_A", "d300s_A"):
        g = targets["t1_rlt50"][tag]["grade"]
        check("跨机型: %s RLT50 四常量表确证" % tag, g == "确证",
              "grade=%s" % g)
    for tag in ("d3_B", "d3x_B", "d300s_B", "d700_B"):
        g = targets["t2_dev70000"][tag]["grade"]
        check("跨机型: %s 0x40070000 helper 序列确证" % tag, g == "确证",
              "grade=%s" % g)
    for tag in ("d3_A", "d3x_A", "d300s_A"):
        g = targets["t3_flag4_560"][tag]["grade"]
        check("跨机型: %s 0x560 簇 census 命中" % tag, g in ("确证", "候选"),
              "grade=%s" % g)

    # 无证据项清单
    no_evidence = {t: [t for t, v in targets[t].items() if v["grade"] == "无证据"]
                   for t in targets}

    for t, v in targets.items():
        info("grade", "%s: %s" % (t, {k: x["grade"] for k, x in v.items()}))
    info("boundary", "本探针未跑 QEMU 动态；零命中仅代表本镜像静态扫描未检出，"
                     "不外推为固件永不访问。")

    out = {
        "meta": {
            "probe": "probe_r25_cross_model.py",
            "round": 25,
            "work_package": "C",
            "tag": "cross_model",
            "fw_dir": FW_DIR,
            "note": "静态跨机型对照；向量/槽/ICR 绑定位于运行期 RAM，本探针不对照；"
                    "外设名称不臆断；外部固件只读。",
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
    out_path = ART / "r25_cross_model.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)

    if os.environ.get("D300_R25_KEEP", "0") != "1":
        import shutil
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
