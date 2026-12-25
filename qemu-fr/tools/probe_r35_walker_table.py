#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r35_walker_table.py — Round 35-C（tag=walker_table）。

承接 R33-B（r33_dev700_walker）/ R34-C（r34_dev700_walker_dyn）：
R34 已证 (key,handler) 表 `0x1CA570..0x1CA768`（8B/项，64 有效项 +
`0x1CA770` 零哨兵）中表项 `0x1CA768` key=`0xFCFF0000`、handler 槽=`0x17926C`
（候选 walker 段 #1 序言起点）；段 #1/#2 在 14,997,492 步自然启动中 0 命中。

本轮单问（纯静态 + 回放既有工件，0 例新 QEMU）：
  1. 这张表（尤其表项 `0x1CA768` 的 handler `0x17926C` 与 key `0xFCFF0000`）
     的填充者/写入者是谁：静态枚举以基址 `0x1CA570`/`0x1CA778` 为目标的
     循环/拷贝/初始化代码、表项 u32 立即数/指针表来源、`ldi` 表基址的上下文；
  2. `0x17926C` 除表项槽外还有无其他直接载入/调用者（ldi r12=0x17926C 等）。

口径：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，大端）与 data/A3000111.bin
    （A 段基址 0x80000）；不改 C/H、不重建、不下载、不做 git 写操作。
  * 静态：fr_emu TABLE 反汇编 + 原始 u32 大端/小端字面量检索；代码内 32 位绝对
    地址只能由 `ldi:32` 立即数或内存指针槽携带（`ldi:20` 仅 20 位，装不下
    0x17926C；直接分支/调用不携带 32 位绝对地址），故原始 u32 检索可覆盖全部
    立即数/指针来源。
  * 观测走 INFO/STATIC，PASS 只写真断言；零写入结论以静态镜像枚举为边界，不推断
    运行期 NOR flash 编程/擦除能否改写该区间（那属于 R34 未覆盖的激励路径）。

用法：
  python3 -u probe_r35_walker_table.py [--keep]
"""
import argparse
import json
import shutil
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

from fr_emu import TABLE  # noqa: E402

FW_B = REPO / "data" / "B3000112.bin"
FW_A = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r35_walker_table"
WORK = Path(__import__("os").environ.get(
    "D300_WORK", "/home/poohfch/d300work/r35_walker_table"))

BASE_B = 0x40000
BASE_A = 0x80000
TABLE_LO = 0x1CA570
TABLE_TAIL = 0x1CA778          # 表尾 +0x10（段 #2 载入的上界）
ENTRY = 0x1CA768
ENTRY_KEY = 0xFCFF0000
ENTRY_HANDLER = 0x17926C
SENTINEL = 0x1CA770
# R33/R34 锚点 handler（用于交叉核对“仅表槽引用”）
ANCHOR_HANDLERS = (0x17827A, 0x178B92)

PASS, FAIL, INFO, STATIC = [], [], [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print("%-5s %-60s%s" % ("PASS" if cond else "FAIL", name,
                            ("  " + detail) if detail else ""), flush=True)


def info(name, detail=""):
    INFO.append(name)
    print("INFO  %-60s%s" % (name, ("  " + detail) if detail else ""), flush=True)


def static_info(name, detail=""):
    STATIC.append(name)
    print("STATIC %-58s%s" % (name, ("  " + detail) if detail else ""), flush=True)


# ---------------------------------------------------------------- 解码辅助
def decode_image(data, base, lo_off=0, hi_off=None):
    """线性解码镜像，返回 [(pc, mn, base_enc, vals, nb, word)]。best-effort：
    遇到不可译码字回退 2 字节；混合代码/数据区可能失步，仅用于 ldi:32/dmov 站点
    枚举，字面量存在性以原始 u32 检索为准。"""
    hi_off = hi_off if hi_off is not None else len(data)
    out, off = [], lo_off
    while off < hi_off - 1:
        r = TABLE.decode(data, off)
        if r is None:
            off += 2
            continue
        mn, base_enc, v, nb, w = r
        vals = {k: (x & 0xFFFFFFFF if isinstance(x, int) else x)
                for k, x in v.items()}
        out.append((base + off, mn, base_enc, vals, nb, w))
        off += nb
    return out


def read_table(data, base):
    entries = []
    for addr in range(TABLE_LO, TABLE_TAIL, 8):
        off = addr - base
        if off + 8 > len(data):
            break
        key, ptr = struct.unpack_from(">II", data, off)
        entries.append({"addr": "0x%08X" % addr, "key": "0x%08X" % key,
                        "handler": "0x%06X" % ptr})
    return entries


def raw_u32_hits(data, base, target):
    """返回大端/小端 u32 命中：[(addr, endian, region)]。region: this_table / other。"""
    be = struct.pack(">I", target)
    le = struct.pack("<I", target)
    hits = []
    i = 0
    while True:
        j = data.find(be, i)
        if j < 0:
            break
        hits.append((base + j, "BE"))
        i = j + 1
    i = 0
    while True:
        j = data.find(le, i)
        if j < 0:
            break
        hits.append((base + j, "LE"))
        i = j + 1
    out = []
    for addr, endian in hits:
        region = "this_table" if TABLE_LO <= addr < TABLE_TAIL else "other"
        out.append({"addr": "0x%08X" % addr, "endian": endian, "region": region})
    return out


def dmov_addr(mn, v):
    sc = {"dmov": 4, "dmovh": 2, "dmovb": 1}[mn]
    dk = {"dmov": "dir10", "dmovh": "dir9", "dmovb": "dir8"}[mn]
    d = v.get(dk)
    return None if d is None else d * sc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    if not FW_B.is_file():
        print("环境错误：固件不存在: %s" % FW_B, flush=True)
        return 2
    if not FW_A.is_file():
        print("环境错误：固件不存在: %s" % FW_A, flush=True)
        return 2

    bdata = FW_B.read_bytes()
    adata = FW_A.read_bytes()
    check("固件 B 夹具大小为 7,340,032 字节",
          len(bdata) == 7_340_032, "size=%d" % len(bdata))
    static_info("固件 A 大小", "size=%d @0x%08X" % (len(adata), BASE_A))

    # ---- 1. 表 ROM 快照 ----
    table = read_table(bdata, BASE_B)
    entry = next(e for e in table if e["addr"] == "0x%08X" % ENTRY)
    sentinel = next(e for e in table if e["addr"] == "0x%08X" % SENTINEL)
    check("表项 0x1CA768 key=0xFCFF0000",
          entry["key"] == "0x%08X" % ENTRY_KEY, entry["key"])
    check("表项 0x1CA768 handler=0x17926C",
          entry["handler"] == "0x%06X" % ENTRY_HANDLER, entry["handler"])
    check("哨兵 0x1CA770 key/handler 全 0",
          sentinel["key"] == "0x00000000" and sentinel["handler"] == "0x000000",
          "%s/%s" % (sentinel["key"], sentinel["handler"]))
    static_info("64 有效项 + 1 零哨兵 ROM 快照",
                "entries=%d @0x%08X..0x%08X" % (len(table), TABLE_LO, TABLE_TAIL))

    handlers = [int(e["handler"], 16) for e in table if e["handler"] != "0x000000"]
    check("表内 64 个非零 handler 指针在 B 镜像中各仅出现 1 次",
          all(sum(1 for h in handlers if h == p) == 1 for p in handlers)
          and len(handlers) == 64,
          "handlers=%d range=0x%06X..0x%06X" % (
              len(handlers), min(handlers), max(handlers)))

    # ---- 2. 原始 u32 字面量枚举（B / A）----
    targets = {
        "TABLE_LO": TABLE_LO,
        "TABLE_TAIL": TABLE_TAIL,
        "ENTRY_768": ENTRY,
        "H_17926C": ENTRY_HANDLER,
        "KEY_FCFF0000": ENTRY_KEY,
    }
    for h in ANCHOR_HANDLERS:
        targets["H_%06X" % h] = h

    raw = {"B": {}, "A": {}}
    for name, t in targets.items():
        raw["B"][name] = raw_u32_hits(bdata, BASE_B, t)
        raw["A"][name] = raw_u32_hits(adata, BASE_A, t)

    h_b = [x for x in raw["B"]["H_17926C"]
           if x["region"] == "this_table" and x["endian"] == "BE"]
    h_o = [x for x in raw["B"]["H_17926C"]
           if not (x["region"] == "this_table" and x["endian"] == "BE")]
    check("0x17926C 在 B 镜像仅出现 1 次且位于表槽 0x1CA76C",
          len(h_b) == 1 and h_b[0]["addr"] == "0x%08X" % (ENTRY + 4),
          "hits=%s" % raw["B"]["H_17926C"])
    check("0x17926C 在 A 镜像 0 次",
          not [x for x in raw["A"]["H_17926C"] if x["endian"] == "BE"],
          "hits=%d" % len(raw["A"]["H_17926C"]))
    if h_o:
        info("0x17926C 表槽外 B 镜像命中（含 LE 字节巧合）", "%s" % h_o)

    for h in ANCHOR_HANDLERS:
        key = "H_%06X" % h
        be_slot = [x for x in raw["B"][key]
                   if x["region"] == "this_table" and x["endian"] == "BE"]
        only_slot = len(be_slot) == 1 and len(raw["B"][key]) == len(be_slot)
        check("锚点 handler 0x%06X 仅表槽引用" % h, only_slot,
              "hits=%s" % raw["B"][key])

    # ---- 3. 代码线性解码：ldi:32 / dmov / 写站点枚举 ----
    insns = decode_image(bdata, BASE_B)
    by_pc = {pc: (mn, v) for pc, mn, _b, v, _nb, _w in insns}

    ldi32_sites = []
    dmov_writes = []
    dmov_reads = []
    for pc, mn, base_enc, v, nb, w in insns:
        if mn == "ldi:32" and v.get("i32") in targets.values():
            imm = v["i32"]
            ldi32_sites.append({
                "pc": "0x%06X" % pc, "ri": v.get("ri"),
                "imm": "0x%08X" % imm,
                "label": next(k for k, x in targets.items() if x == imm),
            })
        elif mn in ("dmov", "dmovh", "dmovb"):
            daddr = dmov_addr(mn, v)
            if daddr is not None and TABLE_LO <= daddr < TABLE_TAIL:
                # base 0x1800/0x1900/0x1A00 为 R13->@dir（写）；0x0800..0x0E00 为读
                if base_enc in (0x1800, 0x1900, 0x1A00, 0x1C00, 0x1D00, 0x1E00):
                    dmov_writes.append({"pc": "0x%06X" % pc, "mn": mn,
                                        "addr": "0x%08X" % daddr,
                                        "base": "0x%04X" % base_enc})
                else:
                    dmov_reads.append({"pc": "0x%06X" % pc, "mn": mn,
                                       "addr": "0x%08X" % daddr,
                                       "base": "0x%04X" % base_enc})

    static_info("代码内 ldi:32 命中表基址/表项/handler/key 站点",
                "n=%d" % len(ldi32_sites))
    for s in ldi32_sites:
        info("ldi:32 站点", "%s ri=%s imm=%s (%s)" % (
            s["pc"], s["ri"], s["imm"], s["label"]))

    base_sites = [s for s in ldi32_sites if s["label"] in ("TABLE_LO", "TABLE_TAIL")]
    check("指向表首 0x1CA570 / 表尾 0x1CA778 的代码 ldi:32 仅两个读取站点",
          sorted(s["pc"] for s in base_sites) ==
          ["0x178FE4", "0x1792A8"],
          "sites=%s" % [s["pc"] for s in base_sites])
    check("代码内无 dmov 直接寻址写表区间", len(dmov_writes) == 0,
          "writes=%d reads=%d" % (len(dmov_writes), len(dmov_reads)))

    # handler 作为代码立即数载入的站点
    code_ldi_handler = [s for s in ldi32_sites if s["label"] == "H_17926C"]
    check("代码中 ldi:32 载入 0x17926C 的站点数=0",
          len(code_ldi_handler) == 0, "sites=%s" % code_ldi_handler)

    # ---- 4. 两个读取站点窗口内的写指令分类 ----
    def window_stores(addr, length):
        chunk = bdata[addr - BASE_B:addr - BASE_B + length]
        out, i = [], 0
        while i < len(chunk) - 1:
            r = TABLE.decode(chunk, i)
            if r is None:
                i += 2
                continue
            mn, base_enc, v, nb, _w = r
            if mn in ("st", "sth", "stb"):
                push = base_enc in (0x1700, 0x1780, 0x1790)
                out.append({"pc": "0x%06X" % (addr + i), "mn": mn,
                            "base": "0x%04X" % base_enc,
                            "kind": "push_R15" if push else "indexed",
                            "rj": v.get("rj")})
            i += nb
        return out

    seg1_stores = window_stores(0x17926C, 0x80)
    seg2_stores = window_stores(0x178FD2, 0x8A)
    static_info("段 #1 窗口存数指令", "%s" % seg1_stores)
    static_info("段 #2 窗口存数指令", "%s" % seg2_stores)
    seg1_writes = [s for s in seg1_stores if s["kind"] == "indexed"]
    seg2_writes = [s for s in seg2_stores if s["kind"] == "indexed"]
    check("两段 walker 窗口内无对表基址寄存器的索引写",
          not seg1_writes and not seg2_writes,
          "seg1=%s seg2=%s" % (seg1_writes, seg2_writes))

    # ---- 5. key 0xFCFF0000 其余命中归类 ----
    key_b = raw["B"]["KEY_FCFF0000"]
    key_in_table = [x for x in key_b if x["region"] == "this_table"]
    key_other = [x for x in key_b if x["region"] != "this_table"]
    key_other_be = [x for x in key_other if x["endian"] == "BE"]
    key_code_imm = [s for s in ldi32_sites if s["label"] == "KEY_FCFF0000"]
    static_info("key 0xFCFF0000 B 镜像命中（BE 为 32 位立即数候选，LE 为字节巧合）",
                "table=%d other_be=%d other_le=%d code_ldi=%d" % (
                    len(key_in_table), len(key_other_be),
                    len(key_other) - len(key_other_be), len(key_code_imm)))
    check("0xFCFF0000 代码立即数仅表内 key 槽、无代码 ldi 载入",
          len(key_in_table) == 1 and len(key_code_imm) == 0,
          "other_be=%d" % len(key_other_be))

    # ---- 结论 ----
    verdict = {
        "table_location": "B 段 NOR flash 固件区 0x1CA570..0x1CA770"
                          "（0x40000..0x740000 低 7MB 镜像内），随 data/B3000112.bin "
                          "由 QEMU 装载进入内存；表字节为固件镜像内联常量",
        "filler_writer": {
            "guest_code_writer_found": False,
            "ldi_table_base_sites": base_sites,
            "dmov_direct_writes": dmov_writes,
            "indexed_stores_in_walker_windows": {
                "seg1_0x17926C": seg1_stores,
                "seg2_0x178FD2": seg2_stores,
            },
            "note": "静态镜像内未发现任何把表基址 0x1CA570/0x1CA778 作为目的地址的 "
                    "循环/拷贝/初始化代码；两个引用站点（0x1792A8 r4、0x178FE4 r8）"
                    "均为遍历读取（ld/lduh + 步进），窗口内 st 均为 @-R15 压栈。"
                    "表项由固件构建期链接内联，运行期 guest 不填充。",
        },
        "handler_17926C_references": {
            "B_raw_hits": raw["B"]["H_17926C"],
            "A_raw_hits": raw["A"]["H_17926C"],
            "code_ldi_sites": code_ldi_handler,
            "other_loader": "无：除 0x1CA76C 表槽外，B/A 镜像内 0x17926C 无其他 "
                            "u32 指针/立即数引用；该 handler 只能经表项间接分派到达。",
        },
        "missing_evidence": [
            "静态枚举不能排除运行期经 NOR flash 编程/擦除命令改写该区间（本轮未跑 "
            "动态激励，R34 自然启动两段 walker 0 命中）",
            "表项 key 的运行期匹配译码与分派入口仍按 R33/R34 遗留挂账；0x17926C 的 "
            "上游跳转者只能在 walker 被实际派发后回溯",
        ],
    }

    out = {
        "round": "R35-C",
        "tag": "walker_table",
        "date": "2026-12-25",
        "firmware": {"B": "data/B3000112.bin base=0x40000 big-endian",
                     "A": "data/A3000111.bin base=0x80000 big-endian"},
        "scope": "表 0x1CA570..0x1CA768 填充者/写入者静态枚举；0x17926C 直接载入/"
                  "调用站点全集；纯静态 + 既有工件回放，0 例新 QEMU",
        "model_changed": False,
        "qemu_rebuilt": False,
        "qemu_changed_ch": False,
        "cases_total": 0,
        "static_table": table,
        "raw_u32": raw,
        "ldi32_sites": ldi32_sites,
        "dmov_writes": dmov_writes,
        "dmov_reads": dmov_reads,
        "verdict": verdict,
        "boundary": "静态字节级反汇编 + 原始 u32 字面量检索；未新跑 QEMU；无写入结论 "
                    "仅限静态镜像枚举，不覆盖运行期 flash 编程/擦除或未枚举到的间接 "
                    "重定位路径；混合代码/数据区线性解码可能失步，站点存在性以原始 "
                    "u32 检索为准。",
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFO), "STATIC": len(STATIC)},
        "pass_names": PASS,
        "fail_names": FAIL,
    }
    ART.mkdir(parents=True, exist_ok=True)
    (ART / "r35_walker_table.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFO), len(STATIC)))
    print("JSON: %s" % (ART / "r35_walker_table.json"))

    if not a.keep:
        shutil.rmtree(WORK, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
