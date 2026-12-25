#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r33_dev700_walker.py — Round 33-B（tag=dev700_walker）。

承接 R32-B（r32_static_tables.md §2）与 R31-B（r31_dev700_entry）。本轮只读取证，
单问：候选 walker 段 `0x179270`（表首 0x1CA570 侧）与 `0x178FD8`（表尾 0x1CA778
侧）是否就是分派到 handler `0x17827A` / `0x178B92` 的遍历器；它们在自然启动里
执行吗？

口径：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，大端）；不改 C/H、不重建、不做 git 写。
  * 静态：fr_emu TABLE 反汇编两段窗口，核验表边界立即数、0x175A82 调用、间接 call。
  * 动态：优先复用 R31-B 工件（baseline_natural 14,997,492 步 / long_natural
    39,993,673 步，均 truncated=false）的 PC 命中；R31 未监控两段候选 walker PC，
    故其命中记 None（未监控），不得记 0。本轮墙钟预算内未新起 QEMU 实例。
  * 静态 ROM 可证 → check；观测 / 零命中 → info；静态证据记 STATIC；动态不可用 →
    PENDING，不计 FAIL。零命中结论均以 trace 未截断为前提。

用法：
  python3 -u probe_r33_dev700_walker.py [--keep]
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "emu"))
from fr_emu import TABLE, sx  # noqa: E402

FW_B = REPO / "data" / "B3000112.bin"
R31_JSON = REPO / "results" / "analysis" / "artifacts" / \
    "r31_dev700_entry" / "r31_dev700_entry.json"
ART = REPO / "results" / "analysis" / "artifacts" / "r33_dev700_walker"
BASE = 0x40000
TRACE_LIMIT = 15_000_000

# 被监控 PC（候选 walker 两段 + 等待器兄弟 + 两个目标 handler）
MON = {
    "walker_head_0x179270": 0x179270,
    "walker_tail_0x178FD8": 0x178FD8,
    "waiter_0x175A82": 0x175A82,
    "handler_0x17827A": 0x17827A,
    "handler_0x178B92": 0x178B92,
}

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


def decode(addr, length):
    data = FW_B.read_bytes()
    chunk = data[addr - BASE:addr - BASE + length]
    out, i = [], 0
    while i < len(chunk) - 1:
        r = TABLE.decode(chunk, i)
        if r is None:
            i += 2
            continue
        mn, _bs, v, nb, _w = r
        vals = {k: (x & 0xFFFFFFFF if isinstance(x, int) else x)
                for k, x in v.items()}
        out.append({"pc": "0x%06X" % (addr + i), "mn": mn, "v": vals})
        i += nb
    return out


def ldi32_map(insns):
    res = {}
    for ins in insns:
        if ins["mn"] == "ldi:32":
            raw = ins["v"].get("i32", 0)
            imm = int(raw, 16) if isinstance(raw, str) else (raw & 0xFFFFFFFF)
            res[ins["pc"]] = {"ri": ins["v"].get("ri"), "imm": imm & 0xFFFFFFFF}
    return res


def find_call(insns, target_ri):
    """返回窗口内对指定寄存器做 call:d/call 的 PC 列表。"""
    hits = []
    for ins in insns:
        if ins["mn"] in ("call", "call:d", "callr", "callrs") and \
                ins["v"].get("ri") == target_ri:
            hits.append(ins["pc"])
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.parse_args()

    if not FW_B.is_file():
        print("环境错误：固件不存在: %s" % FW_B, flush=True)
        return 2

    check("固件夹具大小为 7,340,032 字节",
          FW_B.stat().st_size == 7_340_032,
          "size=%d" % FW_B.stat().st_size)

    # ---- 静态解码两段候选 walker ----
    seg1 = decode(0x17926C, 0x80)   # 表首 0x1CA570 侧
    seg2 = decode(0x178FD2, 0x8A)   # 表尾 0x1CA778 侧
    m1, m2 = ldi32_map(seg1), ldi32_map(seg2)

    imm1 = {pc: v["imm"] for pc, v in m1.items()}
    imm2 = {pc: v["imm"] for pc, v in m2.items()}
    static_info("段1 0x17926C..0x1792EB 反汇编",
                "ldi32=%s" % {k: hex(x) for k, x in imm1.items()})
    static_info("段2 0x178FD2..0x17905B 反汇编",
                "ldi32=%s" % {k: hex(x) for k, x in imm2.items()})

    # 锚点核验（全部直接对照固件字节解码结果）
    check("段1 载入表首立即数 0x1CA570",
          any(x == 0x1CA570 for x in imm1.values()),
          "pc=%s" % [k for k, x in imm1.items() if x == 0x1CA570])
    check("段1 载入等待器 0x175A82",
          any(x == 0x175A82 for x in imm1.values()),
          "pc=%s" % [k for k, x in imm1.items() if x == 0x175A82])
    check("段2 载入表尾立即数 0x1CA778",
          any(x == 0x1CA778 for x in imm2.values()),
          "pc=%s" % [k for k, x in imm2.items() if x == 0x1CA778])
    check("段2 载入等待器 0x175A82",
          any(x == 0x175A82 for x in imm2.values()),
          "pc=%s" % [k for k, x in imm2.items() if x == 0x175A82])
    check("段2 载入状态块 0x9F59EE68",
          any(x == 0x9F59EE68 for x in imm2.values()),
          "pc=%s" % [k for k, x in imm2.items() if x == 0x9F59EE68])

    call12 = find_call(seg1, 12)
    call22 = find_call(seg2, 12)
    info("段1 经 r12 调用点", "pcs=%s" % call12)
    info("段2 经 r12 调用点", "pcs=%s" % call22)

    # 间接 call（候选 handler 分派点）：带 ri 寄存器调用，ri!=12（非等待器调用）
    def reg_calls(insns):
        return [ins["pc"] for ins in insns
                if ins["mn"] in ("call", "callr", "callrs")
                and ins["v"].get("ri") not in (None, 12)]
    ind1, ind2 = reg_calls(seg1), reg_calls(seg2)
    info("段1 寄存器间接 call 候选", "pcs=%s" % ind1)
    info("段2 寄存器间接 call 候选", "pcs=%s" % ind2)

    # ---- 复用 R31-B 动态命中 ----
    inherited = {}
    r31 = json.loads(R31_JSON.read_text(encoding="utf-8"))
    cases = r31.get("dynamic", {}).get("cases", {})

    def inherit(case):
        c = cases.get(case)
        if not c:
            return None
        h = c["hits"]
        return {
            "steps": c["trace_steps"],
            "truncated": c["truncated"],
            "source": "r31_dev700_entry",
            "hits": {
                "0x17827A": h.get("T1R_0x17827A"),
                "0x178B92": h.get("T2_0x178B92"),
                "0x175A82": h.get("brother_A_175A82"),
                "walker_head_0x179270": None,
                "walker_tail_0x178FD8": None,
            },
            "note": "两段候选 walker PC 未列入 R31 监控，命中记 None（未监控，非 0）",
        }

    base = inherit("baseline_natural")
    long = inherit("long_natural")
    if base:
        inherited["baseline_natural"] = base
        check("R31 基线 trace 未截断", base["truncated"] is False,
              "steps=%d limit=%d" % (base["steps"], TRACE_LIMIT))
        z = all(base["hits"][k] == 0 for k in ("0x17827A", "0x178B92", "0x175A82"))
        check("R31 基线 handler/等待器 0 命中", z,
              "27A=%d B92=%d 5A82=%d" % (
                  base["hits"]["0x17827A"], base["hits"]["0x178B92"],
                  base["hits"]["0x175A82"]))
    if long:
        inherited["long_natural"] = long
        check("R31 长窗 trace 未截断", long["truncated"] is False,
              "steps=%d" % long["steps"])
        z = all(long["hits"][k] == 0 for k in ("0x17827A", "0x178B92", "0x175A82"))
        check("R31 长窗 handler/等待器 0 命中", z,
              "27A=%d B92=%d 5A82=%d" % (
                  long["hits"]["0x17827A"], long["hits"]["0x178B92"],
                  long["hits"]["0x175A82"]))

    # ---- 静态结构判断 ----
    # 段1：0x1792C8 add r4,8（步长 8，与 8 字节/项表一致）；0x1792DA ld r0,[r4]
    #       后 0x1792DC call r0（候选分派点）；匹配条件对照 0x9F59EECA 状态字。
    # 段2：0x179006 add r8,12（步长 0xC，非 8）；从 0x1CA778 起向前/后遍历，
    #       匹配值取自 0x9F59EE68；窗口内未见对表项 key 的直接比较译码闭环。
    seg1_stride = [ins["pc"] for ins in seg1
                   if ins["mn"] == "add" and ins["v"].get("u4") == 8]
    seg2_stride = [ins["pc"] for ins in seg2
                   if ins["mn"] == "add" and ins["v"].get("u4") == 12]
    static_info("段1 表项步进(add #8)", "pcs=%s" % seg1_stride)
    static_info("段2 表项步进(add #12)", "pcs=%s" % seg2_stride)

    verdict = {
        "status": "STATIC",
        "proven_walker": False,
        "head_segment": {
            "range": "0x17926C..0x1792EB",
            "table_boundary": "0x1CA570 (表首) @0x1792A8 ldi r4",
            "waiter_call": "0x179274 call:d r12=0x175A82",
            "indirect_call": ind1,
            "stride8": seg1_stride,
            "note": "窗口内含 add r4,8 步进与 ld r0,[r4]/call r0 候选分派点；"
                    "key 比较条件对照 0x9F59EECA 状态字，槽位偏移(key/handler)未在窗口内闭环。",
        },
        "tail_segment": {
            "range": "0x178FD2..0x17905B",
            "table_boundary": "0x1CA778 (表尾+0x10) @0x178FE4 ldi r8",
            "waiter_call": "0x178FF0 call:d r12=0x175A82",
            "indirect_call": ind2,
            "stride12": seg2_stride,
            "note": "步长 0xC（非 8 字节/项）；匹配值取自 0x9F59EE68；"
                    "窗口内未译码出对 64 项表 key 的直接命中比较与 handler 槽调用。",
        },
        "dynamic": {
            "status": "PENDING",
            "reason": "本轮墙钟预算内未新起 QEMU 实例；动态命中复用 R31-B 工件",
            "cases": inherited,
        },
        "missing_evidence": [
            "两段候选 walker PC 在 R31 基线/长窗均未监控，自然启动是否执行未知（非 0 命中）",
            "段1 间接 call r0 所取槽位是 key 还是 handler(u32) 需向下一窗口译码确认",
            "段2 步长 0xC 与 8 字节/项表不符，需确认其遍历的是另一链表/邻表而非 0x1CA570 表",
            "入口/调用者（谁跳到 0x17926C / 0x178FD2）未回溯；0x175A82 内是否完成 key 比较与 handler 分派未读",
        ],
    }

    out = {
        "round": "R33-B",
        "tag": "dev700_walker",
        "date": "2026-12-25",
        "firmware": {"B": "data/B3000112.bin base=0x40000 TBR=0xEFC00 big-endian"},
        "scope": "候选 walker 0x179270/0x178FD8 是否分派到 0x17827A/0x178B92；自然启动是否执行",
        "model_changed": False,
        "qemu_rebuilt": False,
        "qemu_changed_ch": False,
        "boundary": "静态字节级反汇编 + R31-B 只读快照复用；零命中仅针对 R31 已监控的 "
                    "handler/waiter；候选 walker 未监控不得记 0；本轮未新跑 QEMU。",
        "monitored": {k: hex(v) for k, v in MON.items()},
        "static": {
            "seg1": seg1,
            "seg2": seg2,
            "ldi32_seg1": {k: hex(x) for k, x in imm1.items()},
            "ldi32_seg2": {k: hex(x) for k, x in imm2.items()},
        },
        "verdict": verdict,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFO), "STATIC": len(STATIC)},
        "pass_names": PASS,
        "fail_names": FAIL,
    }

    ART.mkdir(parents=True, exist_ok=True)
    (ART / "r33_dev700_walker.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFO), len(STATIC)))
    print("JSON: %s" % (ART / "r33_dev700_walker.json"))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
