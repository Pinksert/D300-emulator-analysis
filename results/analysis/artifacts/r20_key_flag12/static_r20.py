#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""static_r20.py — R20 静态解码：收帧路径 0x16F020 / 0x16F2F2 / 0x1641C4 / 调度器 0x16BDA8。

只读 ROM，不改 C/H。输出：
  1. 目标例程的调用者（相对 call / call:32 ldi:32+call 两类 xref）；
  2. 关键 GP 块 / 队列锚点 / 状态字节 0x9F5A106B 的直接 ldi:32 引用与读/写归属；
  3. 关键区间反汇编文本（0x16F2F2、0x1641C4 主循环、0x16BDA8 调度器、0x167EC0 入口、
     0x16503E / 0x174BE4 队列写点、0x1BC490 / 0x1BC480 IPC 分发段）；
  4. IPC 分发段（0x1BC020 表 + 0x1BC480/0x1BC490）是否回链到 0x16F020 / 0x1641C4。
"""
import bisect
import collections
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "emu"))
from fr_emu import TABLE  # noqa: E402

FW = ROOT / "data" / "B3000112.bin"
BASE = 0x40000
data = FW.read_bytes()
N = len(data)


def insns(lo, hi):
    out, off = [], lo - BASE
    while off < N - 2 and BASE + off < hi:
        ins = TABLE.decode(data, off)
        if ins is None:
            out.append({"pc": BASE + off, "mn": "??", "vals": {}, "size": 2})
            off += 2
            continue
        mn, _b, vals, size, _w = ins
        out.append({"pc": BASE + off, "mn": mn, "vals": dict(vals), "size": size})
        off += size
    return out


ALL = insns(BASE, BASE + N)
BY = {x["pc"]: i for i, x in enumerate(ALL)}


def call_xrefs():
    """返回 (相对 call 站点, call:32 站点)，target -> [site]。"""
    rel, abs32 = collections.defaultdict(list), collections.defaultdict(list)
    for i, x in enumerate(ALL):
        w = struct.unpack_from(">H", data, x["pc"] - BASE)[0]
        if (w & 0xF000) == 0xD000:
            d = w & 0xFFF
            d -= 0x1000 if d & 0x800 else 0
            t = x["pc"] + 2 + d * 2
            if BASE <= t < BASE + N:
                rel[t].append(x["pc"])
        if (w & 0xFFF0) == 0x9F80 and x["vals"].get("ri") is not None:
            if i + 1 < len(ALL) and ALL[i + 1]["mn"] in ("call", "call:d"):
                t = x["vals"]["i32"]
                abs32[t].append(ALL[i + 1]["pc"])
    return rel, abs32


REL, ABS32 = call_xrefs()

TARGETS = {
    "copy_routine_0x16F020": 0x16F020,
    "recv_stack_0x16F2F2": 0x16F2F2,
    "svc_task_loop_0x1641C4": 0x1641C4,
    "dispatcher_0x16BDA8": 0x16BDA8,
    "tbl_lookup_0x16BD86": 0x16BD86,
    "handler_0x167EC0": 0x167EC0,
    "handler_0x1646A8": 0x1646A8,
    "queue_write_0x16503E": 0x16503E,
    "queue_write_0x174BE4": 0x174BE4,
}

xref = {}
for name, t in TARGETS.items():
    xref[name] = {
        "target": "0x%06X" % t,
        "rel_callers": ["0x%06X" % s for s in sorted(REL.get(t, []))],
        "abs_callers": ["0x%06X" % s for s in sorted(ABS32.get(t, []))],
    }

# ---- GP / 队列 / 状态字节直接 ldi:32 引用 ----
GP = 0x9F59EE68
TARGETS2 = {
    "GP_BASE": GP, "GP_CMD": GP + 0x62, "GP_D64": GP + 0x64,
    "GP_PTR9C": GP + 0x9C, "GP_CHK_A4": GP + 0xA4,
    "QUEUE_A": 0x9F58D088, "QUEUE_B": 0x9F58D078,
    "A106B": 0x9F5A106B, "A0284": 0x9F5A0284, "A0290": 0x9F5A0290,
}
refs = []
for x in ALL:
    if x["mn"] != "ldi:32":
        continue
    imm = x["vals"].get("i32")
    if imm in TARGETS2.values():
        nxt = next((y for y in ALL if y["pc"] > x["pc"]), None)
        role = "unknown"
        if nxt is not None:
            if nxt["mn"].startswith("ld"):
                role = "read"
            elif nxt["mn"].startswith("st"):
                role = "write"
        refs.append({
            "pc": "0x%06X" % x["pc"],
            "target": next(k for k, v in TARGETS2.items() if v == imm),
            "imm": "0x%08X" % imm, "role": role,
            "next": "0x%06X:%s" % (nxt["pc"], nxt["mn"]) if nxt else None,
        })

# 0x9F5A106B 的全部存储写点（含寄存器间接：先 ldi:32 到 reg，下一条 st）
a106b_writes = [r for r in refs if r["target"] == "A106B" and r["role"] == "write"]

# ---- 反汇编区间 ----
def dis(lo, hi):
    rows = []
    for x in insns(lo, hi):
        v = x["vals"]
        rows.append({"pc": "0x%06X" % x["pc"], "mn": x["mn"],
                      "vals": {k: ("0x%X" % z) if isinstance(z, int) else z
                               for k, z in v.items()}})
    return rows

DIS = {
    "recv_stack_0x16F2F2": dis(0x16F2F2, 0x16F480),
    "svc_loop_0x1641C4": dis(0x1641C4, 0x164340),
    "dispatcher_0x16BDA8": dis(0x16BDA8, 0x16BE40),
    "handler_entry_0x167EC0": dis(0x167EC0, 0x167F60),
    "queue_write_0x16503E": dis(0x165000, 0x165080),
    "queue_write_0x174BE4": dis(0x174B80, 0x174C30),
    "ipc_dispatch_0x1BC480": dis(0x1BC480, 0x1BC560),
}

# ---- IPC 表 0x1BC020：70 项 16B (buf, len, dir, handler) ----
ipc_table = []
for i in range(70):
    a = 0x1BC020 + i * 16
    buf, ln, d, h = struct.unpack_from(">IIHH", data, a - BASE)
    ipc_table.append({"idx": i, "buf": "0x%08X" % buf, "len": ln, "dir": d,
                      "handler": "0x%06X" % h})

# ---- IPC 段是否调用 GP 收帧/调度例程 ----
ipc_calls = set()
for t in (0x16F020, 0x16F2F2, 0x1641C4, 0x16BDA8, 0x167EC0, 0x1646A8):
    for s in REL.get(t, []):
        if 0x1BC000 <= s < 0x1BD000:
            ipc_calls.add(("rel", t, s))
    for s in ABS32.get(t, []):
        if 0x1BC000 <= s < 0x1BD000:
            ipc_calls.add(("abs", t, s))

out = {
    "xref": xref,
    "gp_refs": refs,
    "a106b_writes": a106b_writes,
    "disasm": DIS,
    "ipc_table": ipc_table,
    "ipc_calls_gp_path": ["%s 0x%06X <- 0x%06X" % z for z in sorted(ipc_calls)],
}

ART = ROOT / "results" / "analysis" / "artifacts" / "r20_key_flag12"
(ART / "static_r20.json").write_text(
    json.dumps(out, ensure_ascii=False, indent=2, default=str))
print("xref / refs / ipc written to", ART / "static_r20.json")
for name, r in xref.items():
    print(name, r["target"], "rel=", r["rel_callers"], "abs=", r["abs_callers"])
print("A106B writes:", a106b_writes)
print("IPC->GP-path calls:", out["ipc_calls_gp_path"])
