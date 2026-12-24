#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r26_dev700_dispatch.py — Round 26-B（tag=dev700_dispatch）。

承接 R25-B（r25_dev700_chain.md / probe_r25_dev700_chain.py）：
定位 B 侧 0x40070000（vec 0x37/0x38）→ ISR → tid8 派发链下一段取证。

本轮范围（不改 C/H、不重建、不 git）：
  * 静态：0x170672 / 0x170882 派发者 / 回调表 / 偏移表；gate5AB0 bit 上游；
    0x4F bit1 写者扩大普查；0x65000000 / 0x65000184 引用与写者。
  * 动态：自然启动复现 R25；reglog 0x4049E 路径；反事实 A（0x4F bit1 极性）；
    反事实 B（gate5AB0 门控位 poke + inject vec 0x37/0x38）。

口径：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，TBR 0xEFC00，大端）；
    gdbstub 全程只读快照，不对内核 RAM 挂 D300_WATCH 字节 watch。
  * 静态 ROM 可证 → check；观测 / 零命中 → info；动态不可用 → PENDING，不计 FAIL。
  * 诊断注入 / poke 反事实仅记 INFO，不作为自然启动 / 真机行为证明。
  * trace 必须确认 steps < limit 未截断后才写“零命中”结论。

用法：
  D300_QEMU=/path/to/qemu-system-fr python3 -u probe_r26_dev700_dispatch.py [--keep]
"""
import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))
from fr_emu import TABLE, sx  # noqa: E402

import probe_natural_fat32 as pnf  # noqa: E402

FW = REPO / "data" / "B3000112.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r26_dev700_dispatch"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r26_dev700_dispatch"))
BASE = 0x40000
TRACE_LIMIT = 15_000_000

TBR = 0xEFC00
TCB_T8 = 0x68000270
EE68 = 0x9F59EE68
EE64 = 0x9F59EE64
A106B = 0x9F5A106B
ANCHOR = 0x9F59EF50
ANCHOR70 = 0x9F59EF70
ANCHORB0 = 0x9F59EFB0
GATE5AB0 = 0x9F595AB0
STATE_BLOCK = 0x65000000
STATE184 = 0x65000184
DP4F = 0x4F
DP482 = 0x482
DEV12 = 0x40070012
DEV0E = 0x4007000E
ICR37 = 0x467
ICR38 = 0x468

# 静态登记表（PC: 站点名）
SITES = {
    "vec37_isr_0x172E9E": 0x172E9E,
    "vec38_isr_0x172F2A": 0x172F2A,
    "helper_0x4049E": 0x4049E,
    "helper_gate_0x404A2": 0x404A2,
    "helper_w12_0x404B8": 0x404B8,
    "helper_w0E_0x404C4": 0x404C4,
    "helper_w482_0x404CC": 0x404CC,
    "setup_func_0x170672": 0x170672,
    "cleanup_func_0x170882": 0x170882,
    "sta_tsk8_0x170866": 0x170866,
    "ter_tsk8_0x1708F6": 0x1708F6,
    "tid8_entry_0x170A64": 0x170A64,
    "frame_loop_A_0x1641B0": 0x1641B0,
    "frame_loop_top_0x1641C4": 0x1641C4,
    "frame_loop_B_0x17383C": 0x17383C,
    "isr37_helper_chain_0x172E42": 0x172E42,
    "isr37_report_0x172D12": 0x172D12,
    "isr38_helper_chain_0x172E70": 0x172E70,
    "gate_rmw_0x178BE8": 0x178BE8,
    "ee68_write_0x1706D2": 0x1706D2,
}

GATES = {
    "EE68": EE68,
    "EE64": EE64,
    "A106B": A106B,
    "anchor_0x9F59EF50": ANCHOR,
    "anchor70_0x9F59EF70": ANCHOR70,
    "anchorB0_0x9F59EFB0": ANCHORB0,
    "gate5AB0": GATE5AB0,
    "dp4F": DP4F,
    "dp482": DP482,
    "dev12": DEV12,
    "dev0E": DEV0E,
    "sb00_0x65000000": STATE_BLOCK,
    "sb184_0x65000184": STATE184,
}

PASS, FAIL, INFOS, STATIC = [], [], [], []


def check(name, cond, detail=""):
    print("%s  %-70s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def info(name, detail=""):
    print("INFO  %-70s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def static_info(name, detail=""):
    print("STATIC  %-68s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    STATIC.append(name)


def decode(data):
    pcs, mns, vals, sizes, bses = [], [], [], [], []
    off = 0
    while off < len(data) - 2:
        r = TABLE.decode(data, off)
        if r is None:
            off += 2
            continue
        mn, bs, v, size, _w = r
        pcs.append(BASE + off)
        mns.append(mn)
        vals.append(v)
        sizes.append(size)
        bses.append(bs)
        off += size
    return pcs, mns, vals, bses


def recover(pcs, mns, vals, idx, reg, look=4):
    """紧回溯寄存器立即数：仅认紧邻窗口内 ldi:20/ldi:32 直接装该寄存器。

    R26-B 收紧：look=4、不追 mov 链，避免把远处无关 ldi 基址误判为直页写者
    （R26 初版 24 条 lookback + mov 链在 58 处误报）。
    """
    k = idx - 1
    while k >= 0 and idx - k <= look:
        v = vals[k]
        mn = mns[k]
        if mn == "ldi:20" and v.get("ri") == reg:
            return sx(v.get("i20", 0), 20) & 0xFFFFFFFF
        if mn == "ldi:32" and v.get("ri") == reg:
            return v.get("i32")
        k -= 1
    return None


def branch_target(pc, v):
    for k in ("rel9", "rel12"):
        if k in v:
            disp = sx(v[k], 8) * 2 if k == "rel9" else sx(v[k], 11) * 2
            return (pc + 2 + disp) & 0xFFFFFFFF
    return None


def static_checks(data, pcs, mns, vals, bses):
    idx = {pc: i for i, pc in enumerate(pcs)}

    # S1. B 侧任务描述表：表头 0x54BFC，tid8 k=7 记录入口 0x170A64 / TCB 0x68000270
    hdr = struct.unpack_from(">I", data, 0x54BFC - BASE)[0]
    count, stride = hdr >> 16, hdr & 0xFFFF
    check("S1 任务表表头 count=28 stride=0x1C",
          count == 28 and stride == 0x1C, "0x%08X" % hdr)
    rec = 0x54C00 + 7 * 0x1C
    tcb = struct.unpack_from(">I", data, rec - BASE)[0]
    entry = struct.unpack_from(">I", data, rec + 0x10 - BASE)[0]
    check("S1 tid8 记录 TCB=0x68000270", tcb == TCB_T8, "0x%08X" % tcb)
    check("S1 tid8 记录入口=0x170A64", entry == 0x170A64, "0x%08X" % entry)

    # S2. helper 0x4049E 门控极性 + 写块
    g = idx[0x404A2]
    bne = idx[0x404A4]
    check("S2 helper 门控 btstl #2 [0x4F]（掩码 0x02=bit1）",
          mns[g] == "btstl" and vals[g].get("u4") == 2,
          "ins=%s" % vals[g])
    tgt = branch_target(pcs[bne], vals[bne])
    check("S2 bne 早退分支目标==0x404AA（bit1=1 跳过写块）",
          mns[bne].startswith("bne") and tgt == 0x404AA,
          "target=0x%06X" % (tgt or 0))
    w12 = idx.get(0x404B8); w0E = idx.get(0x404C4); w482 = idx.get(0x404CC)
    check("S2 写块站点 0x404B8/0x404C4/0x404CC 全部可解码",
          w12 is not None and w0E is not None and w482 is not None)
    # 写块 0x404AC：ROM 内无 u32 指针、无相对 call/bra/jmp 指向（R26 复核 R24 口径）
    wb_ptr = [BASE + o for o in range(0, len(data) - 3, 4)
              if struct.unpack_from(">I", data, o)[0] == 0x404AC]
    wb_call = []
    for i, mn in enumerate(mns):
        if mn in ("call", "bra", "jmp"):
            t = branch_target(pcs[i], vals[i])
            if t == 0x404AC:
                wb_call.append(pcs[i])
    check("S2 写块 0x404AC 无 ROM 相对调用/跳转", wb_call == [],
          "callers=%s" % [hex(x) for x in wb_call])
    check("S2 写块 0x404AC 无 ROM 32 位指针", wb_ptr == [],
          "ptr=%s" % [hex(x) for x in wb_ptr])

    # S3. gate5AB0 访问站点普查（读 / 写 / 门控位）
    acc = []
    for i, mn in enumerate(mns):
        if mn == "ldi:32" and vals[i].get("i32") == GATE5AB0:
            reg = vals[i].get("ri")
            j = i + 1
            acc.append({"ldi_pc": pcs[i], "reg": reg,
                        "next": mns[j], "next_v": str(vals[j])})
    rmw = [a for a in acc if a["next"] == "ldub"]
    check("S3 gate5AB0 RMW 写者站点 0x178BE8 存在",
          any(a["ldi_pc"] == 0x178BCA for a in rmw),
          "rmw=%s" % [hex(a["ldi_pc"]) for a in rmw])
    static_info("S3 gate5AB0 访问站点",
                "n=%d %s" % (len(acc), [hex(a["ldi_pc"]) for a in acc]))
    # 门控 0x1706C4：btstl u4=1（掩码 0x01=bit0）——复核原始解码
    g6 = idx[0x1706C4]
    check("S3 0x1706C4 门控 btstl u4=1（掩码 0x01=bit0）",
          mns[g6] == "btstl" and vals[g6].get("u4") == 1,
          "ins=%s" % vals[g6])

    # S4. 0x170672 / 0x170882 派发者：无相对 call、无 ROM u32 指针
    rel_call = []
    for i, mn in enumerate(mns):
        if mn == "call":
            t = branch_target(pcs[i], vals[i])
            if t in (0x170672, 0x170882, 0x170866, 0x1708F6):
                rel_call.append(pcs[i])
    check("S4 0x170672/0x170882 无 ROM 相对调用者", rel_call == [],
          "callers=%s" % [hex(x) for x in rel_call])
    ptr = []
    for off in range(0, len(data) - 3, 4):
        w = struct.unpack_from(">I", data, off)[0]
        if w in (0x170672, 0x170882):
            ptr.append(BASE + off)
    check("S4 ROM 内无 0x170672/0x170882 32 位函数指针", ptr == [],
          "ptr=%s" % [hex(x) for x in ptr])
    # 0x1263E0（int 0x40 服务包装）引用站点
    h126 = [pcs[i] for i, mn in enumerate(mns)
            if mn == "ldi:32" and vals[i].get("i32") == 0x1263E0]
    static_info("S4 0x1263E0 服务包装引用站点", "n=%d" % len(h126))

    # S5. 0x65000000 / 0x65000184 引用站点
    sb = []
    for i, mn in enumerate(mns):
        if mn == "ldi:32" and vals[i].get("i32") in (STATE_BLOCK, STATE184):
            sb.append({"pc": pcs[i], "val": vals[i]["i32"],
                       "next": mns[i + 1] if i + 1 < len(mns) else ""})
    s184 = [a for a in sb if a["val"] == STATE184]
    check("S5 0x65000184 由 ISR 0x172ECA 装载",
          any(a["pc"] == 0x172ECA for a in s184),
          "sites=%s" % [hex(a["pc"]) for a in s184])
    static_info("S5 0x65000000/0x184 引用站点",
                "n=%d（0x184=%d）" % (len(sb), len(s184)))

    # S6. 0x4F 写者普查：直接寻址 dmovb（按 base 判方向，fr_emu.py:775-790）/
    # 位操作 / 寄存器间接（可恢复基址）。
    #   读：base 0x0800/0x0900/0x0A00/0x0C00/0x0D00/0x0E00/0x0B00
    #   写：base 0x1800/0x1900/0x1A00/0x1C00/0x1D00/0x1E00/0x1B00
    DMOV_WR = (0x1800, 0x1900, 0x1A00, 0x1C00, 0x1D00, 0x1E00, 0x1B00)
    dp_writes = []
    dp_bitop = []
    for i, mn in enumerate(mns):
        if mn in ("stb", "sth", "st"):
            op1, op2 = vals[i].get("op1"), vals[i].get("op2")
            base = (op1 << 8) | (op2 or 0)
            if base in (0x1400, 0x1500, 0x1600):
                a = recover(pcs, mns, vals, i, vals[i].get("rj"))
                if a is not None and (a & 0xFFFFFFFF) == DP4F:
                    dp_writes.append(pcs[i])
        elif mn in ("borl", "bandl", "borh", "bandh", "beorl", "beorh"):
            a = recover(pcs, mns, vals, i, vals[i].get("ri"))
            if a is not None and (a & 0xFFFFFFFF) == DP4F:
                dp_bitop.append(pcs[i])
        elif mn == "dmovb" and vals[i].get("dir8") == DP4F:
            if bses[i] in DMOV_WR:
                dp_writes.append(pcs[i])
    check("S6 无 0x4F 位操作 / 立即数寄存器间接写者", dp_bitop == [],
          "bitop=%s" % [hex(x) for x in dp_bitop])
    static_info("S6 dmovb/寄存器间接写 0x4F 站点（数据来自 r13/[r13]）",
                "n=%d %s" % (len(dp_writes), [hex(x) for x in dp_writes]))

    # S7. 模型默认关门控
    hw_dir = REPO / "qemu-fr" / "hw" / "fr"
    c_text = (hw_dir / "nikon_d300.c").read_text(errors="replace")
    check("S7 nikon_d300.c 含 D300_B_DEV700 默认关门控",
          'd300_env_on("D300_B_DEV700")' in c_text)
    check("S7 nikon_d300.c 含 dev700 定时器回调/武装路径",
          "dev700_timer_cb" in c_text and "D300_DEV700_CH7" in c_text)

    # 不可静态解析寻址形式普查（R25 口径）
    census = {}
    for mn in ("stb", "sth", "st"):
        for i, m in enumerate(mns):
            if m == mn:
                k = (mn, vals[i].get("op1"), vals[i].get("op2"))
                census[k] = census.get(k, 0) + 1
    static_info("S6 store 寻址形式普查", "sites=%d" % sum(census.values()))

    return {
        "task_table_header": "0x%08X" % hdr,
        "tid8_tcb": "0x%08X" % tcb,
        "tid8_entry": "0x%08X" % entry,
        "gate5AB0_accessors": [hex(a["ldi_pc"]) for a in acc],
        "gate_rmw_writer": "0x178BE8",
        "rel_callers_170672_882": [hex(x) for x in rel_call],
        "rom_ptr_170672_882": [hex(x) for x in ptr],
        "h1263E0_sites": [hex(x) for x in h126],
        "state_block_refs": [{"pc": hex(a["pc"]), "val": "0x%08X" % a["val"]}
                             for a in sb],
        "dp4f_resolved_writers": [hex(x) for x in dp_writes],
        "store_census": {("%s/%s/%s" % k): v for k, v in census.items()},
    }


def find_qemu():
    cands = [os.environ.get("D300_QEMU"), os.environ.get("QEMU"),
             "/home/poohfch/qemu/build-fr/qemu-system-fr"]
    for c in cands:
        if c and Path(c).is_file():
            try:
                r = subprocess.run([c, "-version"], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=5)
                if r.returncode == 0:
                    return Path(c)
            except OSError as e:
                info("QEMU 二进制不可执行", "%s: %s" % (c, e))
                continue
    return None


def run_case(qemu, work, tag, enable_dev700, inject=None, pokeset=None,
             reglog_pc=0, dumpmem=None):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    trace = rd / "trace.tr"
    pnf.build_fat32_image(str(img), pnf.GEOM4)

    kw = dict(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C", D300_KEY="1")
    if enable_dev700:
        kw["D300_B_DEV700"] = "1"
        kw["D300_B_DEV700_LOG"] = "1"
    env = pnf.base_env(**kw)

    port = pnf.free_port()
    args = [str(qemu), "-M", "d300-b", "-bios", str(FW), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf),
            "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]
    if inject:
        args += ["-global", "fr-cpu.inject-at-step=%d" % inject["at"],
                 "-global", "fr-cpu.inject-vec=0x%x" % inject["vec"],
                 "-global", "fr-cpu.inject-level=0x%x" % inject["level"]]
    if pokeset:
        args += ["-global", "fr-cpu.poke-on-pc=0x%X" % pokeset["pc"],
                 "-global", "fr-cpu.poke-set=" + pokeset["set"]]
    if reglog_pc:
        args += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reglog_pc,
                 "-global", "fr-cpu.reglog-max=8"]
    if dumpmem:
        args += ["-global", "fr-cpu.dumpmem-on-pc=0x%X" % dumpmem["pc"],
                 "-global", "fr-cpu.dumpmem-addr=0x%X" % dumpmem["addr"],
                 "-global", "fr-cpu.dumpmem-len=0x%X" % dumpmem["len"]]

    p = g = None
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        g.cont()
        time.sleep(6.0)
        g.interrupt()

        vals = {"bytes": {}, "tcbs": {}, "hits": {}, "icr": {},
                "state_block": None, "state184": None, "trace_steps": 0,
                "truncated": None, "reglog": [], "dev700_log": [],
                "ram_ptrs": [], "poke_lines": [], "poke_hit": None}
        for name, a in GATES.items():
            vals["bytes"][name] = g.read(a, 1)[0]
        blob = g.read(TCB_T8, 0x20)
        vals["tcbs"]["T8"] = {
            "backptr": struct.unpack_from(">I", blob, 0)[0],
            "state": struct.unpack_from(">I", blob, 8)[0],
            "wfmode": struct.unpack_from(">H", blob, 0x0E)[0],
            "waiptn": struct.unpack_from(">I", blob, 0x14)[0],
        }
        vals["icr"]["vec37"] = g.read(ICR37, 1)[0]
        vals["icr"]["vec38"] = g.read(ICR38, 1)[0]
        vals["state_block"] = list(g.read(STATE_BLOCK, 0x10))
        vals["state184"] = list(g.read(STATE184, 0x10))

        wanted = {v: k for k, v in SITES.items()}
        counts = {k: 0 for k in SITES}
        if trace.exists():
            with open(trace, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    parts = ln.split()
                    if len(parts) < 2:
                        continue
                    try:
                        pc = int(parts[1], 16)
                    except ValueError:
                        continue
                    vals["trace_steps"] += 1
                    if pc in wanted:
                        counts[wanted[pc]] += 1
        vals["hits"] = counts
        vals["truncated"] = vals["trace_steps"] >= TRACE_LIMIT

        # reglog / poke 行解析（r12 直页基址；poke 改了几组单独计数）
        if logf.exists():
            txt = logf.read_text(encoding="utf-8", errors="replace")
            for ln in txt.splitlines():
                if "FR: REG" in ln:
                    m = re.search(r"r12=0x([0-9A-Fa-f]+)", ln)
                    vals["reglog"].append({"line": ln.strip(),
                                           "r12": int(m.group(1), 16) if m else None})
                if "FR: 转储" in ln:
                    vals["reglog"].append({"line": ln.strip(), "r12": None})
                if "FR: poke" in ln:
                    vals["poke_lines"].append(ln.strip())
                    m = re.search(r"本拍改了 (\d+) 组", ln)
                    if m:
                        vals["poke_hit"] = int(m.group(1))
                if "FR:DEV700" in ln or "FR-DEV700" in ln:
                    vals["dev700_log"].append(ln.strip())

        # 运行期 RAM 只读搜 32 位指针 / 16 位偏移（不挂 watch）
        for lo, hi in ((0x68000000, 0x68000600), (0x9F580000, 0x9F5A2000)):
            chunk = g.read(lo, hi - lo)
            for off in range(0, len(chunk) - 3, 4):
                w = struct.unpack_from(">I", chunk, off)[0]
                if w in (0x170672, 0x170882, 0x170A64, 0x1263E0):
                    vals["ram_ptrs"].append({"addr": lo + off, "val": "0x%08X" % w})
        return vals
    finally:
        if g:
            g.close()
        if p:
            p.terminate()
            try:
                p.wait(timeout=5)
            except OSError:
                p.kill()
            if p.poll() is None:
                p.kill()


def summarize(tag, vals):
    info("%s trace 步数" % tag, "steps=%d truncated=%s" %
         (vals["trace_steps"], vals["truncated"]))
    for name, b in vals["bytes"].items():
        info("%s 快照 %s" % (tag, name), "u8=0x%02X" % b)
    t8 = vals["tcbs"]["T8"]
    info("%s T8 TCB" % tag, "state=0x%08X" % t8["state"])
    info("%s ICR" % tag, "vec37=0x%02X vec38=0x%02X" %
         (vals["icr"]["vec37"], vals["icr"]["vec38"]))
    for k, n in vals["hits"].items():
        info("%s PC 命中 %s" % (tag, k), "n=%d" % n)
    if vals["reglog"]:
        info("%s reglog 行数" % tag, "n=%d" % len(vals["reglog"]))
    info("%s RAM 指针命中" % tag, "n=%d" % len(vals["ram_ptrs"]))
    if vals["poke_lines"]:
        info("%s poke 行" % tag, "n=%d hit=%s" %
             (len(vals["poke_lines"]), vals["poke_hit"]))
    else:
        info("%s poke 行" % tag, "n=0（poke-on-pc 未触发）")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    if not FW.is_file():
        print("环境错误：固件不存在: %s" % FW, flush=True)
        return 2

    data = FW.read_bytes()
    pcs, mns, vals, bses = decode(data)
    static_result = static_checks(data, pcs, mns, vals, bses)

    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r26_disp_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    dynamic = {"status": "PENDING", "reason": "", "cases": {}}

    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))

        # 负对照：默认关自然启动
        off = run_case(qemu, work, "off", False)
        summarize("off", off)
        dynamic["cases"]["off"] = off
        check("默认关 trace 未截断", off["truncated"] is False,
              "steps=%d" % off["trace_steps"])
        check("默认关 vec 0x37 ISR 0 命中", off["hits"]["vec37_isr_0x172E9E"] == 0)
        check("默认关 vec 0x38 ISR 0 命中", off["hits"]["vec38_isr_0x172F2A"] == 0)
        check("默认关 tid8 dormant state==0x10",
              off["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % off["tcbs"]["T8"]["state"])
        check("默认关 EE68==0", off["bytes"]["EE68"] == 0)

        # 自然启动复现 R25：on + reglog 0x4049E + dumpmem 直页
        on = run_case(qemu, work, "on", True,
                      reglog_pc=0x4049E,
                      dumpmem={"pc": 0x4049E, "addr": DP4F, "len": 0x10})
        summarize("on", on)
        dynamic["cases"]["on"] = on
        check("默认开 trace 未截断", on["truncated"] is False,
              "steps=%d" % on["trace_steps"])
        check("默认开 helper 自然命中 1 次", on["hits"]["helper_0x4049E"] == 1,
              "n=%d" % on["hits"]["helper_0x4049E"])
        check("默认开 tid8 仍 dormant", on["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % on["tcbs"]["T8"]["state"])
        check("默认开 EE68==0", on["bytes"]["EE68"] == 0)
        info("默认开 0x4F/0x482/DEV12/DEV0E",
             "0x4F=0x%02X 0x482=0x%02X +0E=0x%04X +12=0x%04X" % (
                 on["bytes"]["dp4F"], on["bytes"]["dp482"],
                 on["bytes"]["dev0E"], on["bytes"]["dev12"]))
        info("默认开 reglog r12",
             "n=%d" % len(on["reglog"]))

        # 反事实 A（诊断激励）：poke-on-pc=0x4049E 置 0x4F bit1=1
        # （奇地址 16 位 mask 0x0200：byte[0x4F]<<8 | byte[0x50]）。
        # R26 实测：自然启动 0x4F=0x1A，bit1 已为 1；OR 操作幂等，本拍应改 0 组。
        cfA_set = run_case(qemu, work, "cfA_set", True,
                           pokeset={"pc": 0x4049E, "set": "4F:0200"})
        summarize("cfA_set", cfA_set)
        dynamic["cases"]["cfA_set"] = cfA_set
        check("反事实A poke 触发于 0x4049E",
              len(cfA_set["poke_lines"]) >= 1,
              "poke_hit=%s" % cfA_set["poke_hit"])
        check("反事实A 0x4F bit1 已为 1（0x1A），OR 幂等回读仍 0x1A",
              cfA_set["bytes"]["dp4F"] == 0x1A,
              "0x%02X" % cfA_set["bytes"]["dp4F"])
        check("反事实A 写块 0x404B8 未命中（早退）",
              cfA_set["hits"]["helper_w12_0x404B8"] == 0)
        check("反事实A 影子 +0E 未被写块改动",
              cfA_set["bytes"]["dev0E"] == on["bytes"]["dev0E"],
              "cfA=0x%04X on=0x%04X" % (
                  cfA_set["bytes"]["dev0E"], on["bytes"]["dev0E"]))

        # 反事实 A 对照（诊断激励）：清 bit1，观察是否落写块（极性双向复核）。
        # 解码复核：bne 0x404AA 早退；未命中时顺序 0x404A6 ldi r13=27 → 0x404AA ret，
        # 0x404AC 写块在 ROM 内无相对调用/跳转/32 位指针（S2 已证），非本入口可达。
        cfA_clr = run_case(qemu, work, "cfA_clr", True,
                            pokeset={"pc": 0x4049E, "set": "4F:!0200"})
        summarize("cfA_clr", cfA_clr)
        dynamic["cases"]["cfA_clr"] = cfA_clr
        check("反事实A 对照 poke 清位触发（改了 1 组）",
              cfA_clr["poke_hit"] == 1,
              "poke_hit=%s" % cfA_clr["poke_hit"])
        info("反事实A 对照 0x4F 结束快照",
             "0x%02X（poke 后被后续自然路径恢复，边界：未挂 RAM watch）" %
             cfA_clr["bytes"]["dp4F"])
        check("反事实A 对照 写块三站点仍全 0",
              cfA_clr["hits"]["helper_w12_0x404B8"] == 0 and
              cfA_clr["hits"]["helper_w0E_0x404C4"] == 0 and
              cfA_clr["hits"]["helper_w482_0x404CC"] == 0)
        check("反事实A 对照 影子 +12/+0E/0x482 未被写块改动",
              cfA_clr["bytes"]["dev12"] == on["bytes"]["dev12"] and
              cfA_clr["bytes"]["dev0E"] == on["bytes"]["dev0E"] and
              cfA_clr["bytes"]["dp482"] == on["bytes"]["dp482"])

        # 反事实 B 负对照：仅 inject vec 0x37（不 poke）
        inj37 = run_case(qemu, work, "inj37_ctrl", True,
                         inject={"vec": 0x37, "level": 0x18, "at": 2_000_000})
        summarize("inj37_ctrl", inj37)
        dynamic["cases"]["inj37_ctrl"] = inj37
        check("负对照 inj37 setup 0x170672 未命中",
              inj37["hits"]["setup_func_0x170672"] == 0)

        # 反事实 B（诊断激励）：poke gate5AB0 bit0（btstl #1 @0x1706C4），inject vec 0x37。
        # translate.c：poke helper 在匹配指令执行完之后插入；故 poke 挂在门控 ldi:32
        # 0x1706BE（r0=0x9F595AB0）之后、btstl 0x1706C4 之前的普通指令上。
        # 0x1706BE/0x1706C4 位于尚未进入的 setup 函数内；若派发断点未变，poke helper
        # 不会触发，gate 回读保持 0x09、日志无 FR: poke 行。dumpmem-on-pc=0x1706C4
        # 在门控测试后核验内存值。
        cfB37 = run_case(qemu, work, "cfB37", True,
                         inject={"vec": 0x37, "level": 0x18, "at": 2_000_000},
                         pokeset={"pc": 0x1706BE, "set": "9F595AB0:0100"},
                         dumpmem={"pc": 0x1706C4, "addr": GATE5AB0, "len": 2})
        summarize("cfB37", cfB37)
        dynamic["cases"]["cfB37"] = cfB37
        check("反事实B poke-on-pc 未触发（0x1706BE 所在 setup 不可达）",
              len(cfB37["poke_lines"]) == 0)
        check("反事实B gate5AB0 回读保持 0x09（poke 未生效）",
              cfB37["bytes"]["gate5AB0"] == 0x09,
              "0x%02X" % cfB37["bytes"]["gate5AB0"])
        check("反事实B setup 0x170672 仍 0 命中（派发断点未变）",
              cfB37["hits"]["setup_func_0x170672"] == 0)
        check("反事实B EE68 写站点 0x1706D2 仍 0 命中",
              cfB37["hits"]["ee68_write_0x1706D2"] == 0)
        check("反事实B EE68 仍==0", cfB37["bytes"]["EE68"] == 0)

        # 反事实 B 写性对照（诊断激励）：换自然会命中的 PC 0x4049E 写 gate5AB0，
        # 隔离“PC 不可达”与“地址不可写 / poke 通道失效”。无 inject。
        cfB_wr = run_case(qemu, work, "cfB_writectrl", True,
                          pokeset={"pc": 0x4049E, "set": "9F595AB0:!0100"},
                          dumpmem={"pc": 0x4049E, "addr": GATE5AB0, "len": 2})
        summarize("cfB_writectrl", cfB_wr)
        dynamic["cases"]["cfB_writectrl"] = cfB_wr
        check("写性对照 poke 触发且至少改 1 组",
              cfB_wr["poke_hit"] is not None and cfB_wr["poke_hit"] >= 1,
              "poke_hit=%s" % cfB_wr["poke_hit"])
        info("写性对照 gate5AB0 结束快照",
             "0x%02X（自然基线 0x09；poke 后若被后续路径恢复以实测为准）" %
             cfB_wr["bytes"]["gate5AB0"])

        # 反事实 B：vec 0x38
        cfB38 = run_case(qemu, work, "cfB38", True,
                         inject={"vec": 0x38, "level": 0x18, "at": 2_000_000},
                         pokeset={"pc": 0x1706BE, "set": "9F595AB0:0100"},
                         dumpmem={"pc": 0x1706C4, "addr": GATE5AB0, "len": 2})
        summarize("cfB38", cfB38)
        dynamic["cases"]["cfB38"] = cfB38
        check("反事实B(vec38) poke-on-pc 未触发", len(cfB38["poke_lines"]) == 0)
        check("反事实B(vec38) setup 0x170672 仍 0 命中",
              cfB38["hits"]["setup_func_0x170672"] == 0)
        check("反事实B(vec38) EE68 写站点 0x1706D2 仍 0 命中",
              cfB38["hits"]["ee68_write_0x1706D2"] == 0)

        dynamic["status"] = "RUN"

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R26-B",
        "tag": "dev700_dispatch",
        "date": "2026-12-25",
        "scope": "0x40070000（vec 0x37/0x38）→ ISR → tid8 派发链下一段取证",
        "model_changed": False,
        "static": static_result,
        "dynamic": dynamic,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFOS), "STATIC": len(STATIC)},
    }
    (ART / "r26_dev700_dispatch.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
