#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r23_a_task8_trigger.py —— R23-A A 侧 Task8 创建链触发通道普查（只读静态 + 动态）

背景（Round 22-A/C 已证实，不重复验证）：
  - A 固件 `data/A3000111.bin`（基址 0x80000，TBR 0xFFC00）。Task8 入口 `0x0ACC32`，
    真实 TCB `0x45B30`（休眠态 w2=0x10），栈块 `0x4699C`。两路创建回调：
      CB_B `0x0ACBDA` → 经注册器 `0x0AD58E` 挂 vec 0x13/0x14 槽 0x3F028/2C，判
        `0x41A56` bit6（0x40）；CB_A `0x0ACAFE` → 经注册器 `0x0AD67C` 挂 vec
        0x19/0x1A 槽 0x3F040/44，判 `0x41A56` bit7（0x80）。
  - 跳板/槽/ICR：0x13→0x080A54/0x3F028/0x44C；0x14→0x080A86/0x3F02C/0x450；
    0x19→0x080B78/0x3F040/0x464；0x1A→0x080BA6/0x3F044/0x468；空槽落桩 0x081336。

本轮工作包：
  1. 外设身份普查：oracle `emu/frbox/` 器件（timer/serial/evt/irq2b/tick18/dispatch/
     bits 等）与 QEMU A 侧 `d300_a_init` 注册器件的 MMIO 基址 / 请求向量静态扫描，
     判断 vec 0x13/0x14/0x19/0x1A 是否有已知 raise 者；无证据则记“未定位”。
  2. 静态解码：注册器 `0x0AD58E`（0x41/0x43）、`0x0AD67C`（0x56/0x57）、init 簇
     `0x0ACFEC` 内对候选端口的读/写/RMW 掩码与方向；全 ROM 普查 `0x41A56`（含
     邻字节 0x41A57）的所有读/写/位操作站点（别名跟踪，含位操作/RMW/整字写）。
  3. 动态只读复核：base / xfer_both 两组自然 idle，快照位图/槽/ICR/TCB，trace 普查
     目标 PC 命中，低 4K 候选端口 watch（R/W 双记）PC 来源与值序列。不写 RAM、不注入
     IRQ、不伪造事件；trace 必须校验未截断后才写零命中结论。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r23_a_task8_trigger.py
"""
import argparse
import collections
import json
import os
import shutil
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
if os.path.join(REPO, "emu") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "emu"))

import probe_natural_fat32 as pnf          # Gdb / base_env / free_port 复用
import probe_fw_update_full as pf          # Hmp 复用

QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r23_a_task8_trigger"
WORK = os.environ.get("D300_R23A_WORK", "/home/poohfch/d300work/r23_a")
TRACE_LIMIT = 20_000_000
PAIRS = 7
INTERVAL = 0.20

BASE = 0x80000
TBR = 0xFFC00

# ---- 目标地址（fr_dis / r22-A 反汇编复核）----
ENTRY8 = 0x0ACC32
CB_A = 0x0ACAFE
CB_B = 0x0ACBDA
STA_A = 0x0ACB28
STA_B = 0x0ACC12
DISP = 0x0AD112
REG1314 = 0x0AD58E       # 槽 0x3F028/2C 注册器（端口 0x41/0x43）
REG191A = 0x0AD67C      # 槽 0x3F040/44 注册器（端口 0x56/0x57）
INIT_CL = 0x0ACFEC      # init 簇函数入口

VEC_MAP = {
    0x13: {"tramp": 0x080A54, "slot": 0x3F028, "icr": 0x44C},
    0x14: {"tramp": 0x080A86, "slot": 0x3F02C, "icr": 0x450},
    0x19: {"tramp": 0x080B78, "slot": 0x3F040, "icr": 0x464},
    0x1A: {"tramp": 0x080BA6, "slot": 0x3F044, "icr": 0x468},
}
TARGET_VECS = (0x13, 0x14, 0x19, 0x1A)
PORTS = [0x40, 0x41, 0x43, 0x56, 0x57]
BITMAP = 0x41A56
FRAME = list(range(0x41A56, 0x41A64))
TCB8 = 0x45B30
STACK8 = 0x4699C

TARGETS = {ENTRY8: "entry8", CB_A: "cb_a", CB_B: "cb_b", STA_A: "sta_a",
           STA_B: "sta_b", DISP: "disp", REG1314: "reg1314",
           REG191A: "reg191A", INIT_CL: "init_cl"}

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


# --------------------------------------------------------------------------- #
# 静态普查
# --------------------------------------------------------------------------- #
def _u32(fw, a):
    o = a - BASE
    if o < 0 or o + 4 > len(fw):
        return None
    return struct.unpack(">I", fw[o:o + 4])[0]


def _bit_mask(mn, u4):
    """按 fr_emu.py 位操作语义返回真值字节掩码（u4 立即数是掩码，不是位号）。"""
    u4 = u4 & 0x0F
    if mn == "bandl":
        return u4 | 0xF0
    if mn == "bandh":
        return (u4 << 4) | 0x0F
    if mn in ("borl", "beorl"):
        return u4
    if mn in ("borh", "beorh"):
        return u4 << 4
    if mn == "btstl":
        return u4
    if mn == "btsth":
        return u4 << 4
    return None


READ_MN = {"ldub", "lduh", "ld", "lduw", "btstl", "btsth"}
WRITE_MN = {"stb", "sth", "st", "bandl", "bandh", "borl", "borh",
            "beorl", "beorh"}


def _direction(mn):
    if mn in READ_MN:
        return "read"
    if mn in WRITE_MN:
        return "rmw" if mn.startswith(("band", "bor", "beor")) else "write"
    return "other"


def decode_fw():
    from fr_emu import InsnTable
    fw = open(FWA, "rb").read()
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    ins = []
    off = 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            break
        mn, _bs, v, size, _w = d
        ins.append((BASE + off, mn, v, size))
        off += size
    return fw, ins


def alias_track(ins, lo, hi, watch_addrs):
    """在 [lo, hi) 内按指令别名跟踪 ldi，返回命中 watch_addrs 的站点列表。"""
    last = {}
    sites = []
    for pc, mn, v, _s in ins:
        if not (lo <= pc < hi):
            continue
        ri = v.get("ri")
        rj = v.get("rj")
        imm = v.get("i8", v.get("i20", v.get("i32")))
        if mn in ("ldi:20", "ldi:32", "ldi:8") and isinstance(imm, int):
            if ri is not None:
                last[ri] = imm
            continue
        reg = ri if ri is not None else rj
        if reg is None:
            continue
        base = last.get(reg)
        if isinstance(base, int) and base in watch_addrs:
            mask = _bit_mask(mn, v.get("u4", 0)) if v.get("u4") is not None else None
            sites.append({
                "pc": "0x%06X" % pc, "mn": mn, "addr": "0x%05X" % base,
                "reg": "r%d" % reg, "dir": _direction(mn),
                "mask": ("0x%02X" % mask) if mask is not None else None,
                "u4": v.get("u4"),
            })
    return sites


def resolve_calls(ins, lo, hi):
    """返回区间内 call/call:d 的解析目标列表（rel12/rel9，×2）。"""
    calls = []
    for pc, mn, v, _s in ins:
        if not (lo <= pc < hi):
            continue
        if mn in ("call", "call:d"):
            rel = v.get("rel12") or v.get("rel9")
            if rel is not None:
                tgt = (pc + 2 + rel * 2) & 0xFFFFFFFF
                calls.append({"pc": "0x%06X" % pc, "target": "0x%06X" % tgt})
    return calls


def static_census():
    fw, ins = decode_fw()

    # 1) 向量表复核
    vectors = {}
    for v, exp in VEC_MAP.items():
        slot_addr = TBR + (255 - v) * 4
        tramp = _u32(fw, slot_addr)
        vectors["0x%02X" % v] = {
            "tramp_slot": "0x%06X" % slot_addr,
            "tramp": "0x%06X" % tramp,
            "exp_tramp": "0x%06X" % exp["tramp"],
            "ram_slot": "0x%06X" % exp["slot"],
            "icr": "0x%03X" % exp["icr"],
            "tramp_match": tramp == exp["tramp"],
        }

    # 2) 注册器 / init 簇端口站点
    reg_a = alias_track(ins, REG1314, 0x0AD5EA, set(PORTS))
    reg_b = alias_track(ins, REG191A, 0x0AD6EC, set(PORTS))
    init_calls = resolve_calls(ins, INIT_CL, 0x0AD02C)
    init_ports = alias_track(ins, INIT_CL, 0x0AD02C, set(PORTS))

    # 3) 0x41A56 / 0x41A57 位图站点全 ROM 普查
    bm_sites = alias_track(ins, BASE, BASE + len(fw), {BITMAP, BITMAP + 1})
    bm_writers = [s for s in bm_sites if s["dir"] in ("write", "rmw")]
    bm_readers = [s for s in bm_sites if s["dir"] == "read"]

    # 4) QEMU A 侧模型静态扫描：请求向量字面量 + MMIO 基址
    hw_dir = Path(REPO) / "qemu-fr" / "hw" / "fr"
    c_text = ""
    for cf in sorted(hw_dir.glob("*.c")):
        c_text += cf.read_text(encoding="utf-8", errors="replace")
    irq_literals = sorted(set(
        m.group(1) for m in re.finditer(
            r"fr_request_irq\([^,]+,\s*(0x[0-9A-Fa-f]+)", c_text)))
    rx_vecs = sorted(set(
        m.group(1) for m in re.finditer(r"rx_vec\s*=\s*(0x[0-9A-Fa-f]+)", c_text)))
    mmio_bases = sorted(set(
        m.group(1) for m in re.finditer(
            r"add_subregion_overlap\([^,]+,\s*(0x[0-9A-Fa-f]+)", c_text)))
    model_raised = set(int(x, 16) for x in irq_literals + rx_vecs)
    model_target_present = sorted("0x%02X" % v for v in TARGET_VECS if v in model_raised)

    # 5) Oracle frbox 器件普查：VECTOR 常量 + 文件名
    fb_dir = Path(REPO) / "emu" / "frbox"
    oracle = []
    for py in sorted(fb_dir.glob("dev_*.py")):
        txt = py.read_text(encoding="utf-8", errors="replace")
        vecs = re.findall(r"VECTOR\s*=\s*(0x[0-9A-Fa-f]+)", txt)
        oracle.append({"file": py.name, "vectors": vecs})
    bits_dev = (fb_dir / "dev_bits.py").read_text(encoding="utf-8", errors="replace")
    bits_vecs = re.findall(r"vecs=\((0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+)\)",
                           bits_dev)

    return {
        "fw": os.path.basename(FWA), "fw_base": BASE, "tbr": TBR,
        "vectors": vectors,
        "registrars": {
            "reg1314": {"entry": "0x%06X" % REG1314, "ports": "0x41/0x43",
                        "sites": reg_a},
            "reg191A": {"entry": "0x%06X" % REG191A, "ports": "0x56/0x57",
                        "sites": reg_b},
            "init_cluster": {"entry": "0x%06X" % INIT_CL, "calls": init_calls,
                             "port_sites": init_ports},
        },
        "bitmap": {
            "addr": "0x%05X" % BITMAP,
            "n_sites": len(bm_sites),
            "n_writers": len(bm_writers),
            "n_readers": len(bm_readers),
            "writers": bm_writers, "readers": bm_readers,
        },
        "model_c": {
            "irq_literals": irq_literals, "rx_vecs": rx_vecs,
            "mmio_bases": mmio_bases,
            "target_vec_in_raised": model_target_present,
        },
        "oracle": {"devices": oracle,
                   "dev_bits_synthetic_vecs": bits_vecs,
                   "note": "dev_bits.BitEvent 是合成事件桩（直接写位图再 raise_irq），"
                           "不是物理器件模型；其 raise 的 vec 不构成真实外设身份证据。"},
    }


# --------------------------------------------------------------------------- #
# 动态用例（只读）
# --------------------------------------------------------------------------- #
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
WATCH_W = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]*)"
    r" new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)")
WATCH_R = re.compile(
    r"R step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) val=0x([0-9A-Fa-f]+)"
    r" pc=0x([0-9A-Fa-f]+)")


def parse_trace(path):
    counts = collections.Counter()
    first = {}
    total = 0
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) < 2:
                    continue
                try:
                    step = int(parts[0])
                    pc = int(parts[1], 16)
                except ValueError:
                    continue
                total += 1
                if pc in TARGETS:
                    lab = TARGETS[pc]
                    counts[lab] += 1
                    if lab not in first:
                        first[lab] = step
    return dict(counts), first, total


def parse_watch(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = WATCH_W.search(ln)
            if m:
                step, addr, size, old, new, pc = m.groups()
                rows.append({"rw": "W", "step": int(step),
                             "addr": int(addr, 16), "size": int(size),
                             "old": int(old, 16) if old else None,
                             "new": int(new, 16), "pc": int(pc, 16)})
                continue
            m = WATCH_R.search(ln)
            if m:
                step, addr, size, val, pc = m.groups()
                rows.append({"rw": "R", "step": int(step),
                             "addr": int(addr, 16), "size": int(size),
                             "new": int(val, 16), "pc": int(pc, 16)})
    return rows


def run_case(tag, xfer524, xfer534, extra_secs):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r23a_", dir=WORK)
    sock_path = os.path.join(tmp, "u1.sock")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    watch = os.path.join(tmp, "watch.log")
    port = pnf.free_port()
    payload = bytes([0x55, 0x57]) * PAIRS

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    srv.settimeout(10.0)

    def srv_run():
        c = None
        try:
            c, _ = srv.accept()
            time.sleep(1.2)
            for i in range(PAIRS):
                try:
                    c.sendall(payload[i * 2:i * 2 + 2])
                except (OSError, BrokenPipeError):
                    break
                time.sleep(INTERVAL)
            end = time.time() + extra_secs + 1.0
            while time.time() < end:
                try:
                    c.settimeout(0.1)
                    if not c.recv(256):
                        break
                except socket.timeout:
                    pass
        except OSError:
            pass
        finally:
            try:
                if c is not None:
                    c.close()
            except OSError:
                pass
            try:
                srv.close()
            except OSError:
                pass

    threading.Thread(target=srv_run, daemon=True).start()

    env_kw = dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path,
        D300_A_D592="1", D300_A_AF="1")
    if xfer524:
        env_kw["D300_A_XFER524"] = "1"
    if xfer534:
        env_kw["D300_A_XFER534"] = "1"
    env = pnf.base_env(**env_kw)
    # 双窗口：低 4K 0x40..0xFE；0x550..0x60E（含 0x560..0x563）。R/W 双记。
    env["D300_WATCH"] = "0x40,0x550"
    env["D300_WATCH_LEN"] = "0xBF"
    env["D300_WATCH_READ"] = "1"
    env["D300_WATCH_LOG"] = watch

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace]
    err_path = os.path.join(WORK, "q_%s.err" % tag)
    ef = open(err_path, "w")
    p = None
    g = None
    result = {"trace": {"total_steps": 0, "truncated": None, "counts": {},
                        "first": {}},
              "mem": {}, "accepts_by_vec": {}, "watch": {}}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()
        time.sleep(1.2 + PAIRS * INTERVAL + extra_secs)
        g.interrupt()
        time.sleep(0.15)

        def ru32(a):
            return struct.unpack(">I", g.read(a, 4))[0]

        slots = {("0x%06X" % d["slot"]): "0x%08X" % ru32(d["slot"])
                 for v, d in VEC_MAP.items()}
        frame = {("0x%05X" % a): g.read(a, 1)[0] for a in FRAME}
        icr = {("0x%02X" % v): "0x%02X" % g.read(d["icr"], 1)[0]
               for v, d in VEC_MAP.items()}
        tcb8 = list(g.read(TCB8, 0x2C))
        stack8 = list(g.read(STACK8, 0x80))
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None

        result["mem"] = {
            "slots": slots, "frame": frame, "icr": icr,
            "tcb8_45B30": ["%02X" % b for b in tcb8],
            "tcb8_state_w2": "0x%08X" % struct.unpack(">I", bytes(tcb8[8:12]))[0],
            "stack8_4699C": ["%02X" % b for b in stack8],
            "stack8_nonzero": any(b != 0 for b in stack8),
            "pc_final": ("0x%06X" % pc_final) if pc_final is not None else None,
        }

        counts, first, total = parse_trace(trace)
        result["trace"]["total_steps"] = total
        result["trace"]["truncated"] = total >= TRACE_LIMIT
        result["trace"]["counts"] = counts
        result["trace"]["first"] = first

        accepts = collections.Counter()
        if os.path.exists(log):
            for ln in open(log, encoding="utf-8", errors="replace"):
                am = ACCEPT_RE.search(ln)
                if am:
                    accepts[am.group(1).upper()] += 1
        result["accepts_by_vec"] = dict(accepts)

        rows = parse_watch(watch)
        by_port = collections.defaultdict(list)
        for r in rows:
            if r["addr"] in PORTS:
                by_port[r["addr"]].append(r)
        port_summary = {}
        for a in PORTS:
            pr = by_port.get(a, [])
            w = [x for x in pr if x["rw"] == "W"]
            rd = [x for x in pr if x["rw"] == "R"]
            port_summary["0x%02X" % a] = {
                "writes": len(w), "reads": len(rd),
                "writer_pcs": sorted({("0x%06X" % x["pc"]) for x in w}),
                "write_values": [("0x%02X" % x["new"]) for x in w],
                "read_values": [("0x%02X" % x["new"]) for x in rd],
            }
        result["watch"] = {"rows_total": len(rows), "by_port": port_summary}

        info("case_%s" % tag,
             "PC=%s steps=%d truncated=%s accepts=%s slots=%s"
             % (result["mem"]["pc_final"], total, result["trace"]["truncated"],
                dict(accepts), slots))
        info("case_%s" % tag, "watch=%s" % json.dumps(
            {k: {"w": v["writes"], "r": v["reads"], "pcs": v["writer_pcs"]}
             for k, v in port_summary.items()}, ensure_ascii=False))
    finally:
        try:
            if g is not None:
                g.close()
        except OSError:
            pass
        try:
            if p is not None:
                p.terminate()
                p.wait(timeout=5)
        except (OSError, ProcessLookupError, subprocess.TimeoutExpired):
            pass
        keep = os.environ.get("D300_R23A_KEEP", "0") == "1"
        try:
            ef.close()
        except OSError:
            pass
        if not keep:
            for f in (trace, log, watch, err_path):
                try:
                    os.remove(f)
                except OSError:
                    pass
            try:
                shutil.rmtree(tmp, ignore_errors=True)
            except OSError:
                pass
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留大 trace（调试用）")
    ap.add_argument("--extra-secs", type=float, default=1.0)
    args = ap.parse_args()
    if args.keep:
        os.environ["D300_R23A_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # ---- 静态断言 ----
    for v, d in census["vectors"].items():
        check("static: vec %s 跳板 = %s" % (v, d["exp_tramp"]),
              d["tramp_match"], "got=%s" % d["tramp"])

    def _port_ints(sites):
        return {int(s["addr"], 16) for s in sites}

    reg_a_ports = _port_ints(census["registrars"]["reg1314"]["sites"])
    reg_b_ports = _port_ints(census["registrars"]["reg191A"]["sites"])
    check("static: 注册器 0x0AD58E 访问端口 0x41/0x43",
          {0x41, 0x43} <= reg_a_ports,
          "ports=%s" % sorted(hex(p) for p in reg_a_ports))
    check("static: 注册器 0x0AD67C 访问端口 0x56/0x57",
          {0x56, 0x57} <= reg_b_ports,
          "ports=%s" % sorted(hex(p) for p in reg_b_ports))

    init_targets = {c["target"] for c in
                    census["registrars"]["init_cluster"]["calls"]}
    check("static: init 簇调用链到达注册器 0x0AD58E",
          "0x0AD58E" in init_targets, "targets=%s" % sorted(init_targets))

    model = census["model_c"]
    raised = model["irq_literals"] + model["rx_vecs"]
    check("static: QEMU C 侧未请求目标 vec 0x13/14/19/1A",
          model["target_vec_in_raised"] == [], "raised=%s" % raised)

    bm = census["bitmap"]
    info("static", "0x41A56 站点 n=%d（写 %d / 读 %d）"
         % (bm["n_sites"], bm["n_writers"], bm["n_readers"]))
    info("static", "模型 C MMIO 基址=%s 请求向量=%s"
         % (model["mmio_bases"], model["irq_literals"] + model["rx_vecs"]))
    info("static", "oracle 器件=%s；dev_bits 合成桩向量=%s"
         % ([(d["file"], d["vectors"]) for d in census["oracle"]["devices"]],
            census["oracle"]["dev_bits_synthetic_vecs"]))

    cases = {}
    cases["base"] = run_case("base", False, False, args.extra_secs)
    cases["xfer_both"] = run_case("xfer_both", True, True, args.extra_secs)

    # ---- 动态断言 ----
    exp_slots = {0x3F028: 0x0ACBDA, 0x3F02C: 0,
                 0x3F040: 0x0ACAFE, 0x3F044: 0}
    for tag, r in cases.items():
        tr = r["trace"]
        check("case_%s: trace 未截断" % tag, tr["truncated"] is False,
              "steps=%d" % tr["total_steps"])
        if tr["truncated"] is False:
            for lab in ("entry8", "cb_a", "cb_b", "sta_a", "sta_b"):
                n = tr["counts"].get(lab, 0)
                check("case_%s: %s 自然运行未命中" % (tag, lab), n == 0,
                      "n=%d" % n)
        slots = r["mem"]["slots"]
        for slot, exp in exp_slots.items():
            got = int(slots["0x%06X" % slot], 16)
            check("case_%s: 槽 0x%06X = 0x%06X" % (tag, slot, exp), got == exp,
                  "got=0x%06X" % got)
        accepts = r["accepts_by_vec"]
        for v in TARGET_VECS:
            n = accepts.get("%02X" % v, 0)
            check("case_%s: vec 0x%02X 自然运行未受理" % (tag, v), n == 0,
                  "n=%d" % n)
        info("case_%s" % tag, "受理向量=%s" % accepts)
        info("case_%s" % tag, "位图帧区=%s" % r["mem"]["frame"])

    out = {
        "meta": {
            "probe": "probe_r23_a_task8_trigger.py",
            "fw": census["fw"], "fw_base": census["fw_base"],
            "tbr": census["tbr"], "trace_limit": TRACE_LIMIT,
            "keep_trace": os.environ.get("D300_R23A_KEEP", "0") == "1",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS)},
        "infos": INFOS,
    }
    out_path = ART / "r23_a_task8_trigger.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get("D300_R23A_KEEP", "0") != "1":
        shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
