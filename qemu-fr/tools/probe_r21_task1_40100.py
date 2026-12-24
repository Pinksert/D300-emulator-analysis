#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r21_task1_40100.py —— R21-A Task1 `0x40100` AND 等待位源与 `0x41A66` 帧缓冲写者复核

背景（KNOWN_ISSUES §1.1，R20 已证实的基线不重复劳动）：
  - xfer_both 环境：A_ADC=1 A_TICK=1 TIMER_VEC=0x2B TIMER_MS=2 A_DISPATCH=1
    A_UART1=1 A_UART1_IRQ=1 A_UART1_SOCK=<sock> A_D592=1 A_AF=1 XFER524=1 XFER534=1；
    7 对 `55 57` UART1 字节（0.2s 间隔）。
  - Task1 init `0x081400` 唤醒后：`0x08157C wai_flg(9,0x400,2)`；`0x08159E wai_flg(9,0x40100,0)`
    （AND 等待，返回点 `0x0815A0`）；随后 `0x0815AE clr_flg(9,~0x100)`；`0x0815C6 wai_flg(9,0xE000,2)`
    阻塞在返回点 `0x0815C8`。
  - 终态 flag9 模式字 `0x40704` = 0x40000|0x400|0x100|0x4；`wai(9,0x40100,0)` 即等待
    0x40000 与 0x100 两位（注意：0x10000 属于另一条 wai(0x10000) 链，与本等待无关）。

本轮工作包：
  1. 静态普查全镜像 set/clr/wai_flg(flag9) 站点（含位掩码、所属函数、调用链线索），
     定位 `0x100` 与 `0x40000` 的全部置位/清除来源；静态复核 `0x41A56..0x41A68` 帧区引用的
     读/写方向。
  2. 动态只读对照：xfer_both 与 base 两组运行；指令 trace 普查上述站点；帧区
     `0x41A66..0x41A68` 终态只读快照。内核软件断点默认关闭（本 gdbstub 下软件 BP 会拖停
     启动，仅作可选旁证，env D300_R21_BP=1 开启）。
  3. 不写 RAM、不注入事件；观测/零命中只记 INFO。trace 必须校验未截断后才写结论。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r21_task1_40100.py
"""
import argparse
import collections
import json
import os
import re
import select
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
REPO = os.path.dirname(os.path.dirname(HERE))
if os.path.join(REPO, "emu") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "emu"))
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r21_task1_40100"
TRACE_LIMIT = 80_000_000
PAIRS = 7
INTERVAL = 0.20
BP_CAP = 300

# RealOS 内核入口（A 固件，经 fr_dis 反汇编复核；fr_svc 表 0xFE3B8）
SVC_SET = 0x0FED2A      # sys_set_flg  (R4=flag_id, R5=set_pattern)
SVC_CLR = 0x0FEDBA      # sys_clr_flg  (R4=flag_id, R5=clear_mask)
SVC_WAI = 0x0FEDE2      # sys_wai_flg
FLAG9_OBJ = 0x045CB8    # R20 快照：flag9 对象（wai_flg ABI：obj+0x08 = 模式字）
FLAG9_PATTERN = 0x045CC0
FRAME_LO, FRAME_HI = 0x41A56, 0x41A68
FRAME_BYTES = list(range(FRAME_LO, FRAME_HI + 1))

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
# 静态普查（从固件镜像解码，可复现；不依赖 scratch pickle）
# --------------------------------------------------------------------------- #
def _decode_fw():
    from fr_emu import InsnTable
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    fw = open(FWA, "rb").read()
    base = 0x80000
    out = []
    off = 0
    while off < len(fw) - 1:
        insn = tbl.decode(fw, off)
        if insn is None:
            break
        mn, _bs, v, size, _w = insn
        out.append((base + off, mn, v, size))
        off += size
    return fw, out


SVC_NAME = {0xD0: "set_flg", 0xD1: "clr_flg", 0xD2: "wai_flg",
            0x96: "pol_flg", 0x56: "twai_flg"}


def _decode_chain(fw, base, stop):
    """回看 int 前 16 字节窗口的 ldi 链，提取 r4/r5/r6/r7/r12 立即数。"""
    from fr_emu import InsnTable
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    t4 = t5 = t6 = t7 = t12 = None
    off = stop - 16
    while off < stop:
        insn = tbl.decode(fw, off - base)
        if insn is None:
            break
        mn, _bs, v, size, _w = insn
        if off + size > stop:
            break
        if mn.startswith("ldi"):
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if imm is not None:
                if v.get("ri") == 4:
                    t4 = imm
                elif v.get("ri") == 5:
                    t5 = imm
                elif v.get("ri") == 6:
                    t6 = imm
                elif v.get("ri") == 7:
                    t7 = imm
                elif v.get("ri") == 12:
                    t12 = imm & 0xFF
        elif mn == "mov" and "ri" in v:
            if v["ri"] == 4:
                t4 = None
            elif v["ri"] == 5:
                t5 = None
        off += size
    return t4, t5, t6, t7, t12


def static_census():
    fw, ins = _decode_fw()
    base = 0x80000
    # 函数入口（最近的 stm1/stm0/enter），用于归属站点
    prologues = [pc for pc, mn, _v, _s in ins if mn in ("stm1", "stm0", "enter")]
    func_of = {}
    def func_of(pc):
        prev = [p for p in prologues if p <= pc]
        return max(prev) if prev else None

    svc = []
    idx = {pc: i for i, (pc, _m, _v, _s) in enumerate(ins)}
    for pc, mn, v, _s in ins:
        if mn != "int" or v.get("u8") != 64:
            continue
        c4, c5, c6, c7, c12 = _decode_chain(fw, base, pc)
        svc.append({"pc": pc, "svc": SVC_NAME.get(c12, "?"),
                    "r4": c4, "r5": c5, "r6": c6, "r7": c7,
                    "func": func_of(pc)})

    flag9 = []
    for s in svc:
        if s["svc"] in ("set_flg", "clr_flg") and s["r4"] == 9:
            flag9.append(s)
        elif s["svc"] in ("wai_flg", "pol_flg", "twai_flg") and s["r5"] == 9:
            flag9.append(s)

    # 帧区引用：ldi 地址 → 后续 8 条内 ld/st/rmw 同寄存器
    LD = {"ld", "lduh", "ldub"}
    ST = {"st", "sth", "stb"}
    RMW = {"bandl", "bandh", "borl", "borh", "beorl", "beorh",
           "btstl", "btsth"}
    refs = []
    ORDER = [pc for pc, _m, _v, _s in ins]
    for pc, mn, v, _s in ins:
        imm = v.get("i32", v.get("i20", v.get("i8")))
        if not isinstance(imm, int) or not (FRAME_LO <= imm <= FRAME_HI):
            continue
        ri = v.get("ri")
        kind, acc_pc, acc = "?", None, None
        i = idx[pc]
        for j in range(i + 1, min(i + 9, len(ORDER))):
            _pc, m2, v2, _sz = ins[j]
            if m2.startswith("ldi"):
                continue
            if v2.get("rj") == ri:
                if m2 in LD:
                    kind = "R"
                elif m2 in ST:
                    kind = "W"
                elif m2 in RMW:
                    kind = "RMW"
                acc_pc, acc = _pc, v2
                break
        refs.append({"pc": pc, "addr": imm, "reg": ri, "access": kind,
                     "acc_pc": acc_pc,
                     "acc": ({k: x for k, x in acc.items()
                              if k in ("rj", "ri", "u4")} if acc else None)})

    frame_writes_target = [r for r in refs if r["addr"] in (0x41A66, 0x41A67, 0x41A68)
                            and r["access"] in ("W", "RMW")]
    return {"svc_all": svc, "flag9": flag9, "frame_refs": refs,
            "frame_writes_41A66": frame_writes_target}


# --------------------------------------------------------------------------- #
# 动态运行
# --------------------------------------------------------------------------- #
def _reg_parse(reg_txt):
    regs = {k: int(v, 16) for k, v in
            re.findall(r"(?i)(?:r(\d+))[=:]\s*0?x?([0-9a-fA-F]+)", reg_txt)}
    return regs


def run_case(tag, xfer524, xfer534, census):
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf

    tmp = tempfile.mkdtemp(prefix="r21_task1_%s_" % tag)
    sock_path = os.path.join(tmp, "u1.sock")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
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
            end = time.time() + 1.0
            while time.time() < end:
                try:
                    c.settimeout(0.1)
                    if not c.recv(256):
                        break
                except socket.timeout:
                    pass
                except (OSError, BrokenPipeError):
                    break
        except Exception as exc:
            info("srv", str(exc))
        finally:
            try:
                if c is not None:
                    c.close()
            except OSError:
                pass
            srv.close()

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

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace]
    err_path = os.path.join(os.environ.get("D300_R21_ERR", "/home/poohfch/d300work/r21_a"),
                            "q_%s.err" % tag)
    ef = open(err_path, "w")
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=ef, start_new_session=True)
    g = None
    result = {"trace": {"total_steps": 0, "truncated": None, "counts": {},
                        "first": {}, "top": []},
              "kernel_bp": {"set": 0, "clr": 0, "events": []},
              "mem": {}, "accepts_by_vec": {}}
    use_bp = os.environ.get("D300_R21_BP", "0") == "1"
    bps = {SVC_SET: "set_flg", SVC_CLR: "clr_flg"}
    try:
        g = pnf.Gdb(port)
        if use_bp:
            for a in bps:
                try:
                    g.xfer(("Z0,%x,2" % a).encode(), timeout=3.0)
                except (OSError, AssertionError, ConnectionError):
                    break
        g.cont()

        bp_events = []
        if use_bp:
            dl = time.time() + 14.0
            while time.time() < dl and len(bp_events) < BP_CAP:
                r, _, _ = select.select([g.s], [], [], 0.1)
                if not r:
                    continue
                try:
                    pkt = g._recv_pkt(1.0)
                except (OSError, AssertionError, ConnectionError):
                    break
                if not pkt.startswith(b"T"):
                    continue
                reg_txt = pf.Hmp(mon).cmd("info registers")
                regs = _reg_parse(reg_txt)
                pattern = struct.unpack(">I", g.read(FLAG9_PATTERN, 4))[0]
                ev = {"r4": regs.get("4"), "r5": regs.get("5"),
                      "r6": regs.get("6"), "r7": regs.get("7"),
                      "pattern9": pattern, "bp": None}
                mpc = re.search(r"PC=([0-9a-fA-F]+)", reg_txt)
                pc_hit = int(mpc.group(1), 16) if mpc else None
                ev["bp"] = bps.get(pc_hit, "?")
                if ev["bp"] == "set_flg":
                    result["kernel_bp"]["set"] += 1
                elif ev["bp"] == "clr_flg":
                    result["kernel_bp"]["clr"] += 1
                if len(bp_events) < BP_CAP:
                    bp_events.append(ev)
                try:
                    g.cont()
                except (OSError, AssertionError, ConnectionError):
                    break

        time.sleep(1.2 + PAIRS * INTERVAL + 1.0)
        g.interrupt()
        time.sleep(0.15)

        # ---- 只读快照 ----
        fl9 = struct.unpack(">4I", g.read(FLAG9_OBJ, 16))
        pattern9 = struct.unpack(">I", g.read(FLAG9_PATTERN, 4))[0]
        frame = list(g.read(FRAME_LO, FRAME_HI - FRAME_LO + 1))
        state_bytes = {k: g.read(addr, 1)[0] for k, addr in {
            "3F404": 0x3F404, "3F407": 0x3F407, "3F40C": 0x3F40C,
            "3F40D": 0x3F40D, "3F40E": 0x3F40E}.items()}
        mem_524 = g.read(0x00524, 1)[0]
        mem_534 = g.read(0x00534, 1)[0]
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None

        result["mem"] = {
            "fl9": ["%08X" % x for x in fl9], "pattern9": "0x%08X" % pattern9,
            "frame": frame,
            "frame_41A66_68": ["%02X" % x for x in g.read(0x41A66, 3)],
            "state_bytes": state_bytes, "mem_524": mem_524, "mem_534": mem_534,
            "pc_final": ("0x%06X" % pc_final) if pc_final is not None else None}

        # ---- trace 普查 ----
        targets = {}
        for s in census["svc_all"]:
            targets[s["pc"]] = "svcall_%06X" % s["pc"]
        for s in census["flag9"]:
            targets[s["pc"]] = "%s_%06X" % (s["svc"], s["pc"])
        targets[SVC_SET] = "kern_set"
        targets[SVC_CLR] = "kern_clr"
        targets[SVC_WAI] = "kern_wai"
        # Task1 等待点（R20 复核点）
        for lbl, a in [("wai_400", 0x08157C), ("ret_400", 0x08157E),
                       ("wai_40100", 0x08159E), ("ret_40100", 0x0815A0),
                       ("wai_E000", 0x0815C6), ("ret_E000", 0x0815C8)]:
            targets[a] = lbl

        counts = collections.Counter()
        callers = {"kern_set": collections.Counter(),
                   "kern_clr": collections.Counter(),
                   "kern_wai": collections.Counter()}
        first = {}
        pc_hist = collections.Counter()
        total = 0
        prev_pc = None
        if os.path.exists(trace):
            with open(trace, encoding="utf-8", errors="replace") as f:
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
                    pc_hist[pc] += 1
                    if pc in targets:
                        lab = targets[pc]
                        counts[lab] += 1
                        if lab in callers and prev_pc is not None:
                            callers[lab]["0x%06X" % prev_pc] += 1
                        if lab not in first:
                            first[lab] = step
                    prev_pc = pc
        result["trace"]["total_steps"] = total
        result["trace"]["truncated"] = total >= TRACE_LIMIT
        result["trace"]["counts"] = dict(counts)
        result["trace"]["callers"] = {k: dict(v) for k, v in callers.items()}
        result["trace"]["first"] = first
        result["trace"]["top"] = [{"pc": "0x%06X" % pc, "count": n}
                                   for pc, n in pc_hist.most_common(12)]

        # ---- 受理向量 ----
        accepts = collections.Counter()
        if os.path.exists(log):
            for ln in open(log, encoding="utf-8", errors="replace"):
                am = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+)", ln)
                if am:
                    accepts[am.group(1).upper()] += 1
        result["accepts_by_vec"] = dict(accepts)
        result["kernel_bp"]["events"] = bp_events

        info("case_%s" % tag,
             "PC=%s steps=%d truncated=%s accepts=%s fl9=%s pattern=0x%08X "
             "frame=%s 524=0x%02X 534=0x%02X" % (
                 result["mem"]["pc_final"], total, result["trace"]["truncated"],
                 dict(accepts), result["mem"]["fl9"], pattern9,
                 result["mem"]["frame_41A66_68"], mem_524, mem_534))
    finally:
        try:
            if g is not None:
                g.close()
        except OSError:
            pass
        try:
            p.terminate()
            p.wait(timeout=5)
        except (OSError, ProcessLookupError, subprocess.TimeoutExpired):
            pass
        # 大 trace 不保留：普查完即删（D300_R21_KEEP=1 调试时保留）
        if os.environ.get("D300_R21_KEEP", "0") != "1":
            for f in (trace, log):
                try:
                    os.remove(f)
                except OSError:
                    pass
        try:
            ef.close()
        except OSError:
            pass
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留大 trace（调试用）")
    ap.add_argument("--extra-secs", type=float, default=1.0)
    args = ap.parse_args()

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()

    # 静态断言：flag9 站点清单可解析；帧区 0x41A66/67/68 无直接 W/RMW
    f9 = census["flag9"]
    check("static: flag9 set/clr/wai 站点可枚举", len(f9) >= 10,
          "n=%d" % len(f9))
    check("static: 0x41A66/67/68 无直接 W/RMW 引用",
          len(census["frame_writes_41A66"]) == 0,
          "W/RMW=%s" % census["frame_writes_41A66"])

    set40000 = [s["pc"] for s in f9 if s["svc"] == "set_flg" and s["r5"] == 0x40000]
    # 0x40100 等待 = 0x40000 + 0x100；0x10000 属于另一条 wai(0x10000) 等待链，单列对照
    other10000 = [s["pc"] for s in f9 if s["svc"] == "set_flg" and s["r5"] == 0x10000]
    set100 = [s["pc"] for s in f9 if s["svc"] == "set_flg" and s["r5"] == 0x100]
    clr100 = [s["pc"] for s in f9 if s["svc"] == "clr_flg" and s["r5"] == 0xFFFFFEFF]
    clr_full = [s["pc"] for s in f9 if s["svc"] == "clr_flg" and s["r5"] == 0xFFFF]
    info("static", "SET 0x40000=%s SET 0x100=%s 其他链 SET 0x10000=%s CLR ~0x100=%s CLR FULL=%s" % (
        [hex(x) for x in set40000], [hex(x) for x in set100],
        [hex(x) for x in other10000],
        [hex(x) for x in clr100], [hex(x) for x in clr_full]))

    cases = {}
    cases["base"] = run_case("base", False, False, census)
    cases["xfer_both"] = run_case("xfer_both", True, True, census)

    # ---- 动态断言（xfer_both）----
    xb = cases["xfer_both"]
    acc = xb["accepts_by_vec"]
    check("xfer_both: UART1 vec 0x23 受理 >=7", acc.get("23", 0) >= 7,
          "n=%d" % acc.get("23", 0))
    check("xfer_both: D592 vec 0x1E 受理 >=7", acc.get("1E", 0) >= 7,
          "n=%d" % acc.get("1E", 0))
    check("xfer_both: trace 未截断", xb["trace"]["truncated"] is False,
          "steps=%d" % xb["trace"]["total_steps"])
    check("xfer_both: 步数 >10M", xb["trace"]["total_steps"] > 10_000_000,
          "steps=%d" % xb["trace"]["total_steps"])

    cnt = xb["trace"]["counts"]
    check("xfer_both: wai 0x40100 进入并返回",
          cnt.get("wai_40100", 0) >= 1 and cnt.get("ret_40100", 0) >= 1,
          "wai=%d ret=%d" % (cnt.get("wai_40100", 0), cnt.get("ret_40100", 0)))
    check("xfer_both: wai 0xE000 阻塞（返回点 0x0815C8 零命中）",
          cnt.get("wai_E000", 0) >= 1 and cnt.get("ret_E000", 0) == 0,
          "wai=%d ret=%d" % (cnt.get("wai_E000", 0), cnt.get("ret_E000", 0)))

    pattern9 = int(xb["mem"]["pattern9"], 16)
    check("xfer_both: flag9 终态模式字 == 0x40704（与 R20 一致）",
          pattern9 == 0x40704, "0x%08X" % pattern9)

    # 帧区终态：0x41A66..68 全零
    frame68 = [int(x, 16) for x in xb["mem"]["frame_41A66_68"]]
    check("xfer_both: 0x41A66..68 终态全零", all(x == 0 for x in frame68),
          "=%s" % frame68)

    # 负对照：base 组 0x524/0x534 轮询环、Task1 未推进
    bs = cases["base"]
    check("base: 0x524/0x534 握手环未置握手值（负对照）",
          bs["mem"]["mem_524"] != 0x42 and bs["mem"]["mem_534"] != 0x42,
          "524=0x%02X 534=0x%02X" % (bs["mem"]["mem_524"], bs["mem"]["mem_534"]))
    check("base: wai 0x40100 未被触发（负对照）",
          bs["trace"]["counts"].get("wai_40100", 0) == 0,
          "n=%d" % bs["trace"]["counts"].get("wai_40100", 0))

    # ---- 位源归属（观测，不计 PASS）----
    def _hits(cnt2, sites):
        return {"0x%06X" % s["pc"]: cnt2.get(
            "%s_%06X" % (s["svc"], s["pc"]), 0) for s in sites}

    g40k = [s for s in f9 if s["svc"] == "set_flg" and s["r5"] == 0x40000]
    g100 = [s for s in f9 if s["svc"] == "set_flg" and s["r5"] == 0x100]
    g10000o = [s for s in f9 if s["svc"] == "set_flg" and s["r5"] == 0x10000]
    gclr100 = [s for s in f9 if s["svc"] == "clr_flg" and s["r5"] == 0xFFFFFEFF]
    gclrfull = [s for s in f9 if s["svc"] == "clr_flg" and s["r5"] == 0xFFFF]
    info("bit_40000", "0x40100 高位 SET 站点 xfer_both=%s base=%s" % (
        _hits(cnt, g40k), _hits(bs["trace"]["counts"], g40k)))
    info("bit_100", "SET 站点 xfer_both=%s base=%s" % (
        _hits(cnt, g100), _hits(bs["trace"]["counts"], g100)))
    info("bit_10000_other", "其他 wai(0x10000) 链 SET 站点 xfer_both=%s" % (
        _hits(cnt, g10000o),))
    info("clr_100", "CLR ~0x100 xfer_both=%s" % _hits(cnt, gclr100))
    info("clr_full", "全字 CLR（连带清 0x40000/0x10000）xfer_both=%s base=%s" % (
        _hits(cnt, gclrfull), _hits(bs["trace"]["counts"], gclrfull)))
    info("kernel_bp", "set_flg 入口命中=%d clr_flg 入口命中=%d" % (
        xb["kernel_bp"]["set"], xb["kernel_bp"]["clr"]))
    f9_events = [e for e in xb["kernel_bp"]["events"]
                  if e["r4"] == 9 and e["bp"] in ("set_flg", "clr_flg")]
    info("kernel_bp", "flag9 内核事件 %d 条（前 12）：%s" % (
        len(f9_events), f9_events[:12]))

    pc2svc = {s["pc"]: s for s in census["svc_all"]}

    def _fired(cnt2):
        out = {}
        for k, n in cnt2.items():
            if not k.startswith("svcall_"):
                continue
            pc = int(k.split("_")[1], 16)
            s = pc2svc.get(pc, {})
            out["0x%06X" % pc] = {"hits": n, "svc": s.get("svc"),
                                  "r4": s.get("r4"), "r5": s.get("r5"),
                                  "r6": s.get("r6"), "r7": s.get("r7")}
        return out

    dynamic_sites = {
        "set_40000": {"xfer_both": _hits(cnt, g40k), "base": _hits(bs["trace"]["counts"], g40k)},
        "set_100": {"xfer_both": _hits(cnt, g100), "base": _hits(bs["trace"]["counts"], g100)},
        "set_10000_other": {"xfer_both": _hits(cnt, g10000o), "base": _hits(bs["trace"]["counts"], g10000o)},
        "clr_100": {"xfer_both": _hits(cnt, gclr100), "base": _hits(bs["trace"]["counts"], gclr100)},
        "clr_full": {"xfer_both": _hits(cnt, gclrfull), "base": _hits(bs["trace"]["counts"], gclrfull)},
        "svcall_xfer": _fired(cnt), "svcall_base": _fired(bs["trace"]["counts"]),
    }
    report = {
        "meta": {
            "probe": "probe_r21_task1_40100.py",
            "fw": os.path.basename(FWA), "fw_base": 0x80000, "tbr": 0xFFC00,
            "flag9_obj": "0x%06X" % FLAG9_OBJ, "pattern_word": "0x%06X" % FLAG9_PATTERN,
            "kernel_entries": {"set": "0x%06X" % SVC_SET, "clr": "0x%06X" % SVC_CLR,
                               "wai": "0x%06X" % SVC_WAI},
            "trace_limit": TRACE_LIMIT, "keep_trace": args.keep,
        },
        "static": {
            "set_40000": ["0x%06X" % x for x in set40000],
            "set_100": ["0x%06X" % x for x in set100],
            "set_10000_other": ["0x%06X" % x for x in other10000],
            "clr_100": ["0x%06X" % x for x in clr100],
            "clr_full": ["0x%06X" % x for x in clr_full],
            "flag9_sites": [{k: v for k, v in s.items() if k != "func"} |
                            {"func": ("0x%06X" % s["func"]) if s["func"] else None}
                            for s in f9],
            "frame_refs": census["frame_refs"],
            "frame_writes_41A66": census["frame_writes_41A66"],
        },
        "cases": cases,
        "dynamic_sites": dynamic_sites,
        "counts": {"PASS": PASS, "FAIL": FAIL, "INFO": len(INFOS)},
        "infos": INFOS,
    }
    out = ART / "r21_task1_40100.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    print("\n[audit] PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out),
          flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
