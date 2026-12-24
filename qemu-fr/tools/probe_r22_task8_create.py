#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r22_task8_create.py —— R22-A A 侧 Task8 创建链静态普查 + 动态只读复核

背景（R4/R15/R20/R21 已证实，不重复劳动）：
  - A 固件 `data/A3000111.bin`（基址 0x80000，TBR 0xFFC00）。Task8 入口 `0x0ACC32`；
    两处 `sys_sta_tsk(8,0)` 站点 `0x0ACB28`（回调 `0x0ACAFE` 内）与
    `0x0ACC12`（回调 `0x0ACBDA` 内）；自然启动 + xfer/both 长 trace 下三者命中 0。
  - Task1 阻塞在 `wai_flg(9,0xE000,2)`@`0x0815C6`；本探针只复核 Task8 创建链，
    不重复 flag9 位源普查。

本轮工作包：
  1. 静态：定位 A 侧 RealOS 任务描述表（ROM 0xFE00C 表头 / 0xFE010 记录，stride 0x1C），
     解码全部记录，复核 Task8 行（tid/entry/TCB/栈块/优先级/标志）；纠正既往口径：
     既往记的 “TCB 0x4699C” 实为记录 w5 栈块，真实 TCB 为 w0 `0x45B30`。
  2. 静态：向量表（TBR+(255-vec)*4）复核 vec 0x13/0x14/0x19/0x1A 的跳板与回调槽；
     普查 `0x0ACAFE`/`0x0ACBDA`/`0x0ACC32` 的直接调用者与 ldi 指针引用（预期无直接 call，
     注册点在 Task8 函数体内）。
  3. 动态：base / xfer_both 两组只读快照（真实 TCB 0x45B30、栈块 0x4699C、四个回调槽、
     帧区字节、位图、ICR、受理向量）；指令 trace 普查目标 PC 命中。只读：不写 RAM、不注入事件、
     内核 RAM 不挂 watchpoint；trace 必须校验未截断后才写零命中结论。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r22_task8_create.py
"""
import argparse
import collections
import json
import os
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r22_task8_create"
WORK = os.environ.get("D300_R22A_WORK", "/home/poohfch/d300work/r22_a")
TRACE_LIMIT = 40_000_000
PAIRS = 7
INTERVAL = 0.20

BASE = 0x80000
TBR = 0xFFC00

# ---- 目标地址（fr_dis 反汇编复核）----
ENTRY8 = 0x0ACC32        # Task8 入口
CB_A = 0x0ACAFE          # 经 REG191A 注册到槽 0x3F040/44（vec 0x19/0x1A）
CB_B = 0x0ACBDA          # 经 REG1314 注册到槽 0x3F028/2C（vec 0x13/0x14）
STA_A = 0x0ACB28         # CB_A 内 sys_sta_tsk(8,0) int#0x40 站点
STA_B = 0x0ACC12         # CB_B 内 sys_sta_tsk(8,0) int#0x40 站点
DISP = 0x0AD112          # Task8 体内调用的命令派发器
REG1314 = 0x0AD58E       # 槽 0x3F028/2C 注册器
REG191A = 0x0AD67C       # 槽 0x3F040/44 注册器

# 任务描述表（ROM）
HDR = 0xFE00C
REC0 = 0xFE010
STRIDE = 0x1C

# 向量 → (跳板, 回调槽 RAM, ICR 字节地址)
VEC_MAP = {
    0x13: {"tramp": 0x080A54, "slot": 0x3F028, "icr": 0x44C},
    0x14: {"tramp": 0x080A86, "slot": 0x3F02C, "icr": 0x450},
    0x19: {"tramp": 0x080B78, "slot": 0x3F040, "icr": 0x464},
    0x1A: {"tramp": 0x080BA6, "slot": 0x3F044, "icr": 0x468},
}

TCB8 = 0x45B30           # Task8 真实 TCB（记录 w0）
STACK8 = 0x4699C         # Task8 栈块（记录 w5）
FRAME = list(range(0x41A56, 0x41A64))
BITMAP = 0x3F8C6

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


def static_census():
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

    hdr = _u32(fw, HDR)
    count = hdr >> 16
    stride = hdr & 0xFFFF
    records = []
    t8 = None
    for i in range(count + 1):  # 末尾多一条 idle 记录
        a = REC0 + i * stride
        w = [_u32(fw, a + j * 4) for j in range(7)]
        if w[0] is None:
            break
        rec = {
            "rec": i, "addr": "0x%06X" % a,
            "tcb": "0x%06X" % w[0],
            "tid": w[1] >> 16, "prio": w[1] & 0xFFFF,
            "w2": "0x%08X" % w[2], "flags": "0x%08X" % w[3],
            "entry": "0x%06X" % w[4], "stack": "0x%06X" % w[5],
        }
        records.append(rec)
        if (w[1] >> 16) == 8:
            t8 = rec

    # 向量表复核
    vecs = {}
    for v, exp in VEC_MAP.items():
        slot_addr = TBR + (255 - v) * 4
        tramp = _u32(fw, slot_addr)
        vecs["0x%02X" % v] = {
            "tramp_slot": "0x%06X" % slot_addr,
            "tramp": "0x%06X" % tramp,
            "exp_tramp": "0x%06X" % exp["tramp"],
            "ram_slot": "0x%06X" % exp["slot"],
            "icr": "0x%03X" % exp["icr"],
            "tramp_match": tramp == exp["tramp"],
        }

    # 调用者普查：直接 call / call:d；ldi 指针引用
    targets = {ENTRY8: "entry8", CB_A: "cb_a", CB_B: "cb_b",
               DISP: "disp", REG1314: "reg1314", REG191A: "reg191A"}
    direct = {label: [] for label in targets.values()}
    ldiref = {label: [] for label in targets.values()}
    for pc, mn, v, _s in ins:
        if mn in ("call", "call:d"):
            t = v.get("rel12") or v.get("rel9")
            if t is not None:
                tgt = (pc + 2 + t * 2) & 0xFFFFFFFF
                if tgt in targets:
                    direct[targets[tgt]].append("0x%06X" % pc)
        imm = v.get("i8", v.get("i20", v.get("i32")))
        if isinstance(imm, int) and imm in targets:
            ldiref[targets[imm]].append("0x%06X" % pc)

    return {
        "fw": os.path.basename(FWA), "fw_base": BASE, "tbr": TBR,
        "table": {"hdr": "0x%06X" % HDR, "rec0": "0x%06X" % REC0,
                  "count": count, "stride": "0x%X" % stride,
                  "header_word": "0x%08X" % hdr},
        "records": records, "task8": t8,
        "vectors": vecs,
        "callers": {"direct": {k: v for k, v in direct.items()},
                    "ldi": {k: v for k, v in ldiref.items()}},
        "targets": {k: "0x%06X" % a for a, k in targets.items()},
    }


# --------------------------------------------------------------------------- #
# 动态用例（只读）
# --------------------------------------------------------------------------- #
def run_case(tag, xfer524, xfer534, extra_secs):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r22a_", dir=WORK)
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
        except (OSError, AssertionError, ConnectionError):
            pass
        finally:
            try:
                if c is not None:
                    c.close()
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
    result = {"trace": {"total_steps": 0, "truncated": None, "counts": {}, "first": {}},
              "mem": {}, "accepts_by_vec": {}}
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

        tcb8 = list(g.read(TCB8, 0x2C))
        stack8 = list(g.read(STACK8, 0x80))
        slots = {k: "0x%08X" % ru32(v["slot"]) for k, v in
                 [( "0x%02X" % k, v) for k, v in VEC_MAP.items()]}
        frame = {("0x%05X" % a): g.read(a, 1)[0] for a in FRAME}
        bitmap = ["0x%04X" % struct.unpack(">H", g.read(BITMAP + i * 2, 2))[0]
                  for i in range(5)]
        icr = {("0x%02X" % v): "0x%02X" % g.read(d["icr"], 1)[0]
               for v, d in VEC_MAP.items()}
        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None

        result["mem"] = {
            "tcb8_45B30": ["%02X" % b for b in tcb8],
            "tcb8_nonzero": any(b != 0 for b in tcb8),
            "stack8_4699C": ["%02X" % b for b in stack8],
            "stack8_nonzero": any(b != 0 for b in stack8),
            "slots": slots, "frame": frame, "bitmap": bitmap, "icr": icr,
            "pc_final": ("0x%06X" % pc_final) if pc_final is not None else None,
        }

        # trace 普查
        targets = {ENTRY8: "entry8", CB_A: "cb_a", CB_B: "cb_b",
                    STA_A: "sta_a", STA_B: "sta_b", DISP: "disp",
                    REG1314: "reg1314", REG191A: "reg191A"}
        counts = collections.Counter()
        first = {}
        total = 0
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
                    if pc in targets:
                        lab = targets[pc]
                        counts[lab] += 1
                        if lab not in first:
                            first[lab] = step
        result["trace"]["total_steps"] = total
        result["trace"]["truncated"] = total >= TRACE_LIMIT
        result["trace"]["counts"] = dict(counts)
        result["trace"]["first"] = first

        accepts = collections.Counter()
        if os.path.exists(log):
            for ln in open(log, encoding="utf-8", errors="replace"):
                am = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+)", ln)
                if am:
                    accepts[am.group(1).upper()] += 1
        result["accepts_by_vec"] = dict(accepts)

        info("case_%s" % tag,
             "PC=%s steps=%d truncated=%s accepts=%s tcb8_nz=%s stack8_nz=%s slots=%s"
             % (result["mem"]["pc_final"], total, result["trace"]["truncated"],
                dict(accepts), result["mem"]["tcb8_nonzero"],
                result["mem"]["stack8_nonzero"], slots))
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
        if os.environ.get("D300_R22A_KEEP", "0") != "1":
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
    if args.keep:
        os.environ["D300_R22A_KEEP"] = "1"

    ART.mkdir(parents=True, exist_ok=True)
    census = static_census()
    t8 = census["task8"]

    # ---- 静态断言 ----
    check("static: 任务描述表可解码（12 应用任务 + idle）",
          len(census["records"]) >= 12, "n=%d" % len(census["records"]))
    check("static: 存在 tid=8 记录", t8 is not None,
          "rec=%s" % (t8["addr"] if t8 else None))
    if t8 is not None:
        check("static: Task8 entry = 0x0ACC32",
              int(t8["entry"], 16) == 0x0ACC32, t8["entry"])
        check("static: Task8 真实 TCB = 0x45B30",
              int(t8["tcb"], 16) == 0x45B30, t8["tcb"])
        check("static: Task8 栈块 = 0x4699C",
              int(t8["stack"], 16) == 0x4699C, t8["stack"])
        check("static: Task8 优先级 = 4", t8["prio"] == 4, str(t8["prio"]))

    for v, d in census["vectors"].items():
        check("static: vec %s 跳板 = %s" % (v, d["exp_tramp"]),
              d["tramp_match"], "got=%s" % d["tramp"])

    info("static", "Task8 记录: %s" % json.dumps(t8, ensure_ascii=False))
    info("static", "callers direct=%s ldi=%s" % (
        census["callers"]["direct"], census["callers"]["ldi"]))

    cases = {}
    cases["base"] = run_case("base", False, False, args.extra_secs)
    cases["xfer_both"] = run_case("xfer_both", True, True, args.extra_secs)

    # ---- 动态断言 ----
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
        info("case_%s" % tag, "回调槽终态=%s" % slots)
        info("case_%s" % tag, "受理向量=%s" % r["accepts_by_vec"])

    out = {
        "meta": {
            "probe": "probe_r22_task8_create.py",
            "fw": census["fw"], "fw_base": census["fw_base"],
            "tbr": census["tbr"], "trace_limit": TRACE_LIMIT,
            "keep_trace": os.environ.get("D300_R22A_KEEP", "0") == "1",
        },
        "static": census,
        "cases": cases,
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS)},
        "infos": INFOS,
    }
    out_path = ART / "r22_task8_create.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("PASS=%d FAIL=%d INFO=%d -> %s" % (PASS, FAIL, len(INFOS), out_path),
          flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
