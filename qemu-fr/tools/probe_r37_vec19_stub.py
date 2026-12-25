#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r37_vec19_stub.py —— Round 37-B 窄单问：vec 0x19 ISR stub 动态闭合。

承接 R36-B 静态结论：A 段 vec 0x19 向量槽 0x000FFF98 -> ISR stub 入口 0x080B78；
stub 体：0x080B82 ldi:20 R4=0x3F040 -> 0x080B8C ld R0,[R4] -> 0x080B8E cmp R0,0
-> 0x080B90 beq -> 0x080B92 ld R0,[R4] -> 0x080B94 call @R0（非空调槽值）；
空槽走 0x080B98 call:d 0x081336 共享尾；0x080BA4 reti。

本轮动态回答（R31 repro_base 配方，≤15,000,000 步，truncated=False）：
  1. stub 入口 0x080B78 是否真的被进入、进入次数与首步；
  2. 进入时槽 0x3F040 内容、0x080B94 call 目标（R0）；
  3. 调用后如何返回（0x080BA4 reti 命中 / 栈上返回地址）；
  4. 首遍（≤15.24M）内是否走到非空派发；第二遍归属以 R34/R35 工件回放为准。

证据来源：
  - 动态：1 例 QEMU（repro_base 激励配方，RLT50 替身开）；
  - 静态：data/A3000111.bin / data/B3000112.bin 只读反汇编（fr_emu InsnTable）；
  - 回放：R34/R35 保留工件（注册链 / 槽位派发候选）。

边界：诊断激励（RLT50 替身 / 手工 UART3 帧 / poke 直改位图）不等同自然协议帧、真机
时序或自然启动；未刷写机身固件；不改 C/H、不重建 QEMU、不下载、不做 git 写操作。
观测/计数/快照走 info()，静态结论走 static_info()；可失败比较走 check()。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r37_vec19_stub.py
"""
import collections
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
if os.path.join(REPO, "emu") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "emu"))

import probe_natural_fat32 as pnf   # Gdb / base_env / free_port 复用
import probe_fw_update_full as pf   # Hmp 复用

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")

QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000112.bin")
ART = os.path.join(REPO, "results", "analysis", "artifacts", "r37_vec19_stub")
WORK = os.environ.get("D300_R37_WORK", "/home/poohfch/d300work/r37_vec19_stub")

BASE_A = 0x80000
BASE_B = 0x40000
TBR_A = 0xFFC00
TBR_B = 0xEFC00

# ---- stub 锚点（R36-B 静态钉死）----
ENTRY = 0x080B78
LDI_R4 = 0x080B82
LD_R0 = 0x080B8C
CALL = 0x080B94
BRA_NULL = 0x080B96
SHARED_CALL = 0x080B98
RETI = 0x080BA4
SLOT = 0x3F040
VEC = 0x19
NEIGHBOR = {0x080B4A: 0x3F03C, 0x080BA6: 0x3F044}

PREGATE = 0x0ACC84            # R31 repro_base poke 门控 PC（位图 0x41A56 bit8）
POKE_SET = "0x41A56:!800"

MAX_STEPS = 15_000_000
STOP_SOFT = 14_500_000
REGLOG_MAX = 32

TARGETS = {
    ENTRY: "entry", LDI_R4: "ldi_r4", LD_R0: "ld_r0", CALL: "call",
    BRA_NULL: "bra_null", SHARED_CALL: "shared_tail_call", RETI: "reti",
}

R34_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                       "r34_task8_ad430", "r34_task8_ad430.json")
R35_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r35_slot3f040", "r35_slot3f040.json")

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
# 静态解码（复用 R36 口径）
# --------------------------------------------------------------------------- #
def decode_fw():
    from fr_emu import InsnTable
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))

    def _one(path, base):
        fw = open(path, "rb").read()
        ins, order = {}, []
        off = 0
        while off < len(fw) - 1:
            d = tbl.decode(fw, off)
            if d is None:
                break
            mn, _bs, v, size, _w = d
            ins[base + off] = {"mn": mn, "v": v, "size": size}
            order.append(base + off)
            off += size
        return fw, ins, order

    fwA, insA, oA = _one(FWA, BASE_A)
    fwB, insB, oB = _one(FWB, BASE_B)
    return fwA, insA, oA, fwB, insB, oB


def vec_table(fw, base, tbr):
    out = {}
    for vec in range(256):
        off = (tbr - base) + (255 - vec) * 4
        if 0 <= off <= len(fw) - 4:
            out[vec] = struct.unpack(">I", fw[off:off + 4])[0]
    return out


def raw_ptr_hits(fw, base, value):
    b4 = struct.pack(">I", value)
    hits, i = [], fw.find(b4)
    while i >= 0:
        hits.append(base + i)
        i = fw.find(b4, i + 1)
    return hits


def stub_slot(ins, order, entry):
    for pc in order:
        if pc < entry:
            continue
        e = ins[pc]
        if e["mn"] == "reti":
            break
        if e["mn"] == "ldi:20" and e["v"].get("ri") == 4:
            return e["v"].get("i20")
    return None


# --------------------------------------------------------------------------- #
# 动态用例
# --------------------------------------------------------------------------- #
REG_RE = re.compile(
    r"FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+) "
    r"r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+) "
    r"r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+) "
    r"r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+) "
    r"r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+) "
    r"r12=0x([0-9A-Fa-f]+) r13=0x([0-9A-Fa-f]+) r14=0x([0-9A-Fa-f]+) "
    r"r15=0x([0-9A-Fa-f]+)")
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9a-f]+) "
    r"new=([0-9a-f]+)( \(同值\))? pc=0x([0-9A-Fa-f]+)")
RLT_ARM = re.compile(r"FR-A-RLT50: arm (\d+)ns")
RLT_FIRE = re.compile(r"FR-A-RLT50: TMRLR=0x([0-9A-Fa-f]+) fire #(\d+)")
RLT_UNDER = re.compile(r"FR-A-RLT50: TMRLR=0x([0-9A-Fa-f]+) underflow #(\d+)")


def build_env():
    base = dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1",
        D300_A_D592="1", D300_A_AF="1")
    full = dict(base)
    full.update(D300_A_UART3="1", D300_A_UART3_IRQ="1",
                D300_A_XFER524="1", D300_A_XFER534="1",
                D300_A_RLT50="1", D300_A_TICK2="1",
                D300_TIMER2_VEC="0x13", D300_TIMER2_MS="2400")
    return full


U3_FRAMES = [[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]]


def accept_loop(servers, conns, stop):
    while not stop.is_set():
        for path, srv in servers.items():
            if path in conns:
                continue
            try:
                srv.settimeout(0.2)
                c, _ = srv.accept()
                conns[path] = c
            except socket.timeout:
                pass
            except OSError:
                return


def feed_u3(conns, stop, frames, log_path):
    path = None
    for k in conns:
        if "uart3" in k:
            path = k
    if not path:
        return
    c = conns[path]
    armed = False
    dl = time.time() + 20.0
    pending = list(frames)
    while time.time() < dl and not stop.is_set():
        try:
            txt = open(log_path, encoding="utf-8", errors="replace").read()
        except OSError:
            txt = ""
        if "受理中断 vec=0x13" in txt:
            armed = True
        if armed and pending:
            try:
                c.sendall(bytes(pending[0]))
            except OSError:
                return
            pending.pop(0)
            if pending:
                time.sleep(1.4)
        time.sleep(0.03)


def parse_trace(path):
    counts = collections.Counter()
    first = {}
    samples = collections.defaultdict(list)
    step_pc = {}
    total = 0
    if not os.path.exists(path):
        return counts, first, samples, step_pc, total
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
            total = step
            step_pc[step] = pc
            lab = TARGETS.get(pc)
            if lab is not None:
                counts[lab] += 1
                if lab not in first:
                    first[lab] = step
                if len(samples[lab]) < 50:
                    samples[lab].append(step)
    return counts, first, samples, step_pc, total


def run_case():
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r37_", dir=WORK)
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    err = os.path.join(tmp, "err.txt")
    watch_log = os.path.join(tmp, "watch_slot.log")
    port = pnf.free_port()

    env_kw = build_env()
    servers, conns = {}, {}
    for name in ("D300_A_UART1", "D300_A_UART3"):
        if env_kw.get(name) == "1":
            sp = os.path.join(tmp, name.lower() + ".sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sp)
            srv.listen(1)
            servers[sp] = srv
            env_kw[name + "_SOCK"] = sp

    env = pnf.base_env(**env_kw)
    env["D300_WATCH"] = "0x%X" % SLOT
    env["D300_WATCH_LEN"] = "4"
    env["D300_WATCH_LOG"] = watch_log

    stop_ev = threading.Event()
    t_acc = threading.Thread(target=accept_loop, args=(servers, conns, stop_ev),
                             daemon=True)
    t_acc.start()
    t_u3 = threading.Thread(target=feed_u3, args=(conns, stop_ev, U3_FRAMES, log),
                           daemon=True)
    t_u3.start()

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % MAX_STEPS,
           "-global", "fr-cpu.trace-file=%s" % trace,
           "-global", "fr-cpu.reglog-on-pc=0x%X" % CALL,
           "-global", "fr-cpu.reglog-max=%d" % REGLOG_MAX,
           "-global", "fr-cpu.poke-on-pc=0x%X" % PREGATE,
           "-global", "fr-cpu.poke-set=%s" % POKE_SET,
           "-global", "fr-cpu.poke-max=1"]

    ef = open(err, "w")
    p = None
    g = None
    result = {"env": {k: v for k, v in env_kw.items()
                      if k.startswith("D300_") and not k.endswith("_SOCK")},
              "trace_limit": MAX_STEPS}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()

        stopped_by = "step_cap"
        t0 = time.time()
        first_hit_t = None
        while not stop_ev.is_set():
            time.sleep(0.05)
            total = 0
            if os.path.exists(trace):
                with open(trace, "rb") as f:
                    f.seek(0, 2)
                    sz = f.tell()
                    f.seek(max(0, sz - 4096))
                    tail = f.read().splitlines()
                for ln in reversed(tail):
                    pp = ln.split()
                    if len(pp) >= 2:
                        try:
                            total = int(pp[0])
                            break
                        except ValueError:
                            pass
            if total >= STOP_SOFT:
                break
            # 首条 stub 指令命中后再给 0.3s 采样若干次（只读尾部，避免 O(n^2)）
            hit = False
            if os.path.exists(trace):
                with open(trace, "rb") as f:
                    f.seek(0, 2)
                    sz = f.tell()
                    f.seek(max(0, sz - 16384))
                    for ln in f.read().splitlines()[-4000:]:
                        pp = ln.split()
                        if len(pp) >= 2:
                            try:
                                if int(pp[1], 16) in TARGETS:
                                    hit = True
                                    break
                            except ValueError:
                                pass
                if hit:
                    if first_hit_t is None:
                        first_hit_t = time.time()
                    elif time.time() - first_hit_t > 0.3:
                        stopped_by = "stub_entry"
                        break
        stop_ev.set()
        g.interrupt()
        time.sleep(0.15)

        hmp = pf.Hmp(mon)
        rr = hmp.cmd("info registers")
        mpc = re.search(r"PC=([0-9a-fA-F]+)", rr)
        msp = re.search(r"SSP=([0-9a-fA-F]+)", rr)
        result["final"] = {
            "pc": ("0x%06X" % int(mpc.group(1), 16)) if mpc else None,
            "ssp": ("0x%06X" % int(msp.group(1), 16)) if msp else None,
        }

        slot = list(g.read(SLOT, 4))
        result["slot_final"] = "0x%08X" % struct.unpack(">I", bytes(slot))[0]
        result["slot_bytes"] = "".join("%02x" % b for b in slot)

        # 栈上返回地址样本（中断入口硬件压 PC/PS；停在任意时刻，仅作 INFO）
        if result["final"]["ssp"]:
            ssp = int(result["final"]["ssp"], 16)
            stk = list(g.read(ssp, 0x40))
            words = [struct.unpack(">I", bytes(stk[i:i + 4]))[0]
                     for i in range(0, len(stk) - 3, 4)]
            result["stack_words"] = ["0x%08X" % w for w in words]
            result["stack_ret_candidates"] = [
                "0x%06X" % w for w in words
                if 0x080000 <= w <= 0x081336]

        counts, first, samples, step_pc, total = parse_trace(trace)
        result["trace"] = {"total_steps": total,
                           "truncated": total >= MAX_STEPS,
                           "counts": dict(counts), "first": dict(first),
                           "samples": {k: v for k, v in samples.items()}}

        # 日志解析：受理 / RLT50 / watch / reglog
        log_lines = []
        try:
            log_lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            pass
        accepts = collections.Counter()
        rlt_arms = rlt_fires = rlt_under = 0
        for ln in log_lines:
            am = ACCEPT_RE.search(ln)
            if am:
                accepts[am.group(1).upper()] += 1
            if RLT_ARM.search(ln):
                rlt_arms += 1
            if RLT_FIRE.search(ln):
                rlt_fires += 1
            if RLT_UNDER.search(ln):
                rlt_under += 1
        result["log"] = {"accepts": dict(accepts),
                         "rlt50_arms": rlt_arms, "rlt50_fires": rlt_fires,
                         "rlt50_underflow": rlt_under, "lines": len(log_lines)}

        regs = []
        for ln in log_lines:
            rm = REG_RE.search(ln)
            if rm:
                gstep = None
                regs.append({
                    "pc": "0x%06X" % int(rm.group(1), 16),
                    "r0": "0x%08X" % int(rm.group(3), 16),
                    "r4": "0x%08X" % int(rm.group(7), 16),
                    "r5": "0x%08X" % int(rm.group(8), 16),
                })
        result["reglog_call"] = regs[:REGLOG_MAX]

        watch_writes = []
        if os.path.exists(watch_log):
            for ln in open(watch_log, encoding="utf-8", errors="replace"):
                wm = WATCH_RE.search(ln)
                if not wm:
                    continue
                wpc = int(wm.group(7), 16)
                watch_writes.append({
                    "step": int(wm.group(1)),
                    "old": wm.group(4), "new": wm.group(5),
                    "watch_pc": "0x%08X" % wpc,
                    "insn_pc": ("0x%06X" % step_pc.get(int(wm.group(1)), 0))
                    if int(wm.group(1)) in step_pc else None,
                })
        result["watch_slot_writes"] = watch_writes[:50]
        result["watch_slot_total"] = len(watch_writes)
        result["stopped_by"] = stopped_by
    finally:
        stop_ev.set()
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
        try:
            ef.close()
        except OSError:
            pass
        for srv in servers.values():
            try:
                srv.close()
            except OSError:
                pass
        for c in conns.values():
            try:
                c.close()
            except OSError:
                pass
        if os.environ.get("D300_R37_KEEP", "0") != "1":
            shutil.rmtree(tmp, ignore_errors=True)
    return result


def main():
    os.makedirs(ART, exist_ok=True)
    fwA, insA, oA, fwB, insB, oB = decode_fw()
    vA = vec_table(fwA, BASE_A, TBR_A)
    vB = vec_table(fwB, BASE_B, TBR_B)

    # ---- 静态核对（R36-B 基线复跑）----
    slot_a = TBR_A + (255 - VEC) * 4
    check("static: A 段 vec 0x19 表项 = stub 入口 0x080B78（槽 0x000FFF98）",
          vA.get(VEC) == ENTRY and slot_a == 0xFFF98,
          "entry=0x%06X slot=0x%08X" % (vA.get(VEC, 0), slot_a))

    def _ins(pc, mn, **fields):
        e = insA.get(pc)
        if e is None or e["mn"] != mn:
            return False
        for k, val in fields.items():
            if e["v"].get(k) != val:
                return False
        return True

    check("static: 0x080B82 ldi:20 R4=0x3F040（回调槽）",
          _ins(LDI_R4, "ldi:20", i20=SLOT, ri=4),
          "82=%s" % insA.get(LDI_R4))
    check("static: 0x080B8C/0x080B92 均为 ld R0,[R4]；0x080B94 call @R0",
          _ins(LD_R0, "ld", rj=4, ri=0)
          and _ins(0x080B92, "ld", rj=4, ri=0)
          and insA.get(CALL, {}).get("mn") == "call"
          and insA[CALL]["v"].get("ri") == 0,
          "8C=%s 92=%s 94=%s" % (insA.get(LD_R0), insA.get(0x080B92),
                                  insA.get(CALL)))
    check("static: 0x080BA4 reti；邻桩 0x080B4A/0x080BA6 存在",
          _ins(RETI, "reti") and insA.get(0x080B4A) is not None
          and insA.get(0x080BA6) is not None,
          "A4=%s 4A=%s A6=%s" % (insA.get(RETI), insA.get(0x080B4A),
                                  insA.get(0x080BA6)))
    check("static: 邻桩槽 0x3F03C(vec0x18)/0x3F044(vec0x1A) 步长 4",
          stub_slot(insA, oA, 0x080B4A) == 0x3F03C
          and stub_slot(insA, oA, 0x080BA6) == 0x3F044,
          "18=%s 1A=%s" % (hex(stub_slot(insA, oA, 0x080B4A) or 0),
                           hex(stub_slot(insA, oA, 0x080BA6) or 0)))

    tA = (TBR_A - BASE_A, TBR_A - BASE_A + 256 * 4)
    rawA = raw_ptr_hits(fwA, BASE_A, ENTRY)
    rawB = raw_ptr_hits(fwB, BASE_B, ENTRY)
    ptrA = [h for h in rawA if not (tA[0] <= h - BASE_A < tA[1])]
    check("static: 除向量表槽外无指向 0x080B78 的 u32BE 绝对指针",
          len(ptrA) == 0 and len(rawB) == 0 and rawA == [slot_a],
          "A_table=%s A_out=%s B=%s" % (
              [hex(x) for x in rawA], [hex(x) for x in ptrA],
              [hex(x) for x in rawB]))

    # ---- 动态运行 ----
    dyn = run_case()
    tr = dyn["trace"]
    cnt = tr["counts"]

    info("dynamic", "QEMU 1 例：stopped_by=%s total_steps=%d truncated=%s"
         % (dyn["stopped_by"], tr["total_steps"], tr["truncated"]))
    info("dynamic", "stub 锚点命中计数：%s" % json.dumps(cnt, ensure_ascii=False))
    info("dynamic", "vec 受理计数：%s" % json.dumps(dyn["log"]["accepts"],
                                                    ensure_ascii=False))
    info("dynamic", "RLT50 arms=%d fires=%d underflow=%d"
         % (dyn["log"]["rlt50_arms"], dyn["log"]["rlt50_fires"],
            dyn["log"]["rlt50_underflow"]))
    info("dynamic", "槽 0x3F040 停住时内容=%s（bytes=%s）；写槽次数=%d"
         % (dyn["slot_final"], dyn["slot_bytes"], dyn["watch_slot_total"]))
    if dyn["reglog_call"]:
        r0s = [r["r0"] for r in dyn["reglog_call"]]
        info("dynamic", "call 站点 0x080B94 采样 R0（call 目标）：%s"
             % json.dumps(r0s[:10], ensure_ascii=False))
    else:
        info("dynamic", "0x080B94 无 reglog 采样：本窗口内未走到非空调 @R0")
    info("dynamic", "最终 PC/SSP=%s；栈上 A 段返回地址候选=%s"
         % (json.dumps(dyn["final"], ensure_ascii=False),
            json.dumps(dyn.get("stack_ret_candidates", []), ensure_ascii=False)))

    # ---- 回放 R34/R35 注册链 ----
    def load(p):
        if not os.path.exists(p):
            return None
        return json.load(open(p, encoding="utf-8"))

    d34 = load(R34_JSON)
    d35 = load(R35_JSON)
    reg34 = (d34 or {}).get("static", {}).get("registration", {})
    info("replay", "R34 注册链：目标=%s 槽=0x3F040 写入站=%s"
         % ((d34 or {}).get("static", {}).get("target_func"),
            json.dumps(reg34, ensure_ascii=False)[:200]))
    if d35 is not None:
        st35 = d35.get("static", {})
        info("replay", "R35 派发候选 0x080B94 / 槽 0x3F040；writers=%s"
             % json.dumps(st35.get("writers", [])[:3], ensure_ascii=False))

    # ---- 结论分类 ----
    entered = cnt.get("entry", 0) > 0
    call_hit = cnt.get("call", 0) > 0
    reti_hit = cnt.get("reti", 0) > 0
    conclusion = {
        "stub_entered": entered,
        "entry_count": cnt.get("entry", 0),
        "entry_first_step": tr["first"].get("entry"),
        "call_hit": call_hit,
        "call_count": cnt.get("call", 0),
        "call_targets": [r["r0"] for r in dyn["reglog_call"]],
        "slot_final": dyn["slot_final"],
        "watch_slot_writes": dyn["watch_slot_total"],
        "reti_hit": reti_hit,
        "reti_count": cnt.get("reti", 0),
        "vec19_accepts": dyn["log"]["accepts"].get("19", 0),
        "rlt50_fires": dyn["log"]["rlt50_fires"],
        "first_pass_boundary": "R31 工件：entry8 首遍 step 14,906,811 / gate2 首遍 "
                               "15,240,695；R34 记录槽写入首遍 15,240,339、第二遍 "
                               "27,340,602。本例窗口 total_steps=%d。" % tr["total_steps"],
    }

    out = {
        "meta": {
            "probe": "probe_r37_vec19_stub.py",
            "round": "37-B",
            "fw": os.path.basename(FWA), "base": BASE_A,
            "tbr_a": TBR_A, "tbr_b": TBR_B,
            "qemu_runs": 1,
            "note": "诊断激励/内存反事实下的 QEMU 仿真回放；不等同真实硬件或自然启动",
        },
        "static": {
            "vec": "0x%02X" % VEC, "entry": "0x%06X" % ENTRY,
            "vector_slot": "0x%08X" % slot_a, "callback_slot": "0x%X" % SLOT,
            "stub_pcs": {("%06X" % k): v for k, v in TARGETS.items()},
            "neighbor_stubs": {
                "0x18": {"entry": "0x080B4A", "slot": "0x3F03C"},
                "0x1A": {"entry": "0x080BA6", "slot": "0x3F044"},
            },
        },
        "dynamic": dyn,
        "replay": {
            "r34_target": (d34 or {}).get("static", {}).get("target_func"),
            "r34_registration": reg34,
            "r35_dispatcher": [x for x in (d35 or {}).get("static", {})
                               .get("dispatchers", [])],
        },
        "conclusion": conclusion,
        "open_items": [
            "硅级物理外设身份（哪台定时器/事件源 raise vec 0x19）未闭环",
            "若首遍窗口内槽 0x3F040 仍为空，非空派发 0x0AD430 需第二遍窗口"
            "（>15.24M 步，受 15M/例上限限制）补抓",
            "栈上逐次返回地址未逐条采样（reglog 仅挂单 PC，停住时刻栈帧为任意态）",
        ],
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    out_path = os.path.join(ART, "r37_vec19_stub.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
