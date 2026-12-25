#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r38_vec19_closure.py —— Round 38-A 窄单问：vec 0x19 stub 派发链动态闭合。

承接 R36-B 静态 / R37-B 动态边界：
  静态链：vec 0x19 向量槽 0x000FFF98 -> ISR stub 0x080B78；
    0x080B82 ldi:20 R4=0x3F040 -> 0x080B8C ld R0,[R4] -> 0x080B8E cmp R0,0
    -> 0x080B94 call @R0（非空调槽值）；空槽走共享尾 0x081336；0x080BA4 reti。
  R34 注册链：回调槽 0x3F040，目标函数 0x0AD430；0x0AD442 borl #0xC R8
    （R8=0x41A56，位图写入）；0x0AD4CA ret 回 stub。

R37-B 已证：自然式 15M 步窗口到不了 vec 0x19 受理（RLT50 arms=0）。
本轮在受控单例（≤15,000,000 步，truncated=False）内做**诊断激励 / 内存反事实**闭合：
  1. 短引导后经 gdb 把槽 0x3F040 预置 = 0x000AD430（内存反事实，非固件自然注册）；
  2. 用模型既有 inject-at-step / inject-vec=0x19 在第 INJECT_AT 步注入一次硬件中断
     （诊断激励，不等同硅级外设自然时序）；
  3. 截 stub 锚点 0x080B78/82/8C/94/96/98/BA4 与回调 0x0AD430/442/468/B2/BA/CA
     命中，读 R0/R4、call 目标、位图写入、回调 ret 与 stub reti、栈上返回地址。

边界（必须随结论一并标注）：
  - gdb 预置槽与 inject-vec 属诊断激励 / 内存反事实，不充自然启动、自然注册或真机证明；
  - 未刷写机身固件；不改 C/H、不重建 QEMU、不重新下载、不做 git 写操作；
  - 观测/计数/快照走 info()，静态结论走 static_info()；可失败比较走 check()，
    禁止把恒真条件充作断言。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r38_vec19_closure.py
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
ART = os.path.join(REPO, "results", "analysis", "artifacts", "r38_vec19_closure")
WORK = os.environ.get("D300_R38_WORK", "/home/poohfch/d300work/r38_vec19_closure")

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
# ---- 回调 0x0AD430 锚点（R34 注册链 + 本轮静态反汇编）----
CB_ENTRY = 0x0AD430
CB_BORL = 0x0AD442
CB_BANDH = 0x0AD468
CB_STB1 = 0x0AD4B2
CB_STB2 = 0x0AD4BA
CB_RET = 0x0AD4CA
HELPER = 0x0AD67C
BRANCH = 0x0AD424

SLOT = 0x3F040
VEC = 0x19
TARGET_FN = 0x0AD430
BITMAP = 0x41A56

# 受控时序：短引导到 BOOT_STOP 步后 gdb 预置槽；第 INJECT_AT 步一次性注入 vec 0x19；
# 软停 STOP_SOFT；trace 硬上限 MAX_STEPS。
BOOT_STOP = 250_000
INJECT_AT = 1_500_000
STOP_SOFT = INJECT_AT + 200_000
MAX_STEPS = 15_000_000
REGLOG_MAX = 32

TARGETS = {
    ENTRY: "entry", LDI_R4: "ldi_r4", LD_R0: "ld_r0", CALL: "call",
    BRA_NULL: "bra_null", SHARED_CALL: "shared_tail_call", RETI: "reti",
    CB_ENTRY: "cb_entry", CB_BORL: "cb_borl", CB_BANDH: "cb_bandh",
    CB_STB1: "cb_stb1", CB_STB2: "cb_stb2", CB_RET: "cb_ret",
    HELPER: "helper_0ad67c", BRANCH: "branch_0ad424",
}
CB_RANGE = (CB_ENTRY, CB_RET)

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
# 静态解码（复用 R36/R37 口径）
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


# --------------------------------------------------------------------------- #
# gdb 扩展：在既有只读 Gdb 上加内存写（gdbstub M 包）
# --------------------------------------------------------------------------- #
class ProbeGdb(pnf.Gdb):
    def write(self, addr, data):
        body = ("M%x,%x:%s" % (addr, len(data), data.hex())).encode()
        r = self.xfer(body)
        return r == b"OK"


# --------------------------------------------------------------------------- #
# 动态用例（环境沿用 R37 repro_base 配方）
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
INJECT_RE = re.compile(
    r"FR: 注入请求 vec=0x([0-9A-Fa-f]+) lvl=0x([0-9A-Fa-f]+) steps=(\d+)")
DUMP_RE = re.compile(
    r"FR: 转储 0x([0-9A-Fa-f]+) \+(\d+)（pc=0x([0-9A-Fa-f]+) steps=(\d+)）")
DUMP_BYTES = re.compile(r"\+([0-9A-Fa-f]{3})\s+((?:[0-9a-fA-F]{2}\s*)+)")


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


def _trace_tail_total(trace):
    if not os.path.exists(trace):
        return 0
    with open(trace, "rb") as f:
        f.seek(0, 2)
        sz = f.tell()
        f.seek(max(0, sz - 4096))
        for ln in reversed(f.read().splitlines()):
            pp = ln.split()
            if len(pp) >= 2:
                try:
                    return int(pp[0])
                except ValueError:
                    pass
    return 0


def parse_trace(path):
    counts = collections.Counter()
    first = {}
    samples = collections.defaultdict(list)
    cb_order = []
    cb_seen = set()
    step_pc = {}
    total = 0
    if not os.path.exists(path):
        return counts, first, samples, cb_order, step_pc, total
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
            if CB_RANGE[0] <= pc <= CB_RANGE[1]:
                if pc not in cb_seen:
                    cb_seen.add(pc)
                    cb_order.append(pc)
            lab = TARGETS.get(pc)
            if lab is not None:
                counts[lab] += 1
                if lab not in first:
                    first[lab] = step
                if len(samples[lab]) < 50:
                    samples[lab].append(step)
    return counts, first, samples, cb_order, step_pc, total


def run_case():
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r38_", dir=WORK)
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

    # 不挂 D300_WATCH：监视窗口会在 0x3F040 上叠一层 MMIO shadow，CPU 读
    # 走 shadow、gdb 写落到下层 RAM，二者不可见；本轮要让 gdb 预置的槽值被
    # CPU 读到，必须保留裸 RAM。槽位读取改由 dumpmem-on-pc 在 stub 里截。
    env = pnf.base_env(**env_kw)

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
           "-global", "fr-cpu.dumpmem-on-pc=0x%X" % LD_R0,
           "-global", "fr-cpu.dumpmem-addr=0x%X" % SLOT,
           "-global", "fr-cpu.dumpmem-len=4",
           "-global", "fr-cpu.dumpmem-after=0",
           # 诊断激励：第 INJECT_AT 步一次性注入 vec 0x19，lvl 0x10，force 绕过 I/ILM 门槛
           "-global", "fr-cpu.inject-at-step=%d" % INJECT_AT,
           "-global", "fr-cpu.inject-vec=0x%x" % VEC,
           "-global", "fr-cpu.inject-level=0x10",
           "-global", "fr-cpu.inject-force=1",
           # 内存反事实（CPU 侧 store，不走 gdb）：注入当拍把槽 0x3F040 两个
           # 大端半字 OR 成 0x0AD430：hw@0x3F040=0x000A，hw@0x3F042=0xD430。
           # 槽在注入前自然为 0，OR 即赋值；CPU 地址空间写，stub 的 ld 能读到。
           "-global", "fr-cpu.inject-set-addr=0x%X" % SLOT,
           "-global", "fr-cpu.inject-set-mask=0x000A",
           "-global", "fr-cpu.inject-set2-addr=0x%X" % (SLOT + 2),
           "-global", "fr-cpu.inject-set2-mask=0xD430"]

    ef = open(err, "w")
    p = None
    g = None
    result = {"env": {k: v for k, v in env_kw.items()
                      if k.startswith("D300_") and not k.endswith("_SOCK")},
              "trace_limit": MAX_STEPS,
              "inject": {"vec": "0x%02X" % VEC, "level": "0x10",
                         "force": True, "at_step": INJECT_AT}}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = ProbeGdb(port)
        g.cont()

        # 槽位反事实由 inject-set/inject-set2 在注入当拍经 CPU 地址空间写入，
        # 不在 gdb 暂停态预置（gdb M 包写到的 backing 与 CPU/dumpmem 读取路径
        # 在本模型不可见，前两轮实测已证）。这里直接进入等待循环。
        result["slot_preset"] = {
            "target": "0x%08X" % TARGET_FN,
            "method": "inject-set/inject-set2 半字 OR（CPU 侧 address_space store）",
            "hw0_addr": "0x%X" % SLOT, "hw0_mask": "0x000A",
            "hw1_addr": "0x%X" % (SLOT + 2), "hw1_mask": "0xD430",
            "verified": None,
            "note": "内存反事实（非固件自然注册）；槽在注入前自然为 0，OR 即赋值",
        }

        # ---- 阶段 2：等 stub/回调/ reti 命中或软停 ----
        stopped_by = "step_cap"
        first_hit_t = None
        grace = 0.4
        phase2_t0 = time.time()
        WALL_CLOCK = 240.0
        while not stop_ev.is_set():
            time.sleep(0.05)
            total = _trace_tail_total(trace)
            if total >= STOP_SOFT:
                break
            if time.time() - phase2_t0 > WALL_CLOCK:
                stopped_by = "wall_clock"
                break
            hit = False
            cb_done = False
            if os.path.exists(trace):
                with open(trace, "rb") as f:
                    f.seek(0, 2)
                    sz = f.tell()
                    f.seek(max(0, sz - 16384))
                    for ln in f.read().splitlines()[-4000:]:
                        pp = ln.split()
                        if len(pp) >= 2:
                            try:
                                pc = int(pp[1], 16)
                            except ValueError:
                                continue
                            if pc in TARGETS:
                                hit = True
                            if pc in (CB_RET, RETI):
                                cb_done = True
                if hit:
                    if first_hit_t is None:
                        first_hit_t = time.time()
                    elif cb_done or time.time() - first_hit_t > grace:
                        stopped_by = "closure" if cb_done else "anchor_hit"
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

        if result["final"]["ssp"]:
            ssp = int(result["final"]["ssp"], 16)
            stk = list(g.read(ssp, 0x40))
            words = [struct.unpack(">I", bytes(stk[i:i + 4]))[0]
                     for i in range(0, len(stk) - 3, 4)]
            result["stack_words"] = ["0x%08X" % w for w in words]
            result["stack_ret_candidates"] = [
                "0x%06X" % w for w in words
                if 0x080000 <= w <= 0x081336]

        counts, first, samples, cb_order, step_pc, total = parse_trace(trace)
        result["trace"] = {"total_steps": total,
                           "truncated": total >= MAX_STEPS,
                           "counts": dict(counts), "first": dict(first),
                           "samples": {k: v for k, v in samples.items()},
                           "callback_pcs_hit": ["0x%06X" % pc for pc in cb_order]}

        # 日志解析：受理 / RLT50 / inject / reglog / dumpmem
        log_lines = []
        try:
            log_lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            pass
        accepts = collections.Counter()
        rlt_arms = rlt_fires = rlt_under = 0
        inject = None
        dump_slot = None
        dump_meta = None
        pending_dump = False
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
            im = INJECT_RE.search(ln)
            if im:
                inject = {"vec": "0x%02X" % int(im.group(1), 16),
                          "level": "0x%02X" % int(im.group(2), 16),
                          "step": int(im.group(3))}
            dm = DUMP_RE.search(ln)
            if dm:
                dump_meta = {"addr": "0x%08X" % int(dm.group(1), 16),
                             "len": int(dm.group(2)),
                             "pc": "0x%06X" % int(dm.group(3), 16),
                             "step": int(dm.group(4))}
                pending_dump = True
                dump_slot = []
                continue
            if pending_dump:
                bm = DUMP_BYTES.search(ln)
                if bm:
                    dump_slot += bm.group(2).split()
                elif ln.strip() and not ln.startswith("  "):
                    pending_dump = False
        result["log"] = {"accepts": dict(accepts),
                         "rlt50_arms": rlt_arms, "rlt50_fires": rlt_fires,
                         "rlt50_underflow": rlt_under, "lines": len(log_lines)}
        result["inject"]["fired"] = inject is not None
        if inject:
            result["inject"].update(inject)
        result["dump_slot"] = {"meta": dump_meta,
                               "bytes": dump_slot[:4] if dump_slot else None}

        regs = []
        for ln in log_lines:
            rm = REG_RE.search(ln)
            if rm:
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
        if os.environ.get("D300_R38_KEEP", "0") != "1":
            shutil.rmtree(tmp, ignore_errors=True)
    return result


def main():
    os.makedirs(ART, exist_ok=True)
    fwA, insA, oA, fwB, insB, oB = decode_fw()
    vA = vec_table(fwA, BASE_A, TBR_A)
    vB = vec_table(fwB, BASE_B, TBR_B)

    # ---- 静态核对（R36/R37 基线复跑 + 回调体反汇编）----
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
    check("static: 0x080B8C ld R0,[R4]；0x080B94 call @R0",
          _ins(LD_R0, "ld", rj=4, ri=0)
          and insA.get(CALL, {}).get("mn") == "call"
          and insA[CALL]["v"].get("ri") == 0,
          "8C=%s 94=%s" % (insA.get(LD_R0), insA.get(CALL)))
    check("static: 0x080BA4 reti",
          _ins(RETI, "reti"), "A4=%s" % insA.get(RETI))
    check("static: 回调 0x0AD430 入口 stm1；0x0AD442 borl #0xC R8；0x0AD4CA ret",
          _ins(CB_ENTRY, "stm1")
          and _ins(CB_BORL, "borl", ri=8, u4=12)
          and _ins(CB_RET, "ret"),
          "430=%s 442=%s CA=%s" % (insA.get(CB_ENTRY), insA.get(CB_BORL),
                                   insA.get(CB_RET)))

    tA = (TBR_A - BASE_A, TBR_A - BASE_A + 256 * 4)
    rawA = raw_ptr_hits(fwA, BASE_A, ENTRY)
    rawB = raw_ptr_hits(fwB, BASE_B, ENTRY)
    ptrA = [h for h in rawA if not (tA[0] <= h - BASE_A < tA[1])]
    check("static: 除向量表槽外无指向 0x080B78 的 u32BE 绝对指针",
          len(ptrA) == 0 and len(rawB) == 0 and rawA == [slot_a],
          "A_table=%s A_out=%s B=%s" % (
              [hex(x) for x in rawA], [hex(x) for x in ptrA],
              [hex(x) for x in rawB]))

    # ---- 动态运行（诊断激励 + 内存反事实）----
    dyn = run_case()
    tr = dyn["trace"]
    cnt = tr["counts"]

    info("dynamic", "QEMU 1 例：stopped_by=%s total_steps=%d truncated=%s"
         % (dyn["stopped_by"], tr["total_steps"], tr["truncated"]))
    info("dynamic", "stub/回调锚点命中计数：%s" % json.dumps(cnt, ensure_ascii=False))
    info("dynamic", "vec 受理计数：%s" % json.dumps(dyn["log"]["accepts"],
                                                    ensure_ascii=False))
    info("dynamic", "RLT50 arms=%d fires=%d underflow=%d"
         % (dyn["log"]["rlt50_arms"], dyn["log"]["rlt50_fires"],
            dyn["log"]["rlt50_underflow"]))
    info("dynamic", "inject：%s" % json.dumps(dyn["inject"], ensure_ascii=False))
    info("dynamic", "槽 0x3F040：preset=%s final=%s；写槽次数=%d"
         % (json.dumps(dyn["slot_preset"], ensure_ascii=False),
            dyn["slot_final"], dyn["watch_slot_total"]))
    info("dynamic", "stub 读槽 dumpmem：%s"
         % json.dumps(dyn["dump_slot"], ensure_ascii=False))
    if dyn["reglog_call"]:
        info("dynamic", "call 站点 0x080B94 采样 R0（call 目标）/R4：%s"
             % json.dumps([{"r0": r["r0"], "r4": r["r4"]}
                           for r in dyn["reglog_call"][:10]], ensure_ascii=False))
    else:
        info("dynamic", "0x080B94 无 reglog 采样：未走到非空调 @R0")
    info("dynamic", "回调内命中 PC 序列：%s" % json.dumps(tr["callback_pcs_hit"],
                                                          ensure_ascii=False))
    info("dynamic", "最终 PC/SSP=%s；栈上 A 段返回地址候选=%s"
         % (json.dumps(dyn["final"], ensure_ascii=False),
            json.dumps(dyn.get("stack_ret_candidates", []), ensure_ascii=False)))

    entered = cnt.get("entry", 0) > 0
    call_hit = cnt.get("call", 0) > 0
    cb_entry = cnt.get("cb_entry", 0) > 0
    cb_borl = cnt.get("cb_borl", 0) > 0
    cb_ret = cnt.get("cb_ret", 0) > 0
    reti_hit = cnt.get("reti", 0) > 0
    conclusion = {
        "stub_entered": entered,
        "entry_count": cnt.get("entry", 0),
        "entry_first_step": tr["first"].get("entry"),
        "slot_preset": dyn["slot_preset"],
        "inject": dyn["inject"],
        "call_hit": call_hit,
        "call_count": cnt.get("call", 0),
        "call_targets": [r["r0"] for r in dyn["reglog_call"]],
        "call_r4": [r["r4"] for r in dyn["reglog_call"]],
        "callback_reached": cb_entry,
        "callback_pcs_hit": tr["callback_pcs_hit"],
        "callback_borl_hit": cb_borl,
        "callback_bitmap_writer": "0x0AD442 borl #0xC R8（R8=0x41A56，位图 0x41A56）",
        "callback_ret_hit": cb_ret,
        "reti_hit": reti_hit,
        "reti_count": cnt.get("reti", 0),
        "stack_ret_candidates": dyn.get("stack_ret_candidates", []),
        "vec19_accepts": dyn["log"]["accepts"].get("19", 0),
        "rlt50_fires": dyn["log"]["rlt50_fires"],
        "dump_slot": dyn["dump_slot"],
        "watch_slot_total": dyn["watch_slot_total"],
        "boundary": "inject-vec 0x19 与 gdb 预置槽 0x3F040=0x0AD430 属诊断激励 / "
                    "内存反事实；不充自然启动、自然注册或真机时序证明；未刷机身固件。",
    }

    out = {
        "meta": {
            "probe": "probe_r38_vec19_closure.py",
            "round": "38-A",
            "fw": os.path.basename(FWA), "base": BASE_A,
            "tbr_a": TBR_A, "tbr_b": TBR_B,
            "qemu_runs": 1,
            "note": "诊断激励 / 内存反事实下的 QEMU 仿真回放；不等同真实硬件或自然启动",
        },
        "static": {
            "vec": "0x%02X" % VEC, "entry": "0x080B78",
            "vector_slot": "0x%08X" % slot_a, "callback_slot": "0x%X" % SLOT,
            "target_func": "0x%06X" % TARGET_FN,
            "bitmap": "0x%X" % BITMAP,
            "stub_pcs": {("%06X" % k): v for k, v in TARGETS.items()},
        },
        "dynamic": dyn,
        "conclusion": conclusion,
        "open_items": [
            "硅级物理外设身份（哪台定时器/事件源自然 raise vec 0x19）未闭环；本轮 inject 为诊断激励",
            "回调 0x0AD430 完整业务语义与返回后 REALOS 派发衔接未在本轮逐条追踪",
            "栈上逐次返回地址仅停住时刻采样，未逐条指令级记录",
        ],
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    out_path = os.path.join(ART, "r38_vec19_closure.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
