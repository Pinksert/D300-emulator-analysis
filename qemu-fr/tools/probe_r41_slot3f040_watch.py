#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r41_slot3f040_watch.py —— Round 41-C 窄单问：槽 0x3F040 逐笔写 watch 动态归因。

承接 R38-A 动态闭合 / R40-C 静态普查：
  R38-A 受控配方（inject-vec 0x19 @step 1,500,000 + 槽 0x3F040 预置
  0x0AD430，inject-set/inject-set2 半字 OR）下，0x080B94 站点 reglog R0
  依次为 0x0AD430×1（注入反事实）、0x0AD4F4×1、0x0ACAFE×30；但 R38 未挂
  槽写 watch，两次 stub 间隔内具体由哪个 helper 调用点/写槽站点改写槽值，
  静态面与既有工件均未逐笔记录。

R40-C 静态普查结论（本轮复跑校验）：
  写槽站点 3 处：
    W1 0x0AD69C st [R6],R4  （注册回调指针；前置 0xAD694 cmp R5,0 /
        0xAD698 cmp R4,0：R5≠0 且 R4≠0 才写）
    W2 0x0AD6EA st [R6],R0  （helper 0xAD67C fall-through 清槽；0xAD6EC ret）
    W3 0x0AD6FE st [R12],R0 （另一入口 0xAD6EE fall-through 清槽；0xAD6FC ret:d）
  0x0AD4F4 静态传入点 0x0AD4EC（前方 0xAD4E8 ldi:20 R4=0xAD4F4）；
  0x0ACAFE 静态传入点 0x0AD20A / 0x0AD53E / 0x0AD548（前方 ldi:20 R4=0xACAFE），
  三处都经 helper 0xAD67C → W1 入槽。

本轮在同一受控配方下对槽 0x3F040 挂 len=4 写 watch（D300_WATCH 影子区），
逐笔记录 step / watch_pc(TB 起点) / insn_pc( trace 映射) / 旧值→新值，
对齐 helper 入口、四个调用点、stub 站点与 0xAD4F4 / 0xACAFE 函数体命中；
判定三处静态写者哪几处真实执行，以及三处之外是否出现第四处可见写者。

边界（必须随结论一并标注）：
  - inject-vec 0x19 与槽位反事实预置属诊断激励 / 内存反事实，不等同硅级外设
    自然时序、自然启动或真机行为；探针未刷写机身固件。
  - watch 影子区只拦截 CPU 地址空间访问；gdb 暂停态读写与影子区可见性口径
    沿用 R38/R40 既有实测；最终槽值以 watch 记录重放为准，gdb 读数并列记录。
  - 静态面不可界定的「RAM 内指针表 / 帧相对寻址」间接写面，本轮 watch 窗口
    内若出现三处之外的 watch_pc 即列为第四处候选并给证据；窗口外不排除。
  - 不改 C/H、不重建 QEMU、不重新下载、不做 git 写操作；不触碰 d300work 夹具 /
    ctx_*.raw / gate_*.log。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r41_slot3f040_watch.py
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
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r41_slot3f040_watch")
WORK = os.environ.get("D300_R41_WORK",
                      "/home/poohfch/d300work/r41_slot3f040_watch")

BASE_A = 0x80000
BASE_B = 0x40000
TBR_A = 0xFFC00
TBR_B = 0xEFC00

# ---- 槽与静态写者（R35-B / R40-C 钉死）----
SLOT = 0x3F040
W1 = 0x0AD69C   # st [R6],R4 注册回调指针
W2 = 0x0AD6EA   # st [R6],R0 清槽
W3 = 0x0AD6FE   # st [R12],R0 清槽
HELPER_REG = 0xAD67C
HELPER_CLR = 0xAD6EE
CALLSITES = {0xAD20A: "0xAD20A", 0xAD4EC: "0xAD4EC",
             0xAD53E: "0xAD53E", 0xAD548: "0xAD548"}
# stub 站点（R38-A）
STUB_ENTRY = 0x080B78
STUB_LDI = 0x080B82
STUB_LD = 0x080B8C
STUB_CALL = 0x080B94
STUB_BRA = 0x080B96
STUB_RETI = 0x080BA4
# 函数体监控
CB430_ENTRY = 0x0AD430
CB430_RET = 0x0AD4CA
FN4F4_ENTRY = 0xAD4F4
FNCAFE_ENTRY = 0xACAFE
FNCAFE_B28 = 0xACB28
BODY_4F4 = (0xAD4F4, 0xAD530)
BODY_CAFE = (0xACAFE, 0xACB2E)

VEC = 0x19
BITMAP = 0x41A56

# 受控时序（同 R38-A）
INJECT_AT = 1_500_000
STOP_SOFT = INJECT_AT + 300_000
MAX_STEPS = 15_000_000
REGLOG_MAX = 32

MON = {
    STUB_ENTRY: "stub_entry", STUB_LDI: "stub_ldi_r4",
    STUB_LD: "stub_ld_r0", STUB_CALL: "stub_call",
    STUB_BRA: "stub_bra_null", STUB_RETI: "stub_reti",
    HELPER_REG: "helper_reg_entry", HELPER_CLR: "helper_clr_entry",
    W1: "W1_st_R6_R4", W2: "W2_st_R6_R0", W3: "W3_st_R12_R0",
    0xAD20A: "callsite_AD20A", 0xAD4EC: "callsite_AD4EC",
    0xAD53E: "callsite_AD53E", 0xAD548: "callsite_AD548",
    CB430_ENTRY: "cb_0ad430_entry", CB430_RET: "cb_0ad430_ret",
    FN4F4_ENTRY: "fn_ad4f4_entry", FNCAFE_ENTRY: "fn_acafe_entry",
    FNCAFE_B28: "fn_acafe_b28",
}
WRITER_PCS = {
    W1: "W1 0x0AD69C st [R6],R4（注册回调指针）",
    W2: "W2 0x0AD6EA st [R6],R0（清槽）",
    W3: "W3 0x0AD6FE st [R12],R0（清槽）",
}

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
# 静态解码（复用 R36–R40 口径：fr_emu InsnTable）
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
    return fwA, fwB, insA, oA, insB, oB


def sx(x, n):
    return x - (1 << n) if x & (1 << (n - 1)) else x


def rel_call_target(pc, v):
    r = v.get("rel12")
    if r is None:
        return None
    return (pc + 2 + sx(r, 11) * 2) & 0xFFFFFFFF


def classify_slot(ins, order, tag):
    loaders, writers, readers, dispatchers = [], [], [], []
    for pc in order:
        e = ins[pc]
        v = e["v"]
        imm = v.get("i20", v.get("i32", v.get("i8")))
        if imm == SLOT:
            loaders.append({"seg": tag, "pc": pc, "mn": e["mn"],
                            "addr_reg": v.get("ri"),
                            "imm": "0x%X" % imm})
    idx = {pc: k for k, pc in enumerate(order)}
    for ld in loaders:
        pc, areg = ld["pc"], ld["addr_reg"]
        k = idx.get(pc, -1)
        last_reader = None
        span = 0
        while 0 <= k + span < len(order) and span < 48:
            p = order[k + span]
            e, v = ins[p], ins[p]["v"]
            mn = e["mn"]
            if mn in ("st", "sth", "stb") and v.get("rj") == areg:
                writers.append({"seg": tag, "pc": p, "mn": mn,
                                 "addr_reg": areg, "value_reg": v.get("ri"),
                                 "loader_pc": pc})
            if mn in ("ld", "ldub", "lduh", "ldh", "ldb") and v.get("rj") == areg:
                readers.append({"seg": tag, "pc": p, "mn": mn,
                                "addr_reg": areg, "dest_reg": v.get("ri"),
                                "loader_pc": pc})
                last_reader = v.get("ri")
            if e["mn"] in ("call", "call:d") and "ri" in v and "rel12" not in v \
                    and last_reader is not None and v.get("ri") == last_reader:
                dispatchers.append({"seg": tag, "pc": p, "mn": mn,
                                    "call_reg": last_reader,
                                    "reader_pc": readers[-1]["pc"]
                                    if readers else None,
                                    "loader_pc": pc})
            span += 1
    return loaders, writers, readers, dispatchers


# --------------------------------------------------------------------------- #
# 动态用例（环境沿用 R38-A repro_base 配方 + 槽位写 watch）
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
    step_pc = {}
    body4f4 = collections.Counter()
    bodycafe = collections.Counter()
    total = 0
    if not os.path.exists(path):
        return counts, first, samples, step_pc, body4f4, bodycafe, total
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
            if BODY_4F4[0] <= pc <= BODY_4F4[1]:
                body4f4[pc] += 1
            if BODY_CAFE[0] <= pc <= BODY_CAFE[1]:
                bodycafe[pc] += 1
            lab = MON.get(pc)
            if lab is not None:
                counts[lab] += 1
                if lab not in first:
                    first[lab] = step
                if len(samples[lab]) < 50:
                    samples[lab].append(step)
    return counts, first, samples, step_pc, body4f4, bodycafe, total


def assemble_writes(records, step_pc):
    """按 step 合并字节级 watch 记录，重放半字/整字写入。"""
    by_step = collections.defaultdict(list)
    for w in records:
        by_step[w["step"]].append(w)
    writes = []
    for step in sorted(by_step):
        recs = sorted(by_step[step], key=lambda x: x["addr"])
        addrs = [r["addr"] for r in recs]
        old_b = "".join(r["old"] for r in recs)
        new_b = "".join(r["new"] for r in recs)
        width = len(recs) * 8
        old_v = int(old_b, 16) if old_b else 0
        new_v = int(new_b, 16) if new_b else 0
        insn_pc = step_pc.get(step)
        alt_pc = step_pc.get(step + 1)
        if insn_pc is None:
            insn_pc = alt_pc
        # 归因：insn_pc 优先，watch_pc(TB 起点) 次之
        site = None
        pc_for_site = insn_pc if insn_pc is not None else None
        if pc_for_site in WRITER_PCS:
            site = WRITER_PCS[pc_for_site]
        elif recs[0]["watch_pc"] in WRITER_PCS:
            site = WRITER_PCS[recs[0]["watch_pc"]]
        elif abs(step - INJECT_AT) <= 3:
            site = "inject preset（inject-set/inject-set2 半字 OR，反事实）"
        else:
            site = "第四处候选（不在 R40-C 三处静态写者内）"
        writes.append({
            "step": step,
            "addr": "0x%06X" % min(addrs),
            "width_bits": width,
            "old": "0x%0*X" % (width // 4, old_v),
            "new": "0x%0*X" % (width // 4, new_v),
            "same": all(r["same"] for r in recs),
            "watch_pc": "0x%08X" % recs[0]["watch_pc"],
            "insn_pc": ("0x%06X" % insn_pc) if insn_pc is not None else None,
            "alt_pc": ("0x%06X" % alt_pc) if alt_pc is not None else None,
            "site": site,
            "bytes": [{"addr": "0x%06X" % r["addr"],
                       "old": r["old"], "new": r["new"]} for r in recs],
        })
    return writes


def run_case():
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r41_", dir=WORK)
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
    # 槽 0x3F040 写 watch（len=4，字节级拦截；影子区只存在于本运行窗口）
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
           "-global", "fr-cpu.reglog-on-pc=0x%X" % STUB_CALL,
           "-global", "fr-cpu.reglog-max=%d" % REGLOG_MAX,
           "-global", "fr-cpu.dumpmem-on-pc=0x%X" % STUB_LD,
           "-global", "fr-cpu.dumpmem-addr=0x%X" % SLOT,
           "-global", "fr-cpu.dumpmem-len=4",
           "-global", "fr-cpu.dumpmem-after=0",
           # 诊断激励：第 INJECT_AT 步一次性注入 vec 0x19，lvl 0x10，force 绕过门槛
           "-global", "fr-cpu.inject-at-step=%d" % INJECT_AT,
           "-global", "fr-cpu.inject-vec=0x%x" % VEC,
           "-global", "fr-cpu.inject-level=0x10",
           "-global", "fr-cpu.inject-force=1",
           # 内存反事实（CPU 侧 store）：注入当拍把槽预置为 0x0AD430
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
              "watch_config": {"addr": "0x%X" % SLOT, "len": 4},
              "inject": {"vec": "0x%02X" % VEC, "level": "0x10",
                         "force": True, "at_step": INJECT_AT}}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()

        result["slot_preset"] = {
            "target": "0x0AD430",
            "method": "inject-set/inject-set2 半字 OR（CPU 侧 address_space store）",
            "hw0_addr": "0x%X" % SLOT, "hw0_mask": "0x000A",
            "hw1_addr": "0x%X" % (SLOT + 2), "hw1_mask": "0xD430",
            "note": "内存反事实（非固件自然注册）；槽在注入前自然为 0，OR 即赋值",
        }

        stopped_by = "step_cap"
        first_hit_t = None
        grace = 0.4
        phase2_t0 = time.time()
        WALL_CLOCK = 300.0
        while not stop_ev.is_set():
            time.sleep(0.05)
            total = _trace_tail_total(trace)
            if total >= STOP_SOFT:
                # 注入后已跑够缓冲窗口，等当前 stub 闭环后软停
                if first_hit_t is not None:
                    stopped_by = "soft_window"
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
                            if pc in MON:
                                hit = True
                            if pc in (CB430_RET, STUB_RETI, FN4F4_ENTRY,
                                      FNCAFE_ENTRY):
                                cb_done = True
                if hit:
                    if first_hit_t is None:
                        first_hit_t = time.time()
                    elif cb_done or time.time() - first_hit_t > grace:
                        stopped_by = "closure" if cb_done else "anchor_hit"
                        break
        stop_ev.set()
        try:
            g.interrupt()
        except Exception as exc:
            result.setdefault("warnings", []).append(
                "gdb interrupt: %r" % (exc,))
        time.sleep(0.15)

        result["final"] = {"pc": None, "ssp": None}
        try:
            hmp = pf.Hmp(mon)
            rr = hmp.cmd("info registers")
            mpc = re.search(r"PC=([0-9a-fA-F]+)", rr)
            msp = re.search(r"SSP=([0-9a-fA-F]+)", rr)
            result["final"] = {
                "pc": ("0x%06X" % int(mpc.group(1), 16)) if mpc else None,
                "ssp": ("0x%06X" % int(msp.group(1), 16)) if msp else None,
            }
        except Exception as e:
            result["final"]["error"] = "monitor unavailable: %s" % e
            result["final"]["qemu_returncode"] = (
                p.poll() if p is not None else None)

        try:
            slot = list(g.read(SLOT, 4))
            result["slot_gdb_final"] = "0x%08X" % struct.unpack(
                ">I", bytes(slot))[0]
            result["slot_gdb_bytes"] = "".join("%02x" % b for b in slot)
        except Exception as e:
            result["slot_gdb_final"] = None
            result["slot_gdb_bytes"] = None
            result["slot_gdb_error"] = str(e)

        counts, first, samples, step_pc, body4f4, bodycafe, total = \
            parse_trace(trace)
        result["trace"] = {"total_steps": total,
                           "truncated": total >= MAX_STEPS,
                           "counts": dict(counts), "first": dict(first),
                           "samples": {k: v for k, v in samples.items()}}

        # 日志解析：受理 / RLT50 / inject / dumpmem
        log_lines = []
        try:
            log_lines = open(log, encoding="utf-8",
                             errors="replace").read().splitlines()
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

        # ---- watch 日志解析（字节级 → 重放写入序列）----
        raw_records = []
        if os.path.exists(watch_log):
            for ln in open(watch_log, encoding="utf-8", errors="replace"):
                wm = WATCH_RE.search(ln)
                if not wm:
                    continue
                raw_records.append({
                    "step": int(wm.group(1)),
                    "addr": int(wm.group(2), 16),
                    "size": int(wm.group(3)),
                    "old": wm.group(4), "new": wm.group(5),
                    "same": wm.group(6) is not None,
                    "watch_pc": int(wm.group(7), 16),
                })
        writes = assemble_writes(raw_records, step_pc)
        result["watch_raw_total"] = len(raw_records)
        result["watch_writes"] = writes[:50]
        result["watch_writes_total"] = len(writes)
        result["watch_slot_final"] = writes[-1]["new"] if writes else None
        result["body_hit"] = {
            "fn_ad4f4": {"entry_hits": body4f4.get(FN4F4_ENTRY, 0),
                         "pcs_hit": ["0x%06X" % pc for pc in sorted(body4f4)],
                         "pc_counts": {"0x%06X" % pc: n
                                       for pc, n in body4f4.items()}},
            "fn_acafe": {"entry_hits": bodycafe.get(FNCAFE_ENTRY, 0),
                         "pcs_hit": ["0x%06X" % pc for pc in sorted(bodycafe)],
                         "pc_counts": {"0x%06X" % pc: n
                                       for pc, n in bodycafe.items()}},
        }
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
        if os.environ.get("D300_R41_KEEP", "0") != "1":
            shutil.rmtree(tmp, ignore_errors=True)
    return result


def main():
    os.makedirs(ART, exist_ok=True)
    fwA, fwB, insA, oA, insB, oB = decode_fw()

    # ---- 静态段：三处写者 / 前置约束 / 槽常量 / 调用点复跑 ----
    def _ins(pc, mn, **fields):
        e = insA.get(pc)
        if e is None or e["mn"] != mn:
            return False
        for k, val in fields.items():
            if e["v"].get(k) != val:
                return False
        return True

    check("static: 写槽站点 3 处：0x0AD69C st [R6],R4、0x0AD6EA st [R6],R0、"
          "0x0AD6FE st [R12],R0",
          _ins(W1, "st", rj=6, ri=4) and _ins(W2, "st", rj=6, ri=0)
          and _ins(W3, "st", rj=12, ri=0),
          "69C=%s 6EA=%s 6FE=%s" % (insA.get(W1), insA.get(W2), insA.get(W3)))

    check("static: W1 前置约束：0xAD694 cmp R5,0 → beq；0xAD698 cmp R4,0 → beq"
          "（R5≠0 且 R4≠0 才到 0xAD69C 写入）",
          _ins(0xAD694, "cmp", ri=5) and insA[0xAD696]["mn"] == "beq"
          and _ins(0xAD698, "cmp", ri=4) and insA[0xAD69A]["mn"] == "beq",
          "694=%s 696=%s 698=%s 69A=%s" % (
              insA.get(0xAD694), insA.get(0xAD696),
              insA.get(0xAD698), insA.get(0xAD69A)))

    check("static: 槽 0x3F040 立即数载入站点 3 处：0x080B82 R4 / 0xAD67C R6 / "
          "0xAD6F8 R12，B 段 0 处",
          _ins(STUB_LDI, "ldi:20", i20=SLOT, ri=4)
          and _ins(HELPER_REG, "ldi:20", i20=SLOT, ri=6)
          and _ins(0xAD6F8, "ldi:20", i20=SLOT, ri=12),
          "B82=%s 67C=%s 6F8=%s" % (
              insA.get(STUB_LDI), insA.get(HELPER_REG), insA.get(0xAD6F8)))

    # 调用点 → helper 0xAD67C 解析 + R4 实参静态最近 ldi
    cs_ok = True
    cs_detail = []
    for cs, ldi_pc, expect_r4 in ((0xAD20A, 0xAD206, 0xACAFE),
                                  (0xAD4EC, 0xAD4E8, 0xAD4F4),
                                  (0xAD53E, 0xAD53A, 0xACAFE),
                                  (0xAD548, 0xAD544, 0xACAFE)):
        e = insA.get(cs)
        tgt = rel_call_target(cs, e["v"]) if e else None
        r4 = insA.get(ldi_pc, {}).get("v", {}).get("i20")
        ok = tgt == HELPER_REG and r4 == expect_r4
        cs_ok = cs_ok and ok
        cs_detail.append("%s→%s R4=%s(%s)" % (
            "0x%06X" % cs, "0x%06X" % tgt if tgt else None,
            "0x%X" % r4 if r4 is not None else None,
            "OK" if ok else "MISMATCH"))
    check("static: 四个 helper 调用点 0xAD20A/0xAD4EC/0xAD53E/0xAD548 均解析到 "
          "0xAD67C，R4 实参 = 0xACAFE/0xAD4F4/0xACAFE/0xACAFE",
          cs_ok, "; ".join(cs_detail))

    check("static: 函数头：0xAD4F4 st 序言；0xACAFE st R8 序言；0xACB04 "
          "ldi:20 R8=0x41A56",
          _ins(FN4F4_ENTRY, "st")
          and _ins(FNCAFE_ENTRY, "st", ri=8)
          and _ins(0xACB04, "ldi:20", i20=BITMAP, ri=8),
          "4F4=%s CAFE=%s B04=%s" % (
              insA.get(FN4F4_ENTRY), insA.get(FNCAFE_ENTRY),
              insA.get(0xACB04)))

    loadersA, writersA, _, _ = classify_slot(insA, oA, "A")
    _, writersB, _, _ = classify_slot(insB, oB, "B")
    writers_all = sorted(w["pc"] for w in writersA + writersB)
    loaders_all = sorted(x["pc"] for x in loadersA)
    check("static: immediate 可达写槽站点恰为 R40-C 三处（无第四处 immediate 写者）",
          writers_all == [W1, W2, W3] and loaders_all == [STUB_LDI, HELPER_REG, 0xAD6F8]
          and len(writersB) == 0,
          "writers=%s loaders=%s" % (
              ["0x%06X" % x for x in writers_all],
              ["0x%06X" % x for x in loaders_all]))

    static_info("static", "槽 0x3F040 静态写者：W1=0x0AD69C st [R6],R4（注册）；"
               "W2=0x0AD6EA st [R6],R0（清槽）；W3=0x0AD6FE st [R12],R0（清槽）")
    static_info("static", "0xAD4F4 经 0xAD4EC→0xAD67C 入槽；0xACAFE 经 "
               "0xAD20A/0xAD53E/0xAD548→0xAD67C 入槽")

    # ---- 动态运行（R38-A 受控配方 + 槽位写 watch，1 例）----
    dyn = run_case()
    tr = dyn["trace"]
    cnt = tr["counts"]

    info("dynamic", "QEMU 1 例：stopped_by=%s total_steps=%d truncated=%s"
         % (dyn["stopped_by"], tr["total_steps"], tr["truncated"]))
    info("dynamic", "锚点命中计数：%s" % json.dumps(cnt, ensure_ascii=False))
    info("dynamic", "vec 受理计数：%s" % json.dumps(dyn["log"]["accepts"],
                                                    ensure_ascii=False))
    info("dynamic", "RLT50 arms=%d fires=%d underflow=%d"
         % (dyn["log"]["rlt50_arms"], dyn["log"]["rlt50_fires"],
            dyn["log"]["rlt50_underflow"]))
    info("dynamic", "inject：%s" % json.dumps(dyn["inject"], ensure_ascii=False))
    info("dynamic", "watch 原始字节记录 %d 条，重放写入 %d 笔；槽终值 watch=%s "
         "gdb=%s" % (dyn["watch_raw_total"], dyn["watch_writes_total"],
                     dyn["watch_slot_final"], dyn["slot_gdb_final"]))

    wsite = collections.Counter()
    fourth = []
    seq = []
    for w in dyn["watch_writes"]:
        wsite[w["site"]] += 1
        seq.append({"step": w["step"], "new": w["new"], "site": w["site"],
                    "insn_pc": w["insn_pc"], "watch_pc": w["watch_pc"]})
        if w["site"].startswith("第四处候选"):
            fourth.append(w)
    info("dynamic", "写槽站点归因计数：%s" % json.dumps(dict(wsite),
                                                      ensure_ascii=False))
    info("dynamic", "槽值写入序列（重放）：%s"
         % json.dumps(seq[:20], ensure_ascii=False))
    if dyn["reglog_call"]:
        info("dynamic", "call 站点 0x080B94 采样 R0（call 目标）/R4/R5：%s"
             % json.dumps([{"r0": r["r0"], "r4": r["r4"], "r5": r["r5"]}
                           for r in dyn["reglog_call"][:10]], ensure_ascii=False))
    bh = dyn["body_hit"]
    info("dynamic", "0xAD4F4 函数体：entry=%d，命中 PC=%s"
         % (bh["fn_ad4f4"]["entry_hits"], bh["fn_ad4f4"]["pcs_hit"]))
    info("dynamic", "0xACAFE 函数体：entry=%d，命中 PC=%s"
         % (bh["fn_acafe"]["entry_hits"], bh["fn_acafe"]["pcs_hit"]))

    # ---- 结论五点 ----
    w1_exec = cnt.get("W1_st_R6_R4", 0) > 0
    w2_exec = cnt.get("W2_st_R6_R0", 0) > 0
    w3_exec = cnt.get("W3_st_R12_R0", 0) > 0
    writer_sites = [w["site"] for w in dyn["watch_writes"]]
    w1_watch = any("W1" in s for s in writer_sites)
    w2_watch = any("W2" in s for s in writer_sites)
    w3_watch = any("W3" in s for s in writer_sites)
    slot_seq = [w["new"] for w in dyn["watch_writes"]]
    reglog_targets = [r["r0"] for r in dyn["reglog_call"]]

    conclusion = {
        "writer_dynamic_attribution": {
            "W1_0x0AD69C_st_R6_R4": {
                "trace_hits": cnt.get("W1_st_R6_R4", 0),
                "watch_writes": w1_watch,
                "executed": w1_exec and w1_watch,
            },
            "W2_0x0AD6EA_st_R6_R0": {
                "trace_hits": cnt.get("W2_st_R6_R0", 0),
                "watch_writes": w2_watch,
                "executed": w2_exec and w2_watch,
            },
            "W3_0x0AD6FE_st_R12_R0": {
                "trace_hits": cnt.get("W3_st_R12_R0", 0),
                "watch_writes": w3_watch,
                "executed": w3_exec and w3_watch,
            },
        },
        "slot_value_sequence": slot_seq,
        "reglog_call_targets": reglog_targets,
        "body_execution": {
            "fn_0xAD4F4": {
                "entry_hits": bh["fn_ad4f4"]["entry_hits"],
                "pcs_hit": bh["fn_ad4f4"]["pcs_hit"],
                "called_by_call_site": any(r == "0x000AD4F4"
                                          for r in reglog_targets),
                "body_executed": bh["fn_ad4f4"]["entry_hits"] > 0,
            },
            "fn_0x0ACAFE": {
                "entry_hits": bh["fn_acafe"]["entry_hits"],
                "pcs_hit": bh["fn_acafe"]["pcs_hit"],
                "called_by_call_site": any(r == "0x000ACAFE"
                                          for r in reglog_targets),
                "body_executed": bh["fn_acafe"]["entry_hits"] > 0,
            },
        },
        "fourth_writer": {
            "candidates": fourth[:50],
            "candidate_total": len(fourth),
            "excluded_in_window": len(fourth) == 0,
            "note": "仅限本运行窗口（%d 步）；RAM 内指针表 / 帧相对寻址等间接写面"
                    "静态面不可界定，窗口外不排除。" % tr["total_steps"],
        },
        "boundary": {
            "total_steps": tr["total_steps"],
            "truncated": tr["truncated"],
            "stopped_by": dyn["stopped_by"],
            "trace_limit": MAX_STEPS,
        },
    }

    out = {
        "meta": {
            "probe": "probe_r41_slot3f040_watch.py",
            "round": "41-C",
            "fw": os.path.basename(FWA), "base": BASE_A,
            "tbr_a": TBR_A, "tbr_b": TBR_B,
            "qemu_runs": 1,
            "note": "R38-A 受控配方（诊断激励 / 内存反事实）下的 QEMU 仿真回放；"
                    "不等同真实硬件或自然启动",
        },
        "static": {
            "slot": "0x%X" % SLOT,
            "writers": {
                "W1": "0x0AD69C st [R6],R4（注册回调指针，R5≠0 且 R4≠0）",
                "W2": "0x0AD6EA st [R6],R0（清槽）",
                "W3": "0x0AD6FE st [R12],R0（清槽）",
            },
            "callsites": cs_detail,
            "monitor_pcs": {("%06X" % k): v for k, v in MON.items()},
        },
        "dynamic": dyn,
        "conclusion": conclusion,
        "open_items": [
            "窗口外（RAM 内指针表 / 帧相对寻址）是否存在间接写槽者，本轮 watch "
            "窗口内未见，不排除",
            "0xAD4F4 / 0xACAFE 回调完整业务语义与上层 R5 subtype 实时值未闭环",
            "硅级物理事件源到 vec 0x19 的直接映射仍未闭环（R39 遗留）",
        ],
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    out_path = os.path.join(ART, "r41_slot3f040_watch.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
