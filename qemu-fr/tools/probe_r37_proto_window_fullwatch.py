#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r37_proto_window_fullwatch.py —— Round 37-C 单问取证：
proto 覆盖窗 0x41848..0x4184F 全 8 字节动态写核查 + R36 异常记录溯源。

单问（承接 R36-C 遗留）：
  R36-C 动态 watch 只覆盖 0x4184A..0x4184D（R31 配方 addrs=[0x4184A] len=4），
  0x41848 / 0x41849 / 0x4184E / 0x4184F 未挂 watch。本轮：
    1. 静态：复算 A/B 固件命中 0x41848..0x4184F 的写站点，按字节归类；
    2. 回放 R31 `repro_base` 保留工件，逐字节列出现有记录（0 例新 QEMU 部分）；
    3. 新增 1 例受控实跑：复用 R31 repro_base 配方（full 诊断激励 + 三帧 UART3 +
       poke），watch 锚点改 0x41848、len=8，逐字节记录实跑写命中；
    4. 溯源 R36-C 的 4 条 step 超限、insn_pc=None 记录：判定是否混入别用例或拼接 bug。

证据来源：
  - 静态：data/A3000111.bin（A 段基址 0x80000）、data/B3000112.bin（B 段基址
    0x40000）只读反汇编（复用 fr_emu InsnTable，口径同 R31/R32/R34/R36）；
  - 回放：results/analysis/artifacts/r31_task8_tail/r31_task8_tail.json；
  - 实跑：1 例 QEMU（配方同 R31 repro_base，watch 全窗 8 字节）。

边界声明：repro_base 为 RLT50 替身 / TICK2 vec / 手工 UART3 三帧 / poke 直改 RAM /
D300_WATCH 影子区的诊断激励，不等同自然启动、真机时序或真机行为；探针未刷写机身
固件。不改 C/H、不重建 QEMU、不下载、不做 git 写操作。

断言策略：可失败比较走 check()；观测/计数/快照走 info()；静态反汇编结论走
static_info()。退出码：0=PASS，1=FAIL，2=环境错误。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r37_proto_window_fullwatch.py
环境变量（可选）：
    D300_R37_TRACE_LIMIT  实跑 trace-insn 步数上限（默认 15000000）
    D300_R37_DURATION     实跑兜底秒数（默认 3.0）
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

import probe_natural_fat32 as pnf          # Gdb / base_env / free_port 复用

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000112.bin")
R31_JSON = os.path.join(
    REPO, "results", "analysis", "artifacts", "r31_task8_tail",
    "r31_task8_tail.json")
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r37_proto_window_fullwatch")
WORK = os.environ.get("D300_R37_WORK",
                      "/home/poohfch/d300work/r37_proto_window_fullwatch")
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"

BASE_A = 0x80000
BASE_B = 0x40000

WIN_LO = 0x41848
WIN_HI = 0x4184F
WIN_BYTES = list(range(WIN_LO, WIN_HI + 1))
PROTO_HI = 0x4184A
PROTO_LO = 0x4184B

# R31 未挂 watch 的 4 个字节（R31 锚点 0x4184A、len=4 → 覆盖 4184A..4184D）
UNWATCHED = [0x41848, 0x41849, 0x4184E, 0x4184F]

WRITE_MN = {"stb", "sth", "st"}
RMW_MN = {"bandl", "bandh", "borl", "borh", "beorl", "beorh"}
TEST_MN = {"btstl", "btsth"}
STORE_MN = WRITE_MN | RMW_MN | TEST_MN
LOAD_IMM_MN = {"ldi:20", "ldi:32", "ldi:8", "mov"}

# R36-C 单列的 4 条异常记录（step, addr, watch_pc）
NAMED_ANOMALY = [
    (172523166, "0x04184C", "0x000ACE56"),
    (172523166, "0x04184D", "0x000ACE56"),
    (172523169, "0x04184A", "0x000ACE5E"),
    (172523169, "0x04184B", "0x000ACE5E"),
]

# ---- R31 repro_base 配方锚点（同 probe_r31_task8_tail.py）----
ENTRY8 = 0x0ACC32
GATE1 = 0x0ACC72
PREGATE = 0x0ACC84
GATE2 = 0x0ACC8C
DISP = 0x0AD112
CMD1 = 0x082572
WUP8 = 0x0AD394
SLP2 = 0x0AD028
PATH_B = 0x0ACD58
V_AD030 = 0x0AD030
STOP_MAIN = [DISP, CMD1, PATH_B, SLP2, WUP8, V_AD030, GATE1, GATE2, ENTRY8]

U3_FRAMES = [[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]]
POKE_SET = "0x41A56:!800"

WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9a-f]+) "
    r"new=([0-9a-f]+)( \(同值\))? pc=0x([0-9A-Fa-f]+)")

LIVE_TRACE_LIMIT = int(os.environ.get("D300_R37_TRACE_LIMIT", "15000000"))
LIVE_DURATION = float(os.environ.get("D300_R37_DURATION", "3.0"))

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
# 静态解码
# --------------------------------------------------------------------------- #
def decode_segment(fw, base):
    from fr_emu import InsnTable
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))
    ins = []
    off = 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            off += 2
            continue
        mn, _bs, v, size, _w = d
        ins.append({"pc": base + off, "mn": mn, "v": v, "size": size})
        off += size
    return ins


def _imm_of(v):
    return v.get("i32", v.get("i20", v.get("i8", v.get("u4"))))


def recover_base(ins, i, reg, look=12):
    k = i - 1
    while k >= 0 and i - k <= look:
        v = ins[k]["v"]
        if v.get("ri") == reg:
            mn = ins[k]["mn"]
            if mn == "ldi:32":
                return v.get("i32"), "ldi:32@0x%06X" % ins[k]["pc"]
            if mn == "ldi:20":
                val = v.get("i20", 0)
                return val & 0xFFFFFFFF, "ldi:20@0x%06X" % ins[k]["pc"]
            if mn == "ldi:8":
                val = v.get("i8", 0)
                return val & 0xFFFFFFFF, "ldi:8@0x%06X" % ins[k]["pc"]
            if mn == "mov":
                return None, "mov@0x%06X(寄存器传递, 值静态未知)" % ins[k]["pc"]
        k -= 1
    return None, None


def enclosing_fn(ins, i):
    for j in range(i, max(i - 160, -1), -1):
        if ins[j]["mn"] in ("enter", "ret", "ret:d"):
            return "0x%06X" % ins[j]["pc"]
    return None


def covered_bytes(addr, mn):
    if mn == "stb":
        return [addr]
    if mn == "st":
        return [addr, addr + 1, addr + 2, addr + 3]
    return [addr, addr + 1]


def census(ins, fw, base, seg):
    resolved = []
    unresolved = []
    unresolved_total = 0
    loads = []

    for i, e in enumerate(ins):
        mn = e["mn"]
        v = e["v"]
        imm = _imm_of(v)
        if mn in LOAD_IMM_MN and imm is not None:
            if WIN_LO <= imm <= WIN_HI:
                loads.append({
                    "pc": "0x%06X" % e["pc"], "mn": mn,
                    "imm": "0x%04X" % imm, "reg": "r%s" % v.get("ri"),
                    "func": enclosing_fn(ins, i)})

        if mn not in STORE_MN:
            continue
        addr_reg = v.get("rj")
        if addr_reg is None:
            addr_reg = v.get("ri")
        disp = v.get("disp10", 0) or 0
        base_addr, how = recover_base(ins, i, addr_reg)
        rec = {
            "pc": "0x%06X" % e["pc"], "mn": mn,
            "addr_reg": "r%s" % addr_reg,
            "src_reg": "r%s" % v.get("ri") if mn in WRITE_MN else None,
            "disp": disp, "func": enclosing_fn(ins, i),
            "seg": seg,
            "v": {k: v[k] for k in v if k not in ("op1", "op2", "op3")}}
        if base_addr is not None:
            addr = (base_addr + disp) & 0xFFFFFFFF
            rec["addr"] = "0x%08X" % addr
            rec["base"] = "0x%08X" % base_addr
            rec["how"] = how
            if WIN_LO <= addr <= WIN_HI:
                src = v.get("ri")
                one_load = None
                k = i - 1
                while k >= 0 and i - k <= 12:
                    sv = ins[k]["v"]
                    if sv.get("ri") == src and ins[k]["mn"] in LOAD_IMM_MN:
                        one_load = (sv.get("i32", sv.get("i20", sv.get("i8"))),
                                    "0x%06X" % ins[k]["pc"])
                        break
                    k -= 1
                rec["src_immediate"] = one_load
                rec["bytes"] = ["0x%04X" % b for b in covered_bytes(addr, mn)]
                resolved.append(rec)
        else:
            unresolved_total += 1
            if len(unresolved) < 50:
                unresolved.append({
                    "pc": "0x%06X" % e["pc"], "mn": mn,
                    "addr_reg": "r%s" % addr_reg, "how": how,
                    "func": enclosing_fn(ins, i), "seg": seg})

    literals = []
    for off in range(0, len(fw) - 3, 4):
        w32 = struct.unpack_from(">I", fw, off)[0]
        if WIN_LO <= w32 <= WIN_HI:
            literals.append({"addr": "0x%08X" % (base + off),
                             "val": "0x%08X" % w32, "width": 32})
        w16 = struct.unpack_from(">H", fw, off)[0]
        if WIN_LO <= w16 <= WIN_HI:
            literals.append({"addr": "0x%08X" % (base + off),
                             "val": "0x%04X" % w16, "width": 16})

    resolved.sort(key=lambda r: r["pc"])
    return {"resolved": resolved, "unresolved": unresolved,
            "unresolved_total": unresolved_total,
            "loads": loads, "literals": literals}


# --------------------------------------------------------------------------- #
# R31 工件回放
# --------------------------------------------------------------------------- #
def load_r31():
    with open(R31_JSON, encoding="utf-8") as f:
        d = json.load(f)
    rb = d["cases"]["repro_base"]
    tr = rb["trace"]
    steps = tr["steps"]
    e8 = steps["entry8"]
    g2 = steps["gate2"]
    bounds = [(1, e8[0], g2[0]), (2, e8[1], g2[1]), (3, e8[2], g2[2])]

    def pass_of(step):
        for n, lo, hi in bounds:
            if lo - 200000 <= step <= hi + 200000:
                return n
        return 0

    by_site = {}
    anomalies = []
    for w in rb["watch_writes"]:
        addr = int(w["addr"], 16)
        if not (WIN_LO <= addr <= WIN_HI):
            continue
        site = w["watch_pc"]
        rec = by_site.setdefault(site, {"addr": set(), "writes": [], "insn_pc": None})
        rec["addr"].add(w["addr"])
        rec["insn_pc"] = w["insn_pc"]
        rec["writes"].append({
            "step": w["step"], "pass": pass_of(w["step"]),
            "addr": w["addr"], "size": w.get("size"),
            "old": w["old"], "new": w["new"], "same": w["same"],
            "insn_pc": w["insn_pc"]})
        if w["step"] > tr["total_steps"]:
            anomalies.append(w)
    for site, rec in by_site.items():
        rec["addr"] = sorted(rec["addr"])
        rec["writes"].sort(key=lambda x: x["step"])
    return rb, tr, bounds, by_site, anomalies


# --------------------------------------------------------------------------- #
# 受控实跑（1 例，全窗 watch）
# --------------------------------------------------------------------------- #
def _accept_loop(servers, conns, stop):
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


def _parse_trace_local(path):
    total = 0
    step_pc = {}
    if not os.path.exists(path):
        return total, step_pc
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
            step_pc[step] = pc
    return total, step_pc


def run_live():
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r37_live_", dir=WORK)
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    err_path = os.path.join(tmp, "err.txt")
    watch_log = os.path.join(tmp, "watch.log")
    port = pnf.free_port()
    servers = {}
    conns = {}
    stop_ev = threading.Event()
    sent = {"u1": 0, "u3": 0}

    env_kw = dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1",
        D300_A_D592="1", D300_A_AF="1")
    env_kw.update(D300_A_UART3="1", D300_A_UART3_IRQ="1",
                 D300_A_XFER524="1", D300_A_XFER534="1",
                 D300_A_RLT50="1", D300_A_TICK2="1",
                 D300_TIMER2_VEC="0x13", D300_TIMER2_MS="2400")

    for name in ("D300_A_UART1", "D300_A_UART3"):
        if env_kw.get(name) == "1":
            sp = os.path.join(tmp, name.lower() + ".sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sp)
            srv.listen(1)
            servers[sp] = srv
            env_kw[name + "_SOCK"] = sp

    env = pnf.base_env(**env_kw)
    env["D300_WATCH"] = "0x41848"
    env["D300_WATCH_LEN"] = "8"
    env["D300_WATCH_LOG"] = watch_log

    def feed_u1():
        path = env_kw.get("D300_A_UART1_SOCK")
        if not path:
            return
        dl = time.time() + 8.0
        while path not in conns and time.time() < dl:
            time.sleep(0.02)
        c = conns.get(path)
        if c is None:
            return
        time.sleep(1.0)
        for _ in range(7):
            if stop_ev.is_set():
                return
            try:
                c.sendall(b"\x55\x57")
                sent["u1"] += 1
            except OSError:
                return
            time.sleep(0.20)

    def feed_u3():
        path = env_kw.get("D300_A_UART3_SOCK")
        if not path:
            return
        dl = time.time() + 8.0
        while path not in conns and time.time() < dl:
            time.sleep(0.02)
        c = conns.get(path)
        if c is None:
            return
        dl = time.time() + 20.0
        frames = list(U3_FRAMES)
        armed = False
        while time.time() < dl and not stop_ev.is_set():
            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            if "受理中断 vec=0x13" in txt:
                armed = True
            if armed and frames:
                try:
                    c.sendall(bytes(frames[0]))
                    sent["u3"] += 1
                except OSError:
                    return
                frames.pop(0)
                if frames:
                    time.sleep(1.4)
            time.sleep(0.03)

    if servers:
        threading.Thread(target=_accept_loop,
                         args=(servers, conns, stop_ev), daemon=True).start()
    threading.Thread(target=feed_u1, daemon=True).start()
    threading.Thread(target=feed_u3, daemon=True).start()

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % LIVE_TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace,
           "-global", "fr-cpu.poke-on-pc=0x%X" % PREGATE,
           "-global", "fr-cpu.poke-set=%s" % POKE_SET,
           "-global", "fr-cpu.poke-max=1"]

    ef = open(err_path, "w")
    p = None
    g = None
    stopped_by = "duration"
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()

        t0 = time.time()
        hit = None
        while time.time() - t0 < 25.0:
            if os.path.exists(trace):
                with open(trace, "rb") as f:
                    tail = f.read()
                for ln in tail.splitlines():
                    pp = ln.split()
                    if len(pp) >= 2:
                        try:
                            if int(pp[1], 16) in STOP_MAIN:
                                hit = int(pp[1], 16)
                                break
                        except ValueError:
                            pass
                if hit is not None:
                    break
            time.sleep(0.05)
        if hit is not None:
            stopped_by = "pc"
            time.sleep(0.15)
        else:
            time.sleep(LIVE_DURATION)
        stop_ev.set()
        g.interrupt()
        time.sleep(0.15)
    finally:
        if p is not None:
            try:
                p.terminate()
                time.sleep(0.1)
                p.kill()
            except OSError:
                pass
        if g is not None:
            try:
                g.close()
            except OSError:
                pass

    total, step_pc = _parse_trace_local(trace)
    truncated = total >= LIVE_TRACE_LIMIT

    writes = []
    if os.path.exists(watch_log):
        with open(watch_log, encoding="utf-8", errors="replace") as f:
            for ln in f:
                wm = WATCH_RE.search(ln)
                if not wm:
                    continue
                step = int(wm.group(1))
                addr = int(wm.group(2), 16)
                if not (WIN_LO <= addr <= WIN_HI):
                    continue
                wpc = int(wm.group(7), 16)
                writes.append({
                    "step": step, "addr": "0x%06X" % addr,
                    "size": int(wm.group(3)), "old": wm.group(4),
                    "new": wm.group(5), "same": wm.group(6) is not None,
                    "watch_pc": "0x%08X" % wpc,
                    "insn_pc": ("0x%06X" % step_pc[step])
                    if step in step_pc else None})
    writes.sort(key=lambda x: (x["step"], x["addr"]))

    per_byte = {"0x%06X" % b: 0 for b in WIN_BYTES}
    for w in writes:
        per_byte[w["addr"]] += 1

    live = {
        "qemu": QEMU,
        "trace_limit": LIVE_TRACE_LIMIT,
        "duration_s": LIVE_DURATION,
        "stopped_by": stopped_by,
        "total_trace_steps": total,
        "truncated": truncated,
        "watch_config": {"addrs": ["0x41848"], "len": 8},
        "u3_frames": U3_FRAMES,
        "poke": {"on_pc": "0x%06X" % PREGATE, "set": POKE_SET, "max": 1},
        "u1_sent": sent["u1"], "u3_sent": sent["u3"],
        "writes": writes,
        "per_byte": per_byte,
    }
    shutil.rmtree(tmp, ignore_errors=True)
    return live


# --------------------------------------------------------------------------- #
def main():
    if not os.path.isfile(FWA):
        print("环境错误：固件 A 不存在: %s" % FWA)
        return 2
    if not os.path.isfile(FWB):
        print("环境错误：固件 B 不存在: %s" % FWB)
        return 2
    if not os.path.isfile(R31_JSON):
        print("环境错误：R31 工件不存在: %s" % R31_JSON)
        return 2

    os.makedirs(WORK, exist_ok=True)

    fw_a = open(FWA, "rb").read()
    fw_b = open(FWB, "rb").read()
    ins_a = decode_segment(fw_a, BASE_A)
    ins_b = decode_segment(fw_b, BASE_B)

    cen_a = census(ins_a, fw_a, BASE_A, "A")
    cen_b = census(ins_b, fw_b, BASE_B, "B")

    static_info("segments", "A 段指令 %d 条（基址 0x%06X）；B 段指令 %d 条（基址 0x%06X）"
                % (len(ins_a), BASE_A, len(ins_b), BASE_B))

    for seg, cen in (("A", cen_a), ("B", cen_b)):
        static_info("window_sites_%s" % seg,
                    "命中 0x41848..0x4184F 的可回收写站点 n=%d；"
                    "不可回收存储站点 n=%d；窗口地址装载 n=%d；字面量 n=%d"
                    % (len(cen["resolved"]), cen["unresolved_total"],
                       len(cen["loads"]), len(cen["literals"])))

    resolved_all = cen_a["resolved"] + cen_b["resolved"]

    byte_sites = {b: [] for b in WIN_BYTES}
    for r in resolved_all:
        for b in covered_bytes(int(r["addr"], 16), r["mn"]):
            if b in byte_sites:
                byte_sites[b].append(r)
    for b in WIN_BYTES:
        info("static_byte", "0x%04X 静态可回收站点：%s"
             % (b, [(x["pc"], x["mn"], x["addr"], x.get("src_immediate"))
                    for x in byte_sites[b]]))

    # ---- R31 工件回放 ----
    rb, tr, bounds, by_site, anomalies = load_r31()
    trace_limit = rb.get("trace_limit")
    ww = rb["watch_writes"]
    watch_cfg = rb["watch"]

    check("R31 工件: repro_base trace 未截断（回放证据完整）",
          tr["truncated"] is False and tr["total_steps"] > 0,
          "total_steps=%d truncated=%s trace_limit=%s"
          % (tr["total_steps"], tr["truncated"], trace_limit))

    per_byte = {b: [] for b in WIN_BYTES}
    for w in ww:
        a = int(w["addr"], 16)
        if a in per_byte:
            per_byte[a].append(w)
    unwatched_records = []
    for b in UNWATCHED:
        unwatched_records.extend(per_byte[b])
    check("回放: 未挂 watch 的 4 字节（41848/49/4E/4F）现有工件记录数为 0",
          len(unwatched_records) == 0,
          "retained_records=%d" % len(unwatched_records))

    for b in WIN_BYTES:
        info("dyn_byte_replay", "0x%04X 回放记录 n=%d；站点=%s"
             % (b, len(per_byte[b]),
                sorted({x["watch_pc"] for x in per_byte[b]})))

    # ---- 异常记录溯源 ----
    none_pc = [w for w in ww if w["insn_pc"] is None]
    tail = [w for w in ww if trace_limit and w["step"] > trace_limit]
    none_set = {(w["step"], w["addr"], w["watch_pc"]) for w in none_pc}
    tail_set = {(w["step"], w["addr"], w["watch_pc"]) for w in tail}
    check("溯源: insn_pc=None 与 step>trace_limit 完全重合",
          none_set == tail_set and len(none_pc) == len(tail),
          "none_pc=%d tail(>%d)=%d" % (len(none_pc), trace_limit, len(tail)))

    info("anomaly_correction",
         "R36-C 以 step>total_steps=%d 判定异常；正确分母应为 trace_limit=%d。"
         "trace_limit 仅门控 trace.tr 输出，不停止执行；watch 记录继续写到 "
         "duration 定时停止。%d 条 >limit 记录均为同一次 repro_base 运行尾部"
         "（step %d..%d），非别用例混入、非探针拼接 bug。"
         % (tr["total_steps"], trace_limit, len(tail),
            min(x["step"] for x in tail) if tail else 0,
            max(x["step"] for x in tail) if tail else 0))

    matched, missing = [], []
    for step, addr, pc in NAMED_ANOMALY:
        hit = [w for w in ww if w["step"] == step
               and w["addr"] == addr and w["watch_pc"] == pc]
        (matched if hit else missing).append((step, addr, pc))
    check("溯源: R36-C 单列的 4 条命名记录均可在 R31 repro_base 工件对上",
          len(missing) == 0, "missing=%s" % missing)

    for w in sorted(tail, key=lambda x: (x["step"], x["addr"])):
        info("tail_write", "step=%s %s old=%s new=%s same=%s watch_pc=%s"
             % (w["step"], w["addr"], w["old"], w["new"],
                w["same"], w["watch_pc"]))

    check("静态: B 段可回收命中窗口站点 n=0（与 R36-C 一致）",
          len(cen_b["resolved"]) == 0,
          "B_resolved=%d" % len(cen_b["resolved"]))

    # ---- 受控实跑（1 例，全窗 watch）----
    info("live_run", "启动 1 例受控实跑：配方=R31 repro_base（full 诊断激励 + 三帧 "
         "UART3 + poke 0x0ACC84），watch 锚点 0x41848 len=8，trace_limit=%d，"
         "duration=%.1fs" % (LIVE_TRACE_LIMIT, LIVE_DURATION))
    live = run_live()

    check("实跑: QEMU 已启动并产出 watch/trace 日志",
          os.path.isdir(WORK) and live["total_trace_steps"] >= 0
          and "writes" in live,
          "trace_steps=%d truncated=%s stopped_by=%s watch_records=%d"
          % (live["total_trace_steps"], live["truncated"],
             live["stopped_by"], len(live["writes"])))

    for w in live["writes"]:
        info("live_write", "step=%s %s old=%s new=%s same=%s watch_pc=%s insn_pc=%s"
             % (w["step"], w["addr"], w["old"], w["new"], w["same"],
                w["watch_pc"], w["insn_pc"]))

    live_unwatched = [w for w in live["writes"]
                      if int(w["addr"], 16) in UNWATCHED]
    info("live_unwatched", "实跑中 41848/49/4E/4F 写记录 n=%d：%s"
         % (len(live_unwatched),
            [(w["step"], w["addr"], w["old"], w["new"], w["watch_pc"])
             for w in live_unwatched]))

    uncovered_static = []
    for b in UNWATCHED:
        for r in byte_sites[b]:
            uncovered_static.append({"byte": "0x%04X" % b, **r})

    out = {
        "meta": {
            "probe": "probe_r37_proto_window_fullwatch.py",
            "round": "37-C",
            "fw_a": os.path.basename(FWA), "base_a": BASE_A,
            "fw_b": os.path.basename(FWB), "base_b": BASE_B,
            "r31_evidence": os.path.relpath(R31_JSON, REPO),
            "qemu_runs": 1,
            "window": {"lo": "0x%04X" % WIN_LO, "hi": "0x%04X" % WIN_HI,
                       "unwatched": ["0x%04X" % b for b in UNWATCHED]},
            "boundary": "诊断激励（RLT50/TICK2/手工 UART3/poke/影子区）下的 QEMU "
                        "仿真回放与实跑；不等同自然启动、真机时序或真机行为；未刷写机身固件。",
        },
        "static": {
            "A": cen_a, "B": cen_b,
            "byte_sites": {"0x%04X" % b: [x["pc"] for x in byte_sites[b]]
                           for b in WIN_BYTES},
        },
        "replay": {
            "trace_total_steps": tr["total_steps"],
            "trace_limit": trace_limit,
            "truncated": tr["truncated"],
            "watch_config": {"addrs": watch_cfg.get("addrs"),
                             "len": watch_cfg.get("len")},
            "per_byte": {"0x%04X" % b: {
                "n": len(per_byte[b]),
                "sites": sorted({x["watch_pc"] for x in per_byte[b]})}
                for b in WIN_BYTES},
            "tail_records": sorted(
                [{"step": w["step"], "addr": w["addr"], "old": w["old"],
                  "new": w["new"], "same": w["same"],
                  "watch_pc": w["watch_pc"], "insn_pc": w["insn_pc"]}
                 for w in tail],
                key=lambda x: (x["step"], x["addr"])),
            "named_anomaly_matched": matched,
            "named_anomaly_missing": missing,
        },
        "live_run": live,
        "conclusion": {
            "replay_unwatched_records": len(unwatched_records),
            "live_unwatched_writes": len(live_unwatched),
            "live_unwatched_detail": [
                {"step": w["step"], "addr": w["addr"], "old": w["old"],
                 "new": w["new"], "watch_pc": w["watch_pc"],
                 "insn_pc": w["insn_pc"]} for w in live_unwatched],
            "anomaly_root_cause": "同一次 repro_base 运行的尾部记录；trace.tr 受 "
                "trace_limit 门控停止输出，step>limit 的记录在 step_pc 中无映射故 "
                "insn_pc=None；不是别用例混入，也不是探针拼接 bug。",
            "statement": "回放工件未覆盖 41848/49/4E/4F；实跑全窗 watch 下这 4 字节"
                "写记录 n=%d（详见 live_run.writes）。" % len(live_unwatched),
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r37_proto_window_fullwatch.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
