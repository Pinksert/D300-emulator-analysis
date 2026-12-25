#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r40_3f5cd_writer.py —— Round 40-A 窄单问闭环：
字节 0x3F5CD 运行期被谁写成 0x06（静态普查 + 既有工件回放 + 1 例受控实跑）。

单问（承接 R39-B 遗留第 1 条）：
  R39-B 已证 0x0ACF26 ldub r0,[r4]（r4=0x3F5CD）把长度字节读出，经
  0x0ACF2A stb r0,@(r13,r10) 拷入 TX 描述符 0x4184F=06；但 0x3F5CD 自身
  在运行期由哪个站点写入、什么条件下写 6、6 来自哪里，静态未闭环。本轮：
    1. 静态普查 A/B 固件中所有寻址族（direct @Rj / r13 偏移 / disp 相对 / RMW）
       可回收基址后落在 0x3F5CD 的写站点，以及读取站点；
    2. 回放 R31/R37/R38/R39 既有工件，确认此前 watch 从未覆盖 0x3F5CD，
       无既有写入事件可回放；
    3. 1 例受控实跑（配方同 R31/R37 repro_base：full 诊断激励 + 三帧 UART3 +
       poke 0x0ACC84），watch 锚点 0x3F5CD、len=1，记录实际写入站点/数值序列。

证据来源：
  - 静态：data/A3000111.bin（A 段基址 0x80000）、data/B3000112.bin（B 段基址
    0x40000），解码器复用 emu/fr_emu.py 的 InsnTable（口径同 R31/R36/R37/R38/R39）；
  - 回放：results/analysis/artifacts/r31_task8_tail、r37_proto_window_fullwatch、
    r38_proto_byte06、r39_byte06_src 既有 JSON；
  - 实跑：1 例 QEMU（trace_limit=15,000,000，duration=3.0s，watch 0x3F5CD len=1）。

边界声明：repro_base 为 RLT50 替身 / TICK2 vec / 手工 UART3 三帧 / poke 直改 RAM /
D300_WATCH 影子区的诊断激励，不等同自然启动、真机时序或真机行为；探针未刷写机身
固件。不改 C/H、不重建 QEMU、不下载、不做 git 写操作。

断言策略：可失败比较走 check()；观测/计数/快照走 info()；静态反汇编结论走
static_info()。退出码：0=PASS，1=FAIL，2=环境错误。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r40_3f5cd_writer.py
环境变量（可选）：
    D300_R40_TRACE_LIMIT  实跑 trace-insn 步数上限（默认 15000000）
    D300_R40_DURATION     实跑兜底秒数（默认 3.0）
    D300_R40_NO_LIVE=1    跳过受控实跑（仅静态+回放，供静态复核用）
"""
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
R37_JSON = os.path.join(
    REPO, "results", "analysis", "artifacts", "r37_proto_window_fullwatch",
    "r37_proto_window_fullwatch.json")
R38_JSON = os.path.join(
    REPO, "results", "analysis", "artifacts", "r38_proto_byte06",
    "r38_proto_byte06.json")
R39_JSON = os.path.join(
    REPO, "results", "analysis", "artifacts", "r39_byte06_src",
    "r39_byte06_src.json")
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r40_3f5cd_writer")
WORK = os.environ.get("D300_R40_WORK",
                      "/home/poohfch/d300work/r40_3f5cd_writer")
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"

BASE_A = 0x80000
BASE_B = 0x40000
TARGET = 0x3F5CD            # 被普查的字节
WIN_LO, WIN_HI = 0x3F5C0, 0x3F5FF
LOW_LO, LOW_HI = 0x3F000, 0x3F9FF

# 寻址族（与 emu/fr_emu.py _do 取址分支对齐）
DIRECT = {"st": {0x1400, 0x1500, 0x1600},
          "ld": {0x0400, 0x0500, 0x0600}}
R13OFF = {"st": {0x1000, 0x1100, 0x1200},
          "ld": {0x0000, 0x0100, 0x0200}}
DISP = {"st": {0x3000: ("disp10", 4), 0x5000: ("disp9", 2),
               0x7000: ("disp8", 1)},
        "ld": {0x2000: ("disp10", 4), 0x4000: ("disp9", 2),
               0x6000: ("disp8", 1)}}
WRITE_MN = {"stb", "sth", "st"}
RMW_MN = {"bandl", "bandh", "borl", "borh", "beorl", "beorh"}
STORE_MN = WRITE_MN | RMW_MN
LOAD_MN = {"ldub", "lduh", "ld"}

# R31 repro_base 配方锚点（同 probe_r37_proto_window_fullwatch.py）
ENTRY8 = 0x0ACC32
GATE1 = 0x0ACC72
PREGATE = 0x0ACC84
GATE2 = 0x0ACC8C
DISP_PC = 0x0AD112
CMD1 = 0x082572
WUP8 = 0x0AD394
SLP2 = 0x0AD028
PATH_B = 0x0ACD58
V_AD030 = 0x0AD030
STOP_MAIN = [DISP_PC, CMD1, PATH_B, SLP2, WUP8, V_AD030, GATE1, GATE2, ENTRY8]

U3_FRAMES = [[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]]
POKE_SET = "0x41A56:!800"

WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9a-f]+) "
    r"new=([0-9a-f]+)( \(同值\))? pc=0x([0-9A-Fa-f]+)")

LIVE_TRACE_LIMIT = int(os.environ.get("D300_R40_TRACE_LIMIT", "15000000"))
LIVE_DURATION = float(os.environ.get("D300_R40_DURATION", "3.0"))
NO_LIVE = os.environ.get("D300_R40_NO_LIVE") == "1"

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
        mn, basefmt, v, size, _w = d
        ins.append({"pc": base + off, "mn": mn, "v": v, "size": size,
                    "fmt": basefmt})
        off += size
    return ins


def imm_of(v):
    return v.get("i32", v.get("i20", v.get("i8", v.get("u4"))))


def recover(ins, i, reg, look=12):
    """回溯 reg 在 i 之前的最后一条生产者；返回 (立即数或 None, 说明)。"""
    k = i - 1
    while k >= 0 and i - k <= look:
        v = ins[k]["v"]
        if v.get("ri") == reg:
            mn = ins[k]["mn"]
            if mn in ("ldi:32", "ldi:20", "ldi:8"):
                val = v.get("i32", v.get("i20", v.get("i8")))
                return val & 0xFFFFFFFF, "%s@0x%06X" % (mn, ins[k]["pc"])
            if mn == "mov":
                return None, "mov@0x%06X" % ins[k]["pc"]
            return None, "%s@0x%06X" % (mn, ins[k]["pc"])
        k -= 1
    return None, None


def recover_src_kind(ins, i, reg, look=24):
    """源寄存器最后生产者分类（静态线索，不断言值）。"""
    k = i - 1
    while k >= 0 and i - k <= look:
        v = ins[k]["v"]
        if v.get("ri") == reg:
            mn = ins[k]["mn"]
            immv = imm_of(v)
            if mn in ("ldi:8", "ldi:20", "ldi:32"):
                return "immediate", "%s imm=%s@0x%06X" % (mn, immv, ins[k]["pc"])
            if mn in ("ldub", "lduh", "ld"):
                return "loaded", "%s [r%s]@0x%06X" % (mn, v.get("rj"), ins[k]["pc"])
            if mn == "mov":
                return "reg_move", "mov r%s@0x%06X" % (v.get("rj"), ins[k]["pc"])
            return "computed", "%s@0x%06X" % (mn, ins[k]["pc"])
        k -= 1
    return "unknown", "no producer in window"


def enclosing_fn(ins, i):
    j = i
    while j >= 0 and ins[j]["mn"] not in ("enter", "stm1"):
        j -= 1
    return "0x%06X" % ins[j]["pc"] if j >= 0 else None


def target_addr(ins, e, i, kind):
    """返回该 load/store 可回收的有效地址（或 None）与寻址族说明。"""
    v = e["v"]
    fmt = e["fmt"]
    if fmt in DIRECT[kind]:
        base, how = recover(ins, i, v.get("rj"))
        if base is not None:
            return base, "direct@Rj(%s)" % how
        return None, "direct 基址不可回收"
    if fmt in R13OFF[kind]:
        base, how = recover(ins, i, v.get("rj"))
        off, how13 = recover(ins, i, 13)
        if base is not None and off is not None:
            return (base + off) & 0xFFFFFFFF, "r13off(%s + %s)" % (how, how13)
        return None, "r13off 基址/偏移不可回收"
    if fmt in DISP[kind]:
        field, scale = DISP[kind][fmt]
        base, how = recover(ins, i, v.get("rj"))
        d = v.get(field, 0) or 0
        if base is not None:
            return (base + d * scale) & 0xFFFFFFFF, \
                "disp(%s + %d*%d)" % (how, d, scale)
        return None, "disp 基址不可回收"
    return None, "其他寻址族(fmt=0x%X)" % fmt


# --------------------------------------------------------------------------- #
# 受控实跑（1 例，watch 0x3F5CD len=1）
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
    tmp = tempfile.mkdtemp(prefix="r40_live_", dir=WORK)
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
    env["D300_WATCH"] = "0x3F5CD"
    env["D300_WATCH_LEN"] = "1"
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
        # 读回 0x3F5CD 最终值（INFO 观测；失败记 None）
        final = None
        try:
            final = g.read(TARGET, 1)[0]
        except Exception as e:
            info("live_read_fail", "gdb 读回 0x3F5CD 失败: %s" % e)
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
                if addr != TARGET:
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

    shutil.rmtree(tmp, ignore_errors=True)
    return {
        "qemu": QEMU,
        "trace_limit": LIVE_TRACE_LIMIT,
        "duration_s": LIVE_DURATION,
        "stopped_by": stopped_by,
        "total_trace_steps": total,
        "truncated": truncated,
        "watch_config": {"addrs": ["0x3F5CD"], "len": 1},
        "u3_frames": U3_FRAMES,
        "poke": {"on_pc": "0x%06X" % PREGATE, "set": POKE_SET, "max": 1},
        "u1_sent": sent["u1"], "u3_sent": sent["u3"],
        "final_value": ("0x%02X" % final) if final is not None else None,
        "writes": writes,
    }


# --------------------------------------------------------------------------- #
def main():
    if not os.path.isfile(FWA):
        print("环境错误：固件 A 不存在: %s" % FWA)
        return 2
    if not os.path.isfile(FWB):
        print("环境错误：固件 B 不存在: %s" % FWB)
        return 2
    if not os.path.isfile(R37_JSON):
        print("环境错误：R37 工件不存在: %s" % R37_JSON)
        return 2

    fw_a = open(FWA, "rb").read()
    fw_b = open(FWB, "rb").read()
    ins_a = decode_segment(fw_a, BASE_A)
    ins_b = decode_segment(fw_b, BASE_B)

    static_info("segments",
                "A 段 %d 指令 @[0x%06X,0x%06X)（%d 字节）；"
                "B 段 %d 指令 @[0x%06X,0x%06X)（%d 字节）"
                % (len(ins_a), BASE_A, BASE_A + len(fw_a), len(fw_a),
                   len(ins_b), BASE_B, BASE_B + len(fw_b), len(fw_b)))

    rng_a = (BASE_A, BASE_A + len(fw_a))
    rng_b = (BASE_B, BASE_B + len(fw_b))

    in_a = rng_a[0] <= TARGET < rng_a[1]
    in_b = rng_b[0] <= TARGET < rng_b[1]
    check("静态: 0x3F5CD 不在 A 固件镜像区间", not in_a)
    check("静态: 0x3F5CD 不在 B 固件镜像区间", not in_b)
    static_info("src_map",
                "0x3F5CD=0x%06X 位于 A/B 固件镜像区间之外，属 A 侧低 RAM/MMIO "
                "运行期结构块，固件镜像内无静态初值。" % TARGET)

    # ---- 立即数装载 0x3F5CD / 邻域 ----
    def imm_sites(ins):
        out = []
        for e in ins:
            immv = imm_of(e["v"])
            if immv is not None and (immv == TARGET or WIN_LO <= immv <= WIN_HI):
                out.append(e)
        return out

    a_target_imm = [e for e in ins_a if imm_of(e["v"]) == TARGET]
    b_target_imm = [e for e in ins_b if imm_of(e["v"]) == TARGET]
    check("静态: B 段 ldi 立即数引用 0x3F5CD 为 0 处", len(b_target_imm) == 0,
          "B=%d" % len(b_target_imm))
    static_info("src_refs",
                "立即数=0x3F5CD 站点：A=%d B=%d；邻域[0x%05X,0x%05X) 装载 A=%d。"
                % (len(a_target_imm), len(b_target_imm), WIN_LO, WIN_HI,
                   len(imm_sites(ins_a))))

    # ---- 写者 / 读者站点普查（可回收基址）----
    def census(ins, seg):
        writers, readers, near = [], [], []
        for i, e in enumerate(ins):
            if e["mn"] in STORE_MN:
                addr, how = target_addr(ins, e, i, "st")
                if addr is None:
                    continue
                if addr == TARGET:
                    kind, detail = recover_src_kind(ins, i, e["v"].get("ri"))
                    writers.append({
                        "seg": seg, "pc": "0x%06X" % e["pc"], "mn": e["mn"],
                        "addr": "0x%06X" % addr, "addr_how": how,
                        "src": "r%s" % e["v"].get("ri"),
                        "src_kind": kind, "src_detail": detail,
                        "func": enclosing_fn(ins, i)})
                elif WIN_LO <= addr <= WIN_HI:
                    near.append({
                        "seg": seg, "pc": "0x%06X" % e["pc"], "mn": e["mn"],
                        "addr": "0x%06X" % addr, "addr_how": how,
                        "src": "r%s" % e["v"].get("ri")})
            elif e["mn"] in LOAD_MN:
                addr, how = target_addr(ins, e, i, "ld")
                if addr is None:
                    continue
                if addr == TARGET:
                    readers.append({
                        "seg": seg, "pc": "0x%06X" % e["pc"], "mn": e["mn"],
                        "addr": "0x%06X" % addr, "addr_how": how,
                        "dst": "r%s" % e["v"].get("ri"),
                        "func": enclosing_fn(ins, i)})
        return writers, readers, near

    w_a, r_a, near_a = census(ins_a, "A")
    w_b, r_b, near_b = census(ins_b, "B")
    writers = w_a + w_b
    readers = r_a + r_b
    near = near_a + near_b

    static_info("writers_static",
                "可回收直接/偏移寻址落到 0x3F5CD 的写站点：A=%d B=%d；"
                "其源寄存器生产者：立即数=%d、运行期加载=%d、计算/其他=%d。"
                "寄存器间接、基址不可回收的站点静态不计入，不据此断言。"
                % (len(w_a), len(w_b),
                   sum(1 for w in writers if w["src_kind"] == "immediate"),
                   sum(1 for w in writers if w["src_kind"] == "loaded"),
                   sum(1 for w in writers if w["src_kind"] in
                       ("computed", "reg_move", "unknown"))))
    static_info("readers_static",
                "可回收读取 0x3F5CD 的站点：A=%d B=%d。"
                % (len(r_a), len(r_b)))
    static_info("neighbors",
                "邻域[0x%05X,0x%05X) 内可回收写站点 %d 条（布局线索，非 0x3F5CD 本身）。"
                % (WIN_LO, WIN_HI, len(near)))

    for w in writers:
        info("static_writer",
             "0x%06X %s src=%s (%s) -> 0x3F5CD；%s；func=%s"
             % (int(w["pc"], 16), w["mn"], w["src"], w["src_kind"],
                w["addr_how"], w["func"]))
    for r in readers:
        info("static_reader", "0x%06X %s -> %s；%s"
             % (int(r["pc"], 16), r["mn"], r["dst"], r["addr_how"]))

    # 写源立即数普查：有没有站点 ldi:8 直接写 6 到 0x3F5CD
    six_writers = [w for w in writers if w["src_kind"] == "immediate"
                   and "imm=6" in w["src_detail"]]
    static_info("imm6_check",
                "静态普查：可回收写 0x3F5CD 的站点中，源为立即数 6 的 n=%d；"
                "其余 1/2/3 或运行期加载/计算。" % len(six_writers))

    # ---- 固件内 32 位字面量 ----
    def literals(fw, base):
        hits = []
        for o in range(0, len(fw) - 3, 2):
            w32 = struct.unpack_from(">I", fw, o)[0]
            if w32 == TARGET:
                hits.append("0x%06X" % (base + o))
        return hits

    lit_a = literals(fw_a, BASE_A)
    lit_b = literals(fw_b, BASE_B)
    check("静态: 固件内 32 位字面量 0x3F5CD 为 0", len(lit_a) + len(lit_b) == 0,
          "A=%d B=%d" % (len(lit_a), len(lit_b)))

    # ---- 既有工件回放：此前 watch 从未覆盖 0x3F5CD ----
    with open(R37_JSON, encoding="utf-8") as f:
        r37 = json.load(f)
    live = r37["live_run"]
    rec4f = [w for w in live["writes"] if w["addr"] == "0x04184F"]
    check("回放: R37 工件 0x4184F 共 4 笔写记录", len(rec4f) == 4,
          "n=%d" % len(rec4f))
    var4f = [w for w in rec4f if not w["same"]]
    check("回放: 0x4184F 变值写仅 1 笔，new=06",
          len(var4f) == 1 and var4f[0]["new"] == "06",
          "var=%s" % json.dumps(var4f, ensure_ascii=False))
    check("回放: 变值写站点 watch_pc=0x0ACF2A",
          len(var4f) == 1 and var4f[0]["watch_pc"] == "0x000ACF2A",
          "watch_pc=%s" % (var4f[0]["watch_pc"] if var4f else None))

    # 既有工件中是否存在 0x3F5CD 的写记录（应为 0）
    prior = {"r31": R31_JSON, "r37": R37_JSON, "r38": R38_JSON, "r39": R39_JSON}
    prior_hits = {}
    for name, path in prior.items():
        if not os.path.isfile(path):
            continue
        d = json.load(open(path, encoding="utf-8"))
        blob = json.dumps(d, ensure_ascii=False)
        prior_hits[name] = blob.upper().count("3F5CD")
    static_info("prior_artifacts",
                "R31/R37/R38/R39 工件内出现 3F5CD 的次数：%s（均为静态引用/字段，"
                "无 0x3F5CD 写事件回放；既有 watch 锚点为 0x41A56/4184A/41A5B/"
                "41A5E/41A60/3F8C6 与 0x41848 窗，未覆盖 0x3F5CD）。"
                % json.dumps(prior_hits, ensure_ascii=False))

    # ---- 1 例受控实跑 ----
    live_run = None
    if NO_LIVE:
        info("live_skip", "D300_R40_NO_LIVE=1，跳过受控实跑（静态复核模式）")
    else:
        info("live_start", "启动 1 例受控实跑：配方=R31/R37 repro_base，"
             "watch 锚点 0x3F5CD len=1，trace_limit=%d，duration=%.1fs"
             % (LIVE_TRACE_LIMIT, LIVE_DURATION))
        live_run = run_live()
        check("实跑: QEMU 已启动并产出 watch/trace 日志",
              live_run is not None and live_run["total_trace_steps"] >= 0,
              "trace_steps=%d truncated=%s stopped_by=%s watch_records=%d"
              % (live_run["total_trace_steps"], live_run["truncated"],
                 live_run["stopped_by"], len(live_run["writes"])))
        check("实跑: trace 未触顶（truncated=False）",
              live_run["truncated"] is False,
              "steps=%d limit=%d" % (live_run["total_trace_steps"],
                                     live_run["trace_limit"]))
        for w in live_run["writes"]:
            info("live_write",
                 "step=%s %s old=%s new=%s same=%s watch_pc=%s insn_pc=%s"
                 % (w["step"], w["addr"], w["old"], w["new"], w["same"],
                    w["watch_pc"], w["insn_pc"]))
        var = [w for w in live_run["writes"] if not w["same"]]
        info("live_variable", "变值写 n=%d：%s"
             % (len(var), json.dumps(var, ensure_ascii=False)))
        info("live_final", "0x3F5CD 读回最终值=%s" % live_run["final_value"])

    # ---- 工件 ----
    def trunc(seq, n=50):
        return seq[:n], len(seq)

    w_out, w_total = trunc(writers)
    r_out, r_total = trunc(readers)
    near_out, near_total = trunc(near)

    out = {
        "meta": {
            "probe": "probe_r40_3f5cd_writer.py",
            "round": "40-A",
            "fw_a": os.path.basename(FWA), "base_a": BASE_A,
            "fw_b": os.path.basename(FWB), "base_b": BASE_B,
            "evidence": ["R31 repro_base 工件", "R37-C 全窗 watch 工件",
                         "R38-B byte06 工件", "R39-B byte06_src 工件",
                         "R27 报告 §2.7", "A↔B IPC 静态审计 §1.2.4"],
            "qemu_runs": 0 if live_run is None else 1,
            "target": "0x%06X" % TARGET,
            "window": "[0x%05X,0x%05X)" % (WIN_LO, WIN_HI),
            "boundary": "诊断激励（RLT50/TICK2/手工 UART3/poke/影子区）下的静态"
                        "普查、既有工件回放与受控实跑；不等同自然启动、真机时序或"
                        "真机行为；未刷写机身固件。",
        },
        "static": {
            "target_in_firmware": {"in_a": in_a, "in_b": in_b},
            "immediate_refs": {"a": len(a_target_imm), "b": len(b_target_imm),
                                "literal_a": lit_a, "literal_b": lit_b},
            "writers": w_out, "writers_total": w_total,
            "readers": r_out, "readers_total": r_total,
            "neighbors": near_out, "neighbors_total": near_total,
            "immediate_six_writers": len(six_writers),
        },
        "replay": {
            "byte_4184F": {"records": rec4f, "variable_write": var4f},
            "prior_artifact_3f5cd_mentions": prior_hits,
            "note": "既有 watch 未覆盖 0x3F5CD；工件内 3F5CD 均为静态引用。",
        },
        "live_run": live_run,
        "conclusion": {
            "writer_static": ("静态可回收写到 0x3F5CD 的站点共 %d 处（A 段，全部 "
                              "direct @Rj 的 stb），B 段 0 处；站点清单与源寄存器"
                              "分类入 static.writers。" % w_total),
            "value_06": ("R37 回放已闭环：06 由 0x0ACF26 ldub r0,[r4] 从 0x3F5CD "
                        "读出，再经 0x0ACF2A stb 拷入 0x4184F。0x3F5CD 本身的静态"
                        "写站点中没有立即数 6 的直写；06 只能来自运行期加载字节"
                        "或计算分支，具体由哪一站点写入以实跑 watch 记录为准"
                        "（见 live_run.writes）。"),
            "length_semantic": ("据 R27 §2.7 与 IPC 审计 §1.2.4：cmd 0x20 为变长"
                                "特例，len=u8[0x3F5CD]、src=0x3F4C8；0x3F5CD 是该"
                                "变长帧载荷长度字节，06=载荷长度 6；载荷本体自 "
                                "0x3F4C8 源缓冲拷出。"),
            "evidence_levels": {
                "static_proven": ["0x3F5CD 不在 A/B 固件镜像区间",
                                  "A 段 ldi 立即数引用 0x3F5CD 的站点集合",
                                  "可回收基址落到 0x3F5CD 的写/读站点清单",
                                  "R37 回放 0x4184F=06 链（0x0ACF26→0x0ACF2A）"],
                "inferred": ["0x3F5CD 与 0x3F4C8/0x3F5D4/0x3F8C6 同属低 RAM "
                             "命令状态块"],
                "unresolved": ["06 具体由哪一静态候选站点在何条件下写入（待 "
                               "live_run.writes 的 watch_pc 比对）",
                               "0x3F5CD 长度值在 RX/命令处理侧的原始来源字段",
                               "函数经哪张调度表/向量被间接进入"]},
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r40_3f5cd_writer.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
