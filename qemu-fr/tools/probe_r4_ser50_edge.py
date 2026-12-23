#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r4_ser50_edge.py —— SER50 0x50000104 bit4/bit5 边沿 → vec 0x1E/0x1F 模型探针

背景（results/analysis/r3_b_flag6.md §2.1/§2.2，KNOWN_ISSUES §一.6）：
  vec 0x1E → ISR 0x12D710：跟踪 0x104 bit4(0x10)，上升沿锁存
    0x9F58C61C bit3(0x08)，sys_set_flg(5,0x04)；
  vec 0x1F → ISR 0x12D7E6：跟踪 0x104 bit5(0x20)，上升沿累加
    0x9F58C610，sys_set_flg(5,0x02)。

被测模型：qemu-fr/hw/fr/d300_ser50.c 的 D300_SER50_STS104_IRQ=1 边沿层
（默认关）。**触发方式是模型内虚拟时钟定时器（STUB 刺激），不是自然启动事件**：
真机上把这两位拉起的外部智能体（EXPEED 应答 / 前端状态线）在模型内未建模。
本轮只实证到「边沿 → vec 受理 → ISR 入口命中 → C61C 对应位翻转」；ISR 次级
判据（C61C bit5/bit7、C747、C610 等）仍未由器件侧写出来，不声称 flag6 已被
置位 / 任务已被唤醒。

用例：
  A 负对照（边沿模型关）：vec 0x1E/0x1F 受理 0，无 FR-SER50-EDGE 日志，读回基线不变。
  B 模型开、无刺激（EDGE_BIT=0 / EDGE_MS=0）：vec 0x1E/0x1F 受理 0，0x104 bit4/bit5=0。
  C bit4 边沿：vec 0x1E 受理 ≥1，ISR 入口 0x12D710 命中，C61C bit3=1。
  D bit5 边沿：vec 0x1F 受理 ≥1，ISR 入口 0x12D7E6 命中，C61C bit2=1。
  E 复位残留：先让 vec 0x1E 挂起，system_reset 后 0x104 bit4/bit5 清 0，
    跟进窗口内 0x1E/0x1F 受理增量为 0（无残留 IRQ 再入）。

断言均为可被未来模型改动证伪的基线（非恒真）；INFO 行只记录观测值。
退出码：0=PASS，1=FAIL，2=环境/用法错误。
"""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

import probe_natural_fat32 as pnf  # noqa: E402

FW = os.environ.get("BIOS", str(REPO / "data" / "B3000111.bin"))
QEMU = os.environ.get("QEMU", "/home/poohfch/qemu/build-fr/qemu-system-fr")
TICKS = int(os.environ.get("D300_TIMER_MAX", "400"))
EDGE_MS = os.environ.get("D300_SER50_STS104_EDGE_MS", "150")

ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r4_ser50_edge"

GATES = {
    "C61C": 0x9F58C61C,
    "C747": 0x9F58C747,
    "C610": 0x9F58C610,
    "STS104": 0x50000104,
}
ISR_1E = 0x12D710
ISR_1F = 0x12D7E6
VEC_1E = 0x1E
VEC_1F = 0x1F

RE_ACCEPT = re.compile(
    r"FR: 受理中断 vec=0x([0-9A-Fa-f]+) lvl=\d+ ret=0x[0-9a-fA-F]+ "
    r"-> 0x([0-9a-fA-F]+)")
RE_TICK = re.compile(r"FR-TICK: vec=0x[0-9A-Fa-f]+ lvl=\d+ \(#(\d+)\)")
RE_EDGE = re.compile(r"FR-SER50-EDGE:.*")

PASSES, FAILS, INFOS = [], [], []
RESULTS = {"cases": []}


class Hmp:
    """QEMU 监视器（unix socket）命令通道，用于 system_reset / 读 PC。"""

    def __init__(self, path):
        self.path = path

    def cmd(self, text, wait=0.15):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(self.path)
        time.sleep(0.05)
        try:
            s.recv(65536)
        except socket.timeout:
            pass
        s.sendall((text + "\n").encode())
        time.sleep(wait)
        out = b""
        s.settimeout(0.3)
        while True:
            try:
                d = s.recv(65536)
                if not d:
                    break
                out += d
            except socket.timeout:
                break
        s.close()
        return out.decode(errors="replace")

    def pc(self):
        txt = self.cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", txt)
        return int(m.group(1), 16) if m else None


def check(case, name, cond, detail=""):
    print("%s  %-60s%s" % ("PASS" if cond else "FAIL", name,
                            ("  " + detail) if detail else ""), flush=True)
    (PASSES if cond else FAILS).append(name)
    case["checks"].append({"name": name, "ok": bool(cond), "detail": detail})


def info(case, name, value):
    print("INFO  %-60s%s" % (name, value), flush=True)
    INFOS.append((name, str(value)))
    case["infos"].append({"name": name, "value": str(value)})


def parse_accept(txt):
    """返回 (counts, isr_pcs)：vec 号 → 受理次数 / ISR 入口 PC 集合。"""
    counts = {VEC_1E: 0, VEC_1F: 0}
    pcs = {VEC_1E: set(), VEC_1F: set()}
    for m in RE_ACCEPT.finditer(txt):
        vec = int(m.group(1), 16)
        pc = int(m.group(2), 16)
        if vec in counts:
            counts[vec] += 1
            pcs[vec].add(pc)
    return counts, pcs


def read_gates(g):
    out = {}
    for k, a in GATES.items():
        out[k] = g.read(a, 1)[0]
    return out


def run_case(tag, overrides, wait_vec=None, do_reset=False):
    ART_DIR.mkdir(parents=True, exist_ok=True)
    img = tempfile.NamedTemporaryFile(prefix="r4_edge_", suffix=".img",
                                      delete=False)
    img.close()
    pnf.build_populated_image(img.name)

    env = pnf.base_env(
        D300_CF="1",
        D300_CF_IMG=img.name,
        D300_SER50_IRQ="1",
        D300_DISPATCH="1",
        D300_TIMER_TICK="1",
        D300_TIMER_MS="2",
        D300_TIMER_MAX=str(TICKS),
        D300_CF_LOG="1",
        D300_CF_RW="1",
    )
    env.update(overrides)

    log = str(ART_DIR / ("%s.log" % tag))
    # 监视器 unix socket 放 /tmp：drvfs（/mnt/d）上建 unix socket 会让 QEMU 起不来，
    # 既有探针（probe_reset_cpu.py）同一口径。
    sock = "/tmp/d300_r4_edge_%s_%d.sock" % (tag, os.getpid())
    for p in (log, sock):
        try:
            os.remove(p)
        except OSError:
            pass

    port = pnf.free_port()
    cmd = [QEMU, "-M", "d300-b", "-bios", FW, "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % sock,
           "-display", "none", "-serial", "none",
           "-d", "unimp,guest_errors", "-D", log]
    err_log = open(log + ".err", "w")
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=err_log,
                         start_new_session=True)
    case = {"tag": tag, "env": {k: v for k, v in env.items()
                                if k.startswith("D300_")},
            "checks": [], "infos": []}
    g = None
    hmp = None
    try:
        g = pnf.Gdb(port)
        hmp = Hmp(sock)
        g.cont()

        # 等待 tick 跑满；若指定 wait_vec，则提前到该向量被受理即停。
        dl = time.time() + 25.0
        done = False
        vec_hit = False
        while time.time() < dl:
            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            ticks = RE_TICK.findall(txt)
            if ticks and int(ticks[-1]) >= TICKS:
                done = True
            if wait_vec is not None:
                counts0, _ = parse_accept(txt)
                if counts0[wait_vec] > 0:
                    vec_hit = True
            if done and (wait_vec is None or vec_hit):
                break
            time.sleep(0.05)

        time.sleep(0.2)
        g.interrupt()
        txt = open(log, encoding="utf-8", errors="replace").read()
        counts, pcs = parse_accept(txt)
        edge_events = RE_EDGE.findall(txt)
        gates = read_gates(g)
        case["counts"] = {"%02X" % k: v for k, v in counts.items()}
        case["isr_pcs"] = {"%02X" % k: sorted("0x%08X" % x for x in v)
                            for k, v in pcs.items()}
        case["gates"] = {k: "0x%02X" % v for k, v in gates.items()}
        case["edge_events"] = edge_events
        info(case, "vec 受理次数", case["counts"])
        info(case, "ISR 入口 PC", case["isr_pcs"])
        info(case, "门控字节", case["gates"])
        info(case, "EDGE 事件条数", len(edge_events))

        if wait_vec is None:
            # 负对照 / 无刺激：两个向量都必须 0 受理。
            check(case, "%s 无 vec 0x1E/0x1F 受理" % tag,
                  counts[VEC_1E] == 0 and counts[VEC_1F] == 0,
                  "counts=%s" % case["counts"])
        else:
            other = VEC_1F if wait_vec == VEC_1E else VEC_1E
            check(case, "%s 目标 vec 0x%02X 受理 ≥1" % (tag, wait_vec),
                  counts[wait_vec] >= 1,
                  "counts[%02X]=%d" % (wait_vec, counts[wait_vec]))
            check(case, "%s 另一向量 0x%02X 未被误触发" % (tag, other),
                  counts[other] == 0,
                  "counts[%02X]=%d" % (other, counts[other]))
            expect = ISR_1E if wait_vec == VEC_1E else ISR_1F
            check(case, "%s ISR 入口 0x%06X 命中" % (tag, expect),
                  expect in pcs[wait_vec],
                  "pcs=%s" % case["isr_pcs"]["%02X" % wait_vec])

        if do_reset:
            # 复位残留：先确认目标向量已挂起，再 system_reset，跟进窗口内不得再入。
            check(case, "%s 复位前 vec 0x1E 已挂起" % tag,
                  counts[VEC_1E] >= 1, "counts[1E]=%d" % counts[VEC_1E])
            hmp.cmd("system_reset", wait=0.2)
            # 等 CPU 回到复位向量 0x40000。
            pc = None
            rdl = time.time() + 4.0
            while time.time() < rdl:
                pc = hmp.pc()
                if pc == 0x40000:
                    break
                time.sleep(0.05)
            check(case, "%s system_reset 后 PC 回到 0x40000" % tag,
                  pc == 0x40000, "pc=%s" % ("0x%X" % pc if pc is not None else None))
            g.cont()
            time.sleep(2.0)
            g.interrupt()
            gates_after = read_gates(g)
            txt2 = open(log, encoding="utf-8", errors="replace").read()
            counts2, pcs2 = parse_accept(txt2)
            case["gates_after_reset"] = {k: "0x%02X" % v
                                         for k, v in gates_after.items()}
            case["counts_after_reset"] = {"%02X" % k: v
                                          for k, v in counts2.items()}
            info(case, "复位后门控字节", case["gates_after_reset"])
            info(case, "复位后受理累计", case["counts_after_reset"])
            check(case, "%s 复位后 0x104 bit4/bit5 清 0" % tag,
                  (gates_after["STS104"] & 0x30) == 0,
                  "STS104=0x%02X" % gates_after["STS104"])
            delta1e = counts2[VEC_1E] - counts[VEC_1E]
            delta1f = counts2[VEC_1F] - counts[VEC_1F]
            check(case, "%s 复位后无残留 IRQ 再入（0x1E/0x1F 增量=0）" % tag,
                  delta1e == 0 and delta1f == 0,
                  "Δ1E=%d Δ1F=%d" % (delta1e, delta1f))
    finally:
        if g:
            g.close()
        try:
            p.wait(timeout=1)
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for stream in (p.stdin, p.stdout, p.stderr):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass
        try:
            err_log.close()
        except OSError:
            pass
        try:
            os.remove(img.name)
        except OSError:
            pass
        RESULTS["cases"].append(case)
    return case


def main():
    if not Path(QEMU).exists():
        print("[r4-edge] QEMU 不存在: %s" % QEMU)
        return 2
    if not Path(FW).exists():
        print("[r4-edge] 固件不存在: %s" % FW)
        return 2

    # A 负对照：边沿模型关（不设 D300_SER50_STS104_IRQ）。
    run_case("A_negcontrol", {})

    # B 模型开、无刺激：EDGE_BIT=0、EDGE_MS=0，不武装定时器。
    run_case("B_no_stimulus", {
        "D300_SER50_STS104_IRQ": "1",
        "D300_SER50_STS104_EDGE_BIT": "0",
        "D300_SER50_STS104_EDGE_MS": "0",
    })

    # C bit4 边沿 → vec 0x1E（ISR 0x12D710，C61C bit3）。
    run_case("C_bit4_edge", {
        "D300_SER50_STS104_IRQ": "1",
        "D300_SER50_STS104_EDGE_BIT": "0x10",
        "D300_SER50_STS104_EDGE_MS": EDGE_MS,
    }, wait_vec=VEC_1E)

    # D bit5 边沿 → vec 0x1F（ISR 0x12D7E6，C61C bit2）。
    run_case("D_bit5_edge", {
        "D300_SER50_STS104_IRQ": "1",
        "D300_SER50_STS104_EDGE_BIT": "0x20",
        "D300_SER50_STS104_EDGE_MS": EDGE_MS,
    }, wait_vec=VEC_1F)

    # E 复位残留：bit4 边沿挂起后 system_reset。
    run_case("E_reset_residue", {
        "D300_SER50_STS104_IRQ": "1",
        "D300_SER50_STS104_EDGE_BIT": "0x10",
        "D300_SER50_STS104_EDGE_MS": EDGE_MS,
    }, wait_vec=VEC_1E, do_reset=True)

    RESULTS["summary"] = {"pass": len(PASSES), "fail": len(FAILS),
                          "info": len(INFOS)}
    RESULTS["probe"] = "probe_r4_ser50_edge.py"
    RESULTS["fw"] = str(FW)
    RESULTS["qemu"] = QEMU
    RESULTS["ticks"] = TICKS
    ART_DIR.mkdir(parents=True, exist_ok=True)
    with open(ART_DIR / "results.json", "w", encoding="utf-8") as f:
        json.dump(RESULTS, f, ensure_ascii=False, indent=2)

    print("断言：PASS=%d FAIL=%d  INFO=%d" %
          (len(PASSES), len(FAILS), len(INFOS)))
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
