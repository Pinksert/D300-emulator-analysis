#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r5_ser50_bit3.py —— vec 0x1E(0x104 bit4) / vec 0x1F(0x104 bit5)
上升沿对照：观测 ISR 内部关键 PC、0x50000104 读回、0x9F58C61C 终态。

背景（results/analysis/r3_b_flag6.md §2.1/§2.2，r4_ser50_edge.md，
KNOWN_ISSUES §一.6；静态反汇编见 artifacts/r5_ser50_bit3/isr_disasm_*.txt）：

  vec 0x1E → ISR 0x12D710（跟踪 0x104 bit4 0x10）：
    G1  0x12D742 `btsth #0x1, r5`（r5=0x50000104，掩码 0x10）；
    置位 0x12D746 `borl #0x8, r6` → C61C bit3(0x08) 锁存；
    随后 [0x3A] |= 0x03、[0x38]←0xFE、set_flg(5,0x04)。
  vec 0x1F → ISR 0x12D7E6（跟踪 0x104 bit5 0x20）：
    G1  0x12D81E `btsth #0x2, r4`（r4=0x50000104，掩码 0x20）；
    置位 0x12D83E `borl #0x4, r8` → C61C bit2(0x04) 锁存；
    随后 [0x3A] |= 0x0C、[0x38]←0xFD、C610 累加、set_flg(5,0x02)。

R4 遗留问题（r4_ser50_edge.md INFO）：bit4 路径 vec 0x1E 受理、ISR 入口
0x12D710 命中，但终态 C61C=0x00（bit3 未置位）；bit5 路径对照 C61C=0x04
（bit2 置位）。本探针把两条路径的「G1 读回 / 锁存站点命中 / 终态位」并排
采出来，定位是模型读回/边沿次序问题，还是 ISR 内部被次级判据旁路。

触发方式仍是模型内虚拟时钟 STUB 刺激（D300_SER50_STS104_IRQ=1 +
EDGE_BIT/EDGE_MS），**不是自然启动事件**；次级判据（C61C bit5/bit7、
C747、C610）仍不由器件侧写出，本探针不声称 flag6 已被置位 / 任务已唤醒。

用例：
  A 负对照：边沿模型关，vec 0x1E/0x1F 受理 0。
  C bit4 边沿：vec 0x1E 受理 ≥1、入口 0x12D710 命中、C61C bit3=0x08。
  D bit5 边沿：vec 0x1F 受理 ≥1、入口 0x12D7E6 命中、C61C bit2=0x04。

断言均为可被未来模型改动证伪的基线（非恒真）；INFO 只记录观测值。

QEMU 二进制解析顺序：环境变量 `QEMU` → `D300_QEMU` → 默认构建路径。
**找不到可执行 QEMU 时只打印静态口径摘要并退出码 2，不伪造动态 PASS。**

退出码：0=PASS，1=FAIL，2=环境/用法错误。
"""
import json
import os
import re
import select
import socket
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
QEMU = (os.environ.get("QEMU") or os.environ.get("D300_QEMU")
        or "/home/poohfch/qemu/build-fr/qemu-system-fr")
TICKS = int(os.environ.get("D300_TIMER_MAX", "400"))
# 默认 151ms：避开 tick 网格（D300_TIMER_MS=2 的 150ms 整点），否则边沿向量
# 与 tick 同刻竞争、ISR 可能被同级抢占导致 C61C 尚未落盘（R4 正文曾因此误记）。
EDGE_MS = os.environ.get("D300_SER50_STS104_EDGE_MS", "151")
# 默认不挂 Z0 断点：单步越过断点会扰动 D 路径终态；置 R5_SER50_BP=1 才启用诊断断点。
USE_BP = os.environ.get("R5_SER50_BP", "0") == "1"

ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r5_ser50_bit3"

GATES = {
    "C61C": 0x9F58C61C,
    "C747": 0x9F58C747,
    "C610": 0x9F58C610,
    "STS104": 0x50000104,
}

VEC_1E, VEC_1F = 0x1E, 0x1F
ISR_1E, ISR_1F = 0x12D710, 0x12D7E6
# 每条路径的关键站点：入口 / G1 判定位测试 / 锁存写位。
SITES = {
    VEC_1E: {
        "entry": 0x12D710,
        "g1": 0x12D742,
        "latch": 0x12D746,
        "latch_mask": 0x08,
        "isr": ISR_1E,
    },
    VEC_1F: {
        "entry": 0x12D7E6,
        "g1": 0x12D81E,
        "latch": 0x12D83E,
        "latch_mask": 0x04,
        "isr": ISR_1F,
    },
}

RE_ACCEPT = re.compile(
    r"FR: 受理中断 vec=0x([0-9A-Fa-f]+) lvl=\d+ ret=0x[0-9a-fA-F]+ "
    r"-> 0x([0-9a-fA-F]+)")
RE_TICK = re.compile(r"FR-TICK: vec=0x[0-9A-Fa-f]+ lvl=\d+ \(#(\d+)\)")
RE_EDGE = re.compile(r"FR-SER50-EDGE:.*")

PASSES, FAILS, INFOS = [], [], []
RESULTS = {"cases": []}


class Hmp:
    """QEMU 监视器（unix socket）命令通道，用于读 PC。"""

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
    return {k: g.read(a, 1)[0] for k, a in GATES.items()}


def gdb_set_bp(g, addr):
    """Z0 软件断点；gdbstub 不支持时返回 False（降级为 INFO，不算失败）。"""
    try:
        return g.xfer(("Z0,%x,2" % addr).encode(), timeout=3.0) == b"OK"
    except (OSError, AssertionError):
        return False


def gdb_clear_bp(g, addr):
    try:
        g.xfer(("z0,%x,2" % addr).encode(), timeout=3.0)
    except (OSError, AssertionError):
        pass


def gdb_step(g):
    """单步一条指令（用于越过软件断点，避免同址反复停）。"""
    body = b"s"
    g.s.sendall(b"$" + body + b"#" + ("%02x" % (sum(body) & 0xFF)).encode())
    try:
        return g._recv_pkt(3.0)
    except Exception:
        return b""


def run_case(tag, overrides, expect_vec=None):
    ART_DIR.mkdir(parents=True, exist_ok=True)
    img = tempfile.NamedTemporaryFile(prefix="r5_bit3_", suffix=".img",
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
    sock = "/tmp/d300_r5_bit3_%s_%d.sock" % (tag, os.getpid())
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
            "checks": [], "infos": [], "bp_hits": []}
    g = None
    hmp = None
    try:
        g = pnf.Gdb(port)
        hmp = Hmp(sock)

        sites = SITES[expect_vec] if expect_vec else None
        bp_ok = False
        if sites:
            bp_ok = USE_BP and all(
                gdb_set_bp(g, sites[a]) for a in ("entry", "g1", "latch"))
        info(case, "gdbstub 断点可用", bp_ok)

        g.cont()

        dl = time.time() + 30.0
        done = False
        vec_hit = False
        acc_tick = None
        stopped = False
        while time.time() < dl:
            # 1) 捕获 gdbstub 断点停点（若 Z0 可用）
            if bp_ok and sites:
                ready = (b"$" in g.buf) or bool(
                    select.select([g.s], [], [], 0.15)[0])
                if ready:
                    try:
                        stop = g._recv_pkt(2.0)
                    except Exception:
                        stop = None
                    if stop and stop.startswith(b"T"):
                        pc = hmp.pc()
                        snap = read_gates(g)
                        hit = {
                            "pc": ("0x%08X" % pc) if pc is not None else None,
                            "gates": {k: "0x%02X" % v for k, v in snap.items()},
                        }
                        if hit["pc"] not in [h["pc"] for h in case["bp_hits"]]:
                            case["bp_hits"].append(hit)
                            if pc == sites["latch"]:
                                info(case, "锁存站点命中 PC", "0x%08X" % pc)
                        # 越过当前断点：清 Z0 → 单步 → 重设 Z0 → 继续跑
                        if pc is not None:
                            gdb_clear_bp(g, pc)
                            gdb_step(g)
                            gdb_set_bp(g, pc)
                        g.cont()
            else:
                time.sleep(0.05)

            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            ticks = RE_TICK.findall(txt)
            if ticks and int(ticks[-1]) >= TICKS:
                done = True
            if expect_vec is not None:
                c0, _ = parse_accept(txt)
                if c0[expect_vec] > 0:
                    if not vec_hit and ticks:
                        acc_tick = int(ticks[-1])
                    vec_hit = True
            # 给 ISR 留出 20 个 tick 的落盘窗口，避免目标向量刚受理就被同级
            # tick 抢占、C61C 尚未写入就被采样（R4/R5 探针差异正来自此竞态）。
            settle = (expect_vec is None or
                      (vec_hit and acc_tick is not None and ticks and
                       int(ticks[-1]) >= acc_tick + 20))
            if done and settle:
                break

        if not stopped:
            time.sleep(0.05)
            g.interrupt()
            time.sleep(0.1)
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

        if expect_vec is None:
            check(case, "%s 无 vec 0x1E/0x1F 受理" % tag,
                  counts[VEC_1E] == 0 and counts[VEC_1F] == 0,
                  "counts=%s" % case["counts"])
        else:
            other = VEC_1F if expect_vec == VEC_1E else VEC_1E
            check(case, "%s 目标 vec 0x%02X 受理 ≥1" % (tag, expect_vec),
                  counts[expect_vec] >= 1,
                  "counts[%02X]=%d" % (expect_vec, counts[expect_vec]))
            check(case, "%s 另一向量 0x%02X 未被误触发" % (tag, other),
                  counts[other] == 0,
                  "counts[%02X]=%d" % (other, counts[other]))
            check(case, "%s ISR 入口 0x%06X 命中" % (tag, sites["isr"]),
                  sites["isr"] in pcs[expect_vec],
                  "pcs=%s" % case["isr_pcs"]["%02X" % expect_vec])
            latch = gates["C61C"] & sites["latch_mask"]
            # 实跑口径（与 artifacts/r4_ser50_edge/results.json 一致）：两条路径都置位
            # C61C 对应锁存位（C→bit3 0x08，D→bit2 0x04）；R5 报告已纠正 R4 正文笔误。
            latch_expect = sites["latch_mask"]
            check(case, "%s 基线：C61C 对应锁存位 = 0x%02X" % (tag, latch_expect),
                  latch == latch_expect,
                  "C61C=0x%02X latch=0x%02X expect=0x%02X"
                  % (gates["C61C"], latch, latch_expect))
            if bp_ok and case["bp_hits"]:
                hit_pcs = [h["pc"] for h in case["bp_hits"]]
                check(case, "%s 断点命中入口 0x%06X" % (tag, sites["entry"]),
                      ("0x%08X" % sites["entry"]) in hit_pcs,
                      "bp_hits=%s" % hit_pcs)
                for h in case["bp_hits"]:
                    info(case, "%s 断点 %s 门控" % (tag, h["pc"]), h["gates"])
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


def static_summary():
    """无 QEMU 时输出静态口径（退出码 2，不计 PASS/FAIL）。"""
    print("[r5-bit3] 未找到可执行 QEMU：%s" % QEMU)
    print("[r5-bit3] 静态口径（反汇编自 data/B3000111.bin，基址 0x40000）：")
    print("  vec 0x1E ISR 0x12D710：G1 0x12D742 btsth #0x1@0x50000104"
          "（掩码 0x10=bit4）；锁存 0x12D746 borl #0x8@0x9F58C61C → bit3 0x08")
    print("  vec 0x1F ISR 0x12D7E6：G1 0x12D81E btsth #0x2@0x50000104"
          "（掩码 0x20=bit5）；锁存 0x12D83E borl #0x4@0x9F58C61C → bit2 0x04")
    print("  待 Windows 侧实跑：QEMU=%s 或 D300_QEMU=<路径> 后重跑本探针。" % QEMU)


def main():
    if not Path(FW).exists():
        print("[r5-bit3] 固件不存在: %s" % FW)
        return 2
    if not Path(QEMU).exists() or not os.access(QEMU, os.X_OK):
        static_summary()
        return 2

    # A 负对照：边沿模型关。
    run_case("A_negcontrol", {})

    # C bit4 边沿 → vec 0x1E（ISR 0x12D710，C61C bit3）。
    run_case("C_bit4_edge", {
        "D300_SER50_STS104_IRQ": "1",
        "D300_SER50_STS104_EDGE_BIT": "0x10",
        "D300_SER50_STS104_EDGE_MS": EDGE_MS,
    }, expect_vec=VEC_1E)

    # D bit5 边沿 → vec 0x1F（ISR 0x12D7E6，C61C bit2）。
    run_case("D_bit5_edge", {
        "D300_SER50_STS104_IRQ": "1",
        "D300_SER50_STS104_EDGE_BIT": "0x20",
        "D300_SER50_STS104_EDGE_MS": EDGE_MS,
    }, expect_vec=VEC_1F)

    RESULTS["summary"] = {"pass": len(PASSES), "fail": len(FAILS),
                          "info": len(INFOS)}
    RESULTS["probe"] = "probe_r5_ser50_bit3.py"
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
