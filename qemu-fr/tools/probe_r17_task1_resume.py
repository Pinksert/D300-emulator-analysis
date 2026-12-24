#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r17_task1_resume.py — R17 A：更正 R16「Task1 唤醒后未被调度」误判，并追到下一个阻塞点。

背景（R16 遗留，KNOWN_ISSUES §1.1）：
  R16 探针用 fr-cpu.trace-insn=10,000,000 截断轨迹，且环境未开 D300_A_AF=1；
  其 B1/B2/B4 的「0x081492/0x08149A/0x081516/0x0AD144 零命中」实为轨迹上限伪影，
  B6 又把「就绪队列哨兵 0x459A0」误读成 TCB 初始槽。

本探针对同一场景跑两组只读对照（不改内存、不挂断点，QEMU 只跑、GDB 仅只读快照）：
  Case af_off：环境 = R16 原环境（不含 D300_A_AF）
  Case af_on ：同上 + D300_A_AF=1（模型已有器件：写 0xAF bit1 → 置 bit7 完成位）
每组：1.2s 起步 + 7 对 55 57（间隔 0.20s）+ EXTRA_SECS（默认 1.0s）观测后暂停；
trace-insn 上限 40,000,000（远高于本场景约 2,100 万步），流式统计目标 PC 命中/首达步/
关键窗口，并只读快照 Task1 TCB、Task8 TCB、内核全局区、flag3 对象、0xAF/0x524 寄存器。

观测目的：
  1) 复现并更正 R16：长轨迹下两组均能看到 Task1 经 set_flg 唤醒、就绪队列入队、
     vec 0x3F 调度选中并返回 0x081492，随后执行到 0x081516/0x0AD144 等；
  2) 对比 D300_A_AF 开关：af_off 停在 0x0DCD2C..32 轮询 0xAF bit7；af_on 越过该轮询，
     继续到 0x0CE0D6 并在 0x0CE134/0x0CE136 轮询 0x524 bit6（模型无该寄存器行为）；
  3) 边界：Task8 TCB 0x4699C 仍全 0，0x0ACB28/0x0ACC12/0x0ACC32 仍零命中；
     Task1 已挂入优先级 3 就绪队列（哨兵 0x459A0/0x459A4 双向指向 0x459FC）。

用法：
    python3 -u qemu-fr/tools/probe_r17_task1_resume.py [--extra-secs 1.0]

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件/探针异常。
"""
import argparse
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
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r17_task1_resume"
TRACE_LIMIT = 40_000_000
PAIRS = 7
INTERVAL = 0.20

PASS = 0
FAIL = 0
INFOS = []

# (label, 地址) —— A 段 PC 均经 q.py/dis.py 反汇编复核
TARGETS = [
    # 任务侧（Task1 入口/wai_flg/唤醒后返回点/启动调用链）
    ("t1_entry",            0x08133A),
    ("t1_wai",              0x08148C),
    ("t1_resume",           0x081492),
    ("t1_aux",              0x08149A),
    ("t5_setflg_b",         0x0A63E2),
    ("t1516",               0x081516),
    ("ad144",               0x0AD144),
    ("t1522",               0x081522),
    ("t1534_after_dcce4",   0x081534),
    ("acb28",               0x0ACB28),
    ("acc12",               0x0ACC12),
    ("acc32",               0x0ACC32),
    # 0x0DCCE4 → 0xAF bit7 轮询环（0x0DCD2C..32）及出口 0x0DCD34
    ("af_poll_a",           0x0DCD2C),
    ("af_poll_b",           0x0DCD30),
    ("af_poll_c",           0x0DCD32),
    ("af_poll_exit",        0x0DCD34),
    # 0x0CE0D6 函数 → 0x524 bit6 轮询环（0x0CE134/136）及出口 0x0CE138
    ("ce0d6_entry",         0x0CE0D6),
    ("poll524_set",         0x0CE132),
    ("poll524_check",       0x0CE134),
    ("poll524_branch",      0x0CE136),
    ("poll524_exit",        0x0CE138),
    # RealOS 内核：syscall/set_flg 唤醒/入队/调度
    ("syscall_entry",       0x0FE3C0),
    ("setflg_body",         0x0FED2C),
    ("setflg_has_waiter",   0x0FED5A),
    ("setflg_empty_ret",    0x0FEDB0),
    ("wake_ready_helper",   0x0FEFAE),
    ("ready_q_helper",      0x0FEC96),
    ("waifl_body",          0x0FEDE2),
    ("block_path",          0x0FEE00),
    ("enqueue_helper",      0x0FEFB0),
    ("sched3f",             0x0FE776),
    ("sched_read_prio",     0x0FE83E),
    ("sched_queue_load",    0x0FE844),
    ("sched_cmp_curr",      0x0FE86A),
    ("sched_switch_store",  0x0FE8BE),
    ("sched_reti",          0x0FE8D0),
    ("idle",                0x0FE510),
]
TARGET_BY_ADDR = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")

# 关键事件顺序最多保留条数（防 JSON 膨胀）
EVENT_CAP = 600
WINDOWS = {
    "around_t1_resume": ("t1_resume", 24, 100),
    "around_af_poll": ("af_poll_a", 12, 48),
    "around_poll524": ("poll524_check", 12, 48),
}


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


def words(g, addr, n):
    return list(struct.unpack(">%dI" % n, g.read(addr, n * 4)))


def allzero(bs):
    return all(b == 0 for b in bs)


def parse_trace(path):
    """流式统计：counts、first_steps、关键事件序列、末窗、指定触发窗口、总步数。"""
    counts = {lbl: 0 for lbl, _ in TARGETS}
    first = {}
    events = []
    last = collections.deque(maxlen=30)
    total = 0
    win_state = {}
    win_bufs = {}
    pre_buf = collections.deque(maxlen=24)
    for name, (trig, pre_n, post_n) in WINDOWS.items():
        win_bufs[name] = collections.deque(maxlen=pre_n)
        win_state[name] = {"armed": True, "post": 0, "out": []}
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
                hit = {"step": step, "pc": "0x%06X" % pc}
                last.append(hit)
                lbl = TARGET_BY_ADDR.get(pc)
                # 窗口维护（所有行都进 pre 环，触发后收 post_n 行）
                for name, ws in win_state.items():
                    if ws["armed"]:
                        win_bufs[name].append(hit)
                    if ws["armed"] and lbl == WINDOWS[name][0]:
                        ws["out"] = list(win_bufs[name])
                        ws["armed"] = False
                        ws["post"] = WINDOWS[name][2]
                    elif (not ws["armed"]) and ws["post"] > 0:
                        ws["out"].append(hit)
                        ws["post"] -= 1
                if lbl is None:
                    continue
                counts[lbl] += 1
                if lbl not in first:
                    first[lbl] = step
                if len(events) < EVENT_CAP:
                    events.append({"step": step, "pc": hit["pc"], "label": lbl})
    windows = {name: ws["out"] for name, ws in win_state.items()}
    return counts, first, events, total, list(last), windows


def run_case(af_on, extra_secs):
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf

    tmp = tempfile.mkdtemp(prefix="r17_task1_resume_%s_" % ("on" if af_on else "off"))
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
            end = time.time() + extra_secs + 1.0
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
        D300_A_D592="1",
    )
    if af_on:
        env_kw["D300_A_AF"] = "1"
    env = pnf.base_env(**env_kw)
    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    g = None
    try:
        g = pnf.Gdb(port)
        g.cont()
        time.sleep(1.2 + PAIRS * INTERVAL + extra_secs)
        g.interrupt()
        time.sleep(0.15)

        t1 = words(g, 0x0459FC, 8)
        t8 = words(g, 0x4699C, 8)
        globals_ = words(g, 0x45980, 16)
        fl3 = words(g, 0x45C58, 6)
        b044 = g.read(0x44, 1)[0]
        latch = list(g.read(0x459F0, 4))
        low = list(g.read(0x520, 12))          # 0x520..0x52B
        mem_af = g.read(0x000AF, 1)[0]
        b3f4 = list(g.read(0x3F4, 4))
        b3fc = list(g.read(0x3FC, 4))

        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None
        info("case_%s" % ("on" if af_on else "off"),
             "PC=%s T1=%s af=0x%02X low520=%s" % (
                 ("0x%06X" % pc_final) if pc_final is not None else None,
                 ["%08X" % x for x in t1], mem_af,
                 " ".join("%02X" % x for x in low[:9])))

        counts, first, events, total, last, windows = parse_trace(trace)
        lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        raises = [x for x in lines if "raise RX IRQ vec=0x23" in x]
        d592 = [x for x in lines if "FR-A-D592:" in x]
        accepts = {}
        for ln in lines:
            am = ACCEPT_RE.search(ln)
            if am:
                v = am.group(1).upper()
                accepts[v] = accepts.get(v, 0) + 1

        for lbl in ("t1_resume", "t1_aux", "t1516", "ad144", "t1534_after_dcce4",
                    "af_poll_a", "af_poll_exit", "ce0d6_entry",
                    "poll524_check", "poll524_exit",
                    "setflg_has_waiter", "wake_ready_helper",
                    "sched_queue_load", "sched_cmp_curr", "sched_switch_store"):
            info("hit_%s" % ("on" if af_on else "off"),
                 "%s=%d(first=%s)" % (lbl, counts.get(lbl, 0), first.get(lbl)))

        return {
            "af_on": af_on,
            "extra_secs": extra_secs,
            "final_pc": ("0x%06X" % pc_final) if pc_final is not None else None,
            "mem": {
                "t1_0459FC": ["%08X" % x for x in t1],
                "t8_4699C": ["%08X" % x for x in t8],
                "globals_45980": ["%08X" % x for x in globals_],
                "flag3_45C58": ["%08X" % x for x in fl3],
                "disp044_latch": "0x%02X" % b044,
                "latch_459F0": ["%02X" % x for x in latch],
                "low_520_52B": ["%02X" % x for x in low],
                "mem_0AF": "0x%02X" % mem_af,
                "bitmap_3F4": ["%02X" % x for x in b3f4],
                "prio_readback_3FC": ["%02X" % x for x in b3fc],
            },
            "log": {
                "rx_raises_vec23": len(raises),
                "d592_events": len(d592),
                "accepts_by_vec": accepts,
            },
            "trace": {
                "steps": total,
                "truncated": total >= TRACE_LIMIT,
                "counts": counts,
                "first_steps": first,
                "events": events,
                "last_window": last,
                "windows": windows,
            },
        }
    finally:
        if g is not None:
            try:
                g.close()
            except OSError:
                pass
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extra-secs", type=float, default=1.0,
                    help="7 对字节送完后额外观测窗口（宿主秒）")
    a = ap.parse_args()
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU not executable: %s" % QEMU)
        return 2
    if not os.path.isfile(FWA):
        print("FAIL  缺少固件: %s" % FWA)
        return 2

    res = {}
    for af_on in (False, True):
        key = "af_on" if af_on else "af_off"
        for attempt in (1, 2):
            try:
                res[key] = run_case(af_on, a.extra_secs)
                break
            except Exception as exc:
                last_exc = exc
                print("ERROR %s attempt %d: %s" % (key, attempt, exc), flush=True)
                time.sleep(1.0)
        if key not in res:
            print("FAIL  探针执行异常(%s): %s" % (key, last_exc))
            return 2
    off, on = res["af_off"], res["af_on"]

    def cnt(c, k):
        return c["trace"]["counts"].get(k, 0)

    def first(c, k):
        return c["trace"]["first_steps"].get(k)

    # ---- S 系列：环境链与 set_flg 复测（两组都应成立）----
    for key, c in (("off", off), ("on", on)):
        acc = c["log"]["accepts_by_vec"]
        check("S1[%s] UART1 RX(vec 0x23)>=7 且 D592(vec 0x1E)>=7" % key,
              c["log"]["rx_raises_vec23"] >= 7 and acc.get("23", 0) >= 7 and
              c["log"]["d592_events"] >= 7 and acc.get("1E", 0) >= 7,
              "raises=%d acc23=%d d592=%d acc1e=%d" % (
                  c["log"]["rx_raises_vec23"], acc.get("23", 0),
                  c["log"]["d592_events"], acc.get("1E", 0)))
        fl3 = [int(x, 16) for x in c["mem"]["flag3_45C58"]]
        t1 = [int(x, 16) for x in c["mem"]["t1_0459FC"]]
        check("S2[%s] flag3 位模式含 0x2000 且 Task1 已脱离 WAIT(state&0xF!=4)"
              % key, bool(fl3[2] & 0x2000) and (t1[2] & 0xF) != 4,
              "flag3[2]=%08X t1_state=%08X wait_ref=%08X" % (fl3[2], t1[2], t1[5]))
        check("S3[%s] set_flg 唤醒链：有等待者分支 0xFED5A>=1、就绪入队 0xFEFAE>=1"
              % key,
              cnt(c, "setflg_has_waiter") >= 1 and cnt(c, "wake_ready_helper") >= 1,
              "has_waiter=%d wake_helper=%d empty_ret=%d" % (
                  cnt(c, "setflg_has_waiter"), cnt(c, "wake_ready_helper"),
                  cnt(c, "setflg_empty_ret")))

    # ---- C 系列：更正 R16（长轨迹下 Task1 确实被调度回）----
    for key, c in (("off", off), ("on", on)):
        check("C1[%s] 轨迹完整且步数超过 R16 的 10M 上限" % key,
              (not c["trace"]["truncated"]) and c["trace"]["steps"] > 10_000_000,
              "steps=%d limit=%d truncated=%s" % (
                  c["trace"]["steps"], TRACE_LIMIT, c["trace"]["truncated"]))
        check("C2[%s] 更正 R16 B1/B2/B4：0x081492/0x08149A/0x081516/0x0AD144 均>=1"
              % key,
              all(cnt(c, k) >= 1 for k in ("t1_resume", "t1_aux", "t1516", "ad144")),
              "resume=%d aux=%d t1516=%d ad144=%d" % tuple(
                  cnt(c, k) for k in ("t1_resume", "t1_aux", "t1516", "ad144")))
        t1 = [int(x, 16) for x in c["mem"]["t1_0459FC"]]
        gl = [int(x, 16) for x in c["mem"]["globals_45980"]]
        check("C3[%s] 更正 R16 B6：Task1 双向挂入优先级3就绪队列（哨兵0x459A0）"
              % key,
              t1[0] == 0x459A0 and t1[1] == 0x459A0 and
              gl[8] == 0x459FC and gl[9] == 0x459FC and gl[0] == 0x459FC,
              "t1[0..1]=%08X/%08X sentinel[8..9]=%08X/%08X curr=%08X" % (
                  t1[0], t1[1], gl[8], gl[9], gl[0]))
        check("C4[%s] 调度器选队列路径命中：0xFE844/0xFE86A/0xFE8BE 均>=1"
              % key,
              all(cnt(c, k) >= 1 for k in
                  ("sched_queue_load", "sched_cmp_curr", "sched_switch_store")),
              "load=%d cmp=%d switch_store=%d sched3f=%d" % (
                  cnt(c, "sched_queue_load"), cnt(c, "sched_cmp_curr"),
                  cnt(c, "sched_switch_store"), cnt(c, "sched3f")))

    # ---- A 系列：D300_A_AF 开关对照 + 0x524 新阻塞点 ----
    off_af_mem = int(off["mem"]["mem_0AF"], 16)
    on_af_mem = int(on["mem"]["mem_0AF"], 16)
    check("A1[off] 未开 AF：停在 0xAF bit7 轮询环（无出口，0xAF 仅 bit1 无 bit7）",
          cnt(off, "af_poll_a") >= 1 and cnt(off, "af_poll_exit") == 0 and
          off["final_pc"] in ("0x0DCD2C", "0x0DCD30", "0x0DCD32") and
          (off_af_mem & 0x80) == 0 and (off_af_mem & 0x02) != 0,
          "poll=%d exit=%d PC=%s memAF=0x%02X" % (
              cnt(off, "af_poll_a"), cnt(off, "af_poll_exit"),
              off["final_pc"], off_af_mem))
    check("A2[on] 开 AF：越过 0xAF 环并执行到 0x081534（0x0DCCE4 返回）",
          cnt(on, "af_poll_exit") >= 1 and cnt(on, "t1534_after_dcce4") >= 1 and
          cnt(off, "t1534_after_dcce4") == 0,
          "on_exit=%d on_t1534=%d off_t1534=%d memAF_off=0x%02X memAF_on_end=0x%02X" % (
              cnt(on, "af_poll_exit"), cnt(on, "t1534_after_dcce4"),
              cnt(off, "t1534_after_dcce4"), off_af_mem, on_af_mem))
    low_on = [int(x, 16) for x in on["mem"]["low_520_52B"]]
    reg524 = low_on[4]  # low[] 从 0x520 起，0x524 偏移 4
    check("A3[on] 越过 AF 后的新阻塞：0x0CE0D6 进入并在 0x0CE136 轮询 0x524 bit6",
          cnt(on, "ce0d6_entry") >= 1 and cnt(on, "poll524_check") >= 100000 and
          cnt(on, "poll524_exit") == 0 and
          reg524 == 0x02 and (reg524 & 0x40) == 0,
          "entry=%d poll=%d exit=%d lastPC=%s [0x524]=0x%02X" % (
              cnt(on, "ce0d6_entry"), cnt(on, "poll524_check"),
              cnt(on, "poll524_exit"), on["final_pc"], reg524))
    check("A4[off] AF 未开时未到达 0xCE0D6/0x524 环（因果对照）",
          cnt(off, "ce0d6_entry") == 0 and cnt(off, "poll524_check") == 0,
          "entry=%d poll=%d" % (cnt(off, "ce0d6_entry"), cnt(off, "poll524_check")))

    # ---- B 系列：Task8 边界（两组都尚未到达）----
    for key, c in (("off", off), ("on", on)):
        t8 = bytes.fromhex("".join(c["mem"]["t8_4699C"]))
        check("B1[%s] Task8 TCB 0x4699C 前 8 字仍全 0" % key,
              allzero(t8), "t8=[%s]" % " ".join(c["mem"]["t8_4699C"]))
        check("B2[%s] Task8 下游 0x0ACB28/0x0ACC12/0x0ACC32 仍合计 0" % key,
              sum(cnt(c, k) for k in ("acb28", "acc12", "acc32")) == 0,
              "sum=%d" % sum(cnt(c, k) for k in ("acb28", "acc12", "acc32")))
        check("B3[%s] 终态 PC 未跑飞（A 段固件映射 0x80000..0xFFFFF）" % key,
              c["final_pc"] is not None and
              0x80000 <= int(c["final_pc"], 16) <= 0xFFFFF,
              "PC=%s" % c["final_pc"])

    out = {
        "round": "R17-A",
        "date": "2026-12-24",
        "scope": "更正 R16 Task1 调度误判；定位 AF/0x524 两个阻塞点（KNOWN_ISSUES §1.1）",
        "params": {
            "extra_secs": a.extra_secs, "trace_limit": TRACE_LIMIT,
            "pairs": PAIRS, "interval": INTERVAL,
        },
        "cases": res,
        "pass": PASS, "fail": FAIL, "infos": INFOS,
    }
    ART.mkdir(parents=True, exist_ok=True)
    outp = ART / "r17_task1_resume.json"
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print("\nINFO  JSON 摘要: %s" % outp, flush=True)
    print("PASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)), flush=True)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())