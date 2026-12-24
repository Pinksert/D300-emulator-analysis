#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r19_task1_after534.py — R19 A：R18 放行 0x534 之后，追踪 Task1 新等待点与 Task8 创建链。

背景（KNOWN_ISSUES §1.1，R18 已证实）：
  R18 xfer_both 组在放行 0x524/0x534 两个同构握手位后，Task1 进入 0x0CA838
  函数的两段软件循环（0x0CA8F2 30 字节清数组 / 0x0CAABC 4 元素扫描），终态 PC
  落在 0x0CAA9C；Task1 TCB 0x459FC state=0x00100004(WAITING)、等待掩码 0xE000、
  backptr 0x462B8。Task8 创建站点 0x0ACB28/0x0ACC12/0x0ACC32 全 0、TCB 0x4699C
  全 0。

本轮静态结论（A3000111.bin 基址 0x80000，fr_dis 反汇编）：
  1. 0x0CAA9C 不是循环 PC / 等待点：它位于通用位域解码小函数 0x0CAA7C 内部
     （0x0CAA9A borl #8,r5 → 0x0CAA9C bra → 0x0CAAA0），是普通顺序路径上的
     无条件分支；R18 Top-PC 中 0x0CAA9C 未进高频榜，符合“快照打断在该小函数内”。
  2. Task1 真正的等待点在主流程 0x0815B6 段：
       0x0815B6 ldi:8  0xD2, r12  (wai_flg)
       0x0815BA ldi:20  0xE000, r6 (等待掩码)
       0x0815C0 ldi:8  0x9, r5    (flag id = 9)
       0x0815C2 ldi:8  0x2, r7    (模式 2)
       0x0815C6 int #0x40
     即 wai_flg(flag 9, 0xE000, mode 2)；返回点 0x0815C8。
  3. A 固件 flag 对象表（ROM 指针表 0xFE184 起， stride 0x10；对象 RAM stride 0x10，
     掩码字 = 对象+8）：flag1=0x45C38 … flag9=0x45CB8（掩码字 0x45CC0），
     与 Task1 TCB +0/+4 等待链哨兵 0x45CB8 一致。
  4. flag9 的 0xE000 三位（0x8000/0x4000/0x2000）写者静态定位：
       0x08231A set_flg(9, 0x8000)
       0x0825BA set_flg(9, 0x2000)
       0x0825D4 set_flg(9, 0x4000)
     均为回调/帧接收片段：0x0825BA/D4 先比对缓冲 0x41A66 三字节是否 0xAA（帧头
     判据），再分别置 0x2000 / 0x4000；0x41A66 的另一写者在 0x0A1760。这些位
     依赖 A↔B 真实帧到达，模型侧没有对应的外设握手位/中断依据，本轮**不新增器件**，
     只做只读观测。

本探针三组只读对照（GDB 仅 cont + 只读快照，不挂断点、不改内存）：
  base       ：R17 基线环境，不开新器件（负对照，应卡 0x524）
  xfer524    ：+ D300_A_XFER524=1（应卡 0x534）
  xfer_both  ：+ D300_A_XFER524=1 + D300_A_XFER534=1（应到达 flag9 0xE000 等待）

trace 上限放宽到 80M 步；7 对 UART1 字节后 extra-secs 观测窗口。零命中前以
truncated=False + 步数 >10M 确认轨迹未截断。

用法：
    python3 -u qemu-fr/tools/probe_r19_task1_after534.py [--extra-secs 1.0]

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r19_task1_after534"
TRACE_LIMIT = 80_000_000
PAIRS = 7
INTERVAL = 0.20

PASS = 0
FAIL = 0
INFOS = []

# (label, 地址) —— A 段 PC 均经 fr_dis 反汇编复核
TARGETS = [
    # ---- Task1 主链 ----
    ("t1_entry",            0x08133A),
    ("t1_wai_flag3",        0x08148C),  # wai_flg(3, 0x2000, 2)
    ("t1_resume",           0x081492),
    ("t1_aux",              0x08149A),
    ("t1516",               0x081516),
    ("ad144",               0x0AD144),
    ("t1534_after_dcce4",   0x081534),
    # ---- Task1 后半段各等待点（R19 静态定位）----
    ("wai_flag9_400",       0x081578),  # wai_flg(9, 0x400, 2)
    ("wai_flag9_40100",     0x08159A),  # wai_flg(9, 0x40100, 0)
    ("wai_flag9_E000",      0x0815C6),  # wai_flg(9, 0xE000, 2) ← R18 终态等待点
    ("ret_E000",            0x0815C8),  # E000 等待唤醒返回点
    ("ret_ce0d6",           0x081584),  # 0xCE0D6 调用返回点
    # ---- Task8 下游创建链站点（继续观测，预期仍 0）----
    ("acb28",               0x0ACB28),
    ("acc12",               0x0ACC12),
    ("acc32",               0x0ACC32),
    # ---- 0xAF 轮询环 ----
    ("af_poll_a",           0x0DCD2C),
    ("af_poll_c",           0x0DCD32),
    ("af_poll_exit",        0x0DCD34),
    # ---- 0x524 轮询环 ----
    ("ce0d6_entry",         0x0CE0D6),
    ("poll524_set",         0x0CE132),
    ("poll524_check",      0x0CE134),
    ("poll524_branch",      0x0CE136),
    ("poll524_exit",        0x0CE138),
    # ---- 0x534 轮询环 ----
    ("poll534_set",         0x0CA89C),
    ("poll534_check",       0x0CA89E),
    ("poll534_branch",      0x0CA8A0),
    ("poll534_exit",        0x0CA8A2),
    # ---- 0xCA83A 函数（0xCA838 为上一函数 ret:d 延迟槽 ld r8）与软件循环 ----
    ("ca838_entry",         0x0CA83A),
    ("helper_aa7c",         0x0CAA7C),
    ("loop_clear1",        0x0CA8F2),
    ("loop_scan1",         0x0CAABC),
    ("pc_aa9c",             0x0CAA9C),
    # ---- flag9 0xE000 写者（静态定位，命中情况为 INFO）----
    ("writer9_8000",        0x08231A),
    ("writer9_2000",        0x0825BA),
    ("writer9_4000",        0x0825D4),
    ("rxbuf_writer",        0x0A1760),  # 0x41A66 缓冲另一写者
    # ---- Task6 等待点 ----
    ("t6_wait",             0x0A7FC6),
    # ---- RealOS 内核 ----
    ("setflg_has_waiter",   0x0FED5A),
    ("setflg_empty_ret",    0x0FEDB0),
    ("wake_ready_helper",   0x0FEFAE),
    ("ready_q_helper",      0x0FEC96),
    ("sched_queue_load",    0x0FE844),
    ("sched_cmp_curr",      0x0FE86A),
    ("sched_switch_store",  0x0FE8BE),
]
TARGET_BY_ADDR = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")

EVENT_CAP = 600
WINDOWS = {
    "around_poll524": ("poll524_check", 12, 48),
    "around_poll534": ("poll534_check", 12, 48),
    "around_E000": ("wai_flag9_E000", 16, 32),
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
    counts = {lbl: 0 for lbl, _ in TARGETS}
    first = {}
    events = []
    last = collections.deque(maxlen=30)
    total = 0
    pc_hist = collections.Counter()
    win_state = {}
    win_bufs = {}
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
                pc_hist[pc] += 1
                hit = {"step": step, "pc": "0x%06X" % pc}
                last.append(hit)
                lbl = TARGET_BY_ADDR.get(pc)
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
    top = [{"pc": "0x%06X" % pc, "count": n} for pc, n in pc_hist.most_common(12)]
    return counts, first, events, total, list(last), windows, top


def run_case(xfer524, xfer534, extra_secs, tag):
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf

    tmp = tempfile.mkdtemp(prefix="r19_task1_after534_%s_" % tag)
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
        D300_A_D592="1", D300_A_AF="1",
    )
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
        t6 = words(g, 0x045AD8, 8)
        t8 = words(g, 0x4699C, 8)
        globals_ = words(g, 0x45980, 16)
        # flag 对象区：flag1 0x45C38 .. flag11 0x45CD8，整片只读
        flag_region = words(g, 0x45C38, 16)
        fl9 = words(g, 0x45CB8, 4)          # flag9 对象（+0 链头 +4 链尾 +8 掩码字 +0xC）
        cb_slots = list(g.read(0x417EC, 16))  # 回调槽 0x417EC/0xF0/0xF4/0xF8
        rxbuf = list(g.read(0x41A66, 16))     # 帧缓冲 0x41A66
        low = list(g.read(0x520, 32))          # 0x520..0x53F
        mem_af = g.read(0x000AF, 1)[0]
        mem_524 = g.read(0x00524, 1)[0]
        mem_534 = g.read(0x00534, 1)[0]
        mem_538 = g.read(0x00538, 1)[0]
        b3f4 = list(g.read(0x3F4, 4))
        b3fc = list(g.read(0x3FC, 4))

        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None
        info("case_%s" % tag,
             "PC=%s T1=%s fl9=%s [0x524]=0x%02X [0x534]=0x%02X [0x538]=0x%02X af=0x%02X" % (
                 ("0x%06X" % pc_final) if pc_final is not None else None,
                 ["%08X" % x for x in t1],
                 ["%08X" % x for x in fl9],
                 mem_524, mem_534, mem_538, mem_af))

        counts, first, events, total, last, windows, top = parse_trace(trace)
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
                    "ce0d6_entry", "poll524_check", "poll524_exit",
                    "poll534_check", "poll534_exit", "ca838_entry",
                    "loop_clear1", "loop_scan1", "helper_aa7c", "pc_aa9c",
                    "wai_flag9_400", "wai_flag9_40100", "wai_flag9_E000", "ret_E000",
                    "writer9_8000", "writer9_2000", "writer9_4000", "rxbuf_writer",
                    "t6_wait", "setflg_has_waiter", "wake_ready_helper",
                    "sched_queue_load", "sched_cmp_curr", "sched_switch_store",
                    "acb28", "acc12", "acc32"):
            info("hit_%s" % tag,
                 "%s=%d(first=%s)" % (lbl, counts.get(lbl, 0), first.get(lbl)))
        info("top_pc_%s" % tag, json.dumps(top, ensure_ascii=False))

        return {
            "tag": tag,
            "xfer524": xfer524,
            "xfer534": xfer534,
            "extra_secs": extra_secs,
            "final_pc": ("0x%06X" % pc_final) if pc_final is not None else None,
            "mem": {
                "t1_0459FC": ["%08X" % x for x in t1],
                "t6_045AD8": ["%08X" % x for x in t6],
                "t8_4699C": ["%08X" % x for x in t8],
                "globals_45980": ["%08X" % x for x in globals_],
                "flag_region_45C38": ["%08X" % x for x in flag_region],
                "flag9_45CB8": ["%08X" % x for x in fl9],
                "cb_slots_417EC": ["%02X" % x for x in cb_slots],
                "rxbuf_41A66": ["%02X" % x for x in rxbuf],
                "low_520_53F": ["%02X" % x for x in low],
                "mem_0AF": "0x%02X" % mem_af,
                "mem_524": "0x%02X" % mem_524,
                "mem_534": "0x%02X" % mem_534,
                "mem_538": "0x%02X" % mem_538,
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
                "top_pc": top,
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

    cases = [
        ("base",      False, False),
        ("xfer524",   True,  False),
        ("xfer_both", True,  True),
    ]
    res = {}
    for tag, on524, on534 in cases:
        last_exc = None
        for attempt in (1, 2):
            try:
                res[tag] = run_case(on524, on534, a.extra_secs, tag)
                break
            except Exception as exc:
                last_exc = exc
                print("ERROR %s attempt %d: %s" % (tag, attempt, exc), flush=True)
                time.sleep(1.0)
        if tag not in res:
            print("FAIL  探针执行异常(%s): %s" % (tag, last_exc))
            return 2

    base, c524, both = res["base"], res["xfer524"], res["xfer_both"]

    def cnt(c, k):
        return c["trace"]["counts"].get(k, 0)

    def first(c, k):
        return c["trace"]["first_steps"].get(k)

    # ---- S 系列：环境链与 set_flg 复测（三组都应成立）----
    for key, c in res.items():
        acc = c["log"]["accepts_by_vec"]
        check("S1[%s] UART1 RX(vec 0x23)>=7 且 D592(vec 0x1E)>=7" % key,
              c["log"]["rx_raises_vec23"] >= 7 and acc.get("23", 0) >= 7 and
              c["log"]["d592_events"] >= 7 and acc.get("1E", 0) >= 7,
              "raises=%d acc23=%d d592=%d acc1e=%d" % (
                  c["log"]["rx_raises_vec23"], acc.get("23", 0),
                  c["log"]["d592_events"], acc.get("1E", 0)))
        fl9 = [int(x, 16) for x in c["mem"]["flag9_45CB8"]]
        t1 = [int(x, 16) for x in c["mem"]["t1_0459FC"]]
        info("S2[%s]" % key, "Task1 TCB state=0x%08X wait=0x%08X flag9=%s fl9_mask=0x%08X" % (
            t1[2], t1[5], c["mem"]["flag9_45CB8"], fl9[2] if len(fl9) > 2 else 0))
        check("S3[%s] set_flg 唤醒链：有等待者分支 0xFED5A>=1、就绪入队 0xFEFAE>=1"
              % key,
              cnt(c, "setflg_has_waiter") >= 1 and cnt(c, "wake_ready_helper") >= 1,
              "has_waiter=%d wake_helper=%d" % (
                  cnt(c, "setflg_has_waiter"), cnt(c, "wake_ready_helper")))

    # ---- C 系列：轨迹完整性与 Task1 主链 ----
    for key, c in res.items():
        check("C1[%s] 轨迹完整且步数超过 10M 截断线" % key,
              (not c["trace"]["truncated"]) and c["trace"]["steps"] > 10_000_000,
              "steps=%d limit=%d truncated=%s" % (
                  c["trace"]["steps"], TRACE_LIMIT, c["trace"]["truncated"]))
        check("C2[%s] 0x081492/0x08149A/0x081516/0x0AD144 均>=1" % key,
              all(cnt(c, k) >= 1 for k in ("t1_resume", "t1_aux", "t1516", "ad144")),
              "resume=%d aux=%d t1516=%d ad144=%d" % tuple(
                  cnt(c, k) for k in ("t1_resume", "t1_aux", "t1516", "ad144")))

    # ---- A 系列：0x524 阻塞对照 ----
    base_524 = int(base["mem"]["mem_524"], 16)
    check("A1[base] 未开 XFER524：0x0CE136 环无出口，[0x524]=0x02 无 bit6",
          cnt(base, "poll524_check") >= 100_000 and cnt(base, "poll524_exit") == 0 and
          base_524 == 0x02 and (base_524 & 0x40) == 0,
          "poll=%d exit=%d PC=%s [0x524]=0x%02X" % (
              cnt(base, "poll524_check"), cnt(base, "poll524_exit"),
              base["final_pc"], base_524))
    c524_524 = int(c524["mem"]["mem_524"], 16)
    check("A2[xfer524] 开 XFER524：0x0CE138 出口命中，[0x524] bit6=1",
          cnt(c524, "poll524_exit") >= 1 and (c524_524 & 0x40) != 0,
          "exit=%d poll=%d PC=%s [0x524]=0x%02X" % (
              cnt(c524, "poll524_exit"), cnt(c524, "poll524_check"),
              c524["final_pc"], c524_524))
    check("A3[base] 因果对照：未开 524 时 0xCE0D6 已进入但 0x534 环未到达",
          cnt(base, "ce0d6_entry") >= 1 and cnt(base, "poll534_check") == 0,
          "entry=%d poll534=%d" % (cnt(base, "ce0d6_entry"), cnt(base, "poll534_check")))

    # ---- B 系列：0x534 卡点 ----
    b524 = int(c524["mem"]["mem_534"], 16)
    both_534 = int(both["mem"]["mem_534"], 16)
    stalled534 = cnt(c524, "poll534_check") >= 10_000 and cnt(c524, "poll534_exit") == 0
    if stalled534:
        info("B1", "xfer524 越过 0x524 后卡到 0x534 轮询：check=%d exit=%d [0x534]=0x%02X"
             % (cnt(c524, "poll534_check"), cnt(c524, "poll534_exit"), b524))
    else:
        info("B1", "xfer524 未在 0x534 轮询形成高命中（check=%d exit=%d [0x534]=0x%02X）"
             % (cnt(c524, "poll534_check"), cnt(c524, "poll534_exit"), b524))
    check("B2[xfer_both] 0x534 出口命中（若上一组确为 0x534 卡点）",
          (not stalled534) or cnt(both, "poll534_exit") >= 1,
          "stalled534=%s both_exit=%d both_check=%d [0x534]=0x%02X" % (
              stalled534, cnt(both, "poll534_exit"), cnt(both, "poll534_check"), both_534))

    # ---- E 系列：R19 新等待点 flag9 0xE000 ----
    b_t1 = [int(x, 16) for x in both["mem"]["t1_0459FC"]]
    check("E1[xfer_both] Task1 进入 wai_flg(flag9,0xE000) 等待点 0x0815C6",
          cnt(both, "wai_flag9_E000") >= 1,
          "E000_site=%d first=%s ret_E000=%d" % (
              cnt(both, "wai_flag9_E000"), first(both, "wai_flag9_E000"),
              cnt(both, "ret_E000")))
    check("E2[xfer_both] T1 状态为等待态(低字节=0x04)且等待掩码=0xE000",
          (b_t1[2] & 0xFF) == 0x04 and b_t1[5] == 0xE000,
          "state=0x%08X wait=0x%08X backptr=0x%08X" % (
              b_t1[2], b_t1[5], b_t1[6]))
    info("E3[xfer_both]", "flag9 0xE000 三位写者命中：8000@08231A=%d 2000@0825BA=%d "
         "4000@0825D4=%d；帧缓冲写者 0x0A1760=%d；rxbuf=0x%s" % (
             cnt(both, "writer9_8000"), cnt(both, "writer9_2000"),
             cnt(both, "writer9_4000"), cnt(both, "rxbuf_writer"),
             both["mem"]["rxbuf_41A66"]))

    # ---- D 系列：Task8 / 终态边界 ----
    for key, c in res.items():
        t8 = bytes.fromhex("".join(c["mem"]["t8_4699C"]))
        t6 = bytes.fromhex("".join(c["mem"]["t6_045AD8"]))
        info("D1[%s]" % key, "Task8 TCB 0x4699C 前 8 字全 0=%s；Task6 TCB 0x45AD8 全 0=%s"
             % (allzero(t8), allzero(t6)))
        check("D2[%s] 终态 PC 未跑飞（A 段固件映射 0x80000..0xFFFFF）" % key,
              c["final_pc"] is not None and
              0x80000 <= int(c["final_pc"], 16) <= 0xFFFFF,
              "PC=%s" % c["final_pc"])
        t8_hit = sum(cnt(c, k) for k in ("acb28", "acc12", "acc32"))
        info("D3[%s]" % key, "Task8 下游站点合计命中=%d（0x0ACB28/0x0ACC12/0x0ACC32）"
             % t8_hit)
        info("D4[%s]" % key, "Task6 等待点 0x0A7FC6 命中=%d" % cnt(c, "t6_wait"))
        info("D5[%s]" % key, "0x0CAA9C 命中=%d（helper 0x0CAA7C 内普通分支，非自旋）"
             % cnt(c, "pc_aa9c"))

    out = {
        "round": "R19-A",
        "date": "2026-12-24",
        "scope": "R18 放行 0x534 之后追踪 Task1 新等待点 flag9 0xE000 与 Task8 创建链（KNOWN_ISSUES §1.1）",
        "static": {
            "wait_site": "0x0815C6 wai_flg(flag 9, 0xE000, mode 2)；返回点 0x0815C8",
            "flag9_object": "0x45CB8（掩码字 0x45CC0），对象表 0xFE184 起 stride 0x10",
            "writers_0xE000": [
                {"pc": "0x08231A", "bits": "0x8000", "note": "回调片段"},
                {"pc": "0x0825BA", "bits": "0x2000", "note": "0x41A66 三字节==0xAA 帧头判据成立分支"},
                {"pc": "0x0825D4", "bits": "0x4000", "note": "0x41A66 帧头判据不成立分支"},
            ],
            "aa9c_note": "0x0CAA9C 位于通用位域解码小函数 0x0CAA7C 内部，非循环/等待点",
            "model_change": "无新增器件：0xE000 依赖 A↔B 真实帧到达，模型侧无对应外设握手位/中断依据",
        },
        "params": {
            "extra_secs": a.extra_secs, "trace_limit": TRACE_LIMIT,
            "pairs": PAIRS, "interval": INTERVAL,
        },
        "cases": res,
        "pass": PASS, "fail": FAIL, "infos": INFOS,
    }
    ART.mkdir(parents=True, exist_ok=True)
    outp = ART / "r19_task1_after534.json"
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print("\nINFO  JSON 摘要: %s" % outp, flush=True)
    print("PASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)), flush=True)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
