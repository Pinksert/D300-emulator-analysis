#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r16_task1_sched.py — R16 A：Task1 被 flag3(0x2000) 唤醒后未被调度回 0x081492 的根因追踪
（KNOWN_ISSUES §1.1 最高优先级遗留；R15 复测：链已唤醒，但 0x081492/0x08149A 零命中）。

场景（复刻 R15/R13，无内存改写、无额外注入；GDB 仅续跑与只读快照，不挂断点）：
  env = D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2
        D300_A_DISPATCH=1 D300_A_UART1=1 D300_A_UART1_IRQ=1
        D300_A_UART1_SOCK=<sock> D300_A_D592=1
  socket 1.2s 后每 0.20s 送一对 55 57，共 7 对；送完再延 EXTRA_SECS（默认 4.0s）观测。

观测分三组（PC 地址均经 q.py/dis.py A 段反汇编复核，非本探针猜测）：
  任务侧：0x08133A Task1 入口；0x08148C wai_flg(3,0x2000) svc 0xD2；0x081492/0x08149A
          返回点；0x0A63AC/0x0A63E2 Task5 set_flg(3) 调用点；下游 0x081516/0x0AD144/
          0x0ACB28/0x0ACC12/0x0ACC32。
  RealOS 内核：0xFE3C0 syscall 入口；0xFED2C set_flg 服务体；0xFEDBC clr_flg；
          0xFEDE2 wai_flg 体；0xFEC7A 标志查表；0xFEE00 阻塞判定；0xFEFE0 状态字写点；
          0xFEFB0 就绪/等待链插入助手（双链表 next/prev 改写）；0xFE776 vec 0x3F 调度器入口；
          0xFE8D0 调度 reti；0xFE510 idle 自环；0xFEA90/0xFEAD0/0xFECC4 队列助手。
  0x44 请求/撤销站点（全固件仅 7 处 dmovb dir8=0x44，静态扫描确认）：
          请求(写 1) 0xFEA7C / 0xFEACA / 0xFEB54 / 0xFECC2 / 0xFECF0；
          撤销(写 0) 0xFE8CA / 0xFE8EA。

结束只读快照：Task1 TCB 0x0459FC（8 字）、T5 0x45AAC、T6 0x45AD8、T8 0x4699C；
内核全局 0x45980..0x459BF（16 字，含 curr_tcb [0x45980]）；flag3 对象 0x45C58（6 字）；
disp latch 0x44、就绪位图 0x3F4(4B)、优先级回读 0x3FC(4B)；计数器 0x3FF98/0x3FF99。

口径：S 系列复测 R13 已闭环链；D 系列为调度诊断；边界项按「仍未…」如实记 PASS，
未发生的事不计入成功；未闭环样本走 INFO。

用法：
    python3 -u qemu-fr/tools/probe_r16_task1_sched.py [--extra-secs 4.0]

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import argparse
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r16_task1_sched"

PASS = 0
FAIL = 0
INFOS = []

# (label, 地址) 观测 PC
TARGETS = [
    # 任务侧
    ("t1_entry",        0x08133A),
    ("t1_wai",          0x08148C),
    ("t1_resume",       0x081492),
    ("t1_aux",          0x08149A),
    ("t5_setflg_a",     0x0A63AC),
    ("t5_setflg_b",     0x0A63E2),
    ("t1516",           0x081516),
    ("ad144",           0x0AD144),
    ("acb28",           0x0ACB28),
    ("acc12",           0x0ACC12),
    ("acc32",           0x0ACC32),
    # RealOS 内核
    ("syscall_entry",   0xFE3C0),
    ("setflg_body",     0xFED2C),
    ("clrflg_body",     0xFEDBC),
    ("waifl_body",      0xFEDE2),
    ("flg_lookup",      0xFEC7A),
    ("block_path",      0xFEE00),
    ("block_state",     0xFEFE0),
    ("enqueue_helper",  0xFEFB0),
    ("sched3f",         0xFE776),
    ("sched_reti",      0xFE8D0),
    ("idle",            0xFE510),
    ("qhelper_a",       0xFEA90),
    ("qhelper_b",       0xFEAD0),
    ("sched_helper",    0xFECC4),
    # 0x44 请求（写 1）
    ("req044_1",        0xFEA7C),
    ("req044_2",        0xFEACA),
    ("req044_3",        0xFEB54),
    ("req044_4",        0xFECC2),
    ("req044_5",        0xFECF0),
    # 0x44 撤销（写 0）
    ("cancel044_1",    0xFE8CA),
    ("cancel044_2",    0xFE8EA),
]
TARGET_BY_ADDR = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
TRACE_LIMIT = 10_000_000

# 0x44 站点分组（供报告聚合，不改断言口径）
REQ044 = ["req044_1", "req044_2", "req044_3", "req044_4", "req044_5"]
CANCEL044 = ["cancel044_1", "cancel044_2"]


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
    """流式统计目标 PC 命中；返回 counts, sequence, total, last_window, post_wake_window。
    post_wake_window 取最后一次 set_flg 内核服务体（setflg_body）之后的后续 PC（≤60）。"""
    counts = {lbl: 0 for lbl, _ in TARGETS}
    seq = []
    total = 0
    last = []
    post = []
    saw_setflg = False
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
                if len(last) > 40:
                    last.pop(0)
                if saw_setflg and len(post) < 60:
                    post.append(hit)
                lbl = TARGET_BY_ADDR.get(pc)
                if lbl is None:
                    continue
                counts[lbl] += 1
                if len(seq) < 200:
                    seq.append({"step": step, "pc": "0x%06X" % pc, "label": lbl})
                if lbl == "setflg_body":
                    saw_setflg = True
                    post = []
    return counts, seq, total, last, post


def run(extra_secs):
    global PASS, FAIL
    PASS = 0
    FAIL = 0
    INFOS.clear()
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf

    tmp = tempfile.mkdtemp(prefix="r16_task1_sched_")
    sock_path = os.path.join(tmp, "u1.sock")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    port = pnf.free_port()
    pairs = 7
    interval = 0.20
    payload = bytes([0x55, 0x57]) * pairs

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    srv.settimeout(10.0)

    def srv_run():
        c = None
        try:
            c, _ = srv.accept()
            time.sleep(1.2)
            for i in range(pairs):
                try:
                    c.sendall(payload[i * 2:i * 2 + 2])
                except (OSError, BrokenPipeError):
                    break
                time.sleep(interval)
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
        except Exception as exc:  # 服务端异常只记录，不冒充成功
            info("srv", str(exc))
        finally:
            try:
                if c is not None:
                    c.close()
            except OSError:
                pass
            srv.close()

    threading.Thread(target=srv_run, daemon=True).start()

    env = pnf.base_env(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path,
        D300_A_D592="1")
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

        # 1.2s 起步 + 7*0.20s 送字节 + 额外观测窗口（断点/计数全由 trace 完成，GDB 不打断执行）
        time.sleep(1.2 + pairs * interval + extra_secs)

        # 观测窗口结束：暂停，取终态快照（只读，不写内存）
        g.interrupt()
        time.sleep(0.15)

        t1 = words(g, 0x0459FC, 8)
        t5 = words(g, 0x45AAC, 6)
        t6 = words(g, 0x45AD8, 6)
        t8 = words(g, 0x4699C, 8)
        globals_ = words(g, 0x45980, 16)
        fl3 = words(g, 0x45C58, 6)
        b044 = g.read(0x44, 1)[0]
        b3f4 = list(g.read(0x3F4, 4))
        b3fc = list(g.read(0x3FC, 4))
        b98 = g.read(0x3FF98, 1)[0]
        b99 = g.read(0x3FF99, 1)[0]

        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None
        info("final", "PC=%s T1=%s globals=%s" % (
            hex(pc_final) if pc_final is not None else None,
            ["%08X" % x for x in t1],
            ["%08X" % x for x in globals_]))

        # ---- 目标 PC 命中计数（trace）----
        bp_hits, sequence, trace_steps, last_window, post_wake = parse_trace(trace)
        for lbl, cnt in bp_hits.items():
            if cnt:
                info("hit", "%s cnt=%d" % (lbl, cnt))

        # ---- 日志计数 ----
        lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        raises = [x for x in lines if "raise RX IRQ vec=0x23" in x]
        d592 = [x for x in lines if "FR-A-D592:" in x]
        accepts = {}
        for ln in lines:
            am = ACCEPT_RE.search(ln)
            if am:
                v = am.group(1).upper()
                accepts[v] = accepts.get(v, 0) + 1
        accepts1e = accepts.get("1E", 0)
        accepts3f = accepts.get("3F", 0)

        req_total = sum(bp_hits[x] for x in REQ044)
        cancel_total = sum(bp_hits[x] for x in CANCEL044)

        # ---- S 系列：R13 已闭环链复测 ----
        check("S1 真实 UART1 RX IRQ（vec 0x23）>=7 次", len(raises) >= 7,
              "raises=%d" % len(raises))
        check("S2 D592 器件事件 >=7 次且 vec 0x1E 受理 >=7 次",
              len(d592) >= 7 and accepts1e >= 7,
              "d592=%d accepts1e=%d" % (len(d592), accepts1e))
        check("S3 0x3FF99 bit7 被置位（r8 累到 7）", bool(b99 & 0x80),
              "0x3FF99=0x%02X" % b99)
        check("S4 flag3 位模式含 0x2000（set_flg(3,0x2000) 已执行）",
              bool(fl3[2] & 0x2000), "flag3[2]=0x%08X" % fl3[2])
        check("S5 Task1 已脱离 flag3 等待（state 低 4 位 ≠ 4）",
              (t1[2] & 0xF) != 4,
              "t1_state=%08X wait_ref=%08X" % (t1[2], t1[5]))

        # ---- D 系列：调度链诊断 ----
        check("D1 Task1 wai_flg 站点 0x08148C 进入过（>=1）", bp_hits["t1_wai"] >= 1,
              "cnt=%d" % bp_hits["t1_wai"])
        check("D2 syscall 入口 0xFE3C0 进入过（>=1）", bp_hits["syscall_entry"] >= 1,
              "cnt=%d" % bp_hits["syscall_entry"])
        check("D3 vec 0x3F 调度器入口 0xFE776 受理过（>=1，trace 口径）",
              bp_hits["sched3f"] >= 1, "cnt=%d" % bp_hits["sched3f"])
        check("D4 idle 自环 0xFE510 命中过（>=1）", bp_hits["idle"] >= 1,
              "cnt=%d" % bp_hits["idle"])
        check("D5 调度 reti 0xFE8D0 命中过（>=1）", bp_hits["sched_reti"] >= 1,
              "cnt=%d" % bp_hits["sched_reti"])
        check("D6 set_flg 内核服务体 0xFED2C 进入过（>=1）",
              bp_hits["setflg_body"] >= 1, "cnt=%d" % bp_hits["setflg_body"])

        # ---- 边界：唤醒后 Task1 仍未被调度回任务体 ----
        check("B1 边界：Task1 返回点 0x081492 仍零命中（未被调度回 wai_flg 之后）",
              bp_hits["t1_resume"] == 0, "cnt=%d" % bp_hits["t1_resume"])
        check("B2 边界：Task1 辅助调用点 0x08149A 仍零命中",
              bp_hits["t1_aux"] == 0, "cnt=%d" % bp_hits["t1_aux"])
        check("B3 边界：Task1 入口 0x08133A 仅初次进入 1 次（未二次拉起）",
              bp_hits["t1_entry"] == 1, "cnt=%d" % bp_hits["t1_entry"])
        downstream = bp_hits["t1516"] + bp_hits["ad144"] + bp_hits["acb28"] + \
            bp_hits["acc12"] + bp_hits["acc32"]
        check("B4 边界：下游链 0x081516/0x0AD144/0x0ACB28/0x0ACC12/0x0ACC32 合计零命中",
              downstream == 0, "合计=%d" % downstream)
        check("B5 边界：Task8 TCB 0x4699C 前 8 字全 0（未被 RealOS 创建）",
              allzero(struct.pack(">8I", *t8)),
              "t8=[%s]" % " ".join("%08X" % x for x in t8))
        check("B6 边界：Task1 TCB 链指针仍为初始槽 0x459A0（未被就绪队列双向链挂入）",
              t1[0] == 0x000459A0 and t1[1] == 0x000459A0,
              "t1[0]=0x%08X t1[1]=0x%08X" % (t1[0], t1[1]))

        # ---- 诊断 INFO（不做期望方向断言）----
        info("diag", "req044 请求站点合计=%d，cancel044 撤销站点合计=%d" % (req_total, cancel_total))
        info("diag", "enqueue_helper 0xFEFB0 命中=%d" % bp_hits["enqueue_helper"])
        info("diag", "vec 受理计数=%s" % accepts)
        info("diag", "0x44 latch=0x%02X；0x3F4 位图=%s；0x3FC 回读=%s" % (
            b044, " ".join("%02X" % x for x in b3f4),
            " ".join("%02X" % x for x in b3fc)))
        info("diag", "globals 0x45980..0x459BF=[%s]" % " ".join("%08X" % x for x in globals_))
        info("diag", "T1=[%s] T5=[%s] T6=[%s] flag3=[%s]" % (
            " ".join("%08X" % x for x in t1),
            " ".join("%08X" % x for x in t5),
            " ".join("%08X" % x for x in t6),
            " ".join("%08X" % x for x in fl3)))
        info("diag", "accepts3f(日志口径)=%d（与 trace sched3f=%d 对照）" % (
            accepts3f, bp_hits["sched3f"]))

        # 终态 PC 合法性：落在 A 段固件映射区，未跑飞到 RAM 数据区
        pc_valid = pc_final is not None and 0x80000 <= pc_final <= 0xFFFFF
        check("B7 终态 PC 未跑飞（落在 A 段固件映射 0x80000..0xFFFFF）",
              pc_valid, "PC=%s" % (hex(pc_final) if pc_final is not None else None))

        out = {
            "round": "R16-A",
            "date": "2026-12-24",
            "scope": "Task1 post-wake scheduling root cause (KNOWN_ISSUES §1.1)",
            "extra_secs": extra_secs, "pairs": pairs, "interval": interval,
            "bp_hits": bp_hits,
            "bp_sequence": sequence,
            "trace_steps": trace_steps,
            "trace_truncated": trace_steps >= TRACE_LIMIT,
            "last_window": last_window,
            "post_wake_window": post_wake,
            "final_pc": ("0x%06X" % pc_final) if pc_final is not None else None,
            "mem": {
                "t1_0459FC": ["%08X" % x for x in t1],
                "t5_045AAC": ["%08X" % x for x in t5],
                "t6_045AD8": ["%08X" % x for x in t6],
                "t8_4699C": ["%08X" % x for x in t8],
                "globals_45980": ["%08X" % x for x in globals_],
                "flag3_45C58": ["%08X" % x for x in fl3],
                "disp044_latch": "0x%02X" % b044,
                "bitmap_3F4": ["%02X" % x for x in b3f4],
                "prio_readback_3FC": ["%02X" % x for x in b3fc],
                "b98": "0x%02X" % b98, "b99": "0x%02X" % b99,
            },
            "log": {
                "rx_raises_vec23": len(raises),
                "d592_events": len(d592),
                "accepts_by_vec": accepts,
                "req044_total": req_total,
                "cancel044_total": cancel_total,
            },
            "pass": PASS, "fail": FAIL, "infos": INFOS,
        }
        return out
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
    ap.add_argument("--extra-secs", type=float, default=4.0,
                    help="7 对字节送完后额外观测窗口（虚拟/宿主秒）")
    a = ap.parse_args()
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU not executable: %s" % QEMU)
        return 2
    if not os.path.isfile(FWA):
        print("FAIL  缺少固件: %s" % FWA)
        return 2

    out = None
    last_exc = None
    for attempt in (1, 2):  # 偶发竞态重试一次
        try:
            out = run(a.extra_secs)
            break
        except Exception as exc:
            last_exc = exc
            print("ERROR attempt %d: %s" % (attempt, exc), flush=True)
            time.sleep(1.0)
    if out is None:
        print("FAIL  探针执行异常: %s" % last_exc)
        return 2

    ART.mkdir(parents=True, exist_ok=True)
    (ART / "r16_task1_sched.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2))
    print("\nINFO  JSON 摘要: %s" % (ART / "r16_task1_sched.json"), flush=True)
    print("PASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)), flush=True)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
