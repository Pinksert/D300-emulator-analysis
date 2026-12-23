#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r15_task1_ipc.py — R15：R13 自然链打通后，Task1 被 flag3(0x2000) 唤醒后的走向追踪
（KNOWN_ISSUES §1.1 A↔B 真实 IPC 通信，P1）。

场景（复刻 R13：无内存改写、无额外注入；GDB 仅用于续跑与只读快照，不挂断点）：
  env = D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2
        D300_A_DISPATCH=1 D300_A_UART1=1 D300_A_UART1_IRQ=1
        D300_A_UART1_SOCK=<sock> D300_A_D592=1
  socket 1.2s 后每 0.20s 送一对 55 57，共 7 对；送完后再延长 EXTRA_SECS（默认 4.0s）观测窗口。

目标 PC（地址均经 q.py A 段反汇编复核，非本探针猜测），命中计数由 QEMU 逐指令 trace
（-global fr-cpu.trace-insn / trace-file）统计，不使用 GDB 断点（Z0 在该固件映射区会扰动
TB/指令执行，见报告 §边界说明）：
  0x08133A Task1 入口；0x08148C Task1 wai_flg(3,0x2000) svc 站点；
  0x081516 启动函数 0x081400 内 call @r12（→0x0AD144）站点；
  0x0AD144 UART3 回调槽注册/配置函数入口；
  0x0ACB28 / 0x0ACC12 sys_sta_tsk(8,0) 两处回调站点；0x0ACC32 Task8 入口。

结束快照：Task1 TCB 0x0459FC、Task8 TCB 0x4699C（前 8 字）、
  0x41844..0x4184F、0x41A56..0x41A64、0x3F8C6..0x3F8CF、0x41A57、UART3 影子 0x90..0x9F。
日志：FR-A-UART[0x0009x]（UART3）、FR-A-UART[0x0008x]（UART1）、FR-A-D592、受理中断 vec= 计数。

口径：
  S 系列复测 R13 已闭环链（7 轮 RX IRQ → vec 0x1E → set_flg(3) → Task1 脱离等待）；
  B 系列是边界如实断言：Task1 唤醒后是否走到 0x081516/0x0AD144、Task8 是否被创建，
  若观测仍为 0 则以“边界：仍未...”命名记 PASS；未发生的事不计入成功。

用法：
    python3 -u qemu-fr/tools/probe_r15_task1_ipc.py [--extra-secs 4.0]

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r15_task1_ipc"

PASS = 0
FAIL = 0
INFOS = []

# (label, 地址) 目标 PC
TARGETS = [
    ("task1_entry",       0x08133A),
    ("t1_wai_flg",       0x08148C),
    ("t1_resume",        0x081492),
    ("t1_aux_call",      0x08149A),
    ("init_call_1516",   0x081516),
    ("uart3_init_ad144", 0x0AD144),
    ("sta_tsk8_acb28",   0x0ACB28),
    ("sta_tsk8_acc12",   0x0ACC12),
    ("task8_entry",       0x0ACC32),
]
TARGET_BY_ADDR = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
TRACE_LIMIT = 10_000_000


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
    """逐行流式统计目标 PC 命中；返回 counts, seq, steps, last_window, resume_window。
    trace 行：step pc env-pc seq。resume_window 取最后一次 wai_flg 站点之后的后续 PC。"""
    counts = {lbl: 0 for lbl, _ in TARGETS}
    seq = []
    total = 0
    last = []
    resume = []
    saw_wai = False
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
                if saw_wai and len(resume) < 60:
                    resume.append(hit)
                lbl = TARGET_BY_ADDR.get(pc)
                if lbl is None:
                    continue
                counts[lbl] += 1
                if len(seq) < 200:
                    seq.append({"step": step, "pc": "0x%06X" % pc, "label": lbl})
                if lbl == "t1_wai_flg":
                    saw_wai = True
                    resume = []
    return counts, seq, total, last, resume


def run(extra_secs):
    global PASS, FAIL
    PASS = 0
    FAIL = 0
    INFOS.clear()
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf

    tmp = tempfile.mkdtemp(prefix="r15_task1_ipc_")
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
        t8 = words(g, 0x4699C, 8)
        t5 = words(g, 0x45AAC, 6)
        t6 = words(g, 0x45AD8, 6)
        fl3 = words(g, 0x45C58, 6)
        fl4 = words(g, 0x45C68, 6)
        b41844 = list(g.read(0x41844, 12))
        b41a56 = list(g.read(0x41A56, 15))
        b3f8c6 = list(g.read(0x3F8C6, 10))
        b41a57 = g.read(0x41A57, 1)[0]
        b90 = list(g.read(0x90, 16))
        b98 = g.read(0x3FF98, 1)[0]
        b99 = g.read(0x3FF99, 1)[0]

        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None
        info("final", "PC=%s T1=%s T5=%s T6=%s" % (
            hex(pc_final) if pc_final is not None else None,
            ["%08X" % x for x in t1], ["%08X" % x for x in t5],
            ["%08X" % x for x in t6]))

        # ---- 目标 PC 命中计数（trace）----
        bp_hits, sequence, trace_steps, last_window, resume_window = parse_trace(trace)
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
        uart3 = [x for x in lines if "FR-A-UART[0x0009" in x]
        uart1 = [x for x in lines if "FR-A-UART[0x0008" in x]
        uart_tx = [x for x in lines if "FR-A-UART" in x and ": tx " in x]
        accepts1e = accepts.get("1E", 0)

        # ---- S 系列：R13 已闭环链复测 ----
        check("S1 真实 UART1 RX IRQ（vec 0x23）>=7 次", len(raises) >= 7,
              "raises=%d" % len(raises))
        check("S2 D592 器件事件 >=7 次且 vec 0x1E 受理 >=7 次",
              len(d592) >= 7 and accepts1e >= 7,
              "d592=%d accepts1e=%d" % (len(d592), accepts1e))
        check("S3 0x3FF99 bit7 被置位（r8 累到 7）", bool(b99 & 0x80),
              "0x3FF99=0x%02X" % b99)
        check("S4 flag3 位模式含 0x2000（set_flg(3,0x2000) 已执行）",
              bool(fl3[2] & 0x2000), "flag3=%08X" % fl3[2])
        check("S5 Task1 已脱离 flag3 等待（state 低 4 位 ≠ 4）",
              (t1[2] & 0xF) != 4,
              "t1_state=%08X wait=%08X" % (t1[2], t1[5]))
        check("S6 0x3FF98 bit0=1（读到奇数 RX 字节）", bool(b98 & 1),
              "0x3FF98=0x%02X" % b98)

        # ---- B 系列：边界如实断言（未发生 ≠ 成功）----
        check("B1 边界：Task1 唤醒后未走到 0x081516（0x081516 命中 0）",
              bp_hits["init_call_1516"] == 0,
              "cnt=%d" % bp_hits["init_call_1516"])
        check("B2 边界：0x0AD144（UART3 回调槽注册/配置）仍未执行（命中 0）",
              bp_hits["uart3_init_ad144"] == 0,
              "cnt=%d" % bp_hits["uart3_init_ad144"])
        check("B3 边界：Task8 启动站点 0x0ACB28 仍未命中（0）",
              bp_hits["sta_tsk8_acb28"] == 0,
              "cnt=%d" % bp_hits["sta_tsk8_acb28"])
        check("B4 边界：Task8 启动站点 0x0ACC12 仍未命中（0）",
              bp_hits["sta_tsk8_acc12"] == 0,
              "cnt=%d" % bp_hits["sta_tsk8_acc12"])
        check("B5 边界：Task8 入口 0x0ACC32 未进入（命中 0，任务 8 未被调度）",
              bp_hits["task8_entry"] == 0,
              "cnt=%d" % bp_hits["task8_entry"])
        check("B6 边界：Task8 TCB 块 0x4699C 前 8 字全 0（未被 RealOS 创建）",
              allzero(struct.pack(">8I", *t8)),
              "t8=[%s]" % " ".join("%08X" % x for x in t8))
        check("B7 边界：80 位 A→B 待发命令位图 0x3F8C6..0x3F8CF 仍全 0",
              allzero(b3f8c6), "bmp=%s" % " ".join("%02X" % x for x in b3f8c6))
        check("B8 边界：协议长度/状态槽 0x41844..0x4184F 仍全 0",
              allzero(b41844), "blk=%s" % " ".join("%02X" % x for x in b41844))
        check("B9 边界：RX 状态块 0x41A56..0x41A64 仍全 0（含 0x41A57）",
              allzero(b41a56), "blk=%s" % " ".join("%02X" % x for x in b41a56))
        check("B10 边界：Task6 仍 WAITING(flag4 0x780)，flag4=0（flag4 触发源仍是开放项）",
              (t6[2] & 0xF) == 4 and t6[5] == 0x780 and (fl4[2] & 0x780) == 0,
              "t6=%08X wait=%08X flag4=%08X" % (t6[2], t6[5], fl4[2]))
        check("B11 边界：0x90 SSR 影子字节 ≠ 0x02（未挂 UART3 模型，模型初始 TDRE=1 位未出现）",
              b90[0] != 0x02, "0x90=0x%02X" % b90[0])
        check("B12 边界：日志无 A 侧 UART3（0x0009x）rx/tx/wr 记录",
              len(uart3) == 0, "uart3_lines=%d" % len(uart3))

        out = {
            "round": "R15", "date": "2026-12-24",
            "scope": "Task1 wakeup post-chain trace (KNOWN_ISSUES §1.1 A↔B IPC)",
            "extra_secs": extra_secs, "pairs": pairs, "interval": interval,
            "bp_hits": bp_hits,
            "bp_sequence": sequence,
            "trace_steps": trace_steps,
            "trace_truncated": trace_steps >= TRACE_LIMIT,
            "last_window": last_window,
            "resume_window": resume_window,
            "final_pc": ("0x%06X" % pc_final) if pc_final is not None else None,
            "mem": {
                "t1_0459FC": ["%08X" % x for x in t1],
                "t8_4699C": ["%08X" % x for x in t8],
                "t5_045AAC": ["%08X" % x for x in t5],
                "t6_045AD8": ["%08X" % x for x in t6],
                "b41844": ["%02X" % x for x in b41844],
                "b41a56": ["%02X" % x for x in b41a56],
                "b3f8c6": ["%02X" % x for x in b3f8c6],
                "b41a57": "0x%02X" % b41a57,
                "b90": ["%02X" % x for x in b90],
                "b98": "0x%02X" % b98, "b99": "0x%02X" % b99,
                "fl3": ["%08X" % x for x in fl3],
                "fl4": ["%08X" % x for x in fl4],
            },
            "log": {
                "rx_raises_vec23": len(raises),
                "d592_events": len(d592),
                "accepts_by_vec": accepts,
                "uart3_lines": len(uart3),
                "uart1_lines": len(uart1),
                "uart_tx_lines": len(uart_tx),
                "d592_samples": d592[:12],
                "uart3_samples": uart3[:12],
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
    (ART / "r15_task1_ipc.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2))
    print("\nINFO  JSON 摘要: %s" % (ART / "r15_task1_ipc.json"), flush=True)
    print("PASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)), flush=True)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
