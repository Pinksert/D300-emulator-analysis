#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r20_task1_flag9.py — R20 A：0x3F15C 处理器表 / 派发器 / 回调链静态复核 + 只读动态快照。

背景（KNOWN_ISSUES §1.1，紧接 R19 `r19_task1_after534.md`）：
  R19 xfer_both 组 Task1 已进入 `wai_flg(9, 0xE000, 2)` @ `0x0815C6`（返回点 0x0815C8
  命中 0）。flag9 0xE000 三位静态写者：`0x08231A set_flg(9,0x8000)`、`0x0825BA
  set_flg(9,0x2000)`、`0x0825D4 set_flg(9,0x4000)`，三组 22M 步 trace 全 0 命中，Task8
  创建链 0 命中。R4 线索：0x0825xx 落在 0x3F15C 处理器表（25 项，0x82572..0x88712），
  该表由 0x0AD144 填充，0x0AD144 只被 Task1 init 0x081400（0x081516 调用）。

本轮静态新结论（A3000111.bin 基址 0x80000，fr_dis 反汇编）：
  1. 0x3F15C 表为 25 项 × 4 字节处理器指针表（0x3F15C..0x3F1BC）。0x0AD144 逐项 ldi:20
     装填；装填 20 个非空 handler，idx18/19/20/23 留空。
  2. 唯一派发函数：`0x0AD112`（命令/事件派发器）。`r0=[0x41A5E]` 取命令号，×12 查命令表
     `0xE6908`（12B/项），项内 b3 字节为 handler 索引，×4 取 `0x3F15C` 表项，非空则 `call r0`。
     0x0AD112 在全镜像只有一个直接调用者：`0x0ACC9C`（位于 Task8 入口函数 `0x0ACC32`）。
  3. `0x0ACC32` 是 ROM 任务 8 入口（TCB `0x4699C`，任务描述符表 ROM 指针 `0x0FE0E4`）；
     无任何 `call`/函数指针引用指向它，即只由 RealOS 创建 Task8 后进入。Task8 未创建 → 派发器
     0xAD112 0 命中 → 0x3F15C 表内 handler 0 命中。
  4. `0x0825BA/0x0825D4` 都在表内 idx1 handler `0x82572` 内部（先 call 0x81858，再判
     `0x41A66/67/68` 三字节 == 0xAA；成立置 0x2000，不成立置 0x4000）。命令表 cmd1→idx1。
  5. `0x08231A` 在回调 `0x822F2` 内（槽位 `0x417F4`）；该回调由 Task1 init `0x081514` 经
      registrar `0x081858` 注册（r5=8 计数，r6=0x822F2）。触发路径：`0x0822CE` 递减
     `0x417F8` 计数 → 0 时调用 `0x417F4`；`0x0822CE` 由事件派发块 `0x0808A4`（0x3F40D
     bit4 门控）调用。另一组回调链经 `0x081744` 注册到槽 `0x417EC`（计数 `0x417F0`），由
     `0x08223A` 递减，`0x08223A` 由 vec 0x2B（timer）ISR `0x080588` 派发。
  6. 更早等待点：`0x081578 wai_flg(9,0x400,2)` 的 0x400 ← `0x082278`（0x417EC 链内回调）；
     `0x08159A wai_flg(9,0x40100,0)` 的 0x100 ← `0x083A60`（0x3F40C bit2 门控），
     0x10000 ← `0x087D56` / `0x08809C`（0x3F40C bit8 门控）。
  7. `0x41A66/67/68` 在固件内仅有两处直接地址引用：handler 0x82572 的读取，与 `0x0A1760`
     的读出转存（0x3F8FB/FC/FD）；未见直接写者。帧区 0x41A56..0x41A65 的全部 ldi 引用都在
     0xACCxx/0xADxx（Task8 RX 编解码状态机）簇内。

本探针两组只读对照（GDB 仅 cont + 只读快照，不挂断点、不改内存、不写 RAM 伪造事件）：
  base       ：R19 基线环境，不开 XFER（负对照，应卡 0x524）
  xfer_both ：+ D300_A_XFER524=1 + D300_A_XFER534=1（到达 flag9 0xE000 等待，快照表/槽/缓冲）

trace 上限 80M 步；7 对 UART1 字节后 extra-secs 观测窗口。零命中前以 truncated=False +
步数 >10M 确认轨迹未截断。

用法：
    python3 -u qemu-fr/tools/probe_r20_task1_flag9.py [--extra-secs 1.0]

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r20_task1_flag9"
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
    ("t1_init",             0x081400),
    ("regA_call",           0x081462),  # 0x81744 注册 0x417EC/0x8225E
    ("regB_call",           0x081514),  # 0x81858 注册 0x417F4/0x822F2
    ("fill_table",          0x0AD144),
    ("t1534_after_dcce4",   0x081534),
    # ---- Task1 flag9 三个等待点 ----
    ("wai_flag9_400",       0x081578),
    ("ret_400",             0x08157E),
    ("wai_flag9_40100",     0x08159A),
    ("ret_40100",           0x0815A0),
    ("wai_flag9_E000",      0x0815C6),
    ("ret_E000",            0x0815C8),
    # ---- 派发器 / Task8 入口链 ----
    ("dispatcher",          0x0AD112),
    ("task8_entry",         0x0ACC32),
    ("acb28",               0x0ACB28),
    ("acc12",               0x0ACC12),
    ("acc9c",               0x0ACC9C),
    ("cbBDA",               0x0ACBDA),
    ("cbAFE",               0x0ACAFE),
    # ---- 0x3F15C 表内 handler（静态装填，预期 0 命中）----
    ("h_82572",             0x082572),
    ("h_825DC",             0x0825DC),
    ("h_825FC",             0x0825FC),
    ("h_8261C",             0x08261C),
    ("h_82632",             0x082632),
    ("h_82650",             0x082650),
    ("h_880AC",             0x0880AC),
    ("h_9EBE0",             0x09EBE0),
    ("h_89A26",             0x089A26),
    ("h_89ABC",             0x089ABC),
    ("h_A1FF0",             0x0A1FF0),
    ("h_A200C",             0x0A200C),
    ("h_E2578",             0x0E2578),
    ("h_A2098",             0x0A2098),
    ("h_D5876",             0x0D5876),
    ("h_D5884",             0x0D5884),
    ("h_D588C",             0x0D588C),
    ("h_E25BC",             0x0E25BC),
    ("h_A4534",             0x0A4534),
    ("h_88712",             0x088712),
    # ---- flag9 0xE000 三位写者（预期 0 命中）----
    ("writer9_8000",        0x08231A),
    ("writer9_2000",        0x0825BA),
    ("writer9_4000",        0x0825D4),
    ("rxbuf_copyout",       0x0A1760),  # 0x41A66 读出转存
    # ---- 更早等待点位源（静态定位，命中情况 INFO）----
    ("src9_400",            0x082278),
    ("src9_100",            0x083A60),
    ("src9_10000_a",        0x087D56),
    ("src9_10000_b",        0x08809C),
    # ---- 回调包装 / 事件派发块 ----
    ("cb_dec_A",            0x08223A),  # 0x417F0 递减 → 0x417EC
    ("cb_dec_B",            0x0822CE),  # 0x417F8 递减 → 0x417F4
    ("cbF4",                0x0822F2),
    ("cbEC",                0x08225E),
    ("isr_vec2B",           0x080588),
    ("block_808A4",         0x0808A4),
    # ---- 0x524/0x534 轮询环（负对照用）----
    ("poll524_check",       0x0CE134),
    ("poll524_exit",        0x0CE138),
    ("poll534_check",       0x0CA89E),
    ("poll534_exit",        0x0CA8A2),
    # ---- RealOS 内核 ----
    ("setflg_has_waiter",   0x0FED5A),
    ("wake_ready_helper",   0x0FEFAE),
]
TARGET_BY_ADDR = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")

EVENT_CAP = 600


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
    total = 0
    pc_hist = collections.Counter()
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
                lbl = TARGET_BY_ADDR.get(pc)
                if lbl is None:
                    continue
                counts[lbl] += 1
                if lbl not in first:
                    first[lbl] = step
                if len(events) < EVENT_CAP:
                    events.append({"step": step, "pc": "0x%06X" % pc, "label": lbl})
    top = [{"pc": "0x%06X" % pc, "count": n} for pc, n in pc_hist.most_common(12)]
    return counts, first, events, total, top


def run_case(xfer524, xfer534, extra_secs, tag):
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf

    tmp = tempfile.mkdtemp(prefix="r20_task1_flag9_%s_" % tag)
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

        # ---- 只读快照 ----
        t1 = words(g, 0x0459FC, 8)
        t6 = words(g, 0x045AD8, 8)
        t8 = words(g, 0x4699C, 8)
        flag_region = words(g, 0x45C38, 16)
        fl9 = words(g, 0x45CB8, 4)
        # 0x3F15C 处理器表：25 项 × 4B
        table = words(g, 0x3F15C, 25)
        # 回调槽：0x417EC u32 / 0x417F0 u16 / 0x417F4 u32 / 0x417F8 u16
        cb_a = struct.unpack(">I", g.read(0x417EC, 4))[0]
        cnt_a = struct.unpack(">H", g.read(0x417F0, 2))[0]
        cb_b = struct.unpack(">I", g.read(0x417F4, 4))[0]
        cnt_b = struct.unpack(">H", g.read(0x417F8, 2))[0]
        # 帧缓冲与帧状态
        frame = list(g.read(0x41A56, 21))   # 0x41A56..0x41A6A
        disp_idx = g.read(0x41A5E, 1)[0]
        state_bytes = {
            "3F0EA": g.read(0x3F0EA, 1)[0],
            "3F5D4": g.read(0x3F5D4, 1)[0],
            "3F404": g.read(0x3F404, 1)[0],
            "3F40C": g.read(0x3F40C, 1)[0],
            "3F40D": g.read(0x3F40D, 1)[0],
            "3F40E": g.read(0x3F40E, 1)[0],
        }
        mem_524 = g.read(0x00524, 1)[0]
        mem_534 = g.read(0x00534, 1)[0]

        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None
        info("case_%s" % tag,
             "PC=%s T1=%s fl9=%s [0x524]=0x%02X [0x534]=0x%02X" % (
                 ("0x%06X" % pc_final) if pc_final is not None else None,
                 ["%08X" % x for x in t1],
                 ["%08X" % x for x in fl9],
                 mem_524, mem_534))

        counts, first, events, total, top = parse_trace(trace)
        lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        raises = [x for x in lines if "raise RX IRQ vec=0x23" in x]
        d592 = [x for x in lines if "FR-A-D592:" in x]
        accepts = {}
        for ln in lines:
            am = ACCEPT_RE.search(ln)
            if am:
                v = am.group(1).upper()
                accepts[v] = accepts.get(v, 0) + 1

        for lbl in ("t1_init", "regA_call", "regB_call", "fill_table",
                    "wai_flag9_400", "ret_400", "wai_flag9_40100", "ret_40100",
                    "wai_flag9_E000", "ret_E000", "dispatcher", "task8_entry",
                    "acb28", "acc12", "acc9c", "cbBDA", "cbAFE",
                    "writer9_8000", "writer9_2000", "writer9_4000",
                    "rxbuf_copyout", "src9_400", "src9_100", "src9_10000_a",
                    "src9_10000_b", "cb_dec_A", "cb_dec_B", "cbF4", "cbEC",
                    "isr_vec2B", "block_808A4", "poll524_check", "poll524_exit",
                    "poll534_check", "poll534_exit", "setflg_has_waiter",
                    "wake_ready_helper"):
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
                "flag_region_45C38": ["%08X" % x for x in flag_region],
                "flag9_45CB8": ["%08X" % x for x in fl9],
                "table_3F15C": ["%08X" % x for x in table],
                "cb_417EC": "0x%08X" % cb_a,
                "cnt_417F0": "0x%04X" % cnt_a,
                "cb_417F4": "0x%08X" % cb_b,
                "cnt_417F8": "0x%04X" % cnt_b,
                "frame_41A56_6A": ["%02X" % b for b in frame],
                "disp_idx_41A5E": "0x%02X" % disp_idx,
                "state_bytes": {k: "0x%02X" % v for k, v in state_bytes.items()},
                "mem_524": "0x%02X" % mem_524,
                "mem_534": "0x%02X" % mem_534,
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


# 静态预期：0x0AD144 装填的非空 handler（idx -> addr）
EXPECT_TABLE = {
    1: 0x082572, 2: 0x0825DC, 3: 0x0825FC, 4: 0x08261C, 5: 0x082632,
    6: 0x082650, 7: 0x0880AC, 8: 0x09EBE0, 9: 0x089A26, 10: 0x089ABC,
    11: 0x0A1FF0, 12: 0x0A200C, 13: 0x0E2578, 14: 0x0A2098, 15: 0x0D5876,
    16: 0x0D5884, 17: 0x0D588C, 21: 0x0E25BC, 22: 0x0A4534, 24: 0x088712,
}
EMPTY_IDX = (0, 18, 19, 20, 23)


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

    base, both = res["base"], res["xfer_both"]

    def cnt(c, k):
        return c["trace"]["counts"].get(k, 0)

    def first(c, k):
        return c["trace"]["first_steps"].get(k)

    # ---- S 系列：环境链与轨迹完整性（两组都成立）----
    for key, c in res.items():
        acc = c["log"]["accepts_by_vec"]
        check("S1[%s] UART1 RX(vec 0x23)>=7 且 D592(vec 0x1E)>=7" % key,
              c["log"]["rx_raises_vec23"] >= 7 and acc.get("23", 0) >= 7 and
              c["log"]["d592_events"] >= 7 and acc.get("1E", 0) >= 7,
              "raises=%d acc23=%d d592=%d acc1e=%d" % (
                  c["log"]["rx_raises_vec23"], acc.get("23", 0),
                  c["log"]["d592_events"], acc.get("1E", 0)))
        check("C1[%s] 轨迹完整且步数超过 10M 截断线" % key,
              (not c["trace"]["truncated"]) and c["trace"]["steps"] > 10_000_000,
              "steps=%d limit=%d truncated=%s" % (
                  c["trace"]["steps"], TRACE_LIMIT, c["trace"]["truncated"]))
        check("D9[%s] 终态 PC 未跑飞（A 段 0x80000..0xFFFFF）" % key,
              c["final_pc"] is not None and
              0x80000 <= int(c["final_pc"], 16) <= 0xFFFFF,
              "PC=%s" % c["final_pc"])

    # ---- A 系列：base 负对照应卡 0x524 ----
    base_524 = int(base["mem"]["mem_524"], 16)
    check("A1[base] 未开 XFER524：0x524 轮询高命中、无出口、[0x524] bit6=0",
          cnt(base, "poll524_check") >= 100_000 and cnt(base, "poll524_exit") == 0 and
          (base_524 & 0x40) == 0,
          "poll=%d exit=%d PC=%s [0x524]=0x%02X" % (
              cnt(base, "poll524_check"), cnt(base, "poll524_exit"),
              base["final_pc"], base_524))

    # ---- B 系列：xfer_both Task1 到达 0xE000 等待 ----
    b_t1 = [int(x, 16) for x in both["mem"]["t1_0459FC"]]
    check("B1[xfer_both] Task1 init / 填表函数被执行",
          cnt(both, "t1_init") >= 1 and cnt(both, "fill_table") >= 1,
          "init=%d fill=%d" % (cnt(both, "t1_init"), cnt(both, "fill_table")))
    check("B2[xfer_both] 更早等待点 0x400 / 0x40100 均命中并返回",
          cnt(both, "wai_flag9_400") >= 1 and cnt(both, "ret_400") >= 1 and
          cnt(both, "wai_flag9_40100") >= 1 and cnt(both, "ret_40100") >= 1,
          "w400=%d r400=%d w40100=%d r40100=%d" % (
              cnt(both, "wai_flag9_400"), cnt(both, "ret_400"),
              cnt(both, "wai_flag9_40100"), cnt(both, "ret_40100")))
    check("B3[xfer_both] Task1 进入 wai_flg(9,0xE000) 等待点 0x0815C6",
          cnt(both, "wai_flag9_E000") >= 1,
          "E000_site=%d first=%s ret_E000=%d" % (
              cnt(both, "wai_flag9_E000"), first(both, "wai_flag9_E000"),
              cnt(both, "ret_E000")))
    check("B4[xfer_both] T1 等待态(低字节=0x04)且等待掩码=0xE000",
          (b_t1[2] & 0xFF) == 0x04 and b_t1[5] == 0xE000,
          "state=0x%08X wait=0x%08X backptr=0x%08X" % (b_t1[2], b_t1[5], b_t1[6]))

    # ---- T 系列：0x3F15C 表终态快照（Task1 init 是否真的填表）----
    table = [int(x, 16) for x in both["mem"]["table_3F15C"]]
    nonnull = [i for i, v in enumerate(table) if v != 0]
    check("T1[xfer_both] 0x3F15C 表非空项数 = 20（静态装填值）",
          len(nonnull) == 20,
          "nonnull=%s" % [int(x) for x in nonnull])
    mism = {i: (table[i], exp) for i, exp in EXPECT_TABLE.items() if table[i] != exp}
    check("T2[xfer_both] 20 个非空 handler 指针与静态装填逐项一致",
          len(mism) == 0,
          "mismatch=%s" % mism)
    empt = {i: table[i] for i in EMPTY_IDX if table[i] != 0}
    check("T3[xfer_both] 留空索引 0/18/19/20/23 终态仍为 0",
          len(empt) == 0, "nonzero=%s" % empt)

    # ---- C 系列：派发器 / Task8 链 / handler 0 命中 ----
    check("C2[xfer_both] 派发器 0xAD112 0 命中", cnt(both, "dispatcher") == 0,
          "dispatcher=%d" % cnt(both, "dispatcher"))
    check("C3[xfer_both] Task8 入口 0xACC32 与创建站点 0xACB28/0xACC12 0 命中",
          cnt(both, "task8_entry") == 0 and cnt(both, "acb28") == 0 and
          cnt(both, "acc12") == 0,
          "entry=%d acb28=%d acc12=%d" % (
              cnt(both, "task8_entry"), cnt(both, "acb28"), cnt(both, "acc12")))
    handler_hits = sum(cnt(both, k) for k in (
        "h_82572", "h_825DC", "h_825FC", "h_8261C", "h_82632", "h_82650",
        "h_880AC", "h_9EBE0", "h_89A26", "h_89ABC", "h_A1FF0", "h_A200C",
        "h_E2578", "h_A2098", "h_D5876", "h_D5884", "h_D588C", "h_E25BC",
        "h_A4534", "h_88712"))
    check("C4[xfer_both] 0x3F15C 表内 20 个 handler 合计 0 命中",
          handler_hits == 0, "handler_hits=%d" % handler_hits)
    check("C5[xfer_both] flag9 0xE000 三位写者 0 命中",
          cnt(both, "writer9_8000") == 0 and cnt(both, "writer9_2000") == 0 and
          cnt(both, "writer9_4000") == 0,
          "8000=%d 2000=%d 4000=%d" % (
              cnt(both, "writer9_8000"), cnt(both, "writer9_2000"),
              cnt(both, "writer9_4000")))
    frame = bytes.fromhex("".join(both["mem"]["frame_41A56_6A"]))
    check("C6[xfer_both] 帧缓冲 0x41A66/67/68 三字节全 0",
        frame[10] == 0 and frame[11] == 0 and frame[12] == 0,
        "41A66=%02X 41A67=%02X 41A68=%02X" % (frame[10], frame[11], frame[12]))
    check("C7[xfer_both] 0x41A66 读出转存站点 0x0A1760 0 命中",
          cnt(both, "rxbuf_copyout") == 0,
          "copyout=%d" % cnt(both, "rxbuf_copyout"))

    # ---- R 系列：回调槽注册快照（Task1 init 已注册，等待链是否挂上）----
    cb_b = int(both["mem"]["cb_417F4"], 16)
    cb_a = int(both["mem"]["cb_417EC"], 16)
    # 0x417EC 链：0x8225E → 0x82278 → 0x82298 → 0x822B6，链上每级经 0x81744 把下一级
    # 写回同一槽；终态槽位为当前未执行到的链头。
    cb_chain = {0x08225E, 0x082278, 0x082298, 0x0822B6}
    check("R1[xfer_both] 槽 0x417F4 保持注册回调 0x822F2",
          cb_b == 0x0822F2, "cbF4=0x%08X" % cb_b)
    check("R1b[xfer_both] 槽 0x417EC 落在 0x8225E 链 {0x8225E/278/298/2B6} 内",
          cb_a in cb_chain, "cbEC=0x%08X" % cb_a)
    info("R2[xfer_both]", "回调计数：cnt_417F0=%s cnt_417F8=%s；派发索引 0x41A5E=%s；"
         "state=%s" % (both["mem"]["cnt_417F0"], both["mem"]["cnt_417F8"],
                       both["mem"]["disp_idx_41A5E"], both["mem"]["state_bytes"]))

    t8 = bytes.fromhex("".join(both["mem"]["t8_4699C"]))
    check("R3[xfer_both] Task8 TCB 0x4699C 前 8 字全 0", allzero(t8),
          "t8=%s" % both["mem"]["t8_4699C"])

    # ---- 观测：更早等待点位源命中情况（INFO，不判 PASS）----
    for lbl in ("src9_400", "src9_100", "src9_10000_a", "src9_10000_b",
                "cb_dec_A", "cb_dec_B", "cbF4", "cbEC", "isr_vec2B",
                "block_808A4"):
        info("SRC[xfer_both]", "%s=%d" % (lbl, cnt(both, lbl)))

    out = {
        "round": "R20-A",
        "date": "2026-12-24",
        "scope": "0x3F15C 处理器表/派发器/回调链静态复核 + xfer_both 只读快照（KNOWN_ISSUES §1.1）",
        "static": {
            "table": "0x3F15C 起 25 项 × 4B 处理器指针表；0x0AD144 装填 20 个非空 handler",
            "dispatcher": "0x0AD112：r0=[0x41A5E] 命令号，×12 查命令表 0xE6908（12B/项），b3=handler 索引，×4 取 0x3F15C 表项，非空则 call r0",
            "dispatcher_caller": "唯一直接调用者 0x0ACC9C（Task8 入口 0x0ACC32 内）",
            "task8_entry": "0x0ACC32 是 ROM 任务 8 入口（TCB 0x4699C，描述符 ROM 指针 0x0FE0E4），无 call/函数指针引用，仅由 RealOS 创建 Task8 后进入",
            "handler_idx1": "0x82572：先 call 0x81858，再判 0x41A66/67/68==0xAA；成立 set_flg(9,0x2000)@0x825BA，不成立 set_flg(9,0x4000)@0x825D4；命令表 cmd1→idx1",
            "cb_chain": "0x822F2 由 Task1 init 0x081514 经 0x81858 注册到槽 0x417F4（计数 0x417F8=8）；0x822CE 递减 0x417F8→0 时调 0x417F4；0x822CE 由 0x0808A4（0x3F40D bit4）调用。0x8225E 经 0x81744 注册到 0x417EC（计数 0x417F0），0x8223A 递减，由 vec 0x2B timer ISR 0x080588 派发",
            "earlier_wait_sources": {
                "0x400": "0x082278（0x417EC 链内回调）",
                "0x100": "0x083A60（0x3F40C bit2 门控）",
                "0x10000": "0x087D56 / 0x08809C（0x3F40C bit8 门控）",
            },
            "rxbuf_writers": "0x41A66/67/68 仅见 0x82572 读取与 0x0A1760 读出转存；帧区 0x41A56..0x41A65 的 ldi 引用全在 0xACCxx/0xADxx Task8 RX 编解码簇",
            "model_change": "无新增器件：0xE000 三位经 Task8 RX 帧路径或 0x417F4 回调触发，模型侧无对应外设握手位/中断依据",
        },
        "params": {
            "extra_secs": a.extra_secs, "trace_limit": TRACE_LIMIT,
            "pairs": PAIRS, "interval": INTERVAL,
        },
        "cases": res,
        "pass": PASS, "fail": FAIL, "infos": INFOS,
    }
    ART.mkdir(parents=True, exist_ok=True)
    outp = ART / "r20_task1_flag9.json"
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print("\nINFO  JSON 摘要: %s" % outp, flush=True)
    print("PASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)), flush=True)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
