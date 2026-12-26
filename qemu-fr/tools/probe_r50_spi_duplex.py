#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r50_spi_duplex.py — Round 50: 全双工 1 字节 SPI 移位寄存器对齐与 cmd 0x02 自然通过。

背景：
  Round 48 确认 B 对 cmd 0x02 返回 `00×9 FE`（`c7c=0x01`、`~c7c=0xFE`）；
  Round 49 确认 A 在自然透明桥接下 `[0x41848]` 由 2 被 FE 累加至 `0x0100`，
  长度门期望 264 字节而实际仅 10 字节，跳过 `0x0AD316` 校验门。

根因（本轮闭环）：
  1. A↔B 之间是 **1 字节全双工 SPI 移位寄存器**（`dmovb #97` 预装 MISO 供下一时钟
     移出），而不是异步 UART 回包：
       - Clock 0：`A->0x02`，`B` 同时移出预装 `[0x9F58DA84]=0x01` → A 累加器 `0x41A63=0x01`；
       - Clock 1..8：`A->06 01 11 00 00 00 00 E5`，`B` 移出 `00×8` 并通过 `0x12F84E`；
       - Clock 9：`A->0x00`，`B` 移出 `st=4` 预装的 `[0x9F58DA81]=0x00`（响应长度 0），
         落在 A `count=9 == [0x41844]`，`[0x41848]` 保持 `0x0002`；
       - Clock 10：`A->0x00`，`B` 移出 `st=5` 预装的 `~c7c = ~0x01 = 0xFE`，
         落在 A `count=10 == 9 + 2 - 1` → `0x01 + 0xFE == 0xFF`，`0x0AD316` 校验通过，
         B 进入 `st=7` (`0x12F952`) 置 `st=0` 并 `set_flg(3, 0x10)`。
  2. `c7c = [0x9F58DA84]` (`0x12E2F4`) 不是缺陷或残留，而是 B 用来匹配 Clock 0 碰撞
     字节（A 已将其累加进 `0x41A63`）的设计：`cmd_b + ~cmd_b == 0xFF`。
  3. `nikon_d300.c` 原有 `D300_A_UART3_TX_IRQ=1` 在 `rx != 0x00` 时清 `tx_ack_pending`，
     导致 Clock 0 收到 `0x01` 时 A 停止发后续字节。本轮新增**默认关闭**开关
     `D300_A_UART3_TX_ANY_RX=1`，仅在显式开启时允许非零 RX 续排 `vec 0x13`。

用例：
  1. 静态：核验 B `st=4/5/7`、`0x12E2EC..0x12E2FE`、`0x12E674`/`0x12E6F8` 与 A `0x0AD304..0x0AD324`/`0x0AD386`。
  2. `spi_duplex_ff`：全双工 1 字节 MISO 锁存桥 + `D300_A_UART3_TX_ANY_RX=1` + 初始 cmd01 后 `0xFF`。
  3. `spi_duplex_pure`：全双工 1 字节 MISO 锁存桥 + `D300_A_UART3_TX_ANY_RX=1`，**无任何合成字节**（纯 A+B）。
  4. `neg_no_any_rx`：负对照，同桥但 `D300_A_UART3_TX_ANY_RX=0`（默认行为）。

退出码：0 全部 PASS；1 有 FAIL；2 环境错误。
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EMU_DIR = os.path.join(REPO, "emu")
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
B_BASE = 0x40000
ART_DIR = Path(REPO) / "results" / "analysis" / "artifacts" / "r50_spi_duplex"
JSON_OUT = ART_DIR / "r50_spi_duplex.json"
RUNTIME_AFTER_B = 9.5

CMD02_MOSI = [0x02, 0x06, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0xE5, 0x00, 0x00]


class Report:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, cond, detail=""):
        self.checks.append((name, bool(cond), detail))

    def info(self, topic, msg):
        self.infos.append([topic, msg])

    def static_info(self, key, value):
        self.static[key] = value

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Report()


def find_qemu():
    env = os.environ.get("QEMU")
    if env and os.path.isfile(env) and os.access(env, os.X_OK):
        return env
    cand = os.path.expanduser("~/qemu/build-fr/qemu-system-fr")
    if os.path.isfile(cand) and os.access(cand, os.X_OK):
        return cand
    return None


def disasm_at(data, base, addr, count=1):
    from fr_emu import TABLE
    out = []
    off = addr - base
    for _ in range(count):
        if off < 0 or off + 2 > len(data):
            break
        hit = TABLE.decode(data, off)
        if hit is None:
            break
        mn, bs, _vals, size, _w = hit
        out.append((hex(base + off), mn, bs))
        off += size
    return out


def static_checks():
    with open(FWA, "rb") as f:
        a = f.read()
    with open(FWB, "rb") as f:
        b = f.read()

    # B st=4 (0x12F84C..0x12F860): cmp #0xFF, send [DA81], st=5
    b_st4 = disasm_at(b, B_BASE, 0x12F84C, 12)
    rep.check("静态:B 0x12F84E cmp 校验和 0xFF", len(b_st4) >= 2 and b_st4[1][1] == "cmp", str(b_st4[:3]))
    rep.check("静态:B 0x12F854 dmovb #97 发 [DA81]",
              any(pc == "0x12f854" and mn == "dmovb" for pc, mn, _ in b_st4), str(b_st4))
    rep.check("静态:B 0x12F85E..60 置 st=5",
              any(pc == "0x12f860" and mn == "stb" for pc, mn, _ in b_st4), str(b_st4))

    # B st=5 (0x12F8BC..0x12F8D6): ~c7c, st=7, sub=3, dmovb #97
    b_st5 = disasm_at(b, B_BASE, 0x12F8BC, 12)
    rep.check("静态:B 0x12F8C2 eor 计算 ~c7c",
              any(pc == "0x12f8c2" and mn == "eor" for pc, mn, _ in b_st5), str(b_st5[:5]))
    rep.check("静态:B 0x12F8CE 置 st=7",
              any(pc == "0x12f8ce" and mn == "stb" for pc, mn, _ in b_st5), str(b_st5))
    rep.check("静态:B 0x12F8D6 dmovb #97 发 ~c7c",
              any(pc == "0x12f8d6" and mn == "dmovb" for pc, mn, _ in b_st5), str(b_st5))

    # B st=7 (0x12F952..0x12F964): 清 st=0, set_flg(3, 0x10)
    b_st7 = disasm_at(b, B_BASE, 0x12F952, 8)
    rep.check("静态:B 0x12F95A 清 st=0 并 0x12F964 int #0x40 set_flg(3,0x10)",
              any(pc == "0x12f95a" and mn == "stb" for pc, mn, _ in b_st7)
              and any(pc == "0x12f964" and mn == "int" for pc, mn, _ in b_st7), str(b_st7))

    # B 队列 0x12E674 (dequeue/re-queue) & 0x12E6F8 (enqueue, bit 0x40 pending re-send)
    b_dq = disasm_at(b, B_BASE, 0x12E69A, 20)
    rep.check("静态:B 0x12E674 检查队列项 bit0x80/0x40",
              any(pc == "0x12e69a" and mn == "btsth" for pc, mn, _ in b_dq)
              and any(pc == "0x12e6b0" and mn == "btsth" for pc, mn, _ in b_dq), str(b_dq[:14]))
    b_eq = disasm_at(b, B_BASE, 0x12E718, 18)
    rep.check("静态:B 0x12E6F8 已在队则置 0x40 重发标记",
              any(pc == "0x12e718" and mn == "btsth" for pc, mn, _ in b_eq)
              and any(pc == "0x12e740" and mn == "borh" for pc, mn, _ in b_eq), str(b_eq))

    # B 0x12E2EC..0x12E2FE: c7c = [DA84], sum = [DA83]
    b_cp = disasm_at(b, B_BASE, 0x12E2EC, 6)
    rep.check("静态:B 0x12E2F4 c7c=[DA84] / 0x12E2FE sum=[DA83]",
              any(pc == "0x12e2f4" and mn == "stb" for pc, mn, _ in b_cp)
              and any(pc == "0x12e2fe" and mn == "stb" for pc, mn, _ in b_cp), str(b_cp))

    # A 0x0AD316..0x0AD324 校验门 & 0x0AD386 关闭发送中断
    a_chk = disasm_at(a, A_BASE, 0x0AD316, 6)
    rep.check("静态:A 0x0AD316..0x0AD322 校验门 ==0xFF 跳过失败写",
              [mn for _, mn, _ in a_chk[:5]] == ["ldub", "ldi:8", "cmp", "beq", "ldi:20"], str(a_chk))
    a_end = disasm_at(a, A_BASE, 0x0AD384, 3)
    rep.check("静态:A 0x0AD386 收尾调用 0x0AD408(2,0)",
              len(a_end) >= 2 and a_end[1][1] == "call:d", str(a_end))

    # 数学恒等式：Clock 0 碰撞字节与 B 反码之和恒为 0xFF
    identities = {hex(x): (x + ((~x) & 0xFF)) & 0xFF for x in (0x00, 0x01, 0x07)}
    rep.check("静态:协议校验恒等式 cmd_b + (~cmd_b & 0xFF) == 0xFF",
              all(v == 0xFF for v in identities.values()), str(identities))
    rep.static_info("identities", identities)

    # 源码检查：D300_A_UART3_TX_ANY_RX 默认关闭开关已落地
    nikon_c = Path(REPO) / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
    src = nikon_c.read_text(encoding="utf-8", errors="ignore")
    rep.check("静态:nikon_d300.c 含默认关开关 D300_A_UART3_TX_ANY_RX",
              'd300_env_on("D300_A_UART3_TX_ANY_RX")' in src and "u->tx_any_rx || rx == 0x00u" in src,
              str(nikon_c))


def parse_reg_lines(lines):
    out = []
    for l in lines:
        m = re.search(
            r"pc=0x([0-9a-fA-F]+).*?r0=0x([0-9a-fA-F]+).*?r1=0x([0-9a-fA-F]+)"
            r".*?r4=0x([0-9a-fA-F]+).*?r8=0x([0-9a-fA-F]+).*?r11=0x([0-9a-fA-F]+)"
            r".*?r12=0x([0-9a-fA-F]+)",
            l,
        )
        if m:
            out.append({
                "pc": int(m.group(1), 16),
                "r0": int(m.group(2), 16),
                "r1": int(m.group(3), 16),
                "r4": int(m.group(4), 16),
                "r8": int(m.group(5), 16),
                "r11": int(m.group(6), 16),
                "r12": int(m.group(7), 16),
                "raw": l,
            })
    return out


def parse_watch_lines(lines):
    out = []
    for l in lines:
        m = re.search(
            r"step=(\d+)\s+addr=0x([0-9a-fA-F]+)\s+size=(\d+)\s+old=([0-9a-fA-F]+)\s+new=([0-9a-fA-F]+).*?pc=0x([0-9a-fA-F]+)",
            l,
        )
        if m:
            out.append({
                "step": int(m.group(1)),
                "addr": int(m.group(2), 16),
                "size": int(m.group(3)),
                "old": int(m.group(4), 16),
                "new": int(m.group(5), 16),
                "pc": int(m.group(6), 16),
            })
    return out


def run_spi_case(qemu, label, send_ff, tx_any_rx, reg_pc="0x0AD316"):
    td = tempfile.mkdtemp(prefix=f"d300_r50_{label}_")
    u1 = os.path.join(td, "u1.sock")
    u3 = os.path.join(td, "u3.sock")
    ctr = os.path.join(td, "ctr.sock")
    la = os.path.join(td, "a.log")
    lb = os.path.join(td, "b.log")
    wa = os.path.join(td, "wa.log")
    t0 = time.time()
    conn_a, conn_b = [None], [None]
    a_sent_00, stop = threading.Event(), threading.Event()
    b_tx_ev = threading.Event()
    lock = threading.Lock()
    b_miso_latch = [0x00]
    b_count = [0]
    phase = ["c01"]
    spi_xfers = []

    def serve_u1():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u1); srv.listen(1); srv.settimeout(10.0)
        try:
            c, _ = srv.accept(); time.sleep(1.0)
            for _ in range(7):
                if stop.is_set():
                    break
                try:
                    c.sendall(b"\x55\x57")
                except OSError:
                    break
                time.sleep(0.2)
            while not stop.is_set():
                time.sleep(0.1)
            c.close()
        except OSError:
            pass
        finally:
            srv.close()

    def serve_u3():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u3); srv.listen(1); srv.settimeout(10.0)
        try:
            c, _ = srv.accept(); conn_a[0] = c; c.settimeout(0.05)
            while not stop.is_set():
                try:
                    data = c.recv(256)
                    if not data:
                        break
                    for byte in data:
                        if byte == 0x00:
                            a_sent_00.set()
                        if phase[0] != "spi":
                            if conn_b[0]:
                                try:
                                    conn_b[0].sendall(bytes([byte]))
                                except OSError:
                                    pass
                        else:
                            with lock:
                                miso = b_miso_latch[0]
                            b_tx_ev.clear()
                            if conn_b[0]:
                                try:
                                    conn_b[0].sendall(bytes([byte]))
                                except OSError:
                                    pass
                            b_tx_ev.wait(timeout=0.05)
                            with lock:
                                next_miso = b_miso_latch[0]
                            spi_xfers.append({
                                "t": round(time.time() - t0, 3),
                                "mosi": byte,
                                "miso": miso,
                                "next": next_miso,
                            })
                            try:
                                c.sendall(bytes([miso]))
                            except OSError:
                                pass
                except socket.timeout:
                    continue
                except OSError:
                    break
        finally:
            if conn_a[0]:
                try:
                    conn_a[0].close()
                except OSError:
                    pass
            srv.close()

    def serve_ctr():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(ctr); srv.listen(1); srv.settimeout(10.0)
        try:
            c, _ = srv.accept(); conn_b[0] = c; c.settimeout(0.05)
            while not stop.is_set():
                try:
                    data = c.recv(256)
                    if not data:
                        break
                    for byte in data:
                        if not a_sent_00.is_set():
                            a_sent_00.wait(timeout=4.0)
                        with lock:
                            b_count[0] += 1
                            n = b_count[0]
                        if phase[0] != "spi":
                            if conn_a[0]:
                                try:
                                    conn_a[0].sendall(bytes([byte]))
                                except OSError:
                                    pass
                            if n == 1:
                                time.sleep(0.05)
                            if n == 8:
                                if send_ff:
                                    time.sleep(0.05)
                                    try:
                                        c.sendall(b"\xff")
                                    except OSError:
                                        pass
                                with lock:
                                    b_miso_latch[0] = 0x00
                                    phase[0] = "spi"
                        else:
                            with lock:
                                b_miso_latch[0] = byte
                            b_tx_ev.set()
                except socket.timeout:
                    continue
                except OSError:
                    break
        finally:
            if conn_b[0]:
                try:
                    conn_b[0].close()
                except OSError:
                    pass
            srv.close()

    for fn in (serve_u1, serve_u3, serve_ctr):
        threading.Thread(target=fn, daemon=True).start()
    time.sleep(0.1)

    env_a = os.environ.copy()
    env_a.update(dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B", D300_TIMER_MS="2",
        D300_A_DISPATCH="1", D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=u1,
        D300_A_UART3="1", D300_A_UART3_IRQ="1", D300_A_UART3_TX_IRQ="1",
        D300_A_UART3_TX_ANY_RX="1" if tx_any_rx else "0",
        D300_A_UART3_SOCK=u3,
        D300_A_D592="1", D300_A_AF="1", D300_A_XFER524="1", D300_A_XFER534="1",
        D300_A_RLT50="1", D300_A_RLT50_DELAY_US="500000", D300_A_RLT50_LOG="0",
        D300_A_TICK2="1", D300_TIMER2_VEC="0x13", D300_TIMER2_LVL="0x10",
        D300_TIMER2_MS="2400", D300_TIMER2_MAX="6",
        D300_WATCH="0x41A56,0x41A5B,0x41844,0x41848,0x4184A,0x4184C,0x41A63",
        D300_WATCH_LOG=wa,
    ))
    env_b = os.environ.copy()
    env_b.update(dict(
        D300_DISPATCH="1", D300_EVT="1", D300_DONE="1",
        D300_CTR5C_SOCK=ctr, D300_CTR5C_BYTE_MODE="1",
        D300_CTR5C_IRQ_VEC="0x1b", D300_CTR5C_VEC20="1",
        D300_CTR5C_VEC20_LVL="0x08", D300_CTR5C_TX_IRQ="1", D300_FW_DEV="1",
    ))

    pa = subprocess.Popen(
        [qemu, "-M", "d300-a", "-bios", FWA, "-display", "none", "-serial", "none",
         "-D", la, "-d", "unimp",
         "-global", f"fr-cpu.reglog-on-pc={reg_pc}",
         "-global", "fr-cpu.reglog-max=16"],
        env=env_a, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)
    pb = None
    err = None
    try:
        time.sleep(2.45)
        pb = subprocess.Popen(
            [qemu, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
             "-D", lb, "-d", "unimp"],
            env=env_b, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        time.sleep(RUNTIME_AFTER_B)
    except Exception as exc:  # noqa: BLE001
        err = f"运行异常: {exc}"
    finally:
        stop.set()
        for p in (pa, pb):
            if p:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except Exception:  # noqa: BLE001
                    p.kill()

    regs, watch, b_ipc = [], [], []
    if os.path.exists(la):
        with open(la, errors="ignore") as f:
            regs = parse_reg_lines([l.strip() for l in f if "FR: REG" in l])
    if os.path.exists(wa):
        with open(wa, errors="ignore") as f:
            watch = parse_watch_lines([l.strip() for l in f if l.startswith("W ")])
    if os.path.exists(lb):
        with open(lb, errors="ignore") as f:
            b_ipc = [l.strip() for l in f if "IPC TX byte" in l or "IPC RX byte" in l]
    shutil.rmtree(td, ignore_errors=True)

    fail_writes = [w for w in watch if w["addr"] == 0x41A56 and w["pc"] == 0x0AD322]
    b_st7_lines = [l for l in b_ipc if "st=0x07" in l and "val=0xfe" in l]
    # 找出最后一个完整 11 时钟 cmd02 窗口（pure 模式下第 1 次会因 B 停在 st=0x0d 失败并自然重试）
    mosi_seq = [x["mosi"] for x in spi_xfers]
    c02_windows = []
    for i in range(len(mosi_seq) - len(CMD02_MOSI) + 1):
        if mosi_seq[i:i + len(CMD02_MOSI)] == CMD02_MOSI:
            c02_windows.append(i)
    c02_idx = c02_windows[-1] if c02_windows else None
    c02_win = spi_xfers[c02_idx:c02_idx + len(CMD02_MOSI)] if c02_idx is not None else []
    retries_after = (
        sum(1 for x in spi_xfers[c02_idx + len(CMD02_MOSI):] if x["mosi"] == 0x02)
        if c02_idx is not None else -1
    )
    return {
        "label": label,
        "send_ff": send_ff,
        "tx_any_rx": tx_any_rx,
        "error": err,
        "spi_xfers": spi_xfers,
        "c02_attempts": len(c02_windows),
        "c02_idx": c02_idx,
        "c02_win": c02_win,
        "retries_after_c02": retries_after,
        "regs": regs,
        "fail_writes_0ad322": fail_writes,
        "b_st7_fe": b_st7_lines,
        "b_ipc_count": len(b_ipc),
    }


def main():
    qemu = find_qemu()
    if not qemu:
        print("ERROR: 找不到 qemu-system-fr", file=sys.stderr)
        return 2
    if not (os.path.isfile(FWA) and os.path.isfile(FWB)):
        print("ERROR: 缺少 A3000111.bin 或 B3000111.bin", file=sys.stderr)
        return 2

    static_checks()

    c_ff = run_spi_case(qemu, "spi_duplex_ff", send_ff=True, tx_any_rx=True)
    c_pure = run_spi_case(qemu, "spi_duplex_pure", send_ff=False, tx_any_rx=True)
    c_neg = run_spi_case(qemu, "neg_no_any_rx", send_ff=True, tx_any_rx=False)

    for c in (c_ff, c_pure):
        lbl = c["label"]
        rep.dynamic[lbl] = c
        rep.check(f"{lbl}: QEMU 双机运行无错误", c["error"] is None, str(c["error"]))
        rep.check(f"{lbl}: 捕获完整 11 时钟 cmd02 窗口", c["c02_idx"] is not None,
                  f"c02_idx={c['c02_idx']} xfers={len(c['spi_xfers'])}")
        if c["c02_win"]:
            miso = [x["miso"] for x in c["c02_win"]]
            rep.check(f"{lbl}: Clock 0 MISO=0x01 (碰撞字节)", miso[0] == 0x01, str([hex(v) for v in miso]))
            rep.check(f"{lbl}: Clock 1..9 MISO=00×9 (含 resp_len=00)",
                      miso[1:10] == [0x00] * 9, str([hex(v) for v in miso]))
            rep.check(f"{lbl}: Clock 10 MISO=0xFE (~0x01)", miso[10] == 0xFE, str([hex(v) for v in miso]))
        rep.check(f"{lbl}: A 命中 0x0AD316 校验门", len(c["regs"]) >= 1, f"hits={len(c['regs'])}")
        if c["regs"]:
            r = c["regs"][-1]
            rep.check(f"{lbl}: 0x0AD316 r0==0xFF (0x01+0xFE)", r["r0"] == 0xFF, hex(r["r0"]))
            rep.check(f"{lbl}: 0x0AD316 r1==0x0A (count=10)", r["r1"] == 0x0A, hex(r["r1"]))
            rep.check(f"{lbl}: 0x0AD316 r4==0xFE (原始末字节)", r["r4"] == 0xFE, hex(r["r4"]))
            rep.check(f"{lbl}: 0x0AD316 r11==0x41848 / r12==0x41844",
                      r["r11"] == 0x41848 and r["r12"] == 0x41844, f"r11={hex(r['r11'])} r12={hex(r['r12'])}")
        if c["send_ff"]:
            rep.check(f"{lbl}: 0x0AD322 校验失败写为 0", len(c["fail_writes_0ad322"]) == 0,
                      str(c["fail_writes_0ad322"]))
        else:
            rep.check(f"{lbl}: 首次碰撞重试后第 2 次自然通过（0x0AD322<=1）",
                      len(c["fail_writes_0ad322"]) <= 1 and c["c02_attempts"] >= 2,
                      f"attempts={c['c02_attempts']} fail_writes={len(c['fail_writes_0ad322'])}")
        rep.check(f"{lbl}: cmd02 通过后无 0x02 重试", c["retries_after_c02"] == 0,
                  f"retries={c['retries_after_c02']}")
        rep.check(f"{lbl}: B 进入 st=0x07 发送 0xFE", len(c["b_st7_fe"]) >= 1,
                  f"st7_hits={len(c['b_st7_fe'])}")
        rep.info(lbl, f"attempts={c['c02_attempts']} spi_xfers={len(c['spi_xfers'])} retries_after={c['retries_after_c02']} st7={len(c['b_st7_fe'])}")

    rep.dynamic["neg_no_any_rx"] = c_neg
    rep.check("neg_no_any_rx: QEMU 双机运行无错误", c_neg["error"] is None, str(c_neg["error"]))
    rep.check("neg_no_any_rx: 关闭 TX_ANY_RX 时无法完成 11 时钟 cmd02",
              c_neg["c02_idx"] is None, f"c02_idx={c_neg['c02_idx']}")
    rep.check("neg_no_any_rx: 关闭 TX_ANY_RX 时 0x0AD316 0 命中",
              len(c_neg["regs"]) == 0, f"hits={len(c_neg['regs'])}")
    rep.info("neg_no_any_rx", f"xfers={len(c_neg['spi_xfers'])} reg_hits={len(c_neg['regs'])}")

    ART_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "round": "R50",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    for name, ok, detail in rep.checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}  {detail}")
    print(f"\nR50 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL / {len(rep.infos)} INFO")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
