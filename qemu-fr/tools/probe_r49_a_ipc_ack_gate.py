#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r49_a_ipc_ack_gate.py — Round 49: A 侧 cmd 0x02 应答接收链与校验门动态复核。

背景：Round 48 已闭合 B 侧对 cmd02 的响应 `00 x9 FE`（`c7c=0x01`、`~c7c=0xFE`）。
交接文档 §21–26 认为 A 收到 FE 后在 `0x0AD31A` 比较 `FE != 0xFF` 并走 `0x0AD322`
置 `0x41A56 |= 0x09`，随后 2.5s 重试。本轮用静态反汇编 + 4 例双机 QEMU 对照复核：

  1. 静态：A UART3 RX ISR `0x0AD28E..` 的校验链、`0x0ACFEA` 参数初始化、
     RLT50 回调 `0x0AD442 borl #0xC`。
  2. 自然双机（`natural`）：B 回 9×00+FE 后，A 是否命中 `0x0AD316/0x0AD322`？
  3. 桥接替换（`subst_ff`）：仅把 B→A 的 FE 改 FF，是否改变 A 行为？
  4. 合成失败帧（`synth_fe`）：把 B 的末字节 FE 改为 00 并追加 FE（11 字节），
     使 `[0x41848]` 保持 2、长度门目标=10，观察 0x0AD316 命中 sum=0xFE →
     `0x0AD322` 置位失败与 2.5s 重试。
  5. 合成通过帧（`synth_ff`）：把 B 的末字节 FE 改为 00 并追加 FF（11 字节），
     在同样的长度门下命中 0x0AD316 sum=0xFF，验证校验通过后 A 的后续行为。

  注：早先曾尝试补 255/256 个 0x00 把计数顶到 0x108/0x109，但接收缓冲
  `0x41952 + count` 在 count≥0x104 时已写进 `0x41A56`（计数 0x109 写进
  `0x41A5B` 状态字节），会污染 flag/state；该反事实已废弃，改用上述 11 字节
  合成帧，避免越界污染。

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
ART_DIR = Path(REPO) / "results" / "analysis" / "artifacts" / "r49_a_ipc_ack_gate"
JSON_OUT = ART_DIR / "r49_a_ipc_ack_gate.json"

# A 侧关键地址
INIT_41848 = 0x0ACFEA
INIT_LDI_41848 = 0x0ACFEE
INIT_LDI_2 = 0x0ACFEE + 4
INIT_STH_2 = 0x0ACFF4
RX_ISR = 0x0AD28E
LD_R9_4184C = 0x0AD294
LD_R10_41A63 = 0x0AD298
LD_R8_4184A = 0x0AD29C
LD_R11_41848 = 0x0AD2B4
LD_R12_41844 = 0x0AD2DC
ACC_STATE1 = 0x0AD2DA
EQ_BRANCH = 0x0AD2E8
ADD_4184C = 0x0AD2EC
ADD_41848 = 0x0AD2F2
LEN_GATE = 0x0AD304
CHKSUM_CMP = 0x0AD316
CHKSUM_LDI_FF = 0x0AD318
CHKSUM_CMP2 = 0x0AD31A
CHKSUM_BEQ = 0x0AD31C
FAIL_LDI_41A56 = 0x0AD31E
FAIL_BORL_9 = 0x0AD322
RLT50_CB = 0x0AD430
RLT50_BORL_C = 0x0AD442

CMD02_FRAME = bytes([0x02, 0x06, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0xE5, 0x00])
RUNTIME_AFTER_B = 11.8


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


def recv_until(c, nbytes, timeout):
    buf = bytearray()
    end = time.time() + timeout
    while len(buf) < nbytes and time.time() < end:
        try:
            d = c.recv(nbytes - len(buf))
            if not d:
                break
            buf.extend(d)
        except socket.timeout:
            continue
    return bytes(buf)


def run_case(qemu, mode, reg_pc):
    """启动 A/B 双机，桥接 UART1/UART3/CTR；返回事件、watch、reglog。"""
    td = tempfile.mkdtemp(prefix="d300_r49_")
    u1 = os.path.join(td, "u1.sock")
    u3 = os.path.join(td, "u3.sock")
    ctr = os.path.join(td, "ctr.sock")
    la = os.path.join(td, "a.log")
    lb = os.path.join(td, "b.log")
    wa = os.path.join(td, "a.watch")
    t0 = time.time()
    conn_a = [None]
    conn_b = [None]
    a_sent_00 = threading.Event()
    cmd02_seen = threading.Event()
    stop = threading.Event()
    events = []
    subst = [0]

    def ev(tag, data):
        if data:
            events.append([round(time.time() - t0, 3), tag,
                           bytes(data).hex(" ") if isinstance(data, (bytes, bytearray)) else str(data)])

    def serve_u1():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u1)
        srv.listen(1)
        srv.settimeout(10.0)
        try:
            c, _ = srv.accept()
            time.sleep(1.0)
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
        finally:
            srv.close()

    def serve_u3():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u3)
        srv.listen(1)
        srv.settimeout(10.0)
        try:
            c, _ = srv.accept()
            conn_a[0] = c
            c.settimeout(0.05)
            while not stop.is_set():
                try:
                    data = c.recv(256)
                    if not data:
                        break
                    ev("A->B", data)
                    if b"\x00" in data:
                        a_sent_00.set()
                    if b"\xe5" in data:
                        cmd02_seen.set()
                    if conn_b[0]:
                        try:
                            conn_b[0].sendall(data)
                        except OSError:
                            pass
                except socket.timeout:
                    pass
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
        srv.bind(ctr)
        srv.listen(1)
        srv.settimeout(10.0)
        try:
            c, _ = srv.accept()
            conn_b[0] = c
            c.settimeout(0.05)
            n = 0
            while not stop.is_set():
                try:
                    data = c.recv(256)
                    if not data:
                        break
                    ev("B->A(raw)", data)
                    for byte in data:
                        if not a_sent_00.is_set():
                            a_sent_00.wait(timeout=4.0)
                        out = byte
                        synth = ("synth" in mode) and byte == 0xFE and cmd02_seen.is_set()
                        if synth:
                            out = 0x00
                            subst[0] += 1
                            ev("SYNTH", "FE->00+extra")
                        elif ("subst_ff" in mode) and byte == 0xFE and cmd02_seen.is_set():
                            out = 0xFF
                            subst[0] += 1
                            ev("SUBST", "FE->FF")
                        if conn_a[0]:
                            try:
                                conn_a[0].sendall(bytes([out]))
                            except OSError:
                                pass
                        if synth and conn_a[0]:
                            time.sleep(0.02)
                            extra = 0xFF if ("synth_ff" in mode) else 0xFE
                            try:
                                conn_a[0].sendall(bytes([extra]))
                            except OSError:
                                pass
                            ev("SYNTH_EXTRA", "%02x" % extra)
                        n += 1
                        if n == 1:
                            time.sleep(0.05)
                except socket.timeout:
                    pass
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
        D300_A_UART3="1", D300_A_UART3_IRQ="1", D300_A_UART3_TX_IRQ="1", D300_A_UART3_SOCK=u3,
        D300_A_D592="1", D300_A_AF="1", D300_A_XFER524="1", D300_A_XFER534="1",
        D300_A_RLT50="1", D300_A_RLT50_DELAY_US="500000", D300_A_RLT50_LOG="0",
        D300_A_TICK2="1", D300_TIMER2_VEC="0x13", D300_TIMER2_LVL="0x10",
        D300_TIMER2_MS="2400", D300_TIMER2_MAX="6",
        D300_WATCH="0x41A56,0x41A57,0x41A5B,0x41844,0x41848,0x4184A,0x4184C,0x41A63",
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
         "-D", la, "-d", "unimp", "-global", "fr-cpu.reglog-on-pc=%s" % reg_pc,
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
        err = "运行异常: %s" % exc
    finally:
        stop.set()
        for p in (pa, pb):
            if p:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except Exception:  # noqa: BLE001
                    p.kill()
    reg_lines = []
    watch_lines = []
    try:
        with open(la, errors="ignore") as f:
            reg_lines = [l.strip() for l in f if "FR: REG" in l]
    except OSError as exc:
        err = "读取 A 日志失败: %s" % exc
    try:
        with open(wa, errors="ignore") as f:
            watch_lines = [l.strip() for l in f if l.startswith("W ")]
    except OSError as exc:
        err = "读取 watch 日志失败: %s" % exc
    shutil.rmtree(td, ignore_errors=True)
    return {"events": events, "reg_lines": reg_lines, "watch_lines": watch_lines,
            "subst": subst[0], "reg_pc": reg_pc, "error": err}


re_reg = re.compile(
    r"FR: REG pc=0x([0-9a-f]+) .*? r0=0x([0-9a-f]+).*? r8=0x([0-9a-f]+)"
    r".*? r10=0x([0-9a-f]+).*? r11=0x([0-9a-f]+).*? r12=0x([0-9a-f]+)"
    r".*?第 (\d+) 次 steps=(\d+)")
re_w = re.compile(
    r"W step=(\d+) addr=0x([0-9a-f]+) size=(\d+) old=([0-9a-f]+) "
    r"new=([0-9a-f]+).*?pc=0x([0-9A-F]+)")


def parse_regs(lines):
    out = []
    for line in lines:
        m = re_reg.search(line)
        if m:
            out.append({
                "pc": int(m.group(1), 16), "r0": int(m.group(2), 16),
                "r8": int(m.group(3), 16), "r10": int(m.group(4), 16),
                "r11": int(m.group(5), 16), "r12": int(m.group(6), 16),
                "n": int(m.group(7)), "steps": int(m.group(8)),
            })
    return out


def parse_watch(lines):
    out = []
    for line in lines:
        m = re_w.search(line)
        if m:
            out.append({
                "step": int(m.group(1)), "addr": int(m.group(2), 16),
                "size": int(m.group(3)), "old": int(m.group(4), 16),
                "new": int(m.group(5), 16), "pc": int(m.group(6), 16),
            })
    return out


def static_checks(A, TABLE):
    def dec(pc):
        off = pc - A_BASE
        if off < 0 or off >= len(A):
            return None
        return TABLE.decode(A, off)

    def mn(pc):
        d = dec(pc)
        return d[0] if d else None

    d = dec(INIT_LDI_41848)
    rep.check("静态:0x0ACFEE ldi:20 #0x41848,r12",
              d is not None and d[0] == "ldi:20" and d[2].get("i20") == 0x41848 and
              d[2].get("ri") == 12,
              repr(d[:2]) if d else "decode failed")
    d = dec(INIT_LDI_2)
    rep.check("静态:0x0ACFF2 ldi:8 #0x2,r0",
              d is not None and d[0] == "ldi:8" and d[2].get("i8") == 2 and d[2].get("ri") == 0,
              repr(d[:2]) if d else "decode failed")
    rep.check("静态:0x0ACFF4 sth 写 [0x41848]=2",
              mn(INIT_STH_2) == "sth", mn(INIT_STH_2))

    rep.check("静态:RX ISR 0x0AD28E 入口",
              mn(RX_ISR) == "stm1", mn(RX_ISR))
    d = dec(LD_R9_4184C)
    rep.check("静态:0x0AD294 r9<-0x4184C",
              d is not None and d[0] == "ldi:20" and d[2].get("i20") == 0x4184C,
              repr(d[:2]) if d else "decode failed")
    d = dec(LD_R10_41A63)
    rep.check("静态:0x0AD298 r10<-0x41A63",
              d is not None and d[0] == "ldi:20" and d[2].get("i20") == 0x41A63,
              repr(d[:2]) if d else "decode failed")
    d = dec(LD_R8_4184A)
    rep.check("静态:0x0AD29C r8<-0x4184A",
              d is not None and d[0] == "ldi:20" and d[2].get("i20") == 0x4184A,
              repr(d[:2]) if d else "decode failed")
    d = dec(LD_R11_41848)
    rep.check("静态:0x0AD2B4 r11<-0x41848",
              d is not None and d[0] == "ldi:20" and d[2].get("i20") == 0x41848,
              repr(d[:2]) if d else "decode failed")
    d = dec(LD_R12_41844)
    rep.check("静态:0x0AD2DC r12<-0x41844",
              d is not None and d[0] == "ldi:20" and d[2].get("i20") == 0x41844,
              repr(d[:2]) if d else "decode failed")

    seq_eq = [("0x0AD2E4", 0x0AD2E4, "lduh"), ("0x0AD2E6", 0x0AD2E6, "lduh"),
              ("0x0AD2E8", 0x0AD2E8, "cmp"), ("0x0AD2EA", 0x0AD2EA, "bne"),
              ("0x0AD2EC", ADD_4184C, "lduh"), ("0x0AD2EE", 0x0AD2EE, "add"),
              ("0x0AD2F0", 0x0AD2F0, "sth"), ("0x0AD2F2", ADD_41848, "lduh"),
              ("0x0AD2F4", 0x0AD2F4, "add"), ("0x0AD2F6", 0x0AD2F6, "sth")]
    ok_eq = all(mn(pc) == want for _, pc, want in seq_eq)
    rep.check("静态:0x0AD2E4..0x0AD2F6 在 count==len 时把末字节同时加到 0x4184C 与 0x41848",
              ok_eq, [(hex(pc), mn(pc)) for _, pc, _ in seq_eq])
    d = dec(0x0AD2F0)
    rep.check("静态:0x0AD2F0 sth r9,r0 (0x4184C += byte)",
              d is not None and d[0] == "sth" and d[2].get("rj") == 9 and d[2].get("ri") == 0,
              repr(d[:2]) if d else "decode failed")
    d = dec(0x0AD2F6)
    rep.check("静态:0x0AD2F6 sth r11,r0 (0x41848 += byte)",
              d is not None and d[0] == "sth" and d[2].get("rj") == 11 and d[2].get("ri") == 0,
              repr(d[:2]) if d else "decode failed")

    seq_gate = [(LEN_GATE, "ldi:20"), (0x0AD308, "lduh"), (0x0AD30A, "lduh"),
                (0x0AD30C, "add"), (0x0AD30E, "lduh"), (0x0AD310, "add2"),
                (0x0AD312, "cmp"), (0x0AD314, "bne"),
                (CHKSUM_CMP, "ldub"), (CHKSUM_LDI_FF, "ldi:8"), (CHKSUM_CMP2, "cmp"),
                (CHKSUM_BEQ, "beq"), (FAIL_LDI_41A56, "ldi:20"), (FAIL_BORL_9, "borl"),
                (0x0AD324, "bra")]
    ok_gate = all(mn(pc) == want for pc, want in seq_gate)
    rep.check("静态:0x0AD304..0x0AD324 长度门/校验比较/失败置位链指令序列",
              ok_gate, [(hex(pc), mn(pc)) for pc, _ in seq_gate])

    d = dec(LEN_GATE)
    rep.check("静态:0x0AD304 取 len=[0x41844]",
              d is not None and d[0] == "ldi:20" and d[2].get("i20") == 0x41844,
              repr(d[:2]) if d else "decode failed")
    d = dec(0x0AD30A)
    rep.check("静态:0x0AD30A lduh r11,r1 取 [0x41848]",
              d is not None and d[0] == "lduh" and d[2].get("rj") == 11 and d[2].get("ri") == 1,
              repr(d[:2]) if d else "decode failed")
    d = dec(0x0AD30E)
    rep.check("静态:0x0AD30E lduh r8,r1 取 count=[0x4184A]",
              d is not None and d[0] == "lduh" and d[2].get("rj") == 8 and d[2].get("ri") == 1,
              repr(d[:2]) if d else "decode failed")
    d = dec(0x0AD310)
    rep.check("静态:0x0AD310 add2 #-1,r0 (len + [0x41848] - 1)",
              d is not None and d[0] == "add2" and d[2].get("m4") == 15 and d[2].get("ri") == 0,
              repr(d[:2]) if d else "decode failed")
    d = dec(CHKSUM_LDI_FF)
    rep.check("静态:0x0AD318 ldi:8 #0xFF,r1 为校验比较常数",
              d is not None and d[0] == "ldi:8" and d[2].get("i8") == 0xFF and d[2].get("ri") == 1,
              repr(d[:2]) if d else "decode failed")
    d = dec(FAIL_BORL_9)
    rep.check("静态:0x0AD322 borl #0x9,r10 (r10=0x41A56) 失败置位",
              d is not None and d[0] == "borl" and d[2].get("u4") == 9 and d[2].get("ri") == 10,
              repr(d[:2]) if d else "decode failed")
    d = dec(RLT50_BORL_C)
    rep.check("静态:0x0AD442 在 RLT50 回调置位 0x41A56 |= 0x0C",
              d is not None and d[0] == "borl" and d[2].get("u4") == 12 and d[2].get("ri") == 8,
              repr(d[:2]) if d else "decode failed")
    rep.static_info("key_addresses", {
        "init_41848": "0x%X" % INIT_LDI_41848,
        "len_gate": "0x%X" % LEN_GATE,
        "chksum_cmp": "0x%X" % CHKSUM_CMP,
        "fail_borl": "0x%X" % FAIL_BORL_9,
        "rlt50_borl": "0x%X" % RLT50_BORL_C,
    })


def event_bytes(events, tag):
    return b"".join(bytes.fromhex(e[2]) for e in events if e[1] == tag and e[2])


def count_before_step(watch, step):
    hi = lo = 0
    for w in sorted(watch, key=lambda x: x["step"]):
        if step is not None and w["step"] >= step:
            break
        if w["addr"] == 0x4184A:
            hi = w["new"]
        elif w["addr"] == 0x4184B:
            lo = w["new"]
    return (hi << 8) | lo


def dynamic_checks(qemu):
    cases = [
        ("natural", "0x0AD316"),
        ("subst_ff", "0x0AD322"),
        ("synth_fe", "0x0AD316"),
        ("synth_ff", "0x0AD316"),
    ]
    for mode, reg_pc in cases:
        res = run_case(qemu, mode, reg_pc)
        regs = parse_regs(res["reg_lines"])
        watch = parse_watch(res["watch_lines"])
        events = res["events"]
        a_bytes = event_bytes(events, "A->B")
        fail_writes = [w for w in watch if w["addr"] == 0x41A56 and w["pc"] == FAIL_BORL_9
                       and w["new"] == (w["old"] | 0x9)]
        fail_29 = [w for w in watch if w["addr"] == 0x41A56 and w["pc"] == FAIL_BORL_9
                   and w["new"] == 0x29]
        rlt_c = [w for w in watch if w["addr"] == 0x41A56 and w["pc"] == RLT50_BORL_C
                 and w["new"] == (w["old"] | 0xC)]
        first_fe_idx = None
        for i, e in enumerate(events):
            if e[1] == "B->A(raw)" and "fe" in e[2].split():
                first_fe_idx = i
                break
            if e[1] in ("SUBST", "SYNTH"):
                first_fe_idx = i
                break
        first_fe_t = events[first_fe_idx][0] if first_fe_idx is not None else None
        a_retry02 = []
        if first_fe_t is not None:
            a_retry02 = [e for e in events if e[1] == "A->B" and e[2] == "02"
                         and e[0] > first_fe_t]
        synth_ends = [i for i, e in enumerate(events) if e[1] == "SYNTH_EXTRA"]
        last_synth_idx = synth_ends[-1] if synth_ends else None
        after_last_synth_a = []
        after_last_synth_b = bytearray()
        if last_synth_idx is not None:
            after_last_synth_a = [e for e in events[last_synth_idx + 1:] if e[1] == "A->B"]
            for e in events[last_synth_idx + 1:]:
                if e[1] == "B->A(raw)" and e[2]:
                    after_last_synth_b.extend(bytes.fromhex(e[2]))
        gate_step = regs[0]["steps"] if regs else None
        count_at_gate = count_before_step(watch, gate_step)
        w_41848_bump = [w for w in watch if w["addr"] == 0x41848 and
                        w["pc"] in (0x0AD2F2, 0x0AD2F6) and
                        w["old"] == 0x00 and w["new"] == 0x01 and
                        (gate_step is None or w["step"] < gate_step)]
        summary = {
            "mode": mode, "reg_pc": reg_pc, "error": res["error"],
            "event_count": len(events), "subst": res["subst"],
            "first_fe_t": first_fe_t,
            "a_retry02_after_fe": len(a_retry02),
            "synth_extra_events": len(synth_ends),
            "count_at_gate": count_at_gate,
            "regs": regs,
            "fail_writes_41a56": fail_writes,
            "rlt50_borl_c_writes": rlt_c,
            "events": events,
            "watch_41a56": [w for w in watch if w["addr"] == 0x41A56],
            "watch_key": [w for w in watch if (0x41844 <= w["addr"] <= 0x4184D) or
                          w["addr"] in (0x41A56, 0x41A63)],
        }
        rep.dynamic[mode] = summary

        rep.check("%s: QEMU 双机运行无错误" % mode, res["error"] is None,
                  str(res["error"]))
        rep.check("%s: A→B 字节流包含完整 cmd02 帧 02 06 01 11 00 00 00 00 e5 00" % mode,
                  CMD02_FRAME in a_bytes,
                  "a_len=%d has_e5=%s cmd02_frame=%s" % (
                      len(a_bytes), b"\xe5" in a_bytes, CMD02_FRAME in a_bytes))
        rep.check("%s: 观察到 B 的最终响应字节 0xFE" % mode,
                  first_fe_idx is not None, "first_fe_idx=%s" % first_fe_idx)

        if mode == "natural":
            w_41848 = [w for w in watch if w["addr"] == 0x41848 and
                       w["old"] == 0x00 and w["new"] == 0x01 and
                       w["pc"] in (0x0AD2F2, 0x0AD2F6)]
            w_41849 = [w for w in watch if w["addr"] == 0x41849 and
                       w["old"] == 0x02 and w["new"] == 0x00 and
                       w["pc"] in (0x0AD2F2, 0x0AD2F6)]
            w_sum_fe = [w for w in watch if w["addr"] == 0x41A63 and
                        w["old"] == 0x00 and w["new"] == 0xFE and
                        w["pc"] == 0x0AD2E2]
            rep.check("natural: watch 0x41A63 0x00→0xFE @0x0AD2E2（FE 已计入累加和）",
                      len(w_sum_fe) >= 1, "sum_fe=%s" % w_sum_fe[:2])
            rep.check("natural: watch 0x41848 16-bit 0x0002→0x0100 @0x0AD2F2/0x0AD2F6",
                      len(w_41848) >= 1 and len(w_41849) >= 1,
                      "low=%s high=%s" % (w_41848[:2], w_41849[:2]))
            rep.check("natural: 0x0AD316 校验比较 0 命中（自然 10 字节 FE 未进入校验门）",
                      len(regs) == 0, "hits=%d" % len(regs))
            rep.check("natural: 0x0AD322 失败置位 0 命中（0x41A56 无 |=0x09 写）",
                      len(fail_writes) == 0, "fail_writes=%s" % fail_writes)
            rep.check("natural: RLT50 回调 0x0AD442 写 0x41A56 |=0x0C 命中",
                      len(rlt_c) >= 1, "rlt_c=%s" % rlt_c[:2])
            rep.check("natural: FE 后 A 发送单字节 0x02 重试",
                      len(a_retry02) >= 1, "retry02=%s" % a_retry02[:3])
        elif mode == "subst_ff":
            rep.check("subst_ff: 桥接层确实把 FE 替换为 FF",
                      res["subst"] >= 1, "subst=%d" % res["subst"])
            rep.check("subst_ff: 仅 FE→FF 后 0x0AD322 仍 0 命中",
                      len(regs) == 0, "hits=%d" % len(regs))
            rep.check("subst_ff: 0x41A56 无 0x29 失败写",
                      len(fail_29) == 0, "fail_29=%s" % fail_29)
            rep.check("subst_ff: RLT50 回调 0x0AD442 仍写 0x41A56 |=0x0C",
                      len(rlt_c) >= 1, "rlt_c=%s" % rlt_c[:2])
            rep.check("subst_ff: FE→FF 后 A 仍发送单字节 0x02 重试",
                      len(a_retry02) >= 1, "retry02=%s" % a_retry02[:3])
        elif mode == "synth_fe":
            rep.check("synth_fe: 合成 11 字节末字节 FE，0x0AD316 命中且 r0=0xFE",
                      len(regs) >= 1 and any(r["r0"] == 0xFE for r in regs),
                      "hits=%d r0s=%s" % (len(regs), [hex(r["r0"]) for r in regs[:4]]))
            rep.check("synth_fe: 门限命中时计数=10 且 [0x41848] 未被末字节累加改写",
                      gate_step is not None and count_at_gate == 10 and
                      len(w_41848_bump) == 0,
                      "count=%s bump=%d" % (hex(count_at_gate), len(w_41848_bump)))
            rep.check("synth_fe: sum=0xFE 走 0x0AD322 失败分支，0x41A56 0x20→0x29",
                      len(fail_29) >= 1 and fail_29[0]["old"] == 0x20 and
                      fail_29[0]["new"] == 0x29 and fail_29[0]["pc"] == FAIL_BORL_9,
                      "fail_29=%s" % fail_29[:2])
            rep.check("synth_fe: 失败后 A 仍按定时器发送单字节 0x02",
                      len(a_retry02) >= 1, "retry02=%s" % a_retry02[:3])
        elif mode == "synth_ff":
            w_sum_ff = [w for w in watch if w["addr"] == 0x41A63 and
                        w["new"] == 0xFF and w["pc"] == 0x0AD2E2 and
                        (gate_step is None or w["step"] < gate_step)]
            rep.check("synth_ff: 合成 11 字节末字节 FF，0x0AD316 命中且 r0=0xFF",
                      len(regs) >= 1 and any(r["r0"] == 0xFF for r in regs),
                      "hits=%d r0s=%s" % (len(regs), [hex(r["r0"]) for r in regs[:4]]))
            rep.check("synth_ff: 门限命中时计数=10、[0x41848] 未被累加且 sum=0xFF",
                      gate_step is not None and count_at_gate == 10 and
                      len(w_41848_bump) == 0 and len(w_sum_ff) >= 1,
                      "count=%s bump=%d sum_ff=%d" % (
                          hex(count_at_gate), len(w_41848_bump), len(w_sum_ff)))
            rep.check("synth_ff: 校验 0xFF 通过，0x0AD322/0x29 失败写 0 命中",
                      len(fail_writes) == 0 and len(fail_29) == 0,
                      "fail_writes=%d fail_29=%d" % (len(fail_writes), len(fail_29)))
            rep.check("synth_ff: 合成帧后 A 发送 0x00 并收到 B 的 cmd01 载荷",
                      any(e[2] == "00" for e in after_last_synth_a) and
                      bytes([0x03, 0x31, 0x31, 0x31, 0x68, 0x00, 0x00]) in after_last_synth_b,
                      "after_a=%s after_b=%s" % (
                          [e[2] for e in after_last_synth_a[:4]], after_last_synth_b.hex(" ")))
        rep.info(mode, "events=%d regs=%d fail_writes=%d rlt_c=%d retry02=%d synth=%d count@gate=%s" % (
            len(events), len(regs), len(fail_writes), len(rlt_c),
            len(a_retry02), len(synth_ends), hex(count_at_gate)))


def main():
    try:
        from fr_emu import TABLE
    except (ImportError, OSError) as exc:
        print("ENV-ERR 解码器不可用: %s" % exc)
        return 2
    try:
        with open(FWA, "rb") as f:
            A = f.read()
    except OSError as exc:
        print("ENV-ERR 无法读取 A 固件: %s" % exc)
        return 2
    if len(A) < 0x60000:
        print("ENV-ERR A 固件长度不足: 0x%X" % len(A))
        return 2
    qemu = os.environ.get("QEMU_FR",
                          os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
    if not os.path.exists(qemu):
        print("ENV-ERR QEMU 不存在: %s" % qemu)
        return 2

    static_checks(A, TABLE)
    dynamic_checks(qemu)

    print("PASS=%d FAIL=%d INFO=%d STATIC=%d" % (
        rep.n_pass, rep.n_fail, len(rep.infos), len(rep.static)))
    for name, ok, detail in rep.checks:
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                               (" — " + str(detail)) if detail and not ok else ""))
    for topic, msg in rep.infos:
        print("  [INFO] %s: %s" % (topic, msg))
    ART_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "round": "R49",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": str(d)} for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    try:
        with open(JSON_OUT, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
            f.write("\n")
    except OSError as exc:
        print("ENV-ERR 写 JSON 失败: %s" % exc)
        return 2
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())