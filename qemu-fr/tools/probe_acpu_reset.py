#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_acpu_reset.py —— D300 A 段（-M d300-a）外设复位语义独立回归探针

    python3 -u qemu-fr/tools/probe_acpu_reset.py

验证周初 v9 新增 A-CPU 模型（D300_A_TICK / D300_A_UART*_IRQ / d300-a.ram
冷复位）在 monitor `system_reset` 后不会把复位前状态带进新固件：

场景 A（默认复位，D300_COLD_RESET 关闭）：
  - d300-a + A3000111.bin，D300_A_TICK=1（25ms、无限续拍），
    UART1/UART3 IRQ 打开并各挂一个 Unix socket 对端；
  - 运行到出现若干 FR-A-TICK 与 UART1 vec 0x23 / UART3 vec 0x24 IRQ，
    UART3 注入 4 字节帧并确认 4 次 IRQ 全部消费；
  - 暂停后 grep：A 段复位向量取自 A3000111.bin 的 TBR+0x3FC（0x000FC000）；
  - 写 d300-a.ram 哨兵（普通复位应保留）；
  - HMP `system_reset` 后断言：
      * PC 回到 0x000FC000（CPU 重新从复位向量开始）；
      * FR-A-TICK 复位日志出现一次、暂停期间没有旧 tick 泄漏；
      * UART1 寄存器全 0、UART3 恢复初始 SSR=0x02（TDRE）且寄存器清零；
      * UART 复位日志出现、pending/FIFO 状态清理；
      * RAM 哨兵保留、无 `D300: 冷复位清零` 日志（负对照）；
  - `cont` 后断言：
      * PC 离开复位向量（固件从头重新执行）；
      * tick 计数从 (#1) 重新开始并连续到 (#2)，日志量受控；
      * 再次注入 UART3 4 字节帧，新增至少 4 次 vec=0x24 IRQ；
      * UART1 重新初始化后再次收到 vec=0x23 IRQ（配置未被破坏）。

场景 B（D300_COLD_RESET=1 + D300_COLD_RESET_LOG=1）：
  - 写 d300-a.ram 哨兵并确认读写一致；
  - `system_reset` 后日志新增 `D300: 冷复位清零 N 块 RAM`（N>=2），
    哨兵清零（HMP 与 GDB 双读），PC 回到复位向量，cont 后重新执行。

退出码：0 全部 PASS；1 有 FAIL；2 缺少 QEMU 或固件。
每场景使用唯一 GDB 端口 / monitor socket / UART socket / 日志临时目录，
只管理本次启动的 QEMU 进程，结束时 terminate/kill 并清理临时目录。
"""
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

import probe_natural_fat32 as pnf   # noqa: E402
import probe_fw_update_full as pf   # noqa: E402

REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
FWA = os.environ.get("FWA", os.path.join(REPO, "data", "A3000111.bin"))

D300A_TBR = 0x000FFC00
D300A_ROM_BASE = 0x00080000
SENTINEL_ADDR = 0x00070000
SENTINEL_VAL_A = 0xA5A5C0DE
SENTINEL_VAL_B = 0x5A5AC0DE
UART1_BASE = 0x00080
UART3_BASE = 0x00090
UART3_FRAME = bytes([0x04, 0x00, 0x00, 0xFB])
TICK_VEC = "0x3f"
TICK_LVL = "1"
TICK_MS = "25"

PASSED = []
FAILED = []


def check(name, cond, detail=""):
    print("%s  %s%s" % ("PASS" if cond else "FAIL", name,
                        ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSED.append(name)
    else:
        FAILED.append((name, detail))
    return bool(cond)


def hx(v):
    return hex(v) if isinstance(v, int) else str(v)


def read_log(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def wait_log(path, pred, timeout):
    dl = time.time() + timeout
    txt = read_log(path)
    while time.time() < dl:
        txt = read_log(path)
        if pred(txt):
            return txt
        time.sleep(0.04)
    return read_log(path)


def count_lines(txt, sub):
    return sum(1 for ln in txt.splitlines() if sub in ln)


def tick_numbers(txt):
    return [int(m.group(1)) for m in
            re.finditer(r"FR-A-TICK: vec=0x3F lvl=1 \(#(\d+)\)", txt)]


def hmp_pc(hmp):
    txt = hmp.cmd("info registers")
    m = re.search(r"PC=([0-9a-fA-F]+)", txt)
    return int(m.group(1), 16) if m else None


def wait_pc(hmp, pred, timeout):
    dl = time.time() + timeout
    last = None
    while time.time() < dl:
        last = hmp_pc(hmp)
        if last is not None and pred(last):
            return last
        time.sleep(0.05)
    return last


def hmp_xp_bytes(hmp, addr, n):
    txt = hmp.cmd("xp /%dbx 0x%x" % (n, addr), wait=0.1)
    vals = []
    for line in txt.splitlines():
        m = re.match(r"\s*[0-9a-fA-F]{8,16}:\s*(.*)$", line)
        if m:
            vals.extend(int(x, 16) for x in
                        re.findall(r"0x([0-9a-fA-F]{2})\b", m.group(1)))
    return vals[:n]


def hmp_xp32(hmp, addr):
    txt = hmp.cmd("xp /1wx 0x%x" % addr, wait=0.1)
    vals = re.findall(r"0x([0-9a-fA-F]{8})\b", txt)
    if vals:
        return int(vals[-1], 16)
    m = re.search(r":\s*([0-9a-fA-F]{8})\b", txt)
    return int(m.group(1), 16) if m else None


def connect_hmp(sock, timeout=8.0):
    dl = time.time() + timeout
    while time.time() < dl:
        if os.path.exists(sock):
            try:
                h = pf.Hmp(sock)
                if hmp_pc(h) is not None:
                    return h
            except (OSError, AssertionError):
                pass
        time.sleep(0.05)
    raise AssertionError("monitor socket 未就绪: %s" % sock)


class UnixPeer:
    """QEMU UART 的 Unix socket 对端：记录 QEMU TX、可选自动应答、可主动注入。"""

    def __init__(self, path, reply_fn=None):
        self.path = path
        self.reply_fn = reply_fn
        self.tx = bytearray()
        self._conn = None
        self._lock = threading.Lock()
        self._stop = False
        self._connected = threading.Event()
        try:
            os.unlink(path)
        except OSError:
            pass
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(path)
        self._srv.listen(2)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        try:
            self._srv.settimeout(3.0)
            conn, _ = self._srv.accept()
        except OSError:
            return
        with self._lock:
            self._conn = conn
        self._connected.set()
        buf = bytearray()
        conn.settimeout(0.05)
        while not self._stop:
            try:
                d = conn.recv(256)
            except socket.timeout:
                continue
            except OSError:
                break
            if not d:
                break
            with self._lock:
                self.tx.extend(d)
            buf.extend(d)
            if self.reply_fn is not None:
                resp = self.reply_fn(buf)
                if resp:
                    try:
                        conn.sendall(resp)
                    except OSError:
                        break

    def wait_connected(self, timeout=3.0):
        return self._connected.wait(timeout)

    def send(self, data, timeout=3.0):
        if not self.wait_connected(timeout):
            raise AssertionError("UART socket 对端尚未连接: %s" % self.path)
        with self._lock:
            conn = self._conn
        if conn is None:
            raise AssertionError("UART socket 对端未连接: %s" % self.path)
        conn.sendall(data)

    def stop(self):
        self._stop = True
        with self._lock:
            conn = self._conn
        for s in (conn, self._srv):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        self._thread.join(timeout=1.5)
        try:
            os.unlink(self.path)
        except OSError:
            pass


def uart1_reply(buf):
    """固件每次重发 05 00 都回 00 00（WIP=0），支持复位后重握手。"""
    out = b""
    while True:
        idx = buf.find(b"\x05\x00")
        if idx < 0:
            break
        del buf[:idx + 2]
        out += b"\x00\x00"
    return out or None


def start_a_qemu(log, mon_sock, port, env, extra_flags=None):
    for path in (log, mon_sock):
        try:
            os.remove(path)
        except OSError:
            pass
    cmd = [QEMU, "-M", "d300-a", "-bios", FWA,
           "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon_sock,
           "-display", "none", "-serial", "none",
           "-d", "unimp", "-D", log]
    if extra_flags:
        cmd += extra_flags
    return subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_and_cleanup(p, g, mon_sock, tmp):
    if g is not None:
        g.close()
    if p is not None and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except Exception:
            p.kill()
            try:
                p.wait(timeout=2)
            except Exception:
                pass
    alive_clean = (p is not None and p.poll() is not None and
                   not os.path.exists(mon_sock))
    if not os.environ.get("ACPU_RESET_KEEP"):
        shutil.rmtree(tmp, ignore_errors=True)
    return alive_clean


def read_reset_pc(fw_path):
    with open(fw_path, "rb") as f:
        data = f.read()
    off = D300A_TBR + 0x3FC - D300A_ROM_BASE
    if len(data) < off + 4:
        return None
    return struct.unpack(">I", data[off:off + 4])[0]


def run_a(reset_pc):
    tag = "A"
    tmp = tempfile.mkdtemp(prefix="acpu_reset_a_")
    log = os.path.join(tmp, "qemu.log")
    mon_sock = os.path.join(tmp, "mon.sock")
    u1_sock = os.path.join(tmp, "uart1.sock")
    u3_sock = os.path.join(tmp, "uart3.sock")
    port = pnf.free_port()
    env = pnf.base_env(
        D300_A_TICK="1",
        D300_TIMER_VEC=TICK_VEC,
        D300_TIMER_LVL=TICK_LVL,
        D300_TIMER_MS=TICK_MS,
        D300_TIMER_MAX="0",
        # 与 probe_acpu_uarts.py 一致的 A 段固件启动所需默认关闭外设；
        # 缺 ADC/CLZ/AF/UART0 时固件会卡在早期初始化，到不了 UART1/3 配置。
        D300_A_ADC="1",
        D300_A_CLZ="1",
        D300_A_AF="1",
        D300_A_UART="1",
        D300_A_UART1="1",
        D300_A_UART1_IRQ="1",
        D300_A_UART1_SOCK=u1_sock,
        D300_A_UART3="1",
        D300_A_UART3_IRQ="1",
        D300_A_UART3_SOCK=u3_sock,
    )
    peer1 = UnixPeer(u1_sock, reply_fn=uart1_reply)
    peer3 = UnixPeer(u3_sock)
    p = g = None
    try:
        p = start_a_qemu(log, mon_sock, port, env)
        g = pnf.Gdb(port)
        hmp = connect_hmp(mon_sock)

        # 场景启动前 A 段复位向量一致性
        check("A-1 A3000111.bin 复位向量 == 0x000FC000（TBR+0x3FC）",
              reset_pc == 0x000FC000, "vec=%s" % hx(reset_pc))

        peer1.wait_connected(3.0)
        peer3.wait_connected(3.0)
        g.cont()
        # 首次 UART3 4 字节帧：FIFO 暂存，固件配置 SCR 后逐个触发 vec 0x24
        peer3.send(UART3_FRAME)

        pre = wait_log(
            log,
            lambda t: (len(tick_numbers(t)) >= 3 and
                       count_lines(t, "0x00080]: raise RX IRQ vec=0x23 lvl=1") >= 1 and
                       count_lines(t, "0x00090]: raise RX IRQ vec=0x24 lvl=1") >= 4),
            8.0)
        ticks_pre = tick_numbers(pre)
        u1_pre = count_lines(pre, "0x00080]: raise RX IRQ vec=0x23 lvl=1")
        u3_pre = count_lines(pre, "0x00090]: raise RX IRQ vec=0x24 lvl=1")
        check("A-2 复位前 tick 已投递 >=3 次",
              len(ticks_pre) >= 3, "ticks=%s" % ticks_pre[-5:])
        check("A-3 复位前 UART1 vec=0x23 IRQ 已触发",
              u1_pre >= 1, "u1_irq=%d tx=%s" % (u1_pre, bytes(peer1.tx[:16]).hex()))
        check("A-4 复位前 UART3 4 字节帧触发 4 次 vec=0x24 IRQ",
              u3_pre >= 4, "u3_irq=%d" % u3_pre)

        # 暂停 VM，取得确定性的“复位前”日志/寄存器快照
        g.interrupt()
        time.sleep(0.1)
        pre_txt = read_log(log)
        pre_len = len(pre_txt)
        ticks_pre = tick_numbers(pre_txt)
        u1_pre = count_lines(pre_txt, "0x00080]: raise RX IRQ vec=0x23 lvl=1")
        u3_pre = count_lines(pre_txt, "0x00090]: raise RX IRQ vec=0x24 lvl=1")
        tick_rst_pre = count_lines(pre_txt, "FR-A-TICK: reset")
        u1_rst_pre = count_lines(pre_txt, "0x00080]: reset")
        u3_rst_pre = count_lines(pre_txt, "0x00090]: reset")
        regs3_pre = hmp_xp_bytes(hmp, UART3_BASE, 8)
        regs1_pre = hmp_xp_bytes(hmp, UART1_BASE, 16)
        check("A-5 复位前 UART3 已由固件配置（非初始全 0/仅 TDRE 状态）",
              len(regs3_pre) >= 6 and regs3_pre[0] == 0x02 and
              any(b != 0 for b in regs3_pre[1:]),
              "uart3=%s uart1=%s" % ([hex(b) for b in regs3_pre],
                                     [hex(b) for b in regs1_pre[:6]]))

        # 写 RAM 哨兵（普通复位不应清零）
        pf.write_u32(g, SENTINEL_ADDR, SENTINEL_VAL_A)
        rb = pf.read_u32(g, SENTINEL_ADDR)
        hp = hmp_xp32(hmp, SENTINEL_ADDR)
        check("A-6 RAM 哨兵 0x%08x 写入且 GDB/HMP 读回一致" % SENTINEL_VAL_A,
              rb == SENTINEL_VAL_A and hp == SENTINEL_VAL_A,
              "gdb=%s hmp=%s" % (hx(rb), hx(hp)))

        # system_reset（CPU 暂停态下发，随后轮询 PC 回到 A 段复位向量）
        hmp.cmd("system_reset", wait=0.2)
        pc_rst = wait_pc(hmp, lambda pc: pc == reset_pc, 4.0)
        time.sleep(0.1)
        rst_txt = read_log(log)
        paused_seg = rst_txt[pre_len:]
        check("A-7 system_reset 后 PC 回到 A 段复位向量 %s" % hx(reset_pc),
              pc_rst == reset_pc, "pc=%s" % hx(pc_rst))

        # tick 复位：日志出现 reset、暂停期间无旧 tick 泄漏
        tick_rst_now = count_lines(rst_txt, "FR-A-TICK: reset")
        ticks_paused = tick_numbers(paused_seg)
        check("A-8 tick 复位回调出现（计数清零 + 重新武装日志）",
              tick_rst_now == tick_rst_pre + 1 and
              any("FR-A-TICK: reset" in ln and "count=0" in ln
                  for ln in paused_seg.splitlines()),
              "before=%d after=%d" % (tick_rst_pre, tick_rst_now))
        check("A-9 system_reset 暂停态无旧 tick 立即飞入",
              len(ticks_paused) == 0, "paused_ticks=%s" % ticks_paused)

        # UART 复位：寄存器初始模型 + 运行态清理日志
        regs1_rst = hmp_xp_bytes(hmp, UART1_BASE, 16)
        regs3_rst = hmp_xp_bytes(hmp, UART3_BASE, 8)
        u1_rst_now = count_lines(rst_txt, "0x00080]: reset")
        u3_rst_now = count_lines(rst_txt, "0x00090]: reset")
        check("A-10 UART1 寄存器复位为全 0（SSR/SCR/BGR/FIFO 运行态清空）",
              len(regs1_rst) >= 16 and all(b == 0 for b in regs1_rst),
              "uart1=%s" % [hex(b) for b in regs1_rst])
        check("A-11 UART3 寄存器恢复初始模型 SSR=0x02(TDRE) 且其余为 0",
              len(regs3_rst) >= 8 and
              regs3_rst[:8] == [0x02, 0, 0, 0, 0, 0, 0, 0],
              "uart3=%s" % [hex(b) for b in regs3_rst])
        check("A-12 UART1/UART3 复位日志出现且 FIFO/pending 清零",
              u1_rst_now == u1_rst_pre + 1 and
              u3_rst_now == u3_rst_pre + 1 and
              "fifo flushed" in paused_seg and "pending=0->0" in paused_seg,
              "u1_rst=%d->%d u3_rst=%d->%d" %
              (u1_rst_pre, u1_rst_now, u3_rst_pre, u3_rst_now))

        # 普通复位不清 RAM，且无冷复位日志（负对照）
        sent_after = hmp_xp32(hmp, SENTINEL_ADDR)
        check("A-13 默认复位（D300_COLD_RESET 关）保留 RAM 哨兵",
              sent_after == SENTINEL_VAL_A, "val=%s" % hx(sent_after))
        check("A-14 默认复位日志无冷复位清零（负对照）",
              "D300: 冷复位清零" not in rst_txt)

        # 恢复运行：固件从复位向量重新执行 + tick 计数归零重排 + UART 正向对照
        hmp.cmd("cont", wait=0.05)
        peer3.send(UART3_FRAME)
        live = wait_log(
            log,
            lambda t: (len([n for n in tick_numbers(t[len(rst_txt):])]) >= 2 and
                       count_lines(t, "0x00090]: raise RX IRQ vec=0x24 lvl=1") >= u3_pre + 4),
            8.0)
        pc_run = wait_pc(hmp, lambda pc: pc not in (None, 0, reset_pc, 0xFFFFFFFF), 6.0)
        live_seg = live[len(rst_txt):]
        live_nums = tick_numbers(live_seg)
        u1_post = count_lines(live, "0x00080]: raise RX IRQ vec=0x23 lvl=1")
        u3_post = count_lines(live, "0x00090]: raise RX IRQ vec=0x24 lvl=1")

        check("A-15 cont 后 PC 离开复位向量（固件重新执行）",
              pc_run not in (None, 0, reset_pc, 0xFFFFFFFF), "pc=%s" % hx(pc_run))
        check("A-16 复位后 tick 计数从 (#1) 重新开始并连续到 (#2)",
              len(live_nums) >= 2 and live_nums[0] == 1 and live_nums[1] == 2,
              "post_ticks=%s" % live_nums[:6])
        check("A-17 复位后 tick 无重复/跳号失控（前缀 1..k 连续）",
              len(live_nums) >= 2 and
              live_nums[:min(len(live_nums), 10)] ==
              list(range(1, min(len(live_nums), 10) + 1)),
              "post_ticks=%s" % live_nums[:12])
        check("A-18 复位后再次注入 UART3 帧仍产生 +4 次 vec=0x24 IRQ",
              u3_post >= u3_pre + 4,
              "u3_irq=%d->%d post_ticks=%s" % (u3_pre, u3_post, live_nums[:6]))
        check("A-19 复位后 UART1 重新初始化并再次触发 vec=0x23 IRQ",
              u1_post >= u1_pre + 1,
              "u1_irq=%d->%d tx=%s" %
              (u1_pre, u1_post, bytes(peer1.tx[:24]).hex()))
    except Exception as e:
        check("A 执行异常: %s" % e, False)
    finally:
        peer1.stop()
        peer3.stop()
        ok = stop_and_cleanup(p, g, mon_sock, tmp)
    check("A-20 本次 QEMU 已退出且 monitor socket 已清理", ok,
          "pid=%s rc=%s" % (getattr(p, "pid", None),
                            p.poll() if p is not None else None))


def run_b(reset_pc):
    tag = "B"
    tmp = tempfile.mkdtemp(prefix="acpu_reset_b_")
    log = os.path.join(tmp, "qemu.log")
    mon_sock = os.path.join(tmp, "mon.sock")
    port = pnf.free_port()
    env = pnf.base_env(
        D300_A_TICK="1",
        D300_TIMER_VEC=TICK_VEC,
        D300_TIMER_LVL=TICK_LVL,
        D300_TIMER_MS=TICK_MS,
        D300_TIMER_MAX="0",
        D300_COLD_RESET="1",
        D300_COLD_RESET_LOG="1",
    )
    p = g = None
    try:
        p = start_a_qemu(log, mon_sock, port, env)
        g = pnf.Gdb(port)
        hmp = connect_hmp(mon_sock)

        g.cont()
        pre = wait_log(log, lambda t: len(tick_numbers(t)) >= 2, 6.0)
        g.interrupt()
        time.sleep(0.1)
        pre_txt = read_log(log)
        cold_pre = count_lines(pre_txt, "D300: 冷复位清零")
        check("B-1 A 段 + D300_COLD_RESET=1 已启动并运行出 tick",
              len(tick_numbers(pre_txt)) >= 2, "ticks=%s" %
              tick_numbers(pre_txt)[:5])

        pf.write_u32(g, SENTINEL_ADDR, SENTINEL_VAL_B)
        rb = pf.read_u32(g, SENTINEL_ADDR)
        hp = hmp_xp32(hmp, SENTINEL_ADDR)
        check("B-2 d300-a.ram 哨兵 0x%08x 写入且双读一致" % SENTINEL_VAL_B,
              rb == SENTINEL_VAL_B and hp == SENTINEL_VAL_B,
              "gdb=%s hmp=%s" % (hx(rb), hx(hp)))

        hmp.cmd("system_reset", wait=0.2)
        pc_rst = wait_pc(hmp, lambda pc: pc == reset_pc, 4.0)
        time.sleep(0.1)
        rst_txt = read_log(log)
        check("B-3 冷复位后 PC 回到 A 段复位向量 %s" % hx(reset_pc),
              pc_rst == reset_pc, "pc=%s" % hx(pc_rst))

        cold_lines = [ln for ln in rst_txt.splitlines()
                      if "D300: 冷复位清零" in ln]
        cold_n = None
        if len(cold_lines) > cold_pre:
            m = re.search(r"D300: 冷复位清零 (\d+) 块 RAM", cold_lines[-1])
            if m:
                cold_n = int(m.group(1))
        check("B-4 冷复位日志新增且 N>=2（d300-a.mmio + d300-a.ram）",
              len(cold_lines) > cold_pre and cold_n is not None and cold_n >= 2,
              "lines=%d->%d N=%s" % (cold_pre, len(cold_lines), cold_n))

        sent_hmp = hmp_xp32(hmp, SENTINEL_ADDR)
        sent_gdb = pf.read_u32(g, SENTINEL_ADDR)
        check("B-5 冷复位后 d300-a.ram 哨兵清零（HMP 与 GDB 双读）",
              sent_hmp == 0 and sent_gdb == 0,
              "hmp=%s gdb=%s" % (hx(sent_hmp), hx(sent_gdb)))

        hmp.cmd("cont", wait=0.05)
        pc_run = wait_pc(hmp, lambda pc: pc not in (None, 0, reset_pc, 0xFFFFFFFF), 6.0)
        check("B-6 cont 后 PC 离开复位向量（冷复位后可重新执行）",
              pc_run not in (None, 0, reset_pc, 0xFFFFFFFF), "pc=%s" % hx(pc_run))
    except Exception as e:
        check("B 执行异常: %s" % e, False)
    finally:
        ok = stop_and_cleanup(p, g, mon_sock, tmp)
    check("B-7 本次 QEMU 已退出且 monitor socket 已清理", ok,
          "pid=%s rc=%s" % (getattr(p, "pid", None),
                            p.poll() if p is not None else None))


def main():
    for label, path in (("QEMU", QEMU), ("FWA", FWA)):
        if not os.path.exists(path):
            print("FAIL  缺少 %s: %s" % (label, path), flush=True)
            return 2
    reset_pc = read_reset_pc(FWA)
    if reset_pc is None:
        print("FAIL  无法从 %s 读取 A 段复位向量" % FWA, flush=True)
        return 2

    # 启动前只记录既有 qemu 进程，不触碰它们
    try:
        out = subprocess.run(["pgrep", "-a", "qemu-system-fr"],
                             capture_output=True, text=True).stdout.strip()
        if out:
            print("INFO  检测到既有 QEMU 进程（不触碰）：%s" %
                  "; ".join(out.splitlines()), flush=True)
    except Exception:
        pass

    print("INFO  QEMU=%s FWA=%s reset_pc=%s" % (QEMU, FWA, hx(reset_pc)),
          flush=True)
    run_a(reset_pc)
    run_b(reset_pc)

    if FAILED:
        print("\nFAIL：A 段复位语义回归未全部通过（%d PASS / %d FAIL）" %
              (len(PASSED), len(FAILED)), flush=True)
        for name, detail in FAILED:
            print("  - %s  %s" % (name, detail), flush=True)
        return 1
    print("\nPASS：A 段复位语义回归全部通过（%d 项）" % len(PASSED), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
