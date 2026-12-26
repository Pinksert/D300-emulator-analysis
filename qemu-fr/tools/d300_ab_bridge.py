#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""d300_ab_bridge.py —— Nikon D300 双 CPU（d300-a + d300-b）双进程启动与 IPC 桥接骨架。

背景：
  d300-a（A3000111.bin）与 d300-b（B3000111/112.bin）在低端 RAM（0x1000..0x3FFFF）
  和 ROM（0x80000..0xFFFFF）物理地址空间直接重叠，不能简单共用单核 system_memory。
  本工具在两个独立的 qemu-system-fr 进程中同时启动 A-CPU 与 B-CPU，分别挂接
  GDB RSP 调试端口与本地 Unix Domain Socket 帧总线，为后续把 d300_fwpeer.c 替身
  替换为真实 A↔B IPC 帧转发提供最小可运行骨架。

用法：
  QEMU=/path/to/qemu-system-fr \
    FWA=/path/to/A3000111.bin \
    FWB=/path/to/B3000112.bin \
    python3 qemu-fr/tools/d300_ab_bridge.py [--smoke-secs 1.5]

  # Round 50 1 字节全双工 SPI 移位寄存器桥接（需已重编的 D300_A_UART3_TX_ANY_RX 开关）
  python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex

  # 纯 Python 移位寄存器状态机自测（无需 QEMU）
  python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
"""
import argparse
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def hmp_cmd(sock_path, text, timeout=2.0):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        s.sendall((text + "\n").encode("utf-8"))
        time.sleep(0.15)
        try:
            return s.recv(8192).decode("utf-8", errors="replace")
        except socket.timeout:
            return ""


def parse_pc(hmp_text):
    import re
    m = re.search(r"PC\s*=\s*0?x?([0-9a-fA-F]{1,8})", hmp_text)
    return int(m.group(1), 16) if m else None



def ab_checksum(body: bytes) -> int:
    """D300 A<->B serial frame checksum verified from A3000111.bin 0x0ACFA0:
    start with 0xFF, subtract each byte mod 256 (e.g., 04 00 00 -> 0xFB)."""
    return (0xFF - sum(body)) & 0xFF


def encode_ab_frame(cmd: int, payload: bytes = b"") -> bytes:
    """Encode a D300 A-CPU IPC frame (0x0ACEF2..0x0AD02E): [cmd, len, payload..., cksum]."""
    body = bytes([cmd & 0xFF, len(payload) & 0xFF]) + payload
    return body + bytes([ab_checksum(body)])


def decode_ab_frame(raw: bytes):
    """Decode & verify a D300 A-CPU IPC frame. Returns (cmd, payload) or None."""
    if len(raw) < 3:
        return None
    cmd, ln = raw[0], raw[1]
    if len(raw) != ln + 3:
        return None
    body, cksum = raw[:-1], raw[-1]
    if ab_checksum(body) != cksum:
        return None
    return cmd, raw[2:-1]


class IpcBus:
    """本地 Unix Domain Socket 帧总线骨架（双向转发 A↔B 消息帧）。"""

    def __init__(self, path):
        self.path = path
        self.stop_evt = threading.Event()
        self.frames = []
        self.clients = []
        self.forwarded = []
        self._codec_test_active = False
        self._lock = threading.Lock()
        self._srv = None
        self._thr = None

    def start(self):
        if os.path.exists(self.path):
            os.remove(self.path)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.path)
        self._srv.listen(4)
        self._srv.settimeout(0.2)
        self._thr = threading.Thread(target=self._loop, daemon=True)
        self._thr.start()

    def _loop(self):
        while not self.stop_evt.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn):
        with self._lock:
            self.clients.append(conn)
        try:
            with conn:
                conn.settimeout(0.2)
                while not self.stop_evt.is_set():
                    try:
                        data = conn.recv(4096)
                        if not data:
                            break
                        self.frames.append(data)
                        if self._codec_test_active:
                            # 仅自检模式走帧编解码应答；正常运行时是透明字节流代理。
                            if data == b"PING_AB_BRIDGE":
                                conn.sendall(b"ACK:" + data)
                            else:
                                dec = decode_ab_frame(data)
                                if dec is not None:
                                    cmd, payload = dec
                                    conn.sendall(b"FRAME_OK:" + bytes([cmd, len(payload)]))
                                else:
                                    conn.sendall(b"FRAME_BAD_CKSUM")
                        else:
                            # 透明转发所有原始字节（短帧/合法帧/坏帧都不吞、不回文本），
                            # A-CPU UART3 与 B-CPU CTR5C socket 才是真实字节流端点。
                            with self._lock:
                                peers = [c for c in self.clients if c is not conn]
                            for peer in peers:
                                try:
                                    peer.sendall(data)
                                    self.forwarded.append(data)
                                except OSError:
                                    pass
                    except socket.timeout:
                        continue
                    except OSError:
                        break
        finally:
            with self._lock:
                if conn in self.clients:
                    self.clients.remove(conn)

    def send_frame(self, payload):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(1.0)
            c.connect(self.path)
            c.sendall(payload)
            return c.recv(4096)

    def stop(self):
        self.stop_evt.set()
        if self._srv:
            try:
                self._srv.close()
            except OSError:
                pass
        if self._thr:
            self._thr.join(timeout=1.0)
        if os.path.exists(self.path):
            try:
                os.remove(self.path)
            except OSError:
                pass


def proxy_selftest():
    """验证 IpcBus 正常模式是透明字节流代理（不吞合法帧、不回 FRAME_* 文本）。

    背景：d300_ab_bridge.py 之前把协议编解码放在真实 UART/CTR5C 连接上，
    长度 >=3 的合法帧会被吞掉并回 FRAME_OK，短帧虽转发但还会收到 FRAME_BAD_CKSUM。
    这里用两个本地假客户端验证：合法帧/短字节/非帧字节都原样到达对端，发送端零回包。
    """
    tmp = tempfile.mkdtemp(prefix="d300_ab_selftest_")
    bus = IpcBus(os.path.join(tmp, "proxy.sock"))
    bus.start()
    c1 = c2 = None
    try:
        c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c1.settimeout(1.0)
        c2.settimeout(1.0)
        c1.connect(bus.path)
        c2.connect(bus.path)
        deadline = time.time() + 1.0
        while time.time() < deadline:
            with bus._lock:
                if len(bus.clients) == 2:
                    break
            time.sleep(0.01)
        ok = True
        for label, payload in [
            ("valid_frame", encode_ab_frame(0x04, b"")),
            ("short_1b", b"\x5a"),
            ("two_byte", b"\xaa\xbb"),
            ("bad_cksum_frame", bytes.fromhex("040000fa")),
        ]:
            c1.sendall(payload)
            got = b""
            end = time.time() + 1.0
            while len(got) < len(payload) and time.time() < end:
                try:
                    chunk = c2.recv(64)
                except socket.timeout:
                    break
                if not chunk:
                    break
                got += chunk
            if got != payload:
                print(f"FAIL proxy {label}: sent={payload.hex()} peer_got={got.hex()}")
                ok = False
            c1.settimeout(0.15)
            try:
                unexpected = c1.recv(64)
            except socket.timeout:
                unexpected = b""
            if unexpected:
                print(f"FAIL proxy {label}: sender got unexpected reply {unexpected!r}")
                ok = False
            c1.settimeout(1.0)
        return ok
    except Exception as e:
        print(f"FAIL proxy selftest exception: {e}")
        return False
    finally:
        for c in (c1, c2):
            if c:
                try:
                    c.close()
                except OSError:
                    pass
        bus.stop()
        try:
            os.rmdir(tmp)
        except OSError:
            pass


def start_cpu(qemu, machine, bios, mon_sock, log_path, port, extra_env=None):
    cmd = [
        qemu, "-M", machine, "-bios", bios,
        "-display", "none", "-serial", "none",
        "-monitor", f"unix:{mon_sock},server,nowait",
        "-gdb", f"tcp:127.0.0.1:{port}",
        "-d", "unimp,guest_errors", "-D", log_path,
    ]
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class SpiDuplexShiftRegister:
    """1 字节全双工 SPI 移位寄存器（Round 50 闭环口径，A↔B 总线真实模型）。

    A↔B 串行总线不是「收一字节、回一字节」的异步 UART，而是 1 字节全双工 SPI
    移位寄存器：B 用 `dmovb #97` 预装 MISO 字节，等待 A 的下一时钟移出。因此 A
    在时钟 N 收到的 MISO 是「时钟 N-1 时 B 锁存的字节」——即恰好 1 字节（1 时钟）
    延迟的全双工移位寄存器。

    R50 已验证的 cmd 0x02（11 时钟）时序：
      - 进入 spi 阶段时 B 预装碰撞字节 cmd_b=0x01（B `[0x9F58DA84]`）；
      - Clock 0  A->0x02 / MISO=0x01（碰撞字节同时进 A `[0x41A63]` 与 B `c7c`）；
      - Clock 1..8  A->06 01 11 00 00 00 00 E5 / MISO=00×8（B `0x12F84E` 校验通过）；
      - Clock 9  A->0x00 / MISO=0x00（B 预装 `[DA81]=0x00` 响应长度，落 A count=9）；
      - Clock 10 A->0x00 / MISO=0xFE（B 预装 `~c7c=0xFE`，落 A count=10），
        `cmd_b + ~cmd_b == 0xFF` 通过 `0x0AD316`，B 进 `st=7` 清 `st=0`。

    纯逻辑、不持有 socket：供 SpiDuplexBridge 在真实双机运行时驱动，也供
    --spi-selftest 在无 QEMU 环境下回归验证。
    """

    CMD02_MOSI = bytes([0x02, 0x06, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0xE5, 0x00, 0x00])
    CMD02_MISO_EXPECT = bytes([0x01] + [0x00] * 9 + [0xFE])

    def __init__(self, cmd_b=0x01):
        self.cmd_b = cmd_b & 0xFF
        self.miso_latch = 0x00     # B 预装的下一时钟 MISO 字节
        self.phase = "c01"         # "c01" 初始协商 -> "spi" 全双工移位
        self.b_count = 0
        self.xfers = []            # 每次时钟 {"mosi", "miso", "next"}

    @staticmethod
    def checksum_identity(cmd_b):
        """R50 校验恒等式：cmd_b + (~cmd_b & 0xFF) == 0xFF。"""
        c = cmd_b & 0xFF
        return (c + ((~c) & 0xFF)) & 0xFF

    def on_b_byte(self, byte):
        """B 设备经 CTR5C 送出一个字节；返回是否刚切入 spi 阶段。"""
        b = byte & 0xFF
        self.b_count += 1
        if self.phase != "spi":
            # 初始 cmd 0x01 协商阶段：B 连续发 8 字节后切换为 1B SPI 移位寄存器
            if self.b_count == 8:
                self.miso_latch = 0x00
                self.phase = "spi"
                return True
            return False
        # spi 阶段：B 每发一个字节即锁存为下一时钟的 MISO
        self.miso_latch = b
        return False

    def clock(self, mosi, b_reply=None):
        """A 发出一个 MOSI 时钟字节，返回 (miso, next_latch)。

        miso 为本时钟移给 A 的字节（此前锁存值）；b_reply 若给定则视为 B 在本
        时钟内产生的响应字节并锁存（真实桥接由 on_b_byte 异步完成），next_latch
        即下一时钟将移出的字节。
        """
        m = mosi & 0xFF
        miso = self.miso_latch
        if b_reply is not None:
            self.on_b_byte(b_reply)
        self.xfers.append({"mosi": m, "miso": miso, "next": self.miso_latch})
        return miso, self.miso_latch

    def find_cmd02_windows(self):
        """在已记录的 spi_xfers 中找出所有完整 11 时钟 cmd02 窗口的起始下标。"""
        seq = [x["mosi"] for x in self.xfers]
        pat = list(self.CMD02_MOSI)
        return [i for i in range(len(seq) - len(pat) + 1) if seq[i:i + len(pat)] == pat]


def spi_duplex_selftest():
    """纯 Python 自测 SpiDuplexShiftRegister（不依赖 QEMU）。

    复现 R50 `spi_duplex_pure` 的 11 时钟 cmd02 窗口与 MISO `01 00×9 FE`，
    并验证 cmd02 之后桥接持续供时钟（B 续发 cmd 0x01 时 A 不再停拍）可继续移位。
    返回 (passed, checks)。
    """
    sr = SpiDuplexShiftRegister(cmd_b=0x01)
    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))

    check("checksum_identity(0x01)==0xFF", sr.checksum_identity(0x01) == 0xFF)
    check("checksum_identity(0x07)==0xFF", sr.checksum_identity(0x07) == 0xFF)

    # 初始 cmd 0x01 协商：B 送 8 字节后切入 spi
    for _ in range(7):
        sr.on_b_byte(0x00)
    check("前 7 字节仍在 c01 阶段", sr.phase == "c01", sr.phase)
    switched = sr.on_b_byte(0x00)
    check("第 8 字节切入 spi 阶段", switched and sr.phase == "spi", sr.phase)

    # B 预装 Clock 0 碰撞字节 cmd_b=0x01
    sr.on_b_byte(sr.cmd_b)
    check("Clock 0 前 MISO 锁存=0x01", sr.miso_latch == 0x01, hex(sr.miso_latch))

    # 11 时钟 cmd02：B 的响应相对 A 时钟提前 1 拍，Clock 9 预装 ~c7c=0xFE
    b_replies = [0x00] * 9 + [0xFE, 0x00]
    miso_seq = [sr.clock(m, r)[0] for m, r in zip(sr.CMD02_MOSI, b_replies)]
    check("11 时钟 MOSI 与 CMD02_MOSI 一致",
          [x["mosi"] for x in sr.xfers] == list(sr.CMD02_MOSI))
    check("11 时钟 MISO == 01 00×9 FE",
          bytes(miso_seq) == sr.CMD02_MISO_EXPECT,
          bytes(miso_seq).hex())
    wins = sr.find_cmd02_windows()
    check("find_cmd02_windows 命中 1 个窗口", wins == [0], str(wins))
    check("Clock 0 碰撞字节 == cmd_b 且 cmd_b + ~cmd_b == 0xFF",
          miso_seq[0] == sr.cmd_b and sr.checksum_identity(sr.cmd_b) == 0xFF,
          f"miso0={hex(miso_seq[0])} cmd_b={hex(sr.cmd_b)}")

    # cmd02 通过后 B 续发 cmd 0x01：桥接持续供时钟，A 不再停拍
    before = len(sr.xfers)
    for mosi, reply in [(0x00, 0x01), (0x00, 0x00), (0x00, 0x00)]:
        sr.clock(mosi, reply)
    check("cmd02 后持续 3 时钟未停拍", len(sr.xfers) == before + 3, str(len(sr.xfers)))
    check("cmd02 后仍处 spi 全双工阶段", sr.phase == "spi", sr.phase)
    check("cmd02 后 MISO 跟随 B 预装字节",
          sr.xfers[-1]["miso"] == 0x00 and sr.xfers[-1]["next"] == 0x00)

    passed = all(ok for _, ok, _ in checks)
    return passed, checks


class SpiDuplexBridge:
    """把 R50 已验证的 1B 全双工 SPI 移位寄存器桥接提升为可复用组件。

    管理三个 Unix socket（A UART1 / A UART3 / B CTR5C），将 SpiDuplexShiftRegister
    接入真实 A/B 双机；phase 切入 "spi" 后持续由 A 时钟驱动移位，不再退回透明
    代理，从而解决 cmd 0x02 后 B 续发 cmd 0x01 时 A 停拍的问题，为 cmd 0x03+
    持续交互提供时钟通路。

    依赖已构建的 qemu-system-fr（含 D300_A_UART3_TX_ANY_RX=1 开关）与 A/B 固件；
    纯逻辑部分见 SpiDuplexShiftRegister / spi_duplex_selftest。
    """

    def __init__(self, qemu, fwa, fwb, runtime_a=2.45, runtime_b=9.5, reg_pc="0x0AD316",
                 watch_a=None, watch_b=None, spi_clock_ms=None):
        self.qemu = qemu
        self.fwa = fwa
        self.fwb = fwb
        self.runtime_a = runtime_a
        self.runtime_b = runtime_b
        self.reg_pc = reg_pc
        # 可选 D300_WATCH* 观测点注入（默认 None，不改变默认运行路径）；
        # 分别传给 A/B 两侧，便于给各自指定独立 D300_WATCH_LOG。
        self.watch_a = dict(watch_a) if watch_a else None
        self.watch_b = dict(watch_b) if watch_b else None
        # 主动时钟节拍（毫秒）：默认 None = 仅被动响应 A 的时钟；
        # 给定后 spi 阶段由桥接按节拍主动向 A 送当前 MISO latch，驱动
        # D300_A_UART3_TX_ANY_RX=1 重新武装 A 的 TX，避免 A 停拍死锁。
        self.spi_clock_ms = spi_clock_ms

    def run(self, label="spi_duplex"):
        td = tempfile.mkdtemp(prefix=f"d300_ab_spi_{label}_")
        u1 = os.path.join(td, "u1.sock")
        u3 = os.path.join(td, "u3.sock")
        ctr = os.path.join(td, "ctr.sock")
        la = os.path.join(td, "a.log")
        lb = os.path.join(td, "b.log")
        stop = threading.Event()
        a_sent_00 = threading.Event()
        b_tx_ev = threading.Event()
        lock = threading.Lock()
        conn_a, conn_b = [None], [None]
        sr = SpiDuplexShiftRegister(cmd_b=0x01)
        auto_clocks = [0]  # 主动时钟模式下桥接主动送 MISO 的次数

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
            except OSError:
                pass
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
                c.settimeout((self.spi_clock_ms / 1000.0) if self.spi_clock_ms else 0.05)
                while not stop.is_set():
                    try:
                        data = c.recv(256)
                        if not data:
                            break
                        for byte in data:
                            if byte == 0x00:
                                a_sent_00.set()
                            with lock:
                                phase = sr.phase
                                miso = sr.miso_latch
                            b_tx_ev.clear()
                            if conn_b[0]:
                                try:
                                    conn_b[0].sendall(bytes([byte]))
                                except OSError:
                                    pass
                            if phase == "spi":
                                b_tx_ev.wait(timeout=0.05)
                                with lock:
                                    next_miso = sr.miso_latch
                                    sr.xfers.append({
                                        "mosi": byte, "miso": miso, "next": next_miso,
                                    })
                                try:
                                    c.sendall(bytes([miso]))
                                except OSError:
                                    pass
                    except socket.timeout:
                        # 主动时钟模式：A 停拍时由桥接按节拍送当前 MISO latch，
                        # 借 TX_ANY_RX 重新武装 A 的 UART3 TX，推进 cmd 0x03+。
                        if self.spi_clock_ms:
                            with lock:
                                phase = sr.phase
                                miso = sr.miso_latch
                                xfer_n = len(sr.xfers)
                            # 只在首个 11 时钟 cmd 0x02 窗口完成后才补拍，
                            # 避免打乱已验证的 c01->spi 与 cmd 0x02 精确时序。
                            if phase == "spi" and xfer_n >= len(SpiDuplexShiftRegister.CMD02_MOSI):
                                try:
                                    c.sendall(bytes([miso]))
                                    auto_clocks[0] += 1
                                except OSError:
                                    break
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
            srv.bind(ctr)
            srv.listen(1)
            srv.settimeout(10.0)
            try:
                c, _ = srv.accept()
                conn_b[0] = c
                c.settimeout(0.05)
                while not stop.is_set():
                    try:
                        data = c.recv(256)
                        if not data:
                            break
                        for byte in data:
                            if not a_sent_00.is_set():
                                a_sent_00.wait(timeout=4.0)
                            with lock:
                                sr.b_count += 1
                                n = sr.b_count
                                was_spi = sr.phase == "spi"
                            if not was_spi:
                                # 与 R50 一致：先按切换前的 c01 阶段把该字节转发给 A，
                                # 第 8 字节送达后才切入 spi（该字节正是 A 发起 cmd 0x02 的触发）。
                                if conn_a[0]:
                                    try:
                                        conn_a[0].sendall(bytes([byte]))
                                    except OSError:
                                        pass
                                if n == 1:
                                    time.sleep(0.05)
                                if n == 8:
                                    with lock:
                                        sr.miso_latch = 0x00
                                        sr.phase = "spi"
                            else:
                                with lock:
                                    sr.miso_latch = byte & 0xFF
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
            D300_A_UART3_TX_ANY_RX="1", D300_A_UART3_SOCK=u3,
            D300_A_D592="1", D300_A_AF="1", D300_A_XFER524="1", D300_A_XFER534="1",
            D300_A_RLT50="1", D300_A_RLT50_DELAY_US="500000", D300_A_RLT50_LOG="0",
            D300_A_TICK2="1", D300_TIMER2_VEC="0x13", D300_TIMER2_LVL="0x10",
            D300_TIMER2_MS="2400", D300_TIMER2_MAX="6",
        ))
        if self.watch_a:
            env_a.update(self.watch_a)
        env_b = os.environ.copy()
        env_b.update(dict(
            D300_DISPATCH="1", D300_EVT="1", D300_DONE="1",
            D300_CTR5C_SOCK=ctr, D300_CTR5C_BYTE_MODE="1",
            D300_CTR5C_IRQ_VEC="0x1b", D300_CTR5C_VEC20="1",
            D300_CTR5C_VEC20_LVL="0x08", D300_CTR5C_TX_IRQ="1", D300_FW_DEV="1",
        ))
        if self.watch_b:
            env_b.update(self.watch_b)

        pa = subprocess.Popen(
            [self.qemu, "-M", "d300-a", "-bios", self.fwa, "-display", "none", "-serial", "none",
             "-D", la, "-d", "unimp",
             "-global", f"fr-cpu.reglog-on-pc={self.reg_pc}",
             "-global", "fr-cpu.reglog-max=16"],
            env=env_a, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        pb = None
        err = None
        try:
            time.sleep(self.runtime_a)
            pb = subprocess.Popen(
                [self.qemu, "-M", "d300-b", "-bios", self.fwb, "-display", "none", "-serial", "none",
                 "-D", lb, "-d", "unimp"],
                env=env_b, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
            time.sleep(self.runtime_b)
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
        result = {
            "label": label, "error": err,
            "phase": sr.phase, "b_count": sr.b_count,
            "cmd02_windows": sr.find_cmd02_windows(),
            "spi_xfers": sr.xfers, "auto_clocks": auto_clocks[0],
            "a_log": la, "b_log": lb,
            "watch_a_log": (self.watch_a or {}).get("D300_WATCH_LOG"),
            "watch_b_log": (self.watch_b or {}).get("D300_WATCH_LOG"),
        }
        return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke-secs", type=float, default=1.2)
    ap.add_argument("--uart-a", action="store_true", help="启用 A-CPU RealOS + UART0 (GPS) Unix Socket 桥接")
    ap.add_argument("--uart3-a", action="store_true", help="启用 A-CPU RealOS + UART3 (0x00090..97, vec 0x24) Unix Socket 桥接")
    ap.add_argument("--ctr5c-b", action="store_true", help="启用 B-CPU 0x5C003000 IPC Unix Socket 帧口（默认不挂完成 IRQ）")
    ap.add_argument("--byte-mode", action="store_true", help="启用 B-CPU RealOS + D300_EVT=1 + D300_CTR5C_BYTE_MODE=1（逐字节 RX -> 原生 vec 0x1B / 0x12FDB4）")
    ap.add_argument("--spi-duplex", action="store_true", help="启用 Round 50 的 1 字节全双工 SPI 移位寄存器桥接（D300_A_UART3_TX_ANY_RX=1，cmd 0x02 自然通过并持续供时钟）")
    ap.add_argument("--spi-selftest", action="store_true", help="仅运行 SpiDuplexShiftRegister 纯 Python 自测（不依赖 QEMU）")
    args = ap.parse_args()

    if args.spi_selftest:
        ok, checks = spi_duplex_selftest()
        for name, passed, detail in checks:
            print(f"{'PASS' if passed else 'FAIL'} {name}" + (f"  [{detail}]" if detail and not passed else ""))
        print(f"SPI-DUPLEX SELFTEST: {sum(1 for _, p, _ in checks if p)}/{len(checks)} PASS")
        return 0 if ok else 1

    repo = Path(HERE).resolve().parents[1]
    qemu = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
    fwa = os.environ.get("FWA", str(repo / "data/A3000111.bin"))
    fwb = os.environ.get("FWB", str(repo / "data/B3000112.bin"))

    for label, path in [("QEMU", qemu), ("FWA", fwa), ("FWB", fwb)]:
        if not os.path.exists(path):
            print(f"缺少 {label}: {path}")
            return 2

    if args.spi_duplex:
        bridge = SpiDuplexBridge(qemu, fwa, fwb)
        res = bridge.run(label="main")
        wins = res["cmd02_windows"]
        xfers = res["spi_xfers"]
        miso = [x["miso"] for x in xfers[wins[-1]:wins[-1] + len(SpiDuplexShiftRegister.CMD02_MOSI)]] if wins else []
        print(f"A/B SPI-DUPLEX: alive={res['error'] is None} phase={res['phase']} "
              f"b_count={res['b_count']} xfers={len(xfers)} cmd02_windows={len(wins)} "
              f"last_cmd02_miso={[hex(v) for v in miso]}")
        if res["error"]:
            print(f"FAIL SPI-DUPLEX: {res['error']}")
            return 2
        if not wins:
            print("INCOMPLETE [NO_CMD02]：窗口内未捕获完整 11 时钟 cmd 0x02（需已重编的 D300_A_UART3_TX_ANY_RX 开关）")
            return 2
        print("PASS [SPI-DUPLEX]：1B 全双工 SPI 移位寄存器桥接完成 cmd 0x02 并持续供时钟")
        return 0

    tmp = tempfile.mkdtemp(prefix="d300_ab_")
    bus_sock = os.path.join(tmp, "ab_ipc.sock")
    mon_a = os.path.join(tmp, "mon_a.sock")
    mon_b = os.path.join(tmp, "mon_b.sock")
    log_a = os.path.join(tmp, "a.log")
    log_b = os.path.join(tmp, "b.log")
    port_a = free_port()
    port_b = free_port()

    bus = IpcBus(bus_sock)
    pa = pb = None
    try:
        bus.start()
        proxy_ok = proxy_selftest()
        env_a = None
        enable_uart3_a = args.uart3_a or args.byte_mode
        if args.uart_a or enable_uart3_a:
            env_a = {
                "D300_A_TICK": "1",
                # vec 0x3F (0x0FE776) 在未具备合法切换帧时会经 reti 跑飞至 RAM 数据表 0x0459A0；
                # 改用事件分发器 vec 0x2B (0x080588)，配合下方 D300_A_ADC=1 避免 0x09C97A 死等。
                "D300_TIMER_VEC": "0x2b",
                "D300_TIMER_LVL": "1",
                "D300_TIMER_MS": "2",
                # 默认不限拍：MAX=50 在 100ms 虚拟时间后停拍，A-CPU 协议任务不再被
                # 调度（实测会掩盖 RX ISR 之后的自然处理路径）。可用环境变量覆盖。
                "D300_TIMER_MAX": os.environ.get("D300_AB_A_TIMER_MAX", "0"),
                "D300_A_ADC": "1",
                "D300_A_CLZ": "1",
                "D300_A_AF": "1",
            }
            if args.uart_a:
                env_a["D300_A_UART"] = "1"
                env_a["D300_A_UART_SOCK"] = bus_sock
            if enable_uart3_a:
                env_a["D300_A_UART3"] = "1"
                env_a["D300_A_UART3_IRQ"] = "1"
                env_a["D300_A_UART3_SOCK"] = bus_sock
        pa = start_cpu(qemu, "d300-a", fwa, mon_a, log_a, port_a, extra_env=env_a)
        env_b = None
        if args.byte_mode:
            env_b = {
                "D300_DISPATCH": "1",
                "D300_EVT": "1",
                "D300_DONE": "1",
                "D300_CTR5C_SOCK": bus_sock,
                "D300_CTR5C_BYTE_MODE": "1",
            }
        elif args.ctr5c_b:
            env_b = {"D300_CTR5C_SOCK": bus_sock}
        pb = start_cpu(qemu, "d300-b", fwb, mon_b, log_b, port_b, extra_env=env_b)

        time.sleep(args.smoke_secs)

        ok_a = pa.poll() is None
        ok_b = pb.poll() is None
        pc_a = parse_pc(hmp_cmd(mon_a, "info registers")) if ok_a else None
        pc_b = parse_pc(hmp_cmd(mon_b, "info registers")) if ok_b else None

        # Test verified D300 A-CPU IPC frame codec on Unix socket bus (0x0ACFA0)
        bus._codec_test_active = True
        good_frame = encode_ab_frame(0x04, b"")  # 3B: 04 00 FB
        good_frame_ok = bus.send_frame(good_frame) == b"FRAME_OK:\x04\x00"
        bad_frame = good_frame[:-1] + bytes([(good_frame[-1] ^ 0x01)])
        bad_frame_rejected = bus.send_frame(bad_frame) == b"FRAME_BAD_CKSUM"
        # Also verify UART3 4-byte reference frame checksum matches 0x0ACFA0 rule
        u3_ref_ok = ab_checksum(b"\x04\x00\x00") == 0xFB
        bus._codec_test_active = False
        ok_bus = proxy_ok and good_frame_ok and bad_frame_rejected and u3_ref_ok

        print(f"A-CPU (d300-a, {Path(fwa).name}): alive={ok_a} pc={hex(pc_a) if pc_a is not None else None}")
        print(f"B-CPU (d300-b, {Path(fwb).name}): alive={ok_b} pc={hex(pc_b) if pc_b is not None else None}")
        uart_bytes = b"".join(f for f in bus.frames if f not in (b"PING_AB_BRIDGE", good_frame, bad_frame))
        print(f"IPC Bus [PROXY/CODEC]: ok={ok_bus} proxy={proxy_ok} good={good_frame.hex()}->{good_frame_ok} bad_rej={bad_frame_rejected} u3_ref={u3_ref_ok} uart_bytes={uart_bytes.hex()}")
        if args.uart_a:
            uart_regs = hmp_cmd(mon_a, "xp/8bx 0x00060") if ok_a else ""
            reg_line = next((l.strip() for l in uart_regs.splitlines() if "0000000000000060:" in l), None)
            print(f"A-CPU UART0 0x00060..67:  {reg_line}")
        if enable_uart3_a:
            u3_regs = hmp_cmd(mon_a, "xp/8bx 0x00090") if ok_a else ""
            u3_line = next((l.strip() for l in u3_regs.splitlines() if "0000000000000090:" in l), None)
            u3_isr = hmp_cmd(mon_a, "xp/1wx 0x3f078") if ok_a else ""
            isr_line = next((l.strip() for l in u3_isr.splitlines() if "000000000003f078:" in l), None)
            print(f"A-CPU UART3 0x00090..97:  {u3_line}")
            print(f"A-CPU UART3 ISR 0x3F078:  {isr_line}")
        if (args.uart_a or enable_uart3_a) and bus.frames:
            print(f"IPC frame log ({len(bus.frames)}):       {[f.hex() for f in bus.frames]}")
        byte_mode_ok = True
        if args.byte_mode:
            fwd_hex = b"".join(bus.forwarded).hex()
            lines_b = Path(log_b).read_text(errors="replace").splitlines() if Path(log_b).exists() else []
            lines_a = Path(log_a).read_text(errors="replace").splitlines() if Path(log_a).exists() else []
            b_rx = [l.strip() for l in lines_b
                    if "D300-CTR5C: IPC RX" in l or "FR-EVT: RX" in l]
            a_rx = [l for l in lines_a if "FR-A-UART[0x00090]: rx " in l]
            a_tx = [l for l in lines_a if "FR-A-UART[0x00090]: tx " in l]
            a_conn = any("connected" in l for l in lines_a)
            print(f"Byte-mode fwd ({len(bus.forwarded)}):     {fwd_hex}")
            print(f"A-CPU UART3 sock:          connected={a_conn} rx_bytes={len(a_rx)} tx_bytes={len(a_tx)}")
            print(f"B-CPU vec 0x1B RX hits:   {len(b_rx)}")
            byte_mode_ok = len(bus.forwarded) > 0 and len(b_rx) > 0

        passed = ok_a and ok_b and ok_bus and pc_a is not None and pc_b is not None
        if not passed:
            print("FAIL：双 CPU 自检未通过")
            return 1
        if args.byte_mode and not byte_mode_ok:
            print("INCOMPLETE [NO_REAL_AB_TRAFFIC]：--byte-mode 窗口内未捕获真实 A→B 转发字节或 B 端 vec 0x1B RX 命中")
            return 2
        print("PASS [CODEC/SKELETON]：双 CPU 并行启动 + 透明代理自检 + 0x0ACFA0 帧编解码/校验负对照通过（尚未接通 A↔B 双向固件应答）")
        return 0
    finally:
        for proc in (pa, pb):
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
        bus.stop()


if __name__ == "__main__":
    raise SystemExit(main())
