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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke-secs", type=float, default=1.2)
    ap.add_argument("--uart-a", action="store_true", help="启用 A-CPU RealOS + UART0 (GPS) Unix Socket 桥接")
    ap.add_argument("--uart3-a", action="store_true", help="启用 A-CPU RealOS + UART3 (0x00090..97, vec 0x24) Unix Socket 桥接")
    ap.add_argument("--ctr5c-b", action="store_true", help="启用 B-CPU 0x5C003000 IPC Unix Socket 帧口（默认不挂完成 IRQ）")
    ap.add_argument("--byte-mode", action="store_true", help="启用 B-CPU RealOS + D300_EVT=1 + D300_CTR5C_BYTE_MODE=1（逐字节 RX -> 原生 vec 0x1B / 0x12FDB4）")
    args = ap.parse_args()

    repo = Path(HERE).resolve().parents[1]
    qemu = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
    fwa = os.environ.get("FWA", str(repo / "data/A3000111.bin"))
    fwb = os.environ.get("FWB", str(repo / "data/B3000112.bin"))

    for label, path in [("QEMU", qemu), ("FWA", fwa), ("FWB", fwb)]:
        if not os.path.exists(path):
            print(f"缺少 {label}: {path}")
            return 2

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
