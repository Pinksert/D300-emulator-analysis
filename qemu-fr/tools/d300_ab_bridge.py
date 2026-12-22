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


class IpcBus:
    """本地 Unix Domain Socket 帧总线骨架（双向转发 A↔B 消息帧）。"""

    def __init__(self, path):
        self.path = path
        self.stop_evt = threading.Event()
        self.frames = []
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
        with conn:
            conn.settimeout(0.2)
            while not self.stop_evt.is_set():
                try:
                    data = conn.recv(4096)
                    if not data:
                        break
                    self.frames.append(data)
                    if data == b"PING_AB_BRIDGE":
                        conn.sendall(b"ACK:" + data)
                except socket.timeout:
                    continue
                except OSError:
                    break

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
        env_a = None
        if args.uart_a or args.uart3_a:
            env_a = {
                "D300_A_TICK": "1",
                "D300_TIMER_VEC": "0x3f",
                "D300_TIMER_LVL": "1",
                "D300_TIMER_MS": "2",
                "D300_TIMER_MAX": "50",
                "D300_A_ADC": "1",
                "D300_A_CLZ": "1",
                "D300_A_AF": "1",
            }
            if args.uart_a:
                env_a["D300_A_UART"] = "1"
                env_a["D300_A_UART_SOCK"] = bus_sock
            if args.uart3_a:
                env_a["D300_A_UART3"] = "1"
                env_a["D300_A_UART3_IRQ"] = "1"
                env_a["D300_A_UART3_SOCK"] = bus_sock
        pa = start_cpu(qemu, "d300-a", fwa, mon_a, log_a, port_a, extra_env=env_a)
        pb = start_cpu(qemu, "d300-b", fwb, mon_b, log_b, port_b)

        time.sleep(args.smoke_secs)

        ok_a = pa.poll() is None
        ok_b = pb.poll() is None
        pc_a = parse_pc(hmp_cmd(mon_a, "info registers")) if ok_a else None
        pc_b = parse_pc(hmp_cmd(mon_b, "info registers")) if ok_b else None

        # Smoke test Unix socket IPC bus
        ack = bus.send_frame(b"PING_AB_BRIDGE")
        ok_bus = ack == b"ACK:PING_AB_BRIDGE"

        print(f"A-CPU (d300-a, A3000111): alive={ok_a} pc={hex(pc_a) if pc_a is not None else None}")
        print(f"B-CPU (d300-b, B3000112): alive={ok_b} pc={hex(pc_b) if pc_b is not None else None}")
        uart_bytes = b"".join(f for f in bus.frames if f != b"PING_AB_BRIDGE")
        print(f"IPC Bus [LOOPBACK ONLY]:  ok={ok_bus} ack={ack!r} frames={len(bus.frames)} uart_bytes={uart_bytes.hex()} (仅证本地 Unix Socket 回环，不含 A↔B 真实协议)")
        if args.uart_a:
            uart_regs = hmp_cmd(mon_a, "xp/8bx 0x00060") if ok_a else ""
            reg_line = next((l.strip() for l in uart_regs.splitlines() if "0000000000000060:" in l), None)
            print(f"A-CPU UART0 0x00060..67:  {reg_line}")
        if args.uart3_a:
            u3_regs = hmp_cmd(mon_a, "xp/8bx 0x00090") if ok_a else ""
            u3_line = next((l.strip() for l in u3_regs.splitlines() if "0000000000000090:" in l), None)
            u3_isr = hmp_cmd(mon_a, "xp/1wx 0x3f078") if ok_a else ""
            isr_line = next((l.strip() for l in u3_isr.splitlines() if "000000000003f078:" in l), None)
            print(f"A-CPU UART3 0x00090..97:  {u3_line}")
            print(f"A-CPU UART3 ISR 0x3F078:  {isr_line}")
        if (args.uart_a or args.uart3_a) and bus.frames:
            print(f"IPC frame log ({len(bus.frames)}):       {[f.hex() if f != b'PING_AB_BRIDGE' else f.decode() for f in bus.frames]}")

        passed = ok_a and ok_b and ok_bus and pc_a is not None and pc_b is not None
        print("PASS [LOOPBACK/SKELETON]：双 CPU 并行启动与本地 Unix Socket 连通自检通过（未验证 A↔B 协议交互）" if passed else "FAIL：双 CPU 自检未通过")
        return 0 if passed else 1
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
