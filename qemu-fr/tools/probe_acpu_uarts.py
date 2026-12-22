#!/usr/bin/env python3
"""A-CPU UART0 / UART1 / UART3 regression probe for qemu-system-fr (d300-a).

Verifies against unmodified A3000111.bin:
  1. UART0 (0x00060..0x00067, GPS): no spurious 0x00 TX bytes.
  2. UART1 (0x00080..0x0008F, EEPROM, vec 0x23): sends 05 00, receives 00 00 (WIP=0),
     and raises vec=0x23 lvl=1 (cnt=2 thresh=2).
  3. UART3 (0x00090..0x00097, vec 0x24): initializes to TDRE=1 / BGR=0x0031 / SCR=0x83,
     registers *(0x3F078)=0x000AD28E, and drains a 4-byte injected frame (04 00 00 fb)
     byte-by-byte via 4 consecutive vec=0x24 lvl=1 interrupts.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def qmp_cmd(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        for line in buf.split(b"\n"):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                if "return" in d or "error" in d:
                    return d
            except Exception:
                pass
        if b"\n" in buf:
            buf = buf.rsplit(b"\n", 1)[1]
    return {}


def start_server(path, rx_log, reply_fn=None, inject=None, inject_delay=0.5):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(5.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            buf = bytearray()
            injected = False
            t0 = time.time()
            end = t0 + 5.0
            while time.time() < end:
                if inject and not injected and (time.time() - t0) >= inject_delay:
                    conn.sendall(inject)
                    injected = True
                try:
                    d = conn.recv(64)
                    if d:
                        rx_log.extend(d)
                        buf.extend(d)
                        if reply_fn:
                            resp = reply_fn(buf)
                            if resp:
                                conn.sendall(resp)
                except socket.timeout:
                    pass
            conn.close()
        except Exception:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def main():
    repo = Path(__file__).resolve().parents[2]
    qemu = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
    fwa = os.environ.get("FWA", str(repo / "data/A3000111.bin"))
    for label, path in [("QEMU", qemu), ("FWA", fwa)]:
        if not os.path.exists(path):
            print(f"SKIP: missing {label}: {path}")
            return 2

    tmp = tempfile.mkdtemp(prefix="probe_acpu_uarts_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    u1_sock = os.path.join(tmp, "uart1.sock")
    u3_sock = os.path.join(tmp, "uart3.sock")
    log_path = os.path.join(tmp, "qemu.log")

    u1_tx = bytearray()
    u3_tx = bytearray()

    def u1_reply(buf):
        out = bytearray()
        while len(buf) >= 2 and buf[:2] == b"\x05\x00":
            del buf[:2]
            out.extend(b"\x00\x00")
        return bytes(out) if out else None

    t1 = start_server(u1_sock, u1_tx, reply_fn=u1_reply)
    t3 = start_server(u3_sock, u3_tx, inject=bytes([0x04, 0x00, 0x00, 0xFB]), inject_delay=0.6)

    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1",
        "D300_TIMER_VEC": "0x3f",
        "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2",
        "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1",
        "D300_A_CLZ": "1",
        "D300_A_AF": "1",
        "D300_A_UART": "1",
        "D300_A_UART1": "1",
        "D300_A_UART1_IRQ": "1",
        "D300_A_UART1_SOCK": u1_sock,
        "D300_A_UART3": "1",
        "D300_A_UART3_IRQ": "1",
        "D300_A_UART3_SOCK": u3_sock,
    })

    proc = subprocess.Popen(
        [
            qemu, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
            "-qmp", f"unix:{qmp_sock},server,nowait",
            "-d", "unimp", "-D", log_path, "-bios", fwa,
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    u3_regs = ""
    u3_isr = ""
    try:
        for _ in range(50):
            if os.path.exists(qmp_sock):
                break
            time.sleep(0.05)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(qmp_sock)
        s.recv(4096)
        qmp_cmd(s, {"execute": "qmp_capabilities"})
        dl = time.time() + 4.5
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                u1_seen = txt.count("0x00080]: raise RX IRQ vec=0x23 lvl=1")
                u3_seen = txt.count("0x00090]: raise RX IRQ vec=0x24 lvl=1")
                if u1_seen >= 1 and u3_seen >= 4:
                    break
            time.sleep(0.1)
        qmp_cmd(s, {"execute": "stop"})
        u3_regs = qmp_cmd(s, {"execute": "human-monitor-command", "arguments": {"command-line": "xp /8bx 0x00090"}}).get("return", "").strip()
        u3_isr = qmp_cmd(s, {"execute": "human-monitor-command", "arguments": {"command-line": "xp /1wx 0x3f078"}}).get("return", "").strip()
        s.close()
    finally:
        proc.terminate()
        proc.wait(timeout=3)

    t1.join(timeout=1.0)
    t3.join(timeout=1.0)

    with open(log_path, "r", errors="replace") as f:
        lines = f.readlines()

    u0_tx_cnt = sum(1 for l in lines if "0x00060]: tx" in l)
    u1_irq_cnt = sum(1 for l in lines if "0x00080]: raise RX IRQ vec=0x23 lvl=1" in l)
    u3_irq_cnt = sum(1 for l in lines if "0x00090]: raise RX IRQ vec=0x24 lvl=1" in l)
    u3_bgr_ok = any("0x00090]: BGR = 0x0031 (49)" in l for l in lines)

    checks = [
        ("uart0_no_spurious_tx", u0_tx_cnt == 0, f"u0_tx={u0_tx_cnt}"),
        ("uart1_tx_0500", b"\x05\x00" in bytes(u1_tx), f"u1_tx={u1_tx[:16].hex()}"),
        ("uart1_vec23_irq", u1_irq_cnt >= 1, f"u1_irq={u1_irq_cnt}"),
        ("uart3_bgr_0031", u3_bgr_ok, f"bgr_ok={u3_bgr_ok}"),
        ("uart3_regs_tdre_scr", "0x02 0x80 0x83 0x43 0x00 0x31" in u3_regs, u3_regs),
        ("uart3_isr_3f078", "0x000ad28e" in u3_isr.lower(), u3_isr),
        ("uart3_vec24_4bytes_rearm", u3_irq_cnt == 4, f"u3_irq={u3_irq_cnt}"),
    ]

    passed = 0
    for name, ok, detail in checks:
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}: {detail}")
        if ok:
            passed += 1
    print(f"Summary: {passed}/{len(checks)} PASS")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
