#!/usr/bin/env python3
"""Portable live A3000111.bin <-> B3000111.bin IPC test (cmd 0x01 -> cmd 0x02)."""
import os, socket, subprocess, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = os.environ.get("QEMU_FR", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(ROOT, "data", "A3000111.bin")
FWB = os.path.join(ROOT, "data", "B3000111.bin")

def make_env(**kw):
    env = os.environ.copy()
    env.update(kw)
    return env

def main():
    tmp = tempfile.mkdtemp(prefix="d300_dual_")
    u1_sock = os.path.join(tmp, "u1.sock")
    u3_sock = os.path.join(tmp, "u3.sock")
    ctr_sock = os.path.join(tmp, "ctr.sock")
    log_a = os.path.join(tmp, "a.log")
    log_b = os.path.join(tmp, "b.log")
    t0 = time.time()
    conn_a, conn_b = [None], [None]
    a_sent_00, stop_ev = threading.Event(), threading.Event()
    b_lock, b_count = threading.Lock(), [0]

    def serve_u1():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u1_sock); srv.listen(1); srv.settimeout(10.0)
        try:
            c, _ = srv.accept(); time.sleep(1.0)
            for _ in range(7):
                if stop_ev.is_set(): break
                try: c.sendall(b"\x55\x57")
                except OSError: break
                time.sleep(0.2)
            while not stop_ev.is_set(): time.sleep(0.1)
            c.close()
        finally: srv.close()

    def serve_u3():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u3_sock); srv.listen(1); srv.settimeout(10.0)
        try:
            c, _ = srv.accept(); conn_a[0] = c; c.settimeout(0.05)
            while not stop_ev.is_set():
                try:
                    data = c.recv(256)
                    if not data: break
                    print(f"  [{time.time()-t0:6.3f}s] A->B: {data.hex(' ')}")
                    if b"\x00" in data: a_sent_00.set()
                    if conn_b[0]:
                        try: conn_b[0].sendall(data)
                        except OSError: pass
                except socket.timeout: pass
        finally:
            if conn_a[0]:
                try: conn_a[0].close()
                except OSError: pass
            srv.close()

    def serve_ctr():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(ctr_sock); srv.listen(1); srv.settimeout(10.0)
        try:
            c, _ = srv.accept(); conn_b[0] = c; c.settimeout(0.05)
            while not stop_ev.is_set():
                try:
                    data = c.recv(256)
                    if not data: break
                    print(f"  [{time.time()-t0:6.3f}s] B->A: {data.hex(' ')}")
                    for byte in data:
                        if not a_sent_00.is_set(): a_sent_00.wait(timeout=4.0)
                        if conn_a[0]:
                            try: conn_a[0].sendall(bytes([byte]))
                            except OSError: pass
                        with b_lock:
                            b_count[0] += 1; n = b_count[0]
                        if n == 1: time.sleep(0.05)
                except socket.timeout: pass
        finally:
            if conn_b[0]:
                try: conn_b[0].close()
                except OSError: pass
            srv.close()

    for fn in (serve_u1, serve_u3, serve_ctr):
        threading.Thread(target=fn, daemon=True).start()
    time.sleep(0.1)

    env_a = make_env(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B", D300_TIMER_MS="2",
        D300_A_DISPATCH="1", D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=u1_sock,
        D300_A_UART3="1", D300_A_UART3_IRQ="1", D300_A_UART3_TX_IRQ="1", D300_A_UART3_SOCK=u3_sock,
        D300_A_D592="1", D300_A_AF="1", D300_A_XFER524="1", D300_A_XFER534="1",
        D300_A_RLT50="1", D300_A_RLT50_DELAY_US="500000", D300_A_RLT50_LOG="0",
        D300_A_TICK2="1", D300_TIMER2_VEC="0x13", D300_TIMER2_LVL="0x10",
        D300_TIMER2_MS="2400", D300_TIMER2_MAX="6",
    )
    env_b = make_env(
        D300_DISPATCH="1", D300_EVT="1", D300_DONE="1",
        D300_CTR5C_SOCK=ctr_sock, D300_CTR5C_BYTE_MODE="1",
        D300_CTR5C_IRQ_VEC="0x1b", D300_CTR5C_VEC20="1",
        D300_CTR5C_VEC20_LVL="0x08", D300_CTR5C_TX_IRQ="1", D300_FW_DEV="1",
    )

    pa = subprocess.Popen([QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-serial", "none", "-D", log_a, "-d", "unimp"],
                          env=env_a, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pb = None
    try:
        time.sleep(2.45)
        pb = subprocess.Popen([QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none", "-D", log_b, "-d", "unimp"],
                              env=env_b, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(6.05)
    finally:
        stop_ev.set()
        for p in (pa, pb):
            if p:
                p.terminate()
                try: p.wait(timeout=3)
                except Exception: p.kill()

    print("\n--- B CTR5C log ---")
    for line in open(log_b, errors="ignore"):
        if "IPC TX byte" in line or "IPC RX byte" in line:
            print(" ", line.strip())

if __name__ == "__main__":
    main()
