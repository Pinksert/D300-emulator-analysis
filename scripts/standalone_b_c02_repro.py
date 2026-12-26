#!/usr/bin/env python3
"""5-second standalone d300-b repro for cmd 0x01 -> 0xFF -> TX #24 (0x01) -> cmd 0x02 -> TX #44 (0xFE)."""
import os, socket, subprocess, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = os.environ.get("QEMU_FR", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
FWB = os.path.join(ROOT, "data", "B3000111.bin")

def main():
    tmp = tempfile.mkdtemp(prefix="d300_b_repro_")
    ctr_sock = os.path.join(tmp, "ctr.sock")
    log_b = os.path.join(tmp, "b.log")
    env_b = os.environ.copy()
    env_b.update(dict(
        D300_DISPATCH="1", D300_EVT="1", D300_DONE="1",
        D300_CTR5C_SOCK=ctr_sock, D300_CTR5C_BYTE_MODE="1",
        D300_CTR5C_IRQ_VEC="0x1b", D300_CTR5C_VEC20="1",
        D300_CTR5C_VEC20_LVL="0x08", D300_CTR5C_TX_IRQ="1", D300_FW_DEV="1",
    ))

    def serve():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(ctr_sock); srv.listen(1); srv.settimeout(5.0)
        try:
            c, _ = srv.accept(); c.settimeout(0.01)
            def recv_until(nbytes, timeout=0.5):
                buf = bytearray(); end = time.time() + timeout
                while len(buf) < nbytes and time.time() < end:
                    try:
                        d = c.recv(nbytes - len(buf))
                        if d: buf.extend(d)
                    except socket.timeout: pass
                return bytes(buf)
            print(f"B->A: {recv_until(1,0.5).hex(' ')}")
            c.sendall(b"\x00")
            print(f"B->A (c01): {recv_until(7,0.5).hex(' ')}")
            c.sendall(b"\xff")
            print(f"B->A (after ff): {recv_until(4,0.1).hex(' ')}")
            for b in [0x02, 0x06, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0xe5, 0x00]:
                c.sendall(bytes([b]))
                print(f"A->B: {b:02x}  B->A: {recv_until(1,0.05).hex(' ')}")
            c.close()
        finally: srv.close()

    th = threading.Thread(target=serve, daemon=True); th.start()
    pb = subprocess.Popen([QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none", "-D", log_b, "-d", "unimp"],
                          env=env_b, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try: th.join(timeout=5.0)
    finally:
        pb.terminate()
        try: pb.wait(timeout=3)
        except Exception: pb.kill()

    print("\n--- B CTR5C log ---")
    for line in open(log_b, errors="ignore"):
        if "IPC TX byte" in line or "IPC RX byte" in line:
            print(" ", line.strip())

if __name__ == "__main__":
    main()
