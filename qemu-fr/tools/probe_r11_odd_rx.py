#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r11_odd_rx.py — R11：向 UART1 注入连续奇数奇偶字节（0x55），检验 0x3FF98 bit0 连续为 1 能否打通 set_flg(3)。"""
import json, os, sys, time, subprocess, shutil, socket, threading, struct
from pathlib import Path
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r11_uart86"


def main():
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU"); return 2
    import probe_natural_fat32 as pnf
    tmp = "/home/poohfch/d300work/r11odd"; shutil.rmtree(tmp, ignore_errors=True); os.makedirs(tmp)
    sock = os.path.join(tmp, "u1.sock"); log = os.path.join(tmp, "qemu.log")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(sock); srv.listen(1); srv.settimeout(10)
    data = bytes([0x55] * 24)
    def srv_run():
        try:
            c, _ = srv.accept(); time.sleep(0.8); c.sendall(data)
            end = time.time() + 8
            while time.time() < end:
                try:
                    c.settimeout(0.1)
                    if not c.recv(256): break
                except socket.timeout: pass
        except Exception as e: print("srv", e)
        finally: srv.close()
    threading.Thread(target=srv_run, daemon=True).start()
    env = pnf.base_env(D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B", D300_TIMER_MS="2",
                       D300_A_DISPATCH="1", D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock)
    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-serial", "none",
           "-monitor", "none", "-D", log, "-d", "unimp"]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(8.0); p.terminate(); p.wait()
    lines = open(log, errors="replace").read().splitlines()
    vec = [x for x in lines if "vec=0x23" in x]
    print("vec23 lines:", len(vec))
    for x in vec[:5]: print(" ", x)
    # Can't read mem after exit; just report log; use gdb? fallback quick parse qemu log for set_flg no.
    ART.mkdir(parents=True, exist_ok=True)
    (ART / "r11_odd_rx.log").write_text("\n".join(lines), errors="replace")
    print("injected bytes:", len(data), "all 0x55")
    return 0


if __name__ == "__main__":
    sys.exit(main())