#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r10_watch_src.py — R10：watch 0x86 直接页状态字与 0x3FF98/0x3FF99，追 0x3FF98=0xAA 来源。"""
import json, os, sys, time, subprocess, shutil, socket, threading
from pathlib import Path
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r10_bp"


def main():
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU"); return 2
    import probe_natural_fat32 as pnf
    tmp = "/home/poohfch/d300work/r10watch"
    shutil.rmtree(tmp, ignore_errors=True); os.makedirs(tmp)
    sock = os.path.join(tmp, "uart1.sock"); watch = os.path.join(tmp, "watch.log")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(sock); srv.listen(1); srv.settimeout(10)
    def srv_run():
        try:
            c, _ = srv.accept(); time.sleep(0.8); c.sendall(bytes.fromhex("55aa00112233445566"))
            end = time.time() + 2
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
    env["D300_WATCH"] = "0x86"; env["D300_WATCH_LEN"] = "2"; env["D300_WATCH_LOG"] = watch
    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-serial", "none",
           "-monitor", "none", "-D", os.path.join(tmp, "qemu.log"), "-d", "unimp"]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(6.5); p.terminate(); p.wait()
    wtxt = open(watch, errors="replace").read() if os.path.exists(watch) else ""
    print(wtxt[-3000:])
    lines = [x for x in wtxt.splitlines() if x.startswith("W ")]
    non0 = [x for x in lines if "new=00" not in x]
    print("LINES=%d NONZERO=%d" % (len(lines), len(non0)))
    # Save artifact
    ART.mkdir(parents=True, exist_ok=True)
    (ART / "r10_watch_0x86.log").write_text(wtxt, errors="replace")
    # pass: 0x86 在 boot+UART1 IRQ 期间 0 次 CPU 写 -> handler 读到初值 0x00AA
    ok = (len(lines) == 0)
    print("PASS" if ok else "FAIL", "0x86 writes during boot+UART1=%d (expected 0, keeps 0xAA)" % len(lines))
    (ART / "r10_watch_0x86.json").write_text(json.dumps(
        {"lines": len(lines), "nonzero": len(non0), "ok": ok, "raw": lines}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())