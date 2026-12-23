#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r12_rx_stall.py — R12 反证：仅慢速成对送 UART1 字节（无 vec 0x1E）无法连续 7 轮。

第一对字节触发 RX IRQ → 0xA6938 把 0x8f 写 0 → 关 RX 使能并把 0x3FF98 写成奇数（bit0=1）；
Task5 走 0xA64CC→0xA64EA 并在 0xA652A slp_tsk 等 vec 0x1E；无人重武装 UART1，后续字节不再产生 IRQ。
"""
import json, os, select, shutil, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r12_rx7"
PASS = 0; FAIL = 0

def check(name, cond, detail=""):
    global PASS, FAIL
    if cond: PASS += 1; print("PASS  %s %s" % (name, detail))
    else: FAIL += 1; print("FAIL  %s %s" % (name, detail))

def main():
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU"); return 2
    import probe_natural_fat32 as pnf
    tmp = tempfile.mkdtemp(prefix="r12_stall_")
    sock_path = os.path.join(tmp, "u1.sock"); mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log"); port = pnf.free_port()
    pairs = 12; interval = 0.18; payload = bytes([0x55, 0x57]) * pairs
    try:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path); srv.listen(1); srv.settimeout(10.0)
        def srv_run():
            try:
                c, _ = srv.accept(); time.sleep(1.0)
                for i in range(pairs):
                    try: c.sendall(payload[i * 2:i * 2 + 2])
                    except Exception: break
                    time.sleep(interval)
                end = time.time() + 1.5
                while time.time() < end:
                    try:
                        c.settimeout(0.1)
                        if not c.recv(256): break
                    except socket.timeout: pass
            except Exception as e: print("srv", e)
            finally: srv.close()
        threading.Thread(target=srv_run, daemon=True).start()
        env = pnf.base_env(D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
                           D300_TIMER_MS="2", D300_A_DISPATCH="1",
                           D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path)
        cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
               "-gdb", "tcp:127.0.0.1:%d" % port, "-monitor", "unix:%s,server=on,wait=off" % mon,
               "-serial", "none", "-D", log, "-d", "unimp"]
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        g = None
        try:
            g = pnf.Gdb(port); g.cont()
            time.sleep(1.0 + pairs * interval + 2.2)
            g.interrupt(); time.sleep(0.15)
            def w(a, n=24): return struct.unpack(">%dI" % (n // 4), g.read(a, n))
            b98 = g.read(0x3FF98, 1)[0]; b99 = g.read(0x3FF99, 1)[0]
            fl3 = w(0x45C58); fl4 = w(0x45C68)
            t5 = w(0x45AAC); t1 = w(0x459FC); t6 = w(0x45AD8)
            lines = open(log, errors="replace").read().splitlines()
            raises = [x for x in lines if "raise RX IRQ vec=0x23" in x]
            wr8f = [x for x in lines if "wr 0x0008f = " in x]
            out = {"b98": b98, "b99": b99, "flag3": "%08X" % fl3[2], "flag4": "%08X" % fl4[2],
                   "t5_state": "%08X" % t5[2], "t1_state": "%08X" % t1[2], "t6_state": "%08X" % t6[2],
                   "raise_count": len(raises), "wr8f_tail": wr8f[-12:]}
            print("INFO raise=%d b98=0x%02X b99=0x%02X t5=%s t1=%s t6=%s wr8f=%s" % (
                len(raises), b98, b99, out["t5_state"], out["t1_state"], out["t6_state"], wr8f[-5:]))
            check("D1 12 对慢速字节只触发 1 次 RX IRQ（handler 把 0x8f 写 0）", len(raises) == 1,
                  "raises=%d" % len(raises))
            check("D2 0x3FF98 bit0=1（读到奇数 RX 字节）", bool(b98 & 1), "0x3FF98=0x%02X" % b98)
            check("D3 0x3FF99 bit7 仍为 0", not (b99 & 0x80), "0x3FF99=0x%02X" % b99)
            check("D4 flag3 未被 set_flg(3,0x2000)", not (fl3[2] & 0x2000), "flag3=%08X" % fl3[2])
            check("D5 Task5/Task1/Task6 仍 WAITING", all((x[2] & 0xF) == 4 for x in (t5, t1, t6)),
                  "t5=%08X t1=%08X t6=%08X" % (t5[2], t1[2], t6[2]))
            last0 = max((i for i, x in enumerate(wr8f) if "= 0x00" in x), default=-1)
            check("D6 日志末次 0x8f=0x00 之后无重武装写入（无 0x0c/0x0f）",
                  last0 >= 0 and all(("= 0x0c" not in x and "= 0x0f" not in x) for x in wr8f[last0 + 1:]),
                  "wr8f_tail=%s" % wr8f[-4:])
            ART.mkdir(parents=True, exist_ok=True)
            (ART / "r12_rx_stall.json").write_text(json.dumps(out, ensure_ascii=False, indent=2))
            print("PASS=%d FAIL=%d" % (PASS, FAIL))
            return 0 if FAIL == 0 else 1
        finally:
            if g is not None:
                try: g.detach()
                except Exception: pass
            p.terminate()
            try: p.wait(timeout=3)
            except Exception: p.kill()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())