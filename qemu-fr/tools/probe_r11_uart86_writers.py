#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r11_uart86_writers.py — R11：断点追踪谁把 0xAA/11/22 写进 UART1 offset 6 (0x86)。"""
import json, os, re, select, shutil, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
FWA = os.path.join(REPO, "data", "A3000111.bin")
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r11_uart86"
# dmovh op1=1 (store r13 -> @0x86) sites
WRITERS = [0xA658E,0xA6594,0xA661C,0xA662A,0xA6632,0xA664A,0xA6666,0xA6704,
           0xA6718,0xA6720,0xA6730,0xA6746,0xA67B0,0xA6804,0xA680A,0xA6868,
           0xA69EA,0xA6A06,0x0F875C]


def main():
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU"); return 2
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf
    tmp = tempfile.mkdtemp(prefix="r11_86_")
    sock_path = os.path.join(tmp, "u1.sock"); mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log"); port = pnf.free_port()
    try:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(sock_path); srv.listen(1); srv.settimeout(10.0)
        def srv_run():
            try:
                c, _ = srv.accept(); time.sleep(0.8); c.sendall(bytes.fromhex("55aa00112233445566"))
                end = time.time() + 8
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
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        g = None
        try:
            g = pnf.Gdb(port)
            bps = WRITERS + [0x080D8A, 0xA6938]
            for a in bps:
                try: g.xfer(("Z0,%x,2" % a).encode(), timeout=3.0)
                except Exception: pass
            g.cont()
            hits = []; recs = []
            dl = time.time() + 12.0
            while time.time() < dl and len(hits) < 30:
                r, _, _ = select.select([g.s], [], [], 0.1)
                if not r: continue
                try: pkt = g._recv_pkt(1.0)
                except Exception as e:
                    print("gdb", e); break
                if not pkt.startswith(b"T"): continue
                rr = pf.Hmp(mon).cmd("info registers")
                m = re.search(r"PC=([0-9a-fA-F]+)", rr)
                pc = int(m.group(1), 16) if m else None
                regs = {k: int(v, 16) for k, v in re.findall(r"(?i)(?:r(\d+))[=:]\s*0?x?([0-9a-fA-F]+)", rr)}
                w86 = struct.unpack(">H", g.read(0x86, 2))[0]
                recs.append({"pc": pc, "r13": regs.get("13"), "w86": w86})
                hits.append(pc)
                print("HIT pc=0x%X r13=%s w86=0x%04X" % (pc or 0, regs.get("13"), w86))
                try: g.xfer(("z0,%x,2" % pc).encode(), timeout=3.0)
                except Exception: pass
                # after key points remove many bps to speed? keep
                g.cont()
            for a in bps:
                try: g.xfer(("z0,%x,2" % a).encode(), timeout=3.0)
                except Exception: pass
            # summarize write values
            writes = [r for r in recs if r["pc"] in WRITERS]
            print("hits=%d writes=%d" % (len(hits), len(writes)))
            for w in writes:
                print("WRITE pc=0x%X r13=%s low=0x%02X" % (w["pc"], w["r13"], (w["r13"] or 0) & 0xFF))
            w1 = any(w["pc"] == 0xA6804 and ((w["r13"] or 0) & 0xFF) == 5 for w in writes)
            w2 = any(w["pc"] == 0xA680A and ((w["r13"] or 0) & 0xFF) == 0 for w in writes)
            # at hit of 0xA680A, prior 0xA6804 write must be visible as 0x0005
            w3 = any(r["pc"] == 0xA680A and r["w86"] == 0x0005 for r in recs)
            for name, ok in [("W1 断点命中 0xA6804 且写入值低字节=5", w1),
                             ("W2 断点命中 0xA680A 且写入值低字节=0", w2),
                             ("W3 0xA6804 写后 0x86 半字读回=0x0005（UART1 +6/+7 寄存器）", w3)]:
                print(("PASS  " if ok else "FAIL  ") + name)
            res = {"pass": sum([w1, w2, w3]), "fail": sum([not w1, not w2, not w3]),
                   "hits": ["0x%X" % x if x else None for x in hits], "recs": recs,
                   "writes": [{"pc": "0x%X" % w["pc"], "r13": w["r13"], "low": (w["r13"] or 0) & 0xFF} for w in writes]}
            ART.mkdir(parents=True, exist_ok=True)
            (ART / "r11_uart86_writers.json").write_text(json.dumps(res, ensure_ascii=False, indent=2))
            print("PASS=%d FAIL=%d" % (res["pass"], res["fail"]))
            return 0 if res["fail"] == 0 else 1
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