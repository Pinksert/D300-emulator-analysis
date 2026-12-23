#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r8_wup_bp.py — R8：Z0 断点确认 vec0x23 ISR→回调槽→wup_tsk(5)，并检查 set_flg(3) 未达。

流程：D300_A_UART1=1 UART1_IRQ=1 + 注入 9 字节；Z0 断点 0x080D8A（vec 0x23 ISR）与
0xA6960（wup_tsk(5) 站点）。命中记录槽 0x3F074 值与关键内存；越过后采样 flag3/4/TCB。
无 QEMU 退出码 2。产物 results/analysis/artifacts/r8_wup_bp/。
"""
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
FWA = os.path.join(REPO, "data", "A3000111.bin")
QEMU = (os.environ.get("QEMU") or os.environ.get("D300_QEMU")
        or "/home/poohfch/qemu/build-fr/qemu-system-fr")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r8_wup_bp"
PASS = 0
FAIL = 0
INFOS = []


def info(tag, msg):
    INFOS.append([tag, msg]); print("INFO  [%s] %s" % (tag, msg))


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print("PASS  %s %s" % (name, detail))
    else:
        FAIL += 1; print("FAIL  %s %s" % (name, detail))


def main():
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU not executable:", QEMU); return 2
    tmp = tempfile.mkdtemp(prefix="r8_wup_")
    sock_path = os.path.join(tmp, "uart1.sock"); mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log"); port = None
    try:
        import probe_natural_fat32 as pnf
        import probe_fw_update_full as pf
        port = pnf.free_port()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path); srv.listen(1); srv.settimeout(10.0)

        def srv_run():
            try:
                conn, _ = srv.accept(); time.sleep(0.8)
                conn.sendall(bytes.fromhex("55aa00112233445566"))
                end = time.time() + 10
                while time.time() < end:
                    try:
                        conn.settimeout(0.1)
                        if not conn.recv(256): break
                    except socket.timeout:
                        pass
            except Exception as exc:
                info("srv", str(exc))
            finally:
                srv.close()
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
            g = pnf.Gdb(port)
            bps = [0x080D8A, 0xA6960]
            for a in bps:
                g.xfer(("Z0,%x,2" % a).encode(), timeout=3.0)
            g.cont()
            hpcs = []; slot_at_isr = None; hits = []
            dl = time.time() + 12.0
            while time.time() < dl and len(hits) < 2:
                r, _, _ = select.select([g.s], [], [], 0.1)
                if not r:
                    continue
                try:
                    pkt = g._recv_pkt(1.0)
                except Exception as e:
                    info("gdb", "pkt err: %s" % e); break
                if not pkt.startswith(b"T"):
                    continue
                rr = pf.Hmp(mon).cmd("info registers")
                m = re.search(r"PC=([0-9a-fA-F]+)", rr)
                pc = int(m.group(1), 16) if m else None
                hits.append(pc); hpcs.append("0x%X" % pc if pc else str(pc))
                m13 = re.search(r"r13=([0-9a-fA-F]+)", rr)
                if m13:
                    hpcs[-1] += "/r13=0x" + m13.group(1).lower()
                if pc == 0x080D8A:
                    slot_at_isr = struct.unpack(">I", g.read(0x3F074, 4))[0]
                    g.read(0x3FF90, 16)
                if pc in bps:
                    try:
                        g.xfer(("z0,%x,2" % pc).encode(), timeout=3.0)
                    except Exception:
                        pass
                g.cont()
            for a in bps:
                try:
                    g.xfer(("z0,%x,2" % a).encode(), timeout=3.0)
                except Exception:
                    pass
            g.cont(); time.sleep(1.0); g.interrupt(); time.sleep(0.1)
            def w(a, n=24):
                return struct.unpack(">%dI" % (n // 4), g.read(a, n))
            t1 = w(0x459FC); t5 = w(0x45AAC); t6 = w(0x45AD8)
            fl3 = w(0x45C58); fl4 = w(0x45C68)
            rr = pf.Hmp(mon).cmd("info registers")
            m = re.search(r"PC=([0-9a-fA-F]+)", rr)
            pc_final = int(m.group(1), 16) if m else None
            info("bp", "hits(hex)=%s slot_at_isr=0x%08X" % (
                hpcs, slot_at_isr if slot_at_isr is not None else 0xFFFFFFFF))
            info("final", "PC=%s T5=%s T1=%s T6=%s" % (
                hex(pc_final) if pc_final else None,
                ["%08X" % x for x in t5], ["%08X" % x for x in t1],
                ["%08X" % x for x in t6]))
            check("D1 断点 0x080D8A（vec 0x23 ISR）命中", 0x080D8A in hits, "hits=%s" % hpcs)
            check("D2 断点 0xA6960（wup_tsk(5) 站点）命中", 0xA6960 in hits, "hits=%s" % hpcs)
            check("D3 ISR 时回调槽 0x3F074 指向 wup 函数段 0xA6800..0xA6A30",
                  slot_at_isr is not None and 0x0A6800 <= slot_at_isr <= 0x0A6A30,
                  "slot=0x%08X" % (slot_at_isr or 0))
            check("D4 唤醒后 flag3 位模式仍 0（未到 set_flg(3)）", fl3[2] == 0,
                  "0x45C60=0x%08X" % fl3[2])
            check("D5 flag4 位模式仍 0", fl4[2] == 0, "0x45C70=0x%08X" % fl4[2])
            check("D6 Task1 仍 WAITING 等待 0x2000", (t1[2] & 0xF) == 4 and t1[5] == 0x2000,
                  "stat=0x%08X wait=0x%08X" % (t1[2], t1[5]))
            check("D7 Task6 仍 WAITING 等待 0x780", (t6[2] & 0xF) == 4 and t6[5] == 0x780,
                  "stat=0x%08X wait=0x%08X" % (t6[2], t6[5]))
            check("D8 Task5 仍为等待态（低状态码 0x4）", (t5[2] & 0xF) == 4,
                  "stat=0x%08X" % t5[2])
            check("D9 终态 PC=0xFE510 idle", pc_final == 0xFE510,
                  "pc=%s" % (hex(pc_final) if pc_final else None))
            res = {"pass": PASS, "fail": FAIL, "hits": hpcs,
                   "slot_at_isr": slot_at_isr, "pc_final": pc_final,
                   "t1": ["%08X" % x for x in t1], "t5": ["%08X" % x for x in t5],
                   "t6": ["%08X" % x for x in t6],
                   "flag3": ["%08X" % x for x in fl3],
                   "flag4": ["%08X" % x for x in fl4], "infos": INFOS}
        finally:
            if g is not None:
                try: g.close()
                except OSError: pass
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=2)
                except subprocess.TimeoutExpired: p.kill()
        ART.mkdir(parents=True, exist_ok=True)
        (ART / "r8_wup_bp.json").write_text(json.dumps(res, ensure_ascii=False, indent=2))
        (ART / "r8_wup_bp.log").write_text("\n".join("%s %s" % (t, m) for t, m in INFOS) + "\n")
        print("PASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)))
        return 0 if FAIL == 0 else 1
    except Exception as e:
        print("ERROR:", e); return 2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())