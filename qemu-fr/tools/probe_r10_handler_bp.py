#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r10_handler_bp.py — R10：断点抓 0xA6938 handler 入口/写入点与 0xA64C8 门现场寄存器。

断点：0x080D8A(ISR)、0xA6938(handler 入口)、0xA694A(stb 写 0x3FF98)、0xA64C8(bit0 测试)、
0xA64E2(置 0x3FF99 bit7)；记录各命中寄存器全文摘要、0x3FF98/99、0x3FE64。
"""
import json, os, re, select, shutil, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
FWA = os.path.join(REPO, "data", "A3000111.bin")
QEMU = (os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r10_bp"
PASS = 0; FAIL = 0; INFOS = []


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
    tmp = tempfile.mkdtemp(prefix="r10_bp_")
    sock_path = os.path.join(tmp, "uart1.sock"); mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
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
                    except socket.timeout: pass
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
            bps = [0x080D8A, 0xA6938, 0xA694A, 0xA64C8, 0xA64E2]
            for a in bps:
                g.xfer(("Z0,%x,2" % a).encode(), timeout=3.0)
            g.cont()
            hits = []; records = []; state = {}
            dl = time.time() + 14.0
            while time.time() < dl and len(hits) < 14:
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
                hits.append(pc)
                if len(records) == 0:
                    info("regs_fmt", " | ".join(x.strip() for x in rr.splitlines() if x.strip())[:520])
                regs = {k: int(v, 16) for k, v in re.findall(r"(?i)(?:r(\d+))[=:]\s*0?x?([0-9a-fA-F]+)", rr)}
                b98 = g.read(0x3FF98, 2)
                w86 = struct.unpack(">H", g.read(0x86, 2))[0]
                w64 = struct.unpack(">H", g.read(0x3FE64, 2))[0]
                state = {"pc": pc, "r0": regs.get("0"), "r12": regs.get("12"),
                         "r13": regs.get("13"), "r8": regs.get("8"), "r9": regs.get("9"),
                         "b98": b98.hex(), "w86": "0x%04X" % w86, "w3fe64": "0x%04X" % w64}
                records.append(state)
                info("hit%d" % len(hits), "pc=0x%X r0=%s r12=%s r13=%s b98=%s w86=%s" % (
                    pc or 0, state["r0"], state["r12"], state["r13"], state["b98"], state["w86"]))
                if pc == 0x080D8A:
                    info("slot", "0x3F074=0x%08X" % struct.unpack(">I", g.read(0x3F074, 4))[0])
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
            info("final", "T5=%s T1=%s T6=%s flag3=%08X flag4=%08X" % (
                ["%08X" % x for x in t5[:6]], ["%08X" % x for x in t1[:6]],
                ["%08X" % x for x in t6[:6]], fl3[2], fl4[2]))
            hpcs = ["0x%X" % x if x else "None" for x in hits]
            check("B1 ISR 0x080D8A 命中", 0x080D8A in hits, "hits=%s" % hpcs)
            check("B2 handler 0xA6938 命中", 0xA6938 in hits, "hits=%s" % hpcs)
            check("B3 stb 站点 0xA694A 命中", 0xA694A in hits, "hits=%s" % hpcs)
            info("set7", "0xA64E2 hit=%s hits=%s" % (0xA64E2 in hits, hpcs))
            st95 = [r for r in records if r["pc"] == 0xA694A]
            ok_val = bool(st95 and st95[0]["r0"] is not None and st95[0]["r13"] is not None
                          and st95[0]["r0"] == st95[0]["r13"] and st95[0]["r0"] <= 0xFF)
            check("B5 0xA694A 处 r0==r13<=0xFF（dmovh @0x86 返回值直写 0x3FF98）", ok_val,
                  str(st95[0] if st95 else None))
            # r13 at stb should be 0xAA (loaded by 0xA6938 dmovh from direct page 0x86)
            ent = [r for r in records if r["pc"] == 0xA6938]
            check("B6 0xA6938 入口直接页 0x86=0x00AA（dmovh 载入 r13 的来源）",
                  bool(ent and ent[0]["w86"] == "0x00AA"),
                  str(ent[0] if ent else None))
            st95b = [r for r in records if r["pc"] == 0xA694A and r["r0"] == r["r13"]]
            check("B6b 0xA694A 处 r0 与 r13 同值（写源为 0x86 返回值）", bool(st95b),
                  str(st95b[0] if st95b else None))
            # b98 after handler / at gate
            gate = [r for r in records if r["pc"] == 0xA64C8]
            gate_byte = int(gate[0]["b98"][:2], 16) if gate else None
            info("gate", "0x3FF98@0xA64C8=0x%02X bit0=%s set7_hit=%s" % (
                gate_byte if gate_byte is not None else -1,
                (gate_byte & 1) if gate_byte is not None else "?",
                0xA64E2 in hits))
            check("B7 0xA64C8 门现场记录到 0x3FF98 字节", gate_byte is not None,
                  str(gate[0] if gate else None))
            art = ART; art.mkdir(parents=True, exist_ok=True)
            (art / "r10_handler_bp.json").write_text(json.dumps(
                {"pass": PASS, "fail": FAIL, "hits": hpcs, "records": records,
                 "infos": INFOS, "final": {"t5": ["%08X" % x for x in t5],
                 "t1": ["%08X" % x for x in t1], "t6": ["%08X" % x for x in t6],
                 "flag3": "%08X" % fl3[2], "flag4": "%08X" % fl4[2]}},
                ensure_ascii=False, indent=2))
            info("done", "PASS=%d FAIL=%d" % (PASS, FAIL))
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