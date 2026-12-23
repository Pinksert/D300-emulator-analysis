#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r11_odd_state.py — R11：无断点注入 24×0x55，gdb 采样 0x3FF98/0x3FF99/flag3/T5。"""
import json, os, sys, time, subprocess, shutil, socket, threading, struct, tempfile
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
    tmp = tempfile.mkdtemp(prefix="r11o_")
    sock = os.path.join(tmp, "u1.sock"); port = pnf.free_port()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(sock); srv.listen(1); srv.settimeout(10)
    def srv_run():
        try:
            c, _ = srv.accept(); time.sleep(0.8)
            for i in range(16):
                c.sendall(bytes([0x55]))
                time.sleep(0.25)
            end = time.time() + 4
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
    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port, "-monitor", "none", "-serial", "none",
           "-D", os.path.join(tmp, "qemu.log"), "-d", "unimp"]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    g = None
    try:
        g = pnf.Gdb(port); g.cont(); time.sleep(8.0); g.interrupt(); time.sleep(0.1)
        def w(a, n=24): return struct.unpack(">%dI" % (n//4), g.read(a, n))
        t5 = w(0x45AAC); t1 = w(0x459FC); t6 = w(0x45AD8); fl3 = w(0x45C58); fl4 = w(0x45C68)
        b98 = g.read(0x3FF98, 2).hex(); b99 = g.read(0x3FF99, 2).hex()
        b64 = struct.unpack(">H", g.read(0x3FE64, 2))[0]
        res = {"t5": ["%08X" % x for x in t5[:6]], "t1": ["%08X" % x for x in t1[:6]],
               "t6": ["%08X" % x for x in t6[:6]], "flag3": "%08X" % fl3[2],
               "flag4": "%08X" % fl4[2], "b98": b98, "b99": b99, "w3fe64": "0x%04X" % b64}
        print(json.dumps(res, ensure_ascii=False, indent=1))
        ART.mkdir(parents=True, exist_ok=True)
        (ART / "r11_odd_state.json").write_text(json.dumps(res, ensure_ascii=False, indent=2))
        ok = (fl3[2] != 0) or (int(b99[:2], 16) & 0x80)
        # 事实断言：全 0x55 流下 0x3FF98/0x3FE64 = 0x55（UART1 RDR 收到字节），但 bit0=1 单次仍不足
        b98_byte = int(b98[:2], 16)
        o1 = (b98_byte == 0x55)
        o2 = (b64 == 0x0055)
        o3 = (fl3[2] == 0 and (int(b99[:2], 16) & 0x80) == 0)
        for name, okk in [("O1 全 0x55 流：0x3FF98=0x55（UART1 RDR 收到字节）", o1),
                          ("O2 0x3FE64=0x0055（handler 转存同一字节）", o2),
                          ("O3 flag3=0 且 0x3FF99 bit7=0（bit0=1 单次仍不足 7 轮）", o3)]:
            print(("PASS  " if okk else "FAIL  ") + name)
        res["checks"] = {"O1": o1, "O2": o2, "O3": o3, "flag3_reached": ok}
        ART.mkdir(parents=True, exist_ok=True)
        (ART / "r11_odd_state.json").write_text(json.dumps(res, ensure_ascii=False, indent=2))
        print("PASS=%d FAIL=%d" % (sum([o1, o2, o3]), sum([not o1, not o2, not o3])))
        return 0 if (o1 and o2 and o3) else 1
    finally:
        if g is not None:
            try: g.detach()
            except Exception: pass
        p.terminate()
        try: p.wait(timeout=3)
        except Exception: p.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())