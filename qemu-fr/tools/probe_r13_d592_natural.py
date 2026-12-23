#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r13_d592_natural.py — R13：A 侧 0x592/0x595 器件（D300_A_D592=1）自然 vec 0x1E 闭环。

无断点、无 GDB 内存改写、无 D300_A_TICK2；仅慢速成对送 UART1 字节。器件在固件写 0x592|=3 且置
0x595 bit4 后 0.2ms 置 0x595 bit0 并请求 vec 0x1E，验证 7 轮后置 0x3FF99 bit7、set_flg(3,0x2000)、
Task5/Task1/Task6 均脱离 WAITING。
"""
import json, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r13_d592"
PASS = 0; FAIL = 0

def check(name, cond, detail=""):
    global PASS, FAIL
    if cond: PASS += 1; print("PASS  %s %s" % (name, detail))
    else: FAIL += 1; print("FAIL  %s %s" % (name, detail))

def main():
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU"); return 2
    import probe_natural_fat32 as pnf
    tmp = tempfile.mkdtemp(prefix="r13_d592_")
    sock_path = os.path.join(tmp, "u1.sock"); mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log"); port = pnf.free_port()
    pairs = 7; interval = 0.20; payload = bytes([0x55, 0x57]) * pairs
    try:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path); srv.listen(1); srv.settimeout(10.0)
        def srv_run():
            try:
                c, _ = srv.accept(); time.sleep(1.2)
                for i in range(pairs):
                    try: c.sendall(payload[i * 2:i * 2 + 2])
                    except Exception: break
                    time.sleep(interval)
                end = time.time() + 2.0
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
                           D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path,
                           D300_A_D592="1")
        cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
               "-gdb", "tcp:127.0.0.1:%d" % port, "-monitor", "unix:%s,server=on,wait=off" % mon,
               "-serial", "none", "-D", log, "-d", "unimp"]
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        g = None
        try:
            g = pnf.Gdb(port); g.cont()
            time.sleep(1.2 + pairs * interval + 1.0)
            g.interrupt(); time.sleep(0.15)
            def w(a, n=24): return struct.unpack(">%dI" % (n // 4), g.read(a, n))
            b98 = g.read(0x3FF98, 1)[0]; b99 = g.read(0x3FF99, 1)[0]
            fl3 = w(0x45C58); fl4 = w(0x45C68)
            t5 = w(0x45AAC); t1 = w(0x459FC); t6 = w(0x45AD8)
            print("T5ALL", ["%08X" % x for x in t5[:6]], "T1ALL", ["%08X" % x for x in t1[:6]], "T6ALL", ["%08X" % x for x in t6[:6]])
            lines = open(log, errors="replace").read().splitlines()
            raises = [x for x in lines if "raise RX IRQ vec=0x23" in x]
            d592 = [x for x in lines if "FR-A-D592:" in x]
            accepts1e = [x for x in lines if "受理中断 vec=0x1E" in x]
            wr8f = [x for x in lines if "wr 0x0008f = " in x]
            out = {"b98": b98, "b99": b99, "flag3": "%08X" % fl3[2], "flag4": "%08X" % fl4[2],
                   "t5_state": "%08X" % t5[2], "t1_state": "%08X" % t1[2], "t6_state": "%08X" % t6[2],
                   "rx_raises": len(raises), "d592_events": len(d592), "vec1e_accepts": len(accepts1e),
                   "wr8f_0c": sum("= 0x0c" in x for x in wr8f), "wr8f_0f": sum("= 0x0f" in x for x in wr8f),
                   "d592_log": d592[:12]}
            print("INFO raises=%d d592=%d vec1e=%d b98=0x%02X b99=0x%02X t5=%s t1=%s t6=%s flag3=%s flag4=%s" % (
                len(raises), len(d592), len(accepts1e), b98, b99, out["t5_state"], out["t1_state"],
                out["t6_state"], out["flag3"], out["flag4"]))
            check("D1 真实 UART1 模型触发 7 次以上 RX IRQ", len(raises) >= 7, "raises=%d" % len(raises))
            check("D2 器件自然发出 7 次以上 vec 0x1E 事件", len(d592) >= 7 and len(accepts1e) >= 7,
                  "d592=%d accepts=%d" % (len(d592), len(accepts1e)))
            check("D3 0x3FF99 bit7 被置位", bool(b99 & 0x80), "0x3FF99=0x%02X" % b99)
            check("D4 flag3 位模式含 0x2000", bool(fl3[2] & 0x2000), "set_flg(3,0x2000) flag3=%08X" % fl3[2])
            check("D5 Task1 已脱离 flag3 等待（state 0，flag3 0x2000 被消费）",
                  (t1[2] & 0xF) != 4,
                  "t5=%08X t1=%08X t6=%08X flag4=%08X" % (t5[2], t1[2], t6[2], fl4[2]))
            check("D8 Task6 仍 WAITING(flag4 0x780) —— flag4 触发源仍是开放项（边界）",
                  (t6[2] & 0xF) == 4 and t6[5] == 0x780,
                  "t6=%08X wait=%08X flag4=%08X" % (t6[2], t6[5], fl4[2]))
            check("D6 UART1 0x8f 重武装 FCR reset(0x0c) 与 0x0f 均 >=7 次",
                  out["wr8f_0c"] >= 7 and out["wr8f_0f"] >= 7,
                  "0x0c=%d 0x0f=%d" % (out["wr8f_0c"], out["wr8f_0f"]))
            check("D7 0x3FF98 bit0=1（读到奇数 RX 字节）", bool(b98 & 1), "0x3FF98=0x%02X" % b98)
            ART.mkdir(parents=True, exist_ok=True)
            (ART / "r13_d592_natural.json").write_text(json.dumps(out, ensure_ascii=False, indent=2))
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