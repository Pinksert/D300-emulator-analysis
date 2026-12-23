#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r7_task6_callback.py — R7：Task6 等待/ wup_tsk(5) 回调槽 + UART1 vec 0x23 实跑。

静态事实（报告）：Task6 在 0x0A7FC6 wai_flg(flag4, mask 0x780, mode 2)；wup_tsk(5) 六站点
在共享回调处理函数 0xA687A/0xA6964 等；回调槽 0x3F074 由 Task5 链注册（0xA66CC→0xA66D4 写 0xA687A）；
vec 0x23（UART1 RX，ISR 0x080D8A）读取槽 0x3F074 非空则 call。
动态：D300_A_UART1=1 D300_A_UART1_IRQ=1 + AF_UNIX 注入 9 字节 → 等 vec 0x23 受理后采样。
无 QEMU 退出码 2。产物 results/analysis/artifacts/r7_task6_callback/。
"""
import json
import os
import re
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r7_task6_callback"
PASS = 0
FAIL = 0
INFOS = []


def info(tag, msg):
    INFOS.append([tag, msg])
    print("INFO  [%s] %s" % (tag, msg))


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS  %s %s" % (name, detail))
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, detail))


def main():
    tmp = tempfile.mkdtemp(prefix="r7_task6_")
    sock_path = os.path.join(tmp, "uart1.sock")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    port = None
    try:
        import probe_natural_fat32 as pnf
        import probe_fw_update_full as pf
        port = pnf.free_port()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        srv.settimeout(10.0)

        def srv_run():
            try:
                conn, _ = srv.accept()
                time.sleep(0.8)
                conn.sendall(bytes.fromhex("55aa00112233445566"))
                end = time.time() + 8.0
                while time.time() < end:
                    try:
                        conn.settimeout(0.1)
                        if not conn.recv(256):
                            break
                    except socket.timeout:
                        pass
            except Exception as exc:
                info("srv", "socket server ended: %s" % exc)
            finally:
                try:
                    srv.close()
                except OSError:
                    pass

        threading.Thread(target=srv_run, daemon=True).start()
        env = pnf.base_env(D300_A_ADC="1", D300_A_TICK="1",
                           D300_TIMER_VEC="0x2B", D300_TIMER_MS="2",
                           D300_A_DISPATCH="1", D300_A_UART1="1",
                           D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path)
        cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none",
               "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
               "-monitor", "unix:%s,server=on,wait=off" % mon,
               "-serial", "none", "-D", log, "-d", "unimp"]
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        g = None
        try:
            g = pnf.Gdb(port)
            g.cont()
            hit = False
            dl = time.time() + 10.0
            while time.time() < dl:
                if os.path.exists(log):
                    txt = open(log, errors="replace").read()
                    if "受理中断 vec=0x23" in txt and "-> 0x00080d8a" in txt:
                        hit = True
                        break
                time.sleep(0.1)
            time.sleep(0.5)
            g.interrupt()
            time.sleep(0.1)

            def w(a, n=24):
                return struct.unpack(">%dI" % (n // 4), g.read(a, n))

            t5 = w(0x45AAC); t6 = w(0x45AD8); t1 = w(0x459FC)
            fl3 = w(0x45C58); fl4 = w(0x45C68); slot = w(0x3F074)
            regs = pf.Hmp(mon).cmd("info registers")
            m = re.search(r"PC=([0-9a-fA-F]+)", regs)
            pc = int(m.group(1), 16) if m else None
            txt = open(log, errors="replace").read() if os.path.exists(log) else ""
            info("dynamic", "T5=%s T6=%s T1=%s fl3=%s fl4=%s slot=%s" % (
                ["%08X" % x for x in t5], ["%08X" % x for x in t6],
                ["%08X" % x for x in t1], ["%08X" % x for x in fl3],
                ["%08X" % x for x in fl4], ["%08X" % x for x in slot]))
            check("D1 UART1 RX IRQ raise vec=0x23 日志", "raise RX IRQ vec=0x23" in txt)
            check("D2 vec 0x23 被受理并进入 ISR 0x080D8A", hit)
            check("D3 回调槽 0x3F074 为 wup 处理函数（0xA6800..0xA6A30）",
                  0x0A6800 <= slot[0] <= 0x0A6A30, "slot=0x%08X" % slot[0])
            check("D4 Task5 TCB 仍 WAITING（低状态码 0x4）", (t5[2] & 0xF) == 4,
                  "stat=0x%08X" % t5[2])
            check("D5 flag3 位模式字仍 0", fl3[2] == 0, "0x45C60=0x%08X" % fl3[2])
            check("D6 flag4 对象模式仍 0", fl4[2] == 0, "0x45C70=0x%08X" % fl4[2])
            check("D7 Task6 仍 WAITING 且等待 0x780",
                  (t6[2] & 0xF) == 4 and t6[5] == 0x780,
                  "stat=0x%08X wait=0x%08X" % (t6[2], t6[5]))
            check("D8 Task1 仍 WAITING 且等待 0x2000",
                  (t1[2] & 0xF) == 4 and t1[5] == 0x2000,
                  "stat=0x%08X wait=0x%08X" % (t1[2], t1[5]))
            check("D9 终态 PC=0xFE510 idle", pc == 0xFE510,
                  "pc=%s" % (hex(pc) if pc else None))
            res = {"pass": PASS, "fail": FAIL, "hit_vec23": hit,
                   "t5": ["%08X" % x for x in t5], "t6": ["%08X" % x for x in t6],
                   "t1": ["%08X" % x for x in t1],
                   "flag3": ["%08X" % x for x in fl3],
                   "flag4": ["%08X" % x for x in fl4],
                   "slot3F074": ["%08X" % x for x in slot],
                   "pc": pc, "infos": INFOS}
        finally:
            if g is not None:
                try:
                    g.close()
                except OSError:
                    pass
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
        ART.mkdir(parents=True, exist_ok=True)
        (ART / "r7_task6_callback.json").write_text(
            json.dumps(res, ensure_ascii=False, indent=2))
        (ART / "r7_task6_callback.log").write_text(
            "\n".join("%s %s" % (t, m) for t, m in INFOS) + "\n")
        print("PASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)))
        return 0 if FAIL == 0 else 1
    except Exception as e:
        print("ERROR:", e)
        return 2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())