#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r12_cycle7.py — R12：7 轮自然事件状态机闭环（UART1 RX → 0xA64EA/vec0x1E → r8 累到 7）。

发现：bit0=1 时 0xA64CC 调 0xA64EA，后者注册 vec 0x1E 回调槽 0x3F054=0xA6A1A 并在 0xA652A slp_tsk；
vec 0x1E ISR 0x080C52 在 0x595 bit0=1 时清 bit0 并 call 槽→wup_tsk(5)，Task5 回到 0xA64CE r8++ 再重武装 UART1。

边界：QEMU 模型未实现 0x592/0x595 设备；本探针用 D300_A_TICK2 vec=0x1E 提供周期向量，并在 0xA652A 处
由 gdb 置 0x595 bit0 模拟设备事件；属于受控替身，不声称自然器件已闭合。UART1 RX 侧为真实模型事件。
"""
import json, os, re, select, shutil, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r12_rx7"
PASS = 0; FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print("PASS  %s %s" % (name, detail))
    else:
        FAIL += 1; print("FAIL  %s %s" % (name, detail))


def dec_ins(off):
    sys.path.insert(0, os.path.join(REPO, "emu"))
    from fr_emu import TABLE
    data = open(FWA, "rb").read()
    ins = TABLE.decode(data, off - 0x80000)
    return ins[0], dict(ins[2])


def main():
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU"); return 2
    # ---- 静态断言：状态机与重武装 ----
    mn, v = dec_ins(0xA6958)
    check("S1 0xA6938 末尾 dmovb @0x8f 写 r13（=0: 清 RX IRQ 使能）",
          mn == "dmovb" and v.get("dir8") == 0x8f and v.get("op1") == 1, "%s %s" % (mn, v))
    mn, v = dec_ins(0xA64F8)
    mn2, v2 = dec_ins(0xA64FA)
    check("S2 0xA64EA 清 0x595 bit0/bit4 预置",
          mn == "bandl" and v2.get("u4") == 0xe, "%s %s / %s %s" % (mn, v, mn2, v2))
    mn, v = dec_ins(0xA6518)
    check("S3 0xA6518 borh #1 @0x595（置 bit4 使能设备）",
          mn == "borh" and v.get("u4") == 1, "%s %s" % (mn, v))
    mn, v = dec_ins(0xA652A)
    check("S4 0xA64EA 末尾 int #0x40（0xDA slp_tsk）", mn == "int", "%s %s" % (mn, v))
    mn, v = dec_ins(0x80C64)
    check("S5 vec 0x1E ISR 0x080C52 以 btstl #1 @0x595 门控回调槽",
          mn == "btstl" and v.get("u4") == 1, "%s %s" % (mn, v))
    mn, v = dec_ins(0x80C6C)
    check("S6 门通过后清 0x595 bit0", mn == "bandl" and v.get("u4") == 0xe, "%s %s" % (mn, v))
    mn, v = dec_ins(0xA64E2)
    check("S7 r8 达 7 后 0xA64E2 borh #8 @0x3FF99（置 bit7）",
          mn == "borh" and v.get("u4") == 8, "%s %s" % (mn, v))
    mn, v = dec_ins(0xA64D8)
    check("S8 0xA64D8 blt rel9=0xf6 回环 0xA64C6", mn == "blt" and v.get("rel9") == 0xf6,
          "%s %s" % (mn, v))

    # ---- 动态受控替身闭环 ----
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf
    tmp = tempfile.mkdtemp(prefix="r12_c7_")
    sock_path = os.path.join(tmp, "u1.sock"); mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log"); port = pnf.free_port()
    conn_box = {}
    try:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path); srv.listen(1); srv.settimeout(10.0)
        def srv_run():
            try:
                c, _ = srv.accept(); conn_box["c"] = c
            except Exception as e:
                print("srv", e)
        threading.Thread(target=srv_run, daemon=True).start()
        env = pnf.base_env(D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
                           D300_TIMER_MS="2", D300_A_DISPATCH="1",
                           D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path,
                           D300_A_TICK2="1", D300_TIMER2_VEC="0x1E", D300_TIMER2_MS="1",
                           D300_TIMER2_LVL="0x10")
        cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
               "-gdb", "tcp:127.0.0.1:%d" % port, "-monitor", "unix:%s,server=on,wait=off" % mon,
               "-serial", "none", "-D", log, "-d", "unimp"]
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        g = None; out = {"events": []}; counts = {"6810": 0, "652a": 0, "64ce": 0, "64e2": 0,
                                                   "638c": 0, "63ac": 0, "63e2": 0, "pair_sent": 0}
        try:
            g = pnf.Gdb(port)
            active = set()
            def add(a):
                if a not in active:
                    g.xfer(("Z0,%x,2" % a).encode(), timeout=3.0); active.add(a)
            def rem(a):
                if a in active:
                    try: g.xfer(("z0,%x,2" % a).encode(), timeout=3.0)
                    except Exception: pass
                    active.discard(a)
            # repeated points
            add(0xA6810)
            for a in [0xA64E2, 0xA638C, 0xA63AC, 0xA63E2]:
                add(a)
            g.cont()
            dl = time.time() + 60.0
            done = False
            while time.time() < dl and not done:
                r, _, _ = select.select([g.s], [], [], 0.1)
                if not r: continue
                try: pkt = g._recv_pkt(2.0)
                except Exception as e:
                    print("gdb", e)
                    try: g.interrupt()
                    except Exception: pass
                    break
                if not pkt.startswith(b"T"):
                    print("PKT", pkt[:20]); continue
                rr = pf.Hmp(mon).cmd("info registers")
                m = re.search(r"PC=([0-9a-fA-F]+)", rr)
                pc = int(m.group(1), 16) if m else None
                b98 = g.read(0x3FF98, 2).hex(); b99 = g.read(0x3FF99, 1)[0]
                ev = {"pc": "0x%X" % pc if pc else None, "b98": b98, "b99": b99}
                out["events"].append(ev)
                print("EV pc=%s b98=%s b99=%02X" % (ev["pc"], b98, b99))
                if pc == 0xA6810:
                    counts["6810"] += 1
                    rem(0xA6810); add(0xA6812)
                    c = conn_box.get("c")
                    if c is not None and counts["pair_sent"] < 7:
                        try:
                            c.sendall(bytes([0x55, 0x57])); counts["pair_sent"] += 1
                        except Exception as e: print("send", e)
                    g.cont()
                elif pc == 0xA6812:
                    rem(0xA6812); add(0xA652A)
                    g.cont()
                elif pc == 0xA652A:
                    counts["652a"] += 1
                    rem(0xA652A); add(0xA64CE)
                    v595 = g.read(0x595, 1)[0]
                    g.xfer(("M595,1:%02X" % (v595 | 1)).encode(), timeout=3.0)
                    ev["poked_595"] = "0x%02X" % (v595 | 1)
                    print("POKE595", ev)
                    g.cont()
                elif pc == 0xA64CE:
                    counts["64ce"] += 1
                    rem(0xA64CE); add(0xA6810)
                    g.cont()
                elif pc == 0xA64E2:
                    counts["64e2"] += 1
                    rem(0xA64E2)
                    g.cont()
                elif pc == 0xA638C:
                    counts["638c"] += 1
                    rem(0xA638C)
                    g.cont()
                elif pc in (0xA63AC, 0xA63E2):
                    key = "63ac" if pc == 0xA63AC else "63e2"
                    counts[key] += 1
                    rem(pc)
                    nxt = 0xA63AE if pc == 0xA63AC else 0xA63E4
                    add(nxt)
                    g.cont()
                elif pc in (0xA63AE, 0xA63E4):
                    counts["after_" + ("63ac" if pc == 0xA63AE else "63e2")] = 1
                    rem(pc)
                    done = True
                    break
                else:
                    g.cont()
            if not done:
                try: g.interrupt(); time.sleep(0.1)
                except Exception: pass
            b99_final = g.read(0x3FF99, 1)[0]
            out["b99_final"] = b99_final
            fl3_now = struct.unpack(">I", g.read(0x45C60, 4))[0] if False else None
            time.sleep(0.05)
            # final memory snapshot
            def w(a, n=24): return struct.unpack(">%dI" % (n // 4), g.read(a, n))
            fl3 = w(0x45C58); fl4 = w(0x45C68); t5 = w(0x45AAC); t1 = w(0x459FC); t6 = w(0x45AD8)
            out["counts"] = counts
            out["flag3"] = "%08X" % fl3[2]
            out["flag4"] = "%08X" % fl4[2]
            out["t5"] = ["%08X" % x for x in t5[:4]]
            out["t1"] = ["%08X" % x for x in t1[:4]]
            out["t6"] = ["%08X" % x for x in t6[:4]]
            lines = open(log, errors="replace").read().splitlines()
            raises = [x for x in lines if "raise RX IRQ vec=0x23" in x]
            vec1e = [x for x in lines if "受理中断 vec=0x1E" in x]
            out["rx_raises"] = len(raises); out["vec1e_accepts"] = len(vec1e)
            wr8f = [x for x in lines if "wr 0x0008f = " in x]
            out["wr8f_count_0c"] = sum("= 0x0c" in x for x in wr8f)
            out["wr8f_count_0f"] = sum("= 0x0f" in x for x in wr8f)
            out["wr8f_tail"] = wr8f[:24]
            out["log_tail"] = [x for x in lines if ("vec=0x1E" in x or "vec 0x1E" in x or "vec=0x23" in x)][:15]
            print("LOGX", out["log_tail"][:8])
            print("INFO counts=%s rx_raises=%d vec1e_accepts=%d flag3=%s" % (
                counts, len(raises), len(vec1e), out["flag3"]))
            print("INFO t5=%s t1=%s t6=%s" % (out["t5"][:3], out["t1"][:3], out["t6"][:3]))
            check("D1 7 次 0xA6810 wait 均到达且发送 7 对 RX 字节", counts["6810"] == 7 and counts["pair_sent"] == 7,
                  "6810=%d pair=%d" % (counts["6810"], counts["pair_sent"]))
            check("D2 7 次 0xA652A slp 均到达（每轮 bit0=1 分支）", counts["652a"] == 7,
                  "652a=%d" % counts["652a"])
            check("D3 7 次 r8++ 0xA64CE 命中", counts["64ce"] == 7, "64ce=%d" % counts["64ce"])
            check("D4 0xA64E2 置 0x3FF99 bit7 命中一次", counts["64e2"] == 1 and bool(b99_final & 0x80),
                  "64e2=%d b99_final=0x%02X" % (counts["64e2"], b99_final))
            check("D5 0x3FF99 bit7 置位后走 0xA638C/0xA63C0 门并命中 set_flg(3) 站点（0xA63AC 或 0xA63E2）",
                  counts["63ac"] + counts["63e2"] >= 1,
                  "638c=%d 63ac=%d 63e2=%d" % (counts["638c"], counts["63ac"], counts["63e2"]))
            check("D6 flag3 位模式包含 0x2000", bool(fl3[2] & 0x2000), "flag3=%08X" % fl3[2])
            check("D7 RX IRQ 7 次（真实 UART1 模型）", len(raises) >= 7, "raises=%d" % len(raises))
            check("D8 vec 0x1E 受理 >=7（timer2 替身）", len(vec1e) >= 7, "accepts=%d" % len(vec1e))
            check("D9 Task5/Task1/Task6 均脱离 WAITING（链式唤醒）",
                  (t5[2] & 0xF) != 4 and (t1[2] & 0xF) != 4 and (t6[2] & 0xF) != 4,
                  "t5=%08X t1=%08X t6=%08X flag4=%s" % (t5[2], t1[2], t6[2], out["flag4"]))
            check("D10 UART1 0x8f 写入 0x0c(FCR 清 FIFO/清 pending) >=7 次且二次 0x0f >=7 次",
                  out["wr8f_count_0c"] >= 7 and out["wr8f_count_0f"] >= 7,
                  "0x0c=%d 0x0f=%d" % (out["wr8f_count_0c"], out["wr8f_count_0f"]))
            (ART / "r12_cycle7.json").write_text(json.dumps(out, ensure_ascii=False, indent=2))
            print("PASS=%d FAIL=%d" % (PASS, FAIL))
            return 0 if FAIL == 0 else 1
        finally:
            if g is not None:
                try: g.detach()
                except Exception: pass
            p.terminate()
            try: p.wait(timeout=3)
            except Exception: p.kill()
            try: conn_box.get("c", None) and conn_box["c"].close()
            except Exception: pass
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())