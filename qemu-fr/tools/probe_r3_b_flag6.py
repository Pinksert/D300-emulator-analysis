#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r3_b_flag6.py —— 取证：flag6 显示/采集族无生产者 + 0x9F58C61C bit5/bit7 上游

背景（results/analysis/r3_b_flag6.md，KNOWN_ISSUES §一.6 / §一.3）：
  flag6 等待侧 T4(0x4000)/T6(0x2000)/T9(0x20)/T10(0x40)/T11(0x80)/
  T27(0x100)/T28(0x200) 阻塞在等待队列；生产侧是三条未被模型受理的外设完成中断：
    vec 0x1E (ROM 0x12D710)  set_flg(5,0x4)  + set_flg(6,0x4000)
    vec 0x1F (ROM 0x12D7E6)  set_flg(5,0x200)+ set_flg(6,0x4000)
    vec 0x27 (ROM 0x042C9E)  set_flg(4,0x80000/0x100000/0x200000)
                             + set_flg(6,0x20000)
  本探针只做自然启动快照，不注入 flag / 任务状态、不 poke 外设 MMIO：
    1. 跑完基线 tick 数（D300_DISPATCH=1 / TIMER_TICK=1 / SER50_IRQ=1）；
    2. 读 C61C / C747 / C610 / C614 与 0x50000104 字节，记录当前实测门控值；
    3. 按日志 `FR: 受理中断 vec=0xNN` 统计 0x1E/0x1F/0x27 受理次数；
    4. 读 7 个等待任务 TCB+0x14 waiptn，确认其等待位仍落在 flag6。

断言均为可被未来模型改动证伪的基线（非恒真）：
  - boot_ticks_done：日志到达基线 tick 数；
  - c61c_high_bits_clear：自然启动下 (u8[0x9F58C61C] & 0xA0)==0；
  - producer_irq_not_posted：0x1E/0x1F/0x27 受理次数均为 0。
INFO 行只记录观测值，不构成断言。

退出码：0=PASS，1=FAIL，2=环境/用法错误。
"""
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

try:
    import probe_natural_fat32 as pnf
except Exception as exc:                    # pragma: no cover
    print("[r3b] 环境错误：无法导入既有探针辅助模块: %s" % exc)
    sys.exit(2)

# 任务指定固件与 QEMU 二进制（环境变量可覆盖，与既有探针惯例一致）。
FW = os.environ.get("BIOS", str(REPO / "data" / "B3000111.bin"))
QEMU = os.environ.get("QEMU", "/home/poohfch/qemu/build-fr/qemu-system-fr")
TICKS = int(os.environ.get("D300_TIMER_MAX", "800"))

# flag6 等待任务：TCB 基址（natural_boot_tasks_round2.md §3 表）+ 等待位。
WAITERS = [
    ("T4",  0x680001C0, 0x4000),
    ("T6",  0x68000218, 0x2000),
    ("T9",  0x6800029C, 0x0020),
    ("T10", 0x680002C8, 0x0040),
    ("T11", 0x680002F4, 0x0080),
    ("T27", 0x680005B4, 0x0100),
    ("T28", 0x680005E0, 0x0200),
]

# 门控字节（ROM 地址）。
GATES = {
    "C61C": 0x9F58C61C,
    "C747": 0x9F58C747,
    "C610": 0x9F58C610,
    "C614": 0x9F58C614,
    "STS104": 0x50000104,
}

PRODUCER_VECS = (0x1E, 0x1F, 0x27)

PASSES, FAILS, INFOS = [], [], []


def check(name, cond, detail=""):
    print("%s  %-64s%s" % ("PASS" if cond else "FAIL", name,
                            ("  " + detail) if detail else ""))
    (PASSES if cond else FAILS).append(name)


def info(name, value):
    print("INFO  %-64s%s" % (name, value))
    INFOS.append((name, value))


def main():
    if not Path(QEMU).exists():
        print("[r3b] QEMU 不存在: %s" % QEMU)
        return 2
    if not Path(FW).exists():
        print("[r3b] 固件不存在: %s" % FW)
        return 2

    img = tempfile.NamedTemporaryFile(prefix="r3b_flag6_", suffix=".img",
                                      delete=False)
    img.close()
    pnf.build_populated_image(img.name)

    env = pnf.base_env(
        D300_CF="1",
        D300_CF_IMG=img.name,
        D300_SER50_IRQ="1",
        D300_DISPATCH="1",
        D300_TIMER_TICK="1",
        D300_TIMER_MS="2",
        D300_TIMER_MAX=str(TICKS),
        D300_CF_LOG="1",
        D300_CF_RW="1",
    )
    log = os.path.join(os.path.dirname(img.name), "r3b_flag6.log")
    try:
        os.remove(log)
    except OSError:
        pass

    port = pnf.free_port()
    cmd = [QEMU, "-M", "d300-b", "-bios", FW, "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-display", "none", "-serial", "none", "-monitor", "none",
           "-d", "unimp,guest_errors", "-D", log]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    g = None
    try:
        g = pnf.Gdb(port)
        g.cont()
        dl = time.time() + 25.0
        done = False
        while time.time() < dl:
            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            m = re.findall(r"FR-TICK: vec=0x[0-9A-Fa-f]+ lvl=\d+ \(#(\d+)\)", txt)
            if m and int(m[-1]) >= TICKS:
                done = True
                break
            time.sleep(0.05)
        check("boot_ticks_done", done, "tick >= %d" % TICKS)
        if not done:
            return 1

        time.sleep(0.2)
        g.interrupt()

        def u8(a):
            return g.read(a, 1)[0]

        def u32(a):
            return struct.unpack(">I", g.read(a, 4))[0]

        gate_vals = {k: u8(a) for k, a in GATES.items()}
        for k, v in gate_vals.items():
            info("gate %s (0x%X)" % (k, GATES[k]), "0x%02X" % v)

        c61c = gate_vals["C61C"]
        check("c61c_high_bits_clear", (c61c & 0xA0) == 0,
              "C61C=0x%02X，bit5/bit7 未被置位" % c61c)

        # 等待任务 waiptn（TCB+0x14）与状态字（TCB+0x08）。
        for tname, tcb, bit in WAITERS:
            waiptn = u32(tcb + 0x14)
            state = u32(tcb + 0x08)
            on_flag = bool(waiptn & bit)
            info("waiter %s TCB=0x%X" % (tname, tcb),
                 "state=0x%08X waiptn=0x%08X 命中 flag6 位 0x%X=%s"
                 % (state, waiptn, bit, on_flag))

        txt = open(log, encoding="utf-8", errors="replace").read()
        counts = {}
        for vec in PRODUCER_VECS:
            counts[vec] = len(re.findall(
                r"FR: 受理中断 vec=0x%02X\b" % vec, txt))
        for vec, n in counts.items():
            info("producer vec 0x%02X 受理次数" % vec, str(n))
        check("producer_irq_not_posted",
              all(n == 0 for n in counts.values()),
              "0x1E/0x1F/0x27 = %s" % counts)
    finally:
        if g:
            g.close()
        try:
            p.wait(timeout=1)
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for stream in (p.stdin, p.stdout, p.stderr):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass
        try:
            os.remove(img.name)
        except OSError:
            pass

    print("断言：PASS=%d FAIL=%d  INFO=%d" % (len(PASSES), len(FAILS), len(INFOS)))
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
