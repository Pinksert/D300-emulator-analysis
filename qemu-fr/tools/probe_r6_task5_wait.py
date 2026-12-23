#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r6_task5_wait.py — R6：Task5 处理链卡点定位（0xA6810 slp_tsk / wup_tsk(5) 未到）。

动态在 Windows WSL 既有 build-fr/qemu-system-fr 上实跑自然场景（D300_A_ADC/TICK/TIMER/DISPATCH）。
断言：可失败事实走 check()；无 QEMU 时退出码 2（不产出动态 PASS）。
产物：results/analysis/artifacts/r6_task5_wait/{r6_task5_wait.json,r6_task5_wait.log}
"""
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
FWA = os.environ.get("FWA") or os.path.join(REPO, "data", "A3000111.bin")
QEMU = (os.environ.get("QEMU") or os.environ.get("D300_QEMU")
        or "/home/poohfch/qemu/build-fr/qemu-system-fr")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r6_task5_wait"

STS = {"pass": 0, "fail": 0, "infos": []}
LOG = []


def info(tag, msg):
    STS["infos"].append((tag, msg))
    line = "INFO  [%s] %s" % (tag, msg)
    LOG.append(line)
    print(line)


def check(name, cond, detail=""):
    if cond:
        STS["pass"] += 1
        print("PASS  %s %s" % (name, ("(%s)" % detail) if detail else ""))
    else:
        STS["fail"] += 1
        print("FAIL  %s %s" % (name, ("(%s)" % detail) if detail else ""))

T5_TCB = 0x45AAC
T6_TCB = 0x45AD8
T1_TCB = 0x459FC
SLP_T5 = 0x0A6810
WUP5 = [0x0A68AC, 0x0A690E, 0x0A6960, 0x0A698E, 0x0A69D0, 0x0A6A2C]
WATCH = ([0x0A62FE, 0x0A6324, 0x0A64BC, 0x0A67C2, SLP_T5, 0x0A6A30]
         + WUP5 + [0x0A63AC, 0x0A63E2, 0x08133A, 0x08148C, 0x081490])


def static_check():
    d = open(FWA, "rb").read()
    BASE = 0x80000
    b = d[SLP_T5 - BASE:SLP_T5 - BASE + 6]
    info("static", "0xA6810 原始字节=%s（静态解码 svc=0xDA slp_tsk，见报告）" % b.hex())


def run_dynamic(secs=3.0):
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf
    tmp = tempfile.mkdtemp(prefix="r6_task5_")
    trace = os.path.join(tmp, "trace.tr")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    port = pnf.free_port()
    env = pnf.base_env(D300_A_ADC="1", D300_A_TICK="1",
                       D300_TIMER_VEC="0x2B", D300_TIMER_MS="2",
                       D300_A_DISPATCH="1")
    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none",
           "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=2600000",
           "-global", "fr-cpu.trace-file=%s" % trace]
    p = g = None
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        g = pnf.Gdb(port)
        g.cont()
        time.sleep(secs)
        g.interrupt()
        time.sleep(0.1)

        def w(a, n=0x28):
            return struct.unpack(">%dI" % (n // 4), g.read(a, n))

        t5 = w(T5_TCB); t6 = w(T6_TCB); t1 = w(T1_TCB)
        stk = w(0x46670, 0x20)
        regs = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", regs)
        pc = int(m.group(1), 16) if m else None
        counts = {a: 0 for a in WATCH}
        steps = 0
        if os.path.exists(trace):
            with open(trace, errors="replace") as f:
                for ln in f:
                    ps = ln.split()
                    if len(ps) < 2:
                        continue
                    try:
                        p_ = int(ps[1], 16)
                    except ValueError:
                        continue
                    steps += 1
                    if p_ in counts:
                        counts[p_] += 1
        data = {"steps": steps, "pc": pc,
                "t5": ["%08X" % x for x in t5], "t6": ["%08X" % x for x in t6],
                "t1": ["%08X" % x for x in t1],
                "stack_46670": ["%08X" % x for x in stk],
                "hits": {("0x%08X" % a): counts[a] for a in WATCH if counts[a]}}
        info("dynamic", json.dumps(data, ensure_ascii=False))
        check("D1 QEMU 实跑（steps>0 且 PC 有效）", steps > 0 and pc not in (None, 0, 0xFFFFFFFF),
              "steps=%d pc=%s" % (steps, hex(pc) if pc else None))
        check("D2 Task5 入口 0xA62FE 命中>=1", counts.get(0x0A62FE, 0) >= 1)
        check("D3 Task5 处理链 0xA64BC/0xA67C2 各命中>=1",
              counts.get(0x0A64BC, 0) >= 1 and counts.get(0x0A67C2, 0) >= 1)
        check("D4 0xA6810 slp_tsk 命中>=1", counts.get(SLP_T5, 0) >= 1,
              "hits=%d" % counts.get(SLP_T5, 0))
        check("D5 wup_tsk(5) 六站点命中合计==0（无唤醒到达）",
              sum(counts.get(a, 0) for a in WUP5) == 0,
              "hits=%s" % [counts.get(a, 0) for a in WUP5])
        check("D6 Task5 TCB 状态 WAITING（低状态码 0x4）", (t5[2] & 0xF) == 4,
              "stat=0x%08X" % t5[2])
        check("D7 栈帧含保存 PC 0x0A6812（slp_tsk 返回点）",
              0x0A6812 in stk, "stack=%s" % ["%08X" % x for x in stk])
        check("D8 Task6 TCB 状态 WAITING 且等待掩码 0x780",
              (t6[2] & 0xF) == 4 and t6[5] == 0x780,
              "stat=0x%08X wait=0x%08X" % (t6[2], t6[5]))
        check("D9 set_flg(3) 两站点命中==0", counts.get(0x0A63AC, 0) + counts.get(0x0A63E2, 0) == 0)
        check("D10 终态 PC=0xFE510 idle", pc == 0xFE510, "pc=%s" % (hex(pc) if pc else None))
        return data
    finally:
        if g is not None:
            try:
                g.close()
            except OSError:
                pass
        if p is not None:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    static_check()
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        info("env", "QEMU 不可用：%s" % QEMU)
        print("PASS=%d FAIL=%d INFO=%d" % (STS["pass"], STS["fail"], len(STS["infos"])))
        return 2
    dyn = run_dynamic(float(os.environ.get("R6_SECS", "3.0")))
    ART.mkdir(parents=True, exist_ok=True)
    (ART / "r6_task5_wait.json").write_text(json.dumps(
        {"pass": STS["pass"], "fail": STS["fail"], "dynamic": dyn,
         "infos": STS["infos"]}, ensure_ascii=False, indent=2))
    (ART / "r6_task5_wait.log").write_text("\n".join(LOG) + "\n")
    print("PASS=%d FAIL=%d INFO=%d" % (STS["pass"], STS["fail"], len(STS["infos"])))
    return 0 if STS["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())