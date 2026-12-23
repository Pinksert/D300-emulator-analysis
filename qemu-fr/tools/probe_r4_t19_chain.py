#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r4_t19_chain.py —— R4：T19(tid 0x13)/T22 阻塞链静态入口的运行期对照。

背景（results/analysis/r3_key_gate.md、r3_dormant_sites.md、key_physical_nav_r3.md、
KNOWN_ISSUES §一.2 / §一.6）：
  * B 侧主 IPC 表 0x1BC020（70 项 ×16B：buf/len/dir/handler）；cmd 0x31 表项
    @0x1BC330：buf=0x9F58D09B、len=1、dir=1、handler=0x12ECE2。
  * T19（tid 0x13，entry 0x1963EC，TCB 0x68000454）；T22（tid 0x16，entry
    0x242DA0，TCB 0x680004D8）；tid 7 entry 0x175192；tid 5 entry 0x12DFAE。
  * 静态本轮结论（static_r4.py / refs_batch.py，见 artifacts/r4_t19_chain/）：
    - 分发器函数 0x12E1EC 唯一静态调用者 0x12DFD0，在 T5 任务入口 0x12DFAE 内；
      向量表 TBR=0xEFC00 无 vec 指向分发器/handler，入口为任务表驱动。
    - RX 组装函数 0x12F6BA（写 D083 cmd 字节）经表项 0x1BC40C 间接调度；
      D09B bit7 在固件内无直接存储站点，由通用 IPC/PTP 拷贝路径按表项缓冲回填。
    - T19 函数体等待 flag 16（0x10），不含 wai_sem(0x13)；starter 0x19636A
      执行 clr_flg(16,0) + sta_tsk(19)；全镜像无 wup_tsk 站点。
    - 0x1961E0 被 T7 循环 0x175714 间接调用；前置 pol_flg(12, bit5)==0。
      0x1961E0 内 borh #0x8 置 A0284 bit7（唯一 bit7 置位 RMW）。

本轮做（不注入 flag / 不直接改 RAM 冒充自然路径；gdbstub 仅读观测）：
  1. 两轮运行：idle（自然启动，keys=0）、press（按 OK，keys=0x02，与 r3 同款）。
  2. trace-insn 统计 RX/IPC 链、T7→T19 链、T22 闸门共 25 个站点 PC 命中。
  3. 末态采样门控字节、RX 缓冲、状态字、4 个 TCB 状态；watch 记录写者 PC。
  4. 可失败断言：T19/T22 TCB+8 仍为 0x10（dormant 未被拉起）；idle/press
     两轮 D09B/A0284/D08F 无非零写。其余站点命中/取值全部走 INFO。

口径：静态推断与实测分开标注；0 命中只记 INFO，不等于站点无效。
用法：
    QEMU=/home/poohfch/d300work/qemu-system-fr-r3 \
        python3 -u qemu-fr/tools/probe_r4_t19_chain.py [--keep]

退出码：0=PASS，1=FAIL，2=环境/用法错误。
"""

import argparse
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
FW = REPO / "data" / "B3000112.bin"
QEMU = Path(os.environ.get("QEMU",
                           "/home/poohfch/d300work/qemu-system-fr-r3"))

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import probe_natural_fat32 as pnf  # noqa: E402

# ---- 地址 ----
CTL = 0x70000020
FLAG12 = 0x68000970
READY = 0x68000004
CUR_TCB = 0x68000000

# 门控字节（watch + 末态采样）
GATES = {
    "D09B": 0x9F58D09B,   # cmd 0x31 缓冲；T19 闸 bit7
    "A0284": 0x9F5A0284,  # T22 启动闸 bit7
    "D08F": 0x9F58D08F,   # handler 0x12ECE2 在 D09B bit7 置位时清零
}
# RX 锚点缓冲/命令字节
RX_BYTES = {
    "D083": 0x9F58D083,   # cmd 字节（0x12F77A 写）
    "D082": 0x9F58DA82,   # 命令副本
    "D97C": 0x9F58D97C,   # 0x12E1EC 内 r10 缓冲
    "D08D": 0x9F58D08D,   # PTP 镜像路径
    "D08C": 0x9F58D08C,   # 拷贝路径
}
# 状态字（前置谓词输入采样）
STATUS = {
    "A106B": 0x9F5A106B,  # 0x1961E0 内 cmp #2
    "S05E": 0x9F59705E,   # 0x1961E0 内 RMW bit3
    "S05A": 0x9F59705A,   # T22 调用者 0x13826A 前置
    "D451": 0x9F58D451,
    "D452": 0x9F58D452,
    "D453": 0x9F58D453,
    "D078": 0x9F58D078,
    "D098": 0x9F58D098,
}
# 缓冲内容采样（整段读，不做断言）
BUFS = {"D87C": (0x9F58D87C, 16), "BA20": (0x9F56BA20, 12)}

TCBS = {"T19": 0x68000454, "T22": 0x680004D8,
        "T7": 0x68000244, "T5": 0x680001EC}
TCB_STATE_OFF = 8

# trace-insn 站点表（label -> PC）
TRACE_PCS = {
    # RX / IPC 链
    "T5_entry_0x12DFAE": 0x12DFAE,
    "disp_0x12E1EC": 0x12E1EC,
    "reader2_0x12E326": 0x12E326,
    "hndl_0x12ECE2": 0x12ECE2,
    "rxasm_0x12F6BA": 0x12F6BA,
    "copy_D08C_0x12E412": 0x12E412,
    "hndl_0x12F740": 0x12F740,
    "hndl_0x12F76C": 0x12F76C,
    # T7 → T19 链
    "T7_entry_0x175192": 0x175192,
    "ind_call_0x175714": 0x175714,
    "func_0x1961E0": 0x1961E0,
    "borh_A0284_0x1961E8": 0x1961E8,
    "starter_0x19636A": 0x19636A,
    "sta_tsk19_0x1963AE": 0x1963AE,
    "T19_entry_0x1963EC": 0x1963EC,
    "func2_0x196222": 0x196222,
    # T22 闸门 / 8 处调用者
    "gate_T22_0x137EB0": 0x137EB0,
    "caller_0x137EC4": 0x137EC4,
    "caller_0x138096": 0x138096,
    "caller_0x138114": 0x138114,
    "caller_0x13816A": 0x13816A,
    "caller_0x13818E": 0x13818E,
    "caller_0x1381BE": 0x1381BE,
    "caller_0x13826A": 0x13826A,
    "caller_0x19620E": 0x19620E,
    "launcher_0x242B8A": 0x242B8A,
}

PASS, FAIL, INFOS = [], [], []


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def info(name, detail=""):
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def run_case(work, tag, keys=0x00, pre=1.2, post=2.4, trace_limit=2_000_000):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    watch = rd / "watch.log"
    trace = rd / "trace.tr"
    pnf.build_fat32_image(str(img), pnf.GEOM4)
    watch_addrs = ",".join("0x%X" % a for a in
                           list(GATES.values()) + list(RX_BYTES.values())
                           + list(STATUS.values()))
    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_MAX="0",
        D300_KEY="1", D300_KEY_LOG="1",
        D300_WATCH=watch_addrs, D300_WATCH_LEN="1",
        D300_WATCH_LOG=str(watch))
    port = pnf.free_port()
    args = [str(QEMU), "-M", "d300-b", "-bios", str(FW), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf),
            "-global", "fr-cpu.trace-insn=%d" % trace_limit,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]
    p = g = None
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        g.cont()
        time.sleep(pre)
        g.interrupt()
        if keys:
            g.xfer(("M%x,1:%02x" % (CTL, keys)).encode())
            g.cont()
        time.sleep(post)
        g.interrupt()

        vals = {"bytes": {}, "tcbs": {}, "trace_hits": {}, "bufs": {}}
        for name, a in {**GATES, **RX_BYTES, **STATUS}.items():
            vals["bytes"][name] = g.read(a, 1)[0]
        for n, (a, ln) in BUFS.items():
            vals["bufs"][n] = g.read(a, ln).hex()
        vals["flag12"] = struct.unpack(">I", g.read(FLAG12, 4))[0]
        vals["ready"] = struct.unpack(">I", g.read(READY, 4))[0]
        vals["cur"] = struct.unpack(">I", g.read(CUR_TCB, 4))[0]
        for n, a in TCBS.items():
            vals["tcbs"][n] = g.read(a, 0x20)
        m = re.findall(r"FR-TICK:.*\(#(\d+)\)", Path(logf).read_text(
            encoding="utf-8", errors="replace"))
        vals["tick"] = int(m[-1]) if m else 0
        vals["log"] = Path(logf).read_text(encoding="utf-8", errors="replace")
        vals["watch"] = Path(watch).read_text(
            encoding="utf-8", errors="replace") if watch.exists() else ""

        wanted = {v: k for k, v in TRACE_PCS.items()}
        counts = {k: 0 for k in TRACE_PCS}
        if trace.exists():
            with open(trace, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    parts = ln.split()
                    if len(parts) < 2:
                        continue
                    try:
                        pc = int(parts[1], 16)
                    except ValueError:
                        continue
                    if pc in wanted:
                        counts[wanted[pc]] += 1
        vals["trace_hits"] = counts
        return vals
    finally:
        if g:
            g.close()
        if p:
            p.terminate()
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()


WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=\d+ old=([0-9a-f]+) "
    r"new=([0-9a-f]+)")
PC_RE = re.compile(r"pc=0x([0-9A-Fa-f]+)")


def parse_watch(txt):
    by = {}
    for line in txt.splitlines():
        if not line.startswith("W"):
            continue
        m = WATCH_RE.match(line)
        if not m:
            continue
        step, addr, old, new = m.groups()
        pm = PC_RE.search(line)
        pc = int(pm.group(1), 16) if pm else 0
        by.setdefault(int(addr, 16), []).append(
            (int(step), pc, old, new))
    return by


def tcb_state(vals, name):
    return struct.unpack_from(">I", vals["tcbs"][name], TCB_STATE_OFF)[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留临时目录")
    a = ap.parse_args()
    if not QEMU.is_file():
        print("环境错误：QEMU 不存在: %s" % QEMU, flush=True)
        return 2
    if not FW.is_file():
        print("环境错误：固件不存在: %s" % FW, flush=True)
        return 2

    work = Path(tempfile.mkdtemp(prefix="r4_t19_chain_"))
    if not a.keep:
        import shutil
        shutil.rmtree(work, ignore_errors=True)

    idle = run_case(work, "idle", keys=0x00)
    press = run_case(work, "press", keys=0x02)

    # ---- 可失败断言 ----
    for tag, vals in (("idle", idle), ("press", press)):
        for t in ("T19", "T22"):
            st = tcb_state(vals, t)
            check("%s %s TCB+8==0x10" % (tag, t), st == 0x10,
                  "state=0x%08X" % st)
    for tag, vals in (("idle", idle), ("press", press)):
        for g in ("D09B", "A0284", "D08F"):
            check("%s %s 末态非零写" % (tag, g), vals["bytes"][g] == 0,
                  "byte=0x%02X" % vals["bytes"][g])

    # ---- INFO：站点命中表 ----
    def hit_row(tag, vals):
        print("\n=== 站点命中表（%s，trace-insn 计数）===" % tag)
        print("%-26s %-10s" % ("站点", "命中"))
        print("-" * 38)
        for k, v in vals["trace_hits"].items():
            info("%s %s" % (tag, k), "命中=%d" % v)

    hit_row("idle", idle)
    hit_row("press", press)

    # ---- INFO：末态采样 ----
    print("\n=== 末态采样 ===")
    for tag, vals in (("idle", idle), ("press", press)):
        for n, b in vals["bytes"].items():
            info("%s %s" % (tag, n), "u8=0x%02X" % b)
        for n, h in vals["bufs"].items():
            info("%s %s" % (tag, n), "hex=%s" % h)
        for t in ("T19", "T22", "T7", "T5"):
            info("%s TCB %s" % (tag, t),
                 "state=0x%08X" % tcb_state(vals, t))
        info("%s flag12" % tag, "u32=0x%08X" % vals["flag12"])
        info("%s ready/cur" % tag, "ready=0x%08X cur=0x%08X" %
             (vals["ready"], vals["cur"]))

    # ---- INFO：watch 写者 ----
    for tag, vals in (("idle", idle), ("press", press)):
        by = parse_watch(vals["watch"])
        if not by:
            info("%s watch 无写" % tag, "0 条写记录")
            continue
        for addr, wrs in sorted(by.items()):
            for step, pc, old, new in wrs:
                info("%s watch 0x%06X" % (tag, addr),
                     "step=%d pc=0x%06X old=%s new=%s" % (step, pc, old, new))

    print("\n断言：PASS=%d FAIL=%d  INFO=%d" %
          (len(PASS), len(FAIL), len(INFOS)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
