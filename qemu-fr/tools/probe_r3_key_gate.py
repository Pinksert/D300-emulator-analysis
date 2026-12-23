#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r3_key_gate.py —— T19/T22 dormant 门控上游第三轮取证（KNOWN_ISSUES §一.2）

    python3 qemu-fr/tools/probe_r3_key_gate.py [--keep]

上游背景（KNOWN_ISSUES §一.1/§一.2、key_physical_nav_r3.md）：
  * B 侧 cmd 0x31 IPC 表项 @0x1BC330：buf=0x9F58D09B、len=1、dir=1、
    handler=0x12ECE2；描述符表 @0x1CA778（cmd 0x31 → D09B，1B）。
  * T19（tid 0x13，entry 0x1963EC，TCB 0x68000454）在任务 2 内 0x120322 被
    D09B & 0x80 闸挡：bit7=0 时 beq 跳过后续 wai_sem/sig_sem(0x13)；bit7=1
    才继续。全镜像 14 个 sta_tsk（svc 0xE9）站点无 r4=0x13，T19 直接启动站点
    未在 B 镜像定位（表驱动/间接路径，待复核）。
  * T22（tid 0x16，entry 0x242DA0，TCB 0x680004D8）唯一启动封装 0x242B8A，
    8 处调用者前置门控见 CALLERS 表；0x137EB0 站点为 A0284 & 0x80 判定。
  * A0284（0x9F5A0284）63 处直接引用；B 侧 D09B 无直接存储站点（仅测试/读），
    经通用 IPC/PTP 拷贝路径按表项缓冲回填。

本轮做（不注入 flag、不直接改 RAM 伪造自然路径）：
  1. 静态分类：D09B / A0284 / D08F 直接引用站点（LD/ST/TEST/RMW）；8 处 T22
     启动调用者前置条件清单（INFO，来自反汇编）。
  2. 动态两轮（自然启动 / 按 OK）：MMIO 写监听 + 末态采样门控字节、TCB 状态、
     DEA4、事件环、flag12；trace-insn 统计关键站点 PC 命中次数。
  3. 可失败断言：复现 dormant=0x10、门控字节末态 0、无非零写；handler/分发器
     自然启动下零命中（未被可达路径拉起）。站点清单/写入者 PC/命中计数走 INFO。

口径：实测取值才进 PASS/FAIL；audit_assertions.py 会拦截恒真断言。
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
QEMU = Path(os.environ.get("D300_QEMU",
                           str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
try:
    import probe_natural_fat32 as pnf
except Exception:
    pnf = None

# ---- 地址 ----
CTL = 0x70000020
DEA4 = 0x9F58DEA4
RING = 0x9F58DE4C
RING_LEN = 16
CTX = 0x9F5A3118
FLAG12 = 0x68000970
READY = 0x68000004
CUR_TCB = 0x68000000

# 门控/状态字节（监听 + 末态采样）
GATES = {
    "D09B": 0x9F58D09B,   # cmd 0x31 缓冲；T19 闸 bit7
    "A0284": 0x9F5A0284,  # T22 启动闸 bit7
    "D08F": 0x9F58D08F,   # handler 0x12ECE2 在 D09B bit7 置位时清零
}
STATUS = {
    "D078": 0x9F58D078, "D098": 0x9F58D098, "D451": 0x9F58D451,
    "D452": 0x9F58D452, "D453": 0x9F58D453, "DEE8": 0x9F58DEE8,
    "DEEA": 0x9F58DEEA, "DEBE": 0x9F58DEBE, "A106B": 0x9F5A106B,
    "DEA9": 0x9F58DEA9, "DE94": 0x9F58DE94,
}
TCBS = {"T19": 0x68000454, "T22": 0x680004D8}
TCB_STATE_OFF = 8

# trace-insn 关键站点（PC 命中计数）
TRACE_PCS = {
    "hndl_0x12ECE2": 0x12ECE2,   # cmd 0x31 handler（表驱动）
    "disp_0x12E26C": 0x12E26C,    # B 侧 TX 组包分发器
    "disp_0x12E200": 0x12E200,    # 分发器入口
    "enq_0x12E6F8": 0x12E6F8,     # 待发命令入队辅助
    "gate_T19_0x120322": 0x120322,
    "gate_T22_0x137EB0": 0x137EB0,
    "launcher_0x242B8A": 0x242B8A,
    "wr_A0284_0x1961E0": 0x1961E0,
    "copy_D08C_0x12E45E": 0x12E45E,
    "ptp_D08D_0x1790A4": 0x1790A4,
    "entry_T19_0x1963EC": 0x1963EC,
    "entry_T22_0x242DA0": 0x242DA0,
}

# 8 处 T22 启动封装调用者：(call PC, 延迟槽 r4 参数, 前置条件反汇编结论)
CALLERS = [
    (0x137EC4, 0x5,
     "本地帧 var[r15-12]!=0；0x137EB0 读 A0284&0x80，bne=1 才入 launcher；"
     "bit7=0 跳 0x13832C。"),
    (0x138096, 0xB,
     "无前置位测；先经 svc 块（r4=0xA/r5=0xDF），置 D452 bit6 后调 0x12E6F8"
     "(0xB) 入队，再调 launcher。"),
    (0x138114, 0x2,
     "DEEA!=0 且 DEE8==0；D453 bit6=0（置位则跳 0x13832C）；"
     "拷 0x9F595AB8→DEC0/DEC4 后调 launcher。"),
    (0x13816A, 0x0,
     "r11==0；状态字 r8==0x20000000（0x8000000/0x40000000 走旁支，其余跳走）。"),
    (0x13818E, 0x1,
     "状态字 r8==0x40000000；D453 bit6=0（置位则跳 0x13832C）。"),
    (0x1381BE, 0x4,
     "状态字 r8==0x8000000；r9 bit5=0；D451 bit5=0（任一置位跳 0x13832C）。"),
    (0x13826A, 0x5,
     "本地帧 var[r15-12]!=0；0x9F59705A==0（非零跳 0x138274）；"
     "清 [r10]/[r13+r10] 后调 0x1394B4，再调 launcher。"),
    (0x19620E, 0x6,
     "函数入口先 RMW A0284：borh #0x8 置 bit7、bandl #0xD 清 bit3；"
     "0x9F5A106B!=2 才入 launcher（==2 则置 DEBE bit7 后跳过）。"),
]

PASS, FAIL, INFO = [], [], []


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def info(name, _cond=None, detail=""):
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFO.append(name)


def u32(b):
    return struct.unpack(">I", b)[0]


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# --------------------------------------------------------------------------
# 1. 静态：门控字节直接引用分类
# --------------------------------------------------------------------------

def static_refs():
    sys.path.insert(0, str(REPO / "emu"))
    from fr_emu import TABLE
    data = open(FW, "rb").read()
    base = 0x40000
    targets = {**GATES, **STATUS}
    refs = {k: [] for k in targets}
    n = len(data)
    for off in range(0, n - 8, 2):
        w = struct.unpack_from(">H", data, off)[0]
        if (w & 0xFFF0) != 0x9F80:
            continue
        imm = struct.unpack_from(">I", data, off + 2)[0]
        for k, g in targets.items():
            if imm != g:
                continue
            nxt = off + 6
            kind = "LD"
            if nxt + 2 <= n:
                ins = TABLE.decode(data, nxt)
                if ins is not None:
                    mn, bs, v, size, _ = ins
                    if mn in ("st", "stb", "sth", "stw"):
                        kind = "ST"
                    elif mn in ("btsth", "btstl"):
                        kind = "TEST"
                    elif mn in ("borh", "borl", "bandh", "bandl"):
                        kind = "RMW"
            refs[k].append((base + off, kind))
    return refs


# --------------------------------------------------------------------------
# 2. 动态：一轮自然启动 + 可选按键
# --------------------------------------------------------------------------

def run_case(work, tag, keys=0x00, pre=1.2, post=2.4, trace_limit=2_000_000):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img, logf, watch, trace = rd / "img.bin", rd / "qemu.log", rd / "watch.log", \
        rd / "trace.tr"
    pnf.build_fat32_image(str(img), pnf.GEOM4)
    watch_addrs = ",".join("0x%X" % a for a in
                           list(GATES.values()) + list(STATUS.values()))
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
        vals = {"bytes": {}, "tcbs": {}, "trace_hits": {}}
        for name, a in {**GATES, **STATUS}.items():
            vals["bytes"][name] = g.read(a, 1)[0]
        vals["dea4"] = g.read(DEA4, 4)
        vals["ring"] = g.read(RING, RING_LEN * 4)
        vals["ctx"] = g.read(CTX, 4)
        vals["flag12"] = g.read(FLAG12, 4)
        vals["ready"] = g.read(READY, 4)
        vals["cur"] = g.read(CUR_TCB, 4)
        for n, a in TCBS.items():
            vals["tcbs"][n] = g.read(a, 0x20)
        m = re.findall(r"FR-TICK:.*\(#(\d+)\)", read_text(logf))
        vals["tick"] = int(m[-1]) if m else 0
        vals["vecs"] = dict(re.findall(r"vec=0x([0-9A-Fa-f]+)", read_text(logf)))
        vals["log"] = read_text(logf)
        vals["watch"] = read_text(watch)
        # trace PC 命中统计
        wanted = {v: k for k, v in TRACE_PCS.items()}
        counts = {k: 0 for k in TRACE_PCS}
        if Path(trace).exists():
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
    if pnf is None:
        print("环境错误：无法 import probe_natural_fat32", flush=True)
        return 2
    if not QEMU.is_file() or not FW.is_file():
        print("环境错误：QEMU 或固件不存在", flush=True)
        return 2

    work = Path(tempfile.mkdtemp(prefix="r3_key_gate_"))
    if not a.keep:
        import shutil
        shutil.rmtree(work, ignore_errors=True)

    # ---- 静态分类 ----
    refs = static_refs()
    print("=== 静态：门控/状态字节直接引用站点 ===")
    for k in ("D09B", "A0284", "D08F"):
        sts = ["0x%08X(%s)" % (pc, kind) for pc, kind in refs[k]]
        info("static refs %s" % k, detail="; ".join(sts) or "无")
        n_st = sum(1 for _, kind in refs[k] if kind in ("ST", "RMW"))
        info("static direct writers %s" % k, detail="store/RMW=%d" % n_st)

    print("\n=== 静态：8 处 T22 启动封装 0x242B8A 调用者前置条件 ===")
    for callpc, arg, pre in CALLERS:
        info("caller 0x%08X (r4=0x%X)" % (callpc, arg), detail=pre)

    # ---- 动态两轮 ----
    idle = run_case(work, "idle", keys=0x00)
    press = run_case(work, "press", keys=0x02)

    def report(tag, vals):
        b = vals["bytes"]
        print("\n=== %s  tick=%d" % (tag, vals["tick"]))
        print("DEA4=0x%08X C=0x%08X flag12=0x%08X ready=0x%08X cur=0x%08X" %
              (u32(vals["dea4"]), u32(vals["ctx"]), u32(vals["flag12"]),
               u32(vals["ready"]), u32(vals["cur"])))
        for grp, d in (("GATES", GATES), ("STATUS", STATUS)):
            print("  %-6s %s" % (grp, " ".join("%s=0x%02X" % (k, b[k]) for k in d)))
        for n in TCBS:
            print("  %-4s TCB+8=0x%08X" % (n, tcb_state(vals, n)))
        for k, c in vals["trace_hits"].items():
            info("trace hit %s" % k, detail="count=%d" % c)

    report("idle", idle)
    report("press OK", press)

    # ---- 写监听汇总 ----
    for tag, vals in (("idle", idle), ("press", press)):
        by = parse_watch(vals["watch"])
        print("\n=== 写监听 %s" % tag)
        for name, g in {**GATES, **STATUS}.items():
            wr = by.get(g, [])
            nz = [w for w in wr if w[3] != "00"]
            pcs = sorted(set("0x%08X" % w[1] for w in wr))
            info("watch writes %s" % name,
                 detail="count=%d nz=%d pc=%s" % (len(wr), len(nz),
                                                  ",".join(pcs) if pcs else "-"))

    # ---- 断言（均可失败） ----
    pb = press["bytes"]
    ring = [u32(press["ring"][i*4:i*4+4]) for i in range(RING_LEN)]

    check("PARITY 按 OK 后 DEA4=0x04000000（输入线打包一致，回归基线）",
          u32(press["dea4"]) == 0x04000000,
          "DEA4=0x%08X" % u32(press["dea4"]))
    check("BASELINE 事件环 16 槽全 0、上下文 C=0",
          all(x == 0 for x in ring) and u32(press["ctx"]) == 0,
          "C=0x%08X" % u32(press["ctx"]))
    check("BASELINE T19/T22 TCB 状态字段=0x10（dormant，未被拉起）",
          tcb_state(press, "T19") == 0x10 and tcb_state(press, "T22") == 0x10,
          "T19=0x%08X T22=0x%08X" % (tcb_state(press, "T19"),
                                     tcb_state(press, "T22")))
    check("EVIDENCE 两轮自然启动+按键期间 D09B/A0284 末态均为 0",
          idle["bytes"]["D09B"] == 0 and idle["bytes"]["A0284"] == 0 and
          pb["D09B"] == 0 and pb["A0284"] == 0,
          "idle D09B=0x%02X A0284=0x%02X; press D09B=0x%02X A0284=0x%02X" %
          (idle["bytes"]["D09B"], idle["bytes"]["A0284"],
           pb["D09B"], pb["A0284"]))

    # 门控字节全程无非零写（监听证据，可失败）
    gates_nonzero = False
    gate_writers = {}
    for vals in (idle, press):
        by = parse_watch(vals["watch"])
        for name, g in GATES.items():
            for step, pc, old, new in by.get(g, []):
                if new != "00":
                    gates_nonzero = True
                gate_writers.setdefault(name, set()).add("0x%08X" % pc)
    check("EVIDENCE D09B/A0284/D08F 两轮无非零写",
          not gates_nonzero,
          "writers=%s" % {k: sorted(v) for k, v in gate_writers.items()})

    # handler / 分发器自然启动下零命中（未被可达路径拉起）
    unreached = ["hndl_0x12ECE2", "disp_0x12E26C", "disp_0x12E200",
                 "entry_T19_0x1963EC", "entry_T22_0x242DA0",
                 "launcher_0x242B8A"]
    miss = {k: press["trace_hits"][k] for k in unreached}
    check("EVIDENCE cmd0x31 handler / 分发器 / T19/T22 入口 / launcher 自然启动零命中",
          all(v == 0 for v in miss.values()),
          "hits=%s" % {k: v for k, v in miss.items() if v})

    # 谓词输入快照（INFO，供下一轮定位启动源）
    info("predicate inputs press",
         detail=" ".join("%s=0x%02X" % (k, pb[k]) for k in STATUS))

    print("\nPASS=%d FAIL=%d INFO=%d" % (len(PASS), len(FAIL), len(INFO)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
