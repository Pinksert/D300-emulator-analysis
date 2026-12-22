#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_key_nav3.py —— 物理按键→菜单导航阻塞点第三轮取证（KNOWN_ISSUES §一.2, P1）

    python3 qemu-fr/tools/probe_key_nav3.py [--keep]

前置（results/analysis/key_physical_nav.md、key_physical_nav_r2.md、key_matrix_full.md）：
  * 物理输入线 → 任务 17 主循环 0x137B12 → 0x138A2C 打包 DEA4 逐键复算一致；
    按 OK（线 0x02）得 DEA4=0x04000000。
  * 事件环状态机 0x137ED4/0x1382BE、入队 0x138C72、出队 0x138CA0、分派
    0x207FC0、屏幕外壳 0x1FB206 此前命中均为 0；环 16 槽全 0、C=0、FB0 指纹不变。
  * 门控字节 0x9F58C61C / 0x9F58D4DC / 0x9F595AAE / 0x9F59705A 此前未定位写入者。

本轮做三件事（不注入 flag、不直接改 RAM 伪造自然路径）：
  1. 静态扫描：四个门控字节的 `ldi:32 #imm` 直接引用，分类为读/测试 vs 存储，
     给出每个地址的直接站点清单（含唯一整字节清零站点）。
  2. 动态写监听：自然启动 + 按 OK 两轮，对门控/状态/状态字节做 MMIO 写监听，
     逐条记录写入 PC（env->pc，TB 起点）、old/new、步数；汇总每个地址的写入者。
  3. 运行期采样：门控字节、0x1389DA 谓词输入、DEA4、事件环、上下文 C、
     任务 19/22 TCB 状态字段、flag12 位模式、就绪位图；复现“环空/C=0/门控 0”。

口径：实测取值才进 PASS/FAIL；站点清单、写入者 PC、向量计数走 INFO 记录，
不把观测记录冒充实断言（audit_assertions.py 会拦截恒真断言）。

退出码：0=PASS，1=FAIL（断言失败），2=环境/用法错误。
"""

import argparse
import hashlib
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
RING_HEAD = 0x9F58DE44
RING_TAIL = 0x9F58DE48
RING = 0x9F58DE4C
RING_LEN = 16
CTX = 0x9F5A3118
FB0 = 0x9F3E2B20
FB0_LEN = 0x4B000
FLAG12 = 0x68000970
READY = 0x68000004
CUR_TCB = 0x68000000

GATES = {
    "C61C": 0x9F58C61C, "D4DC": 0x9F58D4DC,
    "5AAE": 0x9F595AAE, "705A": 0x9F59705A,
}
STATUS = {
    "D078": 0x9F58D078, "D098": 0x9F58D098, "D08F": 0x9F58D08F,
    "D09B": 0x9F58D09B, "DEA9": 0x9F58DEA9,
}
STATE = {
    "DEE2": 0x9F58DEE2, "C630": 0x9F58C630, "C631": 0x9F58C631,
    "D453": 0x9F58D453, "A31F8": 0x9F5A31F8, "A31F4": 0x9F5A31F4,
    "DE9F": 0x9F58DE9F, "DEE6": 0x9F58DEE6, "DEE7": 0x9F58DEE7,
    "D44A": 0x9F58D44A, "D452": 0x9F58D452,
}
# 0x84A2 在低 RAM 早期栈/向量区，盖成 MMIO 会触发 cpu_io_recompile 崩溃，只末态采样。
EXTRA_SAMPLE = {"84A2": 0x84A2}
TCBS = {"T7": 0x68000244, "T17": 0x680003FC,
        "T19": 0x68000454, "T22": 0x680004D8}
# TCB 状态字段（ref_tsk 回填结构 +4，与 0x13852A/0x13850C 的 #0x10 比较对齐）
TCB_STATE_OFF = 8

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
    """返回 {gate_name: [(pc, kind)]}；kind ∈ {LD, ST, TEST}。"""
    sys.path.insert(0, str(REPO / "emu"))
    from fr_emu import TABLE
    data = open(FW, "rb").read()
    base = 0x40000
    refs = {k: [] for k in GATES}
    n = len(data)
    for off in range(0, n - 8, 2):
        w = struct.unpack_from(">H", data, off)[0]
        if (w & 0xFFF0) != 0x9F80:
            continue
        imm = struct.unpack_from(">I", data, off + 2)[0]
        for k, g in GATES.items():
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
            refs[k].append((base + off, kind))
    return refs


# --------------------------------------------------------------------------
# 2. 动态：一轮自然启动 + 可选按键
# --------------------------------------------------------------------------

def run_case(work, tag, keys=0x00, pre=1.2, post=2.4):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img, logf, watch = rd / "img.bin", rd / "qemu.log", rd / "watch.log"
    pnf.build_fat32_image(str(img), pnf.GEOM4)
    watch_addrs = ",".join("0x%X" % a for a in
                            list(GATES.values()) + list(STATUS.values()) +
                            list(STATE.values()))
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
            "-d", "unimp,guest_errors", "-D", str(logf)]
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
        vals = {"bytes": {}, "tcbs": {}}
        for name, a in {**GATES, **STATUS, **STATE, **EXTRA_SAMPLE}.items():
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
    """{addr: [(step, pc, old, new), ...]}"""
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
    raw = vals["tcbs"][name]
    return struct.unpack_from(">I", raw, TCB_STATE_OFF)[0]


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

    work = Path(tempfile.mkdtemp(prefix="key_nav3_"))
    if not a.keep:
        import shutil
        shutil.rmtree(work, ignore_errors=True)

    # ---- 静态分类 ----
    refs = static_refs()
    print("=== 静态：门控字节直接引用站点 ===")
    for k, lst in refs.items():
        sts = [("0x%08X" % pc, kind) for pc, kind in lst]
        info("static refs %s" % k, detail="; ".join("%s %s" % (pc, kind)
                                                    for pc, kind in sts) or "无")
        n_st = sum(1 for _, kind in lst if kind == "ST")
        info("static store sites %s" % k, detail="direct store=%d" % n_st)

    # ---- 动态两轮 ----
    idle = run_case(work, "idle", keys=0x00)
    press = run_case(work, "press", keys=0x02)

    def report(tag, vals):
        b = vals["bytes"]
        print("\n=== %s  tick=%d" % (tag, vals["tick"]))
        print("84A2=0x%02X flag12=0x%08X ready=0x%08X cur=0x%08X" %
              (b["84A2"], u32(vals["flag12"]), u32(vals["ready"]), u32(vals["cur"])))
        print("DEA4=0x%08X C=0x%08X tail=%d head=%d" %
              (u32(vals["dea4"]), u32(vals["ctx"]),
               u32(vals["ring"][4:8]), u32(vals["ring"][0:4])))
        ring = [u32(vals["ring"][i*4:i*4+4]) for i in range(RING_LEN)]
        print("ring:", " ".join("0x%08X" % x for x in ring))
        info("vecs %s" % tag, detail=" ".join("%s=%s" % (k, v)
                                              for k, v in sorted(vals["vecs"].items())))
        for grp, d in (("GATES", GATES), ("STATUS", STATUS), ("STATE", STATE)):
            print("  %-6s %s" % (grp, " ".join("%s=0x%02X" % (k, b[k]) for k in d)))
        for n in TCBS:
            print("  %-4s TCB+8=0x%08X" % (n, tcb_state(vals, n)))

    report("idle", idle)
    report("press OK", press)

    # ---- 写监听汇总 ----
    for tag, vals in (("idle", idle), ("press", press)):
        by = parse_watch(vals["watch"])
        print("\n=== 写监听 %s" % tag)
        for name, g in GATES.items():
            wr = by.get(g, [])
            nz = [w for w in wr if w[3] != "00"]
            pcs = sorted(set("0x%08X" % w[1] for w in wr))
            info("watch writes %s" % name,
                 detail="count=%d nz=%d pc=%s" % (len(wr), len(nz),
                                                  ",".join(pcs) if pcs else "-"))

    # ---- 断言（均可失败） ----
    pb = press["bytes"]
    ring = [u32(press["ring"][i*4:i*4+4]) for i in range(RING_LEN)]

    check("PARITY 按 OK 后 DEA4=0x04000000（输入线打包一致）",
          u32(press["dea4"]) == 0x04000000,
          "DEA4=0x%08X" % u32(press["dea4"]))
    check("BASELINE 事件环 16 槽全 0、上下文 C=0",
          all(x == 0 for x in ring) and u32(press["ctx"]) == 0,
          "C=0x%08X" % u32(press["ctx"]))
    check("BASELINE 四个门控字节按 OK 后全 0",
          all(pb[k] == 0 for k in GATES),
          " ".join("%s=0x%02X" % (k, pb[k]) for k in GATES))
    check("EVIDENCE 任务 19/22 TCB 状态字段=0x10（未就绪，挡住状态机 A 入口）",
          tcb_state(press, "T19") == 0x10 and tcb_state(press, "T22") == 0x10,
          "T19=0x%08X T22=0x%08X" % (tcb_state(press, "T19"),
                                     tcb_state(press, "T22")))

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
    check("EVIDENCE 两轮自然启动+按键期间门控字节无非零写",
          not gates_nonzero,
          "writers=%s" % {k: sorted(v) for k, v in gate_writers.items()})

    # 0x1389DA 谓词输入快照（INFO，供下一轮定位 T19/T22 启动源）
    info("predicate inputs press",
         detail=" ".join("%s=0x%02X" % (k, pb[k]) for k in STATUS))

    print("\nPASS=%d FAIL=%d INFO=%d" % (len(PASS), len(FAIL), len(INFO)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
