#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r34_dev700_walker_dyn.py — Round 34-C（tag=dev700_walker_dyn）。

承接 R33-B（r33_dev700_walker.md / probe_r33_dev700_walker.py）与 R31-B
（probe_r31_dev700_entry.py，baseline_natural 配方 14,997,492 步、未截断）。

单问：候选 walker 两段在自然启动里到底有没有执行？

  * 段 #1 `0x17926C..0x1792EB`（表首 0x1CA570 侧，步长 8，候选间接分派
    `0x1792DC call r0`）；监控 `0x179270/0x179274/0x1792A8/0x1792DA/
    0x1792DC/0x1792C8`。
  * 段 #2 `0x178FD2..0x17905B`（表尾 0x1CA778 侧，步长 0xC）；监控
    `0x178FD6/0x178FE4/0x178FEA/0x178FF0/0x179006`。
  * 复核站点：等待器兄弟 `0x175A82`、目标 handler `0x17827A`/`0x178B92`。

口径：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，大端）；不改 C/H、不重建、
    不做 git 写操作；总计 1 例 baseline_natural，<=15,000,000 步，不得截断。
  * trace 行格式（helper.c HELPER(fr_trace)）：`insn_count pc env->pc seq`，
    第 2 列为本次执行 PC；命中次数与首达 step 均从 trace 解析。
  * `0x1792DC call r0` 命中瞬间的 r0 / 表项槽位：本轮 trace 不含寄存器；
    gdbstub 是否提供 FR 寄存器视图（g 包）在本探针内实测，能读到什么记什么，
    读不到就如实标注，不反推。
  * 零命中结论均以 trace steps < limit（未截断）为前提；观测走 info，不充断言。

用法：
  python3 -u probe_r34_dev700_walker_dyn.py [--keep]
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import probe_natural_fat32 as pnf  # noqa: E402

FW_B = REPO / "data" / "B3000112.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r34_dev700_walker_dyn"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r34_dev700_walker_dyn"))
BASE_B = 0x40000
TRACE_LIMIT = 15_000_000

# 段 #1：表首 0x1CA570 侧（R33 §2.1）
MON = {
    "seg1_0x179270": 0x179270,
    "seg1_0x179274_call_r12": 0x179274,
    "seg1_0x1792A8_ldi_r4": 0x1792A8,
    "seg1_0x1792DA_ld_r0": 0x1792DA,
    "seg1_0x1792DC_call_r0": 0x1792DC,
    "seg1_0x1792C8_add_r4_8": 0x1792C8,
    # 段 #2：表尾 0x1CA778 侧（R33 §2.2）
    "seg2_0x178FD6_ldi_r4": 0x178FD6,
    "seg2_0x178FE4_ldi_r8": 0x178FE4,
    "seg2_0x178FEA_ldi_r12": 0x178FEA,
    "seg2_0x178FF0_call_r12": 0x178FF0,
    "seg2_0x179006_add_r8_0C": 0x179006,
    # 复核站点
    "waiter_0x175A82": 0x175A82,
    "handler_0x17827A": 0x17827A,
    "handler_0x178B92": 0x178B92,
}
WANTED = {v: k for k, v in MON.items()}

# 64 项 8B 表（key u32 @+0, handler u32 @+4），ROM 静态快照用
TABLE_LO, TABLE_HI = 0x1CA570, 0x1CA778

PASS, FAIL, INFO, STATIC = [], [], [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print("%-5s %-64s%s" % ("PASS" if cond else "FAIL", name,
                            ("  " + detail) if detail else ""), flush=True)


def info(name, detail=""):
    INFO.append(name)
    print("INFO  %-64s%s" % (name, ("  " + detail) if detail else ""), flush=True)


def static_info(name, detail=""):
    STATIC.append(name)
    print("STATIC %-62s%s" % (name, ("  " + detail) if detail else ""), flush=True)


def find_qemu():
    cands = [os.environ.get("D300_QEMU"), os.environ.get("QEMU"),
             "/home/poohfch/qemu/build-fr/qemu-system-fr"]
    for c in cands:
        if c and Path(c).is_file():
            try:
                r = subprocess.run([c, "-version"], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=5)
                if r.returncode == 0:
                    return Path(c)
            except OSError as e:
                info("QEMU 二进制不可执行", "%s: %s" % (c, e))
                continue
    return None


def read_table_rom():
    """ROM 静态读 64 项 8B 表（key @+0, handler @+4），作为分派目标参照。"""
    data = FW_B.read_bytes()
    entries = []
    for addr in range(TABLE_LO, TABLE_HI, 8):
        off = addr - BASE_B
        if off + 8 > len(data):
            break
        key, ptr = struct.unpack_from(">II", data, off)
        entries.append({"addr": "0x%08X" % addr, "key": "0x%08X" % key,
                        "handler": "0x%06X" % ptr})
    return entries


def run_case(qemu, work, tag):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    trace = rd / "trace.tr"
    pnf.build_fat32_image(str(img), pnf.GEOM4)

    kw = dict(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C", D300_KEY="1",
        D300_B_DEV700="1", D300_B_DEV700_LOG="1", D300_B_STAT6500="1")
    env = pnf.base_env(**kw)

    port = pnf.free_port()
    args = [str(qemu), "-M", "d300-b", "-bios", str(FW_B), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf),
            "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]

    p = g = None
    result = {"tag": tag, "trace_steps": 0, "truncated": None,
              "hits": {k: 0 for k in MON},
              "first_step": {k: None for k in MON},
              "gdb": {"bp_reply": None, "regs_reply": None,
                      "regs_available": False, "r0_at_dispatch": None,
                      "note": ""}}
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)

        # 尝试在候选间接分派点 0x1792DC 下软件断点；记录 stub 原始回复。
        bp_body = "Z0,%x,2" % 0x1792DC
        try:
            result["gdb"]["bp_reply"] = g.xfer(bp_body.encode()).decode(errors="replace")
        except OSError as e:
            result["gdb"]["bp_reply"] = "ERR:%s" % e

        g.cont()
        time.sleep(6.0)
        g.interrupt()

        # 尝试 g 包读通用寄存器；FR 若未注册 gdb reg 视图，stub 会回 ERR/空。
        try:
            regs = g.xfer(b"g")
            result["gdb"]["regs_reply"] = regs.decode(errors="replace")
            hexbody = "".join(ch for ch in result["gdb"]["regs_reply"]
                              if ch in "0123456789abcdefABCDEF")
            if len(hexbody) >= 8 and not result["gdb"]["regs_reply"].startswith("E"):
                result["gdb"]["regs_available"] = True
                # r0 为第 1 个寄存器（小端 u32，与 dump_state r[0] 同序）
                r0 = struct.unpack("<I", bytes.fromhex(hexbody[:8]))[0]
                result["gdb"]["r0_at_dispatch"] = "0x%08X" % r0
            else:
                result["gdb"]["note"] = "g 包未返回有效寄存器视图（ERR/空），r0 不可读"
        except OSError as e:
            result["gdb"]["regs_reply"] = "ERR:%s" % e
            result["gdb"]["note"] = "g 包异常: %s" % e

        if trace.exists():
            with open(trace, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    parts = ln.split()
                    if len(parts) < 2:
                        continue
                    try:
                        step = int(parts[0])
                        pc = int(parts[1], 16)
                    except ValueError:
                        continue
                    result["trace_steps"] += 1
                    if pc in WANTED:
                        name = WANTED[pc]
                        result["hits"][name] += 1
                        if result["first_step"][name] is None:
                            result["first_step"][name] = step

        result["truncated"] = result["trace_steps"] >= TRACE_LIMIT
        return result
    finally:
        if g:
            g.close()
        if p:
            p.terminate()
            try:
                p.wait(timeout=5)
            except OSError:
                p.kill()
            if p.poll() is None:
                p.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    if not FW_B.is_file():
        print("环境错误：固件不存在: %s" % FW_B, flush=True)
        return 2

    check("固件夹具大小为 7,340,032 字节",
          FW_B.stat().st_size == 7_340_032,
          "size=%d" % FW_B.stat().st_size)

    table = read_table_rom()
    static_info("64 项 8B 表 ROM 快照", "entries=%d @0x1CA570..0x1CA778" % len(table))

    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r34_dyn_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    dynamic = {"status": "PENDING", "reason": "", "cases": {}}

    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))
        case = run_case(qemu, work, "baseline_natural")
        dynamic["cases"]["baseline_natural"] = case

        check("基线 trace 未截断", case["truncated"] is False,
              "steps=%d limit=%d" % (case["trace_steps"], TRACE_LIMIT))

        for name, n in case["hits"].items():
            fs = case["first_step"][name]
            info("基线 PC 命中 %s" % name, "n=%d first_step=%s" % (
                n, ("%d" % fs) if fs is not None else "None"))

        seg1 = [k for k in case["hits"] if k.startswith("seg1_")]
        seg2 = [k for k in case["hits"] if k.startswith("seg2_")]
        seg1_hits = sum(case["hits"][k] for k in seg1)
        seg2_hits = sum(case["hits"][k] for k in seg2)
        static_info("段 #1 监控点合计命中", "n=%d" % seg1_hits)
        static_info("段 #2 监控点合计命中", "n=%d" % seg2_hits)

        if case["hits"]["seg1_0x1792DC_call_r0"] > 0:
            info("段 #1 候选分派点 0x1792DC 命中",
                 "n=%d；r0_at_dispatch=%s；%s" % (
                     case["hits"]["seg1_0x1792DC_call_r0"],
                     case["gdb"]["r0_at_dispatch"], case["gdb"]["note"]))
        else:
            info("段 #1 候选分派点 0x1792DC 未命中",
                 "无间接 call r0 执行证据；r0/表项槽位本轮未快照")

        dynamic["status"] = "RUN"

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R34-C",
        "tag": "dev700_walker_dyn",
        "date": "2026-12-25",
        "firmware": {"B": "data/B3000112.bin base=0x40000 TBR=0xEFC00 big-endian"},
        "scope": "候选 walker 段 #1 0x17926C..0x1792EB / 段 #2 0x178FD2..0x17905B "
                 "自然启动命中复核；0x1792DC call r0 分派点 r0/表项可读性实测",
        "model_changed": False,
        "qemu_rebuilt": False,
        "qemu_changed_ch": False,
        "cases_total": 1,
        "trace_limit": TRACE_LIMIT,
        "monitored": MON,
        "static_table": table,
        "dynamic": dynamic,
        "boundary": "动态为 QEMU 只读快照，不等同真机自然启动；零命中以 trace 未截断 "
                    "为前提；trace 行不含寄存器，0x1792DC 命中瞬间 r0 仅在 gdbstub 提供 "
                    "寄存器视图时可读；静态表项来自 ROM 反汇编快照。",
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFO), "STATIC": len(STATIC)},
        "pass_names": PASS,
        "fail_names": FAIL,
    }
    (ART / "r34_dev700_walker_dyn.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFO), len(STATIC)))
    print("JSON: %s" % (ART / "r34_dev700_walker_dyn.json"))
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
