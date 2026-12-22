#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_natural_boot_tasks.py —— 自然启动组合下 29 个 RealOS 任务的逐项状态取证。

本探针在 `probe_natural_boot_18.sh` 的同一推荐组合（`D300_DISPATCH=1
D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1
D300_DUAL60_STATUS=0x8C`，tick-every=10000，10M 步）上独立复现基线：
  - alive=18/29（17 个等待态应用任务 + Task 29 空闲）；
  - 导出 29 个任务的入口 / TCB / 状态字 / 等待位模式 / 等待对象（flag 队列链走查），
    区分 dormant(0x10) / waiting(0x100004) / 其它 alive；
  - 对照 trace 里入口 PC 的命中次数，列出“未运行”的任务及其阻塞条件。

口径：状态字来自内核 RAM 快照（0x68000000, 0xC00B），等待对象来自 flag 表
（ROM 0x551B0）哨兵队列链走查；不注入任务状态 / flag，不写任务控制块。

用法：
    QEMU=/home/poohfch/qemu-w6/build-fr/qemu-system-fr \
        python3 qemu-fr/tools/probe_natural_boot_tasks.py [--explore]

退出码：0=PASS，1=FAIL，2=环境/用法错误。
"""
import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import svcsites  # noqa: E402
import xref  # noqa: E402

FW = os.environ.get("BIOS", str(REPO / "data" / "B3000111.bin"))
QEMU = os.environ.get("QEMU", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))

TASK_HDR = 0x54BFC
TASK_BASE = 0x54C00
FLAG_TAB = 0x551B0
FW_BASE = 0x40000
KERN_BASE = 0x68000000
KERN_LEN = 0xC00

STATE_DORMANT = 0x10
STATE_WAITING = 0x100004

# 阻塞类系统调用（按 realos-systemcalls.properties 的有符号 svc 号）
WAIT_SVC = {
    -46: "wai_flg", -170: "twai_flg", -106: "pol_flg",
    -53: "wai_sem", -171: "twai_sem",
    -61: "rcv_msg", -108: "prcv_msg",
    -38: "slp_tsk", -37: "tslp_tsk", -85: "dly_tsk",
}

# 推荐自然启动组合（与 probe_natural_boot_18.sh 一致）
NATURAL_ENV = {
    "D300_DISPATCH": "1",
    "D300_EXPEED_PORTS": "1",
    "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1",
    "D300_DUAL60_STATUS": "0x8C",
}

# 基线（probe_natural_boot_18.sh 实测）：11 个从未进入入口的 dormant 任务 id
BASELINE_DORMANT = {8, 12, 13, 14, 15, 18, 19, 22, 23, 24, 25}
# 基线 alive 集合 = 29 个任务去掉上面 11 个
BASELINE_ALIVE = set(range(1, 30)) - BASELINE_DORMANT

PASSES = []
FAILS = []
INFOS = []


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASSES if cond else FAILS).append(name)


def info(name, detail=""):
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def load_tasks(fw):
    data = open(fw, "rb").read()
    off = TASK_HDR - FW_BASE
    count, stride = struct.unpack_from(">HH", data, off)
    tasks = []
    for i in range(count + 4):
        roff = TASK_BASE - FW_BASE + i * stride
        if roff + stride > len(data):
            break
        w = [struct.unpack_from(">I", data, roff + j * 4)[0] for j in range(7)]
        entry = w[4]
        if entry == 0 or not (0x40000 <= entry < 0x740000):
            break
        tasks.append({
            "idx": i,
            "tid": i + 1,
            "tcb": w[0],
            "prio": w[1] & 0xFFFF,
            "ids": w[1] >> 16,
            "flags": w[3],
            "entry": entry,
            "stack": w[5],
        })
    return tasks


def load_flags(fw):
    data = open(fw, "rb").read()
    off = FLAG_TAB - FW_BASE
    count, stride = struct.unpack_from(">HH", data, off)
    out = []
    for i in range(count):
        e = FLAG_TAB + 4 + i * stride
        out.append({
            "id": i + 1,
            "queue": struct.unpack_from(">I", data, e - FW_BASE)[0],
            "rom_id": struct.unpack_from(">I", data, e + 4 - FW_BASE)[0] >> 16,
            "rom_bits": struct.unpack_from(">I", data, e + 8 - FW_BASE)[0] & 0xFFFF,
        })
    return out


def parse_trace_pcs(path):
    counts = {}
    if not path or not Path(path).exists():
        return counts
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            parts = ln.split()
            if len(parts) < 2:
                continue
            try:
                pc = int(parts[1], 16)
            except ValueError:
                continue
            counts[pc] = counts.get(pc, 0) + 1
    return counts


def run_natural(tmp, trace_limit=3_000_000, steps=10_000_000):
    env = dict(os.environ)
    env.update(NATURAL_ENV)
    kern = str(Path(tmp) / "kern.bin")
    trace = str(Path(tmp) / "tasks.tr")
    log = str(Path(tmp) / "unimp.log")
    args = [
        QEMU, "-M", "d300-b", "-bios", FW, "-display", "none", "-nographic",
        "-d", "unimp", "-D", log,
        "-global", "fr-cpu.tick-every=10000",
        "-global", "fr-cpu.dump-at-step=%d" % steps,
        "-global", "fr-cpu.dump-file=%s" % str(Path(tmp) / "dump.json"),
        "-global", "fr-cpu.memdump-addr=0x68000000",
        "-global", "fr-cpu.memdump-len=%d" % KERN_LEN,
        "-global", "fr-cpu.memdump-file=%s" % kern,
        "-global", "fr-cpu.trace-insn=%d" % trace_limit,
        "-global", "fr-cpu.trace-file=%s" % trace,
    ]
    proc = subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=120)
    return kern, trace, log, proc.returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--explore", action="store_true",
                    help="打印原始 TCB 字与未运行任务清单，不做硬断言")
    ap.add_argument("--steps", type=int, default=10_000_000)
    ap.add_argument("--trace-limit", type=int, default=3_000_000)
    ap.add_argument("--json", action="store_true", help="额外输出 JSON 表到报告目录")
    a = ap.parse_args()

    if not Path(FW).exists():
        print("FAIL: firmware not found: %s" % FW)
        return 2
    if not Path(QEMU).exists():
        print("FAIL: qemu-system-fr not found: %s" % QEMU)
        return 2

    tasks = load_tasks(FW)
    flags = load_flags(FW)
    images = xref.load_images()
    all_sites = []
    for img in images:
        all_sites += svcsites.scan(img)

    def head_wait(entry):
        """入口前 0x160B 内第一个阻塞类 svc，返回 (kind, obj)。"""
        for s in all_sites:
            if not (entry <= s["pc"] < entry + 0x160):
                continue
            if s["svc"] in WAIT_SVC:
                return WAIT_SVC[s["svc"]], s["arg"]
        return None, None

    print("任务表：%d 条；flag 表：%d 条" % (len(tasks), len(flags)))

    tmp = tempfile.mkdtemp(prefix="d300_tasks_")
    kern, trace, log, rc = run_natural(tmp, a.trace_limit, a.steps)
    info("qemu rc", str(rc))

    kern_data = open(kern, "rb").read() if Path(kern).exists() else b""
    pcs = parse_trace_pcs(trace)

    def k32(addr):
        o = addr - KERN_BASE
        if 0 <= o + 4 <= len(kern_data):
            return int.from_bytes(kern_data[o:o + 4], "big")
        return None

    def k16(addr):
        o = addr - KERN_BASE
        if 0 <= o + 2 <= len(kern_data):
            return int.from_bytes(kern_data[o:o + 2], "big")
        return None

    # 队列链走查：每个 flag 哨兵 -> 等待者 TCB 列表（循环链，空时 head==sentinel）
    flag_waiters = {f["id"]: [] for f in flags}
    for f in flags:
        q = f["queue"]
        head = k32(q)
        if head is None:
            continue
        node, seen = head, set()
        while node and node != q and node not in seen and len(seen) < 32:
            seen.add(node)
            flag_waiters[f["id"]].append(node)
            node = k32(node)

    rows = []
    for t in tasks:
        tcb = t["tcb"]
        state = k32(tcb + 8)
        wfmode = k16(tcb + 0x0E)
        waiptn = k32(tcb + 0x14)
        save13 = k32(tcb + 0x20)
        hit = pcs.get(t["entry"], 0)
        on_flag = None
        for fid, waiters in flag_waiters.items():
            if tcb in waiters:
                on_flag = fid
                break
        wait_kind, wait_obj = head_wait(t["entry"])
        rows.append({
            **t, "state": state, "wfmode": wfmode, "waiptn": waiptn,
            "save13": save13, "hit": hit, "on_flag": on_flag,
            "wait_kind": wait_kind, "wait_obj": wait_obj,
        })

    def classify(r):
        if r["state"] == STATE_DORMANT:
            return "DORMANT"
        if r["state"] == STATE_WAITING:
            return "WAITING"
        return "ALIVE"

    alive = [r for r in rows if classify(r) != "DORMANT"]
    waiting = [r for r in rows if classify(r) == "WAITING"]
    dormant = [r for r in rows if classify(r) == "DORMANT"]

    print()
    hdr = ("id  entry     state     waiptn    onFlag wait_kind  waitObj hit  class")
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        print("%3d  %06X  %08X %08X %5s %-9s %-6s %4d %s" % (
            r["tid"], r["entry"], r["state"] or 0, r["waiptn"] or 0,
            str(r["on_flag"]) if r["on_flag"] else "-",
            r["wait_kind"] or "-", str(r["wait_obj"]) if r["wait_obj"] is not None else "-",
            r["hit"], classify(r)))

    print()
    print("alive=%d/29 waiting=%d dormant=%d" % (len(alive), len(waiting), len(dormant)))
    print("alive 任务 id: %s" % sorted(r["tid"] for r in alive))
    print("dormant 任务 id: %s" % sorted(r["tid"] for r in dormant))

    if not a.explore:
        # ---- 断言（自然启动基线，不回退）----
        check("29 条任务记录全部解析", len(rows) == 29, "n=%d" % len(rows))
        check("基线 alive=18/29", len(alive) == 18, "alive=%d" % len(alive))
        check("基线 waiting=17", len(waiting) == 17, "waiting=%d" % len(waiting))
        check("基线 dormant=11", len(dormant) == 11, "dormant=%d" % len(dormant))
        alive_ids = {r["tid"] for r in alive}
        dormant_ids = {r["tid"] for r in dormant}
        check("alive 集合与基线一致", alive_ids == BASELINE_ALIVE,
              "diff=%s" % sorted(alive_ids ^ BASELINE_ALIVE))
        check("dormant 集合与基线一致", dormant_ids == BASELINE_DORMANT,
              "diff=%s" % sorted(dormant_ids ^ BASELINE_DORMANT))
        check("Task 29 空闲任务为 alive",
              any(r["tid"] == 29 and classify(r) != "DORMANT" for r in rows))
        # dormant 任务入口 0 命中；waiting 任务状态字 == 0x100004
        check("dormant 任务入口均未被进入",
              all(r["hit"] == 0 for r in dormant),
              "dormant 命中=%s" % {r["tid"]: r["hit"] for r in dormant if r["hit"]})
        check("waiting 任务状态字均为 0x100004",
              all(r["state"] == STATE_WAITING for r in waiting))

    if a.json:
        out = {
            "alive": [r["tid"] for r in alive],
            "waiting": [r["tid"] for r in waiting],
            "dormant": [r["tid"] for r in dormant],
            "rows": [{
                "tid": r["tid"], "entry": "0x%06X" % r["entry"], "tcb": "0x%08X" % r["tcb"],
                "state": "0x%08X" % (r["state"] or 0), "wfmode": r["wfmode"],
                "waiptn": "0x%08X" % (r["waiptn"] or 0), "on_flag": r["on_flag"],
                "wait_kind": r["wait_kind"], "wait_obj": r["wait_obj"],
                "hit": r["hit"], "class": classify(r),
            } for r in rows],
        }
        rep = REPO / "results" / "analysis" / "natural_boot_tasks_round2.json"
        rep.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
        info("JSON 表写出", str(rep))

    print("\n断言：PASS=%d FAIL=%d  INFO=%d" % (len(PASSES), len(FAILS), len(INFOS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
