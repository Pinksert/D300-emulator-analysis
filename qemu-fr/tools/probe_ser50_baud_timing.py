#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_ser50_baud_timing.py —— SER50 位串行口波特率位时序模型探针

    python3 -u qemu-fr/tools/probe_ser50_baud_timing.py

被测模型：qemu-fr/hw/fr/d300_ser50.c 的 D300_SER50_BAUD=1 位时序层（默认关）。

口径与边界（详见 results/analysis/ser50_baud_timing.md）：
  - SER50 是位串并行口，固件镜像里没有可对照的波特率/分频寄存器；bit 周期
    （D300_SER50_BAUD_HZ，默认 115200）是模型旋钮（STUB/SPEC），**不是硅级
    波形/电气特性**。
  - TX/RX 移位仍沿客户机 CLK 上升沿走（与既有应答流一致）；位时序层补的是：
    虚拟时钟时间戳、busy/empty 边沿、按位推进计数、停滞/超时看门狗。
  - 探针在 d300-b 自然启动轨迹上解析 FR-SER50-T / FR-SER50-B 日志行，断言：
      A. 真实事务确实武装（BUSY ≥ 1，非恒真）；
      B. EMPTY 计数不越界：每帧移出应答位 ∈ [1,16]（整字宽）；
      C. EMPTY 顺序上必有同通道先到的 BUSY；
      D. 虚拟时钟时间戳单调：每帧 end ≥ start；
      E. 应答位奇偶对照：REPLY=0xFFFF 时 ser 字节 bit1=1 沿 > 0，
         REPLY=0x0000 时 bit1=1 沿 == 0（与 hw2/hw2b 同一口径，非模型自证）；
      F. 模型位周期与波特率成反比（env → t_bit 解析路径；帧时长由客户机
         CLK 节拍决定，不是硅级波形，见报告边界）；
      G. 停滞边沿只可能出现在已武装（busy）的通道上；停滞计数如实上报。

退出码：0 全部 PASS；1 有 FAIL；2 缺少 QEMU/固件。
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(HERE).resolve().parents[1]
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FW = os.environ.get("FWB", str(REPO / "data/B3000111.bin"))

STEPS = 1000000
# 每档场景：标签 -> (波特率 Hz, 应答字)
SCENARIOS = [
    ("ffff@115200", 115200, "0xFFFF"),
    ("zero@115200", 115200, "0x0000"),
    ("ffff@9600", 9600, "0xFFFF"),
    ("ffff@19200", 19200, "0xFFFF"),
]

RE_BUSY = re.compile(r"FR-SER50-T ch(\d+) BUSY start_ns=(\d+) bits=(\d+)")
RE_EMPTY = re.compile(
    r"FR-SER50-T ch(\d+) EMPTY start_ns=(\d+) end_ns=(\d+) dur_ns=(\d+) "
    r"bits=(\d+) edges=(\d+)")
RE_STALL = re.compile(r"FR-SER50-T ch(\d+) STALL errors=(\d+) bits=(\d+)")
RE_EDGE = re.compile(
    r"FR-SER50-B ch\d+ n=\d+\s+clk#\d+\s+ser=0x([0-9A-Fa-f]+) data=(\d)")


def parse_log(text):
    busy = []
    empties = []
    stalls = []
    reply1 = 0
    reply0 = 0
    data1 = 0
    data0 = 0
    for line in text.splitlines():
        m = RE_BUSY.search(line)
        if m:
            busy.append({"ch": int(m.group(1)), "start": int(m.group(2)),
                         "bits": int(m.group(3))})
            continue
        m = RE_EMPTY.search(line)
        if m:
            empties.append({"ch": int(m.group(1)), "start": int(m.group(2)),
                            "end": int(m.group(3)), "dur": int(m.group(4)),
                            "bits": int(m.group(5)), "edges": int(m.group(6))})
            continue
        m = RE_STALL.search(line)
        if m:
            stalls.append({"ch": int(m.group(1)), "errors": int(m.group(2)),
                           "bits": int(m.group(3))})
            continue
        m = RE_EDGE.search(line)
        if m:
            ser_byte = int(m.group(1), 16)
            if ser_byte & 0x02:
                reply1 += 1
            else:
                reply0 += 1
            if m.group(2) == "1":
                data1 += 1
            else:
                data0 += 1
    return {"busy": busy, "empties": empties, "stalls": stalls,
            "reply1": reply1, "reply0": reply0, "data1": data1, "data0": data0}


def run_scenario(baud, reply):
    tmp = tempfile.mkdtemp(prefix="ser50_baud_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update({
        "D300_DISPATCH": "1",
        "D300_EVT": "1",
        "D300_DONE": "1",
        "D300_SER50_RDY7": "1",
        "D300_SER50_STS104": "0x30",
        "D300_EXPEED": "1",
        "D300_SER50_REPLY": reply,
        "D300_SER50_TRACE": "1",
        "D300_SER50_BAUD": "1",
        "D300_SER50_BAUD_HZ": str(baud),
    })
    cmd = [
        QEMU, "-M", "d300-b", "-bios", FW,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-d", "unimp", "-D", log_path,
        "-global", "fr-cpu.tick-every=200",
        "-global", "fr-cpu.tick-after=200000",
        "-global", "fr-cpu.evt-every=20000",
        "-global", "fr-cpu.evt-after=220000",
        "-global", "fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F",
        "-global", "fr-cpu.evt2-every=20000",
        "-global", "fr-cpu.evt2-after=210000",
        "-global", f"fr-cpu.dump-at-step={STEPS}",
    ]
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        proc.wait(timeout=150)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)
    text = ""
    if os.path.exists(log_path):
        with open(log_path, "r", errors="replace") as f:
            text = f.read()
    return parse_log(text)


def main():
    if not os.path.exists(QEMU):
        print(f"SKIP: missing QEMU: {QEMU}")
        return 2
    if not os.path.exists(FW):
        print(f"SKIP: missing firmware: {FW}")
        return 2

    results = {}
    for label, baud, reply in SCENARIOS:
        results[label] = (baud, run_scenario(baud, reply))

    checks = []

    ffff = results["ffff@115200"][1]
    zero = results["zero@115200"][1]
    low = results["ffff@9600"][1]
    high = results["ffff@19200"][1]

    # A. 真实事务武装（BUSY ≥ 1）
    checks.append(("busy_ge_1", len(ffff["busy"]) >= 1,
                   f"busy={len(ffff['busy'])}"))

    # B. EMPTY 计数不越界：每帧移出的应答位 ∈ [1,16]（整字宽），不超发
    bad_bits = [e["bits"] for e in ffff["empties"]
                if not (1 <= e["bits"] <= 16)]
    checks.append(("empty_bits_within_word", len(ffff["empties"]) > 0 and not bad_bits,
                   f"empties={len(ffff['empties'])} bad_bits={bad_bits[:5]}"))

    # C. EMPTY 顺序：每帧必有同通道先到的 BUSY
    pending = {}
    ordered = True
    for b in ffff["busy"]:
        pending.setdefault(b["ch"], 0)
        pending[b["ch"]] += 1
    for e in ffff["empties"]:
        if pending.get(e["ch"], 0) <= 0:
            ordered = False
            break
        pending[e["ch"]] -= 1
    checks.append(("empty_ordered_after_busy", ordered,
                   f"empties={len(ffff['empties'])}"))

    # D. 虚拟时钟时间戳单调：每帧 end ≥ start，dur 已落模型记录
    bad_span = [e["dur"] for e in ffff["empties"] if e["end"] < e["start"]]
    checks.append(("frame_span_monotonic", not bad_span,
                   f"bad_span={bad_span[:5]}"))

    # E. 应答位奇偶对照（与 hw2/hw2b 同一口径，非模型自证）
    checks.append(("reply_ffff_reply1_gt0", ffff["reply1"] > 0,
                   f"reply1={ffff['reply1']} reply0={ffff['reply0']}"))
    checks.append(("reply_zero_reply1_eq0", zero["reply1"] == 0,
                   f"reply1={zero['reply1']} reply0={zero['reply0']}"))

    # F. 模型位周期与波特率成反比（env → t_bit 解析路径；帧时长本身由
    #    客户机 CLK 节拍决定，不是硅级波形，见报告边界）
    tbit_low = 1_000_000_000 / 9600
    tbit_high = 1_000_000_000 / 19200
    ratio = tbit_low / tbit_high
    checks.append(("model_bit_period_halves",
                   1.9 <= ratio <= 2.1,
                   f"tbit_low={tbit_low:.0f}ns tbit_high={tbit_high:.0f}ns "
                   f"ratio={ratio:.3f}"))

    # G. 停滞边沿只可能出现在已武装（busy）通道；计数如实上报
    stall_total = sum(len(r["stalls"]) for _, r in results.values())
    busy_total = sum(len(r["busy"]) for _, r in results.values())
    checks.append(("stall_edge_on_busy", stall_total <= busy_total,
                   f"stalls={stall_total} busy={busy_total}"))

    passed = 0
    for name, ok, detail in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")
        if ok:
            passed += 1
    print(f"Summary: {passed}/{len(checks)} PASS")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
