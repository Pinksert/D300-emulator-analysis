#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_expeed_serial.py —— B 段位串行总线抓包（原始边沿 → 16 位帧）。

抓两条链路，因为它们是**不同**的协议，不能混：

  1. `0x50000000` 三通道位串行（`dev_ctrl50`）：软件打时钟，`+05` 的
     bit5=CLK / bit3=DATA，`+06` bit2=CS；固件 `0x125812` 那段循环
     `r4 = 0x8000; lsr #1` 走 16 圈，所以每次传输是 **17 个时钟**
     （首拍起始位 + 16 位载荷）。**16 时钟载荷指的就是这条**。
  2. `0x70000000`（`dev_expeed`）：另一条 2-wire 链路（CS bit2 / CLK bit1
     / DATA bit2），整场只被碰两次，没有 16 时钟突发。

本脚本不改 frbox 的行为：只在设备对象上**包一层**记录器，把
`+05`/`+06`/`0x7000000A` 的每一笔写连同当时的 `step_count` 记下来，
跑完再离线重建成帧。这样两种位序（MSB/LSB）都能给，且帧的起止时刻、
CS 是否在位、每次突发的时钟数都可复核。

用法：
    python probe/probe_expeed_serial.py                        # 跑到 200000 步
    python probe/probe_expeed_serial.py --steps 300000
    python probe/probe_expeed_serial.py --inject-at 191520 --steps 260000
    python probe/probe_expeed_serial.py --out ../results/legacy/expeed_burst_dump.txt

输出（默认写到 D300-emulator-analysis/results/legacy/）：
    expeed_burst_dump.txt   人读的帧清单（含 MSB/LSB 两种解释）
    expeed_burst.json       分析脚本的输入（原始帧 + 统计所需的元数据）
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EMU = os.path.dirname(HERE)
sys.path.insert(0, EMU)

from frbox.machine import create          # noqa: E402

CTRL50_BASE = 0x50000000
CTRL50_CH_BASE = 0x100
CTRL50_CH_STRIDE = 0x100
CTRL50_R_SER = 0x05
CTRL50_R_CS = 0x06
CTRL50_CLK_BIT = 0x20
CTRL50_DATA_BIT = 0x08
CTRL50_CS_BIT = 0x04

EXPEED_CS_OFF = 0x02
EXPEED_BUS_OFF = 0x0A
EXPEED_CS_BIT = 0x04
EXPEED_CLK_BIT = 0x02
EXPEED_DATA_BIT = 0x04


class Recorder:
    """把设备的方法包一层，记录原始写事件（不改语义）。"""

    def __init__(self, m):
        self.m = m
        self.ser = []       # (step, ch, reg_off, byte, clk, data)
        self.cs = []        # (step, ch, off, byte, cs)
        self.xx = []        # (step, off, byte, clk, data, cs)
        self.notes = {}

        c50 = m.ctrl50
        if c50 is not None:
            orig_ser = c50._ser_write
            orig_write = c50.write

            def ser_write(ch, off, b, _orig=orig_ser):
                clk = 1 if (b & CTRL50_CLK_BIT) else 0
                data = 1 if (b & CTRL50_DATA_BIT) else 0
                self.ser.append((self.m.step_count, ch, off, b & 0xFF, clk, data))
                if clk and not c50._clk[ch]:
                    self.notes["rising"] = self.notes.get("rising", 0) + 1
                return _orig(ch, off, b)

            def write(off, size, val, _orig=orig_write):
                ch = c50.channel(off)
                if ch is not None and (off - CTRL50_CH_BASE) % CTRL50_CH_STRIDE == CTRL50_R_CS:
                    self.cs.append((self.m.step_count, ch, off, val & 0xFF,
                                   1 if (val & CTRL50_CS_BIT) else 0))
                return _orig(off, size, val)

            c50._ser_write = ser_write
            c50.write = write

        xx_dev = m.expeed
        if xx_dev is not None:
            orig = xx_dev.write

            def xx_write(off, size, val, _orig=orig):
                b = val & 0xFF
                self.xx.append((self.m.step_count, off, b,
                                1 if (b & EXPEED_CLK_BIT) else 0,
                                1 if (b & EXPEED_DATA_BIT) else 0,
                                1 if (b & EXPEED_CS_BIT) else 0))
                return _orig(off, size, val)

            xx_dev.write = xx_write


def decode_ctrl50(ser, cs, bits=16):
    """把原始边沿重建成 16 位帧。

    口径（来自 dev_ctrl50.py 的实测结论）：CS 拉高后的**第一个**上升沿是
    起始位，不计数据；之后 16 个上升沿就是载荷。两种位序都算出来。
    """
    frames = []
    cs_state = {0: 0, 1: 0, 2: 0}
    # 把 CS 与串口事件按时间（step 单调，同 step 内先 CS 后数据）排序
    merged = [("cs",) + e for e in cs] + [("ser",) + e for e in ser]
    merged.sort(key=lambda e: (e[1], 0 if e[0] == "cs" else 1))

    st = {ch: {"bits": [], "start": None, "skip": False, "clocks": 0,
               "cs_ok": False, "start_bit": None} for ch in range(3)}

    for ev in merged:
        kind, step = ev[0], ev[1]
        if kind == "cs":
            _, _, ch, off, byte, level = ev
            if level and not cs_state.get(ch, 0):
                s = st[ch]
                s["bits"] = []
                s["start"] = step
                s["skip"] = True          # 下一个上升沿是起始位
                s["clocks"] = 0
                s["cs_ok"] = True
                s["start_bit"] = None
            elif not level:
                # CS 拉低：窗口结束，若正好攒满 16 位则收帧
                s = st[ch]
                if len(s["bits"]) == bits and s["start"] is not None:
                    frames.append(make_frame(s, ch, step, cs_window=True))
                    s["start"] = None
                    s["bits"] = []
                elif s["start"] is not None and s["bits"]:
                    frames.append(make_frame(s, ch, step, cs_window=True,
                                             partial=True))
                    s["start"] = None
                    s["bits"] = []
                s["cs_ok"] = False
            cs_state[ch] = level
            continue

        _, _, ch, off, byte, clk, data = ev
        if clk and not st[ch].get("last_clk", 0):
            s = st[ch]
            s["clocks"] += 1
            if s["start"] is None:
                # 没看到 CS 就来的时钟：按"无片选突发"单独记一个窗口
                s["start"] = step
                s["skip"] = True
                s["bits"] = []
                s["cs_ok"] = False
            if s["skip"]:
                s["skip"] = False
                s["start_bit"] = data
            else:
                s["bits"].append(data)
                if len(s["bits"]) == bits:
                    frames.append(make_frame(s, ch, step, cs_window=s["cs_ok"]))
                    s["start"] = None
                    s["bits"] = []
        st[ch]["last_clk"] = clk

    return frames


def make_frame(s, ch, step_end, cs_window, partial=False):
    bits = list(s["bits"])
    msb = 0
    for b in bits:
        msb = ((msb << 1) | b) & 0xFFFF
    lsb = 0
    for i, b in enumerate(bits):
        lsb |= (b & 1) << i
    return {
        "ch": ch,
        "step_start": s["start"],
        "step_end": step_end,
        "clocks": s["clocks"],
        "bits": len(bits),
        "start_bit": s["start_bit"],
        "cs": bool(cs_window),
        "msb": msb,
        "lsb": lsb,
        "partial": bool(partial),
    }


def decode_expeed(xx):
    """0x70000000：CS 窗口里 CLK 上升沿采样 DATA（该链路没有 16 时钟突发）。"""
    frames = []
    cs = 0
    bits = []
    start = None
    for step, off, byte, clk, data, csb in xx:
        if off == EXPEED_CS_OFF:
            if csb and not cs:
                start = step
                bits = []
            elif not csb and start is not None and bits:
                frames.append({"step_start": start, "step_end": step,
                               "bits": len(bits), "msb": int("".join(map(str, bits)), 2) if len(bits) <= 16 else None,
                               "lsb": sum(b << i for i, b in enumerate(bits)),
                               "raw_bits": "".join(map(str, bits))})
                start = None
            cs = csb
        elif off == EXPEED_BUS_OFF and clk:
            bits.append(data)
    return frames


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--steps", type=int, default=200000,
                    help="跑多少步（默认 200000；B 段 191520 步进 idle）")
    ap.add_argument("--inject-at", type=int, default=0,
                    help="在第 N 步注入一次中断（vec/level 用下面的参数）")
    ap.add_argument("--vec", type=lambda s: int(s, 0), default=0x3F)
    ap.add_argument("--level", type=lambda s: int(s, 0), default=0x1E)
    ap.add_argument("--machine", default="d300-b")
    ap.add_argument("--dispatch", action="store_true",
                    help="打开 0x44 请求锁存（blive.boot 的口径）："
                         "固件自己的调度器会跑，任务 5 的显示初始化 "
                         "0x12E006 才会执行")
    ap.add_argument("--fw", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    fw = a.fw or os.path.join(EMU, "..", "data",
                              "B3000111.bin" if a.machine == "d300-b" else "A3000111.bin")
    if not os.path.exists(fw):
        raise SystemExit("缺固件 %s" % fw)

    out_txt = a.out or os.path.join(EMU, "..", "results", "legacy", "expeed_burst_dump.txt")
    out_json = os.path.splitext(out_txt)[0] + ".json"

    m = create(a.machine, dispatch=True) if a.dispatch else create(a.machine)
    m.load(fw)
    m.reset()
    rec = Recorder(m)

    if a.inject_at:
        m.run(max_steps=a.inject_at, stop_pcs=[], spin_guard=False)
        m.cpu.request_irq(a.vec, a.level)
        m.run(max_steps=max(0, a.steps - a.inject_at), stop_pcs=[], spin_guard=False)
    else:
        m.run(max_steps=a.steps, stop_pcs=[], spin_guard=False)

    frames = decode_ctrl50(rec.ser, rec.cs)
    xx_frames = decode_expeed(rec.xx)

    os.makedirs(os.path.dirname(os.path.abspath(out_txt)), exist_ok=True)
    with open(out_txt, "w", encoding="utf-8", newline="\n") as f:
        f.write("# 位串行抓包 —— %s / %s，跑到 %d 步%s%s\n"
                % (a.machine, os.path.basename(fw), m.step_count,
                   "，dispatch=True" if a.dispatch else "",
                   ("，第 %d 步注入 vec=0x%02X lvl=0x%02X"
                    % (a.inject_at, a.vec, a.level)) if a.inject_at else ""))
        f.write("# 末 PC = 0x%08X\n" % m.cpu.pc)
        f.write("#\n")
        f.write("# [0x50000000 三通道位串行] +05 写 %d 笔，CS 写 %d 笔，上升沿 %d 次\n"
                % (len(rec.ser), len(rec.cs), rec.notes.get("rising", 0)))
        f.write("#   信源: +05 bit5=CLK / bit3=DATA，+06 bit2=CS；每次传输 17 时钟（首拍起始位）\n")
        if m.ctrl50 is not None:
            f.write("#   设备侧已解帧数: ch0=%d ch1=%d ch2=%d，时钟数: %s\n"
                    % (len(m.ctrl50.tx[0]), len(m.ctrl50.tx[1]),
                       len(m.ctrl50.tx[2]), m.ctrl50.clocks))
        f.write("#\n")
        f.write("# [0x70000000 CS/CLK/DATA 链路] 写 %d 笔，CS 窗口 %d 个\n"
                % (len(rec.xx), len(xx_frames)))
        f.write("#\n")
        if not frames and not xx_frames:
            f.write("# 结论：这次运行没有捕获到任何 16 位帧。\n")
        for i, fr in enumerate(frames):
            f.write("frame %03d  ch%d  steps %d..%d  clocks=%d  bits=%d  "
                    "start_bit=%s  cs=%s%s  MSB=0x%04X  LSB=0x%04X\n"
                    % (i, fr["ch"], fr["step_start"], fr["step_end"],
                       fr["clocks"], fr["bits"], fr["start_bit"],
                       "1" if fr["cs"] else "0",
                       "  (partial)" if fr["partial"] else "",
                       fr["msb"], fr["lsb"]))
        for i, fr in enumerate(xx_frames):
            f.write("xx    %03d  steps %d..%d  bits=%d  MSB=%s  LSB=0x%X\n"
                    % (i, fr["step_start"], fr["step_end"], fr["bits"],
                       ("0x%04X" % fr["msb"]) if fr["msb"] is not None else "-",
                       fr["lsb"]))

    payload = {
        "machine": a.machine,
        "firmware": os.path.basename(fw),
        "steps_run": m.step_count,
        "final_pc": m.cpu.pc,
        "inject": ({"at": a.inject_at, "vec": a.vec, "level": a.level}
                   if a.inject_at else None),
        "ctrl50": {
            "ser_writes": len(rec.ser),
            "cs_writes": len(rec.cs),
            "rising_edges": rec.notes.get("rising", 0),
            "frames": frames,
        },
        "expeed": {"writes": len(rec.xx), "windows": xx_frames},
    }
    with open(out_json, "w", encoding="utf-8", newline="\n") as f:
        json.dump(payload, f, indent=1, ensure_ascii=False)
        f.write("\n")

    print("写入 %s（%d 帧）" % (out_txt, len(frames)))
    print("写入 %s" % out_json)
    print("  ctrl50: +05 写 %d 笔 / CS %d 笔 / 上升沿 %d 次 / 帧 %d"
          % (len(rec.ser), len(rec.cs), rec.notes.get("rising", 0), len(frames)))
    print("  expeed: 写 %d 笔 / 窗口 %d" % (len(rec.xx), len(xx_frames)))
    if frames:
        for fr in frames[:8]:
            print("    ch%d steps %d..%d  MSB=0x%04X LSB=0x%04X cs=%d"
                  % (fr["ch"], fr["step_start"], fr["step_end"],
                     fr["msb"], fr["lsb"], fr["cs"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
