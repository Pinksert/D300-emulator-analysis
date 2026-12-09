#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""expeed_decode.py —— 把逻辑分析仪抓到的 CS/CLK/DATA 波形解成 EXPEED 命令序列。

背景（docs §66）：

    B 段主机固件与 EXPEED 之间是一条**位串行**链路（协议见 §63.4）：
        CS   = 0x70000002 bit2   1 = 选中；上升沿 = 新一帧
        CLK  = 0x7000000A bit1   上升沿采/发一位
        DATA = 0x7000000A bit2   主机写 = 主机驱动，主机读 = 器件驱动
        命令字节 = 寄存器号 | 读标志 0x80，LSB 先行
    读命令之后，器件在随后的时钟上把应答位移出来（oracle 按 5 字节建模）。

    我们模型里"应答全 0"是唯一的空白。只要在真机上用逻辑分析仪抓 CS/CLK/DATA
    三根线（外加地），这个脚本就能把整段对话解出来 —— 抓包比拿固件现实得多。

输入格式（二选一）：

  1) CSV，每行 `时间, CS, CLK, DATA`（0/1），允许 `#` 注释与表头：

         # time,cs,clk,data
         0.000000,0,0,0
         0.000012,1,0,0
         ...

  2) VCD（`$var wire 1 ! cs $end` 之类），按标识符里的名字找 cs/clk/data。

用法：

    python3 tools/expeed_decode.py capture.csv
    python3 tools/expeed_decode.py capture.vcd --max-bytes 64
    python3 tools/expeed_decode.py capture.csv --raw      # 连未成帧的位也打出来

判定规则（与固件位引擎一致）：

  * CS 上升沿 → 新一帧：清移位；
  * 每帧第一个字节是命令；bit7=1 表示读；
  * 读命令之后：后续帧里的时钟位按 LSB 先行拼成器件应答字节，凑满
    `--read-len`（默认 5）个就打印；
  * 写命令之后：下一字节是载荷（实测只有 1 字节）。

注意：脚本**不猜**哪些边沿是主机驱动的。读命令之后的所有位都按"器件应答"记账 ——
如果真机上主机在数据相位还在写 DATA，会出现偏差，届时用 `--raw` 对照原始位排查。
"""

import argparse
import re
import sys

READ_FLAG = 0x80


def read_csv(path):
    """-> [(t, cs, clk, data)]"""
    rows = []
    for ln in open(path, encoding="utf-8", errors="replace"):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        parts = [p.strip() for p in re.split(r"[,\s]+", s) if p.strip()]
        if len(parts) < 4:
            continue
        try:
            t = float(parts[0])
            cs, clk, dat = (int(float(p)) & 1 for p in parts[1:4])
        except ValueError:
            continue                      # 表头
        rows.append((t, cs, clk, dat))
    return rows


def read_vcd(path):
    """极简 VCD 解析：只认 cs/clk/data 三个标识符。"""
    ids = {}
    rows = []
    t = 0.0
    val = {}
    in_defs = True
    for ln in open(path, encoding="utf-8", errors="replace"):
        s = ln.strip()
        if in_defs:
            m = re.match(r"\$var\s+wire\s+1\s+(\S+)\s+(\S+)", s)
            if m:
                name = m.group(2).lower()
                for key in ("cs", "clk", "data"):
                    if key in name:
                        ids[m.group(1)] = key
                        val[key] = 0
                continue
            if s.startswith("$enddefinitions"):
                in_defs = False
            continue
        if s.startswith("#"):
            t = int(s[1:]) * 1e-9
            continue
        m = re.match(r"([01])(\S+)$", s)
        if m and m.group(2) in ids:
            val[ids[m.group(2)]] = int(m.group(1))
            if all(k in val for k in ("cs", "clk", "data")):
                rows.append((t, val["cs"], val["clk"], val["data"]))
    return rows


def decode(rows, read_len=5, raw=False, max_bytes=None):
    out = []
    prev_cs = prev_clk = 0
    collecting = False
    shifter = 0
    nbits = 0
    pending = None          # None / "payload" / ("reply", reg, remaining)
    reply = 0
    reply_bits = 0
    nbytes = 0
    frame = 0

    for t, cs, clk, dat in rows:
        if cs and not prev_cs:              # CS 上升沿 = 新一帧
            frame += 1
            if not (isinstance(pending, tuple) and pending[2] > 0):
                collecting = True
                shifter = nbits = 0
            prev_cs, prev_clk = cs, clk
            continue
        if not cs:
            prev_cs, prev_clk = cs, clk
            continue

        if clk and not prev_clk:            # CLK 上升沿 = 一位
            if raw:
                out.append("  位 f%-3d %s" % (frame, dat))
            if isinstance(pending, tuple) and pending[2] > 0:
                # 器件应答相位
                reply |= (dat & 1) << reply_bits
                reply_bits += 1
                nbytes += 1
                if reply_bits == 8:
                    out.append("  应答 reg=%-3d 0x%02X" % (pending[1], reply & 0xFF))
                    reply = reply_bits = 0
                    pending = ("reply", pending[1], pending[2] - 1)
                    if pending[2] == 0:
                        pending = None
                        collecting = True
                        shifter = nbits = 0
                    if max_bytes and nbytes // 8 >= max_bytes:
                        break
            elif collecting:
                shifter |= (dat & 1) << nbits
                nbits += 1
                nbytes += 1
                if nbits == 8:
                    b = shifter & 0xFF
                    shifter = nbits = 0
                    nbytes += 0
                    if pending == "payload":
                        out.append("  写载荷 0x%02X" % b)
                        pending = None
                        collecting = False
                    elif b & READ_FLAG:
                        reg = b & 0x7F
                        out.append("读命令 reg=%d（0x%02X）" % (reg, b))
                        pending = ("reply", reg, read_len)
                    else:
                        out.append("写命令 reg=%d（0x%02X）" % (b, b))
                        pending = "payload"
        prev_cs, prev_clk = cs, clk
    return out


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("capture")
    ap.add_argument("--read-len", type=int, default=5,
                    help="读命令之后期望的应答字节数（默认 5，与 oracle 一致）")
    ap.add_argument("--max-bytes", type=int, default=None, help="最多解多少字节")
    ap.add_argument("--raw", action="store_true", help="额外打印每一位")
    a = ap.parse_args(argv)

    rows = read_vcd(a.capture) if a.capture.lower().endswith(".vcd") \
        else read_csv(a.capture)
    if not rows:
        print("没解析到任何采样点：确认 CSV 是 `时间,CS,CLK,DATA` 四列，"
              "或 VCD 里变量名含 cs/clk/data", file=sys.stderr)
        return 2

    print("== 采样 %d 点，开始解码 ==" % len(rows))
    for ln in decode(rows, a.read_len, a.raw, a.max_bytes):
        print(ln)
    print("== 结束 ==")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
