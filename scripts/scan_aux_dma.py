# -*- coding: utf-8 -*-
"""静态扫描：在 B3000112.bin 中定位辅助 DMA 块地址引用。

目标地址（来自 vec 0x27 ISR 0x042C9E 的读回地址）：
  0x400F0000 (+0x0A bit 0x8000, flag4 0x100000)
  0x401F0000 (+0x0A bit 0x8000, flag4 0x200000)
  0x400B0000 (+0x06 bit 0x0080, flag6 0x20000)
对照主 DMA 块 0x40020000/0x40021000/0x40021FFC/0x40021FFE。

扫描口径：
  1. 原始 4 字节大端常数匹配（ldi:32 立即数 / 字面池）；
  2. 线性解码（emu/fr_emu.py TABLE）：ldi:32 imm 精确匹配；ldi:20 低 20 位匹配；
     并打印命中点前后若干条解码指令，便于人工判读加载方式。
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "emu"))

from fr_emu import TABLE  # noqa: E402

FW = os.path.join(ROOT, "data", "B3000112.bin")
BASE = 0x40000

TARGETS = {
    "aux1 F": 0x400F0000,
    "aux2 1F": 0x401F0000,
    "aux3 B": 0x400B0000,
    "main": 0x40020000,
    "main+1000": 0x40021000,
    "main+FFC": 0x40021FFC,
    "main+FFE": 0x40021FFE,
}


def raw_hits(data, addr):
    pat = struct.pack(">I", addr)
    out = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


def decode_at(data, off):
    ins = TABLE.decode(data, off)
    if ins is None:
        return None
    mn, bs, vals, size, w = ins
    return mn, vals, size


def show_ctx(data, off, n=4):
    """打印 off 前后各 n 条指令（线性解码，仅供人工判读）。"""
    lines = []
    # 向前回溯到大致边界：从 off 往回按 2 字节步长解，收集最近 n 条
    back = []
    o = off - 2
    while len(back) < n and o >= 0:
        d = decode_at(data, o)
        if d:
            back.append((o, d))
            o -= d[2]
        else:
            o -= 2
    back.reverse()
    for o, d in back:
        lines.append("  %08X  %-10s %s" % (BASE + o, d[0], d[1]))
    d = decode_at(data, off)
    if d:
        lines.append("  %08X  %-10s %s   <<<" % (BASE + off, d[0], d[1]))
    for o in range(off + (d[2] if d else 2), off + (d[2] if d else 2) + n * 2, 2):
        if o >= len(data):
            break
        d2 = decode_at(data, o)
        if d2:
            lines.append("  %08X  %-10s %s" % (BASE + o, d2[0], d2[1]))
    return "\n".join(lines)


def main():
    data = open(FW, "rb").read()
    print("FW %s  size=%d  base=0x%X" % (os.path.basename(FW), len(data), BASE))

    # 1. 原始常数匹配
    print("\n== 1. 原始 4 字节大端常数匹配 ==")
    for name, addr in TARGETS.items():
        hits = raw_hits(data, addr)
        print("\n[%s] 0x%08X  hits=%d" % (name, addr, len(hits)))
        for off in hits:
            print("  file_off=0x%06X  addr=0x%08X" % (off, BASE + off))
            print(show_ctx(data, off))

    # 2. 线性解码：ldi:32 / ldi:20 立即数引用
    print("\n== 2. 线性解码立即数引用 ==")
    targets = set(TARGETS.values())
    hits = []
    off = 0
    while off < len(data) - 4:
        ins = TABLE.decode(data, off)
        if ins is None:
            off += 2
            continue
        mn, bs, vals, size, w = ins
        imm = None
        if mn in ("ldi:32", "ldi32"):
            imm = vals.get("i32")
            if imm in targets:
                hits.append((off, mn, imm, vals))
        elif mn in ("ldi:20", "ldi20"):
            imm = vals.get("i20")
            for t in targets:
                if (imm & 0xFFFFF) == (t & 0xFFFFF):
                    hits.append((off, mn, t, vals))
                    break
        off += size if size > 0 else 2

    print("decode hits=%d" % len(hits))
    for off, mn, imm, vals in hits:
        print("\n  file_off=0x%06X  addr=0x%08X  %s  imm=0x%08X  vals=%s"
              % (off, BASE + off, mn, imm, vals))
        print(show_ctx(data, off))


if __name__ == "__main__":
    main()
