#!/usr/bin/env python3
"""replay_sdram.py —— 把 d300_watch 的 SDRAM 写日志重放成最终镜像，并找/渲染候选帧缓冲。

用法（在 WSL 里）：
    python3 tools/replay_sdram.py /tmp/w_sdram.log /tmp/fb_out

产物：
    /tmp/fb_out/sdram.bin        2.5MB 最终镜像
    /tmp/fb_out/cand_XXXXXX.png  候选 640×480 8bpp 窗口（灰度）
    stdout 打印密度排行
"""
import re
import sys
import os
import struct
import zlib

BASE = 0x9F580000
SIZE = 0x280000
FRAME = 640 * 480          # 8bpp 一帧


def png_gray(path, w, h, data):
    raw = b"".join(b"\x00" + bytes(data[y * w:(y + 1) * w]) for y in range(h))

    def chunk(tag, payload):
        c = struct.pack(">I", len(payload)) + tag + payload
        return c + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)
    idat = zlib.compress(raw, 6)
    open(path, "wb").write(sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) +
                           chunk(b"IEND", b""))


def main():
    log = sys.argv[1] if len(sys.argv) > 1 else "/tmp/w_sdram.log"
    out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/fb_out"
    os.makedirs(out, exist_ok=True)
    buf = bytearray(SIZE)
    n = 0
    for line in open(log, errors="ignore"):
        m = re.search(r"addr=0x([0-9a-f]+) size=(\d+) old=[0-9a-f]* new=([0-9a-f]+)", line)
        if not m:
            continue
        a, sz, new = int(m.group(1), 16), int(m.group(2)), m.group(3)
        if not (BASE <= a < BASE + SIZE):
            continue
        off = a - BASE
        n += 1
        for i in range(sz):
            if off + i < SIZE:
                buf[off + i] = int(new[2 * i:2 * i + 2], 16)
    open(os.path.join(out, "sdram.bin"), "wb").write(buf)
    print("重放 %d 笔写，镜像 %d 字节，非零 %d" %
          (n, SIZE, sum(1 for b in buf if b)))

    # 以 4KB 为步进，统计每个 307200 字节窗口的非零率
    cands = []
    for off in range(0, SIZE - FRAME + 1, 0x1000):
        win = buf[off:off + FRAME]
        nz = sum(1 for b in win if b)
        if nz:
            cands.append((nz / FRAME, off, nz))
    cands.sort(reverse=True)
    print("\n非零率最高的 8 个 640×480 8bpp 候选窗口：")
    for r, off, nz in cands[:8]:
        print("  off=%06X addr=%08X 非零=%6d (%.1f%%)" % (off, BASE + off, nz, r * 100))
        png_gray(os.path.join(out, "cand_%06X.png" % off), 640, 480,
                 buf[off:off + FRAME])

    # 也试 1bpp（38400 字节 = 640×480 位）
    bpp1 = 640 * 480 // 8
    b1 = []
    for off in range(0, SIZE - bpp1 + 1, 0x1000):
        win = buf[off:off + bpp1]
        nz = sum(bin(b).count("1") for b in win)
        if nz:
            b1.append((nz / (640 * 480), off, nz))
    b1.sort(reverse=True)
    print("\n1bpp 候选（位密度）前 4：")
    for r, off, nz in b1[:4]:
        print("  off=%06X addr=%08X 置位=%6d (%.1f%%)" % (off, BASE + off, nz, r * 100))
        bits = bytearray()
        for y in range(480):
            for xb in range(80):
                byte = buf[off + y * 80 + xb]
                for bit in range(8):
                    bits.append(255 if (byte >> (7 - bit)) & 1 else 0)
        png_gray(os.path.join(out, "b1_%06X.png" % off), 640, 480, bits)


main()
