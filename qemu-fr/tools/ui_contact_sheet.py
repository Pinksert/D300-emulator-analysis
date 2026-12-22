#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ui_contact_sheet.py —— 把屏幕画廊拼成一张总览 PNG（纯 Python，不依赖 PIL）。

用法（WSL）：
    bash qemu-fr/tools/probe_ui_ctx.sh     # 先产出 ~/d300work/ctx_<name>.raw
    python3 qemu-fr/tools/ui_contact_sheet.py [-o results/analysis/screens/ui_gallery_contact_sheet.png]

读取 `probe_ui_ctx.sh` 里的 ITEMS 列表，取每个上下文的 FB0 raw（640x480 8bpp），
按最近邻缩成 320x240 tile，4 列网格排在深色底上，写成 8bpp 灰度 PNG。
"""
import os
import re
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))  # D300-emulator-analysis/
ITEMS_FILE = os.path.join(HERE, "probe_ui_ctx.sh")
WSK = os.path.expanduser("~/d300work")

FB_W, FB_H = 640, 480
TILE_W, TILE_H = FB_W // 2, FB_H // 2
COLS = 4
PAD = 8
BG = 24
SCALE = 2


def load_items():
    txt = open(ITEMS_FILE, encoding="utf-8").read()
    m = re.search(r'^ITEMS="([^"]+)"', txt, re.M)
    if not m:
        raise SystemExit("无法从 probe_ui_ctx.sh 解析 ITEMS")
    out = []
    for it in m.group(1).split():
        parts = it.split(":")
        out.append((parts[0], parts[1], int(parts[2])))
    return out


def make_png(path, w, h, gray):
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    rows = b"".join(b"\x00" + bytes(gray[y * w:(y + 1) * w]) for y in range(h))
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(rows, 9))
           + chunk(b"IEND", b""))
    open(path, "wb").write(png)


def main(argv):
    out = os.path.join(ROOT, "results", "analysis", "screens", "ui_gallery_contact_sheet.png")
    if "-o" in argv:
        out = argv[argv.index("-o") + 1]
    items = load_items()
    global COLS, TILE_W, TILE_H, PAD, SCALE
    if len(items) > 32:
        # 大画廊用 1/4 缩放、8 列，避免总览图过高
        SCALE = 4
        COLS = 8
        TILE_W, TILE_H = FB_W // SCALE, FB_H // SCALE
        PAD = 6
    rows = (len(items) + COLS - 1) // COLS
    W = COLS * TILE_W + (COLS + 1) * PAD
    H = rows * TILE_H + (rows + 1) * PAD
    canvas = bytearray([BG]) * (W * H)
    missing = []
    for idx, (name, ctx, expect) in enumerate(items):
        rawp = os.path.join(WSK, "ctx_%s.raw" % name)
        try:
            raw = open(rawp, "rb").read()
        except OSError:
            missing.append(name)
            continue
        if len(raw) < FB_W * FB_H:
            missing.append(name)
            continue
        fb0 = raw[:FB_W * FB_H]
        cx = idx % COLS
        cy = idx // COLS
        x0 = PAD + cx * (TILE_W + PAD)
        y0 = PAD + cy * (TILE_H + PAD)
        # 居中：2x2 采样取左上角；tile 内逐行拷贝
        for ty in range(TILE_H):
            src = fb0[(SCALE * ty) * FB_W:(SCALE * ty) * FB_W + FB_W:SCALE]
            dst = (y0 + ty) * W + x0
            canvas[dst:dst + TILE_W] = src
        print("tile %2d %-14s ctx=%s expect=%d" % (idx, name, ctx, expect))
    if missing:
        print("缺 raw（先跑 probe_ui_ctx.sh）：%s" % ", ".join(missing))
        return 1
    make_png(out, W, H, canvas)
    print("contact sheet -> %s (%dx%d, %d tiles)" % (out, W, H, len(items)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
