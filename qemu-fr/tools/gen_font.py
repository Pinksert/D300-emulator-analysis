#!/usr/bin/env python3
"""gen_font.py —— 生成 D300 屏显用的 ASCII 7x12 点阵（C 头文件）。

为什么需要它：**固件里没有字库**。D300 的界面文案在 ROM 的文本池里
（`0x3A7FC0` 起），但把字符串变成点阵是外部显示控制器（EXPEED）的事。
QEMU 侧要显示任何文字，就必须自带一份点阵 —— 这份点阵属于"重建侧补的
像素"，不是固件的一部分，所以生成脚本和产物都进仓库、可复现。

点阵来源：PIL 的默认矢量字体（Aileron），在 8x12 单元格里栅格化后二值化。
不用系统字体（Deng.ttf / consola.ttf），因为那些在不同机器上不一致，
会破坏"同一份输入产出同一份输出"。

用法：
    python tools/gen_font.py                     # 写 hw/fr/font7x12.h
    python tools/gen_font.py --preview a.png     # 顺便出一张预览图核对可读性
"""

import argparse
import os

CELL_W, CELL_H = 7, 12
FIRST, LAST = 32, 126          # 可打印 ASCII


def rasterize(size=10):
    from PIL import Image, ImageDraw, ImageFont

    try:
        font = ImageFont.load_default(size=size)
    except TypeError:                     # 老版本 Pillow 没有 size 参数
        font = ImageFont.load_default()

    glyphs = []
    for code in range(FIRST, LAST + 1):
        img = Image.new("L", (CELL_W, CELL_H), 0)
        d = ImageDraw.Draw(img)
        ch = chr(code)
        # 基线放在第 1 行上方：7x12 的下沿留给 g/p/y 的下降部
        d.text((0, 2), ch, font=font, fill=255)
        px = img.load()
        rows = []
        for y in range(CELL_H):
            bits = 0
            for x in range(CELL_W):
                if px[x, y] > 96:
                    bits |= 1 << (CELL_W - 1 - x)
            rows.append(bits)
        glyphs.append(rows)
    return glyphs


def emit_header(glyphs, path):
    lines = [
        "/* 自动生成，勿手改：python tools/gen_font.py",
        " *",
        " * D300 屏显用 8x12 ASCII 点阵（可打印字符 32..126）。",
        " * 固件里没有字库 —— 这份点阵是重建侧补的像素，只为让 QEMU 窗口",
        " * 能显示固件自己的文案（PLAYBACK MENU / Delete / ...）。",
        " * 每字形 12 字节，每字节一行，bit7 是最左像素。",
        " */",
        "#ifndef FR_FONT8X12_H",
        "#define FR_FONT8X12_H",
        "",
        "#include <stdint.h>",
        "",
        "#define FR_FONT_W 8",
        "#define FR_FONT_H 12",
        "#define FR_FONT_FIRST 32",
        "#define FR_FONT_LAST 126",
        "",
        "static const uint8_t fr_font8x12[%d][FR_FONT_H] = {"
        % (LAST - FIRST + 1),
    ]
    for i, rows in enumerate(glyphs):
        code = FIRST + i
        ch = chr(code)
        disp = ch if ch not in ("'", "\\") else "\\" + ch
        body = ", ".join("0x%02X" % b for b in rows)
        lines.append("    { %s },  /* 0x%02X '%s' */" % (body, code, disp))
    lines += ["};", "", "#endif /* FR_FONT8X12_H */", ""]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))


def preview(glyphs, path):
    from PIL import Image

    text = ["PLAYBACK MENU", "Delete", "Playback folder", "Rotate tall",
            "Slide show", "Print set (DPOF)", "0123456789 :/-&.'\"()"]
    scale = 2
    pad = 4
    w = max(len(t) for t in text) * CELL_W * scale + pad * 2
    h = len(text) * CELL_H * scale + pad * 2
    img = Image.new("RGB", (w, h), (16, 18, 22))
    px = img.load()
    for row, s in enumerate(text):
        for col, ch in enumerate(s):
            g = ord(ch) - FIRST
            if not (0 <= g < len(glyphs)):
                continue
            for y in range(CELL_H):
                bits = glyphs[g][y]
                for x in range(CELL_W):
                    if bits & (1 << (CELL_W - 1 - x)):
                        for dy in range(scale):
                            for dx in range(scale):
                                px[pad + (col * CELL_W + x) * scale + dx,
                                   pad + (row * CELL_H + y) * scale + dy] = \
                                    (232, 234, 240)
    img.save(path)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(root, "hw", "fr",
                                                  "font7x12.h"))
    ap.add_argument("--size", type=int, default=10)
    ap.add_argument("--preview", default=None)
    a = ap.parse_args()

    glyphs = rasterize(a.size)
    emit_header(glyphs, a.out)
    print("写入 %s（%d 个字形, %dx%d）" %
          (a.out, len(glyphs), CELL_W, CELL_H))
    if a.preview:
        preview(glyphs, a.preview)
        print("预览 %s" % a.preview)


if __name__ == "__main__":
    main()
