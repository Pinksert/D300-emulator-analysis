#!/usr/bin/env python3
"""从固件里抽出 UI 字符串表与帮助文本，生成 hw/fr/d300_help.h。

## 为什么需要这个

实机的 `?` 键会显示当前菜单项的说明文字。这些文字**在固件里**，不在
EXPEED 侧 —— 位置是两张指针表：

   0x3A6478   59 项   → 帮助正文（0x3AB958 起）
   0x3A6564  204 项   → 帮助正文（0x3AE067 起）
   0x3A6894 1483 项   → 标签字符串（0x3A7FC0 起，即文案池）

三张表都结束在 0x3A7FC0（文案池起点），相邻指针之差就是上一条字符串的
精确长度 —— 所以标签不需要"找分隔符"，边界是确定的。字符串首字节是样式
字节（0x01/0x02…），正文从第二字节开始。

## 为什么只收"标签在句首"的帮助

帮助正文与标签之间**没有**显式索引表（1483 条标签 vs 263 条帮助，长度不
对齐；也没有找到并列的 u8/u16 帮助号数组）。用"标签出现在正文里"做匹配
会在 263 条里挑错，例如：

    'Interval timer shooting' 被匹配到 "Store SHOOTING MENU settings..."
    'Multiple exposure'       被匹配到 "Take photographs at the specified interval..."

两者都是因为标签在**别的条目**的正文里被引用。所以这里只接受正文**以该
标签开头**（后面跟冒号或空格）的条目：这类对应关系由文字自身保证，不会
张冠李戴。覆盖少一些，但每一条都对得上。

用法：
    python3 tools/gen_help.py                 # 写 hw/fr/d300_help.h
    python3 tools/gen_help.py --list          # 只打印匹配结果
"""

import argparse
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

LABEL_TABLE = 0x3A6894
LABEL_COUNT = 1483
HELP_TABLES = ((0x3A6478, 59), (0x3A6564, 204))
POOL_END = 0x3A7FC0


def find_firmware():
    for c in (os.path.join(ROOT, "..", "data", "B3000111.bin"),
              os.path.join(ROOT, "data", "B3000111.bin")):
        if os.path.exists(c):
            return os.path.abspath(c)
    raise SystemExit("找不到 data/B3000111.bin")


class Rom:
    def __init__(self, path, base=0x40000):
        self.data = open(path, "rb").read()
        self.base = base

    def u32(self, addr):
        return struct.unpack_from(">I", self.data, addr - self.base)[0]

    def byte(self, addr):
        return self.data[addr - self.base]

    def string(self, addr, limit=600):
        """读一条带样式字节的字符串；遇到下一个控制字节就停。"""
        o = addr
        if self.byte(o) < 0x20:
            o += 1
        out = bytearray()
        while o < self.base + len(self.data) and len(out) < limit:
            b = self.byte(o)
            if b < 0x20 and b != 0x0A:
                break
            out.append(b)
            o += 1
        s = out.decode("latin-1")
        s = s.replace("\n", " ")
        # 帮助正文里夹着按键图标标记（d8/d9 + 0x18），渲染侧画不出图标，
        # 去掉比留个乱码好；文字本身仍然完整。
        s = s.replace("\xd8", "").replace("\xd9", "").replace("\x18", "")
        return re.sub(r"  +", " ", s).strip()


def read_labels(rom):
    labels = []
    for i in range(LABEL_COUNT):
        p = rom.u32(LABEL_TABLE + i * 4)
        nxt = (rom.u32(LABEL_TABLE + (i + 1) * 4)
               if i + 1 < LABEL_COUNT else POOL_END)
        ln = nxt - p
        if not (0 < ln < 200):
            continue
        raw = rom.data[p - rom.base:p - rom.base + ln].decode("latin-1")
        if raw and ord(raw[0]) < 0x20:
            raw = raw[1:]
        if raw:
            labels.append(raw)
    return labels


def read_helps(rom):
    out = []
    for start, n in HELP_TABLES:
        for i in range(n):
            out.append(rom.string(rom.u32(start + i * 4)))
    return [h for h in out if len(h) >= 12]


def build_mapping(labels, helps):
    """只保留"正文以标签开头"的对应关系。"""
    # 长标签优先，避免 "On" 这种短标签抢走 "On (Auto reset)"
    uniq = sorted({l for l in labels if len(l) >= 4}, key=len, reverse=True)
    mapping = {}
    for h in helps:
        for lab in uniq:
            if not h.startswith(lab):
                continue
            rest = h[len(lab):]
            if rest[:1] in (":", " "):
                mapping.setdefault(lab, h)
                break
    return mapping


def c_literal(s):
    out = []
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            out.append("?")
    return '"' + "".join(out) + '"'


def emit(mapping, path):
    items = sorted(mapping.items())
    with open(path, "w", encoding="utf-8") as f:
        f.write("/* 由 tools/gen_help.py 从 data/B3000111.bin 生成，勿手改。\n")
        f.write(" *\n")
        f.write(" * 数据来源：帮助指针表 0x3A6478(59) + 0x3A6564(204)，\n")
        f.write(" * 标签指针表 0x3A6894(1483)。只收正文以标签开头的条目 ——\n")
        f.write(" * 见 tools/gen_help.py 顶部注释。\n")
        f.write(" */\n\n")
        f.write("#ifndef D300_HELP_H\n#define D300_HELP_H\n\n")
        f.write("typedef struct D300HelpEntry {\n")
        f.write("    const char *label;\n")
        f.write("    const char *text;\n")
        f.write("} D300HelpEntry;\n\n")
        f.write("static const D300HelpEntry d300_help_table[] = {\n")
        for lab, txt in items:
            f.write("    { %s,\n      %s },\n" % (c_literal(lab), c_literal(txt)))
        f.write("};\n\n")
        f.write("#define D300_HELP_COUNT %d\n\n" % len(items))
        f.write("#endif /* D300_HELP_H */\n")
    return len(items)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true", help="只打印，不写文件")
    ap.add_argument("--out", default=os.path.join(ROOT, "hw", "fr", "d300_help.h"))
    a = ap.parse_args()

    rom = Rom(find_firmware())
    labels = read_labels(rom)
    helps = read_helps(rom)
    mapping = build_mapping(labels, helps)

    print("标签 %d 条（唯一 %d） / 帮助 %d 条 → 句首匹配 %d 条"
          % (len(labels), len(set(labels)), len(helps), len(mapping)))
    if a.list:
        for lab, txt in sorted(mapping.items()):
            print("  %-28r %r" % (lab, txt[:70]))
        return 0

    n = emit(mapping, a.out)
    print("已写 %s（%d 条）" % (a.out, n))
    return 0


if __name__ == "__main__":
    sys.exit(main())
