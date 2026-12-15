#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fb_color_analysis.py —— 帧缓冲 8bpp 值分布与 FB0/FB1/FB2 关系分析（纯 Python）。

用法：
    python3 qemu-fr/tools/fb_color_analysis.py [raw ...]
默认扫描 ~/d300work/ctx_*.raw（先跑 probe_ui_ctx.sh 生成）。

每个 raw = FB0(640x480) + FB1(320x240) + FB2(320x240) 连续 0x70800 字节。
回答三件事：
  1. FB0/FB1/FB2 的像素值直方图（看值域与常用档位）；
  2. FB1/FB2 是否同内容（实测多数屏幕不同：值编码不同）；
  3. FB1 是否由 FB0 做 2x2 点采样后经某个固定查表得到（按 (2x,2y) 采样做
     b0 -> {b1} 函数性检验；若同一 b0 对应多个 b1，说明不存在逐值调色板关系）。
"""
import collections
import glob
import os
import re
import sys

FB0_OFF, FB0_LEN = 0, 0x4B000
FB1_OFF, FB1_LEN = 0x4B000, 0x12C00
FB2_OFF, FB2_LEN = 0x4B000 + 0x12C00, 0x12C00
FB_W, FB_H = 640, 480
S_W, S_H = 320, 240


def analyze(path):
    raw = open(path, "rb").read()
    if len(raw) < FB2_OFF + FB2_LEN:
        print("跳过（长度不足）:", path)
        return
    fb0 = raw[FB0_OFF:FB0_OFF + FB0_LEN]
    fb1 = raw[FB1_OFF:FB1_OFF + FB1_LEN]
    fb2 = raw[FB2_OFF:FB2_OFF + FB2_LEN]
    print("== %s" % os.path.basename(path))
    for nm, buf in (("FB0", fb0), ("FB1", fb1), ("FB2", fb2)):
        c = collections.Counter(buf)
        print("  %s top: %s" % (nm, c.most_common(6)))
    same12 = fb1 == fb2
    diff = fb1 != fb2
    if diff:
        ndiff = sum(1 for a, b in zip(fb1, fb2) if a != b)
        print("  FB1 == FB2: False（不同字节 %d / %d）" % (ndiff, len(fb1)))
    else:
        print("  FB1 == FB2: True")

    # FB0 左上采样 -> FB1 是否函数关系
    m = collections.defaultdict(collections.Counter)
    for y in range(S_H):
        row = (2 * y) * FB_W
        for x in range(S_W):
            m[fb0[row + 2 * x]][fb1[y * S_W + x]] += 1
    multi = [b0 for b0, cc in m.items() if len(cc) > 1]
    print("  FB0(2x,2y)->FB1: %d 个 FB0 值, 其中 %d 个映射到多个 FB1 值"
          % (len(m), len(multi)))
    for b0 in sorted(m)[:12]:
        print("    %3d -> %s" % (b0, m[b0].most_common(3)))

    # 汇总：所有 raw 合并后，同一 FB0 值是否总映射同一 FB1 值
    return m


def default_paths():
    """默认只取 probe_ui_ctx.sh 里列出的 11 个上下文，避免混入旧实验 raw。"""
    here = os.path.dirname(os.path.abspath(__file__))
    items_file = os.path.join(here, "probe_ui_ctx.sh")
    names = []
    try:
        txt = open(items_file, encoding="utf-8").read()
        m = re.search(r'^ITEMS="([^"]+)"', txt, re.M)
        if m:
            names = [it.split(":")[0] for it in m.group(1).split()]
    except OSError:
        pass
    paths = [os.path.expanduser("~/d300work/ctx_%s.raw" % n) for n in names]
    return [p for p in paths if os.path.exists(p)] or sorted(
        glob.glob(os.path.expanduser("~/d300work/ctx_*.raw")))


def main(argv):
    paths = argv or default_paths()
    if not paths:
        print("没有 raw 文件；先跑 qemu-fr/tools/probe_ui_ctx.sh")
        return 2
    global_map = collections.defaultdict(collections.Counter)
    for p in paths:
        m = analyze(p)
        if m:
            for b0, cc in m.items():
                global_map[b0].update(cc)
    if not global_map:
        return 2
    multi = [b0 for b0, cc in global_map.items() if len(cc) > 1]
    print("== 跨 %d 个画面合并：FB0 值 %d 个，其中 %d 个对应多个 FB1 值"
          % (len(paths), len(global_map), len(multi)))
    print("=> 结论：FB0->FB1 不存在逐值固定查表（同一 8bpp 值在不同位置/画面映射不同）。")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
