#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""屏显文本一致性验收：QEMU 的 `d300-ui` 与 Oracle 的 `bdisp` 必须说出同一批字。

    python3 tools/parity_ui.py tests/actual/ui-b.ppm.txt
    python3 tools/parity_ui.py --menu "SHOOTING MENU" tests/actual/ui-b.ppm.txt

为什么只比文本、不比像素：
  - 固件里没有帧缓冲、也没有字库（`emu/frbox/bdisp.py` 的模块注释有三条证据）；
  - 所以屏幕上的点阵是**重建侧补的**，字体/坐标/配色都是我们定的，
    逐像素对比没有意义（比的是我们的字体，不是固件）；
  - 但"屏上该有哪几行字、描述符里有多少条非空、文本合计多少字节"
    完全由固件 ROM 决定 —— 这部分必须两边一致，否则就是解析写错了。

比对三项（都来自固件数据）：
  1. desc_count / nonempty / text_bytes（描述符表 70 条的统计）
  2. menu 名
  3. 词条清单，逐条按顺序完全相等

QEMU 侧的输入是 `qemu-system-fr -global d300-ui.dump-file=X.ppm` 旁边的
`X.ppm.txt`；Oracle 侧直接用 `frbox.bdisp`，因为描述符表与文案池都在 ROM 里，
不需要把机器跑到某个 PC（boot(steps=0) 就够，秒级完成）。

退出码：0 = 三项全等；1 = 有差异；2 = 环境/文件问题。
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def find_emu():
    for c in (os.path.join(ROOT, "..", "D300-emulator-analysis", "emu"),
              os.path.join(ROOT, "..", "emu"),
              os.path.join(ROOT, "emu")):
        if os.path.exists(os.path.join(c, "fr_emu.py")):
            return os.path.abspath(c)
    raise SystemExit("找不到 fr_emu.py（oracle）")


def oracle_facts(menu, limit):
    emu = find_emu()
    sys.path.insert(0, emu)
    from frbox import bdisp, blive

    # 只建机器、不跑指令：描述符表与文案池都在固件 ROM 里，静态可读
    m = blive.boot(0)
    s = bdisp.summary(m)
    name = menu[:-5].strip() if menu.endswith(" MENU") else menu
    items = bdisp.menu_items(m, name, limit)
    return {
        "menu": menu,
        "desc_count": s["count"],
        "nonempty": s["nonempty"],
        "text_bytes": s["text_bytes"],
        "items": items,
    }


def read_qemu_txt(path):
    facts = {"menu": None, "desc_count": None, "nonempty": None,
             "text_bytes": None, "items": []}
    # 用 latin-1 读：固件文案里有 0xA0 以上的字节（"Espa¤"、"Info Ø"），
    # oracle 侧也是 latin1 解码，两边必须逐字节相同，不能被 UTF-8 替换掉
    with open(path, encoding="latin-1") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("menu="):
                facts["menu"] = line[5:]
            elif line.startswith("desc_count="):
                facts["desc_count"] = int(line.split("=", 1)[1])
            elif line.startswith("nonempty="):
                facts["nonempty"] = int(line.split("=", 1)[1])
            elif line.startswith("text_bytes="):
                facts["text_bytes"] = int(line.split("=", 1)[1])
            elif line.startswith("item "):
                parts = line.split(" ", 2)
                if len(parts) == 3:
                    facts["items"].append(parts[2])
    return facts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("txt", help="QEMU 导出的 .txt（与 .ppm 同名）")
    ap.add_argument("--menu", default="PLAYBACK MENU")
    ap.add_argument("--limit", type=int, default=24)
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    if not os.path.exists(a.txt):
        print("缺文件: %s" % a.txt)
        print("先跑：wsl -- bash tools/parity_ui.sh")
        return 2

    want = oracle_facts(a.menu, a.limit)
    got = read_qemu_txt(a.txt)

    bad = 0
    print("== 屏显文本一致性（%s）==" % a.menu)
    for key, label in (("desc_count", "描述符条数"),
                       ("nonempty", "非空条目"),
                       ("text_bytes", "文本字节")):
        if want[key] == got[key]:
            print("  OK   %-10s %s" % (label, want[key]))
        else:
            print("  DIFF %-10s oracle=%s qemu=%s"
                  % (label, want[key], got[key]))
            bad += 1

    if want["menu"] != got["menu"]:
        print("  DIFF menu       oracle=%r qemu=%r" % (want["menu"], got["menu"]))
        bad += 1

    n = min(len(want["items"]), len(got["items"]))
    if len(want["items"]) != len(got["items"]):
        print("  DIFF 词条数      oracle=%d qemu=%d"
              % (len(want["items"]), len(got["items"])))
        bad += 1
    first = None
    for i in range(n):
        if want["items"][i] != got["items"][i]:
            first = i
            break
    if first is not None:
        print("  DIFF 第 %d 条     oracle=%r qemu=%r"
              % (first, want["items"][first], got["items"][first]))
        bad += 1
    else:
        print("  OK   词条 %d 条逐条相同" % n)
        if not a.quiet:
            for i, t in enumerate(got["items"][:8]):
                print("        %2d %s" % (i, t))
            if len(got["items"]) > 8:
                print("        ... 共 %d 条" % len(got["items"]))

    if bad:
        print("\n屏显文本不一致：%d 项。" % bad)
        return 1
    print("\n屏显文本一致（统计 3 项 + 词条 %d 条）。" % len(got["items"]))
    print("提醒：像素/字体/布局是重建侧补的（固件没有帧缓冲也没有字库），")
    print("      真像素要等 EXPEED 位串行协议解出来。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
