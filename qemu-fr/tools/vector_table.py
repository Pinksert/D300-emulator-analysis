#!/usr/bin/env python3
"""解 D300 的中断向量表（TBR 起 256 项 × 4 字节）。

用法：
    python3 tools/vector_table.py                       # 只列真实处理程序
    python3 tools/vector_table.py --all                 # 连桩一起列
    python3 tools/vector_table.py --fw ../data/B3000111.bin

判据与变量表口径见 docs/realos-dispatch.md §42。

为什么要有这个脚本：之前文档里写的是"vec 0x3F 专用、其余 208 个共用一个 0x404F8
桩"。实测不止 —— 有 **48 个向量指向真实处理程序**，其中好几个落在应用地址区
（0x125xxx / 0x172xxx / 0x1Axxxx），那些就是设备 ISR。判断"某个事件源有没有
被建模"必须先看这张表。
"""
import argparse
import collections
import os

FW_DEFAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "..", "..", "data", "B3000111.bin")
FW_BASE = 0x40000
TBR = 0xEFC00
STUB = 0x404F8          # 通用桩：ret


def zone(a):
    """区段按**装载地址**分，不按"镜像范围"分。

    坑：第一版写成 `0x40000 <= a < 0x740000 -> 内核`，可应用代码本来就在
    0x100000–0x1BFFFF 之间，于是所有 ISR 都被标成"内核"（见 §42.1）。
    """
    if a is None:
        return "未映射"
    if a < 0x40000:
        return "低地址"
    if a < 0x0C0000:
        return "内核"        # 启动/内核正文
    if a < 0x1C0000:
        return "应用"        # ISR 也常放在这里
    return "其它"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fw", default=FW_DEFAULT)
    ap.add_argument("--all", action="store_true", help="连指向桩的向量一起列")
    args = ap.parse_args()

    d = open(args.fw, "rb").read()

    def rd(a):
        o = a - FW_BASE
        return int.from_bytes(d[o:o + 4], "big") if 0 <= o <= len(d) - 4 else None

    rows = []
    for v in range(256):
        t = rd(TBR + (255 - v) * 4)
        rows.append((v, t))

    cnt = collections.Counter(t for _, t in rows)
    real = [(v, t) for v, t in rows if t is not None and t != STUB]

    print("向量表 @0x%05X：256 项，%d 个不同目标" % (TBR, len(cnt)))
    print("  指向桩 0x%05X 的：%d 个" % (STUB, cnt.get(STUB, 0)))
    print("  指向真实处理程序的：%d 个" % len(real))
    print()

    print("%-6s %-10s %-6s %s" % ("vec", "handler", "区", "备注"))
    for v, t in (rows if args.all else real):
        note = ""
        if t == STUB:
            note = "通用桩"
        elif t in (0x40D32,):
            note = "REALOS 系统中断入口（派发/挂起事件，见 §12）"
        elif t in (0x40668,):
            note = "系统调用入口（int #0x40 走这里）"
        elif t == 0x40000:
            note = "复位"
        print("  0x%02X   %08X   %-4s %s" % (v, t if t is not None else 0,
                                             zone(t), note))

    print()
    print("设备 ISR 候选（落在 0x125xxx/0x172xxx/0x1Axxxx 等应用地址区）：")
    for v, t in real:
        if zone(t) == "应用":
            print("   vec 0x%02X -> %08X" % (v, t))


if __name__ == "__main__":
    main()
