#!/usr/bin/env python3
"""从 -global fr-cpu.trace-file 产出的 trace 里算一组固定判据。

用法：
    python3 tools/trace_metrics.py 轨迹.tr [轨迹.tr ...]

输出（每条轨迹一行 + 关键 PC 明细）：
    唯一 PC / 跑到的任务数 / twai_flg 过闸门(0x41BF4) / wai_flg 真等(0x41B26) /
    派发核心(0x40E18) / 挂队例程(0x40CBE) / 等待队列放行例程(0x40B60) /
    定时器模块(tick 0x40A44 + 三个出队 0x40A60/0x40AD0/0x40B60)
判据口径见 docs/realos-dispatch.md §39–§41、§43.6（定时器模块四个 PC 全 0
就是"缺 tick"，见 §43）。
"""
import collections
import os
import sys

FW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data", "B3000111.bin")
FW_BASE = 0x40000
TABLE = 0x54BFC          # 任务表（表头：条数/步长），见 §29

KEY = [
    (0x41BF4, "twai_flg 过闸门"),
    (0x41B26, "wai_flg 真去等"),
    (0x41BE4, "wai_flg 失败返回"),
    (0x40E18, "派发核心"),
    (0x40CBE, "挂队例程"),
    (0x40B60, "出队 0x128（放行 bit2）"),
    (0x40CD2, "队列自旋"),
    (0x40A44, "tick 计数 0x110"),
    (0x40A60, "出队 0x118"),
    (0x40AD0, "出队 0x120"),
    (0x120166, "主循环 clr_flg"),
]


def task_entries():
    try:
        d = open(FW, "rb").read()
    except OSError:
        return []
    o = TABLE - FW_BASE
    n = int.from_bytes(d[o:o + 2], "big")
    stride = int.from_bytes(d[o + 2:o + 4], "big")
    out = []
    for i in range(n):
        r = d[o + 4 + i * stride:o + 4 + (i + 1) * stride]
        w = [int.from_bytes(r[j:j + 4], "big") for j in range(0, stride, 4)]
        out.append((w[1] >> 16, w[4]))          # (id, entry)
    return out


def main():
    tasks = task_entries()
    for path in sys.argv[1:]:
        cnt = collections.Counter()
        with open(path, encoding="utf-8") as f:
            for ln in f:
                p = ln.split()
                if len(p) >= 2:
                    cnt[int(p[1], 16)] += 1
        ran = [i for i, e in tasks if e in cnt]
        print("%s" % path)
        print("  唯一 PC %d   任务 %d / %d   跑到 %s"
              % (len(cnt), len(ran), len(tasks) or 0, ran))
        for pc, name in KEY:
            print("    %08X  %-16s %d" % (pc, name, cnt.get(pc, 0)))


if __name__ == "__main__":
    main()
