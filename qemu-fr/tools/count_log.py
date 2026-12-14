#!/usr/bin/env python3
"""count_log.py —— 统计一次运行的日志：通道 A 命令、iolog 写、通道 B 帧。

用法：python3 tools/count_log.py /home/poohfch/d300work/key.log
"""
import collections
import json
import os
import re
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "key.log"
qm = path[:-4] + ".json" if path.endswith(".log") else path + ".json"

na = ni = nb = 0
cmds = collections.Counter()
bbytes = 0
for line in open(path, errors="ignore"):
    if "写命令 reg=" in line:
        na += 1
        m = re.search(r"写命令 reg=(\d+)", line)
        if m:
            cmds["W%02X" % int(m.group(1))] += 1
    elif "读命令 reg=" in line:
        na += 1
        m = re.search(r"读命令 reg=(\d+)", line)
        if m:
            cmds["R%02X" % int(m.group(1))] += 1
    elif line.startswith("FR-IOLOG: W"):
        ni += 1
    elif "FR-EXPEED-B: 帧" in line and "结束" in line:
        nb += 1
    elif "FR-EXPEED-B: 帧" in line and "第" in line:
        bbytes += 1

print("A 命令 %d 条；分布(前8): %s" % (na, dict(cmds.most_common(8))))
print("iolog 写 %d 笔；通道 B 帧 %d 个 / 字节日志 %d 行" % (ni, nb, bbytes))
if os.path.exists(qm):
    try:
        d = json.load(open(qm))
        print("steps=%s pc=0x%08X" % (d.get("steps"), d.get("pc", 0)))
    except Exception as e:
        print("json 读不出:", e)
else:
    print("(没有 json 快照)")
