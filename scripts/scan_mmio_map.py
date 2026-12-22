# -*- coding: utf-8 -*-
"""枚举固件中所有 ldi:32 加载的 MMIO 常数（>=0x40000000），按高 16 位分组，
辅助判断 0x400B/0x400F/0x401F 三块属于哪个外设族。"""
import os
import struct
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FW = os.path.join(ROOT, "data", "B3000112.bin")
BASE = 0x40000

data = open(FW, "rb").read()
groups = defaultdict(list)
for off in range(0, len(data) - 8, 2):
    w = struct.unpack_from(">H", data, off)[0]
    if (w & 0xFFF0) == 0x9F80:
        imm = struct.unpack_from(">I", data, off + 2)[0]
        if imm >= 0x40000000:
            groups[imm >> 16].append((BASE + off, imm))

for g in sorted(groups):
    addrs = sorted(set(a for _, a in groups[g]))
    sites = sorted(pc for pc, _ in groups[g])
    print("0x%04X0000  refs=%-3d sites=%-3d addrs=%s" %
          (g, len(groups[g]), len(sites),
           ", ".join("0x%08X" % a for a in addrs[:8])))
