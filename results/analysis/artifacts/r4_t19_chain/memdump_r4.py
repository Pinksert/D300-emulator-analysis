#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memdump_r4.py —— dump 固件 ROM 表区（B3000112.bin，只读）"""
import os
import struct
import sys

ROOT = "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
data = open(os.path.join(ROOT, "data", "B3000112.bin"), "rb").read()
BASE = 0x40000


def dump(start, end, w=4):
    o = start - BASE
    while o < end - BASE:
        if w == 4:
            v = struct.unpack_from(">I", data, o)[0]
            print("0x%06X  0x%08X" % (BASE + o, v))
        elif w == 2:
            v = struct.unpack_from(">H", data, o)[0]
            print("0x%06X  0x%04X" % (BASE + o, v))
        o += w


if __name__ == "__main__":
    dump(int(sys.argv[1], 16), int(sys.argv[2], 16), int(sys.argv[3], 16) if len(sys.argv) > 3 else 4)
