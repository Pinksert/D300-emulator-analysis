#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t19_svc.py —— 列出 T19 函数体 0x1963EC..ret 内全部 svc 及 r4/r12（只读）"""
import os
import struct
import sys

ROOT = "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
sys.path.insert(0, os.path.join(ROOT, "emu"))
from fr_emu import TABLE  # noqa: E402

data = open(os.path.join(ROOT, "data", "B3000112.bin"), "rb").read()
n = len(data)
BASE = 0x40000


def decode(off):
    ins = TABLE.decode(data, off)
    if ins is None:
        return None
    mn, _bs, vals, size, _w = ins
    return {"pc": BASE + off, "mn": mn, "vals": vals, "size": size}


SVC = {0xE9: "sta_tsk", 0xD9: "wup_tsk", 0xCB: "wai_sem",
       0xC9: "sig_sem", 0xEC: "ref_tsk", 0xD0: "set_flg",
       0xD1: "clr_flg", 0xD2: "wai_flg", 0x96: "pol_flg",
       0xDB: "tslp_tsk"}
off = 0x1963EC - BASE
while off < n - 2:
    ins = decode(off)
    if ins is None:
        break
    if ins["mn"] == "int":
        r12 = r4 = None
        # 回溯最近 ldi
        back = off
        for _ in range(6):
            b = back - 2
            p = decode(b)
            if p and p["mn"].startswith("ldi") and "ri" in p["vals"]:
                if p["vals"]["ri"] == 12:
                    r12 = p["vals"].get("i8") or p["vals"].get("i20")
                if p["vals"]["ri"] == 4:
                    r4 = p["vals"].get("i8") or p["vals"].get("i20")
            back = b
        print("0x%06X  %-10s r4=%s r12=0x%X" %
              (ins["pc"], SVC.get(r12, "svc?"), r4, r12 if r12 else -1))
    if ins["mn"] == "ret":
        break
    off += ins["size"]
