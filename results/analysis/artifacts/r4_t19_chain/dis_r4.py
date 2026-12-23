#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dis_r4.py —— 指定区间反汇编 + svc 站点复核（B3000112.bin，只读）"""
import os
import struct
import sys

ROOT = "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
sys.path.insert(0, os.path.join(ROOT, "emu"))
from fr_emu import TABLE, sx  # noqa: E402

data = open(os.path.join(ROOT, "data", "B3000112.bin"), "rb").read()
n = len(data)
BASE = 0x40000


def u32(off):
    return struct.unpack_from(">I", data, off)[0]


def decode(off):
    ins = TABLE.decode(data, off)
    if ins is None:
        return None
    mn, _bs, vals, size, _w = ins
    return {"pc": BASE + off, "mn": mn, "vals": vals, "size": size}


def dis(start, end):
    off = start - BASE
    while off < end - BASE:
        ins = decode(off)
        if ins is None:
            print("0x%06X  ?? %s" % (BASE + off, data[off:off+2].hex()))
            off += 2
            continue
        v = ins["vals"]
        ops = ", ".join("%s=%s" % (k, x) for k, x in v.items()
                        if k not in ("op1", "op2", "op3", "op4"))
        print("0x%06X  %-8s %s" % (ins["pc"], ins["mn"], ops))
        off += ins["size"]


def refs(target):
    insns = []
    off = 0
    while off < n - 2:
        ins = decode(off)
        if ins is None:
            off += 2
            continue
        insns.append(ins)
        off += ins["size"]
    rel, ldi, word = [], [], []
    CALL = {"call", "call:d"}
    BR = {"bra", "bra:d", "beq", "beq:d", "bne", "bne:d", "bge", "blt",
          "bgt", "ble", "bhi", "bls", "bnc", "bc", "bnv", "bv", "bn", "bp",
          "bz", "bnz", "jmp", "jmp:d"}
    for ins in insns:
        if ins["mn"] in (CALL | BR):
            v = ins["vals"]
            if "rel12" in v:
                t = ins["pc"] + 2 + sx(v["rel12"], 11) * 2
            elif "rel9" in v:
                t = ins["pc"] + 2 + sx(v["rel9"], 8) * 2
            else:
                t = None
            if t == target:
                rel.append((ins["pc"], ins["mn"]))
        imm = None
        if "i20" in ins["vals"]:
            imm = ins["vals"]["i20"] & 0xFFFFF
        elif "i32" in ins["vals"]:
            imm = ins["vals"]["i32"]
        if imm == target:
            ldi.append((ins["pc"], ins["mn"]))
    for o in range(0, n - 4, 2):
        if u32(o) == target:
            word.append(BASE + o)
    print("refs 0x%06X: rel=%s ldi=%s u32=%s" %
          (target, rel, ldi, word))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "refs":
        refs(int(sys.argv[2], 16))
    elif cmd == "dis":
        dis(int(sys.argv[2], 16), int(sys.argv[3], 16))
    elif cmd == "svc":
        # 全镜像 int #0x40，回溯 6 条取 r4/r12
        insns = []
        off = 0
        while off < n - 2:
            ins = decode(off)
            if ins is None:
                off += 2
                continue
            insns.append(ins)
            off += ins["size"]
        SVC = {0xE9: "sta_tsk", 0xD9: "wup_tsk", 0xCB: "wai_sem",
               0xC9: "sig_sem", 0xEC: "ref_tsk", 0xDB: "rel_wai?",
               0xD0: "set_flg", 0xD1: "clr_flg", 0xD2: "wai_flg"}
        for i, ins in enumerate(insns):
            if ins["mn"] != "int":
                continue
            r12 = r4 = None
            for j in range(max(0, i - 6), i):
                p = insns[j]
                if p["mn"].startswith("ldi") and "ri" in p["vals"]:
                    if p["vals"]["ri"] == 12:
                        r12 = p["vals"].get("i8") or p["vals"].get("i20")
                    if p["vals"]["ri"] == 4:
                        r4 = p["vals"].get("i8") or p["vals"].get("i20")
            name = SVC.get(r12, "svc=0x%X" % r12 if r12 is not None else "?")
            if r12 in (0xE9, 0xD9, 0xCB, 0xC9) or r4 == 0x13:
                print("0x%06X  %-10s r4=%s r12=0x%X" %
                      (ins["pc"], name, r4, r12 if r12 is not None else -1))
