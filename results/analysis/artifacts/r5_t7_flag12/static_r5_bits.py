#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""static_r5_bits.py —— R5：flag12 位组置位者归类 + 函数归属 + ISR 向量对照。

只读 B3000112.bin；不跑 QEMU。
"""
import os
import struct
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "emu"))
from fr_emu import TABLE  # noqa: E402

FW = os.path.join(ROOT, "data", "B3000112.bin")
data = open(FW, "rb").read()
N = len(data)
BASE = 0x40000

SVC = {
    0xE9: "sta_tsk", 0xDB: "tslp_tsk", 0xD9: "wup_tsk",
    0xD0: "set_flg", 0xD1: "clr_flg", 0xD2: "wai_flg",
    0x96: "pol_flg", 0x56: "twai_flg", 0xD4: "ref_flg",
}
ID_REG = {"set_flg": "r4", "clr_flg": "r4", "ref_flg": "r4",
          "wai_flg": "r5", "pol_flg": "r5", "twai_flg": "r5"}
PAT_REG = {"set_flg": "r5", "clr_flg": "r5",
           "wai_flg": "r6", "pol_flg": "r6", "twai_flg": "r6"}

INS = []
off = 0
while off < N - 2:
    ins = TABLE.decode(data, off)
    if ins is None:
        INS.append({"pc": BASE + off, "mn": "??", "vals": {}, "size": 2})
        off += 2
        continue
    mn, _b, vals, size, _w = ins
    INS.append({"pc": BASE + off, "mn": mn, "vals": dict(vals), "size": size})
    off += size


def reg_of(v):
    for k in ("ri", "rj", "rs1", "rs2"):
        if k in v:
            return "r%d" % v[k]
    return None


def recover(idx, lookback=18):
    regs = {}
    i = idx - 1
    while i >= 0 and idx - i <= lookback:
        v = INS[i]["vals"]
        mn = INS[i]["mn"]
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            dst = reg_of(v)
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if dst and imm is not None:
                regs.setdefault(dst, imm & 0xFFFFFFFF)
        elif mn == "mov":
            dst = "r%d" % v.get("ri", -1)
            src = "r%d" % v.get("rj", -1)
            if src in regs:
                regs.setdefault(dst, regs[src])
        elif mn == "extsb":
            dst = reg_of(v)
            if dst in regs and regs[dst] >= 0x80:
                regs.setdefault(dst, regs[dst] - 0x100)
        i -= 1
    return regs


# ---- 收集函数入口：rel12 call 目标 + ldi:32 常量（任务表/回调表外） ----
FUNC_STARTS = set()
CALL = {"call", "call:d"}
for ins in INS:
    v = ins["vals"]
    if ins["mn"] in CALL and "rel12" in v:
        tgt = (ins["pc"] + v["rel12"] * 2) & 0xFFFFFFFF
        FUNC_STARTS.add(tgt)
    elif ins["mn"] == "ldi:32" and "i32" in v:
        t = v["i32"]
        if BASE <= t < 0x200000:
            FUNC_STARTS.add(t)
FUNC_STARTS = sorted(FUNC_STARTS)


def enclosing(pc):
    best = None
    for s in FUNC_STARTS:
        if s <= pc:
            best = s
        else:
            break
    return best


# ---- 全镜像 svc 站点 ----
sites = []
for idx, ins in enumerate(INS):
    if ins["mn"] != "int":
        continue
    regs = recover(idx)
    svc = regs.get("r12")
    name = SVC.get(svc & 0xFF, "?") if svc is not None else "?"
    sites.append((ins["pc"], name, regs))

# ---- ISR 向量表（TBR 0xEFC00，槽 = 0xEFC00 + (255-v)*4） ----
print("=== ISR 向量表（ROM 字，TBR=0xEFC00） ===")
VEC = {}
for v in range(0, 256):
    a = 0xEFC00 + (255 - v) * 4
    o = a - BASE
    if 0 <= o + 4 <= N:
        h = struct.unpack_from(">I", data, o)[0]
        if h:
            VEC[v] = h
for v, h in sorted(VEC.items()):
    print("vec 0x%02X -> 0x%06X" % (v, h))

# ---- flag12 站点分类 ----
WAITED = [2, 3, 4, 9, 10, 11, 12, 14, 21, 23, 25, 29, 31]
BIT5 = 0x20

setters, unknown = [], []
for pc, name, regs in sites:
    if name not in ID_REG:
        continue
    idv = regs.get(ID_REG[name])
    if idv is None:
        unknown.append((pc, name, "id-register", regs))
        continue
    if idv & 0xFF != 12:
        continue
    pat = regs.get(PAT_REG[name])
    if pat is None:
        unknown.append((pc, name, "pat-register", regs))
        continue
    setters.append((pc, name, pat, enclosing(pc)))

print("\n=== set/clr_flg(12, 立即数) 站点（按 PC） ===")
for pc, name, pat, fn in sorted(setters):
    bits = [b for b in range(32) if pat >> b & 1]
    print("0x%06X  %-9s pat=0x%08X bits=%s fn~0x%06X" %
          (pc, name, pat, ",".join(str(b) for b in bits), fn or 0))

print("\n=== 等待位 → 立即数 set_flg(12) 写者 ===")
for b in WAITED:
    hits = [(pc, pat) for pc, name, pat, fn in setters
            if name == "set_flg" and pat >> b & 1]
    print("bit%-2d (0x%08X): %s" % (b, 1 << b,
          ", ".join("0x%06X(pat=0x%08X)" % (p, m) for p, m in hits) or "无立即数写者"))

print("\n=== bit5 (0x20) → set_flg(12) 写者（pol_flg 0x20 分支判据） ===")
for pc, name, pat, fn in setters:
    if name == "set_flg" and pat & BIT5:
        print("0x%06X  pat=0x%08X  fn~0x%06X" % (pc, pat, fn or 0))

print("\n=== 寄存器/未定模式的 flag12 站点（INFO，未计入立即数表） ===")
for pc, name, why, regs in unknown:
    print("0x%06X  %-9s %s  r4=%s r5=%s r6=%s" %
          (pc, name, why, regs.get("r4"), regs.get("r5"), regs.get("r6")))

# ---- 哪些 setter 落在 ISR handler 区间 ----
print("\n=== setter 是否落在已知 ISR handler 区间 ===")
for pc, name, pat, fn in sorted(setters):
    in_isr = None
    for v, h in VEC.items():
        # 粗略区间：向量目标起 0x400 字节内
        if h <= pc < h + 0x400:
            in_isr = v
            break
    if in_isr is not None:
        print("0x%06X  %-9s pat=0x%08X  在 vec 0x%02X handler 0x%06X 内" %
              (pc, name, pat, in_isr, VEC[in_isr]))
