#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""static_r4.py —— R4 T19/T22 阻塞链静态溯源（只读 B3000112.bin）

分段：
  A. 分发器 0x12E200/0x12E26C/handler 0x12ECE2 静态引用（rel/ldi/u32 字）
  B. 向量表 TBR=0xEFC00 全量真实 handler，检查是否指向分发器区
  C. RX 回填锚点：0x9F58DA83 / 0x9F56BA20 / 0x9F58D87C / 0x9F58DA82 /
     0x9F58D97C / 0x9F58D08C / 0x9F58D08D / 0x9F58D08F 引用分类
  D. T19（tid 0x13，entry 0x1963EC，TCB 0x68000454）：引用、函数体 svc、
     全镜像 r4=0x13 的 sta_tsk/wup_tsk/wai_sem/sig_sem 站点
  E. A0284 上游：函数 0x1961E0 反汇编、调用者；含 0x175714 的函数及其调用者

口径：静态推断；运行时实测由 probe_r4_t19_chain.py 单独标注。
"""
import os
import struct
import sys

ROOT = "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
sys.path.insert(0, os.path.join(ROOT, "emu"))
from fr_emu import TABLE, sx  # noqa: E402

FW_PATH = os.path.join(ROOT, "data", "B3000112.bin")
FW_BASE = 0x40000
TBR = 0xEFC00

data = open(FW_PATH, "rb").read()
n = len(data)


def u16(off):
    return struct.unpack_from(">H", data, off)[0]


def u32(off):
    return struct.unpack_from(">I", data, off)[0]


def decode_at(off):
    ins = TABLE.decode(data, off)
    if ins is None:
        return None
    mn, _bs, vals, size, _w = ins
    imm = None
    if "i20" in vals:
        imm = vals["i20"] & 0xFFFFF
    elif "i20h" in vals and "i20l" in vals:
        imm = (vals["i20h"] << 16) | vals["i20l"]
    elif "i32" in vals:
        imm = vals["i32"]
    return {"pc": FW_BASE + off, "mn": mn, "vals": vals,
            "size": size, "imm": imm}


insns = []
off = 0
while off < n - 2:
    ins = decode_at(off)
    if ins is None:
        off += 2
        continue
    insns.append(ins)
    off += ins["size"]


def branch_target(ins):
    v = ins["vals"]
    if "rel12" in v:
        return ins["pc"] + 2 + sx(v["rel12"], 11) * 2
    if "rel9" in v:
        return ins["pc"] + 2 + sx(v["rel9"], 8) * 2
    return None


CALL_MN = {"call", "call:d"}
BRANCH_MN = {"bra", "bra:d", "beq", "beq:d", "bne", "bne:d", "bge",
             "blt", "bgt", "ble", "bhi", "bls", "bnc", "bc", "bnv", "bv",
             "bn", "bp", "bz", "bnz", "jmp", "jmp:d"}

# 函数起点：直接调用目标 + 帧序言 stm1
func_starts = set()
for ins in insns:
    if ins["mn"] in CALL_MN:
        t = branch_target(ins)
        if t is not None and FW_BASE <= t < FW_BASE + n:
            func_starts.add(t)
    if ins["mn"] == "stm1":
        func_starts.add(ins["pc"])
func_starts = sorted(func_starts)


def func_approx(pc):
    start = None
    for c in func_starts:
        if c <= pc:
            start = c
        else:
            break
    return start


def refs_to(target):
    rel, ldi, word = [], [], []
    for ins in insns:
        if ins["mn"] in (CALL_MN | BRANCH_MN):
            t = branch_target(ins)
            if t == target:
                rel.append((ins["pc"], ins["mn"], func_approx(ins["pc"])))
        if ins["imm"] == target:
            ldi.append((ins["pc"], ins["mn"], func_approx(ins["pc"])))
    for o in range(0, n - 4, 2):
        if u32(o) == target:
            word.append(FW_BASE + o)
    return rel, ldi, word


def show_refs(target, label=""):
    rel, ldi, word = refs_to(target)
    print("== 引用 0x%06X %s ==" % (target, label))
    if not rel and not ldi and not word:
        print("  （无任何静态引用：rel12/rel9、ldi:20/32、u32 指针字均未命中）")
    for pc, mn, fs in rel:
        print("  rel  0x%06X  %-7s  func≈%s" % (pc, mn, fmt(fs)))
    for pc, mn, fs in ldi:
        print("  ldi  0x%06X  %-7s  func≈%s" % (pc, mn, fmt(fs)))
    for w in word:
        print("  u32  0x%06X  指针字" % w)
    print()


def fmt(a):
    return ("0x%06X" % a) if a else "-"


# --------------------------------------------------------------------------
# A. 分发器 / handler 引用
# --------------------------------------------------------------------------
print("########## A. 分发器 / handler 静态引用 ##########")
for t, lab in [(0x12E1EC, "分发器函数入口"), (0x12E200, "分发器内部指令"),
               (0x12E26C, "TX 组包分发器"), (0x12ECE2, "cmd 0x31 handler"),
               (0x12E45E, "D08C 拷贝路径"), (0x12E326, "D083 第二读取者"),
               (0x12F6BA, "D083/D87C 写入者函数"), (0x1790A4, "PTP 镜像写 D08D"),
               (0x175B28, "PTP 镜像路径"), (0x178FE6, "12B 描述符表引用"),
               (0x16F358, "BA20 通道 a"), (0x16F488, "BA20 通道 b"),
               (0x16F518, "BA20 通道 c"), (0x16FA3E, "BA20 通道 d")]:
    show_refs(t, lab)

# --------------------------------------------------------------------------
# B. 向量表
# --------------------------------------------------------------------------
print("########## B. 向量表 TBR=0xEFC00 ##########")
STUB = 0x404F8
vec_rows = []
for v in range(256):
    slot = TBR + (255 - v) * 4
    off = slot - FW_BASE
    if 0 <= off <= n - 4:
        t = u32(off)
    else:
        t = None
    vec_rows.append((v, t))

real = [(v, t) for v, t in vec_rows if t is not None and t != STUB]
print("真实 handler 向量 %d 个；检查是否落入 0x12E200..0x12E300 / 0x12ECE2 区：" % len(real))
hit = [(v, t) for v, t in real if 0x12E200 <= t <= 0x12E300 or t == 0x12ECE2]
if hit:
    for v, t in hit:
        print("  vec 0x%02X -> 0x%08X  ★命中分发器/handler" % (v, t))
else:
    print("  无向量指向 0x12E200/0x12E26C/0x12ECE2。")
print()
print("已记录的关键向量（KNOWN_ISSUES §一.6 复核）：")
for v in (0x18, 0x1B, 0x1E, 0x1F, 0x27, 0x2B, 0x2C, 0x37, 0x38, 0x3F):
    t = dict(vec_rows).get(v)
    print("  vec 0x%02X -> 0x%08X" % (v, t if t is not None else 0))
print()

# --------------------------------------------------------------------------
# C. RX 锚点引用分类
# --------------------------------------------------------------------------
WRITE_MN = {"borl", "borh", "bandl", "bandh", "stb", "sth", "st"}
READ_MN = {"btstl", "btsth", "ldub", "lduh", "ld"}
ANCHORS = {
    "D083": 0x9F58DA83, "BA20": 0x9F56BA20, "D87C": 0x9F58D87C,
    "D082": 0x9F58DA82, "D97C": 0x9F58D97C, "D08C": 0x9F58D08C,
    "D08D": 0x9F58D08D, "D08F": 0x9F58D08F,
}


def mask_of(ins):
    if ins is None:
        return None
    for k in ("u4", "i8", "u8", "mask"):
        if k in ins["vals"]:
            return ins["vals"][k] & 0xFF
    return None


print("########## C. RX 锚点引用分类 ##########")
for name, addr in ANCHORS.items():
    rows = []
    for ins in insns:
        if ins["imm"] != addr:
            continue
        nxt_off = (ins["pc"] - FW_BASE) + ins["size"]
        nxt = decode_at(nxt_off) if nxt_off < n else None
        op = nxt["mn"] if nxt else "?"
        kind = "WRITE" if op in WRITE_MN else ("READ" if op in READ_MN else "other")
        rows.append((ins["pc"], op, kind, mask_of(nxt), func_approx(ins["pc"])))
    print("-- %s 0x%06X：%d 处引用 --" % (name, addr, len(rows)))
    for pc, op, kind, mask, fs in rows:
        ms = (" mask=0x%02X" % mask) if mask is not None else ""
        print("  0x%06X  %-7s  %-5s%s  func≈%s" % (pc, op, kind, ms, fmt(fs)))
    print()

# --------------------------------------------------------------------------
# D. T19 激活路径
# --------------------------------------------------------------------------
print("########## D. T19（tid 0x13，entry 0x1963EC，TCB 0x68000454）##########")
show_refs(0x1963EC, "T19 入口")
show_refs(0x68000454, "T19 TCB")

# 函数体反汇编：从 0x1963EC 到第一条 ret
def disasm_func(start, maxlen=400):
    off = start - FW_BASE
    out = []
    cnt = 0
    while off < n - 2 and cnt < maxlen:
        ins = decode_at(off)
        if ins is None:
            break
        out.append(ins)
        cnt += 1
        if ins["mn"] == "ret":
            break
        off += ins["size"]
    return out


body = disasm_func(0x1963EC)
print("== T19 函数体（%d 条，到 ret）==" % len(body))
for ins in body:
    v = ins["vals"]
    ops = ", ".join("%s=%s" % (k, x) for k, x in v.items()
                    if k not in ("op1", "op2", "op3", "op4"))
    print("  0x%06X  %-8s %s" % (ins["pc"], ins["mn"], ops))
print()

# 全镜像 r4=0x13 的生命周期/信号量站点
print("== 全镜像 r4=0x13 的 svc 站点（sta_tsk 0xE9 / wup_tsk 0xD9 / "
      "wai_sem 0xCB / sig_sem 0xC9 / ref_tsk 0xEC）==")
SVC = {0xE9: "sta_tsk", 0xD9: "wup_tsk", 0xCB: "wai_sem",
       0xC9: "sig_sem", 0xEC: "ref_tsk"}
# 遍历：找 int #0x40，向前两条 ldi r4 / ldi r12
by_pc = {ins["pc"]: ins for ins in insns}
prev2 = []
for i, ins in enumerate(insns):
    if ins["mn"] != "int":
        continue
    r12 = r4 = None
    for j in range(max(0, i - 4), i):
        p = insns[j]
        if p["mn"].startswith("ldi") and "ri" in p["vals"]:
            if p["vals"]["ri"] == 12:
                r12 = p["imm"]
            if p["vals"]["ri"] == 4:
                r4 = p["imm"]
    if r12 in SVC and r4 == 0x13:
        print("  0x%06X  %s r4=0x%02X  func≈%s" %
              (ins["pc"], SVC[r12], r4, fmt(func_approx(ins["pc"]))))
print()

# 任务表快照：0x54C00，步长 0x1C（字段 +0 TCB / +1 id<<16|prio / +4 入口 / +5 栈）
print("== 任务表 ROM 0x54C00（步长 0x1C）==")
TBL = 0x54C00
for i in range(29):
    o = TBL - FW_BASE + i * 0x1C
    if o + 0x18 > n:
        break
    tcb = u32(o)
    ident = u32(o + 4)
    entry = u32(o + 0x10)
    tid = ident >> 16
    if tcb == 0 and entry == 0:
        continue
    mark = "  ★T19" if entry == 0x1963EC else ""
    print("  tid=%2d  TCB=0x%08X  entry=0x%08X%s" % (tid, tcb, entry, mark))
print()

# --------------------------------------------------------------------------
# E. A0284 上游：0x1961E0 函数体 + 调用者；0x175714 上下文
# --------------------------------------------------------------------------
print("########## E. A0284 上游 0x1961E0 / 0x175714 ##########")
body_e = disasm_func(0x1961E0)
print("== 函数 0x1961E0 函数体（%d 条，到 ret）==" % len(body_e))
for ins in body_e:
    v = ins["vals"]
    ops = ", ".join("%s=%s" % (k, x) for k, x in v.items()
                    if k not in ("op1", "op2", "op3", "op4"))
    print("  0x%06X  %-8s %s" % (ins["pc"], ins["mn"], ops))
print()

show_refs(0x1961E0, "0x1961E0 调用者")

# 0x175714 所属函数
fs175 = func_approx(0x175714)
print("== 0x175714 所属函数 ≈ 0x%06X ==" % (fs175 or 0))
if fs175:
    body175 = disasm_func(fs175, maxlen=300)
    print("函数体 %d 条（到 ret），含 0x175714 段：" % len(body175))
    for ins in body175:
        if ins["pc"] <= 0x175714 + 0x40 or 0x175714 - 0x60 <= ins["pc"]:
            v = ins["vals"]
            ops = ", ".join("%s=%s" % (k, x) for k, x in v.items()
                            if k not in ("op1", "op2", "op3", "op4"))
            mark = "  <-- 0x175714" if ins["pc"] == 0x175714 else ""
            print("  0x%06X  %-8s %s%s" % (ins["pc"], ins["mn"], ops, mark))
    show_refs(fs175, "0x175714 所属函数的调用者")
