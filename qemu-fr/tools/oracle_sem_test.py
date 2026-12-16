#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""oracle_sem_test.py —— A1 / A4 定向语义验收（判据来自 CGEN，不取自 Oracle 输出）。

覆盖（判据来自 Fujitsu 手册 CM71-00101-5E，与 CGEN 定义交叉核对）：
  A1  andh/orh/eorh/andb/orb/eorb（§7.16/17/20/21/25/26）：
        h 形式 N=bit15、Z=(16 位结果==0)；b 形式 N=bit7、Z=(8 位结果==0)；V/C 不动。
        与 CGEN emu/fr30.cpu:659-671 的 binary-logical-op-m 一致。
  A4  st Ri,@-R15（§7.73）：
        先保存源寄存器（tmp = Ri），再 R15 -= 4，再存 tmp；
        原文：R15 作为 Ri 时用 subtraction 之前的 R15。
  A2  div1 的 Z（§7.40）：
        Z 按 step division 的余数判 0（不是商），即条件提交 `(D0 eor D1 eor C)==0 → MDH=tmp`
        之后的 MDH；CGEN emu/fr30.cpu:870-874 在条件块之后判 MDH，与手册一致。
        （DIV2 是 z=temp==0 且 z 时 MDH=0，未变；DIV0S/DIV0U 不动 N/Z/V/C。）
  A3  mulh / muluh 的 Z/N（§7.36/§7.37）：
        N = MDL bit31；Z = (MDL == 0)；V/C 不动。CGEN :810/:823 的 `(ge MDL 0)`
        是转写错，不得照抄。
  A5  xchb @Rj,Ri（§7.135）：
        Ri 低 8 位 → 内存；内存字节 "extended with zeros" 后整字写回 Ri
        （高 24 位清零）；N/Z/V/C 不动。CGEN :1853-1863 的整字赋值正确。
  A6  mulu（§7.34）：
        N = MDL bit31（旧实现错取 MDH bit31）、Z=(MDL==0)、V=(MDH!=0)、C 不动；
        mul（§7.33）N=MDL bit31、Z=(完整有符号 64 位积==0)、V=超出 32 位有符号范围。
  A7  enter #u10（§7.133）：
        R14→(R15-4)；R15-4→R14；R15 - extu(u8*4)→R15（u8=编码 raw，
        汇编 #u10=raw*4）。旧实现多减了 4。LEAVE（§7.134）核实正确。
  A8  inte（§7.92 p190 / §4.5.2 p46）：
        无操作数 0x9F30；SSP-4→SSP/PS→(SSP)；SSP-4→SSP/PC+2→(SSP)；
        ILM=4、S=0、**I 不变**（与其它 EIT 不同）、N/Z/V/C 不变；
        PC=(TBR+3D8H)（倒序向量 #9）；无延迟槽。
  A9  copop/copld/copst/copsv（§7.116-7.119 / §4.5.4 p48）：
        D300 无协处理器 → coprocessor-not-found trap：压 PS、PC+4（next PC），
        SSP-=8、S=0（I/ILM 手册未提，保持）、N/Z/V/C 不变，
        PC=(TBR+3E0H)（倒序向量 #7）；COPST/COPSV 陷阱前把未定义值写入 Ri
        （只列 R0-R14；约定写 0，Ri=15 不动栈指针）；COPOP/COPLD 不写 GPR。

期望值全部由本文件按 CGEN 语义独立计算，不读取 Oracle 内部标志/结果当判据。

用法：
    python3 tools/oracle_sem_test.py
退出码：0 = 全部 PASS；1 = 有 FAIL。
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)                       # qemu-fr/
ROOT = os.path.dirname(SRC)
sys.path.insert(0, os.path.join(ROOT, "emu"))
sys.stdout.reconfigure(encoding="utf-8")

from fr_emu import Fr, Mem, TABLE, M32            # noqa: E402

ROM_BASE = 0x00080000
DATA_ADDR = 0x00040000


def encode(mnem, base=None, **want):
    """在 16 位编码空间里找第一条匹配 mnem/base/字段的指令字。"""
    for w in range(0x10000):
        r = TABLE.decode(w.to_bytes(2, "big"), 0)
        if not r or r[0] != mnem:
            continue
        _mn, got_base, vals, _size, _word = r
        if base is not None and got_base != base:
            continue
        if all(vals.get(k) == v for k, v in want.items()):
            return w
    raise LookupError("找不到编码 %s base=%s %s" % (mnem, base, want))


class Machine:
    """极简单指令执行台：ROM 里放一条指令，RAM 从 DATA_ADDR 起可读写。"""

    def __init__(self, word):
        self.m = Mem()
        data = word.to_bytes(2, "big") + b"\x00" * 16
        self.m.load_rom(ROM_BASE, data)
        self.cpu = Fr(self.m, TABLE)
        self.cpu.pc = ROM_BASE

    def run(self, n=1):
        for _ in range(n):
            self.cpu.step()
        return self.cpu


FAIL = []
TOTAL = 0


def check(name, got, want):
    global TOTAL
    TOTAL += 1
    ok = got == want
    if not ok:
        FAIL.append(name)
    print("  %s  %-46s got=0x%08X want=0x%08X"
          % ("OK  " if ok else "FAIL", name, got & M32, want & M32))


# ---------------------------------------------------------------- A1 逻辑 h/b
def cgen_logic_expect(mnem, memval, rj, width):
    """按 CGEN binary-logical-op-m 独立计算 (结果, Z, N)。

    结果按 mode 截断；set-z-and-n tmp 中 tmp 为 mode 有符号类型：
      Z = (tmp == 0)，N = tmp 的最高位（HI bit15 / QI bit7）。
    """
    opname = {"andh": "and", "andb": "and",
              "orh": "or", "orb": "or",
              "eorh": "eor", "eorb": "eor"}[mnem]
    mask = (1 << (width * 8)) - 1
    a = memval & mask
    b = rj & mask
    if opname == "and":
        res = a & b
    elif opname == "or":
        res = a | b
    else:
        res = a ^ b
    res &= mask
    z = 1 if res == 0 else 0
    n = (res >> (width * 8 - 1)) & 1
    return res, z, n


LOGIC_CASES = [
    # (mnemonic, width, memval, rj, tag)
    ("andh", 2, 0xFFFF, 0x00FF, "andh 非零正"),
    ("andh", 2, 0xF0F0, 0x0F0F, "andh 结果为 0"),
    ("andh", 2, 0xFFFF, 0x12348000, "andh 只取 Rj 低 16 位且 N=bit15"),
    ("orh",  2, 0x0000, 0x8000, "orh 负（N=bit15）"),
    ("orh",  2, 0x0000, 0x0080, "orh bit7 不算 h 的 N"),
    ("orh",  2, 0x0000, 0x00F0, "orh 非零正（文档示例）"),
    ("eorh", 2, 0xFFFF, 0xFFFF, "eorh 结果为 0"),
    ("eorh", 2, 0x1234, 0x00FF, "eorh 非零"),
    ("andb", 1, 0xFF, 0x7F, "andb 非零正"),
    ("andb", 1, 0xF0, 0x0F, "andb 结果为 0"),
    ("orb",  1, 0x00, 0x80, "orb 负（N=bit7）"),
    ("orb",  1, 0x00, 0x100, "orb 只取 Rj 低 8 位（结果 0）"),
    ("orb",  1, 0x00, 0x0F, "orb 非零正"),
    ("eorb", 1, 0xFF, 0xFF, "eorb 结果为 0"),
    ("eorb", 1, 0x55, 0xAA, "eorb 非零"),
]


def test_a1():
    print("[A1] andh/orh/eorh/andb/orb/eorb：Z/N 按 h/b 宽度设置，V/C 不动")
    for idx, (mnem, width, memval, rj, tag) in enumerate(LOGIC_CASES):
        ri = 1                       # @Ri 的地址寄存器
        rs = 2                       # Rj 源寄存器
        word = encode(mnem, ri=ri, rj=rs)
        mach = Machine(word)
        cpu, mem = mach.cpu, mach.m

        # 邻字节哨兵：确认写入只覆盖本元素宽度
        lo_addr = DATA_ADDR - 1
        hi_addr = DATA_ADDR + width
        mem.wr(lo_addr, 1, 0xAB)
        mem.wr(hi_addr, 1, 0xCD)
        mem.wr(DATA_ADDR, width, memval)

        cpu.r[ri] = DATA_ADDR
        cpu.r[rs] = rj

        exp_res, exp_z, exp_n = cgen_logic_expect(mnem, memval, rj, width)
        exp_v, exp_c = ((1, 0), (0, 1), (1, 1))[idx % 3]
        cpu.z = 1 - exp_z            # 先放反值，确保指令确实重写了 Z/N
        cpu.n = 1 - exp_n
        cpu.v = exp_v
        cpu.c = exp_c

        mach.run(1)

        check("%s 结果内存" % tag, mem.rd(DATA_ADDR, width), exp_res)
        check("%s 低邻字节保留" % tag, mem.rd(lo_addr, 1), 0xAB)
        check("%s 高邻字节保留" % tag, mem.rd(hi_addr, 1), 0xCD)
        check("%s Z" % tag, cpu.z, exp_z)
        check("%s N" % tag, cpu.n, exp_n)
        check("%s V 保持" % tag, cpu.v, exp_v)
        check("%s C 保持" % tag, cpu.c, exp_c)


# ---------------------------------------------------------------- A4 st @-R15
def test_a4():
    print("[A4] st Ri,@-R15：先保存 Ri（Ri==R15 时存减 4 前的值），再 R15-=4")
    # st r15,@-r15
    word = encode("st", base=0x1700, ri=15)
    mach = Machine(word)
    cpu, mem = mach.cpu, mach.m
    sp0 = 0x00040000
    cpu.r[15] = sp0
    mach.run(1)
    check("st r15,@-r15 后 R15", cpu.r[15], (sp0 - 4) & M32)
    check("st r15,@-r15 压栈值是减前 R15", mem.rd(sp0 - 4, 4), sp0)

    # st r1,@-r15（源不是 R15，应存 r1）
    word = encode("st", base=0x1700, ri=1)
    mach = Machine(word)
    cpu, mem = mach.cpu, mach.m
    sp0 = 0x00040000
    val = 0xDEADBEEF
    cpu.r[15] = sp0
    cpu.r[1] = val
    mach.run(1)
    check("st r1,@-r15 后 R15", cpu.r[15], (sp0 - 4) & M32)
    check("st r1,@-r15 压栈值是 r1", mem.rd(sp0 - 4, 4), val)
    check("st r1,@-r15 不动 r1", cpu.r[1], val)


# ---------------------------------------------------------------- A2 div1 Z
def manual_div1_expect(mdh, mdl, d, d0, d1):
    """手册 §7.40 DIV1 的独立预期（返回 mdh, mdl, c, z）。"""
    mdh1 = ((mdh << 1) | ((mdl >> 31) & 1)) & M32
    mdl1 = (mdl << 1) & M32
    if d1:
        ss = mdh1 + d
        temp = ss & M32
        c = 1 if ss > M32 else 0
    else:
        ss = mdh1 - d
        temp = ss & M32
        c = 1 if ss < 0 else 0
    if (d0 ^ d1 ^ c) == 0:
        mdh2, mdl2 = temp, mdl1 | 1
    else:
        mdh2, mdl2 = mdh1, mdl1
    return mdh2, mdl2, c, (1 if mdh2 == 0 else 0)


DIV1_CASES = [
    # (mdh, mdl, d, d0, d1, tag) —— 覆盖提交/不提交 × 余数/试算为 0 的差异
    (0x00000000, 0x00000000, 1, 0, 0, "不提交(借位)：MDH 保留 0 应 Z=1（旧实现看试算为0）"),
    (0x00000001, 0x00000000, 1, 0, 0, "提交：余数 1 应 Z=0"),
    (0x00000000, 0x00000000, 0, 0, 0, "提交：余数 0 应 Z=1"),
    (0x00000001, 0x00000000, 0, 1, 0, "不提交：MDH 移后非 0 应 Z=0"),
    (0x00000000, 0x80000000, 0, 1, 1, "D1=1 加法不溢出且提交：余数 0 应 Z=1"),
    (0x80000000, 0x00000001, 0xFFFFFFFF, 1, 1, "D1=1 加法溢出 c=1 → 不提交，余数非 0 应 Z=0"),
    (0x00000000, 0x00000001, 0, 0, 0, "低位移入 bit31 影响后不提交/提交"),
    (0x00007FFF, 0xFFFFFFFE, 7, 0, 0, "一般有符号除法步骤"),
]


def test_a2():
    print("[A2] div1 的 Z：条件提交后的 MDH==0（手册 §7.40；不是试算 temp==0）")
    for i, (mdh, mdl, d, d0, d1, tag) in enumerate(DIV1_CASES):
        word = encode("div1", ri=2)
        mach = Machine(word)
        cpu = mach.cpu
        cpu.mdh, cpu.mdl, cpu.r[2] = mdh, mdl, d
        cpu.d0, cpu.d1 = d0, d1
        cpu.z = 1 - (1 if mdh == 0 else 0)      # 先放反值，确保被重写
        cpu.c = 0x5A
        mach.run(1)
        e_mdh, e_mdl, e_c, e_z = manual_div1_expect(mdh, mdl, d, d0, d1)
        check("div1#%d MDH" % i, cpu.mdh, e_mdh)
        check("div1#%d MDL" % i, cpu.mdl, e_mdl)
        check("div1#%d C" % i, cpu.c, e_c)
        check("div1#%d Z" % i, cpu.z, e_z)
        print("        %s" % tag)


# ---------------------------------------------------------------- A3 mul Z
MUL_CASES = [
    # (mnem, ri_val, rj_val, tag)
    ("mulh", 2, 3, "mulh 2*3=6（旧实现按 ge 0 误置 Z=1）"),
    ("mulh", 0xFFFF, 2, "mulh -1*2=-2（MDL 高位置位，Z=0）"),
    ("mulh", 0, 5, "mulh 0*5=0（Z=1）"),
    ("mulh", 0x8000, 0x7FFF, "mulh -32768*32767 负结果"),
    ("muluh", 2, 3, "muluh 2*3=6（旧实现按 ge 0 误置 Z=1）"),
    ("muluh", 0xFFFF, 0xFFFF, "muluh 0xFFFF^2=0xFFFE0001（非 0，Z=0）"),
    ("muluh", 0, 7, "muluh 0*7=0（Z=1）"),
    ("muluh", 0x100, 0, "muluh 0x100*0=0（Z=1）"),
]


def manual_mul_expect(mnem, a, b):
    if mnem == "mulh":
        sa = a - 0x10000 if a & 0x8000 else a
        sb = b - 0x10000 if b & 0x8000 else b
        mdl = (sa * sb) & M32
    else:
        mdl = ((a & 0xFFFF) * (b & 0xFFFF)) & M32
    return mdl, (mdl >> 31) & 1, (1 if mdl == 0 else 0)


def test_a3():
    print("[A3] mulh/muluh：N=MDL bit31，Z=(MDL==0)，V/C 不动（手册 §7.36/§7.37）")
    for mn, a, b, tag in MUL_CASES:
        word = encode(mn, ri=1, rj=2)
        mach = Machine(word)
        cpu = mach.cpu
        cpu.r[1], cpu.r[2] = a, b
        exp_mdl, exp_n, exp_z = manual_mul_expect(mn, a, b)
        cpu.z = 1 - exp_z
        cpu.n = 1 - exp_n
        cpu.v, cpu.c = 1, 0
        mach.run(1)
        check("%s %s MDL" % (mn, tag), cpu.mdl, exp_mdl)
        check("%s %s N" % (mn, tag), cpu.n, exp_n)
        check("%s %s Z" % (mn, tag), cpu.z, exp_z)
        check("%s %s V 保持" % (mn, tag), cpu.v, 1)
        check("%s %s C 保持" % (mn, tag), cpu.c, 0)


# ---------------------------------------------------------------- A5 xchb
def test_a5():
    print("[A5] xchb @Rj,Ri：Ri 整字替换为内存字节（零扩展，高 24 位清零），旗标不动")
    for ri0, memv, tag in [(0x11223344, 0xAA, "高 24 位清零"),
                           (0xFFFFFFFF, 0x00, "内存 0 → Ri=0"),
                           (0x8000007F, 0x80, "结果 0x80 零扩展")]:
        word = encode("xchb", ri=0, rj=1)
        mach = Machine(word)
        cpu, mem = mach.cpu, mach.m
        cpu.r[0] = ri0
        cpu.r[1] = DATA_ADDR
        mem.wr(DATA_ADDR, 1, memv)
        cpu.z, cpu.n, cpu.v, cpu.c = 1, 1, 1, 1
        mach.run(1)
        check("xchb %s Ri" % tag, cpu.r[0], memv & 0xFF)
        check("xchb %s 内存=原低字节" % tag, mem.rd(DATA_ADDR, 1), ri0 & 0xFF)
        check("xchb %s Z 保持" % tag, cpu.z, 1)
        check("xchb %s N 保持" % tag, cpu.n, 1)
        check("xchb %s V 保持" % tag, cpu.v, 1)
        check("xchb %s C 保持" % tag, cpu.c, 1)


# ---------------------------------------------------------------- A6 mul/mulu
MUL_FULL_CASES = [
    # (mnem, ri_val, rj_val, tag)
    ("mulu", 0xFFFFFFFF, 0xFFFFFFFF, "0xFFFFFFFF^2：MDH=0xFFFFFFFE 但 N 应取 MDL=1 → 0"),
    ("mulu", 2, 0x80000001, "2*0x80000001：MDH=1/MDL=2 N=0 V=1"),
    ("mulu", 0x80000000, 1, "0x80000000*1：MDH=0/MDL=0x80000000 N=1 V=0"),
    ("mulu", 0, 5, "0*5：MDL=0 Z=1"),
    ("mulu", 0x80000000, 2, "0x80000000*2：MDH=1/MDL=0 N=0 Z=1 V=1"),
    ("mul", 2, 3, "mul 2*3=6"),
    ("mul", 0xFFFFFFFF, 1, "mul -1*1=-1（N=1,V=0）"),
    ("mul", 0x80000000, 1, "mul -2147483648*1（V=0 边界）"),
    ("mul", 0x80000000, 2, "mul -2147483648*2 溢出（V=1）"),
]


def manual_mul_full_expect(mn, a, b):
    """手册 §7.33 MUL / §7.34 MULU 独立预期：返回 mdh, mdl, n, z, v。"""
    if mn == "mul":
        sa = a - (1 << 32) if a & 0x80000000 else a
        sb = b - (1 << 32) if b & 0x80000000 else b
        t = sa * sb
        u = t & 0xFFFFFFFFFFFFFFFF
        mdh, mdl = (u >> 32) & M32, u & M32
        v = 1 if (t < -(1 << 31) or t > (1 << 31) - 1) else 0
    else:
        t = (a & M32) * (b & M32)
        mdh, mdl = (t >> 32) & M32, t & M32
        v = 1 if mdh != 0 else 0
    n = (mdl >> 31) & 1
    # 手册 §7.33/§7.34：MUL 的 Z 按完整 64 位乘积为 0；MULU 的 Z 按 MDL 为 0
    z = 1 if ((mdl == 0 and mdh == 0) if mn == "mul" else (mdl == 0)) else 0
    return mdh, mdl, n, z, v


def test_a6():
    print("[A6] mul/mulu：MULU 的 N 取 MDL bit31（不是 MDH）；Z/V/C 按手册")
    for mn, a, b, tag in MUL_FULL_CASES:
        word = encode(mn, ri=1, rj=2)
        mach = Machine(word)
        cpu = mach.cpu
        cpu.r[1], cpu.r[2] = a, b
        exp_mdh, exp_mdl, exp_n, exp_z, exp_v = manual_mul_full_expect(mn, a, b)
        cpu.n, cpu.z, cpu.v, cpu.c = 1 - exp_n, 1 - exp_z, 1 - exp_v, 1
        mach.run(1)
        check("%s %s MDH" % (mn, tag), cpu.mdh, exp_mdh)
        check("%s %s MDL" % (mn, tag), cpu.mdl, exp_mdl)
        check("%s %s N" % (mn, tag), cpu.n, exp_n)
        check("%s %s Z" % (mn, tag), cpu.z, exp_z)
        check("%s %s V" % (mn, tag), cpu.v, exp_v)
        check("%s %s C 保持" % (mn, tag), cpu.c, 1)


# ---------------------------------------------------------------- A7 enter/leave
def test_a7():
    print("[A7] enter/leave：ENTER #u10 的 R15=old-extu(u8*4)（手册 §7.133 示例）")
    # 手册示例：ENTER #0CH（0x0F03，raw u8=3），R15 7FFFFFF8→7FFFFFEC，R14→7FFFFFF4
    word = encode("enter", u10=3)
    mach = Machine(word)
    cpu, mem = mach.cpu, mach.m
    cpu.r[15] = 0x7FFFFFF8
    cpu.r[14] = 0x80000000
    cpu.z, cpu.n, cpu.v, cpu.c = 1, 1, 1, 1
    mach.run(1)
    check("enter #0C 后 R15（手册示例）", cpu.r[15], 0x7FFFFFEC)
    check("enter #0C 后 R14（保存槽）", cpu.r[14], 0x7FFFFFF4)
    check("enter #0C 存旧 R14 到 [R15-4]", mem.rd(0x7FFFFFF4, 4), 0x80000000)
    check("enter 不动 Z/N/V/C", int((cpu.z, cpu.n, cpu.v, cpu.c) == (1, 1, 1, 1)), 1)

    # enter #0：R15 不变（只把 R14 保存到 old-4 并指向它）
    word = encode("enter", u10=0)
    mach = Machine(word)
    cpu, mem = mach.cpu, mach.m
    cpu.r[15] = 0x0007F000
    cpu.r[14] = 0x12345678
    mach.run(1)
    check("enter #0 后 R15 不变", cpu.r[15], 0x0007F000)
    check("enter #0 后 R14=old-4", cpu.r[14], 0x0007EFFC)
    check("enter #0 存旧 R14", mem.rd(0x0007EFFC, 4), 0x12345678)

    # enter #4（raw u8=1）：R15=old-4，R14=old-4
    word = encode("enter", u10=1)
    mach = Machine(word)
    cpu, mem = mach.cpu, mach.m
    cpu.r[15], cpu.r[14] = 0x0007F000, 0xAAAA5555
    mach.run(1)
    check("enter #4 后 R15=old-4", cpu.r[15], 0x0007EFFC)
    check("enter #4 后 R14=old-4", cpu.r[14], 0x0007EFFC)
    check("enter #4 保存旧 R14", mem.rd(0x0007EFFC, 4), 0xAAAA5555)

    # leave：手册 p257 示例（R14=7FFFFFF4 → R15=7FFFFFF8、R14=80000000）
    word = encode("leave")
    mach = Machine(word)
    cpu, mem = mach.cpu, mach.m
    cpu.r[14] = 0x7FFFFFF4
    cpu.r[15] = 0x7FFFFFEC
    mem.wr(0x7FFFFFF4, 4, 0x80000000)
    cpu.z, cpu.n, cpu.v, cpu.c = 1, 1, 1, 1
    mach.run(1)
    check("leave 后 R15=R14+4", cpu.r[15], 0x7FFFFFF8)
    check("leave 后 R14=mem[R15-4]", cpu.r[14], 0x80000000)
    check("leave 不动 Z/N/V/C", int((cpu.z, cpu.n, cpu.v, cpu.c) == (1, 1, 1, 1)), 1)


# ---------------------------------------------------------------- A8 inte
def test_a8():
    print("[A8] inte：手册 §7.92 压 PS/PC+2、ILM=4、S=0、I 不变、向量 #9")
    word = encode("inte")
    check("inte 编码=0x9F30（无操作数）", word, 0x9F30)
    tbr = 0x000EFC00
    handler = 0x00123456
    ssp_in = 0x0003F000
    usp_in = 0x00090000
    for s_in, i_in, ilm_in, flags in (
            (0, 0, 0x1F, 0b0000),
            (1, 1, 0x00, 0b1010),
            (0, 1, 0x0A, 0b0101),
            (1, 0, 0x04, 0b1111)):
        mach = Machine(word)
        cpu, mem = mach.cpu, mach.m
        cpu.dr[0] = tbr
        mem.wr(tbr + 0x3D8, 4, handler)          # 倒序向量 #9
        cpu.r[15] = ssp_in
        cpu.dr[2] = ssp_in
        cpu.dr[3] = usp_in
        cpu.ps = (ilm_in << 16) | (s_in << 5) | (i_in << 4) | flags
        if s_in:
            assert cpu.r[15] == usp_in
        old_ps = cpu.ps
        ret_pc = (cpu.pc + 2) & M32
        mach.run(1)
        exp_ps = (old_ps & ~((0x1F << 16) | 0x20)) | (4 << 16)
        tag = "S=%d I=%d ILM=%02X" % (s_in, i_in, ilm_in)
        check("inte %s PC" % tag, cpu.pc, handler)
        check("inte %s PS(S=0/ILM=4/I 保持)" % tag, cpu.ps, exp_ps)
        check("inte %s SSP" % tag, cpu._get_sp(0), ssp_in - 8)
        check("inte %s r15=SSP" % tag, cpu.r[15], ssp_in - 8)
        check("inte %s [SSP]=PC+2" % tag, mem.rd(ssp_in - 8, 4), ret_pc)
        check("inte %s [SSP+4]=旧 PS" % tag, mem.rd(ssp_in - 4, 4), old_ps)
        check("inte %s USP 保持" % tag, cpu.dr[3], usp_in)
        check("inte %s 无延迟槽" % tag, int(cpu.delay is None), 1)


# ---------------------------------------------------------------- A9 cop*
COP_HALF = {"copop": 0x9FC0, "copld": 0x9FD0,
            "copst": 0x9FE0, "copsv": 0x9FF0}


def enc_cop(mnem, u4c, ccc, regj, regi):
    return (((COP_HALF[mnem] | (u4c & 0xF)) << 16)
            | ((ccc & 0xFF) << 8) | ((regj & 0xF) << 4) | (regi & 0xF))


def test_a9():
    print("[A9] cop*：无协处理器 → coprocessor-not-found trap #7（TBR+0x3E0）")
    w = enc_cop("copst", 0x3, 0x5A, 0xC, 0x7)
    r = TABLE.decode(w.to_bytes(4, "big"), 0)
    check("copst 编码回读（4 字节）",
          int(r is not None and r[0] == "copst" and r[1] == 0x9FE0
              and r[3] == 4), 1)
    tbr = 0x000EFC00
    handler = 0x00222222
    ssp_in = 0x0003F000
    usp_in = 0x00090000
    for mnem in ("copop", "copld", "copst", "copsv"):
        regi = 0x7
        word = enc_cop(mnem, 0x3, 0x5A, 0xC, regi)
        mach = Machine(0x9FC0)
        cpu, mem = mach.cpu, mach.m
        mem.load_rom(ROM_BASE, word.to_bytes(4, "big") + b"\x00" * 12)
        cpu.dr[0] = tbr
        mem.wr(tbr + 0x3E0, 4, handler)          # 倒序向量 #7
        cpu.r[15] = ssp_in
        cpu.dr[2] = ssp_in
        cpu.dr[3] = usp_in
        cpu.ps = (0x0A << 16) | (1 << 5) | (1 << 4) | 0b1010
        cpu.r[regi] = 0xDEADBEEF
        old_ps = cpu.ps
        ret_pc = (cpu.pc + 4) & M32
        mach.run(1)
        exp_ps = old_ps & ~0x20                  # 仅 S 清 0
        check("%s 陷阱后 PC=TBR+3E0 槽" % mnem, cpu.pc, handler)
        check("%s PS(S=0/I/ILM/标志保持)" % mnem, cpu.ps, exp_ps)
        check("%s SSP-=8" % mnem, cpu._get_sp(0), ssp_in - 8)
        check("%s r15=SSP" % mnem, cpu.r[15], ssp_in - 8)
        check("%s [SSP]=PC+4" % mnem, mem.rd(ssp_in - 8, 4), ret_pc)
        check("%s [SSP+4]=旧 PS" % mnem, mem.rd(ssp_in - 4, 4), old_ps)
        check("%s USP 保持" % mnem, cpu.dr[3], usp_in)
        if mnem in ("copst", "copsv"):
            check("%s 陷阱前 Ri=0（未定义写约定）" % mnem, cpu.r[regi], 0)
        else:
            check("%s 不动 GPR" % mnem, cpu.r[regi], 0xDEADBEEF)
        check("%s 无延迟槽" % mnem, int(cpu.delay is None), 1)

    # COPST Ri=15：手册只列 R0-R14，不动栈指针
    word = enc_cop("copst", 0x0, 0x00, 0x0, 0xF)
    mach = Machine(0x9FC0)
    cpu, mem = mach.cpu, mach.m
    mem.load_rom(ROM_BASE, word.to_bytes(4, "big") + b"\x00" * 12)
    cpu.dr[0] = tbr
    mem.wr(tbr + 0x3E0, 4, handler)
    cpu.r[15] = 0x0003E000                   # S=0 时 r15 即 SSP
    cpu.dr[2] = ssp_in
    cpu.dr[3] = usp_in
    cpu.ps = 0x001F0000
    old_ps = cpu.ps
    ret_pc = (cpu.pc + 4) & M32
    mach.run(1)
    check("copst Ri=15 不清 r15（陷阱后=旧SSP-8）", cpu.r[15], 0x0003DFF8)
    check("copst Ri=15 PS 不变", cpu.ps, old_ps)
    check("copst Ri=15 [SSP]=PC+4", mem.rd(0x0003DFF8, 4), ret_pc)
    check("copst Ri=15 [SSP+4]=旧 PS", mem.rd(0x0003DFFC, 4), old_ps)


def main():
    test_a1()
    test_a4()
    test_a2()
    test_a3()
    test_a5()
    test_a6()
    test_a7()
    test_a8()
    test_a9()
    print()
    if FAIL:
        print("FAIL：%d/%d 项不通过：%s" % (len(FAIL), TOTAL, ", ".join(FAIL[:8])))
        return 1
    print("PASS：%d/%d 项全部通过" % (TOTAL, TOTAL))
    return 0


if __name__ == "__main__":
    sys.exit(main())
