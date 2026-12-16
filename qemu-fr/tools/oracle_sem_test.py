#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""oracle_sem_test.py —— A1 / A4 定向语义验收（判据来自 CGEN，不取自 Oracle 输出）。

覆盖：
  A1  andh/orh/eorh/andb/orb/eorb：
        CGEN emu/fr30.cpu:659-671 的 binary-logical-op-m 对全部 9 个变体统一
        `(set-z-and-n tmp)`；h 形式 tmp 为 HI（N = bit15，Z = 低 16 位为 0），
        b 形式 tmp 为 QI（N = bit7，Z = 低 8 位为 0），V/C 一律不动。
  A4  st Ri,@-R15（编码 base=0x1700）：
        CGEN emu/fr30.cpu:1182-1192：先保存源寄存器（tmp = Ri），再 R15 -= 4，
        再存 tmp；所以 Ri == R15 时压栈的是减 4 之前的 R15。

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


# ---------------------------------------------------------------- A5 信息探针
def probe_a5():
    print("[A5 信息探针] xchb @Rj,Ri（本轮不改语义，仅记录现状）")
    word = encode("xchb", ri=0, rj=1)
    mach = Machine(word)
    cpu, mem = mach.cpu, mach.m
    cpu.r[0] = 0x11223344
    cpu.r[1] = DATA_ADDR
    mem.wr(DATA_ADDR, 1, 0xAA)
    mach.run(1)
    print("  当前行为: Ri=0x%08X mem[1]=0x%02X"
          % (cpu.r[0], mem.rd(DATA_ADDR, 1)))
    print("  CGEN 字面 (set Ri (mem UQI Rj)): Ri=0x000000AA（整字替换）")
    print("  Oracle/QEMU 现状: 高 24 位保留（0x112233AA），待手册/运行验证")


def main():
    test_a1()
    test_a4()
    print()
    probe_a5()
    print()
    if FAIL:
        print("FAIL：%d/%d 项不通过：%s" % (len(FAIL), TOTAL, ", ".join(FAIL[:8])))
        return 1
    print("PASS：%d/%d 项全部通过" % (TOTAL, TOTAL))
    return 0


if __name__ == "__main__":
    sys.exit(main())
