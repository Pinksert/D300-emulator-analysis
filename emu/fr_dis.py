# -*- coding: utf-8 -*-
"""FR 反汇编文本格式化（配合 fr_emu.TABLE 使用）"""
import sys
from fr_emu import TABLE, sx

import os
_HERE = os.path.dirname(os.path.abspath(__file__))
_EMU = os.path.dirname(_HERE) if os.path.basename(_HERE) == "probe" else _HERE
_ROOT = os.path.dirname(_EMU)
sys.path.insert(0, _EMU)
FW_DIR = os.environ.get("FRBOX_FW_DIR") or os.path.join(_ROOT, "data")


SCALE = {"disp10": 4, "disp9": 2, "disp8": 1, "udisp6": 4, "u10": 4,
         "dir10": 4, "dir9": 2, "dir8": 1}

#: `TABLE.decode` 会把 ifmt 编号一并塞进 vals（`op1..op4`），那是**指令格式号**，
#: 不是操作数。不过滤掉会输出成 `enter op1=0, op2=15, #8` 这种噪声（V51 修）。
NOISE = ("op1", "op2", "op3", "op4")


def fmt_val(k, raw):
    if k == "m4":
        return f"#{raw - 16}"
    if k in SCALE:
        return f"#{raw * SCALE[k]}"
    if k == "s10":
        return f"#{sx(raw, 8) * 4}"
    if k == "rel9":
        return f"*{sx(raw, 8) * 2}"
    if k == "rel12":
        return f"*{sx(raw, 11) * 2}"
    if k == "i8":
        return f"#0x{raw:X}"
    if k == "i20":
        return f"#0x{raw:X}"
    if k == "i32":
        return f"#0x{raw:X}"
    if k == "u4" or k == "u4c":
        return f"#0x{raw:X}"
    if k == "u8":
        return f"#0x{raw:X}"
    if k.startswith("reglist"):
        off = 8 if k.endswith("hi-ld") or k.endswith("hi-st") else 0
        return "{" + ",".join(f"r{i + off}" for i in range(8) if raw >> i & 1) + "}"
    if k == "ri" or k == "rj":
        return f"r{raw}"
    if k == "rs1" or k == "rs2":
        return f"dr{raw}"
    return f"{k}={raw}"


def line(data, off, base_addr):
    """-> (text, size) ；off 为文件偏移

    ⚠️ 操作数顺序：本函数按 `v.items()` 的**字段定义序**输出，而 `TABLE.decode`
    插入顺序是 `op1, op2, rj, ri`。所以 `ld/st` 会显示成 `st r4, r0`，
    而 FR 手册的语义是 `st Ri, @(R13, Rj)` —— **`ri` 才是数据寄存器，`rj` 是索引**，
    读的时候要反过来理解（实测依据见 `fr_emu.py:684-708`：写内存用的是 `r[g("ri")]`，
    基址/索引用的是 `g("rj")`）。

    V51 只过滤了 `op1..op4` 噪声，没有重排操作数 —— 历史结果文件都是这个序，
    改了会让新旧输出不可比。要重排请连同旧结果一起重生成。
    """
    ins = TABLE.decode(data, off)
    if ins is None:
        return f"{base_addr + off:08X}  {data[off:off+2].hex()}          ??", 2
    mn, bs, v, size, w = ins
    raw = data[off:off + size].hex()
    ops = ", ".join(fmt_val(k, x) for k, x in v.items() if k not in NOISE)
    # bs in (0x0000, 0x0100, 0x0200) 是 ld/st 家族的三种"索引基址"形式：
    # 实际地址 = r13 + rj（fr_emu.py:684 的 base 分支）。文本里看不到 r13，
    # 读代码时极易把 `lduh r5, r4` 当成 `[r5]`（§53 就是这么把设备建错地址的）。
    if ANNOTATE and "_LDST_BASES" in globals() and bs in _LDST_BASES:
        ops = f"{ops}   ; 地址 = r13 + rj"
    if ANNOTATE and mn.split(":")[0] in BRANCHES:
        tgt = target_of(base_addr + off, v)
        if tgt is not None:
            ops = f"{ops}   ; -> 0x{tgt:06X}"
    return f"{base_addr + off:08X}  {raw:<14} {mn:<8} {ops}", size


#: 分支/调用（`:d` 延迟槽版本按前缀匹配）。目标 = pc + 2 + 已缩放的位移，
#: 这个口径是拿 QEMU 实测轨迹对过的（§43：0x41A76 beq *96 → 0x41AD8、
#: 0x40B5C bra:d *-44 → 0x40B32），**不是**按手册从 pc_next 再 +2。
#: ld/st 家族里"r13 索引"的三种 base 值（其余 base 见 fr_emu.py:684-712）
_LDST_BASES = {0x0000, 0x0100, 0x0200}

BRANCHES = {"bra", "beq", "bne", "bge", "blt", "bgt", "ble", "bhi", "bls",
            "bnc", "bc", "bnv", "bv", "bn", "bp", "bz", "bnz", "call", "jmp"}

#: 默认不在每条分支后面加绝对目标 —— 老调用方（cov_diff / frbox_selftest /
#: bmove / task93）都把文本当判据，改了会让历史输出不可比。命令行里会打开。
ANNOTATE = False


def target_of(pc, v):
    """按本文件的位移口径算分支目标；不是相对分支就返回 None"""
    for k in ("rel9", "rel12"):
        if k in v:
            disp = sx(v[k], 8) * 2 if k == "rel9" else sx(v[k], 11) * 2
            return (pc + 2 + disp) & 0xFFFFFFFF
    return None


def disasm(data, start, end, base_addr):
    """start/end 是**文件偏移**；base_addr 只用于显示"""
    out, off = [], start
    while off < end:
        t, sz = line(data, off, base_addr)
        out.append(t)
        off += sz
    return out


def disasm_addr(data, addr, end_addr, base_addr):
    """按**地址**反汇编（内部换算成偏移，避免混用）"""
    return disasm(data, addr - base_addr, end_addr - base_addr, base_addr)


def _main(argv):
    """命令行：python3 fr_dis.py 0x41A48 0x41AE2 [--fw ../data/B3000111.bin]

    以前每次读内核例程都要现写一段 `python3 - <<EOF`，参数一多就出错；
    收成一条命令（并且顺带把分支目标算好，省得手算 pc+2+disp）。
    """
    import argparse
    import os as _os
    ap = argparse.ArgumentParser(description="按地址反汇编 FR 固件（大端）")
    ap.add_argument("start", type=lambda s: int(s, 0))
    ap.add_argument("end", nargs="?", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--fw", default=_os.path.join("..", "data", "B3000111.bin"))
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0x40000)
    a = ap.parse_args(argv)

    global ANNOTATE
    ANNOTATE = True

    data = open(a.fw, "rb").read()
    start = a.start
    end = a.end
    if end is None:
        # 默认看 32 条指令（不确定长度，多解一点再截）
        lines = disasm_addr(data, start, min(start + 128, a.base + len(data)), a.base)
        for t in lines[:32]:
            print(t)
        return 0
    for t in disasm_addr(data, start, end, a.base):
        print(t)
    return 0


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(_main(_sys.argv[1:]))
