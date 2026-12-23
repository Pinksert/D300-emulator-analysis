#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""analyze_r3_a_entry.py —— R3-A Task1 入口 / 0x3F40C 触发 / 0x3F8C6 位图写者静态分析。

只读静态扫描 `data/A3000111.bin`（A 段 CPU 基址 0x80000，文件偏移 = VA - 0x80000）。
不跑模拟器、不做运行时断言；所有结论以本脚本打印的站点地址/指令/计算口径为准。

子命令：
  refs <VA>          全镜像枚举指向 VA 的全部引用形态（rel12 call/calld、rel9 分支、
                     ldi:20、ldi:32、u32 指针字），逐条给出口径与目标计算。
  callers <VA>      指向 VA 的调用点（直接位移 call + ldi:20/32 间接 call），按所在函数分组。
  bitmap            枚举 0x3F8C6..0x3F8CF（10B / 80 位，cmd 0x00..0x4F）全部引用点，
                     分类写/读、掩码→位→命令号，并对照 A 命令表 0x0E6908（12B/项）。
  table <cmd>       打印 A 表 0x0E6908 第 cmd 项的 w0/w1/p1/p2。
  disasm <a> <b>    按地址区间反汇编（复用 emu/fr_dis.py）。

方法论口径（与 KNOWN_ISSUES §三 对齐）：
  * FR 位操作立即数是掩码，不是位号：`borl #2` 置 bit1，`btsth #4` 测 bit2。
  * 分支/调用目标 = pc + 2 + 位移*2（rel9 位移 8 位符号扩展；rel12 位移 11 位符号扩展）。
  * "没执行" ≠ "不存在"：本工具只给静态链，运行时是否走到仍需动态验证。
"""

import argparse
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
sys.path.insert(0, os.path.join(ROOT, "emu"))

try:
    from fr_emu import TABLE, sx
except ImportError as exc:  # pragma: no cover
    sys.stderr.write("找不到 emu/fr_emu.py（%s）\n" % exc)
    sys.exit(2)

FW = os.path.join(ROOT, "data", "A3000111.bin")
FW_BASE = 0x080000

#: 位图 10B：cmd 0x00..0x4F；命令号 = (addr - BASE) * 8 + bitpos
BITMAP_BASE = 0x3F8C6
BITMAP_LEN = 10
A_TABLE = 0x0E6908
ENTRY_SIZE = 12

CALL_MN = {"call", "call:d"}
BRANCH_MN = {"bra", "bra:d", "beq", "beq:d", "bne", "bne:d", "bge",
             "blt", "bgt", "ble", "bhi", "bls", "bnc", "bc", "bnv", "bv",
             "bn", "bp", "bz", "bnz", "jmp", "jmp:d"}
WRITE_MN = {"borl", "borh", "bandl", "bandh", "stb", "sth", "st"}
READ_MN = {"btstl", "btsth", "ldub", "lduh", "ld"}


class Firmware:
    def __init__(self, path, base):
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.base = base
        self.end = base + len(self.data)

    def u16(self, off):
        return struct.unpack_from(">H", self.data, off)[0]

    def u32(self, off):
        return struct.unpack_from(">I", self.data, off)[0]

    def decode_at(self, off):
        """-> dict(pc, mn, vals, size, imm)；解码失败返回 None。"""
        ins = TABLE.decode(self.data, off)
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
        return {"pc": self.base + off, "mn": mn, "vals": vals,
                "size": size, "imm": imm}

    def scan(self):
        """线性扫描全镜像，返回指令列表与函数起点集合（直接调用目标 + 帧序言）。"""
        insns = []
        call_targets = set()
        off = 0
        n = len(self.data)
        while off < n - 2:
            ins = self.decode_at(off)
            if ins is None:
                off += 2
                continue
            insns.append(ins)
            mn = ins["mn"]
            if mn in CALL_MN:
                tgt = self._branch_target(ins)
                if tgt is not None and self.base <= tgt < self.end:
                    call_targets.add(tgt)
            if mn == "stm1":
                call_targets.add(ins["pc"])
            off += ins["size"]
        return insns, call_targets

    def _branch_target(self, ins):
        v = ins["vals"]
        if "rel12" in v:
            return ins["pc"] + 2 + sx(v["rel12"], 11) * 2
        if "rel9" in v:
            return ins["pc"] + 2 + sx(v["rel9"], 8) * 2
        return None

    def indirect_call_reg(self, ins):
        """ldi 载入目标寄存器；若下一条是 call/jmp 同寄存器，返回寄存器号。"""
        if ins["imm"] is None or "ri" not in ins["vals"]:
            return None
        return ins["vals"]["ri"]


def nearest_func_start(ins, call_targets):
    """启发式：向上找最近的函数起点（直接调用目标 / 帧序言）；找不到返回 None。"""
    start = None
    for cand in sorted(call_targets):
        if cand <= ins["pc"]:
            start = cand
        else:
            break
    return start


def classify_bitmask(mask):
    """掩码 → 最低置位 bit 号；掩码 0 时返回 None。"""
    if mask is None:
        return None
    mask &= 0xFF
    if mask == 0:
        return None
    return (mask & -mask).bit_length() - 1


def cmd_of(addr, bitpos):
    return (addr - BITMAP_BASE) * 8 + bitpos


def table_entry(fw, cmd):
    off = (A_TABLE - FW_BASE) + cmd * ENTRY_SIZE
    if off < 0 or off + ENTRY_SIZE > len(fw.data):
        return None
    w0, w1 = struct.unpack_from(">HH", fw.data, off)
    p1, p2 = struct.unpack_from(">II", fw.data, off + 4)
    return {"cmd": cmd, "w0": w0, "w1": w1, "p1": p1, "p2": p2}


def cmd_dir(entry):
    """按 KNOWN_ISSUES §一.1：w0 低字节=B→A(dir1)，高字节=A→B(dir0)。"""
    if entry is None:
        return "?"
    lo = entry["w0"] & 0xFF
    hi = entry["w0"] >> 8
    if lo and hi:
        return "dir2/mixed"
    if lo:
        return "B->A(1)"
    if hi:
        return "A->B(0)"
    return "empty"


def cmd_refs(fw, target):
    """枚举指向 target 的全部静态引用形态。"""
    insns, call_targets = fw.scan()
    refs = []
    for ins in insns:
        mn = ins["mn"]
        tgt = fw._branch_target(ins) if mn in (CALL_MN | BRANCH_MN) else None
        if tgt == target:
            refs.append((ins["pc"], mn, "rel", tgt, nearest_func_start(ins, call_targets)))
        if ins["imm"] == target:
            refs.append((ins["pc"], mn, "ldi", target, nearest_func_start(ins, call_targets)))
    # u32 指针字（数据段/函数指针表）
    for off in range(0, len(fw.data) - 4, 2):
        if fw.u32(off) == target:
            refs.append((fw.base + off, "u32", "word", target, None))
    refs.sort(key=lambda r: r[0])
    return refs, call_targets


def _next_insn(fw, ins):
    nxt_off = (ins["pc"] - FW_BASE) + ins["size"]
    return fw.decode_at(nxt_off)


def cmd_callers(fw, target):
    refs, call_targets = cmd_refs(fw, target)
    out = []
    for pc, mn, kind, tgt, fstart in refs:
        if kind == "rel" and mn in CALL_MN:
            out.append((fstart, pc, mn, "rel", tgt))
        elif kind == "ldi":
            # 间接调用：ldi 载入 rN 后紧跟 call/jmp 同寄存器
            out.append((fstart, pc, mn, "ldi", tgt))
    return out, call_targets


def cmd_bitmap(fw):
    """位图引用点清单：写/读分类、命令号、所属函数、A 表对照。"""
    insns, call_targets = fw.scan()
    rows = []
    # 建立 PC -> 指令 映射，用于取 ldi 之后那条 RMW/ld/st 指令
    by_pc = {ins["pc"]: ins for ins in insns}
    for ins in insns:
        if ins["imm"] is None:
            continue
        addr = ins["imm"]
        if not (BITMAP_BASE <= addr < BITMAP_BASE + BITMAP_LEN):
            continue
        # 下一条指令（ldi 载入 rN 后，紧随 RMW/ld/st）
        nxt_off = (ins["pc"] - FW_BASE) + ins["size"]
        nxt = fw.decode_at(nxt_off)
        op = nxt["mn"] if nxt else "?"
        mask = None
        if nxt is not None:
            for k in ("u4", "i8", "u8", "mask"):
                if k in nxt["vals"]:
                    mask = nxt["vals"][k] & 0xFF
                    break
        bitpos = classify_bitmask(mask)
        kind = "write" if op in WRITE_MN else ("read" if op in READ_MN else "other")
        cmd = cmd_of(addr, bitpos) if bitpos is not None else None
        fstart = nearest_func_start(ins, call_targets)
        entry = table_entry(fw, cmd) if cmd is not None and 0 <= cmd < 80 else None
        rows.append({"ldi": ins["pc"], "addr": addr, "op": op, "mask": mask,
                     "bit": bitpos, "cmd": cmd, "kind": kind, "func": fstart,
                     "entry": entry, "dir": cmd_dir(entry)})
    rows.sort(key=lambda r: (r["cmd"] if r["cmd"] is not None else 999, r["ldi"]))
    return rows


def print_refs(target, refs):
    print("== 引用 0x%06X ==" % target)
    if not refs:
        print("（无任何静态引用：rel12/rel9 分支、ldi:20/32、u32 指针字均未命中）")
        return
    for pc, mn, kind, tgt, fstart in refs:
        fs = ("0x%06X" % fstart) if fstart else "-"
        print("  0x%06X  %-7s  %-4s  tgt=0x%06X  func≈%s" % (pc, mn, kind, tgt, fs))


def print_callers(target, callers):
    print("== 调用者 0x%06X ==" % target)
    if not callers:
        print("（无直接/间接调用点）")
        return
    for fstart, pc, mn, kind, tgt in callers:
        fs = ("0x%06X" % fstart) if fstart else "-"
        print("  0x%06X  %-7s  %-4s  tgt=0x%06X  func≈%s" % (pc, mn, kind, tgt, fs))


def print_bitmap(rows):
    print("== 位图 0x%06X..0x%06X（cmd 0x00..0x4F）==" % (BITMAP_BASE, BITMAP_BASE + BITMAP_LEN - 1))
    writes = [r for r in rows if r["kind"] == "write"]
    reads = [r for r in rows if r["kind"] == "read"]
    others = [r for r in rows if r["kind"] == "other"]
    print("引用点合计 %d：写 %d，读/测 %d，其他 %d" % (len(rows), len(writes), len(reads), len(others)))
    print()
    hdr = "%-9s %-9s %-10s %-5s %-5s %-6s %-9s %-10s"
    print(hdr % ("ldi", "addr", "op", "mask", "bit", "cmd", "dir", "func≈"))
    for r in rows:
        cmd = ("0x%02X" % r["cmd"]) if r["cmd"] is not None else "-"
        mask = ("0x%02X" % r["mask"]) if r["mask"] is not None else "-"
        bit = ("%d" % r["bit"]) if r["bit"] is not None else "-"
        fs = ("0x%06X" % r["func"]) if r["func"] else "-"
        print(hdr % ("0x%06X" % r["ldi"], "0x%06X" % r["addr"], r["op"],
                     mask, bit, cmd, r["dir"], fs))
    print()
    # 按函数聚合写者
    by_func = {}
    for r in writes:
        by_func.setdefault(r["func"], []).append(r)
    print("-- 写者按函数聚合 --")
    for fstart, rs in sorted(by_func.items(), key=lambda kv: kv[0] or 0):
        cmds = sorted(x["cmd"] for x in rs if x["cmd"] is not None)
        fs = ("0x%06X" % fstart) if fstart else "-"
        print("  func≈%s  写者 %d 处  cmd=%s" % (fs, len(rs),
              " ".join("0x%02X" % c for c in cmds)))


def cmd_table(fw, cmd):
    entry = table_entry(fw, cmd)
    if entry is None:
        print("cmd 0x%02X 超出 A 表 0x%06X 范围" % (cmd, A_TABLE))
        return
    print("cmd 0x%02X  @0x%06X  w0=0x%04X w1=0x%04X p1=0x%06X p2=0x%06X  dir=%s"
          % (cmd, A_TABLE + cmd * ENTRY_SIZE, entry["w0"], entry["w1"],
             entry["p1"], entry["p2"], cmd_dir(entry)))


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("refs")
    p.add_argument("target", type=lambda s: int(s, 0))
    p = sub.add_parser("callers")
    p.add_argument("target", type=lambda s: int(s, 0))
    sub.add_parser("bitmap")
    p = sub.add_parser("table")
    p.add_argument("cmdidx", type=lambda s: int(s, 0))
    p = sub.add_parser("disasm")
    p.add_argument("start", type=lambda s: int(s, 0))
    p.add_argument("end", type=lambda s: int(s, 0))
    args = ap.parse_args(argv)

    fw = Firmware(FW, FW_BASE)

    if args.cmd == "refs":
        refs, _ = cmd_refs(fw, args.target)
        print_refs(args.target, refs)
    elif args.cmd == "callers":
        callers, _ = cmd_callers(fw, args.target)
        print_callers(args.target, callers)
    elif args.cmd == "bitmap":
        print_bitmap(cmd_bitmap(fw))
    elif args.cmd == "table":
        cmd_table(fw, args.cmdidx)
    elif args.cmd == "disasm":
        from fr_dis import disasm_addr
        for line in disasm_addr(fw.data, args.start, args.end, FW_BASE):
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
