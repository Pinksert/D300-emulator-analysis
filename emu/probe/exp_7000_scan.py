# -*- coding: utf-8 -*-
"""exp_7000_scan.py —— 全镜像扫 0x7000_0000..0x7000_FFFF 的访问面（只读）。

口径：
  * 线性逐条解码整段 ROM（fr_emu.TABLE），不做可达性过滤（静态面）。
  * 锚点：`ldi:32 #0x7000xxxx, rN`（极少数用 `ldi:20` 后 add）。
  * 函数内做**极小**常量传播：mov 别名 / add #imm / ldi8 add 链，
    然后对每条 r14-相对（bs 0x2000/0x3000/0x4000/0x5000/0x6000/0x7000）
    或 @rN-相对（bs 0x0400..0x0600 / 0x1400..0x1600）的 ld/st 求有效地址。
  * 有效地址落在 0x7000_0000..0x7000_FFFF 的，全部记录。
  * 函数边界用启发式：从锚点向后遇到 ret / ret:d / jmp / 另一次写同一寄存器的
    ldi:32 就停；最多 400 条。

输出：按偏移分组 + 按 PC 排序两套。
"""

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(_ROOT, "emu"))

import fr_emu
from fr_emu import TABLE, sx

FW = os.path.join(_ROOT, "data", "B3000111.bin")
BASE = 0x40000
M32 = 0xFFFFFFFF

SCALE_D = {0x2000: 4, 0x4000: 2, 0x6000: 1,
           0x3000: 4, 0x5000: 2, 0x7000: 1}
DISP = {0x2000: "disp10", 0x4000: "disp9", 0x6000: "disp8",
        0x3000: "disp10", 0x5000: "disp9", 0x7000: "disp8"}
# ld: 0x0000/0x0100/0x0200 = [r13+rj] 4/2/1 ; 0x0400/0x0500/0x0600 = [rj] 4/2/1
# st: 0x1000/0x1100/0x1200 = [r13+rj] ; 0x1400/0x1500/0x1600 = [rj]
LD_IDX = {0x0000: 4, 0x0100: 2, 0x0200: 1, 0x0400: 4, 0x0500: 2, 0x0600: 1}
ST_IDX = {0x1000: 4, 0x1100: 2, 0x1200: 1, 0x1400: 4, 0x1500: 2, 0x1600: 1}
LD_DISP = {0x2000: 4, 0x4000: 2, 0x6000: 1}
ST_DISP = {0x3000: 4, 0x5000: 2, 0x7000: 1}
RETS = {"ret", "ret:d", "jmp", "jmp:d"}


def load():
    with open(FW, "rb") as f:
        return f.read()


def decode_all(rom):
    """线性解码：pc -> (size, mn, base, vals)"""
    ins = {}
    off = 0
    n = len(rom)
    while off < n - 1:
        d = TABLE.decode(rom, off)
        if d is None:
            off += 2
            continue
        mn, bs, v, size, w = d
        ins[BASE + off] = (size, mn, bs, v)
        off += size
    return ins


def imm_of(v):
    for k in ("i32", "i20", "i8"):
        if k in v:
            return v[k]
    return None


def scan(ins):
    """返回 (anchors, hits)"""
    anchors = {}     # pc -> (reg, imm)
    for pc, (size, mn, bs, v) in ins.items():
        if mn.startswith("ldi:32"):
            imm = v.get("i32")
            if imm is not None and 0x6FFFFF00 <= imm <= 0x70010000:
                anchors[pc] = (v.get("ri"), imm)

    pcs = sorted(ins)
    nxt = {}
    for i, pc in enumerate(pcs):
        nxt[pc] = pcs[i + 1] if i + 1 < len(pcs) else None

    hits = []        # (pc, addr, dir, size, mn, anchor)
    for pc, (reg, imm) in anchors.items():
        # 寄存器 -> 已知常量（仅本函数内的少量传播）
        const = {reg: imm}
        p = pc
        steps = 0
        while p is not None and steps < 400:
            if p != pc and p in anchors:
                break
            if p not in ins:
                break
            size, mn, bs, v = ins[p]
            steps += 1
            m = mn.split(":")[0]

            # --- 传播 ---
            if m == "mov" and "ri" in v and "rj" in v:
                src, dst = v["rj"], v["ri"]
                if src in const:
                    const[dst] = const[src]
                elif dst in const:
                    const.pop(dst, None)
            elif m in ("add", "add2", "addc") and "i8" in v and "ri" in v:
                dst = v["ri"]
                iv = v["i8"]
                if iv >= 0x80:
                    iv -= 0x100
                if dst in const:
                    const[dst] = (const[dst] + iv) & M32
            elif m.startswith("ldi") and "ri" in v:
                dst = v["ri"]
                im = imm_of(v)
                if im is not None and 0x6FFFFF00 <= im <= 0x70010000:
                    const[dst] = im
                else:
                    const.pop(dst, None)

            # --- 访问 ---
            if m in ("ld", "lduh", "ldub", "st", "sth", "stb"):
                addr = None
                if bs in LD_DISP or bs in ST_DISP:
                    # @(disp, r14)
                    if 14 in const and bs in DISP:
                        d = sx(v[DISP[bs]], 8) * SCALE_D[bs]
                        addr = (const[14] + d) & M32
                elif bs in LD_IDX or bs in ST_IDX:
                    idx = v.get("rj")
                    if idx in const:
                        addr = const[idx] & M32
                if addr is not None and 0x70000000 <= addr <= 0x7000FFFF:
                    direction = "r" if m.startswith("ld") else "w"
                    sz = {"ld": 4, "lduh": 2, "ldub": 1,
                          "st": 4, "sth": 2, "stb": 1}[m]
                    hits.append((p, addr, direction, sz, mn, pc, imm))
            if m in RETS:
                break
            p = nxt.get(p)
    return anchors, hits


def main():
    rom = load()
    sys.stderr.write("decoding...\n")
    ins = decode_all(rom)
    sys.stderr.write("decoded %d instructions\n" % len(ins))
    anchors, hits = scan(ins)
    sys.stderr.write("anchors=%d hits=%d\n" % (len(anchors), len(hits)))

    print("== anchors: ldi:32 0x7000xxxx ==")
    for pc in sorted(anchors):
        reg, imm = anchors[pc]
        print("  %08X  r%-2d = 0x%08X" % (pc, reg, imm))

    print("\n== hits by offset ==")
    by = {}
    for h in hits:
        by.setdefault(h[1] - 0x70000000, []).append(h)
    for off in sorted(by):
        print("  +0x%02X (%d 处)" % (off, len(by[off])))
        for (pc, addr, d, sz, mn, apc, aimm) in sorted(by[off]):
            print("     %08X  %s%d  %-6s  (锚点 %08X base=0x%08X)"
                  % (pc, d, sz, mn, apc, aimm))

    print("\n== hits sorted by pc ==")
    for (pc, addr, d, sz, mn, apc, aimm) in sorted(hits):
        print("  %08X  %s%d  0x%08X  +0x%02X  %-6s" % (pc, d, sz, addr,
                                                       addr - 0x70000000, mn))


if __name__ == "__main__":
    main()
