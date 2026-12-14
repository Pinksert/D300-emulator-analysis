# -*- coding: utf-8 -*-
"""exp_7000_scan2.py —— 全镜像扫 0x7000_0000..0x7000_FFFF 的访问面（只读）。

v2 相对 v1 的修正（都是真 bug）：
  * `add #imm, Ri` 的立即数字段是 **u4**（fr_emu.py:451），v1 找 i8 所以整条
    `mov r8,r0 / add #0xA,r0` 链没跟上 —— 位引擎的访问全丢了。
  * 位 RMW（bandl/borl/beorl/bandh/borh/beorh/btstl/btsth）是 **[Ri] 的字节读写**
    （fr_emu.py:534-556），不是寄存器操作。0x7000 的位串行全靠它们。
  * mov 的方向：ri 是目的（fr_emu.py:433）。

输出：
  1) 锚点（ldi:32 0x7000xxxx）
  2) 按偏移分组
  3) 按 PC 排序
"""

import os
import pickle
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(_ROOT, "emu"))
from fr_emu import sx

M32 = 0xFFFFFFFF
PKL = os.path.join(_ROOT, "emu", "probe", "_exp7000_ins.pkl")

SCALE_D = {0x2000: 4, 0x4000: 2, 0x6000: 1,
           0x3000: 4, 0x5000: 2, 0x7000: 1}
DISP = {0x2000: "disp10", 0x4000: "disp9", 0x6000: "disp8",
        0x3000: "disp10", 0x5000: "disp9", 0x7000: "disp8"}
LD_IDX = {0x0000: 4, 0x0100: 2, 0x0200: 1, 0x0400: 4, 0x0500: 2, 0x0600: 1}
ST_IDX = {0x1000: 4, 0x1100: 2, 0x1200: 1, 0x1400: 4, 0x1500: 2, 0x1600: 1}
LD_DISP = {0x2000: 4, 0x4000: 2, 0x6000: 1}
ST_DISP = {0x3000: 4, 0x5000: 2, 0x7000: 1}
RMW = {"bandl", "borl", "beorl", "bandh", "borh", "beorh", "btstl", "btsth"}
RETS = {"ret", "ret:d", "jmp", "jmp:d"}


def imm_of(v):
    for k in ("i32", "i20", "i8"):
        if k in v:
            return v[k]
    return None


def load():
    if os.path.exists(PKL):
        with open(PKL, "rb") as f:
            return pickle.load(f)
    raise SystemExit("先跑 exp_7000_scan.py 生成 pkl")


def scan(ins):
    anchors = {}
    for pc, (size, mn, bs, v) in ins.items():
        if mn.startswith("ldi:32"):
            imm = v.get("i32")
            if imm is not None and 0x6FFFFF00 <= imm <= 0x70010000:
                anchors[pc] = (v.get("ri"), imm)

    pcs = sorted(ins)
    nxt = {pc: pcs[i + 1] for i, pc in enumerate(pcs[:-1])}

    hits = []
    for pc, (reg, imm) in anchors.items():
        const = {reg: imm}
        p = pc
        steps = 0
        while p is not None and steps < 500:
            if p != pc and p in anchors:
                break
            if p not in ins:
                break
            size, mn, bs, v = ins[p]
            steps += 1
            m = mn.split(":")[0]

            # ---------- 常量传播 ----------
            if m == "mov" and bs == 0x8B00 and "ri" in v and "rj" in v:
                src, dst = v["rj"], v["ri"]
                if src in const:
                    const[dst] = const[src]
                else:
                    const.pop(dst, None)
            elif m == "add" and "ri" in v:
                dst = v["ri"]
                if "rj" in v:
                    src = v["rj"]
                    if dst in const and src in const:
                        const[dst] = (const[dst] + const[src]) & M32
                    else:
                        const.pop(dst, None)
                elif "u4" in v:
                    if dst in const:
                        const[dst] = (const[dst] + v["u4"]) & M32
                else:
                    const.pop(dst, None)
            elif m == "add2" and "ri" in v:
                dst = v["ri"]
                if dst in const:
                    const[dst] = (const[dst] + ((v.get("m4", 0) - 16) & M32)) & M32
            elif m.startswith("ldi") and "ri" in v:
                dst = v["ri"]
                im = imm_of(v)
                if im is not None and 0x6FFFFF00 <= im <= 0x70010000:
                    const[dst] = im
                else:
                    const.pop(dst, None)

            # ---------- 访问 ----------
            addr = None
            kind = None
            sz = 0
            if m in ("ld", "lduh", "ldub", "st", "sth", "stb"):
                if bs in DISP and 14 in const:
                    addr = (const[14] + sx(v[DISP[bs]], 8) * SCALE_D[bs]) & M32
                elif bs in LD_IDX or bs in ST_IDX:
                    idx = v.get("rj")
                    if idx in const:
                        addr = const[idx] & M32
                kind = "r" if m.startswith("ld") else "w"
                sz = {"ld": 4, "lduh": 2, "ldub": 1,
                      "st": 4, "sth": 2, "stb": 1}[m]
            elif m in RMW:
                ri = v.get("ri")
                if ri in const:
                    addr = const[ri] & M32
                kind = "t" if m.startswith("btst") else "m"
                sz = 1

            if addr is not None and 0x70000000 <= addr <= 0x7000FFFF:
                hits.append((p, addr, kind, sz, mn, pc, imm))
            if m in RETS:
                break
            p = nxt.get(p)
    return anchors, hits


def main():
    ins = load()
    anchors, hits = scan(ins)
    sys.stderr.write("anchors=%d hits=%d\n" % (len(anchors), len(hits)))

    print("== anchors: ldi:32 落在 0x7000_0000..0x7000_FFFF ==")
    for pc in sorted(anchors):
        reg, imm = anchors[pc]
        print("  %08X  r%-2d = 0x%08X" % (pc, reg, imm))

    by = {}
    for h in hits:
        by.setdefault(h[1] - 0x70000000, []).append(h)

    print("\n== hits by offset (%d 个偏移, %d 处) ==" % (len(by), len(hits)))
    for off in sorted(by):
        print("  +0x%02X  %d 处" % (off, len(by[off])))
        for (pc, addr, k, sz, mn, apc, aimm) in sorted(by[off]):
            print("      %08X  %s  %-6s  (锚点 %08X base=0x%08X)"
                  % (pc, k, mn, apc, aimm))

    print("\n== hits sorted by pc ==")
    for (pc, addr, k, sz, mn, apc, aimm) in sorted(hits):
        print("  %08X  %s  0x%08X  +0x%02X  %-6s" % (pc, k, addr,
                                                    addr - 0x70000000, mn))


if __name__ == "__main__":
    main()
