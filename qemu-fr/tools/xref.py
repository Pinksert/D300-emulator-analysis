#!/usr/bin/env python3
"""
xref.py —— 固件静态交叉引用（只读，不跑模拟器）

为什么要有它：这一轮反复卡在"这段代码由谁调进来"（§68 的 0x150D1A 就没人知道谁调）。
反汇编一条条看太慢，而且 FR 的 `ldi:32 #imm, r12 / call r12` 是编译器固定套路，
可以静态扫出来。

能做的三件事：
  1. call 图：`ldi:32 #T, r12` 紧跟 `call r12` / `call:d r12` → caller(函数入口) -> T
  2. 常数引用：任何 `ldi:32 #imm` 的 imm 落进 ROM 区间 → 谁引用了这个地址
  3. 反查：`--callers ADDR` / `--callees ADDR` / `--refs IMM`

函数入口的判定是**启发式**：从 call 目标出发，按"向上找最近的 `st r8` 或
`stm1 {...}` 开头"来找，只用于分组显示，不作为严格结论。

用法：
  python3 tools/xref.py --callers 0x150D1A
  python3 tools/xref.py --callees 0x126454
  python3 tools/xref.py --refs 0x9F59030C
  python3 tools/xref.py --top 20          # 被调用次数排行
"""

import argparse
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "..", "data")

# B 段：base 0x40000，7MB；A 段：base 0x80000（界面数据不在 A）
IMAGES = [
    ("B3000111.bin", 0x00040000, os.path.join(DATA, "B3000111.bin")),
]


class Image:
    def __init__(self, name, base, blob):
        self.name = name
        self.base = base
        self.blob = blob
        self.end = base + len(blob)

    def u16(self, addr):
        off = addr - self.base
        return struct.unpack_from(">H", self.blob, off)[0]

    def u32(self, addr):
        off = addr - self.base
        return struct.unpack_from(">I", self.blob, off)[0]

    def has(self, addr):
        return self.base <= addr < self.end - 4


def load_images():
    imgs = []
    for name, base, path in IMAGES:
        if not os.path.exists(path):
            sys.stderr.write("missing: %s\n" % path)
            continue
        with open(path, "rb") as f:
            imgs.append(Image(name, base, f.read()))
    return imgs


def scan(img):
    """返回 (calls, refs)

    calls: list of (caller_pc, target)   直接 call 的目标
    refs:  list of (pc, imm)            ldi:32 的常数（含 call 目标）
    """
    calls = []
    refs = []
    blob = img.blob
    n = len(blob)
    for off in range(0, n - 8, 2):
        w = struct.unpack_from(">H", blob, off)[0]
        # ldi:32 #imm, rN  →  0x9F80 | N
        if (w & 0xFFF0) != 0x9F80:
            continue
        reg = w & 0xF
        imm = struct.unpack_from(">I", blob, off + 2)[0]
        pc = img.base + off
        refs.append((pc, imm))
        nxt = struct.unpack_from(">H", blob, off + 6)[0]
        # call rN = 0x9710|N ; call:d rN = 0x9F10|N
        if nxt == (0x9710 | reg) or nxt == (0x9F10 | reg):
            calls.append((pc, imm))
        continue

    for off in range(0, n - 2, 2):
        w = struct.unpack_from(">H", blob, off)[0]
        pc = img.base + off
        # 防误码：如果这个"指令"落在前一条 ldi 的立即数里，就别当指令
        # （反例：0x138688 是 0x138684 那条 ldi:32 的第 4 个立即数字节，
        #  却被线性扫描当成 `call 0x13845E` —— 一条假边，害得整条链判错。）
        bad = False
        for back, span in ((2, 6), (4, 6), (2, 4)):
            if off - back < 0:
                continue
            wb = struct.unpack_from(">H", blob, off - back)[0]
            if span == 6 and (wb & 0xFFF0) == 0x9F80:
                bad = True
            if span == 4 and (wb & 0xFFC0) == 0x9B40:
                bad = True
        if bad:
            continue
        # 直接位移 call（0xDxxx）：target = pc + 2 + sxt12(w) * 2
        if (w & 0xF000) == 0xD000:
            d = w & 0x0FFF
            if d & 0x800:
                d -= 0x1000
            t = pc + 2 + d * 2
            if img.base <= t < img.end:
                calls.append((pc, t))
            continue
        # 间接 jmp rN（0x9700|N）/ jmp:d（0x9F00|N）：当作尾调用边
        if (w & 0xFFF0) == 0x9700:
            reg = w & 0xF
            for back in (2, 4, 6, 8):
                if off - back < 0:
                    break
                wb = struct.unpack_from(">H", blob, off - back)[0]
                if (wb & 0xFFF0) == 0x9F80 and (wb & 0xF) == reg:
                    imm = struct.unpack_from(">I", blob, off - back + 2)[0]
                    if img.base <= imm < img.end:
                        calls.append((pc, imm))
                    break
    return calls, refs


_STARTS = None


def find_func_start(img, addr):
    """pc 属于哪个函数：取"不大于 pc 的最近一个 call 目标"。

    这个判据比"向上找 st r8"可靠得多 —— 反例：0x154130 是个 0x44 字节的小函数
    （`ret:d` 在 0x154174），而 0x154296 属于后面那个 `enter #164` 的大函数。
    按"向上找 st r8"会把两者混成一个。call 目标是编译器给出的真函数边界。
    """
    global _STARTS
    if _STARTS is None:
        _STARTS = sorted(set(t for _, t in _ALL_CALLS))
    import bisect
    i = bisect.bisect_right(_STARTS, addr) - 1
    if i < 0:
        return addr
    return _STARTS[i]


def build(imgs):
    global _ALL_CALLS
    calls = []
    refs = []
    for img in imgs:
        c, r = scan(img)
        calls += c
        refs += r
    _ALL_CALLS = calls
    return calls, refs


def img_of(imgs, addr):
    for img in imgs:
        if img.has(addr):
            return img
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--callers", type=lambda s: int(s, 0), help="谁 call 了这个地址")
    ap.add_argument("--callees", type=lambda s: int(s, 0), help="这个函数 call 了谁")
    ap.add_argument("--refs", type=lambda s: int(s, 0), help="谁 ldi:32 引用了这个常数")
    ap.add_argument("--top", type=int, default=0, help="被 call 次数最多的目标")
    ap.add_argument("--depth", type=int, default=2, help="--callers 向上追几层函数")
    args = ap.parse_args()

    imgs = load_images()
    if not imgs:
        sys.exit(1)
    calls, refs = build(imgs)

    if args.top:
        from collections import Counter
        c = Counter(t for _, t in calls)
        for t, k in c.most_common(args.top):
            img = img_of(imgs, t)
            fn = find_func_start(img, t) if img else t
            print("%5d  target=0x%08X  func=0x%08X%s" %
                  (k, t, fn, "" if fn == t else "  <目标在函数中部>"))
        return

    if args.callers is not None:
        target = args.callers
        seen = set()
        frontier = [target]
        for depth in range(args.depth):
            nxt = []
            for t in frontier:
                sites = [(pc, fn) for pc, tt in calls if tt == t
                         for fn in (find_func_start(img_of(imgs, pc), pc),)]
                if not sites:
                    print("depth %d: 0x%08X 没有静态 call 调用者" % (depth, t))
                    continue
                print("depth %d: 0x%08X 的调用者" % (depth, t))
                for pc, fn in sorted(sites):
                    if fn in seen:
                        continue
                    seen.add(fn)
                    print("    site=0x%08X  func=0x%08X" % (pc, fn))
                    nxt.append(fn)
            frontier = nxt
        return

    if args.callees is not None:
        fn = find_func_start(img_of(imgs, args.callees), args.callees)
        lo, hi = fn, fn + 0x2000
        outs = sorted(set(t for pc, t in calls if lo <= pc < hi))
        print("function 0x%08X (from 0x%08X) calls:" % (fn, args.callees))
        for t in outs:
            print("    0x%08X" % t)
        if not outs:
            print("    (none in 0x%X window)" % (hi - lo))
        return

    if args.refs is not None:
        hits = [(pc, imm) for pc, imm in refs if imm == args.refs]
        print("0x%08X referenced %d time(s)" % (args.refs, len(hits)))
        for pc, _ in hits:
            img = img_of(imgs, pc)
            fn = find_func_start(img, pc)
            print("    pc=0x%08X  func=0x%08X" % (pc, fn))
        return

    ap.print_help()


if __name__ == "__main__":
    main()
