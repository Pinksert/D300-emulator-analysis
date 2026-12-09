#!/usr/bin/env python3
"""setflg_sites.py —— 全镜像扫 `int #0x40`，把每个 set_flg 调用点的参数读出来。

用法：
    python3 tools/setflg_sites.py              # 全部调用点
    python3 tools/setflg_sites.py --flag 5     # 只看 flag 5
    python3 tools/setflg_sites.py --bits       # 附带"每个 (flag,bits) 有几个点"

为什么需要它：`isr_map.py` 只能看**向量处理程序**（从向量表入口线性走到 `int #0x40`）。
但 flag 的位还有另一大类来源 —— **任务代码直接调 set_flg**（例如 §55.3 里任务 3
等的 bits 0/1/8/10/12/15，六个串口 ISR 一个都不给）。那些调用点没有入口表，
只能全镜像扫。

做法：找出所有 `1f 40`（`int #0x40`）的位置，然后从它前面 2..16 字节的每个偏移
试着线性反汇编，取"恰好落在 int 上、中间没有 ?? "的那条链，读出链里最后一次写
r4 / r5 / r12 的立即数。r12=0xD0 是 sys_set_flg 的服务号。

局限（写在输出里）：参数不是立即数（寄存器算出）的调用点只能标 `?`；
反汇编链有歧义时会给出多个候选（`+N` 表示从第 N 字节前开始的那条链）。
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(os.path.dirname(ROOT), "emu"))

from fr_emu import TABLE          # noqa: E402

FW = os.path.join(os.path.dirname(ROOT), "data", "B3000111.bin")
BASE = 0x40000
SVC_SET_FLG = 0xD0
TBR = 0xEFC00          # 向量表（§42.1）：槽 = TBR + (255-vec)*4


def decode_chain(data, start, stop, limit=40):
    """从 start 线性解码到 stop；成功返回 [(addr, mn, v)]，失败返回 None"""
    out, off = [], start
    for _ in range(limit):
        if off == stop:
            return out
        if off > stop:
            return None
        ins = TABLE.decode(data, off)
        if ins is None:
            return None
        mn, _bs, v, size, _w = ins
        if off + size > stop:
            return None
        out.append((BASE + off, mn, v))
        off += size
    return None


def scan_site(data, off, back=16):
    """返回 [(start_delta, flag, bits, svc)]，按链长从长到短"""
    res = []
    for d in range(2, back + 1):
        if off - d < 0:
            continue
        chain = decode_chain(data, off - d, off)
        if chain is None:
            continue
        r4 = r5 = r12 = None
        for _addr, mn, v in chain:
            if mn.startswith("ldi") and "ri" in v:
                imm = v.get("i8", v.get("i20", v.get("i32")))
                if imm is None:
                    continue
                if v["ri"] == 4:
                    r4 = imm
                elif v["ri"] == 5:
                    r5 = imm
                elif v["ri"] == 12:
                    r12 = imm & 0xFF
            elif mn == "mov" and "ri" in v and v["ri"] in (4, 5, 12):
                # mov rj, ri：源不是立即数，记为未知
                if v["ri"] == 4:
                    r4 = None
                elif v["ri"] == 5:
                    r5 = None
        res.append((d, r4, r5, r12))
    return res


def vector_handlers(data):
    """-> [(vec, handler)]，按 handler 地址排序（用于把调用点归到向量）"""
    out = []
    for vec in range(256):
        ea = TBR + (255 - vec) * 4
        o = ea - BASE
        if o < 0 or o + 4 > len(data):
            continue
        h = int.from_bytes(data[o:o + 4], "big")
        if h:
            out.append((vec, h))
    out.sort(key=lambda t: t[1])
    return out


def owner_of(handlers, addr):
    best = None
    for vec, h in handlers:
        if h <= addr and (best is None or h > best[1]):
            best = (vec, h)
    return best


def main(argv):
    map_vec = "--map-vec" in argv
    only = None
    if "--flag" in argv:
        only = int(argv[argv.index("--flag") + 1], 0)
    summary = "--bits" in argv
    data = open(FW, "rb").read()

    sites = []
    i = 0
    while True:
        j = data.find(b"\x1f\x40", i)
        if j < 0:
            break
        sites.append(j)
        i = j + 1

    rows = []
    for off in sites:
        cands = scan_site(data, off)
        # 取最长的那条链（最可信），同长度取第一个
        if not cands:
            rows.append((BASE + off, None, None, None, 0))
            continue
        d, r4, r5, r12 = max(cands, key=lambda t: t[0])
        if r12 is not None and r12 != SVC_SET_FLG:
            continue                      # 不是 set_flg
        rows.append((BASE + off, r4, r5, r12, d))

    if only is not None:
        rows = [r for r in rows if r[1] == only]

    print("int #0x40 共 %d 处；其中判为 set_flg 的 %d 处%s"
          % (len(sites), len(rows),
             ("（已过滤 flag=%d）" % only) if only is not None else ""))
    print("%-10s %-6s %-10s %-5s %s" % ("调用点", "flag", "bits", "svc", "回溯字节"))
    for addr, r4, r5, r12, d in rows:
        print("0x%06X   %-6s %-10s %-5s %d"
              % (addr,
                 "-" if r4 is None else str(r4),
                 "-" if r5 is None else "0x%X" % r5,
                 "-" if r12 is None else "0x%02X" % r12, d))

    if map_vec:
        print()
        print("== 每个调用点归属的向量（按处理程序地址就近）==")
        handlers = vector_handlers(data)
        for addr, r4, r5, _r, _d in rows:
            o = owner_of(handlers, addr)
            print("0x%06X flag=%-4s bits=%-8s %s"
                  % (addr, "-" if r4 is None else r4,
                     "-" if r5 is None else "0x%X" % r5,
                     ("vec 0x%02X (handler 0x%06X)" % o) if o else "?"))

    if summary:
        print()
        print("== 按 (flag, bits) 聚合 ==")
        agg = {}
        for _a, r4, r5, _r, _d in rows:
            agg[(r4, r5)] = agg.get((r4, r5), 0) + 1
        for (r4, r5), n in sorted(agg.items(), key=lambda kv: (kv[0][0] is None,
                                                              kv[0][0] or 0)):
            print("  flag=%-4s bits=%-10s %d 处"
                  % ("?" if r4 is None else r4,
                     "?" if r5 is None else "0x%X" % r5, n))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
