#!/usr/bin/env python3
"""wait_map.py —— 从一次 dumpmem 里读出"谁在等哪个标志"（docs §51）。

用法：
    python3 tools/wait_map.py <dumpmem 日志>     # 例：/tmp/wm.log
    python3 tools/wait_map.py --tcb <日志>       # 顺带把 28 条 TCB 全列出来

需要日志里有 `FR: 转储 0xADDR +LEN` 段（fr-cpu.dumpmem-* 产出），且覆盖：
    0x68000000 起 0xC00（TCB 区 + 全部 flag 等待队列哨兵）

结构（本轮从镜像里读出来的，不是猜的）：
    flag 表   0x551B0: u16 count=0x11, u16 stride=0x10
              每项 0x551B4 + (id-1)*0x10: +0 等待队列哨兵指针
                                          +4 高半字 = id
                                          +8 低半字 = 当前标志位
    队列节点  TCB 本身：+0 next / +4 prev（哨兵为空时自指）
    任务表   0x54BFC: u16 count, u16 stride；每项 +0 TCB, +4 id<<16|prio, +16 entry
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FW = os.path.join(HERE, "..", "..", "data", "B3000111.bin")
BASE = 0x40000

FLAG_TAB = 0x551B0
TASK_TAB = 0x54BFC


def rom():
    return open(FW, "rb").read()


def u16(d, addr):
    o = addr - BASE
    return int.from_bytes(d[o:o + 2], "big")


def u32(d, addr):
    o = addr - BASE
    return int.from_bytes(d[o:o + 4], "big")


def flags_desc(d):
    n = u16(d, FLAG_TAB)
    stride = u16(d, FLAG_TAB + 2)
    out = []
    for i in range(n):
        e = FLAG_TAB + 4 + i * stride
        out.append({
            "id": u32(d, e + 4) >> 16,
            "queue": u32(d, e + 0),
            "flags": u32(d, e + 8) & 0xFFFF,
            "entry": e,
        })
    return out


def tasks_desc(d):
    n = u16(d, TASK_TAB)
    stride = u16(d, TASK_TAB + 2)
    out = []
    for i in range(n):
        e = TASK_TAB + 4 + i * stride
        w = u32(d, e + 4)
        out.append({
            "id": w >> 16,
            "prio": w & 0xFFFF,
            "tcb": u32(d, e + 0),
            "entry": u32(d, e + 16),
        })
    return out


def parse_dump(path):
    """把 `  +0XX 68 00 ...` 行拼回一段内存，返回 (base, bytearray)。"""
    base = None
    buf = bytearray()
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = re.match(r"^FR: 转储 0x([0-9a-fA-F]+) \+(\d+)", ln)
            if m:
                base = int(m.group(1), 16)
                buf = bytearray(int(m.group(2)))
                continue
            m = re.match(r"^\s+\+([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]{2}\s*)+)$",
                         ln)
            if not m or base is None:
                continue
            off = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            if off + len(raw) <= len(buf):
                buf[off:off + len(raw)] = raw
    return base, buf


class Mem:
    def __init__(self, base, buf):
        self.base = base
        self.buf = buf

    def has(self, addr, size=4):
        return self.base <= addr and addr + size <= self.base + len(self.buf)

    def u32(self, addr):
        if not self.has(addr):
            return None
        o = addr - self.base
        return int.from_bytes(self.buf[o:o + 4], "big")


def main(argv):
    show_tcb = "--tcb" in argv
    args = [a for a in argv if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2
    base, buf = parse_dump(args[0])
    if base is None or not buf:
        print("没有找到 dumpmem 段", file=sys.stderr)
        return 1
    mem = Mem(base, buf)
    d = rom()

    tdesc = tasks_desc(d)
    by_tcb = {t["tcb"]: t for t in tdesc}

    def who(addr):
        t = by_tcb.get(addr)
        return ("任务 %d（prio %d）" % (t["id"], t["prio"])) if t else "0x%08X" % addr

    print("转储基址 0x%08X，%d 字节" % (base, len(buf)))
    print()
    print("== 标志位与等待队列 ==")
    waiting = {}
    for f in flags_desc(d):
        q = f["queue"]
        head = mem.u32(q)
        # 标志字在**RAM**（哨兵 +8），ROM 那一项只存队列指针（§51.7 的更正）
        cur = mem.u32(q + 8)
        cur = f["flags"] if cur is None else (cur & 0xFFFF)
        if head is None:
            print("  flag %-3d 队列 0x%08X  当前 0x%04X  （不在转储范围内）"
                  % (f["id"], q, cur))
            continue
        empty = (head == q)
        print("  flag %-3d 队列 0x%08X  当前 0x%04X  %s"
              % (f["id"], q, cur, "空" if empty else "有等待者"))
        node, seen = head, set()
        while node is not None and node != q and node not in seen and len(seen) < 32:
            seen.add(node)
            st = mem.u32(node + 8)
            # 等待的模式字：wai_flg 在 0x41C58 用 `st #20` 存到 TCB+0x14
            pat = mem.u32(node + 0x14)
            print("        等待者 %-22s TCB+8=0x%08X 等 0x%08X"
                  % (who(node), st if st is not None else 0,
                     pat if pat is not None else 0))
            waiting.setdefault(node, []).append(f["id"])
            node = mem.u32(node)
        if node not in (q, None):
            print("        ⚠ 链没回到哨兵（最后一个 0x%08X）" % (node or 0))

    print()
    print("== 有等待的任务 ==")
    if not waiting:
        print("  （无）")
    for tcb, fl in sorted(waiting.items(), key=lambda kv: kv[0]):
        print("  %-22s 等 flag %s" % (who(tcb), ", ".join(str(x) for x in fl)))

    if show_tcb:
        print()
        print("== TCB 全表 ==")
        for t in sorted(tdesc, key=lambda x: x["id"]):
            st = mem.u32(t["tcb"] + 8)
            nxt = mem.u32(t["tcb"])
            print("  id=%-2d prio=%-2d TCB=0x%08X entry=0x%06X +8=0x%08X next=0x%08X"
                  % (t["id"], t["prio"], t["tcb"], t["entry"],
                     st if st is not None else 0, nxt or 0))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
