#!/usr/bin/env python3
"""解出 REALOS 的系统调用派发表：svc 号 -> handler 地址。

表在哪、怎么索引（两条独立证据对出来的，见 docs/realos-dispatch.md §32.1）：

  * 基准地址 0x40660（入口代码 `ldi:32 #0x40660, r13` 给的）
  * 表项是 **16 位有符号偏移**，目标 = 0x40660 + 偏移
  * 索引 = 2 * svc，而 svc 是 **32 位负数**（0xFFFFFF56 = twai_flg），
    所以表项落在基准**之前**：svc 0xFFFFFFxx -> 地址 0x40660 - 2*(0x100 - x)

  自证：svc 0x56 -> 0x40660 + 2*0xFFFFFF56 = 0x4050C，那里的半字是 0x158A，
  0x40660 + 0x158A = 0x41BEA；而 trace 里 `call r12` 的目标实测就是 0x41BEA。

用法：
    python3 tools/svc_table.py ../data/B3000111.bin
    python3 tools/svc_table.py ../data/B3000111.bin --svc 0x56 0xD2 0xD0

名字来自 data/realos-systemcalls.properties（`0xffffff56=sys_twai_flg(...)`）。
"""
import argparse
import os

FW_BASE = 0x40000
TABLE_BASE = 0x40660
PROPS = os.path.join(os.path.dirname(__file__), "..", "..", "data",
                     "realos-systemcalls.properties")


def load_names():
    names = {}
    if not os.path.exists(PROPS):
        return names
    for ln in open(PROPS, encoding="utf-8"):
        ln = ln.strip()
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        try:
            num = int(k, 16) & 0xFFFFFFFF
        except ValueError:
            continue
        names[num & 0xFF] = v.split("(")[0].strip()
    return names


def entry(data, svc32):
    """svc32 是 32 位值（0xFFFFFFxx）。返回 (表项地址, handler 地址)。"""
    addr = (TABLE_BASE + 2 * svc32) & 0xFFFFFFFF
    off = addr - FW_BASE
    if off < 0 or off + 2 > len(data):
        return addr, None
    disp = int.from_bytes(data[off:off + 2], "big", signed=True)
    return addr, (TABLE_BASE + disp) & 0xFFFFFFFF


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("firmware")
    ap.add_argument("--svc", nargs="*", type=lambda s: int(s, 0),
                    help="只看这几个 svc（低字节，如 0x56）")
    args = ap.parse_args()

    data = open(args.firmware, "rb").read()
    names = load_names()
    want = [s & 0xFFFFFFFF for s in args.svc] if args.svc else sorted(names)

    print("%-14s %-6s %-9s %s" % ("name", "svc", "表项", "handler"))
    for svc in want:
        svc32 = svc if svc > 0xFF else (0xFFFFFF00 | svc)
        addr, tgt = entry(data, svc32)
        nm = names.get(svc & 0xFF, "?")
        print("%-14s 0x%02X  %06X   %s"
              % (nm, svc & 0xFF, addr, "%08X" % tgt if tgt else "越界"))

    # 共用 handler 的 svc（同一段代码服务多个服务号）
    if not args.svc:
        rev = {}
        for svc in want:
            _, tgt = entry(data, 0xFFFFFF00 | svc)
            if tgt:
                rev.setdefault(tgt, []).append(names.get(svc, "?"))
        shared = {t: n for t, n in rev.items() if len(n) > 1}
        if shared:
            print()
            print("多个 svc 共用同一个 handler：")
            for t, n in sorted(shared.items()):
                print("  %08X  <- %s" % (t, ", ".join(n)))


if __name__ == "__main__":
    main()
