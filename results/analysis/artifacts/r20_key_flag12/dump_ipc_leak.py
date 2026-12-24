import struct
from pathlib import Path
root = Path(__file__).resolve().parents[4]
import sys
sys.path.insert(0, str(root / "emu"))
from fr_emu import TABLE

d = (root / "data/B3000112.bin").read_bytes()
B = 0x40000
ins, off = [], 0
while off < len(d) - 2:
    x = TABLE.decode(d, off)
    if x is None:
        off += 2; continue
    mn, _b, vals, size, _w = x
    ins.append((B + off, mn, dict(vals)))
    off += size

TARGETS = {0x16F2F2, 0x16F020, 0x1641C4, 0x16BDA8, 0x167EC0, 0x1646A8,
           0x1641F2, 0x16426A, 0x164316}
leaks = []
for i, (pc, mn, v) in enumerate(ins):
    w = struct.unpack_from(">H", d, pc - B)[0]
    t = None
    if (w & 0xF000) == 0xD000:
        dd = w & 0xFFF; dd -= 0x1000 if dd & 0x800 else 0
        t = pc + 2 + dd * 2
    elif (w & 0xFFF0) == 0x9F80 and v.get("ri") is not None and i + 1 < len(ins) \
            and ins[i + 1][1] in ("call", "call:d"):
        t = v["i32"]; pc = ins[i + 1][0]
    if t in TARGETS and 0x12E000 <= pc < 0x130000:
        leaks.append((pc, t))
print("IPC 0x12E/0x12F -> GP 路径泄漏:", leaks)

# 0x12FDB4 反汇编前 20 条
by = {x[0]: i for i, x in enumerate(ins)}
i = by[0x12FDB4]
for pc, mn, v in ins[i:i + 24]:
    print("0x%06X" % pc, mn, v)
