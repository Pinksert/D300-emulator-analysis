import struct, sys, collections
from pathlib import Path
root = Path(__file__).resolve().parents[4]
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

callers = collections.defaultdict(list)
for i, (pc, mn, v) in enumerate(ins):
    w = struct.unpack_from(">H", d, pc - B)[0]
    if (w & 0xF000) == 0xD000:
        dd = w & 0xFFF; dd -= 0x1000 if dd & 0x800 else 0
        t = pc + 2 + dd * 2
        if B <= t < B + len(d):
            callers[t].append(pc)
    elif (w & 0xFFF0) == 0x9F80 and v.get("ri") is not None and i + 1 < len(ins) \
            and ins[i + 1][1] in ("call", "call:d"):
        callers[v["i32"]].append(ins[i + 1][0])

for t in (0x16F354, 0x170F3E, 0x170DB0, 0x170E3E, 0x16F488, 0x172BEA):
    print("0x%06X callers=%s" % (t, ["0x%06X" % s for s in callers.get(t, [])]))

# 0x16F020 帧字段：列出访问 GP 目的块偏移（r8=GP, +0x5C 基址）
by = {x[0]: i for i, x in enumerate(ins)}
i = by[0x16F020]
for pc, mn, v in ins[i:i + 60]:
    if mn.startswith("st") or mn.startswith("ld"):
        print("0x%06X" % pc, mn, v)
