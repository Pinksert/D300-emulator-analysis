import struct
from pathlib import Path
root = Path(__file__).resolve().parents[4]
sys_path = root / "emu"
import sys
sys.path.insert(0, str(sys_path))
from fr_emu import TABLE

d = (root / "data/B3000112.bin").read_bytes()
B = 0x40000
ins, off = [], 0
while off < len(d) - 2:
    ins_ = TABLE.decode(d, off)
    if ins_ is None:
        off += 2; continue
    mn, _b, vals, size, _w = ins_
    ins.append((B + off, mn, dict(vals)))
    off += size

TARGETS = {0x9F58D87C: "IPC_RX_BUF", 0x9F58DA86: "IPC_KEY86", 0x9F58DA85: "IPC_KEY85"}
for i, (pc, mn, v) in enumerate(ins):
    if mn == "ldi:32" and v.get("i32") in TARGETS:
        nxt = ins[i + 1] if i + 1 < len(ins) else None
        print("0x%06X" % pc, TARGETS[v["i32"]], "next=", nxt[1] if nxt else None,
              nxt[2] if nxt else None)

# vec 0x1B handler
TBR = 0xEFC00
ea = TBR + (255 - 0x1B) * 4
t = struct.unpack_from(">I", d, ea - B)[0]
print("vec 0x1B -> 0x%06X" % t)
