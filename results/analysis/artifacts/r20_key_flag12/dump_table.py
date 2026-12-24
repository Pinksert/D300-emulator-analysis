import struct
from pathlib import Path
root = Path(__file__).resolve().parents[4]
d = (root / "data/B3000112.bin").read_bytes()
B = 0x40000
for a in range(0x1CA028, 0x1CA0B8, 8):
    c0, c1, h = struct.unpack_from(">HHI", d, a - B)
    print(hex(a), hex(c0), hex(c1), hex(h))
