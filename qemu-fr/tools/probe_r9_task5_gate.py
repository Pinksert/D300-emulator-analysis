#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r9_task5_gate.py — R9 静态：Task5 正常完成门 0x3FF98 bit0 -> 0x3FF99 bit7 -> set_flg(3)。

掩码规则（emu/fr_emu.py）：btstl/borh 立即数 u4 为掩码：btstl mask=u4，btsth/borh mask=(u4<<4)&0xFF。
断言均为可失败事实；纯静态，不需要 QEMU。
产物：results/analysis/artifacts/r9_gate/r9_task5_gate.json
"""
import json
import os
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_emu import TABLE  # noqa: E402

DATA = open(os.path.join(REPO, "data", "A3000111.bin"), "rb").read()
BASE = 0x80000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r9_gate"


def dec(pc):
    off = pc - BASE
    ins = TABLE.decode(DATA, off)
    mn, _bs, vals, size, _w = ins
    return mn, dict(vals)


def main():
    checks = []

    def ck(name, cond, detail=""):
        checks.append((name, bool(cond), detail))
        print(("PASS  " if cond else "FAIL  ") + name + ((" " + detail) if detail else ""))

    # set_flg(3) 门站点：0xA638C btsth u4=8 -> mask 0x80 (bit7) @ byte 0x3FF99
    mn, v = dec(0xA638C)
    ck("S1 0xA638C 为 btsth u4=8（mask 0x80=bit7）", mn == "btsth" and v.get("u4") == 8,
       "%s %s" % (mn, v))
    mn, v = dec(0xA6308)
    ck("S2 0xA6308 加载 0x3FF99 到 r9（门对象）", mn == "ldi:20" and v.get("i20") == 0x3FF99,
       "%s %s" % (mn, v))
    # 写 bit7：0xA64E2 borh u4=8 -> mask 0x80 @ r0=0x3FF99（地址由 0xA64DE 加载）
    mn, v = dec(0xA64E2)
    ck("S3 0xA64E2 为 borh u4=8（置 0x3FF99 bit7）", mn == "borh" and v.get("u4") == 8,
       "%s %s" % (mn, v))
    ck("S4 0xA64E2 目标寄存器 ri=0（r0=0x3FF99）", v.get("ri") == 0, "%s %s" % (mn, v))
    # 0xA64C8 btstl u4=1 -> 0x01 (bit0) @ r9=0x3FF98
    mn, v = dec(0xA64C8)
    ck("S5 0xA64C8 为 btstl u4=1（mask 0x01=bit0）", mn == "btstl" and v.get("u4") == 1,
       "%s %s" % (mn, v))
    mn, v = dec(0xA64C0)
    ck("S6 0xA64C0 加载 0x3FF98 到 r9", mn == "ldi:20" and v.get("i20") == 0x3FF98,
       "%s %s" % (mn, v))
    # 0x3FF98 写者：0xA6946/0xA694A stb
    mn, v = dec(0xA6946)
    ck("S7 0xA6946 加载 0x3FF98 到 r12", mn == "ldi:20" and v.get("i20") == 0x3FF98,
       "%s %s" % (mn, v))
    mn, v = dec(0xA694A)
    ck("S8 0xA694A 为 stb 到 [r12]（写 0x3FF98）",
       mn == "stb" and v.get("rj") == 12, "%s %s" % (mn, v))
    # 0x3FF99 其它写者：0xA6700 borh u4=2 -> 0x20 (bit5)；0xA6978 borh u4=4 -> 0x40 (bit6)
    mn, v = dec(0xA6700)
    ck("S9 0xA6700 为 borh u4=2（mask 0x20=bit5，对应观测 0x20）",
       mn == "borh" and v.get("u4") == 2, "%s %s" % (mn, v))
    mn, v = dec(0xA6978)
    ck("S10 0xA6978 为 borh u4=4（mask 0x40=bit6）", mn == "borh" and v.get("u4") == 4,
       "%s %s" % (mn, v))
    # 0xA6452 btstl u4=12 -> mask 0x0C (bits2/3 of 0x3FF98)
    mn, v = dec(0xA6452)
    ck("S11 0xA6452 为 btstl u4=12（mask 0x0C）", mn == "btstl" and v.get("u4") == 12,
       "%s %s" % (mn, v))
    npass = sum(1 for _, ok, _ in checks if ok)
    nfail = len(checks) - npass
    ART.mkdir(parents=True, exist_ok=True)
    (ART / "r9_task5_gate.json").write_text(json.dumps(
        {"pass": npass, "fail": nfail,
         "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks]},
        ensure_ascii=False, indent=2))
    print("PASS=%d FAIL=%d" % (npass, nfail))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())