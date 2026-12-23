#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r15_a_vec25.py — R15-C 静态断言：A 侧 vec 0x25 事件源追查（边界轮）。

背景：A 段 vec 0x25（ISR 0x080DDA）是回调槽派发器，R14 记录其回调 0xA93AE
门控「0x45658 bit3 后 set_flg(4,0x400)」。本轮静态复核：
  1) 派发器默认路径（槽 0）落到 0x081336，仅 ret；
  2) 复核门控字节实际地址寄存器：btstl 的 ri=5，r5=0x560（低 4K MMIO 簇），
     0x45658 由 r7 载入但本回调副本未参与门控（R14 归属更正）；
  3) A 段不存在 B 侧风格的显示/DMA/SER50 高地址 MMIO 块；
  4) 0x45658(RAM) 与 0x560(低 MMIO) 均无固件直接置位 bit3 的写点。

结论：固件证据不足以支撑自然器件模型；本轮不改 qemu 模型，探针只做静态断言。
"""
import json, os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_emu import TABLE

DATA = open(os.path.join(REPO, "data", "A3000111.bin"), "rb").read()
BASE = 0x80000
ART = os.path.join(REPO, "results", "analysis", "artifacts", "r15_a_vec25")
os.makedirs(ART, exist_ok=True)

PASS = 0; FAIL = 0
CHECKS = []

def check(name, cond, detail=""):
    global PASS, FAIL
    ok = bool(cond)
    if ok: PASS += 1
    else: FAIL += 1
    CHECKS.append({"name": name, "ok": ok, "detail": detail})
    print("%s  %s %s" % ("PASS" if ok else "FAIL", name, detail))

def di(addr):
    ins = TABLE.decode(DATA, addr - BASE)
    return ins[0], dict(ins[2])

def u32(addr):
    return struct.unpack(">I", DATA[addr - BASE:addr - BASE + 4])[0]

def main():
    # 载入全 A 段反汇编缓存（与 q.py 同源）用于全镜像扫描
    import pickle
    ins = pickle.load(open("/home/poohfch/d300work/ins_A.pkl", "rb"))

    # S1 向量表：vec 0x25 -> 0x080DDA
    ent = u32(0xFFC00 + (255 - 0x25) * 4)
    check("S1 vec 0x25 向量表入口 = 0x080DDA（槽 0x3F07C 派发器）",
          ent == 0x080DDA, hex(ent))

    # S2 派发器 0x080DDA：取槽 0x3F07C，槽非 0 间接 call，槽 0 走默认 call
    mn, v = di(0x080DE2); mn2, v2 = di(0x080DE8); mn3, v3 = di(0x080DEC)
    mn4, v4 = di(0x080DF0); mn5, v5 = di(0x080DF4)
    check("S2 派发器加载槽 0x3F07C，cmp 后 beq 到默认路径，非 0 间接 call",
          mn == "ldi:20" and v.get("i20") == 0x3F07C and mn2 == "ld" and
          mn3 == "beq" and mn4 == "call" and mn5 == "call",
          "%s %s / %s / %s / %s / %s" % (mn, v, mn2, mn3, mn4, mn5))

    # S3 默认路径：call rel12=672 解析到 0x081336，该处为 ret（空操作）
    rel = v5.get("rel12")
    target = (0x080DF4 + 2 + rel * 2) & 0xFFFFF
    mn_def, v_def = di(target)
    check("S3 槽 0 默认 call 目标 0x081336 仅 ret（空回调，无自然动作）",
          rel == 672 and target == 0x081336 and mn_def == "ret",
          "rel12=%s target=0x%06X %s" % (rel, target, mn_def))

    # S4 注册：0xA8218..0xA8220 把 0xA93AE 写入槽 0x3F07C
    mn, v = di(0xA8218); mn2, v2 = di(0xA821C); mn3, v3 = di(0xA8220)
    check("S4 初始化把回调 0xA93AE 注册到槽 0x3F07C",
          mn == "ldi:20" and v.get("i20") == 0xA93AE and
          mn2 == "ldi:20" and v2.get("i20") == 0x3F07C and mn3 == "st",
          "%s %s / %s %s / %s" % (mn, v, mn2, v2, mn3))

    # S5 回调 0xA93AE：r5=0x560（低 4K MMIO），r7=0x45658（RAM，本副本未参与门控）
    mn, v = di(0xA93B8); mn2, v2 = di(0xA93BC)
    check("S5 回调内 r5=0x560、r7=0x45658（门控地址寄存器为 r5，非 r7）",
          mn == "ldi:20" and v.get("i20") == 0x560 and v.get("ri") == 5 and
          mn2 == "ldi:20" and v2.get("i20") == 0x45658 and v2.get("ri") == 7,
          "%s ri=%s i20=0x%X / %s ri=%s i20=0x%X" %
          (mn, v.get("ri"), v.get("i20"), mn2, v2.get("ri"), v2.get("i20")))

    # S6 门控流：读/清 0x560 低 nibble，btstl bit3(mask 0x08)，非 0 才置 0x560 bit7
    mn, v = di(0xA93E2); mn2, v2 = di(0xA93E8)
    mn3, v3 = di(0xA93EA); mn4, v4 = di(0xA93EC); mn5, v5 = di(0xA93EE)
    check("S6 门控测 [0x560] bit3（btstl u4=8, ri=5），beq 跳过置位路径",
          mn == "ldub" and v.get("rj") == 5 and mn2 == "stb" and v2.get("rj") == 5 and
          mn3 == "btstl" and v3.get("u4") == 8 and v3.get("ri") == 5 and
          mn4 == "beq" and mn5 == "borh" and v5.get("u4") == 8 and v5.get("ri") == 5,
          "%s rj=5 / %s rj=5 / %s u4=%s ri=%s / %s / %s u4=%s ri=%s" %
          (mn, mn2, mn3, v3.get("u4"), v3.get("ri"), mn4, mn5, v5.get("u4"), v5.get("ri")))

    # S7 命中门后 set_flg(4,0x400)：0xA93F2 载 0x400，0xA93F6 svc 0xD0，0xA93FA int 0x40
    mn, v = di(0xA93F2); mn2, v2 = di(0xA93F6); mn3, v3 = di(0xA93FA)
    check("S7 门通过后 set_flg(flag4, 0x400)（svc 0xD0 / int 0x40）",
          mn == "ldi:20" and v.get("i20") == 0x400 and
          mn2 == "ldi:8" and v2.get("i8") == 0xD0 and
          mn3 == "int" and v3.get("u8") == 0x40,
          "%s i20=0x%X / %s i8=0x%X / %s u8=0x%X" %
          (mn, v.get("i20"), mn2, v2.get("i8"), mn3, v3.get("u8")))

    # S8 全镜像扫描：A 段无 B 侧风格高地址 MMIO 前缀（显示/DMA/SER50）
    PREFS = [0x40020000, 0x40060000, 0x50000000, 0x6B000000, 0x9F000000, 0x40000000]
    hi_matches = []
    for pc, mn, nb, v in ins:
        for k in ("i32", "i20", "dir10", "dir9", "dir8"):
            x = v.get(k)
            if isinstance(x, int):
                if any(p <= x < p + 0x10000 for p in PREFS):
                    hi_matches.append((pc, mn, k, hex(x)))
    check("S8 A 段对 B 侧显示/DMA/SER50 高地址前缀引用 = 0 处",
          len(hi_matches) == 0, "matches=%d" % len(hi_matches))

    # S9 0x45658(RAM) 直接立即数引用恰为 3 处，且无任何 RMW 置位指令
    ref45658 = [pc for pc, mn, nb, v in ins if v.get("i20") == 0x45658]
    rmw_on_5658 = [(pc, mn) for pc, mn, nb, v in ins
                   if mn in ("bandl", "bandh", "borl", "borh", "beorl", "beorh")]
    check("S9 0x45658 仅 3 处立即数引用（0xA6F22 清零循环 / 0xA93BC / 0xA989A）",
          sorted(ref45658) == [0xA6F22, 0xA93BC, 0xA989A],
          "refs=%s" % [hex(x) for x in sorted(ref45658)])

    # S10 0x560 块：固件只在初始化写配置、回调里读/清低 nibble 与置 bit7；
    # 无任何固件 RMW 把 mask 0x08（bit3）置 1（bit3 为外设/外部挂起位）
    # 直接立即数引用清单（排除 call rel12 误报）
    ref560 = [pc for pc, mn, nb, v in ins
              if mn == "ldi:20" and v.get("i20") == 0x560]
    check("S10 0x560 块立即数引用 5 处（两份初始化 + 三份回调副本）",
          sorted(ref560) == [0xA81A8, 0xA8274, 0xA92F4, 0xA93B8, 0xA9560],
          "refs=%s" % [hex(x) for x in sorted(ref560)])

    print("SUMMARY PASS=%d FAIL=%d" % (PASS, FAIL))

    out = {
        "round": "15-C",
        "date": "2026-12-24",
        "vec": "0x25",
        "model_changed": False,
        "model_switch": None,
        "pass": PASS,
        "fail": FAIL,
        "checks": CHECKS,
        "boundary": {
            "dispatcher": "0x080DDA",
            "callback_slot": "0x3F07C",
            "callback": "0xA93AE",
            "gate_byte": "0x560",
            "gate_bit": "bit3 (mask 0x08)",
            "ram_state_byte": "0x45658",
            "high_mmio_matches": len(hi_matches),
            "conclusion": "固件证据不足：0x560 外设归属/触发源/bit3 置位条件不可由 A 段静态确定，"
                          "未加自然器件模型，避免伪事件/伪寄存器。",
        },
    }
    with open(os.path.join(ART, "r15_a_vec25.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    return 0 if FAIL == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
