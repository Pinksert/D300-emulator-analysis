#!/usr/bin/env python3
"""lang_blocks.py —— 盘点 D300 固件的 15 套 UI 语言资源（纯静态，不跑 QEMU）

数据来源（B3000111.bin，基址 0x40000，大端）：
  * 语言表选择器 0x19C3A4：jump table 0x1CFAB0（15 项，对应语言槽 0..14）；
    每个分支把 4 个字符串表基址写入 RAM 0x9F5B65FC 的 +4/+8/+0xC/+0x10。
  * 设置字节 0x9F595AB0 的 bits 3..6 是 4 位语言编号（0..15）；
    0x21A228 读它、经 u16 表 0x1C8934（15 项置换 [2,3,...,14,0,1]）映射到语言槽，
    再调 0x19C3A4 装载 4 表（表头首字节非零才装载）。
  * 设置界面处理函数 0x178B8A 用 (old & 0x87) | (r8 << 3) 写入该字段。

输出：
  * results/analysis/artifacts/language_blocks.json
  * stdout 摘要表
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
ROM = os.path.join(ROOT, "data", "B3000111.bin")
OUT = os.path.join(ROOT, "results", "analysis", "artifacts", "language_blocks.json")
BASE = 0x40000

# 0x19C3A4 的 jump table（15 项）；0x1CFAB0 起
JT_ADDR = 0x1CFAB0
CASE_COUNT = 15
# case 0..5 的「首表」指针在 switch 之前预载到寄存器（r6/r7/r1/r2/r3/r11），
# 其余 3 张表在各分支体内用 ldi:32 装载；case 6..14 的 4 张表全部在分支体内。
PRELOADED = {
    0: 0x43A698,  # r6
    1: 0x3CB220,  # r7
    2: 0x390B90,  # r1
    3: 0x3A68B0,  # r2
    4: 0x3B760C,  # r3
    5: 0x3DD8A8,  # r11
}
# 0x21A228 的映射表：u16[15] @0x1C8934
MAP_ADDR = 0x1C8934

# 语言名（按实际首条字符串/字形核对；11/12 为两种中文变体，未区分简繁）
LANG_NAMES = [
    "Polski",           # 0  Pokaz slajdow / Efekty filtrow / Ustawienia
    "Suomi",            # 1  Kuvaesitys / Suodatintehosteet / Asetukset
    "Deutsch",          # 2  Diashow / Filtereffekte / Einstellungen
    "English",          # 3  Slide show / Filter effects / Setup
    "Espanol",          # 4  Pase de diapositivas / Efectos de filtro
    "Francais",         # 5  Diaporama / Filtre / Configuration
    "Italiano",         # 6  MENU DI VISIONE / Effetti filtro
    "Nederlands",       # 7  WEERGAVEMENU / Filtereffecten
    "Portugues",        # 8  MENU REPRODUCAO / Efeitos de filtro
    "Russkij",          # 9  西里尔字形码
    "Svenska",          # 10 VISNINGSMENY / Radera
    "Chinese-A",        # 11 字形码（CJK；与 12 为简/繁两套）
    "Chinese-B",        # 12 字形码（CJK）
    "Japanese",         # 13 字形码（当前默认装载，与基线画面一致）
    "Korean",           # 14 谚文字形码（空格分词）
]


def u32(d, a):
    return struct.unpack(">I", d[a - BASE:a - BASE + 4])[0]


def u16(d, a):
    return struct.unpack(">H", d[a - BASE:a - BASE + 2])[0]


def ld_i32_consts(d, start, end):
    """扫描区间内的 ldi:32 #imm, rN（9f 8N 00 imm24），返回 [imm24...]"""
    out = []
    i = start - BASE
    e = min(end - BASE, len(d) - 6)
    while i < e:
        if d[i] == 0x9F and (d[i + 1] & 0xF0) == 0x80 and d[i + 2] == 0x00:
            out.append((d[i + 3] << 16) | (d[i + 4] << 8) | d[i + 5])
            i += 6
        else:
            i += 1
    return out


def table_first_string(d, table_addr):
    """取表首项指向的字符串前 48 字节用于辨认语言。"""
    if not (BASE <= table_addr < BASE + len(d) - 4):
        return b"", 0
    w = u32(d, table_addr)
    if not (BASE <= w < BASE + len(d)):
        return b"", 0
    o = w - BASE
    return d[o:o + 48], w


def main():
    d = open(ROM, "rb").read()
    jt = [u32(d, JT_ADDR + 4 * i) for i in range(CASE_COUNT)]
    ends = jt[1:] + [0x19C77C]
    map_tbl = [u16(d, MAP_ADDR + 2 * i) for i in range(15)]
    blocks = []
    for i in range(CASE_COUNT):
        consts = ld_i32_consts(d, jt[i], ends[i])
        ptrs = []
        for c in consts:
            if 0x300000 <= c < 0x500000 and c not in ptrs:
                ptrs.append(c)
        if i in PRELOADED:
            ptrs = [PRELOADED[i]] + ptrs
        # 每个分支固定 4 张字符串表（首表 + 3 张）
        tables = ptrs[:4]
        sample, saddr = table_first_string(d, tables[0]) if tables else (b"", 0)
        # 字符串指针范围（粗略块界）
        lo = hi = None
        for t in tables:
            n = 0
            for k in range(0, 0x4000, 4):
                a = t + k
                if a + 4 > BASE + len(d):
                    break
                w = u32(d, a)
                if not (0x300000 <= w < 0x5A0000):
                    break
                lo = w if lo is None or w < lo else lo
                hi = w if hi is None or w > hi else hi
                n += 1
        blocks.append({
            "index": i,
            "name": LANG_NAMES[i],
            "case": "0x%06X" % jt[i],
            "tables": ["0x%06X" % t for t in tables],
            "table_count": len(tables),
            "sample_addr": "0x%06X" % saddr if saddr else "",
            "sample_hex": sample.hex(),
            "sample_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in sample),
            "block_ptr_range": ["0x%06X" % lo, "0x%06X" % hi] if lo else [],
        })
    doc = {
        "firmware": "data/B3000111.bin",
        "selector_func": "0x19C3A4",
        "jump_table": "0x%06X" % JT_ADDR,
        "wrapper_func": "0x21A228",
        "active_ptr_struct": "0x9F5B65FC (+4/+8/+0xC/+0x10)",
        "setting_byte": "0x9F595AB0 bits 3..6",
        "setting_field_mask": "0x87",
        "setting_handler_func": "0x178B8A",
        "lang_id_map": map_tbl,
        "lang_id_map_addr": "0x%06X" % MAP_ADDR,
        "blocks": blocks,
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    print("lang_id_map:", map_tbl)
    for b in blocks:
        print("%2d %-11s case=%s tables=%s sample=%s" % (
            b["index"], b["name"], b["case"], ",".join(b["tables"]), b["sample_ascii"][:36]))
    print("wrote", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
