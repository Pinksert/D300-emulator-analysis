#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r43_triple_static.py —— Round 43：三问纯静态普查 + 既有工件回放（0 例新 QEMU）

R43-A（A 段）：第二描述符表 0x0E3E30 全 12 项解码；表基址/0x08AEB0/0x08AEB4/0x08AE78/0x08AE2C
              在 A3000111.bin 中的字面量引用普查（基址 0x80000，大端）。
R43-B（B 段）：0x9F58F4A4（字面量仅 1 处 0x14E624 ldi:32）与 0x50000104（5 处 ldi:32，
              0x40248 写 0x7F 候选 + 4 处 btst 条件读）字面量引用逐点反汇编。
R43-C（A 段）：0x0ACAFE 回调前段 trap 站点反汇编（0x0ACB16 svc 0xEC / 0x0ACB2C svc 0xE9），
              并回放 R41-C 受控 watch 工件确认 0x0ACAFE 体 24 PC（含两 trap 站）命中。

口径（只读固件与既有工件）：
  * 纯静态 + 既有工件回放，0 例新 QEMU（local_qemu_runs=0）；不启动 qemu-system-fr，不改 C/H、
    不重建、不下载、不刷真机、不做 git 写操作。
  * A3000111.bin 基址 0x80000；B3000112.bin 基址 0x40000；文件偏移 = VA - 基址。
  * 只把静态可证的 ROM 事实写成 check；观测/零命中/推断写 info/static_info。
  * 解码器：emu/fr_emu.py 的 InsnTable（只依赖本地 QEMU cgen 源码，不运行 QEMU）。

退出码：0=PASS，1=FAIL，2=环境/用法错误。

复现：
  cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r43_triple_static.py
"""
import json
import os
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "emu"))

from fr_emu import TABLE  # noqa: E402

FW_A = ROOT / "data" / "A3000111.bin"
FW_B = ROOT / "data" / "B3000112.bin"
AB, BB = 0x80000, 0x40000
ART_DIR = ROOT / "results" / "analysis" / "artifacts" / "r43_triple_static"
ART_JSON = ART_DIR / "r43_triple_static.json"
R41_JSON = ROOT / "results" / "analysis" / "artifacts" / "r41_slot3f040_watch" / "r41_slot3f040_watch.json"
R42C_JSON = ROOT / "results" / "analysis" / "artifacts" / "r42_c_gate5ab0" / "r42_c_gate5ab0.json"

PASSES, FAILS, INFOS, STATICS = [], [], [], []


def check(name, cond, detail=""):
    print("%s  %-74s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASSES if cond else FAILS).append(name)
    return bool(cond)


def info(name, detail=""):
    print("INFO  %-74s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append({"name": name, "detail": detail})


def static_info(name, detail=""):
    print("STAT  %-74s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    STATICS.append({"name": name, "detail": detail})


def decode_at(data, base, va):
    """返回 (mnem, vals, size, word) 或 None"""
    off = va - base
    if off < 0 or off >= len(data):
        return None
    d = TABLE.decode(data, off)
    if not d:
        return None
    mnem, _b, vals, sz, w = d
    return mnem, vals, sz, w


def find_literals(data, base, value):
    pat = struct.pack(">I", value)
    hits = []
    i = 0
    while True:
        j = data.find(pat, i)
        if j < 0:
            break
        hits.append(base + j)
        i = j + 1
    return hits


def read_table(data, base, va, count, entry_size=12):
    out = []
    for k in range(count):
        off = (va + k * entry_size) - base
        tag, flags, ptr, extra = struct.unpack(">HHII", data[off:off + 12])
        out.append({"va": "0x%08X" % (va + k * entry_size), "tag": "0x%04X" % tag,
                    "tag_ascii": bytes([(tag >> 8) & 0xFF, tag & 0xFF]).decode("latin1"),
                    "flags": "0x%04X" % flags, "ptr": "0x%08X" % ptr,
                    "extra": "0x%08X" % extra})
    return out


def main():
    if not FW_A.exists() or not FW_B.exists():
        print("ERR firmware missing")
        return 2
    A = FW_A.read_bytes()
    B = FW_B.read_bytes()
    info("firmware_sizes", "A=%d B=%d" % (len(A), len(B)))

    # ---------------- R43-A ----------------
    # 第二描述符表 0x0E3E30：12 项，前 6 项（MA/MB/MC/MD/MI/MO）ptr 全 0x08AE2C
    chek_tag = [0x4D41, 0x4D42, 0x4D43, 0x4D44, 0x4D49, 0x4D4F,
                0x5353, 0x5151, 0x5551, 0x5553, 0x5555, 0x7161]
    t2 = read_table(A, AB, 0x0E3E30, 12)
    info("A_table_0E3E30", json.dumps(t2, ensure_ascii=False))
    tags_ok = all(int(e["tag"], 16) == chek_tag[k] for k, e in enumerate(t2))
    check("R43-A 表 0x0E3E30 12 项 tag 序列 (MA MB MC MD MI MO SS QQ UQ US UU qa)", tags_ok,
          ",".join(e["tag_ascii"] for e in t2))
    first6_ptr = all(int(e["ptr"], 16) == 0x08AE2C for e in t2[:6])
    check("R43-A 前 6 项 ptr 全 == 0x08AE2C", first6_ptr,
          ",".join(e["ptr"] for e in t2[:6]))
    next6_ptr = [int(e["ptr"], 16) for e in t2[6:]]
    exp6 = [0x08B036, 0x08B028, 0x08B03E, 0x08B08A, 0x08B0A0, 0x08B100]
    check("R43-A 后 6 项 ptr 序列 SS/QQ/UQ/US/UU/qa", next6_ptr == exp6,
          ",".join(e["ptr"] for e in t2[6:]))
    # 字面量引用普查（A 段）
    a_base_lit = find_literals(A, AB, 0x0E3E30)
    check("R43-A 0x0E3E30 表基址字面量引用 n=0", len(a_base_lit) == 0, str(a_base_lit))
    a_aeb0 = find_literals(A, AB, 0x08AEB0)
    a_aeb4 = find_literals(A, AB, 0x08AEB4)
    a_ae78 = find_literals(A, AB, 0x08AE78)
    check("R43-A 0x08AEB0/0x08AEB4/0x08AE78 字面量引用均 n=0",
          len(a_aeb0) == 0 and len(a_aeb4) == 0 and len(a_ae78) == 0,
          "aeb0=%d aeb4=%d ae78=%d" % (len(a_aeb0), len(a_aeb4), len(a_ae78)))
    a_ae2c = find_literals(A, AB, 0x08AE2C)
    inside_tbl = [0x0E3E34, 0x0E3E40, 0x0E3E4C, 0x0E3E58, 0x0E3E64, 0x0E3E70]
    check("R43-A 0x08AE2C 字面量 n=6 且全落在表 0x0E3E30 前 6 项 ptr 字段内",
          a_ae2c == inside_tbl, ",".join(hex(x) for x in a_ae2c))
    static_info("R43-A 结论",
                "表 0x0E3E30 12 项可解码；前 6 项 MA/MB/MC/MD/MI/MO 共用 handler 0x08AE2C；"
                "表基址与 0x08AEB0/0x08AEB4/0x08AE78 在 A 段无 4 字节字面量引用 → reader 须经基址+偏移或间接寻址，"
                "当前字面量普查不能给出表 reader 或 0x08AEB4 独立入口（仍 OPEN）")

    # ---------------- R43-B ----------------
    lit_f4a4 = find_literals(B, BB, 0x9F58F4A4)
    check("R43-B 0x9F58F4A4 B 段字面量引用仅 1 处（指令 0x14E624 的 i32 字段 @0x14E626）",
          lit_f4a4 == [0x14E626], ",".join(hex(x) for x in lit_f4a4))
    d = decode_at(B, BB, 0x14E624)
    ok_ldi = bool(d) and d[0] == "ldi:32" and d[1].get("i32") == 0x9F58F4A4
    check("R43-B 0x14E624 解码为 ldi:32 i32=0x9F58F4A4", ok_ldi, str(d))
    d2 = decode_at(B, BB, 0x14E622)
    check("R43-B 0x14E622 为函数入口 stm1（单引用落在函数 0x14E622 内）",
          bool(d2) and d2[0] == "stm1", str(d2))
    r42c_txt = R42C_JSON.read_text(errors="ignore").lower() if R42C_JSON.exists() else ""
    check("R43-B R42-C 工件含 0x9F58F4A4 读取站点 0x14E6C6（ldub）",
          "14e6c6" in r42c_txt and "9f58f4a4" in r42c_txt, "artifact=%s" % R42C_JSON.exists())

    lit_0104 = find_literals(B, BB, 0x50000104)
    exp0104 = [0x4024A, 0x1204A2, 0x1751FA, 0x17AB9E, 0x17AC2A]
    check("R43-B 0x50000104 B 段字面量引用 5 处（各指令 i32 字段偏移 +2）", lit_0104 == exp0104,
          ",".join(hex(x) for x in lit_0104))
    ldi_ok = True
    detail = []
    for va in [0x40248, 0x1204A0, 0x1751F8, 0x17AB9C, 0x17AC28]:
        dd = decode_at(B, BB, va)
        if not dd or dd[0] != "ldi:32" or dd[1].get("i32") != 0x50000104:
            ldi_ok = False
        detail.append("%X:%s" % (va, dd[0] if dd else "None"))
    check("R43-B 5 处引用均为 ldi:32 #0x50000104", ldi_ok, ",".join(detail))

    # 0x40248 站点：ldi:32 → ldi:8 #0x7F → stb  （boot 写 0x7F 候选）
    d_4024e = decode_at(B, BB, 0x4024E)
    d_40250 = decode_at(B, BB, 0x40250)
    check("R43-B 0x40248 站点后随 ldi:8 #0x7F 与 stb（早期写 0x7F 候选）",
          bool(d_4024e) and d_4024e[0] == "ldi:8" and d_4024e[1].get("i8") == 0x7F
          and bool(d_40250) and d_40250[0] == "stb",
          "mid=%s st=%s" % (d_4024e[0] if d_4024e else None, d_40250[0] if d_40250 else None))
    # 4 处条件读
    conds = [(0x1204A6, "btstl", 2), (0x1751FE, "btstl", 2),
             (0x17ABA2, "btsth", 4), (0x17AC2E, "btsth", 4)]
    cok = True
    cdet = []
    for va, m, u4 in conds:
        dd = decode_at(B, BB, va)
        good = bool(dd) and dd[0] == m and dd[1].get("u4") == u4
        if not good:
            cok = False
        cdet.append("%X:%s%s" % (va, dd[0] if dd else None, "u4=%s" % dd[1].get("u4") if dd else ""))
    check("R43-B 4 处条件读站点 (1204A6 btstl u4=2 / 1751FE btstl u4=2 / 17ABA2 btsth u4=4 / 17AC2E btsth u4=4)",
          cok, "; ".join(cdet))
    static_info("R43-B 结论",
                "0x9F58F4A4 全 B 段仅 1 处字面量引用 0x14E624（与 R42-C 读取站 0x14E6C6 同函数 0x14E622）；"
                "0x50000104 共 5 处字面量引用：0x40248 后续 stb 0x7F（boot 写候选，操作数目标寄存器语义未确认）、"
                "0x1204A6/0x1751FE 为 btstl u4=2 条件（按 R42-C 口径 btstl #N 测 bit N-1 → bit1），"
                "0x17ABA2/0x17AC2E 为 btsth u4=4（bit4）；运行期该字节的位值/写者仍未闭环（OPEN）")

    # ---------------- R43-C ----------------
    pcs = []
    va = 0x0ACAFE
    traps = []
    for _ in range(60):
        dd = decode_at(A, AB, va)
        if not dd:
            break
        mnem, vals, sz, _w = dd
        pcs.append(va)
        if mnem == "int":
            traps.append({"va": "0x%08X" % va, "u8": vals.get("u8")})
        va += sz
        if va > 0x0ACB32:
            break
    info("A_0ACAFE_pcs", ",".join("%X" % p for p in pcs))
    linear_n = len([p for p in pcs if p <= 0x0ACB2E])
    check("R43-C 0x0ACAFE..0x0ACB2E 线性反汇编 24 条（对齐 R41-C pcs_hit 长度）",
          linear_n == 24, "linear_n=%d" % linear_n)
    trap_vas = [int(t["va"], 16) for t in traps]
    check("R43-C 0x0ACAFE 前段 trap 站点 2 处：0x0ACB16 与 0x0ACB2C（u8=0x40）",
          trap_vas == [0x0ACB16, 0x0ACB2C] and all(int(t["u8"]) == 0x40 for t in traps),
          json.dumps(traps))
    dc0e = decode_at(A, AB, 0x0ACB0E)
    dc28 = decode_at(A, AB, 0x0ACB28)
    dc24 = decode_at(A, AB, 0x0ACB24)
    dc26 = decode_at(A, AB, 0x0ACB26)
    check("R43-C trap 参数：0x0ACB0E ldi:8 #0xEC→r12；0x0ACB24 #8→r4 / 0x0ACB26 #0→r5 / 0x0ACB28 #0xE9→r12",
          bool(dc0e) and dc0e[0] == "ldi:8" and dc0e[1].get("i8") == 0xEC
          and bool(dc24) and dc24[1].get("i8") == 8
          and bool(dc26) and dc26[1].get("i8") == 0
          and bool(dc28) and dc28[0] == "ldi:8" and dc28[1].get("i8") == 0xE9,
          "0E=%s 24=%s 26=%s 28=%s" % (dc0e, dc24, dc26, dc28))
    r41 = json.loads(R41_JSON.read_text()) if R41_JSON.exists() else {}
    be = (r41.get("dynamic", {}).get("body_hit", {}).get("fn_acafe", {}) or {})
    hit = be.get("pcs_hit", [])
    hit_norm = [int(x, 16) if isinstance(x, str) else x for x in hit]
    check("R43-C R41-C 受控 watch 工件 fn_acafe 命中 24 PC 且含 0x0ACB16/0x0ACB2C",
          len(hit_norm) == 24 and 0x0ACB16 in hit_norm and 0x0ACB2C in hit_norm,
          "n=%d" % len(hit_norm))
    static_info("R43-C 结论",
                "0x0ACAFE 回调前段含两处 RealOS trap（int #0x40）：0x0ACB16（r12=0xEC, r5=8 路径）与 "
                "0x0ACB2C（r4=8, r5=0, r12=0xE9=sys_sta_tsk(8,0)，与 0xACC00 既有结论同 svc）；"
                "R41-C 受控工件中 24 PC（含两 trap）均命中；但该次运行未检查 Task8 TCB，"
                "trap 返回后为何 Task8 在自然启动中仍为 0（内核返回码/参数保持/准入）未闭环（OPEN）")

    # ---------------- 汇总与工件 ----------------
    print("SUMMARY: PASS=%d FAIL=%d INFO=%d STATIC=%d" %
          (len(PASSES), len(FAILS), len(INFOS), len(STATICS)), flush=True)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "round": "R43",
        "kind": "static + artifact replay",
        "local_qemu_runs": 0,
        "passes": PASSES,
        "fails": FAILS,
        "infos": INFOS,
        "statics": STATICS,
        "a_table_0E3E30": t2,
        "literal_scan": {
            "B_9F58F4A4": ["0x%08X" % x for x in lit_f4a4],
            "B_50000104": ["0x%08X" % x for x in lit_0104],
            "A_0E3E30": ["0x%08X" % x for x in a_base_lit],
            "A_08AEB0": ["0x%08X" % x for x in a_aeb0],
            "A_08AEB4": ["0x%08X" % x for x in a_aeb4],
            "A_08AE78": ["0x%08X" % x for x in a_ae78],
            "A_08AE2C": ["0x%08X" % x for x in a_ae2c],
        },
        "r43c_traps": traps,
        "r41_acafe_pcs_hit_n": len(hit_norm),
    }
    ART_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=1))
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())