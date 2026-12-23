#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""static_r5_t7.py —— R5：T7(0x175192) 等待点 / flag12 置位站点静态扫描（B3000112.bin，只读）。

口径：
  * B 段基址 0x40000，大端；文件偏移 = VA - 0x40000。
  * 静态推断与实测分开；本脚本只做 ROM 静态反汇编与引用扫描，不跑 QEMU。
  * svc 名来自 data/realos-systemcalls.properties。
"""
import os
import struct
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "emu"))
from fr_emu import TABLE  # noqa: E402

FW = os.path.join(ROOT, "data", "B3000112.bin")
data = open(FW, "rb").read()
N = len(data)
BASE = 0x40000

# ---- svc 字节 -> 名字（properties 表摘录，r12 低字节） ----
SVC = {
    0xE9: "sta_tsk", 0xEB: "ext_tsk", 0xE7: "ter_tsk", 0xE2: "dis_dsp",
    0xE3: "ena_dsp", 0xE5: "chg_pri", 0xE4: "rot_rdq", 0xE1: "rel_wai",
    0xE8: "get_tid", 0xEC: "ref_tsk", 0xDF: "sus_tsk", 0xDD: "rsm_tsk",
    0xDC: "frsm_tsk", 0xDA: "slp_tsk", 0xDB: "tslp_tsk", 0xD9: "wup_tsk",
    0xD8: "can_wup", 0xC9: "sig_sem", 0xCB: "wai_sem", 0x95: "preq_sem",
    0x55: "twai_sem", 0xCC: "ref_sem",
    0xD0: "set_flg", 0xD1: "clr_flg", 0xD2: "wai_flg", 0x96: "pol_flg",
    0x56: "twai_flg", 0xD4: "ref_flg",
    0xAB: "dly_tsk",
}

FLAG_ID_REG = {"set_flg": "r4", "clr_flg": "r4", "ref_flg": "r4",
               "wai_flg": "r5", "pol_flg": "r5", "twai_flg": "r5"}
PAT_REG = {"set_flg": "r5", "clr_flg": "r5",
           "wai_flg": "r6", "pol_flg": "r6", "twai_flg": "r6"}


def u16(off):
    return struct.unpack_from(">H", data, off)[0]


def u32(off):
    return struct.unpack_from(">I", data, off)[0]


def decode(off):
    ins = TABLE.decode(data, off)
    if ins is None:
        return None
    mn, _bs, vals, size, _w = ins
    return {"pc": BASE + off, "mn": mn, "vals": dict(vals), "size": size}


# ---- 全镜像线性反汇编（保持指令边界） ----
INS = []
off = 0
while off < N - 2:
    ins = decode(off)
    if ins is None:
        INS.append({"pc": BASE + off, "mn": "??", "vals": {}, "size": 2,
                    "raw": data[off:off + 2].hex()})
        off += 2
        continue
    INS.append(ins)
    off += ins["size"]

BY_PC = {i["pc"]: i for i in INS}


def reg_of(vals, key):
    """返回 vals 里寄存器号（ri/rj/rs1/rs2），没有则 None。"""
    for k in ("ri", "rj", "rs1", "rs2"):
        if k in vals:
            return "r%d" % vals[k]
    return None


def recover_args(idx, lookback=18):
    """从 int 站点向前回溯，恢复 r4/r5/r6/r7/r12/r13 的最近装入值。"""
    regs = {}
    i = idx - 1
    while i >= 0 and idx - i <= lookback:
        v = INS[i]["vals"]
        mn = INS[i]["mn"]
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            dst = reg_of(v, None)
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if dst and imm is not None:
                regs.setdefault(dst, imm & 0xFFFFFFFF)
        elif mn == "mov":
            dst = "r%d" % v.get("ri", -1)
            src = "r%d" % v.get("rj", -1)
            if dst in regs and src in regs:
                regs.setdefault(dst, regs[src])
            elif src in regs:
                regs.setdefault(dst, regs[src])
        elif mn == "extsb":
            dst = reg_of(v, None)
            if dst in regs:
                regs.setdefault(dst, regs[dst] - 0x100 if regs[dst] >= 0x80 else regs[dst])
        i -= 1
    return regs


def svc_sites():
    """全镜像 int 站点：(pc, svc_name, regs, svc_byte)。"""
    out = []
    for idx, ins in enumerate(INS):
        if ins["mn"] != "int":
            continue
        regs = recover_args(idx)
        svc = regs.get("r12")
        if svc is None:
            out.append((ins["pc"], "?", regs, None))
            continue
        byte = svc & 0xFF
        out.append((ins["pc"], SVC.get(byte, "?0x%02X" % byte), regs, byte))
    return out


def fmt(regs, reg):
    v = regs.get(reg)
    return "?" if v is None else "0x%08X" % v


def disasm_range(start, end, annotate_svc=True):
    print("=" * 78)
    print("反汇编 0x%06X .. 0x%06X" % (start, end))
    print("=" * 78)
    off = start - BASE
    while off < end - BASE:
        ins = decode(off)
        if ins is None:
            print("0x%06X  ?? %s" % (BASE + off, data[off:off + 2].hex()))
            off += 2
            continue
        v = ins["vals"]
        ops = ", ".join("%s=%s" % (k, x) for k, x in v.items()
                        if k not in ("op1", "op2", "op3", "op4"))
        note = ""
        if ins["mn"] == "int" and annotate_svc:
            idx = INS.index(ins) if ins in INS else -1
            regs = recover_args(idx) if idx >= 0 else {}
            byte = regs.get("r12", 0) & 0xFF
            name = SVC.get(byte, "?")
            note = "  ; svc=%s" % name
            if name in FLAG_ID_REG:
                note += "  id=%s pat=%s mode=%s" % (
                    fmt(regs, FLAG_ID_REG[name]), fmt(regs, PAT_REG[name]),
                    fmt(regs, "r7"))
            elif name in ("tslp_tsk", "dly_tsk"):
                note += "  timeout=%s" % fmt(regs, "r4")
            elif name in ("sta_tsk", "wup_tsk", "ter_tsk", "sus_tsk", "rsm_tsk"):
                note += "  tsk=%s" % fmt(regs, "r4")
            elif name in ("wai_sem", "sig_sem", "twai_sem"):
                note += "  sem=%s" % fmt(regs, "r4")
        print("0x%06X  %-9s %s%s" % (ins["pc"], ins["mn"], ops, note))
        off += ins["size"]


def main():
    # ---- 1. T7 任务体反汇编（入口到 0x175760，覆盖主循环 bit4 分支尾） ----
    disasm_range(0x175192, 0x175760)

    # ---- 2. 全镜像 svc 站点：flag 12 相关 ----
    print("\n" + "=" * 78)
    print("全镜像 flag 12 相关 svc 站点")
    print("=" * 78)
    sites = svc_sites()
    rows = []
    for pc, name, regs, byte in sites:
        if name not in FLAG_ID_REG:
            continue
        idv = regs.get(FLAG_ID_REG[name])
        if idv is None:
            continue
        if idv & 0xFF != 12:
            continue
        pat = regs.get(PAT_REG[name])
        mode = regs.get("r7")
        rows.append((pc, name, idv & 0xFF, pat, mode, regs))
    rows.sort()
    for pc, name, fid, pat, mode, regs in rows:
        pat_s = "?" if pat is None else "0x%08X" % pat
        mode_s = "?" if mode is None else str(mode)
        print("0x%06X  %-9s id=%2d pat=%-10s mode=%s" % (pc, name, fid, pat_s, mode_s))

    # ---- 3. T7 函数体内 svc 全表 ----
    print("\n" + "=" * 78)
    print("T7 体内 (0x175192..0x175900) svc 全表")
    print("=" * 78)
    for pc, name, regs, byte in sites:
        if 0x175192 <= pc < 0x175900:
            extra = ""
            if name in FLAG_ID_REG:
                extra = " id=%s pat=%s mode=%s" % (
                    fmt(regs, FLAG_ID_REG[name]), fmt(regs, PAT_REG[name]),
                    fmt(regs, "r7"))
            elif name in ("tslp_tsk", "dly_tsk"):
                extra = " timeout=%s" % fmt(regs, "r4")
            elif name in ("sta_tsk", "wup_tsk"):
                extra = " tsk=%s" % fmt(regs, "r4")
            print("0x%06X  %-9s%s" % (pc, name, extra))

    # ---- 4. T5 入口 0x12DFAE 体内 svc 全表 ----
    print("\n" + "=" * 78)
    print("T5 体内 (0x12DFAE..0x12E500) svc 全表")
    print("=" * 78)
    for pc, name, regs, byte in sites:
        if 0x12DFAE <= pc < 0x12E500:
            extra = ""
            if name in FLAG_ID_REG:
                extra = " id=%s pat=%s mode=%s" % (
                    fmt(regs, FLAG_ID_REG[name]), fmt(regs, PAT_REG[name]),
                    fmt(regs, "r7"))
            elif name in ("wai_sem", "sig_sem", "twai_sem"):
                extra = " sem=%s" % fmt(regs, "r4")
            elif name in ("tslp_tsk", "dly_tsk"):
                extra = " timeout=%s" % fmt(regs, "r4")
            print("0x%06X  %-9s%s" % (pc, name, extra))

    # ---- 5. flag 定义表 0x551B0（内核 lookup 0x41840 实证口径） ----
    # obj = 0x551B0 + 4 + 16*(id-1)；标志字(位图) = obj + 8。
    print("\n" + "=" * 78)
    print("flag 定义表 0x551B0（obj=0x551B0+4+16*(id-1)，位图=obj+8）")
    print("=" * 78)
    for fid in range(1, 18):
        ptr = 0x551B0 + 4 + 16 * (fid - 1)
        o = ptr - BASE
        if 0 <= o + 4 <= N:
            obj = u32(o)
            mark = "  <-- flag12 位图=0x%06X" % (obj + 8) if fid == 12 else ""
            print("flag %2d  @0x%06X  obj=0x%08X%s" % (fid, ptr, obj, mark))


if __name__ == "__main__":
    main()
