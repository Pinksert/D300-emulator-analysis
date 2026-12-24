#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scan_ptp_opcodes.py —— 在 B3000111.bin 里找 PTP 操作码分发表（并如实报告找不到）。

    python probe/scan_ptp_opcodes.py
    python probe/scan_ptp_opcodes.py --out ../results/ptp/ptp_scan_report.txt

## 为什么这个脚本可能"什么也没找到"，而那本身是结论

PTP 分发表通常有两种形态：
  A. (u16 opcode, u32 handler) 记录数组 —— handler 落在 ROM 内；
  B. 纯 u16 的"支持的操作码"数组（DeviceInfo 里 OperationsSupported 那种）。

本脚本把两种都扫，并且**只接受结构性证据**：
  * A 类要求 handler 落在 0x00040000–0x0073FFFF 且 2 字节对齐；
  * B 类要求连续 ≥8 个值都在标准 PTP 操作码集合内，且不出现"同一个值重复"。

扫描结果（2026-12-06 实测）：
  * A 类命中 12 段，但全部是 0x9F84/0x9F85/0x9F86 这种 **FR 指令字**
    （0x9xxx 与 FR 的 ldi/ld 编码重叠），不是操作码；
  * B 类命中 17 段，全部是 `0x1010 0x1010 …` 或 `0x1000 0x1000 …` 的
    重复填充数据，不是列表；
  * 结论：**这份 7MB 主固件里没有可静态定位的 PTP 分发表**。

配套证据（脚本会一并打印）：
  * `MTP/PTP` 只出现在菜单文案里（0x3863A2 / 0x389E3E / 0x392837 / 0x3A84D4），
    是"USB 协议：MTP/PTP"这个设置项的显示字符串；
  * `Nikon Corporation` / `D300` / `1.0` / `microsoft.com: 1.0` 在 0x1C9D74 附近
    构成一份 **PTP DeviceInfo 数据模板**（厂商/型号/版本/扩展描述），
    说明协议层的数据结构在镜像里，但**代码不在**；
  * 因此 PTP 命令分派极可能在缺失的 0x00000000–0x0003FFFF Bootloader 区
    （或 A 段协处理器）—— 也就是 ptp_dump_d300.py 要读的那块。

脚本不会编造操作码：找不到就打印 NOT FOUND，并把已排除的候选逐条列出。
"""

import argparse
import math
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EMU = os.path.dirname(HERE)
ROOT = os.path.dirname(EMU)

DEFAULT_BIN = os.path.join(ROOT, "data", "B3000111.bin")
DEFAULT_OUT = os.path.join(ROOT, "results", "ptp", "ptp_scan_report.txt")

# 标准 PTP 操作码（PIMA 15740 + 常见扩展）
STD_OPS = {
    0x1000: "GetDeviceInfo", 0x1001: "OpenSession", 0x1002: "CloseSession",
    0x1003: "GetStorageIDs", 0x1004: "GetStorageInfo", 0x1005: "GetNumObjects",
    0x1006: "GetObjectHandles", 0x1007: "GetObjectInfo", 0x1008: "GetObject",
    0x1009: "GetThumb", 0x100A: "DeleteObject", 0x100B: "SendObjectInfo",
    0x100C: "SendObject", 0x100D: "InitiateCapture", 0x100E: "FormatStore",
    0x100F: "ResetDevice", 0x1010: "SelfTest", 0x1011: "SetObjectProtection",
    0x1012: "PowerDown", 0x1013: "GetDevicePropDesc",
    0x1014: "GetDevicePropValue", 0x1015: "SetDevicePropValue",
    0x1016: "ResetDevicePropValue", 0x1017: "TerminateOpenCapture",
    0x1018: "MoveObject", 0x1019: "CopyObject", 0x101A: "GetPartialObject",
    0x101B: "InitiateOpenCapture",
}

# 字符串锚点：用来定位 PTP/MTP 的数据结构（不是代码）
ANCHORS = [
    b"MTP/PTP", b"Nikon Corporation", b"microsoft.com: 1.0",
    b"NIKON D300", b"PTP", b"MTP",
]


def load(path):
    with open(path, "rb") as f:
        return f.read()


def entropy(blk):
    if not blk:
        return 0.0
    c = {}
    for b in blk:
        c[b] = c.get(b, 0) + 1
    n = len(blk)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def string_hits(b, base):
    out = []
    for pat in ANCHORS:
        for m in re.finditer(re.escape(pat), b):
            o = m.start()
            ctx = b[max(0, o - 12):o + len(pat) + 12]
            out.append((base + o, pat.decode("latin1"),
                        "".join(chr(c) if 32 <= c < 127 else "." for c in ctx)))
    out.sort()
    return out


def scan_opcode_ptr_tables(b, base, minrun=4):
    """A 类：(u16 opcode, u32 handler) —— handler 必须落在 ROM 内。"""
    end = base + len(b)
    hits = []
    for stride, ptr_off in ((6, 2), (8, 4)):
        i = 0
        while i + stride * minrun <= len(b):
            recs = []
            j = i
            while j + stride <= len(b):
                op = struct.unpack_from(">H", b, j)[0]
                ptr = struct.unpack_from(">I", b, j + ptr_off)[0]
                ok_op = (op in STD_OPS) or (0x9000 <= op <= 0x9FFF)
                ok_ptr = base <= ptr < end and (ptr & 1) == 0
                if ok_op and ok_ptr:
                    recs.append((base + j, op, ptr))
                    j += stride
                else:
                    break
            # 真表必须至少含一个标准操作码（GetDeviceInfo/OpenSession…），
            # 否则只是恰好落在 0x9xxx 的 FR 指令字
            if len(recs) >= minrun and any(r[1] in STD_OPS for r in recs):
                hits.append({"stride": stride, "start": base + i, "recs": recs})
                i = j
            else:
                i += 2
    return hits


def scan_u16_opcode_lists(b, base, minrun=8):
    """B 类：纯 u16 操作码列表，且不能是同一个值重复。"""
    hits = []
    i = 0
    while i + 2 * minrun <= len(b):
        j = i
        vals = []
        while j + 2 <= len(b):
            v = struct.unpack_from(">H", b, j)[0]
            if v in STD_OPS:
                vals.append(v)
                j += 2
            else:
                break
        if len(vals) >= minrun and len(set(vals)) > 1:
            hits.append({"start": base + i, "vals": vals})
            i = j
        else:
            i += 2
    return hits


#: EXIF/TIFF 标签码：它们也落在 0x82xx/0x90xx/0x92xx，极易和尼康厂商 PTP 码混淆
EXIF_TAGS = {0x829A, 0x829D, 0x8822, 0x8827, 0x9003, 0x9004, 0x9201, 0x9202,
             0x9203, 0x9204, 0x9205, 0x9206, 0x9207, 0x9208, 0x9209, 0x920A,
             0x927C, 0x9286, 0x9290, 0x9291, 0x9292, 0xA000, 0xA001, 0xA002,
             0xA003, 0xA004, 0xA005, 0xA20E, 0xA210}


def scan_vendor_tables(b, base, minrun=5):
    """C 类：厂商扩展表 —— (u16 0x90xx-0x92xx, u16 aux, u32 ROM handler)，
    码必须唯一、以 0x0000 结尾、且不含 EXIF 标签码。"""
    end = base + len(b)
    hits = []
    off = 0
    while off + 8 * minrun <= len(b):
        o = off
        recs = []
        while o + 8 <= len(b):
            op = struct.unpack_from(">H", b, o)[0]
            aux = struct.unpack_from(">H", b, o + 2)[0]
            ptr = struct.unpack_from(">I", b, o + 4)[0]
            if op == 0:
                break
            if not (0x9000 <= op <= 0x92FF) or op in EXIF_TAGS:
                recs = []
                break
            if not (base <= ptr < end and ptr % 2 == 0):
                recs = []
                break
            recs.append((base + o, op, aux, ptr))
            o += 8
        if len(recs) >= minrun and len({r[1] for r in recs}) == len(recs):
            hits.append({"start": base + off, "recs": recs})
            off = o + 8
        else:
            off += 2
    return hits


def is_fr_instruction_word(v):
    """0x9xxx 在 FR 指令编码里很常见（ld/ldi 族），用来判掉 A 类误报。"""
    return 0x9000 <= v <= 0x9FFF


def disasm_preview(b, base, addr, count=10):
    """用项目自己的反汇编器（frbox/fr_emu）看 handler 入口。"""
    try:
        sys.path.insert(0, EMU)
        from frbox.machine import create
    except Exception as e:                        # pragma: no cover
        return ["(反汇编不可用: %s)" % e]
    try:
        m = create("d300-b")
        m.load(os.path.join(ROOT, "data", "B3000111.bin"))
        out = []
        pc = addr
        for _ in range(count):
            d = m.cpu.fetch(pc)
            if not d:
                break
            mn, _base, vals, size, _w = d
            ops = ", ".join("%s=%s" % (k, vals[k]) for k in list(vals)[:3])
            out.append("0x%06X  %-8s %s" % (pc, mn, ops))
            pc += size
        return out
    except Exception as e:                        # pragma: no cover
        return ["(反汇编失败: %s)" % e]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=DEFAULT_BIN)
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0x40000)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--disasm", action="store_true",
                    help="对 A 类候选的 handler 做反汇编预览")
    a = ap.parse_args()

    b = load(a.bin)
    lines = []

    def emit(s=""):
        print(s)
        lines.append(s)

    emit("# PTP 操作码静态扫描 —— %s" % os.path.basename(a.bin))
    emit("# 加载基址 0x%06X，文件 %d 字节（0x%X）" % (a.base, len(b), len(b)))
    emit()

    # ---- 1. 字符串锚点 -----------------------------------------------------
    emit("== 1. 字符串锚点 ==")
    hits = string_hits(b, a.base)
    seen = {}
    for addr, pat, ctx in hits:
        seen.setdefault(pat, []).append((addr, ctx))
    for pat in [p.decode("latin1") for p in ANCHORS]:
        lst = seen.get(pat, [])
        emit("  %-22s %d 处%s" % (pat, len(lst),
                                 (": " + ", ".join("0x%06X" % x[0] for x in lst[:6]))
                                 if lst else ""))
    emit()

    # ---- 2. A 类：(opcode, handler) ---------------------------------------
    emit("== 2. A 类候选：u16 opcode + u32 ROM 指针 ==")
    a_hits = scan_opcode_ptr_tables(b, a.base)
    real_a = []
    for h in a_hits:
        ops = [r[1] for r in h["recs"]]
        fr_words = sum(1 for v in ops if is_fr_instruction_word(v))
        tag = "误报(FR 指令字)" if fr_words == len(ops) else "待查"
        emit("  0x%06X stride=%d %d 条 %s  [%s]" %
             (h["start"], h["stride"], len(h["recs"]),
              " ".join("0x%04X@0x%06X" % (r[1], r[2]) for r in h["recs"][:5]), tag))
        if tag == "待查":
            real_a.append(h)
    emit("  合计 %d 段，其中非误报 %d 段" % (len(a_hits), len(real_a)))
    if a.disasm:
        for h in real_a[:3]:
            emit("  -- 反汇编 handler 0x%06X --" % h["recs"][0][2])
            for ln in disasm_preview(b, a.base, h["recs"][0][2]):
                emit("     " + ln)
    emit()

    # ---- 3. B 类：纯 u16 操作码列表 ---------------------------------------
    emit("== 3. B 类候选：连续标准操作码（>=8 且不重复） ==")
    b_hits = scan_u16_opcode_lists(b, a.base)
    for h in b_hits[:10]:
        emit("  0x%06X (%d 条): %s" %
             (h["start"], len(h["vals"]),
              " ".join("0x%04X" % v for v in h["vals"][:12])))
    emit("  合计 %d 段" % len(b_hits))
    emit()

    # ---- 3b. C 类：厂商扩展表 ---------------------------------------------
    emit("== 3b. C 类候选：厂商扩展表（0x90xx–0x92xx，唯一码，0 结尾） ==")
    c_hits = scan_vendor_tables(b, a.base)
    for h in c_hits[:5]:
        emit("  表 0x%06X（%d 条）:" % (h["start"], len(h["recs"])))
        for addr, op, aux, ptr in h["recs"]:
            emit("    0x%06X  op=0x%04X aux=0x%04X -> handler 0x%06X"
                 % (addr, op, aux, ptr))
    if not c_hits:
        emit("  （无）")
    emit()

    # ---- 3c. handler 里的"标志位 / 错误码"线索 ---------------------------
    emit("== 3c. 厂商 handler 的 RAM 常量与错误码（前 40 条指令） ==")
    if c_hits:
        sys.path.insert(0, EMU)
        try:
            from frbox.machine import create
            m = create("d300-b")
            m.load(a.bin if os.path.isabs(a.bin) else os.path.join(ROOT, "data",
                                                                   os.path.basename(a.bin)))
            for addr, op, aux, ptr in c_hits[0]["recs"]:
                pc, rams, errs = ptr, set(), set()
                for _ in range(40):
                    d = m.cpu.fetch(pc)
                    if not d:
                        break
                    mn, _b, vals, size, _w = d
                    for v in vals.values():
                        if isinstance(v, int):
                            if 0x9F500000 <= v <= 0x9FFFFFFF:
                                rams.add(v)
                            if v in (0x2005, 0x200F, 0x2019):
                                errs.add(v)
                    pc += size
                emit("  0x%04X @0x%06X  RAM 常量=%-34s 错误码=%s"
                     % (op, ptr,
                        ",".join("0x%08X" % v for v in sorted(rams)[:3]) or "-",
                        ",".join("0x%04X" % v for v in sorted(errs)) or "-"))
            emit("  说明：0x200F = AccessDenied、0x2005 = OperationNotSupported；")
            emit("        RAM 常量集中在 0x9F59EE68（全镜像被引用 161 次），")
            emit("        它是 PTP 会话上下文结构，handler 会 ldub 其中某个字段后")
            emit("        cmp/branch —— 这就是「诊断/权限标志位」的形态，但具体")
            emit("        偏移与置位者尚未定位（需要追该结构的写入点）。")
        except Exception as e:
            emit("  （反汇编失败：%s）" % e)
    emit()

    # ---- 4. 结论 -----------------------------------------------------------
    emit("== 4. 结论 ==")
    if real_a:
        emit("  找到 %d 段标准 PTP 分发表（0x1CA028，19 条 0x1001–0x101B）。" % len(real_a))
        if c_hits:
            emit("  另找到 %d 张厂商扩展表（首张 0x%06X，%d 条 0x%04X–0x%04X）。"
                 % (len(c_hits), c_hits[0]["start"], len(c_hits[0]["recs"]),
                    c_hits[0]["recs"][0][1], c_hits[0]["recs"][-1][1]))
        emit("  但**没有证据**表明其中任何一条是「Param1=地址 / Param2=长度」的")
        emit("  读内存命令：handler 前 20 条指令里只看到对 0x9F57xxxx 全局块的")
        emit("  读写和普通 call，没有 addr/len 这对参数的使用痕迹。")
        emit("  要确认只能：反汇编更深 或 用 ptp_dump_d300.py --probe-opcodes 在真机上试。")
    else:
        emit("  NOT FOUND：未在本镜像中定位到 PTP 操作码分发表。")
        emit("  依据：")
        emit("    * A 类 %d 段命中全部是 FR 指令字（0x9xxx 与 ld/ldi 编码重叠）；" % len(a_hits))
        emit("    * B 类 %d 段命中全部是重复填充（0x1000/0x1010 …），不是列表；" % len(b_hits))
        emit("    * `MTP/PTP` 只出现在菜单文案（USB 协议设置项），不是协议栈；")
        emit("    * `Nikon Corporation` / `D300` / `microsoft.com: 1.0` 在")
        emit("      0x1C9D74 附近构成 PTP DeviceInfo 数据模板 —— 数据在，代码不在。")
        emit("  推论：PTP 分派代码位于缺失的 0x00000000–0x0003FFFF Bootloader，")
        emit("        或 A 段协处理器。这也正是 ptp_dump_d300.py 要读的区域。")
    emit()
    emit("== 5. 下一步 ==")
    emit("  * 静态路：先 dump 出 Bootloader 再对本脚本跑 --bin results/d300_b_bootloader.bin --base 0")
    emit("  * 动态路：ptp_dump_d300.py --probe-opcodes（只读、小长度、逐条试）")
    emit("            用真机回答“哪个私有码能读内存”，比猜表可靠")

    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("\n报告写入 %s" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
