#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r15_flag4_chain.py —— R15-A（纯静态）：Task6 `wai_flg(4, 0x780)`
上游静态链分析与可失败断言探针。

背景（results/analysis/r14_flag4_sites.md、KNOWN_ISSUES.md）：
  * Task6 等待点 0xA7FC6 `sys_wai_flg(4, mask 0x780, mode 2)` = 0x080|0x100|0x200|0x400。
  * R14 已定位：vec 0x25 派发器 0x080DDA 读回调槽 0x3F07C（=0xA93AE）；
    0xA93AE 读 [0x560] bit3（低 4K MMIO，0x08；R15-C 更正，非 0x45658），条件成立则 set_flg(4, 0x400)；
    初始化 0xA8218..0xA822A 注册槽 0x3F020=0xA9560；0x3F0E4 为共享状态机槽。
  * 本探针纯静态：直接 `TABLE.decode` 反汇编 A3000111.bin（基址 0x80000，TBR=0xFFC00），
    解析向量表、槽注册点、set_flg/wai_flg 站点的寄存器常量，并对 0x45658 做立即数写者普查；门控寄存器归属按 R15-C 复核更正为 [0x560] bit3。
  * 不改 QEMU 源码、不重建、不碰 nikon_d300.c；无动态/快照依赖。

口径：可确定事实用 check() 硬断言；未闭环项只记 INFO，不计 PASS。

用法：
    python3 qemu-fr/tools/probe_r15_flag4_chain.py            # 静态全量
    python3 qemu-fr/tools/probe_r15_flag4_chain.py --static  # 同（本探针无动态路径）

退出码：0=全部 PASS；1=有 FAIL；2=固件缺失/环境错误。
"""
import argparse
import json
import os
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))

EMU_DIR = os.path.join(REPO, "emu")
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

FWA = os.environ.get("FWA", os.path.join(REPO, "data", "A3000111.bin"))

# ---- 静态校准常量（来自既有静态分析，非本探针猜测）----
FW_BASE = 0x80000
TBR = 0xFFC00
FW_SIZE = 0x80002

# 向量号 ↔ 派发器地址（A 段向量表，倒序地址 0xFFC00+(255-vec)*4）
VEC_DISPATCHERS = {
    0x11: 0x0809F0,   # 读槽 0x3F020
    0x23: 0x080D8A,   # 读槽 0x3F074
    0x24: 0x080DB2,   # 读槽 0x3F078
    0x25: 0x080DDA,   # 读槽 0x3F07C（R14 起点）
    0x26: 0x080E02,   # 读槽 0x3F080
    0x28: 0x080E2A,   # 读槽 0x3F084 / 0x3F088
}

# 派发器内 ldi:20 指令 PC → 读取的槽地址
DISPATCHER_SLOTS = {
    0x080D92: 0x3F074,
    0x080DBA: 0x3F078,
    0x080DE2: 0x3F07C,
    0x080E0A: 0x3F080,
    0x080E34: 0x3F084,
    0x080E38: 0x3F088,
    0x0809FA: 0x3F020,
}

# set_flg(4, mask) 站点：PC → 期望掩码（svc 0xD0）
SET4_SITES = {
    0xA93A6: 0x100,
    0xA93FA: 0x400,
    0xA9444: 0x400,
    0xA9474: 0x80,
    0xA953E: 0x80,
    0xA9612: 0x200,
    0xA9636: 0x200,
    0xA9652: 0x200,
}

WAIT_SITE = 0xA7FC6     # wai_flg(4, 0x780, mode 2)
WAIT_FLAG = 4
WAIT_MASK = 0x780
WAIT_MODE = 2

ART_DIR = Path(REPO) / "results" / "analysis" / "artifacts" / "r15_flag4_chain"


# ---------------------------------------------------------------- 结果收集
class Report:
    def __init__(self):
        self.checks = []   # (name, ok, detail)
        self.infos = []    # (topic, msg)
        self.static = {}

    def check(self, name, cond, detail=""):
        self.checks.append((name, bool(cond), detail))

    def info(self, topic, msg):
        self.infos.append((topic, msg))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


# ---------------------------------------------------------------- 解码辅助
def load_firmware():
    with open(FWA, "rb") as f:
        return f.read()


def _decode(data, pc):
    if pc < FW_BASE or pc - FW_BASE + 2 > len(data):
        return None
    from fr_emu import TABLE
    return TABLE.decode(data, pc - FW_BASE)


def ldi_const(data, pc):
    """返回该 ldi 指令的立即数；非 ldi 返回 None。"""
    t = _decode(data, pc)
    if t is None:
        return None
    mn, _, vals, _, _ = t
    if mn == "ldi:8":
        return vals.get("i8")
    if mn == "ldi:20":
        return vals.get("i20")
    if mn == "ldi:32":
        return vals.get("i32")
    return None


def recover(data, int_pc, start):
    """从 start 线性解码到 int_pc，回收寄存器立即数常量。
    D0 set_flg：r4=id, r5=mask；D2 wai_flg：r5=id, r6=mask, r7=mode；r12=svc。"""
    reg = {}
    pc = start
    while pc < int_pc:
        t = _decode(data, pc)
        if t is None:
            break
        mn, _, vals, nb, _ = t
        ri = vals.get("ri")
        if mn == "ldi:8":
            reg[ri] = vals.get("i8")
        elif mn == "ldi:20":
            reg[ri] = vals.get("i20")
        elif mn == "ldi:32":
            reg[ri] = vals.get("i32")
        elif mn == "mov":
            reg[ri] = None
        elif mn in ("ld", "lduh", "ldub"):
            reg[ri] = None
        pc += nb
    return reg


def parse_vector_table(data):
    table = {}
    for vec in range(256):
        addr = TBR + (255 - vec) * 4
        val = struct.unpack_from(">I", data, addr - FW_BASE)[0]
        table[vec] = {"addr": addr, "handler": val}
    return table


def slot_census(data, target):
    """全镜像普查：立即数等于 target 的 ldi 指令及紧随指令类别。"""
    hits = []
    pc = FW_BASE
    while pc < FW_BASE + len(data):
        t = _decode(data, pc)
        if t is None:
            pc += 2
            continue
        mn, _, vals, nb, _ = t
        imm = vals.get("i20") if mn == "ldi:20" else (
            vals.get("i32") if mn == "ldi:32" else None)
        if imm == target:
            nxt = _decode(data, pc + nb)
            after = nxt[0] if nxt else "??"
            hits.append({"pc": "0x%06X" % pc, "imm": "0x%X" % target,
                         "next": after})
        pc += nb
    return hits


# ---------------------------------------------------------------- 静态分析
def static_analysis(rep):
    data = load_firmware()
    vec = parse_vector_table(data)

    rep.static["firmware"] = {"path": FWA, "size": len(data),
                              "base": "0x%X" % FW_BASE, "tbr": "0x%X" % TBR}

    # ---- 1. 向量表映射 ----
    rep.check("固件尺寸 = 0x80002", len(data) == FW_SIZE,
              "size=0x%X" % len(data))

    for v, handler in VEC_DISPATCHERS.items():
        got = vec[v]["handler"]
        rep.check("vec 0x%02X -> 派发器 0x%06X" % (v, handler),
                  got == handler, "handler=0x%06X" % got)

    # ---- 2. 派发器读取槽位 ----
    for pc, slot in DISPATCHER_SLOTS.items():
        imm = ldi_const(data, pc)
        rep.check("派发器 0x%06X 读槽 0x%X" % (pc, slot),
                  imm == slot, "imm=0x%X" % (imm or 0))

    # ---- 3. 槽注册点（初始化 0xA8218..0xA822A）----
    # 0xA8218 r0=0xA93AE; 0xA821C r12=0x3F07C; 0xA8220 st
    rep.check("注册 0x3F07C ← 0xA93AE（值）",
              ldi_const(data, 0xA8218) == 0xA93AE,
              "r0=0x%X" % (ldi_const(data, 0xA8218) or 0))
    rep.check("注册 0x3F07C ← 槽地址",
              ldi_const(data, 0xA821C) == 0x3F07C,
              "r12=0x%X" % (ldi_const(data, 0xA821C) or 0))
    # 0xA8222 r0=0xA9560; 0xA8226 r12=0x3F020; 0xA822A st
    rep.check("注册 0x3F020 ← 0xA9560（值）",
              ldi_const(data, 0xA8222) == 0xA9560,
              "r0=0x%X" % (ldi_const(data, 0xA8222) or 0))
    rep.check("注册 0x3F020 ← 槽地址",
              ldi_const(data, 0xA8226) == 0x3F020,
              "r12=0x%X" % (ldi_const(data, 0xA8226) or 0))

    # ---- 4. Task6 等待点 A7FC6：wai_flg(4, 0x780, mode 2) ----
    reg = recover(data, WAIT_SITE, 0xA7FB0)
    rep.check("等待点 0xA7FC6 svc = 0xD2（wai_flg）",
              reg.get(12) == 0xD2, "r12=0x%X" % (reg.get(12) or 0))
    rep.check("等待点 0xA7FC6 flag id = 4",
              reg.get(5) == WAIT_FLAG, "r5=%s" % reg.get(5))
    rep.check("等待点 0xA7FC6 mask = 0x780",
              reg.get(6) == WAIT_MASK, "r6=0x%X" % (reg.get(6) or 0))
    rep.check("等待点 0xA7FC6 mode = 2（OR 等待）",
              reg.get(7) == WAIT_MODE, "r7=%s" % reg.get(7))

    # ---- 5. set_flg(4, mask) 站点逐点校验 ----
    # 每个站点起点取 int 前 16 字节内的常量表
    starts = {
        0xA93A6: 0xA9394, 0xA93FA: 0xA93DC, 0xA9444: 0xA9426,
        0xA9474: 0xA946C, 0xA953E: 0xA9536, 0xA9612: 0xA9608,
        0xA9636: 0xA962C, 0xA9652: 0xA9648,
    }
    for pc, expect in SET4_SITES.items():
        r = recover(data, pc, starts[pc])
        rep.check("set_flg(4, 0x%X) @ 0x%06X" % (expect, pc),
                  r.get(12) == 0xD0 and r.get(4) == 4 and r.get(5) == expect,
                  "svc=0x%X id=%s mask=0x%X" % (r.get(12) or 0, r.get(4),
                                                 r.get(5) or 0))

    # ---- 6. 共享槽自切换：0xA9320 把 0xA9616 写入 0x3F0E4 ----
    rep.check("自切换 0xA9318 r0 = 0xA9616",
              ldi_const(data, 0xA9318) == 0xA9616,
              "r0=0x%X" % (ldi_const(data, 0xA9318) or 0))
    rep.check("自切换 0xA931C r12 = 0x3F0E4",
              ldi_const(data, 0xA931C) == 0x3F0E4,
              "r12=0x%X" % (ldi_const(data, 0xA931C) or 0))

    # ---- 7. 槽 0x3F020 回调 0xA9560：自身不置 flag4 ----
    ints_in_9560 = 0
    pc = 0xA9560
    while pc < 0xA95F0:
        t = _decode(data, pc)
        if t is None:
            break
        if t[0] == "int":
            ints_in_9560 += 1
        pc += t[3]
    rep.check("0xA9560 回调体内不含 int（不直接置 flag4）",
              ints_in_9560 == 0, "ints=%d" % ints_in_9560)

    # ---- 8. 0x45658 状态字节立即数普查 ----
    census = slot_census(data, 0x45658)
    rep.static["state_byte_45658"] = {"target": "0x45658",
                                       "refs": census}
    ref_pcs = {h["pc"] for h in census}
    rep.check("0x45658 立即数引用共 3 处", len(census) == 3,
              "refs=%s" % sorted(ref_pcs))
    t_clear = _decode(data, 0xA6F22)
    t_clear_next = _decode(data, 0xA6F26)
    rep.check("0x45658 唯一直接写点 = 0xA6F22（清零 stb）",
              t_clear is not None and ldi_const(data, 0xA6F22) == 0x45658
              and t_clear_next is not None and t_clear_next[0] == "stb",
              "imm=0x%X next=%s" % (ldi_const(data, 0xA6F22) or 0,
                                    t_clear_next[0] if t_clear_next else "??"))
    # 负对照：普查不得误报一个 BITOP（bandl/borh/bandh/borl）写者
    rep.check("0x45658 无立即数 BITOP 置位写者",
              not any(h["next"] in ("bandl", "bandh", "borl", "borh")
                      for h in census),
              json.dumps(census, ensure_ascii=False))

    # ---- 9. 0xA93AE 门控：btstl #8 测 [0x560] bit3 ----
    # R15-C 复核更正：btstl 的操作数寄存器 ri=5 -> r5=0x560（低 4K MMIO），
    # 不是 r7=0x45658（RAM 状态字节）；详见 results/analysis/r15_a_vec25.md。
    t = _decode(data, 0xA93EA)
    r5_const = ldi_const(data, 0xA93B8)
    ri = t[2].get("ri") if t else None
    gate_ok = (t is not None and t[0] == "btstl" and t[2].get("u4") == 8
               and ri == 5 and r5_const == 0x560)
    rep.check("0xA93EA btstl #8 测 r5=0x560 的 bit3（R15-C 更正：非 0x45658）",
              gate_ok,
              "mn=%s u4=%s ri=%s r5=%s" % (t[0] if t else "??",
                                           t[2].get("u4") if t else None,
                                           ri,
                                           ("0x%X" % r5_const) if r5_const else None))

    # ---- 信息项（未闭环，不计 PASS）----
    rep.info("向量表", json.dumps(
        {("0x%02X" % v): vec[v]["handler"] for v in VEC_DISPATCHERS},
        ensure_ascii=False))
    rep.info("set4 站点", json.dumps(
        ["0x%06X" % p for p in sorted(SET4_SITES)], ensure_ascii=False))
    rep.info("0x45658 引用", json.dumps(census, ensure_ascii=False))
    rep.info("未闭环", "0x45658 bit3 的间接置位点未在 A 段立即数扫描中找到；"
              "需动态 watchpoint（经描述符/指针写入）闭环。")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--static", action="store_true", help="仅静态（本探针无动态路径）")
    args = ap.parse_args()

    rep = Report()
    if not os.path.isfile(FWA):
        rep.check("固件 A3000111.bin 存在", os.path.isfile(FWA), FWA)
        _flush(rep, None)
    else:
        static_analysis(rep)
        ART_DIR.mkdir(parents=True, exist_ok=True)
        _flush(rep, ART_DIR)

    if rep.n_fail:
        return 1
    return 0


def _flush(rep, art_dir):
    for topic, msg in rep.infos:
        print("[INFO] %s: %s" % (topic, msg))
    for name, ok, detail in rep.checks:
        print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                             (" — " + detail) if detail else ""))
    print("SUMMARY PASS=%d FAIL=%d" % (rep.n_pass, rep.n_fail))
    if art_dir is not None:
        payload = {"static": rep.static,
                   "checks": [{"name": n, "ok": ok, "detail": d}
                              for n, ok, d in rep.checks],
                   "infos": [{"topic": t, "msg": m} for t, m in rep.infos]}
        (art_dir / "static.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
