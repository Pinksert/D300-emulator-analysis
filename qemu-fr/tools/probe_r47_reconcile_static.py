#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r47_reconcile_static.py —— Round 47 三路窄化复核 + R46 口径更正（纯静态）

背景：Round 46 遗留把 0x120F44 语义、D453 bit6/D442 bit5/A106B/A10EE 写者、
0x14E602 算法列为未决。本轮逐项回查既有报告并重新做静态数据流：
  R47-A：0x120F44 语义（已冻结为 3 个 u16 全 0 + 0x50000107 bit6==0 才返回 0）；
         D442 bit5 写者并非未知——2026-12-22 probe_d442_event22_chain.py 已实测
         0x15CD3A (r9=D442) 自然置位；静态另见 0x15CA04/0x15CE38 置位、
         0x15CA08/0x15CBAE/0x15CD44/0x15CE3C 清位；D453 bit6 直接字面量写者
         仍未定位（53 处字面量引用；门/功能读点 0x17A72E、0x13817A 均为 btsth#4）。
  R47-B：定位 A106B=2 长期缺失写者：0x164468 命令尾处理在 0x1644CA 经
         r10=0x9F5A0D00 + r13=0x36B 写 A106B；r0 由 0x1644A0 读
         u16[0x9F5B4A98]==0x90F0 分支：相等 → call 0x199426 后 r0=2，
         不等 → sys_clr_flg 后 r0=1。静态直写形式汇总：0x1644CA(1/2)、
         0x170818(0, [r8]==1 && r10!=0 时)、0x170838(1, [r8]!=1 时)、
         0x198038(0)；D00 基址 +0x36B 只有 0x1644CA 一处写。
         u8[0x9F5A10EE] 写者：0x17D010=1（call 0x17BAEE 返回 0，等价
         u32[0x9F59EEC4]==0xC）与 0x199042=0（读 +0x3F0==0 后清 +0x3EE/+0x3EF）；
         7 处字面量引用全为 ldub 读。
  R47-C：口径更正 R46-A：0x14E602 不是“校验算法”，而是 flash 记录区编程包装：
         st dr1; enter #4; ldi:32 #0x9F58C012,r12; call r12; leave; ret
         （SDRAM 0x9F58C012 = 源 ROM 0x28156E，见 docs/cf-fw-update-chain.md 与
         fw_update_ac50_context.md）；兄弟 0x14E5F0 调 0x9F58BF8A 擦除，
         0x14E614 调 0x9F58BCF2 主升级。

口径：纯静态反汇编/全镜像扫描 + 既有报告文本核对，0 例新 QEMU。
退出码：0=PASS，1=FAIL。
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / 'emu'))
from fr_emu import TABLE  # noqa: E402

B_BASE = 0x40000
CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'meta': {'probe': 'probe_r47_reconcile_static.py', 'round': '47-A/B/C',
                   'note': '纯静态镜像译码 + 既有报告核对，0 例新 QEMU'},
          'a': {}, 'b': {}, 'c': {}, 'summary': {}}

IMMS = {
    0x120F44, 0x9F58D442, 0x9F58D453, 0x9F5A106B, 0x9F5A10EE, 0x9F5A0D00,
    0x9F5B4A98, 0x9F59EE68, 0x9F595AB2, 0x9F59EEC4, 0x9F5A31F8, 0x9F5A31F4,
    0x9F5A31EC, 0x50000107, 0x90F0, 0x164468, 0x17CFF2, 0x19900E, 0x198004,
    0x14E602, 0x14E5F0, 0x14E614, 0x9F58C012, 0x9F58BF8A, 0x9F58BCF2,
    0x17BAEE, 0x199426, 0x16F1B4, 0x14EA34, 0x14EB54, 0x169762, 0x242B8A,
}
CALLS = {0x120F44, 0x164468, 0x17CFF2, 0x19900E, 0x198004, 0x14E602,
         0x14E5F0, 0x199426, 0x17BAEE, 0x16BDA8, 0x199272, 0x199062,
         0x16F1B4, 0x15410A, 0x17BAEE}


def check(name, cond, detail=''):
    if cond:
        CHK['pass'] += 1
        print('PASS  %s' % name, flush=True)
    else:
        CHK['fail'] += 1
        print('FAIL  %s  %s' % (name, detail), flush=True)


def info(name, detail=''):
    INFOS.append({'name': name, 'detail': detail})
    print('INFO  %s  %s' % (name, detail), flush=True)


def static_info(name, detail=''):
    STATIC.append({'name': name, 'detail': detail})
    print('STATIC  %s  %s' % (name, detail), flush=True)


def sx(x, n):
    return x - (1 << n) if x & (1 << (n - 1)) else x


def dec(fw, base, va):
    off = va - base
    if off < 0 or off >= len(fw):
        return None
    d = TABLE.decode(fw, off)
    if not d:
        return None
    return d[0], d[2], d[3]


def walk(fw, base, va, n):
    out, pc = [], va
    for _ in range(n):
        d = dec(fw, base, pc)
        if not d:
            break
        out.append({'pc': pc, 'mn': d[0], 'vals': d[1], 'len': d[2]})
        pc += d[2]
    return out


def target_of(pc, v):
    if 'rel9' in v:
        return (pc + 2 + sx(v['rel9'], 8) * 2) & 0xFFFFFFFF
    if 'rel12' in v:
        return (pc + 2 + sx(v['rel12'], 11) * 2) & 0xFFFFFFFF
    return None


def scan_fw(fw, base, imm_set, call_set):
    """单次线性全镜像译码：收集 ldi:32/ldi:20 立即数命中 + rel12 call 目标。"""
    lits = {x: [] for x in imm_set}
    calls = {x: [] for x in call_set}
    pc, end = base, base + len(fw)
    while pc < end:
        off = pc - base
        if fw[off:off + 4] == b'\xff\xff\xff\xff':
            pc += 4
            continue
        d = TABLE.decode(fw, off)
        if not d or d[3] <= 0:
            pc += 2
            continue
        mn, v, ln = d[0], d[2], d[3]
        if mn in ('ldi:32', 'ldi:20'):
            imm = v.get('i32', v.get('i20'))
            if imm in lits:
                lits[imm].append(pc)
        if mn in ('call', 'call:d') and 'rel12' in v:
            t = target_of(pc, v)
            if t in calls:
                calls[t].append((pc, mn))
        pc += ln
    return lits, calls


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='')
    args = ap.parse_args()

    fw_b = (REPO / 'data' / 'B3000112.bin').read_bytes()
    b_lits, b_calls = scan_fw(fw_b, B_BASE, IMMS, CALLS)

    def IB(va, mn, **kw):
        d = dec(fw_b, B_BASE, va)
        if not d or d[0] != mn:
            return False
        return all(d[1].get(k) == v for k, v in kw.items())

    def XB(va, mn, **kw):
        d = dec(fw_b, B_BASE, va)
        detail = 'got=%r' % (d,)
        check('B 0x%06X %s %s' % (va, mn, kw), IB(va, mn, **kw), detail)

    def tgt(va):
        d = dec(fw_b, B_BASE, va)
        return target_of(va, d[1]) if d else None

    # ================= R47-A: 0x120F44 + D442/D453 =================
    XB(0x120F44, 'ldi:32', i32=0x9F5A31F8, ri=12)
    XB(0x120F4A, 'lduh', rj=12, ri=0)
    XB(0x120F4C, 'cmp', u4=0, ri=0)
    check('A1 0x120F4E beq -> 0x120F54（u16[31F8]==0 继续）',
          IB(0x120F4E, 'beq') and tgt(0x120F4E) == 0x120F54, tgt(0x120F4E))
    check('A2 0x120F50 bra:d -> 0x120F82（u16[31F8]!=0 返回 1）',
          IB(0x120F50, 'bra:d') and tgt(0x120F50) == 0x120F82, tgt(0x120F50))
    XB(0x120F52, 'ldi:8', i8=1, ri=4)
    XB(0x120F54, 'ldi:32', i32=0x9F5A31F4, ri=12)
    XB(0x120F5A, 'lduh', rj=12, ri=0)
    XB(0x120F5C, 'cmp', u4=0, ri=0)
    check('A3 0x120F5E beq -> 0x120F64（u16[31F4]==0 继续）',
          IB(0x120F5E, 'beq') and tgt(0x120F5E) == 0x120F64, tgt(0x120F5E))
    check('A4 0x120F60 bra:d -> 0x120F82（u16[31F4]!=0 返回 1）',
          IB(0x120F60, 'bra:d') and tgt(0x120F60) == 0x120F82, tgt(0x120F60))
    XB(0x120F62, 'ldi:8', i8=1, ri=4)
    XB(0x120F64, 'ldi:32', i32=0x9F5A31EC, ri=12)
    XB(0x120F6A, 'lduh', rj=12, ri=0)
    XB(0x120F6C, 'cmp', u4=0, ri=0)
    check('A5 0x120F6E beq -> 0x120F74（u16[31EC]==0 继续检查 MMIO）',
          IB(0x120F6E, 'beq') and tgt(0x120F6E) == 0x120F74, tgt(0x120F6E))
    check('A6 0x120F70 bra:d -> 0x120F82（u16[31EC]!=0 返回 1）',
          IB(0x120F70, 'bra:d') and tgt(0x120F70) == 0x120F82, tgt(0x120F70))
    XB(0x120F72, 'ldi:8', i8=1, ri=4)
    XB(0x120F74, 'ldi:32', i32=0x50000107, ri=0)
    XB(0x120F7A, 'btsth', u4=4, ri=0)
    check('A7 0x120F7C bne:d -> 0x120F82（0x50000107 bit6==1 返回 1）',
          IB(0x120F7C, 'bne:d') and tgt(0x120F7C) == 0x120F82, tgt(0x120F7C))
    XB(0x120F7E, 'ldi:8', i8=1, ri=4)
    XB(0x120F80, 'ldi:8', i8=0, ri=4)
    XB(0x120F82, 'ret')
    check('A8 0x120F44 字面量引用 11 处且含 gate A 0x17A71E、gate B 0x17A7B2',
          len(b_lits[0x120F44]) == 11 and 0x17A71E in b_lits[0x120F44]
          and 0x17A7B2 in b_lits[0x120F44], b_lits[0x120F44])
    XB(0x17A71E, 'ldi:32', i32=0x120F44, ri=12)
    XB(0x17A724, 'call')
    XB(0x17A7B2, 'ldi:32', i32=0x120F44, ri=12)

    # D442 70 literal refs; r8/r9 dataflow set/clear bit5
    check('A9 0x9F58D442 字面量引用 70 处（全镜像线性扫描）',
          len(b_lits[0x9F58D442]) == 70, len(b_lits[0x9F58D442]))
    XB(0x15C90A, 'ldi:32', i32=0x9F58D442, ri=8)
    XB(0x15C910, 'ldi:32', i32=0x9F5905C4, ri=9)
    XB(0x15C9FC, 'ldi:8', i8=0x31, ri=0)
    XB(0x15C9FE, 'add', rj=9, ri=0)
    XB(0x15CA00, 'btsth', u4=2, ri=0)
    XB(0x15CA04, 'borh', u4=2, ri=8)
    XB(0x15CA08, 'bandh', u4=0xD, ri=8)
    check('A10 0x15C904 函数：r8=D442，0x15CA04 borh#2 置 bit5 / 0x15CA08 bandh#0xD 清 bit5',
          IB(0x15C90A, 'ldi:32', i32=0x9F58D442, ri=8)
          and IB(0x15CA04, 'borh', u4=2, ri=8)
          and IB(0x15CA08, 'bandh', u4=0xD, ri=8))
    XB(0x15CB58, 'ldi:32', i32=0x9F58D442, ri=9)
    XB(0x15CBAE, 'bandh', u4=0xD, ri=9)
    XB(0x15CBB0, 'borh', u4=4, ri=9)
    check('A11 0x15CB52 函数：r9=D442，0x15CBAE 清 bit5 后 0x15CBB0 置 bit6',
          IB(0x15CB58, 'ldi:32', i32=0x9F58D442, ri=9)
          and IB(0x15CBAE, 'bandh', u4=0xD, ri=9)
          and IB(0x15CBB0, 'borh', u4=4, ri=9))
    XB(0x15CB84, 'ldi:32', i32=0x15CD20, ri=12)
    XB(0x15CB8A, 'jmp')
    XB(0x15CD28, 'borh', u4=4, ri=9)
    XB(0x15CD2A, 'bandl', u4=3, ri=9)
    XB(0x15CD2C, 'ldi:32', i32=0x843E, ri=12)
    XB(0x15CD32, 'ldub', rj=12, ri=0)
    XB(0x15CD34, 'ldi:8', i8=1, ri=13)
    check('A12a 0x15CD36 and 对 [0x843E]&1 做掩码', IB(0x15CD36, 'and'))
    check('A12 0x15CD38 beq -> 0x15CD44（[0x843E]&1==0 清 bit5；!=0 落 0x15CD3A 置 bit5）',
          IB(0x15CD38, 'beq') and tgt(0x15CD38) == 0x15CD44
          and IB(0x15CD3A, 'borh', u4=2, ri=9)
          and IB(0x15CD44, 'bandh', u4=0xD, ri=9), tgt(0x15CD38))
    XB(0x15CE28, 'borh', u4=4, ri=9)
    XB(0x15CE2A, 'ldi:32', i32=0x843E, ri=12)
    XB(0x15CE30, 'ldub', rj=12, ri=0)
    check('A13 0x15CE38 borh#2,r9 置 bit5 / 0x15CE3C bandh#0xD,r9 清 bit5（另一 0x843E 分支）',
          IB(0x15CE38, 'borh', u4=2, ri=9)
          and IB(0x15CE3C, 'bandh', u4=0xD, ri=9))
    d442_rep = (REPO / 'results' / 'analysis' / 'd442_event22_chain.md').read_text(
        encoding='utf-8', errors='replace')
    d442_probe = (REPO / 'qemu-fr' / 'tools' / 'probe_d442_event22_chain.py').read_text(
        encoding='utf-8', errors='replace')
    check('A14 既有 2026-12-22 D442 自然链已闭环：报告含 0x15CD3A、探针常量 PC_BIT5_SET=0x0015CD3A',
          '0x15CD3A' in d442_rep and 'PC_BIT5_SET = 0x0015CD3A' in d442_probe)
    info('R47-A D442 结论',
         'D442 bit5 并非未定位：静态置位 0x15CA04/0x15CE38/0x15CD3A(r9=D442)，'
         '清位 0x15CA08/0x15CBAE/0x15CD44/0x15CE3C；自然链已由 probe_d442_event22_chain.py '
         '28/28 动态实证（CF CIS tuple 0x22→0x843E→0x15CD3A 0x42→0x62）。'
         'R46 将其列为遗留属回查遗漏，本轮更正。')

    check('A15 0x9F58D453 字面量引用 53 处（全镜像线性扫描）',
          len(b_lits[0x9F58D453]) == 53, len(b_lits[0x9F58D453]))
    XB(0x17A72E, 'ldi:32', i32=0x9F58D453, ri=0)
    XB(0x17A734, 'btsth', u4=4, ri=0)
    check('A16 gate A cond2：0x17A734 btsth#4,r0 测 D453 bit6（掩码 0x40），只读',
          IB(0x17A734, 'btsth', u4=4, ri=0))
    XB(0x13817A, 'ldi:32', i32=0x9F58D453, ri=0)
    XB(0x138180, 'btsth', u4=4, ri=0)
    check('A17 按键门 0x13817A/0x138180 同样只 btsth#4 读 D453 bit6',
          IB(0x13817A, 'ldi:32', i32=0x9F58D453, ri=0)
          and IB(0x138180, 'btsth', u4=4, ri=0))
    # 直接字面量数据流跟踪：字面量装载到寄存器后，跟踪该寄存器直到被
    # 覆盖或发生 store/bitop；只有真正用该地址做位操作/存储才计“直接写”。
    BITOPS = ('bandl', 'borl', 'beorl', 'bandh', 'borh', 'beorh')
    DEST_OPS = ('ldi:32', 'ldi:20', 'ldi:8', 'ld', 'ldub', 'lduh', 'mov',
                'add', 'add2', 'sub', 'and', 'or', 'xor', 'lsl', 'lsr',
                'lsl2', 'lsr2', 'extsb', 'extsh')
    d453_direct = []
    for p in b_lits[0x9F58D453]:
        d0 = dec(fw_b, B_BASE, p)
        if not d0:
            continue
        reg = d0[1].get('ri')
        q = p + d0[2]
        for _ in range(14):
            d = dec(fw_b, B_BASE, q)
            if not d:
                break
            mn, v, ln = d
            if mn in BITOPS and v.get('ri') == reg:
                d453_direct.append((p, q, mn, v.get('u4')))
            elif mn in ('st', 'sth', 'stb') and v.get('rj') == reg:
                d453_direct.append((p, q, mn, None))
                break
            elif mn in DEST_OPS and v.get('ri') == reg:
                break
            q += ln
    d453_direct_dedup = sorted(set(d453_direct))
    d453_bit6_writes = [x for x in d453_direct_dedup
                        if (x[2] == 'borh' and x[3] == 4)
                        or (x[2] == 'bandh' and x[3] == 0xB)]
    check('A18 D453 直接字面量位操作仅命中 0x18C88C borh#1 / 0x18C890 bandh#0xE（操作 bit0）；'
          'bit6 直接写者（borh#4 / bandh#0xB）仍为空',
          d453_direct_dedup == [(0x18C87E, 0x18C88C, 'borh', 1),
                                (0x18C87E, 0x18C890, 'bandh', 0xE)]
          and d453_bit6_writes == [],
          (d453_direct_dedup, d453_bit6_writes))
    XB(0x18C87E, 'ldi:32', i32=0x9F58D453, ri=0)
    XB(0x18C884, 'ldub', rj=8, ri=1)
    XB(0x18C886, 'ldi:8', i8=1, ri=13)
    XB(0x18C88A, 'beq')
    XB(0x18C88C, 'borh', u4=1, ri=0)
    XB(0x18C890, 'bandh', u4=0xE, ri=0)
    check('A18a 0x18C87E..0x18C890 只按 [r8]&1 写 D453 bit0（borh#1 / bandh#0xE），'
          '不触及 bit6',
          IB(0x18C88C, 'borh', u4=1, ri=0)
          and IB(0x18C890, 'bandh', u4=0xE, ri=0))
    static_info('R47-A D453 未决',
                '直接字面量写者仅操作 D453 bit0（0x18C88C borh#1 / 0x18C890 bandh#0xE）；'
                'bit6 直接写者（borh #4 / bandh #0xB）未定位；既有自然观测值 D453=0x00；'
                '间接/结构指针写者仍未闭环。')

    # ================= R47-B: A106B=2 writer + A10EE writers =================
    check('B1 0x9F5A0D00 字面量 57 处、0x9F5A106B 字面量 36 处、0x9F5A10EE 字面量 7 处',
          len(b_lits[0x9F5A0D00]) == 57 and len(b_lits[0x9F5A106B]) == 36
          and len(b_lits[0x9F5A10EE]) == 7,
          (len(b_lits[0x9F5A0D00]), len(b_lits[0x9F5A106B]), len(b_lits[0x9F5A10EE])))

    # 0x164468 新写者 0x1644CA：value 2 iff u16[0x9F5B4A98]==0x90F0 else 1
    XB(0x164468, 'stm1')
    XB(0x16446A, 'ldi:32', i32=0x9F5B4A98, ri=9)
    XB(0x164470, 'ldi:32', i32=0x9F59EE68, ri=8)
    XB(0x164478, 'ldi:8', i8=0xCC, ri=13)
    check('B2 0x16447A ld r8,r0 读 u32[0x9F59EE68+0xCC]；0x16447C 装 r10=0x9F5A0D00',
          IB(0x16447A, 'ld', rj=8, ri=0)
          and IB(0x16447C, 'ldi:32', i32=0x9F5A0D00, ri=10))
    XB(0x164482, 'cmp', u4=0, ri=0)
    check('B3 0x164484 bne -> 0x1644E2（GP+0xCC != 0 直接返回，不写 A106B）',
          IB(0x164484, 'bne') and tgt(0x164484) == 0x1644E2, tgt(0x164484))
    XB(0x164486, 'ldi:8', i8=0x62, ri=13)
    XB(0x164488, 'lduh', rj=8, ri=4)
    XB(0x16448A, 'ldi:20', i20=0x1002, ri=0)
    XB(0x16448E, 'cmp', rj=0, ri=4)
    check('B4 0x164490 bne -> 0x1644E0（命令码 [GP+0x62] != 0x1002 跳过 A106B 写）',
          IB(0x164490, 'bne') and tgt(0x164490) == 0x1644E0, tgt(0x164490))
    XB(0x164492, 'ldi:32', i32=0xDFFFFFFF, ri=5)
    XB(0x164498, 'ldi:8', i8=0xD1, ri=12)
    XB(0x16449A, 'ldi:8', i8=0x0E, ri=4)
    XB(0x16449C, 'extsb', ri=12)
    XB(0x16449E, 'int', u8=0x40)
    check('B5 0x164492..9E 调 sys_clr_flg(0x0E, 0xDFFFFFFF)',
          IB(0x16449A, 'ldi:8', i8=0x0E, ri=4)
          and IB(0x164492, 'ldi:32', i32=0xDFFFFFFF, ri=5)
          and IB(0x16449E, 'int', u8=0x40))
    XB(0x1644A0, 'lduh', rj=9, ri=0)
    XB(0x1644A2, 'ldi:20', i20=0x90F0, ri=1)
    XB(0x1644A6, 'cmp', rj=1, ri=0)
    check('B6 0x90F0 立即数全镜像 3 处：0x1644A2（本函数）与 0x17D0A0/0x17D0C8（另一 0x1002 处理函数）',
          sorted(b_lits[0x90F0]) == [0x1644A2, 0x17D0A0, 0x17D0C8], b_lits[0x90F0])
    XB(0x17D070, 'ldi:32', i32=0x9F59EE68, ri=8)
    XB(0x17D076, 'ldi:8', i8=0x62, ri=13)
    XB(0x17D078, 'lduh', rj=8, ri=4)
    XB(0x17D080, 'ldi:32', i32=0x16BD86, ri=12)
    XB(0x17D09E, 'lduh', rj=4, ri=0)
    XB(0x17D0A0, 'ldi:20', i20=0x90F0, ri=1)
    XB(0x17D0A4, 'cmp', rj=1, ri=0)
    XB(0x17D0C8, 'ldi:20', i20=0x90F0, ri=1)
    check('B6a 0x17D06C 也是 0x1002 处理者：读 GP+0x62 后 call 0x16BD86，'
          'u16[r4] 两度与 0x90F0 比较（0x17D0A0/0x17D0A4、0x17D0C8）',
          IB(0x17D078, 'lduh', rj=8, ri=4)
          and IB(0x17D080, 'ldi:32', i32=0x16BD86, ri=12)
          and IB(0x17D09E, 'lduh', rj=4, ri=0)
          and IB(0x17D0A0, 'ldi:20', i20=0x90F0, ri=1)
          and IB(0x17D0C8, 'ldi:20', i20=0x90F0, ri=1))
    check('B7 0x1644A8 bne -> 0x1644B6（[0x9F5B4A98]==0x90F0 走相等支，否则写 1 支）',
          IB(0x1644A8, 'bne') and tgt(0x1644A8) == 0x1644B6, tgt(0x1644A8))
    XB(0x1644AA, 'ldi:32', i32=0x199426, ri=12)
    XB(0x1644B0, 'call')
    check('B8 相等支：0x1644B2 bra:d -> 0x1644C6，延迟槽 0x1644B4 ldi:8 #2,r0（写 A106B=2）',
          IB(0x1644B2, 'bra:d') and tgt(0x1644B2) == 0x1644C6
          and IB(0x1644B4, 'ldi:8', i8=2, ri=0), (tgt(0x1644B2), dec(fw_b, B_BASE, 0x1644B4)))
    XB(0x1644B6, 'ldi:8', i8=0x0E, ri=4)
    XB(0x1644B8, 'ldi:32', i32=0x08000000, ri=5)
    XB(0x1644BE, 'ldi:8', i8=0xD0, ri=12)
    XB(0x1644C0, 'extsb', ri=12)
    XB(0x1644C2, 'int', u8=0x40)
    XB(0x1644C4, 'ldi:8', i8=1, ri=0)
    check('B9 不等支：0x1644B6..C2 sys_clr_flg(0x0E,0x08000000) 后 0x1644C4 ldi:8 #1,r0',
          IB(0x1644B8, 'ldi:32', i32=0x08000000, ri=5)
          and IB(0x1644C4, 'ldi:8', i8=1, ri=0))
    XB(0x1644C6, 'ldi:20', i20=0x36B, ri=13)
    XB(0x1644CA, 'stb', rj=10, ri=0)
    check('B10 关键新发现：0x1644C6 ldi:20 #0x36B,r13 + 0x1644CA stb r10,r0，'
          'r10=0x9F5A0D00 → 写 A106B=r0（相等支=2 / 不等支=1）',
          IB(0x1644C6, 'ldi:20', i20=0x36B, ri=13)
          and IB(0x1644CA, 'stb', rj=10, ri=0)
          and IB(0x16447C, 'ldi:32', i32=0x9F5A0D00, ri=10))
    XB(0x1644CC, 'ldi:32', i32=0x9F595AB2, ri=0)
    XB(0x1644D2, 'bandh', u4=0x0E, ri=0)
    check('B11 写后 0x1644CC..D2 对 u8[0x9F595AB2] bandh#0xE（掩码 0xEF 清 bit4）',
          IB(0x1644CC, 'ldi:32', i32=0x9F595AB2, ri=0)
          and IB(0x1644D2, 'bandh', u4=0x0E, ri=0))
    XB(0x1644D4, 'ldi:8', i8=1, ri=0)
    XB(0x1644D6, 'ldi:8', i8=0xCC, ri=13)
    check('B12 写后 0x1644D4..D8 置 u32[0x9F59EE68+0xCC]=1',
          IB(0x1644D6, 'ldi:8', i8=0xCC, ri=13)
          and IB(0x1644D8, 'st', rj=8, ri=0))
    XB(0x1644DA, 'ldi:8', i8=0, ri=0)
    check('B13 写后 0x1644DC bra:d -> 0x1644E2，延迟槽 0x1644DE sth r9,r0 清 u16[0x9F5B4A98]=0',
          IB(0x1644DA, 'ldi:8', i8=0, ri=0)
          and IB(0x1644DC, 'bra:d') and tgt(0x1644DC) == 0x1644E2
          and IB(0x1644DE, 'sth', rj=9, ri=0), tgt(0x1644DC))
    check('B14 0x164468 唯一相对调用者 0x16436E（call rel12 目标==0x164468）',
          (0x16436E, 'call') in b_calls[0x164468], b_calls[0x164468])
    XB(0x1642B8, 'ldi:8', i8=0x62, ri=13)
    XB(0x1642BA, 'lduh', rj=8, ri=5)
    XB(0x1642BC, 'ldi:20', i20=0xFF00, ri=0)
    XB(0x1642C0, 'mov', rj=5, ri=4)
    XB(0x1642C2, 'and')
    XB(0x1642D4, 'ldi:20', i20=0x1000, ri=0)
    XB(0x1642D8, 'cmp', rj=0, ri=4)
    check('B15 命令分发：0x1642BC cmd&0xFF00，0x1642DA beq -> 0x164310 处理 0x1000 段',
          IB(0x1642C2, 'and') and IB(0x1642DA, 'beq') and tgt(0x1642DA) == 0x164310,
          tgt(0x1642DA))
    XB(0x164310, 'ldi:32', i32=0x16BDA8, ri=12)
    XB(0x164316, 'call')
    check('B16 0x1000 段先 call 0x16BDA8，再 0x164318 bra -> 0x16436E 汇合调 0x164468',
          IB(0x164310, 'ldi:32', i32=0x16BDA8, ri=12)
          and IB(0x164318, 'bra') and tgt(0x164318) == 0x16436E, tgt(0x164318))
    check('B17 u16[0x9F5B4A98] 字面量仅 2 处：0x16446A（读/清）、0x16C2A0（清 0）',
          sorted(b_lits[0x9F5B4A98]) == [0x16446A, 0x16C2A0], b_lits[0x9F5B4A98])
    XB(0x16C296, 'ldi:8', i8=0, ri=0)
    XB(0x16C2A0, 'ldi:32', i32=0x9F5B4A98, ri=12)
    XB(0x16C2A6, 'sth', rj=12, ri=0)
    check('B18 0x16C28E 初始化：0x16C2A6 sth r12,r0 把 u16[0x9F5B4A98] 清 0（0x9F5B4A98 无直接字面量置 0x90F0 写者）',
          IB(0x16C2A0, 'ldi:32', i32=0x9F5B4A98, ri=12)
          and IB(0x16C2A6, 'sth', rj=12, ri=0))
    static_info('R47-B 遗留',
                '0x1644CA 可写 A106B=2，但前置要求 u16[0x9F5B4A98]==0x90F0；'
                '该地址直接字面量仅 2 处（0x16C2A6 清 0、0x1644DE 清 0），'
                '0x90F0 自然来源/间接写者未定位，故 2 写者闭链但自然可达性仍开放。')

    # 其它直接字面量 A106B 写者复核
    XB(0x170806, 'ldub', rj=8, ri=0)
    XB(0x170808, 'cmp', u4=1, ri=0)
    check('B19 0x17080A bne -> 0x170830（[r8]!=1 走写 1 支；[r8]==1 才可能写 0）',
          IB(0x17080A, 'bne') and tgt(0x17080A) == 0x170830, tgt(0x17080A))
    XB(0x17080C, 'cmp', u4=0, ri=10)
    check('B20 0x17080E beq -> 0x17081A（r10==0 跳过写 0；r10!=0 才 0x170818 写 0）',
          IB(0x17080E, 'beq') and tgt(0x17080E) == 0x17081A, tgt(0x17080E))
    XB(0x170810, 'ldi:8', i8=0, ri=0)
    XB(0x170812, 'ldi:32', i32=0x9F5A106B, ri=12)
    XB(0x170818, 'stb', rj=12, ri=0)
    XB(0x170830, 'ldi:8', i8=1, ri=0)
    XB(0x170832, 'ldi:32', i32=0x9F5A106B, ri=12)
    XB(0x170838, 'stb', rj=12, ri=0)
    check('B21 0x170818 写 0 / 0x170838 写 1 两个直接字面量写者存在',
          IB(0x170818, 'stb', rj=12, ri=0) and IB(0x170838, 'stb', rj=12, ri=0))
    XB(0x198030, 'ldi:32', i32=0x9F5A106B, ri=12)
    XB(0x198036, 'ldi:8', i8=0, ri=0)
    XB(0x198038, 'stb', rj=12, ri=0)
    check('B22 0x198004 初始化函数 0x198038 写 A106B=0（前依次 call 0x19A27A/0x19A2E8/0x19ACF2/0x19AE58/0x19B2CE）',
          IB(0x198006, 'ldi:32', i32=0x19A27A, ri=12)
          and IB(0x19800E, 'ldi:32', i32=0x19A2E8, ri=12)
          and IB(0x198016, 'ldi:32', i32=0x19ACF2, ri=12)
          and IB(0x19801E, 'ldi:32', i32=0x19AE58, ri=12)
          and IB(0x198028, 'ldi:32', i32=0x19B2CE, ri=12)
          and IB(0x198038, 'stb', rj=12, ri=0))

    # D00 基址窗口普查：+0x36B 只有 0x1644CA 写；+0x3EE 只有 0x17D010/0x199042 写
    d00_36b_writes, d00_3ee_writes = [], []
    scanned_hits = {'36b': [], '3ee': []}
    for p in b_lits[0x9F5A0D00]:
        q = p
        for _ in range(40):
            d = dec(fw_b, B_BASE, q)
            if not d:
                break
            mn, v, ln = d
            if mn == 'ldi:20' and v.get('i20') in (0x36B, 0x3EE):
                key = '36b' if v.get('i20') == 0x36B else '3ee'
                scanned_hits[key].append(q)
                nd = dec(fw_b, B_BASE, q + ln)
                if (nd and nd[0] in ('stb', 'sth', 'st')
                        and 'rj' in nd[1] and 'ri' in nd[1]):
                    (d00_36b_writes if key == '36b' else d00_3ee_writes).append(q + ln)
            q += ln
    check('B23 D00 57 处字面量窗口内 +0x36B 偏移访问去重 21 处，唯一 store 是 0x1644CA',
          len(set(scanned_hits['36b'])) == 21
          and sorted(set(d00_36b_writes)) == [0x1644CA],
          (len(set(scanned_hits['36b'])), sorted(set(d00_36b_writes))))
    check('B24 D00 57 处字面量窗口内 +0x3EE 偏移访问去重 14 处，唯一 store 是 0x17D010/0x199042',
          len(set(scanned_hits['3ee'])) == 14
          and sorted(set(d00_3ee_writes)) == [0x17D010, 0x199042],
          (len(set(scanned_hits['3ee'])), sorted(set(d00_3ee_writes))))

    XB(0x19BFA6, 'ldi:32', i32=0x9F5A0D00, ri=8)
    XB(0x19BFAC, 'ldi:20', i20=0x36B, ri=13)
    XB(0x19BFB2, 'ldub', rj=8, ri=0)
    check('B23a A106B==2 消费点：0x19BFB2 读 +0x36B、0x19BFB4 cmp#2、bne 跳过；'
          '==2 时 call 0x19B818，r4==6 或 A10EE==0 则 call 0x199806',
          IB(0x19BFAC, 'ldi:20', i20=0x36B, ri=13)
          and IB(0x19BFB2, 'ldub', rj=8, ri=0)
          and IB(0x19BFB4, 'cmp', u4=2, ri=0)
          and IB(0x19BFC2, 'ldub', rj=8, ri=0)
          and IB(0x19BFC8, 'ldi:32', i32=0x199806, ri=12)
          and IB(0x19BFCE, 'call:d'),
          (tgt(0x19BFCE),))

    # 0x9F5A10EE = D00+0x3EE writers
    check('B25 0x9F5A10EE 7 处字面量引用后紧邻指令全为 ldub（只读，无直接 store）',
          all((lambda p: (lambda d: bool(d) and d[0] == 'ldub')(
              dec(fw_b, B_BASE, p + dec(fw_b, B_BASE, p)[2])))(p)
              for p in b_lits[0x9F5A10EE]),
          b_lits[0x9F5A10EE])
    XB(0x17CFF2, 'st')
    XB(0x17CFF4, 'st')
    XB(0x17CFF6, 'ldi:32', i32=0x9F5A0D00, ri=8)
    XB(0x17CFFC, 'ldi:32', i32=0x17BAEE, ri=12)
    check('B26 0x17CFF2 函数：r8=D00，call:d 0x17BAEE 的延迟槽 0x17D004 ldi:8 #0,r4（入参 r4=0）',
          IB(0x17CFF6, 'ldi:32', i32=0x9F5A0D00, ri=8)
          and IB(0x17CFFC, 'ldi:32', i32=0x17BAEE, ri=12)
          and IB(0x17D002, 'call:d') and IB(0x17D004, 'ldi:8', i8=0, ri=4))
    XB(0x17D006, 'cmp', u4=0, ri=4)
    check('B27 0x17D008 bne -> 0x17D032（0x17BAEE 返回 r4!=0 跳过写 +0x3EE）',
          IB(0x17D008, 'bne') and tgt(0x17D008) == 0x17D032, tgt(0x17D008))
    XB(0x17D00A, 'ldi:8', i8=1, ri=0)
    XB(0x17D00C, 'ldi:20', i20=0x3EE, ri=13)
    XB(0x17D010, 'stb', rj=8, ri=0)
    XB(0x17D012, 'ldi:8', i8=0, ri=0)
    XB(0x17D014, 'ldi:20', i20=0x3EF, ri=13)
    XB(0x17D018, 'stb', rj=8, ri=0)
    check('B28 返回 0 时：0x17D010 写 D00+0x3EE(A10EE)=1，0x17D018 写 +0x3EF=0',
          IB(0x17D010, 'stb', rj=8, ri=0) and IB(0x17D018, 'stb', rj=8, ri=0))
    XB(0x17D01A, 'ldi:32', i32=0x9F58DEBF, ri=0)
    XB(0x17D020, 'borl', u4=4, ri=0)
    XB(0x17D022, 'ldi:20', i20=0x2001, ri=4)
    XB(0x17D026, 'ldi:8', i8=0, ri=5)
    XB(0x17D028, 'ldi:32', i32=0x16F1B4, ri=12)
    check('B29 写后置 0x9F58DEBF bit2（0x17D020 borl#4）并 call 0x16F1B4(0x2001,0)',
          IB(0x17D020, 'borl', u4=4, ri=0)
          and IB(0x17D028, 'ldi:32', i32=0x16F1B4, ri=12)
          and IB(0x17D022, 'ldi:20', i20=0x2001, ri=4))
    XB(0x17BAEE, 'st')
    XB(0x17BAF0, 'enter')
    XB(0x17BAF2, 'ldi:32', i32=0x9F59EEC4, ri=12)
    XB(0x17BAF8, 'ld')
    XB(0x17BAFA, 'add', u4=0xC, ri=4)
    XB(0x17BAFC, 'cmp', rj=4, ri=0)
    check('B30 0x17BAEE 判据：r0=u32[0x9F59EEC4]；r4=入参0+0xC，cmp r4,r0；相等 beq -> 0x17BB14 返回 0',
          IB(0x17BAF2, 'ldi:32', i32=0x9F59EEC4, ri=12)
          and IB(0x17BAFA, 'add', u4=0xC, ri=4)
          and IB(0x17BAFE, 'beq') and tgt(0x17BAFE) == 0x17BB14, tgt(0x17BAFE))
    XB(0x17BB14, 'ldi:8', i8=0, ri=4)
    XB(0x17BB12, 'ldi:8', i8=1, ri=4)
    check('B31 0x17BAEE 相等支返回 r4=0；不等支返回 r4=1（0x17BB12 延迟槽 ldi#1,r4）',
          IB(0x17BB14, 'ldi:8', i8=0, ri=4)
          and IB(0x17BB12, 'ldi:8', i8=1, ri=4))

    XB(0x19900E, 'st')
    XB(0x199010, 'ldi:32', i32=0x9F5A0D00, ri=8)
    XB(0x199016, 'ldi:20', i20=0x3F0, ri=13)
    XB(0x19901C, 'ldub', rj=8, ri=0)
    XB(0x19901E, 'cmp', u4=0, ri=0)
    check('B32 0x19900E 函数：先读 u8[D00+0x3F0]，非 0 则 0x199020 bne -> 0x19905C 跳过',
          IB(0x19901C, 'ldub', rj=8, ri=0)
          and IB(0x199020, 'bne') and tgt(0x199020) == 0x19905C, tgt(0x199020))
    XB(0x199022, 'ldi:20', i20=0x369, ri=13)
    XB(0x199026, 'ldub', rj=8, ri=0)
    XB(0x199028, 'cmp', u4=0, ri=0)
    check('B33 读 u8[D00+0x369]；非 0 则 0x19902A beq 不跳，0x19902C call 0x199062',
          IB(0x19902A, 'beq') and tgt(0x19902A) == 0x19902E
          and IB(0x19902C, 'call') and tgt(0x19902C) == 0x199062, (tgt(0x19902A), tgt(0x19902C)))
    XB(0x19902E, 'ldi:8', i8=0x0E, ri=4)
    XB(0x199030, 'ldi:32', i32=0xEFFFFFFF, ri=5)
    XB(0x199036, 'ldi:8', i8=0xD1, ri=12)
    XB(0x19903A, 'int', u8=0x40)
    check('B34 0x19902E..3A 调 sys_clr_flg(0x0E, 0xEFFFFFFF)',
          IB(0x19902E, 'ldi:8', i8=0x0E, ri=4)
          and IB(0x199030, 'ldi:32', i32=0xEFFFFFFF, ri=5)
          and IB(0x19903A, 'int', u8=0x40))
    XB(0x19903C, 'ldi:8', i8=0, ri=0)
    XB(0x19903E, 'ldi:20', i20=0x3EE, ri=13)
    XB(0x199042, 'stb', rj=8, ri=0)
    XB(0x199044, 'ldi:20', i20=0x3EF, ri=13)
    XB(0x199048, 'stb', rj=8, ri=0)
    check('B35 0x199042 写 D00+0x3EE(A10EE)=0，0x199048 写 +0x3EF=0',
          IB(0x199042, 'stb', rj=8, ri=0) and IB(0x199048, 'stb', rj=8, ri=0))
    XB(0x19904A, 'ldi:8', i8=1, ri=0)
    XB(0x19904C, 'ldi:20', i20=0x369, ri=13)
    check('B36 0x199050 call:d 0x199272，延迟槽 0x199052 stb r8,r0 写 +0x369=1；随后 call 0x15410A',
          IB(0x199050, 'call:d') and tgt(0x199050) == 0x199272
          and IB(0x199052, 'stb', rj=8, ri=0)
          and IB(0x199054, 'ldi:32', i32=0x15410A, ri=12), tgt(0x199050))
    dispobj = (REPO / 'results' / 'analysis' / 'dispobj_writers.md').read_text(
        encoding='utf-8', errors='replace')
    check('B37 既有 dispobj_writers.md 已记 #13/+0x3EE=1@0x17D010 与 #18/+0x3EE=0@0x199042（本轮补充分支条件）',
          '0x17D010' in dispobj and '0x199042' in dispobj)
    info('R47-B 结论',
         'A106B=2 静态写者定位为 0x1644CA（r10=D00 + r13=0x36B）：[GP+0xCC]==0、'
         '[GP+0x62]==0x1002 后，若 u16[0x9F5B4A98]==0x90F0 则 r0=2 写 A106B=2，否则 r0=1；'
         '自然可达性取决于 0x90F0 的上游。A10EE 写者 0x17D010(1)/0x199042(0) 分支条件已解出；'
         '既有 R22/R23 "A106B=2 写者未定位" 口径由本轮更正。')

    # ================= R47-C: 0x14E602 is flash program wrapper, not checksum =================
    XB(0x14E5F0, 'st')
    XB(0x14E5F2, 'enter')
    XB(0x14E5F4, 'ldi:32', i32=0x9F58BF8A, ri=12)
    XB(0x14E5FA, 'call')
    check('C1 0x14E5F0 wrapper = call SDRAM 0x9F58BF8A（记录区擦除），非校验',
          IB(0x14E5F4, 'ldi:32', i32=0x9F58BF8A, ri=12)
          and IB(0x14E5FA, 'call'))
    XB(0x14E602, 'st')
    XB(0x14E604, 'enter')
    XB(0x14E606, 'ldi:32', i32=0x9F58C012, ri=12)
    XB(0x14E60C, 'call')
    XB(0x14E60E, 'leave')
    XB(0x14E610, 'ld')
    XB(0x14E612, 'ret')
    check('C2 0x14E602 wrapper 精确体：st dr1; enter #4; ldi:32 #0x9F58C012,r12; call r12; leave; ld dr1; ret',
          IB(0x14E606, 'ldi:32', i32=0x9F58C012, ri=12)
          and IB(0x14E60C, 'call') and IB(0x14E60E, 'leave')
          and IB(0x14E612, 'ret'))
    XB(0x14E614, 'st')
    XB(0x14E616, 'ldi:32', i32=0x9F58BCF2, ri=12)
    XB(0x14E61C, 'call')
    check('C3 0x14E614 兄弟 wrapper 调 SDRAM 0x9F58BCF2（主升级例程）',
          IB(0x14E616, 'ldi:32', i32=0x9F58BCF2, ri=12)
          and IB(0x14E61C, 'call'))
    check('C4 包装调用计数：0x14E5F0 字面量 9 处、0x14E602 17 处、0x14E614 1 处；'
          'SDRAM 目标字面量各 1 处',
          len(b_lits[0x14E5F0]) == 9 and len(b_lits[0x14E602]) == 17
          and len(b_lits[0x14E614]) == 1
          and b_lits[0x9F58BF8A] == [0x14E5F4]
          and b_lits[0x9F58C012] == [0x14E606]
          and b_lits[0x9F58BCF2] == [0x14E616],
          (len(b_lits[0x14E5F0]), len(b_lits[0x14E602]), len(b_lits[0x14E614]),
           b_lits[0x9F58BF8A], b_lits[0x9F58C012], b_lits[0x9F58BCF2]))
    XB(0x14EA34, 'ldi:32', i32=0x14E602, ri=12)
    XB(0x14EB54, 'ldi:32', i32=0x14E602, ri=12)
    check('C5 R46-A 两个序号提交点 0x14EA34 / 0x14EB54 均 call 0x14E602；'
          '其返回值后 cmp #0 + beq 跳过提交',
          IB(0x14EA34, 'ldi:32', i32=0x14E602, ri=12)
          and IB(0x14EB54, 'ldi:32', i32=0x14E602, ri=12)
          and IB(0x14EA3E, 'cmp', u4=0, ri=4) and tgt(0x14EA40) == 0x14EA82
          and IB(0x14EB5E, 'cmp', u4=0, ri=4) and tgt(0x14EB60) == 0x14EBA2)
    cf_doc = (REPO / 'docs' / 'cf-fw-update-chain.md').read_text(
        encoding='utf-8', errors='replace')
    flash_c = (REPO / 'qemu-fr' / 'hw' / 'fr' / 'd300_flash.c').read_text(
        encoding='utf-8', errors='replace')
    ac50_probe = (REPO / 'qemu-fr' / 'tools' / 'probe_fw_update_ac50.py').read_text(
        encoding='utf-8', errors='replace')
    ac50_rep = (REPO / 'results' / 'analysis' / 'fw_update_ac50_context.md').read_text(
        encoding='utf-8', errors='replace')
    check('C6 既有文档/模型/探针一致：cf-fw-update-chain、d300_flash.c、probe_fw_update_ac50.py '
          '均把 0x14E5F0/0x14E602 归为 SDRAM 0x9F58BF8A/0x9F58C012 记录区擦写包装',
          '0x14E602' in cf_doc and '0x9F58C012' in cf_doc
          and '0x14E602' in flash_c and '0x9F58C012' in flash_c
          and 'WRITERS = (0x14E5F0, 0x14E602)' in ac50_probe)
    check('C7 fw_update_ac50_context.md 已记 27/27 PASS 且注明 0x14E602→0x9F58C012（源 ROM 0x28156E，编程）',
          '27/27 PASS' in ac50_rep and '0x9F58C012' in ac50_rep
          and '0x28156E' in ac50_rep and 'program' in ac50_rep)
    info('R47-C 口径更正',
         'R46-A 把 0x14E602 称作“校验算法”不准确：其 ROM 体只是薄包装，'
         'call SDRAM 0x9F58C012（记录区 flash 编程，源 ROM 0x28156E）；'
         '兄弟 0x14E5F0 调 0x9F58BF8A（擦除，源 ROM 0x2814E6）。'
         '0x14EA40/0x14EB60 的 beq 使用 0x14E602 的返回 r4（flash 操作成功/失败），'
         '不是校验和；SDRAM 内部算法不在 ROM 镜像内，未静态展开。')

    REPORT['a'] = {
        'fn_120F44': {
            'u16_checks': ['0x9F5A31F8', '0x9F5A31F4', '0x9F5A31EC'],
            'mmio_check': 'u8[0x50000107] bit6 (btsth #4 mask 0x40)',
            'returns_1_if': 'any u16 nonzero OR mmio bit6==1',
            'returns_0_if': 'all three u16==0 AND mmio bit6==0',
            'literal_refs': ['0x%06X' % x for x in b_lits[0x120F44]],
        },
        'd442': {
            'literal_refs': len(b_lits[0x9F58D442]),
            'bit5_set_sites': {'0x15CA04': 'borh #2,r8 (r8=D442)',
                               '0x15CD3A': 'borh #2,r9 (r9=D442; 2026-12-22 natural chain)',
                               '0x15CE38': 'borh #2,r9 (r9=D442; alternate 0x843E branch)'},
            'bit5_clear_sites': {'0x15CA08': 'bandh #0xD,r8',
                                 '0x15CBAE': 'bandh #0xD,r9',
                                 '0x15CD44': 'bandh #0xD,r9',
                                 '0x15CE3C': 'bandh #0xD,r9'},
            'prior_dynamic': 'probe_d442_event22_chain.py 28/28 (2026-12-22)',
        },
        'd453': {'literal_refs': len(b_lits[0x9F58D453]),
                 'direct_literal_bitops': ['0x%06X %s #0x%X' % (x[1], x[2], x[3])
                                           for x in d453_direct_dedup],
                 'bit6_direct_writes': d453_bit6_writes,
                 'status': 'direct literal writers touch bit0 only (0x18C88C/0x18C890); '
                           'bit6 direct writer not located; indirect/helper writer open'},
    }
    REPORT['b'] = {
        'A106B_literal_refs': ['0x%06X' % x for x in b_lits[0x9F5A106B]],
        'A106B_writers': {
            '0x1644CA': 'r10=D00 + r13=0x36B; value=2 iff u16[0x9F5B4A98]==0x90F0 else 1 '
                        '(guarded by u32[GP+0xCC]==0 && u16[GP+0x62]==0x1002)',
            '0x170818': '0 ([r8]==1 && r10!=0)',
            '0x170838': '1 ([r8]!=1)',
            '0x198038': '0 (init routine 0x198004)',
        },
        'A106B2_writer': '0x1644CA',
        'A106B2_gate': 'u32[0x9F59EE68+0xCC]==0 && u16[0x9F59EE68+0x62]==0x1002 '
                       '&& u16[0x9F5B4A98]==0x90F0',
        '0x90F0_refs': ['0x%06X' % x for x in sorted(b_lits[0x90F0])],
        'A10EE_literal_refs': ['0x%06X' % x for x in b_lits[0x9F5A10EE]],
        'A10EE_writers': {'0x17D010': '1 (0x17BAEE returns 0 i.e. u32[0x9F59EEC4]==0xC)',
                          '0x199042': '0 (after u8[D00+0x3F0]==0)'},
        'd00_36b_writes': ['0x%06X' % x for x in sorted(set(d00_36b_writes))],
        'd00_3ee_writes': ['0x%06X' % x for x in sorted(set(d00_3ee_writes))],
    }
    REPORT['c'] = {
        '0x14E5F0': 'st dr1; enter #4; ldi:32 #0x9F58BF8A,r12; call r12; leave; ld dr1; ret (erase wrapper)',
        '0x14E602': 'st dr1; enter #4; ldi:32 #0x9F58C012,r12; call r12; leave; ld dr1; ret '
                    '(program wrapper; source ROM 0x28156E)',
        '0x14E614': 'st dr1; ldi:32 #0x9F58BCF2,r12; call r12; ld dr1; ret (main upgrade)',
        'refs_14E5F0': len(b_lits[0x14E5F0]),
        'refs_14E602': len(b_lits[0x14E602]),
        'refs_14E614': len(b_lits[0x14E614]),
        'r46_correction': 'R46-A called 0x14E602 a checksum algorithm; corrected to '
                          'flash record-region program wrapper (SDRAM 0x9F58C012).',
    }
    REPORT['open_items'] = [
        'R47-A：0x9F58D453 bit6 直接写者仍未定位（53 处字面量引用；仅直接字面量写者 0x18C88C/0x18C890 操作 bit0；自然值 0x00）。',
        'R47-B：A106B=2 写者 0x1644CA 已定位，但前置 u16[0x9F5B4A98]==0x90F0 的上游来源未定位（'
        '该地址直接字面量仅 2 处，均为清 0；0x90F0 立即数另见 0x17D06C 另一 0x1002 处理函数）；'
        '0x1644CA 路径未做新 QEMU 动态实跑。',
        'R47-C：0x14E602 已更正为 flash 记录区编程包装；SDRAM 0x9F58C012 内部实现/返回码细节未在 ROM 镜像内静态展开。',
        'R46 其余遗留（0x9F58F4A0/A2 运行期数值、0xACAFE bit7=0 动态、gate 自然命中）与 6 个 OPEN 项继续挂账。',
    ]
    REPORT['summary'] = {
        'pass': CHK['pass'], 'fail': CHK['fail'],
        'infos': len(INFOS), 'static': len(STATIC), 'local_qemu_runs': 0,
        'A_insn': len(walk(fw_b, B_BASE, 0x120F44, 40)),
        'B_insn': len(walk(fw_b, B_BASE, 0x164468, 60)),
        'C_insn': len(walk(fw_b, B_BASE, 0x14E5F0, 40)),
    }
    outpath = Path(args.out) if args.out else (
        REPO / 'results' / 'analysis' / 'artifacts' / 'r47_reconcile_static' /
        'r47_reconcile_static.json')
    outpath.parent.mkdir(parents=True, exist_ok=True)
    outpath.write_text(json.dumps(REPORT, ensure_ascii=False, indent=1),
                       encoding='utf-8')
    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d' % (
        CHK['pass'], CHK['fail'], len(INFOS), len(STATIC)))
    return 0 if not CHK['fail'] else 1


if __name__ == '__main__':
    sys.exit(main())