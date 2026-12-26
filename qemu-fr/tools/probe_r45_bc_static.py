#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r45_bc_static.py —— Round 45-B/45-C 纯静态（B 段 1.12 固件镜像）

B 路单问：B 侧 0x17ABA2 / 0x17AC2E 的 btsth #4 到底测哪一位、这两个站点的
  握手流程与自然触发条件是什么？
  - btsth #u4 的掩码 = (u4<<4)&0xFF（fr_emu 语义）：btsth #4 -> 0x40 = bit6；
    R43-B 报告把后两处写成“bit4”的口径在本轮更正。
  - 0x17AB8E = sys_dly_tsk(128) -> 轮询 0x50000104 bit6==0（bit6==1 时
    dly(1) 再轮询）-> 清/等事件标志后，dly(17) -> 清 0x7000000A bit4 ->
    进入 dly(10) 无限循环（0x17AC0E bra 回 0x17AC04）。
  - 0x17AC10 = 清 0x7000000A bit4 -> dly(128) -> 等 0x50000104 bit6==1
    （否则 dly(1) 轮询）-> dly(128) -> 置 0x7000000A bit4 -> call 0x17AB8E
    （0x17AB8E 内清回 bit4，完成“清 bit4/等 bit6=1/置 bit4/等 bit6=0”四相握手）。
  - 两个函数只被 0x17AC50（UI 动作表回调；状态字 u32[0x9F59F8B8] 1..4
    switch，跳表 0x1CAD94）内的 state2/3/4 分支调用：state2@0x17AD54、
    state3@0x17AD9C call 0x17AB8E；state4@0x17ADEA call 0x17AC10。
  - R44-A 自然 B 启动 10,855,765 步回放：两个 btsth 站点 0 命中，终态
    0x50000104=0x7F（bit6=1）、0x7000000A=0x0A（bit4=0）。
  - 模型侧佐证（只读 QEMU 源，若存在）：d300_ser50.c 注释+实现同口径。

C 路单问：B 侧 0x14E622 比较/扫描循环的业务含义是什么？
  - 入口先对 r4=0、r4=1 调 0x14E834 两次（初始化/装载两套槽，细节不在本问）。
  - 比较 u16[0x9F58F4A0] - u16[0x9F58F4A2] 的低 16 位与 0x8000（extuh 后
    signed cmp/bge）：差值 < 0x8000 取 r6=0x9F58F3C0、r5=0x9F58F430；
    差值 >= 0x8000 取 r6=0x9F58F430、r5=0x9F58F3C0（0x14E656..0x14E670）。
    即用“半周回绕安全”的新旧判定在两个 0x70B 指针 bank（各 28 个 u32 指针）
    中选主/备 bank。
  - 28 项循环（r7=0..27，步长 1；r6/r5 每轮 +4；r4 表项 +8）：先看主 bank
    [r6] 指针非 0 则从该指针源复制表项 len 字节到固定目标 u32[r4]；否则看
    备 bank [r5]；两者都为 0 时在 0x9F58F4A4[i] 写 1（flag[i]）。
  - 循环后按 flag 做默认初始化：flag[1]（注意 0x14E6C4 r13=1 后 0x14E6C6
    ldub 读的是 0x9F58F4A5，不是 0x9F58F4A4）-> 0x9F595AB0 |= 0x08、|= 0x01，
    0x9F595AAC |= 0x04；flag[2] -> 从 ROM 0x1C2BA1 复制 0x12 字节模板到
    0x9F596EC8+0x1D 起、步长 0x38 共 4 次（到 0xE0）；flag[3] -> 从 0x1C2B80
    复制 0x21 字节到 0x9F596DEE+0x15 起、步长 0x36 共 4 次（到 0xD8）；
    flag[9]/[0xA] -> 清 0x9F77FE60 / 0x9F77EE1C；flag[0xC] -> 0x9F7D405A=0；
    flag[0xD..0x15] -> 0x9F7D2BE0 起 9×0x242 清零（到 0x1452）。
  - R44-A 回放印证：0x14E6B4 在 step 220,551 写 0x9F58F4A4 0->1（i=0）；
    0x14E6C6/0x14E6E2 各命中 1 => 自然 B 启动中 flag[1]==1 并走默认置位。
  - 业务命名属推断：这是“28 区域双 bank 指针表恢复 + 缺省默认值填充”的
    数据恢复/缺省初始化例程（不是实时流比较算法）；具体区域业务名未定。

口径：0 例 QEMU，只读 data/B3000112.bin、data/realos-systemcalls.properties
  与既有工件 results/analysis/artifacts/r44_a_bdyn/r44_a_bdyn.json（回放）；
  每条断言都直接来自镜像字节译码或既有工件字段。
退出码：0=PASS，1=FAIL。
"""
import argparse
import json
import os
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / 'emu'))
from fr_emu import TABLE  # noqa: E402

B_BASE = 0x40000
B_FW = 0x0
SER50_C = '/home/poohfch/qemu/hw/fr/d300_ser50.c'

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'meta': {'probe': 'probe_r45_bc_static.py', 'round': '45-B/C',
                   'note': '纯静态 + 镜像译码 + R44-A 既有工件回放，0 例 QEMU'},
          'b': {}, 'c': {}, 'summary': {}}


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


def dec(fw, va):
    off = va - B_BASE
    if off < 0 or off >= len(fw):
        return None
    d = TABLE.decode(fw, off)
    if not d:
        return None
    return d[0], d[2], d[3]


def walk(fw, va, n):
    out, pc = [], va
    for _ in range(n):
        d = dec(fw, pc)
        if not d:
            break
        out.append({'pc': '0x%06X' % pc, 'mn': d[0], 'vals': d[1], 'len': d[2]})
        pc += d[2]
    return out


def target_of(pc, v):
    if 'rel9' in v:
        return (pc + 2 + sx(v['rel9'], 8) * 2) & 0xFFFFFFFF
    if 'rel12' in v:
        return (pc + 2 + sx(v['rel12'], 11) * 2) & 0xFFFFFFFF
    return None


def scan_all(fw, targets):
    """线性全镜像译码：收集 ldi:32/ldi:20 字面量命中 + op5=0 call 目标。"""
    lits = {t: [] for t in targets}
    calls = {}
    pc, end = B_BASE, B_BASE + len(fw)
    n = 0
    while pc < end:
        off = pc - B_BASE
        if fw[off] == 0xFF and fw[off:off + 4] == b'\xff\xff\xff\xff':
            pc += 4
            continue
        d = TABLE.decode(fw, off)
        if not d:
            pc += 2
            continue
        mn, vals, ln = d[0], d[2], d[3]
        if ln <= 0:
            pc += 2
            continue
        n += 1
        for key in ('i20', 'i32'):
            v = vals.get(key)
            if v in lits:
                lits[v].append({'pc': '0x%06X' % pc, 'mn': mn, 'key': key})
        if mn in ('call', 'call:d') and vals.get('op5') == 0 and 'rel12' in vals:
            tgt = target_of(pc, vals)
            calls.setdefault(tgt, []).append('0x%06X' % pc)
        pc += ln
    return lits, calls, n


def u32be(fw, va):
    o = va - B_BASE
    return struct.unpack('>I', fw[o:o + 4])[0]


def u16be(fw, va):
    o = va - B_BASE
    return struct.unpack('>H', fw[o:o + 2])[0]


def main():
    global args
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default=None)
    args = ap.parse_args()
    fw = open(REPO / 'data' / 'B3000112.bin', 'rb').read()

    targets = [0x17AB8E, 0x17AC10, 0x17AC50, 0x17ADEA, 0x14E622,
               0x1C2AA0, 0x1CAD94, 0x9F58F4A0, 0x9F58F4A2, 0x9F58F4A4,
               0x9F58F3C0, 0x9F595AAC, 0x9F596EC8, 0x1C2BA1, 0x1C2B80]
    lits, calls, n_ins = scan_all(fw, targets)

    def I(va, mn, **kw):
        d = dec(fw, va)
        if not d or d[0] != mn:
            return False
        for k, v in kw.items():
            if d[1].get(k) != v:
                return False
        return True

    # ============================ 45-B ============================
    blk_ab8e = walk(fw, 0x17AB8E, 40)
    blk_ac10 = walk(fw, 0x17AC10, 34)
    REPORT['b']['block_17AB8E'] = blk_ab8e
    REPORT['b']['block_17AC10'] = blk_ac10

    bt4_mask = ((4 << 4) | 0x0F) & 0xF0
    check('B1 btsth #4 掩码=(0x4<<4)&0xFF=0x40=bit6（更正 R43-B 的“bit4”口径）；'
          'btsth #8 掩码=0x80=bit7',
          bt4_mask == 0x40 and I(0x17ABA2, 'btsth', u4=4, ri=0)
          and I(0x17ABD6, 'btsth', u4=8, ri=0),
          'mask=0x%02X ab8e=%s d6=%s' % (bt4_mask, dec(fw, 0x17ABA2),
                                        dec(fw, 0x17ABD6)))

    t_aba4 = target_of(0x17ABA4, dec(fw, 0x17ABA4)[1])
    t_abb0 = target_of(0x17ABB0, dec(fw, 0x17ABB0)[1])
    check('B2 0x17AB9C..0x17ABB0：读 0x50000104 -> btsth #4(bit6) -> '
          'beq 0x17ABB2（bit6==0 才离开轮询）；bit6==1 走 r4=1/svc 0xAB '
          'dly_tsk(1) -> bra 0x17AB9C 轮询',
          I(0x17AB9C, 'ldi:32', i32=0x50000104, ri=0)
          and I(0x17ABA4, 'beq', cc=2) and t_aba4 == 0x17ABB2
          and I(0x17ABA6, 'ldi:8', i8=1, ri=4)
          and I(0x17ABA8, 'ldi:8', i8=0xAB, ri=12)
          and I(0x17ABAC, 'int', u8=0x40)
          and I(0x17ABB0, 'bra', cc=0) and t_abb0 == 0x17AB9C,
          'beq=%s bra=%s' % (hex(t_aba4), hex(t_abb0)))

    t_abd8 = target_of(0x17ABD8, dec(fw, 0x17ABD8)[1])
    t_abf2 = target_of(0x17ABF2, dec(fw, 0x17ABF2)[1])
    t_ac0e = target_of(0x17AC0E, dec(fw, 0x17AC0E)[1])
    check('B3 0x17ABB2..0x17AC0E：bandh #0xD(清 0x9F58F2EA bit5) -> call '
          '0x14CCE6 -> svc 0xD1 sys_clr_flg(0x11,0xEF) -> 读 0x9F58D452 '
          'btsth #8(bit7) -> 非 0 走 sys_twai_flg(flag=0x11,pat=0x10,mode=2,'
          'timeout=0x64) -> dly(17) -> 清 0x7000000A bit4(bandh #0xE) -> '
          'dly(10) 死循环',
          I(0x17ABB2, 'ldi:32', i32=0x9F58F2EA, ri=0)
          and I(0x17ABB8, 'bandh', u4=0xD, ri=0)
          and I(0x17ABBA, 'ldi:32', i32=0x14CCE6, ri=12)
          and I(0x17ABCA, 'ldi:8', i8=0xD1, ri=12)
          and I(0x17ABC4, 'ldi:8', i8=0x11, ri=4)
          and I(0x17ABC6, 'ldi:8', i8=0xEF, ri=5)
          and I(0x17ABD0, 'ldi:32', i32=0x9F58D452, ri=0)
          and t_abd8 == 0x17ABF6
          and I(0x17ABDA, 'ldi:8', i8=0x64, ri=4)
          and I(0x17ABE0, 'ldi:8', i8=0x11, ri=5)
          and I(0x17ABE2, 'ldi:8', i8=0x10, ri=6)
          and I(0x17ABE4, 'ldi:8', i8=2, ri=7)
          and I(0x17ABE6, 'ldi:8', i8=0x64, ri=13)
          and I(0x17ABE8, 'ldi:32', i32=0xFFFFFF56, ri=12)
          and t_abf2 == 0x17ABC4
          and I(0x17ABFC, 'ldi:32', i32=0x7000000A, ri=0)
          and I(0x17AC02, 'bandh', u4=0xE, ri=0)
          and I(0x17AC04, 'ldi:8', i8=0xA, ri=4)
          and t_ac0e == 0x17AC04,
          'beq=%s bra=%s ac0e=%s' % (hex(t_abd8), hex(t_abf2), hex(t_ac0e)))

    t_ac30 = target_of(0x17AC30, dec(fw, 0x17AC30)[1])
    t_ac3e = target_of(0x17AC3E, dec(fw, 0x17AC3E)[1])
    t_ac4a = target_of(0x17AC4A, dec(fw, 0x17AC4A)[1])
    check('B4 0x17AC10..0x17AC4E：清 0x7000000A bit4(bandh #0xE) -> '
          'dly(128) -> 读 0x50000104 btsth #4(bit6) -> bne(bit6!=0) 到 '
          '0x17AC40（延迟槽 r4=0x80 -> dly(128)）-> 置 0x7000000A bit4'
          '(borh #1, mask 0x10) -> call 0x17AB8E -> ret；bit6==0 走 '
          'r4=1 dly(1) 轮询 0x17AC28',
          I(0x17AC12, 'ldi:32', i32=0x70000000, ri=5)
          and I(0x17AC1A, 'add', u4=10, ri=0)
          and I(0x17AC1C, 'bandh', u4=0xE, ri=0)
          and I(0x17AC1E, 'ldi:8', i8=0x80, ri=4)
          and I(0x17AC28, 'ldi:32', i32=0x50000104, ri=0)
          and I(0x17AC2E, 'btsth', u4=4, ri=0)
          and I(0x17AC30, 'bne:d', cc=3) and t_ac30 == 0x17AC40
          and I(0x17AC32, 'ldi:8', i8=0x80, ri=4)
          and I(0x17AC34, 'ldi:8', i8=1, ri=4)
          and t_ac3e == 0x17AC28
          and I(0x17AC40, 'ldi:8', i8=0xAB, ri=12)
          and I(0x17AC44, 'int', u8=0x40)
          and I(0x17AC46, 'add', u4=10, ri=5)
          and I(0x17AC48, 'borh', u4=1, ri=5)
          and I(0x17AC4A, 'call', op5=0) and t_ac4a == 0x17AB8E
          and I(0x17AC4E, 'ret'),
          'bne=%s bra=%s call=%s' % (hex(t_ac30), hex(t_ac3e), hex(t_ac4a)))

    check('B5 call 交叉引用：直接 call 0x17AB8E 恰为 [0x17AC4A,0x17AD54,'
          '0x17AD9C]；直接 call 0x17AC10 恰为 [0x17ADEA]；两函数无 '
          'ldi:32 绝对字面量引用',
          calls.get(0x17AB8E) == ['0x17AC4A', '0x17AD54', '0x17AD9C']
          and calls.get(0x17AC10) == ['0x17ADEA']
          and lits[0x17AB8E] == [] and lits[0x17AC10] == [],
          'call_ab8e=%s call_ac10=%s lits=%s/%s'
          % (calls.get(0x17AB8E), calls.get(0x17AC10),
             lits[0x17AB8E], lits[0x17AC10]))

    jt = [u32be(fw, 0x1CAD94 + 4 * i) for i in range(4)]
    check('B6 0x17AC50 外层：读 u32[0x9F59F8B8] state 1..4 switch，跳表 '
          '0x1CAD94 = [0x17ACAA,0x17AD06,0x17AD58,0x17ADA0]；state2 在 '
          '0x17AD54 call 0x17AB8E、state3 在 0x17AD9C call 0x17AB8E、'
          'state4 在 0x17ADEA call 0x17AC10',
          I(0x17AC80, 'ldi:32', i32=0x9F59F8B8, ri=12)
          and I(0x17AC86, 'ld', rj=12)
          and I(0x17AC90, 'cmp', u4=4, ri=0)
          and I(0x17AC9E, 'ldi:32', i32=0x1CAD94, ri=12)
          and jt == [0x17ACAA, 0x17AD06, 0x17AD58, 0x17ADA0]
          and I(0x17AD54, 'call', op5=0)
          and I(0x17AD9C, 'call', op5=0)
          and I(0x17ADEA, 'call', op5=0),
          'jt=%s cmp=%s' % ([hex(x) for x in jt], dec(fw, 0x17AC90)))

    props = {}
    pp = REPO / 'data' / 'realos-systemcalls.properties'
    for ln in pp.read_text(encoding='utf-8', errors='replace').splitlines():
        if '=' in ln and not ln.startswith('#'):
            k, v = ln.split('=', 1)
            props[k.strip().lower()] = v.strip()
    names = {k: props.get(k, '').split('(')[0] for k in
             ('0xffffffab', '0xffffffd1', '0xffffff56')}
    check('B7 realos-systemcalls.properties：0xAB=sys_dly_tsk、0xD1='
          'sys_clr_flg、0x56=sys_twai_flg',
          names['0xffffffab'] == 'sys_dly_tsk'
          and names['0xffffffd1'] == 'sys_clr_flg'
          and names['0xffffff56'] == 'sys_twai_flg', str(names))

    # 模型侧佐证（只读 QEMU 源；不存在则只记 info，不冒充镜像断言）
    if os.path.exists(SER50_C):
        src = open(SER50_C, encoding='utf-8', errors='replace').read()
        ok = ('0x50000104' in src and '0x7000000Au' in src
              and 'if (!(gpio & 0x10))' in src and 'r |= 0x40;' in src
              and 'r &= (uint8_t)~0x40;' in src)
        check('B8 模型源码 d300_ser50.c 的 FW_DEV 握手实现与固件四相一致：'
              'gpio bit4=0 -> 0x50000104 bit6=1；gpio bit4=1 -> bit6=0',
              ok, SER50_C)
        static_info('B8 模型源码路径', SER50_C + '（D300_FW_DEV=1 读回整形）')
    else:
        info('B8 模型源码', '未找到 %s，跳过源码侧对照（不影响镜像结论）' % SER50_C)

    r44 = json.loads((REPO / 'results' / 'analysis' / 'artifacts' /
                      'r44_a_bdyn' / 'r44_a_bdyn.json').read_text(
                          encoding='utf-8'))
    c0 = r44['cases'][0]
    th = c0['trace_hits']
    pr = c0['post_reads']
    check('B9 R44-A 既有工件回放：自然 B 启动 %d 步（未截断），0x17ABA2/'
          '0x17AC2E 命中均为 0；终态 0x50000104=0x7F(bit6=1)、'
          '0x7000000A=0x0A(bit4=0)'
          % c0['trace_total'],
          c0['trace_truncated'] is False
          and c0['trace_total'] == 10855765
          and th['cond_17ABA2_btsth_u4'] == 0
          and th['cond_17AC2E_btsth_u4'] == 0
          and pr['ser104_byte'] == '7f'
          and (int(pr['ser104_byte'], 16) & 0x40) == 0x40
          and pr['gpio_7000000A'] == '0a'
          and (int(pr['gpio_7000000A'], 16) & 0x10) == 0,
          'hits=%s post=%s' % (th, pr))
    static_info('B10 触发条件结论',
                '自然 B 启动不进入 0x17AC50；0x17AB8E/0x17AC10 仅在 UI 动作回调 '
                '0x17AC50 的 state2/3/4 分支被调用（state2@0x17AD54、'
                'state3@0x17AD9C、state4@0x17ADEA），需 UI 状态字 0x9F59F8B8 与'
                '前置检查 0x17A71A/0x17A78C 通过。四相握手：0x17AC10 清 '
                '0x7000000A bit4 -> 等 0x50000104 bit6=1 -> 置 bit4 -> call '
                '0x17AB8E；0x17AB8E 等 bit6=0 后清 bit4 并进入 dly(10) 死循环；'
                '全程由 sys_dly_tsk 轮询（无中断等待）。')
    REPORT['b']['xref'] = {('0x%06X' % k): v for k, v in calls.items()
                           if k in (0x17AB8E, 0x17AC10)}
    REPORT['b']['jump_table_1cad94'] = ['0x%06X' % x for x in jt]
    REPORT['b']['r44_replay'] = {'trace_total': c0['trace_total'],
                                 'trace_hits': th, 'post_reads': pr}

    # ============================ 45-C ============================
    rows = []
    for i in range(28):
        va = 0x1C2AA0 + i * 8
        dst = u32be(fw, va)
        ln = u16be(fw, va + 4)
        pad = u16be(fw, va + 6)
        rows.append({'i': i, 'dst': '0x%08X' % dst, 'len': ln,
                     'len_hex': '0x%X' % ln, 'pad': pad})
    ok_rows = (len(rows) == 28
               and all(r['pad'] == 0 and 0x9F58C000 <= int(r['dst'], 16) < 0x9F800000
                       and 0 < r['len'] <= 0x2000 for r in rows)
               and 0x1C2AA0 + 28 * 8 == 0x1C2B80)
    check('C1 ROM 表 0x1C2AA0..0x1C2B80：28 项 × 8B（u32 dst / u16 len / u16=0），'
          'dst 全在 B 侧 SDRAM 0x9F58C000..0x9F800000，len 1..0x2000；'
          '表后 0x1C2B80 为默认模板区',
          ok_rows, str(rows[:3]))
    REPORT['c']['table_1c2aa0'] = rows

    t_e638 = target_of(0x14E638, dec(fw, 0x14E638)[1])
    t_e63c = target_of(0x14E63C, dec(fw, 0x14E63C)[1])
    t_e660 = target_of(0x14E660, dec(fw, 0x14E660)[1])
    t_e666 = target_of(0x14E666, dec(fw, 0x14E666)[1])
    check('C2 0x14E622 入口：stm1；r8=0x9F58F4A4、r9=0x1C2AA0、r10=0x9F58F3C0；'
          '两次 call 0x14E834（延迟槽 r4=0、r4=1）',
          I(0x14E622, 'stm1') and I(0x14E624, 'ldi:32', i32=0x9F58F4A4, ri=8)
          and I(0x14E62A, 'ldi:32', i32=0x1C2AA0, ri=9)
          and I(0x14E630, 'ldi:32', i32=0x9F58F3C0, ri=10)
          and t_e638 == 0x14E834 and I(0x14E63A, 'ldi:8', i8=0, ri=4)
          and t_e63c == 0x14E834 and I(0x14E63E, 'ldi:8', i8=1, ri=4),
          'calls=%s/%s' % (hex(t_e638), hex(t_e63c)))

    check('C3 新旧 bank 判定：u16[0x9F58F4A0]-u16[0x9F58F4A2] 取低 16 位'
          '(extuh) 与 0x8000 signed bge：<0x8000 时 r6=0x9F58F3C0、'
          'r5=+0x70=0x9F58F430；>=0x8000 时互换；延迟槽 mov r10->r6 与 '
          'bra:d 延迟槽 add r10->r5 构成两条互斥赋值路径',
          I(0x14E640, 'ldi:32', i32=0x9F58F4A0, ri=12)
          and I(0x14E646, 'lduh', rj=12, ri=0)
          and I(0x14E648, 'ldi:32', i32=0x9F58F4A2, ri=12)
          and I(0x14E64E, 'lduh', rj=12, ri=1)
          and I(0x14E656, 'sub', rj=1, ri=0)
          and I(0x14E658, 'ldi:20', i20=0x8000, ri=1)
          and I(0x14E65C, 'extuh', ri=0)
          and I(0x14E65E, 'cmp', rj=1, ri=0)
          and I(0x14E660, 'bge:d', cc=11) and t_e660 == 0x14E66A
          and I(0x14E662, 'mov', rj=10, ri=6)
          and I(0x14E664, 'ldi:8', i8=0x70, ri=5)
          and I(0x14E666, 'bra:d', cc=0) and t_e666 == 0x14E670
          and I(0x14E668, 'add', rj=10, ri=5)
          and I(0x14E66A, 'ldi:8', i8=0x70, ri=6)
          and I(0x14E66C, 'add', rj=10, ri=6)
          and I(0x14E66E, 'mov', rj=10, ri=5),
          'bge=%s bra=%s' % (hex(t_e660), hex(t_e666)))

    t_e6c0 = target_of(0x14E6C0, dec(fw, 0x14E6C0)[1])
    check('C4 28 项主/备复制循环 0x14E674..0x14E6C2：主 bank [r6] 非 0 从该'
          '指针复制 u16[表项+4] 字节到 u32[表项]；否则备 bank [r5]；两者'
          '皆 0 则 stb [r8+r7]=1（flag[i]=1）；循环尾 r6+=4,r5+=4,r7+=1,'
          'r4+=8、cmp #0x1C、bc< -> 0x14E674（28 次 = 表项数）',
          I(0x14E670, 'mov', rj=9, ri=4) and I(0x14E672, 'ldi:8', i8=0, ri=7)
          and I(0x14E674, 'ld', rj=6, ri=0) and I(0x14E676, 'cmp')
          and I(0x14E678, 'beq', cc=2)
          and I(0x14E67A, 'ld', rj=4, ri=0) and I(0x14E67C, 'ld', rj=6, ri=1)
          and I(0x14E67E, 'ldi:8', i8=4, ri=13)
          and I(0x14E680, 'lduh', rj=4, ri=2)
          and I(0x14E682, 'cmp') and I(0x14E68A, 'ldub', rj=1, ri=12)
          and I(0x14E68E, 'stb', rj=0, ri=12)
          and I(0x14E692, 'ld', rj=5, ri=0)
          and I(0x14E69A, 'ld', rj=5, ri=1)
          and I(0x14E6AC, 'stb', rj=0, ri=12)
          and I(0x14E6B0, 'ldi:8', i8=1, ri=0)
          and I(0x14E6B2, 'mov', rj=7, ri=13)
          and I(0x14E6B4, 'stb', rj=8, ri=0)
          and I(0x14E6B6, 'add', u4=4, ri=6)
          and I(0x14E6B8, 'add', u4=4, ri=5)
          and I(0x14E6BA, 'add', u4=1, ri=7)
          and I(0x14E6BC, 'ldi:8', i8=0x1C, ri=0)
          and I(0x14E6BE, 'cmp', rj=0, ri=7)
          and I(0x14E6C0, 'bc:d', cc=4) and t_e6c0 == 0x14E674
          and I(0x14E6C2, 'add', u4=8, ri=4),
          'bc=%s' % hex(t_e6c0))

    check('C5 循环后默认初始化入口：0x14E6C4 ldi #1,r13 -> 0x14E6C6 ldub '
          '[r13+r8] 实际读 0x9F58F4A5（flag[1]，不是 flag[0]）；'
          'flag[1] 分支（0x14E6CC..0x14E6F0）以 r11=0x9F595AAC 为基：'
          'AB0(=AAC+4) and 0x87|0x08 置 bit3、borl #1 置 bit0、AAC and 0xF3|'
          '0x04 置 bit2',
          I(0x14E650, 'ldi:32', i32=0x9F595AAC, ri=11)
          and I(0x14E6C4, 'ldi:8', i8=1, ri=13)
          and I(0x14E6C6, 'ldub', rj=8, ri=0)
          and dec(fw, 0x14E6C6)[1].get('op2') == 2
          and I(0x14E6C8, 'cmp') and I(0x14E6CA, 'beq', cc=2)
          and I(0x14E6CC, 'mov', rj=11, ri=0)
          and I(0x14E6CE, 'add', u4=4, ri=0)
          and I(0x14E6D0, 'ldub', rj=0, ri=1)
          and I(0x14E6D2, 'ldi:8', i8=0x87, ri=2)
          and I(0x14E6D8, 'ldi:8', i8=8, ri=2)
          and I(0x14E6DC, 'stb', rj=0, ri=1)
          and I(0x14E6E2, 'borl', u4=1, ri=0)
          and I(0x14E6E4, 'ldub', rj=11, ri=0)
          and I(0x14E6E6, 'ldi:8', i8=0xF3, ri=1)
          and I(0x14E6EC, 'ldi:8', i8=4, ri=1)
          and I(0x14E6F0, 'stb', rj=11, ri=0),
          'c6=%s' % (dec(fw, 0x14E6C6),))

    t_e6f8 = target_of(0x14E6F8, dec(fw, 0x14E6F8)[1])
    check('C6 flag[2] 默认模板：0x14E6F2 r13=2 -> ldub flag[2]；非 0 时 4 次'
          '（r4=0/0x38/0x70/0xA8 < 0xE0）从 0x1C2BA1 复制 0x12 字节到 '
          '0x9F596EC8+r4+0x1D；flag[3] 非 0 时 4 次（步长 0x36 < 0xD8）从 '
          '0x1C2B80 复制 0x21 字节到 0x9F596DEE+r4+0x15',
          I(0x14E6F2, 'ldi:8', i8=2, ri=13) and I(0x14E6F4, 'ldub', rj=8, ri=0)
          and t_e6f8 == 0x14E722
          and I(0x14E6FC, 'ldi:32', i32=0x9F596EC8, ri=0)
          and I(0x14E704, 'ldi:8', i8=0x1D, ri=12)
          and I(0x14E708, 'ldi:32', i32=0x1C2BA1, ri=1)
          and I(0x14E70E, 'ldi:8', i8=0x12, ri=13)
          and I(0x14E718, 'ldi:8', i8=0x38, ri=0)
          and I(0x14E71C, 'ldi:8', i8=0xE0, ri=0)
          and I(0x14E722, 'ldi:8', i8=3, ri=13)
          and I(0x14E72C, 'ldi:32', i32=0x9F596DEE, ri=0)
          and I(0x14E734, 'ldi:8', i8=0x15, ri=12)
          and I(0x14E738, 'ldi:32', i32=0x1C2B80, ri=1)
          and I(0x14E73E, 'ldi:8', i8=0x21, ri=13)
          and I(0x14E748, 'ldi:8', i8=0x36, ri=0)
          and I(0x14E74C, 'ldi:8', i8=0xD8, ri=0),
          'e6f8=%s' % hex(t_e6f8))

    check('C7 其余 flag 默认分支（本探针核对到 0x14E7BE）：flag[9] 清 '
          '0x9F77FE60、flag[0xA] 清 0x9F77EE1C（各 0x44 字节）；flag[0xC] '
          'sth 0 到 0x9F7D405A；flag[0xD..0x15] 对 0x9F7D2BE0 起 9 个 '
          '0x242 块清零（止于 0x1452）',
          I(0x14E752, 'ldi:8', i8=9, ri=13)
          and I(0x14E75A, 'ldi:32', i32=0x9F77FE60, ri=0)
          and I(0x14E762, 'ldi:8', i8=0x44, ri=13)
          and I(0x14E76A, 'ldi:8', i8=0xA, ri=13)
          and I(0x14E772, 'ldi:32', i32=0x9F77EE1C, ri=0)
          and I(0x14E782, 'ldi:8', i8=0xC, ri=13)
          and I(0x14E78C, 'ldi:32', i32=0x9F7D405A, ri=12)
          and I(0x14E792, 'sth')
          and I(0x14E794, 'ldi:8', i8=0xD, ri=5)
          and I(0x14E7A0, 'ldi:32', i32=0x9F7D2BE0, ri=0)
          and I(0x14E7B2, 'ldi:20', i20=0x242, ri=0)
          and I(0x14E7B8, 'ldi:20', i20=0x1452, ri=0)
          and I(0x14E7BE, 'blt:d', cc=10),
          str([(hex(a), dec(fw, a)) for a in (0x14E792, 0x14E7B2, 0x14E7B8)]))

    caller_lits = lits[0x14E622]
    ok_caller = False
    if len(caller_lits) == 1 and caller_lits[0]['pc'] == '0x1200DA':
        nxt = dec(fw, 0x1200E0)
        ok_caller = bool(nxt) and nxt[0] in ('call', 'call:d') \
            and nxt[1].get('ri') == 12
    check('C8 0x14E622 唯一静态引用：0x1200DA ldi:32 r12=0x14E622，下一条 '
          '0x1200E0 call r12（任务 2 开机初始化路径）',
          ok_caller, 'lits=%s' % caller_lits)

    ww = c0['watch_writes']
    w_f4a4 = [w for w in ww if w['addr'] == '0x9F58F4A4'
              and w['pc'] == '0x0014E6B4']
    check('C9 R44-A 回放：0x14E6B4（flag[i]=1）在 step 220,551 写 0x9F58F4A4 '
          '00->01；trace 命中 ldi32 0x14E622=1、0x14E6C6(读 flag[1])=1、'
          '0x14E6E2(borl #1)=1 => 自然 B 启动中 flag[1] 非 0 并进入默认置位',
          len(w_f4a4) == 1 and w_f4a4[0]['step'] == 220551
          and w_f4a4[0]['old'] == '00' and w_f4a4[0]['new'] == '01'
          and th['ldi32_9f58f4a4'] == 1
          and th['ldub_9f58f4a4'] == 1
          and th['set_14E6E2_borl'] == 1,
          'w=%s hits=%s' % (w_f4a4, th))
    static_info('C10 业务含义（区分事实与推断）',
                '事实：0x14E622 从两个 0x70B 指针 bank（0x9F58F3C0/0x9F58F430）'
                '按 16 位序号差（0x9F58F4A0 vs 0x9F58F4A2，回绕半周判定）选主/备，'
                '对 28 个 ROM 表项（0x1C2AA0，dst+len）逐区从指针源拷入固定 '
                'SDRAM 目标；两 bank 都无指针的区域置 flag[i]=1，随后按 flag '
                '执行 AB0/AAC 门控位默认置位、默认记录模板复制、区域清零等'
                '缺省初始化。推断：它是“28 区域双 bank 指针表恢复/缺省初始化”'
                '例程（可理解为参数/校准区覆盖层恢复）；各区域具体业务名未定。')
    static_info('C11 R44-A 标签更正',
                'R44-A 把 0x14E6C6 的 ldub 锚点标为 ldub_9f58f4a4；该指令 '
                'r13=1、rj=8、base=0x0200，实际地址 0x9F58F4A5（flag[1]）。'
                '该锚点命中证明 flag[1] 非 0，而不是直接读 flag[0]。')

    REPORT['conclusion'] = {
        'b': {
            'btsth_u4_mask': '0x%02X' % bt4_mask,
            'bit': 6,
            'handshake': 'clear_gpio_bit4 -> wait_ser104_bit6_eq_1 -> '
                         'set_gpio_bit4 -> call_17AB8E -> wait_ser104_bit6_eq_0 '
                         '-> clear_gpio_bit4 -> dly10_loop',
            'natural_boot': {'trace_total': c0['trace_total'],
                             'hits_17ABA2': th['cond_17ABA2_btsth_u4'],
                             'hits_17AC2E': th['cond_17AC2E_btsth_u4'],
                             'ser104': pr['ser104_byte'],
                             'gpio_7000000A': pr['gpio_7000000A']},
            'trigger': '仅在 UI 动作回调 0x17AC50 的 state2/3/4 分支'
                       '（0x17AD54 / 0x17AD9C / 0x17ADEA）被调用；'
                       '自然启动不进入',
        },
        'c': {
            'table_entries': 28,
            'bank_primary_rule': '(u16[0x9F58F4A0]-u16[0x9F58F4A2]) mod 65536 '
                                 '< 0x8000 -> primary=0x9F58F3C0, '
                                 'fallback=0x9F58F430; else swapped',
            'flag1_offset': '0x9F58F4A5',
            'natural_boot_flag0_write_step': 220551,
            'natural_boot_flag1_nonzero': True,
            'meaning': '28 区域双 bank 指针表恢复 + 缺省默认值初始化例程',
        },
    }
    REPORT['open_items'] = [
        '0x17AC50 state2/3/4 自然触发的 UI 屏幕/按键前提未显式驱动（属 P1 '
        '物理按键/菜单导航 OPEN 项边界）',
        '0x14E834 两次初始化调用（两个 bank 的装载/校验细节）与 0x14E7C0 之后'
        '剩余 flag 默认分支未在本轮逐条断言；0x9F58F4A0/A2 两个序号的写者'
        '未在本轮定位',
    ]
    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'local_qemu_runs': 0, 'B_insn': n_ins}
    out_dir = REPO / 'results' / 'analysis' / 'artifacts' / 'r45_bc_static'
    out_dir.mkdir(parents=True, exist_ok=True)
    outpath = Path(args.out) if args.out else out_dir / 'r45_bc_static.json'
    outpath.write_text(json.dumps(REPORT, ensure_ascii=False, indent=1),
                       encoding='utf-8')
    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d B_insn=%d' % (
        CHK['pass'], CHK['fail'], len(INFOS), len(STATIC), n_ins))
    return 0 if not CHK['fail'] else 1


if __name__ == '__main__':
    sys.exit(main())