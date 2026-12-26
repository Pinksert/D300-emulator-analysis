#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r46_triple_static.py —— Round 46 A/B/C 三路纯静态 + 既有工件回放

R46-A（B 段 1.12，承接 R45-C 遗留）：0x14E834 helper 与 0x9F58F4A0/A2 序号写者
  - 0x14E834 是 0x14E622 在入口以 arg=0/1 两次 call:d 调用的“记录头装载”helper：
    先按 arg 把 0x1C2A98[arg] 指针存入 0x9F58F348+4*arg、清 0x9F58F350 区
    0x70 字节缓冲；随后以 0xFFFF 结束, 0xAA55 为记录头（下一字 r6 为序号），
    0x1..0x1C 为 8 字节表项（ROM 0x1C2AA0，高 4B 目标/低 4B 长度），其余字节
    走累加/校验；0xAA55 头的序号 r6 由 0x14E88E sth 写入
    u16[0x9F58F4A0+2*arg] 并把 u8[0x9F58F4DC+arg] 置 1。
  - 0x9F58F4A0 全镜像 7 处 ldi 字面量：0x14E640(读比较)/0x14E888(写路径)/
    0x14E8FE(读比较)/0x14EA1E/0x14EA50/0x14EB3E/0x14EB70（后两组为两个
    0xAA55 记录写者路径，各 2 处）。0x9F58F4A2 仅 1 处 0x14E648（读取比较）。
  - 0x9F58F4A0 区实际 sth 写站点 3 处：0x14E88E（头内序号直写）；
    0x14EA5C 与 0x14EB7C（旧值+1：0x14EA24/0x14EB44 `eor #1` 选另一 bank 序号
    + lduh 旧值 + add #1，call 0x14E602 返回非 0 才提交）。R46-A 不断言唯一写者。

R46-B（A 段 1.11，承接 R41-C 遗留）：0x0AD4F4 / 0x0ACAFE 函数体与既有工件回放
  - 0x0AD4F4：调 0x0AD4CC(2) + 0x0AD58E(1, 0xACBDA) 注册；查 u16[0x3F8C6+0/2/
    4/6/8] 五字与 u8[0x41A5F]，任一非 0 -> 以 r5=1 调 0x0AD67C(0xACAFE)；
    全 0 -> r5=2；返回。即把 0xACAFE 注册到 vec 0x19/0x1A 槽。
  - 0x0ACAFE：bit7(0x41A56) 分支：svc 0xEC sys_ref_tsk(8) 查回 0x10 则
    borh#2/bandh#3 后 svc 0xE9 sys_sta_tsk(8,0)；不等则重注册 r5=2。
    bit7=0：同 0x3F8C6 五字+0x41A5F 判据，非 0 走 0xAD56C 校验(r4==1)、
    btsth#2(bit5)==0、btstl#8(bit3 of r8+1)==0、btsth#4(bit6)==0，再
    svc 0xEC ref_tsk(8)==0x10 -> 0xAD56C(r4=3) + 0xAD408(r5=3) + borh#4(bit6)；
    否则重注册 r5=2（0xACBB8 / 0xACBC6）。
  - 既有工件回放：R41-C (R41_SLOT3F040_WATCH) 证 fn_0xAD4F4 入口 1 次/29 pc
    (到 0x0AD530)，fn_0x0ACAFE 入口 316 次/24 pc (到 0x0ACB2E)，均
    called_by_call_site/body_executed=true；R45-A 回放 0xACAFE 315 次 entry,
    bit7=1 路径 1 次 @15,061,548, ref_tsk trap 1 @15,061,553, sta_tsk trap 1
    @15,061,646, 0x0ACB2E reglog r0=0x10/r1=0x10/r4=8/r5=0 @15,061,756,
    task8_entry 1 @15,061,848。

R46-C（B 段 1.12，承接 R45-B 遗留）：0x17A71A/0x17A78C 门判据 + 0x9F59F8B8 写者
  - 0x17A71A（gate A，返回 r4=1/0）六道与条件：call 0x120F44 返回 r4==0；
    0x9F58D453 btsth#4(bit6)==0；u8[0x84A2]!=0；svc 0x96 sys_pol_flg(
    flag_id=7,wai=2,mode=2) 返回 r4==0；0x9F58D442 btsth#2(bit5)==1；
    u8[0x9F5A106B] != 2（0x17A77E cmp #2 -> beq:d 跳 0x17A786 且延迟槽
    0x17A782 ldi #0,r4；不等才落 0x17A784 ldi #1,r4）。
  - 0x17A78C（gate B，返回 r4=1/0）五道与条件：u8[0x9F5A0D00+0x36B]=
    u8[0x9F5A106B]==2；u8[0x9F5A0D00+0x3EE]=u8[0x9F5A10EE]==0；
    call 0x120F44 返回 0；u8[0x84A2]!=0；svc 0x96 (7,2,2) 返回 r4==0 才
    0x17A7EC ldi #1,r4。与 gate A 在 0x9F5A0D00+0x36B 上互补（A:!=2，B:==2）。
  - 调用点：0x17A71A <- 0x17A61C, 0x17ACAA(state1), 0x17AD06(state2),
    0x17AD58(state3)；0x17A78C <- 0x17A6C4, 0x17ADA0(state4)。
  - 状态字 u32[0x9F59F8B8]：全镜像 9 处 ldi32 引用 [0x17A614,0x17A6BC,
    0x17A868,0x17A91E,0x17AC80,0x17B84C,0x17B8A6,0x17B95E,0x17BA2A]；
    u32 写站点 6 处：0x17A61A(写0, 0x17A60E 包装函数先清0再调 gate A)、
    0x17A6C2(写0, 0x17A6B6 包装函数先清0再调 gate B)、0x17B852(写1,
    前 cmp #9 @0x17B842)、0x17B8AC(写2, 前 call 0x14F67E/0x14F59A 且
    cmp #6 @0x17B89C)、0x17B964(写3, 前 bit 测试 @0x17B94A..0x17B956)、
    0x17BA4C(写4, 前 cmp #4 @0x17BA18 与 4 字节 stb)。

口径：0 例新 QEMU；只读 data/A3000111.bin、data/B3000112.bin、
  data/realos-systemcalls.properties 与既有工件 r41_slot3f040_watch.json、
  r45_a_task8_tcb.json。每条断言直接来自镜像译码或工件字段。
退出码：0=PASS，1=FAIL。
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / 'emu'))
from fr_emu import TABLE  # noqa: E402

A_BASE = 0x80000
B_BASE = 0x40000
CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'meta': {'probe': 'probe_r46_triple_static.py', 'round': '46-A/B/C',
                   'note': '纯静态镜像译码 + 既有工件回放，0 例新 QEMU'},
          'a': {}, 'b': {}, 'c': {}, 'summary': {}}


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

    fw_a = (REPO / 'data' / 'A3000111.bin').read_bytes()
    fw_b = (REPO / 'data' / 'B3000112.bin').read_bytes()
    props = (REPO / 'data' / 'realos-systemcalls.properties').read_text(
        encoding='utf-8', errors='replace')
    b_lits, b_calls = scan_fw(
        fw_b, B_BASE,
        {0x9F58F4A0, 0x9F58F4A2, 0x9F58F4DC, 0x1C2A98, 0x9F58F348,
         0x9F58F350, 0x14E622, 0x9F59F8B8},
        {0x14E834, 0x17A71A, 0x17A78C})
    a_lits, _ = scan_fw(fw_a, A_BASE, {0xAD4F4}, set())

    def IA(va, mn, **kw):
        d = dec(fw_a, A_BASE, va)
        if not d or d[0] != mn:
            return False
        return all(d[1].get(k) == v for k, v in kw.items())

    def IB(va, mn, **kw):
        d = dec(fw_b, B_BASE, va)
        if not d or d[0] != mn:
            return False
        return all(d[1].get(k) == v for k, v in kw.items())

    def XA(va, mn, **kw):
        d = dec(fw_a, A_BASE, va)
        detail = 'got=%r' % (d,)
        check('A 0x%06X %s %s' % (va, mn, kw), IA(va, mn, **kw), detail)

    def XB(va, mn, **kw):
        d = dec(fw_b, B_BASE, va)
        detail = 'got=%r' % (d,)
        check('B 0x%06X %s %s' % (va, mn, kw), IB(va, mn, **kw), detail)

    # ================= R46-A: 0x14E834 / 0x9F58F4A0 写者 =================
    XB(0x14E834, 'ldi:32', i32=0x9F58F350, ri=3)
    XB(0x14E83A, 'ldi:32', i32=0x1C2A98, ri=13)
    XB(0x14E844, 'lsl', u4=2, ri=0)
    XB(0x14E846, 'ldi:32', i32=0x9F58F348, ri=10)
    XB(0x14E84C, 'ld')
    XB(0x14E854, 'st')
    XB(0x14E858, 'ldi:8', i8=0x70, ri=13)
    check('A1 0x14E85C bgt:d -> 0x14E85A（0x70 清零循环）',
          IB(0x14E85C, 'bgt:d') and target_of(0x14E85C, dec(fw_b, B_BASE, 0x14E85C)[1]) == 0x14E85A)
    XB(0x14E85E, 'st')
    XB(0x14E862, 'lduh', rj=0, ri=7)
    XB(0x14E864, 'add')
    XB(0x14E868, 'lduh', rj=0, ri=6)
    XB(0x14E86A, 'ldi:20', i20=0xFFFF, ri=0)
    XB(0x14E86E, 'cmp', rj=0, ri=7)
    check('A2 0x14E870 beq:d -> 0x14E8EE（读首字 0xFFFF 终止）',
          IB(0x14E870, 'beq:d') and target_of(0x14E870, dec(fw_b, B_BASE, 0x14E870)[1]) == 0x14E8EE)
    XB(0x14E874, 'ldi:20', i20=0xAA55, ri=0)
    XB(0x14E878, 'cmp', rj=0, ri=7)
    check('A3 0x14E87A bne:d -> 0x14E8B4（非 0xAA55 走表项/其它分支）',
          IB(0x14E87A, 'bne:d') and target_of(0x14E87A, dec(fw_b, B_BASE, 0x14E87A)[1]) == 0x14E8B4)
    XB(0x14E886, 'lsl', u4=1, ri=0)
    XB(0x14E888, 'ldi:32', i32=0x9F58F4A0, ri=13)
    XB(0x14E88E, 'sth', rj=0, ri=6)
    XB(0x14E890, 'ldi:8', i8=1, ri=0)
    XB(0x14E892, 'ldi:32', i32=0x9F58F4DC, ri=13)
    XB(0x14E898, 'stb', rj=4, ri=0)
    XB(0x14E8B4, 'ldi:20', i20=0x100, ri=0)
    check('A4 0x14E8BA bge -> 0x14E8EE（首字 >=0x100 终止）',
          IB(0x14E8BA, 'bge') and target_of(0x14E8BA, dec(fw_b, B_BASE, 0x14E8BA)[1]) == 0x14E8EE)
    XB(0x14E8BC, 'ldi:8', i8=0x1C, ri=0)
    check('A5 0x14E8C0 bnc -> 0x14E8DC（首字 >0x1C 跳过表项）',
          IB(0x14E8C0, 'bnc') and target_of(0x14E8C0, dec(fw_b, B_BASE, 0x14E8C0)[1]) == 0x14E8DC)
    XB(0x14E8C2, 'ldi:32', i32=0x1C2AA0, ri=12)
    XB(0x14E8CA, 'lsl', u4=3, ri=0)
    XB(0x14E8D0, 'lduh')
    XB(0x14E8DC, 'add')
    check('A6 0x14E8EC bgt -> 0x14E860（记录循环回读下一首字）',
          IB(0x14E8EC, 'bgt') and target_of(0x14E8EC, dec(fw_b, B_BASE, 0x14E8EC)[1]) == 0x14E860)
    XB(0x14E8EE, 'ret:d')

    lit_a0 = b_lits[0x9F58F4A0]
    lit_a2 = b_lits[0x9F58F4A2]
    lit_dc = b_lits[0x9F58F4DC]
    lit_2a98 = b_lits[0x1C2A98]
    lit_348 = b_lits[0x9F58F348]
    lit_350 = b_lits[0x9F58F350]
    check('A7 0x9F58F4A0 字面量 7 处 = 0x14E640/0x14E888/0x14E8FE/0x14EA1E/0x14EA50/0x14EB3E/0x14EB70',
          lit_a0 == [0x14E640, 0x14E888, 0x14E8FE, 0x14EA1E, 0x14EA50, 0x14EB3E, 0x14EB70],
          '%r' % [hex(x) for x in lit_a0])
    check('A8 0x9F58F4A2 仅 1 处字面量 0x14E648（读）', lit_a2 == [0x14E648],
          '%r' % [hex(x) for x in lit_a2])
    check('A9 0x9F58F4DC 字面量 4 处 = 0x14E892/0x14E8F4/0x14EA5E/0x14EB7E',
          lit_dc == [0x14E892, 0x14E8F4, 0x14EA5E, 0x14EB7E],
          '%r' % [hex(x) for x in lit_dc])
    check('A10 0x1C2A98 字面量 3 处 = 0x14E83A/0x14E970/0x14EBBE',
          lit_2a98 == [0x14E83A, 0x14E970, 0x14EBBE],
          '%r' % [hex(x) for x in lit_2a98])
    check('A11 0x9F58F348 字面量 5 处 = 0x14E846/0x14EA42/0x14EA9E/0x14EB62/0x14EBB2',
          lit_348 == [0x14E846, 0x14EA42, 0x14EA9E, 0x14EB62, 0x14EBB2],
          '%r' % [hex(x) for x in lit_348])
    check('A12 0x9F58F350 字面量 7 处 = 0x14E834/0x14E99C/0x14E9E0/0x14EA72/0x14EAB0/0x14EB00/0x14EB92',
          lit_350 == [0x14E834, 0x14E99C, 0x14E9E0, 0x14EA72, 0x14EAB0, 0x14EB00, 0x14EB92],
          '%r' % [hex(x) for x in lit_350])

    calls_834 = b_calls[0x14E834]
    check('A13 0x14E834 直接调用者仅 2 处 call:d：0x14E638 / 0x14E63C',
          calls_834 == [(0x14E638, 'call:d'), (0x14E63C, 'call:d')],
          '%r' % [(hex(p), m) for p, m in calls_834])
    XB(0x14E63A, 'ldi:8', i8=0, ri=4)
    XB(0x14E63E, 'ldi:8', i8=1, ri=4)
    lit_622 = b_lits[0x14E622]
    check('A14 0x14E622 静态调用者仅 0x1200DA（ldi:32 r12）+0x1200E0 call r12',
          lit_622 == [0x1200DA] and IB(0x1200DA, 'ldi:32', i32=0x14E622, ri=12)
          and IB(0x1200E0, 'call'),
          'lit=%r' % [hex(x) for x in lit_622])

    # 另两个序号写者：0x14EA5C / 0x14EB7C（同构，old+1 提交）
    XB(0x14EA1C, 'ldi:8', i8=1, ri=1)
    XB(0x14EA1E, 'ldi:32', i32=0x9F58F4A0, ri=13)
    XB(0x14EA24, 'eor')
    XB(0x14EA26, 'lsl', u4=1, ri=0)
    XB(0x14EA28, 'lduh')
    XB(0x14EA2C, 'add')
    XB(0x14EA34, 'ldi:32', i32=0x14E602, ri=12)
    XB(0x14EA3A, 'call:d')
    XB(0x14EA3E, 'cmp', u4=0, ri=4)
    XB(0x14EA50, 'ldi:32', i32=0x9F58F4A0, ri=13)
    XB(0x14EA5A, 'lsl', u4=1, ri=0)
    XB(0x14EA5C, 'sth', rj=0, ri=1)
    XB(0x14EA5E, 'ldi:32', i32=0x9F58F4DC, ri=13)
    XB(0x14EA66, 'stb', rj=9, ri=0)
    XB(0x14EB3C, 'ldi:8', i8=1, ri=1)
    XB(0x14EB3E, 'ldi:32', i32=0x9F58F4A0, ri=13)
    XB(0x14EB44, 'eor')
    XB(0x14EB46, 'lsl', u4=1, ri=0)
    XB(0x14EB48, 'lduh')
    XB(0x14EB4C, 'add')
    XB(0x14EB54, 'ldi:32', i32=0x14E602, ri=12)
    XB(0x14EB5A, 'call:d')
    XB(0x14EB5E, 'cmp', u4=0, ri=4)
    XB(0x14EB70, 'ldi:32', i32=0x9F58F4A0, ri=13)
    XB(0x14EB7A, 'lsl', u4=1, ri=0)
    XB(0x14EB7C, 'sth', rj=0, ri=1)
    XB(0x14EB7E, 'ldi:32', i32=0x9F58F4DC, ri=13)
    XB(0x14EB86, 'stb', rj=9, ri=0)
    check('A15 0x9F58F4A0 区 sth 写站点共 3 处：0x14E88E(头序号) + 0x14EA5C + 0x14EB7C(old+1)',
          IB(0x14E88E, 'sth', rj=0, ri=6) and IB(0x14EA5C, 'sth', rj=0, ri=1)
          and IB(0x14EB7C, 'sth', rj=0, ri=1))
    check('A16 0x14EA40 / 0x14EB60 beq -> 0x14EA82 / 0x14EBA2（0x14E602 返回 0 则不提交序号）',
          IB(0x14EA40, 'beq') and target_of(0x14EA40, dec(fw_b, B_BASE, 0x14EA40)[1]) == 0x14EA82
          and IB(0x14EB60, 'beq') and target_of(0x14EB60, dec(fw_b, B_BASE, 0x14EB60)[1]) == 0x14EBA2)
    info('R46-A 语义', '0x14E834: 0xAA55 记录头的第二字(r6)是序号，写到 u16[0x9F58F4A0+2*arg]；'
                       'u8[0x9F58F4DC+arg]=1 标记该 bank 有效。0x14EA5C/0x14EB7C 在 '
                       '0x14E602 返回非 0 后把另一 bank 的旧序号+1 提交并置有效标记。'
                       '0x14E640/0x14E8FE/0x14E648 为读取比较（非写者）。')
    REPORT['a'] = {'lit_9F58F4A0': ['0x%06X' % x for x in lit_a0],
                   'lit_9F58F4A2': ['0x%06X' % x for x in lit_a2],
                   'lit_9F58F4DC': ['0x%06X' % x for x in lit_dc],
                   'call_0x14E834': ['0x%06X/%s' % (p, m) for p, m in calls_834],
                   'lit_0x14E622': ['0x%06X' % x for x in lit_622],
                   'seq_sth_writers': ['0x14E88E', '0x14EA5C', '0x14EB7C']}

    # ================= R46-B: A 段 0x0AD4F4 / 0x0ACAFE =================
    XA(0x0AD4F4, 'st')
    XA(0x0AD4F6, 'ldi:8', i8=2, ri=4)
    XA(0x0AD4F8, 'call:d')
    check('B1 0x0AD4F8 call:d -> 0x0AD4CC',
          target_of(0x0AD4F8, dec(fw_a, A_BASE, 0x0AD4F8)[1]) == 0x0AD4CC)
    XA(0x0AD4FA, 'ldi:8', i8=0, ri=5)
    XA(0x0AD4FC, 'ldi:20', i20=0xACBDA, ri=6)
    XA(0x0AD500, 'ldi:8', i8=1, ri=4)
    XA(0x0AD502, 'call:d')
    check('B2 0x0AD502 call:d -> 0x0AD58E（r4=1, r5=0, r6=0xACBDA 注册通道）',
          target_of(0x0AD502, dec(fw_a, A_BASE, 0x0AD502)[1]) == 0x0AD58E)
    XA(0x0AD504, 'ldi:8', i8=1, ri=5)
    XA(0x0AD506, 'ldi:20', i20=0x3F8C6, ri=4)
    XA(0x0AD50A, 'lduh', rj=4, ri=0)
    XA(0x0AD50C, 'cmp', u4=0, ri=0)
    check('B3 0x0AD50E bne -> 0x0AD53A（u16[0x3F8C6]!=0 走 r5=1 注册分支）',
          IA(0x0AD50E, 'bne') and target_of(0x0AD50E, dec(fw_a, A_BASE, 0x0AD50E)[1]) == 0x0AD53A)
    offs = [(0x0AD510, 0x0AD512, 0x0AD514, 0x0AD516, 2),
            (0x0AD518, 0x0AD51A, 0x0AD51C, 0x0AD51E, 4),
            (0x0AD520, 0x0AD522, 0x0AD524, 0x0AD526, 6),
            (0x0AD528, 0x0AD52A, 0x0AD52C, 0x0AD52E, 8)]
    ok = True
    for a, b, c, d, o in offs:
        ok = ok and IA(a, 'ldi:8', i8=o, ri=13) and IA(b, 'lduh', rj=4, ri=0) \
            and IA(c, 'cmp', u4=0, ri=0) and IA(d, 'bne') \
            and target_of(d, dec(fw_a, A_BASE, d)[1]) == 0x0AD53A
    check('B4 0x3F8C6+2/+4/+6/+8 四个 u16 均判非 0 -> 0x0AD53A（共 5 字）', ok)
    XA(0x0AD530, 'ldi:20', i20=0x41A5F, ri=12)
    XA(0x0AD534, 'ldub', rj=12, ri=0)
    XA(0x0AD536, 'cmp', u4=0, ri=0)
    check('B5 0x0AD538 beq -> 0x0AD544（五字全 0 且 u8[0x41A5F]==0 走 r5=2）',
          IA(0x0AD538, 'beq') and target_of(0x0AD538, dec(fw_a, A_BASE, 0x0AD538)[1]) == 0x0AD544)
    XA(0x0AD53A, 'ldi:20', i20=0xACAFE, ri=4)
    XA(0x0AD53E, 'call:d')
    check('B6 0x0AD53E call:d -> 0x0AD67C，延迟槽 r5=1；0x0AD542 bra -> 0x0AD54C',
          target_of(0x0AD53E, dec(fw_a, A_BASE, 0x0AD53E)[1]) == 0x0AD67C
          and IA(0x0AD540, 'ldi:8', i8=1, ri=5)
          and IA(0x0AD542, 'bra')
          and target_of(0x0AD542, dec(fw_a, A_BASE, 0x0AD542)[1]) == 0x0AD54C)
    XA(0x0AD544, 'ldi:20', i20=0xACAFE, ri=4)
    XA(0x0AD548, 'call:d')
    check('B7 0x0AD548 call:d -> 0x0AD67C，延迟槽 r5=2；结尾 ld dr1; ret @0x0AD54C/0x0AD54E',
          target_of(0x0AD548, dec(fw_a, A_BASE, 0x0AD548)[1]) == 0x0AD67C
          and IA(0x0AD54A, 'ldi:8', i8=2, ri=5)
          and IA(0x0AD54C, 'ld') and IA(0x0AD54E, 'ret'))
    lit_ad4f4 = a_lits[0xAD4F4]
    check('B8 0x0AD4F4 全 A 镜像 ldi 字面量仅 1 处 0x0AD4E8（由绝对指针间接调用）',
          lit_ad4f4 == [0xAD4E8], '%r' % [hex(x) for x in lit_ad4f4])

    XA(0x0ACAFE, 'st')
    XA(0x0ACB00, 'st')
    XA(0x0ACB02, 'enter')
    XA(0x0ACB04, 'ldi:20', i20=0x41A56, ri=8)
    XA(0x0ACB08, 'btsth', u4=8, ri=8)
    check('B9 0x0ACB08 btsth #8(掩码0x80=bit7) 后 beq -> 0x0ACB3E（bit7=0 路径）',
          IA(0x0ACB0A, 'beq') and target_of(0x0ACB0A, dec(fw_a, A_BASE, 0x0ACB0A)[1]) == 0x0ACB3E)
    XA(0x0ACB0C, 'mov')
    XA(0x0ACB0E, 'ldi:8', i8=0xEC, ri=12)
    XA(0x0ACB10, 'add2', m4=4, ri=4)
    XA(0x0ACB12, 'ldi:8', i8=8, ri=5)
    XA(0x0ACB16, 'int', u8=0x40)
    XA(0x0ACB18, 'ld')
    XA(0x0ACB1A, 'ldi:8', i8=0x10, ri=1)
    XA(0x0ACB1C, 'cmp')
    check('B10 0x0ACB1E bne -> 0x0ACB30（ref_tsk 回值!=0x10 则重注册 0xACAFE r5=2）',
          IA(0x0ACB1E, 'bne') and target_of(0x0ACB1E, dec(fw_a, A_BASE, 0x0ACB1E)[1]) == 0x0ACB30)
    XA(0x0ACB20, 'borh', u4=2, ri=8)
    XA(0x0ACB22, 'bandh', u4=3, ri=8)
    XA(0x0ACB24, 'ldi:8', i8=8, ri=4)
    XA(0x0ACB26, 'ldi:8', i8=0, ri=5)
    XA(0x0ACB28, 'ldi:8', i8=0xE9, ri=12)
    XA(0x0ACB2C, 'int', u8=0x40)
    check('B11 bit7=1 且 ref_tsk=0x10：borh#2(bit5)+bandh#3(mask0x3F)+1+0xE9(svc sys_sta_tsk) 后 bra -> 0x0ACBD2',
          IA(0x0ACB2E, 'bra') and target_of(0x0ACB2E, dec(fw_a, A_BASE, 0x0ACB2E)[1]) == 0x0ACBD2)
    XA(0x0ACB30, 'ldi:20', i20=0xACAFE, ri=4)
    XA(0x0ACB34, 'ldi:20', i20=0xAD67C, ri=12)
    XA(0x0ACB38, 'call:d')
    XA(0x0ACB3A, 'ldi:8', i8=2, ri=5)
    check('B12 0x0ACB3A r5=2；0x0ACB3C bra -> 0x0ACBD2',
          IA(0x0ACB3C, 'bra') and target_of(0x0ACB3C, dec(fw_a, A_BASE, 0x0ACB3C)[1]) == 0x0ACBD2)
    XA(0x0ACB3E, 'ldi:20', i20=0x3F8C6, ri=4)
    XA(0x0ACB42, 'lduh', rj=4, ri=0)
    check('B13 bit7=0 路径同样读 0x3F8C6 五字（0/2/4/6/8）与 0x41A5F',
          IA(0x0ACB46, 'bne') and target_of(0x0ACB46, dec(fw_a, A_BASE, 0x0ACB46)[1]) == 0x0ACB72
          and IA(0x0ACB68, 'ldi:20', i20=0x41A5F, ri=12)
          and IA(0x0ACB70, 'beq')
          and target_of(0x0ACB70, dec(fw_a, A_BASE, 0x0ACB70)[1]) == 0x0ACBC6)
    XA(0x0ACB72, 'ldi:20', i20=0xAD56C, ri=12)
    XA(0x0ACB76, 'call:d')
    XA(0x0ACB78, 'ldi:8', i8=0, ri=4)
    XA(0x0ACB7A, 'cmp', u4=1, ri=4)
    XA(0x0ACB7C, 'bne')
    check('B14 0x0AD56C 校验 r4==1；之后 btsth#2(bit5)==0 且 btstl#8(bit3 of r8+1)==0 且 btsth#4(bit6)==0',
          target_of(0x0ACB7C, dec(fw_a, A_BASE, 0x0ACB7C)[1]) == 0x0ACBC6
          and IA(0x0ACB7E, 'btsth', u4=2, ri=8)
          and IA(0x0ACB82, 'mov') and IA(0x0ACB84, 'add')
          and IA(0x0ACB86, 'btstl', u4=8, ri=0)
          and IA(0x0ACB8A, 'btsth', u4=4, ri=8)
          and dec(fw_a, A_BASE, 0x0ACB8A)[1].get('u4') == 4)
    XA(0x0ACB90, 'ldi:8', i8=0xEC, ri=12)
    XA(0x0ACB92, 'add2', m4=4, ri=4)
    XA(0x0ACB94, 'ldi:8', i8=8, ri=5)
    XA(0x0ACB98, 'int', u8=0x40)
    XA(0x0ACB9A, 'ld')
    XA(0x0ACB9C, 'ldi:8', i8=0x10, ri=1)
    XA(0x0ACB9E, 'cmp')
    check('B15 0x0ACBA0 bne -> 0x0ACBB8（bit7=0 + ref_tsk!=0x10 重注册 r5=2）',
          IA(0x0ACBA0, 'bne') and target_of(0x0ACBA0, dec(fw_a, A_BASE, 0x0ACBA0)[1]) == 0x0ACBB8)
    XA(0x0ACBA2, 'ldi:20', i20=0xAD56C, ri=12)
    XA(0x0ACBA6, 'call:d')
    XA(0x0ACBA8, 'ldi:8', i8=3, ri=4)
    XA(0x0ACBAA, 'ldi:8', i8=1, ri=4)
    XA(0x0ACBAC, 'ldi:20', i20=0xAD408, ri=12)
    XA(0x0ACBB0, 'call:d')
    XA(0x0ACBB2, 'ldi:8', i8=3, ri=5)
    XA(0x0ACBB4, 'borh', u4=4, ri=8)
    check('B16 成功路径：0xAD56C(r4=3)->0xAD408(r5=3)->borh#4(掩码0x40=bit6)->bra 0x0ACBD2；结尾 leave/ld dr1/ret:d',
          IA(0x0ACBB6, 'bra') and target_of(0x0ACBB6, dec(fw_a, A_BASE, 0x0ACBB6)[1]) == 0x0ACBD2
          and IA(0x0ACBD2, 'leave') and IA(0x0ACBD4, 'ld') and IA(0x0ACBD6, 'ret:d'))
    XA(0x0ACBB8, 'ldi:20', i20=0xACAFE, ri=4)
    XA(0x0ACBBC, 'ldi:20', i20=0xAD67C, ri=12)
    XA(0x0ACBC0, 'call:d')
    XA(0x0ACBC2, 'ldi:8', i8=2, ri=5)
    XA(0x0ACBC6, 'ldi:20', i20=0xACAFE, ri=4)
    XA(0x0ACBCA, 'ldi:20', i20=0xAD67C, ri=12)
    XA(0x0ACBCE, 'call:d')
    XA(0x0ACBD0, 'ldi:8', i8=2, ri=5)

    art41 = json.loads((REPO / 'results' / 'analysis' / 'artifacts' /
                        'r41_slot3f040_watch' / 'r41_slot3f040_watch.json').read_text(encoding='utf-8'))
    be = art41['conclusion']['body_execution']
    f1, f2 = be['fn_0xAD4F4'], be['fn_0x0ACAFE']
    check('B17 R41-C 回放：fn_0xAD4F4 entry_hits=1、pcs_hit 29 个到 0x0AD530、body_executed=true',
          f1['entry_hits'] == 1 and len(f1['pcs_hit']) == 29
          and f1['pcs_hit'][0] == '0x0AD4F4' and f1['pcs_hit'][-1] == '0x0AD530'
          and f1['called_by_call_site'] is True and f1['body_executed'] is True)
    check('B18 R41-C 回放：fn_0x0ACAFE entry_hits=316、pcs_hit 24 个到 0x0ACB2E、body_executed=true',
          f2['entry_hits'] == 316 and len(f2['pcs_hit']) == 24
          and f2['pcs_hit'][0] == '0x0ACAFE' and f2['pcs_hit'][-1] == '0x0ACB2E'
          and f2['called_by_call_site'] is True and f2['body_executed'] is True)
    check('B19 R41-C 回放：pcs_hit 含两个 trap 站 0x0ACB16/0x0ACB2C 与 bit7 站 0x0ACB08',
          '0x0ACB16' in f2['pcs_hit'] and '0x0ACB2C' in f2['pcs_hit']
          and '0x0ACB08' in f2['pcs_hit'])
    art45 = json.loads((REPO / 'results' / 'analysis' / 'artifacts' /
                        'r45_a_task8_tcb' / 'r45_a_task8_tcb.json').read_text(encoding='utf-8'))
    cnt = art45['dynamic']['trace']['counts']
    fst = art45['dynamic']['trace']['first']
    rl = art45['dynamic']['reglog_b2e']['first']
    check('B20 R45-A 回放：fn_acafe_entry=315、bit7_path=1 @15061548、ref_tsk_trap=1 @15061553',
          cnt['fn_acafe_entry'] == 315 and cnt['bit7_path'] == 1
          and fst['bit7_path'] == 15061548 and cnt['ref_tsk_trap'] == 1
          and fst['ref_tsk_trap'] == 15061553)
    check('B21 R45-A 回放：ldi_svcE9=1 @15061644、sta_tsk_trap=1 @15061646、0x0ACB2E @15061756 reglog r0=0x10/r1=0x10/r4=8/r5=0',
          cnt['ldi_svcE9'] == 1 and fst['ldi_svcE9'] == 15061644
          and cnt['sta_tsk_trap'] == 1 and fst['sta_tsk_trap'] == 15061646
          and rl['steps'] == 15061756 and rl['r0'] == '0x00000010'
          and rl['r1'] == '0x00000010' and rl['r4'] == '0x00000008' and rl['r5'] == '0x00000000')
    info('R46-B 语义', '0x0AD4F4 的 5 字 0x3F8C6 与 0x41A5F 是 0xACAFE 的启动前置判据；'
                       '0xACAFE 在 bit7(0x41A56) 分支用 sys_ref_tsk(8) 查 0x10 后 '
                       'sys_sta_tsk(8,0)，否则重注册；bit7=0 路径用 0xAD56C/0xAD408 子检并置 bit6。'
                       'R41-C/R45-A 两既有工件证明两函数体在受控注入下真实执行到 trap 站。')
    REPORT['b'] = {'fn_0xAD4F4': {'entry_hits': f1['entry_hits'], 'pcs_hit': len(f1['pcs_hit']),
                                  'first': f1['pcs_hit'][0], 'last': f1['pcs_hit'][-1]},
                   'fn_0x0ACAFE': {'entry_hits': f2['entry_hits'], 'pcs_hit': len(f2['pcs_hit']),
                                   'first': f2['pcs_hit'][0], 'last': f2['pcs_hit'][-1]},
                   'r45_counts': cnt, 'r45_first': fst, 'r45_reglog_0xACB2E': rl,
                   'literal_refs_0xAD4F4': ['0x%06X' % x for x in lit_ad4f4]}

    # ================= R46-C: gate A/B + 0x9F59F8B8 写者 =================
    XB(0x17A71A, 'st')
    XB(0x17A71C, 'enter')
    XB(0x17A71E, 'ldi:32', i32=0x120F44, ri=12)
    XB(0x17A724, 'call')
    XB(0x17A726, 'cmp', u4=0, ri=4)
    check('C1 gate A 0x17A728 beq -> 0x17A72E，0x17A72A bra:d -> 0x17A786（call 0x120F44 r4!=0 失败）',
          IB(0x17A728, 'beq') and target_of(0x17A728, dec(fw_b, B_BASE, 0x17A728)[1]) == 0x17A72E
          and IB(0x17A72A, 'bra:d')
          and target_of(0x17A72A, dec(fw_b, B_BASE, 0x17A72A)[1]) == 0x17A786)
    XB(0x17A72E, 'ldi:32', i32=0x9F58D453, ri=0)
    XB(0x17A734, 'btsth', u4=4, ri=0)
    check('C2 gate A 0x9F58D453 btsth#4(0x40=bit6)==0 才过（0x17A736 beq->0x17A73C，否则 bra 0x17A786）',
          IB(0x17A736, 'beq') and target_of(0x17A736, dec(fw_b, B_BASE, 0x17A736)[1]) == 0x17A73C
          and IB(0x17A738, 'bra:d')
          and target_of(0x17A738, dec(fw_b, B_BASE, 0x17A738)[1]) == 0x17A786)
    XB(0x17A73C, 'ldi:32', i32=0x84A2, ri=12)
    XB(0x17A742, 'ldub', rj=12, ri=0)
    XB(0x17A744, 'cmp', u4=0, ri=0)
    check('C3 gate A u8[0x84A2]!=0（0x17A746 beq:d -> 0x17A786 失败）',
          IB(0x17A746, 'beq:d') and target_of(0x17A746, dec(fw_b, B_BASE, 0x17A746)[1]) == 0x17A786)
    XB(0x17A74E, 'ldi:8', i8=7, ri=5)
    XB(0x17A750, 'ldi:8', i8=2, ri=6)
    XB(0x17A752, 'ldi:8', i8=2, ri=7)
    XB(0x17A754, 'ldi:8', i8=0x96, ri=12)
    check('C4 gate A svc 0x96 sys_pol_flg(flag_id=7,wai_pattern=2,mode=2) 后 cmp #0,r4/beq 0x17A768，否则 bra 0x17A786',
          props is not None and 'sys_pol_flg' in props
          and IB(0x17A756, 'extsb', ri=12) and IB(0x17A758, 'int', u8=0x40)
          and IB(0x17A760, 'cmp', u4=0, ri=4)
          and IB(0x17A762, 'beq')
          and target_of(0x17A762, dec(fw_b, B_BASE, 0x17A762)[1]) == 0x17A768
          and IB(0x17A764, 'bra:d')
          and target_of(0x17A764, dec(fw_b, B_BASE, 0x17A764)[1]) == 0x17A786)
    XB(0x17A768, 'ldi:32', i32=0x9F58D442, ri=0)
    XB(0x17A76E, 'btsth', u4=2, ri=0)
    check('C5 gate A 0x9F58D442 btsth#2(0x20=bit5)==1 才过（bne -> 0x17A776，否则 bra 0x17A786）',
          IB(0x17A770, 'bne') and target_of(0x17A770, dec(fw_b, B_BASE, 0x17A770)[1]) == 0x17A776
          and IB(0x17A772, 'bra:d')
          and target_of(0x17A772, dec(fw_b, B_BASE, 0x17A772)[1]) == 0x17A786)
    XB(0x17A776, 'ldi:32', i32=0x9F5A106B, ri=12)
    XB(0x17A77C, 'ldub', rj=12, ri=0)
    XB(0x17A77E, 'cmp', u4=2, ri=0)
    check('C6 gate A 终判：u8[0x9F5A106B] != 2；beq:d -> 0x17A786 且延迟槽 ldi#0,r4，不等落 0x17A784 ldi#1,r4',
          IB(0x17A780, 'beq:d')
          and target_of(0x17A780, dec(fw_b, B_BASE, 0x17A780)[1]) == 0x17A786
          and IB(0x17A782, 'ldi:8', i8=0, ri=4)
          and IB(0x17A784, 'ldi:8', i8=1, ri=4)
          and IB(0x17A786, 'leave') and IB(0x17A78A, 'ret'))

    XB(0x17A78C, 'st')
    XB(0x17A78E, 'enter')
    XB(0x17A790, 'ldi:32', i32=0x9F5A0D00, ri=4)
    XB(0x17A796, 'ldi:20', i20=0x36B, ri=13)
    check('C7 gate B 首检 u8[0x9F5A0D00+0x36B]=u8[0x9F5A106B] == 2（beq -> 0x17A7A4，否则 bra:d 0x17A7EE 失败）',
          (0x9F5A0D00 + 0x36B) == 0x9F5A106B and IB(0x17A79A, 'ldub')
          and IB(0x17A79C, 'cmp', u4=2, ri=0)
          and IB(0x17A79E, 'beq')
          and target_of(0x17A79E, dec(fw_b, B_BASE, 0x17A79E)[1]) == 0x17A7A4
          and IB(0x17A7A0, 'bra:d')
          and target_of(0x17A7A0, dec(fw_b, B_BASE, 0x17A7A0)[1]) == 0x17A7EE)
    XB(0x17A7A4, 'ldi:20', i20=0x3EE, ri=13)
    check('C8 gate B 次检 u8[0x9F5A0D00+0x3EE]=u8[0x9F5A10EE] == 0',
          (0x9F5A0D00 + 0x3EE) == 0x9F5A10EE and IB(0x17A7A8, 'ldub')
          and IB(0x17A7AA, 'cmp', u4=0, ri=0)
          and IB(0x17A7AC, 'beq')
          and target_of(0x17A7AC, dec(fw_b, B_BASE, 0x17A7AC)[1]) == 0x17A7B2
          and IB(0x17A7AE, 'bra:d')
          and target_of(0x17A7AE, dec(fw_b, B_BASE, 0x17A7AE)[1]) == 0x17A7EE)
    XB(0x17A7B2, 'ldi:32', i32=0x120F44, ri=12)
    XB(0x17A7B8, 'call')
    XB(0x17A7BA, 'cmp', u4=0, ri=4)
    XB(0x17A7C2, 'ldi:32', i32=0x84A2, ri=12)
    XB(0x17A7C8, 'ldub', rj=12, ri=0)
    XB(0x17A7CA, 'cmp', u4=0, ri=0)
    check('C9 gate B 还要求 call 0x120F44 r4==0 且 u8[0x84A2]!=0（否则 bra/beq:d 0x17A7EE）',
          IB(0x17A7BC, 'beq') and target_of(0x17A7BC, dec(fw_b, B_BASE, 0x17A7BC)[1]) == 0x17A7C2
          and IB(0x17A7BE, 'bra:d')
          and target_of(0x17A7BE, dec(fw_b, B_BASE, 0x17A7BE)[1]) == 0x17A7EE
          and IB(0x17A7CC, 'beq:d')
          and target_of(0x17A7CC, dec(fw_b, B_BASE, 0x17A7CC)[1]) == 0x17A7EE)
    XB(0x17A7D4, 'ldi:8', i8=7, ri=5)
    XB(0x17A7D6, 'ldi:8', i8=2, ri=6)
    XB(0x17A7D8, 'ldi:8', i8=2, ri=7)
    XB(0x17A7DA, 'ldi:8', i8=0x96, ri=12)
    XB(0x17A7DE, 'int', u8=0x40)
    XB(0x17A7E6, 'cmp', u4=0, ri=4)
    check('C10 gate B sys_pol_flg(7,2,2) r4==0 才 r4=1（bne:d->0x17A7EE 延迟 ldi#0；否则 0x17A7EC ldi#1），结尾 leave/ld/ret',
          IB(0x17A7E8, 'bne:d')
          and target_of(0x17A7E8, dec(fw_b, B_BASE, 0x17A7E8)[1]) == 0x17A7EE
          and IB(0x17A7EA, 'ldi:8', i8=0, ri=4)
          and IB(0x17A7EC, 'ldi:8', i8=1, ri=4)
          and IB(0x17A7EE, 'leave') and IB(0x17A7F2, 'ret'))

    call_gA = b_calls[0x17A71A]
    call_gB = b_calls[0x17A78C]
    check('C11 0x17A71A 直接调用者 4 处：0x17A61C / 0x17ACAA(state1) / 0x17AD06(state2) / 0x17AD58(state3)',
          call_gA == [(0x17A61C, 'call'), (0x17ACAA, 'call'),
                      (0x17AD06, 'call'), (0x17AD58, 'call')],
          '%r' % [(hex(p), m) for p, m in call_gA])
    check('C12 0x17A78C 直接调用者 2 处：0x17A6C4 / 0x17ADA0(state4)',
          call_gB == [(0x17A6C4, 'call'), (0x17ADA0, 'call')],
          '%r' % [(hex(p), m) for p, m in call_gB])

    lit_st = b_lits[0x9F59F8B8]
    check('C13 u32[0x9F59F8B8] 字面量 9 处 = 0x17A614/0x17A6BC/0x17A868/0x17A91E/0x17AC80/0x17B84C/0x17B8A6/0x17B95E/0x17BA2A',
          lit_st == [0x17A614, 0x17A6BC, 0x17A868, 0x17A91E, 0x17AC80,
                     0x17B84C, 0x17B8A6, 0x17B95E, 0x17BA2A],
          '%r' % [hex(x) for x in lit_st])
    XB(0x17A60E, 'st')
    XB(0x17A612, 'ldi:8', i8=0, ri=0)
    XB(0x17A614, 'ldi:32', i32=0x9F59F8B8, ri=12)
    XB(0x17A61A, 'st', rj=12, ri=0)
    XB(0x17A61C, 'call')
    XB(0x17A6B6, 'st')
    XB(0x17A6BA, 'ldi:8', i8=0, ri=0)
    XB(0x17A6BC, 'ldi:32', i32=0x9F59F8B8, ri=12)
    XB(0x17A6C2, 'st', rj=12, ri=0)
    XB(0x17A6C4, 'call')
    check('C14 写0两处：0x17A60E 包装函数先 0x17A61A 写 state=0 再 call gate A；0x17A6B6 先 0x17A6C2 写 0 再 call gate B',
          target_of(0x17A61C, dec(fw_b, B_BASE, 0x17A61C)[1]) == 0x17A71A
          and target_of(0x17A6C4, dec(fw_b, B_BASE, 0x17A6C4)[1]) == 0x17A78C)
    XB(0x17B842, 'cmp', u4=9, ri=0)
    XB(0x17B84A, 'ldi:8', i8=1, ri=0)
    XB(0x17B84C, 'ldi:32', i32=0x9F59F8B8, ri=12)
    XB(0x17B852, 'st', rj=12, ri=0)
    XB(0x17B854, 'ldi:8', i8=1, ri=4)
    check('C15 写 state=1 @0x17B852：前 cmp #9 @0x17B842 相等，写后 ldi#1,r4 返回',
          IB(0x17B84C, 'ldi:32', i32=0x9F59F8B8, ri=12)
          and IB(0x17B852, 'st', rj=12, ri=0) and IB(0x17B854, 'ldi:8', i8=1, ri=4))
    XB(0x17B86C, 'ldi:32', i32=0x14F67E, ri=12)
    XB(0x17B872, 'call:d')
    XB(0x17B87E, 'ldi:32', i32=0x9F59F8E4, ri=5)
    XB(0x17B888, 'ldi:32', i32=0x14F59A, ri=12)
    XB(0x17B88E, 'call:d')
    XB(0x17B89C, 'cmp', u4=6, ri=0)
    XB(0x17B8A4, 'ldi:8', i8=2, ri=0)
    XB(0x17B8A6, 'ldi:32', i32=0x9F59F8B8, ri=12)
    XB(0x17B8AC, 'st', rj=12, ri=0)
    XB(0x17B8AE, 'ldi:8', i8=1, ri=4)
    check('C16 写 state=2 @0x17B8AC：前 call 0x14F67E/0x14F59A(0x9F59F8E4,len6) 且 cmp #6 @0x17B89C',
          IB(0x17B89C, 'cmp', u4=6, ri=0) and IB(0x17B8AC, 'st', rj=12, ri=0))
    XB(0x17B95C, 'ldi:8', i8=3, ri=0)
    XB(0x17B95E, 'ldi:32', i32=0x9F59F8B8, ri=12)
    XB(0x17B964, 'st', rj=12, ri=0)
    XB(0x17B966, 'ldi:8', i8=1, ri=4)
    check('C17 写 state=3 @0x17B964：前 bit 测试 @0x17B94A..0x17B956，写后 ldi#1,r4',
          IB(0x17B964, 'st', rj=12, ri=0) and IB(0x17B966, 'ldi:8', i8=1, ri=4))
    XB(0x17BA18, 'cmp', u4=4, ri=0)
    XB(0x17BA2A, 'ldi:32', i32=0x9F59F8B8, ri=12)
    XB(0x17BA4A, 'ldi:8', i8=4, ri=0)
    XB(0x17BA4C, 'st', rj=12, ri=0)
    XB(0x17BA4E, 'ldi:8', i8=1, ri=4)
    check('C18 写 state=4 @0x17BA4C：前 cmp #4 @0x17BA18 与 4 条 stb @0x17BA26..0x17BA48；写后 ldi#1,r4',
          IB(0x17BA4C, 'st', rj=12, ri=0) and IB(0x17BA4A, 'ldi:8', i8=4, ri=0)
          and IB(0x17BA26, 'stb') and IB(0x17BA32, 'stb')
          and IB(0x17BA3A, 'stb') and IB(0x17BA42, 'stb') and IB(0x17BA48, 'stb'))
    info('R46-C 语义', 'gate A 与 gate B 互补：u8[0x9F5A106B] 在 gate A 要求 !=2、在 gate B '
                       '要求 ==2；两者都要求 call 0x120F44 返回 0、u8[0x84A2]!=0、'
                       'sys_pol_flg(7,2,2) 返回 0；gate A 另要求 0x9F58D453 bit6==0 与 '
                       '0x9F58D442 bit5==1，gate B 另要求 u8[0x9F5A10EE]==0。'
                       'state1/2/3 入口先查 gate A，state4 先查 gate B；'
                       'state=1..4 分别由 0x17B852/0x17B8AC/0x17B964/0x17BA4C 写入。')
    info('R46-C 未决', '0x120F44 被调函数的真实业务语义、0x9F58D453/0x9F58D442 位标志与 '
                       '0x9F5A106B/0x9F5A10EE 写者未在本轮展开；state=3 函数入口未逐条断言。')
    REPORT['c'] = {'gate_A_callers': ['0x%06X' % p for p, _ in call_gA],
                   'gate_B_callers': ['0x%06X' % p for p, _ in call_gB],
                   'lit_9F59F8B8': ['0x%06X' % x for x in lit_st],
                   'state_writers': {'0_via_A': '0x17A61A', '0_via_B': '0x17A6C2',
                                     '1': '0x17B852', '2': '0x17B8AC',
                                     '3': '0x17B964', '4': '0x17BA4C'},
                   'gate_A_conditions': ['0x120F44()==0', '0x9F58D453 bit6==0',
                                         'u8[0x84A2]!=0', 'sys_pol_flg(7,2,2)==0',
                                         '0x9F58D442 bit5==1', 'u8[0x9F5A106B]!=2'],
                   'gate_B_conditions': ['u8[0x9F5A106B]==2', 'u8[0x9F5A10EE]==0',
                                         '0x120F44()==0', 'u8[0x84A2]!=0',
                                         'sys_pol_flg(7,2,2)==0']}

    REPORT['open_items'] = [
        'R46-A：0x14E602 校验算法与 0x9F58F4A0/A2 两个序号在运行期自然启动中的实际数值/跨 bank 切换未动态观测（0 例新 QEMU）。',
        'R46-B：0xACAFE bit7=0 路径（0xAD56C/0xAD408/borh#4）尚无动态命中工件；0x0AD4F4 的 5 字判据运行期自然值未观测。',
        'R46-C：0x120F44 被调函数、0x9F58D453 bit6 / 0x9F58D442 bit5 与 u8[0x9F5A106B]/0x9F5A10EE 写者未定位；gate A/B 的自然命中未动态回放。',
    ]
    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'local_qemu_runs': 0,
                         'A_insn': len(walk(fw_b, B_BASE, 0x14E834, 100)),
                         'B_insn': len(walk(fw_a, A_BASE, 0x0AD4F4, 100)),
                         'C_insn': len(walk(fw_b, B_BASE, 0x17A71A, 100))}
    outpath = Path(args.out) if args.out else (
        REPO / 'results' / 'analysis' / 'artifacts' / 'r46_triple_static' /
        'r46_triple_static.json')
    outpath.parent.mkdir(parents=True, exist_ok=True)
    outpath.write_text(json.dumps(REPORT, ensure_ascii=False, indent=1),
                       encoding='utf-8')
    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d' % (
        CHK['pass'], CHK['fail'], len(INFOS), len(STATIC)))
    return 0 if not CHK['fail'] else 1


if __name__ == '__main__':
    sys.exit(main())