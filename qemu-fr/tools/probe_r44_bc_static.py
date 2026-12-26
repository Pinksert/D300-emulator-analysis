#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r44_bc_static.py —— Round 44-B/44-C 纯静态（A 段 1.11 固件镜像）

B 路单问：A 段 0x0E3E30 是否独立表？——否：它是 0x0E3C5C 起连续 12B/项表的
  第 39 项（共 51 项，0x0E3C5C..0x0E3EC0）；两个 reader（0x0898AA 单条查表、
  0x089AD2 tag 扫描）都以 ldi:20 0x0E3C5C 为基址；0x08AE2C 的 5 个 ldi:20
  调用点全部紧跟 call/call:d @r12。

C 路单问：A 侧 int #0x40（vec 0xFFEFC -> 0x0FE3C0）的 svc 0xE9/0xEC 是否空桩？
  ——否：svc 表基址 0x0FE3B8（16 位有符号偏移），0xE9 -> 0x0FEA38（sys_sta_tsk）、
  0xEC -> 0x0FEC28（sys_ref_tsk）、0xE8 -> 0x0FEC08（sys_get_tid）；
  默认桩 0x0FE3B8/0x0FE3BC 为 ret:d；0x0FEA38 与 B 0x414C8、0x0FEC28 与 B
  0x417EC 指令级同构（仅分支位移/常量地址不同，ref_tsk 在 B 多一条 nop）。
  这只证明"入口是完整实现"；自然 TCB8=0x10 仍因 0x0ACB28/0x0ACC12 未自然
  到达（R22/R23/R41-C 已记录），受控 trap 命中后 TCB8 是否变化仍属遗留。

口径：0 例 QEMU，只读 data/A3000111.bin / data/B3000112.bin 与
  data/realos-systemcalls.properties；每条断言都直接来自镜像字节译码。
退出码：0=PASS，1=FAIL。
"""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / 'emu'))
from fr_emu import TABLE  # noqa: E402

A_BASE = 0x80000
B_BASE = 0x40000
TABLE_BASE = 0x0E3C5C
ENTRY_SIZE = 12
N_ENTRIES = 51

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'meta': {'probe': 'probe_r44_bc_static.py', 'round': '44-B/C',
                   'note': '纯静态 + 镜像译码，0 例 QEMU'},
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
        out.append({'pc': '0x%06X' % pc, 'mn': d[0], 'vals': d[1], 'len': d[2]})
        pc += d[2]
    return out


def find_literals(fw, base, targets):
    """全镜像线性译码（按指令长度步进），找 ldi:20 / ldi:32 立即数命中。"""
    hits = {t: [] for t in targets}
    pc, end = base, base + len(fw)
    n_ins = 0
    while pc < end:
        off = pc - base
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
        n_ins += 1
        for key in ('i20', 'i32'):
            v = vals.get(key)
            if v in hits:
                hits[v].append({'pc': '0x%06X' % pc, 'mn': mn,
                                'key': key, 'dest': 'r%d' % vals.get('ri', -1)})
        pc += ln
    return hits, n_ins


def read_table(fw, base, va, n):
    out = []
    for i in range(n):
        off = va - base + i * ENTRY_SIZE
        raw = fw[off:off + ENTRY_SIZE]
        tag = raw[0:2].decode('latin1')
        ptr = struct.unpack('>I', raw[4:8])[0]
        out.append({'idx': i, 'va': '0x%06X' % (va + i * ENTRY_SIZE),
                    'tag': tag, 'ptr': '0x%06X' % ptr,
                    'raw': raw.hex()})
    return out


def norm_ops(vals):
    out = {}
    for k, v in vals.items():
        if k in ('rel9', 'rel12', 'rel16', 'i32'):
            out[k] = 'X'
        else:
            out[k] = v
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default=None)
    args = ap.parse_args()

    apath = REPO / 'data' / 'A3000111.bin'
    bpath = REPO / 'data' / 'B3000112.bin'
    if not apath.exists() or not bpath.exists():
        print('[r44bc] env error: A/B firmware missing')
        return 2
    A = apath.read_bytes()
    B = bpath.read_bytes()
    names = {}
    ppath = REPO / 'data' / 'realos-systemcalls.properties'
    if ppath.exists():
        for ln in ppath.read_text(encoding='utf-8', errors='replace').splitlines():
            if '=' in ln and ln.lstrip().startswith('0x'):
                k, v = ln.split('=', 1)
                try:
                    names[int(k.strip(), 16) & 0xFFFFFFFF] = v.strip()
                except ValueError:
                    pass

    # ================= B 路：0x0E3C5C 表族 =================
    tbl = read_table(A, A_BASE, TABLE_BASE, N_ENTRIES)
    REPORT['b']['table'] = tbl
    check('B1 表 0x0E3C5C idx0 tag=AR ptr=0x089E6E、idx3 tag=AU ptr=0x089F0A',
          tbl[0]['tag'] == 'AR' and tbl[0]['ptr'] == '0x089E6E'
          and tbl[3]['tag'] == 'AU' and tbl[3]['ptr'] == '0x089F0A',
          '%s | %s' % (tbl[0], tbl[3]))
    check('B2 idx39..44 tags=MA,MB,MC,MD,MI,MO 且 ptr 全为 0x08AE2C',
          [t['tag'] for t in tbl[39:45]] == ['MA', 'MB', 'MC', 'MD', 'MI', 'MO']
          and all(t['ptr'] == '0x08AE2C' for t in tbl[39:45]),
          str([(t['tag'], t['ptr']) for t in tbl[39:45]]))
    exp_ss = [('SS', '0x08B036'), ('QQ', '0x08B028'), ('UQ', '0x08B03E'),
              ('US', '0x08B08A'), ('UU', '0x08B0A0'), ('qa', '0x08B100')]
    check('B3 idx45..50 (SS/QQ/UQ/US/UU/qa) 的 ptr 与 R43-A 独立解码完全一致',
          [(t['tag'], t['ptr']) for t in tbl[45:51]] == exp_ss,
          str([(t['tag'], t['ptr']) for t in tbl[45:51]]))
    check('B4 0x0E3E30 == 0x0E3C5C + 39*12（0x0E3E30 是连续表第 39 项，非独立表）',
          0x0E3E30 == TABLE_BASE + 39 * ENTRY_SIZE
          and tbl[39]['va'] == '0x0E3E30')
    static_info('B5 表跨度',
                'idx0 @0x0E3C5C .. idx50 @0x0E3EB4，结束于 0x0E3EC0；'
                '共 51 项 x 12B；idx39..50 即 R43-A 的 12 项')
    # 边界外字节
    off_next = TABLE_BASE - A_BASE + N_ENTRIES * ENTRY_SIZE
    REPORT['b']['after_end'] = A[off_next:off_next + 24].hex()
    info('B6 表尾后 24B @0x0E3EC0', REPORT['b']['after_end'])

    targets = [0x0E3E30, 0x0E3C5C, 0x08AE2C, 0x08AE78, 0x08AEB0, 0x08AEB4,
               0x0E3EC0, 0x0E3EE4]
    hits, n_ins = find_literals(A, A_BASE, targets)
    REPORT['b']['literal_hits'] = {('0x%06X' % k): v for k, v in hits.items()}
    REPORT['b']['a_insn_decoded'] = n_ins
    check('B7 立即数普查：0x0E3E30 n=0；0x0E3C5C n=2 @0x0898B6/0x089AD8',
          len(hits[0x0E3E30]) == 0 and sorted(h['pc'] for h in hits[0x0E3C5C])
          == ['0x0898B6', '0x089AD8'],
          str(hits[0x0E3C5C]))
    check('B8 0x08AE2C n=5 @0x088170/0x088512/0x0896A6/0x08992E/0x089944'
          '；0x08AE78/0x08AEB0/0x08AEB4 均 n=0',
          sorted(h['pc'] for h in hits[0x08AE2C])
          == ['0x088170', '0x088512', '0x0896A6', '0x08992E', '0x089944']
          and not hits[0x08AE78] and not hits[0x08AEB0] and not hits[0x08AEB4],
          str(hits[0x08AE2C]))

    r1 = walk(A, A_BASE, 0x0898AA, 11)
    REPORT['b']['reader1'] = r1
    want1 = [(0x0898AA, 'ldi:20', 'i20', 0x3FE66), (0x0898B0, 'ldub', None, None),
             (0x0898B2, 'ldi:8', 'i8', 12), (0x0898B4, 'mul', None, None),
             (0x0898B6, 'ldi:20', 'i20', 0x0E3C5C), (0x0898BC, 'add', None, None),
             (0x0898C0, 'lduh', None, None)]
    got1 = {e['pc']: e for e in r1}
    check('B9 reader1 0x0898AA：ldi:20 #0x3FE66 -> ldub -> ldi:8 #12 -> mul -> '
          'ldi:20 #0x0E3C5C -> add -> lduh',
          all(got1.get('0x%06X' % pc, {}).get('mn') == mn
              and (key is None or got1['0x%06X' % pc]['vals'].get(key) == val)
              for pc, mn, key, val in want1),
          str([(e['pc'], e['mn'], e['vals']) for e in r1]))
    check('B10 0x0E3C5C + 39*12 == 0x0E3E30（u8 索引 39 即 MA 项）；'
          '索引上界 255 会越出 51 项表（本段无显式越界检查）',
          TABLE_BASE + 39 * ENTRY_SIZE == 0x0E3E30
          and TABLE_BASE + 255 * ENTRY_SIZE > TABLE_BASE + 50 * ENTRY_SIZE)

    r2 = walk(A, A_BASE, 0x089AD2, 14)
    REPORT['b']['reader2'] = r2
    got2 = {e['pc']: e for e in r2}
    want2 = [(0x089AD8, 'ldi:20', 'i20', 0x0E3C5C),
             (0x089AE0, 'ldi:8', 'i8', 255), (0x089AE6, 'ldi:8', 'i8', 12),
             (0x089AE8, 'mul', None, None), (0x089AEE, 'lduh', None, None)]
    check('B11 reader2 0x089AD2：ldi:20 #0x0E3C5C @0x089AD8、ldi:8 #255 '
          '@0x089AE0、ldi:8 #12 @0x089AE6、mul、lduh @0x089AEE',
          all(got2.get('0x%06X' % pc, {}).get('mn') == mn
              and (key is None or got2['0x%06X' % pc]['vals'].get(key) == val)
              for pc, mn, key, val in want2),
          str([(e['pc'], e['mn'], e['vals']) for e in r2]))

    c5 = []
    for h in hits[0x08AE2C]:
        pc = int(h['pc'], 16)
        nx = walk(A, A_BASE, pc + 4, 1)  # ldi:20 长 6B? 实测按 next 走
        # 用 ldi:20 指令长度定位下一条
        d = dec(A, A_BASE, pc)
        nxt = walk(A, A_BASE, pc + d[2], 1)
        ok = bool(nxt) and nxt[0]['mn'] in ('call', 'call:d') \
            and nxt[0]['vals'].get('ri') == 12
        c5.append({'site': h['pc'], 'next': nxt, 'ok': ok, 'probe_nx': nx})
    REPORT['b']['call_sites_08AE2C'] = c5
    check('B12 5 个 0x08AE2C ldi:20 调用点下一条均为 call/call:d @r12',
          len(c5) == 5 and all(x['ok'] for x in c5),
          str([(x['site'], x['next'][0]['mn'] if x['next'] else None)
               for x in c5]))
    check('B13 0x0E3EE4 仅 1 处立即数 @0x08A65A（位于 51 项表 0x0E3EC0 之外）',
          len(hits[0x0E3EE4]) == 1 and hits[0x0E3EE4][0]['pc'] == '0x08A65A',
          str(hits[0x0E3EE4]))
    static_info('B14 未命中项',
                '0x0E3E30/0x08AE78/0x08AEB0/0x08AEB4 全镜像 0 处 ldi:20/ldi:32，'
                '与 R42-A/R43-A 的结论一致（这些地址靠寄存器传递/表内指针到达）')

    # ================= C 路：A 侧 int #0x40 / svc 表 =================
    TBR = 0xFFC00
    vec_slot = TBR + (255 - 0x40) * 4
    vec = struct.unpack('>I', A[vec_slot - A_BASE:vec_slot - A_BASE + 4])[0]
    REPORT['c']['vector'] = {'slot': '0x%06X' % vec_slot, 'target': '0x%06X' % vec}
    check('C1 向量槽 0xFFEFC(u32BE) == 0x0FE3C0（int #0x40 入口）',
          vec == 0x0FE3C0, hex(vec))

    ent = walk(A, A_BASE, 0x0FE3C0, 60)
    REPORT['c']['entry'] = ent
    gi = None
    for i, e in enumerate(ent):
        if e['mn'] == 'ldi:32' and e['vals'].get('i32') == 0x0FE3B8:
            gi = i
            break
    seq_ok = False
    if gi is not None and 0 < gi < len(ent) - 4:
        seq_ok = (ent[gi - 1]['mn'] == 'lsl'
                  and ent[gi + 1]['mn'] == 'lduh'
                  and ent[gi + 2]['mn'] == 'extsh'
                  and ent[gi + 3]['mn'] == 'add'
                  and ent[gi + 4]['mn'] == 'call')
    REPORT['c']['entry_base_idx'] = gi
    check('C2 入口：ldi:32 r13=0x0FE3B8 前一条 lsl、后随 lduh/extsh/add/call'
          '（表派发序列）',
          gi is not None and seq_ok,
          'gi=%s seq=%s' % (gi, [(e['pc'], e['mn'], e['vals'])
                                 for e in ent[max(0, (gi or 0) - 2):
                                              (gi or 0) + 6]]))

    SVC_BASE = 0x0FE3B8

    def svc_target(imm):
        ent_va = SVC_BASE + 2 * imm  # imm 为负（如 -23）
        raw = struct.unpack('>H', A[ent_va - A_BASE:ent_va - A_BASE + 2])[0]
        off = raw - 0x10000 if raw & 0x8000 else raw
        return ent_va, raw, SVC_BASE + off

    svc_rows = {}
    for imm in (-23, -20, -24, -7):
        ent_va, raw, tgt = svc_target(imm)
        svc_rows['%d(0x%02X)' % (imm, imm & 0xFF)] = {
            'entry_va': '0x%06X' % ent_va, 'raw': '0x%04X' % raw,
            'target': '0x%06X' % tgt,
            'name': names.get(imm & 0xFFFFFFFF, '?')}
    REPORT['c']['svc_rows'] = svc_rows
    check('C3 svc 0xE9(-23) 表项 0xFE38A=0x0680 -> 0x0FEA38；'
          'svc 0xEC(-20) 0xFE390=0x0870 -> 0x0FEC28；'
          'svc 0xE8(-24) 0xFE388=0x0850 -> 0x0FEC08',
          svc_rows['-23(0xE9)']['entry_va'] == '0x0FE38A'
          and svc_rows['-23(0xE9)']['raw'] == '0x0680'
          and svc_rows['-23(0xE9)']['target'] == '0x0FEA38'
          and svc_rows['-20(0xEC)']['entry_va'] == '0x0FE390'
          and svc_rows['-20(0xEC)']['raw'] == '0x0870'
          and svc_rows['-20(0xEC)']['target'] == '0x0FEC28'
          and svc_rows['-24(0xE8)']['entry_va'] == '0x0FE388'
          and svc_rows['-24(0xE8)']['raw'] == '0x0850'
          and svc_rows['-24(0xE8)']['target'] == '0x0FEC08',
          json.dumps(svc_rows, ensure_ascii=False))
    check('C4 realos-systemcalls.properties：0xffffffe9=sys_sta_tsk、'
          '0xffffffec=sys_ref_tsk、0xffffffe8=sys_get_tid',
          svc_rows['-23(0xE9)']['name'].startswith('sys_sta_tsk(')
          and svc_rows['-20(0xEC)']['name'].startswith('sys_ref_tsk(')
          and svc_rows['-24(0xE8)']['name'].startswith('sys_get_tid('),
          json.dumps({k: v['name'][:40] for k, v in svc_rows.items()}))
    stub = [dec(A, A_BASE, 0x0FE3B8), dec(A, A_BASE, 0x0FE3BC)]
    REPORT['c']['stubs'] = [[s[0], s[1]] if s else None for s in stub]
    check('C5 默认桩 0x0FE3B8/0x0FE3BC 均为 ret:d；0x0FEA38/0x0FEC28/0x0FEC08 '
          '均非默认桩',
          stub[0] and stub[1] and stub[0][0] == 'ret:d' and stub[1][0] == 'ret:d'
          and svc_rows['-23(0xE9)']['target'] not in ('0x0FE3B8', '0x0FE3BC')
          and svc_rows['-20(0xEC)']['target'] not in ('0x0FE3B8', '0x0FE3BC'),
          str(stub[:2]))
    # 相邻 stubs 验证：-7/-8 应落回默认桩之一
    check('C6 svc -7 目标落回默认桩 0x0FE3B8/0x0FE3BC（对照：并非全表都是真实现）',
          svc_rows['-7(0xF9)']['target'] in ('0x0FE3B8', '0x0FE3BC'),
          json.dumps(svc_rows['-7(0xF9)']))

    sa = walk(A, A_BASE, 0x0FEA38, 32)
    sb = walk(B, B_BASE, 0x414C8, 32)
    REPORT['c']['sta_tsk_A'] = sa[:30]
    REPORT['c']['sta_tsk_B'] = sb[:30]
    n = 27
    eq_sta = (len(sa) >= n and len(sb) >= n
              and all(sa[i]['mn'] == sb[i]['mn']
                      and norm_ops(sa[i]['vals']) == norm_ops(sb[i]['vals'])
                      for i in range(n)))
    a_i32 = [e['vals']['i32'] for e in sa[:n] if 'i32' in e['vals']]
    b_i32 = [e['vals']['i32'] for e in sb[:n] if 'i32' in e['vals']]
    check('C7 0x0FEA38 与 B 0x414C8 前 27 条助记符/归一化操作数全同'
          '（仅 rel9 分支位移不同）',
          eq_sta, 'A=%s' % [(e['pc'], e['mn']) for e in sa[:n]])
    check('C8 常量映射：A 0x45980↔B 0x68000000、A 0x459F1↔B 0x68000131'
          '（第二常量相对首常量偏移 A=0x71、B=0x131，两版结构体间距不同；'
          '另有 A 0x0FE00C↔B 0x54BFC）',
          len(a_i32) == 3 and len(b_i32) == 3
          and a_i32[0] == 0x0FE00C and b_i32[0] == 0x54BFC
          and a_i32[1] == 0x45980 and b_i32[1] == 0x68000000
          and a_i32[2] == 0x459F1 and b_i32[2] == 0x68000131
          and a_i32[2] - a_i32[1] == 0x71
          and b_i32[2] - b_i32[1] == 0x131,
          'A=%s B=%s' % ([hex(x) for x in a_i32], [hex(x) for x in b_i32]))

    ta = walk(A, A_BASE, 0x0FEC28, 32)
    tb = walk(B, B_BASE, 0x417EC, 32)
    REPORT['c']['ref_tsk_A'] = ta[:30]
    REPORT['c']['ref_tsk_B'] = tb[:30]
    nop_at = [i for i, e in enumerate(tb[:25]) if e['mn'] == 'nop']
    tb_wo = [e for e in tb if e['mn'] != 'nop' or e is not tb[nop_at[0]]] \
        if nop_at else tb
    eq_ref = (len(ta) >= 29 and len(tb_wo) >= 29
              and all(ta[i]['mn'] == tb_wo[i]['mn']
                      and norm_ops(ta[i]['vals']) == norm_ops(tb_wo[i]['vals'])
                      for i in range(29)))
    check('C9 0x0FEC28 与 B 0x417EC 同构（B 在 idx%d 多 1 条 nop；去掉后 29 条'
          '助记符/归一化操作数全同）' % (nop_at[0] if nop_at else -1),
          eq_ref and bool(nop_at), 'nop_at=%s' % nop_at)
    a_i32r = [e['vals']['i32'] for e in ta[:29] if 'i32' in e['vals']]
    b_i32r = [e['vals']['i32'] for e in tb_wo[:29] if 'i32' in e['vals']]
    check('C10 ref_tsk 常量：A {0x45980, 0x0FE00C} ↔ B {0x68000000, 0x54BFC}',
          set(a_i32r) == {0x45980, 0x0FE00C}
          and set(b_i32r) == {0x68000000, 0x54BFC},
          'A=%s B=%s' % ([hex(x) for x in a_i32r], [hex(x) for x in b_i32r]))

    blk = walk(A, A_BASE, 0x0ACAFE, 24)
    REPORT['c']['block_acafe'] = blk
    gb = {e['pc']: e for e in blk}
    check('C11 0x0ACB16 int #0x40：前 0x0ACB0E ldi:8 #0xEC + 0x0ACB14 extsb'
          '（r12 符号扩展为 0xFFFFFFEC -> sys_ref_tsk）',
          gb.get('0x0ACB0E', {}).get('vals', {}).get('i8') == 0xEC
          and gb.get('0x0ACB14', {}).get('mn') == 'extsb'
          and gb.get('0x0ACB16', {}).get('mn') == 'int'
          and gb['0x0ACB16']['vals'].get('u8') == 0x40,
          str([(e['pc'], e['mn'], e['vals']) for e in blk if e['pc'] in
               ('0xACB0E', '0xACB14', '0xACB16')]))
    check('C12 0x0ACB2C int #0x40：前 0x0ACB28 ldi:8 #0xE9 + 0x0ACB2A extsb'
          '（r12=0xFFFFFFE9 -> sys_sta_tsk(8, 0)）；r4=8 @0x0ACB24、r5=0 @0x0ACB26',
          gb.get('0x0ACB28', {}).get('vals', {}).get('i8') == 0xE9
          and gb.get('0x0ACB2A', {}).get('mn') == 'extsb'
          and gb.get('0x0ACB2C', {}).get('mn') == 'int'
          and gb['0x0ACB2C']['vals'].get('u8') == 0x40
          and gb.get('0x0ACB24', {}).get('vals', {}).get('i8') == 8
          and gb.get('0x0ACB26', {}).get('vals', {}).get('i8') == 0,
          str([(e['pc'], e['mn'], e['vals']) for e in blk if e['pc'] in
               ('0xACB24', '0xACB26', '0xACB28', '0xACB2A', '0xACB2C')]))
    h0 = dec(A, A_BASE, 0x0FEA38)
    check('C13 0x0FEA38 起始译码非 ret（完整实现入口，不是空桩）',
          bool(h0) and h0[0] == 'st', str(h0))

    static_info('C14 口径',
                '静态证明 A 侧 int #0x40 的 0xE9/0xEC 是完整实现；自然 TCB8=0x10 '
                '不改的原因仍是 0x0ACB28/0x0ACC12 未自然到达（R22/R23/R41-C）；'
                '受控 trap 命中后 TCB8 实测仍留待后续动态轮')
    static_info('C15 A 侧 svc 表基址',
                'ldi:32 r13=0x0FE3B8 紧接 lsl r12,#1 + lduh + extsh + add；'
                '表项为 16 位有符号偏移，目标 = 0x0FE3B8 + sext16(entry)')

    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'local_qemu_runs': 0}
    out_dir = REPO / 'results' / 'analysis' / 'artifacts' / 'r44_bc_static'
    out_dir.mkdir(parents=True, exist_ok=True)
    outpath = Path(args.out) if args.out else out_dir / 'r44_bc_static.json'
    outpath.write_text(json.dumps(REPORT, ensure_ascii=False, indent=1),
                       encoding='utf-8')
    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d  A_insn=%d' % (
        CHK['pass'], CHK['fail'], len(INFOS), len(STATIC), n_ins))
    return 0 if not CHK['fail'] else 1


if __name__ == '__main__':
    sys.exit(main())