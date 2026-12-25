#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r38_aux_row_layout.py -- Round 38-C (tag=aux_row_layout).

Narrow single question, pure static (0 local QEMU cases):

  Aux table row structure and selection rule around 0x8400.  At the reader
  0x1A1B98 ldub r0,[r10] the captured registers were r3=0x200, r4=0,
  r10=0x8400, r13=0x24 (R36-A/R37-A natural case).  This probe decodes
  the dispatcher frame prologue to determine:

    1. How the row base is composed: is it 0x8400 + row_index*0x50, which
       bits of r3 carry the row index, and is orig_r4*0x50 the row offset?
    2. The in-row byte layout for 0x8423 / 0x8424 / 0x8425 / 0x8426:
       observed values (inherited from the R37 natural-case artifact),
       static reader list, and static writer list (direct immediate-base
       sites plus the 0x8400 row writer family recovered within a 12-insn
       lookback).

Static decode conclusions are recorded with static_info(); observations and
inherited snapshots with info().  No QEMU case is launched.  The R37 natural
artifact and R31 natural artifact are reused read-only.

Boundary: this probe does not rebuild QEMU, does not touch C/H, does not
download anything, and does not run git write operations.

Assertion policy: failing comparisons use check(); observations / hit counts
/ inherited snapshots use info(); static decode conclusions use static_info().
Exit codes: 0=PASS, 1=FAIL, 2=environment error.
"""
import argparse
import json
import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / 'emu'))

try:
    from fr_emu import InsnTable
except ImportError as exc:
    print('[r38] env error: cannot import fr_emu.InsnTable: %s' % exc)
    sys.exit(2)

FW_B = REPO / 'data' / 'B3000112.bin'
FW_A = REPO / 'data' / 'A3000111.bin'
BASE_A = 0x80000
BASE_B = 0x40000
VERSION_OFF = 0x1C2C50 - BASE_B

ROW_BASE = 0x8400
ROW_STRIDE = 0x50
ROW_END = 0x84BF
TARGETS = [0x8423, 0x8424, 0x8425, 0x8426]

# Reader frame (R35/R36/R37 decoded)
FRAME_ENTER = 0x1A1B08
FRAME_LEAVE = 0x1A1BEA
PROLOGUE = [0x1A1B0E, 0x1A1B10, 0x1A1B12, 0x1A1B14,
            0x1A1B1A, 0x1A1B1C, 0x1A1B1E]
READER_PC = 0x1A1B98
FIELD_OFF_PC = 0x1A1B96

LOAD_IMM_MN = {'ldi:32', 'ldi:20', 'ldi:8'}
WRITE_MN = {'stb', 'sth', 'st'}
RMW_MN = {'bandl', 'bandh', 'borl', 'borh', 'beorl', 'beorh'}
TEST_MN = {'btstl', 'btsth'}
STORE_MN = WRITE_MN | RMW_MN | TEST_MN
LOAD_MN = {'ldub', 'ldh', 'ld'}
WIDTH = {'stb': 1, 'sth': 2, 'st': 4,
         'bandl': 4, 'borl': 4, 'beorl': 4,
         'bandh': 2, 'borh': 2, 'beorh': 2,
         'btstl': 4, 'btsth': 2}

R37_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r37_aux_guard_writer' / 'r37_aux_guard_writer.json'
R31_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r31_aux_state' / 'r31_aux_state.json'
OUT_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r38_aux_row_layout' / 'r38_aux_row_layout.json'

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'static': {}, 'inherited': {}, 'field_table': [],
          'local_qemu_runs': 0, 'summary': {}}


def check(name, cond, detail=''):
    if cond:
        CHK['pass'] += 1
        print('PASS  %s' % name)
    else:
        CHK['fail'] += 1
        print('FAIL  %s  %s' % (name, detail))


def info(name, detail=''):
    INFOS.append({'name': name, 'detail': detail})
    print('INFO  %s  %s' % (name, detail))


def static_info(name, detail=''):
    STATIC.append({'name': name, 'detail': detail})
    print('STATIC  %s  %s' % (name, detail))


def decode_segment(fw, base):
    tbl = InsnTable(os.path.join(REPO, 'emu', 'fr30.cpu'),
                    os.path.join(REPO, 'emu', 'fr30-opc.c'))
    ins, off = [], 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            off += 2
            continue
        mn, _bs, v, size, _w = d
        ins.append({'pc': base + off, 'mn': mn, 'v': v, 'size': size})
        off += size
    return ins


def recover_base(ins, i, reg, look=12):
    k = i - 1
    while k >= 0 and i - k <= look:
        v = ins[k]['v']
        if v.get('ri') == reg:
            mn = ins[k]['mn']
            if mn in LOAD_IMM_MN:
                val = v.get('i32', v.get('i20', v.get('i8')))
                return (val & 0xFFFFFFFF if val is not None else None,
                        '%s@0x%06X' % (mn, ins[k]['pc']))
            if mn == 'mov':
                return None, 'mov@0x%06X(寄存器传递, 静态未知)' % ins[k]['pc']
        k -= 1
    return None, None


def enclosing_fn(ins, i):
    for j in range(i, max(i - 160, -1), -1):
        if ins[j]['mn'] in ('enter', 'ret', 'ret:d'):
            return '0x%06X' % ins[j]['pc']
    return None


def row_family_hit(ins, i, ar, look=12):
    k = i - 1
    while k >= 0 and i - k <= look:
        kv = ins[k]['v']
        if kv.get('ri') == ar and ins[k]['mn'] in LOAD_IMM_MN:
            ki = kv.get('i32', kv.get('i20', kv.get('i8')))
            if ki == ROW_BASE:
                return True
        k -= 1
    return False


def store_covers(mn, addr):
    w = WIDTH.get(mn, 1)
    return [a for a in TARGETS if a in range(addr, addr + w)]


def census(ins, fw, base, seg):
    resolved, near_base, imm_loads, row_loads = [], [], [], []
    unresolved_total = 0
    for i, e in enumerate(ins):
        v = e['v']
        ar = v.get('rj') or v.get('ri')
        disp = v.get('disp10', 0) or 0

        if e['mn'] in LOAD_IMM_MN:
            imm = v.get('i32', v.get('i20', v.get('i8')))
            if imm is not None and ROW_BASE <= imm <= ROW_END:
                imm_loads.append({'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
                                  'imm': '0x%04X' % imm,
                                  'reg': 'r%s' % v.get('ri'),
                                  'func': enclosing_fn(ins, i)})

        if e['mn'] in LOAD_MN:
            b, how = recover_base(ins, i, ar)
            if b is not None and ROW_BASE <= b <= ROW_END:
                resolved_load = {'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
                                 'addr_reg': 'r%s' % ar, 'base': '0x%08X' % b,
                                 'how': how, 'func': enclosing_fn(ins, i),
                                 'family': 'row_reader',
                                 'note': ('行基址可回收；行内偏移由 r13/调度形式'
                                          '携带，本轮未静态回收')}
                row_loads.append(resolved_load)

        if e['mn'] not in STORE_MN:
            continue
        b, how = recover_base(ins, i, ar)
        rec = {'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
               'addr_reg': 'r%s' % ar, 'disp': disp,
               'src_reg': 'r%s' % v.get('ri') if e['mn'] in WRITE_MN else None,
               'func': enclosing_fn(ins, i), 'seg': seg}
        if b is not None:
            addr = (b + disp) & 0xFFFFFFFF
            rec['addr'] = '0x%08X' % addr
            rec['base'] = '0x%08X' % b
            rec['how'] = how
            hits = store_covers(e['mn'], addr)
            if hits:
                rec['covers'] = ['0x%04X' % h for h in hits]
                resolved.append(rec)
        else:
            unresolved_total += 1

        if row_family_hit(ins, i, ar):
            near_base.append(rec)

    resolved.sort(key=lambda r: r['pc'])
    near_base.sort(key=lambda r: r['pc'])
    return {'resolved': resolved, 'unresolved_total': unresolved_total,
            'near_base': near_base, 'near_base_total': len(near_base),
            'imm_loads': imm_loads, 'row_loads': row_loads}


def main():
    ap = argparse.ArgumentParser()
    ap.parse_args()

    if not FW_B.exists():
        print('[r38] env error: firmware missing: %s' % FW_B)
        return 2

    fw_b = FW_B.read_bytes()
    version = fw_b[VERSION_OFF:VERSION_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    tbl = InsnTable(os.path.join(REPO, 'emu', 'fr30.cpu'),
                    os.path.join(REPO, 'emu', 'fr30-opc.c'))

    def decode_at(pc):
        return tbl.decode(fw_b, pc - BASE_B)

    # ---- prologue static decode -------------------------------------------
    prologue = []
    for pc in PROLOGUE:
        d = decode_at(pc)
        mn, _bs, v, _sz, _w = d
        prologue.append({'pc': '0x%06X' % pc, 'insn': mn, 'ops': v})

    def op(pc, key):
        for e in prologue:
            if e['pc'] == '0x%06X' % pc:
                return e['ops'].get(key)
        return None

    check('S1 1A1B10 ldi:8 r0=#0x50 (行 stride)',
          decode_at(0x1A1B10)[0] == 'ldi:8' and op(0x1A1B10, 'i8') == 0x50,
          repr(decode_at(0x1A1B10)[2]))
    check('S2 1A1B12 mul r0,r9 -> MDH/MDL = 0x50*r9',
          decode_at(0x1A1B12)[0] == 'mul' and op(0x1A1B12, 'rj') == 0
          and op(0x1A1B12, 'ri') == 9,
          repr(decode_at(0x1A1B12)[2]))
    check('S3 1A1B14 ldi:32 r10=#0x8400',
          decode_at(0x1A1B14)[0] == 'ldi:32' and op(0x1A1B14, 'i32') == ROW_BASE
          and op(0x1A1B14, 'ri') == 10,
          repr(decode_at(0x1A1B14)[2]))
    check('S4 1A1B1A mov r4,MDL(rs1=5)',
          decode_at(0x1A1B1A)[0] == 'mov' and op(0x1A1B1A, 'rs1') == 5
          and op(0x1A1B1A, 'ri') == 4,
          repr(decode_at(0x1A1B1A)[2]))
    check('S5 1A1B1C add r10,r4 (r10 = 0x8400 + MDL)',
          decode_at(0x1A1B1C)[0] == 'add' and op(0x1A1B1C, 'rj') == 4
          and op(0x1A1B1C, 'ri') == 10,
          repr(decode_at(0x1A1B1C)[2]))
    d6 = decode_at(FIELD_OFF_PC)
    check('S6 1A1B96 ldi:8 r13=#0x24 (行内偏移)',
          d6[0] == 'ldi:8' and d6[2].get('i8') == 0x24
          and d6[2].get('ri') == 13,
          repr(d6[2]))
    d = decode_at(READER_PC)
    check('S7 1A1B98 ldub r0,[r10] (rj=10, ri=0)',
          d[0] == 'ldub' and d[2].get('rj') == 10 and d[2].get('ri') == 0,
          repr(d[2]))

    # r3 reference scan inside the dispatcher frame
    frame_ref_r3 = []
    off = FRAME_ENTER - BASE_B
    while off < FRAME_LEAVE - BASE_B:
        dd = tbl.decode(fw_b, off)
        if dd is None:
            off += 2
            continue
        vv = dd[2]
        if vv.get('rj') == 3 or vv.get('ri') == 3 or vv.get('rs1') == 3 \
                or vv.get('rs2') == 3:
            frame_ref_r3.append('0x%06X' % (BASE_B + off))
        off += dd[3]
    check('S8 r3 在派发帧 1A1B08..1A1BEA 内未被引用',
          len(frame_ref_r3) == 0, 'refs=%r' % frame_ref_r3)

    # Sibling reader 0x1A452E: independent second copy of the same row
    # formula (0x8400 + 0x50*r8, field offset r13=0x46).
    d_sib_mul = decode_at(0x1A4520)
    d_sib_lo = decode_at(0x1A4524)
    d_sib_add = decode_at(0x1A452A)
    d_sib_off = decode_at(0x1A452C)
    d_sib_ld = decode_at(0x1A452E)
    check('S9 旁证读者 1A452E：mul r0,r8 / ldi:32 r12=0x8400 / add r0,r12 / '
          'ldub r0,[r0] (rj=0, r13=0x46)',
          d_sib_mul[0] == 'mul' and d_sib_mul[2].get('rj') == 0
          and d_sib_mul[2].get('ri') == 8
          and d_sib_lo[0] == 'ldi:32' and d_sib_lo[2].get('i32') == ROW_BASE
          and d_sib_add[0] == 'add' and d_sib_add[2].get('rj') == 12
          and d_sib_add[2].get('ri') == 0
          and d_sib_off[2].get('i8') == 0x46
          and d_sib_ld[0] == 'ldub' and d_sib_ld[2].get('rj') == 0,
          repr(d_sib_ld[2]))

    static_info('row_selection_formula',
                '行基址 = 0x8400 + orig_r4*0x50：1A1B10 ldi:8 r0=0x50；'
                '1A1B12 mul r0,r9 -> MDL=0x50*r9(入口 orig_r4)；1A1B14 ldi:32 '
                'r10=0x8400；1A1B1A mov r4,MDL；1A1B1C add r10,r4。行号取自'
                '入口 r9(orig_r4)，不是 r3；r3=0x200 在本帧不参与行选择'
                '（S8 扫描为空）。行内偏移 = r13，1A1B96 置 0x24，有效地址'
                ' = r13 + r10（r13 寻址族，bs=0x200）。')
    static_info('row_stride',
                'ch0 desc 0x8400=0x60000000，ch1 desc 0x8450=0x61000000'
                '（R31 自然例），相邻行差 0x50，与 mul 立即数 0x50 一致。')
    static_info('sibling_reader_corroboration',
                '旁证读者 0x1A452E：1A451E ldi:8 r0=0x50；1A4520 mul r0,r8；'
                '1A4522 mov r0,MDL；1A4524 ldi:32 r12=0x8400；1A452A add r0,r12'
                '（r0=0x8400+MDL）；1A452C ldi:8 r13=0x46；1A452E ldub r0,[r0]。'
                '同一行公式在 ROM 内第二次出现，行号取调用者 r8（对应主帧 r9），'
                'stride 同为 0x50。')

    # ---- static census over A/B segments ----------------------------------
    fw_a = FW_A.read_bytes()
    ins_a = decode_segment(fw_a, BASE_A)
    ins_b = decode_segment(fw_b, BASE_B)
    cen_a = census(ins_a, fw_a, BASE_A, 'A')
    cen_b = census(ins_b, fw_b, BASE_B, 'B')

    static_info('segments',
                'A 段指令 %d 条（基址 0x%06X）；B 段指令 %d 条（基址 0x%06X）'
                % (len(ins_a), BASE_A, len(ins_b), BASE_B))

    for seg, cen in (('A', cen_a), ('B', cen_b)):
        static_info('writer_sites_%s' % seg,
                    '直接立即数基址、写宽覆盖 0x8423..0x8426 的站点 n=%d；'
                    '不可回收存储站点 n=%d；0x8400 行族邻近存储 n=%d；'
                    '行基址可回收读者 n=%d'
                    % (len(cen['resolved']), cen['unresolved_total'],
                       cen['near_base_total'], len(cen['row_loads'])))

    # ---- inherited dynamic snapshots (R37 natural, R31 natural) --------------
    inherited = {}
    if R37_JSON.exists():
        r37 = json.loads(R37_JSON.read_text(encoding='utf-8'))
        rec = r37['cases'][0]
        inherited['r37_nat'] = {
            'steps': rec['trace']['steps'],
            'truncated': bool(rec['trace'].get('truncated')),
            'reader_siblings': rec['reader_siblings'],
            'post_siblings': rec['post_siblings'],
            'guard_byte_reader': rec['guard_byte_reader'],
            'guard_byte_post': rec['guard_byte_post'],
        }
        sib_r = rec['reader_siblings']
        sib_p = rec['post_siblings']
        check('D0 继承 R37 自然例 0x8424 reader=0 post=0',
              sib_r['0x00008424'] == 0 and sib_p['0x00008424'] == 0,
              'reader=%s post=%s' % (sib_r['0x00008424'], sib_p['0x00008424']))
        info('D1 inherited R37 natural reader/post siblings 0x8420..0x8427',
             'reader=%s post=%s' % (json.dumps(sib_r, sort_keys=True),
                                    json.dumps(sib_p, sort_keys=True)))
    else:
        info('R37 artifact missing', str(R37_JSON))

    if R31_JSON.exists():
        r31 = json.loads(R31_JSON.read_text(encoding='utf-8'))
        cases = {c['case']: c for c in r31.get('cases', [])}
        nat = cases.get('r31_nat')
        if nat is not None:
            inherited['r31_nat'] = {'desc_words': nat['table']['desc_words'],
                                    'steps': nat['trace']['steps'],
                                    'truncated': bool(nat['trace'].get('truncated'))}
    else:
        info('R31 artifact missing', str(R31_JSON))

    # ---- field table -------------------------------------------------------
    sib_r = inherited.get('r37_nat', {}).get('reader_siblings', {})
    sib_p = inherited.get('r37_nat', {}).get('post_siblings', {})
    field_table = []
    for addr in TARGETS:
        key = '0x%08X' % addr
        direct = [r for r in cen_b['resolved'] + cen_a['resolved']
                  if '0x%04X' % addr in r.get('covers', [])]
        field_table.append({
            'offset': '0x%02X' % (addr - ROW_BASE),
            'addr': '0x%04X' % addr,
            'reader_time': sib_r.get(key),
            'post_boot': sib_p.get(key),
            'direct_writer_sites': direct,
            'reader_note': ('0x1A1B98 ldub r0,[r10] 读 0x8424（r13=0x24）；'
                             '其余行族读者的行内偏移本轮未静态回收'),
        })
    REPORT['field_table'] = field_table

    static_info('field_layout',
                '行内偏移 0x23=0x98(reader/post)；0x24=0x00(守卫字节, reader/post)；'
                '0x25=0x00 reader / 0x30 post；0x26=0x00 reader / 0x20 post'
                '（值继承 R37 自然例，非本轮动态采样）。字段语义（标志/计数/状态位）'
                '本轮未解析，列为遗留。')

    REPORT['static'] = {
        'row_base': '0x%04X' % ROW_BASE,
        'row_stride': '0x%02X' % ROW_STRIDE,
        'frame': '0x%06X..0x%06X' % (FRAME_ENTER, FRAME_LEAVE),
        'prologue': prologue,
        'reader_site': {'pc': '0x%06X' % READER_PC,
                        'insn': 'ldub r0,[r10]',
                        'field_offset_reg': 'r13', 'field_offset': 0x24,
                        'eff_addr_form': 'r13 + r10'},
        'sibling_reader': {'pc': '0x1A452E', 'insn': 'ldub r0,[r0]',
                           'mul': '0x1A4520 mul r0,r8 -> MDL=0x50*r8',
                           'base': '0x1A4524 ldi:32 r12=0x8400; 1A452A add r0,r12',
                           'field_offset_reg': 'r13', 'field_offset': 0x46,
                           'eff_addr_form': 'r13 + r0'},
        'frame_callers': ['0x14F066', '0x1A4546'],
        'r3_referenced_in_frame': frame_ref_r3,
        'census': {
            'A': {'resolved': cen_a['resolved'],
                  'unresolved_total': cen_a['unresolved_total'],
                  'near_base': cen_a['near_base'],
                  'near_base_total': cen_a['near_base_total'],
                  'imm_loads': cen_a['imm_loads'],
                  'row_loads': cen_a['row_loads']},
            'B': {'resolved': cen_b['resolved'],
                  'unresolved_total': cen_b['unresolved_total'],
                  'near_base': cen_b['near_base'],
                  'near_base_total': cen_b['near_base_total'],
                  'imm_loads': cen_b['imm_loads'],
                  'row_loads': cen_b['row_loads']},
        },
        'targets': ['0x%04X' % a for a in TARGETS],
    }
    REPORT['inherited'] = inherited

    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'local_qemu_runs': 0}
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(REPORT, ensure_ascii=False, indent=2),
                        encoding='utf-8')

    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d JSON=%s' %
          (CHK['pass'], CHK['fail'], len(INFOS), len(STATIC), OUT_JSON))
    return 1 if CHK['fail'] else 0


if __name__ == '__main__':
    sys.exit(main())
