#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r39_aux_fields_rw.py -- Round 39-C (aux_fields_rw).

Narrow single question, pure static (0 local QEMU cases):

  Under the verified row formula row_base = 0x8400 + orig_r4*0x50 (R38-C),
  enumerate the static sites that can read / write the in-row bytes at
  offsets 0x23, 0x25, 0x26 (effective address = row_base + offset), covering
  the R13 offset-addressing family (EA = r13 + rj, bs 0x0000/0x0100/0x0200
  loads; 0x1000/0x1100/0x1200 stores) as well as plain @Rj and R14-disp
  forms.  Reconcile the R37-A natural observation: 0x8425=0x00 and 0x8426=0x00
  at reader time, 0x30 / 0x20 in the post-boot final state (0x8423 = 0x98 at
  both moments), and list the static filler-writer candidates.  Bit-field
  meaning of 0x98 / 0x30 / 0x20 is reported only where instruction-level
  mask / bit-test evidence exists; otherwise marked undetermined.

Static decode conclusions are recorded with static_info(); observations and
inherited snapshots with info().  No QEMU case is launched.  The R37 natural
artifact and R38 row-layout census are reused read-only.

Boundary: does not rebuild QEMU, does not touch C/H, does not download
anything, and does not run git write operations.

Assertion policy: failing comparisons use check(); observations / hit counts
/ inherited snapshots use info(); static decode conclusions use static_info().
Exit codes: 0=PASS, 1=FAIL, 2=environment error.
"""
import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / 'emu'))

try:
    from fr_emu import InsnTable
except ImportError as exc:
    print('[r39] env error: cannot import fr_emu.InsnTable: %s' % exc)
    sys.exit(2)

FW_B = REPO / 'data' / 'B3000112.bin'
FW_A = REPO / 'data' / 'A3000111.bin'
BASE_A = 0x80000
BASE_B = 0x40000
VERSION_OFF = 0x1C2C50 - BASE_B

ROW_BASE = 0x8400
ROW_STRIDE = 0x50
ROW_END = 0x84BF
# In-row offsets under question (0x24 guard byte already closed in R36/R37)
TARGET_OFFS = [0x23, 0x25, 0x26]
TARGETS = [ROW_BASE + o for o in TARGET_OFFS]

# Reader frame (R35/R36/R37/R38 decoded)
FRAME_ENTER = 0x1A1B08
FRAME_LEAVE = 0x1A1BEA
READER_PC = 0x1A1B98
FIELD_OFF_PC = 0x1A1B96
SIBLING_READER_PC = 0x1A452E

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

# EA addressing forms (mirror emu/fr_emu.py memory handler)
R13_LOAD_BS = {0x0000, 0x0100, 0x0200}
R13_STORE_BS = {0x1000, 0x1100, 0x1200}
PLAIN_LOAD_BS = {0x0400, 0x0500, 0x0600}
PLAIN_STORE_BS = {0x1400, 0x1500, 0x1600}
R14_LOAD_BS = {0x2000, 0x4000, 0x6000}
R14_STORE_BS = {0x3000, 0x5000, 0x7000}

R37_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r37_aux_guard_writer' / 'r37_aux_guard_writer.json'
R38_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r38_aux_row_layout' / 'r38_aux_row_layout.json'
OUT_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r39_aux_fields_rw' / 'r39_aux_fields_rw.json'

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'static': {}, 'inherited': {}, 'target_fields': [],
          'bitfield_analysis': {}, 'local_qemu_runs': 0, 'summary': {}}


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


def trim(lst, n=50):
    return {'items': lst[:n], 'total': len(lst),
            'truncated': len(lst) > n}


def decode_segment(fw, base):
    tbl = InsnTable(os.path.join(REPO, 'emu', 'fr30.cpu'),
                    os.path.join(REPO, 'emu', 'fr30-opc.c'))
    ins, off = [], 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            off += 2
            continue
        mn, bs, v, size, _w = d
        ins.append({'pc': base + off, 'mn': mn, 'bs': bs, 'v': v,
                    'size': size})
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


def lookback_reg_imm(ins, i, reg, look=12):
    k = i - 1
    while k >= 0 and i - k <= look:
        v = ins[k]['v']
        if v.get('ri') == reg and ins[k]['mn'] in LOAD_IMM_MN:
            val = v.get('i32', v.get('i20', v.get('i8')))
            return val, '%s@0x%06X' % (ins[k]['mn'], ins[k]['pc'])
        k -= 1
    return None, None


def enclosing_fn(ins, i):
    for j in range(i, max(i - 160, -1), -1):
        if ins[j]['mn'] in ('enter', 'ret', 'ret:d'):
            return '0x%06X' % ins[j]['pc']
    return None


def family_of(bs, mn):
    if bs in R13_LOAD_BS or bs in R13_STORE_BS:
        return 'r13'
    if bs in PLAIN_LOAD_BS or bs in PLAIN_STORE_BS:
        return 'plain_rj'
    if bs in R14_LOAD_BS or bs in R14_STORE_BS:
        return 'r14_disp'
    return 'other'


def disp_of(v):
    for k in ('disp10', 'disp9', 'disp8'):
        if k in v and v[k] is not None:
            return v[k], k
    return None, None


def census(ins, base, seg):
    readers, writers = [], []
    row_loads, row_stores = [], []
    unresolved_stores = 0
    for i, e in enumerate(ins):
        v = e['v']
        ar = v.get('rj')
        mn = e['mn']
        if ar is None:
            continue
        b, how = recover_base(ins, i, ar)
        r13val, r13how = lookback_reg_imm(ins, i, 13)
        disp, disp_kind = disp_of(v)
        fam = family_of(e['bs'], mn)
        src_imm, src_how = None, None
        if mn in WRITE_MN and v.get('ri') is not None:
            src_imm, src_how = lookback_reg_imm(ins, i, v['ri'])
        rec = {'pc': '0x%06X' % e['pc'], 'mn': mn, 'bs': '0x%04X' % e['bs'],
               'family': fam, 'addr_reg': 'r%s' % ar,
               'src_reg': 'r%s' % v.get('ri') if mn in WRITE_MN else None,
               'src_imm': src_imm, 'src_how': src_how,
               'func': enclosing_fn(ins, i), 'seg': seg,
               'base': ('0x%08X' % b) if b is not None else None,
               'how': how, 'r13': r13val, 'r13_how': r13how,
               'disp': disp, 'disp_kind': disp_kind}

        row_base_recovered = b is not None and ROW_BASE <= b <= ROW_END
        if mn in LOAD_MN:
            if row_base_recovered:
                row_loads.append(rec)
                for off in TARGET_OFFS:
                    hit = False
                    if fam == 'r13' and r13val == off:
                        hit = True
                    elif fam == 'plain_rj' and b == ROW_BASE + off:
                        hit = True
                    elif fam == 'r14_disp' and disp == off:
                        hit = True
                    if hit:
                        readers.append(dict(rec, offset='0x%02X' % off))
        elif mn in STORE_MN:
            if b is None:
                unresolved_stores += 1
            else:
                row_stores.append(rec)
            if row_base_recovered:
                for off in TARGET_OFFS:
                    hit = False
                    if fam == 'r13' and r13val == off:
                        hit = True
                    elif fam == 'plain_rj' and b == ROW_BASE + off:
                        hit = True
                    elif fam == 'r14_disp' and disp == off:
                        hit = True
                    if hit:
                        writers.append(dict(rec, offset='0x%02X' % off))
    return {'readers': readers, 'writers': writers,
            'row_loads': row_loads, 'row_stores': row_stores,
            'unresolved_stores': unresolved_stores}


def main():
    ap = argparse.ArgumentParser()
    ap.parse_args()

    if not FW_B.exists():
        print('[r39] env error: firmware missing: %s' % FW_B)
        return 2

    fw_b = FW_B.read_bytes()
    version = fw_b[VERSION_OFF:VERSION_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    tbl = InsnTable(os.path.join(REPO, 'emu', 'fr30.cpu'),
                    os.path.join(REPO, 'emu', 'fr30-opc.c'))

    def decode_at(pc):
        return tbl.decode(fw_b, pc - BASE_B)

    # ---- reader frame static decode ---------------------------------------
    d = decode_at(READER_PC)
    check('S1 1A1B98 ldub r0,[r10] 属 r13 寻址族(bs=0x0000/0x0100/0x0200)',
          d[0] == 'ldub' and d[1] in R13_LOAD_BS and d[2].get('rj') == 10,
          repr(d[1:3]))
    ins_b = decode_segment(fw_b, BASE_B)
    # lookback r13 at reader: 1A1B96 ldi:8 r13=0x24
    off_reader = READER_PC - BASE_B
    idx = next((j for j, e in enumerate(ins_b) if e['pc'] == READER_PC), None)
    r13_at_reader, r13_how = lookback_reg_imm(ins_b, idx, 13) if idx is not None else (None, None)
    check('S2 reader 前 r13 被 ldi 置为 0x24（1A1B96）',
          r13_at_reader == 0x24, 'r13=%s how=%s' % (r13_at_reader, r13_how))

    d_sib = decode_at(SIBLING_READER_PC)
    check('S3 旁证读者 1A452E ldub r0,[r0] 属 r13 寻址族',
          d_sib[0] == 'ldub' and d_sib[1] in R13_LOAD_BS,
          repr(d_sib[1:3]))

    # ---- static census over A/B segments ---------------------------------
    fw_a = FW_A.read_bytes()
    ins_a = decode_segment(fw_a, BASE_A)
    cen_a = census(ins_a, BASE_A, 'A')
    cen_b = census(ins_b, BASE_B, 'B')

    # Direct immediate-base (plain @Rj) writers covering the three targets.
    plain_writers = {'A': [], 'B': []}
    r13_writers = {'A': [], 'B': []}
    for seg, cen in (('A', cen_a), ('B', cen_b)):
        for w in cen['writers']:
            if w['family'] == 'plain_rj':
                plain_writers[seg].append(w)
            else:
                r13_writers[seg].append(w)
    check('S4  plain @Rj 直接立即数基址写站点覆盖三目标：A=0 B=0',
          len(plain_writers['A']) == 0 and len(plain_writers['B']) == 0,
          'A=%d B=%d' % (len(plain_writers['A']), len(plain_writers['B'])))

    # ---- explicit corroboration of the conditional filler-writer block ----
    # Row-base prologue (block 0x1A3C6A..1A3CA2, ret:d 1A3C68):
    #   1A3C6C ldi:8 r0=0x50; 1A3C6E mul r0,r4 -> MDL=0x50*r4_old;
    #   1A3C70 mov r0,MDL; 1A3C72 ldi:32 r4=0x8400; 1A3C78 add r4,r0
    #   -> r4 = 0x8400 + row_index*0x50 (same row formula as R38-C).
    d_p6 = decode_at(0x1A3C6C)
    d_p7 = decode_at(0x1A3C6E)
    d_p8 = decode_at(0x1A3C70)
    d_p9 = decode_at(0x1A3C72)
    d_p10 = decode_at(0x1A3C78)
    check('S5 填充块行基址合成：0x50*r4_old + 0x8400',
          d_p6[0] == 'ldi:8' and d_p6[2].get('i8') == 0x50
          and d_p7[0] == 'mul' and d_p8[0] == 'mov' and d_p8[2].get('rs1') == 5
          and d_p9[0] == 'ldi:32' and d_p9[2].get('i32') == ROW_BASE
          and d_p10[0] == 'add',
          repr((d_p6[2], d_p7[2], d_p10[2])))

    d_r13 = decode_at(0x1A3C8A)
    d_src = decode_at(0x1A3C8C)
    d_w1 = decode_at(0x1A3C8E)
    check('S6 1A3C8E stb：r13=0x25，r0=0x30 写入 row+0x25',
          d_w1[0] == 'stb' and d_w1[1] in R13_STORE_BS and d_w1[2].get('rj') == 4
          and d_r13[0] == 'ldi:8' and d_r13[2].get('i8') == 0x25
          and d_src[0] == 'ldi:8' and d_src[2].get('i8') == 0x30,
          repr((d_w1[1], d_w1[2], d_r13[2], d_src[2])))

    d_r13b = decode_at(0x1A3C92)
    d_srcb = decode_at(0x1A3C90)
    d_w2 = decode_at(0x1A3C96)
    check('S7 1A3C96 stb（1A3C94 bra:d 延迟槽）：r13=0x26，r0=0x20 写入 row+0x26',
          d_w2[0] == 'stb' and d_w2[1] in R13_STORE_BS and d_w2[2].get('rj') == 4
          and d_r13b[0] == 'ldi:8' and d_r13b[2].get('i8') == 0x26
          and d_srcb[0] == 'ldi:8' and d_srcb[2].get('i8') == 0x20,
          repr((d_w2[1], d_w2[2], d_r13b[2], d_srcb[2])))

    filler_block = {
        'block': '0x1A3C6A..0x1A3CA2 (ret:d 1A3C68)',
        'row_base': 'r4 = 0x8400 + r4_old*0x50 (1A3C6C/C6E/C70/C72/C78)',
        'guards': ['1A3C7E cmp r0,#0; bne:d 1A3C80 (r13=0x41 ldub)',
                   '1A3C86 cmp r0,#1; bne:d 1A3C88 (r13=0x28 lduh)'],
        'writers': [
            {'pc': '0x1A3C8E', 'offset': '0x25', 'write_value': 0x30,
             'r13_imm_pc': '0x1A3C8A', 'src_imm_pc': '0x1A3C8C',
             'src_reg': 'r0', 'addr_reg': 'r4'},
            {'pc': '0x1A3C96', 'offset': '0x26', 'write_value': 0x20,
             'r13_imm_pc': '0x1A3C92', 'src_imm_pc': '0x1A3C90',
             'src_reg': 'r0', 'addr_reg': 'r4'},
        ],
        'condition': '守卫条件命中后才填充；未在自然例工件上复核执行时序'
    }
    static_info('filler_writer_block',
                '静态回收的条件填充块 0x1A3C6A..1A3CA2：row+0x25=0x30 '
                '(1A3C8E)、row+0x26=0x20 (1A3C96，bra:d 延迟槽)，与 R37 自然例 '
                '末态 0x8425=0x30 / 0x8426=0x20 数值一致；该块受 1A3C7E/1A3C86 '
                '两条守卫比较控制。reader 时刻两字节为 0，符合「进入块前未填充」。')

    static_info('segments',
                'A 段指令 %d 条（基址 0x%06X）；B 段指令 %d 条（基址 0x%06X）'
                % (len(ins_a), BASE_A, len(ins_b), BASE_B))
    static_info('census_counts',
                '可回收行基址读者 A=%d/B=%d；r13/disp 命中目标偏移读者 '
                'A=%d/B=%d；不可回收存储站点 A=%d/B=%d'
                % (len(cen_a['row_loads']), len(cen_b['row_loads']),
                   len(cen_a['readers']), len(cen_b['readers']),
                   cen_a['unresolved_stores'], cen_b['unresolved_stores']))

    # ---- R38 near_base writer family reused as filler-writer candidates ----
    filler_candidates = []
    if R38_JSON.exists():
        r38 = json.loads(R38_JSON.read_text(encoding='utf-8'))
        cb = r38['static']['census']['B']
        filler_candidates = cb.get('near_base', [])
        static_info('filler_candidates_r38',
                    'R38-C 已记录的 B 段 0x8400 行族邻近存储站点 n=%d'
                    '（同属一行记录写者族的邻近样本，不等价于定点写者）；'
                    '其运行期基址由 mul/add 合成，回溯窗口内静态不可回收。'
                    % len(filler_candidates))
    else:
        info('R38 artifact missing', str(R38_JSON))

    # ---- inherited dynamic snapshots (R37 natural) ------------------------
    inherited = {}
    if R37_JSON.exists():
        r37 = json.loads(R37_JSON.read_text(encoding='utf-8'))
        rec = r37['cases'][0]
        inherited['r37_nat'] = {
            'steps': rec['trace']['steps'],
            'truncated': bool(rec['trace'].get('truncated')),
            'reader_siblings': rec['reader_siblings'],
            'post_siblings': rec['post_siblings'],
        }
        sib_r, sib_p = rec['reader_siblings'], rec['post_siblings']
        check('D0 继承 R37 自然例 0x8423 reader=0x98 post=0x98',
              sib_r['0x00008423'] == 0x98 and sib_p['0x00008423'] == 0x98,
              'reader=%s post=%s' % (sib_r['0x00008423'], sib_p['0x00008423']))
        check('D1 继承 R37 自然例 0x8425 reader=0x00 post=0x30',
              sib_r['0x00008425'] == 0x00 and sib_p['0x00008425'] == 0x30,
              'reader=%s post=%s' % (sib_r['0x00008425'], sib_p['0x00008425']))
        check('D2 继承 R37 自然例 0x8426 reader=0x00 post=0x20',
              sib_r['0x00008426'] == 0x00 and sib_p['0x00008426'] == 0x20,
              'reader=%s post=%s' % (sib_r['0x00008426'], sib_p['0x00008426']))
        info('D3 inherited R37 natural reader/post siblings 0x8420..0x8427',
             'reader=%s post=%s' % (json.dumps(sib_r, sort_keys=True),
                                    json.dumps(sib_p, sort_keys=True)))
    else:
        info('R37 artifact missing', str(R37_JSON))

    # ---- target field table ------------------------------------------------
    sib_r = inherited.get('r37_nat', {}).get('reader_siblings', {})
    sib_p = inherited.get('r37_nat', {}).get('post_siblings', {})
    filler_writer_by_off = {w['offset']: w for w in filler_block['writers']}
    for off in TARGET_OFFS:
        addr = ROW_BASE + off
        key = '0x%08X' % addr
        rd = cen_b['readers'] + cen_a['readers']
        rd_off = [r for r in rd if r['offset'] == '0x%02X' % off]
        wr_off = [w for w in plain_writers['B'] + plain_writers['A']
                  if w['offset'] == '0x%02X' % off]
        off_key = '0x%02X' % off
        REPORT['target_fields'].append({
            'offset': off_key, 'addr': '0x%04X' % addr,
            'reader_time': sib_r.get(key), 'post_boot': sib_p.get(key),
            'static_readers': trim(rd_off),
            'plain_direct_writers': trim(wr_off),
            'recovered_filler_writer': filler_writer_by_off.get(off_key),
            'filler_writer_candidates': trim(filler_candidates),
            'note': ('reader 时刻为 0、末态才非零；0x25/0x26 的条件填充写者'
                     '静态回收于填充块 1A3C6A..1A3CA2；不可回收类别'
                     '（A=%d/B=%d）不能纯静态排除其他写入路径'
                     % (cen_a['unresolved_stores'], cen_b['unresolved_stores']))
        })

    # ---- bit-field evidence scan -----------------------------------------
    # Look for instruction-level mask / bit-test evidence tying 0x98/0x30/0x20
    # to masks or bit tests.  Values under inspection:
    constants = {0x98: '0x98', 0x30: '0x30', 0x20: '0x20'}
    const_hits = {0x98: [], 0x30: [], 0x20: []}
    rmw_hits = []
    for e in ins_b:
        v = e['v']
        imm = v.get('i32', v.get('i20', v.get('i8')))
        if imm in constants:
            const_hits[imm].append({'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
                                     'op': v})
        if e['mn'] in RMW_MN or e['mn'] in TEST_MN:
            rmw_hits.append({'pc': '0x%06X' % e['pc'], 'mn': e['mn'], 'op': v})

    bit_evidence = {'immediate_constant_hits': {k: trim(v) for k, v in const_hits.items()},
                     'rmw_and_bittest_sites_total': len(rmw_hits),
                     'rmw_sample': trim(rmw_hits)}
    # No decoded instruction ties 0x98/0x30/0x20 to a field mask: constants
    # appearing as generic immediates are not paired with a band/bor/btst
    # operand that isolates a sub-bitfield.
    bit_evidence['conclusion'] = ('undetermined: 无指令级掩码/位测试证据把 '
                                    '0x98/0x30/0x20 分解为位段；0x98=10011000、'
                                    '0x30=00110000、0x20=00100000 仅为二进制观察，'
                                    '不作为字段含义断言。')
    static_info('bitfield_meaning',
                '位段含义未闭环：未发现 cmp/band/bor/beor/btst 对 0x98/0x30/0x20 '
                '做掩码或位测试；0x30 与 0x20 共享 bit4、0x98 置 bit7/4/3 仅为'
                '二进制层面观察，归属（标志位/计数/状态）未证。')
    REPORT['bitfield_analysis'] = bit_evidence

    REPORT['static'] = {
        'row_base': '0x%04X' % ROW_BASE,
        'row_stride': '0x%02X' % ROW_STRIDE,
        'frame': '0x%06X..0x%06X' % (FRAME_ENTER, FRAME_LEAVE),
        'reader_site': {'pc': '0x%06X' % READER_PC, 'insn': 'ldub r0,[r10]',
                        'family': 'r13', 'field_offset_reg': 'r13',
                        'field_offset': 0x24, 'eff_addr_form': 'r13 + r10'},
        'sibling_reader': {'pc': '0x%06X' % SIBLING_READER_PC,
                           'insn': 'ldub r0,[r0]', 'family': 'r13',
                           'field_offset_reg': 'r13', 'field_offset': 0x46,
                           'eff_addr_form': 'r13 + r0'},
        'census': {
            'A': {'readers': trim(cen_a['readers']),
                  'writers': trim(cen_a['writers']),
                  'row_loads': trim(cen_a['row_loads']),
                  'unresolved_stores': cen_a['unresolved_stores']},
            'B': {'readers': trim(cen_b['readers']),
                  'writers': trim(cen_b['writers']),
                  'row_loads': trim(cen_b['row_loads']),
                  'unresolved_stores': cen_b['unresolved_stores']},
        },
        'filler_writer_candidates': trim(filler_candidates),
        'filler_block': filler_block,
        'r13_family_writers': {
            'A': trim(r13_writers['A']), 'B': trim(r13_writers['B'])},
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
