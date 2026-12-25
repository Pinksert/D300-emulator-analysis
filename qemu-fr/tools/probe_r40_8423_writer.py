#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r40_8423_writer.py -- Round 40-B (8423_writer).

Narrow two questions, pure static (0 local QEMU cases):

  Q1. Who writes the in-row byte at offset 0x23 (effective 0x8423) = 0x98 in
      the verified row formula row_base = 0x8400 + orig_r4*0x50 (R38-C)?
      Static census over A/B segments:
        - r13-offset stores (EA = r13 + rj) with r13 immediate 0x23;
        - plain @Rj stores with recovered direct base 0x8423 (width-aware);
        - r14-disp stores with disp 0x23;
        - recovered 0x8400..0x84BF row-base family stores (near_base);
        - stores whose source register loads immediate 0x98;
        - functions that synthesize the row base (ldi:8 r0=0x50 / mul) and
          write an in-row offset inside the same function.
      The unresolved register-indirect category is recorded, not excluded.

  Q2. Conditional filler block 0x1A3C6A..0x1A3CA2 (ret:d @0x1A3C68; guards
      row+0x41==0, row+0x28==1; writes row+0x25=0x30, row+0x26=0x20):
      who calls it (direct call/branch, indirect ldi:32+call/jmp, firmware
      literal/vector candidate), and whether existing R31/R37 natural-case
      artifacts (watch/reglog/snapshot) prove it was entered. 0 new QEMU.

Static decode conclusions -> static_info(); inherited natural-case observations
-> info().  No QEMU case is launched.

Boundary: does not rebuild QEMU, does not touch C/H, does not download
anything, does not run git write operations.

Assertion policy: failing comparisons use check(); observations / hit counts /
inherited snapshots use info(); static decode conclusions use static_info().
Exit codes: 0=PASS, 1=FAIL, 2=environment error.
"""
import argparse
import json
import os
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
    print('[r40] env error: cannot import fr_emu.InsnTable: %s' % exc)
    sys.exit(2)

FW_B = REPO / 'data' / 'B3000112.bin'
FW_A = REPO / 'data' / 'A3000111.bin'
BASE_A = 0x80000
BASE_B = 0x40000
VERSION_OFF = 0x1C2C50 - BASE_B

ROW_BASE = 0x8400
ROW_STRIDE = 0x50
ROW_END = 0x84BF
TARGET_OFF = 0x23
TARGET_ADDR = ROW_BASE + TARGET_OFF  # 0x8423
TARGET_VALUE = 0x98

# Filler block under investigation
BLOCK_ENTRY = 0x1A3C6C
BLOCK_RET = 0x1A3C68
BLOCK_RANGE = (0x1A3C6A, 0x1A3CA2)
CALLER_TARGETS = {0x1A3C68, 0x1A3C6A, 0x1A3C6C}
# Block / caller PCs checked against existing natural-case pc_hit monitors
BLOCK_MONITOR_PCS = ['0x1A2218', '0x1A221E', '0x1A3C68', '0x1A3C6A', '0x1A3C6C',
                     '0x1A3C8E', '0x1A3C96', '0x1A3C9A', '0x1A3CA2',
                     '0x1A3CA8', '0x1A3CAE', '0x1A3CB4']

LOAD_IMM_MN = {'ldi:32', 'ldi:20', 'ldi:8'}
WRITE_MN = {'stb', 'sth', 'st'}
RMW_MN = {'bandl', 'bandh', 'borl', 'borh', 'beorl', 'beorh'}
TEST_MN = {'btstl', 'btsth'}
STORE_MN = WRITE_MN | RMW_MN | TEST_MN
WIDTH = {'stb': 1, 'sth': 2, 'st': 4,
         'bandl': 4, 'borl': 4, 'beorl': 4,
         'bandh': 2, 'borh': 2, 'beorh': 2,
         'btstl': 4, 'btsth': 2}

R13_LOAD_BS = {0x0000, 0x0100, 0x0200}
R13_STORE_BS = {0x1000, 0x1100, 0x1200}
PLAIN_STORE_BS = {0x1400, 0x1500, 0x1600}
R14_STORE_BS = {0x3000, 0x5000, 0x7000}

R37_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r37_aux_guard_writer' / 'r37_aux_guard_writer.json'
R31_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r31_aux_state' / 'r31_aux_state.json'
OUT_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r40_8423_writer' / 'r40_8423_writer.json'

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'static': {}, 'inherited': {}, 'callers': {}, 'filler_block': {},
          'target_field': {}, 'local_qemu_runs': 0, 'summary': {}}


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
    return {'items': lst[:n], 'total': len(lst), 'truncated': len(lst) > n}


def sx(x, w):
    return x - (1 << w) if x >> (w - 1) else x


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
        ins.append({'pc': base + off, 'mn': mn, 'bs': bs, 'v': v, 'size': size})
        off += size
    return ins


def lookback(ins, i, reg, look=12):
    """Recover an immediate loaded into `reg` within `look` preceding insns."""
    k = i - 1
    while k >= 0 and i - k <= look:
        v = ins[k]['v']
        if v.get('ri') == reg:
            if ins[k]['mn'] in LOAD_IMM_MN:
                val = v.get('i32', v.get('i20', v.get('i8')))
                return val, ins[k]['mn'], ins[k]['pc']
            if ins[k]['mn'] == 'mov':
                return None, 'mov', ins[k]['pc']
            if ins[k]['mn'] == 'ld':
                return None, 'ld', ins[k]['pc']
        k -= 1
    return None, None, None


def disp_of(v):
    for k in ('disp10', 'disp9', 'disp8'):
        if k in v and v[k] is not None:
            return v[k], k
    return None, None


def family_of(bs, mn):
    if bs in R13_STORE_BS:
        return 'r13'
    if bs in PLAIN_STORE_BS:
        return 'plain_rj'
    if bs in R14_STORE_BS:
        return 'r14_disp'
    return 'other'


def census(ins, seg):
    plain, r13hits, r14hits, rowfam, src98 = [], [], [], [], []
    unresolved = 0
    total = 0
    for i, e in enumerate(ins):
        if e['mn'] not in STORE_MN:
            continue
        total += 1
        v = e['v']
        ar = v.get('rj')
        base, base_how, base_pc = lookback(ins, i, ar) if ar is not None else (None, None, None)
        if base is None:
            unresolved += 1
        fam = family_of(e['bs'], e['mn'])
        r13val, r13how, r13pc = lookback(ins, i, 13)
        src, src_how, src_pc = (None, None, None)
        if e['mn'] in WRITE_MN and v.get('ri') is not None:
            src, src_how, src_pc = lookback(ins, i, v['ri'])
        width = WIDTH.get(e['mn'], 1)
        disp, disp_kind = disp_of(v)
        rec = {'pc': '0x%06X' % e['pc'], 'mn': e['mn'], 'bs': '0x%04X' % e['bs'],
               'family': fam, 'addr_reg': 'r%s' % ar if ar is not None else None,
               'src_reg': 'r%s' % v.get('ri') if e['mn'] in WRITE_MN else None,
               'base': base, 'base_how': base_how,
               'r13': r13val, 'r13_pc': ('0x%06X' % r13pc if r13pc else None),
               'src_imm': src, 'src_pc': ('0x%06X' % src_pc if src_pc else None),
               'disp': disp, 'disp_kind': disp_kind, 'width': width, 'seg': seg}

        def covers(b):
            return b is not None and b <= TARGET_ADDR < b + width

        if fam == 'plain_rj' and covers(base):
            plain.append(rec)
        if fam == 'r13' and r13val == TARGET_OFF:
            r13hits.append(rec)
        if fam == 'r14_disp' and disp == TARGET_OFF:
            r14hits.append(rec)
        if base is not None and ROW_BASE <= base <= ROW_END:
            rowfam.append(rec)
        if src == TARGET_VALUE:
            src98.append(rec)
    return {'plain': plain, 'r13_off23': r13hits, 'r14_disp23': r14hits,
            'rowfam': rowfam, 'src_imm_98': src98,
            'unresolved_stores': unresolved, 'total_stores': total}


def row_function_stores(ins):
    """Functions that synthesize the row base (ldi:8 r0=0x50 then mul); list
    their in-row store offsets (r13 immediate).  Returns list of records."""
    prologues = []
    for i, e in enumerate(ins):
        if e['mn'] == 'ldi:8' and e['v'].get('i8') == 0x50 and i + 1 < len(ins) \
                and ins[i + 1]['mn'] == 'mul':
            prologues.append(i)
    out = []
    for pi in prologues:
        lo = pi
        for j in range(pi, -1, -1):
            if ins[j]['mn'] == 'enter':
                lo = j
                break
        hi = pi
        for j in range(pi, len(ins)):
            if ins[j]['mn'] in ('ret', 'ret:d'):
                hi = j
                break
        for k in range(lo, hi + 1):
            e = ins[k]
            if e['mn'] not in WRITE_MN:
                continue
            r13val, _, r13pc = lookback(ins, k, 13)
            out.append({'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
                        'func_enter': '0x%06X' % ins[lo]['pc'],
                        'func_ret': '0x%06X' % ins[hi]['pc'],
                        'r13': r13val,
                        'r13_pc': ('0x%06X' % r13pc if r13pc else None)})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.parse_args()

    if not FW_B.exists():
        print('[r40] env error: firmware missing: %s' % FW_B)
        return 2

    fw_b = FW_B.read_bytes()
    version = fw_b[VERSION_OFF:VERSION_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    tbl = InsnTable(os.path.join(REPO, 'emu', 'fr30.cpu'),
                    os.path.join(REPO, 'emu', 'fr30-opc.c'))

    def decode_at(pc):
        return tbl.decode(fw_b, pc - BASE_B)

    ins_b = decode_segment(fw_b, BASE_B)
    fw_a = FW_A.read_bytes()
    ins_a = decode_segment(fw_a, BASE_A)

    static_info('segments',
                'A 段指令 %d 条（基址 0x%06X）；B 段指令 %d 条（基址 0x%06X）'
                % (len(ins_a), BASE_A, len(ins_b), BASE_B))

    # ---- Q1: static census for offset 0x23 / 0x8423 ----------------------
    cen_a = census(ins_a, 'A')
    cen_b = census(ins_b, 'B')

    check('S1 plain @Rj 直接立即数基址覆盖 0x8423：A=0 B=0',
          len(cen_a['plain']) == 0 and len(cen_b['plain']) == 0,
          'A=%d B=%d' % (len(cen_a['plain']), len(cen_b['plain'])))

    # r13-family candidates that are also recoverable to the 0x8400 row family
    def r13_row_recovered(cen):
        row_base = {r['pc'] for r in cen['rowfam']}
        return [r for r in cen['r13_off23'] if r['pc'] in row_base]

    check('S2 r13 族且行基址可回收、偏移 0x23 的写者：A=0 B=0',
          len(r13_row_recovered(cen_a)) == 0 and len(r13_row_recovered(cen_b)) == 0,
          'A=%d B=%d' % (len(r13_row_recovered(cen_a)), len(r13_row_recovered(cen_b))))

    static_info('census_counts',
                '存储站点总数 A=%d/B=%d；不可回收 A=%d/B=%d；r13 偏移 0x23 A=%d/B=%d；'
                'r14 disp 0x23 A=%d/B=%d；行族邻近站点 A=%d/B=%d；源立即数 0x98 A=%d/B=%d'
                % (cen_a['total_stores'], cen_b['total_stores'],
                   cen_a['unresolved_stores'], cen_b['unresolved_stores'],
                   len(cen_a['r13_off23']), len(cen_b['r13_off23']),
                   len(cen_a['r14_disp23']), len(cen_b['r14_disp23']),
                   len(cen_a['rowfam']), len(cen_b['rowfam']),
                   len(cen_a['src_imm_98']), len(cen_b['src_imm_98'])))

    row_fn = row_function_stores(ins_b)
    row_fn_23 = [r for r in row_fn if r['r13'] == TARGET_OFF]
    static_info('row_function_scan',
                'B 段行基址合成函数（ldi:8 r0=0x50 + mul）内存储站点 n=%d；其中行内偏移'
                ' 0x23 的站点 n=%d' % (len(row_fn), len(row_fn_23)))

    # ---- Q2: filler block static decode ----------------------------------
    # Guard 1: row+0x41 == 0
    d_g1 = decode_at(0x1A3C7C)
    d_g1cmp = decode_at(0x1A3C7E)
    d_g1br = decode_at(0x1A3C80)
    # Guard 2: row+0x28 == 1 (16-bit)
    d_g2 = decode_at(0x1A3C84)
    d_g2cmp = decode_at(0x1A3C86)
    d_g2br = decode_at(0x1A3C88)
    # Writer 1: 1A3C8E stb row+0x25 = 0x30
    d_w1 = decode_at(0x1A3C8E)
    d_w1r13 = decode_at(0x1A3C8A)
    d_w1src = decode_at(0x1A3C8C)
    # Writer 2: 1A3C96 stb row+0x26 = 0x20 (bra:d delay slot)
    d_w2 = decode_at(0x1A3C96)
    d_w2r13 = decode_at(0x1A3C92)
    d_w2src = decode_at(0x1A3C90)

    check('S3 块内填充写者锚点：1A3C8E r13=0x25 src=0x30；1A3C96 r13=0x26 src=0x20',
          d_w1[0] == 'stb' and d_w1[1] in R13_STORE_BS and d_w1[2].get('rj') == 4
          and d_w1r13[0] == 'ldi:8' and d_w1r13[2].get('i8') == 0x25
          and d_w1src[0] == 'ldi:8' and d_w1src[2].get('i8') == 0x30
          and d_w2[0] == 'stb' and d_w2[1] in R13_STORE_BS and d_w2[2].get('rj') == 4
          and d_w2r13[0] == 'ldi:8' and d_w2r13[2].get('i8') == 0x26
          and d_w2src[0] == 'ldi:8' and d_w2src[2].get('i8') == 0x20,
          repr((d_w1[2], d_w2[2])))

    # Enumerate every store in the block 1A3C6C..1A3CB6 and its in-row offset
    block_stores = []
    bi = next((j for j, e in enumerate(ins_b) if e['pc'] == BLOCK_ENTRY), None)
    if bi is not None:
        for k in range(bi, min(bi + 60, len(ins_b))):
            e = ins_b[k]
            if e['pc'] > 0x1A3CB6:
                break
            if e['mn'] not in WRITE_MN:
                continue
            r13val, _, r13pc = lookback(ins_b, k, 13)
            src, _, src_pc = lookback(ins_b, k, e['v'].get('ri'))
            block_stores.append({'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
                                 'r13': r13val, 'src_imm': src,
                                 'r13_pc': ('0x%06X' % r13pc if r13pc else None),
                                 'src_pc': ('0x%06X' % src_pc if src_pc else None)})
    block_off23 = [r for r in block_stores if r['r13'] == TARGET_OFF]
    check('S4 填充块内无行内偏移 0x23 的写入站点', len(block_off23) == 0,
          'block stores=%s' % block_stores)

    static_info('filler_guards',
                '守卫 1：1A3C7A ldi:8 r13=0x41，1A3C7C ldub r0,[r4]，1A3C7E cmp r0,#0，'
                '1A3C80 bne:d 非 0 跳过；守卫 2：1A3C82 ldi:8 r13=0x28，1A3C84 lduh r0,[r4]，'
                '1A3C86 cmp r0,#1，1A3C88 bne:d 非 1 跳过。')

    # ---- Q2: caller scan --------------------------------------------------
    direct, indirect, literals = [], [], []

    for seg, ins in (('B', ins_b), ('A', ins_a)):
        for i, e in enumerate(ins):
            v = e['v']
            if e['mn'] in ('call', 'call:d') and 'rel12' in v:
                tgt = (e['pc'] + 2 + sx(v['rel12'], 11) * 2) & 0xFFFFFFFF
                if tgt in CALLER_TARGETS:
                    direct.append({'seg': seg, 'pc': '0x%06X' % e['pc'],
                                   'kind': e['mn'], 'target': '0x%06X' % tgt})
            if e['mn'] == 'bra:d' or (e['mn'][0] == 'b' and 'rel9' in v):
                tgt = (e['pc'] + 2 + sx(v['rel9'], 8) * 2) & 0xFFFFFFFF
                if tgt in CALLER_TARGETS:
                    direct.append({'seg': seg, 'pc': '0x%06X' % e['pc'],
                                   'kind': e['mn'], 'target': '0x%06X' % tgt})
            if e['mn'] in ('call', 'call:d', 'jmp', 'jmp:d') and 'ri' in v:
                j = v['ri']
                for k in range(i - 1, max(i - 13, -1), -1):
                    w = ins[k]['v']
                    if ins[k]['mn'] == 'ldi:32' and w.get('ri') == j:
                        if w['i32'] in CALLER_TARGETS:
                            indirect.append({'seg': seg, 'pc': '0x%06X' % e['pc'],
                                             'kind': e['mn'], 'addr_reg': 'r%d' % j,
                                             'loader_pc': '0x%06X' % ins[k]['pc'],
                                             'target': '0x%06X' % w['i32']})
                        break
                    if w.get('ri') == j and ins[k]['mn'] in ('mov', 'ld'):
                        break

    for nm, fw, base in (('B', fw_b, BASE_B), ('A', fw_a, BASE_A)):
        for off in range(0, len(fw) - 3, 2):
            w = struct.unpack_from('>I', fw, off)[0]
            if w in CALLER_TARGETS:
                literals.append({'seg': nm, 'addr': '0x%06X' % (base + off),
                                 'value': '0x%08X' % w})

    check('S5 间接调用回收：仅 1 处（1A221E call:d @r12 -> 1A3C6C）；直接 call/branch=0',
          len(indirect) == 1 and indirect[0]['pc'] == '0x1A221E'
          and indirect[0]['target'] == '0x1A3C6C' and len(direct) == 0,
          'indirect=%s direct=%s' % (indirect, direct))

    # Caller-site conditional decode (1A2214 cmp r10,#0; 1A2216 bne rel9=6)
    d_cmp = decode_at(0x1A2214)
    d_bne = decode_at(0x1A2216)
    d_ldr = decode_at(0x1A2218)
    static_info('caller_site',
                '调用点位于调用帧 0x1A1E84..0x1A2238：1A2212 mov r10,r4；1A2214 cmp r10,#0；'
                '1A2216 bne:d rel9=6（r10!=0 跳过调用）；1A2218 ldi:32 r12=0x1A3C6C；'
                '1A221E call:d @r12。同帧前置兄弟调用 1A220E call:d -> 0x1A2D82。')

    def hit_lookup(hits, suffix):
        """Accept both key forms: chain_1A1E80 and chain_0x1A1E80."""
        return hits.get('chain_' + suffix, hits.get('chain_0x' + suffix))

    # ---- inherited natural-case observations -----------------------------
    inherited = {}
    monitor_hits = {}
    caller_frame_chain = '1A1E80'
    if R37_JSON.exists():
        r37 = json.loads(R37_JSON.read_text(encoding='utf-8'))
        rec = r37['cases'][0]
        inherited['r37_nat'] = {
            'steps': rec['trace']['steps'],
            'truncated': bool(rec['trace'].get('truncated')),
            'reader_siblings': rec['reader_siblings'],
            'post_siblings': rec['post_siblings'],
            'pc_hits': rec['trace'].get('pc_hits', {}),
        }
        monitor_hits['r37_nat'] = rec['trace'].get('pc_hits', {})
        if 'r31_nat' in r37.get('inherited', {}):
            monitor_hits['r31_nat(inherited)'] = r37['inherited']['r31_nat'].get('hits', {})
        sib_r, sib_p = rec['reader_siblings'], rec['post_siblings']
        check('D0 继承 R37 自然例 0x8423 reader=0x98 post=0x98',
              sib_r['0x00008423'] == 0x98 and sib_p['0x00008423'] == 0x98,
              'reader=%s post=%s' % (sib_r['0x00008423'], sib_p['0x00008423']))
        check('D1 继承 R37 自然例 0x8425 post=0x30、0x8426 post=0x20（块内填充值吻合）',
              sib_p['0x00008425'] == 0x30 and sib_p['0x00008426'] == 0x20,
              'post 25=%s 26=%s' % (sib_p['0x00008425'], sib_p['0x00008426']))
        r37_frame_hits = hit_lookup(rec['trace'].get('pc_hits', {}), caller_frame_chain)
        info('D2 r37_nat chain_1A1E80 命中（调用帧 1A1E84 进入过）',
             'hits=%s' % r37_frame_hits)
    else:
        info('R37 artifact missing', str(R37_JSON))

    if R31_JSON.exists():
        r31 = json.loads(R31_JSON.read_text(encoding='utf-8'))
        r31_hits = {}
        r31_case_frame = {}
        for c in r31.get('cases', []):
            hits = c.get('trace', {}).get('pc_hits', {})
            r31_hits.update(hits)
            r31_case_frame[c.get('case', '?')] = hit_lookup(hits, caller_frame_chain)
        monitor_hits['r31_nat'] = r31_hits
        inherited['r31_nat'] = {'pc_hits': r31_hits, 'chain_frame_by_case': r31_case_frame}
        info('D2b r31 各例 chain_1A1E80 命中（调用帧进入情况）',
             json.dumps(r31_case_frame, sort_keys=True))
    else:
        info('R31 artifact missing', str(R31_JSON))

    # Block entry PCs monitored in any existing natural例 hit dict?
    monitored = {}
    for case, hits in monitor_hits.items():
        monitored[case] = {pc: hits.get(pc) for pc in BLOCK_MONITOR_PCS if pc in hits}
    hit_block_pcs = {case: h for case, h in monitored.items() if h}
    check('D3 既有自然例 watch/reglog 监控清单未包含块入口/写者 PC（0 例直接进入证据）',
          len(hit_block_pcs) == 0, 'hits=%s' % hit_block_pcs)
    static_info('natural_entry_evidence',
                'R31/R37 自然例 trace 的 pc_hit 监控清单均不含 1A2218/1A221E/1A3C6C/'
                '1A3C8E/1A3C96 等块内 PC；现有工件无法直接证明块被进入过。'
                '旁证仅为数值吻合：reader 时刻 0x8425/26=0，末态 0x30/0x20，与块内填充值一致；'
                '调用帧 1A1E84 在两例自然例均被 chain_0x1A1E80 命中，但条件调用 1A221E 是否'
                '被取用未被监控。')

    # ---- assemble report -------------------------------------------------
    REPORT['target_field'] = {
        'addr': '0x%04X' % TARGET_ADDR, 'offset': '0x%02X' % TARGET_OFF,
        'natural_value': TARGET_VALUE,
        'plain_direct_writers': {
            'A': trim(cen_a['plain']), 'B': trim(cen_b['plain'])},
        'r13_off23_writers': {
            'A': trim(cen_a['r13_off23']), 'B': trim(cen_b['r13_off23'])},
        'r14_disp23_writers': {
            'A': trim(cen_a['r14_disp23']), 'B': trim(cen_b['r14_disp23'])},
        'rowfam_writers': {'A': trim(cen_a['rowfam']), 'B': trim(cen_b['rowfam'])},
        'src_imm_98_writers': {'A': trim(cen_a['src_imm_98']), 'B': trim(cen_b['src_imm_98'])},
        'row_function_stores_off23': trim(row_fn_23),
        'unresolved_stores': {'A': cen_a['unresolved_stores'],
                              'B': cen_b['unresolved_stores']},
        'note': ('可回收类别内无 0x8423 定点写者；不可回收寄存器间接存储站点不能纯静态排除；'
                 '0x98 的首次写入/初始化路径未闭环。')
    }
    REPORT['filler_block'] = {
        'range': '0x1A3C6A..0x1A3CA2 (ret:d 0x1A3C68)',
        'entry': '0x%06X' % BLOCK_ENTRY,
        'guards': ['row+0x41 == 0 (1A3C7A ld r13=0x41; 1A3C7C ldub; 1A3C7E cmp #0; 1A3C80 bne:d)',
                   'row+0x28 == 1 (1A3C82 ld r13=0x28; 1A3C84 lduh; 1A3C86 cmp #1; 1A3C88 bne:d)'],
        'stores': block_stores,
        'stores_off23': block_off23,
    }
    REPORT['callers'] = {
        'direct_call_branch': direct,
        'indirect': indirect,
        'firmware_literals': literals,
        'note': ('直接 call/分支命中块入口 0 处；唯一静态回收调用点为 1A221E call:d @r12 '
                 '（loader 1A2218 ldi:32 r12=0x1A3C6C）；固件字面量 0x1A3C6C 仅出现在该 '
                 'ldi:32 立即数编码处（0x1A221A），未见独立 ROM 指针表条目。RAM 内运行期'
                 '构造的函数指针表静态不可见，列为未排除。'),
    }
    REPORT['static']['census'] = {
        'A': {'total_stores': cen_a['total_stores'],
              'unresolved_stores': cen_a['unresolved_stores'],
              'plain': trim(cen_a['plain']), 'r13_off23': trim(cen_a['r13_off23']),
              'r14_disp23': trim(cen_a['r14_disp23']), 'rowfam': trim(cen_a['rowfam']),
              'src_imm_98': trim(cen_a['src_imm_98'])},
        'B': {'total_stores': cen_b['total_stores'],
              'unresolved_stores': cen_b['unresolved_stores'],
              'plain': trim(cen_b['plain']), 'r13_off23': trim(cen_b['r13_off23']),
              'r14_disp23': trim(cen_b['r14_disp23']), 'rowfam': trim(cen_b['rowfam']),
              'src_imm_98': trim(cen_b['src_imm_98'])},
    }
    REPORT['inherited'] = inherited
    REPORT['inherited_monitored'] = monitored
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
