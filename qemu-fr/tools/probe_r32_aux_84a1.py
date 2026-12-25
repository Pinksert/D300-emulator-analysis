#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r32_aux_84a1.py -- Round 32-C: [0x84A1] writer/zero-path audit.

This round is a read-only ROM/static census plus the already recorded R31
natural-boot snapshot/watch boundary.  It does not launch another QEMU case:
the R31 natural case already stayed under the 15M step cap, and the R31 watch
case documents the early zero-init write sites without a transparent SDRAM
write monitor.

Assertion policy: failing comparisons use check(); observations and inherited
traces use info(); static decode uses static_info.  Exit 0=PASS, 1=FAIL,
2=environment error.
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / 'emu'))
try:
    from fr_emu import TABLE
except ImportError as exc:
    print('[r32] env error: cannot import fr_emu.TABLE: %s' % exc)
    sys.exit(2)

REPO = HERE.parent.parent
FW_PATH = REPO / 'data' / 'B3000112.bin'
R31_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r31_aux_state' / 'r31_aux_state.json'
OUT_JSON = REPO / 'results' / 'analysis' / 'artifacts' / 'r32_aux_84a1' / 'r32_aux_84a1.json'

FW_BASE = 0x40000
VERSION_ADDR = 0x1C2C50
TARGET = 0x84A1
TRACE_LIMIT = 15_000_000
STORE_WIDTH = {'st': 4, 'sth': 2, 'stb': 1}

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'static': {}, 'inherited': {}, 'local_qemu_runs': 0,
          'summary': {}}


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


def decode_all(fw):
    pcs, mns, vals, sizes = [], [], [], []
    off = 0
    while off < len(fw) - 2:
        rec = TABLE.decode(fw, off)
        if rec is None:
            off += 2
            continue
        mn, _, v, size, _w = rec
        pcs.append(FW_BASE + off)
        mns.append(mn)
        vals.append(v)
        sizes.append(size)
        off += size
    return pcs, mns, vals, sizes


def immediate_refs(pcs, mns, vals):
    refs = []
    for i, pc in enumerate(pcs):
        v = vals[i]
        imm = None
        if mns[i] == 'ldi:32':
            imm = v.get('i32')
        elif mns[i] == 'ldi:20':
            imm = v.get('i20')
        if imm is not None and 0x84A0 <= imm <= 0x84A3:
            refs.append({'pc': '0x%08X' % pc, 'insn': mns[i],
                         'imm': '0x%X' % imm, 'reg': v.get('ri')})
    return refs


def store_sites(pcs, mns, vals):
    sites = []
    for i, pc in enumerate(pcs):
        v = vals[i]
        if mns[i] not in ('ldi:32', 'ldi:20'):
            continue
        imm = v.get('i32', v.get('i20'))
        if imm is None or not (0x84A0 <= imm <= 0x84A3):
            continue
        for j in range(i + 1, min(i + 7, len(pcs))):
            mn = mns[j]
            if mn not in STORE_WIDTH:
                continue
            width = STORE_WIDTH[mn]
            end = imm + width - 1
            sites.append({
                'ref_pc': '0x%08X' % pcs[i],
                'store_pc': '0x%08X' % pcs[j],
                'store': mn,
                'width': width,
                'base': '0x%X' % imm,
                'covers': '0x%X..0x%X' % (imm, end),
                'hits_target': TARGET in range(imm, end + 1),
                'addr_reg': vals[j].get('rj'),
                'data_reg': vals[j].get('ri'),
                'ops': vals[j],
            })
            break
    return sites


def main():
    ap = argparse.ArgumentParser()
    ap.parse_args()

    if not FW_PATH.exists():
        print('[r32] env error: firmware missing: %s' % FW_PATH)
        return 2

    fw = FW_PATH.read_bytes()
    version = fw[VERSION_ADDR - FW_BASE:VERSION_ADDR - FW_BASE + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    pcs, mns, vals, sizes = decode_all(fw)
    refs = immediate_refs(pcs, mns, vals)
    stores = store_sites(pcs, mns, vals)

    target_refs = [r for r in refs if int(r['imm'], 16) == TARGET]
    direct_target_stores = [s for s in stores if s['base'] == '0x%X' % TARGET]
    overlap_stores = [s for s in stores if s['hits_target']]

    check('S1 direct [0x84A1] immediate reference is only the R31 reader',
          len(target_refs) == 1 and target_refs[0]['pc'] == '0x001A3656',
          'refs=%r' % target_refs)
    check('S2 no direct ROM byte/half/word store has immediate base 0x84A1',
          len(direct_target_stores) == 0, 'stores=%r' % direct_target_stores)

    static_info('0x84A1 overlap census',
                'Immediate references in 0x84A0..0x84A3: %d; stores after those '
                'loads: %d; overlapping stores reaching 0x84A1: %d.' %
                (len(refs), len(stores), len(overlap_stores)))
    static_info('0x1A363A branch decode',
                '0x1A3656 loads 0x84A1; 0x1A365C ldub; 0x1A365E cmp #1; '
                '0x1A3660 bne:d. If [0x84A1]==1 the branch falls through to '
                '0x1A3662/0x1A3666/0x1A3668 (desc+0xC/+0x10 path, then '
                'r0=1 to desc+0x24); if [0x84A1]!=1 the bne takes 0x1A3670 '
                '(desc+0x8/+0x10/+0x24 else path).')

    REPORT['static']['target_refs'] = target_refs
    REPORT['static']['overlap_stores'] = overlap_stores
    REPORT['static']['all_refs'] = refs
    REPORT['static']['branch'] = {
        'reader_pc': '0x001A3656',
        'compare': 'u8[0x84A1] == 1',
        'equal_path': '0x1A3662: desc+0xC/+0x10, r0=1 -> desc+0x24',
        'not_equal_path': '0x1A3670: desc+0x8/+0x10, r0=0 -> desc+0x24',
    }

    if R31_JSON.exists():
        r31 = json.loads(R31_JSON.read_text(encoding='utf-8'))
        cases = {c['case']: c for c in r31.get('cases', [])}
        nat = cases.get('r31_nat')
        watch = cases.get('r31_watchb')
        if nat is not None:
            sib = nat['table']['siblings']
            val = sib['0x000084A1']
            steps = nat['trace']['steps']
            check('D0 inherited R31 natural [0x84A1]=0', val == 0,
                  '0x84A1=%d' % val)
            check('D1 inherited R31 natural trace under step cap',
                  steps < TRACE_LIMIT and not nat['trace'].get('truncated'),
                  'steps=%d truncated=%s' % (steps, nat['trace'].get('truncated')))
            REPORT['inherited']['r31_nat'] = {
                'steps': steps, 'truncated': bool(nat['trace'].get('truncated')),
                'siblings': sib, 'desc_words': nat['table']['desc_words'],
            }
            info('D0 natural final sibling bytes', json.dumps(sib, sort_keys=True))
        else:
            info('R31 natural case missing', str(R31_JSON))

        if watch is not None:
            recs = watch['watch']['records']
            zero_recs = [r for r in recs if r['new'] == '0x0' and r['old'] == '00']
            check('D2 inherited R31 watch records are same-value zero writes',
                  watch['watch']['diff_write_count'] == 0 and len(zero_recs) == len(recs),
                  'records=%d diff=%d' % (len(recs), watch['watch']['diff_write_count']))
            pc_totals = {}
            zero_sites = {}
            for rec in zero_recs:
                pc_totals[rec['pc']] = pc_totals.get(rec['pc'], 0) + 1
                addr = int(rec['addr'], 16)
                site = zero_sites.setdefault(rec['pc'], {'count': 0,
                                                         'min': addr, 'max': addr})
                site['count'] += 1
                site['min'] = min(site['min'], addr)
                site['max'] = max(site['max'], addr)
            for site in zero_sites.values():
                site['range'] = '0x%X..0x%X' % (site['min'], site['max'])
            REPORT['inherited']['r31_watchb'] = {
                'steps': watch['trace']['steps'],
                'truncated': bool(watch['trace'].get('truncated')),
                'records': recs,
                'pc_totals': pc_totals,
                'zero_init_sites': zero_sites,
            }
            REPORT['static']['zero_init_sites'] = zero_sites
            info('D2 zero-init watch PCs', json.dumps(pc_totals, sort_keys=True))
            static_info('zero path PC',
                        'R31 watch boundary: 0x403AE is the 32-bit store covering '
                        '0x84A0..0x84A3; 0x40408 covers 0x84A4..0x84A7. Both recorded '
                        'old=new=0. The natural recipe also enables D300_COLD_RESET, '
                        'whose model memset zeroes the registered RAM regions before '
                        'guest execution.')
    else:
        info('R31 artifact missing', str(R31_JSON))

    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'step_cap': TRACE_LIMIT, 'local_qemu_runs': 0}
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(REPORT, ensure_ascii=False, indent=2),
                        encoding='utf-8')
    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d JSON=%s' %
          (CHK['pass'], CHK['fail'], len(INFOS), len(STATIC), OUT_JSON))
    return 1 if CHK['fail'] else 0


if __name__ == '__main__':
    sys.exit(main())
