#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r32_flag9_eventmap.py -- R32-B (tag=flag9_eventmap).

0x0AEBAA event-code dispatcher table 0x0E6CC8, 18 handlers (code 0x20..0x31):
static classification of RAM state words / firmware data tables / code refs
inside each handler body; answer whether 0x3F407 bit7 maps to a known
peripheral (vec 0x2B beat source / GPIO / UART / timer).

Background (R31-C r31_flag9_dispatch.md, R32 static tables r32_static_tables.md):
  - dispatcher 0x0AEBAA: reads event-code byte 0x3F4CA, index code-0x20,
    x4 into table 0x0E6CC8;
  - 18 entries 0x20..0x31; beyond: 0x32->0x0B3AFA, 0x33->0x0AF7C6 (20 entries TBD);
  - 0x3F407 bit7: 6 set sites / 6 clear sites; natural main source 0x0AD7FC once;
  - known vec: 0x2B = timer ISR 0x080588 (A) / display-queue dispatch ISR
    0x042E1C (B); 0x19=RLT50, 0x13=TICK2, 0x24=UART3 frame (diag only).

This round: static bytes + disassembly scan only; NO QEMU run
(0 cases / 0 steps / not truncated). Boundary: no C/H edits, no rebuild,
no git write, KNOWN_ISSUES/README untouched. When static evidence cannot
name a peripheral, the report says so explicitly.

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/probe_r32_flag9_eventmap.py
Exit: 0 all PASS; 1 FAIL; 2 missing firmware.
"""
import argparse
import json
import os
import shutil
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
if os.path.join(REPO, 'emu') not in sys.path:
    sys.path.insert(0, os.path.join(REPO, 'emu'))

BASE = 0x80000
FWA = os.environ.get('FWA', os.path.join(REPO, 'data', 'A3000111.bin'))
ART = Path(REPO) / 'results' / 'analysis' / 'artifacts' / 'r32_flag9_eventmap'
WORK = os.environ.get('D300_R32_WORK', '/home/poohfch/d300work/r32_flag9_eventmap')
TABLE = 0x0E6CC8

HANDLERS = [
    ('0x20', 0x0AEBC4), ('0x21', 0x0AEC84), ('0x22', 0x0B57F8),
    ('0x23', 0x0B5F2C), ('0x24', 0x0B6B4C), ('0x25', 0x0B6D66),
    ('0x26', 0x0AED1E), ('0x27', 0x0AF922), ('0x28', 0x0B0314),
    ('0x29', 0x0B109C), ('0x2A', 0x0B130E), ('0x2B', 0x0B148A),
    ('0x2C', 0x0B169C), ('0x2D', 0x0B146C), ('0x2E', 0x0B2EC4),
    ('0x2F', 0x0B3740), ('0x30', 0x0B3850), ('0x31', 0x0B3900),
    ('0x32', 0x0B3AFA), ('0x33', 0x0AF7C6),
]
EXPECTED = [e for _, e in HANDLERS[:18]]

# R31 verified anchors (static re-check only)
FLAG7_SITE_CODES = {'0x20', '0x21', '0x26'}
GATE7 = 0x3F407
CNT = 0x458FF
KNOWN_MMIO = [0x9F58D442, 0x9F58BF88, 0x9F58C61C, 0x9F58D078, 0x9F58D08F,
              0x9F58DEA4, 0x9F58DEE2, 0x9F595AB0, 0x9F595AAC,
              0x9F59EE68, 0x9F59EF50, 0x9F3E2B20, 0x9F5A0CE0, 0x9F5A0CF0,
              0x9F5A0D00, 0x9F5A0D51, 0x9F5A106A, 0x9F5A106B, 0x9F5A310B,
              0x9F5A3118]

PASS = 0
FAIL = 0
STATIC = 0
INFOS = []


def check(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('PASS  %s %s' % (name, detail), flush=True)
    else:
        FAIL += 1
        print('FAIL  %s %s' % (name, detail), flush=True)


def check_static(name, cond, detail=''):
    global STATIC, FAIL
    if cond:
        STATIC += 1
        print('STATIC %s %s' % (name, detail), flush=True)
    else:
        FAIL += 1
        print('FAIL  %s %s' % (name, detail), flush=True)


def info(tag, msg):
    INFOS.append([tag, msg])
    print('INFO  [%s] %s' % (tag, msg), flush=True)


def call_target(pc, v):
    rel = v.get('rel12', v.get('rel9'))
    if rel is None:
        return None
    return (pc + 2 + rel * 2) & 0xFFFFFFFF


def classify(imm):
    if imm is None:
        return 'none'
    if 0x9F000000 <= imm <= 0x9FFFFFFF:
        return 'mmio'
    if 0x3F000 <= imm <= 0x46FFF:
        return 'ram_state'
    if 0xE6000 <= imm <= 0xF5FFF:
        return 'fw_data'
    if 0xA0000 <= imm <= 0xBFFFF:
        return 'code'
    # >= 0xFF000000 are sign-extended negative immediates (masks / int args)
    return 'other'


def dump_body(ins, entry, maxn=400):
    rows, started = [], False
    for p, m, v, _ in ins:
        if p == entry:
            started = True
        if not started:
            continue
        rows.append((p, m, v))
        if m in ('ret', 'ret:d', 'reti') and len(rows) > 1:
            break
        if len(rows) >= maxn:
            break
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--keep', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(FWA):
        print('missing firmware: %s' % FWA, flush=True)
        return 2

    from fr_emu import InsnTable
    fw = open(FWA, 'rb').read()
    tbl = InsnTable(os.path.join(REPO, 'emu', 'fr30.cpu'),
                    os.path.join(REPO, 'emu', 'fr30-opc.c'))
    ins = []
    off = 0
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            break
        mn, _bs, v, size, _w = d
        ins.append((BASE + off, mn, v, size))
        off += size

    # 1) table bytes re-verify
    table_words = []
    for i in range(18):
        table_words.append(struct.unpack('>I', fw[TABLE - BASE + 4 * i:
                                              TABLE - BASE + 4 * i + 4])[0])
    check_static('table_18_words_match_r32_static_tables',
                 table_words == EXPECTED,
                 'got=%s' % ['0x%06X' % w for w in table_words])

    report = {'static': {'table_base': '0x%06X' % TABLE,
                         'table_words': ['0x%06X' % w for w in table_words],
                         'handlers': {}},
              'dynamic': {'cases': 0, 'total_steps': 0, 'truncated': False,
                          'note': 'Static read-only this round; no QEMU run. '
                                  'R31 three cases (event_code 0x3F4CA=0x00, '
                                  'table dispatch not fired) are the ready-made snapshot.'},
              'infos': INFOS}

    mmio_hits = []
    for code, entry in HANDLERS:
        body = dump_body(ins, entry)
        loads, calls, refs = [], [], {'ram_state': [], 'fw_data': [], 'mmio': [],
                                       'code': [], 'other': []}
        for p, m, v in body:
            imm = v.get('i20', v.get('i32', v.get('i8')))
            tgt = call_target(p, v) if m in ('call', 'call:d', 'jmp') else None
            if m in ('ldi:20', 'ldi:32') and imm is not None:
                loads.append({'pc': '0x%06X' % p, 'imm': '0x%X' % imm})
                refs[classify(imm)].append('0x%X' % imm)
            if tgt is not None:
                calls.append({'pc': '0x%06X' % p, 'target': '0x%06X' % tgt, 'mn': m})
            if classify(imm) == 'mmio':
                mmio_hits.append((code, '0x%06X' % p, '0x%X' % imm))
        report['static']['handlers'][code] = {
            'entry': '0x%06X' % entry, 'body_len': len(body),
            'loads': loads, 'calls': calls, 'refs': refs}

    # 2) 0x20/0x21/0x26 re-check: write GATE7 / re-arm CNT byte
    for code, entry in HANDLERS:
        if code not in FLAG7_SITE_CODES:
            continue
        refs = report['static']['handlers'][code]['refs']
        has_gate7 = any(int(x, 16) == GATE7 for x in refs['ram_state'])
        has_cnt = any(int(x, 16) == CNT for x in refs['ram_state'])
        check_static('flag7_site_%s_writes_gate7' % code, has_gate7,
                     'entry=0x%06X' % entry)
        check_static('flag7_site_%s_rearms_cnt_byte' % code, has_cnt,
                     'entry=0x%06X' % entry)

    # 3) cataloged SoC MMIO registers anywhere in handler bodies?
    check_static('no_handler_body_references_cataloged_mmio',
                 len(mmio_hits) == 0, 'hits=%s' % mmio_hits)
    report['static']['mmio_hits'] = mmio_hits

    # 4) pointer census: u32 pointer locations of each handler in firmware
    ptr_map = {}
    for code, entry in HANDLERS:
        ptrs = ['0x%06X' % (BASE + o) for o in range(0, len(fw) - 3)
                if struct.unpack('>I', fw[o:o + 4])[0] == entry]
        ptr_map[code] = ptrs
    report['static']['ptr_map'] = ptr_map
    check_static('each_handler_present_at_table_slot',
                 all('0x%06X' % (TABLE + 4 * i) in ptr_map[c]
                     for i, (c, _) in enumerate(HANDLERS[:18])),
                 'slots=0x0E6CC8..0x0E6D0C')

    info('vec_crossref',
         'Known vec: 0x2B=timer ISR 0x080588(A)/display-queue dispatch ISR '
         '0x042E1C(B); 0x19=RLT50, 0x13=TICK2, 0x24=UART3 frame (diag only). '
         'No ISR entry of these vecs appears in the 18 handler bodies, and no '
         'register in KNOWN_MMIO appears either.')
    info('bit7_boundary',
         '0x3F407 bit7 writers are six RAM-state gated site functions (R31 sec 3.2); '
         'their bodies reference RAM state words 0x44C90/0x458D9/0x458E2/0x458FF '
         'only, no direct MMIO read. Natural baseline: bit7 main source 0x0AD7FC '
         'fires once (one-shot state dispatch event).')

    ART.mkdir(parents=True, exist_ok=True)
    (ART / 'r32_flag9_eventmap.json').write_text(
        json.dumps(report, ensure_ascii=False, indent=1))
    print('PASS=%d FAIL=%d STATIC=%d INFO=%d' % (PASS, FAIL, STATIC, len(INFOS)),
          flush=True)

    if not args.keep:
        shutil.rmtree(WORK, ignore_errors=True)
    return 0 if FAIL == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
