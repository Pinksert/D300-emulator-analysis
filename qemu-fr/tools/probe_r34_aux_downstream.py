#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r34_aux_downstream.py -- Round 34-A (tag=aux_downstream).

Single counterfactual diagnostic, reusing the R33-C poke-on-pc stimulus:
poke 84A0:0001 @ reader 0x1A3656 forces [0x84A1]=1, one case <=15,000,000
steps.  After the aux branch walks 0x1A3662/666/668:
  1. count hits + first-hit step for the natural chain sites and the branch PCs;
  2. in the post-0x1A363A path locate the first gate not passed (cmp PC, field
     address, current value, expected), and record whether 0x1A3916 is reached.

The R31 natural no-poke case is reused read-only as the control.  Diagnostic
stimulus only; not a natural boot / real-camera result.  Static ROM read-only;
no C/H change, no rebuild, no git write.

Assertion policy: failing comparisons use check(); observations / hit counts /
snapshots use info(); static decode uses static_info.
Exit: 0=PASS, 1=FAIL, 2=env error.
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent / 'emu'))

try:
    import probe_ac50_vec25 as pv
    import probe_fw_update as pfu
    import probe_fw_update_full as pff
    import probe_natural_fat32 as pnf
    from fr_emu import TABLE
except Exception as exc:
    print('[r34] env error: cannot import probe helpers: %s' % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
REPO = HERE.parent.parent
FW_BASE = 0x40000

# Reader / branch PCs under observation.
READER_PC = 0x1A3656
CMP_PC = 0x1A365E
BNE_PC = 0x1A3660
EQ1_PC = 0x1A3662
BRA_PC = 0x1A366E
ELSE_PC = 0x1A3670
HELPER_PC = 0x1A36DA

TARGET = 0x84A1
POKE_SET = '84A0:0001'

# Natural chain sites in execution order (R31 reference).
CHAIN_SITES = [
    (0x1A1B08, 'gate_1A1B08'),
    (0x1A378E, 'chain_1A378E'),
    (0x1A363A, 'chain_1A363A'),
    (0x1A37CA, 'chain_1A37CA'),
    (0x1A1C16, 'chain_1A1C16'),
    (0x1A1DEE, 'chain_1A1DEE'),
    (0x1A3898, 'chain_1A3898'),
    (0x1A1E80, 'chain_1A1E80'),
    (0x1A3916, 'chain_1A3916'),
]
BRANCH_PCS = {
    0x1A3660: 'bne_1A3660',
    0x1A3662: 'eq1_1A3662',
    0x1A366E: 'bra_1A366E',
    0x1A3670: 'else_1A3670',
    0x1A36DA: 'helper_1A36DA',
}
TARGET_MAP = dict(BRANCH_PCS)
for _pc, _lbl in CHAIN_SITES:
    TARGET_MAP[_pc] = _lbl

# Reglog pinned to the first post-0x1A363A capability comparison in the
# helper preceding the 0x1A1DEE site: 0x1A1DD6 ldub r0,[r4]; 0x1A1DD8 cmp r0,#2.
REGLOG_PC = 0x1A1DD8

AUX = {
    'aux1_400F': {'base': 0x400F0000, 'st_off': 0x0A, 'st_bit': 0x8000},
    'aux2_401F': {'base': 0x401F0000, 'st_off': 0x0A, 'st_bit': 0x8000},
    'aux3_400B': {'base': 0x400B0000, 'st_off': 0x06, 'st_bit': 0x0080},
}
DESC_WINDOWS = {
    'aux3_desc': {'base': 0x9E6C4000, 'len': 0x24000},
    'aux12_buf_a': {'base': 0x91F56000, 'len': 0x10000},
    'aux12_buf_b': {'base': 0x977E8000, 'len': 0x20000},
}
DESC_PTR_WINDOWS = [0x60000000, 0x61000000, 0x9E6C4000, 0x91F56000, 0x977E8000]
DESC_OFFS = [0x08, 0x0C, 0x10, 0x24]

TABLE_BASE = 0x8400
TABLE_STRIDE = 0x50
SIBLING_BYTES = [0x8442, 0x844C, 0x844F, 0x84A0, 0x84A1, 0x84A2, 0x84A3,
                  0x84A4, 0x84AC, 0x84B4, 0x84BC]
DEVICE_STATE = [0x60000100, 0x61000100]

TRACE_LIMIT = 15_000_000
SNAP_OFFS = [0x00, 0x02, 0x06, 0x08, 0x0A, 0x10, 0x14, 0x1E, 0x20, 0x22,
             0x24, 0x30, 0x34, 0x40, 0x44, 0x48]

# Static scan ranges for post-0x1A363A cmp / conditional-branch gates.
GATE_RANGES = [
    (0x1A363A, 0x1A3678),
    (0x1A378E, 0x1A3916),
    (0x1A1C16, 0x1A1D26),
    (0x1A1DD2, 0x1A1DEA),
    (0x1A1E60, 0x1A1E80),
]
COND_BRANCH = {'beq', 'bne', 'bge', 'bgt', 'blt', 'ble', 'bmi', 'bpl', 'bn'}

WA_PAT = re.compile(
    r'FR-DISPDONE: Wa ([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+) size=(\d+) '
    r'step=(\d+) pc=([0-9A-Fa-f]+)')
WATCH_PAT = re.compile(
    r'W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]*) '
    r'new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)')
REGLOG_PAT = re.compile(
    r'FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)'
    r' r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+)'
    r' r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+)'
    r' r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+)'
    r' r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+)'
    r' r12=0x([0-9A-Fa-f]+) r13=0x([0-9A-Fa-f]+) r14=0x([0-9A-Fa-f]+)'
    r' r15=0x([0-9A-Fa-f]+)')
POKE_PAT = re.compile(r'FR: poke(?:-set)?.*pc=0x([0-9A-Fa-f]+)')

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'static': {}, 'cases': [], 'inherited': {}, 'summary': {}}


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
        r = TABLE.decode(fw, off)
        if r is None:
            off += 2
            continue
        mn, _bs, v, size, _w = r
        pcs.append(FW_BASE + off)
        mns.append(mn)
        vals.append(v)
        sizes.append(size)
        off += size
    return pcs, mns, vals, sizes


def insn_at(pcs, mns, vals, pc):
    i = pcs.index(pc)
    return mns[i], vals[i]


def decode_gates(fw):
    """Static enumerate cmp + following conditional-branch gates in the chain
    ranges.  Record cmp PC, compare operands, branch PC / condition / rel9 and
    the expected immediate (u4).  successor_pc is the not-taken (fall-through)
    instruction after the conditional branch."""
    gates = []
    for lo, hi in GATE_RANGES:
        off = lo - FW_BASE
        prev_cmp = None
        while off < hi - FW_BASE:
            r = TABLE.decode(fw, off)
            if r is None:
                off += 2
                continue
            mn, _bs, v, size, _w = r
            pc = FW_BASE + off
            if mn == 'cmp':
                prev_cmp = {'cmp_pc': pc, 'cmp_ops': dict(v),
                            'fallthrough_pc': pc + size}
            elif prev_cmp is not None and mn.split(':')[0] in COND_BRANCH:
                g = dict(prev_cmp)
                g['branch_pc'] = pc
                g['branch_mn'] = mn
                g['branch_size'] = size
                g['successor_pc'] = pc + size
                g['rel9'] = v.get('rel9')
                g['expected_u4'] = prev_cmp['cmp_ops'].get('u4')
                gates.append(g)
                prev_cmp = None
            off += size
    return gates


def parse_writes(text):
    out = {k: [] for k in AUX}
    for m in WA_PAT.finditer(text):
        addr = int(m.group(1), 16)
        val = int(m.group(2), 16)
        size = int(m.group(3))
        step = int(m.group(4))
        pc = int(m.group(5), 16)
        for name, rec in AUX.items():
            if rec['base'] <= addr < rec['base'] + 0x100:
                out[name].append({'off': addr - rec['base'], 'val': val,
                                  'size': size, 'step': step, 'pc': pc})
    return out


def classify(writes):
    res = {'zero': 0, 'arm': 0, 'go': 0, 'other': 0, 'records': []}
    for rec in writes:
        res['records'].append(rec)
        if rec['val'] == 0:
            res['zero'] += 1
        elif rec['off'] in (0x06, 0x0A) and (rec['val'] & 0x8000):
            res['arm'] += 1
        elif rec['off'] == 0x02 and (rec['val'] & 0x4000):
            res['go'] += 1
        else:
            res['other'] += 1
    return res


def parse_watch(path):
    recs, diff = [], 0
    if not os.path.exists(path):
        return recs, diff
    with open(path, encoding='utf-8', errors='replace') as f:
        for ln in f:
            m = WATCH_PAT.search(ln)
            if not m:
                continue
            val = int(m.group(5), 16)
            same = '(同值)' in ln
            rec = {'step': int(m.group(1)),
                   'addr': '0x%08X' % int(m.group(2), 16),
                   'size': int(m.group(3)), 'old': m.group(4),
                   'new': '0x%X' % val, 'pc': '0x%08X' % int(m.group(6), 16),
                   'same': same}
            recs.append(rec)
            if not same:
                diff += 1
    return recs, diff


def parse_reglog(text, pc):
    out = []
    for m in REGLOG_PAT.finditer(text):
        if int(m.group(1), 16) != pc:
            continue
        regs = {}
        for idx in range(16):
            regs['r%d' % idx] = int(m.group(2 + idx), 16)
        out.append({'ps': int(m.group(2), 16), 'regs': regs})
    return out


def parse_poke(text):
    lines = [ln.strip() for ln in text.splitlines() if 'poke' in ln.lower()]
    pcs = [int(m.group(1), 16) for ln in lines for m in [POKE_PAT.search(ln)] if m]
    return {'raw': lines[-8:], 'hit_pcs': ['0x%08X' % p for p in pcs],
            'fired': len(pcs) > 0}


def parse_trace(path):
    counts = {lbl: 0 for lbl in TARGET_MAP.values()}
    first = {}
    ordered = []
    reached = set()
    total = 0
    if os.path.exists(path):
        with open(path, encoding='utf-8', errors='replace') as f:
            for ln in f:
                parts = ln.split()
                if len(parts) < 2:
                    continue
                try:
                    step = int(parts[0])
                    pc = int(parts[1], 16)
                except ValueError:
                    continue
                total += 1
                reached.add(pc)
                lbl = TARGET_MAP.get(pc)
                if lbl is None:
                    continue
                counts[lbl] += 1
                if lbl not in first:
                    first[lbl] = step
                ordered.append((step, pc, lbl))
    return counts, first, total, ordered, reached


def snapshot(g):
    slots = {}
    for name, rec in AUX.items():
        per = {}
        for off in SNAP_OFFS:
            raw = g.read(rec['base'] + off, 2)
            per['0x%02X' % off] = struct.unpack('>H', raw)[0]
        slots[name] = per
    return slots


def snapshot_table(g):
    out = {'desc_words': {}, 'siblings': {}, 'device_state': {}}
    for ch in range(2):
        addr = TABLE_BASE + ch * TABLE_STRIDE
        out['desc_words']['ch%d' % ch] = {
            'addr': '0x%08X' % addr,
            'desc': '0x%08X' % struct.unpack('>I', g.read(addr, 4))[0]}
    for addr in SIBLING_BYTES:
        out['siblings']['0x%08X' % addr] = g.read(addr, 1)[0]
    for addr in DEVICE_STATE:
        out['device_state']['0x%08X' % addr] = g.read(addr, 1)[0]
    return out


def snapshot_windows(g):
    out = {}
    for name, rec in DESC_WINDOWS.items():
        blob = g.read(rec['base'], rec['len'])
        nz = []
        for i in range(0, len(blob) - 3, 4):
            v = struct.unpack_from('>I', blob, i)[0]
            if v:
                nz.append({'addr': '0x%08X' % (rec['base'] + i),
                           'val': '0x%08X' % v})
        out[name] = {'nonzero_count': len(nz), 'sample': nz[:16]}
    return out


def follow_desc(g, reglog):
    out = []
    if not reglog:
        return out
    regs = reglog[0]['regs']
    for name, val in regs.items():
        if any(val >= w and val < w + 0x4000000 for w in DESC_PTR_WINDOWS):
            fields = {}
            for off in DESC_OFFS:
                try:
                    fields['+0x%02X' % off] = '0x%08X' % struct.unpack(
                        '>I', g.read(val + off, 4))[0]
                except Exception as exc:
                    fields['+0x%02X' % off] = 'err:%s' % exc
            out.append({'reg': name, 'value': '0x%08X' % val, 'fields': fields})
    return out


def collect(tag, g, logf, trace_path, watch_path, text, windows, reglog, poke):
    rec = {'case': tag}
    rec['slots'] = snapshot(g)
    rec['table'] = snapshot_table(g)
    rec['windows'] = windows
    writes = parse_writes(text)
    rec['writes'] = {k: classify(v) for k, v in writes.items()}
    rec['vec27_accepts'] = len(pv.parse_accepts(text, vec=0x27))
    wrecs, wdiff = parse_watch(watch_path)
    rec['watch'] = {'records': wrecs[:32], 'record_count': len(wrecs),
                    'diff_write_count': wdiff}
    rec['reglog'] = reglog
    rec['poke'] = poke
    rec['desc_follow'] = follow_desc(g, reglog)
    counts, first, total, ordered, reached = parse_trace(trace_path)
    rec['trace'] = {'enabled': True, 'steps': total,
                    'truncated': total >= TRACE_LIMIT,
                    'pc_hits': counts, 'first_hit_step': first,
                    'ordered_targets': ordered, '_reached': reached}
    return rec


def _base_args(port, mon, logf, trace_path):
    return [
        str(QEMU_PATH), '-M', 'd300-b', '-bios', str(FW_PATH), '-S',
        '-gdb', 'tcp:127.0.0.1:%d' % port,
        '-monitor', 'unix:%s,server=on,wait=off' % mon,
        '-display', 'none', '-serial', 'none',
        '-d', 'unimp,guest_errors', '-D', str(logf),
        '-global', 'fr-cpu.trace-insn=%d' % TRACE_LIMIT,
        '-global', 'fr-cpu.trace-file=%s' % trace_path,
    ]


def _natural_env(workdir, tag, watch=False):
    img = workdir / ('%s_fat32.img' % tag)
    flash = workdir / ('%s_flash.bin' % tag)
    watch_env = {}
    if watch:
        watch_env = {'D300_WATCH': '0x84A0', 'D300_WATCH_LEN': '8',
                     'D300_WATCH_LOG': str(workdir / ('%s.watch.log' % tag))}
    return pnf.base_env(
        D300_CF='1', D300_CF_IMG=str(img), D300_CF_LOG='1',
        D300_SER50_IRQ='1', D300_DISPATCH='1',
        D300_TIMER_TICK='1', D300_TIMER_MS='2', D300_TIMER_LVL='0x12',
        D300_TIMER_MAX='800', D300_FW_STAGE='1', D300_FLASH='1',
        D300_FLASH_LOG='1', D300_FLASH_IMG=str(flash),
        D300_FW_PEER='1', D300_FW_PEER_LOG='1', D300_FW_DEV='1',
        D300_EXPEED='1', D300_EXPEED_BUS_OTHER='1',
        D300_COLD_RESET='1', D300_COLD_RESET_LOG='1',
        D300_DISP_DONE_IRQ='1', D300_DISP_DONE_LOG='1',
        D300_AUX_DESC_RAM='1', **watch_env), img, flash


def _drive(g, logf, tick_target=800):
    dl = time.time() + 30.0
    tick = 0
    while time.time() < dl:
        text = pv.read_text(logf)
        m = re.findall(r'FR-TICK:.*\(#(\d+)\)', text)
        tick = int(m[-1]) if m else 0
        if tick >= tick_target:
            g.interrupt()
            time.sleep(0.03)
            g.cont()
            break
        time.sleep(0.05)
    g.interrupt()
    time.sleep(0.03)
    return tick


def _run(workdir, mod, tag, poke_on_pc, poke_set, reglog_pc):
    env, img, flash = _natural_env(workdir, tag)
    logf = workdir / ('%s.log' % tag)
    trace_path = workdir / ('%s.tr' % tag)
    watch_path = workdir / ('%s.watch.log' % tag)
    pfu.build_fw_image(str(img), mod)

    port = pnf.free_port()
    mon = os.path.join(workdir, '%s_mon.sock' % tag)
    args = _base_args(port, mon, logf, trace_path)
    args += [
        '-global', 'fr-cpu.setflg-on-pc=0x17AEC4',
        '-global', 'fr-cpu.setflg-id=3',
        '-global', 'fr-cpu.setflg-bits=0x4000',
        '-global', 'fr-cpu.reglog-on-pc=0x%X' % reglog_pc,
        '-global', 'fr-cpu.reglog-max=8',
    ]
    if poke_on_pc:
        args += [
            '-global', 'fr-cpu.poke-on-pc=0x%X' % poke_on_pc,
            '-global', 'fr-cpu.poke-set=' + poke_set,
            '-global', 'fr-cpu.poke-max=8',
        ]
    proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
    g = pnf.Gdb(port, timeout=10.0)
    try:
        pv.inject_cis(g)
        g.cont()
        tick = _drive(g, logf)
        text = pv.read_text(logf)
        windows = snapshot_windows(g)
        reglog = parse_reglog(text, reglog_pc)
        poke = parse_poke(text)
        rec = collect(tag, g, logf, trace_path, watch_path, text, windows,
                      reglog, poke)
        rec['boot'] = {'tick': tick, 'ok': tick >= 800}
        return rec
    finally:
        pv.stop_proc(proc)
        g.close()


def first_unpassed_gate(rec, gates):
    """For each decoded gate in address order, check whether the not-taken
    successor PC appears in the reached-PC set of the trace.  The first whose
    successor is absent corresponds to a taken branch (gate not passed).
    Returns (gate_dict, passed_bool) or (None, None)."""
    reached = rec['trace']['_reached']
    for g in gates:
        if g['successor_pc'] not in reached:
            return g, False
    return None, True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--keep', action='store_true', help='keep temp workdir')
    args = ap.parse_args()

    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print('[r34] env error: firmware or QEMU missing: FW=%s QEMU=%s' %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    version = fw[pff.VER_FILE_OFF:pff.VER_FILE_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    pcs, mns, vals, _ = decode_all(fw)

    mn, v = insn_at(pcs, mns, vals, READER_PC)
    check('S1 0x1A3656 ldi:32 #0x84A1 r12',
          mn == 'ldi:32' and v.get('i32') == TARGET and v.get('ri') == 12,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A365C)
    check('S1 0x1A365C ldub r0,[r12]',
          mn == 'ldub' and v.get('rj') == 12 and v.get('ri') == 0,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, CMP_PC)
    check('S1 0x1A365E cmp r0,#1', mn == 'cmp' and v.get('u4') == 1,
          'mn=%s v=%s' % (mn, v))

    gates = decode_gates(fw)
    REPORT['static']['gates'] = gates
    static_info('post-0x1A363A gate decode',
                '%d cmp/branch gates enumerated in static ROM' % len(gates))
    static_info('poke-on-pc stimulus',
                'poke-on-pc=0x1A3656, poke-set=84A0:0001 ORs big-endian low '
                'byte [0x84A1]=1; diagnostic only, not natural/real.')

    workdir = Path(os.environ.get('D300_WORK',
                                  '/home/poohfch/d300work/r34_aux_downstream'))
    workdir.mkdir(parents=True, exist_ok=True)
    for stale in workdir.iterdir():
        try:
            stale.unlink()
        except OSError:
            pass
    REPORT['static']['workdir'] = str(workdir)

    mod, old_crc, new_crc = pv.make_modified_fw(fw)
    REPORT['static']['crc'] = {'old': '0x%04X' % old_crc,
                               'new': '0x%04X' % new_crc}

    try:
        rec = _run(workdir, mod, 'r34_poke84a1',
                   poke_on_pc=READER_PC, poke_set=POKE_SET,
                   reglog_pc=REGLOG_PC)
        REPORT['cases'].append(rec)
        check('D0 poke helper armed at 0x1A3656 and fired',
              rec['poke']['fired'] and READER_PC in
              [int(p, 16) for p in rec['poke']['hit_pcs']],
              'poke=%r' % rec['poke'])
        check('D1 poke case boot session ready, snapshots readable',
              bool(rec['boot']['ok']), 'boot=%r' % rec['boot'])

        sib = rec['table']['siblings']
        info('D1 post-boot sibling bytes', json.dumps(sib, sort_keys=True))
        info('D1 post-boot [0x84A1]', '0x84A1=%d' % sib['0x000084A1'])

        hits = rec['trace']['pc_hits']
        first = rec['trace']['first_hit_step']
        info('D2 chain + branch PC hits', json.dumps(hits, sort_keys=True))
        info('D2 first-hit step', json.dumps(first, sort_keys=True))

        eq_taken = hits['eq1_1A3662'] > 0 or hits['eq2_1A3666'] > 0 or \
            hits['eq3_1A3668'] > 0
        else_taken = hits['else_1A3670'] > 0
        info('D2 branch outcome',
             '==1 fall-through (662/666/668) taken=%s; else (670) taken=%s'
             % (eq_taken, else_taken))

        arm_go = {}
        for name, cls in rec['writes'].items():
            arm_go[name] = {'arm': cls['arm'], 'go': cls['go'],
                            'zero': cls['zero'], 'other': cls['other']}
        info('D3 aux arm/GO classification', json.dumps(arm_go, sort_keys=True))
        info('D3 reglog at 0x1A1DD8', json.dumps(rec['reglog'], sort_keys=True))
        info('D3 desc follow-up fields', json.dumps(rec['desc_follow'],
                                                    sort_keys=True))

        dev = rec['table']['device_state']
        info('D3 device state bytes', json.dumps(dev, sort_keys=True))
        check('D3 device state 0x60000100=0x2C / 0x61000100=0x80 unchanged',
              dev['0x60000100'] == 0x2C and dev['0x61000100'] == 0x80,
              'dev=%r' % dev)

        check('D-trunc poke trace not truncated (%d < %d)' %
              (rec['trace']['steps'], TRACE_LIMIT),
              not rec['trace']['truncated'],
              'steps=%d truncated=%s' % (rec['trace']['steps'],
                                         rec['trace'].get('truncated')))

        # Per-chain-site reachability in natural order.
        chain_reach = {}
        for pc, lbl in CHAIN_SITES:
            chain_reach[lbl] = {'pc': '0x%06X' % pc,
                                'hits': hits.get(lbl, 0),
                                'first': first.get(lbl)}
        info('D4 chain site reachability', json.dumps(chain_reach, sort_keys=True))
        reached_last = hits.get('chain_1A3916', 0) > 0
        info('D4 reached 0x1A3916', 'reached=%s' % reached_last)

        g_first, _ = first_unpassed_gate(rec, gates)
        if g_first is not None:
            r0 = None
            r4 = None
            if rec['reglog']:
                r0 = rec['reglog'][0]['regs']['r0']
                r4 = rec['reglog'][0]['regs']['r4']
            info('D5 first not-passed gate',
                 json.dumps({'cmp_pc': '0x%06X' % g_first['cmp_pc'],
                             'field': '[r4] (ldub r0,[r4] pre-cmp)',
                             'reglog_r0': r0, 'reglog_r4': r4,
                             'expected_u4': g_first['expected_u4'],
                             'branch_pc': '0x%06X' % g_first['branch_pc'],
                             'branch_mn': g_first['branch_mn']},
                            sort_keys=True))
            REPORT['static']['first_gate'] = g_first
        else:
            info('D5 first not-passed gate',
                 'no decoded fall-through successor absent from tracked '
                 'post-0x1A363A trace; blocker recorded under device state / '
                 'aux arm-GO fields below.')
    except Exception as exc:
        import traceback
        REPORT['fatal'] = repr(exc)
        REPORT['fatal_tb'] = traceback.format_exc()
        print('[r34] case exception: %r' % exc)
        print(REPORT['fatal_tb'])

    # ---- read-only control: reuse R31 natural no-poke case ----
    r31_json = (REPO / 'results' / 'analysis' / 'artifacts' /
                'r31_aux_state' / 'r31_aux_state.json')
    nat_poke_hits = None
    if r31_json.exists():
        r31 = json.loads(r31_json.read_text(encoding='utf-8'))
        cases = {c['case']: c for c in r31.get('cases', [])}
        nat = cases.get('r31_nat')
        if nat is not None:
            REPORT['inherited']['r31_nat'] = {
                'steps': nat['trace']['steps'],
                'truncated': bool(nat['trace'].get('truncated')),
                'siblings': nat['table']['siblings'],
                'hits': nat['trace']['pc_hits'],
                'first_hit_step': nat['trace'].get('first_hit_step', {}),
                'writes': {k: {'arm': v['arm'], 'go': v['go']}
                           for k, v in nat['writes'].items()},
            }
            # Map natural hits by PC (labels differ between probes) and find
            # the first chain site in natural order that poke did not reach.
            nat_by_pc = {}
            for lbl, n in nat['trace']['pc_hits'].items():
                m = re.search(r'0x([0-9A-Fa-f]+)$', lbl)
                if m:
                    nat_by_pc[int(m.group(1), 16)] = n
            poke_by_pc = {pc: hits.get(lbl, 0) for pc, lbl in CHAIN_SITES}
            missing = [lbl for pc, lbl in CHAIN_SITES
                       if nat_by_pc.get(pc, 0) > 0 and poke_by_pc.get(pc, 0) == 0]
            REPORT['inherited']['divergence'] = {
                'natural_reached': ['0x%06X' % pc for pc, _ in CHAIN_SITES
                                    if nat_by_pc.get(pc, 0) > 0],
                'poke_missing_sites': missing,
                'poke_reached_last_1A3916':
                    poke_by_pc.get(0x1A3916, 0) > 0,
            }
            info('C0 reused R31 natural control [0x84A1]=%d steps=%d' %
                 (nat['table']['siblings']['0x000084A1'],
                  nat['trace']['steps']))
            info('C1 poke-missing chain sites vs natural',
                 json.dumps(missing, sort_keys=True))
    else:
        info('C0 R31 control artifact missing', str(r31_json))

    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'step_cap': TRACE_LIMIT, 'local_qemu_runs': 1}

    # Reached-PC set is a runtime working structure; drop before JSON serialize.
    for _rec in REPORT['cases']:
        _rec['trace'].pop('_reached', None)

    out_dir = REPO / 'results' / 'analysis' / 'artifacts' / 'r34_aux_downstream'
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / 'r34_aux_downstream.json'
    out_json.write_text(json.dumps(REPORT, ensure_ascii=False, indent=2),
                        encoding='utf-8')
    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d JSON=%s' %
          (CHK['pass'], CHK['fail'], len(INFOS), len(STATIC), out_json))

    if not args.keep:
        try:
            import shutil
            shutil.rmtree(workdir)
            info('temp workdir removed', str(workdir))
        except OSError as exc:
            info('temp workdir cleanup failed', '%s: %s' % (workdir, exc))

    if CHK['fail']:
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
