#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r33_aux_84a1_cf.py -- Round 33-C (tag=aux_84a1_cf).

Single counterfactual diagnostic: poke-on-pc at the reader 0x1A3656, BEFORE the
natural ``ldub [0x84A1]`` reads it, force [0x84A1]=1, then observe whether the
0x1A3660 ``bne`` takes the ==1 fall-through (0x1A3662/666/668, desc+0xC/+0x10,
r0=1 -> desc+0x24) or the else path (0x1A3670, desc+0x8/+0x10, r0=0 ->
desc+0x24), and whether aux arm/GO writes appear.

This is a diagnostic stimulus only (poke-on-pc), NOT a natural boot / real-camera
result.  Static: data/B3000112.bin read-only.  Dynamic: natural recipe reused
from R31; the R31 natural case is reused read-only as the no-poke control.

Assertion policy: failing comparisons use check(); observations / hit counts /
snapshots use info(); static decode uses static_info.
Exit codes: 0=PASS, 1=FAIL, 2=environment error.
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
    print('[r33] env error: cannot import probe helpers: %s' % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
REPO = HERE.parent.parent
FW_BASE = 0x40000

# Branch / helper PCs under observation.
READER_PC = 0x1A3656
CMP_PC = 0x1A365E
BNE_PC = 0x1A3660
EQ1_PC = 0x1A3662
EQ2_PC = 0x1A3666
EQ3_PC = 0x1A3668
ELSE_PC = 0x1A3670
HELPER_PC = 0x1A36DA

TARGET = 0x84A1
# poke-set: even-aligned word at 0x84A0, big-endian low byte = [0x84A1].
# Mask 0x0001 ORs that byte only; 0x84A0 high byte and 0x84A2/0x84A3 are not
# touched by this 16-bit store.
POKE_SET = '84A0:0001'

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

BRANCH_TARGETS = {
    READER_PC: 'reader_1A3656', CMP_PC: 'cmp_1A365E', BNE_PC: 'bne_1A3660',
    EQ1_PC: 'eq1_1A3662', EQ2_PC: 'eq2_1A3666', EQ3_PC: 'eq3_1A3668',
    ELSE_PC: 'else_1A3670', HELPER_PC: 'helper_1A36DA',
}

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
    counts = {lbl: 0 for lbl in BRANCH_TARGETS.values()}
    first = {}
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
                lbl = BRANCH_TARGETS.get(pc)
                if lbl is None:
                    continue
                counts[lbl] += 1
                if lbl not in first:
                    first[lbl] = step
    return counts, first, total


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
    """Read desc+0x08/0x0C/0x10/0x24 for any reglog register sitting in a
    known RAM/desc window.  This is observational; the desc base register is
    pinned from the static decode in the report."""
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
    counts, first, total = parse_trace(trace_path)
    rec['trace'] = {'enabled': True, 'steps': total,
                    'truncated': total >= TRACE_LIMIT,
                    'pc_hits': counts, 'first_hit_step': first}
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--keep', action='store_true', help='keep temp workdir')
    args = ap.parse_args()

    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print('[r33] env error: firmware or QEMU missing: FW=%s QEMU=%s' %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    version = fw[pff.VER_FILE_OFF:pff.VER_FILE_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    pcs, mns, vals, _ = decode_all(fw)

    # ---- static decode of the 0x1A3656 branch ----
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

    region = []
    off = READER_PC - FW_BASE
    end = ELSE_PC + 0x10 - FW_BASE
    while off < end:
        r = TABLE.decode(fw, off)
        if r is None:
            off += 2
            continue
        mn, _bs, v, size, _w = r
        region.append({'pc': '0x%08X' % (FW_BASE + off), 'insn': mn, 'ops': v})
        off += size
    REPORT['static']['region'] = region
    static_info('0x1A363A branch decode',
                '0x1A3656 loads [0x84A1] addr into r12; 0x1A365C ldub r0; '
                '0x1A365E cmp r0,#1; 0x1A3660 bne:d. ==1 fall-through '
                '0x1A3662/666/668 (desc+0xC/+0x10, r0=1 -> desc+0x24); '
                '!=1 jumps 0x1A3670 (desc+0x8/+0x10, r0=0 -> desc+0x24).')
    static_info('poke-on-pc stimulus',
                'poke-on-pc=0x1A3656 fires before the ldi/ldub at the reader; '
                'poke-set=84A0:0001 ORs the big-endian low byte [0x84A1]=1, '
                'leaving 0x84A0/0x84A2/0x84A3 untouched. Diagnostic only.')

    workdir = Path(os.environ.get('D300_WORK',
                                  '/home/poohfch/d300work/r33_aux_84a1_cf'))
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
        # Single poke case: force [0x84A1]=1 at the reader PC.
        rec = _run(workdir, mod, 'r33_poke84a1',
                   poke_on_pc=READER_PC, poke_set=POKE_SET,
                   reglog_pc=EQ1_PC)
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
        info('D2 branch PC hits', json.dumps(hits, sort_keys=True))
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
        info('D3 reglog at eq1 entry', json.dumps(rec['reglog'], sort_keys=True))
        info('D3 desc follow-up fields', json.dumps(rec['desc_follow'],
                                                    sort_keys=True))

        check('D-trunc poke trace not truncated (%d < %d)' %
              (rec['trace']['steps'], TRACE_LIMIT),
              not rec['trace']['truncated'],
              'steps=%d truncated=%s' % (rec['trace']['steps'],
                                         rec['trace'].get('truncated')))
    except Exception as exc:
        import traceback
        REPORT['fatal'] = repr(exc)
        REPORT['fatal_tb'] = traceback.format_exc()
        print('[r33] case exception: %r' % exc)
        print(REPORT['fatal_tb'])

    # ---- read-only control: reuse R31 natural no-poke case ----
    r31_json = (REPO / 'results' / 'analysis' / 'artifacts' /
                'r31_aux_state' / 'r31_aux_state.json')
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
                'writes': {k: {'arm': v['arm'], 'go': v['go']}
                           for k, v in nat['writes'].items()},
            }
            info('C0 reused R31 natural control [0x84A1]=%d steps=%d' %
                 (nat['table']['siblings']['0x000084A1'],
                  nat['trace']['steps']))
    else:
        info('C0 R31 control artifact missing', str(r31_json))

    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'step_cap': TRACE_LIMIT, 'local_qemu_runs': 1}

    out_dir = REPO / 'results' / 'analysis' / 'artifacts' / 'r33_aux_84a1_cf'
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / 'r33_aux_84a1_cf.json'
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
