#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r36_aux_guard.py -- Round 36-A (tag=aux_guard).

Single-question read-only forensics on the dispatcher guard reader:

  0x1A1B98  ldub r0,[r10]   (bs=0x200 -> effective addr = r13 + r10, per fr_emu)
  0x1A1B9A  cmp   r0,#1
  0x1A1B9C  bne:d -> 0x1A1BAC

R35-A could not close the guarded byte address from the register side: the
reglog register snapshot was left to a "slot misalignment" and the candidate
0x84A1 was only inferred from the poke stimulus + reader table dump + chain
behaviour.  This round first audits the reglog line format against the QEMU
helper (target/fr/helper.c fr_reglog):

  line: FR: REG pc=<g1> ps=<g2> r0=<g3> r1=<g4> ... r15=<g18>

R35's parse_reglog assigned rK <- group(2+K), i.e. r0 <- ps and every GPR
shifted one slot left (the true r15 was never read).  This probe fixes the
probe-side parser: ps <- g2, rK <- g(3+K).  The QEMU emit order itself is
correct (not a QEMU output-order problem).

Dynamic: ONE poke-on-pc case (poke 84A0:0001 @ 0x1A3656), <=15M steps.  The
R31 natural no-poke case is reused read-only as the control.  Read-only: no
C/H change, no rebuild, no download, no git write; d300work fixtures /
ctx_*.raw / gate_*.log are untouched.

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
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / 'emu'))

try:
    import probe_ac50_vec25 as pv
    import probe_fw_update as pfu
    import probe_fw_update_full as pff
    import probe_natural_fat32 as pnf
    from fr_emu import TABLE
except Exception as exc:
    print('[r36] env error: cannot import probe helpers: %s' % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
FW_BASE = 0x40000

READER_PC = 0x1A1B98
CMP_PC = 0x1A1B9A
BNE_PC = 0x1A1B9C
PROLOGUE = [0x1A1B14, 0x1A1B1A, 0x1A1B1C, 0x1A1B1E]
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

POKE_READER = 0x1A3656
POKE_SET = '84A0:0001'

WATCH_BASE = 0x8400
WATCH_LEN = 0xC0
TABLE_BASE = 0x8400
TABLE_STRIDE = 0x50
CANDIDATE_ADDR = 0x84A1
SIBLING_BYTES = [0x8442, 0x844C, 0x844F, 0x84A0, 0x84A1, 0x84A2, 0x84A3,
                 0x84A4, 0x84AC, 0x84B4, 0x84BC]

TRACE_LIMIT = 15_000_000

REGLOG_PAT = re.compile(
    r'FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)'
    r' r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+)'
    r' r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+)'
    r' r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+)'
    r' r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+)'
    r' r12=0x([0-9A-Fa-f]+) r13=0x([0-9A-Fa-f]+) r14=0x([0-9A-Fa-f]+)'
    r' r15=0x([0-9A-Fa-f]+)')
POKE_PAT = re.compile(r'FR: poke(?:-set)?.*pc=0x([0-9A-Fa-f]+)')
DUMP_HEAD = re.compile(r'FR: 转储 0x([0-9A-Fa-f]+) \+(\d+)（pc=0x([0-9A-Fa-f]+)')
DUMP_ROW = re.compile(r'\+([0-9A-Fa-f]{3})\s+((?:[0-9A-Fa-f]{2}\s*)+)')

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
    pcs, mns, vals = [], [], []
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
        off += size
    return pcs, mns, vals


def insn_at(pcs, mns, vals, pc):
    i = pcs.index(pc)
    return mns[i], vals[i]


def parse_reglog(text, pc):
    """Fixed parser: ps <- g2, rK <- g(3+K).  R35 used g(2+K) and shifted."""
    out, raw = [], []
    for m in REGLOG_PAT.finditer(text):
        if int(m.group(1), 16) != pc:
            continue
        raw.append(m.group(0))
        regs = {'ps': int(m.group(2), 16)}
        for idx in range(16):
            regs['r%d' % idx] = int(m.group(3 + idx), 16)
        out.append(regs)
    return out, raw


def parse_dumpmem(text):
    head, rows = None, {}
    for ln in text.splitlines():
        mh = DUMP_HEAD.search(ln)
        if mh:
            head = {'addr': '0x%08X' % int(mh.group(1), 16),
                    'len': int(mh.group(2)),
                    'pc': '0x%08X' % int(mh.group(3), 16)}
            continue
        mr = DUMP_ROW.search(ln)
        if mr:
            off = int(mr.group(1), 16)
            bs = [b for b in mr.group(2).split() if b]
            for j, b in enumerate(bs):
                rows[off + j] = int(b, 16)
    if not head:
        return None
    blob = bytes(rows.get(i, 0) for i in range(head['len']))
    head['blob_hex'] = blob.hex()
    return head


def parse_poke(text):
    lines = [ln.strip() for ln in text.splitlines() if 'poke' in ln.lower()]
    pcs = [int(m.group(1), 16) for ln in lines
           for m in [POKE_PAT.search(ln)] if m]
    return {'raw': lines[-8:], 'hit_pcs': ['0x%08X' % p for p in pcs],
            'fired': len(pcs) > 0}


def parse_trace(path):
    counts, first, total, reached = {lbl: 0 for _pc, lbl in CHAIN_SITES}, {}, 0, set()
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
                lbl = dict(CHAIN_SITES).get(pc)
                if lbl is None:
                    continue
                counts[lbl] += 1
                if lbl not in first:
                    first[lbl] = step
    return counts, first, total, reached


def dump_blob_byte(blob_hex, addr):
    if not blob_hex:
        return None
    blob = bytes.fromhex(blob_hex)
    off = addr - WATCH_BASE
    if 0 <= off < len(blob):
        return blob[off]
    return None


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


def _natural_env(workdir, tag):
    img = workdir / ('%s_fat32.img' % tag)
    flash = workdir / ('%s_flash.bin' % tag)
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
        D300_AUX_DESC_RAM='1'), img, flash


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


def _run(workdir, mod, tag):
    env, img, flash = _natural_env(workdir, tag)
    logf = workdir / ('%s.log' % tag)
    trace_path = workdir / ('%s.tr' % tag)
    pfu.build_fw_image(str(img), mod)

    port = pnf.free_port()
    mon = os.path.join(workdir, '%s_mon.sock' % tag)
    args = _base_args(port, mon, logf, trace_path)
    args += [
        '-global', 'fr-cpu.setflg-on-pc=0x17AEC4',
        '-global', 'fr-cpu.setflg-id=3',
        '-global', 'fr-cpu.setflg-bits=0x4000',
        '-global', 'fr-cpu.reglog-on-pc=0x%X' % READER_PC,
        '-global', 'fr-cpu.reglog-max=8',
        '-global', 'fr-cpu.dumpmem-on-pc=0x%X' % READER_PC,
        '-global', 'fr-cpu.dumpmem-addr=0x%X' % WATCH_BASE,
        '-global', 'fr-cpu.dumpmem-len=%d' % WATCH_LEN,
        '-global', 'fr-cpu.poke-on-pc=0x%X' % POKE_READER,
        '-global', 'fr-cpu.poke-set=' + POKE_SET,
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
        reglog, reglog_raw = parse_reglog(text, READER_PC)
        poke = parse_poke(text)
        dump = parse_dumpmem(text)
        counts, first, total, reached = parse_trace(trace_path)

        guard_addr = None
        guard_regs = None
        if reglog:
            r = reglog[0]
            # reader bs=0x200: effective address = r13 + r10 (fr_emu ldst r13 form).
            guard_addr = (r['r13'] + r['r10']) & 0xFFFFFFFF
            guard_regs = {'ps': r['ps'], 'r4': r['r4'], 'r9': r['r9'],
                          'r8': r['r8'], 'r10': r['r10'], 'r13': r['r13'],
                          'r3': r['r3']}

        # Reader-time siblings from the dumpmem blob; post-boot from live RAM.
        reader_sib, post_sib = {}, {}
        blob_hex = dump['blob_hex'] if dump else ''
        for a in SIBLING_BYTES:
            reader_sib['0x%08X' % a] = dump_blob_byte(blob_hex, a)
            post_sib['0x%08X' % a] = g.read(a, 1)[0]

        rec = {'case': tag, 'reglog': reglog, 'reglog_raw': reglog_raw,
               'poke': poke, 'guard_regs': guard_regs, 'dumpmem': dump,
               'reader_siblings': reader_sib, 'post_siblings': post_sib,
               'trace': {'steps': total, 'truncated': total >= TRACE_LIMIT,
                         'pc_hits': counts, 'first_hit_step': first,
                         '_reached': sorted(reached)}}
        if guard_addr is not None:
            rec['guard_addr'] = '0x%08X' % guard_addr
            rec['guard_byte_reader'] = dump_blob_byte(blob_hex, guard_addr)
            rec['guard_byte_post'] = g.read(guard_addr, 1)[0]
            rec['candidate_addr'] = '0x%08X' % CANDIDATE_ADDR
            rec['candidate_reader'] = dump_blob_byte(blob_hex, CANDIDATE_ADDR)
            rec['candidate_post'] = post_sib['0x%08X' % CANDIDATE_ADDR]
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
        print('[r36] env error: firmware or QEMU missing: FW=%s QEMU=%s' %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    version = fw[pff.VER_FILE_OFF:pff.VER_FILE_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    pcs, mns, vals = decode_all(fw)

    mn, v = insn_at(pcs, mns, vals, READER_PC)
    check('S1 0x1A1B98 ldub r0,[r10] (rj=10, ri=0)',
          mn == 'ldub' and v.get('rj') == 10 and v.get('ri') == 0,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, CMP_PC)
    check('S1 0x1A1B9A cmp r0,#1', mn == 'cmp' and v.get('u4') == 1,
          'mn=%s v=%s' % (mn, v))
    mn_b, v_b = insn_at(pcs, mns, vals, BNE_PC)
    static_info('S1 0x1A1B9C bne:d rel9=%d -> 0x1A1BAC' % (v_b.get('rel9') or 0),
                'mn=%s v=%s' % (mn_b, v_b))
    _r = TABLE.decode(fw, READER_PC - FW_BASE)
    static_info('reader addressing form bs=0x%03X' % _r[1],
                'bs=0x200 is the r13 ldst form: effective addr = r13 + r10 '
                '(fr_emu ld/lduh/ldub r13 group); rj=10 is the index.')

    prologue = []
    for pc in PROLOGUE:
        mn, v = insn_at(pcs, mns, vals, pc)
        prologue.append({'pc': '0x%06X' % pc, 'insn': mn, 'ops': v})
    REPORT['static']['prologue'] = prologue
    static_info('prologue r10 construction',
                '0x1A1B14 ldi:32 r10=0x8400; 0x1A1B1A mov r4,MDL(rs1=5); '
                '0x1A1B1C add r10,r4; 0x1A1B1E mov r4,r9.  Reader bs=0x200 '
                'addresses r13+r10; guarded byte = that effective address.')

    workdir = Path(os.environ.get('D300_WORK',
                                  '/home/poohfch/d300work/r36_aux_guard'))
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
        rec = _run(workdir, mod, 'r36_poke_guard')
        REPORT['cases'].append(rec)
        check('D0 poke helper armed at 0x1A3656 and fired',
              rec['poke']['fired'] and POKE_READER in
              [int(p, 16) for p in rec['poke']['hit_pcs']],
              'poke=%r' % rec['poke'])
        check('D1 poke case boot session ready, snapshots readable',
              bool(rec['boot']['ok']), 'boot=%r' % rec['boot'])
        check('D2 reglog captured at reader 0x1A1B98',
              len(rec['reglog']) > 0, 'reglog_entries=%d' % len(rec['reglog']))

        info('D2 corrected reglog (fixed parser) at guard reader',
             json.dumps(rec['reglog'], sort_keys=True))
        if 'guard_addr' in rec:
            _ga = int(rec['guard_addr'], 16)
            check('D3 guarded byte address in 0x8400..0x84BF table',
                  WATCH_BASE <= _ga < WATCH_BASE + WATCH_LEN,
                  rec['guard_addr'])
            info('D3 guarded byte absolute address = r13 + r10',
                 '%s = r13(0x%08X) + r10(0x%08X); reader byte=0x%02X, '
                 'post-boot byte=0x%02X' %
                 (rec['guard_addr'], rec['guard_regs']['r13'],
                  rec['guard_regs']['r10'],
                  rec.get('guard_byte_reader') or 0, rec['guard_byte_post']))
            info('D3 candidate 0x84A1 reader/post',
                 'reader=0x%02X post=0x%02X' %
                 (rec['candidate_reader'] or 0, rec['candidate_post']))
            info('D3 reader-time table 0x8400 dump',
                 json.dumps(rec.get('dumpmem', {}).get('blob_hex', '')))
            info('D3 reader-time siblings',
                 json.dumps(rec['reader_siblings'], sort_keys=True))
            info('D3 post-boot siblings',
                 json.dumps(rec['post_siblings'], sort_keys=True))
            info('D3 chain PC reachability',
                 json.dumps(rec['trace']['pc_hits'], sort_keys=True))
            check('D-trunc poke trace not truncated (%d < %d)' %
                  (rec['trace']['steps'], TRACE_LIMIT),
                  not rec['trace']['truncated'],
                  'steps=%d truncated=%s' % (rec['trace']['steps'],
                                             rec['trace'].get('truncated')))
        else:
            info('D2 reglog empty', 'no reglog hit at 0x1A1B98; address not sampled.')
    except Exception as exc:
        import traceback
        REPORT['fatal'] = repr(exc)
        REPORT['fatal_tb'] = traceback.format_exc()
        print('[r36] case exception: %r' % exc)
        print(REPORT['fatal_tb'])

    # ---- read-only control: reuse R31 natural no-poke case ----
    r31_json = (REPO / 'results' / 'analysis' / 'artifacts' /
                'r31_aux_state' / 'r31_aux_state.json')
    if r31_json.exists():
        r31 = json.loads(r31_json.read_text(encoding='utf-8'))
        cases = {c['case']: c for c in r31.get('cases', [])}
        nat = cases.get('r31_nat')
        if nat is not None:
            nat_sib = nat['table']['siblings']
            REPORT['inherited']['r31_nat'] = {
                'steps': nat['trace']['steps'],
                'truncated': bool(nat['trace'].get('truncated')),
                'siblings': nat_sib,
                'hits': nat['trace']['pc_hits']}
            # Normalise R31 sibling keys (0x000084A1 -> 0x84A1) for compare.
            norm = {'0x%08X' % int(k, 16): v for k, v in nat_sib.items()}
            REPORT['inherited']['natural_siblings_norm'] = norm
            info('C0 reused R31 natural control steps=%d' % nat['trace']['steps'],
                 'siblings=%s' % json.dumps(norm, sort_keys=True))
    else:
        info('C0 R31 control artifact missing', str(r31_json))

    for _rec in REPORT['cases']:
        _rec['trace'].pop('_reached', None)

    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'step_cap': TRACE_LIMIT, 'local_qemu_runs': 1}

    out_dir = REPO / 'results' / 'analysis' / 'artifacts' / 'r36_aux_guard'
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / 'r36_aux_guard.json'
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
