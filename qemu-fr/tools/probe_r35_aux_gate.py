#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r35_aux_gate.py -- Round 35-A (tag=aux_gate).

Single-question read-only forensics on the dispatcher guard that blocked the
R34-A poke case downstream chain:

  0x1A1B98  ldub  r0,[r10]
  0x1A1B9A  cmp   r0,#1
  0x1A1B9C  bne:d -> 0x1A1BAC   (r10 = r4 + 0x8400, per prologue decode)

R34-A proved: under the poke-on-pc recipe (poke 84A0:0001 @ reader 0x1A3656,
one case 11,029,506 steps, not truncated) this guard did NOT pass, so
0x1A3898 / 0x1A389E were not reached.  This probe answers, read-only:

  1. the absolute address of the guarded byte (r10 sampled at the reader);
  2. its value in the poke case and in the reused R31 natural control;
  3. the writer / set-1 condition: static store site + dynamic watch evidence.

Static: data/B3000112.bin read-only.  Dynamic: ONE poke-on-pc case; the R31
natural no-poke case is reused read-only as the control.  No C/H change, no
rebuild, no download, no git write, and the d300work fixtures / ctx_*.raw /
gate_*.log are not touched.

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
    print('[r35] env error: cannot import probe helpers: %s' % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
FW_BASE = 0x40000

# Guard reader / cmp / branch PCs under observation.
READER_PC = 0x1A1B98
CMP_PC = 0x1A1B9A
BNE_PC = 0x1A1B9C
TAKEN_PC = 0x1A1BAC
# Prologue that builds r10 (function frame entered at 0x1A1B0C).
PROLOGUE = [0x1A1B14, 0x1A1B1A, 0x1A1B1C, 0x1A1B1E]
# Downstream chain sites whose reachability distinguishes natural vs poke.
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

# Poke stimulus (same recipe as R34-A): poke 84A0:0001 @ 0x1A3656.
POKE_READER = 0x1A3656
POKE_SET = '84A0:0001'

# Watch range: the 0x8400 low-RAM descriptor/flag table rows (ch0 0x8400..,
# ch1 0x8450.., ch2 0x84A0..).  Length 0xC0 covers through 0x84BF.
WATCH_BASE = 0x8400
WATCH_LEN = 0xC0

TABLE_BASE = 0x8400
TABLE_STRIDE = 0x50
SIBLING_BYTES = [0x8442, 0x844C, 0x844F, 0x84A0, 0x84A1, 0x84A2, 0x84A3,
                 0x84A4, 0x84AC, 0x84B4, 0x84BC]
DEVICE_STATE = [0x60000100, 0x61000100]

TRACE_LIMIT = 15_000_000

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
STORE_MN = ('st', 'sth', 'stb', 'bandl', 'borl', 'bandh', 'borh',
            'bandl', 'beorl', 'eorl')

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


def parse_watch(path):
    recs, diff = [], 0
    if not path or not os.path.exists(path):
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


DUMP_HEAD = re.compile(r'FR: 转储 0x([0-9A-Fa-f]+) \+(\d+)（pc=0x([0-9A-Fa-f]+)')
DUMP_ROW = re.compile(r'\+([0-9A-Fa-f]{3})\s+((?:[0-9A-Fa-f]{2}\s*)+)')


def parse_dumpmem(text):
    """Reassemble a one-shot dumpmem-on-pc dump: header + 16-byte rows."""
    head = None
    rows = {}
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
    counts = {lbl: 0 for _pc, lbl in CHAIN_SITES}
    first = {}
    total = 0
    reached = set()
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


def snapshot_table(g, guard_addr):
    out = {'desc_words': {}, 'siblings': {}, 'guard_window': {}}
    for ch in range(2):
        addr = TABLE_BASE + ch * TABLE_STRIDE
        out['desc_words']['ch%d' % ch] = {
            'addr': '0x%08X' % addr,
            'desc': '0x%08X' % struct.unpack('>I', g.read(addr, 4))[0]}
    for addr in SIBLING_BYTES:
        out['siblings']['0x%08X' % addr] = g.read(addr, 1)[0]
    lo = (guard_addr - 0x10) & 0xFFFFFFFF
    win = {}
    for i in range(0, 0x21):
        a = (lo + i) & 0xFFFFFFFF
        win['0x%08X' % a] = g.read(a, 1)[0]
    out['guard_window'] = win
    return out


def static_table_stores(fw):
    """Enumerate B-segment stores that target a register holding an immediate
    in the 0x8400..0x84BF table.  For each immediate loader, walk forward to
    the next store using that register; record loader PC / store PC / insn."""
    pcs, mns, vals, _ = decode_all(fw)
    by_pc = {pc: (mns[i], vals[i]) for i, pc in enumerate(pcs)}
    loaders, writers = [], []
    for i, pc in enumerate(pcs):
        mn, v = mns[i], vals[i]
        imm = v.get('i32', v.get('i20', v.get('i8')))
        if mn in ('ldi:32', 'ldi:20', 'ldi:8') and isinstance(imm, int) \
                and WATCH_BASE <= imm <= WATCH_BASE + WATCH_LEN - 1:
            loaders.append({'pc': pc, 'insn': mn, 'imm': '0x%X' % imm,
                            'reg': v.get('ri')})
    for ld in loaders:
        reg = ld['reg']
        k = pcs.index(ld['pc'])
        span = 0
        while k + span < len(pcs) and span < 48:
            p = pcs[k + span]
            mn, v = by_pc[p]
            if span > 0 and mn in ('ret', 'ret:d', 'reti'):
                break
            if mn in STORE_MN and v.get('rj') == reg:
                writers.append({'loader_pc': '0x%06X' % ld['pc'],
                                'loader_imm': ld['imm'],
                                'store_pc': '0x%06X' % p, 'store': mn,
                                'addr_reg': reg, 'data_reg': v.get('ri')})
            span += 1
    return loaders, writers


def function_writers(fw):
    """Decode guard frame 0x1A1B0C..0x1A1BEA; list every store (addr reg,
    data reg) and every call/branch target loaded into r12, which are the
    upstream helpers that can set the guarded byte to 1."""
    lo, hi = 0x1A1B0C - FW_BASE, 0x1A1BEA - FW_BASE
    stores, calls = [], []
    off = lo
    while off < hi:
        r = TABLE.decode(fw, off)
        if r is None:
            off += 2
            continue
        mn, _b, v, size, _w = r
        pc = FW_BASE + off
        if mn in STORE_MN:
            stores.append({'pc': '0x%06X' % pc, 'store': mn,
                           'addr_reg': v.get('rj'), 'data_reg': v.get('ri')})
        if mn in ('call', 'call:d') and v.get('ri') == 12:
            calls.append({'pc': '0x%06X' % pc, 'target_reg': 12,
                          'target': '0x%06X' % (v.get('rs1') or 0)})
        off += size
    # r12 targets are set by the preceding ldi:32 r12,<imm>; pair them.
    last_ldi12 = None
    off = lo
    while off < hi:
        r = TABLE.decode(fw, off)
        if r is None:
            off += 2
            continue
        mn, _b, v, size, _w = r
        pc = FW_BASE + off
        if mn == 'ldi:32' and v.get('ri') == 12:
            last_ldi12 = v.get('i32')
        elif mn in ('call', 'call:d') and v.get('ri') == 12 and last_ldi12:
            for c in calls:
                if c['pc'] == '0x%06X' % pc:
                    c['target'] = '0x%06X' % last_ldi12
        off += size
    return stores, calls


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
    """Natural recipe (watch OFF on purpose).  The d300.watch MMIO region
    shadows the low descriptor/flag SDRAM bytes it covers; enabling it over
    0x8400..0x84BF returns zero shadow and the guest aborts early (~200k
    steps, same as R31 watchb).  The guard byte lives in that low RAM, so a
    passive watch over it would corrupt the very state we sample.  Writer
    evidence therefore comes from static store sites + inherited R31 records.
    """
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


def _run(workdir, mod, tag, reglog_pc):
    env, img, flash = _natural_env(workdir, tag)
    logf = workdir / ('%s.log' % tag)
    trace_path = workdir / ('%s.tr' % tag)
    watch_path = None  # watch disabled (shadows low RAM; see _natural_env)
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
        reglog = parse_reglog(text, reglog_pc)
        poke = parse_poke(text)
        dump = parse_dumpmem(text)
        wrecs, wdiff = parse_watch(watch_path)
        counts, first, total, reached = parse_trace(trace_path)
        guard_addr = None
        guard_regs = None
        if reglog:
            r = reglog[0]['regs']
            # Reader 0x1A1B98 decodes to ldr13ub r0,[r13+r10] (opcode 0x02A0,
            # base r13, index rj=r10); effective address = r13 + r10.
            guard_addr = (r['r13'] + r['r10']) & 0xFFFFFFFF
            guard_regs = {'r4': r['r4'], 'r9': r['r9'], 'r8': r['r8'],
                          'r10': r['r10'], 'r13': r['r13']}
        rec = {'case': tag,
               'reglog': reglog, 'poke': poke,
               'guard_regs': guard_regs, 'dumpmem': dump,
               'watch': {'records': wrecs[:64], 'record_count': len(wrecs),
                         'diff_write_count': wdiff},
               'trace': {'steps': total, 'truncated': total >= TRACE_LIMIT,
                         'pc_hits': counts, 'first_hit_step': first,
                         '_reached': sorted(reached)}}
        if guard_addr is not None:
            rec['guard_addr'] = '0x%08X' % guard_addr
            rec['table'] = snapshot_table(g, guard_addr)
            rec['guard_byte'] = g.read(guard_addr, 1)[0]
            if dump and dump.get('blob_hex'):
                off = guard_addr - WATCH_BASE
                blob = bytes.fromhex(dump['blob_hex'])
                if 0 <= off < len(blob):
                    rec['guard_byte_at_reader'] = blob[off]
                rec['reader_table_hex'] = dump['blob_hex']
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
        print('[r35] env error: firmware or QEMU missing: FW=%s QEMU=%s' %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    version = fw[pff.VER_FILE_OFF:pff.VER_FILE_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    pcs, mns, vals, _ = decode_all(fw)

    # ---- static decode of the guard reader / cmp / branch ----
    mn, v = insn_at(pcs, mns, vals, READER_PC)
    check('S1 0x1A1B98 ldub r0,[r10]',
          mn == 'ldub' and v.get('rj') == 10 and v.get('ri') == 0,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, CMP_PC)
    check('S1 0x1A1B9A cmp r0,#1', mn == 'cmp' and v.get('u4') == 1,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, BNE_PC)
    static_info('S1 0x1A1B9C bne:d rel9=%d -> 0x1A1BAC' % (v.get('rel9') or 0),
                 'mn=%s v=%s (R34 静态译码目标 0x1A1BAC)' % (mn, v))

    # Prologue: r10 = 0x8400 + r4 (MDL-derived), built in frame 0x1A1B0C.
    prologue = []
    for pc in PROLOGUE:
        mn, v = insn_at(pcs, mns, vals, pc)
        prologue.append({'pc': '0x%06X' % pc, 'insn': mn, 'ops': v})
    REPORT['static']['prologue'] = prologue
    static_info('prologue r10 construction',
                '0x1A1B14 ldi:32 r10=0x8400; 0x1A1B1A mov r4,MDL; '
                '0x1A1B1C add r10,r4; 0x1A1B1E mov r4,r9.  Guarded byte '
                'address = r10 = 0x8400 + MDL(orig_r4*0x50) sampled at reader.')

    loaders, writers = static_table_stores(fw)
    REPORT['static']['table_loaders'] = [
        {'pc': '0x%06X' % x['pc'], 'insn': x['insn'], 'imm': x['imm'],
         'reg': x['reg']} for x in loaders]
    REPORT['static']['table_stores'] = writers
    fn_stores, fn_calls = function_writers(fw)
    REPORT['static']['function_stores'] = fn_stores
    REPORT['static']['function_calls'] = fn_calls
    static_info('0x8400 table store sites',
                'statically enumerated %d immediate loaders and %d stores into '
                'the 0x8400..0x84BF table rows; guard frame itself holds '
                '%d stores and %d call helpers.' %
                (len(loaders), len(writers), len(fn_stores), len(fn_calls)))

    workdir = Path(os.environ.get('D300_WORK',
                                  '/home/poohfch/d300work/r35_aux_gate'))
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
        rec = _run(workdir, mod, 'r35_poke_gate', reglog_pc=READER_PC)
        REPORT['cases'].append(rec)
        check('D0 poke helper armed at 0x1A3656 and fired',
              rec['poke']['fired'] and POKE_READER in
              [int(p, 16) for p in rec['poke']['hit_pcs']],
              'poke=%r' % rec['poke'])
        check('D1 poke case boot session ready, snapshots readable',
              bool(rec['boot']['ok']), 'boot=%r' % rec['boot'])

        info('D1 reglog at guard reader 0x1A1B98',
             json.dumps(rec['reglog'], sort_keys=True))
        if 'guard_addr' in rec:
            info('D1 guarded byte absolute address',
                 '%s = r13(0x%08X) + r10(0x%X); reader-time byte=0x%02X, '
                 'post-boot byte=0x%02X' %
                 (rec['guard_addr'], rec['guard_regs']['r13'],
                  rec['guard_regs']['r10'],
                  rec.get('guard_byte_at_reader', rec['guard_byte']),
                  rec['guard_byte']))
            info('D1 reader-time table 0x8400 dump',
                 json.dumps(rec.get('reader_table_hex', '')))
            info('D1 guard window bytes',
                 json.dumps(rec['table']['guard_window'], sort_keys=True))
            info('D1 post-boot sibling bytes',
                 json.dumps(rec['table']['siblings'], sort_keys=True))

            addr = rec['guard_addr']
            gwriters = [w for w in rec['watch']['records'] if w['addr'] == addr]
            rec['guard_writers'] = gwriters
            info('D1 watch writes to guarded byte %s' % addr,
                 json.dumps(gwriters, sort_keys=True))
            info('D1 chain PC reachability',
                 json.dumps(rec['trace']['pc_hits'], sort_keys=True))
            check('D-trunc poke trace not truncated (%d < %d)' %
                  (rec['trace']['steps'], TRACE_LIMIT),
                  not rec['trace']['truncated'],
                  'steps=%d truncated=%s' % (rec['trace']['steps'],
                                             rec['trace'].get('truncated')))
        else:
            info('D1 reglog empty', 'no reglog hit at 0x1A1B98; guard address '
                 'not sampled this run.')
    except Exception as exc:
        import traceback
        REPORT['fatal'] = repr(exc)
        REPORT['fatal_tb'] = traceback.format_exc()
        print('[r35] case exception: %r' % exc)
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
                'hits': nat['trace']['pc_hits']}
            nat_guard = None
            if REPORT['cases'] and 'guard_addr' in REPORT['cases'][0]:
                gaddr = REPORT['cases'][0]['guard_addr']
                nat_guard = nat['table']['siblings'].get(gaddr)
            REPORT['inherited']['natural_guard_byte'] = nat_guard
            info('C0 reused R31 natural control steps=%d' % nat['trace']['steps'],
                 'guard byte %s = %s' %
                 (REPORT['cases'][0].get('guard_addr') if REPORT['cases'] else '?',
                  nat_guard))
    else:
        info('C0 R31 control artifact missing', str(r31_json))

    # Drop runtime-only reached set before serialize.
    for _rec in REPORT['cases']:
        _rec['trace'].pop('_reached', None)

    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'step_cap': TRACE_LIMIT, 'local_qemu_runs': 1}

    out_dir = REPO / 'results' / 'analysis' / 'artifacts' / 'r35_aux_gate'
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / 'r35_aux_gate.json'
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
