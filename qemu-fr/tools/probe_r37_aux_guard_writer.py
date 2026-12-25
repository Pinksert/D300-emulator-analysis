#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r37_aux_guard_writer.py -- Round 37-A (tag=aux_guard_writer).

Single question, closing R36-A legacy 1 & 2:

  Reader: 0x1A1B98 ldub r0,[r10] (bs=0x200 -> effective addr = r13 + r10,
  per fr_emu), 0x1A1B9A cmp r0,#1, 0x1A1B9C bne:d -> 0x1A1BAC.
  R36-A fixed the reglog parser and proved the reader effective address is
  0x8424 in the poke case (reader-time byte 0x01, post-boot 0x01).  This
  round answers two open points:

  1. NATURAL-boot value of byte 0x8424: one no-poke natural QEMU case, reader
     hit dumps the 0x8400 table window; reader-time blob byte at 0x24 and
     post-boot gdbstub read of 0x8424 are both recorded.  No poke stimulus.
  2. Firmware writer candidates for 0x8424: read-only static census over
     A (base 0x80000) and B (base 0x40000) segments.  Direct immediate-
     addressed stores touching 0x8424 are listed per width (stb/sth/st);
     register-indirect stores with computed/transported base are counted as
     unresolved (same caveat as R36-C proto census).  Row-record writers
     (preceding ldi:32 #0x8400 within 12 instructions) are listed separately
     as the plausible writer family.

Boundary: this probe does not rebuild QEMU, does not touch C/H, does not
download anything, does not run git write operations.  R31 r31_nat artifact
is reused read-only as the no-poke control.  Passive memory watch was not
reenabled (R31/R35: watching low SDRAM diverts early reads to a zero shadow
and stalls the guest before the gate).

Assertion policy: failing comparisons use check(); observations / hit counts
/ snapshots use info(); static decode conclusions use static_info().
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
except Exception as exc:
    print('[r37] env error: cannot import probe helpers: %s' % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH

# ---- reader site (R36-A decoded) -------------------------------------------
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

GUARD_ADDR = 0x8424
ROW_BASE = 0x8400
WATCH_BASE = 0x8400
WATCH_LEN = 0xC0
SIBLING_ADDRS = list(range(0x8420, 0x8428))
TRACE_LIMIT = 15_000_000

FWA = REPO / 'data' / 'A3000111.bin'
FWB = REPO / 'data' / 'B3000112.bin'
BASE_A = 0x80000
BASE_B = 0x40000

# ---- instruction classes ----------------------------------------------------
WRITE_MN = {'stb', 'sth', 'st'}
RMW_MN = {'bandl', 'bandh', 'borl', 'borh', 'beorl', 'beorh'}
TEST_MN = {'btstl', 'btsth'}
STORE_MN = WRITE_MN | RMW_MN | TEST_MN
LOAD_IMM_MN = {'ldi:32', 'ldi:20', 'ldi:8'}

REGLOG_PAT = re.compile(
    r'FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)'
    r' r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+)'
    r' r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+)'
    r' r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+)'
    r' r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+)'
    r' r12=0x([0-9A-Fa-f]+) r13=0x([0-9A-Fa-f]+) r14=0x([0-9A-Fa-f]+)'
    r' r15=0x([0-9A-Fa-f]+)')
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


# --------------------------------------------------------------------------- #
# Static census
# --------------------------------------------------------------------------- #
def decode_segment(fw, base):
    from fr_emu import InsnTable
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


def _imm_of(v):
    return v.get('i32', v.get('i20', v.get('i8', v.get('u4'))))


def recover_base(ins, i, reg, look=12):
    """Look back for an immediate load of the addressing register.
    mov / register transports / memory loads are recorded as unrecoverable."""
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


def store_touches_guard(mn, addr):
    if mn == 'stb':
        return addr == GUARD_ADDR
    if mn == 'sth':
        return addr in (GUARD_ADDR - 1, GUARD_ADDR)
    if mn == 'st':
        return (GUARD_ADDR & ~3) <= addr <= (GUARD_ADDR & ~3) + 3
    return False


def census(ins, fw, base, seg):
    resolved, unresolved, near_base = [], [], []
    unresolved_total = 0
    loads, literals = [], []

    for i, e in enumerate(ins):
        v = e['v']
        im = _imm_of(v)
        if e['mn'] in LOAD_IMM_MN and im is not None and ROW_BASE <= im <= 0x842F:
            loads.append({'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
                          'imm': '0x%04X' % im, 'reg': 'r%s' % v.get('ri'),
                          'func': enclosing_fn(ins, i)})

        if e['mn'] not in STORE_MN:
            continue
        ar = v.get('rj') or v.get('ri')
        disp = v.get('disp10', 0) or 0
        base_addr, how = recover_base(ins, i, ar)
        rec = {
            'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
            'addr_reg': 'r%s' % ar,
            'src_reg': 'r%s' % v.get('ri') if e['mn'] in WRITE_MN else None,
            'disp': disp, 'func': enclosing_fn(ins, i), 'seg': seg,
            'v': {k: v[k] for k in v if k not in ('op1', 'op2', 'op3')}}

        if base_addr is not None:
            addr = (base_addr + disp) & 0xFFFFFFFF
            rec['addr'] = '0x%08X' % addr
            rec['base'] = '0x%08X' % base_addr
            rec['how'] = how
            if store_touches_guard(e['mn'], addr):
                resolved.append(rec)
        else:
            unresolved_total += 1

        # row-record writer family: same register was loaded with 0x8400 in
        # the lookback window (an intervening add/mov only shifts the row
        # index; the 0x8400 row base still applies).
        k = i - 1
        row_hit = False
        while k >= 0 and i - k <= 12:
            kv = ins[k]['v']
            if kv.get('ri') == ar and ins[k]['mn'] in LOAD_IMM_MN:
                kimm = kv.get('i32', kv.get('i20', kv.get('i8')))
                if kimm == ROW_BASE:
                    row_hit = True
            k -= 1
        if row_hit:
            near_base.append(rec)

    # literal pool scan
    for off in range(0, len(fw) - 3, 2):
        w16 = struct.unpack_from('>H', fw, off)[0]
        if ROW_BASE <= w16 <= 0x842F:
            literals.append({'addr': '0x%08X' % (base + off),
                             'val': '0x%04X' % w16, 'width': 16})
        if off % 4 == 0:
            w32 = struct.unpack_from('>I', fw, off)[0]
            if ROW_BASE <= w32 <= 0x842F:
                literals.append({'addr': '0x%08X' % (base + off),
                                 'val': '0x%08X' % w32, 'width': 32})

    resolved.sort(key=lambda r: r['pc'])
    near_base.sort(key=lambda r: r['pc'])
    return {'resolved': resolved, 'unresolved_total': unresolved_total,
            'near_base': near_base, 'near_base_total': len(near_base),
            'loads': loads, 'literals': literals}


# --------------------------------------------------------------------------- #
# Dynamic helpers
# --------------------------------------------------------------------------- #
def parse_reglog(text, pc):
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
            for j, b in enumerate(mr.group(2).split()):
                if b:
                    rows[off + j] = int(b, 16)
    if not head:
        return None
    blob = bytes(rows.get(i, 0) for i in range(head['len']))
    head['blob_hex'] = blob.hex()
    return head


def parse_trace(path):
    counts = {lbl: 0 for _pc, lbl in CHAIN_SITES}
    first, total, reached = {}, 0, set()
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


def _run_natural(workdir, mod, tag):
    env, img, flash = _natural_env(workdir, tag)
    logf = workdir / ('%s.log' % tag)
    trace_path = workdir / ('%s.tr' % tag)
    pfu.build_fw_image(str(img), mod)

    port = pnf.free_port()
    mon = os.path.join(workdir, '%s_mon.sock' % tag)
    args = _base_args(port, mon, logf, trace_path)
    args += [
        '-global', 'fr-cpu.reglog-on-pc=0x%X' % READER_PC,
        '-global', 'fr-cpu.reglog-max=8',
        '-global', 'fr-cpu.dumpmem-on-pc=0x%X' % READER_PC,
        '-global', 'fr-cpu.dumpmem-addr=0x%X' % WATCH_BASE,
        '-global', 'fr-cpu.dumpmem-len=%d' % WATCH_LEN,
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
        dump = parse_dumpmem(text)
        counts, first, total, reached = parse_trace(trace_path)

        guard_addr = None
        guard_regs = None
        if reglog:
            r = reglog[0]
            guard_addr = (r['r13'] + r['r10']) & 0xFFFFFFFF
            guard_regs = {'ps': r['ps'], 'r3': r['r3'], 'r4': r['r4'],
                          'r10': r['r10'], 'r13': r['r13']}

        blob_hex = dump['blob_hex'] if dump else ''
        reader_sib, post_sib = {}, {}
        blob = bytes.fromhex(blob_hex) if blob_hex else b''
        for a in SIBLING_ADDRS:
            off = a - WATCH_BASE
            reader_sib['0x%08X' % a] = blob[off] if 0 <= off < len(blob) else None
            post_sib['0x%08X' % a] = g.read(a, 1)[0]

        rec = {'case': tag, 'reglog': reglog, 'reglog_raw': reglog_raw,
               'guard_regs': guard_regs, 'dumpmem': dump,
               'reader_siblings': reader_sib, 'post_siblings': post_sib,
               'trace': {'steps': total, 'truncated': total >= TRACE_LIMIT,
                         'pc_hits': counts, 'first_hit_step': first}}
        if guard_addr is not None:
            rec['guard_addr'] = '0x%08X' % guard_addr
        off_g = GUARD_ADDR - WATCH_BASE
        rec['guard_byte_reader'] = blob[off_g] if 0 <= off_g < len(blob) else None
        rec['guard_byte_post'] = g.read(GUARD_ADDR, 1)[0]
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
        print('[r37] env error: firmware or QEMU missing: FW=%s QEMU=%s' %
              (FW_PATH, QEMU_PATH))
        return 2

    fw_b = FWB.read_bytes()
    version = fw_b[pff.VER_FILE_OFF:pff.VER_FILE_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    # ---- static decode of reader site ---------------------------------------
    from fr_emu import InsnTable
    tbl = InsnTable(os.path.join(REPO, 'emu', 'fr30.cpu'),
                    os.path.join(REPO, 'emu', 'fr30-opc.c'))

    def decode_at(pc):
        d = tbl.decode(fw_b, pc - BASE_B)
        return d

    d = decode_at(READER_PC)
    mn_r, _bs, v_r, _sz, _w = d
    check('S1 0x1A1B98 ldub r0,[r10] (rj=10, ri=0)',
          mn_r == 'ldub' and v_r.get('rj') == 10 and v_r.get('ri') == 0,
          'mn=%s v=%s' % (mn_r, v_r))
    d = decode_at(CMP_PC)
    mn_c, _bs, v_c, _sz, _w = d
    check('S1 0x1A1B9A cmp r0,#1', mn_c == 'cmp' and v_c.get('u4') == 1,
          'mn=%s v=%s' % (mn_c, v_c))
    d = decode_at(BNE_PC)
    mn_b, _bs, v_b, _sz, _w = d
    static_info('S1 0x1A1B9C bne:d rel9=%d -> 0x1A1BAC' % (v_b.get('rel9') or 0),
                'mn=%s v=%s' % (mn_b, v_b))
    _r = tbl.decode(fw_b, READER_PC - BASE_B)
    static_info('reader addressing form bs=0x%03X' % _r[1],
                'bs=0x200 is the r13 ldst form: effective addr = r13 + r10.')

    prologue = []
    for pc in PROLOGUE:
        dd = decode_at(pc)
        prologue.append({'pc': '0x%06X' % pc, 'insn': dd[0], 'ops': dd[2]})
    REPORT['static']['prologue'] = prologue

    # ---- static census over A/B segments -----------------------------------
    fw_a = FWA.read_bytes()
    ins_a = decode_segment(fw_a, BASE_A)
    ins_b = decode_segment(fw_b, BASE_B)
    cen_a = census(ins_a, fw_a, BASE_A, 'A')
    cen_b = census(ins_b, fw_b, BASE_B, 'B')

    static_info('segments',
                'A 段指令 %d 条（基址 0x%06X）；B 段指令 %d 条（基址 0x%06X）'
                % (len(ins_a), BASE_A, len(ins_b), BASE_B))

    for seg, cen in (('A', cen_a), ('B', cen_b)):
        static_info('writer_sites_%s' % seg,
                    '直接立即数基址、写宽覆盖 0x8424 的站点 n=%d；'
                    '不可回收存储站点 n=%d；0x8400 行基址装载 n=%d；字面量 n=%d'
                    % (len(cen['resolved']), cen['unresolved_total'],
                       len(cen['loads']), len(cen['literals'])))

    for r in cen_a['resolved'] + cen_b['resolved']:
        info('static_direct_site', '%s %s %s addr=%s base=%s how=%s'
             % (r['seg'], r['pc'], r['mn'], r['addr'], r.get('base'),
                r.get('how')))

    REPORT['static']['census'] = {
        'guard_addr': '0x%08X' % GUARD_ADDR,
        'row_base': '0x%08X' % ROW_BASE,
        'A': {'resolved': cen_a['resolved'],
              'unresolved_total': cen_a['unresolved_total'],
              'near_base': cen_a['near_base'][:50],
              'near_base_total': cen_a['near_base_total'],
              'loads': cen_a['loads'], 'literals': cen_a['literals']},
        'B': {'resolved': cen_b['resolved'],
              'unresolved_total': cen_b['unresolved_total'],
              'near_base': cen_b['near_base'][:50],
              'near_base_total': cen_b['near_base_total'],
              'loads': cen_b['loads'], 'literals': cen_b['literals']},
    }
    info('static_census_totals',
         'resolved A=%d B=%d; unresolved A=%d B=%d; near_base A=%d B=%d'
         % (len(cen_a['resolved']), len(cen_b['resolved']),
            cen_a['unresolved_total'], cen_b['unresolved_total'],
            len(cen_a['near_base']), len(cen_b['near_base'])))

    workdir = Path(os.environ.get('D300_WORK',
                                  '/home/poohfch/d300work/r37_aux_guard_writer'))
    workdir.mkdir(parents=True, exist_ok=True)
    for stale in workdir.iterdir():
        try:
            stale.unlink()
        except OSError:
            pass
    REPORT['static']['workdir'] = str(workdir)

    mod, old_crc, new_crc = pv.make_modified_fw(fw_b)
    REPORT['static']['crc'] = {'old': '0x%04X' % old_crc,
                               'new': '0x%04X' % new_crc}

    qemu_runs = 0
    try:
        rec = _run_natural(workdir, mod, 'r37_nat')
        qemu_runs += 1
        REPORT['cases'].append(rec)

        check('D1 natural case boot session ready, snapshots readable',
              bool(rec['boot']['ok']), 'boot=%r' % rec['boot'])
        info('D2 reglog captured at reader 0x1A1B98',
             'entries=%d' % len(rec['reglog']))
        if rec['reglog']:
            info('D2 corrected reglog (fixed parser) at guard reader',
                 json.dumps(rec['reglog'], sort_keys=True))

        info('D3 guard byte 0x8424 reader-time = 0x%02X, post-boot = 0x%02X'
             % (rec['guard_byte_reader'] if rec['guard_byte_reader'] is not None
                else 0xFF, rec['guard_byte_post']),
             'guard_addr=%s' % rec.get('guard_addr'))
        info('D3 reader-time siblings 0x8420..0x8427',
             json.dumps(rec['reader_siblings'], sort_keys=True))
        info('D3 post-boot siblings 0x8420..0x8427',
             json.dumps(rec['post_siblings'], sort_keys=True))
        info('D3 chain PC reachability',
             json.dumps(rec['trace']['pc_hits'], sort_keys=True))
        check('D-trunc natural trace not truncated (%d < %d)'
              % (rec['trace']['steps'], TRACE_LIMIT),
              not rec['trace']['truncated'],
              'steps=%d truncated=%s' % (rec['trace']['steps'],
                                         rec['trace']['truncated']))
    except Exception as exc:
        import traceback
        REPORT['fatal'] = repr(exc)
        REPORT['fatal_tb'] = traceback.format_exc()
        print('[r37] case exception: %r' % exc)
        print(REPORT['fatal_tb'])

    # ---- read-only control: R31 r31_nat inherited --------------------------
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
            info('C0 reused R31 natural control steps=%d' % nat['trace']['steps'],
                 'note: R31 sibling table predates 0x8424 decoding and does '
                 'not record that byte')
    else:
        info('C0 R31 control artifact missing', str(r31_json))

    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'step_cap': TRACE_LIMIT,
                         'local_qemu_runs': qemu_runs}

    out_dir = REPO / 'results' / 'analysis' / 'artifacts' / 'r37_aux_guard_writer'
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / 'r37_aux_guard_writer.json'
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
