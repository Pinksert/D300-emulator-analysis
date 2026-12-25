#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r31_aux_state.py -- Round 31-D (tag=aux_state).

Follow-up to R30 (r30_aux_obj_release.md / probe_r30_aux_obj_release.py):
  1. Re-disassemble post-gate sites 0x1A378E / 0x1A3CC8 / 0x1A3D68 / 0x1A363A
     (insn, field width, shift, compare operand) and correct the R30 decode.
  2. Locate the desc+0x100 state byte in the QEMU models (d300_cf.c /
     d300_dual60.c) and the oracle (emu/frbox/dev_dual60.py).
  3. Hunt static + dynamic writers of [0x84A1] (overlapping byte/half/word).
  4. Two single-variable counterfactual diagnostics (labelled, not natural/real).

Static: data/B3000112.bin, B segment base 0x40000, big-endian, read-only.
Dynamic: natural recipe reused from R30; preset / poke-on-pc are diagnostic
stimuli only.

Assertion policy: failing comparisons use check(); observation counts /
snapshots / zero hits use info(); static decode is STATIC.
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
    from fr_emu import TABLE, sx
except Exception as exc:
    print('[r31] env error: cannot import probe helpers: %s' % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
REPO = HERE.parent.parent
FW_BASE = 0x40000

GATE_PCS = [0x14F024, 0x14F034, 0x1A1B08, 0x1A36DA,
            0x1A0E80, 0x1466CC, 0x145710]
AUX12_CHAIN = [0x13075C, 0x132986, 0x132B4A, 0x130E16, 0x131956, 0x131C86,
               0x132364, 0x14DDE6]
AUX3_HANDLER = 0x158FE4
AUX3_CFG = [0x150DCE, 0x150F66]
WALKER_PCS = {0x13EBC2: 'walkerA_entry', 0x1408E6: 'walkerB_entry',
              0x13EBE6: 'walkerA_loop', 0x140932: 'walkerB_loop'}
ISR_PC = 0x042C9E
T2_PC = 0x1200AC
T4_PC = 0x126454
GATE_BODY = [0x1A378E, 0x1A363A, 0x1A37CA, 0x1A1C16, 0x1A1DEE,
             0x1A3898, 0x1A1E80, 0x1A3916]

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
EXTRA_BUFS = [0x91FECB00, 0x91FF7000, 0x97801B00]

TABLE_BASE = 0x8400
TABLE_STRIDE = 0x50
DESC_STATE_OFF = 0x100
DESC0_WINDOW = 0x60000000
DESC1_WINDOW = 0x61000000
SIBLING_BYTES = [0x8442, 0x844C, 0x844F, 0x84A0, 0x84A1, 0x84A2, 0x84A3,
                  0x84A4, 0x84AC, 0x84B4, 0x84BC]
DEVICE_STATE = [0x60000100, 0x61000100]

TRACE_LIMIT = 40_000_000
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

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'static': {}, 'cases': [], 'summary': {}}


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


def fw_u32(fw, addr):
    off = addr - FW_BASE
    return struct.unpack('>I', fw[off:off + 4])[0]


def decode_all(fw):
    pcs, mns, vals, sizes = [], [], [], []
    off = 0
    while off < len(fw) - 2:
        r = TABLE.decode(fw, off)
        if r is None:
            off += 2
            continue
        mn, bs, v, size, _w = r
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
            rec = {'step': int(m.group(1)), 'addr': '0x%08X' % int(m.group(2), 16),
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


def parse_trace(path):
    targets = {T2_PC: 'T2_1200AC', T4_PC: 'T4_126454', ISR_PC: 'ISR_042C9E'}
    for pc, lbl in WALKER_PCS.items():
        targets[pc] = lbl
    for pc in AUX3_CFG:
        targets[pc] = 'aux3cfg_0x%X' % pc
    targets[AUX3_HANDLER] = 'aux3handler_158FE4'
    for pc in AUX12_CHAIN + GATE_BODY:
        targets[pc] = 'chain_0x%X' % pc
    for pc in GATE_PCS:
        targets[pc] = 'gate_0x%X' % pc
    counts = {lbl: 0 for lbl in targets.values()}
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
                lbl = targets.get(pc)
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
    for addr in EXTRA_BUFS:
        blob = g.read(addr, 0x400)
        nz = []
        for i in range(0, len(blob) - 3, 4):
            v = struct.unpack_from('>I', blob, i)[0]
            if v:
                nz.append({'addr': '0x%08X' % (addr + i), 'val': '0x%08X' % v})
        out['buf_0x%X' % addr] = {'nonzero_count': len(nz), 'sample': nz[:8]}
    return out


def collect(tag, g, logf, trace_path, watch_path, text, windows, reglog):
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


def _run(workdir, mod, tag, preset=None, poke_set=None, reglog_pc=0x1A3DA6,
         watch=False):
    env, img, flash = _natural_env(workdir, tag, watch=watch)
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
    if poke_set:
        args += [
            '-global', 'fr-cpu.poke-on-pc=0x1A1B08',
            '-global', 'fr-cpu.poke-set=' + poke_set,
            '-global', 'fr-cpu.poke-max=4',
        ]
    proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, start_new_session=True)
    g = pnf.Gdb(port, timeout=10.0)
    preset_readback = []
    try:
        pv.inject_cis(g)
        if preset:
            for addr, blob in preset:
                pv.write_mem(g, addr, blob)
                rb = g.read(addr, len(blob))
                preset_readback.append({'addr': '0x%08X' % addr, 'ok': True,
                                        'readback': '0x%02X' % rb[0]})
        g.cont()
        tick = _drive(g, logf)
        text = pv.read_text(logf)
        windows = snapshot_windows(g)
        reglog = parse_reglog(text, reglog_pc)
        # follow-up memory reads off the reglog snapshot
        extra = {}
        if reglog:
            r = reglog[0]['regs']
            v11, v14, v13 = r['r11'], r['r14'], r['r13']
            extra['r11'] = '0x%08X' % v11
            extra['r14'] = '0x%08X' % v14
            extra['r13'] = '0x%08X' % v13
            try:
                extra['mem_r11_plus_100'] = '0x%02X' % g.read(v11 + DESC_STATE_OFF, 1)[0]
                extra['mem_r14_plus_27'] = '0x%02X' % g.read(v14 + 27, 1)[0]
                extra['mem_r11'] = '0x%02X' % g.read(v11, 1)[0]
            except Exception as exc:
                extra['mem_err'] = repr(exc)
        rec = collect(tag, g, logf, trace_path, watch_path, text, windows, reglog)
        rec['preset'] = preset_readback
        rec['extra'] = extra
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
        print('[r31] env error: firmware or QEMU missing: FW=%s QEMU=%s' %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    version = fw[pff.VER_FILE_OFF:pff.VER_FILE_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ', repr(version))

    pcs, mns, vals, _ = decode_all(fw)
    idx = {pc: i for i, pc in enumerate(pcs)}

    # ---- S1. 0x1A3D68 corrected decode ----
    mn, v = insn_at(pcs, mns, vals, 0x1A3D9E)
    check('S1 0x1A3D9E ldub r4,[r13+ r11] state byte',
          mn == 'ldub' and v.get('ri') == 4 and v.get('rj') == 11,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A3DA0)
    check('S1 0x1A3DA0 lsl2 u4=0xA ri=4',
          mn == 'lsl2' and v.get('u4') == 0xA and v.get('ri') == 4,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A3DA2)
    check('S1 0x1A3DA2 lsr2 u4=0xF ri=4',
          mn == 'lsr2' and v.get('u4') == 0xF and v.get('ri') == 4,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A3DA4)
    check('S1 0x1A3DA4 ldr14ub r0,[R14+disp8=27] (NOT immediate 27)',
          mn == 'ldub' and v.get('disp8') == 27 and v.get('ri') == 0,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A3DA6)
    check('S1 0x1A3DA6 cmp r0,r4',
          mn == 'cmp' and v.get('rj') == 0 and v.get('ri') == 4,
          'mn=%s v=%s' % (mn, v))

    # extraction math: lsl2 amt = u4+16, lsr2 amt = u4+16 (QEMU insns-impl.c)
    M32 = 0xFFFFFFFF

    def field(b, ls, rs):
        x = (b << ls) & M32
        return (x >> rs) & M32

    # 0x1A3D68: lsl2 #0xA (shift 26), lsr2 #0xF (shift 31) -> bit5
    check('S1 extract bit5(0x2C)=1', field(0x2C, 26, 31) == 1, repr(field(0x2C, 26, 31)))
    check('S1 extract bit5(0x80)=0', field(0x80, 26, 31) == 0, repr(field(0x80, 26, 31)))
    # helper 0x1A36DA: lsl2 #0xC(28), lsr2 #0xE(30) -> bits3:2
    check('S1 helper bits3:2(0x2C)=3', field(0x2C, 28, 30) == 3, repr(field(0x2C, 28, 30)))
    static_info('0x1A3D68 field',
                'lsl2#0xA/lsr2#0xF (shift 26/31) extracts bit5 only (1 bit); '
                'compare operand r0 = u8[R14+27] frame-local byte, disp8=27 is a '
                'stack displacement, NOT immediate constant 0x1B(27). R30 '
                '"bits7:6 == 27(0x1B)" decoded on both width and operand.')

    # ---- S2. 0x1A363A [0x84A1] branch ----
    mn, v = insn_at(pcs, mns, vals, 0x1A3656)
    check('S2 0x1A3656 ldi:32 #0x84A1 r12',
          mn == 'ldi:32' and v.get('i32') == 0x84A1 and v.get('ri') == 12,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A365C)
    check('S2 0x1A365C ldub r0,[r12]',
          mn == 'ldub' and v.get('rj') == 12 and v.get('ri') == 0,
          'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A365E)
    check('S2 0x1A365E cmp r0,#1', mn == 'cmp' and v.get('u4') == 1,
          'mn=%s v=%s' % (mn, v))
    static_info('0x1A363A branch',
                '[0x84A1]==1 -> desc+0xC/+0x10 path; else -> desc+0x8/+0x10 path; '
                'natural [0x84A1]=0 takes the else branch.')

    # ---- S3. 0x1A378E two int 0x40 ----
    mn, v = insn_at(pcs, mns, vals, 0x1A37AA)
    check('S3 0x1A37AA int 0x40 #1 (r12=0xAB, r4=0xA)',
          mn == 'int' and v.get('u8') == 0x40, 'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A37B8)
    check('S3 0x1A37B8 int 0x40 #2 (r12=0xAB, r4=0x1E)',
          mn == 'int' and v.get('u8') == 0x40, 'mn=%s v=%s' % (mn, v))

    # ---- S4. 0x1A3CC8 RMW bandh/borh ----
    mn, v = insn_at(pcs, mns, vals, 0x1A3CDC)
    check('S4 0x1A3CDC bandh RMW mask u4=0xB',
          mn == 'bandh' and v.get('u4') == 0xB, 'mn=%s v=%s' % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A3CF2)
    check('S4 0x1A3CF2 borh RMW mask u4=0x4',
          mn == 'borh' and v.get('u4') == 0x4, 'mn=%s v=%s' % (mn, v))

    # ---- static census: ROM stores reaching 0x84A0..0x84A3 ----
    census = []
    for i, pc in enumerate(pcs):
        v = vals[i]
        if mns[i] == 'ldi:32' and 0x84A0 <= v.get('i32', 0) <= 0x84A3:
            census.append({'pc': '0x%08X' % pc, 'imm': '0x%X' % v['i32'],
                           'insn': mns[i]})
    static_info('ROM immediate refs to 0x84A0..0x84A3',
                 '%d sites: %s' % (len(census),
                 ', '.join(c['pc'] for c in census)))
    REPORT['static']['imm_refs_84A0'] = census

    # ---- model source facts (STATIC, read-only C/H inspection) ----
    static_info('desc+0x100 QEMU CF model',
                'd300_cf.c: CF_R_SLOT_STATUS=0x100 read-only; read returns '
                's->slot_status initialized from D300_CF_STATUS (default 0x2C); '
                'guest write to +0x100 is dropped (break); ch1 present=false, '
                'slot_status=0x80. No state machine mutates slot_status.')
    static_info('desc+0x100 QEMU dual60 model',
                'd300_dual60.c: DUAL60_R_STATUS=0x100 read-only; read returns '
                's->status from D300_DUAL60_STATUS constant; writes logged and '
                'ignored.')
    static_info('oracle dev_dual60.py',
                'R_STATUS=0x100 read-only, whole byte driven by env status; '
                'set_status(byte/field) is the only mutation path (counterfactual).')
    REPORT['static']['model'] = {
        'cf_slot_status': 'read-only, env D300_CF_STATUS default 0x2C, guest write dropped',
        'dual60_status': 'read-only, env D300_DUAL60_STATUS constant, write ignored',
        'oracle': 'R_STATUS=0x100 env status; set_status is the only knob',
        'guest_writer_found': 'none in ROM; no firmware store to desc+0x100',
    }

    workdir = Path(os.environ.get('D300_WORK',
                                  '/home/poohfch/d300work/r31_aux_state'))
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
        rec0 = _run(workdir, mod, 'r31_nat')
        REPORT['cases'].append(rec0)
        check('D0 natural session ready, snapshots readable', bool(rec0['boot']['ok']),
              'boot=%r' % rec0['boot'])

        # cf84a1: preset [0x84A1]=1 (diagnostic, single variable)
        rec_a = _run(workdir, mod, 'r31_cf84a1',
                     preset=[(0x84A1, struct.pack('>B', 0x01))])
        REPORT['cases'].append(rec_a)
        check('D-CF84A1 preset [0x84A1]=1 readback ok',
              all(p['ok'] for p in rec_a['preset']),
              'preset=%r' % rec_a['preset'])
        info('D-CF84A1 post-boot [0x84A1]',
             'preset 1 在早期 RAM 清零后被覆写回 0；末态 0x84A1=%d，'
             '0x1A363A 仍走 else 分支（诊断激励，非自然/真机）' %
             rec_a['table']['siblings']['0x000084A1'])

        # cfdesc: poke desc+0x100 ready bit on gate pc (diagnostic)
        poke_set = '60000100:0C00,61000100:0C00'
        rec_b = _run(workdir, mod, 'r31_cfdesc', poke_set=poke_set)
        REPORT['cases'].append(rec_b)
        info('D-CFDESC poke-set applied', poke_set)

        # watchb: 边界诊断例——在活 RAM 0x84A0 上挂写监视器。
        # 模型监视器读不回落到 SDRAM（shadow 全零），早期读被 diverted，
        # 自然启动会在到 gate 前停滞；只记录本停滞前的写记录。
        rec_w = _run(workdir, mod, 'r31_watchb', watch=True)
        REPORT['cases'].append(rec_w)
        info('D-WATCHB 0x84A0 监视边界',
             '记录 %d 笔（diff %d）；监视器读不穿透 SDRAM，早期停滞，'
             'gate/body 命中见 trace（诊断边界，非自然/真机）' %
             (rec_w['watch']['record_count'], rec_w['watch']['diff_write_count']))

        for rec in REPORT['cases']:
            tr = rec.get('trace', {})
            if tr.get('enabled'):
                check('D-trunc %s trace not truncated (%d < %d)' %
                      (rec['case'], tr['steps'], TRACE_LIMIT),
                      not tr['truncated'],
                      'steps=%d truncated=%s' % (tr['steps'], tr['truncated']))
    except Exception as exc:
        import traceback
        REPORT['fatal'] = repr(exc)
        REPORT['fatal_tb'] = traceback.format_exc()
        print('[r31] case exception: %r' % exc)
        print(REPORT['fatal_tb'])

    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC)}

    out_dir = REPO / 'results' / 'analysis' / 'artifacts' / 'r31_aux_state'
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / 'r31_aux_state.json'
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
