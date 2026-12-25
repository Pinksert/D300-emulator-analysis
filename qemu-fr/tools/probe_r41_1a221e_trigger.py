#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r41_1a221e_trigger.py -- Round 41-B (1a221e_trigger).

Narrow questions on the only statically recovered caller of the filler block
0x1A3C6A..0x1A3CA2 (ret:d 0x1A3C68; guards row+0x41==0, row+0x28==1;
writers row+0x25=0x30 @1A3C8E, row+0x26=0x20 @1A3C96):

  B1. Full disassembly of the caller frame 0x1A1E80..0x1A2238 (entry stm1
      1A1E80; enter 1A1E84; leave 1A2232; ldm1 1A2236; ret 1A2238).  Recover
      the value that feeds r10 at 0x1A2214 (cmp r10,#0) and the skip/proceed
      semantics of the conditional 0x1A2216 bne:d -> 0x1A2224.
  B2. Static caller chain of the frame entry: direct call / ldi:32 indirect /
      branch table / ROM literal; record unresolved indirect paths honestly.
  B3. Replay existing natural-case artifacts (R37 r37_nat, R31 r31_nat and
      siblings): which frame PCs / conditional-call PC / block entry were
      monitored and sampled; r10 at the conditional site if recorded.  One
      optional passive natural QEMU case (no RAM watch, <=15M steps) is launched
      to record trace-hit counts and a reglog snapshot at 0x1A2214; failures
      are recorded as INFO/exception, not forced PASS.

Boundary: does not rebuild QEMU, does not touch C/H, does not download
anything, does not run git write operations, does not flash the real body.

Assertion policy: failing comparisons use check(); observations / hit counts /
inherited snapshots use info(); static decode conclusions use static_info().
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
    from fr_emu import InsnTable, sx
except ImportError as exc:
    print('[r41] env error: cannot import fr_emu: %s' % exc)
    sys.exit(2)

try:
    import probe_ac50_vec25 as pv
    import probe_fw_update as pfu
    import probe_fw_update_full as pff
    import probe_natural_fat32 as pnf
except Exception as exc:
    print('[r41] env error: cannot import probe helpers: %s' % exc)
    sys.exit(2)

FW_B = REPO / 'data' / 'B3000112.bin'
FW_A = REPO / 'data' / 'A3000111.bin'
BASE_B = 0x40000
BASE_A = 0x80000

# Frame under investigation
FRAME_ENTRY = 0x1A1E80
FRAME_ENTER = 0x1A1E84
FRAME_LO, FRAME_HI = 0x1A1E80, 0x1A2238
# Conditional site
SITE_MOV_R10_R4 = 0x1A2212   # mov r10, r4 (ri=10, rj=4)
SITE_CMP = 0x1A2214          # cmp r10, #0
SITE_BNE = 0x1A2216          # bne:d -> 0x1A2224
SITE_LOADER = 0x1A2218       # ldi:32 r12 = 0x1A3C6C
SITE_CALL = 0x1A221E         # call:d @r12 -> filler block
SITE_BR_TARGET = 0x1A2224
FILLER_ENTRY = 0x1A3C6C
FILLER_RET = 0x1A3C68
FILLER_WRITERS = [0x1A3C8E, 0x1A3C96]

# PCs counted in the new natural trace (frame + conditional + block)
TRACE_PCS = {
    0x1A1E80: 'frame_entry',
    0x1A1E84: 'frame_enter',
    0x1A1EBE: 'call_1A2840',
    0x1A1EC8: 'mov_r10_r0_exit',
    0x1A20C6: 'call_1A7C46',
    0x1A21F4: 'call_1A2F08',
    0x1A21F8: 'mov_r10_r4_A',
    0x1A21FA: 'cmp_r10_A',
    0x1A220E: 'call_1A2D82',
    0x1A2212: 'mov_r10_r4_B',
    0x1A2214: 'cmp_r10_B',
    0x1A2216: 'bne_B',
    0x1A2218: 'loader_filler',
    0x1A221E: 'call_filler',
    0x1A2222: 'mov_r10_r4_C',
    0x1A2224: 'cmp_r10_C',
    0x1A2230: 'mov_r4_r10',
    0x1A2232: 'frame_leave',
    FILLER_ENTRY: 'filler_entry',
    0x1A3C7A: 'filler_guard1',
    0x1A3C82: 'filler_guard2',
    0x1A3C8E: 'filler_writer_25',
    0x1A3C96: 'filler_writer_26',
    0x1A3CB6: 'filler_ret',
}

REGLOG_PAT = re.compile(
    r'FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)'
    r' r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+)'
    r' r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+)'
    r' r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+)'
    r' r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+)'
    r' r12=0x([0-9A-Fa-f]+) r13=0x([0-9A-Fa-f]+) r14=0x([0-9A-Fa-f]+)'
    r' r15=0x([0-9A-Fa-f]+)')

TRACE_LIMIT = 15_000_000

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'static': {}, 'frame': {}, 'callers': {}, 'dynamic': {},
          'inherited': {}, 'local_qemu_runs': 0, 'summary': {}}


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


# --------------------------------------------------------------------------- #
# Static decode
# --------------------------------------------------------------------------- #
def decode_segment(fw, base):
    ins, off = [], 0
    tbl = InsnTable(os.path.join(REPO, 'emu', 'fr30.cpu'),
                    os.path.join(REPO, 'emu', 'fr30-opc.c'))
    while off < len(fw) - 1:
        d = tbl.decode(fw, off)
        if d is None:
            off += 2
            continue
        mn, bs, v, size, w = d
        ins.append({'pc': base + off, 'mn': mn, 'bs': bs, 'v': v,
                    'size': size, 'w': w})
        off += size
    return ins


def fmt_ops(v):
    return {k: v[k] for k in v if not k.startswith('op')}


def scan_callers(ins, fw, base, targets):
    direct, indirect, literals = [], [], []
    for i, e in enumerate(ins):
        v = e['v']
        if e['mn'] in ('call', 'call:d') and 'rel12' in v:
            t = (e['pc'] + 2 + sx(v['rel12'], 11) * 2) & 0xFFFFFFFF
            if t in targets:
                direct.append({'pc': '0x%06X' % e['pc'], 'kind': e['mn'],
                               'target': '0x%06X' % t})
        if e['mn'] == 'bra:d' or (e['mn'][0] == 'b' and 'rel9' in v):
            t = (e['pc'] + 2 + sx(v['rel9'], 8) * 2) & 0xFFFFFFFF
            if t in targets:
                direct.append({'pc': '0x%06X' % e['pc'], 'kind': e['mn'],
                               'target': '0x%06X' % t})
        if e['mn'] in ('call', 'call:d', 'jmp', 'jmp:d') and 'ri' in v:
            j = v['ri']
            for k in range(i - 1, max(i - 13, -1), -1):
                w = ins[k]['v']
                if ins[k]['mn'] == 'ldi:32' and w.get('ri') == j:
                    if w['i32'] in targets:
                        indirect.append({'pc': '0x%06X' % e['pc'],
                                         'kind': e['mn'], 'reg': 'r%d' % j,
                                         'loader': '0x%06X' % ins[k]['pc'],
                                         'target': '0x%06X' % w['i32']})
                    break
                if w.get('ri') == j and ins[k]['mn'] in ('mov', 'ld'):
                    break
    for off in range(0, len(fw) - 3, 2):
        w = struct.unpack_from('>I', fw, off)[0]
        if w in targets:
            literals.append({'addr': '0x%06X' % (base + off),
                             'value': '0x%08X' % w})
    return direct, indirect, literals


def frame_flow(ins_b):
    """Classify every frame instruction; list r10 writes/reads and calls."""
    rows, writes, reads, calls = [], [], [], []
    for e in ins_b:
        if not (FRAME_LO <= e['pc'] <= FRAME_HI):
            continue
        v = e['v']
        row = {'pc': '0x%06X' % e['pc'], 'mn': e['mn'], 'ops': fmt_ops(v)}
        rows.append(row)
        if v.get('ri') == 10:
            writes.append({'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
                           'ops': fmt_ops(v)})
        elif v.get('rj') == 10:
            reads.append({'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
                           'ops': fmt_ops(v)})
        if e['mn'] in ('call', 'call:d', 'jmp', 'jmp:d'):
            calls.append({'pc': '0x%06X' % e['pc'], 'mn': e['mn'],
                          'reg': 'r%s' % v.get('ri'), 'ops': fmt_ops(v)})
    return rows, writes, reads, calls


# --------------------------------------------------------------------------- #
# Dynamic harness (mirrors r37 natural case; passive only)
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


def parse_trace(path):
    counts, first, total = {}, {}, 0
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
                if pc in TRACE_PCS:
                    lbl = TRACE_PCS[pc]
                    counts[lbl] = counts.get(lbl, 0) + 1
                    if lbl not in first:
                        first[lbl] = step
    return counts, first, total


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


def run_natural(workdir, mod, tag):
    # R37 _natural_env 口径：img/flash 路径在工作目录内先建，env 仅取 base_env 返回值
    img = workdir / ('%s_fat32.img' % tag)
    flash = workdir / ('%s_flash.bin' % tag)
    env = pnf.base_env(
        D300_CF='1', D300_CF_IMG=str(img), D300_CF_LOG='1',
        D300_SER50_IRQ='1', D300_DISPATCH='1',
        D300_TIMER_TICK='1', D300_TIMER_MS='2', D300_TIMER_LVL='0x12',
        D300_TIMER_MAX='800', D300_FW_STAGE='1', D300_FLASH='1',
        D300_FLASH_LOG='1', D300_FLASH_IMG=str(flash),
        D300_FW_PEER='1', D300_FW_PEER_LOG='1', D300_FW_DEV='1',
        D300_EXPEED='1', D300_EXPEED_BUS_OTHER='1',
        D300_COLD_RESET='1', D300_COLD_RESET_LOG='1',
        D300_DISP_DONE_IRQ='1', D300_DISP_DONE_LOG='1',
        D300_AUX_DESC_RAM='1')

    logf = workdir / ('%s.log' % tag)
    trace_path = workdir / ('%s.tr' % tag)
    pfu.build_fw_image(str(img), mod)

    port = pnf.free_port()
    mon = os.path.join(workdir, '%s_mon.sock' % tag)
    args = [
        str(pv.QEMU_PATH), '-M', 'd300-b', '-bios', str(pv.FW_PATH), '-S',
        '-gdb', 'tcp:127.0.0.1:%d' % port,
        '-monitor', 'unix:%s,server=on,wait=off' % mon,
        '-display', 'none', '-serial', 'none',
        '-d', 'unimp,guest_errors', '-D', str(logf),
        '-global', 'fr-cpu.trace-insn=%d' % TRACE_LIMIT,
        '-global', 'fr-cpu.trace-file=%s' % str(trace_path),
        '-global', 'fr-cpu.reglog-on-pc=0x%X' % SITE_CMP,
        '-global', 'fr-cpu.reglog-max=8',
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
        reglog, reglog_raw = parse_reglog(text, SITE_CMP)
        counts, first, total = parse_trace(trace_path)

        siblings = {}
        for a in (0x8423, 0x8425, 0x8426):
            siblings['0x%08X' % a] = g.read(a, 1)[0]

        rec = {'case': tag, 'reglog': reglog, 'reglog_raw': reglog_raw,
               'trace': {'steps': total, 'truncated': total >= TRACE_LIMIT,
                         'pc_hits': counts, 'first_hit_step': first},
               'post_siblings': siblings, 'boot': {'tick': tick, 'ok': tick >= 800}}
        return rec
    finally:
        pv.stop_proc(proc)
        g.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--keep', action='store_true', help='keep temp workdir')
    ap.add_argument('--no-qemu', action='store_true',
                    help='static only, do not launch QEMU')
    args = ap.parse_args()

    if not FW_B.exists():
        print('[r41] env error: firmware missing: %s' % FW_B)
        return 2

    fw_b = FW_B.read_bytes()
    version = fw_b[pff.VER_FILE_OFF:pff.VER_FILE_OFF + 9]
    check('P0 firmware version = Ver.1.12', version == b'Ver.1.12 ',
          repr(version))

    ins_b = decode_segment(fw_b, BASE_B)
    ins_a = decode_segment(FW_A.read_bytes(), BASE_A)
    by_b = {e['pc']: e for e in ins_b}

    static_info('segments',
                'A 段指令 %d 条（基址 0x%06X）；B 段指令 %d 条（基址 0x%06X）'
                % (len(ins_a), BASE_A, len(ins_b), BASE_B))

    # ---- B1: anchor decode -------------------------------------------------
    d_mov = by_b[SITE_MOV_R10_R4]
    d_cmp = by_b[SITE_CMP]
    d_bne = by_b[SITE_BNE]
    d_ldr = by_b[SITE_LOADER]
    d_call = by_b[SITE_CALL]

    check('S1 1A2212 mov r10,r4 (ri=10, rj=4) 为 1A2214 处 r10 定值来源',
          d_mov['mn'] == 'mov' and d_mov['v'].get('ri') == 10
          and d_mov['v'].get('rj') == 4,
          '%s %s' % (d_mov['mn'], d_mov['v']))
    check('S1 1A2214 cmp r10,#0；1A2216 bne:d -> 0x1A2224；1A2218 ldi:32 '
          'r12=0x1A3C6C；1A221E call:d @r12',
          d_cmp['mn'] == 'cmp' and d_cmp['v'].get('ri') == 10
          and d_bne['mn'] in ('bne', 'bne:d')
          and ((SITE_BNE + 2 + sx(d_bne['v']['rel9'], 8) * 2) & 0xFFFFFFFF)
          == SITE_BR_TARGET
          and d_ldr['mn'] == 'ldi:32' and d_ldr['v'].get('ri') == 12
          and d_ldr['v']['i32'] == FILLER_ENTRY
          and d_call['mn'] in ('call', 'call:d') and d_call['v'].get('ri') == 12,
          'cmp=%s bne=%s ldr=%s call=%s' % (d_cmp['v'], d_bne['v'],
                                            d_ldr['v'], d_call['v']))

    rows, writes, reads, calls = frame_flow(ins_b)
    REPORT['frame']['instructions'] = trim(rows)
    REPORT['frame']['r10_writes'] = writes
    REPORT['frame']['r10_reads'] = reads
    REPORT['frame']['indirect_calls'] = calls

    # r10 writes that reach the conditional site
    reach_writes = [w for w in writes if w['pc'] != '0x1A1EC8']
    static_info('r10_flow',
                '帧内 r10 写入：1A1EC8 mov r10,r0（失败出口，jmp 1A2232 不抵达'
                '条件点）；1A21F8/1A2212/1A2222 mov r10,r4（状态回拷）。'
                '抵达 1A2214 的 r10 由 1A2212 mov r10,r4 定值，来源为前序兄弟'
                '调用 1A2D82 返回后留存的 r4（静态不可回收其取值）。'
                '条件语义：r10==0 不跳 -> 经 1A2218/1A221E 调用填充块；'
                'r10!=0 bne 跳 1A2224 跳过填充块。')

    # Frame entry / epilogue anchors
    d_entry = by_b[FRAME_ENTRY]
    d_enter = by_b[FRAME_ENTER]
    d_leave = by_b[0x1A2232]
    d_ldm = by_b[0x1A2236]
    d_ret = by_b[0x1A2238]
    check('S2 帧入口 1A1E80 stm1 / 1A1E84 enter；出口 1A2232 leave / '
          '1A2236 ldm1 / 1A2238 ret',
          d_entry['mn'] == 'stm1' and d_enter['mn'] == 'enter'
          and d_leave['mn'] == 'leave' and d_ldm['mn'] == 'ldm1'
          and d_ret['mn'] == 'ret',
          '%s/%s/%s/%s/%s' % (d_entry['mn'], d_enter['mn'], d_leave['mn'],
                              d_ldm['mn'], d_ret['mn']))
    static_info('frame_prologue',
                '入口 1A1E80 stm1 保存 r8/r9/r10/r11；1A1E82 st dr1；'
                '1A1E84 enter #576（帧 0x90*4=576 字节）。出口 1A2232 leave；'
                '1A2234 ld dr1；1A2236 ldm1 恢复 r8/r9/r10/r11；1A2238 ret。')

    # ---- B2: caller chain ---------------------------------------------------
    direct_b, ind_b, lit_b = scan_callers(ins_b, fw_b, BASE_B, {FRAME_ENTRY})
    direct_a, ind_a, lit_a = scan_callers(ins_a, FW_A.read_bytes(), BASE_A,
                                           {FRAME_ENTRY})
    REPORT['callers']['frame_entry'] = {
        'direct_call': direct_b + direct_a,
        'indirect': ind_b + ind_a,
        'firmware_literals': lit_b + lit_a,
    }
    check('S3 帧入口 1A1E80 直接调用唯一：1A1BB2 call:d；无间接回收/字面量条目',
          len(direct_b) + len(direct_a) == 1
          and (direct_b + direct_a)[0]['pc'] == '0x1A1BB2'
          and len(ind_b) + len(ind_a) == 0 and len(lit_b) + len(lit_a) == 0,
          'direct=%s indirect=%s literals=%s' % (direct_b + direct_a,
                                                 ind_b + ind_a, lit_b + lit_a))

    # reader function 0x1A1B08 (contains 1A1BB2)
    direct_r, ind_r, lit_r = scan_callers(ins_b, fw_b, BASE_B, {0x1A1B08})
    REPORT['callers']['reader_1A1B08'] = {
        'direct_call': direct_r, 'indirect': ind_r, 'firmware_literals': lit_r}
    static_info('reader_callers',
                '读者函数 1A1B08 的回收调用点：间接 call:d @r12 两处 '
                '14F06C（loader 14F066）、1A454C（loader 1A4546）；'
                '无直接 rel12 调用、无独立 ROM 指针表之外的字面量。')

    # ---- inherited natural artifacts ---------------------------------------
    inherited = {}
    R37_JSON = REPO / 'results/analysis/artifacts/r37_aux_guard_writer/r37_aux_guard_writer.json'
    R31_JSON = REPO / 'results/analysis/artifacts/r31_aux_state/r31_aux_state.json'
    if R37_JSON.exists():
        r37 = json.loads(R37_JSON.read_text(encoding='utf-8'))
        rec = r37['cases'][0]
        inherited['r37_nat'] = {
            'steps': rec['trace']['steps'],
            'truncated': bool(rec['trace'].get('truncated')),
            'pc_hits': rec['trace'].get('pc_hits', {}),
            'reglog_pc': [r.get('pc') for r in rec.get('reglog', [])],
            'reglog_count': len(rec.get('reglog', [])),
        }
    if R31_JSON.exists():
        r31 = json.loads(R31_JSON.read_text(encoding='utf-8'))
        for c in r31.get('cases', []):
            inherited[c['case']] = {
                'steps': c['trace'].get('steps'),
                'truncated': bool(c['trace'].get('truncated')),
                'pc_hits': c['trace'].get('pc_hits', {}),
                'reglog_count': len(c.get('reglog', [])),
            }
    REPORT['inherited'] = inherited

    mon_targets = ('1A1E80', '1A1E84', '1A2214', '1A2216', '1A2218', '1A221E',
                   '1A3C6C', '1A3C8E', '1A3C96')
    for case, info_ in inherited.items():
        keys = ' '.join(info_['pc_hits'].keys())
        missing = [t for t in mon_targets if t not in keys]
        info('inherited_%s_monitor_coverage' % case,
             '监控清单含帧内/条件调用/块入口 PC：%d；未监控：%s；reglog 快照 %d 条'
             % (len(mon_targets) - len(missing), ', '.join(missing),
                info_['reglog_count']))

    # ---- optional dynamic natural case -------------------------------------
    workdir = Path(os.environ.get('D300_WORK',
                                  '/home/poohfch/d300work/r41_1a221e_trigger'))
    qemu_runs = 0
    if not args.no_qemu:
        workdir.mkdir(parents=True, exist_ok=True)
        for stale in workdir.iterdir():
            try:
                stale.unlink()
            except OSError:
                pass
        mod, old_crc, new_crc = pv.make_modified_fw(fw_b)
        REPORT['static']['crc'] = {'old': '0x%04X' % old_crc,
                                   'new': '0x%04X' % new_crc}
        try:
            rec = run_natural(workdir, mod, 'r41_nat')
            qemu_runs += 1
            REPORT['dynamic'] = rec
            check('D0 r41_nat boot session ready',
                  bool(rec['boot']['ok']), 'boot=%r' % rec['boot'])
            check('D1 r41_nat trace not truncated',
                  not rec['trace']['truncated'],
                  'steps=%d' % rec['trace']['steps'])
            hits = rec['trace']['pc_hits']
            info('D2 frame/conditional/block hit counts',
                 json.dumps(hits, sort_keys=True))
            info('D2 reglog at 1A2214 (cmp r10,#0)',
                 json.dumps(rec['reglog'], sort_keys=True))
            if rec['reglog']:
                r = rec['reglog'][0]
                info('D3 r10/r4 at conditional site',
                     'r10=0x%08X r4=0x%08X ps=0x%08X' % (r['r10'], r['r4'], r['ps']))
            info('D3 post-boot siblings 0x8423/25/26',
                 json.dumps(rec['post_siblings'], sort_keys=True))
        except Exception as exc:
            import traceback
            REPORT['dynamic']['fatal'] = repr(exc)
            REPORT['dynamic']['fatal_tb'] = traceback.format_exc()
            info('D-nat case exception', '%r' % exc)
            print(REPORT['dynamic']['fatal_tb'])
    else:
        info('D-static only', '--no-qemu: 未启动本地 QEMU 例')

    REPORT['local_qemu_runs'] = qemu_runs
    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'local_qemu_runs': qemu_runs,
                         'trace_cap': TRACE_LIMIT}

    out_dir = REPO / 'results/analysis/artifacts/r41_1a221e_trigger'
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / 'r41_1a221e_trigger.json'
    out_json.write_text(json.dumps(REPORT, ensure_ascii=False, indent=2),
                        encoding='utf-8')

    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d QEMU=%d JSON=%s'
          % (CHK['pass'], CHK['fail'], len(INFOS), len(STATIC),
             qemu_runs, out_json))

    if not args.keep and not args.no_qemu:
        try:
            import shutil
            shutil.rmtree(workdir)
            info('temp workdir removed', str(workdir))
        except OSError as exc:
            info('temp workdir cleanup failed', '%s: %s' % (workdir, exc))

    return 1 if CHK['fail'] else 0


if __name__ == '__main__':
    sys.exit(main())
