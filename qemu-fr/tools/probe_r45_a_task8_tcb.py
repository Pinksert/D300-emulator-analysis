#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r45_a_task8_tcb.py —— Round 45-A：受控 trap 命中后 Task8 TCB / 内核返回码实测

单问：R44-C 已静态证明 A 侧 int #0x40 的 svc 0xE9 -> 0x0FEA38（sys_sta_tsk）
  是完整实现，但 R41-C 受控例（inject-vec 0x19 @ step 1,500,000 + 槽 0x3F040
  反事实预置 0x0AD430，D300_WATCH 影子区同 R41-C 配方）里未检查 Task8 TCB
  （0x45B30）与 sys_sta_tsk 返回点 0x0ACB2E 的 r12。本探针同配方补：
  * reglog-on-pc=0x0ACB2E（int 返回后的 bra 站点）：抓 r0/r4/r5/r12 等
    （properties: sys_sta_tsk(R4 tsk_id, R5 tsk_param, R12 [OUT err_code])）。
  * dumpmem-on-pc=0x0ACB2C（trap 指令，一次性）：转储 trap 前 TCB8
    0x45B30 +0x2C（44B）。
  * log 出现 0x0ACB2E reglog 时立即 gdb 中断，读 trap 后“紧邻”TCB8/栈块/
    0x41A56；随后 resume 1.5s（让 trace/scheduler 继续）再中断读“稍后”状态，
    用于观察 Task8 入口 0x0ACC32 是否在 trace 窗口内执行。
  * trace 锚点：0x0ACB28/0x0ACB2C/0x0ACB2E、0x0FE3C0（vec 0x40 分派）、
    0x0FEA38（sys_sta_tsk）、0x0FEC28（sys_ref_tsk）、0x0ACC32（Task8 入口）、
    0x0AD69C（槽写 W1）、0x0ACAFE 入口。
  判据：trap 命中且 0x0FEA38 进入；trap 前 TCB8 state(+8)==0x10；记录返回点
  r12 以及 trap 后 TCB/栈/Task8 入口是否变化（结论按实测如实写，不预设）。

边界（必须随结论一并标注）：
  * inject-vec 0x19（force=1）+ 槽 0x3F040 预置 0x0AD430 属诊断激励/内存反事实，
    不等同硅级外设自然时序、自然启动或真机行为；探针未刷写机身固件。
  * reglog 只挂 0x0ACB2E 单 PC；若 int 未返回则该点无记录（探针会显式列出）。
  * “稍后”窗口为 wall-time 1.5s，非固定指令数；trace 窗口上限 16,000,000 步。
  * 不改 C/H、不重建 QEMU、不重新下载；工作目录运行完即删（D300_R45_KEEP=1 除外）。

用法：PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r45_a_task8_tcb.py
退出码：0=PASS，1=FAIL，2=环境错误。
"""
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / 'emu'))

try:
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pff  # noqa: F401
    from fr_emu import TABLE
except Exception as exc:  # pragma: no cover
    print('[r45a] env error: cannot import probe helpers: %s' % exc)
    sys.exit(2)

os.environ.setdefault('PYTHONDONTWRITEBYTECODE', '1')
QEMU = os.environ.get('QEMU') or '/home/poohfch/qemu/build-fr/qemu-system-fr'
FWA = str(REPO / 'data' / 'A3000111.bin')
BASE_A = 0x80000
TBR_A = 0xFFC00

TASK_DESC8 = 0xFE0D4
TCB8 = 0x45B30
STACK8 = 0x4699C
BITMAP = 0x41A56
SLOT = 0x3F040
VEC40_SLOT = 0xFFEFC
SVC_TABLE = 0x0FE3B8
SVC_DISPATCH = 0x0FE3C0
SVC_STA_TSK = 0x0FEA38
SVC_REF_TSK = 0x0FEC28

VEC = 0x19
INJECT_AT = 1_500_000
MAX_STEPS = 16_000_000
REG_DETECT_WALL = 120.0
RESUME_SEC = 1.5
REGLOG_MAX = 8

MON = {
    0x080B78: 'stub_entry',
    0x080B94: 'stub_call',
    0x0AD69C: 'W1_slot_write',
    0x0AD430: 'cb_0ad430',
    0x0ACAFE: 'fn_acafe_entry',
    0x0ACB08: 'bit7_btsth',
    0x0ACB0C: 'bit7_path',
    0x0ACB16: 'ref_tsk_trap',
    0x0ACB28: 'ldi_svcE9',
    0x0ACB2C: 'sta_tsk_trap',
    0x0ACB2E: 'after_sta_trap',
    0x0ACC32: 'task8_entry',
    0x0FE3C0: 'vec40_dispatch',
    0x0FEA38: 'sys_sta_tsk',
    0x0FEC28: 'sys_ref_tsk',
}

REG_RE = re.compile(
    r'FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)'
    r' r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+)'
    r' r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+)'
    r' r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+)'
    r' r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+)'
    r' r12=0x([0-9A-Fa-f]+) r13=0x([0-9A-Fa-f]+) r14=0x([0-9A-Fa-f]+)'
    r' r15=0x([0-9A-Fa-f]+)')
REG_STEP_RE = re.compile(r'steps=(\d+)')
ACCEPT_RE = re.compile(r'受理中断 vec=0x([0-9A-Fa-f]+)')
INJECT_RE = re.compile(
    r'FR: 注入请求 vec=0x([0-9A-Fa-f]+) lvl=0x([0-9A-Fa-f]+) steps=(\d+)')
DUMP_RE = re.compile(
    r'FR: 转储 0x([0-9A-Fa-f]+) \+(\d+)（pc=0x([0-9A-Fa-f]+) steps=(\d+)）')
DUMP_HEX_RE = re.compile(r'^\s+\+([0-9A-Fa-f]{3})\s+((?:[0-9A-Fa-f]{2}\s*)+)$')
RLT_ARM = re.compile(r'FR-A-RLT50: arm (\d+)ns')
RLT_FIRE = re.compile(r'FR-A-RLT50: TMRLR=0x([0-9A-Fa-f]+) fire #(\d+)')
RLT_UNDER = re.compile(r'FR-A-RLT50: TMRLR=0x([0-9A-Fa-f]+) underflow #(\d+)')

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {
    'meta': {'probe': 'probe_r45_a_task8_tcb.py', 'round': '45-A',
             'note': '1 例 A 侧受控配方 QEMU（inject-vec 0x19 + 槽预置 + '
                     'D300_WATCH 槽影子）；诊断激励/内存反事实，不改 C/H'},
    'static': {}, 'dynamic': {}, 'conclusion': {}, 'summary': {}}


def check(name, cond, detail=''):
    if cond:
        CHK['pass'] += 1
        print('PASS  %s' % name, flush=True)
    else:
        CHK['fail'] += 1
        print('FAIL  %s  %s' % (name, detail), flush=True)


def info(name, detail=''):
    INFOS.append({'name': name, 'detail': detail})
    print('INFO  %s  %s' % (name, detail), flush=True)


def static_info(name, detail=''):
    STATIC.append({'name': name, 'detail': detail})
    print('STATIC  %s  %s' % (name, detail), flush=True)


def sx(x, n):
    return x - (1 << n) if x & (1 << (n - 1)) else x


def dec(fw, va):
    off = va - BASE_A
    if off < 0 or off >= len(fw):
        return None
    d = TABLE.decode(fw, off)
    if not d:
        return None
    return d[0], d[2], d[3]


def u32be(fw, va):
    off = va - BASE_A
    return struct.unpack('>I', fw[off:off + 4])[0]


def u16be(fw, va):
    off = va - BASE_A
    return struct.unpack('>H', fw[off:off + 2])[0]


def words_be(data):
    n = len(data) // 4
    return ['0x%08X' % struct.unpack('>I', data[i * 4:i * 4 + 4])[0]
            for i in range(n)]


def state_of(tcb_bytes):
    if len(tcb_bytes) < 12:
        return None
    return '0x%08X' % struct.unpack('>I', tcb_bytes[8:12])[0]


def static_checks():
    fw = open(FWA, 'rb').read()

    def ins(va, mn, **kw):
        d = dec(fw, va)
        if not d or d[0] != mn:
            return False
        for k, v in kw.items():
            if d[1].get(k) != v:
                return False
        return True

    ok = (ins(0x0ACB20, 'borh', u4=2) and ins(0x0ACB22, 'bandh', u4=3)
          and ins(0x0ACB24, 'ldi:8', i8=8, ri=4)
          and ins(0x0ACB26, 'ldi:8', i8=0, ri=5)
          and ins(0x0ACB28, 'ldi:8', i8=0xE9, ri=12)
          and ins(0x0ACB2A, 'extsb', ri=12)
          and ins(0x0ACB2C, 'int', u8=0x40)
          and ins(0x0ACB2E, 'bra'))
    check('static: 0x0ACB20..0x0ACB2E 序列为 borh/bandh -> r4=8,r5=0 -> '
          'r12=0xE9 -> extsb -> int #0x40 -> bra',
          ok, str([(hex(p), dec(fw, p)) for p in
                   (0xACB20, 0xACB22, 0xACB24, 0xACB26, 0xACB28, 0xACB2A,
                    0xACB2C, 0xACB2E)]))

    hdr = u32be(fw, 0xFE00C)
    w0 = u32be(fw, TASK_DESC8)
    w1 = u32be(fw, TASK_DESC8 + 4)
    w4 = u32be(fw, TASK_DESC8 + 0x10)
    w5 = u32be(fw, TASK_DESC8 + 0x14)
    check('static: A 任务描述表头 0xFE00C=0x000C001C，记录 7 (0xFE0D4): '
          'TCB=0x45B30、w1=0x00080004(tid8,pri4)、入口=0x0ACC32、栈块=0x4699C',
          hdr == 0x000C001C and w0 == TCB8 and w1 == 0x00080004
          and w4 == 0x0ACC32 and w5 == STACK8,
          'hdr=0x%08X w0=0x%08X w1=0x%08X w4=0x%08X w5=0x%08X'
          % (hdr, w0, w1, w4, w5))

    slot_val = u32be(fw, VEC40_SLOT)
    entry_off = 2 * sx(0xE9, 8)
    ent_va = SVC_TABLE + entry_off
    ent = u16be(fw, ent_va)
    tgt = SVC_TABLE + sx(ent, 16)
    h0 = dec(fw, SVC_STA_TSK)
    check('static: vec 0x40 槽 0xFFEFC=0x0FE3C0；svc 0xE9 表项@0x%06X=0x%04X '
          '-> 0x%06X，目标首条为 st（非 ret 空桩）'
          % (ent_va, ent, tgt),
          slot_val == SVC_DISPATCH and tgt == SVC_STA_TSK
          and bool(h0) and h0[0] == 'st',
          'slot=0x%08X entry=0x%04X tgt=0x%06X h0=%s'
          % (slot_val, ent, tgt, h0))
    REPORT['static'] = {
        'acafe_block': [{'pc': '0x%06X' % p, 'mn': dec(fw, p)[0],
                         'vals': dec(fw, p)[1]} for p in
                        (0xACB20, 0xACB22, 0xACB24, 0xACB26, 0xACB28,
                         0xACB2A, 0xACB2C, 0xACB2E)],
        'task_desc_8': {'hdr': '0x%08X' % hdr, 'w0_tcb': '0x%08X' % w0,
                        'w1': '0x%08X' % w1, 'w4_entry': '0x%08X' % w4,
                        'w5_stack': '0x%08X' % w5},
        'svc_40': {'slot': '0x%08X' % slot_val,
                   'svc_table': '0x%06X' % SVC_TABLE,
                   'entry_0xE9_va': '0x%06X' % ent_va,
                   'entry': '0x%04X' % ent,
                   'target': '0x%06X' % tgt},
    }
    static_info('static', 'A 侧 sys_sta_tsk 入口 0x0FEA38 由 vec 0x40 槽 0xFFEFC -> '
                '0x0FE3C0 分派，svc 0xE9 表项 0xFE38A=0x0680 -> 0x0FE3B8+0x0680=0x0FEA38')
    return fw


# --------------------------- 动态受控配方（同 R41-C） ---------------------------
def build_env():
    base = dict(
        D300_A_ADC='1', D300_A_TICK='1', D300_TIMER_VEC='0x2B',
        D300_TIMER_MS='2', D300_A_DISPATCH='1',
        D300_A_UART1='1', D300_A_UART1_IRQ='1',
        D300_A_D592='1', D300_A_AF='1')
    full = dict(base)
    full.update(D300_A_UART3='1', D300_A_UART3_IRQ='1',
                D300_A_XFER524='1', D300_A_XFER534='1',
                D300_A_RLT50='1', D300_A_TICK2='1',
                D300_TIMER2_VEC='0x13', D300_TIMER2_MS='2400')
    return full


U3_FRAMES = [[0x01, 0x00, 0xFE], [0x02, 0x00, 0x00], [0x03, 0x00, 0x00]]


def accept_loop(servers, conns, stop):
    while not stop.is_set():
        for path, srv in servers.items():
            if path in conns:
                continue
            try:
                srv.settimeout(0.2)
                c, _ = srv.accept()
                conns[path] = c
            except socket.timeout:
                pass
            except OSError:
                return


def feed_u3(conns, stop, frames, log_path):
    path = None
    for k in conns:
        if 'uart3' in k:
            path = k
    if not path:
        return
    c = conns[path]
    armed = False
    dl = time.time() + 20.0
    pending = list(frames)
    while time.time() < dl and not stop.is_set():
        try:
            txt = open(log_path, encoding='utf-8', errors='replace').read()
        except OSError:
            txt = ''
        if '受理中断 vec=0x13' in txt:
            armed = True
        if armed and pending:
            try:
                c.sendall(bytes(pending[0]))
            except OSError:
                return
            pending.pop(0)
            if pending:
                time.sleep(1.4)
        time.sleep(0.03)


def log_tail_has_reg(log_path, needle=b'FR: REG pc=0x000acb2e'):
    try:
        with open(log_path, 'rb') as f:
            f.seek(0, 2)
            sz = f.tell()
            f.seek(max(0, sz - 131072))
            return needle in f.read()
    except OSError:
        return False


def parse_trace(path):
    counts = {}
    first = {}
    total = 0
    if not os.path.exists(path):
        return {'counts': {}, 'first': {}, 'total_steps': 0}
    with open(path, 'rb') as f:
        for ln in f:
            pp = ln.split()
            if len(pp) < 2:
                continue
            try:
                step = int(pp[0])
                pc = int(pp[1], 16)
            except ValueError:
                continue
            total = max(total, step)
            lab = MON.get(pc)
            if lab is not None:
                counts[lab] = counts.get(lab, 0) + 1
                if lab not in first:
                    first[lab] = step
    return {'counts': counts, 'first': first, 'total_steps': total}


def parse_reglog(log_bytes, pc):
    out, raw = [], []
    for chunk in log_bytes.splitlines():
        m = REG_RE.search(chunk.decode('utf-8', 'replace'))
        if not m:
            continue
        if int(m.group(1), 16) != pc:
            continue
        line_txt = chunk.decode('utf-8', 'replace')
        sm = REG_STEP_RE.search(line_txt)
        regs = {'ps': int(m.group(2), 16),
                'steps': int(sm.group(1)) if sm else None}
        for i in range(16):
            regs['r%d' % i] = int(m.group(3 + i), 16)
        out.append(regs)
        raw.append(line_txt)
    return out, raw


def parse_dump(log_bytes):
    lines = log_bytes.decode('utf-8', 'replace').splitlines()
    meta = None
    data = []
    pending = False
    for ln in lines:
        m = DUMP_RE.search(ln)
        if m:
            meta = {'addr': '0x%08X' % int(m.group(1), 16),
                    'len': int(m.group(2)),
                    'pc': '0x%06X' % int(m.group(3), 16),
                    'step': int(m.group(4))}
            pending = True
            data = []
            continue
        if pending:
            hm = DUMP_HEX_RE.match(ln)
            if hm:
                data.extend(int(x, 16) for x in hm.group(2).split())
            elif ln.strip() and not ln.startswith('  '):
                pending = False
    return meta, bytes(data)


def hmp_regs(mon):
    try:
        hmp = pff.Hmp(mon)
        rr = hmp.cmd('info registers')
        mpc = re.search(r'PC=([0-9a-fA-F]+)', rr)
        msp = re.search(r'SSP=([0-9a-fA-F]+)', rr)
        return {'pc': ('0x%06X' % int(mpc.group(1), 16)) if mpc else None,
                'ssp': ('0x%06X' % int(msp.group(1), 16)) if msp else None}
    except Exception as exc:
        return {'error': 'monitor: %r' % exc}


def gread(g, addr, length, warn):
    try:
        return bytes(g.read(addr, length))
    except Exception as exc:
        warn.append('gdb read 0x%X+%d: %r' % (addr, length, exc))
        return b''


def run_case():
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix='r45a_', dir=WORK)
    mon = os.path.join(tmp, 'mon.sock')
    log = os.path.join(tmp, 'qemu.log')
    trace = os.path.join(tmp, 'trace.tr')
    watch_log = os.path.join(tmp, 'watch.log')
    err = os.path.join(tmp, 'err.txt')
    port = pnf.free_port()

    env_kw = build_env()
    servers, conns = {}, {}
    for name in ('D300_A_UART1', 'D300_A_UART3'):
        if env_kw.get(name) == '1':
            sp = os.path.join(tmp, name.lower() + '.sock')
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sp)
            srv.listen(1)
            servers[sp] = srv
            env_kw[name + '_SOCK'] = sp

    env = pnf.base_env(**env_kw)
    env['D300_WATCH'] = '0x%X' % SLOT
    env['D300_WATCH_LEN'] = '4'
    env['D300_WATCH_LOG'] = watch_log

    stop_ev = threading.Event()
    threading.Thread(target=accept_loop, args=(servers, conns, stop_ev),
                     daemon=True).start()
    threading.Thread(target=feed_u3, args=(conns, stop_ev, U3_FRAMES, log),
                     daemon=True).start()

    cmd = [QEMU, '-M', 'd300-a', '-bios', FWA, '-display', 'none', '-S',
           '-gdb', 'tcp:127.0.0.1:%d' % port,
           '-monitor', 'unix:%s,server=on,wait=off' % mon,
           '-serial', 'none', '-D', log, '-d', 'unimp',
           '-global', 'fr-cpu.trace-insn=%d' % MAX_STEPS,
           '-global', 'fr-cpu.trace-file=%s' % trace,
           '-global', 'fr-cpu.reglog-on-pc=0x%X' % 0x0ACB2E,
           '-global', 'fr-cpu.reglog-max=%d' % REGLOG_MAX,
           '-global', 'fr-cpu.dumpmem-on-pc=0x%X' % 0x0ACB2C,
           '-global', 'fr-cpu.dumpmem-addr=0x%X' % TCB8,
           '-global', 'fr-cpu.dumpmem-len=0x%X' % 0x2C,
           '-global', 'fr-cpu.dumpmem-after=0',
           '-global', 'fr-cpu.inject-at-step=%d' % INJECT_AT,
           '-global', 'fr-cpu.inject-vec=0x%x' % VEC,
           '-global', 'fr-cpu.inject-level=0x10',
           '-global', 'fr-cpu.inject-force=1',
           '-global', 'fr-cpu.inject-set-addr=0x%X' % SLOT,
           '-global', 'fr-cpu.inject-set-mask=0x000A',
           '-global', 'fr-cpu.inject-set2-addr=0x%X' % (SLOT + 2),
           '-global', 'fr-cpu.inject-set2-mask=0xD430']

    ef = open(err, 'w')
    p = None
    g = None
    warnings = []
    result = {
        'env': {k: v for k, v in env_kw.items()
                if k.startswith('D300_') and not k.endswith('_SOCK')},
        'trace_limit': MAX_STEPS,
        'inject': {'vec': '0x%02X' % VEC, 'level': '0x10', 'force': True,
                   'at_step': INJECT_AT},
        'slot_preset': {'target': '0x0AD430',
                        'method': 'inject-set/inject-set2 半字 OR（CPU 侧 '
                                  'address_space store）',
                        'hw0_addr': '0x%X' % SLOT, 'hw0_mask': '0x000A',
                        'hw1_addr': '0x%X' % (SLOT + 2),
                        'hw1_mask': '0xD430'},
        'watch_shadow': {'addr': '0x%X' % SLOT, 'len': 4,
                         'note': 'D300_WATCH 复刻 R41-C 配方（不改语义）'},
        'reglog_pc': '0x0ACB2E', 'dumpmem_pc': '0x0ACB2C',
    }
    tcb_imm = tcb_late = b''
    stack_imm = stack_late = b''
    bitmap_imm = bitmap_late = b''
    final_imm = final_late = {}
    reg_found = False
    t0 = time.time()
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()
        while time.time() - t0 < REG_DETECT_WALL:
            time.sleep(0.02)
            if log_tail_has_reg(log):
                reg_found = True
                break
            if p.poll() is not None:
                break
        result['reg_detected'] = reg_found
        result['detect_wall_sec'] = round(time.time() - t0, 2)
        result['stopped_by'] = 'trap_return' if reg_found else 'no_reg'
        try:
            g.interrupt()
        except Exception as exc:
            warnings.append('gdb interrupt#1: %r' % exc)
        time.sleep(0.08)
        tcb_imm = gread(g, TCB8, 0x2C, warnings)
        stack_imm = gread(g, STACK8, 0x40, warnings)
        bitmap_imm = gread(g, BITMAP, 2, warnings)
        final_imm = hmp_regs(mon)

        if reg_found and p.poll() is None:
            try:
                g.cont()
                time.sleep(RESUME_SEC)
                g.interrupt()
                time.sleep(0.08)
                result['resume_sec'] = RESUME_SEC
            except Exception as exc:
                warnings.append('resume/interrupt#2: %r' % exc)
            tcb_late = gread(g, TCB8, 0x2C, warnings)
            stack_late = gread(g, STACK8, 0x40, warnings)
            bitmap_late = gread(g, BITMAP, 2, warnings)
            final_late = hmp_regs(mon)

        log_bytes = b''
        try:
            log_bytes = open(log, 'rb').read()
        except OSError:
            pass
        tr = parse_trace(trace)
        # trace 在 trace-insn 上限处留下半行时，最后完整行会略小于上限；
        # 以 2000 步容差判定“触及上限”。
        tr['truncated'] = tr['total_steps'] >= MAX_STEPS - 2000
        result['trace'] = tr
        result['final_immediate'] = final_imm
        result['final_late'] = final_late
        result['gdb_immediate'] = {
            'tcb8_hex': tcb_imm.hex(), 'tcb8_words': words_be(tcb_imm),
            'tcb8_state_word_off8': state_of(tcb_imm),
            'stack8_hex': stack_imm.hex(),
            'stack8_nonzero': any(stack_imm),
            'bitmap_41a56_hex': bitmap_imm.hex(),
        }
        result['gdb_late'] = {
            'tcb8_hex': tcb_late.hex(), 'tcb8_words': words_be(tcb_late),
            'tcb8_state_word_off8': state_of(tcb_late),
            'stack8_hex': stack_late.hex(),
            'stack8_nonzero': any(stack_late),
            'bitmap_41a56_hex': bitmap_late.hex(),
        }

        accepts = {}
        rlt_arms = rlt_fires = rlt_under = 0
        inject = None
        for ln in log_bytes.splitlines():
            s = ln.decode('utf-8', 'replace')
            am = ACCEPT_RE.search(s)
            if am:
                k = '0x%02X' % int(am.group(1), 16)
                accepts[k] = accepts.get(k, 0) + 1
            if RLT_ARM.search(s):
                rlt_arms += 1
            if RLT_FIRE.search(s):
                rlt_fires += 1
            if RLT_UNDER.search(s):
                rlt_under += 1
            im = INJECT_RE.search(s)
            if im:
                inject = {'vec': '0x%02X' % int(im.group(1), 16),
                          'level': '0x%02X' % int(im.group(2), 16),
                          'step': int(im.group(3))}
        result['log'] = {'accepts': accepts, 'rlt50_arms': rlt_arms,
                         'rlt50_fires': rlt_fires,
                         'rlt50_underflow': rlt_under,
                         'bytes': len(log_bytes)}
        result['inject']['fired'] = inject is not None
        if inject:
            result['inject'].update(inject)

        dump_meta, dump_data = parse_dump(log_bytes)
        result['tcb8_pre_dump'] = {
            'meta': dump_meta, 'hex': dump_data.hex(),
            'words': words_be(dump_data),
            'state_word_off8': state_of(dump_data),
        }
        regs, raw = parse_reglog(log_bytes, 0x0ACB2E)
        result['reglog_b2e'] = {'count': len(regs),
                                'samples': regs[:REGLOG_MAX],
                                'raw': raw[:REGLOG_MAX]}
        if regs:
            r0 = regs[0]
            result['reglog_b2e']['first'] = {
                'steps': r0.get('steps'),
                'r0': '0x%08X' % r0['r0'], 'r1': '0x%08X' % r0['r1'],
                'r4': '0x%08X' % r0['r4'], 'r5': '0x%08X' % r0['r5'],
                'r12': '0x%08X' % r0['r12'], 'r13': '0x%08X' % r0['r13'],
                'ps': '0x%08X' % r0['ps'],
            }
    finally:
        result['warnings'] = warnings
        stop_ev.set()
        try:
            if g is not None:
                g.close()
        except OSError:
            pass
        try:
            if p is not None:
                p.terminate()
                p.wait(timeout=5)
        except (OSError, ProcessLookupError, subprocess.TimeoutExpired):
            pass
        try:
            ef.close()
        except OSError:
            pass
        for srv in servers.values():
            try:
                srv.close()
            except OSError:
                pass
        for c in conns.values():
            try:
                c.close()
            except OSError:
                pass
        if os.environ.get('D300_R45_KEEP', '0') != '1':
            shutil.rmtree(tmp, ignore_errors=True)
    return result


ART = str(REPO / 'results' / 'analysis' / 'artifacts' / 'r45_a_task8_tcb')
WORK = os.environ.get('D300_R45_WORK', '/home/poohfch/d300work/r45_a_task8_tcb')


def main():
    static_checks()
    dyn = run_case()
    REPORT['dynamic'] = dyn
    tr = dyn.get('trace', {})
    cnt = tr.get('counts', {})
    first = tr.get('first', {})
    info('dynamic', 'QEMU 1 例：stopped_by=%s reg_detected=%s total_trace_steps=%d '
         'truncated=%s'
         % (dyn.get('stopped_by'), dyn.get('reg_detected'),
            tr.get('total_steps'), tr.get('truncated')))
    info('dynamic', '锚点命中计数：%s' % json.dumps(cnt, ensure_ascii=False))
    info('dynamic', '首达步：%s' % json.dumps(first, ensure_ascii=False))
    info('dynamic', 'vec 受理：%s' % json.dumps(dyn.get('log', {}).get('accepts', {})))
    info('dynamic', 'inject=%s' % json.dumps(dyn.get('inject', {}),
                                              ensure_ascii=False))
    pre = dyn.get('tcb8_pre_dump', {})
    gi = dyn.get('gdb_immediate', {})
    gl = dyn.get('gdb_late', {})
    info('dynamic', 'TCB8 trap 前 dumpmem: %s words=%s'
         % (pre.get('meta'), pre.get('words')))
    info('dynamic', 'TCB8 紧邻 trap 后 gdb: %s state(+8)=%s'
         % (gi.get('tcb8_words'), gi.get('tcb8_state_word_off8')))
    info('dynamic', 'TCB8 resume 1.5s 后 gdb: %s state(+8)=%s stack8_nonzero=%s '
         'bitmap=%s'
         % (gl.get('tcb8_words'), gl.get('tcb8_state_word_off8'),
            gl.get('stack8_nonzero'), gl.get('bitmap_41a56_hex')))
    info('dynamic', '紧邻/稍后 PC：%s / %s'
         % (json.dumps(dyn.get('final_immediate'), ensure_ascii=False),
            json.dumps(dyn.get('final_late'), ensure_ascii=False)))
    rg = dyn.get('reglog_b2e', {})
    info('dynamic', 'reglog@0x0ACB2E count=%s first=%s'
         % (rg.get('count'), rg.get('first')))

    check('dynamic: inject 在 step 1,500,000 触发，vec=0x19',
          bool(dyn.get('inject', {}).get('fired'))
          and dyn['inject'].get('step') == INJECT_AT
          and dyn['inject'].get('vec') == '0x19',
          json.dumps(dyn.get('inject', {}), ensure_ascii=False))
    check('dynamic: 0x0ACB2E int 返回点 reglog 抓到（sys_sta_tsk 返回）',
          rg.get('count', 0) >= 1 and bool(rg.get('first')),
          str(rg.get('raw', [])[:1]))
    check('dynamic: dumpmem@0x0ACB2C 抓到 trap 前 TCB8 0x2C 字节',
          pre.get('meta') is not None and len(pre.get('hex', '')) == 0x2C * 2,
          str(pre.get('meta')))
    check('dynamic: trap 前 TCB8 state(+8)==0x00000010（休眠态）',
          pre.get('state_word_off8') == '0x00000010',
          'pre state=%s' % pre.get('state_word_off8'))
    check('dynamic: trap 后紧邻 gdb 读到 TCB8 0x2C 字节',
          len(gi.get('tcb8_hex', '')) == 0x2C * 2,
          str(dyn.get('warnings')))
    check('dynamic: trace 锚点 0x0FEA38（sys_sta_tsk 实现入口）命中 >=1 次',
          cnt.get('sys_sta_tsk', 0) >= 1,
          'sys_sta_tsk=%s first=%s' % (cnt.get('sys_sta_tsk'),
                                       first.get('sys_sta_tsk')))
    first_r = rg.get('first') or {}
    check('dynamic: 返回点 0x0ACB2E 的 R12 err_code == 0（sys_sta_tsk(8,0) 成功）',
          first_r.get('r12') == '0x00000000' and first_r.get('r4') == '0x00000008'
          and first_r.get('r5') == '0x00000000',
          str(first_r))
    check('dynamic: Task8 入口 0x0ACC32 在 trace 窗口内命中 >=1 次（trap 返回后 '
          '+92 步量级进入任务体）',
          cnt.get('task8_entry', 0) >= 1,
          'task8_entry=%s first=%s' % (cnt.get('task8_entry'),
                                        first.get('task8_entry')))

    err_code = first_r.get('r12')
    post_state = gi.get('tcb8_state_word_off8')
    late_state = gl.get('tcb8_state_word_off8')
    REPORT['conclusion'] = {
        'trap_return_reglog': first_r,
        'tcb8_pre_state': pre.get('state_word_off8'),
        'tcb8_post_immediate_state': post_state,
        'tcb8_post_late_state': late_state,
        'tcb8_state_changed_immediate': (pre.get('state_word_off8') is not None
                                         and post_state is not None
                                         and pre.get('state_word_off8') != post_state),
        'tcb8_state_changed_late': (pre.get('state_word_off8') is not None
                                    and late_state is not None
                                    and pre.get('state_word_off8') != late_state),
        'return_point_r12_err_code': err_code,
        'sta_tsk_trap_trace_hits': cnt.get('sta_tsk_trap', 0),
        'sys_sta_tsk_trace_hits': cnt.get('sys_sta_tsk', 0),
        'after_sta_trap_trace_hits': cnt.get('after_sta_trap', 0),
        'task8_entry_hits_in_window': cnt.get('task8_entry', 0),
        'task8_entry_first_step': first.get('task8_entry'),
        'after_sta_trap_first_step': first.get('after_sta_trap'),
        'delta_after_sta_to_task8_steps': (
            first.get('task8_entry') - first.get('after_sta_trap')
            if first.get('task8_entry') is not None
            and first.get('after_sta_trap') is not None else None),
        'trace_first_steps': first,
        'trace_post_trap_window_steps': (
            tr.get('total_steps') - first.get('sta_tsk_trap')
            if first.get('sta_tsk_trap') is not None else None),
        'stack8_nonzero_immediate': gi.get('stack8_nonzero'),
        'stack8_nonzero_late': gl.get('stack8_nonzero'),
        'bitmap_41a56_immediate': gi.get('bitmap_41a56_hex'),
        'bitmap_41a56_late': gl.get('bitmap_41a56_hex'),
        'boundary': {
            'total_trace_steps': tr.get('total_steps'),
            'trace_truncated': tr.get('truncated'),
            'detect_wall_sec': dyn.get('detect_wall_sec'),
            'resume_sec': dyn.get('resume_sec'),
            'trace_limit': MAX_STEPS,
            'inject_at': INJECT_AT,
            'note': 'inject-vec 0x19（force）+ 槽 0x3F040 预置 0x0AD430 属诊断'
                    '激励/内存反事实；不充自然启动、硅级外设时序或真机证明。',
        },
    }
    REPORT['open_items'] = [
        '判定 sys_sta_tsk 成功（r12=0）后 TCB8 状态字是否在紧邻窗口内变化，'
        '需结合 gdb_immediate / gdb_late 两个采样与 trace 窗口解读；'
        '若 0x0ACC32 在窗口内 0 命中，只能说明该 trace 窗口未进入入口，'
        '不能外推为永不调度',
        '自然 B/A 启动的 0x0ACB28 到达条件仍未闭环',
    ]
    REPORT['summary'] = {
        'pass': CHK['pass'], 'fail': CHK['fail'], 'infos': len(INFOS),
        'static': len(STATIC), 'local_qemu_runs': 1,
        'trace_limit': MAX_STEPS,
    }
    os.makedirs(ART, exist_ok=True)
    outpath = Path(ART) / 'r45_a_task8_tcb.json'
    outpath.write_text(json.dumps(REPORT, ensure_ascii=False, indent=1),
                       encoding='utf-8')
    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d' % (
        CHK['pass'], CHK['fail'], len(INFOS), len(STATIC)))
    return 0 if not CHK['fail'] else 1


if __name__ == '__main__':
    sys.exit(main())