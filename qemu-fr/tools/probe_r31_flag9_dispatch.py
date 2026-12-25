#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r31_flag9_dispatch.py —— R31-C（tag=flag9_dispatch）：
`0x0AD7BE` 分派入口/函数边界、`0x0E6CC8` 指针表索引计算与索引变量、
`0x3F407` bit7 六个置位站点的门控与动态命中归属。

背景（R27/R28/R29/R30，`r30_flag9_tail_bit7.md`）：
  `0x3F407` bit7 置位 6 处：`0x0AD7FC/0x0AEC2E/0x0AECD6/0x0AEDA2/0x0AF45C/0x0B7FE2`；
  清位 6 处：`0x0AD816/0x0AE124/0x0AEE5E/0x0AF030/0x0AF2EC/0x0AF72C`。
  倒计时字节 `0x458FF` 重武装 `0xFA=250`（5 处），handler `0x0AF6C8` 读-减-回写、
  归零置 flag10（掩码 `0x800/1/0x200`），尾部清自身 bit7；该链与 `0x3F40D` bit2→
  flag9 `0x8000` 链独立。R30 遗留：`0x0AD7BE` 分派入口、表索引来源、bit7 外设事件类型未定。

本轮只读：静态反汇编 + trace PC 命中计数 + gdb 终态读 RAM（不写 RAM/IRQ，不挂 gdb 软断点）。
边界：未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` C/H；未重建；未做 git 写操作；
未改 KNOWN_ISSUES/README/既有报告。诊断激励例（RLT50 vec `0x19`、TICK2 vec `0x13`、
手工 UART3 帧）不等同真实 D300 硬件时序、自然启动路径或真机行为。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/probe_r31_flag9_dispatch.py
    --keep  保留 WORK 临时目录（默认结束 rmtree）
退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import argparse
import collections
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

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
if os.path.join(REPO, 'emu') not in sys.path:
    sys.path.insert(0, os.path.join(REPO, 'emu'))

import probe_natural_fat32 as pnf  # Gdb / base_env / free_port 复用
import probe_fw_update_full as pf  # Hmp 复用

QEMU = os.environ.get('QEMU') or '/home/poohfch/qemu/build-fr/qemu-system-fr'
FWA = os.environ.get('FWA', os.path.join(REPO, 'data', 'A3000111.bin'))
ART = Path(REPO) / 'results' / 'analysis' / 'artifacts' / 'r31_flag9_dispatch'
WORK = os.environ.get('D300_R31_WORK', '/home/poohfch/d300work/r31_flag9_dispatch')

BASE = 0x80000
TBR = 0xFFC00
PAIRS = 7
INTERVAL = 0.20
TRACE_LIMIT = 40_000_000

# ---- R30 已复核锚点 ----
GATE_LO = 0x3F401
GATE_HI = 0x3F40D
GATE_7 = 0x3F407
CNT_BIT7 = 0x458FF
EVENT_CODE = 0x3F4CA
HANDLER = 0x0AF6C8

SET_SITES = {
    '0x0AD7FC': 0x0AD7FC,
    '0x0AEC2E': 0x0AEC2E,
    '0x0AECD6': 0x0AECD6,
    '0x0AEDA2': 0x0AEDA2,
    '0x0AF45C': 0x0AF45C,
    '0x0B7FE2': 0x0B7FE2,
}
CLR_SITES = {
    '0x0AD816': 0x0AD816,
    '0x0AE124': 0x0AE124,
    '0x0AEE5E': 0x0AEE5E,
    '0x0AF030': 0x0AF030,
    '0x0AF2EC': 0x0AF2EC,
    '0x0AF72C': 0x0AF72C,
}

# 链上函数（状态分派器 / 事件码分派器 / 表函数 / 间接调用者）
CHAIN_FUNCS = {
    '0x0AD752': 0x0AD752,   # 状态分派器（0x458D9>>5 分支）
    '0x0AD7BE': 0x0AD7BE,   # 站点函数（prologue 0x0AD7BE/0x0AD7C0/0x0AD7C2/enter@0x0AD7C4）
    '0x0AEBAA': 0x0AEBAA,   # 事件码分派器（读 0x3F4CA，索引表 0x0E6CC8）
    '0x0AE4B8': 0x0AE4B8,   # 间接调用 0x0AF436（R12@0x0AEB66）
    '0x0ADE7E': 0x0ADE7E,   # 间接调用 0x0AF436（R12@0x0ADEA8）
    '0x0AF436': 0x0AF436,   # 第四重武装/置位函数
    '0x0B7F6C': 0x0B7F6C,   # 第六置位站点函数
    '0x0AEBC4': 0x0AEBC4,   # 表项 code 0x20
    '0x0AEC84': 0x0AEC84,   # 表项 code 0x21
    '0x0AED1E': 0x0AED1E,   # 表项 code 0x26
}

ANCHORS = {}
ANCHORS.update(SET_SITES)
ANCHORS.update(CLR_SITES)
ANCHORS['handler_0AF6C8'] = HANDLER
ANCHORS.update(CHAIN_FUNCS)

TABLE_DISP = 0x0E6CC8
TABLE_FIRST = 0x0E6CC0

ACCEPT_RE = re.compile(r'受理中断 vec=0x([0-9A-Fa-f]+)')
LOGW_RE = re.compile(
    r'FR: 观察 0x([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+)（pc=0x([0-9A-Fa-f]+) '
    r'steps=(\d+)）')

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


# --------------------------------------------------------------------------- #
# 静态反汇编
# --------------------------------------------------------------------------- #
WRITE_MN = {'stb', 'sth', 'st'}
RMW_MN = {'bandl', 'bandh', 'borl', 'borh', 'beorl', 'beorh'}
TRACK_BRK = {'ldi:20', 'ldi:32', 'ldi:8', 'mov', 'ldub', 'lduh', 'ld'}


def rmw_bits(mn, u4):
    if u4 is None:
        return [], []
    if mn == 'bandl':
        mask = u4 | 0xF0
        return [], [b for b in range(8) if not (mask >> b & 1)]
    if mn == 'bandh':
        mask = ((u4 << 4) | 0x0F) & 0xFF
        return [], [b for b in range(8) if not (mask >> b & 1)]
    if mn == 'borl':
        return [b for b in range(4) if u4 >> b & 1], []
    if mn == 'borh':
        return [b + 4 for b in range(4) if u4 >> b & 1], []
    return [], []


def decode_fw():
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
    return fw, ins


def call_target(pc, v):
    rel = v.get('rel12', v.get('rel9'))
    if rel is None:
        return None
    return (pc + 2 + rel * 2) & 0xFFFFFFFF


def func_start(ins, i):
    for k in range(i, -1, -1):
        if ins[k][1] in ('ret:d', 'reti', 'ret'):
            return ins[k + 1][0]
    return ins[0][0]


def dump_body(ins, entry, maxn=320):
    rows = []
    started = False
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


def callers_of(ins, fw, func):
    direct, indirect, loaded = [], [], {}
    for pc, mn, v, _ in ins:
        if mn == 'ldi:20' and v.get('i20') == func:
            loaded[v.get('ri')] = pc
        elif mn == 'ldi:32' and v.get('i32') == func:
            loaded[v.get('ri')] = pc
        elif mn in ('call', 'call:d', 'jmp'):
            t = call_target(pc, v)
            if t == func:
                direct.append('0x%06X' % pc)
            elif v.get('ri') in loaded:
                indirect.append('0x%06X(ldi@0x%06X)' % (pc, loaded.pop(v['ri'])))
    ptrs = []
    for o in range(0, len(fw) - 3):
        if struct.unpack('>I', fw[o:o + 4])[0] == func:
            ptrs.append('0x%06X' % (BASE + o))
    return {'direct': direct, 'indirect': indirect, 'ptrs': ptrs}


def row_dict(p, m, v):
    imm = v.get('i20', v.get('i32', v.get('i8')))
    tgt = call_target(p, v) if m in ('call', 'call:d') else None
    return {
        'pc': '0x%06X' % p, 'mn': m,
        'imm': ('0x%X' % imm) if imm is not None else None,
        'u4': v.get('u4'), 'ri': v.get('ri'), 'rj': v.get('rj'),
        'u8': v.get('u8'),
        'target': ('0x%06X' % tgt) if tgt else None,
    }


def gate_writers(ins, fw, gate):
    refs = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get('i20', v.get('i32', v.get('i8')))
        if imm == gate:
            refs.append(i)
    writers = []
    for i in refs:
        pc0, mn0, v0, _ = ins[i]
        reg = v0.get('ri')
        if reg is None:
            continue
        for j in range(i + 1, min(i + 20, len(ins))):
            pc2, mn2, v2, _ = ins[j]
            dest = v2.get('ri', v2.get('rj'))
            if mn2 in TRACK_BRK and dest == reg:
                break
            if mn2 in RMW_MN and v2.get('ri') == reg:
                si = next(q for q, x in enumerate(ins) if x[0] == pc2)
                fs = func_start(ins, si)
                setb, clrb = rmw_bits(mn2, v2.get('u4'))
                writers.append({
                    'pc': '0x%06X' % pc2, 'kind': 'rmw', 'mn': mn2,
                    'u4': v2.get('u4'), 'set_bits': setb,
                    'clear_bits': clrb, 'func': '0x%06X' % fs,
                    'callers': callers_of(ins, fw, fs),
                })
            if mn2 in WRITE_MN and v2.get('rj') == reg:
                si = next(q for q, x in enumerate(ins) if x[0] == pc2)
                fs = func_start(ins, si)
                writers.append({
                    'pc': '0x%06X' % pc2, 'kind': 'store', 'mn': mn2,
                    'func': '0x%06X' % fs,
                    'callers': callers_of(ins, fw, fs),
                })
            if mn2 in ('ret', 'ret:d', 'enter', 'leave', 'reti'):
                break
    return writers


def event_code_refs(ins, fw, addr):
    """分类所有对事件码字节 0x3F4CA 的引用（读/写/RMW）。"""
    out = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get('i20', v.get('i32'))
        if imm != addr:
            continue
        reg = v.get('ri')
        kind = 'load_addr'
        store_pc = None
        for j in range(i + 1, min(i + 24, len(ins))):
            pc2, mn2, v2, _ = ins[j]
            dest = v2.get('ri', v2.get('rj'))
            if mn2 in TRACK_BRK and dest == reg:
                break
            if mn2 in WRITE_MN and v2.get('rj') == reg:
                kind = 'write'
                store_pc = '0x%06X' % pc2
                break
            if mn2 in RMW_MN and v2.get('ri') == reg:
                kind = 'rmw'
                store_pc = '0x%06X' % pc2
                break
            if mn2 in ('ret', 'ret:d', 'enter', 'leave', 'reti'):
                break
        out.append({
            'pc': '0x%06X' % pc, 'mn': mn, 'reg': reg,
            'access': kind, 'store_pc': store_pc,
        })
    return out


def static_census(ins, fw):
    writers = gate_writers(ins, fw, GATE_7)
    set_pcs = [w['pc'] for w in writers if 7 in w.get('set_bits', [])]
    clr_pcs = [w['pc'] for w in writers if 7 in w.get('clear_bits', [])]

    funcs = {}
    for label, entry in CHAIN_FUNCS.items():
        rows = dump_body(ins, entry)
        body, syscalls, tests = [], [], []
        for p, m, v in rows:
            body.append(row_dict(p, m, v))
            if m == 'int':
                syscalls.append(row_dict(p, m, v))
            if m in ('btstl', 'btsth'):
                tests.append(row_dict(p, m, v))
        funcs[label] = {
            'entry': '0x%06X' % entry,
            'callers': callers_of(ins, fw, entry),
            'rows': body, 'syscalls': syscalls, 'tests': tests,
        }

    # ROM 指针表 0x0E6CC0 .. 0x0E6D10
    rom_table = {}
    for a in range(TABLE_FIRST, 0x0E6D10, 4):
        w = struct.unpack('>I', fw[a - BASE:a - BASE + 4])[0]
        rom_table['0x%06X' % a] = '0x%08X' % w

    # 表项 → 置位站点映射（人工核对表内函数与站点函数归属）
    table_map = []
    for a in range(TABLE_DISP, 0x0E6D10, 4):
        w = struct.unpack('>I', fw[a - BASE:a - BASE + 4])[0]
        table_map.append({'addr': '0x%06X' % a, 'target': '0x%08X' % w,
                          'code': '0x%02X' % (0x20 + (a - TABLE_DISP) // 4)})

    refs_3f4ca = event_code_refs(ins, fw, EVENT_CODE)

    # 0x458FF 写者（重武装值）
    cnt_writers = []
    for i, (pc, mn, v, _) in enumerate(ins):
        imm = v.get('i20')
        if imm == CNT_BIT7:
            cnt_writers.append({'pc': '0x%06X' % pc, 'mn': mn, 'ri': v.get('ri')})

    return {
        'fw': os.path.basename(FWA), 'base': BASE, 'tbr': TBR,
        'gate_7_writers': writers,
        'gate_7_set_pcs': set_pcs, 'gate_7_clear_pcs': clr_pcs,
        'funcs': funcs, 'rom_table': rom_table, 'table_map': table_map,
        'event_code_refs': refs_3f4ca, 'cnt_bit7_writers': cnt_writers,
    }


# --------------------------------------------------------------------------- #
# 动态用例
# --------------------------------------------------------------------------- #
def parse_trace(path, targets):
    # targets 约定为 label -> pc；内部反转为 pc -> label。
    by_pc = {v: k for k, v in targets.items()}
    counts = collections.Counter()
    first = {}
    ordered = collections.defaultdict(list)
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
                lab = by_pc.get(pc)
                if lab is None:
                    continue
                counts[lab] += 1
                if lab not in first:
                    first[lab] = step
                ordered[pc].append(step)
    return dict(counts), first, total, dict(ordered)


def parse_logw(log):
    rows = []
    try:
        with open(log, encoding='utf-8', errors='replace') as f:
            for ln in f:
                m = LOGW_RE.search(ln)
                if m:
                    rows.append({'addr': '0x%s' % m.group(1).upper(),
                                 'val': '0x%s' % m.group(2).upper(),
                                 'pc': '0x%s' % m.group(3).upper(),
                                 'steps': int(m.group(4))})
    except OSError:
        pass
    return rows


def run_case(tag, env_kw, duration, targets, u3_frames=None,
             stop_pcs=None, wait_timeout=25.0, diagnostic=False):
    os.makedirs(WORK, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix='r31_%s_' % tag, dir=WORK)
    mon = os.path.join(tmp, 'mon.sock')
    log = os.path.join(tmp, 'qemu.log')
    trace = os.path.join(tmp, 'trace.tr')
    err_path = os.path.join(tmp, 'err.txt')
    port = pnf.free_port()
    servers, conns = {}, {}
    stop_ev = threading.Event()
    sent = {'u1': 0, 'u3': 0}
    threads = []

    env_kw = dict(env_kw)
    for name in ('D300_A_UART1', 'D300_A_UART3'):
        if env_kw.get(name) == '1':
            sp = os.path.join(tmp, name.lower() + '.sock')
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sp)
            srv.listen(1)
            servers[sp] = srv
            env_kw[name + '_SOCK'] = sp

    env = pnf.base_env(**env_kw)

    def accept_loop():
        while not stop_ev.is_set():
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

    def feed_u1():
        path = env_kw.get('D300_A_UART1_SOCK')
        if not path:
            return
        dl = time.time() + 8.0
        while path not in conns and time.time() < dl:
            time.sleep(0.02)
        c = conns.get(path)
        if c is None:
            return
        time.sleep(1.2)
        for _ in range(PAIRS):
            if stop_ev.is_set():
                return
            try:
                c.sendall(b'\x55\x57')
                sent['u1'] += 1
            except OSError:
                return
            time.sleep(INTERVAL)

    def feed_u3():
        path = env_kw.get('D300_A_UART3_SOCK')
        if not path or not u3_frames:
            return
        dl = time.time() + 8.0
        while path not in conns and time.time() < dl:
            time.sleep(0.02)
        c = conns.get(path)
        if c is None:
            return
        dl = time.time() + 20.0
        frames = list(u3_frames)
        while time.time() < dl and not stop_ev.is_set():
            try:
                txt = open(log, encoding='utf-8', errors='replace').read()
            except OSError:
                txt = ''
            if '受理中断 vec=0x13' in txt or '受理中断 vec=0x24' in txt:
                time.sleep(0.15)
                while frames and not stop_ev.is_set():
                    try:
                        c.sendall(bytes(frames[0]))
                        sent['u3'] += 1
                    except OSError:
                        return
                    frames.pop(0)
                    if frames:
                        time.sleep(0.4)
                return
            time.sleep(0.03)

    if servers:
        threading.Thread(target=accept_loop, daemon=True).start()
    if 'D300_A_UART1' in env_kw:
        t = threading.Thread(target=feed_u1, daemon=True)
        t.start()
        threads.append(t)
    if 'D300_A_UART3' in env_kw and u3_frames:
        t = threading.Thread(target=feed_u3, daemon=True)
        t.start()
        threads.append(t)

    cmd = [QEMU, '-M', 'd300-a', '-bios', FWA, '-display', 'none', '-S',
           '-gdb', 'tcp:127.0.0.1:%d' % port,
           '-monitor', 'unix:%s,server=on,wait=off' % mon,
           '-serial', 'none', '-D', log, '-d', 'unimp',
           '-global', 'fr-cpu.trace-insn=%d' % TRACE_LIMIT,
           '-global', 'fr-cpu.trace-file=%s' % trace,
           '-global', 'fr-cpu.logw-on-pc=0x%X' % HANDLER,
           '-global', 'fr-cpu.logw-addr=0x%X' % GATE_7]

    ef = open(err_path, 'w')
    p = None
    g = None
    stopped_by = 'duration'
    result = {'tag': tag, 'diagnostic': diagnostic,
              'env': {k: v for k, v in env_kw.items()
                      if k.startswith('D300_') and not k.endswith('_SOCK')},
              'u3_frames': u3_frames}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=ef,
                             start_new_session=True)
        g = pnf.Gdb(port)
        g.cont()
        if stop_pcs:
            t0 = time.time()
            f = None
            while f is None and time.time() - t0 < wait_timeout:
                if os.path.exists(trace):
                    f = open(trace, 'rb')
                    break
                time.sleep(0.01)
            hit = None
            if f is not None:
                tail = b''
                last = 0
                t1 = time.time()
                while time.time() - t1 < wait_timeout:
                    chunk = f.read(1 << 20)
                    if chunk:
                        lines = (tail + chunk).split(b'\n')
                        tail = lines[-1]
                        for ln in lines[:-1]:
                            pp = ln.split()
                            if len(pp) >= 2:
                                try:
                                    last = int(pp[0])
                                    if int(pp[1], 16) in stop_pcs:
                                        hit = int(pp[1], 16)
                                except ValueError:
                                    pass
                    else:
                        time.sleep(0.01)
                    if hit is not None:
                        break
                f.close()
            stopped_by = 'pc' if hit is not None else 'timeout'
            if hit is not None:
                time.sleep(0.15)
        else:
            time.sleep(duration)
        g.interrupt()
        time.sleep(0.15)

        gates = list(g.read(GATE_LO, GATE_HI - GATE_LO + 1))
        cnt7 = g.read(CNT_BIT7, 1)[0]
        evcode = g.read(EVENT_CODE, 1)[0]
        fl9 = g.read(0x45CB8, 16)
        rr = pf.Hmp(mon).cmd('info registers')
        m = re.search(r'PC=([0-9a-fA-F]+)', rr)
        pc_final = int(m.group(1), 16) if m else None

        counts, first, total, ordered = parse_trace(trace, targets)
        logw_rows = parse_logw(log)

        accepts = collections.Counter()
        try:
            lines = open(log, encoding='utf-8', errors='replace').read().splitlines()
        except OSError:
            lines = []
        for ln in lines:
            am = ACCEPT_RE.search(ln)
            if am:
                accepts[am.group(1).upper()] += 1

        result['mem'] = {
            'gate_bytes': ['%02X' % b for b in gates],
            'gate_7_3F407': gates[GATE_7 - GATE_LO],
            'cnt_bit7_458FF': cnt7,
            'event_code_3F4CA': '0x%02X' % evcode,
            'flag9': bytes(fl9).hex(),
            'pc_final': ('0x%06X' % pc_final) if pc_final else None,
        }
        result['sent'] = dict(sent)
        result['accepts'] = dict(accepts)
        result['logw'] = logw_rows
        result['trace'] = {'total_steps': total,
                           'truncated': total >= TRACE_LIMIT,
                           'counts': counts, 'first': first,
                           'ordered': {'0x%06X' % k: v for k, v in ordered.items()}}
        result['stopped_by'] = stopped_by
        info('case_%s' % tag,
             'steps=%d truncated=%s accepts=%s sent=%s stopped=%s gate7=%02X '
             'cnt7=%02X evcode=%s' % (
                 total, result['trace']['truncated'], dict(accepts),
                 'u1=%d/u3=%d' % (sent['u1'], sent['u3']), stopped_by,
                 gates[GATE_7 - GATE_LO], cnt7, result['mem']['event_code_3F4CA']))
    finally:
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
        keep = os.environ.get('D300_R31_KEEP', '0') == '1'
        if not keep:
            for f in (trace, log, err_path):
                try:
                    os.remove(f)
                except OSError:
                    pass
            shutil.rmtree(tmp, ignore_errors=True)
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--extra-secs', type=float, default=1.0)
    ap.add_argument('--ctl-extra-secs', type=float, default=4.0)
    args = ap.parse_args()
    if args.keep:
        os.environ['D300_R31_KEEP'] = '1'

    if not os.path.exists(QEMU):
        print('FAIL  QEMU 不存在: %s' % QEMU, flush=True)
        sys.exit(2)
    if not os.path.exists(FWA):
        print('FAIL  固件不存在: %s' % FWA, flush=True)
        sys.exit(2)

    ART.mkdir(parents=True, exist_ok=True)
    fw, ins = decode_fw()
    census = static_census(ins, fw)

    # ---- 静态断言 ----
    check_static('static: 0x3F407 bit7 置位站点共 6 处（R29/R30 复现）',
                 len(census['gate_7_set_pcs']) == 6,
                 'set=%s' % census['gate_7_set_pcs'])
    check_static('static: 0x3F407 bit7 清位站点共 6 处（R29/R30 复现）',
                 len(census['gate_7_clear_pcs']) == 6,
                 'clr=%s' % census['gate_7_clear_pcs'])

    disp = census['funcs']['0x0AEBAA']
    disp_rows = disp['rows']
    loads_ev = [r for r in disp_rows if r['imm'] == '0x3F4CA']
    loads_tbl = [r for r in disp_rows if r['imm'] == '0xE6CC8']
    check_static('static: 分派器 0x0AEBAA 载入事件码 0x3F4CA',
                 len(loads_ev) >= 1, 'rows=%d' % len(loads_ev))
    check_static('static: 分派器 0x0AEBAA 载入表基址 0x0E6CC8',
                 len(loads_tbl) >= 1, 'rows=%d' % len(loads_tbl))

    tbl = {x['addr']: x['target'] for x in census['table_map']}
    check_static('static: 表项 0x0E6CC8=0x0AEBC4（code 0x20）',
                 tbl.get('0x0E6CC8') == '0x000AEBC4', 'v=%s' % tbl.get('0x0E6CC8'))
    check_static('static: 表项 0x0E6CCC=0x0AEC84（code 0x21）',
                 tbl.get('0x0E6CCC') == '0x000AEC84', 'v=%s' % tbl.get('0x0E6CCC'))
    check_static('static: 表项 0x0E6CE0=0x0AED1E（code 0x26）',
                 tbl.get('0x0E6CE0') == '0x000AED1E', 'v=%s' % tbl.get('0x0E6CE0'))

    # 0x3F4CA 静态引用：全部为读（无直接 store/RMW）
    writes = [r for r in census['event_code_refs'] if r['access'] != 'load_addr']
    check_static('static: 0x3F4CA 在 A 固件内无直接写/RMW 站点',
                 len(writes) == 0, 'writes=%s' % writes)

    # ---- 动态用例 ----
    base = dict(
        D300_A_ADC='1', D300_A_TICK='1', D300_TIMER_VEC='0x2B',
        D300_TIMER_MS='2', D300_A_DISPATCH='1',
        D300_A_UART1='1', D300_A_UART1_IRQ='1',
        D300_A_D592='1', D300_A_AF='1',
        D300_A_XFER524='1', D300_A_XFER534='1')
    full = dict(base)
    full.update(D300_A_UART3='1', D300_A_UART3_IRQ='1',
                D300_A_RLT50='1', D300_A_TICK2='1',
                D300_TIMER2_VEC='0x13', D300_TIMER2_MS='2400')

    duration = 1.2 + PAIRS * INTERVAL + args.extra_secs
    ctl_duration = 1.2 + PAIRS * INTERVAL + args.ctl_extra_secs
    cases = {}

    cases['natural_xfer'] = run_case(
        'natural_xfer', base, duration, ANCHORS)

    cases['diag_full_long'] = run_case(
        'diag_full_long', full, duration, ANCHORS,
        u3_frames=[[0x01, 0x00, 0xFE]], stop_pcs=[HANDLER],
        wait_timeout=25.0, diagnostic=True)

    no_both = dict(full)
    no_both.pop('D300_A_RLT50')
    no_both.pop('D300_A_TICK2')
    no_both.pop('D300_TIMER2_VEC', None)
    no_both.pop('D300_TIMER2_MS', None)
    cases['diag_no_both'] = run_case(
        'diag_no_both', no_both, ctl_duration, ANCHORS, diagnostic=True)

    # ---- 动态断言 ----
    nat = cases['natural_xfer']
    check('natural_xfer: trace 未截断',
          nat['trace']['truncated'] is False,
          'steps=%d' % nat['trace']['total_steps'])
    nh = nat['trace']['counts'].get('handler_0AF6C8', 0)
    check('natural_xfer: handler 0x0AF6C8 至少命中 1 次',
          nh >= 1, 'n=%d' % nh)

    long = cases['diag_full_long']
    check('diag_full_long: trace 未截断',
          long['trace']['truncated'] is False,
          'steps=%d' % long['trace']['total_steps'])
    lh = long['trace']['counts'].get('handler_0AF6C8', 0)
    check('diag_full_long: handler 命中不少于自然例',
          lh >= nh, 'long=%d natural=%d' % (lh, nh))

    nb = cases['diag_no_both']
    check('diag_no_both: trace 未截断',
          nb['trace']['truncated'] is False,
          'steps=%d' % nb['trace']['total_steps'])

    # 站点命中归属 INFO（观测计数，不计 PASS）
    for tag, c in cases.items():
        cc = c['trace']['counts']
        info('sites_%s' % tag,
             'handler=%d set=%s clr=%s' % (
                 cc.get('handler_0AF6C8', 0),
                 {k: cc.get(k, 0) for k in SET_SITES},
                 {k: cc.get(k, 0) for k in CLR_SITES}))
        info('chain_%s' % tag,
             ' '.join('%s=%d' % (k, cc.get(k, 0)) for k in CHAIN_FUNCS))
        info('accepts_%s' % tag,
             'vec2B=%d vec19=%d vec13=%d vec24=%d' % (
                 c['accepts'].get('2B', 0), c['accepts'].get('19', 0),
                 c['accepts'].get('13', 0), c['accepts'].get('24', 0)))

    out = {
        'meta': {
            'probe': 'probe_r31_flag9_dispatch.py',
            'round': '31-C', 'tag': 'flag9_dispatch',
            'fw': census['fw'], 'base': BASE, 'tbr': TBR,
            'keep_trace': os.environ.get('D300_R31_KEEP', '0') == '1',
            'note': '诊断激励/PC 探针/logw 只读采样下的 QEMU 仿真结论；不等同'
                    '真实硬件或自然启动',
        },
        'static': census,
        'cases': cases,
        'counts': {'passed': PASS, 'failed': FAIL, 'info': len(INFOS),
                   'static': STATIC},
        'infos': INFOS,
    }
    out_path = ART / 'r31_flag9_dispatch.json'
    with open(out_path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if os.environ.get('D300_R31_KEEP', '0') != '1':
        shutil.rmtree(WORK, ignore_errors=True)
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s' % (
        PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == '__main__':
    main()
