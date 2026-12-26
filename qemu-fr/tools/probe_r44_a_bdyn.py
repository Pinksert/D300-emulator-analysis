#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r44_a_bdyn.py —— Round 44-A：B 侧 0x50000104 / 0x9F58F4A4 自然启动动态观测

单问：B 固件自然启动（d300-b，tick 800，1 例 QEMU）中，R43-B 静态定位的
  0x40248 ldi:32 #0x50000104 -> 0x4024E ldi:8 #0x7F -> 0x40250 stb
  是否真的执行、存到什么地址/值；0x50000104（SER50 通道 1 R_CFG +0x04）与
  0x9F58F4A4 的自然运行期字节值；0x1204A6/0x1204AC、0x14E624/0x14E6C6/0x14E6E2、
  0x1751FE、0x17ABA2、0x17AC2E 等 R42-C/R43-B 锚点在自然启动中是否命中。

口径：
  * 1 例自然启动 QEMU（-M d300-b，B3000112.bin 原样，不改固件、不改 C/H、不重建）。
  * trace-insn 15,000,000 步上限（R31/R37 自然例约 10.7M 步，不截断）。
  * reglog-on-pc=0x40250（stb 站点，最多 8 条）：观测寄存器现场（r0=地址 r1=值）。
  * D300_WATCH=0x9F58F4A4 len=1 仅覆盖 SDRAM 1 字节（记录写；影子区初值 0，
    与被覆盖的零初始化 RAM 同值，不改默认运行路径）。
  * 0x50000104 是 SER50 MMIO（d300_ser50.c，通道 1 +04 R_CFG），不做 watch，
    只读工具：结束前 gdb 读 1 字节（含 D300_FW_DEV=1 的读回整形，见 R44 报告）。
  * 静态 ROM 事实写 check；动态观测/零命中写 info，不把观测冒充断言。
  * 全部动态结论来自本次 QEMU 自然启动（不是真机、不是受控注入）。

退出码：0=PASS，1=FAIL，2=环境错误。
"""
import argparse
import json
import os
import re
import shutil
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
    import probe_fw_update_full as pff  # noqa: F401
    import probe_natural_fat32 as pnf
    from fr_emu import TABLE
except Exception as exc:  # pragma: no cover
    print('[r44a] env error: cannot import probe helpers: %s' % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
FW_BASE = 0x40000
TRACE_LIMIT = 15_000_000

# R43-B / R42-C 锚点
SER104 = 0x50000104
F4A4 = 0x9F58F4A4
STORE_PC = 0x40250
LOAD_PC = 0x40248
VAL_PC = 0x4024E
MONITOR_PCS = [
    (0x40248, 'ldi32_50000104'),
    (0x4024E, 'ldi8_7f'),
    (0x40250, 'stb_50000104'),
    (0x1204A6, 'cond_1204A6_btstl_u2'),
    (0x1204AC, 'set_1204AC_borl'),
    (0x14E624, 'ldi32_9f58f4a4'),
    (0x14E6C6, 'ldub_9f58f4a4'),
    (0x14E6E2, 'set_14E6E2_borl'),
    (0x1751FE, 'cond_1751FE_btstl_u2'),
    (0x17ABA2, 'cond_17ABA2_btsth_u4'),
    (0x17AC2E, 'cond_17AC2E_btsth_u4'),
]
WATCH_ADDR = F4A4
WATCH_LEN = 1

CHK = {'pass': 0, 'fail': 0}
INFOS = []
STATIC = []
REPORT = {'meta': {'probe': 'probe_r44_a_bdyn.py', 'round': '44-A',
                   'note': '1 例自然启动 QEMU（B3000112.bin 原样）；不改 C/H'},
          'static': {}, 'cases': [], 'summary': {}}

REGLOG_PAT = re.compile(
    r'FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)'
    r' r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+)'
    r' r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+)'
    r' r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+)'
    r' r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+)'
    r' r12=0x([0-9A-Fa-f]+) r13=0x([0-9A-Fa-f]+) r14=0x([0-9A-Fa-f]+)'
    r' r15=0x([0-9A-Fa-f]+)')
WATCH_PAT = re.compile(
    r'W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]+) '
    r'new=([0-9A-Fa-f]+)(.*?)pc=0x([0-9A-Fa-f]+)')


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


def decode_at(fw, va):
    off = va - FW_BASE
    if off < 0 or off >= len(fw):
        return None
    d = TABLE.decode(fw, off)
    if not d:
        return None
    return d[0], d[2], d[3]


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


def parse_watch(path):
    rows = []
    if os.path.exists(path):
        with open(path, encoding='utf-8', errors='replace') as f:
            for ln in f:
                m = WATCH_PAT.search(ln)
                if not m:
                    continue
                rows.append({'step': int(m.group(1)),
                             'addr': '0x%08X' % int(m.group(2), 16),
                             'size': int(m.group(3)),
                             'old': m.group(4), 'new': m.group(5),
                             'same': '(同值)' in m.group(6),
                             'pc': '0x%08X' % int(m.group(7), 16)})
    return rows


def parse_trace(path):
    counts = {lbl: 0 for _pc, lbl in MONITOR_PCS}
    first, total = {}, 0
    pmap = dict(MONITOR_PCS)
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
                lbl = pmap.get(pc)
                if lbl is None:
                    continue
                counts[lbl] += 1
                if lbl not in first:
                    first[lbl] = step
    return counts, first, total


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
    dl = time.time() + 90.0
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--keep', action='store_true')
    args = ap.parse_args()

    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print('[r44a] env error: FW=%s QEMU=%s' % (FW_PATH, QEMU_PATH))
        return 2
    fw = FW_PATH.read_bytes()

    # ---------------- 静态：0x40248 站点与 SER50 寄存器 ----------------
    d0 = decode_at(fw, LOAD_PC)
    d1 = decode_at(fw, VAL_PC)
    d2 = decode_at(fw, STORE_PC)
    check('S1 0x40248 ldi:32 i32=0x50000104',
          bool(d0) and d0[0] == 'ldi:32' and d0[1].get('i32') == SER104,
          str(d0))
    check('S2 0x4024E ldi:8 i8=0x7F',
          bool(d1) and d1[0] == 'ldi:8' and d1[1].get('i8') == 0x7F,
          str(d1))
    check('S3 0x40250 stb (bs rj=0 ri=1 -> [r0]=r1；静态目标即 0x50000104)',
          bool(d2) and d2[0] == 'stb' and d2[1].get('rj') == 0
          and d2[1].get('ri') == 1, str(d2))
    # 后续同块 store：0x144 / 0x184
    d3 = decode_at(fw, 0x40252)
    d4 = decode_at(fw, 0x40258)
    d5 = decode_at(fw, 0x4025C)
    check('S4 同块 0x40252/0x40258/0x4025C 分别为 0x50000204 / #9 / 0x50000304',
          bool(d3) and d3[1].get('i32') == 0x50000204
          and bool(d4) and d4[1].get('i8') == 9
          and bool(d5) and d5[1].get('i32') == 0x50000304,
          '%s %s %s' % (d3, d4, d5))
    REPORT['static']['site_40248'] = [
        {'pc': '0x%08X' % pc, 'mn': decode_at(fw, pc)[0],
         'vals': decode_at(fw, pc)[1]}
        for pc in [0x40248, 0x4024E, 0x40250, 0x40252, 0x40258, 0x4025A,
                   0x4025C, 0x40262, 0x40264]]
    static_info('S5 站点语义',
                '0x40248..0x40264：ldi:32 r0=SER50 通道寄存器 -> ldi:8 r1=值 -> '
                'stb [r0]=r1；写 0x50000104=0x7F、0x50000204=0x09、0x50000304=0x00')
    # SER50 模型口径（只读源码文本）
    ser = (REPO / 'qemu-fr' / 'hw' / 'fr' / 'd300_ser50.c').read_text(
        encoding='utf-8', errors='replace')
    check('S6 d300_ser50.c: R_CFG=0x04 且 CFG_STATUS=0x42（读回清 bit1/bit6），'
          'D300_FW_DEV 分支在 R_CFG 分支之前直接返回',
          '#define R_CFG  0x04' in ser and '#define CFG_STATUS 0x42' in ser
          and 'local == R_STS4 && s->fw_dev' in ser)
    static_info('S7 0x50000104 模型口径',
                'SER50 通道 1 的 +0x04（R_CFG/R_STS4）；默认读回 (regs & ~0x42)；'
                'D300_FW_DEV=1 时提前返回 (regs & ~sts104)|sts104 并按 GPIO '
                '0x7000000A bit4 整形 bit6（本自然配方带 D300_FW_DEV=1）')

    # ---------------- 动态：1 例自然启动 ----------------
    workdir = Path(os.environ.get('D300_WORK',
                                  '/home/poohfch/d300work/r44_a_bdyn'))
    if workdir.exists():
        shutil.rmtree(workdir, ignore_errors=True)
    workdir.mkdir(parents=True, exist_ok=True)
    mod, old_crc, new_crc = pv.make_modified_fw(fw)
    env, img, flash = _natural_env(workdir, 'r44a')
    logf = workdir / 'r44a.log'
    trace_path = workdir / 'r44a.tr'
    watch_log = workdir / 'r44a_watch.log'
    pfu.build_fw_image(str(img), mod)
    env['D300_WATCH'] = '0x%X' % WATCH_ADDR
    env['D300_WATCH_LEN'] = str(WATCH_LEN)
    env['D300_WATCH_LOG'] = str(watch_log)

    port = pnf.free_port()
    mon = os.path.join(workdir, 'r44a_mon.sock')
    qargs = _base_args(port, mon, logf, trace_path)
    qargs += [
        '-global', 'fr-cpu.reglog-on-pc=0x%X' % STORE_PC,
        '-global', 'fr-cpu.reglog-max=8',
    ]
    proc = subprocess.Popen(qargs, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    rec = {'case': 'r44a_natural', 'env_knobs': {
        k: v for k, v in env.items()
        if k.startswith('D300_') and k not in ('D300_WATCH', 'D300_WATCH_LOG',
                                                'D300_CF_IMG', 'D300_FLASH_IMG')}}
    g = None
    try:
        g = pnf.Gdb(port, timeout=10.0)
        pv.inject_cis(g)
        g.cont()
        tick = _drive(g, logf)
        text = pv.read_text(logf)
        reglog, reglog_raw = parse_reglog(text, STORE_PC)
        counts, first, total = parse_trace(trace_path)
        watch = parse_watch(watch_log)
        post = {}
        for nm, addr, ln in [('ser104_byte', SER104, 1),
                             ('f4a4_byte_watchshadow', F4A4, 1),
                             ('gpio_7000000A', 0x7000000A, 1)]:
            try:
                post[nm] = g.read(addr, ln).hex() if ln == 1 else \
                    g.read(addr, ln).hex()
            except Exception as exc:  # noqa: BLE001
                post[nm] = 'ERR:%r' % (exc,)
        rec.update({'boot': {'tick': tick, 'ok': tick >= 800},
                    'trace_total': total,
                    'trace_truncated': total >= TRACE_LIMIT,
                    'trace_hits': counts, 'trace_first': first,
                    'reglog_40250': reglog, 'reglog_raw': reglog_raw[:8],
                    'watch_writes': watch, 'watch_write_total': len(watch),
                    'post_reads': post})
        check('D1 自然启动到达 tick 800（boot session ready）',
              tick >= 800, 'tick=%d' % tick)
        check('D2 trace 未截断（%d < %d）' % (total, TRACE_LIMIT),
              total < TRACE_LIMIT and total > 0, 'total=%d' % total)
        info('D3 锚点命中计数', json.dumps(counts, sort_keys=True))
        info('D4 锚点首次命中步', json.dumps(first, sort_keys=True))
        info('D5 0x40250 reglog', json.dumps(reglog, sort_keys=True))
        info('D6 0x9F58F4A4 watch 写', json.dumps(
            {'total': len(watch), 'rows': watch[:20]}, ensure_ascii=False))
        info('D7 结束前 gdb 读', json.dumps(post, sort_keys=True))
    except Exception as exc:  # noqa: BLE001
        import traceback
        rec['fatal'] = repr(exc)
        rec['fatal_tb'] = traceback.format_exc()
        print('[r44a] case exception: %r' % exc)
        print(rec['fatal_tb'])
    finally:
        pv.stop_proc(proc)
        if g is not None:
            g.close()

    REPORT['cases'].append(rec)
    REPORT['summary'] = {'pass': CHK['pass'], 'fail': CHK['fail'],
                         'infos': len(INFOS), 'static': len(STATIC),
                         'local_qemu_runs': 1, 'trace_limit': TRACE_LIMIT}
    out_dir = REPO / 'results' / 'analysis' / 'artifacts' / 'r44_a_bdyn'
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / 'r44_a_bdyn.json').write_text(
        json.dumps(REPORT, ensure_ascii=False, indent=1), encoding='utf-8')
    print('\n===== summary =====')
    print('PASS=%d FAIL=%d INFO=%d STATIC=%d' % (
        CHK['pass'], CHK['fail'], len(INFOS), len(STATIC)))
    if not args.keep:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0 if not CHK['fail'] else 1


if __name__ == '__main__':
    sys.exit(main())