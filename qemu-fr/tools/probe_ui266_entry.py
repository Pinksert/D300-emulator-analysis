#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_ui266_entry.py —— D300 B 段菜单屏 idx=266（Firmware-Version）入口链探针

默认关闭（独立工具，不改任何 QEMU/固件/既有脚本）：
  复现 E-UI266b 配置：d300-b 自然启动后，于空闲点 0x407DC 用既有默认关闭
  注入器做一次受控“菜单外壳”调用，把屏幕上下文指针 u32[0x9F5A3118] 精确写成
  屏 266 的 C=0x9F5BCF60，再调用外壳 0x1FB206；断言它经屏幕方法表 idx=266 的
  +4 钩子自然执行 0x21C1D8 → 0x17A60E → 0x17A71A。

观测手段（全部是仓库里已有的默认关闭调试属性/环境变量）：
  - fr-cpu.reglog-on-pc=PC + reglog-max（每次运行只支持一个 PC → 分轮采样）
  - D300_WATCH=ADDR D300_WATCH_LEN=LEN D300_WATCH_LOG=...（写监视日志）
  - fr-cpu.dump-at-step / dump-file / memdump-file（到步数停机并 dump RAM 窗口）
  - fr-cpu.poke-on-pc / poke-set（把 u32[0x9F5A3118] 写成 0x9F5BCF60）
  - fr-cpu.call-on-pc / call-target=0x1FB206 / call-ret=0x407DC
  - fr-cpu.setflg-on-pc/id/bits（仅在“cond5 归因隔离轮”作明确标注的替身）
  - D300_CF 不开启（E-UI266b 用 D300_DUAL60_DEV 状态模型）：无 CF/ATA 设备，
    日志中 FR-CF CMD 计数为 0，另以 0x17B52E 未命中证明未进入升级扫描。

关键地址（B3000112.bin，基址 0x40000；本探针实跑复现）：
  0x1FB206  菜单外壳，0x1FB2A4 读 u16[C+0x12]=266 查 RAM 方法表
            0x9F5B38CC + 12*266 + 4 = 0x9F5B4548 → 0x21C1D8
  0x21C1D8  idx266 的 +4 钩子：清 [0x9F58DEB8..BF] 后 borh #0x2 置
            u8[0x9F58DEBB] bit5，再 call 0x17A60E
  0x17A60E  清 u32[0x9F59F8B8]=0，call 0x17A71A；返回 0 即退出
  0x17A71A  预检（6 项）；第 5 项读 u8[0x9F58D442] & 0x20，自然态为 0
  0x17A726  0x120F44() 返回后第一条（cond1：STS107=0x60 时 bit6=1 → r4!=0）
  0x17A760  cond4（sys_pol_flg(7,2,2)）返回后第一条（r4=返回值）
  0x17A76E  cond5 测试点（ldi r0=0x9F58D442 之后）；命中说明 cond1..4 已过
  0x17A772  cond5（btsth #0x2）失败后的 bra:d → 0x17A786（隔离/natural 失败路径）
  0x17A776  cond6 测试点（ldi u8[0x9F5A106B]；仅 cond5 通过才会到达）
  0x17A61E  0x17A71A 返回后第一条（r4 = 预检返回值）
  0x21C1FC  0x17A60E 返回后第一条（r4 = 扫描入口返回值）
  0x17B52E  若预检放行才进入的 B300????.BIN 校验入口（负向断言）
  0x21C224  idx266 的 step 绘制入口（R12 直接 call-on-pc 渲染屏幕 266）

重要实测结论（不伪造）：
  - 忠实 E-UI266b 配置（D300_SER50_STS107=0x60）下，0x17A71A 因 cond1
    （0x120F44()!=0，STS107 bit6=1）先返回 0，0x17A76E(cond5) 并未到达；
    因此不能把该轮的“预检返回 0”归因于 D442 bit5=0。
  - 另跑明确的“cond5 归因隔离轮”：把 STS107 置 0x00（cond1 过，DUAL60 模型
    使 D453 bit6=0、84A2=1：cond2/3 过），并用既有 setflg 注入器在
    0x21C1F4 投真实 sys_set_flg(7,0x2) 补 cond4（日志明确标注替身）；
    此时到达 0x17A76E，r0=0x9F58D442、D442 bit5=0 → 预检返回 0、未进入扫描。
    这单独证明“cond1..4 成立时，D442 bit5=0 是最后阻断项”。
  - N1–N8 自然 800 tick 忠实配置（仿 probe_natural_fat32.py：D300_CF 挂载
    4GiB FAT32、D300_TIMER_TICK/MAX=800、无 EVT/EXPEED/DUAL60 等，且不修改
    D442）：在 tick #800 经 gdbstub 注入屏幕 266 外壳调用（只写 C 与 SDRAM
    跳板，不改 D442），实测 0x17A60E→0x17A71A→0x17A76E 命中，
    D442=0xC0（bit5=0）、D453 bit6=0、84A2=1、9F5A106B=0（cond6 输入通过）；
    cond5 分支 0x17A772 命中而 cond6 测试点 0x17A776 未命中；0x17A61E 与
    0x21C1FC 均 r4=0，0x17B52E 未命中且注入后无新增 FR-CF CMD/DMA WRITE。
    即自然 800 tick 下 cond1..4 通过、cond5 是唯一失败项（cond6 未求值，
    其输入满足通过条件）。
  - R12 用 call-target=0x21C224 直接跑屏幕 266 step（C=0x9F5BCF60，
    D300_UI_VRAM=1）：dump FB0（0x9F3E2B20，640×480 8bpp，0x4B000 B）实测
    非零 25,818 B（白像素 2,391），对应报告中的 Ver.1.12 / A 0.00 / B 1.12 /
    確認終了 [OK] 屏渲染。

用法（WSL）：
    python3 qemu-fr/tools/probe_ui266_entry.py [--timeout 30] [--keep]
退出码：0=PASS，1=FAIL（断言失败），2=环境/用法错误。
"""

import argparse
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]                     # D300-emulator-analysis
FW = REPO / "data" / "B3000112.bin"
QEMU = Path(os.environ.get("D300_QEMU",
                           str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")))
WORK_ROOT = Path(os.environ.get("D300_WORK", str(Path.home() / "d300work")))

# 自然 800 tick 轮复用 probe_natural_fat32 的 FAT32 镜像/串口 gdbstub 类
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
try:
    import probe_natural_fat32 as pnf
except Exception:                          # pragma: no cover - 环境缺失时报告错误
    pnf = None

# 注入/观测地址
WARM_PC = 0x407DC
SHELL_PC = 0x1FB206
CTX_ADDR = 0x9F5A3118
CTX_VAL = 0x9F5BCF60
HOOK_PC = 0x21C1D8
SCAN_PC = 0x17A60E
PRECHECK_PC = 0x17A71A
COND1_RESULT_PC = 0x17A726
COND4_RESULT_PC = 0x17A760
COND5_PC = 0x17A76E
COND5_FAIL_PC = 0x17A772                 # cond5 btsth 失败后的 bra:d -> 0x17A786
COND6_PC = 0x17A776                      # cond6 测试点（cond5 通过才到）
AFTER_PRECHECK_PC = 0x17A61E
AFTER_SCAN_PC = 0x21C1FC
SCAN_ENTRY_PC = 0x17B52E
STEP_PC = 0x21C224                       # idx266 step 绘制入口
STANDFLG_INJECT_PC = 0x21C1F4            # 0x21C1D8 内 call 0x17A60E 的前一条

# 屏幕 266 帧缓冲 dump 窗口（FB0 640×480 + FB1/FB2 320×240）
FB_BASE = 0x9F3E2B20
FB0_LEN = 0x4B000
FB_LEN = 0x70800

# 自然 800 tick 轮：gdbstub 注入的 SDRAM 跳板与哨兵
NAT_TRAMP_ADDR = 0x9F7F0000
NAT_TRAMP = bytes.fromhex(
    "9f8c001fb206"      # ldi:32 #0x001FB206, r12
    "971c"              # call r12
    "9f8c9f7f0200"      # ldi:32 #0x9F7F0200, r12
    "14c4"              # st r12, r4
    "9f80deadbeef"      # ldi:32 #0xDEADBEEF, r0
    "9f8c9f7f0204"      # ldi:32 #0x9F7F0204, r12
    "14c0"              # st r12, r0
    "e0ff")             # bra *-2
NAT_SLOT_ADDR = 0x9F7F0200
NAT_DONE_ADDR = 0x9F7F0204
TID1_TCB = 0x6800013C
TID1_PRI = 14
READY_BITMAP = 0x68000004
READY_HEAD_14 = 0x68000008 + (TID1_PRI - 1) * 8
NAT_TICKS = 800

# RAM dump 窗口覆盖 0x9F58D442 与 0x9F58DEB8..DEBF
MEM_BASE = 0x9F58D400
MEM_LEN = 0x1000
D442_ADDR = 0x9F58D442
DEBB_ADDR = 0x9F58DEBB
OFF_D442 = D442_ADDR - MEM_BASE
OFF_DEBB = DEBB_ADDR - MEM_BASE

DUMP_AT_STEP = 3_500_000                  # E-UI266b 链在 ~2.04M 步结束

FAILS = []
PASSES = []


def log(msg):
    print("[ui266] %s" % msg, flush=True)


def check(name, cond, detail=""):
    print("%s  %-66s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSES.append(name)
    else:
        FAILS.append(name)
    return cond


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("D300_")}
    env.update({
        # 忠实 E-UI266b（exp_ui266b.py + 报告清单；DUAL60 状态模型，不是 D300_CF）
        "D300_DISPATCH": "1",
        "D300_EVT": "1",
        "D300_DONE": "1",
        "D300_SER50_RDY7": "1",
        "D300_SER50_STS104": "0x30",
        "D300_SER50_STS107": "0x60",
        "D300_EXPEED": "1",
        "D300_DUAL60_DEV": "1",
        "D300_DUAL60_STATUS": "0x8C",
        "D300_LCD": "1",
        "D300_LCD_LOG": "1",
        "D300_UI_VRAM": "1",
    })
    for k, v in extra.items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = str(v)
    return env


def qemu_alive_pids():
    """返回已存在的 qemu-system-fr 进程（不杀它，只用于启动前检查）。"""
    try:
        r = subprocess.run(["pgrep", "-x", "qemu-system-fr"],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [x for x in r.stdout.split() if x.strip()]


def run_round(workdir, name, reglog_pc=None, reglog_max=4,
              watch_addr=None, watch_len=4, dump_at=DUMP_AT_STEP,
              timeout=30.0, env_extra=None, extra_args=None,
              call_target=SHELL_PC, call_frame=0,
              memdump_base=MEM_BASE, memdump_len=MEM_LEN):
    """跑一轮 QEMU；返回 dict(rc, log, watch, mem, elapsed)。"""
    rd = workdir / name
    rd.mkdir(parents=True, exist_ok=True)
    logf = rd / "qemu.log"
    jf = rd / "dump.json"
    mf = rd / "dump.mem"
    wf = rd / "watch.log"
    sock = rd / "monitor.sock"

    extra = {}
    if watch_addr is not None:
        extra["D300_WATCH"] = "0x%08X" % watch_addr
        extra["D300_WATCH_LEN"] = str(watch_len)
        extra["D300_WATCH_LOG"] = str(wf)
    env = clean_env(**extra)
    if env_extra:
        for k, v in env_extra.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)

    args = [
        "-M", "d300-b", "-bios", str(FW),
        "-global", "fr-cpu.tick-every=200",
        "-global", "fr-cpu.tick-after=200000",
        "-global", "fr-cpu.evt-every=20000",
        "-global", "fr-cpu.evt-after=220000",
        "-global", "fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F",
        "-global", "fr-cpu.evt2-every=20000",
        "-global", "fr-cpu.evt2-after=210000",
        "-global", "fr-cpu.evtat-on-pc=0x%X" % WARM_PC,
        "-global", "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000",
        "-global", "fr-cpu.poke-on-pc=0x%X" % WARM_PC,
        # u32[0x9F5A3118] -> 0x9F5BCF60（大端两半各先清后置）
        "-global", "fr-cpu.poke-set=9F5A3118:!FFFF,9F5A3118:9F5B,"
                    "9F5A311A:!FFFF,9F5A311A:CF60",
        "-global", "fr-cpu.poke-max=1",
        "-global", "fr-cpu.call-on-pc=0x%X" % WARM_PC,
        "-global", "fr-cpu.call-target=0x%X" % call_target,
        "-global", "fr-cpu.call-ret=0x%X" % WARM_PC,
        "-global", "fr-cpu.call-max=1",
        "-global", "fr-cpu.call-frame=%d" % call_frame,
        "-global", "fr-cpu.call-sp=0x9F7F0000",
        "-global", "fr-cpu.call-noint=1",
        "-global", "fr-cpu.dump-at-step=%d" % dump_at,
        "-global", "fr-cpu.dump-file=%s" % jf,
        "-global", "fr-cpu.memdump-file=%s" % mf,
        "-global", "fr-cpu.memdump-addr=0x%08X" % memdump_base,
        "-global", "fr-cpu.memdump-len=0x%X" % memdump_len,
        "-display", "none", "-serial", "none",
        "-monitor", "unix:%s,server=on,wait=off" % sock,
        "-d", "unimp,guest_errors", "-D", str(logf),
    ]
    if reglog_pc is not None:
        args += ["-global", "fr-cpu.reglog-on-pc=0x%08X" % reglog_pc,
                 "-global", "fr-cpu.reglog-max=%d" % reglog_max]
    if extra_args:
        args += list(extra_args)

    t0 = time.time()
    proc = subprocess.Popen([str(QEMU)] + args, env=env,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            start_new_session=True)
    timed_out = False
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
        rc = 124
    elapsed = time.time() - t0
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
    # 清理唯一 monitor socket（正常退出后可能残留）
    try:
        sock.unlink()
    except OSError:
        pass

    logtxt = logf.read_text(encoding="utf-8", errors="replace") if logf.exists() else ""
    watchtxt = wf.read_text(encoding="utf-8", errors="replace") if wf.exists() else ""
    mem = mf.read_bytes() if mf.exists() else b""
    return {
        "name": name, "rc": rc, "timed_out": timed_out, "elapsed": elapsed,
        "log": logtxt, "watch": watchtxt, "mem": mem,
        "log_path": logf, "workdir": rd,
    }


def parse_reglog(text, pc):
    """解析指定 PC 的 FR: REG 采样行 → [{ps, regs, nth, steps}]。"""
    out = []
    pat = re.compile(
        r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)"
        r"（第 (\d+) 次 steps=(\d+)）")
    for m in pat.finditer(text):
        if int(m.group(1), 16) != pc:
            continue
        regs = {}
        for rm in re.finditer(r"\b(r\d+)=0x([0-9a-fA-F]+)", m.group(3)):
            regs[rm.group(1)] = int(rm.group(2), 16)
        out.append({"ps": int(m.group(2), 16), "regs": regs,
                    "nth": int(m.group(4)), "steps": int(m.group(5))})
    return out


def parse_watch(text):
    """解析 D300_WATCH 写日志 → [{step, addr, size, old, new}]。"""
    out = []
    pat = re.compile(
        r"^W step=(\d+) addr=0x([0-9a-fA-F]+) size=(\d+) "
        r"old=([0-9a-fA-F]+) new=([0-9a-fA-F]+)", re.M)
    for m in pat.finditer(text):
        out.append({"step": int(m.group(1)), "addr": int(m.group(2), 16),
                    "size": int(m.group(3)),
                    "old": int(m.group(4), 16),
                    "new": int(m.group(5), 16)})
    return out


def parse_fr_call(text):
    pat = re.compile(
        r"FR-CALL: 在 pc=0x([0-9a-fA-F]+) 劫持 → call 0x([0-9a-fA-F]+) "
        r"r4=0x([0-9a-fA-F]+) ret=0x([0-9a-fA-F]+)（第 (\d+) 次 steps=(\d+)）")
    m = pat.search(text)
    if not m:
        return None
    return {"pc": int(m.group(1), 16), "target": int(m.group(2), 16),
            "r4": int(m.group(3), 16), "ret": int(m.group(4), 16),
            "nth": int(m.group(5)), "steps": int(m.group(6))}


def common_checks(tag, r):
    """每轮都应成立的基础条件：正常停机 + 外壳调用 + 无 CF 命令。"""
    ok = True
    ok &= check("%s. QEMU 正常停机到 dump-at-step（rc=0，非超时）" % tag,
                r["rc"] == 0 and not r["timed_out"],
                "rc=%d elapsed=%.2fs" % (r["rc"], r["elapsed"]))
    ok &= check("%s. 快照/内存 dump 已写出" % tag,
                "FR: 快照已写出" in r["log"] and len(r["mem"]) == MEM_LEN,
                "mem=%d B" % len(r["mem"]))
    call = parse_fr_call(r["log"])
    ok &= check("%s. 到达空闲点 0x407DC 并触发一次外壳调用 0x1FB206" % tag,
                call is not None and call["pc"] == WARM_PC and
                call["target"] == SHELL_PC and call["ret"] == WARM_PC,
                "call=%s" % (call,))
    ok &= check("%s. poke 已将屏幕上下文写成 0x9F5BCF60" % tag,
                re.search(r"FR: poke-set 4 组（本拍改了 [1-4] 组）"
                          r"pc=0x000407dc 第 1 次", r["log"]) is not None)
    ncf = len(re.findall(r"^FR-CF:", r["log"], re.M))
    ok &= check("%s. 日志 FR-CF 命令计数为 0（无 CF/ATA 设备，零升级 ATA 读）" % tag,
                ncf == 0, "FR-CF 行数=%d" % ncf)
    return ok


def mem_byte(mem, addr):
    off = addr - MEM_BASE
    if off < 0 or off >= len(mem):
        return None
    return mem[off]


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def gdb_write_mem(g, addr, data):
    off = 0
    while off < len(data):
        chunk = data[off:off + 0x100]
        r = g.xfer(("M%x,%x:%s" % (addr + off, len(chunk),
                                   chunk.hex())).encode())
        if r != b"OK":
            raise RuntimeError("gdb M failed @ %#x: %r" % (addr + off, r))
        off += len(chunk)


def gdb_write_u32(g, addr, val):
    gdb_write_mem(g, addr, struct.pack(">I", val))


def gdb_read_u32(g, addr):
    return struct.unpack(">I", g.read(addr, 4))[0]


def natural_env(img_path, watch_addr=None, watch_len=4, watch_log=None):
    """自然 800 tick 忠实配置（仿 probe_natural_fat32.py run_case 最小必需集）。

    不设置 D300_EXPEED/DUAL60/EVT/DONE/LCD/UI 等 E-UI266b 专属开关；
    不设置 D300_SER50_STS107/STS104（用自然 STS107 通过 cond1）。
    """
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("D300_")}
    env.update({
        "D300_CF": "1",
        "D300_CF_IMG": str(img_path),
        "D300_SER50_IRQ": "1",
        "D300_DISPATCH": "1",
        "D300_TIMER_TICK": "1",
        "D300_TIMER_MS": "2",
        "D300_TIMER_MAX": str(NAT_TICKS),
        "D300_CF_LOG": "1",
        "D300_CF_RW": "1",
    })
    if watch_addr is not None:
        env["D300_WATCH"] = "0x%08X" % watch_addr
        env["D300_WATCH_LEN"] = str(watch_len)
        if watch_log is not None:
            env["D300_WATCH_LOG"] = str(watch_log)
    return env


def run_natural_round(workdir, name, reglog_pc=None, reglog_max=8,
                      watch_addr=None, watch_len=4, expect_hit=True,
                      timeout=25.0):
    """自然 800 tick 后经 gdbstub 仅注入 C + SDRAM 跳板调用 0x1FB206。

    不修改 D442/D453/84A2 等任何预检输入；hook 0x21C1D8 内的
    0x17A60E→0x17A71A 在 QEMU 内运行，reglog/D300_WATCH 观测。
    返回 dict（出错时含 err，不抛到主流程）。
    """
    rd = workdir / name
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "nat_fat32.img"
    logf = rd / "qemu.log"
    wf = rd / "watch.log"
    res = {
        "name": name, "rc": None, "timed_out": False, "elapsed": 0.0,
        "log": "", "watch": "", "pre": {}, "post_d442": None,
        "pre_cmds": 0, "new_cmds": 0, "new_writes": 0, "tick": 0,
        "done": False, "err": None, "pre_watch_n": 0,
    }
    if pnf is None:
        res["err"] = "无法导入 probe_natural_fat32"
        return res
    p = None
    g = None
    t0 = time.time()
    try:
        pnf.build_fat32_image(str(img), pnf.GEOM4)
        env = natural_env(img, watch_addr, watch_len, wf)
        port = pnf.free_port()
        args = [
            str(QEMU), "-M", "d300-b", "-bios", str(FW),
            "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf),
        ]
        if reglog_pc is not None:
            args += ["-global", "fr-cpu.reglog-on-pc=0x%08X" % reglog_pc,
                     "-global", "fr-cpu.reglog-max=%d" % reglog_max]
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        g.cont()
        dl = time.time() + timeout
        tick = 0
        while time.time() < dl:
            txt = read_text(logf)
            m = re.findall(r"FR-TICK:.*\(#(\d+)\)", txt)
            if m:
                tick = int(m[-1])
            if tick >= NAT_TICKS:
                break
            if p.poll() is not None:
                raise RuntimeError("QEMU 提前退出 rc=%s" % p.returncode)
            time.sleep(0.02)
        res["tick"] = tick
        if tick < NAT_TICKS:
            raise RuntimeError("等待自然 tick #%d 超时（tick=%d）"
                               % (NAT_TICKS, tick))
        time.sleep(0.20)
        g.interrupt()
        time.sleep(0.02)
        # 800 tick 自然态（只读 RAM）
        pre = {
            "vol_fs": g.read(0x9F5AF21C + 0x33, 1)[0],
            "d442": g.read(D442_ADDR, 1)[0],
            "d453": g.read(0x9F58D453, 1)[0],
            "84a2": g.read(0x84A2, 1)[0],
            "b106b": g.read(0x9F5A106B, 1)[0],
            "a31ec": struct.unpack(">H", g.read(0x9F5A31EC, 2))[0],
            "a31f4": struct.unpack(">H", g.read(0x9F5A31F4, 2))[0],
            "a31f8": struct.unpack(">H", g.read(0x9F5A31F8, 2))[0],
        }
        res["pre"] = pre
        pre_txt = read_text(logf)
        pre_wtxt = read_text(wf) if watch_addr is not None else ""
        res["pre_cmds"] = len(re.findall(r"FR-CF: ch0 CMD=", pre_txt))
        res["pre_writes"] = pre_txt.count("DMA WRITE")
        res["pre_watch_n"] = len(parse_watch(pre_wtxt))

        # 只写屏幕上下文 C 与 SDRAM 跳板/哨兵；不碰任何预检输入
        gdb_write_mem(g, CTX_ADDR, struct.pack(">I", CTX_VAL))
        gdb_write_mem(g, NAT_TRAMP_ADDR, NAT_TRAMP)
        gdb_write_u32(g, NAT_SLOT_ADDR, 0xAAAAAAAA)
        gdb_write_u32(g, NAT_DONE_ADDR, 0)

        # 劫持 tid=1 进入跳板（同 probe_fw_update_inject.py 已验证流程）
        t1_sp = gdb_read_u32(g, TID1_TCB + 0x18)
        t1_tw0 = gdb_read_u32(g, TID1_TCB + 0x00)
        t1_tw1 = gdb_read_u32(g, TID1_TCB + 0x04)
        gdb_write_u32(g, t1_tw1 + 0x00, t1_tw0)
        gdb_write_u32(g, t1_tw0 + 0x04, t1_tw1)
        gdb_write_u32(g, TID1_TCB + 0x08, 0x00000001)
        gdb_write_u32(g, t1_sp, NAT_TRAMP_ADDR)
        gdb_write_u32(g, TID1_TCB + 0x00, READY_HEAD_14)
        gdb_write_u32(g, TID1_TCB + 0x04, READY_HEAD_14)
        gdb_write_u32(g, READY_HEAD_14 + 0x00, TID1_TCB)
        gdb_write_u32(g, READY_HEAD_14 + 0x04, TID1_TCB)
        gdb_write_u32(g, READY_BITMAP,
                      gdb_read_u32(g, READY_BITMAP) |
                      (0x80000000 >> (TID1_PRI - 1)))
        gdb_write_mem(g, 0x44, b"\x01")

        g.cont()
        dl = time.time() + timeout
        done = False
        while time.time() < dl:
            txt = read_text(logf)
            if reglog_pc is not None and parse_reglog(txt, reglog_pc):
                done = True
                break
            if not expect_hit:
                ws = parse_watch(read_text(wf))
                neww = ws[res["pre_watch_n"]:]
                if any(w["addr"] == watch_addr for w in neww):
                    done = True
                    time.sleep(0.12)
                    break
            if p.poll() is not None:
                break
            time.sleep(0.02)
        res["done"] = done
        if done and (reglog_pc is not None or expect_hit):
            time.sleep(0.05)
        try:
            g.interrupt()
        except Exception:
            pass
        time.sleep(0.03)
        try:
            res["post_d442"] = g.read(D442_ADDR, 1)[0]
        except Exception:
            res["post_d442"] = None
        post_txt = read_text(logf)
        post_wtxt = read_text(wf) if watch_addr is not None else ""
        res["log"] = post_txt
        res["watch"] = post_wtxt
        res["new_cmds"] = (len(re.findall(r"FR-CF: ch0 CMD=", post_txt)) -
                           res["pre_cmds"])
        res["new_writes"] = (post_txt.count("DMA WRITE") -
                             res.get("pre_writes", 0))
        res["last_tick"] = int(re.findall(r"FR-TICK:.*\(#(\d+)\)",
                                          post_txt)[-1]) if re.findall(
            r"FR-TICK:.*\(#(\d+)\)", post_txt) else 0
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, e)
    finally:
        res["elapsed"] = time.time() - t0
        if g is not None:
            try:
                g.close()
            except Exception:
                pass
        if p is not None:
            if p.poll() is None:
                try:
                    p.terminate()
                except Exception:
                    pass
                try:
                    p.wait(timeout=2)
                except Exception:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except Exception:
                        pass
                    try:
                        p.wait(timeout=2)
                    except Exception:
                        pass
            res["rc"] = p.returncode
        res["log"] = res["log"] or read_text(logf)
        res["watch"] = res["watch"] or (read_text(wf)
                                        if watch_addr is not None else "")
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=float, default=30.0,
                    help="每轮 QEMU 超时（秒，默认 30）")
    ap.add_argument("--keep", action="store_true",
                    help="保留临时日志目录（默认结束清理）")
    a = ap.parse_args()

    if not QEMU.exists():
        log("环境错误：找不到 QEMU %s" % QEMU)
        return 2
    if not FW.exists():
        log("环境错误：找不到固件 %s" % FW)
        return 2
    stale = qemu_alive_pids()
    if stale:
        log("环境错误：已有 qemu-system-fr 进程在运行（不杀既有进程）：%s"
            % ",".join(stale))
        return 2
    try:
        WORK_ROOT.mkdir(parents=True, exist_ok=True)
        workdir = Path(tempfile.mkdtemp(prefix="ui266_%d_" % os.getpid(),
                                        dir=str(WORK_ROOT)))
    except OSError as e:
        log("环境错误：无法创建临时目录：%s" % e)
        return 2

    log("固件=%s  QEMU=%s" % (FW, QEMU))
    log("临时目录=%s（唯一 monitor socket/日志）" % workdir)
    try:
        # ============ 忠实 E-UI266b 配置（STS107=0x60, DUAL60 状态模型） ============
        # ---------------- R1: 钩子入口 0x21C1D8 + DEBB 写监视 ----------------
        log("R1: reglog-on-pc=0x21C1D8 + D300_WATCH=0x9F58DEB8(len=8)")
        r1 = run_round(workdir, "r1_hook", reglog_pc=HOOK_PC,
                       watch_addr=0x9F58DEB8, watch_len=8, timeout=a.timeout)
        common_checks("R1", r1)
        hits1 = parse_reglog(r1["log"], HOOK_PC)
        check("R1. 命中 0x21C1D8（idx266 的 +4 钩子入口）",
              len(hits1) >= 1,
              "次数=%d steps=%s r4=%s" % (
                  len(hits1), hits1[0]["steps"] if hits1 else "-",
                  ("0x%08x" % hits1[0]["regs"].get("r4", 0)) if hits1 else "-"))
        w1 = parse_watch(r1["watch"])
        debb_w = [w for w in w1 if w["addr"] == DEBB_ADDR]
        debb_set = [w for w in debb_w
                    if (w["new"] & 0x20) and not (w["old"] & 0x20)]
        check("R1. D300_WATCH 观测到 0x9F58DEBB bit5 由 0->1（0x21C1D8 副作用）",
              len(debb_set) >= 1,
              "; ".join("step=%d old=%02x new=%02x"
                        % (w["step"], w["old"], w["new"]) for w in debb_w[:6]) or
              "无 DEBB 写记录")
        debb_f = mem_byte(r1["mem"], DEBB_ADDR)
        d442_f = mem_byte(r1["mem"], D442_ADDR)
        check("R1. 停机时 u8[0x9F58DEBB] bit5=1",
              debb_f is not None and (debb_f & 0x20) != 0,
              "DEBB=0x%02x" % (debb_f if debb_f is not None else 0))
        check("R1. 停机时 u8[0x9F58D442] bit5=0（自然态）",
              d442_f is not None and (d442_f & 0x20) == 0,
              "D442=0x%02x" % (d442_f if d442_f is not None else 0))

        # ---------------- R2: 扫描入口 0x17A60E + D442 写监视 ----------------
        log("R2: reglog-on-pc=0x17A60E + D300_WATCH=0x9F58D442(len=4)")
        r2 = run_round(workdir, "r2_scan_entry", reglog_pc=SCAN_PC,
                       watch_addr=D442_ADDR, watch_len=4, timeout=a.timeout)
        common_checks("R2", r2)
        hits2 = parse_reglog(r2["log"], SCAN_PC)
        check("R2. 命中 0x17A60E（0x21C1D8 调用升级扫描入口）",
              len(hits2) >= 1,
              "次数=%d steps=%s" % (len(hits2),
                                   hits2[0]["steps"] if hits2 else "-"))
        w2 = parse_watch(r2["watch"])
        d442_w = [w for w in w2 if w["addr"] == D442_ADDR]
        d442_set5 = [w for w in d442_w
                     if (w["new"] & 0x20) and not (w["old"] & 0x20)]
        check("R2. D300_WATCH：0x9F58D442 全程无 bit5 置位写入",
              len(d442_set5) == 0,
              "写次数=%d 序列=%s" % (
                  len(d442_w),
                  ",".join("%02x->%02x" % (w["old"], w["new"])
                           for w in d442_w[:12]) or "无"))
        d442_r2 = mem_byte(r2["mem"], D442_ADDR)
        check("R2. 停机时 u8[0x9F58D442] bit5=0",
              d442_r2 is not None and (d442_r2 & 0x20) == 0,
              "D442=0x%02x" % (d442_r2 if d442_r2 is not None else 0))

        # ---------------- R3: 预检 0x17A71A 命中 ----------------
        log("R3: reglog-on-pc=0x17A71A")
        r3 = run_round(workdir, "r3_precheck", reglog_pc=PRECHECK_PC,
                       timeout=a.timeout)
        common_checks("R3", r3)
        hits3 = parse_reglog(r3["log"], PRECHECK_PC)
        check("R3. 命中 0x17A71A（0x17A60E 调用预检）",
              len(hits3) >= 1,
              "次数=%d steps=%s" % (len(hits3),
                                   hits3[0]["steps"] if hits3 else "-"))

        # ---------------- R4: 预检返回 0（0x17A61E 的 r4） ----------------
        log("R4: reglog-on-pc=0x17A61E（0x17A71A 返回后，r4=预检结果）")
        r4 = run_round(workdir, "r4_precheck_ret", reglog_pc=AFTER_PRECHECK_PC,
                       timeout=a.timeout)
        common_checks("R4", r4)
        hits4 = parse_reglog(r4["log"], AFTER_PRECHECK_PC)
        r4_pre = hits4[0]["regs"].get("r4") if hits4 else None
        check("R4. 命中 0x17A61E 且 r4=0（0x17A71A 返回 0）",
              len(hits4) >= 1 and r4_pre == 0,
              "次数=%d r4=%s steps=%s" % (
                  len(hits4),
                  ("0x%08x" % r4_pre) if r4_pre is not None else "-",
                  hits4[0]["steps"] if hits4 else "-"))
        d442_r4 = mem_byte(r4["mem"], D442_ADDR)
        check("R4. 此时 u8[0x9F58D442] bit5=0",
              d442_r4 is not None and (d442_r4 & 0x20) == 0,
              "D442=0x%02x" % (d442_r4 if d442_r4 is not None else 0))

        # ---------------- R5: 0x17A60E 返回 0（0x21C1FC 的 r4） ----------------
        log("R5: reglog-on-pc=0x21C1FC（0x17A60E 返回后，r4=扫描入口结果）")
        r5 = run_round(workdir, "r5_scan_ret", reglog_pc=AFTER_SCAN_PC,
                       timeout=a.timeout)
        common_checks("R5", r5)
        hits5 = parse_reglog(r5["log"], AFTER_SCAN_PC)
        r4_scan = hits5[0]["regs"].get("r4") if hits5 else None
        check("R5. 命中 0x21C1FC 且 r4=0（0x17A60E 返回 0）",
              len(hits5) >= 1 and r4_scan == 0,
              "次数=%d r4=%s steps=%s" % (
                  len(hits5),
                  ("0x%08x" % r4_scan) if r4_scan is not None else "-",
                  hits5[0]["steps"] if hits5 else "-"))
        r5_d442 = mem_byte(r5["mem"], D442_ADDR)
        r5_debb = mem_byte(r5["mem"], DEBB_ADDR)
        check("R5. 停机时 D442 bit5=0 且 DEBB bit5=1",
              r5_d442 is not None and (r5_d442 & 0x20) == 0 and
              r5_debb is not None and (r5_debb & 0x20) != 0,
              "D442=0x%02x DEBB=0x%02x" % (
                  r5_d442 if r5_d442 is not None else 0,
                  r5_debb if r5_debb is not None else 0))

        # ---------------- R6: 负向断言未进入 0x17B52E ----------------
        log("R6: reglog-on-pc=0x17B52E（若预检放行才会进入的 B300????.BIN 校验）")
        r6 = run_round(workdir, "r6_no_scan", reglog_pc=SCAN_ENTRY_PC,
                       timeout=a.timeout)
        common_checks("R6", r6)
        hits6 = parse_reglog(r6["log"], SCAN_ENTRY_PC)
        check("R6. 未命中 0x17B52E（预检返回 0 → 不进入升级文件扫描/头校验）",
              len(hits6) == 0, "命中次数=%d" % len(hits6))
        ncf6 = len(re.findall(r"^FR-CF:.*CMD=", r6["log"], re.M))
        check("R6. 无任何 FR-CF CMD 记录（零升级 ATA READ）",
              ncf6 == 0, "FR-CF CMD 行数=%d" % ncf6)

        # ---------------- R7: 忠实配置下的真实首败条件（cond1） ----------------
        log("R7: reglog-on-pc=0x17A726（cond1: 0x120F44() 返回后的 r4）")
        r7 = run_round(workdir, "r7_cond1", reglog_pc=COND1_RESULT_PC,
                       timeout=a.timeout)
        common_checks("R7", r7)
        hits7 = parse_reglog(r7["log"], COND1_RESULT_PC)
        cond1_r4 = hits7[0]["regs"].get("r4") if hits7 else None
        check("R7. 忠实 E-UI266b 下 cond1 返回非 0（STS107=0x60 bit6=1 → 0x120F44!=0）",
              len(hits7) >= 1 and cond1_r4 not in (None, 0),
              "次数=%d r4=%s steps=%s" % (
                  len(hits7),
                  ("0x%08x" % cond1_r4) if cond1_r4 is not None else "-",
                  hits7[0]["steps"] if hits7 else "-"))

        # ---------------- R8: 忠实配置未到达 cond5 测试点 ----------------
        log("R8: reglog-on-pc=0x17A76E（cond5 D442 bit5 测试点，预期不命中）")
        r8 = run_round(workdir, "r8_no_cond5", reglog_pc=COND5_PC,
                       timeout=a.timeout)
        common_checks("R8", r8)
        hits8 = parse_reglog(r8["log"], COND5_PC)
        check("R8. 忠实配置未到达 0x17A76E（返回 0 的直接原因不是 D442 bit5）",
              len(hits8) == 0, "命中次数=%d" % len(hits8))

        # ============ cond5 归因隔离轮（明确替身：STS107=0x00 + 投 set_flg(7,2)） ============
        log("R9-R11: 隔离轮 env=D300_SER50_STS107=0x00 + 既有 setflg 注入器在 "
            "0x21C1F4 投 sys_set_flg(7,0x2)（补 cond4；明确为替身）")
        iso_env = {"D300_SER50_STS107": "0x00"}
        iso_args = [
            "-global", "fr-cpu.setflg-on-pc=0x%X" % STANDFLG_INJECT_PC,
            "-global", "fr-cpu.setflg-id=7",
            "-global", "fr-cpu.setflg-bits=0x2",
        ]
        # ---------------- R9: 到达 cond5 测试点 0x17A76E ----------------
        r9 = run_round(workdir, "r9_iso_cond5", reglog_pc=COND5_PC,
                       timeout=a.timeout, env_extra=iso_env, extra_args=iso_args)
        common_checks("R9", r9)
        check("R9. 隔离轮日志含替身注入 set_flg(7,0x2)",
              "投事件 set_flg(7, 0x00000002)" in r9["log"])
        hits9 = parse_reglog(r9["log"], COND5_PC)
        check("R9. 隔离轮到达 0x17A76E（cond1..4 已通过，失败点确为 cond5）",
              len(hits9) >= 1,
              "次数=%d steps=%s" % (len(hits9),
                                   hits9[0]["steps"] if hits9 else "-"))
        if hits9:
            check("R9. 0x17A76E 处 r0=0x9F58D442（cond5 测试基址）",
                  hits9[0]["regs"].get("r0") == D442_ADDR,
                  "r0=0x%08x" % hits9[0]["regs"].get("r0", 0))
        d442_r9 = mem_byte(r9["mem"], D442_ADDR)
        check("R9. 隔离轮 D442 bit5=0（cond5 测试输入）",
              d442_r9 is not None and (d442_r9 & 0x20) == 0,
              "D442=0x%02x" % (d442_r9 if d442_r9 is not None else 0))
        # ---------------- R10: 隔离轮 0x17A60E 返回 0 ----------------
        r10 = run_round(workdir, "r10_iso_scan_ret", reglog_pc=AFTER_SCAN_PC,
                        timeout=a.timeout, env_extra=iso_env, extra_args=iso_args)
        common_checks("R10", r10)
        hits10 = parse_reglog(r10["log"], AFTER_SCAN_PC)
        r4_iso = hits10[0]["regs"].get("r4") if hits10 else None
        check("R10. 隔离轮命中 0x21C1FC 且 r4=0（D442 bit5=0 使 0x17A60E 返回 0）",
              len(hits10) >= 1 and r4_iso == 0,
              "次数=%d r4=%s steps=%s" % (
                  len(hits10),
                  ("0x%08x" % r4_iso) if r4_iso is not None else "-",
                  hits10[0]["steps"] if hits10 else "-"))
        # ---------------- R11: 隔离轮也未进入 0x17B52E ----------------
        r11 = run_round(workdir, "r11_iso_no_scan", reglog_pc=SCAN_ENTRY_PC,
                        timeout=a.timeout, env_extra=iso_env, extra_args=iso_args)
        common_checks("R11", r11)
        hits11 = parse_reglog(r11["log"], SCAN_ENTRY_PC)
        check("R11. 隔离轮仍未命中 0x17B52E（未进入升级扫描/头校验）",
              len(hits11) == 0, "命中次数=%d" % len(hits11))
        ncf11 = len(re.findall(r"^FR-CF:.*CMD=", r11["log"], re.M))
        check("R11. 隔离轮无 FR-CF CMD 记录（零升级 ATA READ）",
              ncf11 == 0, "FR-CF CMD 行数=%d" % ncf11)

        # ============ R12: 直接跑屏幕 266 step 渲染，验证 FB0 ============
        log("R12: call-target=0x21C224 渲染屏幕 266（C=0x9F5BCF60，"
            "dump FB0 0x9F3E2B20 len=0x70800）")
        r12 = run_round(workdir, "r12_render266", call_target=STEP_PC,
                        memdump_base=FB_BASE, memdump_len=FB_LEN,
                        timeout=a.timeout)
        check("R12. QEMU 正常停机到 dump-at-step（rc=0，非超时）",
              r12["rc"] == 0 and not r12["timed_out"],
              "rc=%d elapsed=%.2fs" % (r12["rc"], r12["elapsed"]))
        check("R12. 快照/FB dump 已写出（len=0x70800）",
              "FR: 快照已写出" in r12["log"] and
              len(r12["mem"]) == FB_LEN, "mem=%d B" % len(r12["mem"]))
        call12 = parse_fr_call(r12["log"])
        check("R12. 到达空闲点 0x407DC 并触发一次 step 0x21C224 调用",
              call12 is not None and call12["pc"] == WARM_PC and
              call12["target"] == STEP_PC and call12["ret"] == WARM_PC,
              "call=%s" % (call12,))
        check("R12. poke 已将屏幕上下文写成 0x9F5BCF60",
              re.search(r"FR: poke-set 4 组（本拍改了 [1-4] 组）"
                        r"pc=0x000407dc 第 1 次", r12["log"]) is not None)
        ncf12 = len(re.findall(r"^FR-CF:", r12["log"], re.M))
        check("R12. 渲染轮日志 FR-CF 命令计数为 0（无 CF/ATA）",
              ncf12 == 0, "FR-CF 行数=%d" % ncf12)
        fb0 = r12["mem"][:FB0_LEN]
        nz_fb0 = sum(1 for b in fb0 if b)
        white_fb0 = sum(1 for b in fb0 if b == 255)
        check("R12. FB0（0x9F3E2B20，640×480×8bpp）非零像素约 25,818（>20000）",
              len(fb0) == FB0_LEN and nz_fb0 >= 20000,
              "非零=%d 白255=%d" % (nz_fb0, white_fb0))

        # ============ N1-N8: 自然 800 tick 忠实配置 + 进入屏幕 266 ============
        # 配置仿 probe_natural_fat32.py：D300_CF 挂载 FAT32、D300_TIMER_TICK/
        # MAX=800、D300_SER50_IRQ/DISPATCH；不设 E-UI266b 专属 EVT/EXPEED/
        # DUAL60，不修改 D442。tick #800 经 gdbstub 只注入 C 与 SDRAM 跳板。
        log("N1-N8: 自然 800 tick 忠实配置，gdbstub 注入调用屏幕 266 外壳 "
            "0x1FB206（只写 C/跳板，不改 D442）")
        nat = {}
        for tag, kw in [
            ("N1", dict(reglog_pc=SCAN_PC, expect_hit=True)),
            ("N2", dict(reglog_pc=PRECHECK_PC, expect_hit=True)),
            ("N3", dict(reglog_pc=COND5_PC, watch_addr=D442_ADDR, watch_len=4,
                        expect_hit=True)),
            ("N4", dict(reglog_pc=COND5_FAIL_PC, expect_hit=True)),
            ("N5", dict(reglog_pc=COND6_PC, watch_addr=DEBB_ADDR, watch_len=1,
                        expect_hit=False)),
            ("N6", dict(reglog_pc=AFTER_PRECHECK_PC, expect_hit=True)),
            ("N7", dict(reglog_pc=AFTER_SCAN_PC, expect_hit=True)),
            ("N8", dict(reglog_pc=SCAN_ENTRY_PC, watch_addr=DEBB_ADDR,
                        watch_len=1, expect_hit=False)),
        ]:
            log("%s: reglog-on-pc=%s%s"
                % (tag, ("0x%X" % kw["reglog_pc"]) if kw.get("reglog_pc") else "-",
                   (" + D300_WATCH=0x%08X(len=%d)"
                    % (kw["watch_addr"], kw["watch_len"]))
                   if kw.get("watch_addr") is not None else ""))
            nat[tag] = run_natural_round(workdir, "nat_" + tag.lower(),
                                         timeout=a.timeout, **kw)
            rn = nat[tag]
            if rn["err"]:
                log("%s 运行错误：%s" % (tag, rn["err"]))

        rn1 = nat["N1"]
        pre1 = rn1["pre"]
        check("N1. 自然配置跑到 tick #800 且 A: FAT32 已挂载、D442 bit5=0",
              rn1["err"] is None and rn1["tick"] >= NAT_TICKS and
              pre1.get("vol_fs") == 3 and
              (pre1.get("d442", 0x20) & 0x20) == 0,
              "tick=%s fs=%s D442=0x%02x elapsed=%.2fs err=%s" % (
                  rn1["tick"], pre1.get("vol_fs"),
                  pre1.get("d442", 0), rn1["elapsed"], rn1["err"]))
        check("N1. 自然 800 tick cond1 RAM 输入满足（31EC/31F4/31F8=0）",
              rn1["err"] is None and pre1.get("a31ec") == 0 and
              pre1.get("a31f4") == 0 and pre1.get("a31f8") == 0,
              "31EC=0x%04x 31F4=0x%04x 31F8=0x%04x" % (
                  pre1.get("a31ec", 0xFFFF), pre1.get("a31f4", 0xFFFF),
                  pre1.get("a31f8", 0xFFFF)))
        check("N1. 自然 800 tick cond2/3/6 输入满足（D453 bit6=0, 84A2!=0, 106B!=2）",
              rn1["err"] is None and (pre1.get("d453", 0x40) & 0x40) == 0 and
              pre1.get("84a2", 0) != 0 and pre1.get("b106b", 2) != 2,
              "D453=0x%02x 84A2=0x%02x 9F5A106B=0x%02x" % (
                  pre1.get("d453", 0), pre1.get("84a2", 0),
                  pre1.get("b106b", 0xFF)))
        nh1 = parse_reglog(rn1["log"], SCAN_PC)
        check("N1. 自然配置命中 0x17A60E（外壳→idx266 钩子→扫描入口）",
              rn1["err"] is None and len(nh1) >= 1,
              "次数=%d steps=%s err=%s" % (
                  len(nh1), nh1[0]["steps"] if nh1 else "-", rn1["err"]))

        rn2 = nat["N2"]
        nh2 = parse_reglog(rn2["log"], PRECHECK_PC)
        check("N2. 自然配置命中 0x17A71A（0x17A60E 调用预检）",
              rn2["err"] is None and len(nh2) >= 1,
              "次数=%d steps=%s err=%s" % (
                  len(nh2), nh2[0]["steps"] if nh2 else "-", rn2["err"]))

        rn3 = nat["N3"]
        nh3 = parse_reglog(rn3["log"], COND5_PC)
        check("N3. 自然 800 tick 配置到达 0x17A76E（cond1..4 已全部通过）",
              rn3["err"] is None and len(nh3) >= 1,
              "次数=%d steps=%s err=%s" % (
                  len(nh3), nh3[0]["steps"] if nh3 else "-", rn3["err"]))
        if nh3:
            check("N3. 0x17A76E 处 r0=0x9F58D442（cond5 测试基址）",
                  nh3[0]["regs"].get("r0") == D442_ADDR,
                  "r0=0x%08x" % nh3[0]["regs"].get("r0", 0))
        w3 = parse_watch(rn3["watch"])
        d442_w3 = [w for w in w3 if D442_ADDR <= w["addr"] < D442_ADDR + 4]
        d442_set5_3 = [w for w in d442_w3
                       if w["addr"] == D442_ADDR and
                       (w["new"] & 0x20) and not (w["old"] & 0x20)]
        check("N3. D300_WATCH：自然 800 tick 全程 0x9F58D442 无 bit5 置位写入",
              rn3["err"] is None and len(d442_w3) >= 1 and
              len(d442_set5_3) == 0,
              "写次数=%d 序列=%s" % (
                  len(d442_w3),
                  ",".join("%02x->%02x" % (w["old"], w["new"])
                           for w in d442_w3[:12]) or "无"))
        check("N3. 停机时 u8[0x9F58D442] bit5=0（自然态 D442=0x%02x）"
              % (rn3["post_d442"] if rn3["post_d442"] is not None else 0),
              rn3["post_d442"] is not None and
              (rn3["post_d442"] & 0x20) == 0,
              "D442=0x%02x" % (rn3["post_d442"] if rn3["post_d442"]
                                is not None else 0))
        check("N3. 自然配置注入后无新增 FR-CF CMD / DMA WRITE（零升级 ATA）",
              rn3["err"] is None and rn3["new_cmds"] == 0 and
              rn3["new_writes"] == 0,
              "new_cmds=%d new_writes=%d" % (rn3["new_cmds"],
                                             rn3["new_writes"]))

        rn4 = nat["N4"]
        nh4 = parse_reglog(rn4["log"], COND5_FAIL_PC)
        check("N4. 自然配置命中 0x17A772（cond5 btsth bit5=0 失败分支）",
              rn4["err"] is None and len(nh4) >= 1,
              "次数=%d steps=%s err=%s" % (
                  len(nh4), nh4[0]["steps"] if nh4 else "-", rn4["err"]))

        rn5 = nat["N5"]
        nh5 = parse_reglog(rn5["log"], COND6_PC)
        w5 = parse_watch(rn5["watch"])
        w5_new = w5[rn5["pre_watch_n"]:]
        debb_set5_5 = [w for w in w5_new
                       if w["addr"] == DEBB_ADDR and (w["new"] & 0x20) and
                       not (w["old"] & 0x20)]
        check("N5. 自然配置未命中 0x17A776（cond5 失败阻断，cond6 未求值）",
              rn5["err"] is None and len(nh5) == 0,
              "命中次数=%d err=%s" % (len(nh5), rn5["err"]))
        check("N5. D300_WATCH(DEBB,1B) 注入后观测到 bit5 置位（钩子确已执行）",
              rn5["err"] is None and len(debb_set5_5) >= 1,
              "新写=%s" % ",".join("%02x->%02x" % (w["old"], w["new"])
                                   for w in w5_new[:6]))

        rn6 = nat["N6"]
        nh6 = parse_reglog(rn6["log"], AFTER_PRECHECK_PC)
        r4_6 = nh6[0]["regs"].get("r4") if nh6 else None
        check("N6. 自然配置 0x17A61E 命中且 r4=0（预检返回 0）",
              rn6["err"] is None and len(nh6) >= 1 and r4_6 == 0,
              "次数=%d r4=%s err=%s" % (
                  len(nh6),
                  ("0x%08x" % r4_6) if r4_6 is not None else "-",
                  rn6["err"]))

        rn7 = nat["N7"]
        nh7 = parse_reglog(rn7["log"], AFTER_SCAN_PC)
        r4_7 = nh7[0]["regs"].get("r4") if nh7 else None
        check("N7. 自然配置 0x21C1FC 命中且 r4=0（0x17A60E 返回 0）",
              rn7["err"] is None and len(nh7) >= 1 and r4_7 == 0,
              "次数=%d r4=%s err=%s" % (
                  len(nh7),
                  ("0x%08x" % r4_7) if r4_7 is not None else "-",
                  rn7["err"]))

        rn8 = nat["N8"]
        nh8 = parse_reglog(rn8["log"], SCAN_ENTRY_PC)
        w8 = parse_watch(rn8["watch"])
        w8_new = w8[rn8["pre_watch_n"]:]
        debb_set5_8 = [w for w in w8_new
                       if w["addr"] == DEBB_ADDR and (w["new"] & 0x20) and
                       not (w["old"] & 0x20)]
        check("N8. 自然配置未命中 0x17B52E（未进入升级扫描/头校验）",
              rn8["err"] is None and len(nh8) == 0,
              "命中次数=%d err=%s" % (len(nh8), rn8["err"]))
        check("N8. D300_WATCH(DEBB,1B) 注入后观测到 bit5 置位（入口链已执行）",
              rn8["err"] is None and len(debb_set5_8) >= 1,
              "新写=%s" % ",".join("%02x->%02x" % (w["old"], w["new"])
                                   for w in w8_new[:6]))
        check("N8. 自然配置注入后无新增 FR-CF CMD / DMA WRITE（零升级 ATA）",
              rn8["err"] is None and rn8["new_cmds"] == 0 and
              rn8["new_writes"] == 0,
              "new_cmds=%d new_writes=%d" % (rn8["new_cmds"],
                                             rn8["new_writes"]))

        # ---------------- 结果汇总 ----------------
        log("关键地址证据汇总（忠实 E-UI266b）：")
        for tag, hh in [("0x21C1D8", hits1), ("0x17A60E", hits2),
                        ("0x17A71A", hits3), ("0x17A61E", hits4),
                        ("0x21C1FC", hits5), ("0x17A726", hits7),
                        ("0x17A76E", hits8)]:
            if hh:
                log("  %s: step=%d r4=0x%08x ps=0x%08x"
                    % (tag, hh[0]["steps"], hh[0]["regs"].get("r4", 0),
                       hh[0]["ps"]))
            else:
                log("  %s: 0 次命中" % tag)
        if hits9:
            log("  隔离轮 0x17A76E: step=%d r0=0x%08x"
                % (hits9[0]["steps"], hits9[0]["regs"].get("r0", 0)))
        if hits10:
            log("  隔离轮 0x21C1FC: step=%d r4=0x%08x"
                % (hits10[0]["steps"], hits10[0]["regs"].get("r4", 0)))
        log("  D442 写序列(R2)=%s" %
            (",".join("%02x->%02x" % (w["old"], w["new"])
                      for w in d442_w[:12]) or "无"))
        log("  DEBB 写序列(R1)=%s" %
            (",".join("step%d:%02x->%02x"
                      % (w["step"], w["old"], w["new"])
                      for w in debb_w[:8]) or "无"))
        log("  最终内存(R1): D442=0x%02x DEBB=0x%02x"
            % (mem_byte(r1["mem"], D442_ADDR) or 0,
               mem_byte(r1["mem"], DEBB_ADDR) or 0))
        log("  R12 屏幕 266 step 渲染: FB0 非零=%d 白255=%d" %
            (nz_fb0, white_fb0))
        for tag, pc in [("N1", SCAN_PC), ("N2", PRECHECK_PC),
                        ("N3", COND5_PC), ("N4", COND5_FAIL_PC),
                        ("N5", COND6_PC), ("N6", AFTER_PRECHECK_PC),
                        ("N7", AFTER_SCAN_PC), ("N8", SCAN_ENTRY_PC)]:
            hh = parse_reglog(nat[tag]["log"], pc)
            pre = nat[tag]["pre"]
            log("  自然 %s 0x%X: hits=%d steps=%s pre(D442=0x%02x fs=%s) "
                "new_cmds=%d new_writes=%d err=%s"
                % (tag, pc, len(hh), hh[0]["steps"] if hh else "-",
                   pre.get("d442", 0), pre.get("vol_fs"),
                   nat[tag]["new_cmds"], nat[tag]["new_writes"],
                   nat[tag]["err"]))

        log("断言：PASS=%d FAIL=%d" % (len(PASSES), len(FAILS)))
        if FAILS:
            log("失败项：%s" % "; ".join(FAILS))
            return 1
        log("总结：菜单屏 266 入口链 0x1FB206→0x21C1D8→0x17A60E→0x17A71A "
            "稳定命中；DEBB bit5 置位、D442 bit5=0、0x17A60E 返回 0、"
            "未进入 0x17B52E/零升级 ATA；R12 FB0 非零 %d B。" % nz_fb0)
        log("归因边界：忠实 E-UI266b 配置下 0x17A71A 因 cond1(0x120F44!=0) "
            "先返回 0；隔离替身轮（cond1..4 通过）到达 0x17A76E，确认 "
            "D442 bit5=0 单独即可使 cond5 阻断并令预检/入口返回 0。")
        log("自然 800 tick 忠实配置（D300_CF+FAT32+定时器 800 tick，未改 D442）："
            "命中 0x17A60E→0x17A71A→0x17A76E（cond1..4 通过）；cond5 失败分支 "
            "0x17A772 命中、cond6 测试点 0x17A776 未命中；D442=0x%02x bit5=0、"
            "D453 bit6=0、84A2=1、9F5A106B=0；0x17A61E/0x21C1FC r4=0、"
            "0x17B52E 未命中、零新增升级 ATA。即 cond5 为唯一失败项。PASS"
            % (rn3["post_d442"] if rn3["post_d442"] is not None else 0))
        return 0
    finally:
        if a.keep:
            log("保留临时目录：%s" % workdir)
        else:
            shutil.rmtree(workdir, ignore_errors=True)
        left = qemu_alive_pids()
        if left:
            log("警告：收尾仍有 qemu-system-fr 进程：%s（非本探针残留请人工检查）"
                % ",".join(left))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
