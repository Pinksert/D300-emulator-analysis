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
  0x17A61E  0x17A71A 返回后第一条（r4 = 预检返回值）
  0x21C1FC  0x17A60E 返回后第一条（r4 = 扫描入口返回值）
  0x17B52E  若预检放行才进入的 B300????.BIN 校验入口（负向断言）

重要实测结论（不伪造）：
  - 忠实 E-UI266b 配置（D300_SER50_STS107=0x60）下，0x17A71A 因 cond1
    （0x120F44()!=0，STS107 bit6=1）先返回 0，0x17A76E(cond5) 并未到达；
    因此不能把该轮的“预检返回 0”归因于 D442 bit5=0。
  - 另跑明确的“cond5 归因隔离轮”：把 STS107 置 0x00（cond1 过，DUAL60 模型
    使 D453 bit6=0、84A2=1：cond2/3 过），并用既有 setflg 注入器在
    0x21C1F4 投真实 sys_set_flg(7,0x2) 补 cond4（日志明确标注替身）；
    此时到达 0x17A76E，r0=0x9F58D442、D442 bit5=0 → 预检返回 0、未进入扫描。
    这单独证明“cond1..4 成立时，D442 bit5=0 是最后阻断项”。

用法（WSL）：
    python3 qemu-fr/tools/probe_ui266_entry.py [--timeout 30] [--keep]
退出码：0=PASS，1=FAIL（断言失败），2=环境/用法错误。
"""

import argparse
import os
import re
import shutil
import signal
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
AFTER_PRECHECK_PC = 0x17A61E
AFTER_SCAN_PC = 0x21C1FC
SCAN_ENTRY_PC = 0x17B52E
STANDFLG_INJECT_PC = 0x21C1F4            # 0x21C1D8 内 call 0x17A60E 的前一条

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
              timeout=30.0, env_extra=None, extra_args=None):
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
        "-global", "fr-cpu.call-target=0x%X" % SHELL_PC,
        "-global", "fr-cpu.call-ret=0x%X" % WARM_PC,
        "-global", "fr-cpu.call-max=1",
        "-global", "fr-cpu.call-frame=0",
        "-global", "fr-cpu.call-sp=0x9F7F0000",
        "-global", "fr-cpu.call-noint=1",
        "-global", "fr-cpu.dump-at-step=%d" % dump_at,
        "-global", "fr-cpu.dump-file=%s" % jf,
        "-global", "fr-cpu.memdump-file=%s" % mf,
        "-global", "fr-cpu.memdump-addr=0x%08X" % MEM_BASE,
        "-global", "fr-cpu.memdump-len=0x%X" % MEM_LEN,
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

        log("断言：PASS=%d FAIL=%d" % (len(PASSES), len(FAILS)))
        if FAILS:
            log("失败项：%s" % "; ".join(FAILS))
            return 1
        log("总结：菜单屏 266 入口链 0x1FB206→0x21C1D8→0x17A60E→0x17A71A "
            "稳定命中；DEBB bit5 置位、D442 bit5=0、0x17A60E 返回 0、"
            "未进入 0x17B52E/零升级 ATA。")
        log("归因边界：忠实 E-UI266b 配置下 0x17A71A 因 cond1(0x120F44!=0) "
            "先返回 0；隔离替身轮（cond1..4 通过）到达 0x17A76E，确认 "
            "D442 bit5=0 单独即可使 cond5 阻断并令预检/入口返回 0。PASS")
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
