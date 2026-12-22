#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_d442_event22_chain.py —— D442 bit5 自然置位链（CIS tuple 0x22）探针

默认关闭（独立工具，不改任何 QEMU/固件/既有脚本，不重编译 QEMU）。

重要更正（相对 d442_bit5_dynamic_hunt.md 的“事件队列”起点）：
  0x9F5A3254/0x9F5A3258/0x9F5A325C..32D3/0x9F5A36DC 不是固件事件队列，
  而是 0x1A1C16 每次进入时重建的 CF 卡 Attribute Memory CIS tuple
  遍历状态 + 单条 tuple 紧凑暂存区：
    - 当前 tuple 地址 = u32[0x8400 + 0x50*ch + 0x04]（ch0 = 0x60001000）；
    - 0x1A1D28 按 CF Attribute Memory 的“偶地址步进 2”读
      [code, len, data0, data1, ...] 复制到 0x9F5A36DC（压缩掉奇数 pad 字节）；
    - tuple code 0x22 = CISTPL_FUNCE；0x1A1CC0→0x1A1DD4 检查
      scratch[2]==2 且 (scratch[3] & 4)!=0，返回 1 后由 0x1A1CD8 写入
      entry+0x3E（ch0 = u8[0x843E]）。
  实测动态证明：数据字节 bit2 必须为 1（旧报告写成 &4==0 是把 0x1DE4
  bne:d 的延迟槽 0x1DE6 ldi r5=1 读反了）。

探针做法（自然链 + CF 模型 CIS tuple 配置开关；默认关闭）：
  A. 自然 CF 启动（D300_CF=1 + FAT32 镜像 + 虚拟定时器）：
     - 正例设置 D300_CF_CIS22=1，由 d300_cf.c 的 cf_build_cis() 在 CF 属性
       内存 0x60001072 起（偶地址步进）自然提供一条合法 CISTPL_FUNCE
       tuple 0x22: 22 02 02 04 FF 00（模拟带该 tuple 的 CF 卡），不再用
       gdbstub 写内存。之后全部由固件自然执行：
         0x14F034@0x14F066 → 0x1A1B08 → 0x1A1C16 → 0x1A1D28
         → 0x1A1CC0 → 0x1A1DD4 → 0x1A1CD8 写 u8[0x843E]=1
       再自然卡检 0x15CB52 → 0x15CD2C 读 0x843E → 0x15CD3A borh #2,r9
       把 D442(0x9F58D442) bit5 由 0→1（实测 0x42→0x62，最终 0xE0）。
       * 不直接写 0x843E，不直接写 D442；只由模型 CIS 配置外部卡数据。
       * 负对照：默认关（不设 D300_CF_CIS22）时 CIS@0x60001072=0xFF、
         无 0x22 tuple、0x1A1CD8 0 命中、bit5=0；payload
         data1=0x00（bit2=0）仍通过 gdbstub 在 -S 覆盖外部卡数据做负对照
         （0x1A1CD8 命中但 r4=0、0x843E=0、bit5=0）。
     - 注意：D300_CF_CIS22=1 是“带 CISTPL_FUNCE 0x22 的 CF 卡”的可配置
       模型替身，不代表已硬件验证真机 D300 所用 CF 卡一定含该 tuple。
  B. 同一自然配置（正例 D300_CF_CIS22=1；对照默认关）跑到 800 tick 后，
     用与 probe_ui266_entry.py 相同的“上下文 C + SDRAM 跳板/劫持 tid1”替身
     调用菜单外壳 0x1FB206（只写 C=0x9F5BCF60，不改 D442/预检输入），
     断言 0x17A71A 预检：cond5 测试点 0x17A76E 命中、失败分支 0x17A772
     0 命中、cond6 测试点 0x17A776 命中、0x17A61E r4=1（预检放行）。
     另跑默认关对照轮（0x17A61E r4=0）；并观察 0x17B52E 升级扫描入口
     （空 FAT32 无固件文件，限时观察后立即中断，不做刷写）。

用法（WSL）：
    python3 qemu-fr/tools/probe_d442_event22_chain.py [--timeout 20] [--keep]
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
REPO = HERE.parents[1]
FW = REPO / "data" / "B3000112.bin"
QEMU = Path(os.environ.get("D300_QEMU",
                           str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")))
WORK_ROOT = Path(os.environ.get("D300_WORK", str(Path.home() / "d300work")))

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
try:
    import probe_natural_fat32 as pnf
except Exception:                          # pragma: no cover
    pnf = None

# ---- 地址常量（B3000112.bin） ----
CIS_BASE = 0x60001000                    # CF Attribute Memory (even stride)
TUPLE_ADDR = 0x60001072                  # CIS 尾部（0x22 配置位，偶地址步进）
CIS_TUPLE_IDX = (TUPLE_ADDR - CIS_BASE) // 2   # 0x39
TUPLE_POS = bytes([0x22, 0x02, 0x02, 0x04, 0xFF, 0x00])
TUPLE_NEG_PAYLOAD = bytes([0x22, 0x02, 0x02, 0x00, 0xFF, 0x00])

D442_ADDR = 0x9F58D442
G843E_ADDR = 0x0000843E
G84A2_ADDR = 0x000084A2
D453_ADDR = 0x9F58D453
B106B_ADDR = 0x9F5A106B
A31EC_ADDR = 0x9F5A31EC
A31F4_ADDR = 0x9F5A31F4
A31F8_ADDR = 0x9F5A31F8
VOL_FS_ADDR = 0x9F5AF21C + 0x33
CUR_PTR_ADDR = 0x9F5A3254
SCRATCH_ADDR = 0x9F5A36DC

# CIS 消费链关键 PC
PC_CALLSITE = 0x001A1B64                 # 0x1A1B08 内 call:d 0x1A1C16
PC_CIS_ENTRY = 0x001A1C16
PC_TUPLE_22 = 0x001A1CC0
PC_FUNCE_HELPER = 0x001A1DD4
PC_WRITE_843E = 0x001A1CD8               # stb r0,r4 -> entry+0x3E
PC_CARD_BR = 0x0015CD2C                  # ldi r12=0x843E（读前采样点）
PC_BIT5_SET = 0x0015CD3A                 # borh #2,r9 -> D442 |= 0x20
PC_LOGW_843E = 0x0015CD2C

# 屏幕 266 / 预检
WARM_PC = 0x407DC
SHELL_PC = 0x1FB206
CTX_ADDR = 0x9F5A3118
CTX_VAL = 0x9F5BCF60
PRECHECK_COND5_PC = 0x17A76E
PRECHECK_COND5_FAIL_PC = 0x17A772
PRECHECK_COND6_PC = 0x17A776
AFTER_PRECHECK_PC = 0x17A61E
SCAN_ENTRY_PC = 0x17B52E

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
CHAIN_TICKS = 150

PASSES = []
FAILS = []


def log(msg):
    print("[d442evt22] %s" % msg, flush=True)


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSES.append(name)
    else:
        FAILS.append(name)
    return cond


def clean_env(timer_max, img, watch_addr=None, watch_log=None, extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("D300_")}
    env.update({
        "D300_CF": "1",
        "D300_CF_IMG": str(img),
        "D300_SER50_IRQ": "1",
        "D300_DISPATCH": "1",
        "D300_TIMER_TICK": "1",
        "D300_TIMER_MS": "2",
        "D300_TIMER_MAX": str(timer_max),
        "D300_CF_LOG": "1",
        "D300_CF_RW": "1",
    })
    if watch_addr is not None:
        env["D300_WATCH"] = "0x%08X" % watch_addr
        env["D300_WATCH_LEN"] = "1"
        env["D300_WATCH_LOG"] = str(watch_log)
    if extra:
        for k, v in extra.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)
    return env


def qemu_alive_pids():
    try:
        r = subprocess.run(["pgrep", "-x", "qemu-system-fr"],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [x for x in r.stdout.split() if x.strip()]


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def write_mem(g, addr, data):
    off = 0
    while off < len(data):
        chunk = data[off:off + 0x100]
        r = g.xfer(("M%x,%x:%s" % (addr + off, len(chunk),
                                   chunk.hex())).encode())
        if r != b"OK":
            raise RuntimeError("gdb M failed @ %#x: %r" % (addr + off, r))
        off += len(chunk)


def write_u32(g, addr, val):
    write_mem(g, addr, struct.pack(">I", val))


def read_u32(g, addr):
    return struct.unpack(">I", g.read(addr, 4))[0]


def read_u16(g, addr):
    return struct.unpack(">H", g.read(addr, 2))[0]


def read_cis_snapshot(g):
    """读取 CF 属性内存 0x60001000..0x6000107F 的偶地址字节（逻辑 CIS 流）。"""
    raw = g.read(CIS_BASE, 0x80)
    return bytes(raw[0::2])


def inject_cis_tuple(g, seq):
    """负对照专用：-S 暂停态用 gdbstub 覆盖 CIS 尾部偶地址，并回读校验。"""
    for i, b in enumerate(seq):
        addr = TUPLE_ADDR + 2 * i
        r = g.xfer(("M%x,1:%02x" % (addr, b)).encode())
        if r != b"OK":
            raise RuntimeError("gdb 写 CIS 失败 @ %#x: %r" % (addr, r))
    back = g.read(TUPLE_ADDR, 2 * len(seq))
    even = bytes(back[0::2])
    if even != bytes(seq):
        raise RuntimeError("CIS 注入回读不匹配: %s != %s"
                           % (even.hex(), bytes(seq).hex()))
    return even


def parse_reglog(text, pc):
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
    out = []
    pat = re.compile(
        r"^W step=(\d+) addr=0x([0-9a-fA-F]+) size=(\d+) "
        r"old=([0-9a-fA-F]+) new=([0-9a-fA-F]+)", re.M)
    for m in pat.finditer(text):
        out.append({"step": int(m.group(1)), "addr": int(m.group(2), 16),
                    "size": int(m.group(3)),
                    "old": int(m.group(4), 16), "new": int(m.group(5), 16)})
    return out


def parse_logw(text, addr):
    """解析 FR: 观察 行 → [{value, pc, steps, byte0}]"""
    out = []
    pat = re.compile(
        r"FR: 观察 0x([0-9a-fA-F]+) = 0x([0-9a-fA-F]+)"
        r"（pc=0x([0-9a-fA-F]+) steps=(\d+)）")
    for m in pat.finditer(text):
        if int(m.group(1), 16) != addr:
            continue
        val = int(m.group(2), 16)
        out.append({"value": val, "pc": int(m.group(3), 16),
                    "steps": int(m.group(4)), "byte0": (val >> 24) & 0xFF})
    return out


def wait_ticks(proc, logf, ticks, timeout):
    dl = time.time() + timeout
    tick = 0
    while time.time() < dl:
        txt = read_text(logf)
        m = re.findall(r"FR-TICK:.*\(#(\d+)\)", txt)
        if m:
            tick = int(m[-1])
        if tick >= ticks:
            break
        if proc.poll() is not None:
            break
        time.sleep(0.01)
    return tick


def wait_watch_until(proc, wf, cond, timeout):
    """轮询 D300_WATCH 日志直到条件成立（宿主快慢不影响自然链等待）。"""
    dl = time.time() + timeout
    while time.time() < dl:
        ws = parse_watch(read_text(wf))
        if cond(ws):
            return True, ws
        if proc.poll() is not None:
            break
        time.sleep(0.01)
    return False, parse_watch(read_text(wf))


def wait_natural_settled(g, proc, logf, min_ticks, timeout, expect_bit5):
    """等待自然启动到达 min_ticks 且 A: FAT32 挂载、D442 bit5 符合预期。

    通过周期性 gdbstub interrupt/cont 读 RAM，避免固定 tick 停机时宿主较慢
    导致固件尚未走到挂载/卡检后段就停表。
    """
    dl = time.time() + timeout
    tick = 0
    last = None
    while time.time() < dl:
        txt = read_text(logf)
        m = re.findall(r"FR-TICK:.*\(#(\d+)\)", txt)
        if m:
            tick = int(m[-1])
        if tick >= min_ticks:
            try:
                g.interrupt()
                time.sleep(0.015)
                fs = g.read(VOL_FS_ADDR, 1)[0]
                d442 = g.read(D442_ADDR, 1)[0]
                b843e = g.read(G843E_ADDR, 1)[0]
                last = (tick, fs, d442, b843e)
                g.cont()
                if (fs == 3 and
                        (((d442 & 0x20) != 0) == bool(expect_bit5))):
                    return tick, fs, d442, b843e
            except Exception:
                break
            time.sleep(0.08)
        else:
            if proc.poll() is not None:
                break
            time.sleep(0.01)
    return last if last is not None else (tick, None, None, None)


def stop_proc(p):
    if p is None:
        return
    if p.poll() is None:
        try:
            p.terminate()
        except Exception:
            pass
        try:
            p.wait(timeout=1.0)
        except Exception:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except Exception:
                pass
            try:
                p.wait(timeout=1.0)
            except Exception:
                pass


def run_chain(workdir, tag, ticks=CHAIN_TICKS, timer_max=2000,
              tuple_seq=None, cis22=False, reglog_pc=None, reglog_max=4,
              logw_pc=None, logw_addr=None, watch=True, timeout=20.0):
    rd = workdir / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "nat_fat32.img"
    logf = rd / "qemu.log"
    wf = rd / "watch.log"
    pnf.build_fat32_image(str(img), pnf.GEOM4)
    extra = {"D300_CF_CIS22": "1"} if cis22 else None
    env = clean_env(timer_max, img, D442_ADDR if watch else None,
                    wf if watch else None, extra=extra)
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
    if logw_pc is not None:
        args += ["-global", "fr-cpu.logw-on-pc=0x%X" % logw_pc,
                 "-global", "fr-cpu.logw-addr=0x%X" % logw_addr]
    res = {"name": tag, "err": None, "tick": 0, "injected": None,
           "cis": b"", "cis22": cis22,
           "d442": None, "g843e": None, "g84a2": None, "d453": None,
           "ptr": None, "scratch": "", "log": "", "watch": "",
           "cf_cmds": 0, "elapsed": 0.0, "ready": False}
    p = None
    g = None
    t0 = time.time()
    try:
        p = subprocess.Popen([str(x) for x in args], env=env,
                             stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        res["cis"] = read_cis_snapshot(g)
        if tuple_seq is not None:
            res["injected"] = inject_cis_tuple(g, tuple_seq)
        g.cont()
        if cis22:
            # 正例：D300_CF_CIS22=1 由模型自然提供 tuple 0x22，
            # 等到 D442 bit5 真正被自然路径置 1（watch 日志有 0→1 写入）
            ok, _ = wait_watch_until(
                p, wf, lambda ws: any(
                    w["addr"] == D442_ADDR and w["size"] == 1 and
                    (w["new"] & 0x20) and not (w["old"] & 0x20)
                    for w in ws), timeout)
            res["ready"] = ok
        else:
            # 负对照：等到足够自然进度（>=600 tick，timer_max 保证仍会继续）
            res["tick"] = wait_ticks(p, logf, 600, timeout)
            res["ready"] = res["tick"] >= 600
        time.sleep(0.06)
        txt = read_text(logf)
        m = re.findall(r"FR-TICK:.*\(#(\d+)\)", txt)
        if m:
            res["tick"] = int(m[-1])
        try:
            g.interrupt()
        except Exception:
            pass
        time.sleep(0.02)
        res["d442"] = g.read(D442_ADDR, 1)[0]
        res["g843e"] = g.read(G843E_ADDR, 1)[0]
        res["g84a2"] = g.read(G84A2_ADDR, 1)[0]
        res["d453"] = g.read(D453_ADDR, 1)[0]
        res["ptr"] = read_u32(g, CUR_PTR_ADDR)
        res["scratch"] = g.read(SCRATCH_ADDR, 8).hex()
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, e)
    finally:
        res["elapsed"] = time.time() - t0
        if g is not None:
            try:
                g.close()
            except Exception:
                pass
        stop_proc(p)
        res["log"] = read_text(logf)
        res["watch"] = read_text(wf) if watch else ""
        res["cf_cmds"] = len(re.findall(r"FR-CF: ch0 CMD=", res["log"]))
    if reglog_pc is not None:
        res["reglog"] = parse_reglog(res["log"], reglog_pc)
    else:
        res["reglog"] = []
    if logw_pc is not None:
        res["logw"] = parse_logw(res["log"], logw_addr)
    else:
        res["logw"] = []
    res["writes"] = parse_watch(res["watch"]) if watch else []
    return res


def boot_natural(workdir, tag, ticks, cis22, reglog_pc, timeout,
                 max_wait=2.5, do_ui=True):
    """自然 800 tick 配置；cis22=True 时由模型 CIS 提供 tuple 0x22；
    到达 tick 后（可选）进入屏幕 266。

    D300_TIMER_MAX 设 4000 作为安全上限，实际用 wait_natural_settled 等到
    tick>=800 且 A: FAT32 已挂载、D442 bit5 状态符合预期后立即继续；这样
    宿主较慢时也不会在 800 tick 停表导致固件未走完卡检后段。
    """
    rd = workdir / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "nat_fat32.img"
    logf = rd / "qemu.log"
    pnf.build_fat32_image(str(img), pnf.GEOM4)
    env = clean_env(4000, img,
                    extra={"D300_CF_CIS22": "1"} if cis22 else None)
    port = pnf.free_port()
    args = [
        str(QEMU), "-M", "d300-b", "-bios", str(FW),
        "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-d", "unimp,guest_errors", "-D", str(logf),
        "-global", "fr-cpu.reglog-on-pc=0x%08X" % reglog_pc,
        "-global", "fr-cpu.reglog-max=2",
    ]
    res = {"name": tag, "err": None, "tick": 0, "pre": {}, "post": {},
           "cis": b"", "cis22": cis22,
           "pre_cmds": 0, "pre_writes": 0, "new_cmds": 0,
           "new_writes": 0, "hit": False, "elapsed_wait": 0.0,
           "log": "", "reglog": [], "stopped": False}
    p = None
    g = None
    try:
        p = subprocess.Popen([str(x) for x in args], env=env,
                             stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        res["cis"] = read_cis_snapshot(g)
        g.cont()
        expect_bit5 = cis22
        tk, fs, d442, b843e = wait_natural_settled(
            g, p, logf, ticks, timeout, expect_bit5)
        res["tick"] = tk
        if not (tk >= ticks and fs == 3):
            raise RuntimeError("等待自然启动就绪超时（tick=%s fs=%s "
                               "D442=%s 843E=%s）"
                               % (tk, fs, d442, b843e))
        time.sleep(0.15)
        try:
            g.interrupt()
        except Exception:
            pass
        time.sleep(0.02)
        res["pre"] = {
            "vol_fs": g.read(VOL_FS_ADDR, 1)[0],
            "d442": g.read(D442_ADDR, 1)[0],
            "g843e": g.read(G843E_ADDR, 1)[0],
            "d453": g.read(D453_ADDR, 1)[0],
            "g84a2": g.read(G84A2_ADDR, 1)[0],
            "b106b": g.read(B106B_ADDR, 1)[0],
            "a31ec": read_u16(g, A31EC_ADDR),
            "a31f4": read_u16(g, A31F4_ADDR),
            "a31f8": read_u16(g, A31F8_ADDR),
        }
        pre_txt = read_text(logf)
        res["pre_cmds"] = len(re.findall(r"FR-CF: ch0 CMD=", pre_txt))
        res["pre_writes"] = pre_txt.count("DMA WRITE")
        if not do_ui:
            res["stopped"] = True
            return res
        # 进入屏幕 266 的既有替身：只写上下文 C 与 SDRAM 跳板/哨兵，不碰预检输入
        write_u32(g, CTX_ADDR, CTX_VAL)
        write_mem(g, NAT_TRAMP_ADDR, NAT_TRAMP)
        write_u32(g, NAT_SLOT_ADDR, 0xAAAAAAAA)
        write_u32(g, NAT_DONE_ADDR, 0)
        t1_sp = read_u32(g, TID1_TCB + 0x18)
        t1_tw0 = read_u32(g, TID1_TCB + 0x00)
        t1_tw1 = read_u32(g, TID1_TCB + 0x04)
        write_u32(g, t1_tw1 + 0x00, t1_tw0)
        write_u32(g, t1_tw0 + 0x04, t1_tw1)
        write_u32(g, TID1_TCB + 0x08, 0x00000001)
        write_u32(g, t1_sp, NAT_TRAMP_ADDR)
        write_u32(g, TID1_TCB + 0x00, READY_HEAD_14)
        write_u32(g, TID1_TCB + 0x04, READY_HEAD_14)
        write_u32(g, READY_HEAD_14 + 0x00, TID1_TCB)
        write_u32(g, READY_HEAD_14 + 0x04, TID1_TCB)
        write_u32(g, READY_BITMAP,
                  read_u32(g, READY_BITMAP) |
                  (0x80000000 >> (TID1_PRI - 1)))
        write_mem(g, 0x44, b"\x01")
        t0 = time.time()
        g.cont()
        target = "REG pc=0x%08x" % reglog_pc
        hit = False
        while time.time() - t0 < max_wait:
            txt = read_text(logf)
            if target in txt:
                hit = True
                time.sleep(0.03)
                break
            if p.poll() is not None:
                break
            time.sleep(0.01)
        res["hit"] = hit
        res["elapsed_wait"] = time.time() - t0
        try:
            g.interrupt()
        except Exception:
            pass
        time.sleep(0.02)
        res["post"] = {
            "d442": g.read(D442_ADDR, 1)[0],
            "g843e": g.read(G843E_ADDR, 1)[0],
        }
        res["stopped"] = True
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, e)
    finally:
        # 立即停止（升级路径只允许到预检观察）
        if g is not None:
            try:
                g.close()
            except Exception:
                pass
        stop_proc(p)
        res["log"] = read_text(logf)
        res["new_cmds"] = (len(re.findall(r"FR-CF: ch0 CMD=", res["log"])) -
                           res["pre_cmds"])
        res["new_writes"] = res["log"].count("DMA WRITE") - res["pre_writes"]
        res["reglog"] = parse_reglog(res["log"], reglog_pc)
    return res


def bit5_set_writes(writes):
    return [w for w in writes
            if w["addr"] == D442_ADDR and w["size"] == 1 and
            (w["new"] & 0x20) and not (w["old"] & 0x20)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=float, default=20.0,
                    help="每轮等待/启动超时（秒，默认 20）")
    ap.add_argument("--keep", action="store_true",
                    help="保留临时日志目录（默认结束清理）")
    a = ap.parse_args()

    if pnf is None:
        log("环境错误：无法导入 probe_natural_fat32.py")
        return 2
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
        workdir = Path(tempfile.mkdtemp(prefix="d442evt22_%d_" % os.getpid(),
                                        dir=str(WORK_ROOT)))
    except OSError as e:
        log("环境错误：无法创建临时目录：%s" % e)
        return 2

    log("固件=%s  QEMU=%s" % (FW, QEMU))
    log("临时目录=%s（唯一 gdbstub 端口/日志，结束清理）" % workdir)
    log("配置边界：正例由 D300_CF_CIS22=1 让 d300_cf 模型在 CF 属性内存 CIS 尾部 "
        "0x60001072 偶地址提供 CISTPL_FUNCE(0x22) tuple 22 02 02 04 FF 00"
        "（模拟带该 tuple 的外部 CF 卡；默认关不提供，未做真机硬件验证）；"
        "不写 0x843E/D442；A8 负对照仅保留 gdbstub 预写坏 payload tuple，"
        "所有固件消费/卡检/屏幕 266 外壳调用均为真实固件执行。")

    try:
        # ================= A. CIS tuple 0x22 → 0x843E=1 → D442 bit5=1 =================
        log("A1: D300_CF_CIS22=1（模型自然 CIS）+ reglog=0x1A1B64 + "
            "logw(0x843E@0x15CD2C) + D300_WATCH D442")
        r = run_chain(workdir, "a1_callsite", cis22=True,
                      reglog_pc=PC_CALLSITE,
                      logw_pc=PC_LOGW_843E, logw_addr=G843E_ADDR, watch=True,
                      timeout=a.timeout)
        check("A1. D300_CF_CIS22=1 模型 CIS@0x60001072 偶地址含 tuple 0x22"
              "（22 02 02 04 FF 00）",
              r["cis"][CIS_TUPLE_IDX:CIS_TUPLE_IDX + len(TUPLE_POS)] == TUPLE_POS and
              r["cis22"],
              "cis_tail=%s err=%s" % (
                  r["cis"][CIS_TUPLE_IDX:CIS_TUPLE_IDX + len(TUPLE_POS)].hex()
                  if r["cis"] else "-", r["err"]))
        check("A1. 自然启动达到 D442 bit5 置位里程碑且无运行错误",
              r["err"] is None and r["ready"],
              "tick=%d ready=%s elapsed=%.2fs err=%s" % (
                  r["tick"], r["ready"], r["elapsed"], r["err"]))
        check("A1. 命中 0x1A1B64（0x1A1B08 内 call:d 0x1A1C16）且 ch0 entry=0x8400",
              len(r["reglog"]) >= 1 and
              r["reglog"][0]["regs"].get("r10", 0) == 0x8400,
              "hits=%d %s" % (len(r["reglog"]),
                              ("r8=0x%x r9=0x%x r10=0x%x steps=%d" % (
                                  r["reglog"][0]["regs"].get("r8", 0),
                                  r["reglog"][0]["regs"].get("r9", 0),
                                  r["reglog"][0]["regs"].get("r10", 0),
                                  r["reglog"][0]["steps"]))
                              if r["reglog"] else "无"))
        lw = r["logw"]
        lw1 = [x for x in lw if x["pc"] == PC_LOGW_843E and x["byte0"] == 1]
        check("A1. logw@0x15CD2C 读到 u8[0x843E]=1（0x01000000）",
              len(lw1) >= 1,
              "logw=%s" % "; ".join(
                  "pc=0x%x val=0x%08x steps=%d" % (
                      x["pc"], x["value"], x["steps"]) for x in lw[:4]))
        set5 = bit5_set_writes(r["writes"])
        check("A1. D300_WATCH：D442 出现 bit5 0→1 写入（42→62）",
              any(w["old"] == 0x42 and w["new"] == 0x62 for w in set5),
              "序列=%s" % ",".join(
                  "%02x->%02x" % (w["old"], w["new"])
                  for w in r["writes"] if w["addr"] == D442_ADDR))
        check("A1. 停机时 u8[0x843E]=1 且 u8[D442] bit5=1（0x%02x）"
              % (r["d442"] or 0),
              r["g843e"] == 1 and r["d442"] is not None and
              (r["d442"] & 0x20) != 0,
              "843E=0x%02x D442=0x%02x ptr=0x%08x scratch=%s" % (
                  r["g843e"] or 0, r["d442"] or 0, r["ptr"] or 0,
                  r["scratch"]))

        log("A2: D300_CF_CIS22=1 + reglog=0x1A1C16（CIS tuple 遍历入口）")
        r = run_chain(workdir, "a2_cis_entry", cis22=True,
                      reglog_pc=PC_CIS_ENTRY, timeout=a.timeout)
        h = r["reglog"]
        check("A2. 命中 0x1A1C16（CIS tuple 遍历/消费入口）",
              len(h) >= 1,
              "hits=%d %s" % (len(h), (
                  "r4=0x%x r5=0x%x r8=0x%x steps=%d" % (
                      h[0]["regs"].get("r4", 0), h[0]["regs"].get("r5", 0),
                      h[0]["regs"].get("r8", 0), h[0]["steps"]))
                  if h else "无"))
        check("A2. 该轮 u8[0x843E]=1 且 D442 bit5=1",
              r["g843e"] == 1 and (r["d442"] & 0x20) != 0,
              "843E=0x%02x D442=0x%02x" % (r["g843e"] or 0,
                                           r["d442"] or 0))

        log("A3: D300_CF_CIS22=1 + reglog=0x1A1CC0（tuple code 0x22 分支）")
        r = run_chain(workdir, "a3_tuple22", cis22=True,
                      reglog_pc=PC_TUPLE_22, timeout=a.timeout)
        h = r["reglog"]
        check("A3. 命中 0x1A1CC0 且 r8=0x22、r4=0x9F5A36DC（compact tuple）",
              len(h) >= 1 and h[0]["regs"].get("r8") == 0x22 and
              h[0]["regs"].get("r4") == SCRATCH_ADDR,
              "hits=%d %s" % (len(h), (
                  "r4=0x%x r5=0x%x r8=0x%x r12=0x%x steps=%d" % (
                      h[0]["regs"].get("r4", 0), h[0]["regs"].get("r5", 0),
                      h[0]["regs"].get("r8", 0), h[0]["regs"].get("r12", 0),
                      h[0]["steps"]))
                  if h else "无"))

        log("A4: D300_CF_CIS22=1 + reglog=0x1A1DD4（FUNCE 判定 helper）")
        r = run_chain(workdir, "a4_funce_helper", cis22=True,
                      reglog_pc=PC_FUNCE_HELPER, timeout=a.timeout)
        h = r["reglog"]
        check("A4. 命中 0x1A1DD4 且 r4=0x9F5A36DC、r8=0x22",
              len(h) >= 1 and h[0]["regs"].get("r4") == SCRATCH_ADDR and
              h[0]["regs"].get("r8") == 0x22,
              "hits=%d %s" % (len(h), (
                  "r4=0x%x r5=0x%x r8=0x%x r13=0x%x steps=%d" % (
                      h[0]["regs"].get("r4", 0), h[0]["regs"].get("r5", 0),
                      h[0]["regs"].get("r8", 0), h[0]["regs"].get("r13", 0),
                      h[0]["steps"]))
                  if h else "无"))

        log("A5: D300_CF_CIS22=1 + reglog=0x1A1CD8（stb 写 entry+0x3E）"
            " + logw(0x843E) + watch D442")
        r = run_chain(workdir, "a5_write_843e", cis22=True,
                      reglog_pc=PC_WRITE_843E,
                      logw_pc=PC_LOGW_843E, logw_addr=G843E_ADDR, watch=True,
                      timeout=a.timeout)
        h = r["reglog"]
        check("A5. 命中 0x1A1CD8 且 r4=1、r0=0x8400、r13=0x3E（stb → 0x843E=1）",
              len(h) >= 1 and h[0]["regs"].get("r4") == 1 and
              h[0]["regs"].get("r0") == 0x8400 and
              h[0]["regs"].get("r13") == 0x3E,
              "hits=%d %s" % (len(h), (
                  "r0=0x%x r4=0x%x r5=0x%x r8=0x%x r13=0x%x steps=%d" % (
                      h[0]["regs"].get("r0", 0), h[0]["regs"].get("r4", 0),
                      h[0]["regs"].get("r5", 0), h[0]["regs"].get("r8", 0),
                      h[0]["regs"].get("r13", 0), h[0]["steps"]))
                  if h else "无"))
        lw = [x for x in r["logw"] if x["pc"] == PC_LOGW_843E and x["byte0"] == 1]
        check("A5. 同轮 logw@0x15CD2C 观测 u8[0x843E]=1",
              len(lw) >= 1, "logw=%s" % [(hex(x["pc"]), hex(x["value"]),
                                          x["steps"]) for x in lw[:3]])
        check("A5. 同轮 D300_WATCH D442 有 bit5 0→1（42→62），终值 bit5=1",
              len(bit5_set_writes(r["writes"])) >= 1 and
              (r["d442"] & 0x20) != 0 and r["g843e"] == 1,
              "D442=0x%02x 843E=0x%02x set=%s" % (
                  r["d442"] or 0, r["g843e"] or 0,
                  ",".join("%02x->%02x@%d" % (w["old"], w["new"], w["step"])
                           for w in bit5_set_writes(r["writes"]))))

        log("A6: D300_CF_CIS22=1 + reglog=0x15CD3A（borh #2,r9）"
            " + logw + watch D442 同轮 PC/步数对齐")
        r = run_chain(workdir, "a6_card_bit5", cis22=True,
                      reglog_pc=PC_BIT5_SET,
                      logw_pc=PC_LOGW_843E, logw_addr=G843E_ADDR, watch=True,
                      timeout=a.timeout)
        h = r["reglog"]
        ok_reg = (len(h) >= 1 and h[0]["regs"].get("r9") == D442_ADDR and
                  h[0]["regs"].get("r0") == 1 and
                  h[0]["regs"].get("r12") == G843E_ADDR and
                  h[0]["regs"].get("r13") == 1)
        check("A6. 命中 0x15CD3A 且 r9=D442、r12=0x843E、r0=1、r13=1",
              ok_reg,
              "hits=%d %s" % (len(h), (
                  "r0=0x%x r9=0x%x r12=0x%x r13=0x%x steps=%d" % (
                      h[0]["regs"].get("r0", 0), h[0]["regs"].get("r9", 0),
                      h[0]["regs"].get("r12", 0), h[0]["regs"].get("r13", 0),
                      h[0]["steps"]))
                  if h else "无"))
        lw = [x for x in r["logw"] if x["pc"] == PC_LOGW_843E and x["byte0"] == 1]
        check("A6. 同轮 logw@0x15CD2C 先读到 u8[0x843E]=1",
              len(lw) >= 1 and len(h) >= 1 and lw[0]["steps"] < h[0]["steps"],
              "logw=%s reglog_steps=%s" % (
                  [(hex(x["value"]), x["steps"]) for x in lw[:2]],
                  h[0]["steps"] if h else "-"))
        set5 = bit5_set_writes(r["writes"])
        same_step = (len(h) >= 1 and
                     any(w["old"] == 0x42 and w["new"] == 0x62 and
                         w["step"] == h[0]["steps"] for w in set5))
        check("A6. 同轮 D300_WATCH 42→62 写入步数 == 0x15CD3A 命中步数（PC 实证）",
              same_step,
              "reglog_steps=%s set=%s" % (
                  h[0]["steps"] if h else "-",
                  ",".join("%02x->%02x@%d" % (w["old"], w["new"], w["step"])
                           for w in set5)))
        check("A6. 该轮终值 D442 含 bit5（0x%02x，期望 0xE0）且 0x843E=1"
              % (r["d442"] or 0),
              (r["d442"] & 0x20) != 0 and r["g843e"] == 1,
              "D442=0x%02x 843E=0x%02x" % (r["d442"] or 0, r["g843e"] or 0))

        log("A7: 负对照：默认关（不设 D300_CF_CIS22，默认 CIS 无 0x22）")
        r = run_chain(workdir, "a7_no_tuple", tuple_seq=None, cis22=False,
                      reglog_pc=PC_WRITE_843E, watch=True, timeout=a.timeout)
        check("A7. 默认关：CIS@0x60001072=FF（无 0x22）、0x1A1CD8 0 命中、"
              "0x843E=0、D442 bit5=0",
              len(r["cis"]) > CIS_TUPLE_IDX and
              r["cis"][CIS_TUPLE_IDX] == 0xFF and 0x22 not in r["cis"] and
              len(r["reglog"]) == 0 and r["g843e"] == 0 and
              r["d442"] is not None and (r["d442"] & 0x20) == 0,
              "cis_tail=%s hits=%d 843E=0x%02x D442=0x%02x set5=%d" % (
                  r["cis"][CIS_TUPLE_IDX:CIS_TUPLE_IDX + 6].hex()
                  if r["cis"] else "-",
                  len(r["reglog"]), r["g843e"] or 0, r["d442"] or 0,
                  len(bit5_set_writes(r["writes"]))))

        log("A8: 负对照：默认关 CIS + gdbstub 外部卡数据覆盖坏 payload "
            "data0=2, data1=0x00（bit2=0）")
        r = run_chain(workdir, "a8_bad_payload",
                      tuple_seq=TUPLE_NEG_PAYLOAD, cis22=False,
                      reglog_pc=PC_WRITE_843E, watch=True, timeout=a.timeout)
        h = r["reglog"]
        check("A8. 0x1A1CD8 命中但 r4=0（FUNCE 判定返回 0），0x843E=0、bit5=0",
              r["injected"] == TUPLE_NEG_PAYLOAD and
              len(h) >= 1 and h[0]["regs"].get("r4") == 0 and
              r["g843e"] == 0 and r["d442"] is not None and
              (r["d442"] & 0x20) == 0,
              "injected=%s hits=%d r4=%s 843E=0x%02x D442=0x%02x set5=%d" % (
                  r["injected"].hex() if r["injected"] else "-",
                  len(h), ("0x%x" % h[0]["regs"].get("r4", 0)) if h else "-",
                  r["g843e"] or 0, r["d442"] or 0,
                  len(bit5_set_writes(r["writes"]))))

        # ================= B. 屏幕 266 / 0x17A71A 预检（D442 bit5=1） =================
        log("B1: 自然 800 tick + D300_CF_CIS22=1 模型 CIS → 进入屏幕 266，"
            "reglog=0x17A61E（预检返回）")
        u1 = boot_natural(workdir, "b1_precheck_ret", NAT_TICKS, True,
                          AFTER_PRECHECK_PC, a.timeout, max_wait=3.0)
        pre1 = u1["pre"]
        check("B1. 自然 800 tick 配置：模型 CIS 含 tuple 0x22、A: FAT32 已挂载、"
              "0x843E=1、D442 bit5=1（0x%02x）"
              % pre1.get("d442", 0),
              u1["err"] is None and u1["tick"] >= NAT_TICKS and
              u1["cis"][CIS_TUPLE_IDX:CIS_TUPLE_IDX + len(TUPLE_POS)] == TUPLE_POS and
              pre1.get("vol_fs") == 3 and pre1.get("g843e") == 1 and
              (pre1.get("d442", 0) & 0x20) != 0,
              "tick=%s cis_tail=%s fs=%s D442=0x%02x 843E=0x%02x err=%s" % (
                  u1["tick"],
                  u1["cis"][CIS_TUPLE_IDX:CIS_TUPLE_IDX + len(TUPLE_POS)].hex()
                  if u1["cis"] else "-",
                  pre1.get("vol_fs"), pre1.get("d442", 0),
                  pre1.get("g843e", 0), u1["err"]))
        check("B1. 预检 cond1..4/6 输入满足（31EC/31F4/31F8=0, D453 bit6=0, "
              "84A2=1, 106B!=2）",
              pre1.get("a31ec") == 0 and pre1.get("a31f4") == 0 and
              pre1.get("a31f8") == 0 and
              (pre1.get("d453", 0x40) & 0x40) == 0 and
              pre1.get("g84a2", 0) != 0 and pre1.get("b106b", 2) != 2,
              "31EC=%04x 31F4=%04x 31F8=%04x D453=%02x 84A2=%02x 106B=%02x" % (
                  pre1.get("a31ec", 0xFFFF), pre1.get("a31f4", 0xFFFF),
                  pre1.get("a31f8", 0xFFFF), pre1.get("d453", 0),
                  pre1.get("g84a2", 0), pre1.get("b106b", 0xFF)))
        h = u1["reglog"]
        check("B1. 0x17A61E 命中且 r4=1（0x17A71A 六项预检返回 1：cond5 已通过）",
              len(h) >= 1 and h[0]["regs"].get("r4") == 1,
              "hits=%d r4=%s steps=%s elapsed_wait=%.2fs new_cmds=%d "
              "new_writes=%d" % (
                  len(h), ("0x%x" % h[0]["regs"].get("r4", 0)) if h else "-",
                  h[0]["steps"] if h else "-", u1["elapsed_wait"],
                  u1["new_cmds"], u1["new_writes"]))
        check("B1. 预检后 D442 bit5 保持 1，进程已尽快停止（无长时刷写）",
              u1["stopped"] and u1["post"].get("d442") is not None and
              (u1["post"]["d442"] & 0x20) != 0 and u1["elapsed_wait"] < 3.5,
              "post_D442=0x%02x elapsed_wait=%.2fs new_cmds=%d new_writes=%d" % (
                  u1["post"].get("d442", 0), u1["elapsed_wait"],
                  u1["new_cmds"], u1["new_writes"]))

        log("B2: D300_CF_CIS22=1 + reglog=0x17A76E（cond5 D442 bit5 测试点）")
        u2 = boot_natural(workdir, "b2_cond5_test", NAT_TICKS, True,
                          PRECHECK_COND5_PC, a.timeout, max_wait=3.0)
        h = u2["reglog"]
        check("B2. 命中 0x17A76E 且 r0=0x9F58D442（cond1..4 通过，进入 cond5）",
              u2["err"] is None and len(h) >= 1 and
              h[0]["regs"].get("r0") == D442_ADDR,
              "hits=%d r0=%s steps=%s err=%s" % (
                  len(h), ("0x%x" % h[0]["regs"].get("r0", 0)) if h else "-",
                  h[0]["steps"] if h else "-", u2["err"]))

        log("B3: D300_CF_CIS22=1 + reglog=0x17A776（cond6 测试点，仅 cond5 通过才可达）")
        u3 = boot_natural(workdir, "b3_cond6", NAT_TICKS, True,
                          PRECHECK_COND6_PC, a.timeout, max_wait=3.0)
        h = u3["reglog"]
        check("B3. 命中 0x17A776（cond5 放行后求值 cond6；r12=0x9F5A106B）",
              u3["err"] is None and len(h) >= 1 and
              h[0]["regs"].get("r12") == B106B_ADDR,
              "hits=%d r0=0x%x r12=0x%x steps=%s err=%s" % (
                  len(h), h[0]["regs"].get("r0", 0) if h else 0,
                  h[0]["regs"].get("r12", 0) if h else 0,
                  h[0]["steps"] if h else "-", u3["err"]))

        log("B4: D300_CF_CIS22=1 + reglog=0x17A772（cond5 btsth 失败分支，预期 0 命中）")
        u4 = boot_natural(workdir, "b4_cond5_fail", NAT_TICKS, True,
                          PRECHECK_COND5_FAIL_PC, a.timeout, max_wait=1.5)
        check("B4. 0x17A772 0 命中（bit5=1 不走 cond5 失败分支），且限时停止",
              u4["err"] is None and len(u4["reglog"]) == 0 and u4["stopped"] and
              u4["elapsed_wait"] < 2.5,
              "hits=%d elapsed_wait=%.2fs new_cmds=%d err=%s" % (
                  len(u4["reglog"]), u4["elapsed_wait"], u4["new_cmds"],
                  u4["err"]))

        log("B5: D300_CF_CIS22=1 + reglog=0x17B52E（升级扫描入口；限时观察后立即停止）")
        u5 = boot_natural(workdir, "b5_scan_entry", NAT_TICKS, True,
                          SCAN_ENTRY_PC, a.timeout, max_wait=2.5)
        check("B5. 只观察到预检放行后限时停止：D442 bit5=1，无长时刷写 "
              "（0x17B52E 命中=%s）" % ("是" if len(u5["reglog"]) else "否"),
              u5["err"] is None and u5["stopped"] and
              (u5["pre"].get("d442", 0) & 0x20) != 0 and
              u5["elapsed_wait"] < 3.5,
              "hits=%d elapsed_wait=%.2fs new_cmds=%d new_writes=%d post_D442=0x%02x" % (
                  len(u5["reglog"]), u5["elapsed_wait"], u5["new_cmds"],
                  u5["new_writes"], u5["post"].get("d442", 0)))
        if u5["reglog"]:
            h5 = u5["reglog"][0]
            check("B5a. 若进入 0x17B52E（升级扫描入口放行）则已立即停止",
                  u5["stopped"] and u5["elapsed_wait"] < 3.5,
                  "step=%d" % h5["steps"])
        else:
            log("B5a. 空 FAT32 镜像无 B300????.BIN，2.5s 观察窗内未进入 0x17B52E "
                "（new_cmds=%d, new_writes=%d），已中断停止" %
                (u5["new_cmds"], u5["new_writes"]))

        log("B6: 对照：默认关（不设 D300_CF_CIS22）自然 800 tick → "
            "屏幕 266 预检应失败（r4=0）")
        u6 = boot_natural(workdir, "b6_contrast", NAT_TICKS, False,
                          AFTER_PRECHECK_PC, a.timeout, max_wait=3.0)
        h = u6["reglog"]
        check("B6. 默认关对照：模型 CIS 无 0x22、D442 bit5=0 且 0x17A61E 命中 "
              "r4=0（预检返回 0）",
              u6["err"] is None and
              len(u6["cis"]) > CIS_TUPLE_IDX and
              u6["cis"][CIS_TUPLE_IDX] == 0xFF and 0x22 not in u6["cis"] and
              (u6["pre"].get("d442", 0) & 0x20) == 0 and
              u6["pre"].get("g843e") == 0 and
              len(h) >= 1 and h[0]["regs"].get("r4") == 0,
              "cis_tail=%s pre_D442=0x%02x 843E=0x%02x hits=%d r4=%s err=%s" % (
                  u6["cis"][CIS_TUPLE_IDX:CIS_TUPLE_IDX + 6].hex()
                  if u6["cis"] else "-",
                  u6["pre"].get("d442", 0), u6["pre"].get("g843e", 0),
                  len(h), ("0x%x" % h[0]["regs"].get("r4", 0)) if h else "-",
                  u6["err"]))

        log("断言：PASS=%d FAIL=%d" % (len(PASSES), len(FAILS)))
        if FAILS:
            log("失败项：%s" % "; ".join(FAILS))
            return 1
        log("总结：D300_CF_CIS22=1 模型 CIS tuple 0x22 → 固件 0x14F066→0x1A1B08→"
            "0x1A1C16→0x1A1CC0→0x1A1DD4→0x1A1CD8 写 u8[0x843E]=1 → 自然卡检 "
            "0x15CD2C/0x15CD3A 置 D442 bit5=1（0x42→0x62）→ 屏幕 266 预检 "
            "0x17A71A 返回 1（cond5 通过、cond6 0x17A776 命中、失败分支 "
            "0x17A772 0 命中）全部实证通过。")
        log("边界：D300_CF_CIS22=1 仅是“带 CISTPL_FUNCE 0x22 的 CF 卡”的可配置"
            "模型替身，并不代表已验证真机 D300 所用 CF 卡含该 tuple；A8 负对照"
            "仍用 gdbstub 在 -S 覆盖外部卡坏 payload，屏幕 266 入口仍用 "
            "probe_ui266 同款 C+跳板外壳调用；未直接写 0x843E/D442。")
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
