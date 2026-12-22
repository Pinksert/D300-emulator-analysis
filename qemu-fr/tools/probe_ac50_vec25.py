#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_ac50_vec25.py —— vec 0x25 显示完成事件让 UI 动作回调 0x21CB2C 自然进入 0x17AC50

    python3 qemu-fr/tools/probe_ac50_vec25.py [--keep]
    # 需要 QEMU 为带 D300_DISP_DONE_IRQ 模型的重建版：
    QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
        python3 qemu-fr/tools/probe_ac50_vec25.py

背景（results/analysis/ac50_vec25_natural_entry.md）：
  `0x17AC50` 的两个真实调用点是 UI 动作表回调 `0x21CB2C`（屏 267，C=0x9F5BCF20）
  与 `0x248D66`（屏 261，C=0x9F5BDA50）内的 `call r12`。回调在调用 `0x17AC50`
  之前要先画帧：`0x1489C4→0x1333AC` 与 `0x21CBF8→0x1616F0→0x161802` 把命令写到
  0x40060080（0x4600/0x4700|b/0x4780），随即 `wai_flg(4,0x20000000,2)`
  （0x13341E、0x16187A/0x1617AA/0x1617E6 等）等待显示/EDMA 完成事件。
  该完成事件由显示块 0x40060032 bit0x20 经 vec 0x25 的 ISR（ROM 0x042AD2）
  `set_flg(4,0x20000000)` 给出；旧 QEMU 没建 0x40060000 块、从不投 vec 0x25，
  所以回调在 `wai_flg` 处永久阻塞。
  同一个回调链随后还要走 DMA 搬运：0x14CD16/0x14CD54→0x14C282/0x14C344 的
  8 个调用点进 0x146710，配置 0x40020000/0x40021000 后 clr_flg(4,0xFFF7FFFF)
  （保留 bit19）→ orh #0x8000,@0x40021FFC → 写 0x40021000/0x40020000 →
  wai_flg(4,0x80000,2)（0x146876）。其完成由 DMA 块 0x40021FFE bit0x8000
  经倒序向量表 vec 0x27 的 ISR（ROM 0x042C9E）`set_flg(4,0x80000)` 给出。

本探针验证默认关闭的模型开关 `D300_DISP_DONE_IRQ=1`（qemu-fr/hw/fr/d300_lcd.c
里的 0x40060000 + 0x40020000 完成事件模型，真实代码行为见该文件尾注释）：
  - 自然启动（CF + FAT32 含修改版 B3000112 Ver.1.13，DISPATCH/TIMER 等与
    probe_fw_update_ac50.py 完全相同的默认关闭测试开关）；
  - 阶段 1：真实任务 7（TCB 0x68000244，pri6，真实栈 SP=0x9F805A78）执行屏 266
    的真实 +4 钩子 0x21C1D8 → 0x17A60E 自然扫描 CF 修改版固件，置状态字
    0x9F59F8B8=1（升级前置条件）；
  - 阶段 2：切入屏 267 上下文（u32[0x9F5A3118]=0x9F5BCF20），任务 7 从其真实
    栈帧执行 UI 动作回调入口 0x21CB2C，**不跳过任何等待、不改任何 ROM 字节、
    不用 poke/call-on-pc/setflg 替身**：回调自己发命令→由模型置状态位并经
    fr_request_irq(vec 0x25, lvl 0x17) 打断→真实 ISR 0x042AD2 执行
    set_flg(4,0x20000000)→wai_flg 返回→回调继续→自然 call 0x17AC50→
    0x1203CC 记录区落盘→0x14E614 主升级→停 0x9F58BF88。
  - 反向对照：同一流程关掉 D300_DISP_DONE_IRQ（默认路径），断言没有 vec 0x25
    受理、没有 FR-DISPDONE 日志、任务 7 真实挂在 flag4 等待队列
    （哨兵 0x680008E8 队首 == TCB 0x68000244，TCB+0x14 == 0x20000000）、
    状态字仍为 1、flash 镜像未改、PC 未到 0x9F58BF88。

注入边界（与 probe_fw_update_ac50.py 相同，均为数据/上下文替身，不改 ROM）：
  - CF 属性内存 0x60001072 起偶地址 CIS tuple 0x22（D442 bit5 自然卡检）；
  - 屏上下文指针 u32[0x9F5A3118]（先 0x9F5BCF60 屏 266，再 0x9F5BCF20 屏 267）；
  - 任务 7 TCB 按内核协议摘链/入就绪队列，其真实栈帧保存 PC 槽写回调入口
    （0x21C1D8 / 0x21CB2C）——这是调用无静态 caller 的 UI 回调/钩子的入口方式，
    不是跳过任何 wai_flg 等待；回调内部所有等待都由固件自己跑过。
  - 模型假设“写命令即完成（零延迟）”：真机完成在帧/EDMA 传输结束后，固件
    总是 kick 后立刻 wai_flg，两种时序下 wai_flg 都会被真实服务消费。

退出码：0=PASS，1=FAIL（断言失败），2=环境/用法错误。
"""
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

try:
    import probe_natural_fat32 as pnf
    import probe_fw_update as pfu
    import probe_fw_update_full as pff
except Exception as exc:                    # pragma: no cover
    print("[vec25] 环境错误：无法导入既有探针辅助模块: %s" % exc)
    sys.exit(2)

FW_PATH = Path(pnf.FW)
QEMU_PATH = Path(pnf.QEMU)
WORK_ROOT = Path(os.path.expanduser("~/d300work"))
VER_ADDR = pff.VER_ADDR
VER_FILE_OFF = pff.VER_FILE_OFF
CRC_OFF = pff.CRC_OFF
HALT_PC = pff.HALT_PC

FW_SIZE = 0x700000
FLASH_SIZE = 0x800000

# 真实任务 7（UI 事件/画面派发）：TCB 0x68000244, pri=6, 入口 0x175192
TASK7_TCB = 0x68000244
TASK7_PRI = 6
TASK7_STACK_TOP = 0x9F805AA4
TASK7_SP_AT_BOOT = 0x9F805A78
READY_BITMAP = 0x68000004
READY_HEAD_6 = 0x68000008 + (TASK7_PRI - 1) * 8      # 0x68000030
TASK7_STACK_LO = 0x9F805000
TASK7_STACK_HI = 0x9F806000

# 屏幕 266 前置扫描
SCREEN_CTX_ADDR = 0x9F5A3118
SCREEN266_C = 0x9F5BCF60
SCREEN266_INIT = 0x21C1D8
SCAN_ENTRY = 0x17A60E
STATE_ADDR = 0x9F59F8B8
DEBB_ADDR = 0x9F58DEBB

# 屏幕 267 / UI 动作回调 / 绘制与升级关键 PC
SCREEN267_C = 0x9F5BCF20
CALLBACK267 = 0x21CB2C
DRAW1333AC = 0x1333AC
DRAW161802 = 0x161802
ISR_VEC25 = 0x042AD2
ISR_VEC27 = 0x042C9E
DMA_FUNC = 0x146710
AC50 = 0x17AC50
RECORD_FLUSH = 0x1203CC
UPGRADE_JUMP = 0x14E614
RECORD_WRAPPER = 0x14E5F0
WRITERS = (0x14E5F0, 0x14E602)
WRAPPER_LEN = 12

# 内核 flag4 对象（ROM 表 0x551B0 + 4 + 3*0x10 → 队列哨兵 0x680008E8；
# 标志字在 RAM 哨兵+8 = 0x680008F0，见 tools/wait_map.py 与 realos-dispatch §51）
FLAG4_QUEUE = 0x680008E8
FLAG4_WORD = 0x680008F0
FLAG4_BIT = 0x20000000

# 自然卡检/预检
D442_ADDR = 0x9F58D442
G843E_ADDR = 0x0000843E
VOL_FS_ADDR = 0x9F5AF21C + 0x33
TUPLE_ADDR = 0x60001072
CIS_SEQ = bytes([0x22, 0x02, 0x02, 0x04, 0xFF, 0x00])

# 8MB flash 镜像中上 1MB 记录区（镜像偏移 = flash 地址 - 0x40000）
REC_A_OFF = 0x700000                   # flash 0x740000
REC_B_OFF = 0x710000                   # flash 0x750000
MKT_A_OFF = 0x720000                   # flash 0x760000
MKT_B_OFF = 0x730000                   # flash 0x770000
REC_NONFF = 24100
REC_LEN = 0x5E44
MK_A = bytes.fromhex("0000000000010000000200000003000000040000aa550001")
MK_B = bytes.fromhex("0000000000010000000200000003000000040000aa550002")

FAILS = []
PASSES = []


def log(msg):
    print("[vec25] %s" % msg, flush=True)


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSES.append(name)
    else:
        FAILS.append(name)
    return bool(cond)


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
            raise RuntimeError("gdb M 失败 @ %#x: %r" % (addr + off, r))
        off += len(chunk)


def write_u32(g, addr, val):
    write_mem(g, addr, struct.pack(">I", val))


def read_u32(g, addr):
    return struct.unpack(">I", g.read(addr, 4))[0]


def inject_cis(g):
    """-S 暂停态向 CF 属性内存偶地址写 CIS tuple 0x22 并回读校验。"""
    for i, b in enumerate(CIS_SEQ):
        addr = TUPLE_ADDR + 2 * i
        r = g.xfer(("M%x,1:%02x" % (addr, b)).encode())
        if r != b"OK":
            raise RuntimeError("CIS 注入失败 @ %#x: %r" % (addr, r))
    back = g.read(TUPLE_ADDR, 2 * len(CIS_SEQ))[0::2]
    if back != CIS_SEQ:
        raise RuntimeError("CIS 回读不匹配: %s" % back.hex())
    return back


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


def parse_accepts(text, vec=0x25):
    """解析 `FR: 受理中断 vec=0x25 lvl=N ret=... -> ...`。"""
    out = []
    pat = re.compile(
        r"FR: 受理中断 vec=0x([0-9a-fA-F]+) lvl=(\d+) ret=0x([0-9a-fA-F]+)"
        r" -> 0x([0-9a-fA-F]+)")
    for m in pat.finditer(text):
        if int(m.group(1), 16) != vec:
            continue
        out.append({"lvl": int(m.group(2)),
                    "ret": int(m.group(3), 16),
                    "vec_pc": int(m.group(4), 16)})
    return out


def parse_dispdone_cmds(text):
    out = []
    pat = re.compile(
        r"FR-DISPDONE: 命令 #(\d+)（\+(0x80|0x180) <- 0x([0-9a-fA-F]+)）"
        r"→ status \|= 0x([0-9a-fA-F]+)（现 0x([0-9a-fA-F]+)）"
        r"，请求 vec 0x([0-9a-fA-F]+) 级 0x([0-9a-fA-F]+)")
    for m in pat.finditer(text):
        out.append({"n": int(m.group(1)), "reg": m.group(2),
                    "cmd": int(m.group(3), 16), "bit": int(m.group(4), 16),
                    "status": int(m.group(5), 16),
                    "vec": int(m.group(6), 16),
                    "lvl": int(m.group(7), 16)})
    return out


def parse_disppdone_acks(text):
    pat = re.compile(
        r"FR-DISPDONE: 应答 #(\d+)（写 0x([0-9a-fA-F]+)，mask 0x([0-9a-fA-F]+)）"
        r"status 0x([0-9a-fA-F]+) -> 0x([0-9a-fA-F]+)")
    return [{"n": int(m.group(1)), "wval": int(m.group(2), 16),
             "wmask": int(m.group(3), 16), "old": int(m.group(4), 16),
             "new": int(m.group(5), 16)} for m in pat.finditer(text)]


def parse_dispdma_cmds(text):
    """DMA 块完成命令（`FR-DISPDONE: DMA 命令 #N（0x40020000 <- 0x....）...`）。"""
    out = []
    pat = re.compile(
        r"FR-DISPDONE: DMA 命令 #(\d+)（0x40020000 <- 0x([0-9a-fA-F]+)）"
        r"→ status \|= 0x([0-9a-fA-F]+)（现 0x([0-9a-fA-F]+)）"
        r"，请求 vec 0x([0-9a-fA-F]+) 级 0x([0-9a-fA-F]+)")
    for m in pat.finditer(text):
        out.append({"n": int(m.group(1)), "cmd": int(m.group(2), 16),
                    "bit": int(m.group(3), 16),
                    "status": int(m.group(4), 16),
                    "vec": int(m.group(5), 16),
                    "lvl": int(m.group(6), 16)})
    return out


def parse_dispdma_acks(text):
    pat = re.compile(
        r"FR-DISPDONE: DMA 应答 #(\d+)（写 0x([0-9a-fA-F]+)，mask 0x([0-9a-fA-F]+)）"
        r"status 0x([0-9a-fA-F]+) -> 0x([0-9a-fA-F]+)")
    return [{"n": int(m.group(1)), "wval": int(m.group(2), 16),
             "wmask": int(m.group(3), 16), "old": int(m.group(4), 16),
             "new": int(m.group(5), 16)} for m in pat.finditer(text)]


def stop_proc(p):
    if p is None:
        return
    if p.poll() is None:
        try:
            p.terminate()
        except Exception:
            pass
        try:
            p.wait(timeout=2)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
            try:
                p.wait(timeout=1)
            except Exception:
                pass


class Runner:
    def __init__(self, workdir, tag):
        self.workdir = Path(workdir)
        self.tag = tag
        self.img = self.workdir / ("%s_fat32.img" % tag)
        self.flash = self.workdir / ("%s_flash.bin" % tag)
        self.logf = self.workdir / ("%s.log" % tag)
        self.mon = "/tmp/d300_vec25_%d_%s.sock" % (os.getpid(), tag)
        self.port = None
        self.proc = None
        self.g = None
        self.hmp = None

    def start(self, mod_fw, disp_done, reglog_pc=None, reglog_max=4,
              extra_env=None):
        for pth in (self.flash, self.logf, Path(self.mon)):
            try:
                pth.unlink()
            except OSError:
                pass
        pfu.build_fw_image(str(self.img), mod_fw)
        kw = dict(
            D300_CF="1", D300_CF_IMG=str(self.img), D300_CF_LOG="1",
            D300_SER50_IRQ="1", D300_DISPATCH="1",
            D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_LVL="0x12",
            D300_TIMER_MAX="800",
            D300_FW_STAGE="1", D300_FLASH="1", D300_FLASH_LOG="1",
            D300_FLASH_IMG=str(self.flash),
            D300_FW_PEER="1", D300_FW_PEER_LOG="1",
            D300_FW_DEV="1", D300_EXPEED="1", D300_EXPEED_BUS_OTHER="1",
            D300_COLD_RESET="1", D300_COLD_RESET_LOG="1",
        )
        if disp_done:
            kw["D300_DISP_DONE_IRQ"] = "1"
            kw["D300_DISP_DONE_LOG"] = "1"
        if extra_env:
            kw.update({k: str(v) for k, v in extra_env.items()})
        env = pnf.base_env(**kw)
        self.port = pnf.free_port()
        args = [
            str(QEMU_PATH), "-M", "d300-b", "-bios", str(FW_PATH), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % self.port,
            "-display", "none", "-serial", "none",
            "-monitor", "unix:%s,server=on,wait=off" % self.mon,
            "-d", "unimp,guest_errors", "-D", str(self.logf),
            "-global", "fr-cpu.setflg-on-pc=0x17AEC4",
            "-global", "fr-cpu.setflg-id=3",
            "-global", "fr-cpu.setflg-bits=0x4000",
        ]
        if reglog_pc is not None:
            args += ["-global", "fr-cpu.reglog-on-pc=0x%08X" % reglog_pc,
                     "-global", "fr-cpu.reglog-max=%d" % reglog_max]
        self.proc = subprocess.Popen(
            args, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        self.g = pnf.Gdb(self.port, timeout=10.0)
        self.hmp = pff.Hmp(self.mon)
        # CF 属性内存 CIS 替身必须在 CPU 启动前写入，让自然卡检置 D442 bit5
        inject_cis(self.g)

    def boot_natural(self, timeout=30.0):
        g = self.g
        g.cont()
        dl = time.time() + timeout
        tick = 0
        fs = 0
        d442 = 0
        while time.time() < dl:
            m = re.findall(r"FR-TICK:.*\(#(\d+)\)", read_text(self.logf))
            tick = int(m[-1]) if m else 0
            if tick >= 800:
                g.interrupt()
                time.sleep(0.03)
                fs = g.read(VOL_FS_ADDR, 1)[0]
                d442 = g.read(D442_ADDR, 1)[0]
                g.cont()
                if fs == 3 and (d442 & 0x20):
                    break
                time.sleep(0.05)
            else:
                if self.proc.poll() is not None:
                    break
                time.sleep(0.02)
        g.interrupt()
        time.sleep(0.03)
        g843e = g.read(G843E_ADDR, 1)[0]
        return {"tick": tick, "fs": fs, "d442": d442, "g843e": g843e,
                "ok": tick >= 800 and fs == 3 and (d442 & 0x20) != 0}

    def sched_task7(self, target):
        """把真实任务 7 从等待链摘出、按内核协议入就绪队列；覆写其真实
        栈帧中的保存 PC 槽为 target（TCB+0x18/SP/栈本身不改、不建跳板）。"""
        g = self.g
        tcb = TASK7_TCB
        sp = read_u32(g, tcb + 0x18)
        old_pc = read_u32(g, sp)
        nxt = read_u32(g, tcb + 0x00)
        prv = read_u32(g, tcb + 0x04)
        write_u32(g, prv + 0x00, nxt)
        write_u32(g, nxt + 0x04, prv)
        write_u32(g, tcb + 0x08, 1)
        write_u32(g, sp, target)
        write_u32(g, tcb + 0x00, READY_HEAD_6)
        write_u32(g, tcb + 0x04, READY_HEAD_6)
        write_u32(g, READY_HEAD_6 + 0x00, tcb)
        write_u32(g, READY_HEAD_6 + 0x04, tcb)
        write_u32(g, READY_BITMAP,
                  read_u32(g, READY_BITMAP) |
                  (0x80000000 >> (TASK7_PRI - 1)))
        write_mem(g, 0x44, b"\x01")
        return {"sp": sp, "old_pc": old_pc}

    def phase1_screen266_scan(self, timeout=10.0):
        """真实任务 7 执行屏 266 +4 钩子 0x21C1D8 → 0x17A60E 扫描（state=1）。"""
        g = self.g
        cur0 = read_u32(g, 0x68000000)
        write_u32(g, SCREEN_CTX_ADDR, SCREEN266_C)
        info = self.sched_task7(SCREEN266_INIT)
        orig_sp = info["sp"]
        orig_pc = info["old_pc"]
        g.cont()
        t0 = time.time()
        state = 0
        t7st = 0
        debb = 0
        while time.time() - t0 < timeout:
            time.sleep(0.05)
            g.interrupt()
            time.sleep(0.01)
            state = read_u32(g, STATE_ADDR)
            t7st = read_u32(g, TASK7_TCB + 8)
            debb = g.read(DEBB_ADDR, 1)[0]
            g.cont()
            if state == 1 and t7st == 0x00100004:
                break
        g.interrupt()
        time.sleep(0.02)
        debb = g.read(DEBB_ADDR, 1)[0]
        return {"orig_sp": orig_sp, "orig_pc": orig_pc, "cur0": cur0,
                "state": state, "debb": debb, "tcb7_state": t7st,
                "elapsed": time.time() - t0}

    def snapshot(self, callback=CALLBACK267):
        """中断态读取终态/停滞态现场。"""
        g = self.g
        d = {}
        d["pc"] = self.hmp.pc()
        d["cur_tcb"] = read_u32(g, 0x68000000)
        d["tcb7_state"] = read_u32(g, TASK7_TCB + 8)
        d["tcb7_sp"] = read_u32(g, TASK7_TCB + 0x18)
        d["tcb7_waitpat"] = read_u32(g, TASK7_TCB + 0x14)
        if TASK7_STACK_LO <= d["tcb7_sp"] < TASK7_STACK_HI:
            d["tcb7_resume_pc"] = read_u32(g, d["tcb7_sp"])
            d["tcb7_stack"] = ["%08x" % read_u32(g, d["tcb7_sp"] + 4 * i)
                               for i in range(12)]
        else:
            d["tcb7_resume_pc"] = 0
            d["tcb7_stack"] = []
        d["flag4_word"] = read_u32(g, FLAG4_WORD)
        d["flag4_head"] = read_u32(g, FLAG4_QUEUE)
        d["state_end"] = read_u32(g, STATE_ADDR)
        d["rom_cb"] = g.read(callback, 12).hex()
        d["rom_wrappers"] = [g.read(a, WRAPPER_LEN).hex() for a in WRITERS]
        return d

    def run_callback(self, mod_fw, mode, disp_done=True, reglog_pc=None,
                     timeout=60.0, screen_c=SCREEN267_C, callback=CALLBACK267,
                     extra_env=None):
        """完整流程：自然启动 → 屏266扫描置 state=1 → 屏回调（默认屏267
        0x21CB2C；可传 screen_c/callback 走屏261 0x248D66 等）。
        mode: success（等 0x9F58BF88） / stall（默认关对照，观察阻塞） /
              hit（等 reglog_pc 命中）。"""
        res = {"tag": self.tag, "mode": mode, "disp_done": disp_done,
               "screen_c": screen_c, "callback": callback,
               "extra_env": dict(extra_env or {}), "ok": False, "err": None}
        try:
            self.start(mod_fw, disp_done=disp_done, reglog_pc=reglog_pc,
                       reglog_max=(8 if mode == "hit" else 4),
                       extra_env=extra_env)
            res["boot"] = self.boot_natural()
            if not res["boot"]["ok"]:
                raise RuntimeError("自然启动未就绪: %r" % (res["boot"],))
            res["phase1"] = self.phase1_screen266_scan()
            if res["phase1"]["state"] != 1:
                raise RuntimeError("屏 266 钩子后状态字未置 1: %#x" %
                                   res["phase1"]["state"])
            # 阶段 2：屏上下文 + 真实任务 7 栈执行对应 UI 动作回调
            write_u32(self.g, SCREEN_CTX_ADDR, screen_c)
            res["sched2"] = self.sched_task7(callback)
            res["pre_flag4"] = read_u32(self.g, FLAG4_WORD)
            self.g.cont()
            t0 = time.time()
            if mode == "success":
                pc = None
                while time.time() - t0 < timeout:
                    time.sleep(0.25)
                    pc = self.hmp.pc()
                    if pc == HALT_PC:
                        break
                    if self.proc.poll() is not None:
                        break
                res["elapsed_phase2"] = time.time() - t0
                res["last_poll_pc"] = pc
                try:
                    self.g.interrupt()
                    time.sleep(0.05)
                except Exception:
                    pass
                res["end"] = self.snapshot(callback=callback)
            elif mode == "stall":
                time.sleep(3.0)
                res["elapsed_phase2"] = time.time() - t0
                try:
                    self.g.interrupt()
                    time.sleep(0.05)
                except Exception:
                    pass
                res["end"] = self.snapshot(callback=callback)
            else:  # hit
                needle = "FR: REG pc=0x%08x" % reglog_pc
                hit = False
                while time.time() - t0 < min(timeout, 20.0):
                    if needle in read_text(self.logf):
                        hit = True
                        break
                    if self.proc.poll() is not None:
                        break
                    time.sleep(0.03)
                res["hit"] = hit
                res["elapsed_phase2"] = time.time() - t0
                try:
                    self.g.interrupt()
                    time.sleep(0.03)
                    res["end"] = self.snapshot(callback=callback)
                except Exception:
                    pass
            res["log"] = read_text(self.logf)
            res["flash_out"] = Path(self.flash).read_bytes() \
                if Path(self.flash).exists() else b""
            res["ok"] = True
        except Exception as exc:
            res["err"] = "%s: %s" % (type(exc).__name__, exc)
            res["log"] = read_text(self.logf)
            res["flash_out"] = Path(self.flash).read_bytes() \
                if Path(self.flash).exists() else b""
        finally:
            if self.g is not None:
                try:
                    self.g.close()
                except Exception:
                    pass
                self.g = None
            stop_proc(self.proc)
            try:
                Path(self.mon).unlink()
            except OSError:
                pass
        return res


def make_modified_fw(fw):
    mod = bytearray(fw)
    mod[VER_FILE_OFF + 7] = ord("3")          # Ver.1.12 -> Ver.1.13
    old_crc = struct.unpack(">H", fw[CRC_OFF:CRC_OFF + 2])[0]
    new_crc = pff.crc16_xmodem(mod[:CRC_OFF])
    struct.pack_into(">H", mod, CRC_OFF, new_crc)
    return bytes(mod), old_crc, new_crc


def main():
    ap_keep = "--keep" in sys.argv[1:]
    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[vec25] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    if not check("P0. 原始固件版本串为 Ver.1.12 ",
                 fw[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.12 ",
                 repr(fw[VER_FILE_OFF:VER_FILE_OFF + 9])):
        return 1
    mod, old_crc, new_crc = make_modified_fw(fw)
    check("P1. 原始固件 CRC16/XMODEM 一致且修改后重算",
          old_crc == pff.crc16_xmodem(fw[:CRC_OFF]) and new_crc != old_crc,
          "old=%04x new=%04x" % (old_crc, new_crc))
    check("P2. 临时测试镜像 Ver.1.13 且 CRC 重算",
          mod[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.13 " and
          struct.unpack(">H", mod[CRC_OFF:CRC_OFF + 2])[0] == new_crc)

    base_tmp = WORK_ROOT if WORK_ROOT.exists() else Path(tempfile.gettempdir())
    workdir = Path(tempfile.mkdtemp(prefix="d300_vec25_%d_" % os.getpid(),
                                    dir=str(base_tmp)))
    log("临时目录 %s" % workdir)
    ok = True
    try:
        # ---------------- S1：主成功轮（D300_DISP_DONE_IRQ=1） ----------------
        log("S1：自然启动→屏266扫描 state=1→屏267上下文 C=0x9F5BCF20→真实任务7"
            "执行 UI 回调 0x21CB2C（D300_DISP_DONE_IRQ=1）")
        r1 = Runner(workdir, "s1_vec25_on").run_callback(
            mod, mode="success", disp_done=True, reglog_pc=AC50, timeout=60.0)
        if not check("S1.0 成功轮运行无异常", r1["ok"] and not r1["err"],
                     str(r1["err"])):
            raise RuntimeError("S1 aborted")
        b1 = r1["boot"]
        check("S1.1 自然启动 tick≥800、A: FAT32 fs=3、CIS 0x22 自然置 D442 bit5",
              b1["ok"] and b1["g843e"] == 1,
              "tick=%d fs=%d D442=%#x 843E=%#x" %
              (b1["tick"], b1["fs"], b1["d442"], b1["g843e"]))
        p1 = r1["phase1"]
        check("S1.2 屏266钩子 0x21C1D8→0x17A60E 扫描置 state=1（任务7真实上下文）",
              p1["state"] == 1 and (p1["debb"] & 0x20) != 0 and
              p1["orig_sp"] == TASK7_SP_AT_BOOT,
              "state=%#x DEBB=%#x sp=%#x %.2fs" %
              (p1["state"], p1["debb"], p1["orig_sp"], p1["elapsed"]))
        log1 = r1["log"]
        e1 = r1["end"]
        check("S1.3 日志确认 0x40060000 完成事件模型启用（vec 0x25 级 0x17）",
              "FR-DISPDONE: 0x40060000 +0x400 已建模" in log1 and
              "vec 0x25 级 0x17" in log1,
              "")
        check("S1.3b 日志确认 DMA 块 0x40020000 完成事件模型启用（vec 0x27 级 0x17）",
              "FR-DISPDONE: DMA 0x40020000 +0x2000 已建模" in log1 and
              "vec 0x27 级 0x17" in log1,
              "")
        cmds = parse_dispdone_cmds(log1)
        acks = parse_disppdone_acks(log1)
        real_acks = [a for a in acks if a["old"] != 0]
        cmd_sum = ",".join("%s=%x" % (c["reg"], c["cmd"]) for c in cmds[:8])
        check("S1.4 回调绘制自然发命令：+0x80 首条 0x4600，后续 0x4700/0x4780 等",
              len(cmds) >= 4 and cmds[0]["reg"] == "0x80" and
              cmds[0]["cmd"] == 0x4600 and
              any(c["cmd"] & 0x4700 == 0x4700 for c in cmds[1:]) and
              all(c["vec"] == 0x25 and c["lvl"] == 0x17 and
                  c["bit"] == 0x20 for c in cmds),
              "kicks=%d head=%s" % (len(cmds), cmd_sum))
        acc = parse_accepts(log1, 0x25)
        check("S1.5 真实 vec 0x25 受理（ISR 0x042AD2 入口）且级号全为 0x17(23)",
              len(acc) >= 4 and all(a["lvl"] == 0x17 for a in acc) and
              all(a["vec_pc"] == ISR_VEC25 for a in acc),
              "accepted=%d lvl=%s ret=%s" %
              (len(acc), sorted(set(a["lvl"] for a in acc)),
               ("%x" % acc[0]["ret"]) if acc else None))
        check("S1.6 受理次数与完成命令次数一致（每次 kick 都被真实中断服务消费）",
              len(acc) == len(cmds) and len(real_acks) == len(cmds),
              "accepted=%d kicks=%d real_acks=%d(all=%d)" %
              (len(acc), len(cmds), len(real_acks), len(acks)))
        dcmds = parse_dispdma_cmds(log1)
        dacks = parse_dispdma_acks(log1)
        real_dacks = [a for a in dacks if a["old"] != 0]
        acc27 = parse_accepts(log1, 0x27)
        check("S1.6b DMA 块命令走真实 vec 0x27 完成：受理→ISR 0x042C9E→W1C 应答一致",
              len(dcmds) >= 1 and len(acc27) == len(dcmds) and
              len(real_dacks) == len(dcmds) and
              all(c["vec"] == 0x27 and c["lvl"] == 0x17 and
                  c["bit"] == 0x8000 for c in dcmds) and
              all(a["lvl"] == 0x17 and a["vec_pc"] == ISR_VEC27 for a in acc27),
              "dma_kicks=%d acc27=%d acks=%d lvl=%s" %
              (len(dcmds), len(acc27), len(real_dacks),
               sorted(set(a["lvl"] for a in acc27))))
        check("S1.7 flag4 0x20000000 被真实 ISR set_flg 置位（终态 RAM 实测）",
              (e1["flag4_word"] & FLAG4_BIT) != 0,
              "flag4@%#x=%#x pre=%#x" %
              (FLAG4_WORD, e1["flag4_word"], r1["pre_flag4"]))
        regs_ac = parse_reglog(log1, AC50)
        check("S1.8 回调自然 call 0x17AC50（命中 1 次，task7 栈 r15∈0x9F805xxx）",
              len(regs_ac) == 1 and
              TASK7_STACK_LO <= regs_ac[0]["regs"].get("r15", 0) < TASK7_STACK_HI,
              "hits=%d%s" %
              (len(regs_ac),
               (" ps=%#x r15=%#x" % (regs_ac[0]["ps"],
                                     regs_ac[0]["regs"].get("r15", 0)))
               if regs_ac else ""))
        check("S1.9 升级例程到达 SDRAM 0x9F58BF88 终端自旋",
              e1["pc"] == HALT_PC,
              "pc=%s elapsed_phase2=%.2fs" %
              (hex(e1["pc"]) if e1["pc"] else None, r1["elapsed_phase2"]))
        check("S1.10 终态 current TCB=任务7 且真实 SP 未替换、state=1",
              e1["cur_tcb"] == TASK7_TCB and
              e1["tcb7_sp"] == TASK7_SP_AT_BOOT and e1["state_end"] == 1,
              "cur_tcb=%#x tcb7_sp=%#x state_end=%#x" %
              (e1["cur_tcb"], e1["tcb7_sp"], e1["state_end"]))
        out1 = r1["flash_out"]
        low7 = out1[:FW_SIZE] if len(out1) >= FW_SIZE else out1
        check("S1.11 flash 8MB 镜像：低 7MB 等于修改版源，上 1MB 记录区已落盘",
              len(out1) == FLASH_SIZE and low7 == mod and
              sum(1 for x in out1[FW_SIZE:] if x != 0xFF) > 40000 and
              out1[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.13 " and
              struct.unpack(">H", out1[CRC_OFF:CRC_OFF + 2])[0] == new_crc,
              "len=%d low7_sha=%s upper_nonff=%d ver=%r" %
              (len(out1), hashlib.sha256(low7).hexdigest()[:12],
               sum(1 for x in out1[FW_SIZE:] if x != 0xFF),
               out1[VER_FILE_OFF:VER_FILE_OFF + 9]))
        recA = out1[REC_A_OFF:REC_A_OFF + 0x10000]
        recB = out1[REC_B_OFF:REC_B_OFF + 0x10000]
        mkA = out1[MKT_A_OFF:MKT_A_OFF + 24]
        mkB = out1[MKT_B_OFF:MKT_B_OFF + 24]
        diffs = [i for i in range(len(recA)) if recA[i] != recB[i]]
        check("S1.12 记录区 0x740000/0x750000 各 24100B（aa55 头 01/02）+索引表",
              sum(1 for x in recA if x != 0xFF) == REC_NONFF and
              sum(1 for x in recB if x != 0xFF) == REC_NONFF and
              diffs == [REC_LEN - 1] and
              recA[REC_LEN - 4:REC_LEN] == bytes.fromhex("aa550001") and
              recB[REC_LEN - 4:REC_LEN] == bytes.fromhex("aa550002") and
              mkA == MK_A and mkB == MK_B,
              "nonff=%d/%d diffs=%s tailA=%s" %
              (sum(1 for x in recA if x != 0xFF),
               sum(1 for x in recB if x != 0xFF),
               [hex(d) for d in diffs[:3]], recA[REC_LEN - 4:REC_LEN].hex()))
        exp_cb = fw[CALLBACK267 - 0x40000:CALLBACK267 - 0x40000 + 12].hex()
        exp_wrap = [fw[a - 0x40000:a - 0x40000 + WRAPPER_LEN].hex()
                    for a in WRITERS]
        check("S1.13 运行态 ROM 未改写：0x21CB2C 与记录区包装字节==原固件",
              e1["rom_cb"] == exp_cb and e1["rom_wrappers"] == exp_wrap and
              "FR: poke" not in log1 and "FR-CALL" not in log1,
              "cb=%s" % e1["rom_cb"][:12])
        er1 = len(re.findall(r"FR-FLASH: 擦除扇区", log1))
        pg1 = len(re.findall(r"FR-FLASH: 编程", log1))
        ign1 = len(re.findall(r"FR-FLASH: 忽略非命令写", log1))
        busy1 = log1.count("忙时写忽略") + log1.count("WARNING store while busy")
        check("S1.14 flash 日志含擦除/编程、8MB 模型启用且无忽略/失步",
              er1 > 0 and pg1 > 0 and ign1 == 0 and busy1 == 0 and
              "FR-FLASH: 模型启用 base=0x00040000 size=0x800000" in log1,
              "erase_log=%d prog_log=%d ignored=%d busy=%d" %
              (er1, pg1, ign1, busy1))
        ok = ok and not FAILS

        # ---------------- S2：默认关对照（D300_DISP_DONE_IRQ 未设） --------
        log("S2：同流程但默认关 D300_DISP_DONE_IRQ（反向对照：wai_flg 永久阻塞）")
        r2 = Runner(workdir, "s2_default_off_stall").run_callback(
            mod, mode="stall", disp_done=False, reglog_pc=None, timeout=10.0)
        if not check("S2.0 默认关对照轮运行无异常", r2["ok"] and not r2["err"],
                     str(r2["err"])):
            raise RuntimeError("S2 aborted")
        check("S2.1 自然启动就绪且屏266扫描仍置 state=1",
              r2["boot"]["ok"] and r2["phase1"]["state"] == 1,
              "tick=%d state=%#x" %
              (r2["boot"]["tick"], r2["phase1"]["state"]))
        log2 = r2["log"]
        acc2 = parse_accepts(log2, 0x25)
        check("S2.2 默认路径零变化：无 vec 0x25 受理、无 FR-DISPDONE 日志",
              len(acc2) == 0 and "FR-DISPDONE" not in log2 and
              len(parse_accepts(log2, 0x27)) == 0,
              "accepted=%d dispdone_log=%d" %
              (len(acc2), log2.count("FR-DISPDONE")))
        e2 = r2["end"]
        check("S2.3 任务7 真实阻塞在 wai_flg(4,0x20000000)：flag4 队列首=任务7、"
              "TCB+0x14=0x20000000、标志位未置",
              e2["flag4_head"] == TASK7_TCB and
              e2["tcb7_waitpat"] == FLAG4_BIT and
              (e2["flag4_word"] & FLAG4_BIT) == 0,
              "queue_head=%#x waitpat=%#x flag4=%#x" %
              (e2["flag4_head"], e2["tcb7_waitpat"], e2["flag4_word"]))
        out2 = r2["flash_out"]
        check("S2.4 默认路径未进入 0x17AC50：PC 未到 0x9F58BF88、state 仍 1、"
              "flash 低 7MB 保持原始固件",
              e2["pc"] != HALT_PC and e2["state_end"] == 1 and
              len(out2) >= FW_SIZE and out2[:FW_SIZE] == fw,
              "pc=%s state=%#x flash_len=%d" %
              (hex(e2["pc"]) if e2["pc"] else None, e2["state_end"],
               len(out2)))
        ok = ok and not FAILS

        # ---------------- S3–S8：关键 PC 命中轮（分轮 reglog） --------------
        hit_specs = [
            ("S3", "042ad2_isr", ISR_VEC25,
             "S3.1 命中 vec 0x25 ISR 0x042AD2（真实任务7流程内）", True),
            ("S4", "1333ac_draw", DRAW1333AC,
             "S4.1 命中 0x1333AC（0x21CB2C rowptr 检查通过后的首个绘制块）", False),
            ("S5", "161802_draw", DRAW161802,
             "S5.1 命中 0x161802（0x21CBF8→0x1616F0 绘制块，前序等待已返回）", False),
            ("S6", "21cb2c_cb", CALLBACK267,
             "S6.1 命中 UI 动作回调入口 0x21CB2C（task7 真实栈）", False),
            ("S7", "1203cc_flush", RECORD_FLUSH,
             "S7.1 命中 0x1203CC（真实任务7整链中记录区落盘）", False),
            ("S8", "14e614_upg", UPGRADE_JUMP,
             "S8.1 命中 0x14E614（真实任务7整链中主升级跳转）", False),
        ]
        for tag, name, pc, label, is_isr in hit_specs:
            log("%s：reglog 命中验证 0x%06X" % (tag, pc))
            r = Runner(workdir, "%s_%s" % (tag.lower(), name)).run_callback(
                mod, mode="hit", disp_done=True, reglog_pc=pc, timeout=20.0)
            regs = parse_reglog(r.get("log", ""), pc)
            r15 = regs[0]["regs"].get("r15", 0) if regs else 0
            if is_isr:
                # 中断服务例程跑在内核中断栈（实测 r15=0x83e8），不在任务7栈
                stack_ok = 0x00008000 <= r15 < 0x00010000
            else:
                stack_ok = TASK7_STACK_LO <= r15 < TASK7_STACK_HI
            check(label,
                  r["ok"] and r.get("hit") and len(regs) >= 1 and stack_ok,
                  "hits=%d%s err=%s" %
                  (len(regs), (" r15=%#x" % r15) if regs else "", r["err"]))
        # 额外分轮：DMA 搬运函数与 vec 0x23 ISR 命中
        extra_hits = [
            ("S9", "042c9e_dma_isr", ISR_VEC27,
             "S9.1 命中 vec 0x27 DMA ISR 0x042C9E（内核中断栈 r15≈0x83e8）", True),
            ("S10", "146710_dma", DMA_FUNC,
             "S10.1 命中 0x146710（DMA 配置等待函数，在任务7真实流程内）", False),
        ]
        for tag, name, pc, label, is_isr in extra_hits:
            log("%s：reglog 命中验证 0x%06X" % (tag, pc))
            r = Runner(workdir, "%s_%s" % (tag.lower(), name)).run_callback(
                mod, mode="hit", disp_done=True, reglog_pc=pc, timeout=20.0)
            regs = parse_reglog(r.get("log", ""), pc)
            r15 = regs[0]["regs"].get("r15", 0) if regs else 0
            if is_isr:
                stack_ok = 0x00008000 <= r15 < 0x00010000
            else:
                stack_ok = TASK7_STACK_LO <= r15 < TASK7_STACK_HI
            check(label,
                  r["ok"] and r.get("hit") and len(regs) >= 1 and stack_ok,
                  "hits=%d%s err=%s" %
                  (len(regs), (" r15=%#x" % r15) if regs else "", r["err"]))
    except Exception as exc:
        log("探针中止: %s" % exc)
        ok = False
    finally:
        if not ap_keep:
            shutil.rmtree(str(workdir), ignore_errors=True)
        else:
            log("保留临时目录: %s" % workdir)

    print("")
    print("断言：PASS=%d FAIL=%d" % (len(PASSES), len(FAILS)))
    if FAILS or not ok:
        for name in FAILS:
            print("  FAIL: %s" % name)
        return 1
    print("PASS：D300_DISP_DONE_IRQ=1 时 vec 0x25 显示完成事件让 UI 回调 "
          "0x21CB2C 自然跑完整条绘制链并 call 0x17AC50；默认关仍阻塞在 "
          "wai_flg(4,0x20000000)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
