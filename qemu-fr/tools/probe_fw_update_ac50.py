#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_fw_update_ac50.py —— 在真实固件任务上下文整体运行 0x17AC50

    python3 qemu-fr/tools/probe_fw_update_ac50.py [--keep]

背景与目标：
  docs/cf-fw-update-chain.md §6.5 记录：旧全流程探针按状态 1 成功路径拆分调用
  0x17A60E → 0x17AE04 → 0x125A42 → 0x17AE82 → 0x14E614，未在真实任务上下文
  整体执行 0x17AC50。0x17AC50 状态 1 内部会先调 0x1203CC 把待写记录刷到
  **上 1MB 记录区 flash**（0x740000/0x750000），经 0x14E5F0/0x14E602 两个
  ROM 包装调 SDRAM 0x9F58BF8A/0x9F58C012 擦写。旧版 QEMU d300_flash 模型只
  覆盖 0x40000..0x740000，0x30@0x740000 被忽略导致模型失步、固件在
  0x281832 DQ7 轮询处打转；旧探针只能用 0x14E5F0/0x14E602 的返回成功替身。

现在 QEMU d300_flash 已扩为整颗 8MB（0x40000..0x840000，同一命令状态机，
上 1MB 上电 0xFF），本探针不再改写任何 ROM 字节/NOP 任何函数，直接断言：

  1. 真实任务上下文：0x17AC50 的两个静态调用点 0x21CBC6 / 0x248E06 分别位于
     UI 动作回调 0x21CB2C 与 0x248D66。本探针不劫持 tid=1、不写 SDRAM 跳板、
     不伪造 tid1 栈：使用真实 UI 任务 7（TCB 0x68000244，pri=6，入口 0x175192，
     真实栈顶 0x9F805AA4，tick 800 时 SP=0x9F805A78）的真实 TCB/栈，按内核
     就绪队列协议把入口调度到其保存 PC：
       阶段 1：在屏 266 上下文 C=0x9F5BCF60 下执行真实 +4 钩子 0x21C1D8
               → 0x17A60E 真实扫描 CF 上的修改版 B3000112.BIN（Ver.1.13），
               自然把状态字 0x9F59F8B8 置 1；
       阶段 2：在任务 7 真实上下文整体执行 0x17AC50（状态 1 全路径，
               内部 0x1203CC 与 0x14E614 均真实执行，不拆分调用序列）。
  2. 断言（成功轮 S1）：运行态 ROM 包装 0x14E5F0/0x14E602 字节与原始固件
     一致（未替换）；命中 0x17AC50 1 次；PC 停 0x9F58BF88；current TCB=任务7
     且真实 SP 未替换；8MB 镜像低 7MB 逐字节等于修改版源（Ver.1.13+CRC）、
     上 1MB 记录区已落盘（0x740000/0x750000 各 24100 字节、仅末字节 01/02
     不同；0x760000/0x770000 各 24 字节 aa55 表）；日志无“忽略非命令写”/
     忙时写失步；flash store 序列 = 记录区 ID 检查 + 0x740000..0x742000 扇区
     擦除命令，随后为主升级擦除/编程（第 256/512/.../1792 次、第 65536 次）。
  3. 持久化重启轮（S2）：S1 的 8MB 镜像经 D300_FLASH=1 + D300_FLASH_BOOT=1
     无 -bios 冷启动，版本串 Ver.1.13、复位 PC 取自镜像向量、0x740000 记录头
     与 0x760000/0x770000 aa55 表在客户机内存可读、固件正常运行且镜像保持。
  4. 命中轮（S3/S4/S5）：真实任务 7 栈内命中 0x1203CC、0x14E614、0x14E5F0。

注入边界：
  - CF 属性内存 0x60001072 起偶地址写 CISTPL_FUNCE(0x22) tuple
    `22 02 02 04 FF 00`（外部卡 CIS 数据替身；自然卡检会置 D442 bit5）。
  - UI 屏 266 上下文 u32[0x9F5A3118]=0x9F5BCF60（屏上下文替身）。
  - 任务 7 保存 PC 槽/就绪队列按既有 tid1 注入相同的内核协议操作，但保持
    任务 7 的真实 TCB/SP/优先级/栈，不使用 SDRAM 跳板。
  - 其它均为既有默认关闭测试开关：D300_CF/FW_STAGE/FLASH/FLASH_IMG/
    FW_PEER/FW_DEV/EXPEED/EXPEED_BUS_OTHER/DISPATCH/TIMER_* 与
    `fr-cpu.setflg-on-pc=0x17AEC4`（握手 flg3 0x4000）。
  - 不修改固件 ROM/RAM 中的任何函数（旧版 0x14E5F0/0x14E602 替身已删除）。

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
    print("[ac50] 环境错误：无法导入既有探针辅助模块: %s" % exc)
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

# UI 屏 266 / 状态机 / 关键 PC
SCREEN266_CTX_ADDR = 0x9F5A3118
SCREEN266_C = 0x9F5BCF60
SCREEN266_INIT = 0x21C1D8              # 屏 266 +4 钩子：置 DEBB bit5，call 0x17A60E
SCAN_ENTRY = 0x17A60E
STATE_ADDR = 0x9F59F8B8
AC50 = 0x17AC50
RECORD_FLUSH = 0x1203CC
UPGRADE_JUMP = 0x14E614
RECORD_WRAPPER = 0x14E5F0
WRITERS = (0x14E5F0, 0x14E602)
WRAPPER_LEN = 12
DEBB_ADDR = 0x9F58DEBB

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
FLASH_PROFILE = "sst"      # main() 中按 --flash-profile / D300_FLASH_PROFILE 覆盖


def log(msg):
    print("[ac50] %s" % msg, flush=True)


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


def parse_stores(text):
    out = []
    pat = re.compile(
        r"FR-FLASH: store #(\d+) pc=0x([0-9a-fA-F]+) "
        r"addr=0x([0-9a-fA-F]+) val=0x([0-9a-fA-F]+) "
        r"size=(\d+) state=(\d+)")
    for m in pat.finditer(text):
        out.append({
            "n": int(m.group(1)),
            "pc": int(m.group(2), 16),
            "addr": int(m.group(3), 16),
            "val": int(m.group(4), 16),
            "size": int(m.group(5)),
            "state": int(m.group(6)),
        })
    return out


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
        self.mon = "/tmp/d300_ac50_%d_%s.sock" % (os.getpid(), tag)
        self.port = None
        self.proc = None
        self.g = None
        self.hmp = None

    def start(self, mod_fw, reglog_pc=None, reglog_max=4):
        for pth in (self.flash, self.logf, Path(self.mon)):
            try:
                pth.unlink()
            except OSError:
                pass
        pfu.build_fw_image(str(self.img), mod_fw)
        env = pnf.base_env(
            D300_CF="1", D300_CF_IMG=str(self.img), D300_CF_LOG="1",
            D300_SER50_IRQ="1", D300_DISPATCH="1",
            D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_LVL="0x12",
            D300_TIMER_MAX="800",
            D300_FW_STAGE="1", D300_FLASH="1", D300_FLASH_LOG="1",
            D300_FLASH_IMG=str(self.flash),
            D300_FW_PEER="1", D300_FW_PEER_LOG="1",
            D300_FW_DEV="1", D300_EXPEED="1", D300_EXPEED_BUS_OTHER="1",
            D300_COLD_RESET="1", D300_COLD_RESET_LOG="1",
            D300_FLASH_PROFILE=pfu.flash_profile_env(FLASH_PROFILE),
        )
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
        """真实任务 7 执行屏 266 +4 钩子 0x21C1D8 → 0x17A60E 扫描。"""
        g = self.g
        cur0 = read_u32(g, 0x68000000)
        write_u32(g, SCREEN266_CTX_ADDR, SCREEN266_C)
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

    def run(self, mod_fw, reglog_pc, mode, timeout=60.0):
        """mode: success / hit"""
        res = {"tag": self.tag, "mode": mode, "ok": False, "err": None}
        try:
            self.start(mod_fw, reglog_pc=reglog_pc,
                       reglog_max=(8 if mode == "hit" else 4))
            res["boot"] = self.boot_natural()
            if not res["boot"]["ok"]:
                raise RuntimeError("自然启动未就绪: %r" % (res["boot"],))
            # 记录区 ROM 包装的运行时字节（应在整个流程前后都等于原固件）
            res["wrappers"] = [self.g.read(a, WRAPPER_LEN).hex()
                               for a in WRITERS]
            res["phase1"] = self.phase1_screen266_scan()
            if res["phase1"]["state"] != 1:
                raise RuntimeError("屏 266 钩子后状态字未置 1: %#x" %
                                   res["phase1"]["state"])
            # 阶段 2：整体执行 0x17AC50（真实任务 7 上下文）
            res["sched2"] = self.sched_task7(AC50)
            self.g.cont()
            if mode == "success":
                t0 = time.time()
                pc = None
                while time.time() - t0 < timeout:
                    time.sleep(0.25)
                    pc = self.hmp.pc()
                    if pc == HALT_PC:
                        break
                    if self.proc.poll() is not None:
                        break
                res["elapsed_phase2"] = time.time() - t0
                try:
                    self.g.interrupt()
                    time.sleep(0.05)
                except Exception:
                    pass
                res["pc_after_int"] = self.hmp.pc()
                res["cur_tcb"] = read_u32(self.g, 0x68000000)
                res["tcb7_state"] = read_u32(self.g, TASK7_TCB + 8)
                res["tcb7_sp"] = read_u32(self.g, TASK7_TCB + 0x18)
                res["state_end"] = read_u32(self.g, STATE_ADDR)
                res["wrappers_end"] = [self.g.read(a, WRAPPER_LEN).hex()
                                       for a in WRITERS]
            else:  # hit
                needle = "FR: REG pc=0x%08x" % reglog_pc
                t0 = time.time()
                hit = False
                while time.time() - t0 < min(timeout, 15.0):
                    if needle in read_text(self.logf):
                        hit = True
                        break
                    if self.proc.poll() is not None:
                        break
                    time.sleep(0.03)
                res["hit"] = hit
                res["elapsed_phase2"] = time.time() - t0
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


def run_boot_check(workdir, tag, flash_src, timeout=12.0):
    """S2：用 S1 的 8MB 镜像做 D300_FLASH_BOOT=1 无 -bios 冷启动复查。"""
    res = {"tag": tag, "ok": False, "err": None}
    flash = Path(workdir) / ("%s_flash.bin" % tag)
    logf = Path(workdir) / ("%s.log" % tag)
    mon = "/tmp/d300_ac50_boot_%d.sock" % os.getpid()
    for pth in (flash, logf, Path(mon)):
        try:
            Path(pth).unlink()
        except OSError:
            pass
    shutil.copyfile(str(flash_src), str(flash))
    env = pnf.base_env(
        D300_FLASH="1", D300_FLASH_IMG=str(flash), D300_FLASH_LOG="1",
        D300_FLASH_BOOT="1",
        D300_FLASH_PROFILE=pfu.flash_profile_env(FLASH_PROFILE),
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_MAX="800",
        D300_DISPATCH="1",
    )
    port = pnf.free_port()
    args = [
        str(QEMU_PATH), "-M", "d300-b", "-S",
        "-gdb", "tcp:127.0.0.1:%d" % port,
        "-display", "none", "-serial", "none",
        "-monitor", "unix:%s,server=on,wait=off" % mon,
        "-d", "unimp,guest_errors", "-D", str(logf),
    ]
    proc = None
    g = None
    try:
        proc = subprocess.Popen(
            args, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        hmp = pff.Hmp(mon)
        res["pc_reset"] = hmp.pc()
        res["ver"] = g.read(VER_ADDR, 32).split(b"\x00")[0]
        res["rec_head"] = g.read(0x740000, 0x40)
        res["mk_a"] = g.read(0x760000, 0x18)
        res["mk_b"] = g.read(0x770000, 0x18)
        res["fw_head"] = g.read(0x40000, 4)
        g.cont()
        t0 = time.time()
        tick = 0
        while time.time() - t0 < timeout:
            m = re.findall(r"FR-TICK:.*\(#(\d+)\)", read_text(logf))
            tick = int(m[-1]) if m else 0
            if tick >= 100:
                break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        res["tick"] = tick
        res["pc_run"] = hmp.pc()
        g.interrupt()
        res["log"] = read_text(logf)
        res["img_after"] = flash.read_bytes()
        res["ok"] = True
    except Exception as exc:
        res["err"] = "%s: %s" % (type(exc).__name__, exc)
        res["log"] = read_text(logf)
    finally:
        if g is not None:
            try:
                g.close()
            except Exception:
                pass
        stop_proc(proc)
        try:
            Path(mon).unlink()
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


def expected_store_head(profile="sst"):
    """成功轮前 N 条 flash 写：记录区 ID 检查 + 0x740000 扇区擦除。

    SST：4KB 扇区擦除 3 次（0x740000/0x741000/0x742000）+ 下一条 AA/55；
    Spansion：固件走 0x40AAA/0x40554 通用解锁，0x30 按 64KB 扇区一次擦 0x740000。
    """
    ids = [(0x4AAAA, 0xAA), (0x45554, 0x55), (0x4AAAA, 0x90),
           (0x40AAA, 0xF0)]

    if profile == "spansion_gl064a":
        return ids + [(0x40AAA, 0xAA), (0x40554, 0x55), (0x40AAA, 0x80),
                      (0x40AAA, 0xAA), (0x40554, 0x55), (0x740000, 0x30)]

    def er(addr):
        return [(0x4AAAA, 0xAA), (0x45554, 0x55), (0x4AAAA, 0x80),
                (0x4AAAA, 0xAA), (0x45554, 0x55), (addr, 0x30)]

    return (ids + er(0x740000) + er(0x741000) + er(0x742000) +
            [(0x4AAAA, 0xAA), (0x45554, 0x55)])


def main():
    global FLASH_PROFILE
    ap_keep = "--keep" in sys.argv[1:]
    FLASH_PROFILE, _rest = pfu.parse_flash_profile(sys.argv[1:])
    is_spn = (FLASH_PROFILE == "spansion_gl064a")
    if is_spn:
        log("flash profile = %s" % FLASH_PROFILE)
    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[ac50] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
              (FW_PATH, QEMU_PATH))
        return 2
    try:
        import argparse  # noqa: F401
    except Exception:
        pass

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
    workdir = Path(tempfile.mkdtemp(prefix="d300_ac50_%d_" % os.getpid(),
                                    dir=str(base_tmp)))
    log("临时目录 %s" % workdir)
    ok = True
    try:
        # ---------------- S1：成功轮（真实任务7；无替身；8MB flash 模型） ----
        log("S1：真实任务 7 上下文，屏 266 钩子 0x21C1D8→0x17A60E 扫描，"
            "整体 0x17AC50（8MB flash 模型，无任何 ROM 替身）")
        r1 = Runner(workdir, "s1_success").run(
            mod, reglog_pc=AC50, mode="success", timeout=60.0)
        if not check("S1.0 成功轮运行无异常", r1["ok"] and not r1["err"],
                     str(r1["err"])):
            raise RuntimeError("S1 aborted")
        b1 = r1["boot"]
        check("S1.1 自然启动 tick≥800、A: FAT32 fs=3、CIS 0x22 自然置 D442 bit5",
              b1["ok"] and b1["g843e"] == 1,
              "tick=%d fs=%d D442=%#x 843E=%#x" %
              (b1["tick"], b1["fs"], b1["d442"], b1["g843e"]))
        p1 = r1["phase1"]
        check("S1.2 任务7真实上下文执行屏266钩子 0x21C1D8→0x17A60E：state=1/DEBB bit5",
              p1["state"] == 1 and (p1["debb"] & 0x20) != 0 and
              p1["tcb7_state"] == 0x00100004 and
              p1["orig_sp"] == TASK7_SP_AT_BOOT,
              "state=%#x DEBB=%#x sp=%#x origPC=%#x %.2fs" %
              (p1["state"], p1["debb"], p1["orig_sp"], p1["orig_pc"],
               p1["elapsed"]))
        exp_wrap = [fw[a - 0x40000:a - 0x40000 + WRAPPER_LEN].hex()
                    for a in WRITERS]
        check("S1.3 记录区 ROM 包装 0x14E5F0/0x14E602 未改写（运行态==原固件字节）",
              r1.get("wrappers") == exp_wrap and
              r1.get("wrappers_end") == exp_wrap,
              "before=%s end=%s" %
              ([w[:12] for w in r1.get("wrappers") or []],
               [w[:12] for w in r1.get("wrappers_end") or []]))
        regs_ac = parse_reglog(r1["log"], AC50)
        check("S1.4 命中 0x17AC50（整体状态机入口，1 次）",
              len(regs_ac) == 1,
              "hits=%d%s" % (len(regs_ac),
                             (" ps=%#x r15=%#x" %
                              (regs_ac[0]["ps"], regs_ac[0]["regs"].get("r15", 0)))
                             if regs_ac else ""))
        check("S1.5 升级例程到 SDRAM 0x9F58BF88 终端自旋（或正常终态）",
              r1.get("pc_after_int") == HALT_PC,
              "pc=%s elapsed_phase2=%.2fs" %
              (hex(r1.get("pc_after_int")) if r1.get("pc_after_int") else None,
               r1.get("elapsed_phase2", 0.0)))
        check("S1.6 终态 current TCB=任务7(0x68000244) 且真实 SP 未替换",
              r1.get("cur_tcb") == TASK7_TCB and
              r1.get("tcb7_sp") == TASK7_SP_AT_BOOT,
              "cur_tcb=%s tcb7_sp=%s state_end=%s" %
              (hex(r1.get("cur_tcb", 0)), hex(r1.get("tcb7_sp", 0)),
               hex(r1.get("state_end", 0))))
        out1 = r1["flash_out"]
        low7 = out1[:FW_SIZE] if len(out1) >= FW_SIZE else out1
        check("S1.7 flash 8MB 镜像：低 7MB 逐字节等于修改版源，上 1MB 记录区已落盘",
              len(out1) == FLASH_SIZE and low7 == mod and
              any(x != 0xFF for x in out1[FW_SIZE:]) and
              sum(1 for x in out1[FW_SIZE:] if x != 0xFF) > 40000,
              "len=%d low7_sha=%s upper_nonff=%d" %
              (len(out1), hashlib.sha256(low7).hexdigest()[:12],
               sum(1 for x in out1[FW_SIZE:] if x != 0xFF)))
        check("S1.8 新镜像版本串为 Ver.1.13 且尾部 CRC=%04x" % new_crc,
              out1[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.13 " and
              struct.unpack(">H", out1[CRC_OFF:CRC_OFF + 2])[0] == new_crc)
        log1 = r1["log"]
        er1 = len(re.findall(r"FR-FLASH: 擦除扇区", log1))
        pg1 = len(re.findall(r"FR-FLASH: 编程", log1))
        ign1 = len(re.findall(r"FR-FLASH: 忽略非命令写", log1))
        busy1 = log1.count("忙时写忽略") + log1.count("WARNING store while busy")
        prof_log_ok = (not is_spn) or (
            "FR-FLASH: 器件 profile=spansion_gl064a" in log1)
        check("S1.9 日志含擦除/编程、8MB 模型启用且无“忽略非命令写”/忙时写失步",
              er1 > 0 and pg1 > 0 and ign1 == 0 and busy1 == 0 and
              "FR-FLASH: 模型启用 base=0x00040000 size=0x800000" in log1 and
              prof_log_ok,
              "erase_log=%d prog_log=%d ignored=%d busy=%d" %
              (er1, pg1, ign1, busy1))
        stores = parse_stores(log1)
        exp_head = expected_store_head(FLASH_PROFILE)
        got_head = [(s["addr"], s["val"]) for s in stores[:len(exp_head)]]
        if is_spn:
            check("S1.10 flash 命令顺序干净（Spansion）：ID 检查→0x40AAA/0x40554 通用→0x740000 64KB 扇区擦除",
                  len(stores) >= len(exp_head) and got_head == exp_head,
                  "n=%d head=%s" % (len(stores),
                                    ",".join("%x:%x" % (a, v) for a, v in got_head[:8])))
            pcs_ok = (len(stores) >= 14 and
                      stores[0]["pc"] == 0x9F58BC3E and
                      stores[3]["pc"] == 0x9F58BC72 and
                      all(s["pc"] == 0x9F58C196 for s in stores[4:10]) and
                      all(s["pc"] == 0x9F58C27C for s in stores[10:13]) and
                      stores[13]["pc"] == 0x9F58C296)
            check("S1.11 store 来源 PC（Spansion）：ID 检查 0x9F58BC3E/72，擦除 0x9F58C196，编程解锁/数据 0x9F58C27C/296",
                  pcs_ok,
                  "pc0=%s pc3=%s pc4=%s pc10=%s pc13=%s" %
                  (hex(stores[0]["pc"]) if stores else None,
                   hex(stores[3]["pc"]) if len(stores) > 3 else None,
                   hex(stores[4]["pc"]) if len(stores) > 4 else None,
                   hex(stores[10]["pc"]) if len(stores) > 10 else None,
                   hex(stores[13]["pc"]) if len(stores) > 13 else None))
        else:
            check("S1.10 flash 命令顺序干净：记录区 ID 检查→0x740000..0x742000 扇区擦除",
                  len(stores) >= len(exp_head) and got_head == exp_head,
                  "n=%d head=%s" % (len(stores),
                                    ",".join("%x:%x" % (a, v) for a, v in got_head[:8])))
            pcs_ok = (len(stores) >= 24 and
                      stores[0]["pc"] == 0x9F58BC3E and
                      stores[3]["pc"] == 0x9F58BC76 and
                      all(s["pc"] == 0x9F58C1DE for s in stores[4:10]) and
                      all(s["pc"] == 0x9F58C1E0 for s in stores[10:24]))
            check("S1.11 store 来源 PC：记录区 ID 检查 0x9F58BC3E/76，擦除 0x9F58C1DE/E0",
                  pcs_ok,
                  "pc0=%s pc3=%s pc4=%s pc10=%s" %
                  (hex(stores[0]["pc"]) if stores else None,
                   hex(stores[3]["pc"]) if len(stores) > 3 else None,
                   hex(stores[4]["pc"]) if len(stores) > 4 else None,
                   hex(stores[10]["pc"]) if len(stores) > 10 else None))
        if is_spn:
            er_spn = [(int(a, 16), int(l, 16), int(n))
                      for a, l, n in re.findall(
                          r"FR-FLASH: 擦除扇区 0x([0-9a-f]+) len=0x([0-9a-f]+)"
                          r"（Spansion，第 (\d+) 次）", log1)]
            exp_er_spn = [
                (0x740000, 0x10000, 1), (0x750000, 0x10000, 2),
                (0x760000, 0x10000, 3), (0x770000, 0x10000, 4),
                (0xE0000, 0x10000, 5), (0x40000, 0x10000, 6),
                (0x50000, 0x10000, 7), (0x60000, 0x10000, 8),
                (0x70000, 0x10000, 9), (0x80000, 0x10000, 10),
                (0x90000, 0x10000, 11), (0xA0000, 0x10000, 12),
                (0xB0000, 0x10000, 13), (0xC0000, 0x10000, 14),
                (0xD0000, 0x10000, 15), (0x120000, 0x10000, 16)]
            check("S1.12 擦除日志（Spansion）：记录区 0x740000..0x770000 4×64KB→主升级 0xE0000/0x40000..0xD0000/0x120000",
                  er_spn == exp_er_spn,
                  "log=%s" % ",".join("%x/%x#%d" % p for p in er_spn[:6]))
        else:
            er_pairs = [(int(a, 16), int(n))
                        for a, n in re.findall(
                            r"FR-FLASH: 擦除扇区 0x([0-9a-f]+)（第 (\d+) 次）", log1)]
            exp_er = [(0x740000 + i * 0x1000, i + 1) for i in range(16)] + [
                (0x12F000, 256), (0x22F000, 512), (0x32F000, 768),
                (0x42F000, 1024), (0x52F000, 1280), (0x62F000, 1536),
                (0x72F000, 1792)]
            check("S1.12 擦除日志：记录区 0x740000..0x74F000 16 扇区→主升级第 256..1792 次",
                  er_pairs == exp_er,
                  "log=%s" % ",".join("%x#%d" % p for p in er_pairs))
        pg_lines = re.findall(
            r"FR-FLASH: 编程 0x([0-9a-f]+)=([0-9a-f]+)（第 (\d+) 次）", log1)
        exp_pg = [("00740000", "0000", "1"), ("00740002", "00f0", "2")] + [
            ("%08x" % (0x740004 + 2 * i), "0000", str(3 + i))
            for i in range(14)]
        check("S1.13 编程日志：记录区 0x740000=0000/0x740002=00f0 起 16 条→主升级第 65536 次",
              [tuple(x) for x in pg_lines[:16]] == exp_pg and
              ("0013447a", "1084", "65536") in [tuple(x) for x in pg_lines],
              "head=%s" % str([tuple(x) for x in pg_lines[:4]]))
        recA = out1[REC_A_OFF:REC_A_OFF + 0x10000]
        recB = out1[REC_B_OFF:REC_B_OFF + 0x10000]
        mkA = out1[MKT_A_OFF:MKT_A_OFF + 24]
        mkB = out1[MKT_B_OFF:MKT_B_OFF + 24]
        diffs = [i for i in range(len(recA)) if recA[i] != recB[i]]
        rec_ok = (recA[:4] == bytes.fromhex("000000f0") and
                  sum(1 for x in recA if x != 0xFF) == REC_NONFF and
                  sum(1 for x in recB if x != 0xFF) == REC_NONFF and
                  recA[REC_LEN:] == b"\xFF" * (len(recA) - REC_LEN) and
                  recB[REC_LEN:] == b"\xFF" * (len(recB) - REC_LEN) and
                  diffs == [REC_LEN - 1] and
                  recA[REC_LEN - 4:REC_LEN] == bytes.fromhex("aa550001") and
                  recB[REC_LEN - 4:REC_LEN] == bytes.fromhex("aa550002"))
        check("S1.14 记录区 0x740000/0x750000 各写入 24100B（aa55 记录头 01/02 仅末字节异）",
              rec_ok,
              "nonff=%d/%d diffs=%s tailA=%s" %
              (sum(1 for x in recA if x != 0xFF),
               sum(1 for x in recB if x != 0xFF),
               [hex(d) for d in diffs[:3]], recA[REC_LEN - 4:REC_LEN].hex()))
        check("S1.15 记录区索引表 0x760000/0x770000 为 24B aa550001/aa550002 表",
              mkA == MK_A and mkB == MK_B,
              "mkA=%s mkB=%s" % (mkA.hex()[-8:], mkB.hex()[-8:]))
        if is_spn:
            check("S1.16 Spansion 通用分支证据：ID 读 0001/227e/2210/2201 多次、64KB 擦除日志 16 条均 len=0x10000",
                  len(re.findall(
                      r"FR-FLASH: 读 ID 模式 \(Spansion mfg=0001 "
                      r"dev=227e/2210/2201\)", log1)) >= 2 and
                  er1 == 16 and
                  len(re.findall(
                      r"FR-FLASH: 擦除扇区 0x[0-9a-f]+ len=0x10000"
                      r"（Spansion，第 \d+ 次）", log1)) == 16 and
                  not re.search(r"FR-FLASH: 擦除扇区 0x[0-9a-f]+（第", log1),
                  "id_reads=%d erase_spn16=%d" % (
                      len(re.findall(r"读 ID 模式 \(Spansion", log1)), er1))
        ok = ok and not FAILS

        # ---------------- S2：S1 镜像持久化重启（D300_FLASH_BOOT=1） ----
        log("S2：S1 的 8MB 镜像经 D300_FLASH=1 + D300_FLASH_BOOT=1 无 -bios 冷启动")
        entry = struct.unpack(">I", out1[0xEFFFC - 0x40000:
                                          0xEFFFC - 0x40000 + 4])[0]
        r2 = run_boot_check(workdir, "s2_boot",
                            workdir / "s1_success_flash.bin")
        if not check("S2.0 持久化重启轮运行无异常", r2["ok"] and not r2["err"],
                     str(r2["err"])):
            raise RuntimeError("S2 aborted")
        check("S2.1 无 -bios 冷启动：复位 PC 取自镜像向量(0x%08x)、版本串 Ver.1.13" % entry,
              r2.get("pc_reset") == entry and
              r2.get("ver", b"").startswith(b"Ver.1.13 ") and
              r2.get("fw_head") == mod[:4],
              "pc_reset=%s ver=%r entry=%#x" %
              (hex(r2["pc_reset"]) if r2.get("pc_reset") else None,
               r2.get("ver"), entry))
        check("S2.2 8MB 镜像记录区在客户机可读：0x740000 记录头与 0x760000/0x770000 aa55 表一致",
              r2.get("rec_head") == out1[REC_A_OFF:REC_A_OFF + 0x40] and
              r2.get("mk_a") == MK_A and r2.get("mk_b") == MK_B,
              "rec=%s mkA=%s" %
              (r2.get("rec_head", b"")[:8].hex(),
               r2.get("mk_a", b"")[-4:].hex()))
        check("S2.3 冷启动后固件离开复位正常运行、日志 8MB 模型启用且无缺 -bios 警告",
              r2.get("pc_run") not in (None, 0, 0xFFFFFFFF, HALT_PC, entry) and
              "FR-FLASH: 模型启用 base=0x00040000 size=0x800000" in r2.get("log", "") and
              "未指定 -bios" not in r2.get("log", "") and
              ((not is_spn) or
               "FR-FLASH: 器件 profile=spansion_gl064a" in r2.get("log", "")),
              "pc_run=%s tick=%s" %
              (hex(r2.get("pc_run", 0)), r2.get("tick")))
        img_after = r2.get("img_after", b"")
        check("S2.4 重启后 flash 文件仍为 8MB，低 7MB 与记录区关键内容保持",
              len(img_after) == FLASH_SIZE and
              img_after[:FW_SIZE] == mod and
              img_after[REC_A_OFF:REC_A_OFF + 0x40] ==
              out1[REC_A_OFF:REC_A_OFF + 0x40] and
              img_after[MKT_A_OFF:MKT_A_OFF + 24] == MK_A and
              img_after[MKT_B_OFF:MKT_B_OFF + 24] == MK_B,
              "len=%d" % len(img_after))

        # ---------------- S3/S4/S5：命中关键例程 ----------------
        log("S3：命中验证 0x1203CC（真实任务7整链中）")
        r3 = Runner(workdir, "s3_hit_1203cc").run(
            mod, reglog_pc=RECORD_FLUSH, mode="hit", timeout=15.0)
        regs_cc = parse_reglog(r3.get("log", ""), RECORD_FLUSH)
        check("S3.1 命中 0x1203CC（真实任务7栈 r15∈0x9F805xxx）",
              r3["ok"] and r3.get("hit") and len(regs_cc) >= 1 and
              TASK7_STACK_LO <= regs_cc[0]["regs"].get("r15", 0) < TASK7_STACK_HI,
              "hits=%d%s err=%s" %
              (len(regs_cc),
               (" r15=%#x" % regs_cc[0]["regs"].get("r15", 0))
               if regs_cc else "", r3["err"]))
        log("S4：命中验证 0x14E614（真实任务7整链中）")
        r4 = Runner(workdir, "s4_hit_14e614").run(
            mod, reglog_pc=UPGRADE_JUMP, mode="hit", timeout=15.0)
        regs_614 = parse_reglog(r4.get("log", ""), UPGRADE_JUMP)
        check("S4.1 命中 0x14E614（真实任务7栈 r15∈0x9F805xxx）",
              r4["ok"] and r4.get("hit") and len(regs_614) >= 1 and
              TASK7_STACK_LO <= regs_614[0]["regs"].get("r15", 0) < TASK7_STACK_HI,
              "hits=%d%s err=%s" %
              (len(regs_614),
               (" r15=%#x" % regs_614[0]["regs"].get("r15", 0))
               if regs_614 else "", r4["err"]))
        log("S5：命中验证 0x14E5F0（记录区 ROM 包装，真实任务7整链中）")
        r5 = Runner(workdir, "s5_hit_14e5f0").run(
            mod, reglog_pc=RECORD_WRAPPER, mode="hit", timeout=15.0)
        regs_5f0 = parse_reglog(r5.get("log", ""), RECORD_WRAPPER)
        check("S5.1 命中 0x14E5F0（记录区 SDRAM 包装，真实任务7栈）",
              r5["ok"] and r5.get("hit") and len(regs_5f0) >= 1 and
              TASK7_STACK_LO <= regs_5f0[0]["regs"].get("r15", 0) < TASK7_STACK_HI,
              "hits=%d%s err=%s" %
              (len(regs_5f0),
               (" r15=%#x" % regs_5f0[0]["regs"].get("r15", 0))
               if regs_5f0 else "", r5["err"]))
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
    print("PASS：8MB flash 模型下真实任务上下文整体执行 0x17AC50（含 0x1203CC "
          "记录区落盘与 0x14E614 主升级）全部成立，无需任何 ROM 替身")
    return 0


if __name__ == "__main__":
    sys.exit(main())
