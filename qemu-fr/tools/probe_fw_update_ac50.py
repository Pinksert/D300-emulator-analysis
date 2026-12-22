#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_fw_update_ac50.py —— 在真实固件任务上下文整体运行 0x17AC50

    python3 qemu-fr/tools/probe_fw_update_ac50.py [--keep]

背景与目标：
  docs/cf-fw-update-chain.md §6.5 记录：旧全流程探针按状态 1 成功路径拆分调用
  0x17A60E → 0x17AE04 → 0x125A42 → 0x17AE82 → 0x14E614，未在真实任务上下文
  整体执行 0x17AC50。此前在 tid=1 注入环境把序列改成 0x17A60E → 0x17AC50 时，
  会在 0x1203CC 之后卡在 SDRAM 0x9F58C2D6/0x9F58C2E8（源 ROM 0x281832/0x281844
  的 DQ7 轮询），并出现 flash 命令失步。

本探针实测结论（全部由日志/寄存器/镜像双证）：
  1. 0x1203CC 不是 UI/PTP 路径。它先做设置/记录状态拷贝，再调用 0x14E8F2 /
     0x14FFB0 把待写记录刷到**上 1MB 记录区 flash**（0x740000/0x750000）；
     其中 0x14E966/0x14EA8C 经 ROM 包装 0x14E5F0/0x14E602 调 SDRAM
     0x9F58BF8A/0x9F58C012（源 ROM 0x2814E6/0x28156E）做记录区擦写。
     同芯片命令地址固定为 0x4AAAA/0x45554，而 QEMU d300_flash 模型只覆盖
     0x40000..0x740000；0x740000..0x840000 是只读 0xFF（无命令模型）。
     0x1203CC 的记录区擦除把 AA/55/80/AA/55 写进主 flash 模型后，0x30 写
     0x740000 被模型忽略，模型停在 FS_ERASE_READY，随后 0x4AAAA/0x45554
     全被当成非命令写（忽略非命令写），固件在 0x281832 DQ7 轮询处打转。
     ——这是单一升级流内部的记录区 flash 模型缺口，不是第二个 0x17AC50 /
        升级任务；0x1203CC 本身不重入 0x17AC50。
  2. 真实任务上下文：0x17AC50 的两个静态调用点 0x21CBC6 / 0x248E06 分别位于
     UI 动作回调 0x21CB2C（要求当前屏 267 C=0x9F5BCF20 的 row0 指向
     0x9F5BCF40）与 0x248D66（要求当前屏 261 C=0x9F5BDA50 的 row0 指向
     0x9F5BDA70）。本探针不劫持 tid=1、不写 SDRAM 跳板、不伪造 tid1 栈：
     使用真实 UI 任务 7（TCB 0x68000244，pri=6，入口 0x175192，真实栈顶
     0x9F805AA4，等待 flag12；tick 800 时 SP=0x9F805A78）的真实 TCB/栈，
     按内核就绪队列协议把入口调度到其保存 PC：
       阶段 1：在屏 266 上下文 C=0x9F5BCF60 下执行真实 +4 钩子 0x21C1D8
               → 0x17A60E 真实扫描 CF 上的修改版 B3000112.BIN（Ver.1.13），
               自然把状态字 0x9F59F8B8 置 1；
       阶段 2：在任务 7 真实上下文整体执行 0x17AC50（状态 1 全路径，
              内部 0x1203CC 与 0x14E614 均真实执行，不拆分调用序列）。
  3. QEMU 缺上 1MB 记录区 flash 模型（见 1）。为在“不改 QEMU 源码/不重编”的
     约束下验证 0x17AC50 其余全流程，本探针在运行时经 gdbstub 仅把**记录区
     两个 ROM 包装** 0x14E5F0/0x14E602 改写为 `ldi:8 #1,r4; ret`（返回成功，
     不碰主 flash 命令），作为记录区 flash 的上界替身；0x14E614→0x9F58BCF2
     的主固件升级例程及其内部直调 SDRAM 擦写函数完全未改。探针同时跑一个
     **不启用该替身的基线轮**，证明缺口根因与最小复现。
  4. 断言（成功轮）：命中 0x17AC50（及 0x1203CC、0x14E614）、PC 停 0x9F58BF88、
     current TCB=任务 7、flash 7MB 镜像逐字节等于修改版源（Ver.1.13+CRC）、
     日志无“忽略非命令写”/忙时写失步、flash store 序列 3 段 ID 检查后进入
     0xE0000 扇区擦除。

注入边界：
  - CF 属性内存 0x60001072 起偶地址写 CISTPL_FUNCE(0x22) tuple
    `22 02 02 04 FF 00`（外部卡 CIS 数据替身；自然卡检会置 D442 bit5）。
  - UI 屏 266 上下文 u32[0x9F5A3118]=0x9F5BCF60（屏上下文替身）。
  - 任务 7 保存 PC 槽/就绪队列按既有 tid1 注入相同的内核协议操作，但保持
    任务 7 的真实 TCB/SP/优先级/栈，不使用 SDRAM 跳板。
  - 记录区 flash 替身 0x14E5F0/0x14E602（仅成功/命中轮；基线轮关闭）。
  - 其它均为既有默认关闭测试开关：D300_CF/FW_STAGE/FLASH/FLASH_IMG/
    FW_PEER/FW_DEV/EXPEED/EXPEED_BUS_OTHER/DISPATCH/TIMER_* 与
    `fr-cpu.setflg-on-pc=0x17AEC4`（握手 flg3 0x4000）。

退出码：0=PASS，1=FAIL（断言失败），2=环境/用法错误。
"""
import hashlib
import os
import re
import shutil
import signal
import socket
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
DEBB_ADDR = 0x9F58DEBB

# 自然卡检/预检
D442_ADDR = 0x9F58D442
G843E_ADDR = 0x0000843E
VOL_FS_ADDR = 0x9F5AF21C + 0x33
TUPLE_ADDR = 0x60001072
CIS_SEQ = bytes([0x22, 0x02, 0x02, 0x04, 0xFF, 0x00])

# 记录区 flash 上界替身：0x14E5F0/0x14E602 是 0x14E8F2/0x14FFB0 记录管理器
# 调 SDRAM 0x9F58BF8A/0x9F58C012 的两个 ROM 包装；主升级 0x14E614 不经过它们。
UPPER_WRAPPERS = (0x14E5F0, 0x14E602)
UPPER_STUB = bytes.fromhex("c0149720")   # ldi:8 #1,r4 ; ret

FAILS = []
PASSES = []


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

    def patch_upper_standin(self):
        g = self.g
        for addr in UPPER_WRAPPERS:
            write_mem(g, addr, UPPER_STUB)
        back = [g.read(a, 4).hex() for a in UPPER_WRAPPERS]
        return back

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

    def run(self, mod_fw, patch_upper, reglog_pc, mode, timeout=60.0):
        """mode: success / baseline / hit"""
        res = {"tag": self.tag, "mode": mode, "ok": False, "err": None}
        try:
            self.start(mod_fw, reglog_pc=reglog_pc,
                       reglog_max=(8 if mode == "hit" else 4))
            res["boot"] = self.boot_natural()
            if not res["boot"]["ok"]:
                raise RuntimeError("自然启动未就绪: %r" % (res["boot"],))
            if patch_upper:
                res["patch"] = self.patch_upper_standin()
            else:
                res["patch"] = None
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
            elif mode == "baseline":
                t0 = time.time()
                while time.time() - t0 < min(timeout, 8.0):
                    time.sleep(0.2)
                    pc = self.hmp.pc()
                    txt = read_text(self.logf)
                    if ("忽略非命令写" in txt and
                            pc in (0x9F58C2D6, 0x9F58C2E8)):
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


def make_modified_fw(fw):
    mod = bytearray(fw)
    mod[VER_FILE_OFF + 7] = ord("3")          # Ver.1.12 -> Ver.1.13
    old_crc = struct.unpack(">H", fw[CRC_OFF:CRC_OFF + 2])[0]
    new_crc = pff.crc16_xmodem(mod[:CRC_OFF])
    struct.pack_into(">H", mod, CRC_OFF, new_crc)
    return bytes(mod), old_crc, new_crc


def expected_store_head():
    """成功轮前 18 条 flash 写：3 段完整 ID 检查 + 0xE0000 扇区擦除命令头。"""
    ids = [(0x4AAAA, 0xAA), (0x45554, 0x55), (0x4AAAA, 0x90),
           (0x40AAA, 0xF0)]
    erase = [(0x4AAAA, 0xAA), (0x45554, 0x55), (0x4AAAA, 0x80),
             (0x4AAAA, 0xAA), (0x45554, 0x55), (0xE0000, 0x30)]
    return ids * 3 + erase


def main():
    ap_keep = "--keep" in sys.argv[1:]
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
        # ---------------- S1：成功轮（真实任务7；记录区 flash 替身） ----------------
        log("S1：真实任务 7 上下文，屏 266 钩子 0x21C1D8→0x17A60E 扫描，"
            "整体 0x17AC50（记录区上界替身）")
        r1 = Runner(workdir, "s1_success").run(
            mod, patch_upper=True, reglog_pc=AC50, mode="success",
            timeout=60.0)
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
        check("S1.3 记录区 flash 上界替身已写入运行态 RAM（仅两个包装）",
              r1["patch"] == [UPPER_STUB.hex(), UPPER_STUB.hex()],
              str(r1["patch"]))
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
        check("S1.7 flash 7MB 镜像逐字节等于修改版源（Ver.1.13+CRC）",
              len(out1) == len(mod) and out1 == mod,
              "len=%d sha=%s" % (len(out1),
                                 hashlib.sha256(out1).hexdigest()[:12]))
        check("S1.8 新镜像版本串为 Ver.1.13 且尾部 CRC=%04x" % new_crc,
              out1[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.13 " and
              struct.unpack(">H", out1[CRC_OFF:CRC_OFF + 2])[0] == new_crc)
        log1 = r1["log"]
        er1 = len(re.findall(r"FR-FLASH: 擦除扇区", log1))
        pg1 = len(re.findall(r"FR-FLASH: 编程", log1))
        ign1 = len(re.findall(r"FR-FLASH: 忽略非命令写", log1))
        busy1 = log1.count("忙时写忽略") + log1.count("WARNING store while busy")
        check("S1.9 日志含擦除/编程且无“忽略非命令写”/忙时写失步",
              er1 > 0 and pg1 > 0 and ign1 == 0 and busy1 == 0,
              "erase_log=%d prog_log=%d ignored=%d busy=%d" %
              (er1, pg1, ign1, busy1))
        stores = parse_stores(log1)
        exp_head = expected_store_head()
        got_head = [(s["addr"], s["val"]) for s in stores[:len(exp_head)]]
        check("S1.10 flash 命令顺序干净：3 段完整 ID 检查→0xE0000 扇区擦除",
              len(stores) >= len(exp_head) and got_head == exp_head,
              "head=%s" %
              ",".join("%x:%x" % (a, v) for a, v in got_head[:8]))
        ok = ok and not FAILS

        # ---------------- S2：基线缺口复现（否启用记录区替身） ----------------
        log("S2：同任务7上下文/不加记录区替身——复现 0x1203CC 记录区擦写导致 flash 失步")
        r2 = Runner(workdir, "s2_baseline").run(
            mod, patch_upper=False, reglog_pc=0x9F58C2D6, mode="baseline",
            timeout=8.0)
        if not check("S2.0 基线轮运行无异常（应自然停在轮询）",
                     r2["ok"] and not r2["err"], str(r2["err"])):
            raise RuntimeError("S2 aborted")
        b2 = r2["boot"]
        check("S2.1 自然启动/屏266扫描就绪（state=1）",
              b2["ok"] and r2["phase1"]["state"] == 1,
              "tick=%d fs=%d D442=%#x state=%#x" %
              (b2["tick"], b2["fs"], b2["d442"],
               r2["phase1"]["state"]))
        check("S2.2 无替身时整链停在 SDRAM DQ7 轮询（0x9F58C2D6/2E8），current=任务7",
              r2.get("pc_after_int") in (0x9F58C2D6, 0x9F58C2E8) and
              r2.get("cur_tcb") == TASK7_TCB,
              "pc=%s cur_tcb=%s tcb7_state=%s" %
              (hex(r2.get("pc_after_int", 0)),
               hex(r2.get("cur_tcb", 0)), hex(r2.get("tcb7_state", 0))))
        regs_poll = parse_reglog(r2["log"], 0x9F58C2D6)
        rr = regs_poll[0]["regs"] if regs_poll else {}
        check("S2.3 轮询寄存器指向记录区 0x740000/0x750000（r4=r8=740000,r10=750000）",
              len(regs_poll) >= 1 and rr.get("r4") == 0x740000 and
              rr.get("r8") == 0x740000 and rr.get("r10") == 0x750000 and
              rr.get("r11") == 0x10000,
              "hits=%d r4=%s r8=%s r10=%s r11=%s" %
              (len(regs_poll), hex(rr.get("r4", 0)), hex(rr.get("r8", 0)),
               hex(rr.get("r10", 0)), hex(rr.get("r11", 0))))
        log2 = r2["log"]
        check("S2.4 基线日志出现“忽略非命令写”且无擦除/编程落盘",
              "FR-FLASH: 忽略非命令写" in log2 and
              "FR-FLASH: 擦除扇区" not in log2 and
              "FR-FLASH: 编程" not in log2,
              "ignored_log=%d erase_log=%d prog_log=%d" %
              (log2.count("FR-FLASH: 忽略非命令写"),
               log2.count("FR-FLASH: 擦除扇区"),
               log2.count("FR-FLASH: 编程")))
        check("S2.5 基线 flash 镜像保持原始固件（!= 修改版源）",
              r2["flash_out"] == fw and r2["flash_out"] != mod,
              "len=%d sha=%s" % (len(r2["flash_out"]),
                                 hashlib.sha256(r2["flash_out"]).hexdigest()[:12]))

        # ---------------- S3/S4：命中 0x1203CC 与 0x14E614 ----------------
        log("S3：命中验证 0x1203CC（真实任务7整链中）")
        r3 = Runner(workdir, "s3_hit_1203cc").run(
            mod, patch_upper=True, reglog_pc=RECORD_FLUSH, mode="hit",
            timeout=15.0)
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
            mod, patch_upper=True, reglog_pc=UPGRADE_JUMP, mode="hit",
            timeout=15.0)
        regs_614 = parse_reglog(r4.get("log", ""), UPGRADE_JUMP)
        check("S4.1 命中 0x14E614（真实任务7栈 r15∈0x9F805xxx）",
              r4["ok"] and r4.get("hit") and len(regs_614) >= 1 and
              TASK7_STACK_LO <= regs_614[0]["regs"].get("r15", 0) < TASK7_STACK_HI,
              "hits=%d%s err=%s" %
              (len(regs_614),
               (" r15=%#x" % regs_614[0]["regs"].get("r15", 0))
               if regs_614 else "", r4["err"]))
        # 基线轮中出现 non-command write 是预期现象，不把它算作失败；
        # S2 只作为根因证据，主结论以 S1/S3/S4 断言为准。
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
    print("PASS：真实固件任务上下文整体执行 0x17AC50（含 0x1203CC/0x14E614）"
          "全部成立；记录区 flash 模型缺口已如实复现并隔离于替身边界")
    return 0


if __name__ == "__main__":
    sys.exit(main())
