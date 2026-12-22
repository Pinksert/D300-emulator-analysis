#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_flash_longbusy.py —— datasheet 量级长忙时序（秒级 busy 窗口）虚拟时钟验证

    python3 -u qemu-fr/tools/probe_flash_longbusy.py

背景：KNOWN_ISSUES §一.5 遗留边界之一是“datasheet 量级长忙时序（秒级）未端到端实跑，
仅寄存器/短时序 profile”。本探针不依赖真实 sleep，在 QEMU_CLOCK_VIRTUAL 上核对：

  LB1. Spansion S29GL064A 典型扇区擦除 0.5s（Table 17 典型值）：擦除忙窗口按虚拟
       时钟到期，busy done 记录的 virt_us 与配置窗口一致；最终扇区=0xFF、base 恢复；
       真实墙钟耗时保持在闸门预算内，不随虚拟忙时长线性放大。
  LB2. Spansion 单字编程 60us：忙窗口到期后最终字节=0xAA，virt_us 落在微秒级窗口；
       镜像持久化正确。
  LB3. 整片擦除 64s（Spansion Chip-Erase 典型值）阈值边界：在现有 2ms tick × 800 次
       （1.6s 虚拟预算）内 busy 窗口不可能到期——日志有 busy start、无 busy done，
       客户机轮询未退出（marker 未置位）。注意：模型在命令接收时即把 shadow 清 0xFF
       （简化，真实器件在 busy 窗口内擦除），忙窗口只门控 RAM 可见性；因此本项以
       “无 busy done + 轮询未退出”作为长整片擦除未端到端完成的负证据。64s 整片擦除
       需 icount/虚拟时钟自由跑或单独缩减窗口后再验。

证据分级：LB1/LB2 为 PARITY（忙时序虚拟窗口语义对齐手册典型值）；LB3 为 STUB/边界
记录（阈值受 tick 预算限制，未建模端到端长整片擦除）。

退出码：0 全部 PASS；1 有 FAIL；2 缺少 QEMU/固件。
"""
import os
import re
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe_natural_fat32 as pnf  # noqa: E402

QEMU = pnf.QEMU
FW = pnf.FW

FLASH_BASE = 0x40000
FLASH_SIZE = 0x800000
UNLOCK1 = FLASH_BASE + 0xAAA          # Spansion word 地址（字节偏移 0xAAA）
UNLOCK2 = FLASH_BASE + 0x0554
TRAMP = 0x9F7F0000
OUT = 0x9F7F1000
MARK = OUT + 0x100
MARK_VAL = 0xDEADBEEF
WORK = os.path.join(os.path.expanduser("~"), "d300work", "flash_longbusy")
PID = os.getpid()

with open(FW, "rb") as _f:
    FW_BYTES = _f.read()

PASSED = []
FAILED = []


def check(name, cond, detail=""):
    print("%s  %-66s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSED.append(name)
    else:
        FAILED.append((name, detail))
    return bool(cond)


class Asm:
    """极简 FR 汇编发射器（与 probe_flash_model.py 同口径，大端）。"""

    def __init__(self, base=TRAMP):
        self.base = base
        self.buf = bytearray()
        self.labels = {}
        self.fix = []
        self.lbl_n = 0

    def pc(self):
        return self.base + len(self.buf)

    def w16(self, w):
        self.buf += struct.pack(">H", w & 0xFFFF)

    def ldi32(self, reg, val):
        self.w16(0x9F80 | reg)
        self.buf += struct.pack(">I", val & 0xFFFFFFFF)

    def st(self, rval, raddr):
        self.w16(0x1400 | (raddr << 4) | rval)

    def sth(self, rval, raddr):
        self.w16(0x1500 | (raddr << 4) | rval)

    def stb(self, rval, raddr):
        self.w16(0x1600 | (raddr << 4) | rval)

    def ld(self, raddr, rdst):
        self.w16(0x0400 | (raddr << 4) | rdst)

    def lduh(self, raddr, rdst):
        self.w16(0x0500 | (raddr << 4) | rdst)

    def ldub(self, raddr, rdst):
        self.w16(0x0600 | (raddr << 4) | rdst)

    def addi(self, u4, reg):
        self.w16(0xA400 | ((u4 & 0xF) << 4) | reg)

    def cmpi(self, u4, reg):
        self.w16(0xA800 | ((u4 & 0xF) << 4) | reg)

    def beq(self, label):
        pos = self.pc()
        self.w16(0xE200)
        self.fix.append((len(self.buf) - 2, pos, label))

    def label(self, name):
        self.labels[name] = self.pc()

    def fresh_label(self, prefix="L"):
        self.lbl_n += 1
        return "%s_%d" % (prefix, self.lbl_n)

    def spin(self):
        self.w16(0xE0FF)

    def link(self):
        for off, pos, label in self.fix:
            tgt = self.labels[label]
            disp = (tgt - (pos + 2)) // 2
            assert -128 <= disp <= 127, (label, disp)
            self.buf[off:off + 2] = struct.pack(">H", 0xE200 | (disp & 0xFF))
        return bytes(self.buf)


def emit_sp_unlock(a, u1=UNLOCK1, u2=UNLOCK2):
    a.ldi32(12, u1)
    a.ldi32(4, 0x00AA)
    a.sth(4, 12)
    a.ldi32(12, u2)
    a.ldi32(4, 0x0055)
    a.sth(4, 12)


def emit_sp_erase_sector(a, sector_addr):
    emit_sp_unlock(a)
    a.ldi32(12, UNLOCK1)
    a.ldi32(4, 0x0080)
    a.sth(4, 12)
    emit_sp_unlock(a)
    a.ldi32(12, sector_addr)
    a.ldi32(4, 0x0030)
    a.sth(4, 12)


def emit_sp_program_word(a, addr, val):
    emit_sp_unlock(a)
    a.ldi32(12, UNLOCK1)
    a.ldi32(4, 0x00A0)
    a.sth(4, 12)
    a.ldi32(12, addr)
    a.ldi32(4, val & 0xFFFF)
    a.sth(4, 12)


def emit_sp_chip_erase(a):
    emit_sp_unlock(a)
    a.ldi32(12, UNLOCK1)
    a.ldi32(4, 0x0080)
    a.sth(4, 12)
    emit_sp_unlock(a)
    a.ldi32(12, UNLOCK1)
    a.ldi32(4, 0x0010)
    a.sth(4, 12)


def emit_read_to_out(a, kind, addr, out_off):
    a.ldi32(12, addr)
    if kind == "b":
        a.ldub(12, 1)
    elif kind == "h":
        a.lduh(12, 1)
    else:
        a.ld(12, 1)
    a.ldi32(12, OUT + out_off)
    a.st(1, 12)


def emit_poll_nonzero(a, addr, out_poll, out_final):
    lbl = a.fresh_label("poll")
    a.ldi32(12, addr)
    a.ldi32(5, 0)
    a.label(lbl)
    a.ldub(12, 1)
    a.addi(1, 5)
    a.cmpi(0, 1)
    a.beq(lbl)
    a.ldi32(12, OUT + out_poll)
    a.st(5, 12)
    a.ldi32(12, OUT + out_final)
    a.st(1, 12)


def emit_marker_and_spin(a):
    a.ldi32(1, MARK_VAL)
    a.ldi32(12, MARK)
    a.st(1, 12)
    a.spin()


def u32(buf, off):
    return struct.unpack_from(">I", buf, off)[0]


def read_log(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def write_mem(g, addr, data):
    off = 0
    while off < len(data):
        chunk = data[off:off + 0x100]
        r = g.xfer(("M%x,%x:%s" % (addr + off, len(chunk), chunk.hex())).encode())
        assert r == b"OK", "M failed @ %#x: %r" % (addr + off, r)
        off += len(chunk)


def run_prog(name, code, env_extra, wait=1.5):
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "probe_longbusy_%d_%s.img" % (PID, name))
    log = os.path.join(WORK, "probe_longbusy_%d_%s.log" % (PID, name))
    sock = "/tmp/d300_longbusy_%d_%s.sock" % (PID, name)
    for p in (log, sock):
        try:
            os.remove(p)
        except OSError:
            pass
    try:
        os.remove(img)
    except OSError:
        pass

    env = pnf.base_env(
        D300_FLASH="1",
        D300_FLASH_LOG="1",
        D300_FLASH_IMG=img,
        D300_TIMER_TICK="1",
        D300_TIMER_MS="2",
        D300_TIMER_MAX="800",
        **env_extra)
    port = pnf.free_port()
    cmd = [QEMU, "-M", "d300-b", "-bios", FW, "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-display", "none", "-serial", "none",
           "-monitor", "unix:%s,server=on,wait=off" % sock,
           "-d", "unimp,guest_errors", "-D", log,
           "-global", "fr-cpu.call-on-pc=0x40000",
           "-global", "fr-cpu.call-target=0x%x" % TRAMP,
           "-global", "fr-cpu.call-max=1"]
    p = None
    g = None
    res = {}
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        g = pnf.Gdb(port)
        write_mem(g, TRAMP, code)
        write_mem(g, OUT, b"\x00" * 0x200)
        t0 = time.time()
        g.cont()
        time.sleep(wait)
        g.interrupt()
        res["wall"] = time.time() - t0
        res["out"] = g.read(OUT, 0x140)
        res["marker"] = u32(res["out"], 0x100)
        res["txt"] = read_log(log)
        try:
            with open(img, "rb") as f:
                res["img"] = f.read()
        except OSError:
            res["img"] = b""
    finally:
        if g is not None:
            g.close()
        if p is not None:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except Exception:
                    p.kill()
                    try:
                        p.wait(timeout=2)
                    except Exception:
                        pass
        try:
            os.remove(sock)
        except OSError:
            pass
    return res


def busy_done(txt):
    """返回最后一条 busy done 的 (polls, virt_us)；无则 None。"""
    m = re.findall(r"busy done off=0x[0-9a-f]+ len=0x[0-9a-f]+ polls=(\d+)"
                   r"(?: virt_us=(\d+))?", txt)
    if not m:
        return None
    polls, virt = m[-1]
    return int(polls), (int(virt) if virt else None)


def busy_start(txt, op):
    m = re.findall(r"busy start op=%s dur_us=(\d+)" % re.escape(op), txt)
    return int(m[-1]) if m else None


def test_lb1_sector_erase_half_second():
    a = Asm()
    sec = FLASH_BASE + 0x10000          # 对齐 64KB Spansion 扇区
    emit_sp_erase_sector(a, sec)
    emit_read_to_out(a, "b", FLASH_BASE, 0)          # busy 时 base=0
    emit_poll_nonzero(a, sec, 4, 8)                  # 轮询到擦除完成 0xFF
    emit_read_to_out(a, "b", FLASH_BASE, 12)        # 完成后 base 恢复
    emit_marker_and_spin(a)

    res = run_prog("lb1_erase500ms", a.link(),
                   dict(D300_FLASH_PROFILE="spansion_gl064a",
                        D300_FLASH_TIMING="1",
                        D300_FLASH_DQ6="1",
                        D300_FLASH_TIMING_PROFILE="spansion",
                        D300_FLASH_SECTOR_ERASE_US="500000",
                        D300_FLASH_PROG_US="60"),
                   wait=1.5)
    txt = res["txt"]
    out = res["out"]
    done = busy_done(txt)
    start = busy_start(txt, "sector")

    check("LB1. 0.5s 扇区擦除跳板完成（虚拟定时器到期，未死锁）",
          res.get("marker") == MARK_VAL, "marker=%#x" % res.get("marker", 0))
    check("LB1. busy start 记录 0.5s(500000us) 扇区窗口",
          start == 500000, "start_us=%s" % start)
    check("LB1. busy done polls>0 且虚拟耗时≈500000us（窗口按虚拟时钟到期）",
          done is not None and done[0] > 0 and done[1] is not None
          and 400000 <= done[1] <= 600000,
          "done=%s wall=%.3fs" % (done, res.get("wall", 0)))
    check("LB1. 擦除轮询到 0xFF、完成后 base 恢复固件首字节",
          u32(out, 4) > 0 and u32(out, 8) == 0xFF
          and u32(out, 12) == FW_BYTES[0],
          "polls=%d final=%#x base=%#x expect=%#x"
          % (u32(out, 4), u32(out, 8), u32(out, 12), FW_BYTES[0]))
    img = res.get("img", b"")
    check("LB1. 持久化镜像扇区 0x10000..0x20000 全 0xFF",
          len(img) == FLASH_SIZE and img[0x10000:0x20000] == b"\xFF" * 0x10000,
          "len=%d" % len(img))
    check("LB1. 真实墙钟保持在闸门预算内（<2.0s）",
          res.get("wall", 99) < 2.0, "wall=%.3fs" % res.get("wall", 0))


def test_lb2_word_program_60us():
    a = Asm()
    sec = FLASH_BASE + 0x10000
    emit_sp_erase_sector(a, sec)
    emit_poll_nonzero(a, sec, 0, 4)                  # 等擦除忙窗口结束
    emit_sp_program_word(a, sec, 0xAA55)
    emit_read_to_out(a, "b", FLASH_BASE, 8)
    emit_poll_nonzero(a, sec, 12, 16)
    emit_marker_and_spin(a)

    res = run_prog("lb2_prog60us", a.link(),
                   dict(D300_FLASH_PROFILE="spansion_gl064a",
                        D300_FLASH_TIMING="1",
                        D300_FLASH_TIMING_PROFILE="spansion",
                        D300_FLASH_SECTOR_ERASE_US="50000",
                        D300_FLASH_PROG_US="60"),
                   wait=1.0)
    txt = res["txt"]
    out = res["out"]
    done = busy_done(txt)
    check("LB2. 60us 字编程跳板完成",
          res.get("marker") == MARK_VAL, "marker=%#x" % res.get("marker", 0))
    check("LB2. 编程 busy done 虚拟耗时落在微秒级窗口（0..200us）",
          done is not None and done[0] > 0 and done[1] is not None
          and 0 <= done[1] <= 200,
          "done=%s wall=%.3fs" % (done, res.get("wall", 0)))
    check("LB2. 最终目标字节=0xAA（0xAA55 高字节）",
          u32(out, 16) == 0xAA, "final=%#x" % u32(out, 16))
    img = res.get("img", b"")
    check("LB2. 持久化镜像目标半字=0xAA55",
          len(img) == FLASH_SIZE and img[0x10000] == 0xAA
          and img[0x10001] == 0x55, "len=%d" % len(img))


def test_lb3_chip_erase_64s_boundary():
    a = Asm()
    emit_sp_chip_erase(a)
    emit_read_to_out(a, "b", FLASH_BASE, 0)
    emit_poll_nonzero(a, FLASH_BASE + 0x10000, 4, 8)   # 忙窗口内轮询，不退出
    emit_marker_and_spin(a)

    res = run_prog("lb3_chip64s", a.link(),
                   dict(D300_FLASH_PROFILE="spansion_gl064a",
                        D300_FLASH_TIMING="1",
                        D300_FLASH_TIMING_PROFILE="spansion",
                        D300_FLASH_CHIP_ERASE_US="64000000"),
                   wait=1.0)
    txt = res["txt"]
    start = busy_start(txt, "chip")
    done = busy_done(txt)

    check("LB3. busy start 记录 64s(64000000us) 整片擦除窗口",
          start == 64000000, "start_us=%s" % start)
    check("LB3. 1.6s 虚拟 tick 预算内无 busy done（64s 窗口未到期）",
          done is None, "done=%s" % (done,))
    check("LB3. 客户机轮询未退出（marker 未置位，长整片擦除未端到端完成）",
          res.get("marker") != MARK_VAL, "marker=%#x" % res.get("marker", 0))


def main():
    os.makedirs(WORK, exist_ok=True)
    print("固件: %s  QEMU: %s" % (FW, QEMU), flush=True)
    try:
        test_lb1_sector_erase_half_second()
        test_lb2_word_program_60us()
        test_lb3_chip_erase_64s_boundary()
    except Exception as e:
        check("执行异常: %s" % e, False)

    total = len(PASSED) + len(FAILED)
    if FAILED:
        print("\nFAIL：%d 项中 %d 项失败，%d 项 PASS" %
              (total, len(FAILED), len(PASSED)), flush=True)
        for name, detail in FAILED:
            print("  - %s%s" % (name, ("  " + detail) if detail else ""), flush=True)
        return 1
    print("\nPASS：长忙时序验证全部成立（%d 项 PASS）" % len(PASSED), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
