#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_flash_model.py —— D300 7MB flash 命令模型独立探针

    python3 -u qemu-fr/tools/probe_flash_model.py

不依赖升级流程，直接在客户机内用 call-on-pc 劫持复位入口到 SDRAM 跳板
（地址 0x9F7F0000），通过真实 FR 访存指令（stb/sth/st/ldub/lduh/ld）驱动
qemu-fr/hw/fr/d300_flash.c 的 fr_flash_store_cb 并断言：

  A. 默认（同步）命令集：扇区擦除、半字编程、NOR 1->0 语义、0xB0 字节编程、
     0x90 读 ID/0xF0 退出、0x70 状态读（就绪 0x80）/退出、0x50 块擦除
     （含 0x50+0x30 与单独 0x50）、0x60 整片擦除（含吸收 0x30）。
  B. 未知/非法写被忽略且不改数据，日志含“忽略非命令写”，复位统计计数增加。
  C. D300_FLASH_IMG 持久化镜像逐字节符合预期（含未操作区不变）。
  D. 写保护：D300_FLASH_PROTECT=0x1000:0x1000 保护擦/写被拒并计数，未保护区
     正常；D300_FLASH_PROTECT=1 保护头/尾扇区。
  E. 忙时序 D300_FLASH_TIMING=1：擦除/编程后又读 base/操作区返回 0（DQ7=0），
     客户机轮询循环在虚拟定时器到期后退出并读到最终数据，base 恢复原值；
     验证不会死锁（有界等待 + 探针超时兜底）。
  F. D300_FLASH_DQ6=1：忙时 base 连续两次读返回 DQ7=0 且 DQ6 翻转
     （0x00/0x40 交替），结束后恢复真实内容；日志含 busy done polls>0；
     忙时写被忽略并输出 WARNING store while busy。

退出码：0 全部 PASS；1 有 FAIL；2 缺少 QEMU/固件。
"""
import os
import re
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe_natural_fat32 as pnf  # noqa: E402

QEMU = pnf.QEMU
REPO = os.path.dirname(os.path.dirname(HERE))
FW_CANDIDATES = [
    pnf.FW,
    os.path.join(REPO, "data", "B3000111.bin"),
    os.path.join(REPO, "qemu-fr", "data", "B3000111.bin"),
]

FLASH_BASE = 0x40000
FLASH_SIZE = 0x700000
UNLOCK1 = FLASH_BASE + 0xAAAA
UNLOCK2 = FLASH_BASE + 0x5554

TRAMP = 0x9F7F0000
OUT = 0x9F7F1000          # 结果缓冲区（4 字节大端槽）
MARK = OUT + 0x100
MARK_VAL = 0xDEADBEEF

WORK = os.path.join(os.path.expanduser("~"), "d300work", "flash_model_probe")
PID = os.getpid()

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
    """极简 FR 汇编发射器（只覆盖探针用到的指令，大端）。"""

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
        self.w16(0xE0FF)        # bra *-2

    def link(self):
        for off, pos, label in self.fix:
            tgt = self.labels[label]
            disp = (tgt - (pos + 2)) // 2
            assert -128 <= disp <= 127, (label, disp)
            w = 0xE200 | (disp & 0xFF)
            self.buf[off:off + 2] = struct.pack(">H", w)
        return bytes(self.buf)


def emit_store8(a, addr, val):
    a.ldi32(12, addr)
    a.ldi32(4, val & 0xFF)
    a.stb(4, 12)


def emit_store16(a, addr, val):
    a.ldi32(12, addr)
    a.ldi32(4, val & 0xFFFF)
    a.sth(4, 12)


def emit_unlock(a):
    emit_store8(a, UNLOCK1, 0xAA)
    emit_store8(a, UNLOCK2, 0x55)


def emit_erase_sector(a, sector_addr):
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x80)
    emit_unlock(a)
    emit_store8(a, sector_addr, 0x30)


def emit_block_erase(a, block_addr, with_30=False):
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x80)
    emit_unlock(a)
    emit_store8(a, block_addr, 0x50)
    if with_30:
        emit_store8(a, block_addr, 0x30)


def emit_program_word(a, addr, val):
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0xA0)
    emit_store16(a, addr, val)


def emit_program_byte(a, addr, val):
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0xB0)
    emit_store8(a, addr, val)


def emit_chip_erase(a, with_30=False):
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x60)
    if with_30:
        emit_store8(a, UNLOCK1, 0x30)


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


def emit_marker_and_spin(a):
    a.ldi32(1, MARK_VAL)
    a.ldi32(12, MARK)
    a.st(1, 12)
    a.spin()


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


class Hmp:
    def __init__(self, path):
        self.path = path

    def cmd(self, text, wait=0.15):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(self.path)
        time.sleep(0.05)
        try:
            s.recv(65536)
        except socket.timeout:
            pass
        s.sendall((text + "\n").encode())
        time.sleep(wait)
        out = b""
        s.settimeout(0.3)
        while True:
            try:
                d = s.recv(65536)
                if not d:
                    break
                out += d
            except socket.timeout:
                break
        s.close()
        return out.decode(errors="replace")


def write_mem(g, addr, data):
    off = 0
    while off < len(data):
        chunk = data[off:off + 0x100]
        r = g.xfer(("M%x,%x:%s" % (addr + off, len(chunk), chunk.hex())).encode())
        assert r == b"OK", "M failed @ %#x: %r" % (addr + off, r)
        off += len(chunk)


def u32(buf, off):
    return struct.unpack_from(">I", buf, off)[0]


def read_log(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def run_prog(name, code, env_extra, wait=0.25, do_reset=False):
    """启动一次独立 QEMU，写入跳板并运行到自旋，返回结果/镜像/日志。"""
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "probe_flash_%d_%s.img" % (PID, name))
    log = os.path.join(WORK, "probe_flash_%d_%s.log" % (PID, name))
    sock = "/tmp/d300_flash_%d_%s.sock" % (PID, name)
    for p in (img, log, sock):
        try:
            os.remove(p)
        except OSError:
            pass
    env = pnf.base_env(D300_FLASH="1", D300_FLASH_LOG="1",
                       D300_FLASH_IMG=img, **env_extra)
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
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        g = pnf.Gdb(port)
        write_mem(g, TRAMP, code)
        write_mem(g, OUT, b"\x00" * 0x200)
        g.cont()
        time.sleep(wait)
        g.interrupt()
        res["out"] = g.read(OUT, 0x140)
        res["marker"] = u32(res["out"], 0x100)
        res["txt"] = read_log(log)
        if do_reset:
            h = Hmp(sock)
            h.cmd("system_reset", wait=0.25)
            res["txt_reset"] = read_log(log)
        try:
            with open(img, "rb") as f:
                res["img"] = f.read()
        except OSError:
            res["img"] = b""
        res["log"] = log
        res["img_path"] = img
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
            res["exited"] = (p.poll() is not None)
        try:
            os.remove(sock)
        except OSError:
            pass
    return res


def last_stat(txt, key):
    lines = [ln for ln in txt.splitlines() if "FR-FLASH: 复位统计" in ln]
    if not lines:
        return None
    m = re.search(key + r"=(\d+)", lines[-1])
    return int(m.group(1)) if m else None


def test_basic():
    a = Asm()
    # 结果槽：0=初始扇区读数 4=擦后 8=编程后 12=AND 后 16/20=字节编程后
    # 24=ID 28=退出 ID 后 32=状态字 36=退出状态后 40/44=块擦 48/52=未知写前后
    emit_read_to_out(a, "w", FLASH_BASE + 0x1000, 0)
    emit_erase_sector(a, FLASH_BASE + 0x1000)
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 4)
    emit_program_word(a, FLASH_BASE + 0x1000, 0x1234)
    emit_read_to_out(a, "h", FLASH_BASE + 0x1000, 8)
    emit_program_word(a, FLASH_BASE + 0x1000, 0x00FF)       # 0x1234 & 0x00FF
    emit_read_to_out(a, "h", FLASH_BASE + 0x1000, 12)
    emit_program_byte(a, FLASH_BASE + 0x1002, 0x7E)
    emit_read_to_out(a, "b", FLASH_BASE + 0x1002, 16)
    emit_read_to_out(a, "b", FLASH_BASE + 0x1003, 20)
    # 读 ID 0x90 并退出 0xF0
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x90)
    emit_read_to_out(a, "w", FLASH_BASE, 24)
    emit_store8(a, UNLOCK1, 0xF0)
    emit_read_to_out(a, "w", FLASH_BASE, 28)
    # 状态读 0x70 并退出 0xF0
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x70)
    emit_read_to_out(a, "b", FLASH_BASE, 32)
    emit_store8(a, UNLOCK1, 0xF0)
    emit_read_to_out(a, "b", FLASH_BASE, 36)
    # 块擦除 0x50+0x30 与单独 0x50（各 4KB）
    emit_block_erase(a, FLASH_BASE + 0x2000, True)
    emit_read_to_out(a, "b", FLASH_BASE + 0x2000, 40)
    emit_block_erase(a, FLASH_BASE + 0x3000, False)
    emit_read_to_out(a, "b", FLASH_BASE + 0x3000, 44)
    # 未知/非法写：直接写普通地址一次；AA 后错地址写 55 一次
    emit_read_to_out(a, "b", FLASH_BASE + 0x4000, 48)
    emit_store8(a, FLASH_BASE + 0x4000, 0x55)
    emit_store8(a, UNLOCK1, 0xAA)
    emit_store8(a, UNLOCK1, 0x55)       # 非法第二解锁地址 -> IDLE
    emit_read_to_out(a, "b", FLASH_BASE + 0x4000, 52)
    emit_marker_and_spin(a)

    res = run_prog("basic", a.link(),
                   dict(D300_FLASH_STATS="1"), do_reset=True)
    out = res["out"]
    fw = FW_BYTES
    check("A0. 跳板执行到哨兵（call-on-pc + FR 真实 store 进入 flash 模型）",
          res.get("marker") == MARK_VAL, "marker=%#x" % res.get("marker", 0))
    check("A1. 初始扇区 0x1000 读数等于固件镜像",
          out[0:4] == fw[0x1000:0x1004],
          "%s vs %s" % (out[0:4].hex(), fw[0x1000:0x1004].hex()))
    check("A2. 4KB 扇区擦除后首字节 0xFF",
          u32(out, 4) == 0xFF, "read=%#x" % u32(out, 4))
    check("A3. 半字编程 0x1234 后读回 0x1234",
          u32(out, 8) == 0x1234, "read=%#x" % u32(out, 8))
    check("A4. 再编程 0x00FF 后为 0x1234 & 0x00FF = 0x0034（NOR 1->0）",
          u32(out, 12) == 0x0034, "read=%#x" % u32(out, 12))
    check("A5. 0xB0 字节编程写入 0x7E 且相邻字节保持 0xFF",
          u32(out, 16) == 0x7E and u32(out, 20) == 0xFF,
          "b1002=%#x b1003=%#x" % (u32(out, 16), u32(out, 20)))
    check("A6. 0x90 读 ID 返回 0x00BF234A，0xF0 退出后恢复固件首 4 字节",
          u32(out, 24) == 0x00BF234A and out[28:32] == fw[0:4],
          "id=%#x restored=%s" % (u32(out, 24), out[28:32].hex()))
    check("A7. 0x70 状态读就绪=0x80，0xF0 退出后恢复首字节",
          u32(out, 32) == 0x80 and u32(out, 36) == fw[0],
          "status=%#x restored=%#x" % (u32(out, 32), u32(out, 36)))
    check("A8. 0x50+0x30 块擦除后 0x2000 为 0xFF；单独 0x50 擦 0x3000 为 0xFF",
          u32(out, 40) == 0xFF and u32(out, 44) == 0xFF,
          "0x2000=%#x 0x3000=%#x" % (u32(out, 40), u32(out, 44)))
    check("A9. 未知/非法写被忽略不改数据，日志含忽略行与统计计数",
          u32(out, 52) == fw[0x4000]
          and "FR-FLASH: 忽略非命令写" in res.get("txt_reset", "")
          and (last_stat(res.get("txt_reset", ""), "忽略") or 0) >= 2,
          "data=%#x stat=%s" % (u32(out, 52), last_stat(res.get("txt_reset", ""), "忽略")))

    # 持久化镜像逐字节校验
    exp = bytearray(fw)
    exp[0x1000:0x2000] = b"\xFF" * 0x1000
    exp[0x1000:0x1004] = bytes([0x00, 0x34, 0x7E, 0xFF])
    exp[0x2000:0x4000] = b"\xFF" * 0x2000
    img = res.get("img", b"")
    check("A10. D300_FLASH_IMG 7MB 镜像逐字节符合预期（含未操作区不变）",
          len(img) == FLASH_SIZE and img == bytes(exp),
          "len=%d" % len(img))


def test_chip():
    a = Asm()
    emit_chip_erase(a, with_30=True)
    emit_read_to_out(a, "b", FLASH_BASE, 0)
    emit_read_to_out(a, "b", FLASH_BASE + FLASH_SIZE - 1, 4)
    emit_marker_and_spin(a)
    res = run_prog("chip", a.link(), {})
    out = res["out"]
    img = res.get("img", b"")
    check("B1. 0x60+0x30 整片擦除：首尾读回 0xFF",
          res.get("marker") == MARK_VAL and u32(out, 0) == 0xFF and u32(out, 4) == 0xFF,
          "marker=%#x first=%#x last=%#x" % (res.get("marker", 0), u32(out, 0), u32(out, 4)))
    check("B2. 整片擦除后 7MB 持久化镜像全 0xFF",
          len(img) == FLASH_SIZE and img == b"\xFF" * FLASH_SIZE,
          "len=%d" % len(img))


def test_protect_range():
    a = Asm()
    # 保护区间：偏移 0x1000..0x2000
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 0)
    emit_erase_sector(a, FLASH_BASE + 0x1000)
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 4)
    emit_program_word(a, FLASH_BASE + 0x1000, 0x0000)
    emit_read_to_out(a, "w", FLASH_BASE + 0x1000, 8)
    # 未保护扇区正常擦写
    emit_erase_sector(a, FLASH_BASE + 0x2000)
    emit_read_to_out(a, "b", FLASH_BASE + 0x2000, 12)
    emit_program_word(a, FLASH_BASE + 0x2000, 0xBEEF)
    emit_read_to_out(a, "h", FLASH_BASE + 0x2000, 16)
    emit_marker_and_spin(a)
    res = run_prog("protect", a.link(),
                   dict(D300_FLASH_PROTECT="0x1000:0x1000",
                        D300_FLASH_STATS="1"), do_reset=True)
    out = res["out"]
    fw = FW_BYTES
    txt = res.get("txt_reset", "")
    exp = bytearray(fw)
    exp[0x2000:0x3000] = b"\xFF" * 0x1000
    exp[0x2000:0x2002] = bytes([0xBE, 0xEF])
    check("C1. 保护扇区擦除被拒（保持原值）且日志含写保护忽略",
          res.get("marker") == MARK_VAL
          and u32(out, 0) == fw[0x1000] and u32(out, 4) == fw[0x1000]
          and "FR-FLASH: 写保护忽略" in txt,
          "0=%#x 4=%#x expect=%#x" % (u32(out, 0), u32(out, 4), fw[0x1000]))
    check("C2. 保护扇区编程被拒（首 4 字节不变）",
          out[8:12] == fw[0x1000:0x1004],
          "%s vs %s" % (out[8:12].hex(), fw[0x1000:0x1004].hex()))
    check("C3. 未保护扇区擦除为 0xFF、编程 0xBEEF 生效",
          u32(out, 12) == 0xFF and u32(out, 16) == 0xBEEF,
          "erase=%#x prog=%#x" % (u32(out, 12), u32(out, 16)))
    check("C4. 复位统计 保护忽略 >= 2（擦+写各一次）",
          (last_stat(txt, "保护忽略") or 0) >= 2,
          "stat=%s" % last_stat(txt, "保护忽略"))
    img = res.get("img", b"")
    check("C5. 写保护下镜像持久化符合预期（保护区原样、未保护区生效）",
          len(img) == FLASH_SIZE and img == bytes(exp), "len=%d" % len(img))


def test_protect_first_last():
    a = Asm()
    emit_erase_sector(a, FLASH_BASE)                       # 首扇区保护
    emit_read_to_out(a, "b", FLASH_BASE, 0)
    emit_program_word(a, FLASH_BASE + FLASH_SIZE - 0x1000, 0x0000)  # 尾扇区保护
    emit_read_to_out(a, "b", FLASH_BASE + FLASH_SIZE - 0x1000, 4)
    emit_erase_sector(a, FLASH_BASE + 0x1000)              # 中间扇区可擦
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 8)
    emit_marker_and_spin(a)
    res = run_prog("protect1", a.link(), dict(D300_FLASH_PROTECT="1"))
    out = res["out"]
    fw = FW_BYTES
    img = res.get("img", b"")
    exp = bytearray(fw)
    exp[0x1000:0x2000] = b"\xFF" * 0x1000
    check("C6. D300_FLASH_PROTECT=1 保护首扇区擦除/尾扇区编程，中扇区擦除生效",
          res.get("marker") == MARK_VAL
          and u32(out, 0) == fw[0] and u32(out, 4) == fw[FLASH_SIZE - 0x1000]
          and u32(out, 8) == 0xFF
          and len(img) == FLASH_SIZE and img == bytes(exp),
          "first=%#x last=%#x mid=%#x" % (u32(out, 0), u32(out, 4), u32(out, 8)))


def test_timing():
    a = Asm()
    # 阶段 1：擦除扇区 0x1000（busy 50ms）
    emit_erase_sector(a, FLASH_BASE + 0x1000)
    emit_read_to_out(a, "b", FLASH_BASE, 0)             # busy 时 base=0
    emit_poll_nonzero(a, FLASH_BASE + 0x1000, 4, 8)     # 轮询直到 0xFF
    emit_read_to_out(a, "b", FLASH_BASE, 12)            # 完成后 base 恢复
    # 阶段 2：编程半字 0xAA55（busy 50ms）
    emit_program_word(a, FLASH_BASE + 0x1000, 0xAA55)
    emit_read_to_out(a, "b", FLASH_BASE, 16)            # busy 时 base=0
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 20)   # busy 时目标=0
    emit_poll_nonzero(a, FLASH_BASE + 0x1000, 24, 28)   # 最终 0xAA
    emit_read_to_out(a, "b", FLASH_BASE, 32)            # 完成后 base 恢复
    emit_marker_and_spin(a)

    res = run_prog("timing", a.link(),
                   dict(D300_FLASH_TIMING="1",
                        D300_FLASH_ERASE_US="50000",
                        D300_FLASH_PROG_US="50000"),
                   wait=0.8)
    out = res["out"]
    fw = FW_BYTES
    check("D1. 忙时序跳板完成（虚拟定时器到期，客户机轮询未死锁）",
          res.get("marker") == MARK_VAL, "marker=%#x" % res.get("marker", 0))
    check("D2. 擦除 busy 期间读 base=0x00，完成后 base 恢复固件首字节",
          u32(out, 0) == 0x00 and u32(out, 12) == fw[0],
          "busy=%#x done=%#x expect=%#x" % (u32(out, 0), u32(out, 12), fw[0]))
    check("D3. 擦除轮询次数>0 且最终读到 0xFF",
          u32(out, 4) > 0 and u32(out, 8) == 0xFF,
          "polls=%d final=%#x" % (u32(out, 4), u32(out, 8)))
    check("D4. 编程 busy 期间读 base=0、目标字节=0；完成后 base 恢复",
          u32(out, 16) == 0x00 and u32(out, 20) == 0x00 and u32(out, 32) == fw[0],
          "base=%#x target=%#x donebase=%#x" % (u32(out, 16), u32(out, 20), u32(out, 32)))
    check("D5. 编程轮询次数>0 且最终读到 0xAA（0xAA55 高字节）",
          u32(out, 24) > 0 and u32(out, 28) == 0xAA,
          "polls=%d final=%#x" % (u32(out, 24), u32(out, 28)))
    exp = bytearray(fw)
    exp[0x1000:0x2000] = b"\xFF" * 0x1000
    exp[0x1000:0x1002] = bytes([0xAA, 0x55])
    img = res.get("img", b"")
    check("D6. 忙时序下最终镜像持久化正确（扇区 FF + 前两字节 AA55）",
          len(img) == FLASH_SIZE and img == bytes(exp), "len=%d" % len(img))


def test_timing_dq6():
    a = Asm()
    emit_erase_sector(a, FLASH_BASE + 0x1000)
    emit_read_to_out(a, "b", FLASH_BASE, 0)             # 忙时 base 读 #1
    emit_read_to_out(a, "b", FLASH_BASE, 4)             # 忙时 base 读 #2
    emit_store8(a, FLASH_BASE + 0x1000, 0x00)           # 忙时写：忽略+警告
    emit_poll_nonzero(a, FLASH_BASE + 0x1000, 8, 12)    # 轮询到擦除完成 0xFF
    emit_read_to_out(a, "b", FLASH_BASE, 16)            # 完成后 base 恢复
    emit_marker_and_spin(a)

    res = run_prog("dq6", a.link(),
                   dict(D300_FLASH_TIMING="1",
                        D300_FLASH_DQ6="1",
                        D300_FLASH_ERASE_US="50000",
                        D300_FLASH_PROG_US="0"),
                   wait=0.8)
    out = res["out"]
    fw = FW_BYTES
    v0, v1 = u32(out, 0), u32(out, 4)
    txt = res.get("txt", "")
    polls = re.findall(r"busy done.*polls=(\d+)", txt)
    check("E1. DQ6 忙时 base 连续两读：DQ7=0 且 bit6 翻转（0x00/0x40 交替）",
          res.get("marker") == MARK_VAL
          and (v0 & 0x80) == 0 and (v1 & 0x80) == 0
          and (v0 & 0x40) != (v1 & 0x40)
          and v0 in (0x00, 0x40) and v1 in (0x00, 0x40),
          "r1=%#x r2=%#x" % (v0, v1))
    check("E2. DQ6 忙时轮询完成后扇区=0xFF 且 base 恢复真实内容",
          u32(out, 8) > 0 and u32(out, 12) == 0xFF and u32(out, 16) == fw[0],
          "polls=%d final=%#x base=%#x expect=%#x"
          % (u32(out, 8), u32(out, 12), u32(out, 16), fw[0]))
    check("E3. 日志含 busy done polls>0 与 WARNING store while busy",
          bool(polls) and int(polls[-1]) > 0
          and "WARNING store while busy" in txt,
          "polls=%s warns=%d"
          % (polls[-1] if polls else 0,
             txt.count("WARNING store while busy")))


def main():
    global FW, FW_BYTES
    if not os.path.isfile(QEMU):
        print("缺少 QEMU: %s" % QEMU)
        return 2
    FW = None
    for cand in FW_CANDIDATES:
        if cand and os.path.isfile(cand):
            FW = cand
            break
    if FW is None:
        print("缺少固件镜像（尝试过: %s）" % ", ".join(FW_CANDIDATES))
        return 2
    FW_BYTES = open(FW, "rb").read()
    if len(FW_BYTES) != FLASH_SIZE:
        print("固件大小不是 7MB: %s (%d)" % (FW, len(FW_BYTES)))
        return 2
    os.makedirs(WORK, exist_ok=True)
    print("固件: %s  QEMU: %s" % (FW, QEMU), flush=True)

    try:
        test_basic()
        test_chip()
        test_protect_range()
        test_protect_first_last()
        test_timing()
        test_timing_dq6()
    except Exception as e:
        check("执行异常: %s" % e, False)

    total = len(PASSED) + len(FAILED)
    if FAILED:
        print("\nFAIL：%d 项中 %d 项失败，%d 项 PASS" %
              (total, len(FAILED), len(PASSED)), flush=True)
        for name, detail in FAILED:
            print("  - %s%s" % (name, ("  " + detail) if detail else ""), flush=True)
        return 1
    print("\nPASS：D300 flash 命令模型全部成立（%d 项 PASS）" % len(PASSED),
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
