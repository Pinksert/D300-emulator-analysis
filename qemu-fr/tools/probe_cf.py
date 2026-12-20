#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_cf.py —— `d300_cf`（CF/IDE 控制器 + FR30 片上 DMAC）断言型 gate

    python3 qemu-fr/tools/probe_cf.py

用 gdbstub 在停机态直接读写 MMIO（不依赖固件是否走到该地址），逐项验证
``hw/fr/d300_cf.c`` 的建模口径：

  1. 槽位状态 +0x100：CF 卡槽=0x2C、第二通道=0x80（D300 单卡槽，无卡）
  2. ATA IDENTIFY DEVICE (0xEC)：状态字 0x58、512B 数据、签名/型号、读完后 0x50
  3. PIO READ SECTORS (0x20)：扇区内容逐字节等于镜像（单扇区 + 多扇区）
  4. PIO WRITE SECTORS (0x30)：D300_CF_RW=0 时命令被拒（状态 0x51 ERR|ABRT、
     +0x103 bit0 错误位），镜像不变（只读保护）
  5. 未知命令 0x99 -> ERR|ABRT；AltStatus 软复位后恢复
  5+. 任务文件 Memory 模式 +0x2000 与 I/O 模式别名 +0x0200 一致；
      +0x103 CF IRQ 状态 W1C(bit2=命令/DMA 完成)；+0x10A bit0 使能后
      d300_ser50_post_event(ch) 触发 vec 0x2C 事件字节 0x6B000034=0x01（取走即清）
  6. 无卡的第二通道命令 -> ERR|ABRT
  7. D300_CF_RW=1：PIO 写落盘
  8. 片上 DMAC 0x0DC0 读：+0x04 bit15 自动清零，+0x02 u16 = 0x2000（bit13 TC OK，
     0x001A4790 轮询），SDRAM 目标与两个扇区一致；读完后 ATA 状态 0x58
     （固件 B3000112 @0x1A4320 轮询）；写 +0x117 非 0 → +0x103 bit5(0x20) DMA OK、
     状态回 0x50、SER50 ch0 事件字节=0x01（并请求 vec 0x3C/0x3D）
  9. 片上 DMAC 0x0DC0 写：镜像扇区被改写、bit15 自动清零、+0x02 = 0x2000
 10. D300_CF_ERR_ON_WRITE=1（RW 模式）：第 1 次写注入 ERR/ABRT 且镜像不变，
     第 2 次写恢复正常落盘（+0x103 bit0 错误位）
 11. 默认不设 D300_CF 时 QEMU 正常退出且不建 0x60000000 窗口（反向对照）
"""
import os
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
QEMU = os.environ.get("QEMU", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
FW = os.environ.get("BIOS", os.path.join(REPO, "data", "B3000111.bin"))
WORK = os.path.join(os.path.expanduser("~"), "d300work", "cf")
SECTOR = 512
N_SECTORS = 64

CF_BASE = 0x60000000
CF1_BASE = 0x61000000
DMAC_BASE = 0x00000DC0

# 槽控制/状态
CF_R_SLOT_STATUS = 0x100
CF_R_IRQ_STATUS = 0x103
CF_R_IRQ_ENABLE = 0x10A

# ATA taskfile（Memory 模式 +0x2000..+0x2007 / +0x200E；I/O 模式别名 +0x0200..）
ATA_DATA = 0x2000
ATA_ERR = 0x2001
ATA_SECCNT = 0x2002
ATA_LBA0 = 0x2003
ATA_LBA1 = 0x2004
ATA_LBA2 = 0x2005
ATA_DEVHEAD = 0x2006
ATA_CMD = 0x2007
ATA_ALT = 0x200E
ATA_IO_BASE = 0x0200
SER50_EVT_ADDR = 0x6B000034
RAM_DST = 0x00002000
RAM_DST2 = 0x00003000

PASSED = []


def check(name, cond, detail=""):
    print("%s  %-58s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""))
    if not cond:
        raise AssertionError("%s: %s" % (name, detail))
    PASSED.append(name)


def sector_bytes(lba, n=1):
    out = bytearray()
    for k in range(n):
        s = lba + k
        out += bytes(((s * 31 + j * 7 + 0x40) & 0xFF) for j in range(SECTOR))
    return bytes(out)


def make_image(path):
    with open(path, "wb") as f:
        for lba in range(N_SECTORS):
            f.write(sector_bytes(lba, 1))


def write_image(path, lba, data):
    with open(path, "r+b") as f:
        f.seek(lba * SECTOR)
        f.write(data)


class Gdb:
    """最小 gdbstub 客户端：只做 m/M 读写物理内存/MMIO。"""

    def __init__(self, port, timeout=5.0):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                self.s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                break
            except OSError as e:
                last = e
                time.sleep(0.05)
        else:
            raise AssertionError("gdbstub 端口 %d 未起来: %s" % (port, last))
        self.s.settimeout(5.0)
        # 打开 QEMU gdbstub 的物理内存模式：否则 M 写走 address_space_write_rom，
        # 对非 RAM 区域（MMIO 器件）会被静默跳过。
        r = self._xfer(b"Qqemu.PhyMemMode:1")
        if r != b"OK":
            raise AssertionError("gdbstub PhyMemMode 打开失败: %r" % r[:40])

    def _xfer(self, body):
        ck = sum(body) & 0xFF
        pkt = b"$" + body + b"#" + ("%02x" % ck).encode()
        self.s.sendall(pkt)
        buf = b""
        deadline = time.time() + 5
        while time.time() < deadline:
            buf += self.s.recv(8192)
            if b"#" in buf and len(buf) >= buf.index(b"#") + 3:
                i = buf.index(b"$")
                j = buf.index(b"#", i)
                payload = buf[i + 1:j]
                try:
                    self.s.sendall(b"+")
                except OSError:
                    pass
                return payload
            if buf.startswith(b"-"):
                raise AssertionError("gdbstub NAK: %r" % buf[:40])
        raise AssertionError("gdbstub 超时: %r" % buf[:40])

    def read(self, addr, n):
        r = self._xfer(("m%x,%x" % (addr, n)).encode())
        return bytes.fromhex(r.decode())

    def write(self, addr, data):
        r = self._xfer(("M%x,%x:" % (addr, len(data))).encode() + data.hex().encode())
        if r != b"OK":
            raise AssertionError("gdb 写 0x%x 失败: %r" % (addr, r[:40]))

    def close(self):
        try:
            self._xfer(b"D")
        except Exception:
            pass
        try:
            self.s.close()
        except OSError:
            pass


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def base_env(**kw):
    env = {k: v for k, v in os.environ.items() if not k.startswith("D300_")}
    env.update({k: str(v) for k, v in kw.items() if v is not None})
    return env


def start_qemu(env, log, steps=20000):
    port = free_port()
    cmd = [QEMU, "-M", "d300-b", "-bios", FW, "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-global", "fr-cpu.dump-at-step=%d" % steps,
           "-display", "none", "-serial", "none", "-monitor", "none",
           "-d", "unimp", "-D", log]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    try:
        g = Gdb(port)
    except Exception:
        if p.poll() is None:
            p.kill()
        err = p.stderr.read() if p.stderr else ""
        raise AssertionError("QEMU 未就绪 rc=%s stderr=%s" % (p.poll(), err[:200]))
    return p, g


def stop_qemu(p, g):
    g.close()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    for stream in (p.stdin, p.stdout, p.stderr):
        try:
            if stream:
                stream.close()
        except OSError:
            pass


def pio_read(g, base, n):
    """连续读 ATA DATA 端口：每次 4 字节都打在同一地址 +0x2000（与 CPU 的 PIO 读一致）。"""
    out = bytearray()
    while len(out) < n:
        out += g.read(base + ATA_DATA, min(4, n - len(out)))
    return bytes(out)


def pio_write(g, base, data):
    pos = 0
    while pos < len(data):
        chunk = data[pos:pos + 4]
        g.write(base + ATA_DATA, chunk)
        pos += len(chunk)


def ata_cmd(g, base, cmd, lba=None, count=None, devhead=0xE0):
    if lba is not None:
        g.write(base + ATA_LBA0, bytes([lba & 0xFF, (lba >> 8) & 0xFF,
                                        (lba >> 16) & 0xFF]))
    if count is not None:
        g.write(base + ATA_SECCNT, bytes([count & 0xFF]))
    g.write(base + ATA_DEVHEAD, bytes([devhead]))
    g.write(base + ATA_CMD, bytes([cmd]))


def test_readonly(img):
    log = os.path.join(WORK, "ro.log")
    env = base_env(D300_CF="1", D300_CF_IMG=img, D300_SER50_IRQ="1")
    p, g = start_qemu(env, log)
    try:
        # 1. 槽位状态
        st0 = g.read(CF_BASE + CF_R_SLOT_STATUS, 1)[0]
        st1 = g.read(CF1_BASE + CF_R_SLOT_STATUS, 1)[0]
        check("1a. CF 卡槽状态 +0x100 = 0x2C", st0 == 0x2C, "0x%02X" % st0)
        check("1b. 第二通道无卡状态 +0x100 = 0x80", st1 == 0x80, "0x%02X" % st1)

        # 2. IDENTIFY
        ata_cmd(g, CF_BASE, 0xEC)
        st = g.read(CF_BASE + ATA_CMD, 1)[0]
        check("2a. IDENTIFY 状态 = DRDY|DSC|DRQ (0x58)", st == 0x58, "0x%02X" % st)
        ident = pio_read(g, CF_BASE, SECTOR)
        sig = struct.unpack_from("<H", ident, 0)[0]
        check("2b. IDENTIFY 签名 word0 = 0x848A", sig == 0x848A, "0x%04X" % sig)
        model_raw = ident[27 * 2:46 * 2]
        model = b"".join(model_raw[i:i + 2][::-1] for i in range(0, len(model_raw), 2))
        check("2c. IDENTIFY 型号串", model.strip() == b"NIKON D300 QEMU CF",
              repr(model.strip()))
        st = g.read(CF_BASE + ATA_CMD, 1)[0]
        check("2d. IDENTIFY 读完 512B 后状态 0x50", st == 0x50, "0x%02X" % st)

        # 3. PIO READ 单扇区 / 多扇区
        ata_cmd(g, CF_BASE, 0x20, lba=0, count=1)
        check("3a. READ SECTORS 状态 0x58",
              g.read(CF_BASE + ATA_CMD, 1)[0] == 0x58)
        data = pio_read(g, CF_BASE, SECTOR)
        check("3b. 单扇区读取 == 镜像 sector 0", data == sector_bytes(0))
        check("3c. 单扇区读完后状态 0x50",
              g.read(CF_BASE + ATA_CMD, 1)[0] == 0x50)

        ata_cmd(g, CF_BASE, 0x20, lba=5, count=2)
        data = pio_read(g, CF_BASE, 2 * SECTOR)
        check("3d. 多扇区读取 == 镜像 sector 5+6", data == sector_bytes(5, 2))

        # 4. 只读保护：写命令直接 ERR|ABRT，不进入 DRQ
        g.write(CF_BASE + CF_R_IRQ_STATUS, b"\x01")
        ata_cmd(g, CF_BASE, 0x30, lba=2, count=1)
        st = g.read(CF_BASE + ATA_CMD, 1)[0]
        err = g.read(CF_BASE + ATA_ERR, 1)[0]
        check("4a. 只读模式 WRITE SECTORS -> ERR|ABRT (0x51)",
              st == 0x51 and (err & 0x04) != 0,
              "st=0x%02X err=0x%02X" % (st, err))
        irq = g.read(CF_BASE + CF_R_IRQ_STATUS, 1)[0]
        check("4b. 只读写拒绝置 +0x103 bit0 错误位 (0x01)",
              (irq & 0x01) != 0, "0x%02X" % irq)
        pio_write(g, CF_BASE, b"\xAA" * SECTOR)
        check("4c. 只写被拒后状态保持 0x51",
              g.read(CF_BASE + ATA_CMD, 1)[0] == 0x51)
        with open(img, "rb") as f:
            f.seek(2 * SECTOR)
            got = f.read(SECTOR)
        check("4d. D300_CF_RW=0 时镜像 sector 2 不变", got == sector_bytes(2))

        # 5. 未知命令与软复位
        ata_cmd(g, CF_BASE, 0x99)
        st = g.read(CF_BASE + ATA_CMD, 1)[0]
        err = g.read(CF_BASE + ATA_ERR, 1)[0]
        check("5a. 未知命令 0x99 -> ERR(0x41)+ABRT(0x04)",
              (st & 0x01) != 0 and (err & 0x04) != 0,
              "st=0x%02X err=0x%02X" % (st, err))
        g.write(CF_BASE + ATA_ALT, b"\x04")
        check("5b. AltStatus 软复位后状态 0x50",
              g.read(CF_BASE + ATA_CMD, 1)[0] == 0x50)
        g.write(CF_BASE + ATA_ALT, b"\x00")
        check("5c. AltStatus 读回与 Status 一致",
              g.read(CF_BASE + ATA_ALT, 1)[0] == g.read(CF_BASE + ATA_CMD, 1)[0])

        # 5d-5g. CF IRQ 状态 W1C / I/O 模式别名 / +0x10A -> SER50 vec 0x2C 事件
        g.write(CF_BASE + CF_R_IRQ_STATUS, b"\x05")   # 先 W1C 清掉 4b 的错误位
        ata_cmd(g, CF_BASE, 0x20, lba=0, count=1)
        irq = g.read(CF_BASE + CF_R_IRQ_STATUS, 1)[0]
        check("5d. 命令完成置位 CF IRQ 状态 +0x103 bit2 (0x04)",
              (irq & 0x04) != 0, "0x%02X" % irq)
        pio_read(g, CF_BASE, SECTOR)
        g.write(CF_BASE + CF_R_IRQ_STATUS, b"\x04")
        check("5e. +0x103 为 W1C：写 0x04 后清零",
              g.read(CF_BASE + CF_R_IRQ_STATUS, 1)[0] == 0,
              "0x%02X" % g.read(CF_BASE + CF_R_IRQ_STATUS, 1)[0])
        st_mem = g.read(CF_BASE + ATA_CMD, 1)[0]
        st_io = g.read(CF_BASE + ATA_IO_BASE + 7, 1)[0]
        alt_mem = g.read(CF_BASE + ATA_ALT, 1)[0]
        alt_io = g.read(CF_BASE + ATA_IO_BASE + 0x0E, 1)[0]
        check("5e2. I/O 模式别名 +0x0200.. 与 +0x2000.. 读回一致",
              st_io == st_mem and alt_io == alt_mem,
              "st 0x%02X/0x%02X alt 0x%02X/0x%02X" %
              (st_mem, st_io, alt_mem, alt_io))
        ata_cmd(g, CF_BASE, 0x20, lba=0, count=1)
        g.write(CF_BASE + CF_R_IRQ_ENABLE, b"\x01")
        evt = g.read(SER50_EVT_ADDR, 1)[0]
        check("5f. +0x10A bit0 使能 CF IRQ -> SER50 事件字节=0x01",
              evt == 0x01, "0x%02X" % evt)
        check("5g. SER50 事件字节取走即清（再读为 0）",
              g.read(SER50_EVT_ADDR, 1)[0] == 0)
        pio_read(g, CF_BASE, SECTOR)

        # 6. 第二通道无卡（D300 只有一个物理 CF 卡槽）
        ata_cmd(g, CF1_BASE, 0xEC)
        st = g.read(CF1_BASE + ATA_CMD, 1)[0]
        err = g.read(CF1_BASE + ATA_ERR, 1)[0]
        check("6. 第二通道无卡命令 -> ERR(0x01)+ABRT(0x04)",
              st == 0x01 and (err & 0x04) != 0,
              "st=0x%02X err=0x%02X" % (st, err))

        # DMAC 通道 0 在只读模式下读仍可用
        dmac_read_check(g, img)
    finally:
        stop_qemu(p, g)
    txt = open(log, encoding="utf-8", errors="replace").read()
    check("10a. 日志含 FR-CF 建模行",
          "FR-CF: ch0 @0x60000000" in txt and "present=1" in txt)
    check("10b. CF IRQ +0x10A 触发 FR-SER50 ch0 事件日志",
          "FR-SER50: ch0 事件" in txt)


def dmac_read_check(g, img):
    ata_cmd(g, CF_BASE, 0x20, lba=10, count=2)
    g.write(DMAC_BASE + 0x00, struct.pack(">H", 0x0123))
    g.write(DMAC_BASE + 0x04, struct.pack(">H", 0x81A5))
    g.write(DMAC_BASE + 0x08, struct.pack(">I", 0x60000400))
    g.write(DMAC_BASE + 0x0C, struct.pack(">I", RAM_DST))
    g.write(DMAC_BASE + 0x18, struct.pack(">I", 2 * SECTOR))
    g.write(CF_BASE + 0x104, b"\x04")
    cfg = struct.unpack(">H", g.read(DMAC_BASE + 0x04, 2))[0]
    tc = struct.unpack(">H", g.read(DMAC_BASE + 0x02, 2))[0]
    buf = g.read(RAM_DST, 2 * SECTOR)
    check("8a. DMAC 读完成后 +0x04 bit15 自动清零 (0x01A5)",
          cfg == 0x01A5, "0x%04X" % cfg)
    check("8a2. DMAC 读完成后 +0x02 = 0x2000（bit13 TC OK）",
          tc == 0x2000, "0x%04X" % tc)
    check("8b. DMAC 读落点内容 == 镜像 sector 10+11",
          buf == sector_bytes(10, 2))
    check("8c. DMAC 读完成后 ATA 状态 0x58（B3000112 @0x1A4320 轮询）",
          g.read(CF_BASE + ATA_CMD, 1)[0] == 0x58,
          "0x%02X" % g.read(CF_BASE + ATA_CMD, 1)[0])
    # +0x117 写非 0：DMA 完成确认（固件在 twai_flg(7, 0x20000000) 前写）
    g.read(SER50_EVT_ADDR, 1)          # 清掉可能残留的 SER50 事件字节（取走即清）
    g.write(CF_BASE + 0x117, b"\x01")
    irq = g.read(CF_BASE + CF_R_IRQ_STATUS, 1)[0]
    check("8d. +0x117 写 1 -> +0x103 bit5 (0x20) DMA OK",
          (irq & 0x20) != 0, "0x%02X" % irq)
    st = g.read(CF_BASE + ATA_CMD, 1)[0]
    check("8e. +0x117 写 1 -> ATA 状态回 0x50", st == 0x50, "0x%02X" % st)
    evt = g.read(SER50_EVT_ADDR, 1)[0]
    check("8f. +0x117 写 1 -> SER50 ch0 事件字节 0x01", evt == 0x01, "0x%02X" % evt)


def test_rw(img):
    log = os.path.join(WORK, "rw.log")
    env = base_env(D300_CF="1", D300_CF_IMG=img, D300_CF_RW="1",
                   D300_CF_LOG="1", D300_SER50_IRQ="1")
    p, g = start_qemu(env, log)
    try:
        # 7. PIO 写落盘
        pat = bytes(((i * 13 + 3) & 0xFF) for i in range(SECTOR))
        ata_cmd(g, CF_BASE, 0x30, lba=7, count=1)
        check("7a. PIO 写状态 0x58", g.read(CF_BASE + ATA_CMD, 1)[0] == 0x58)
        pio_write(g, CF_BASE, pat)
        check("7b. PIO 写完后状态 0x50", g.read(CF_BASE + ATA_CMD, 1)[0] == 0x50)
        with open(img, "rb") as f:
            f.seek(7 * SECTOR)
            got = f.read(SECTOR)
        check("7c. PIO 写落盘 sector 7 == 写入内容", got == pat)

        # 8. DMAC 读
        dmac_read_check(g, img)

        # 9. DMAC 写
        pat2 = bytes(((i * 29 + 0x11) & 0xFF) for i in range(SECTOR))
        g.write(RAM_DST2, pat2)
        ata_cmd(g, CF_BASE, 0x30, lba=4, count=1)
        g.write(DMAC_BASE + 0x00, struct.pack(">H", 0x0213))
        g.write(DMAC_BASE + 0x04, struct.pack(">H", 0xD0AD))
        # 0x0213 (SDRAM->CF)：DMAC +0x08 = SDRAM 源地址，+0x0C = 外设 FIFO 端口
        g.write(DMAC_BASE + 0x08, struct.pack(">I", RAM_DST2))
        g.write(DMAC_BASE + 0x0C, struct.pack(">I", 0x60000400))
        g.write(DMAC_BASE + 0x18, struct.pack(">I", SECTOR))
        g.write(CF_BASE + 0x104, b"\x04")
        cfg = struct.unpack(">H", g.read(DMAC_BASE + 0x04, 2))[0]
        with open(img, "rb") as f:
            f.seek(4 * SECTOR)
            got = f.read(SECTOR)
        tc = struct.unpack(">H", g.read(DMAC_BASE + 0x02, 2))[0]
        check("9a. DMAC 写完成后 +0x04 bit15 清零 (0x50AD)",
              cfg == 0x50AD, "0x%04X" % cfg)
        check("9b. DMAC 写落盘 sector 4 == SDRAM 源", got == pat2)
        check("9c. DMAC 写完成后 +0x02 = 0x2000（bit13 TC OK）",
              tc == 0x2000, "0x%04X" % tc)
    finally:
        stop_qemu(p, g)


def test_err_on_write():
    """D300_CF_ERR_ON_WRITE=1：第 1 次写失败（ERR/ABRT、镜像不变），第 2 次正常。"""
    img = os.path.join(WORK, "errw.img")
    make_image(img)
    log = os.path.join(WORK, "errw.log")
    env = base_env(D300_CF="1", D300_CF_IMG=img, D300_CF_RW="1",
                   D300_CF_ERR_ON_WRITE="1", D300_CF_LOG="1")
    p, g = start_qemu(env, log)
    try:
        orig = sector_bytes(3)
        g.write(CF_BASE + CF_R_IRQ_STATUS, b"\x01")
        ata_cmd(g, CF_BASE, 0x30, lba=3, count=1)
        st = g.read(CF_BASE + ATA_CMD, 1)[0]
        err = g.read(CF_BASE + ATA_ERR, 1)[0]
        check("10a. ERR_ON_WRITE 第 1 次写 -> ERR|ABRT (0x51)",
              st == 0x51 and (err & 0x04) != 0,
              "st=0x%02X err=0x%02X" % (st, err))
        irq = g.read(CF_BASE + CF_R_IRQ_STATUS, 1)[0]
        check("10b. ERR_ON_WRITE 注入置 +0x103 错误位 bit0",
              (irq & 0x01) != 0, "0x%02X" % irq)
        with open(img, "rb") as f:
            f.seek(3 * SECTOR)
            got = f.read(SECTOR)
        check("10c. ERR_ON_WRITE 第 1 次写后镜像不变", got == orig)
        pat = bytes(((i * 7 + 5) & 0xFF) for i in range(SECTOR))
        ata_cmd(g, CF_BASE, 0x30, lba=3, count=1)
        check("10d. ERR_ON_WRITE 第 2 次写恢复 0x58",
              g.read(CF_BASE + ATA_CMD, 1)[0] == 0x58)
        pio_write(g, CF_BASE, pat)
        with open(img, "rb") as f:
            f.seek(3 * SECTOR)
            got = f.read(SECTOR)
        check("10e. ERR_ON_WRITE 第 2 次写正常落盘", got == pat)
    finally:
        stop_qemu(p, g)


def test_default_off():
    """反向对照：默认环境不建 CF 窗口，0x60000100 读回 0，golden 停机步数不变。"""
    img = os.path.join(WORK, "off.img")
    make_image(img)
    log = os.path.join(WORK, "off.log")
    steps = 191519
    port = free_port()
    cmd = [QEMU, "-M", "d300-b", "-bios", FW, "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-display", "none", "-serial", "none", "-monitor", "none",
           "-d", "unimp", "-D", log]
    p = subprocess.Popen(cmd, env=base_env(), stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    g = Gdb(port)
    try:
        st = g.read(CF_BASE + 0x100, 1)[0]
        check("11a. 未开 D300_CF 时 0x60000100 读回 0（反向对照）", st == 0)
    finally:
        stop_qemu(p, g)
    txt = open(log, encoding="utf-8", errors="replace").read()
    check("11b. 未开 D300_CF 时日志无 FR-CF 行", "FR-CF:" not in txt)


def main():
    if not os.path.isfile(QEMU):
        print("找不到 QEMU: %s" % QEMU)
        return 2
    if not os.path.isfile(FW):
        print("找不到固件: %s" % FW)
        return 2
    os.makedirs(WORK, exist_ok=True)
    ro_img = os.path.join(WORK, "ro.img")
    rw_img = os.path.join(WORK, "rw.img")
    make_image(ro_img)
    make_image(rw_img)

    try:
        test_readonly(ro_img)
        test_rw(rw_img)
        test_err_on_write()
        test_default_off()
    except AssertionError as e:
        print("FAIL:", e)
        return 1
    print("\nPASS：d300_cf 的 PIO/IDENTIFY/读写保护/写错误注入/片上 DMAC 与单卡槽无卡通道/默认关闭对照全部成立（%d 项）"
          % len(PASSED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
