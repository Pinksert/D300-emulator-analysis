#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_flash_model.py —— D300 8MB flash 命令模型独立探针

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
  G. CFI Query 0x98（解锁 AA 55 98）：偏移 0x10 起 "QRY"、SST39VF6401B
     Table 7/8/9 尺寸/擦除区布局/接口/时序值、模型设备 ID 镜像；字节/半字/
     字读取；CFI 内写被忽略；0xF0 与 0x90/0x70 退出恢复原数据；未解锁 0x98
     被忽略且计数；不污染镜像。
  H. DQ5/Erase-Error/Program-Error（模型扩展）：注入擦除/编程失败后 0x70
     状态读与失败后 base 读返回 DQ7=1/DQ6=0/DQ5=1 (0xA0)；0x50（状态模式、
     单周期、AA 55 50）、0xF0、新擦除/编程命令、system_reset 清错；失败与
     清错不污染 shadow/镜像；D300_FLASH_DQ6=1 语义保持。
  I. 8MB 整颗芯片（低 7MB 固件区 0x40000..0x740000 + 上 1MB 记录区
     0x740000..0x840000）：上区扇区擦除/半字编程/字节编程、芯片末尾扇区
     (0x83F000) 擦写、上区读 base 返回 DQ7 就绪、持久化镜像上区落盘且低
     7MB 不变。
  J. 旧版 7MB D300_FLASH_IMG 自动迁移为 8MB：低 7MB 保留、上 1MB 补 0xFF，
     日志含迁移提示。
  K. DQ2 Toggle Bit II（D300_FLASH_DQ2=1）：擦除忙时 base 状态读连续翻转
     DQ2（0x00/0x04），编程忙时不翻转；与 DQ6 同时开启时擦除两位独立翻转
     （0x00/0x44），编程只翻 DQ6（0x00/0x40）；完成后数据/镜像正确。
  L. DQ3 Sector Erase Timer（D300_FLASH_DQ3=1 + D300_FLASH_DQ3_US=50000）：
     扇区擦除后计时窗口内 DQ3=0（DQ7=0），超时后 base 状态读得 DQ3=1
     （0x08），随后目标擦除完成=0xFF、base 恢复、镜像正确。
  M. 坏块/失效区间（D300_FLASH_BAD_BLOCKS=0x1000:0x1000,0x3000:0x1000）：
     坏区擦除/编程失败锁存 DQ5（base=0xA0）且数据/镜像不变；好扇区正常；
     整片擦除遇坏区整体失败且不污染镜像；统计计数与坏区日志正确。
  N. 擦写物理时延：D300_FLASH_TIMING_PROFILE=datasheet 采用手册典型值
     （4K=18ms/64K=18ms/整片=40ms/字编程=7us）并记录忙时序明细与
     busy start；D300_FLASH_BLOCK64K=1 下 0x50 按 64KB 对齐擦除，
     SECTOR_ERASE_US/BLOCK_ERASE_US 分项生效且块边界不被误擦；新开关为
     0 或缺少 TIMING 时保持原忙读 0/同步行为（负对照）。
  O. Spansion 器件 profile（D300_FLASH_PROFILE=spansion_gl064a，默认关）：
     对齐 S29GL064A90BFIR3（R3 top boot）数据手册：读 ID 0001/227E/
     2210/2201（32 位 base=0x0001227E，固件 0x00BF0000 判断为假）、
     F0 恢复被覆盖的 ID 字节、SST 地址 0x4AAAA/0x45554 别名解锁接受；
     单周期 0x98@0xAA CFI 表数值（含 R3 8×8KB + 127×64KB 布局与厂商
     扩展表）、0x90/0x70 不再退出 CFI、autoselect 中可进 CFI、三周期
     AA55 98 被拒绝并计数；0x30 擦除低区 64KB 与顶部 8KB boot 扇区边界、
     字编程/NOR AND、SST 地址别名擦除、SST 扩展 0xB0/0x50/0x60 被拒绝、
     真实 0x10 整片擦除；TIMING_PROFILE=spansion 与器件 profile 自动选用、
     显式 datasheet 覆盖、SECTOR_ERASE_US 覆盖并限时完成；默认不开
     profile 时仍为 SST ID 0x00BF234A/旧 CFI 表/单周期 0x98 被忽略。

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
FW_SIZE = 0x700000            # 低 7MB 固件区（固件文件大小）
FLASH_SIZE = 0x800000         # 整颗芯片 8MB（含上 1MB 记录区 0x740000..0x840000）
UNLOCK1 = FLASH_BASE + 0xAAAA
UNLOCK2 = FLASH_BASE + 0x5554
SP_UNLOCK1 = FLASH_BASE + 0x0AAA
SP_UNLOCK2 = FLASH_BASE + 0x0554
SP_CFI_ADDR = FLASH_BASE + 0x00AA
FW_IMG = b""                  # 8MB 初始镜像（固件 7MB + 记录区 1MB 0xFF）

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


def emit_sp_unlock(a, u1=SP_UNLOCK1, u2=SP_UNLOCK2):
    """Spansion x16 命令（字写）：AA@word 0x555, 55@word 0x2AA。"""
    emit_store16(a, u1, 0x00AA)
    emit_store16(a, u2, 0x0055)


def emit_sp_cmd(a, val, u1=SP_UNLOCK1):
    emit_store16(a, u1, val)


def emit_sp_erase_sector(a, sector_addr, u1=SP_UNLOCK1, u2=SP_UNLOCK2):
    emit_sp_unlock(a, u1, u2)
    emit_sp_cmd(a, 0x80, u1)
    emit_sp_unlock(a, u1, u2)
    emit_store16(a, sector_addr, 0x30)


def emit_sp_program_word(a, addr, val, u1=SP_UNLOCK1, u2=SP_UNLOCK2):
    emit_sp_unlock(a, u1, u2)
    emit_sp_cmd(a, 0xA0, u1)
    emit_store16(a, addr, val)


def emit_sp_chip_erase(a):
    emit_sp_unlock(a)
    emit_sp_cmd(a, 0x80)
    emit_sp_unlock(a)
    emit_sp_cmd(a, 0x10)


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


def run_prog(name, code, env_extra, wait=0.25, do_reset=False, pre_img=None):
    """启动一次独立 QEMU，写入跳板并运行到自旋，返回结果/镜像/日志。"""
    os.makedirs(WORK, exist_ok=True)
    img = os.path.join(WORK, "probe_flash_%d_%s.img" % (PID, name))
    log = os.path.join(WORK, "probe_flash_%d_%s.log" % (PID, name))
    sock = "/tmp/d300_flash_%d_%s.sock" % (PID, name)
    for p in (log, sock):
        try:
            os.remove(p)
        except OSError:
            pass
    if pre_img is None:
        try:
            os.remove(img)
        except OSError:
            pass
    else:
        with open(img, "wb") as f:
            f.write(pre_img)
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
    exp = bytearray(FW_IMG)
    exp[0x1000:0x2000] = b"\xFF" * 0x1000
    exp[0x1000:0x1004] = bytes([0x00, 0x34, 0x7E, 0xFF])
    exp[0x2000:0x4000] = b"\xFF" * 0x2000
    img = res.get("img", b"")
    check("A10. D300_FLASH_IMG 8MB 镜像逐字节符合预期（含未操作区/上 1MB 保持 0xFF）",
          len(img) == FLASH_SIZE and img == bytes(exp)
          and img[FW_SIZE:] == b"\xFF" * (FLASH_SIZE - FW_SIZE),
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
    check("B2. 整片擦除后 8MB 持久化镜像全 0xFF",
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
    exp = bytearray(FW_IMG)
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
    img = res.get("img", b"")
    exp = bytearray(FW_IMG)
    exp[0x1000:0x2000] = b"\xFF" * 0x1000
    check("C6. D300_FLASH_PROTECT=1 保护首扇区擦除/尾扇区(0x83F000)编程，中扇区擦除生效",
          res.get("marker") == MARK_VAL
          and u32(out, 0) == FW_IMG[0] and u32(out, 4) == FW_IMG[FLASH_SIZE - 0x1000]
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
    exp = bytearray(FW_IMG)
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



def test_cfi():
    a = Asm()
    # 槽位：0=0x2000 原值 4=未解锁 0x98 后 0x10 原值
    # 8/12/16=QRY 20=0x13 24=0x14
    # 28/32=1B/1C 36=1F 40=22 44=25 48=26
    # 52/56/60=27/28/2C 64..92=2D..34 96/100/104=ID 半字/半字/字
    # 108/112=0x10 半字/字 116=CFI 内写后仍 Q 120/124/140=退出后原数据
    # 128=重入 Q 132=0x90 退出后原数据 136=0x70 退出后原数据
    emit_read_to_out(a, "b", FLASH_BASE + 0x2000, 0)
    emit_store8(a, UNLOCK1, 0x98)             # 未解锁 0x98：应忽略
    emit_read_to_out(a, "b", FLASH_BASE + 0x10, 4)
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x98)
    for off, slot in ((0x10, 8), (0x11, 12), (0x12, 16), (0x13, 20),
                      (0x14, 24), (0x1B, 28), (0x1C, 32), (0x1F, 36),
                      (0x22, 40), (0x25, 44), (0x26, 48), (0x27, 52),
                      (0x28, 56), (0x2C, 60), (0x2D, 64), (0x2E, 68),
                      (0x2F, 72), (0x30, 76), (0x31, 80), (0x32, 84),
                      (0x33, 88), (0x34, 92)):
        emit_read_to_out(a, "b", FLASH_BASE + off, slot)
    emit_read_to_out(a, "h", FLASH_BASE + 0x00, 96)
    emit_read_to_out(a, "h", FLASH_BASE + 0x02, 100)
    emit_read_to_out(a, "w", FLASH_BASE + 0x00, 104)
    emit_read_to_out(a, "h", FLASH_BASE + 0x10, 108)
    emit_read_to_out(a, "w", FLASH_BASE + 0x10, 112)
    emit_store8(a, FLASH_BASE + 0x2000, 0x00)  # CFI 内写：忽略，不退出
    emit_read_to_out(a, "b", FLASH_BASE + 0x10, 116)
    emit_store8(a, UNLOCK1, 0xF0)              # 0xF0 退出
    emit_read_to_out(a, "b", FLASH_BASE + 0x10, 120)
    emit_read_to_out(a, "w", FLASH_BASE, 124)
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x98)
    emit_read_to_out(a, "b", FLASH_BASE + 0x10, 128)
    emit_store8(a, UNLOCK1, 0x90)              # 0x90 兼容退出
    emit_read_to_out(a, "b", FLASH_BASE + 0x10, 132)
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x98)
    emit_store8(a, UNLOCK1, 0x70)              # 0x70 兼容退出
    emit_read_to_out(a, "b", FLASH_BASE + 0x10, 136)
    emit_read_to_out(a, "b", FLASH_BASE + 0x2000, 140)
    emit_marker_and_spin(a)

    res = run_prog("cfi", a.link(),
                   dict(D300_FLASH_STATS="1"), do_reset=True)
    out = res["out"]
    fw = FW_BYTES
    txt = res.get("txt_reset", "")
    check("F0. 未解锁 0x98 被忽略（读回原数据且日志/统计计入忽略）",
          res.get("marker") == MARK_VAL
          and u32(out, 4) == fw[0x10]
          and "FR-FLASH: 忽略非命令写" in res.get("txt", "")
          and (last_stat(txt, "忽略") or 0) >= 2,
          "read=%#x expect=%#x ignore=%s"
          % (u32(out, 4), fw[0x10], last_stat(txt, "忽略")))
    check("F1. 0x98 进入 CFI 查询：偏移 0x10..0x12 读回 Q/R/Y (0x51/0x52/0x59)",
          u32(out, 8) == 0x51 and u32(out, 12) == 0x52 and u32(out, 16) == 0x59,
          "QRY=%#x %#x %#x" % (u32(out, 8), u32(out, 12), u32(out, 16)))
    check("F2. CFI 命令集/系统接口值符合 SST39VF6401B Table 7/8",
          u32(out, 20) == 0x02 and u32(out, 24) == 0x00
          and u32(out, 28) == 0x27 and u32(out, 32) == 0x36
          and u32(out, 36) == 0x03 and u32(out, 40) == 0x05
          and u32(out, 44) == 0x01 and u32(out, 48) == 0x01,
          "cmdset=%#x 13=%#x 1B=%#x 1C=%#x 1F=%#x 22=%#x 25=%#x 26=%#x"
          % (u32(out, 20), u32(out, 24), u32(out, 28), u32(out, 32),
             u32(out, 36), u32(out, 40), u32(out, 44), u32(out, 48)))
    check("F3. CFI 尺寸/擦除区布局：8MiB、2048x4KB 扇区、128x64KB 块",
          u32(out, 52) == 0x17 and u32(out, 56) == 0x01
          and u32(out, 60) == 0x02
          and u32(out, 64) == 0xFF and u32(out, 68) == 0x07
          and u32(out, 72) == 0x10 and u32(out, 76) == 0x00
          and u32(out, 80) == 0x7F and u32(out, 84) == 0x00
          and u32(out, 88) == 0x00 and u32(out, 92) == 0x01,
          "size=%#x if=%#x regions=%#x sec=%02x%02x sz=%02x%02x blk=%02x%02x bsz=%02x%02x"
          % (u32(out, 52), u32(out, 56), u32(out, 60),
             u32(out, 64), u32(out, 68), u32(out, 72), u32(out, 76),
             u32(out, 80), u32(out, 84), u32(out, 88), u32(out, 92)))
    check("F4. CFI 偏移 0x00..0x03 设备 ID 镜像 0x00BF/0x234A（半字/字读取）",
          u32(out, 96) == 0x00BF and u32(out, 100) == 0x234A
          and u32(out, 104) == 0x00BF234A,
          "mfg=%#x dev=%#x word=%#x"
          % (u32(out, 96), u32(out, 100), u32(out, 104)))
    check("F5. CFI 表支持半字/字读取（0x10 起 Q/R/Y/02 按大端组合）",
          u32(out, 108) == 0x5152 and u32(out, 112) == 0x51525902,
          "h=%#x w=%#x" % (u32(out, 108), u32(out, 112)))
    check("F6. CFI 查询模式内写被忽略（不退出、不改表内容）",
          u32(out, 116) == 0x51,
          "byte10=%#x" % u32(out, 116))
    check("F7. 0xF0 退出 CFI 后恢复原数据（0x10/base 首 4 字节/0x2000）",
          u32(out, 120) == fw[0x10] and out[124:128] == fw[0:4]
          and u32(out, 140) == fw[0x2000],
          "10=%#x base=%s 2000=%#x" % (u32(out, 120), out[124:128].hex(),
                                       u32(out, 140)))
    check("F8. 0x90/0x70 也可退出 CFI 模式并恢复原数据",
          u32(out, 128) == 0x51 and u32(out, 132) == fw[0x10]
          and u32(out, 136) == fw[0x10],
          "reenter=%#x exit90=%#x exit70=%#x"
          % (u32(out, 128), u32(out, 132), u32(out, 136)))
    img = res.get("img", b"")
    check("F9. CFI 查询/忽略写不污染 8MB 持久化镜像",
          len(img) == FLASH_SIZE and img == FW_IMG, "len=%d" % len(img))


def test_dq5_erase_fail():
    a = Asm()
    # 0=0x1000 原字节 4=失败后 base 字节 8=失败后 base 字
    # 12=失败后扇区字节 16=0x70 状态 20=0x50 清错后状态
    # 24=退出后 base 28=退出后扇区
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 0)
    emit_erase_sector(a, FLASH_BASE + 0x1000)       # 第 1 次擦除注入失败
    emit_read_to_out(a, "b", FLASH_BASE, 4)
    emit_read_to_out(a, "w", FLASH_BASE, 8)
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 12)
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x70)
    emit_read_to_out(a, "b", FLASH_BASE, 16)
    emit_store8(a, UNLOCK1, 0x50)                   # 状态模式内清错
    emit_read_to_out(a, "b", FLASH_BASE, 20)
    emit_store8(a, UNLOCK1, 0xF0)
    emit_read_to_out(a, "b", FLASH_BASE, 24)
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 28)
    emit_marker_and_spin(a)

    res = run_prog("dq5_erase", a.link(),
                   dict(D300_FLASH_ERASE_FAIL_AT="1"))
    out = res["out"]
    fw = FW_BYTES
    v = u32(out, 4)
    check("G0. 擦除失败锁存 DQ5=1：base 读 0xA0（DQ7=1,DQ6=0,DQ5=1）且数据未变",
          u32(out, 0) == fw[0x1000]
          and v == 0xA0 and (v & 0x80) and not (v & 0x40) and (v & 0x20)
          and u32(out, 8) == 0xA0A0A0A0
          and u32(out, 12) == fw[0x1000]
          and "注入擦除失败" in res.get("txt", ""),
          "base=%#x word=%#x sector=%#x" % (v, u32(out, 8), u32(out, 12)))
    check("G1. 0x70 状态读返回 0xA0；状态模式写 0x50 清错后返回 0x80",
          u32(out, 16) == 0xA0 and u32(out, 20) == 0x80,
          "status=%#x cleared=%#x" % (u32(out, 16), u32(out, 20)))
    img = res.get("img", b"")
    check("G2. 0xF0 退出后 base/扇区恢复原数据，失败注入不污染镜像",
          res.get("marker") == MARK_VAL
          and u32(out, 24) == fw[0] and u32(out, 28) == fw[0x1000]
          and len(img) == FLASH_SIZE and img == FW_IMG
          and "清状态寄存器 (0x50)" in res.get("txt", ""),
          "base=%#x sector=%#x len=%d"
          % (u32(out, 24), u32(out, 28), len(img)))


def test_dq5_prog_fail():
    a = Asm()
    # 0=0x1000 原字节 4=失败后 base 字节 8=base 半字
    # 12=0x70 状态 16=0xF0 退出后 base 20=再入 0x70 状态
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 0)
    emit_program_word(a, FLASH_BASE + 0x1000, 0x1234)  # 第 1 次编程失败
    emit_read_to_out(a, "b", FLASH_BASE, 4)
    emit_read_to_out(a, "h", FLASH_BASE, 8)
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x70)
    emit_read_to_out(a, "b", FLASH_BASE, 12)
    emit_store8(a, UNLOCK1, 0xF0)                     # 0xF0 清错并退出
    emit_read_to_out(a, "b", FLASH_BASE, 16)
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x70)
    emit_read_to_out(a, "b", FLASH_BASE, 20)
    emit_marker_and_spin(a)

    res = run_prog("dq5_prog", a.link(),
                   dict(D300_FLASH_PROG_FAIL_AT="1"))
    out = res["out"]
    fw = FW_BYTES
    img = res.get("img", b"")
    check("G3. 编程失败锁存 DQ5=1：base/0x70 状态 0xA0 且镜像未变",
          u32(out, 4) == 0xA0 and u32(out, 8) == 0xA0A0
          and u32(out, 12) == 0xA0
          and "注入编程失败" in res.get("txt", "")
          and len(img) == FLASH_SIZE and img == FW_IMG,
          "base=%#x half=%#x status=%#x len=%d"
          % (u32(out, 4), u32(out, 8), u32(out, 12), len(img)))
    check("G4. 0xF0 清错：退出后 base 恢复 fw 首字节，再读 0x70=0x80",
          res.get("marker") == MARK_VAL
          and u32(out, 16) == fw[0] and u32(out, 20) == 0x80
          and u32(out, 0) == fw[0x1000],
          "base=%#x status=%#x expect=%#x"
          % (u32(out, 16), u32(out, 20), fw[0]))


def test_dq5_clear_cmds():
    a = Asm()
    # 0=擦除失败后 base 4=AA 55 50 后 base 8=编程失败后 base
    # 12=单 0x50 后 base
    emit_erase_sector(a, FLASH_BASE + 0x1000)   # ERASE_FAIL_AT=1 失败
    emit_read_to_out(a, "b", FLASH_BASE, 0)
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x50)               # AA 55 50 清错
    emit_read_to_out(a, "b", FLASH_BASE, 4)
    emit_program_word(a, FLASH_BASE + 0x2000, 0x1234)  # PROG_FAIL_AT=1 失败
    emit_read_to_out(a, "b", FLASH_BASE, 8)
    emit_store8(a, FLASH_BASE + 0x3000, 0x50)   # 单周期 0x50 清错
    emit_read_to_out(a, "b", FLASH_BASE, 12)
    emit_marker_and_spin(a)

    res = run_prog("dq5_clear", a.link(),
                   dict(D300_FLASH_ERASE_FAIL_AT="1",
                        D300_FLASH_PROG_FAIL_AT="1"))
    out = res["out"]
    fw = FW_BYTES
    txt = res.get("txt", "")
    img = res.get("img", b"")
    check("G5. AA 55 50 清状态：擦除失败锁存后 base 恢复原值",
          u32(out, 0) == 0xA0 and u32(out, 4) == fw[0]
          and "清状态寄存器 (AA 55 50)" in txt,
          "latched=%#x cleared=%#x expect=%#x"
          % (u32(out, 0), u32(out, 4), fw[0]))
    check("G6. 单周期 0x50 清状态：编程失败锁存后 base 恢复且镜像未污染",
          u32(out, 8) == 0xA0 and u32(out, 12) == fw[0]
          and "清状态寄存器 (0x50)" in txt
          and len(img) == FLASH_SIZE and img == FW_IMG,
          "latched=%#x cleared=%#x len=%d"
          % (u32(out, 8), u32(out, 12), len(img)))


def test_dq5_newop_clear():
    a = Asm()
    # 0=编程失败后 base 4=新擦除后 base 8=新擦除扇区 0x2000
    # 12=第二次擦除失败后 base 16=新编程后 base
    emit_program_word(a, FLASH_BASE + 0x1000, 0x1234)  # PROG_FAIL_AT=1 失败
    emit_read_to_out(a, "b", FLASH_BASE, 0)
    emit_erase_sector(a, FLASH_BASE + 0x2000)   # ERASE_FAIL_AT=2 → 第1次成功，清错
    emit_read_to_out(a, "b", FLASH_BASE, 4)
    emit_read_to_out(a, "b", FLASH_BASE + 0x2000, 8)
    emit_erase_sector(a, FLASH_BASE + 0x3000)   # 第2次擦除失败 → 锁存
    emit_read_to_out(a, "b", FLASH_BASE, 12)
    emit_program_word(a, FLASH_BASE + 0x1000, 0x5678)  # 第2次编程成功，清错
    emit_read_to_out(a, "b", FLASH_BASE, 16)
    emit_marker_and_spin(a)

    res = run_prog("dq5_newop", a.link(),
                   dict(D300_FLASH_ERASE_FAIL_AT="2",
                        D300_FLASH_PROG_FAIL_AT="1"))
    out = res["out"]
    fw = FW_BYTES
    check("G7. 新擦除命令开始清 DQ5：编程失败锁存→成功擦扇区后 base 恢复且=0xFF",
          u32(out, 0) == 0xA0 and u32(out, 4) == fw[0]
          and u32(out, 8) == 0xFF,
          "latched=%#x base=%#x sector=%#x"
          % (u32(out, 0), u32(out, 4), u32(out, 8)))
    check("G8. 新编程命令开始清 DQ5：擦除失败锁存→成功编程后 base 恢复",
          u32(out, 12) == 0xA0 and u32(out, 16) == fw[0]
          and "注入擦除失败" in res.get("txt", ""),
          "latched=%#x base=%#x expect=%#x"
          % (u32(out, 12), u32(out, 16), fw[0]))


def test_dq5_reset_clear():
    a = Asm()
    emit_erase_sector(a, FLASH_BASE + 0x1000)   # ERASE_FAIL_AT=1 失败
    emit_read_to_out(a, "b", FLASH_BASE, 0)
    emit_marker_and_spin(a)
    res = run_prog("dq5_reset", a.link(),
                   dict(D300_FLASH_ERASE_FAIL_AT="1"), do_reset=True)
    out = res["out"]
    fw = FW_BYTES
    img = res.get("img", b"")
    check("G9. system_reset 复位清 DQ5 错误锁存（日志可观测）且镜像未污染",
          res.get("marker") == MARK_VAL and u32(out, 0) == 0xA0
          and "复位清除 DQ5 错误锁存" in res.get("txt_reset", "")
          and len(img) == FLASH_SIZE and img == FW_IMG,
          "base=%#x len=%d" % (u32(out, 0), len(img)))


def test_upper_region():
    a = Asm()
    # 0=0x740000 原字节 4=擦后 8=编程半字后 12=字节编程后
    # 16=芯片末尾 0x83F000 擦后 20=编程后 24=上区 base 0x70 就绪 28=退出后
    emit_read_to_out(a, "b", FLASH_BASE + FW_SIZE, 0)
    emit_erase_sector(a, FLASH_BASE + FW_SIZE)
    emit_read_to_out(a, "b", FLASH_BASE + FW_SIZE, 4)
    emit_program_word(a, FLASH_BASE + FW_SIZE + 2, 0x00F0)
    emit_read_to_out(a, "h", FLASH_BASE + FW_SIZE + 2, 8)
    emit_program_byte(a, FLASH_BASE + FW_SIZE + 5, 0x5A)
    emit_read_to_out(a, "b", FLASH_BASE + FW_SIZE + 5, 12)
    emit_erase_sector(a, FLASH_BASE + FLASH_SIZE - 0x1000)
    emit_read_to_out(a, "b", FLASH_BASE + FLASH_SIZE - 0x1000, 16)
    emit_program_word(a, FLASH_BASE + FLASH_SIZE - 0x1000, 0xBEEF)
    emit_read_to_out(a, "h", FLASH_BASE + FLASH_SIZE - 0x1000, 20)
    emit_unlock(a)
    emit_store8(a, UNLOCK1, 0x70)
    emit_read_to_out(a, "b", FLASH_BASE, 24)
    emit_store8(a, UNLOCK1, 0xF0)
    emit_read_to_out(a, "b", FLASH_BASE, 28)
    emit_read_to_out(a, "h", FLASH_BASE + FW_SIZE + 2, 32)
    emit_marker_and_spin(a)

    res = run_prog("upper", a.link(), dict(D300_FLASH_STATS="1"))
    out = res["out"]
    fw = FW_BYTES
    exp = bytearray(FW_IMG)
    exp[FW_SIZE:FW_SIZE + 0x1000] = b"\xFF" * 0x1000
    exp[FW_SIZE + 2:FW_SIZE + 4] = bytes([0x00, 0xF0])
    exp[FW_SIZE + 5] = 0x5A
    exp[FLASH_SIZE - 0x1000:FLASH_SIZE] = b"\xFF" * 0x1000
    exp[FLASH_SIZE - 0x1000:FLASH_SIZE - 0x1000 + 2] = bytes([0xBE, 0xEF])
    img = res.get("img", b"")
    txt = res.get("txt", "")
    check("I1. 上 1MB 记录区初始为 0xFF，扇区 0x740000 擦除/半字编程 0x00F0/字节编程 0x5A 生效",
          res.get("marker") == MARK_VAL
          and u32(out, 0) == 0xFF and u32(out, 4) == 0xFF
          and u32(out, 8) == 0x00F0 and u32(out, 12) == 0x5A
          and "擦除扇区 0x00740000" in txt and "编程 0x00740002=00f0" in txt,
          "orig=%#x erased=%#x prog=%#x byte=%#x"
          % (u32(out, 0), u32(out, 4), u32(out, 8), u32(out, 12)))
    check("I2. 芯片末尾扇区 0x83F000 擦除为 0xFF 且编程 0xBEEF 生效",
          u32(out, 16) == 0xFF and u32(out, 20) == 0xBEEF,
          "erased=%#x prog=%#x" % (u32(out, 16), u32(out, 20)))
    check("I3. 上区擦写后 0x70 状态读 base=0x80，0xF0 退出恢复固件首字节且上区数据保持",
          u32(out, 24) == 0x80 and u32(out, 28) == FW_IMG[0]
          and u32(out, 32) == 0x00F0,
          "status=%#x restored=%#x upper=%#x"
          % (u32(out, 24), u32(out, 28), u32(out, 32)))
    check("I4. 8MB 持久化镜像：上 1MB 按预期落盘且低 7MB 固件区不变",
          len(img) == FLASH_SIZE and img == bytes(exp)
          and img[:FW_SIZE] == fw,
          "len=%d low7_ok=%s" % (len(img), img[:FW_SIZE] == fw))


def test_legacy_migration():
    a = Asm()
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 0)
    emit_read_to_out(a, "b", FLASH_BASE + FW_SIZE, 4)
    emit_read_to_out(a, "b", FLASH_BASE + FLASH_SIZE - 1, 8)
    emit_marker_and_spin(a)
    res = run_prog("legacy7m", a.link(), {}, pre_img=FW_BYTES)
    out = res["out"]
    img = res.get("img", b"")
    fw = FW_BYTES
    txt = res.get("txt", "")
    check("J1. 旧版 7MB 镜像自动迁移：低 7MB 保留且上 1MB 补 0xFF 可正常读",
          res.get("marker") == MARK_VAL
          and u32(out, 0) == fw[0x1000] and u32(out, 4) == 0xFF
          and u32(out, 8) == 0xFF
          and "旧 7MB 镜像已迁移为 8MB" in txt,
          "read0=%#x read_upper=%#x read_last=%#x"
          % (u32(out, 0), u32(out, 4), u32(out, 8)))
    check("J2. 迁移后 D300_FLASH_IMG 扩容为 8MB 且逐字节等于 7MB 固件 + 1MB 0xFF",
          len(img) == FLASH_SIZE and img == FW_IMG,
          "len=%d" % len(img))


def test_dq2():
    # 单独 DQ2：擦除忙时翻转、编程忙时不翻转
    a = Asm()
    # 0/4/8=擦除忙 base 连续三读 12/16=擦除轮询次数/结果 20=擦后 base
    # 24/28=编程忙 base 连续两读 32/36=编程轮询次数/结果 40=编程后 base
    # 44=编程后目标半字
    emit_erase_sector(a, FLASH_BASE + 0x1000)
    emit_read_to_out(a, "b", FLASH_BASE, 0)
    emit_read_to_out(a, "b", FLASH_BASE, 4)
    emit_read_to_out(a, "b", FLASH_BASE, 8)
    emit_poll_nonzero(a, FLASH_BASE + 0x1000, 12, 16)
    emit_read_to_out(a, "b", FLASH_BASE, 20)
    emit_program_word(a, FLASH_BASE + 0x1000, 0xAA55)
    emit_read_to_out(a, "b", FLASH_BASE, 24)
    emit_read_to_out(a, "b", FLASH_BASE, 28)
    emit_poll_nonzero(a, FLASH_BASE + 0x1000, 32, 36)
    emit_read_to_out(a, "b", FLASH_BASE, 40)
    emit_read_to_out(a, "h", FLASH_BASE + 0x1000, 44)
    emit_marker_and_spin(a)

    res = run_prog("dq2", a.link(),
                   dict(D300_FLASH_TIMING="1",
                        D300_FLASH_DQ2="1",
                        D300_FLASH_ERASE_US="50000",
                        D300_FLASH_PROG_US="50000"),
                   wait=1.0)
    out = res["out"]
    fw = FW_BYTES
    txt = res.get("txt", "")
    r0, r1, r2 = u32(out, 0), u32(out, 4), u32(out, 8)
    check("K1. DQ2 擦除忙时 base 连续读：DQ7=0 且 bit2 翻转（0x00/0x04 交替）",
          res.get("marker") == MARK_VAL
          and r0 in (0x00, 0x04) and r1 in (0x00, 0x04) and r2 in (0x00, 0x04)
          and r0 == r2 and r0 != r1,
          "r1=%#x r2=%#x r3=%#x" % (r0, r1, r2))
    sd = re.findall(r"busy done off=0x1000 len=0x1000 polls=(\d+)", txt)
    check("K2. DQ2 擦除轮询完成：polls>0、扇区=0xFF、base 恢复且日志启用 DQ2",
          u32(out, 12) > 0 and u32(out, 16) == 0xFF
          and u32(out, 20) == fw[0]
          and bool(sd) and int(sd[-1]) > 0
          and "DQ2 忙时翻转启用" in txt,
          "polls=%d final=%#x base=%#x log=%s"
          % (u32(out, 12), u32(out, 16), u32(out, 20), bool(sd)))
    check("K3. DQ2 编程忙时 base 两读均为 0x00（不翻转），编程仍完成且 base 恢复",
          u32(out, 24) == 0x00 and u32(out, 28) == 0x00
          and u32(out, 32) > 0 and u32(out, 36) == 0xAA
          and u32(out, 40) == fw[0] and u32(out, 44) == 0xAA55,
          "b1=%#x b2=%#x final=%#x half=%#x"
          % (u32(out, 24), u32(out, 28), u32(out, 36), u32(out, 44)))
    exp = bytearray(FW_IMG)
    exp[0x1000:0x2000] = b"\xFF" * 0x1000
    exp[0x1000:0x1002] = bytes([0xAA, 0x55])
    img = res.get("img", b"")
    check("K4. DQ2 擦/写后 8MB 持久化镜像正确（扇区 FF + 0xAA55）",
          len(img) == FLASH_SIZE and img == bytes(exp), "len=%d" % len(img))

    # DQ2 + DQ6 组合：擦除两位独立翻转；编程只翻 DQ6、DQ2 恒 0
    b = Asm()
    # 0/4=擦除忙 base 两读 8/12=擦除轮询 16=擦后 base
    # 20/24=编程忙 base 两读 28/32=编程轮询 36=编程后 base
    emit_erase_sector(b, FLASH_BASE + 0x1000)
    emit_read_to_out(b, "b", FLASH_BASE, 0)
    emit_read_to_out(b, "b", FLASH_BASE, 4)
    emit_poll_nonzero(b, FLASH_BASE + 0x1000, 8, 12)
    emit_read_to_out(b, "b", FLASH_BASE, 16)
    emit_program_word(b, FLASH_BASE + 0x1000, 0xAA55)
    emit_read_to_out(b, "b", FLASH_BASE, 20)
    emit_read_to_out(b, "b", FLASH_BASE, 24)
    emit_poll_nonzero(b, FLASH_BASE + 0x1000, 28, 32)
    emit_read_to_out(b, "b", FLASH_BASE, 36)
    emit_marker_and_spin(b)
    res2 = run_prog("dq2dq6", b.link(),
                    dict(D300_FLASH_TIMING="1",
                         D300_FLASH_DQ2="1",
                         D300_FLASH_DQ6="1",
                         D300_FLASH_ERASE_US="50000",
                         D300_FLASH_PROG_US="50000"),
                    wait=1.0)
    out2 = res2["out"]
    e0, e1 = u32(out2, 0), u32(out2, 4)
    check("K5. DQ2+DQ6 擦除忙时独立翻转（0x00/0x44 交替，DQ7=0）",
          res2.get("marker") == MARK_VAL
          and e0 in (0x00, 0x44) and e1 in (0x00, 0x44)
          and e0 != e1 and (e0 & 0x80) == 0 and (e1 & 0x80) == 0,
          "r1=%#x r2=%#x" % (e0, e1))
    p0, p1 = u32(out2, 20), u32(out2, 24)
    check("K6. DQ2+DQ6 编程忙时仅 DQ6 翻转（0x00/0x40），DQ2 恒 0 且编程完成",
          p0 in (0x00, 0x40) and p1 in (0x00, 0x40) and p0 != p1
          and (p0 & 0x04) == 0 and (p1 & 0x04) == 0
          and u32(out2, 32) == 0xAA and u32(out2, 36) == FW_BYTES[0],
          "p1=%#x p2=%#x final=%#x base=%#x"
          % (p0, p1, u32(out2, 32), u32(out2, 36)))


def test_dq3():
    a = Asm()
    # 0/4=擦除后计时窗内 base 两读（DQ3=0）8/12=base 轮询次数/首次非零状态
    # 16/20=目标轮询次数/擦除结果 24=完成后 base
    emit_erase_sector(a, FLASH_BASE + 0x1000)
    emit_read_to_out(a, "b", FLASH_BASE, 0)
    emit_read_to_out(a, "b", FLASH_BASE, 4)
    emit_poll_nonzero(a, FLASH_BASE, 8, 12)
    emit_poll_nonzero(a, FLASH_BASE + 0x1000, 16, 20)
    emit_read_to_out(a, "b", FLASH_BASE, 24)
    emit_marker_and_spin(a)

    res = run_prog("dq3", a.link(),
                   dict(D300_FLASH_TIMING="1",
                        D300_FLASH_DQ3="1",
                        D300_FLASH_DQ3_US="50000",
                        D300_FLASH_SECTOR_ERASE_US="200000"),
                   wait=1.2)
    out = res["out"]
    fw = FW_BYTES
    txt = res.get("txt", "")
    check("L1. DQ3 扇区擦除后计时窗内 base 读 DQ3=0（0x00），日志含超时与 busy start",
          res.get("marker") == MARK_VAL
          and u32(out, 0) == 0x00 and u32(out, 4) == 0x00
          and "DQ3 扇区擦除计时位启用（超时=50000us）" in txt
          and "busy start op=sector dur_us=200000" in txt,
          "r1=%#x r2=%#x" % (u32(out, 0), u32(out, 4)))
    check("L2. DQ3 超时后 base 状态读返回 DQ3=1（0x08，DQ7=0）且轮询>0",
          u32(out, 8) > 0 and u32(out, 12) == 0x08,
          "polls=%d status=%#x" % (u32(out, 8), u32(out, 12)))
    sd = re.findall(r"busy done off=0x1000 len=0x1000 polls=(\d+)", txt)
    exp = bytearray(FW_IMG)
    exp[0x1000:0x2000] = b"\xFF" * 0x1000
    img = res.get("img", b"")
    check("L3. DQ3 擦除最终完成=0xFF、base 恢复、busy done polls>0 且镜像正确",
          u32(out, 16) > 0 and u32(out, 20) == 0xFF
          and u32(out, 24) == fw[0]
          and bool(sd) and int(sd[-1]) > 0
          and len(img) == FLASH_SIZE and img == bytes(exp),
          "tpolls=%d final=%#x base=%#x len=%d"
          % (u32(out, 16), u32(out, 20), u32(out, 24), len(img)))


def test_bad_blocks():
    a = Asm()
    # 0=0x1000 原字节 40=0x1000 原半字 4=坏擦后 base 8=坏擦后 0x1000
    # 12=坏写后 base 16=坏写后 0x1000 半字 20=0x50 清错后 base
    # 24=好扇区擦后 28=好扇区编程后 32=坏 0x3000 擦后 base 36=0x3000 字节
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 0)
    emit_read_to_out(a, "h", FLASH_BASE + 0x1000, 40)
    emit_erase_sector(a, FLASH_BASE + 0x1000)
    emit_read_to_out(a, "b", FLASH_BASE, 4)
    emit_read_to_out(a, "b", FLASH_BASE + 0x1000, 8)
    emit_program_word(a, FLASH_BASE + 0x1000, 0x1234)
    emit_read_to_out(a, "b", FLASH_BASE, 12)
    emit_read_to_out(a, "h", FLASH_BASE + 0x1000, 16)
    emit_store8(a, FLASH_BASE + 0x4000, 0x50)
    emit_read_to_out(a, "b", FLASH_BASE, 20)
    emit_erase_sector(a, FLASH_BASE + 0x2000)
    emit_read_to_out(a, "b", FLASH_BASE + 0x2000, 24)
    emit_program_word(a, FLASH_BASE + 0x2000, 0xBEEF)
    emit_read_to_out(a, "h", FLASH_BASE + 0x2000, 28)
    emit_erase_sector(a, FLASH_BASE + 0x3000)
    emit_read_to_out(a, "b", FLASH_BASE, 32)
    emit_read_to_out(a, "b", FLASH_BASE + 0x3000, 36)
    emit_marker_and_spin(a)

    res = run_prog("bad", a.link(),
                   dict(D300_FLASH_BAD_BLOCKS="0x1000:0x1000,0x3000:0x1000",
                        D300_FLASH_STATS="1"), do_reset=True)
    out = res["out"]
    fw = FW_BYTES
    txt = res.get("txt", "")
    txt_r = res.get("txt_reset", "")
    old_half = struct.unpack_from(">H", fw, 0x1000)[0]
    check("M1. 坏区扇区擦除失败：base=0xA0、扇区原值保留、日志含坏区与范围",
          res.get("marker") == MARK_VAL
          and u32(out, 0) == fw[0x1000]
          and u32(out, 4) == 0xA0 and u32(out, 8) == fw[0x1000]
          and "坏区擦除失败" in txt
          and "坏区 0x00041000..0x00042000" in txt
          and "坏区 0x00043000..0x00044000" in txt,
          "base=%#x sector=%#x expect=%#x"
          % (u32(out, 4), u32(out, 8), fw[0x1000]))
    check("M2. 坏区字编程失败：base=0xA0、目标读回旧半字、日志含坏区编程失败",
          u32(out, 12) == 0xA0 and u32(out, 16) == old_half
          and u32(out, 40) == old_half
          and "坏区编程失败" in txt,
          "base=%#x half=%#x old=%#x"
          % (u32(out, 12), u32(out, 16), old_half))
    check("M3. 清错后好扇区 0x2000 正常擦写 0xBEEF，第二个坏区 0x3000 擦除失败",
          u32(out, 20) == fw[0]
          and u32(out, 24) == 0xFF and u32(out, 28) == 0xBEEF
          and u32(out, 32) == 0xA0 and u32(out, 36) == fw[0x3000],
          "base=%#x good_er=%#x good_pr=%#x bad2=%#x s3=%#x"
          % (u32(out, 20), u32(out, 24), u32(out, 28),
             u32(out, 32), u32(out, 36)))
    exp = bytearray(FW_IMG)
    exp[0x2000:0x3000] = b"\xFF" * 0x1000
    exp[0x2000:0x2002] = bytes([0xBE, 0xEF])
    img = res.get("img", b"")
    check("M4. 坏块场景镜像：仅好扇区 0x2000 生效，坏区 0x1000/0x3000 未被污染",
          len(img) == FLASH_SIZE and img == bytes(exp), "len=%d" % len(img))
    check("M5. 坏区失败计入既有统计（擦除=3、编程=2）且复位清 DQ5",
          last_stat(txt_r, "擦除") == 3 and last_stat(txt_r, "编程") == 2
          and "复位清除 DQ5 错误锁存" in txt_r,
          "擦除=%s 编程=%s"
          % (last_stat(txt_r, "擦除"), last_stat(txt_r, "编程")))

    b = Asm()
    # 0=整片擦除失败后 base 4=清错后 base 8=0x1000 12=0x2000 16=上区
    emit_chip_erase(b, with_30=False)
    emit_read_to_out(b, "b", FLASH_BASE, 0)
    emit_store8(b, FLASH_BASE + 0x4000, 0x50)
    emit_read_to_out(b, "b", FLASH_BASE, 4)
    emit_read_to_out(b, "b", FLASH_BASE + 0x1000, 8)
    emit_read_to_out(b, "b", FLASH_BASE + 0x2000, 12)
    emit_read_to_out(b, "b", FLASH_BASE + FW_SIZE, 16)
    emit_marker_and_spin(b)
    res2 = run_prog("badchip", b.link(),
                    dict(D300_FLASH_BAD_BLOCKS="0x1000:0x1000"))
    out2 = res2["out"]
    img2 = res2.get("img", b"")
    check("M6. 配置坏区时整片擦除整体失败：base=0xA0 且日志含坏区整片擦除失败",
          res2.get("marker") == MARK_VAL
          and u32(out2, 0) == 0xA0
          and "坏区整片擦除失败" in res2.get("txt", ""),
          "base=%#x" % u32(out2, 0))
    check("M7. 整片擦除失败不污染数据/镜像（固件区、上区与 8MB 镜像原样）",
          u32(out2, 4) == FW_BYTES[0]
          and u32(out2, 8) == FW_BYTES[0x1000]
          and u32(out2, 12) == FW_BYTES[0x2000]
          and u32(out2, 16) == 0xFF
          and len(img2) == FLASH_SIZE and img2 == FW_IMG,
          "base=%#x s1=%#x s2=%#x upper=%#x len=%d"
          % (u32(out2, 4), u32(out2, 8), u32(out2, 12),
             u32(out2, 16), len(img2)))


def test_timing_profile():
    a = Asm()
    # 0/4=扇区擦除轮询 8=擦后 base 12/16=字编程轮询 20=编程后 base
    # 24=目标半字
    emit_erase_sector(a, FLASH_BASE + 0x1000)
    emit_poll_nonzero(a, FLASH_BASE + 0x1000, 0, 4)
    emit_read_to_out(a, "b", FLASH_BASE, 8)
    emit_program_word(a, FLASH_BASE + 0x1000, 0xAA55)
    emit_poll_nonzero(a, FLASH_BASE + 0x1000, 12, 16)
    emit_read_to_out(a, "b", FLASH_BASE, 20)
    emit_read_to_out(a, "h", FLASH_BASE + 0x1000, 24)
    emit_marker_and_spin(a)

    res = run_prog("profile", a.link(),
                   dict(D300_FLASH_TIMING_PROFILE="datasheet"), wait=0.8)
    out = res["out"]
    fw = FW_BYTES
    txt = res.get("txt", "")
    exp = bytearray(FW_IMG)
    exp[0x1000:0x2000] = b"\xFF" * 0x1000
    exp[0x1000:0x1002] = bytes([0xAA, 0x55])
    img = res.get("img", b"")
    sd = re.findall(r"busy done off=0x1000 len=0x1000 polls=(\d+)", txt)
    check("N1. datasheet profile 擦/写完成：18ms 擦除与 7us 字编程均正确落盘",
          res.get("marker") == MARK_VAL
          and u32(out, 0) > 0 and u32(out, 4) == 0xFF
          and u32(out, 8) == fw[0]
          and u32(out, 12) >= 1 and u32(out, 16) == 0xAA
          and u32(out, 20) == fw[0] and u32(out, 24) == 0xAA55
          and len(img) == FLASH_SIZE and img == bytes(exp),
          "epolls=%d efinal=%#x ppolls=%d pfinal=%#x half=%#x"
          % (u32(out, 0), u32(out, 4), u32(out, 12), u32(out, 16),
             u32(out, 24)))
    check("N2. 日志含 datasheet 时序明细与 busy start（sector 18000us / prog 7us）",
          "profile=datasheet 4K扇区=18000us 64K块=18000us 整片=40000us 字编程=7us DQ3超时=50us" in txt
          and "busy start op=sector dur_us=18000" in txt
          and "busy start op=prog dur_us=7" in txt
          and bool(sd) and int(sd[-1]) > 0,
          "sector_polls=%s" % (sd[-1] if sd else 0))

    b = Asm()
    # 0/4=扇区 0x20000 轮询 8=base 12/16=块 0x50000 轮询
    # 20=0x50000 24=0x5FFFF 28=0x4FFFF 32=0x60000 36=0x20000
    emit_erase_sector(b, FLASH_BASE + 0x20000)
    emit_poll_nonzero(b, FLASH_BASE + 0x20000, 0, 4)
    emit_read_to_out(b, "b", FLASH_BASE, 8)
    emit_block_erase(b, FLASH_BASE + 0x50000, False)
    emit_poll_nonzero(b, FLASH_BASE + 0x50000, 12, 16)
    emit_read_to_out(b, "b", FLASH_BASE + 0x50000, 20)
    emit_read_to_out(b, "b", FLASH_BASE + 0x5FFFF, 24)
    emit_read_to_out(b, "b", FLASH_BASE + 0x4FFFF, 28)
    emit_read_to_out(b, "b", FLASH_BASE + 0x60000, 32)
    emit_read_to_out(b, "b", FLASH_BASE + 0x20000, 36)
    emit_marker_and_spin(b)
    res2 = run_prog("block64k", b.link(),
                    dict(D300_FLASH_TIMING="1",
                         D300_FLASH_SECTOR_ERASE_US="10000",
                         D300_FLASH_BLOCK_ERASE_US="20000",
                         D300_FLASH_PROG_US="0",
                         D300_FLASH_BLOCK64K="1"),
                    wait=0.8)
    out2 = res2["out"]
    fw2 = FW_BYTES
    txt2 = res2.get("txt", "")
    check("N3. 分项时长日志：明细 custom 4K=10000us/64K=20000us，busy start 与块日志",
          "忙时序明细 profile=custom 4K扇区=10000us 64K块=20000us" in txt2
          and "busy start op=sector dur_us=10000" in txt2
          and "busy start op=block dur_us=20000" in txt2
          and "擦除块 0x00090000 len=0x10000" in txt2
          and "擦除扇区 0x00060000" in txt2,
          "marker=%#x" % res2.get("marker", 0))
    exp2 = bytearray(FW_IMG)
    exp2[0x20000:0x21000] = b"\xFF" * 0x1000
    exp2[0x50000:0x60000] = b"\xFF" * 0x10000
    img2 = res2.get("img", b"")
    check("N4. BLOCK64K 擦除 64KB 整块且不越界（边界 0x4FFFF/0x60000 保留），镜像正确",
          res2.get("marker") == MARK_VAL
          and u32(out2, 0) > 0 and u32(out2, 4) == 0xFF
          and u32(out2, 8) == fw2[0]
          and u32(out2, 12) > 0 and u32(out2, 16) == 0xFF
          and u32(out2, 20) == 0xFF and u32(out2, 24) == 0xFF
          and u32(out2, 28) == fw2[0x4FFFF]
          and u32(out2, 32) == fw2[0x60000]
          and u32(out2, 36) == 0xFF
          and len(img2) == FLASH_SIZE and img2 == bytes(exp2),
          "blk0=%#x blklast=%#x prev=%#x next=%#x len=%d"
          % (u32(out2, 20), u32(out2, 24), u32(out2, 28),
             u32(out2, 32), len(img2)))

    # 负对照 1：显式把新开关设为 0，忙时 base 仍读 0 且无 DQ2/DQ3/busy start
    c = Asm()
    emit_erase_sector(c, FLASH_BASE + 0x1000)
    emit_read_to_out(c, "b", FLASH_BASE, 0)
    emit_read_to_out(c, "b", FLASH_BASE, 4)
    emit_poll_nonzero(c, FLASH_BASE + 0x1000, 8, 12)
    emit_read_to_out(c, "b", FLASH_BASE, 16)
    emit_marker_and_spin(c)
    res3 = run_prog("neg0", c.link(),
                    dict(D300_FLASH_TIMING="1",
                         D300_FLASH_ERASE_US="50000",
                         D300_FLASH_PROG_US="0",
                         D300_FLASH_DQ2="0",
                         D300_FLASH_DQ3="0",
                         D300_FLASH_DQ6="0"),
                    wait=0.8)
    out3 = res3["out"]
    txt3 = res3.get("txt", "")
    check("N5. 负对照：DQ2/DQ3/DQ6=0 时忙读仍为 0x00，无翻转位/计时位/明细日志",
          res3.get("marker") == MARK_VAL
          and u32(out3, 0) == 0x00 and u32(out3, 4) == 0x00
          and u32(out3, 8) > 0 and u32(out3, 12) == 0xFF
          and u32(out3, 16) == FW_BYTES[0]
          and "DQ2 忙时翻转启用" not in txt3
          and "DQ3 扇区擦除计时位启用" not in txt3
          and "DQ6 忙时翻转启用" not in txt3
          and "busy start" not in txt3
          and "忙时序 擦除=50000us 编程=0us" in txt3,
          "r1=%#x r2=%#x final=%#x"
          % (u32(out3, 0), u32(out3, 4), u32(out3, 12)))

    # 负对照 2：DQ2/DQ3=1 但未开 TIMING：同步执行、base 立即为原固件字节
    d = Asm()
    emit_erase_sector(d, FLASH_BASE + 0x1000)
    emit_read_to_out(d, "b", FLASH_BASE, 0)
    emit_read_to_out(d, "b", FLASH_BASE + 0x1000, 4)
    emit_program_word(d, FLASH_BASE + 0x1000, 0xAA55)
    emit_read_to_out(d, "b", FLASH_BASE, 8)
    emit_read_to_out(d, "h", FLASH_BASE + 0x1000, 12)
    emit_marker_and_spin(d)
    res4 = run_prog("neg_notiming", d.link(),
                    dict(D300_FLASH_DQ2="1", D300_FLASH_DQ3="1"))
    out4 = res4["out"]
    txt4 = res4.get("txt", "")
    check("N6. 负对照：仅开 DQ2/DQ3 未开 TIMING 时同步擦写，无忙日志/翻转位",
          res4.get("marker") == MARK_VAL
          and u32(out4, 0) == FW_BYTES[0]
          and u32(out4, 4) == 0xFF
          and u32(out4, 8) == FW_BYTES[0]
          and u32(out4, 12) == 0xAA55
          and "busy done" not in txt4 and "busy start" not in txt4
          and "DQ2 忙时翻转启用" not in txt4
          and "DQ3 扇区擦除计时位启用" not in txt4,
          "base=%#x erase=%#x half=%#x"
          % (u32(out4, 0), u32(out4, 4), u32(out4, 12)))


def test_spansion_profile():
    # A. 读 ID / CFI（Spansion 单周期 0x98@0xAA，SST 地址别名解锁）
    a = Asm()
    emit_read_to_out(a, "w", FLASH_BASE, 0)
    emit_read_to_out(a, "w", FLASH_BASE + 0x1C, 4)
    emit_sp_unlock(a)
    emit_sp_cmd(a, 0x90)
    emit_read_to_out(a, "w", FLASH_BASE, 8)
    emit_read_to_out(a, "h", FLASH_BASE, 12)
    emit_read_to_out(a, "h", FLASH_BASE + 2, 16)
    emit_read_to_out(a, "h", FLASH_BASE + 0x1C, 20)
    emit_read_to_out(a, "h", FLASH_BASE + 0x1E, 24)
    emit_read_to_out(a, "w", FLASH_BASE + 0x1C, 28)
    emit_sp_cmd(a, 0xF0)
    emit_read_to_out(a, "w", FLASH_BASE, 32)
    emit_read_to_out(a, "w", FLASH_BASE + 0x1C, 36)
    # SST 地址 0x4AAAA/0x45554 别名（手册 Note 4 A11 以上无关）
    emit_sp_unlock(a, UNLOCK1, UNLOCK2)
    emit_sp_cmd(a, 0x90, UNLOCK1)
    emit_read_to_out(a, "w", FLASH_BASE, 40)
    emit_sp_cmd(a, 0xF0, UNLOCK1)
    emit_read_to_out(a, "w", FLASH_BASE, 44)
    # 单周期 CFI
    emit_store16(a, SP_CFI_ADDR, 0x98)
    emit_read_to_out(a, "w", FLASH_BASE + 0x10, 48)
    emit_read_to_out(a, "w", FLASH_BASE + 0x14, 52)
    emit_read_to_out(a, "b", FLASH_BASE + 0x1B, 56)
    emit_read_to_out(a, "w", FLASH_BASE + 0x1C, 60)
    emit_read_to_out(a, "w", FLASH_BASE + 0x20, 64)
    emit_read_to_out(a, "w", FLASH_BASE + 0x24, 68)
    emit_read_to_out(a, "w", FLASH_BASE + 0x28, 72)
    emit_read_to_out(a, "w", FLASH_BASE + 0x2C, 76)
    emit_read_to_out(a, "w", FLASH_BASE + 0x30, 80)
    emit_read_to_out(a, "b", FLASH_BASE + 0x34, 84)
    emit_read_to_out(a, "w", FLASH_BASE, 88)
    emit_read_to_out(a, "w", FLASH_BASE + 0x40, 92)
    emit_read_to_out(a, "w", FLASH_BASE + 0x44, 96)
    emit_read_to_out(a, "w", FLASH_BASE + 0x48, 100)
    emit_read_to_out(a, "w", FLASH_BASE + 0x4C, 104)
    emit_read_to_out(a, "b", FLASH_BASE + 0x50, 108)
    # CFI 内写 0x90/0x70 不退出（仅 F0 退出）
    emit_sp_cmd(a, 0x90)
    emit_read_to_out(a, "w", FLASH_BASE + 0x10, 112)
    emit_sp_cmd(a, 0x70)
    emit_read_to_out(a, "w", FLASH_BASE + 0x10, 116)
    emit_sp_cmd(a, 0xF0)
    emit_read_to_out(a, "b", FLASH_BASE + 0x10, 120)
    emit_read_to_out(a, "w", FLASH_BASE, 124)
    # autoselect 中允许 CFI 命令（Table 10.2 Note 18）
    emit_sp_unlock(a)
    emit_sp_cmd(a, 0x90)
    emit_store16(a, SP_CFI_ADDR, 0x98)
    emit_read_to_out(a, "w", FLASH_BASE + 0x10, 128)
    emit_read_to_out(a, "w", FLASH_BASE, 132)
    emit_sp_cmd(a, 0xF0)
    emit_read_to_out(a, "w", FLASH_BASE, 136)
    # 三周期 AA 55 98 非 Spansion 命令，应被拒绝
    emit_sp_unlock(a)
    emit_sp_cmd(a, 0x98)
    emit_read_to_out(a, "b", FLASH_BASE + 0x10, 140)
    emit_read_to_out(a, "w", FLASH_BASE, 144)
    emit_marker_and_spin(a)

    res = run_prog("sp_id_cfi", a.link(),
                   dict(D300_FLASH_PROFILE="spansion_gl064a",
                        D300_FLASH_STATS="1"), do_reset=True)
    out = res["out"]
    fw = FW_BYTES
    txt = res.get("txt", "")
    txt_r = res.get("txt_reset", "")
    fw_first = struct.unpack_from(">I", fw, 0)[0]
    fw_1c = struct.unpack_from(">I", fw, 0x1C)[0]
    id_word = u32(out, 8)
    check("O1. Spansion 读 ID：mfg=0001h dev=227Eh/2210h/2201h，32 位 base=0x0001227E",
          res.get("marker") == MARK_VAL
          and id_word == 0x0001227E
          and u32(out, 12) == 0x0001 and u32(out, 16) == 0x227E
          and u32(out, 20) == 0x2210 and u32(out, 24) == 0x2201
          and u32(out, 28) == 0x22102201,
          "id=%#x w0=%#x w1=%#x 0e=%#x 0f=%#x w1c=%#x"
          % (id_word, u32(out, 12), u32(out, 16), u32(out, 20),
             u32(out, 24), u32(out, 28)))
    check("O2. Spansion ID 与固件 0x00BF0000 检查不符（高 16 位=0x0001），F0 恢复 ID 字节",
          (id_word & 0xFFFF0000) != 0x00BF0000
          and u32(out, 0) == fw_first and u32(out, 4) == fw_1c
          and u32(out, 32) == fw_first and u32(out, 36) == fw_1c,
          "base=%#x restored=%#x/0x%x" % (id_word, u32(out, 32), u32(out, 36)))
    check("O3. SST 地址 0x4AAAA/0x45554 别名解锁同样进入 Spansion ID 且 F0 恢复",
          u32(out, 40) == 0x0001227E and u32(out, 44) == fw_first
          and "器件 profile=spansion_gl064a" in txt
          and "读 ID 模式 (Spansion" in txt,
          "alias=%#x exit=%#x" % (u32(out, 40), u32(out, 44)))
    check("O4. 单周期 0x98@0xAA 进入 CFI：QRY/0002h/ext=0040h/VCC/器件 ID 镜像",
          u32(out, 48) == 0x51525902 and u32(out, 52) == 0x00400000
          and u32(out, 56) == 0x27 and u32(out, 60) == 0x36000007
          and u32(out, 88) == 0x0001227E
          and "CFI 查询模式 (Spansion" in txt,
          "10=%#x 14=%#x 1b=%#x 1c=%#x base=%#x"
          % (u32(out, 48), u32(out, 52), u32(out, 56), u32(out, 60),
             u32(out, 88)))
    check("O5. Spansion CFI 表：超时/8MiB/x8x16/32B 多字写/8x8KB+127x64KB/厂商扩展",
          u32(out, 64) == 0x070A0001 and u32(out, 68) == 0x05040017
          and u32(out, 72) == 0x02000500 and u32(out, 76) == 0x02070020
          and u32(out, 80) == 0x007E0000 and u32(out, 84) == 0x01
          and u32(out, 92) == 0x50524931 and u32(out, 96) == 0x33080201
          and u32(out, 100) == 0x01040000 and u32(out, 104) == 0x01B5C503
          and u32(out, 108) == 0x01,
          "20=%#x 24=%#x 28=%#x 2c=%#x 30=%#x 34=%#x 40=%#x 44=%#x 48=%#x 4c=%#x 50=%#x"
          % (u32(out, 64), u32(out, 68), u32(out, 72), u32(out, 76),
             u32(out, 80), u32(out, 84), u32(out, 92), u32(out, 96),
             u32(out, 100), u32(out, 104), u32(out, 108)))
    check("O6. Spansion CFI 仅 F0 退出；0x90/0x70 写不退出（忽略），退出恢复原数据",
          u32(out, 112) == 0x51525902 and u32(out, 116) == 0x51525902
          and u32(out, 120) == fw[0x10] and u32(out, 124) == fw_first,
          "after90=%#x after70=%#x exit10=%#x exitbase=%#x"
          % (u32(out, 112), u32(out, 116), u32(out, 120), u32(out, 124)))
    check("O7. autoselect 中写单周期 0x98@0xAA 可切入 CFI，F0 退出恢复",
          u32(out, 128) == 0x51525902 and u32(out, 132) == 0x0001227E
          and u32(out, 136) == fw_first,
          "cfi=%#x mirror=%#x exit=%#x"
          % (u32(out, 128), u32(out, 132), u32(out, 136)))
    check("O8. Spansion 下三周期 AA 55 98 被拒绝并计忽略，不改变数据",
          u32(out, 140) == fw[0x10] and u32(out, 144) == fw_first
          and (last_stat(txt_r, "忽略") or 0) >= 3,
          "10=%#x base=%#x ignore=%s"
          % (u32(out, 140), u32(out, 144), last_stat(txt_r, "忽略")))

    # B. 扇区布局/擦除/编程/SST 扩展拒绝
    b = Asm()
    emit_sp_erase_sector(b, FLASH_BASE + 0x12344)
    emit_read_to_out(b, "b", FLASH_BASE + 0x10000, 0)
    emit_read_to_out(b, "b", FLASH_BASE + 0x12344, 4)
    emit_read_to_out(b, "b", FLASH_BASE + 0x1FFFF, 8)
    emit_read_to_out(b, "b", FLASH_BASE + 0x0FFFF, 12)
    emit_read_to_out(b, "b", FLASH_BASE + 0x20000, 16)
    emit_sp_program_word(b, FLASH_BASE + 0x10000, 0x1234)
    emit_read_to_out(b, "h", FLASH_BASE + 0x10000, 20)
    emit_sp_unlock(b)
    emit_sp_cmd(b, 0x80)
    emit_sp_unlock(b)
    emit_store16(b, FLASH_BASE + 0x10000, 0x50)   # SST 块擦除扩展：应拒绝
    emit_read_to_out(b, "h", FLASH_BASE + 0x10000, 24)
    emit_sp_program_word(b, FLASH_BASE + 0x10000, 0x00F0)
    emit_read_to_out(b, "h", FLASH_BASE + 0x10000, 28)
    emit_sp_program_word(b, FLASH_BASE + 0x1FFFE, 0xABCD)
    emit_read_to_out(b, "h", FLASH_BASE + 0x1FFFE, 32)
    emit_sp_unlock(b)
    emit_sp_cmd(b, 0xB0)
    emit_store8(b, FLASH_BASE + 0x10002, 0x7E)    # SST 字节编程扩展：应拒绝
    emit_read_to_out(b, "b", FLASH_BASE + 0x10002, 36)
    emit_sp_program_word(b, FLASH_BASE + 0x7F0000, 0x1357)
    emit_sp_program_word(b, FLASH_BASE + 0x7F1FFE, 0x2468)
    emit_sp_program_word(b, FLASH_BASE + 0x7F2000, 0x3579)
    emit_sp_program_word(b, FLASH_BASE + 0x7EFFFE, 0x468A)
    emit_read_to_out(b, "h", FLASH_BASE + 0x7F0000, 40)
    emit_read_to_out(b, "h", FLASH_BASE + 0x7F1FFE, 44)
    emit_read_to_out(b, "h", FLASH_BASE + 0x7F2000, 48)
    emit_read_to_out(b, "h", FLASH_BASE + 0x7EFFFE, 52)
    emit_sp_erase_sector(b, FLASH_BASE + 0x7F0124)
    emit_read_to_out(b, "h", FLASH_BASE + 0x7F0000, 56)
    emit_read_to_out(b, "h", FLASH_BASE + 0x7F1FFE, 60)
    emit_read_to_out(b, "h", FLASH_BASE + 0x7F2000, 64)
    emit_read_to_out(b, "h", FLASH_BASE + 0x7EFFFE, 68)
    emit_sp_erase_sector(b, FLASH_BASE + 0x30000, UNLOCK1, UNLOCK2)
    emit_read_to_out(b, "b", FLASH_BASE + 0x30000, 72)
    emit_read_to_out(b, "b", FLASH_BASE + 0x3FFFF, 76)
    emit_read_to_out(b, "b", FLASH_BASE + 0x2FFFF, 80)
    emit_read_to_out(b, "b", FLASH_BASE + 0x40000, 84)
    emit_sp_unlock(b)
    emit_sp_cmd(b, 0x60)                          # SST 整片擦除扩展：应拒绝
    emit_read_to_out(b, "h", FLASH_BASE + 0x1FFFE, 88)
    emit_read_to_out(b, "h", FLASH_BASE + 0x10000, 92)
    emit_marker_and_spin(b)

    res2 = run_prog("sp_geom", b.link(),
                    dict(D300_FLASH_PROFILE="spansion_gl064a"))
    out2 = res2["out"]
    txt2 = res2.get("txt", "")
    fw = FW_BYTES
    check("O9. Spansion 0x30 扇区擦除按 64KB 对齐（0x10000..0x1FFFF），邻区保留",
          res2.get("marker") == MARK_VAL
          and u32(out2, 0) == 0xFF and u32(out2, 4) == 0xFF
          and u32(out2, 8) == 0xFF
          and u32(out2, 12) == fw[0xFFFF]
          and u32(out2, 16) == fw[0x20000]
          and "擦除扇区 0x00050000 len=0x10000（Spansion" in txt2,
          "er=%#x/%#x/%#x prev=%#x next=%#x"
          % (u32(out2, 0), u32(out2, 4), u32(out2, 8),
             u32(out2, 12), u32(out2, 16)))
    check("O10. Spansion 字编程/NOR 1->0 语义/扇区末字，SST 0xB0/0x50 扩展被拒绝",
          u32(out2, 20) == 0x1234 and u32(out2, 24) == 0x1234
          and u32(out2, 28) == 0x0030 and u32(out2, 32) == 0xABCD
          and u32(out2, 36) == 0xFF,
          "w=%#x blk_rej=%#x and=%#x last=%#x b0=%#x"
          % (u32(out2, 20), u32(out2, 24), u32(out2, 28),
             u32(out2, 32), u32(out2, 36)))
    check("O11. R3 top boot：0x7F0000 起 8KB 扇区擦除只擦 8KB，0x7F2000/0x7EFFFE 保留",
          u32(out2, 40) == 0x1357 and u32(out2, 44) == 0x2468
          and u32(out2, 48) == 0x3579 and u32(out2, 52) == 0x468A
          and u32(out2, 56) == 0xFFFF and u32(out2, 60) == 0xFFFF
          and u32(out2, 64) == 0x3579 and u32(out2, 68) == 0x468A
          and "擦除扇区 0x00830000 len=0x2000（Spansion" in txt2,
          "pre=%#x/%#x/%#x/%#x post=%#x/%#x/%#x/%#x"
          % (u32(out2, 40), u32(out2, 44), u32(out2, 48), u32(out2, 52),
             u32(out2, 56), u32(out2, 60), u32(out2, 64), u32(out2, 68)))
    check("O12. Spansion 下 SST 地址别名 0x4AAAA/0x45554 扇区擦除 64KB 同样生效",
          u32(out2, 72) == 0xFF and u32(out2, 76) == 0xFF
          and u32(out2, 80) == fw[0x2FFFF]
          and u32(out2, 84) == fw[0x40000]
          and "擦除扇区 0x00070000 len=0x10000（Spansion" in txt2,
          "er=%#x/%#x prev=%#x next=%#x"
          % (u32(out2, 72), u32(out2, 76), u32(out2, 80), u32(out2, 84)))
    check("O13. Spansion 下 SST 0x60 整片擦除被拒绝（数据未丢）",
          u32(out2, 88) == 0xABCD and u32(out2, 92) == 0x0030,
          "last=%#x first=%#x" % (u32(out2, 88), u32(out2, 92)))
    exp = bytearray(FW_IMG)
    exp[0x10000:0x20000] = b"\xFF" * 0x10000
    exp[0x10000:0x10002] = bytes([0x00, 0x30])
    exp[0x1FFFE:0x20000] = bytes([0xAB, 0xCD])
    exp[0x30000:0x40000] = b"\xFF" * 0x10000
    exp[0x7F0000:0x7F2000] = b"\xFF" * 0x2000
    exp[0x7F2000:0x7F2002] = bytes([0x35, 0x79])
    exp[0x7EFFFE:0x7F0000] = bytes([0x46, 0x8A])
    img2 = res2.get("img", b"")
    check("O14. Spansion 场景 8MB 镜像与预期逐字节一致（记录区/固件区边界正确）",
          len(img2) == FLASH_SIZE and img2 == bytes(exp),
          "len=%d" % len(img2))

    # C. 整片擦除：0x60 扩展拒绝，真实 0x10 序列擦全片
    c = Asm()
    emit_read_to_out(c, "b", FLASH_BASE, 0)
    emit_sp_unlock(c)
    emit_sp_cmd(c, 0x60)
    emit_read_to_out(c, "b", FLASH_BASE, 4)
    emit_sp_chip_erase(c)
    emit_read_to_out(c, "b", FLASH_BASE, 8)
    emit_read_to_out(c, "b", FLASH_BASE + 0x10000, 12)
    emit_read_to_out(c, "b", FLASH_BASE + 0x740000, 16)
    emit_read_to_out(c, "b", FLASH_BASE + 0x7FFFFF, 20)
    emit_read_to_out(c, "w", FLASH_BASE, 24)
    emit_marker_and_spin(c)
    res3 = run_prog("sp_chip", c.link(),
                    dict(D300_FLASH_PROFILE="spansion_gl064a"))
    out3 = res3["out"]
    txt3 = res3.get("txt", "")
    img3 = res3.get("img", b"")
    check("O15. Spansion 下 SST 0x60 不触发整片擦除，固件首字节保持",
          res3.get("marker") == MARK_VAL
          and u32(out3, 0) == FW_BYTES[0] and u32(out3, 4) == FW_BYTES[0],
          "before=%#x after60=%#x" % (u32(out3, 0), u32(out3, 4)))
    check("O16. Spansion 真实整片擦除 AA 55 80 AA 55 10 擦全 8MB 且镜像全 0xFF",
          u32(out3, 8) == 0xFF and u32(out3, 12) == 0xFF
          and u32(out3, 16) == 0xFF and u32(out3, 20) == 0xFF
          and u32(out3, 24) == 0xFFFFFFFF
          and len(img3) == FLASH_SIZE
          and img3 == b"\xFF" * FLASH_SIZE
          and "整片擦除 0x00040000 size=0x800000" in txt3
          and "器件 profile=spansion_gl064a" in txt3,
          "base=%#x 10000=%#x 740000=%#x last=%#x len=%d"
          % (u32(out3, 8), u32(out3, 12), u32(out3, 16), u32(out3, 20),
             len(img3)))

    # D. 时序 profile：显式 spansion / 器件 profile 自动选用 / datasheet 覆盖 / 限时完成
    tcode = Asm()
    emit_sp_erase_sector(tcode, FLASH_BASE + 0x10000)
    emit_marker_and_spin(tcode)

    r1 = run_prog("sp_timing_exp", tcode.link(),
                  dict(D300_FLASH_PROFILE="spansion_gl064a",
                       D300_FLASH_TIMING_PROFILE="spansion"), wait=0.3)
    txt_t1 = r1.get("txt", "")
    check("O17. TIMING_PROFILE=spansion：明细 0.5s/0.5s/64s/60us 与 busy start 500000us",
          r1.get("marker") == MARK_VAL
          and "忙时序 擦除=500000us 编程=60us" in txt_t1
          and "忙时序明细 profile=spansion_gl064a 4K扇区=500000us 64K块=500000us 整片=64000000us 字编程=60us DQ3超时=50us" in txt_t1
          and "busy start op=sector dur_us=500000 off=0x10000 len=0x10000" in txt_t1,
          "marker=%#x" % r1.get("marker", 0))

    r2 = run_prog("sp_timing_auto", tcode.link(),
                  dict(D300_FLASH_PROFILE="spansion_gl064a",
                       D300_FLASH_TIMING="1"), wait=0.3)
    txt_t2 = r2.get("txt", "")
    check("O18. 器件 profile=spansion_gl064a + TIMING=1 未指定 TIMING_PROFILE 自动用 Spansion 值",
          r2.get("marker") == MARK_VAL
          and "忙时序明细 profile=spansion_gl064a 4K扇区=500000us 64K块=500000us 整片=64000000us 字编程=60us DQ3超时=50us" in txt_t2
          and "busy start op=sector dur_us=500000 off=0x10000 len=0x10000" in txt_t2
          and "未知 D300_FLASH_TIMING_PROFILE" not in txt_t2,
          "marker=%#x" % r2.get("marker", 0))

    r3 = run_prog("sp_timing_ds", tcode.link(),
                  dict(D300_FLASH_PROFILE="spansion_gl064a",
                       D300_FLASH_TIMING_PROFILE="datasheet"), wait=0.3)
    txt_t3 = r3.get("txt", "")
    check("O19. 显式 TIMING_PROFILE=datasheet 覆盖 Spansion 自动值（18000/7us）",
          r3.get("marker") == MARK_VAL
          and "忙时序明细 profile=datasheet 4K扇区=18000us 64K块=18000us 整片=40000us 字编程=7us DQ3超时=50us" in txt_t3
          and "busy start op=sector dur_us=18000 off=0x10000 len=0x10000" in txt_t3,
          "marker=%#x" % r3.get("marker", 0))

    d = Asm()
    emit_sp_erase_sector(d, FLASH_BASE + 0x10000)
    emit_poll_nonzero(d, FLASH_BASE + 0x10000, 0, 4)
    emit_read_to_out(d, "b", FLASH_BASE, 8)
    emit_read_to_out(d, "b", FLASH_BASE + 0x1FFFF, 12)
    emit_read_to_out(d, "b", FLASH_BASE + 0x20000, 16)
    emit_sp_program_word(d, FLASH_BASE + 0x10000, 0xAA55)
    emit_read_to_out(d, "h", FLASH_BASE + 0x10000, 20)
    emit_marker_and_spin(d)
    r4 = run_prog("sp_timing_done", d.link(),
                  dict(D300_FLASH_PROFILE="spansion_gl064a",
                       D300_FLASH_TIMING_PROFILE="spansion",
                       D300_FLASH_SECTOR_ERASE_US="15000",
                       D300_FLASH_PROG_US="0"), wait=0.8)
    out4 = r4["out"]
    txt_t4 = r4.get("txt", "")
    exp4 = bytearray(FW_IMG)
    exp4[0x10000:0x20000] = b"\xFF" * 0x10000
    exp4[0x10000:0x10002] = bytes([0xAA, 0x55])
    img4 = r4.get("img", b"")
    sd4 = re.findall(r"busy done off=0x10000 len=0x10000 polls=(\d+)", txt_t4)
    check("O20. Spansion 64KB 擦除受 SECTOR_ERASE_US=15000 控制且轮询完成、镜像正确",
          r4.get("marker") == MARK_VAL
          and u32(out4, 0) > 0 and u32(out4, 4) == 0xFF
          and u32(out4, 8) == FW_BYTES[0]
          and u32(out4, 12) == 0xFF and u32(out4, 16) == FW_BYTES[0x20000]
          and u32(out4, 20) == 0xAA55
          and "忙时序明细 profile=spansion_gl064a 4K扇区=15000us 64K块=500000us 整片=64000000us 字编程=0us" in txt_t4
          and "busy start op=sector dur_us=15000 off=0x10000 len=0x10000" in txt_t4
          and bool(sd4) and int(sd4[-1]) > 0
          and len(img4) == FLASH_SIZE and img4 == bytes(exp4),
          "polls=%d final=%#x half=%#x busy_polls=%s"
          % (u32(out4, 0), u32(out4, 4), u32(out4, 20),
             sd4[-1] if sd4 else 0))

    # E. 默认关负对照：不设 D300_FLASH_PROFILE 时仍为 SST ID/旧 CFI/单周期 0x98 忽略
    e = Asm()
    emit_unlock(e)
    emit_store8(e, UNLOCK1, 0x90)
    emit_read_to_out(e, "w", FLASH_BASE, 0)
    emit_store8(e, UNLOCK1, 0xF0)
    emit_store16(e, SP_CFI_ADDR, 0x98)
    emit_read_to_out(e, "b", FLASH_BASE + 0x10, 4)
    emit_unlock(e)
    emit_store8(e, UNLOCK1, 0x98)
    emit_read_to_out(e, "b", FLASH_BASE + 0x10, 8)
    emit_read_to_out(e, "b", FLASH_BASE + 0x28, 12)
    emit_read_to_out(e, "b", FLASH_BASE + 0x2D, 16)
    emit_store8(e, UNLOCK1, 0xF0)
    emit_read_to_out(e, "w", FLASH_BASE, 20)
    emit_marker_and_spin(e)
    res5 = run_prog("sp_default", e.link(), dict())
    out5 = res5["out"]
    txt5 = res5.get("txt", "")
    fw_first = struct.unpack_from(">I", FW_BYTES, 0)[0]
    check("O21. 默认关：ID 仍 0x00BF234A，旧 CFI 表（0x28=01,0x2D=FF），无 Spansion profile 日志",
          res5.get("marker") == MARK_VAL
          and u32(out5, 0) == 0x00BF234A
          and u32(out5, 8) == 0x51 and u32(out5, 12) == 0x01
          and u32(out5, 16) == 0xFF and u32(out5, 20) == fw_first
          and "spansion_gl064a" not in txt5,
          "id=%#x cfi28=%#x cfi2d=%#x" % (u32(out5, 0), u32(out5, 12),
                                          u32(out5, 16)))
    check("O22. 默认关：单周期 0x98@0xAA 不被接受（忽略并计日志），数据不变",
          u32(out5, 4) == FW_BYTES[0x10]
          and "忽略非命令写" in txt5,
          "10=%#x" % u32(out5, 4))


def main():
    global FW, FW_BYTES, FW_IMG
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
    if len(FW_BYTES) != FW_SIZE:
        print("固件大小不是 7MB: %s (%d)" % (FW, len(FW_BYTES)))
        return 2
    FW_IMG = FW_BYTES + b"\xFF" * (FLASH_SIZE - FW_SIZE)
    os.makedirs(WORK, exist_ok=True)
    print("固件: %s  QEMU: %s" % (FW, QEMU), flush=True)

    try:
        test_basic()
        test_chip()
        test_protect_range()
        test_protect_first_last()
        test_timing()
        test_timing_dq6()
        test_cfi()
        test_dq5_erase_fail()
        test_dq5_prog_fail()
        test_dq5_clear_cmds()
        test_dq5_newop_clear()
        test_dq5_reset_clear()
        test_upper_region()
        test_legacy_migration()
        test_dq2()
        test_dq3()
        test_bad_blocks()
        test_timing_profile()
        test_spansion_profile()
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
