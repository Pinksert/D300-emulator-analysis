#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_fw_update_full.py —— D300 B 段固件升级全流程活体回归

    python3 qemu-fr/tools/probe_fw_update_full.py

覆盖链（全部在 d300-b 客户机内真实执行）：
  1. 自然启动 800 tick 挂载带修改版 B3000112.BIN（Ver.1.13）的 FAT32 CF 镜像；
  2. 仅修补天然运行态缺的 0x9F58D442 bit5（更新菜单就绪位），然后注入调用：
       0x0017A60E()                 扫描 *B300????.BIN* 并 0x17B52E 头校验 -> state=1
       0x0017AE04(0x700000)         整包 7MB 读入 0x80000000
       0x00125A42(0x700000,0x80000000)  CRC16/XMODEM 全包校验（0=通过）
       0x0017AE82()                 与 peer 握手（D44E bit7 -> D44B bit7 + flg3 0x4000）
       0x0014E614()                 SDRAM 0x9F58BCF2 升级例程：
                                     读 ID(0x90) -> 擦除 0xE0000..、0x40000..、0x120000..
                                     -> 逐半字编程 -> 收尾 0x50000104/0x7000000A
                                     握手 + 通道 B 位串行 -> 停在 0x9F58BF88 自旋
  3. 断言 flash 模型写出的镜像与修改版源文件逐字节相同（含 Ver.1.13 与重算 CRC）；
  4. 用新镜像作为 -bios 重新启动 QEMU，验证版本串与启动 PC（持久化重启路径）。

测试替身（均为默认关闭的 QEMU 模型开关，不改变 35/35 基线）：
  D300_FW_STAGE=1          0x80000000 8MiB 暂存 RAM
  D300_FLASH=1/D300_FLASH_IMG  整颗 8MB 可写 SST39VF 风格命令模型 + mmap 持久化镜像
  D300_FW_PEER=1           D44E bit7 -> D44B bit7（搭档 setflg-on-pc 投 flg3 0x4000）
  D300_FW_DEV=1            收尾 0x50000104 bit6 跟随 0x7000000A bit4
  D300_EXPEED=1 + D300_EXPEED_BUS_OTHER=1  0x70000000 端口 + +0x0A 其它位锁存
  D300_TIMER_LVL=0x12 / D300_TIMER_MAX=800 真实中断级；跑完 800 tick 停投，避免
                           更新期间（ILM=0x10 已锁 CPU）的测试节拍打断擦写
"""
import hashlib
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe_natural_fat32 as pnf   # noqa: E402
import probe_fw_update as pfu      # noqa: E402

TID1_TCB = 0x6800013C
TID1_PRI = 14
READY_BITMAP = 0x68000004
READY_HEAD_14 = 0x68000008 + (TID1_PRI - 1) * 8
TRAMP_BASE = 0x9F7F0000
SLOT_BASE = 0x9F7F0200
SENTINEL = 0x9F7F0220
HALT_PC = 0x9F58BF88          # SDRAM 副本 0x2814E4 的 bra *-2 自旋
VER_ADDR = 0x001C2C50
VER_FILE_OFF = VER_ADDR - pfu.BASE
CRC_OFF = 0x006FFFFE


def crc16_xmodem(data):
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def write_mem(g, addr, data):
    off = 0
    while off < len(data):
        chunk = data[off:off + 0x100]
        r = g.xfer(("M%x,%x:%s" % (addr + off, len(chunk), chunk.hex())).encode())
        assert r == b"OK", "M failed @ %#x: %r" % (addr + off, r)
        off += len(chunk)


def write_u32(g, addr, val):
    write_mem(g, addr, struct.pack(">I", val))


def read_u32(g, addr):
    return struct.unpack(">I", g.read(addr, 4))[0]


def make_tramp(targets):
    out = b""
    slot = 0
    for t in targets:
        if isinstance(t, tuple) and t[0] == "ldi":
            _, reg, val = t
            out += bytes([0x9F, 0x80 | reg]) + struct.pack(">I", val)
            continue
        out += bytes.fromhex("9f8c") + struct.pack(">I", t)   # ldi:32 #t, r12
        out += bytes.fromhex("971c")                           # call r12
        out += bytes.fromhex("9f8c") + struct.pack(">I", SLOT_BASE + slot * 4)
        out += bytes.fromhex("14c4")                           # st r12, r4
        slot += 1
    out += bytes.fromhex("9f80") + struct.pack(">I", 0xDEADBEEF)
    out += bytes.fromhex("9f8c") + struct.pack(">I", SENTINEL)
    out += bytes.fromhex("14c0")                               # st r12, r0
    out += bytes.fromhex("e0ff")                               # spin
    return out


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

    def pc(self):
        txt = self.cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", txt)
        return int(m.group(1), 16) if m else None


def start_qemu(env, log, mon_sock, bios, port):
    try:
        os.remove(log)
    except OSError:
        pass
    try:
        os.remove(mon_sock)
    except OSError:
        pass
    cmd = [pnf.QEMU, "-M", "d300-b"]
    if bios is not None:
        cmd += ["-bios", bios]
    cmd += ["-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none",
            "-monitor", "unix:%s,server=on,wait=off" % mon_sock,
            "-d", "unimp,guest_errors", "-D", log,
            "-global", "fr-cpu.setflg-on-pc=0x17AEC4",
            "-global", "fr-cpu.setflg-id=3",
            "-global", "fr-cpu.setflg-bits=0x4000"]
    return subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def check(name, cond, detail=""):
    print("%s  %-68s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""))
    if not cond:
        raise AssertionError("%s: %s" % (name, detail))


def main():
    profile, _rest = pfu.parse_flash_profile(sys.argv[1:])
    is_spn = (profile == "spansion_gl064a")
    if is_spn:
        print("[fw_full] flash profile = %s" % profile)
    if not os.path.exists(pnf.FW) or not os.path.exists(pnf.QEMU):
        print("缺少固件或 QEMU")
        return 2
    os.makedirs(pnf.WORK, exist_ok=True)

    fw = open(pnf.FW, "rb").read()
    mod = bytearray(fw)
    check("P0. 原始固件版本串为 Ver.1.12 ", fw[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.12 ", repr(fw[VER_FILE_OFF:VER_FILE_OFF + 9]))
    mod[VER_FILE_OFF + 7] = ord("3")          # 1.12 -> 1.13
    old_crc = struct.unpack(">H", fw[CRC_OFF:CRC_OFF + 2])[0]
    check("P1. 原始固件 CRC16/XMODEM 一致", old_crc == crc16_xmodem(fw[:CRC_OFF]),
          "%04x" % old_crc)
    new_crc = crc16_xmodem(mod[:CRC_OFF])
    struct.pack_into(">H", mod, CRC_OFF, new_crc)
    mod = bytes(mod)
    check("P2. 修改后固件版本串 Ver.1.13 且 CRC 重算", mod[VER_ADDR - pfu.BASE:VER_ADDR - pfu.BASE + 9] == b"Ver.1.13 " and new_crc != old_crc,
          "%04x" % new_crc)

    img = os.path.join(pnf.WORK, "fw_full_src.img")
    pfu.build_fw_image(img, mod)
    flash_out = os.path.join(pnf.WORK, "fw_full_flash.bin")
    try:
        os.remove(flash_out)
    except OSError:
        pass

    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=img, D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_LVL="0x12",
        D300_TIMER_MAX="800",
        D300_FW_STAGE="1", D300_FLASH="1", D300_FLASH_LOG="1",
        D300_FLASH_IMG=flash_out,
        D300_FLASH_PROFILE=pfu.flash_profile_env(profile),
        D300_FW_PEER="1", D300_FW_PEER_LOG="1",
        D300_FW_DEV="1", D300_EXPEED="1", D300_EXPEED_BUS_OTHER="1",
        D300_COLD_RESET="1", D300_COLD_RESET_LOG="1",
    )
    port = pnf.free_port()
    log = os.path.join(pnf.WORK, "fw_full.log")
    mon_sock = "/tmp/d300_fw_full_mon.sock"
    p = start_qemu(env, log, mon_sock, pnf.FW, port)
    g = None
    try:
        g = pnf.Gdb(port)
        g.cont()
        dl = time.time() + 30.0
        while time.time() < dl:
            try:
                txt = open(log, errors="replace").read()
            except OSError:
                txt = ""
            m = re.findall(r"FR-TICK:.*\(#(\d+)\)", txt)
            if m and int(m[-1]) >= 800:
                break
            time.sleep(0.05)
        g.interrupt()
        check("1. 自然启动挂载 FAT32 卷 fs=3", g.read(0x9F5AF21C + 0x33, 1)[0] == 3)
        vol = g.read(0x9F5AF21C + 0x33, 1)[0]

        # 只修补天然运行态缺的更新就绪位 bit5
        write_mem(g, 0x9F58D442, bytes([g.read(0x9F58D442, 1)[0] | 0x20]))

        seq = [
            0x0017A60E,
            ("ldi", 4, 0x00700000), 0x0017AE04,
            ("ldi", 4, 0x00700000), ("ldi", 5, 0x80000000), 0x00125A42,
            0x0017AE82,
            0x0014E614,
        ]
        tr = make_tramp(seq)
        write_mem(g, TRAMP_BASE, tr)
        for i in range(6):
            write_u32(g, SLOT_BASE + i * 4, 0xAAAAAAAA)
        write_u32(g, SENTINEL, 0)
        # 劫持 tid=1（同 probe_fw_update_inject.py）
        t1_sp = read_u32(g, TID1_TCB + 0x18)
        t1_tw0 = read_u32(g, TID1_TCB + 0x00)
        t1_tw1 = read_u32(g, TID1_TCB + 0x04)
        write_u32(g, t1_tw1 + 0x00, t1_tw0)
        write_u32(g, t1_tw0 + 0x04, t1_tw1)
        write_u32(g, TID1_TCB + 0x08, 1)
        write_u32(g, t1_sp, TRAMP_BASE)
        write_u32(g, TID1_TCB + 0x00, READY_HEAD_14)
        write_u32(g, TID1_TCB + 0x04, READY_HEAD_14)
        write_u32(g, READY_HEAD_14 + 0x00, TID1_TCB)
        write_u32(g, READY_HEAD_14 + 0x04, TID1_TCB)
        write_u32(g, READY_BITMAP, read_u32(g, READY_BITMAP) | (0x80000000 >> (TID1_PRI - 1)))
        write_mem(g, 0x44, b"\x01")
        g.cont()

        hmp = Hmp(mon_sock)
        dl = time.time() + 90.0
        pc = None
        while time.time() < dl:
            time.sleep(0.5)
            pc = hmp.pc()
            if pc == HALT_PC:
                break
        check("2. 升级例程执行到 SDRAM 0x9F58BF88 终端自旋", pc == HALT_PC, "pc=%s" % (hex(pc) if pc else None))

        # 用 HMP xp 读回前四个调用的返回值（halt 自旋里 gdbstub 不再响应）
        resp = hmp.cmd("xp /6wx 0x9F7F0200", wait=0.3)
        hexes = re.findall(r"0x([0-9a-fA-F]{8})", resp)
        if hexes and int(hexes[0], 16) == SLOT_BASE:
            hexes = hexes[1:]
        slots = tuple(int(x, 16) for x in hexes[:6]) + (0,)
        check("3. 0x17A60E=1 / 0x17AE04=1 / 0x125A42=0 / 0x17AE82=1",
              slots[0] == 1 and slots[1] == 1 and slots[2] == 0 and slots[3] == 1,
              str([hex(x) for x in slots]))

        # flash 镜像最终：低 7MB 逐字节等于修改版源，上 1MB 记录区保持擦除态 0xFF
        out = open(flash_out, "rb").read()
        check("4. 新 flash 8MB 镜像低 7MB 逐字节等于修改版源、上 1MB 全 0xFF",
              len(out) == 0x800000 and out[:len(mod)] == mod
              and out[len(mod):] == b"\xFF" * 0x100000,
              "len=%d sha=%s" % (len(out), hashlib.sha256(out).hexdigest()[:12]))
        check("5. 新镜像内版本串为 Ver.1.13 ", out[VER_ADDR - pfu.BASE:VER_ADDR - pfu.BASE + 9] == b"Ver.1.13 ")
        logtxt = open(log, errors="replace").read()
        check("6. 日志含擦除/编程/peer 应答/收尾 EXPEED-B 帧",
              ("FR-FLASH: 擦除扇区" in logtxt and "FR-FLASH: 编程" in logtxt
               and "FR-FWPEER: 应答 0x9F58D44B=0x80" in logtxt
               and "FR-EXPEED-B: 帧 0" in logtxt))

        if is_spn:
            check("6s1. 日志为 spansion_gl064a，固件 ID 检查读回 0001/227E/2210/2201 走通用分支",
                  "FR-FLASH: 器件 profile=spansion_gl064a" in logtxt
                  and "FR-FLASH: 读 ID 模式 (Spansion mfg=0001 dev=227e/2210/2201)" in logtxt
                  and "FR-FLASH: 擦除扇区 0x000e0000 len=0x10000（Spansion，第 1 次）" in logtxt)
            st = [(int(m.group(1), 16), int(m.group(2), 16))
                  for m in re.finditer(
                      r"FR-FLASH: store #\d+ pc=0x[0-9a-f]+ addr=0x([0-9a-f]+) "
                      r"val=0x([0-9a-f]+) size=2 state=\d+", logtxt)]
            exp_st = [(0x4AAAA, 0xAA), (0x45554, 0x55), (0x4AAAA, 0x90),
                      (0x40AAA, 0xF0),
                      (0x40AAA, 0xAA), (0x40554, 0x55), (0x40AAA, 0x80),
                      (0x40AAA, 0xAA), (0x40554, 0x55), (0xE0000, 0x30)]
            check("6s2. Spansion 存储序列：0x4AAAA/0x45554 ID 检查→0x40AAA/0x40554 擦除 0xE0000",
                  len(st) >= len(exp_st) and st[:len(exp_st)] == exp_st,
                  "%d/%d head=%s" % (len(st), len(exp_st),
                                     ",".join("%x:%x" % x for x in st[:8])))
            er_spn = re.findall(
                r"FR-FLASH: 擦除扇区 0x([0-9a-f]+) len=0x([0-9a-f]+)（Spansion，第 (\d+) 次）",
                logtxt)
            check("6s3. Spansion 擦除日志：64KB 扇区 16 条（0xE0000 起）、无忽略/忙时写",
                  len(er_spn) == 16
                  and all(l == "10000" for _, l, _ in er_spn)
                  and er_spn[0] == ("000e0000", "10000", "1")
                  and "忽略非命令写" not in logtxt
                  and "WARNING store while busy" not in logtxt,
                  "lines=%d first=%s" % (len(er_spn),
                                         er_spn[0] if er_spn else None))

        # 同进程冷复位：D300_COLD_RESET=1 清 RAM（flash shadow 保留），
        # CPU 复位向量从新 flash 镜像取出，重新跑固件并离开升级自旋。
        hmp.cmd("system_reset", wait=0.3)
        dl2 = time.time() + 5.0
        pc_rst = None
        while time.time() < dl2:
            time.sleep(0.25)
            pc_rst = hmp.pc()
            if pc_rst not in (None, HALT_PC, 0, 0xFFFFFFFF):
                break
        logtxt2 = open(log, errors="replace").read()
        check("6b. 冷复位（清 RAM、flash shadow 保留）后从新镜像重新启动离开升级自旋",
              pc_rst not in (None, HALT_PC, 0, 0xFFFFFFFF)
              and "D300: 冷复位清零" in logtxt2,
              "pc=%s" % (hex(pc_rst) if pc_rst is not None else None))

    finally:
        if g is not None:
            g.close()
        p.terminate()
        try:
            p.wait(timeout=2)
        except Exception:
            p.kill()

    # 持久化重启路径：新镜像低 7MB 作为 -bios 启动
    reboot = os.path.join(pnf.WORK, "fw_full_reboot.bin")
    with open(reboot, "wb") as f:
        f.write(open(flash_out, "rb").read()[:len(mod)])
    port2 = pnf.free_port()
    log2 = os.path.join(pnf.WORK, "fw_full_reboot.log")
    mon2 = "/tmp/d300_fw_full_mon2.sock"
    env2 = pnf.base_env(D300_TIMER_TICK="1", D300_TIMER_MS="5",
                        D300_TIMER_MAX="60", D300_DISPATCH="1")
    p2 = start_qemu(env2, log2, mon2, reboot, port2)
    g2 = None
    try:
        g2 = pnf.Gdb(port2)
        ver = g2.read(VER_ADDR, 32).split(b"\x00")[0]
        check("7. 重启加载新镜像：0x1C2C50 版本串为 Ver.1.13 ", ver.startswith(b"Ver.1.13 "), repr(ver))
        g2.cont()
        time.sleep(0.8)
        pc2 = Hmp(mon2).pc()
        g2.interrupt()
        check("8. 新镜像可启动（PC 离开复位桩且非 0xffffffff）", pc2 not in (None, 0, 0xFFFFFFFF), "pc=%s" % (hex(pc2) if pc2 else None))
    finally:
        if g2 is not None:
            g2.close()
        p2.terminate()
        try:
            p2.wait(timeout=2)
        except Exception:
            p2.kill()

    # 持久化断电冷启动：不传 -bios，D300_FLASH_BOOT=1 直接从 D300_FLASH_IMG 8MB 镜像启动
    port3 = pnf.free_port()
    log3 = os.path.join(pnf.WORK, "fw_full_flashboot.log")
    mon3 = "/tmp/d300_fw_full_mon3.sock"
    env3 = pnf.base_env(D300_FLASH="1", D300_FLASH_IMG=flash_out,
                        D300_FLASH_BOOT="1", D300_FLASH_LOG="1",
                        D300_TIMER_TICK="1", D300_TIMER_MS="5",
                        D300_TIMER_MAX="60", D300_DISPATCH="1")
    p3 = start_qemu(env3, log3, mon3, None, port3)
    g3 = None
    try:
        g3 = pnf.Gdb(port3)
        ver3 = g3.read(VER_ADDR, 32).split(b"\x00")[0]
        entry = struct.unpack(">I", mod[0xEFFFC - pfu.BASE:0xEFFFC - pfu.BASE + 4])[0]
        ver_exp = mod[VER_ADDR - pfu.BASE:VER_ADDR - pfu.BASE + 32].split(b"\x00")[0]
        check("9. 无 -bios 冷启动：从持久化 flash 镜像装载版本串 Ver.1.13 ",
              ver3.startswith(b"Ver.1.13 ") and ver3 == ver_exp, repr(ver3))
        pc_reset = Hmp(mon3).pc()
        g3.cont()
        time.sleep(0.8)
        pc3 = Hmp(mon3).pc()
        g3.interrupt()
        check("10. 无 -bios 冷启动：复位向量取自 flash 镜像（PC==entry）并正常运行",
              pc_reset == entry and pc3 not in (None, 0, 0xFFFFFFFF) and pc3 != HALT_PC,
              "pc_reset=%s entry=%#x pc=%s" % (hex(pc_reset) if pc_reset else None, entry,
                                               hex(pc3) if pc3 else None))
        log3txt = open(log3, errors="replace").read()
        check("11. 冷启动日志无'未指定 -bios'警告且 flash 模型启用",
              "FR-FLASH: 模型启用" in log3txt and "未指定 -bios" not in log3txt)
    finally:
        if g3 is not None:
            g3.close()
        p3.terminate()
        try:
            p3.wait(timeout=2)
        except Exception:
            p3.kill()

    print("\nPASS：D300 B 固件升级全流程（扫描/读包/CRC/握手/擦写/收尾/重启/无-bios 冷启动）全部成立（%d 项）"
          % (15 if is_spn else 12))
    return 0


if __name__ == "__main__":
    sys.exit(main())
