#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_fw_update_inject.py —— 在 d300-b 客户机内强行注入调用 0x0017B52E（活体实测）

    python3 qemu-fr/tools/probe_fw_update_inject.py

流程（不改动 QEMU 二进制，也不修改固件镜像）：
  1. 用最小自然启动开关跑到 tick 800，确认 FAT32 A: 卷已挂载（fs=3）。
  2. 通过 gdbstub 将 26 字节 FR 跳板写入 SDRAM 0x9F7F0000，将 dirent 写入
     0x9F7F0100，并劫持空闲等待中的 tid=1（0x6800013c, pri=14）：
       - 从原等待队列摘除 tid=1，置 state=1，覆写保存 PC 为 0x9F7F0000
       - 挂入 ready_queue[14]（0x68000070），置 ready_bitmap bit(14) 与 0x44=1
  3. 恢复运行等待 0x9F7F0204 == 0xDEADBEEF 哨兵，读回：
       - 返回值（0x9F7F0200）、全局标志（0x9F59F8B8）
       - 拼接路径（0x9F59F90A）、版本/签名缓冲区（0x9F59F8EA）
       - 调用期间新增的真实 ATA READ LBA 记录（预期 5789 / 7478）
  4. 三组对照：
       - good     (size=0x700000, 合法签名) -> ret=1, 0x9F59F8B8=1, 4 条 READ
       - bad_sig  (size=0x700000, 篡改1字节) -> ret=0, 0x9F59F8B8 保持哨兵 0x5A5A5A5A, 2 条 READ
       - bad_size (size=0x6fffff)            -> ret=0, 0x9F59F8B8 保持哨兵 0x5A5A5A5A, 0 条 READ
"""
import os
import re
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe_fw_update as pfu       # noqa: E402
import probe_natural_fat32 as pnf   # noqa: E402

# FR 跳板：r4=0x9F7F0100 -> call 0x0017B52E -> [0x9F7F0200]=r4 -> [0x9F7F0204]=0xDEADBEEF -> spin
TRAMP = b"".join([
    bytes.fromhex("9f849f7f0100"),  # ldi:32 #0x9F7F0100, r4
    bytes.fromhex("9f8c0017b52e"),  # ldi:32 #0x0017B52E, r12
    bytes.fromhex("971c"),          # call r12
    bytes.fromhex("9f8c9f7f0200"),  # ldi:32 #0x9F7F0200, r12
    bytes.fromhex("14c4"),          # st r12, r4
    bytes.fromhex("9f80deadbeef"),  # ldi:32 #0xDEADBEEF, r0
    bytes.fromhex("9f8c9f7f0204"),  # ldi:32 #0x9F7F0204, r12
    bytes.fromhex("14c0"),          # st r12, r0
    bytes.fromhex("e0ff"),          # bra *-2
])

TID1_TCB = 0x6800013C
TID1_PRI = 14
READY_BITMAP = 0x68000004
READY_HEAD_14 = 0x68000008 + (TID1_PRI - 1) * 8  # 0x68000070


def write_mem(g, addr, data):
    off = 0
    while off < len(data):
        chunk = data[off:off + 0x100]
        r = g.xfer(f"M{addr + off:x},{len(chunk):x}:{chunk.hex()}".encode())
        assert r == b"OK", f"M failed @ {addr + off:#x}: {r}"
        off += len(chunk)


def write_u32(g, addr, val):
    write_mem(g, addr, struct.pack(">I", val))


def read_u32(g, addr):
    return struct.unpack(">I", g.read(addr, 4))[0]


def run_inject(label, img_path, dirent_size, bios_path=None):
    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=img_path, D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_MAX="1200", D300_CF_LOG="1",
    )
    port = pnf.free_port()
    log = os.path.join(pnf.WORK, f"inj_{label}.log")
    if os.path.exists(log):
        os.remove(log)
    p = subprocess.Popen(
        [pnf.QEMU, "-M", "d300-b", "-bios", bios_path or pnf.FW, "-S",
         "-gdb", f"tcp:127.0.0.1:{port}", "-display", "none", "-serial", "none",
         "-monitor", "none", "-d", "unimp,guest_errors", "-D", log],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    g = pnf.Gdb(port)
    try:
        g.cont()
        dl = time.time() + 15.0
        while time.time() < dl:
            if os.path.exists(log):
                t = open(log, errors="replace").read()
                if re.search(r"FR-TICK:.*\(#(80[0-9]|8[1-9]\d)\)", t):
                    break
            time.sleep(0.05)
        g.interrupt()

        fs_type = g.read(0x9F5AF21C + 0x33, 1)[0]
        assert fs_type == 3, f"A: not mounted (fs={fs_type})"

        pre_txt = open(log, errors="replace").read()
        pre_cmds = len(re.findall(r"FR-CF: ch0 CMD=", pre_txt))
        pre_writes = len(re.findall(r"DMA WRITE", pre_txt))

        write_mem(g, 0x9F7F0000, TRAMP)
        dirent = bytearray(0x40)
        dirent[0:13] = b"B3000112.BIN\x00"
        struct.pack_into(">I", dirent, 0x14, dirent_size)
        write_mem(g, 0x9F7F0100, bytes(dirent))
        write_u32(g, 0x9F7F0200, 0xAAAAAAAA)
        write_u32(g, 0x9F7F0204, 0x00000000)
        write_u32(g, 0x9F59F8B8, 0x5A5A5A5A)  # 哨兵：区分“未改写”与“显式写 0”
        write_mem(g, 0x9F59F8EA, b"\x00" * 0x20)
        write_mem(g, 0x9F59F90A, b"\x00" * 0x20)

        # 劫持 tid=1 切入跳板
        t1_sp = read_u32(g, TID1_TCB + 0x18)
        t1_tw0 = read_u32(g, TID1_TCB + 0x00)
        t1_tw1 = read_u32(g, TID1_TCB + 0x04)
        write_u32(g, t1_tw1 + 0x00, t1_tw0)
        write_u32(g, t1_tw0 + 0x04, t1_tw1)
        write_u32(g, TID1_TCB + 0x08, 0x00000001)
        write_u32(g, t1_sp, 0x9F7F0000)
        write_u32(g, TID1_TCB + 0x00, READY_HEAD_14)
        write_u32(g, TID1_TCB + 0x04, READY_HEAD_14)
        write_u32(g, READY_HEAD_14 + 0x00, TID1_TCB)
        write_u32(g, READY_HEAD_14 + 0x04, TID1_TCB)
        write_u32(g, READY_BITMAP, read_u32(g, READY_BITMAP) | (0x80000000 >> (TID1_PRI - 1)))
        write_mem(g, 0x44, b"\x01")

        g.cont()
        done = False
        for _ in range(80):
            time.sleep(0.05)
            g.interrupt()
            if read_u32(g, 0x9F7F0204) == 0xDEADBEEF:
                done = True
                break
            g.cont()

        ret = read_u32(g, 0x9F7F0200)
        flag_ok = read_u32(g, 0x9F59F8B8)
        ver_buf = g.read(0x9F59F8EA, 0x20).split(b"\x00")[0]
        path_buf = g.read(0x9F59F90A, 0x20).split(b"\x00")[0]
        post_txt = open(log, errors="replace").read()
        new_cmds = re.findall(r"FR-CF: ch0 CMD=0x([0-9A-F]+) LBA=(\d+) CNT=(\d+)", post_txt)[pre_cmds:]
        new_writes = len(re.findall(r"DMA WRITE", post_txt)) - pre_writes
        return {
            "done": done, "ret": ret, "flag_ok": flag_ok,
            "ver_buf": ver_buf, "path_buf": path_buf, "new_cmds": new_cmds,
            "new_writes": new_writes,
        }
    finally:
        g.close()
        p.terminate()
        try:
            p.wait(timeout=2)
        except Exception:
            p.kill()


def main():
    fw = open(pnf.FW, "rb").read()
    os.makedirs(pnf.WORK, exist_ok=True)
    good_img = os.path.join(pnf.WORK, "fw_good.img")
    bad_img = os.path.join(pnf.WORK, "fw_bad.img")
    pfu.build_fw_image(good_img, fw)
    fw_bad = bytearray(fw)
    sig_ptr = struct.unpack(">I", fw[pfu.SIG_OFF:pfu.SIG_OFF + 4])[0]
    fw_bad[sig_ptr - pfu.BASE] ^= 0x01
    pfu.build_fw_image(bad_img, bytes(fw_bad))

    lba_ptr = str(pfu.cluster_to_lba(5) + (pfu.SIG_OFF // pfu.SECTOR))
    lba_str = str(pfu.cluster_to_lba(5) + ((sig_ptr - pfu.BASE) // pfu.SECTOR))

    g_res = run_inject("good", good_img, 0x00700000)
    pnf.check("I1. good: 客户机跳板执行完毕", g_res["done"])
    pnf.check("I2. good: 返回 1 且 0x9F59F8B8 由哨兵改为 1", g_res["ret"] == 1 and g_res["flag_ok"] == 1, str(g_res))
    pnf.check("I3. good: 路径拼出 A:\\B3000112.BIN", g_res["path_buf"] == b"A:\\B3000112.BIN", repr(g_res["path_buf"]))
    pnf.check("I4. good: 版本缓冲前 9 字节为 Ver.1.12 ", g_res["ver_buf"].startswith(b"Ver.1.12 "), repr(g_res["ver_buf"]))
    pnf.check(f"I5. good: 发起 4 条 ATA READ ({lba_ptr}/{lba_str} x2) 且零 DMA WRITE",
              g_res["new_cmds"] == [("20", lba_ptr, "1"), ("20", lba_str, "1"), ("20", lba_ptr, "1"), ("20", lba_str, "1")] and g_res["new_writes"] == 0,
              str(g_res))

    b_res = run_inject("bad_sig", bad_img, 0x00700000)
    pnf.check("I6. bad_sig: 返回 0 且 0x9F59F8B8 保持哨兵 0x5A5A5A5A", b_res["done"] and b_res["ret"] == 0 and b_res["flag_ok"] == 0x5A5A5A5A, str(b_res))
    pnf.check(f"I7. bad_sig: 缓冲读到 E300FirmwareSignature（2 条 READ 后拒验，零 DMA WRITE）",
              b_res["ver_buf"] == b"E300FirmwareSignature" and b_res["new_cmds"] == [("20", lba_ptr, "1"), ("20", lba_str, "1")] and b_res["new_writes"] == 0,
              str(b_res))

    s_res = run_inject("bad_size", good_img, 0x006FFFFF)
    pnf.check("I8. bad_size: 返回 0 且 0x9F59F8B8 保持哨兵 / 0 条 ATA / 未拼路径",
              s_res["done"] and s_res["ret"] == 0 and s_res["flag_ok"] == 0x5A5A5A5A and s_res["new_cmds"] == [] and s_res["new_writes"] == 0 and s_res["path_buf"] == b"",
              str(s_res))

    bios111 = os.path.join(HERE, "..", "..", "data", "B3000111.bin")
    total = 8
    if os.path.exists(bios111):
        c_res = run_inject("cross_111_to_112", good_img, 0x00700000, bios_path=bios111)
        pnf.check(
            "I9. cross(1.11->1.12): 返回 1、0x9F59F8B8 改为 1、版本为 Ver.1.12 （非本机 1.11）且零写",
            c_res["done"] and c_res["ret"] == 1 and c_res["flag_ok"] == 1
            and c_res["ver_buf"].startswith(b"Ver.1.12 ")
            and c_res["new_cmds"] == [("20", lba_ptr, "1"), ("20", lba_str, "1"), ("20", lba_ptr, "1"), ("20", lba_str, "1")]
            and c_res["new_writes"] == 0,
            str(c_res),
        )
        total = 9

    print(f"\nPASS：客户机内注入调用 0x0017B52E 全部成立（{total} 项）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
