#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_fw_update_faults.py —— Flash 忙轮询/故障/掉电与 CF 读错误回归探针。

用法：
  QEMU=/path/to/qemu-system-fr BIOS=/path/to/B3000112.bin \
    python3 qemu-fr/tools/probe_fw_update_faults.py [--flash-profile sst|spansion_gl064a]

  --flash-profile 默认 sst（不传 D300_FLASH_PROFILE，行为与基线一致）；
  也可用环境变量 D300_FLASH_PROFILE 指定。

覆盖（全部使用默认关闭的可选开关，零作弊硬编码）：
  1. D300_FLASH_TIMING=1 + D300_FLASH_DQ6=1 ：验证固件轮询循环真实通过
     DQ6/DQ7 忙时序（busy done 日志 polls>0）完成升级且镜像一致；
  2. D300_FLASH_POWEROFF_AT_ERASE=5 ：验证擦除中途掉电（exit 42）及向量区已落盘擦成 0xFF；
  3. D300_FLASH_PROG_FAIL_AT=100    ：验证单字写失败后原厂升级例程静默完成（diff=2B）；
  4. D300_FLASH_ERASE_FAIL_AT=1     ：验证首扇区擦除失败（锁存 DQ5=1）后原厂例程仍完成
     （SST 达 HALT_PC、Spansion 停在升级库区间）且 diff=0；
  5. D300_CF_ERR_ON_READ=3          ：验证 CF 读错误 #3 返回 status=0x51（ERR/ABRT）后系统
     不崩溃且卷表维持 FAT32 (fs=3)。
"""
import binascii
import os
import re
import struct
import sys
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import probe_fw_update_full as pf
import probe_natural_fat32 as pnf
import probe_fw_update as pfu

FLASH_BASE = 0x40000          # flash 在 CPU 地址空间的基址；镜像偏移 = 绝对地址 - 基址
UPDATER_LO = 0x9F58BC20       # SDRAM 升级库区间（ROM 0x28117C 起）
UPDATER_HI = 0x9F58C500

def check(name, cond, detail=""):
    tag = "PASS" if cond else "FAIL"
    print(f"{tag}  {name:<58} {detail}")
    return bool(cond)


def make_mod_ver113(orig):
    mod = bytearray(orig)
    idx = mod.index(b"Ver.1.12 ")
    mod[idx:idx + 9] = b"Ver.1.13 "
    crc = binascii.crc_hqx(bytes(mod[:-2]), 0)
    mod[-2:] = struct.pack(">H", crc)
    return bytes(mod)


def run_fw_case(name, img, mod, extra_env, inject=True, timeout_s=25.0,
                 profile="sst"):
    flash_out = os.path.join(pnf.WORK, f"fault_flash_{name}.bin")
    if os.path.exists(flash_out):
        os.remove(flash_out)
    log = os.path.join(pnf.WORK, f"fault_{name}.log")
    mon_sock = f"/tmp/d300_pff_{name}.sock"
    if os.path.exists(mon_sock):
        os.remove(mon_sock)
    port = pnf.free_port()
    env_kw = dict(
        D300_CF="1", D300_CF_IMG=img, D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_LVL="0x12",
        D300_TIMER_MAX="800",
        D300_FW_STAGE="1", D300_FLASH="1", D300_FLASH_LOG="1",
        D300_FLASH_IMG=flash_out,
        D300_FLASH_PROFILE=pfu.flash_profile_env(profile),
        D300_FW_PEER="1", D300_FW_PEER_LOG="1",
        D300_FW_DEV="1", D300_EXPEED="1", D300_EXPEED_BUS_OTHER="1",
    )
    env_kw.update(extra_env)
    env = pnf.base_env(**env_kw)
    p = pf.start_qemu(env, log, mon_sock, pnf.FW, port)
    g = None
    pc = None
    exited_rc = None
    try:
        g = pnf.Gdb(port)
        g.cont()
        dl = time.time() + 30.0
        while time.time() < dl:
            if p.poll() is not None:
                exited_rc = p.returncode
                break
            try:
                txt = open(log, errors="replace").read()
            except OSError:
                txt = ""
            m = re.findall(r"FR-TICK:.*\(#(\d+)\)", txt)
            if m and int(m[-1]) >= 800:
                break
            time.sleep(0.05)

        if not inject and exited_rc is None:
            g.interrupt()
            vol = g.read(0x9F5AF21C + 0x33, 1)[0]
            logtxt = open(log, errors="replace").read() if os.path.exists(log) else ""
            return {"rc": exited_rc, "pc": None, "vol": vol, "log": logtxt, "raw": b""}

        if exited_rc is None and inject:
            g.interrupt()
            pf.write_mem(g, 0x9F58D442, bytes([g.read(0x9F58D442, 1)[0] | 0x20]))
            seq = [
                0x0017A60E,
                ("ldi", 4, 0x00700000), 0x0017AE04,
                ("ldi", 4, 0x00700000), ("ldi", 5, 0x80000000), 0x00125A42,
                0x0017AE82,
                0x0014E614,
            ]
            pf.write_mem(g, pf.TRAMP_BASE, pf.make_tramp(seq))
            for i in range(6):
                pf.write_u32(g, pf.SLOT_BASE + i * 4, 0xAAAAAAAA)
            pf.write_u32(g, pf.SENTINEL, 0)
            t1_sp = pf.read_u32(g, pf.TID1_TCB + 0x18)
            t1_tw0 = pf.read_u32(g, pf.TID1_TCB + 0x00)
            t1_tw1 = pf.read_u32(g, pf.TID1_TCB + 0x04)
            pf.write_u32(g, t1_tw1 + 0x00, t1_tw0)
            pf.write_u32(g, t1_tw0 + 0x04, t1_tw1)
            pf.write_u32(g, pf.TID1_TCB + 0x08, 1)
            pf.write_u32(g, t1_sp, pf.TRAMP_BASE)
            pf.write_u32(g, pf.TID1_TCB + 0x00, pf.READY_HEAD_14)
            pf.write_u32(g, pf.TID1_TCB + 0x04, pf.READY_HEAD_14)
            pf.write_u32(g, pf.READY_HEAD_14 + 0x00, pf.TID1_TCB)
            pf.write_u32(g, pf.READY_HEAD_14 + 0x04, pf.TID1_TCB)
            pf.write_u32(
                g, pf.READY_BITMAP,
                pf.read_u32(g, pf.READY_BITMAP) | (0x80000000 >> (pf.TID1_PRI - 1)),
            )
            pf.write_mem(g, 0x44, b"\x01")
            g.cont()
            hmp = pf.Hmp(mon_sock)
            dl = time.time() + timeout_s
            pc_hist = []
            while time.time() < dl:
                if p.poll() is not None:
                    exited_rc = p.returncode
                    break
                time.sleep(0.5)
                try:
                    pc = hmp.pc()
                except OSError:
                    exited_rc = p.poll()
                    break
                if pc is not None:
                    pc_hist.append(pc)
                if pc == pf.HALT_PC:
                    break
    finally:
        if g:
            try:
                g.close()
            except Exception:
                pass
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()
        if os.path.exists(mon_sock):
            os.remove(mon_sock)

    logtxt = open(log, errors="replace").read() if os.path.exists(log) else ""
    raw = Path(flash_out).read_bytes() if os.path.exists(flash_out) else b""
    return {"rc": exited_rc, "pc": pc, "vol": None, "log": logtxt, "raw": raw,
            "pc_hist": locals().get("pc_hist", [])}


def main():
    if not os.path.exists(pnf.FW) or not os.path.exists(pnf.QEMU):
        print("缺少固件或 QEMU")
        return 2
    profile, _rest = pfu.parse_flash_profile(sys.argv[1:])
    is_spn = profile == "spansion_gl064a"
    if is_spn:
        print("[fw_faults] flash profile = %s" % profile)
    img = os.path.join(pnf.WORK, "fw_full_src.img")
    if not os.path.exists(img):
        print(f"缺少测试镜像 {img}，请先运行 probe_fw_update_full.py")
        return 2

    mod = make_mod_ver113(Path(pnf.FW).read_bytes())
    ok_all = True

    # 1. DQ6/DQ7 busy-poll（SST 与 Spansion 通用：模型忙窗口 + DQ6 翻转）
    r = run_fw_case("busy2", img, mod, {"D300_FLASH_TIMING": "1",
                                        "D300_FLASH_DQ6": "1",
                                        "D300_FLASH_ERASE_US": "1",
                                        "D300_FLASH_PROG_US": "0"},
                    profile=profile)
    polls = re.findall(r"busy done.*polls=(\d+)", r["log"])
    max_polls = int(polls[-1]) if polls else 0
    warns = r["log"].count("WARNING store while busy")
    ok_all &= check(
        "1. D300_FLASH_TIMING=1+DQ6 升级完成镜像一致且 busy done polls>0",
        r["pc"] == pf.HALT_PC and len(r["raw"]) == 0x800000
        and r["raw"][:len(mod)] == mod and r["raw"][len(mod):] == b"\xFF" * 0x100000
        and bool(polls) and max_polls > 0,
        f"pc={hex(r['pc']) if r['pc'] else None} max_polls={max_polls} warns={warns}",
    )

    # 2. Power loss mid-erase
    r = run_fw_case("poweroff5", img, mod, {"D300_FLASH_POWEROFF_AT_ERASE": "5"},
                    profile=profile)
    if is_spn:
        # Spansion S29GL064A 擦除粒度为 64KB（0x10000）；日志中“模拟掉电”之前
        # 已落盘的扇区应为 0xFF，掉电当次扇区在 memset 之前退出、保留原内容。
        # 注意：持久化镜像按相对基址 0x40000 的偏移存储，需换算后再核对。
        erases = re.findall(
            r"FR-FLASH: 擦除扇区 0x([0-9a-f]+) len=0x([0-9a-f]+)（Spansion，第 (\d+) 次）",
            r["log"])
        poweroff = "模拟掉电" in r["log"]
        ff_ok = True
        sector_detail = []
        if len(r["raw"]) == 0x800000:
            for off, length, _n in erases:
                img_off = int(off, 16) - FLASH_BASE
                length = int(length, 16)
                nonff = sum(x != 0xFF for x in r["raw"][img_off:img_off + length])
                sector_detail.append(f"0x{off}:{nonff}")
                if nonff != 0:
                    ff_ok = False
        else:
            ff_ok = False
        ok_all &= check(
            "2. 擦除中断电 exit(42) 且已落盘 64KB 扇区擦成 0xFF（Spansion）",
            r["rc"] == 42 and poweroff and ff_ok,
            f"rc={r['rc']} sectors(nonff)={sector_detail}",
        )
    else:
        erased_ok = len(r["raw"]) == 0x800000 and all(
            b == 0xFF for b in r["raw"][0xA0000:0xA1000]
        )
        ok_all &= check(
            "2. 擦除中断电 exit(42) 且首扇区(0xE0000)已擦成 0xFF",
            r["rc"] == 42 and "模拟掉电" in r["log"] and erased_ok,
            f"rc={r['rc']} sector0_ff={erased_ok}",
        )

    # 3. Single halfword write failure
    r = run_fw_case("progfail100", img, mod, {"D300_FLASH_PROG_FAIL_AT": "100"},
                    profile=profile)
    diff = sum(1 for a, b in zip(r["raw"][:len(mod)], mod) if a != b) if len(r["raw"]) == 0x800000 else -1
    # SST 路径失败后例程仍走到终端自旋 0x9F58BF88；Spansion 通用 DQ5 分支下
    # 终态可能停在升级库内的失败/重试轮询区间（实测 0x9F58C0B4/0x9F58C27C/
    # 0x9F58C462），也可能到达终端自旋，不硬套 SST 自旋地址。
    pc_ok = (r["pc"] == pf.HALT_PC) if not is_spn else (
        r["pc"] is not None and UPDATER_LO <= r["pc"] <= UPDATER_HI)
    ok_all &= check(
        "3. 单字写失败：原厂例程静默完成且镜像差 2 字节",
        pc_ok and "注入编程失败" in r["log"] and diff == 2,
        f"pc={hex(r['pc']) if r['pc'] else None} diff={diff}",
    )

    # 4. Single sector erase failure
    r = run_fw_case("erasefail1", img, mod, {"D300_FLASH_ERASE_FAIL_AT": "1"},
                    profile=profile)
    diff4 = sum(1 for a, b in zip(r["raw"][:len(mod)], mod) if a != b) if len(r["raw"]) == 0x800000 else -1
    pc_ok4 = (r["pc"] == pf.HALT_PC) if not is_spn else (
        r["pc"] is not None and UPDATER_LO <= r["pc"] <= UPDATER_HI)
    ok_all &= check(
        "4. 首扇区擦除失败：原厂例程达 HALT_PC（Spansion 停在升级库区间）且镜像 diff=0",
        "注入擦除失败" in r["log"] and pc_ok4 and diff4 == 0,
        f"pc={hex(r['pc']) if r['pc'] else None} diff={diff4}",
    )

    # 5. CF read error injection during mount
    r = run_fw_case("cferr3", img, mod, {"D300_CF_ERR_ON_READ": "3"}, inject=False,
                    profile=profile)
    saw_err_51 = "R +0x2007 sz=1 -> 0x51" in r["log"]
    ok_all &= check(
        "5. CF 读错误 #3 返回 0x51 且未崩溃 (fs=3)",
        r["rc"] is None and "INJECT ERR on read #3" in r["log"]
        and saw_err_51 and r["vol"] == 3,
        f"rc={r['rc']} err51={saw_err_51} fs={r['vol']}",
    )

    print("\n" + ("PASS：5/5 故障与压力回归全部成立" if ok_all else "FAIL：存在未通过项"))
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
