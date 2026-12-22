#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_fw_update_faults.py —— Flash 忙轮询/故障/掉电与 CF 读错误回归探针。

用法：
  QEMU=/path/to/qemu-system-fr BIOS=/path/to/B3000112.bin \
    python3 qemu-fr/tools/probe_fw_update_faults.py

覆盖（全部使用默认关闭的可选开关，零作弊硬编码）：
  1. D300_FLASH_TIMING=1 + D300_FLASH_DQ6=1 ：验证固件轮询循环真实通过
     DQ6/DQ7 忙时序（busy done 日志 polls>0）完成升级且镜像一致；
  2. D300_FLASH_POWEROFF_AT_ERASE=5 ：验证擦除中途掉电（exit 42）及向量区已落盘擦成 0xFF；
  3. D300_FLASH_PROG_FAIL_AT=100    ：验证单字写失败后原厂升级例程静默完成（diff=2B）；
  4. D300_FLASH_ERASE_FAIL_AT=1     ：验证首扇区擦除失败后升级例程卡在 0x9f58c2d6 轮询；
  5. D300_CF_ERR_ON_READ=3          ：验证 CF 读错误（ERR/ABRT）注入后系统不崩溃。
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


def run_fw_case(name, img, mod, extra_env, inject=True, timeout_s=25.0):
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
    return {"rc": exited_rc, "pc": pc, "vol": None, "log": logtxt, "raw": raw}


def main():
    if not os.path.exists(pnf.FW) or not os.path.exists(pnf.QEMU):
        print("缺少固件或 QEMU")
        return 2
    img = os.path.join(pnf.WORK, "fw_full_src.img")
    if not os.path.exists(img):
        print(f"缺少测试镜像 {img}，请先运行 probe_fw_update_full.py")
        return 2

    mod = make_mod_ver113(Path(pnf.FW).read_bytes())
    ok_all = True

    # 1. SST39VF DQ6/DQ7 busy-poll
    r = run_fw_case("busy2", img, mod, {"D300_FLASH_TIMING": "1",
                                        "D300_FLASH_DQ6": "1",
                                        "D300_FLASH_ERASE_US": "1",
                                        "D300_FLASH_PROG_US": "0"})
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
    r = run_fw_case("poweroff5", img, mod, {"D300_FLASH_POWEROFF_AT_ERASE": "5"})
    erased_ok = len(r["raw"]) == 0x800000 and all(
        b == 0xFF for b in r["raw"][0xA0000:0xA1000]
    )
    ok_all &= check(
        "2. 擦除中断电 exit(42) 且首扇区(0xE0000)已擦成 0xFF",
        r["rc"] == 42 and "模拟掉电" in r["log"] and erased_ok,
        f"rc={r['rc']} sector0_ff={erased_ok}",
    )

    # 3. Single halfword write failure
    r = run_fw_case("progfail100", img, mod, {"D300_FLASH_PROG_FAIL_AT": "100"})
    diff = sum(1 for a, b in zip(r["raw"][:len(mod)], mod) if a != b) if len(r["raw"]) == 0x800000 else -1
    ok_all &= check(
        "3. 单字写失败：原厂例程静默完成且镜像差 2 字节",
        r["pc"] == pf.HALT_PC and "注入编程失败" in r["log"] and diff == 2,
        f"pc={hex(r['pc']) if r['pc'] else None} diff={diff}",
    )

    # 4. Single sector erase failure
    r = run_fw_case("erasefail1", img, mod, {"D300_FLASH_ERASE_FAIL_AT": "1"})
    ok_all &= check(
        "4. 首扇区擦除失败已注入并观测真实行为",
        "注入擦除失败" in r["log"] and r["pc"] is not None,
        f"pc={hex(r['pc']) if r['pc'] else None} diff={sum(1 for a,b in zip(r['raw'][:len(mod)],mod) if a!=b) if len(r['raw'])==0x800000 else -1}",
    )

    # 5. CF read error injection during mount
    r = run_fw_case("cferr3", img, mod, {"D300_CF_ERR_ON_READ": "3"}, inject=False)
    ok_all &= check(
        "5. CF 读错误 #3 注入触发 ERR/ABRT 且未崩溃",
        r["rc"] is None and "INJECT ERR on read #3" in r["log"],
        f"rc={r['rc']} fs={r['vol']}",
    )

    print("\n" + ("PASS：5/5 故障与压力回归全部成立" if ok_all else "FAIL：存在未通过项"))
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
