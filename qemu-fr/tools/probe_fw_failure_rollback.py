#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_fw_failure_rollback.py —— 升级失败路径：无错误记录落盘 / 无回滚拷贝断言

    python3 -u qemu-fr/tools/probe_fw_failure_rollback.py

背景：KNOWN_ISSUES §一.5 遗留“失败上报/回滚路径未建模”。本轮静态分析固件升级库
（B 固件 ROM 0x2816C8 擦除例程 / 0x2817A6 编程例程，SDRAM 0x9F58BC20+）确认：

  - 擦除/编程失败后例程只做有限重试（擦除按扇区计数重试、编程重试一次），持续失败
    经 r4 非零返回调用方（0x281546）中止扇区循环；
  - 例程内的 svc -8/-7 对应 REALOS sys_loc_cpu / sys_unl_cpu（CPU 临界区锁/解锁），
    不是错误码上报；
  - 失败路径不向上 1MB 记录区（0x740000..0x840000）写错误记录/坏块表，也没有
    把旧固件整份回拷的回滚逻辑。

本探针复用 probe_fw_update_faults.run_fw_case 注入擦/写失败，对上述结论做运行时
不变量断言（STUB/边界：真实器件失败后是否写错误记录区属未建模边界，模型当前不写）：

  R1. 单字编程失败（PROG_FAIL_AT=100）：失败注入日志存在；上 1MB 记录区全 0xFF；
      镜像既不等于修改版新固件（未干净升级），也不等于原始旧固件（无整份回拷）。
  R2. 首扇区擦除失败（ERASE_FAIL_AT=1）：同上不变量。

退出码：0 全部 PASS；1 有 FAIL；2 缺少固件/QEMU/测试镜像。
"""
import binascii
import os
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe_natural_fat32 as pnf  # noqa: E402
import probe_fw_update_faults as pfault  # noqa: E402

FW = pnf.FW
RECORD_OFF = 0x700000
RECORD_LEN = 0x100000

PASSED = []
FAILED = []


def check(name, cond, detail=""):
    print("%s  %-64s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSED.append(name)
    else:
        FAILED.append((name, detail))
    return bool(cond)


def make_mod_ver113(orig):
    mod = bytearray(orig)
    idx = mod.index(b"Ver.1.12 ")
    mod[idx:idx + 9] = b"Ver.1.13 "
    mod[-2:] = struct.pack(">H", binascii.crc_hqx(bytes(mod[:-2]), 0))
    return bytes(mod)


def analyze(raw, orig, mod):
    if len(raw) != 0x800000:
        return None
    d_mod = sum(1 for a, b in zip(raw[:RECORD_OFF], mod) if a != b)
    d_orig = sum(1 for a, b in zip(raw[:RECORD_OFF], orig) if a != b)
    rec_nonff = sum(x != 0xFF for x in raw[RECORD_OFF:RECORD_OFF + RECORD_LEN])
    return d_mod, d_orig, rec_nonff


def main():
    if not os.path.exists(pnf.FW) or not os.path.exists(pnf.QEMU):
        print("缺少固件或 QEMU")
        return 2
    img = os.path.join(pnf.WORK, "fw_full_src.img")
    if not os.path.exists(img):
        print("缺少测试镜像 %s，请先运行 probe_fw_update_full.py" % img)
        return 2

    orig = Path(pnf.FW).read_bytes()
    mod = make_mod_ver113(orig)

    # R1: 单字编程失败
    r1 = pfault.run_fw_case(
        "rollback_prog100", img, mod,
        {"D300_FLASH_PROG_FAIL_AT": "100"}, profile="sst")
    a1 = analyze(r1["raw"], orig, mod)
    check("R1. 编程失败注入日志存在（注入编程失败）",
          "注入编程失败" in r1["log"], "log_hits=%d" % r1["log"].count("注入编程失败"))
    if a1 is not None:
        d_mod, d_orig, rec_nonff = a1
        check("R1. 上 1MB 记录区全 0xFF（失败路径未写错误记录/坏块表）",
              rec_nonff == 0, "record_nonff=%d" % rec_nonff)
        check("R1. 镜像非旧固件整份回拷（无回滚拷贝，d_orig>0）",
              d_orig > 0, "d_mod=%d d_orig=%d" % (d_mod, d_orig))
    else:
        check("R1. 镜像长度有效（8MB）", False, "len=%d" % len(r1["raw"]))

    # R2: 首扇区擦除失败
    r2 = pfault.run_fw_case(
        "rollback_erase1", img, mod,
        {"D300_FLASH_ERASE_FAIL_AT": "1"}, profile="sst")
    a2 = analyze(r2["raw"], orig, mod)
    check("R2. 擦除失败注入日志存在（注入擦除失败）",
          "注入擦除失败" in r2["log"], "log_hits=%d" % r2["log"].count("注入擦除失败"))
    if a2 is not None:
        d_mod, d_orig, rec_nonff = a2
        check("R2. 上 1MB 记录区全 0xFF（失败路径未写错误记录/坏块表）",
              rec_nonff == 0, "record_nonff=%d" % rec_nonff)
        check("R2. 镜像非旧固件整份回拷（无回滚拷贝，d_orig>0）",
              d_orig > 0, "d_mod=%d d_orig=%d" % (d_mod, d_orig))
    else:
        check("R2. 镜像长度有效（8MB）", False, "len=%d" % len(r2["raw"]))

    total = len(PASSED) + len(FAILED)
    if FAILED:
        print("\nFAIL：%d 项中 %d 项失败，%d 项 PASS" %
              (total, len(FAILED), len(PASSED)), flush=True)
        for name, detail in FAILED:
            print("  - %s%s" % (name, ("  " + detail) if detail else ""), flush=True)
        return 1
    print("\nPASS：失败路径无记录落盘/无回滚断言全部成立（%d 项 PASS）" %
          len(PASSED), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
