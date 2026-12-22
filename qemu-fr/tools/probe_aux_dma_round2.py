#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_aux_dma_round2.py —— 辅助 DMA 链第二轮自然路径核实（KNOWN_ISSUES §一.3）。

本轮目标（不改设备模型）：
  1. 自然启动 + CF FAT32 挂载后，复测三个辅助 DMA 块（0x400B0000/0x400F0000/
     0x401F0000）的寄存器影子状态与 Wa 写日志；
  2. dump aux3 描述符 RAM 0x9E6C4900..+0x22100 与 aux1/2 通道基址表
     0x1BC7FC/0x1BC804，记录非零字（上一轮实测全 0，本轮复测）；
  3. 对 12 个链 PC 做自然启动 reglog 复测（与 probe_aux_dma_semantics.py 同口径），
     记录命中数；0 命中是负证据（INFO），不计 PASS。

断言口径：
  - P0 固件版本串必须是 Ver.1.12（可失败断言）；
  - A.1 自然启动必须跑完 800 tick 且 fs=3、D442 bit5 置位（可失败断言）；
  - A.2 基线三块状态影子全 0（可失败断言，与既有探针同口径）；
  - A.3 启动期零写者留痕：三块 +0x00 均有写 0 记录（可失败断言）；
  - 其余观测（描述符非零数、reglog 命中数）走 info()，不伪装成通过。

用法：
    python3 qemu-fr/tools/probe_aux_dma_round2.py
"""
import os
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import probe_ac50_vec25 as pv  # noqa: E402
import probe_aux_dma_semantics as ps  # noqa: E402

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH

# aux1/2 链补充 PC（probe_aux_dma_writers.py 链表）：0x131C86、0x14DDE6
ALL_CHAIN = ps.AUX3_CHAIN + ps.AUX12_CHAIN + [0x131C86, 0x14DDE6]

BASE_TABLES = {"aux12_tab0": 0x1BC7FC, "aux12_tab1": 0x1BC804}

CHK = {"pass": 0, "fail": 0}
INFOS = []


def check(name, cond, detail=""):
    if cond:
        CHK["pass"] += 1
        print("PASS  %s" % name)
    else:
        CHK["fail"] += 1
        print("FAIL  %s  %s" % (name, detail))


def info(name, detail):
    INFOS.append((name, detail))
    print("INFO  %s  %s" % (name, detail))


def main():
    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[r2] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    check("P0 固件版本串 = Ver.1.12",
          fw[pv.VER_FILE_OFF:pv.VER_FILE_OFF + 9] == b"Ver.1.12 ",
          repr(fw[pv.VER_FILE_OFF:pv.VER_FILE_OFF + 9]))

    base_tmp = pv.WORK_ROOT if pv.WORK_ROOT.exists() else Path(tempfile.gettempdir())
    workdir = Path(tempfile.mkdtemp(prefix="d300_auxr2_%d_" % os.getpid(),
                                    dir=str(base_tmp)))
    info("临时目录", str(workdir))

    mod, _old_crc, _new_crc = pv.make_modified_fw(fw)

    r = pv.Runner(workdir, "auxdma_r2")
    r.start(mod, disp_done=True)
    try:
        st = r.boot_natural()
        check("A.1 自然启动跑完 800 tick 且 fs=3 / D442 bit5",
              bool(st["ok"]), "state=%r" % st)

        log_text = pv.read_text(r.logf)

        # A.2 三块寄存器影子基线状态（+0x00/+0x02/+0x06/+0x0A）
        status_snap = {}
        all_zero = True
        for nm, rec in ps.AUX.items():
            slots = {}
            for off in (0x00, 0x02, 0x06, 0x0A):
                raw = r.g.read(rec["base"] + off, 2)
                slots[off] = struct.unpack(">H", raw)[0]
                if slots[off] != 0:
                    all_zero = False
            status_snap[nm] = slots
        check("A.2 基线三块影子状态全 0", all_zero,
              "status=%r" % status_snap)

        # A.3 启动期 Wa 写留痕（零写者序列）+ 笔数观测
        writes = ps.parse_aux_writes(log_text)
        zero_trace = {}
        for nm, rec in ps.AUX.items():
            recs = writes[nm]
            zero_trace[nm] = any(x["off"] == 0 and x["val"] == 0 for x in recs)
            info("A.3 %s 0x%08X 自然启动 Wa 写笔数" % (nm, rec["base"]),
                 "%d" % len(recs))
        check("A.3 启动期零写者留痕：三块 +0x00 均有写 0 记录",
              all(zero_trace.values()), "trace=%r" % zero_trace)

        # aux3 描述符 RAM 非零字复测
        nz = ps.desc_nonzero(r.g)
        info("A.4 aux3 描述符 RAM 0x%08X..+0x%X 非零 u32 数" %
             (ps.DESC_BASE, ps.DESC_LEN), "%d" % len(nz))
        for addr, val in nz[:8]:
            info("A.4 描述符非零字", "0x%08X = 0x%08X" % (addr, val))

        # aux1/2 通道基址表
        for nm, base in BASE_TABLES.items():
            raw = r.g.read(base, 12)
            words = [struct.unpack(">I", raw[i:i + 4])[0]
                     for i in range(0, 12, 4)]
            info("A.5 %s 0x%08X 通道基址表" % (nm, base),
                 " ".join("0x%08X" % w for w in words))

        # B. 12 个链 PC 自然启动 reglog 复测（每 PC 一次独立会话）
        hit_report = {}
        for pc in ALL_CHAIN:
            rr = pv.Runner(workdir, "auxdma_r2_pc")
            rr.start(mod, disp_done=True, reglog_pc=pc, reglog_max=8)
            try:
                s2 = rr.boot_natural()
                txt = pv.read_text(rr.logf)
                hits = pv.parse_reglog(txt, pc)
                hit_report[pc] = {"hit": len(hits), "ok": bool(s2["ok"])}
                info("B reglog 0x%08X 自然启动命中" % pc,
                     "hits=%d boot=%s" % (len(hits), s2["ok"]))
            finally:
                pv.stop_proc(rr.proc)
                rr.g.close()

        total = sum(v["hit"] for v in hit_report.values())
        info("B 链 PC 自然启动命中合计", "hits=%d/%d PC" %
             (total, len(hit_report)))
        check("B 自然启动会话均正常跑完",
              all(v["ok"] for v in hit_report.values()),
              "report=%r" % hit_report)
        info("B 自然启动 0 命中（负证据）", "zero_hits=%s" % (total == 0))
    finally:
        pv.stop_proc(r.proc)
        r.g.close()

    print("\n===== 汇总 =====")
    print("PASS=%d FAIL=%d INFO=%d" %
          (CHK["pass"], CHK["fail"], len(INFOS)))
    if CHK["fail"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
