#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_aux_dma_writers.py —— 三块辅助 DMA 块写者/读者运行期取证

    QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
        python3 qemu-fr/tools/probe_aux_dma_writers.py

静态结论（results/analysis/aux_dma_writers.md，B3000112.bin 基址 0x40000）：
  - ISR 0x042C9E（vec 0x27）是三块的读者/W1C：
      0x400F000A bit0x8000 → set_flg(4,0x100000)
      0x401F000A bit0x8000 → set_flg(4,0x200000)
      0x400B0006 bit0x0080 → set_flg(6,0x20000)
  - 启动期零写者 0x120CD4：向三块 +0x00 写 0（复位/停机语义）。
  - aux3 0x400B0000 真实 DMA 配置函数：0x150DCE（调用者 0x158FE6/0x15B720）、
    0x150F66（调用者 0x141F38←0x142E8C）：从描述符 RAM 0x9E6C4900 配置
    +0x04/+0x06/+0x08/+0x0A/+0x10/+0x14/+0x18/+0x1C/+0x1E/+0x20/+0x22/
    +0x24/+0x30/+0x34/+0x40/+0x44/+0x48，clr_flg(6,~0x20000) →
    +0x06=0x8080 → +0x02=0x4020/0x40A0 → wai_flg(6,0x20000,2) → 完成后
    +0x02=0x20。
  - aux1 0x400F0000 / aux2 0x401F0000：B3000112 内除启动零写外未追到 kick 站点。

本探针在自然启动/升级流程上复核：
  A. 自然启动：三块状态位保持 0（流程内无自发完成）；记录每块 Wa 写日志的
     偏移/值/PC 作为静态写者结论的运行期旁证。
  B/C. reglog 0x150DCE / 0x150F66：统计自然启动流程内是否命中 aux3 配置函数。
  D. 设备级 aux3 模型 sanity：写 +0x00 触发 → 状态@+0x06=0x0080 → 真实
     vec27 ISR → flag6 +0x20000 → W1C 状态归零（与 probe_vec25_delay_dma.py
     E.B 同口径；F/1F 两通道在该探针 E.F/E.1F 已覆盖，不重复）。

退出码：0=PASS，1=FAIL，2=环境/用法错误。
"""
import os
import re
import struct
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

try:
    import probe_ac50_vec25 as pv
    import probe_fw_update_full as pff
except Exception as exc:                    # pragma: no cover
    print("[aux] 环境错误：无法导入 probe_ac50_vec25: %s" % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
WORK_ROOT = pv.WORK_ROOT

FLAG4_WORD = pv.FLAG4_WORD
FLAG6_WORD = 0x68000910
ISR_VEC27 = pv.ISR_VEC27

AUX = {
    "F":  {"base": 0x400F0000, "st_off": 0x0A, "st_bit": 0x8000,
           "flag": 4, "flag_bit": 0x100000},
    "1F": {"base": 0x401F0000, "st_off": 0x0A, "st_bit": 0x8000,
           "flag": 4, "flag_bit": 0x200000},
    "B":  {"base": 0x400B0000, "st_off": 0x06, "st_bit": 0x0080,
           "flag": 6, "flag_bit": 0x20000},
}
AUX3_WRITER1 = 0x00150DCE
AUX3_WRITER2 = 0x00150F66

PASSES = []
FAILS = []
INFOS = []


def log(msg):
    print("[aux] %s" % msg, flush=True)


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSES.append(name)
    else:
        FAILS.append(name)
    return bool(cond)


def info(name, detail=""):
    """观测记录：只打印/计数，不计入 PASS/FAIL（0 命中=未触达是事实记录，不是断言）。"""
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def write16(g, addr, val):
    pv.write_mem(g, addr, struct.pack(">H", val))


def read16(g, addr):
    return struct.unpack(">H", g.read(addr, 2))[0]


def read32(g, addr):
    return struct.unpack(">I", g.read(addr, 4))[0]


# Wa 400B0000 = 0x0000 size=1 step=12345 pc=00150DCE（地址无 0x 前缀，小/大写皆可）
WA_PAT = re.compile(
    r"FR-DISPDONE: Wa ([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+) size=(\d+) "
    r"step=(\d+) pc=([0-9A-Fa-f]+)")


def parse_aux_writes(text):
    """按辅助块基址归类 Wa 写记录：{name: [{off,val,size,step,pc}]}。"""
    out = {k: [] for k in AUX}
    for m in WA_PAT.finditer(text):
        addr = int(m.group(1), 16)
        val = int(m.group(2), 16)
        size = int(m.group(3))
        step = int(m.group(4))
        pc = int(m.group(5), 16)
        for name, info in AUX.items():
            if info["base"] <= addr < info["base"] + 0x100:
                out[name].append({"off": addr - info["base"], "val": val,
                                  "size": size, "step": step, "pc": pc})
    return out


def main():
    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[aux] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    mod, old_crc, new_crc = pv.make_modified_fw(fw)
    check("P0. 固件 Ver.1.12、CRC 重算且修改版 Ver.1.13",
          fw[pv.VER_FILE_OFF:pv.VER_FILE_OFF + 9] == b"Ver.1.12 " and
          old_crc == pff.crc16_xmodem(fw[:pv.CRC_OFF]) and
          mod[pv.VER_FILE_OFF:pv.VER_FILE_OFF + 9] == b"Ver.1.13 ",
          "old=%04x new=%04x" % (old_crc, new_crc))

    base_tmp = WORK_ROOT if WORK_ROOT.exists() else Path(tempfile.gettempdir())
    workdir = Path(tempfile.mkdtemp(prefix="d300_aux_%d_" % os.getpid(),
                                     dir=str(base_tmp)))
    log("临时目录 %s" % workdir)

    # ---------- A. 自然启动：三块状态位保持 0 + 写日志取证 ----------
    log("A：自然启动（D300_DISP_DONE_IRQ=1），观察辅助块写记录与状态位")
    r = pv.Runner(workdir, "aux_nat")
    r.start(mod, disp_done=True)
    boot = r.boot_natural(timeout=30.0)
    txt = pv.read_text(r.logf)
    writes = parse_aux_writes(txt)
    statuses = {k: read16(r.g, v["base"] + v["st_off"]) for k, v in AUX.items()}

    check("A.1 自然启动就绪（tick≥800、fs=3、D442 bit5）",
          boot["ok"], "tick=%d fs=%d D442=%#x" %
          (boot["tick"], boot["fs"], boot["d442"]))
    check("A.2 自然流程内三块辅助状态位均为 0（无自发完成）",
          all(s == 0 for s in statuses.values()),
          "F=%04x 1F=%04x B=%04x" %
          (statuses["F"], statuses["1F"], statuses["B"]))
    for name, recs in writes.items():
        offs = sorted({(x["off"], x["val"]) for x in recs})
        log("  aux%s: Wa 记录 %d 条；(off,val)=%s" %
            (name, len(recs),
             ", ".join("+0x%02x=0x%04x" % (o, v) for o, v in offs[:12])))
    check("A.3 启动期零写者留痕：三块 +0x00 均有写 0 记录（0x120CD4 复位序列）",
          any(x["off"] == 0 and x["val"] == 0 for x in writes["F"]) and
          any(x["off"] == 0 and x["val"] == 0 for x in writes["1F"]) and
          any(x["off"] == 0 and x["val"] == 0 for x in writes["B"]),
          "F=%d 1F=%d B=%d" %
          (len(writes["F"]), len(writes["1F"]), len(writes["B"])))
    pv.stop_proc(r.proc)
    try:
        Path(r.mon).unlink()
    except OSError:
        pass

    # ---------- B/C. reglog 两个 aux3 配置函数的自然流程命中 ----------
    for tag, pc in (("B", AUX3_WRITER1), ("C", AUX3_WRITER2)):
        log("%s：reglog 0x%08X（aux3 配置函数）自然启动命中统计" % (tag, pc))
        rb = pv.Runner(workdir, "aux_reg_%s" % tag)
        rb.start(mod, disp_done=True, reglog_pc=pc, reglog_max=8)
        rb.boot_natural(timeout=30.0)
        tb = pv.read_text(rb.logf)
        hits = pv.parse_reglog(tb, pc)
        log("  0x%08X 命中 %d 次" % (pc, len(hits)))
        info("%s.1 自然启动流程内 aux3 配置函数 %s 命中=%d（0 命中=流程未触达，"
             "见报告边界）" % (tag, "0x%08X" % pc, len(hits)),
             "hits=%d" % len(hits))
        pv.stop_proc(rb.proc)
        try:
            Path(rb.mon).unlink()
        except OSError:
            pass

    # ---------- D. 设备级 aux3 模型 sanity（+0x00 触发 → flag6 → W1C） ----------
    log("D：设备级 aux3 0x400B0000 触发/状态/flag/W1C 一致性")
    rd = pv.Runner(workdir, "aux_dev")
    rd.start(mod, disp_done=True)
    bd = rd.boot_natural(timeout=30.0)
    g = rd.g
    pre_f6 = read32(g, FLAG6_WORD)
    write16(g, AUX["B"]["base"], 0x0001)
    st = read16(g, AUX["B"]["base"] + AUX["B"]["st_off"])
    check("[MODEL-STUB +0x00] D.1 写 +0x00 后 aux3 状态@+0x06=0x0080，其它两块仍 0",
          st == AUX["B"]["st_bit"] and
          read16(g, AUX["F"]["base"] + AUX["F"]["st_off"]) == 0 and
          read16(g, AUX["1F"]["base"] + AUX["1F"]["st_off"]) == 0,
          "B=%04x" % st)
    g.cont()
    dl = time.time() + 5.0
    accepted = 0
    while time.time() < dl:
        time.sleep(0.05)
        td = pv.read_text(rd.logf)
        acc = pv.parse_accepts(td, vec=0x27)
        accepted = len(acc)
        if accepted >= 1:
            break
    time.sleep(0.1)
    g.interrupt()
    cur_f6 = read32(g, FLAG6_WORD)
    st_after = read16(g, AUX["B"]["base"] + AUX["B"]["st_off"])
    check("[MODEL-STUB +0x00] D.2 真实 vec27 受理 → flag6 新增 0x20000（仅 aux3 位）",
          accepted >= 1 and cur_f6 == (pre_f6 | AUX["B"]["flag_bit"]),
          "acc=%d pre=%08x cur=%08x" % (accepted, pre_f6, cur_f6))
    check("[MODEL-STUB +0x00] D.3 ISR 应答后 aux3 状态 W1C 归零", st_after == 0,
          "st_after=%04x" % st_after)
    pv.stop_proc(rd.proc)
    try:
        Path(rd.mon).unlink()
    except OSError:
        pass

    print("\n断言：PASS=%d FAIL=%d  观测记录(INFO)=%d" % (len(PASSES), len(FAILS), len(INFOS)))
    if FAILS:
        return 1
    print("PASS：辅助 DMA 写者/读者运行期取证完成；静态未追到的 aux1/2 kick 站点"
          "见 aux_dma_writers.md 遗留边界。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
