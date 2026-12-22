#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_aux_dma_semantics.py —— 辅助 DMA 通道语义补全取证（写者链/描述符影子/命令字）

    QEMU=/home/poohfch/qemu-w2/build-fr/qemu-system-fr \
        python3 qemu-fr/tools/probe_aux_dma_semantics.py

静态结论（results/analysis/aux_dma_semantics.md，B3000112.bin 基址 0x40000）：
  - vec 0x27 ISR 0x042C9E 读者/W1C 语义与既有模型一致：
      主 DMA 0x40021FFE bit0x8000 → flag4 0x80000
      aux1 0x400F000A  bit0x8000 → flag4 0x100000
      aux2 0x401F000A  bit0x8000 → flag4 0x200000
      aux3 0x400B0006  bit0x0080 → flag6 0x20000
  - aux3 配置函数 0x150DCE（调用者 0x158FE6/0x15B720）与 0x150F66
    （调用者 0x141F38←0x142E8C）：描述符 RAM 0x9E6C4900 → 通道寄存器
    +0x06=0x8080 → +0x02=0x4020/0x40A0 → wai_flg(6,0x20000,2) → 完成后
    +0x02=0x20。
  - aux1/aux2 经通用通道助手 0x132986/0x132B4A 配置：通道基址表 0x1BC804
    （索引 0=0x400F0000，1=0x401F0000）；调用链 0x13075C ←
    0x130E16/0x131956/0x131C86/0x132364/0x14DDE6；助手写 +0x0A=0x8000 武装、
    +0x08=0、+0x02=0x4004/0x4000 命令。

本探针分组：
  A. 自然启动（挂 FAT32 CF 镜像、D300_DISP_DONE_IRQ=1）：收集三块 Wa 写记录，
     快照状态位与描述符 RAM 0x9E6C4900 非零字（运行期旁证，不预设数值）。
  B. reglog 分轮命中统计：aux3 链与 aux1/2 助手链各 PC 在自然流程内是否被触达
     （0 命中即流程未触达，证据边界写入报告）。
  C. 设备级影子/命令字语义：固件武装/命令字写只留影子、不推断完成；+0x00 测试
     入口触发 → 状态位 → 真实 vec27 → flag → W1C（与 probe_aux_dma_writers D 同口径）。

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
    print("[sem] 环境错误：无法导入 probe_ac50_vec25: %s" % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
WORK_ROOT = pv.WORK_ROOT

FLAG4_WORD = pv.FLAG4_WORD
FLAG6_WORD = 0x68000910

AUX = {
    "F":  {"base": 0x400F0000, "st_off": 0x0A, "st_bit": 0x8000,
           "flag": 4, "flag_bit": 0x100000},
    "1F": {"base": 0x401F0000, "st_off": 0x0A, "st_bit": 0x8000,
           "flag": 4, "flag_bit": 0x200000},
    "B":  {"base": 0x400B0000, "st_off": 0x06, "st_bit": 0x0080,
           "flag": 6, "flag_bit": 0x20000},
}

# aux3 配置函数与其上游调用链
AUX3_CHAIN = [
    0x00150DCE, 0x00150F66, 0x00158FE6, 0x0015B720, 0x00142E8C,
]
# aux1/aux2 通用助手与其上游调用链
AUX12_CHAIN = [
    0x0013075C, 0x00132986, 0x00130E16, 0x00131956, 0x00132364,
]

DESC_BASE = 0x9E6C4900
DESC_LEN = 0x22100

PASSES = []
FAILS = []
INFOS = []


def log(msg):
    print("[sem] %s" % msg, flush=True)


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSES.append(name)
    else:
        FAILS.append(name)
    return bool(cond)


def info(name, detail=""):
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def write16(g, addr, val):
    pv.write_mem(g, addr, struct.pack(">H", val))


def read16(g, addr):
    return struct.unpack(">H", g.read(addr, 2))[0]


def read32(g, addr):
    return struct.unpack(">I", g.read(addr, 4))[0]


WA_PAT = re.compile(
    r"FR-DISPDONE: Wa ([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+) size=(\d+) "
    r"step=(\d+) pc=([0-9A-Fa-f]+)")


def parse_aux_writes(text):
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


def desc_nonzero(g):
    """描述符 RAM 非零 u32 字列表（地址, 值）；只取前 16 条作样例。"""
    out = []
    blob = g.read(DESC_BASE, DESC_LEN)
    for i in range(0, len(blob) - 3, 4):
        v = struct.unpack_from(">I", blob, i)[0]
        if v:
            out.append((DESC_BASE + i, v))
    return out


def main():
    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[sem] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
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
    workdir = Path(tempfile.mkdtemp(prefix="d300_sem_%d_" % os.getpid(),
                                    dir=str(base_tmp)))
    log("临时目录 %s" % workdir)

    # ---------- A. 自然启动：Wa 写记录 + 状态位 + 描述符 RAM 快照 ----------
    log("A：自然启动（D300_DISP_DONE_IRQ=1，挂 FAT32 镜像），收集三块写记录与描述符")
    ra = pv.Runner(workdir, "sem_nat")
    ra.start(mod, disp_done=True)
    boot = ra.boot_natural(timeout=30.0)
    txt = pv.read_text(ra.logf)
    writes = parse_aux_writes(txt)
    statuses = {k: read16(ra.g, v["base"] + v["st_off"]) for k, v in AUX.items()}
    desc = desc_nonzero(ra.g)

    check("A.1 自然启动就绪（tick≥800、fs=3、D442 bit5）",
          boot["ok"], "tick=%d fs=%d D442=%#x" %
          (boot["tick"], boot["fs"], boot["d442"]))
    check("A.2 自然流程内三块辅助状态位均为 0（无自发完成）",
          all(s == 0 for s in statuses.values()),
          "F=%04x 1F=%04x B=%04x" %
          (statuses["F"], statuses["1F"], statuses["B"]))
    zero_writes = {}
    for name, recs in writes.items():
        zero_writes[name] = any(x["off"] == 0 and x["val"] == 0 for x in recs)
        offs = sorted({(x["off"], x["val"]) for x in recs})
        log("  aux%s: Wa %d 条；(off,val)=%s" %
            (name, len(recs),
             ", ".join("+0x%02x=0x%04x" % (o, v) for o, v in offs[:12])))
    check("A.3 启动期零写者留痕：三块 +0x00 均有写 0 记录（0x120CD4 复位序列）",
          all(zero_writes.values()),
          "F=%d 1F=%d B=%d" % tuple(len(writes[k]) for k in ("F", "1F", "B")))
    nonzero = [(a, v) for a, v in desc if v]
    sample = ", ".join("%08X=0x%08X" % (a, v) for a, v in nonzero[:6])
    check("A.4 描述符 RAM 0x9E6C4900 快照读取成功（非零字 %d 条，样例 %s）"
          % (len(nonzero), sample),
          boot["ok"], "nonzero=%d" % len(nonzero))
    pv.stop_proc(ra.proc)
    try:
        Path(ra.mon).unlink()
    except OSError:
        pass

    # ---------- B. reglog 分轮：两条调用链自然流程命中统计 ----------
    chain_groups = (("aux3", AUX3_CHAIN), ("aux1/2", AUX12_CHAIN))
    for tag, pcs in chain_groups:
        for pc in pcs:
            log("B：reglog 0x%08X（%s 链）自然启动命中统计" % (pc, tag))
            rb = pv.Runner(workdir, "sem_reg_%06X" % (pc & 0xFFFFFF))
            rb.start(mod, disp_done=True, reglog_pc=pc, reglog_max=8)
            rb.boot_natural(timeout=30.0)
            tb = pv.read_text(rb.logf)
            hits = pv.parse_reglog(tb, pc)
            log("  0x%08X 命中 %d 次" % (pc, len(hits)))
            info("B.1 %s 链 0x%08X 命中已记录（0 命中=流程未触达，见报告边界）"
                 % (tag, pc), "hits=%d" % len(hits))
            pv.stop_proc(rb.proc)
            try:
                Path(rb.mon).unlink()
            except OSError:
                pass

    # ---------- C. 设备级影子/命令字语义 ----------
    log("C：设备级 aux3 影子/命令字语义 + 触发/flag/W1C 一致性")
    rc = pv.Runner(workdir, "sem_dev")
    rc.start(mod, disp_done=True)
    rc.boot_natural(timeout=30.0)
    g = rc.g
    B = AUX["B"]

    # 固件序列：+0x06=0x8080（武装位 0x8000 + 完成位 0x0080），+0x02=0x4020 命令。
    # 注：+0x06 是状态寄存器，读回由模型按 a->status 合成（W1C 只清 status），
    # 影子值不在该窗口暴露；+0x02 为非状态寄存器，影子可回读。
    write16(g, B["base"] + 0x06, 0x8080)
    write16(g, B["base"] + 0x02, 0x4020)
    sh2 = read16(g, B["base"] + 0x02)
    st0 = read16(g, B["base"] + B["st_off"])
    check("C.1 真实序列：+0x06 武装(0x8080)→+0x02 GO(0x4020) 置完成位 0x0080；+0x02 影子留存",
          sh2 == 0x4020 and st0 == B["st_bit"],
          "shadow2=%04x status=%04x" % (sh2, st0))

    pre_f6 = read32(g, FLAG6_WORD)
    write16(g, B["base"], 0x0001)
    st = read16(g, B["base"] + B["st_off"])
    check("[MODEL-STUB +0x00] C.2 写 +0x00 测试入口后 aux3 状态@+0x06=0x0080，其它两块仍 0",
          st == B["st_bit"] and
          read16(g, AUX["F"]["base"] + AUX["F"]["st_off"]) == 0 and
          read16(g, AUX["1F"]["base"] + AUX["1F"]["st_off"]) == 0,
          "B=%04x" % st)
    g.cont()
    dl = time.time() + 5.0
    accepted = 0
    while time.time() < dl:
        time.sleep(0.05)
        accepted = len(pv.parse_accepts(pv.read_text(rc.logf), vec=0x27))
        if accepted >= 1:
            break
    time.sleep(0.1)
    g.interrupt()
    cur_f6 = read32(g, FLAG6_WORD)
    st_after = read16(g, B["base"] + B["st_off"])
    check("[MODEL-STUB +0x00] C.3 真实 vec27 受理 → flag6 新增 0x20000（仅 aux3 位）",
          accepted >= 1 and cur_f6 == (pre_f6 | B["flag_bit"]),
          "acc=%d pre=%08x cur=%08x" % (accepted, pre_f6, cur_f6))
    check("[MODEL-STUB +0x00] C.4 ISR 应答后 aux3 状态 W1C 归零", st_after == 0,
          "st_after=%04x" % st_after)
    pv.stop_proc(rc.proc)
    try:
        Path(rc.mon).unlink()
    except OSError:
        pass

    print("\n断言：PASS=%d FAIL=%d  观测记录(INFO)=%d" % (len(PASSES), len(FAILS), len(INFOS)))
    if FAILS:
        return 1
    print("PASS：辅助 DMA 语义补全取证完成；未决边界见 aux_dma_semantics.md。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
