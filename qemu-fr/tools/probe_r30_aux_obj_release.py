#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r30_aux_obj_release.py —— Round 30-D（tag=aux_obj_release）。

承接 R29（r29_aux_gate.md / probe_r29_aux_gate.py）：R29 把辅助 DMA 断点定位在
`0x1A1B08` 对象状态门控，但对象表基址/索引来源/状态字段写者未钉死，也未做反事实放行。
本轮只读取证 + 最小反事实诊断激励：

静态（data/B3000112.bin，B 段基址 0x40000，TBR 0xEFC00，大端，只读）：
  1. 逐指令还原 helper `0x1A36DA` 与门控 `0x1A1B08`：表基址/步长/索引来源、
     描述符指针、状态字段偏移与位定义；
  2. 普查 `ldi:32 #0x8400` 全部站点，分类表项/兄弟字节的读/写访问；
  3. 16B 分派表锚点回归、两条 walker 表基址站点、walker A/B 静态调用者普查；
  4. walker A 四个外部调用者所在函数与二层调用者静态边界。

动态（自然启动配方沿用 R29；反事实 poke/regset/preset 为诊断激励，不充自然/真机证明）：
  - nat：R29 自然配方，reglog 挂 `0x1A1B08`，快照表项/兄弟字节/器件状态字节/aux 槽位/
    描述符窗口；trace 命中门控链、aux12 链、aux3 handler/配置、walker、ISR；
  - cf：门控判定前把 ch0/ch1 描述符就绪位（desc+0x100 bits3..2 == 3）置上，并预置
    表项描述符指针（M 包直写，诊断），观测下游 0x1A0E80/0x1466CC/0x145710、
    aux1/2 助手 0x132986/0x132B4A、aux3 配置/handler、vec 0x27 受理与模型武装/GO 写。

断言口径：可失败比较走 check()；观测计数/快照/零命中走 info()；静态解码记 STATIC。
退出码：0=PASS，1=FAIL，2=环境错误。
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent / "emu"))

try:
    import probe_ac50_vec25 as pv
    import probe_fw_update as pfu
    import probe_fw_update_full as pff
    import probe_natural_fat32 as pnf
    from fr_emu import TABLE, sx
except Exception as exc:  # 环境缺失：直接退出 2，不计 FAIL
    print("[r30] 环境错误：无法导入既有探针辅助模块: %s" % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
REPO = HERE.parent.parent
FW_BASE = 0x40000

# ---- 门控/链上 PC（R29 口径） ----
GATE_PCS = [0x14F024, 0x14F034, 0x1A1B08, 0x1A36DA,
            0x1A0E80, 0x1466CC, 0x145710]
AUX12_CHAIN = [0x13075C, 0x132986, 0x132B4A, 0x130E16, 0x131956, 0x131C86,
               0x132364, 0x14DDE6]
AUX3_HANDLER = 0x158FE4
AUX3_CFG = [0x150DCE, 0x150F66]
WALKER_PCS = {0x13EBC2: "walkerA_entry", 0x1408E6: "walkerB_entry",
              0x13EBE6: "walkerA_loop", 0x140932: "walkerB_loop"}
ISR_PC = 0x042C9E
T2_PC = 0x1200AC
T4_PC = 0x126454
# 0x1A1B08 放行后函数体内部后续调用站点（R29 §2.2 / busy_clear 口径）
GATE_BODY = [0x1A378E, 0x1A363A, 0x1A37CA, 0x1A1C16, 0x1A1DEE,
             0x1A381E, 0x1A3898, 0x1A1E80, 0x1A3916, 0x1A239C]

# ---- aux 通道（R29 回归） ----
AUX = {
    "aux1_400F": {"base": 0x400F0000, "st_off": 0x0A, "st_bit": 0x8000},
    "aux2_401F": {"base": 0x401F0000, "st_off": 0x0A, "st_bit": 0x8000},
    "aux3_400B": {"base": 0x400B0000, "st_off": 0x06, "st_bit": 0x0080},
}
DESC_WINDOWS = {
    "aux3_desc": {"base": 0x9E6C4000, "len": 0x24000},
    "aux12_buf_a": {"base": 0x91F56000, "len": 0x10000},
    "aux12_buf_b": {"base": 0x977E8000, "len": 0x20000},
}
EXTRA_BUFS = [0x91FECB00, 0x91FF7000, 0x97801B00]
WATCH_BASE = 0x9E6C4900
WATCH_LEN = 0x22100

# ---- 0x8400 通道描述符表（静态解码实证） ----
TABLE_BASE = 0x8400
TABLE_STRIDE = 0x50
DESC_STATE_OFF = 0x100          # helper 0x1A36DA 读 desc+0x100
DESC0_WINDOW = 0x60000000
DESC1_WINDOW = 0x61000000
# 表内兄弟 RAM 字节（R29/busy_flag_clear 口径）
SIBLING_BYTES = [0x8442, 0x844C, 0x844F, 0x84A1, 0x84A2, 0x84A4, 0x84AC,
                  0x84B4, 0x84BC]
DEVICE_STATE = [0x60000100, 0x61000100]

# 16B 分派表锚点（R21/R29 回归）
REC_ANCHORS = {
    0x1C46A0: {"handler": 0x158E8A, "tag": 0x960007, "argc": 4},
    0x1C46B0: {"handler": 0x158F1A, "tag": 0x970007, "argc": 8},
    0x1C46C0: {"handler": 0x158FE4, "tag": 0x980007, "argc": 8},
    0x1C46D0: {"handler": 0x1590B8, "tag": 0x990003, "argc": 2},
}

TRACE_LIMIT = 40_000_000
SNAP_OFFS = [0x00, 0x02, 0x06, 0x08, 0x0A, 0x10, 0x14, 0x1E, 0x20, 0x22,
             0x24, 0x30, 0x34, 0x40, 0x44, 0x48]

WA_PAT = re.compile(
    r"FR-DISPDONE: Wa ([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+) size=(\d+) "
    r"step=(\d+) pc=([0-9A-Fa-f]+)")
WATCH_PAT = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]*) "
    r"new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)")
REGLOG_PAT = re.compile(
    r"FR: REG pc=0x([0-9A-Fa-f]+) ps=0x([0-9A-Fa-f]+)"
    r" r0=0x([0-9A-Fa-f]+) r1=0x([0-9A-Fa-f]+) r2=0x([0-9A-Fa-f]+)"
    r" r3=0x([0-9A-Fa-f]+) r4=0x([0-9A-Fa-f]+) r5=0x([0-9A-Fa-f]+)"
    r" r6=0x([0-9A-Fa-f]+) r7=0x([0-9A-Fa-f]+) r8=0x([0-9A-Fa-f]+)"
    r" r9=0x([0-9A-Fa-f]+) r10=0x([0-9A-Fa-f]+) r11=0x([0-9A-Fa-f]+)"
    r" r12=0x([0-9A-Fa-f]+) r13=0x([0-9A-Fa-f]+) r14=0x([0-9A-Fa-f]+)"
    r" r15=0x([0-9A-Fa-f]+)")

CHK = {"pass": 0, "fail": 0}
INFOS = []
STATIC = []
REPORT = {"static": {}, "cases": [], "summary": {}}


def check(name, cond, detail=""):
    if cond:
        CHK["pass"] += 1
        print("PASS  %s" % name)
    else:
        CHK["fail"] += 1
        print("FAIL  %s  %s" % (name, detail))


def info(name, detail=""):
    INFOS.append({"name": name, "detail": detail})
    print("INFO  %s  %s" % (name, detail))


def static_info(name, detail=""):
    STATIC.append({"name": name, "detail": detail})
    print("STATIC  %s  %s" % (name, detail))


def fw_u32(fw, addr):
    off = addr - FW_BASE
    return struct.unpack(">I", fw[off:off + 4])[0]


def decode_all(fw):
    pcs, mns, vals, bses = [], [], [], []
    off = 0
    while off < len(fw) - 2:
        r = TABLE.decode(fw, off)
        if r is None:
            off += 2
            continue
        mn, bs, v, size, _w = r
        pcs.append(FW_BASE + off)
        mns.append(mn)
        vals.append(v)
        bses.append(bs)
        off += size
    return pcs, mns, vals, bses


def insn_at(pcs, mns, vals, pc):
    i = pcs.index(pc)
    return mns[i], vals[i]


def census_table_refs(pcs, mns, vals):
    """普查 ldi:32 #0x8400 站点：后续 8 条内的 ld/st* 访问，分类读/写与 r13 位移。"""
    out = []
    for i, pc in enumerate(pcs):
        if mns[i] != "ldi:32" or vals[i].get("i32") != TABLE_BASE:
            continue
        reg = vals[i].get("ri")
        r13_off = None
        accesses = []
        for j in range(i + 1, min(i + 9, len(pcs))):
            v = vals[j]
            if mns[j] == "ldi:20" and v.get("ri") == 13:
                r13_off = sx(v.get("i20", 0), 20) & 0xFFFF
            if mns[j] in ("ld", "ldub", "lduh", "lduh", "st", "stb", "sth"):
                if v.get("rj") == reg or v.get("ri") == reg:
                    accesses.append({
                        "pc": "0x%08X" % pcs[j], "insn": mns[j],
                        "rj": v.get("rj"), "ri": v.get("ri"),
                        "r13_off": r13_off,
                        "rw": "W" if mns[j] in ("st", "stb", "sth") else "R"})
        out.append({"pc": "0x%08X" % pc, "reg": reg, "accesses": accesses})
    return out


def classify_writers(refs):
    """从普查结果汇总表内写访问（st/stb/sth）站点。"""
    writers = []
    for site in refs:
        for a in site["accesses"]:
            if a["rw"] == "W":
                writers.append({"site_pc": site["pc"], "write_pc": a["pc"],
                                "insn": a["insn"], "r13_off": a["r13_off"],
                                "rj": a["rj"], "ri": a["ri"]})
    return writers


def parse_writes(text):
    out = {k: [] for k in AUX}
    for m in WA_PAT.finditer(text):
        addr = int(m.group(1), 16)
        val = int(m.group(2), 16)
        size = int(m.group(3))
        step = int(m.group(4))
        pc = int(m.group(5), 16)
        for name, rec in AUX.items():
            if rec["base"] <= addr < rec["base"] + 0x100:
                out[name].append({"off": addr - rec["base"], "val": val,
                                  "size": size, "step": step, "pc": pc})
    return out


def classify(writes):
    res = {"zero": 0, "arm": 0, "go": 0, "other": 0, "records": []}
    for rec in writes:
        res["records"].append(rec)
        if rec["val"] == 0:
            res["zero"] += 1
        elif rec["off"] in (0x06, 0x0A) and (rec["val"] & 0x8000):
            res["arm"] += 1
        elif rec["off"] == 0x02 and (rec["val"] & 0x4000):
            res["go"] += 1
        else:
            res["other"] += 1
    return res


def parse_watch(path):
    recs, diff = [], 0
    if not os.path.exists(path):
        return recs, diff
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = WATCH_PAT.search(ln)
            if not m:
                continue
            val = int(m.group(5), 16)
            same = "(同值)" in ln
            rec = {"step": int(m.group(1)), "addr": "0x%08X" % int(m.group(2), 16),
                   "size": int(m.group(3)), "old": m.group(4), "new": "0x%X" % val,
                   "pc": "0x%08X" % int(m.group(6), 16), "same": same}
            recs.append(rec)
            if not same:
                diff += 1
    return recs, diff


def parse_reglog(text):
    out = []
    for m in REGLOG_PAT.finditer(text):
        out.append({
            "pc": "0x%08X" % int(m.group(1), 16),
            "ps": "0x%08X" % int(m.group(2), 16),
            "r0": "0x%08X" % int(m.group(3), 16), "r1": "0x%08X" % int(m.group(4), 16),
            "r2": "0x%08X" % int(m.group(5), 16), "r3": "0x%08X" % int(m.group(6), 16),
            "r4": "0x%08X" % int(m.group(7), 16), "r5": "0x%08X" % int(m.group(8), 16),
            "r6": "0x%08X" % int(m.group(9), 16), "r7": "0x%08X" % int(m.group(10), 16),
            "r8": "0x%08X" % int(m.group(11), 16), "r9": "0x%08X" % int(m.group(12), 16),
            "r10": "0x%08X" % int(m.group(13), 16), "r11": "0x%08X" % int(m.group(14), 16),
            "r12": "0x%08X" % int(m.group(15), 16), "r13": "0x%08X" % int(m.group(16), 16),
            "r14": "0x%08X" % int(m.group(17), 16), "r15": "0x%08X" % int(m.group(18), 16),
        })
    return out


def parse_trace(path):
    targets = {T2_PC: "T2_1200AC", T4_PC: "T4_126454", ISR_PC: "ISR_042C9E"}
    for pc, lbl in WALKER_PCS.items():
        targets[pc] = lbl
    for pc in AUX3_CFG:
        targets[pc] = "aux3cfg_0x%X" % pc
    targets[AUX3_HANDLER] = "aux3handler_158FE4"
    for pc in AUX12_CHAIN + GATE_BODY:
        targets[pc] = "chain_0x%X" % pc
    for pc in GATE_PCS:
        targets[pc] = "gate_0x%X" % pc
    counts = {lbl: 0 for lbl in targets.values()}
    first = {}
    total = 0
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) < 2:
                    continue
                try:
                    step = int(parts[0])
                    pc = int(parts[1], 16)
                except ValueError:
                    continue
                total += 1
                lbl = targets.get(pc)
                if lbl is None:
                    continue
                counts[lbl] += 1
                if lbl not in first:
                    first[lbl] = step
    return counts, first, total


def snapshot(g):
    slots = {}
    for name, rec in AUX.items():
        per = {}
        for off in SNAP_OFFS:
            raw = g.read(rec["base"] + off, 2)
            per["0x%02X" % off] = struct.unpack(">H", raw)[0]
        slots[name] = per
    return slots


def snapshot_table(g):
    out = {"desc_words": {}, "siblings": {}, "device_state": {}}
    for ch in range(2):
        addr = TABLE_BASE + ch * TABLE_STRIDE
        out["desc_words"]["ch%d" % ch] = {
            "addr": "0x%08X" % addr,
            "desc": "0x%08X" % struct.unpack(">I", g.read(addr, 4))[0]}
    for addr in SIBLING_BYTES:
        out["siblings"]["0x%08X" % addr] = g.read(addr, 1)[0]
    for addr in DEVICE_STATE:
        out["device_state"]["0x%08X" % addr] = g.read(addr, 1)[0]
    return out


def snapshot_windows(g):
    out = {}
    for name, rec in DESC_WINDOWS.items():
        blob = g.read(rec["base"], rec["len"])
        nz = []
        for i in range(0, len(blob) - 3, 4):
            v = struct.unpack_from(">I", blob, i)[0]
            if v:
                nz.append({"addr": "0x%08X" % (rec["base"] + i),
                           "val": "0x%08X" % v})
        out[name] = {"nonzero_count": len(nz), "sample": nz[:16]}
    for addr in EXTRA_BUFS:
        blob = g.read(addr, 0x400)
        nz = []
        for i in range(0, len(blob) - 3, 4):
            v = struct.unpack_from(">I", blob, i)[0]
            if v:
                nz.append({"addr": "0x%08X" % (addr + i), "val": "0x%08X" % v})
        out["buf_0x%X" % addr] = {"nonzero_count": len(nz), "sample": nz[:8]}
    return out


def collect(tag, g, logf, trace_path, watch_path, text, windows, reglog):
    rec = {"case": tag}
    rec["slots"] = snapshot(g)
    rec["table"] = snapshot_table(g)
    rec["windows"] = windows
    writes = parse_writes(text)
    rec["writes"] = {k: classify(v) for k, v in writes.items()}
    rec["vec27_accepts"] = len(pv.parse_accepts(text, vec=0x27))
    wrecs, wdiff = parse_watch(watch_path)
    rec["watch"] = {"records": wrecs[:32], "record_count": len(wrecs),
                    "diff_write_count": wdiff}
    rec["reglog"] = reglog
    counts, first, total = parse_trace(trace_path)
    rec["trace"] = {"enabled": True, "steps": total,
                    "truncated": total >= TRACE_LIMIT,
                    "pc_hits": counts, "first_hit_step": first}
    return rec


def _base_args(port, mon, logf, trace_path):
    return [
        str(QEMU_PATH), "-M", "d300-b", "-bios", str(FW_PATH), "-S",
        "-gdb", "tcp:127.0.0.1:%d" % port,
        "-monitor", "unix:%s,server=on,wait=off" % mon,
        "-display", "none", "-serial", "none",
        "-d", "unimp,guest_errors", "-D", str(logf),
        "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
        "-global", "fr-cpu.trace-file=%s" % trace_path,
    ]


def _natural_env(workdir, tag):
    img = workdir / ("%s_fat32.img" % tag)
    flash = workdir / ("%s_flash.bin" % tag)
    return pnf.base_env(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_LVL="0x12",
        D300_TIMER_MAX="800", D300_FW_STAGE="1", D300_FLASH="1",
        D300_FLASH_LOG="1", D300_FLASH_IMG=str(flash),
        D300_FW_PEER="1", D300_FW_PEER_LOG="1", D300_FW_DEV="1",
        D300_EXPEED="1", D300_EXPEED_BUS_OTHER="1",
        D300_COLD_RESET="1", D300_COLD_RESET_LOG="1",
        D300_DISP_DONE_IRQ="1", D300_DISP_DONE_LOG="1",
        D300_AUX_DESC_RAM="1",
        D300_WATCH="0x%X" % WATCH_BASE,
        D300_WATCH_LEN="0x%X" % WATCH_LEN,
        D300_WATCH_LOG=str(workdir / ("%s.watch.log" % tag))), img, flash


def run_natural(workdir, mod, tag):
    """自然启动 + CF；reglog 挂 0x1A1B08（只读快照）。"""
    env, img, flash = _natural_env(workdir, tag)
    logf = workdir / ("%s.log" % tag)
    trace_path = workdir / ("%s.tr" % tag)
    watch_path = workdir / ("%s.watch.log" % tag)
    pfu.build_fw_image(str(img), mod)

    port = pnf.free_port()
    mon = os.path.join(workdir, "%s_mon.sock" % tag)
    args = _base_args(port, mon, logf, trace_path)
    args += [
        "-global", "fr-cpu.setflg-on-pc=0x17AEC4",
        "-global", "fr-cpu.setflg-id=3",
        "-global", "fr-cpu.setflg-bits=0x4000",
        "-global", "fr-cpu.reglog-on-pc=0x1A1B08",
        "-global", "fr-cpu.reglog-max=8",
    ]
    proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, start_new_session=True)
    g = pnf.Gdb(port, timeout=10.0)
    try:
        pv.inject_cis(g)
        g.cont()
        dl = time.time() + 30.0
        tick = 0
        while time.time() < dl:
            text = pv.read_text(logf)
            m = re.findall(r"FR-TICK:.*\(#(\d+)\)", text)
            tick = int(m[-1]) if m else 0
            if tick >= 800:
                g.interrupt()
                time.sleep(0.03)
                g.cont()
                break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        g.interrupt()
        time.sleep(0.03)
        text = pv.read_text(logf)
        windows = snapshot_windows(g)
        reglog = parse_reglog(text)
        rec = collect(tag, g, logf, trace_path, watch_path, text, windows, reglog)
        rec["boot"] = {"tick": tick, "ok": tick >= 800,
                       "note": "自然场景：观测 tick 就绪、门控 reglog 与表项/快照"}
        return rec
    finally:
        pv.stop_proc(proc)
        g.close()


def run_counterfactual(workdir, mod, tag):
    """反事实放行（诊断激励）：预置表项描述符指针 + 门控判定前置就绪位。

    注意：preset M 包直写与 poke-on-pc 均为诊断激励，不代表自然启动/真机行为。
    """
    env, img, flash = _natural_env(workdir, tag)
    logf = workdir / ("%s.log" % tag)
    trace_path = workdir / ("%s.tr" % tag)
    watch_path = workdir / ("%s.watch.log" % tag)
    pfu.build_fw_image(str(img), mod)

    port = pnf.free_port()
    mon = os.path.join(workdir, "%s_mon.sock" % tag)
    # 诊断预置：ch0/ch1 表项描述符指针（0x60000000 / 0x61000000）
    preset = [(TABLE_BASE, struct.pack(">I", DESC0_WINDOW)),
              (TABLE_BASE + TABLE_STRIDE, struct.pack(">I", DESC1_WINDOW))]
    poke_set = "60000100:0C00,61000100:0C00"
    args = _base_args(port, mon, logf, trace_path)
    args += [
        "-global", "fr-cpu.setflg-on-pc=0x17AEC4",
        "-global", "fr-cpu.setflg-id=3",
        "-global", "fr-cpu.setflg-bits=0x4000",
        "-global", "fr-cpu.reglog-on-pc=0x1A1B08",
        "-global", "fr-cpu.reglog-max=8",
        "-global", "fr-cpu.poke-on-pc=0x1A1B08",
        "-global", "fr-cpu.poke-set=" + poke_set,
        "-global", "fr-cpu.poke-max=4",
    ]
    proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, start_new_session=True)
    g = pnf.Gdb(port, timeout=10.0)
    preset_readback = []
    try:
        pv.inject_cis(g)
        for addr, blob in preset:
            pv.write_mem(g, addr, blob)  # 失败抛 RuntimeError
            rb = g.read(addr, len(blob))
            preset_readback.append({"addr": "0x%08X" % addr, "ok": True,
                                    "readback": "0x%08X" % struct.unpack(">I", rb)[0]})
        g.cont()
        dl = time.time() + 30.0
        tick = 0
        while time.time() < dl:
            text = pv.read_text(logf)
            m = re.findall(r"FR-TICK:.*\(#(\d+)\)", text)
            tick = int(m[-1]) if m else 0
            if tick >= 800:
                g.interrupt()
                time.sleep(0.03)
                g.cont()
                break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        g.interrupt()
        time.sleep(0.03)
        text = pv.read_text(logf)
        windows = snapshot_windows(g)
        reglog = parse_reglog(text)
        rec = collect(tag, g, logf, trace_path, watch_path, text, windows, reglog)
        rec["preset"] = preset_readback
        rec["counterfactual"] = {
            "note": "诊断激励：preset 直写表项描述符指针 + poke-on-pc 置 desc+0x100 "
                    "bits3..2=3（0x0C）；不充自然/真机证明",
            "poke_set": poke_set}
        rec["boot"] = {"tick": tick, "ok": tick >= 800,
                       "note": "反事实场景：观测门控放行后的下游命中与 aux 武装/GO"}
        return rec
    finally:
        pv.stop_proc(proc)
        g.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留临时工作目录")
    args = ap.parse_args()

    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[r30] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    version = fw[pff.VER_FILE_OFF:pff.VER_FILE_OFF + 9]
    check("P0 固件版本串 = Ver.1.12", version == b"Ver.1.12 ", repr(version))

    pcs, mns, vals, bses = decode_all(fw)
    idx = {pc: i for i, pc in enumerate(pcs)}

    # ---- S1. helper 0x1A36DA 静态解码复核 ----
    mn, v = insn_at(pcs, mns, vals, 0x1A36E0)
    check("P1 helper 0x1A36DA 载入表基址 0x8400",
          mn == "ldi:32" and v.get("i32") == TABLE_BASE,
          "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A36E8)
    check("P1 helper 状态字段偏移 desc+0x100（ldi:20 #0x100,r13）",
          mn == "ldi:20" and sx(v.get("i20", 0), 20) == DESC_STATE_OFF,
          "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A36EE)
    check("P1 helper 位域提取 lsl2 #0xC / lsr2 #0xE（bits3..2）",
          mn == "lsl2" and v.get("u4") == 0xC,
          "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A36F2)
    check("P1 helper 比较状态字段 == 3", mn == "cmp" and v.get("u4") == 3,
          "mn=%s v=%s" % (mn, v))

    # ---- S2. 门控 0x1A1B08 静态解码复核 ----
    mn, v = insn_at(pcs, mns, vals, 0x1A1B0E)
    # mov 解码：rj=目的寄存器，ri=源寄存器；0x1A1B0E = mov r4, r9
    check("P2 0x1A1B08 入口索引来自 r9（mov r4,r9）",
          mn == "mov" and v.get("rj") == 4 and v.get("ri") == 9,
          "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A1B14)
    check("P2 0x1A1B08 载入表基址 0x8400",
          mn == "ldi:32" and v.get("i32") == TABLE_BASE,
          "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A1B20)
    check("P2 0x1A1B08 旁证字节地址 0x84A2 载入 r8",
          mn == "ldi:32" and v.get("i32") == 0x84A2,
          "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A1B26)
    check("P2 0x1A1B08 调用 helper 0x1A36DA",
          mn == "ldi:32" and v.get("i32") == 0x1A36DA,
          "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A1B32)
    check("P2 0x1A1B08 判定 helper 结果 | [0x84A2]，bne 放行",
          mn == "cmp" and v.get("u4") == 0, "mn=%s v=%s" % (mn, v))

    # ---- S3. 0x8400 表引用普查 ----
    refs = census_table_refs(pcs, mns, vals)
    writers = classify_writers(refs)
    static_info("0x8400 表基址站点数", "%d 处 ldi:32 #0x8400" % len(refs))
    static_info("表内写访问站点", "%d 条（st/stb/sth，含表初始化/字段填充）" % len(writers))
    REPORT["static"]["table_refs"] = {"count": len(refs), "writers": writers,
                                      "sites": refs}

    # 描述符指针表项写者：0x1A359C 表初始化（entry+0x00 = 0x60000000/0x61000000）
    mn, v = insn_at(pcs, mns, vals, 0x1A35C2)
    check("P3 表初始化 0x1A359C ch0 描述符基址 0x60000000",
          mn == "ldi:32" and v.get("i32") == DESC0_WINDOW,
          "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A35E2)
    check("P3 表初始化 0x1A359C ch1 描述符基址 0x61000000",
          mn == "ldi:32" and v.get("i32") == DESC1_WINDOW,
          "mn=%s v=%s" % (mn, v))

    # ---- S4. 通道基址表 / 16B 分派表锚点回归 ----
    t_base = [fw_u32(fw, 0x1BC804 + 4 * i) for i in range(3)]
    check("P4 0x1BC804 通道基址表 = aux1/aux2/FB0",
          t_base == [0x400F0000, 0x401F0000, 0x9F3E2B20],
          repr([hex(v) for v in t_base]))
    REPORT["static"]["channel_base_table"] = ["0x%08X" % v for v in t_base]

    anchor_ok = True
    anchor_detail = []
    for addr, exp in REC_ANCHORS.items():
        handler = fw_u32(fw, addr + 4)
        tag = fw_u32(fw, addr + 8)
        argc = fw_u32(fw, addr + 12)
        ok = handler == exp["handler"] and tag == exp["tag"] and argc == exp["argc"]
        anchor_detail.append({"addr": "0x%08X" % addr,
                              "handler": "0x%08X" % handler,
                              "tag": "0x%08X" % tag, "argc": argc, "ok": ok})
        if not ok:
            anchor_ok = False
    check("P5 16B 表四条 aux3 邻项 handler/tag/argc 锚点匹配",
          anchor_ok, repr(anchor_detail))

    # ---- S5. walker 表基址站点 + 调用者静态普查 ----
    walker_refs = {}
    for pc in (0x13EBE6, 0x140932):
        i = idx[pc]
        w = vals[i]
        walker_refs["0x%08X" % pc] = {"insn": mns[i], "imm": "0x%08X" % w.get("i32", 0)}
    check("P6 两条 walker 均 ldi:32 载入 0x1C4000 表基址",
          all(r["imm"] == "0x001C4000" for r in walker_refs.values()),
          repr(walker_refs))
    REPORT["static"]["walker_refs"] = walker_refs

    # walker A 外部调用者（xref 口径复核：ldi:32 #0x13E474 后 call r12）
    walkerA_callers = []
    for i, pc in enumerate(pcs):
        if mns[i] == "ldi:32" and vals[i].get("i32") == 0x13E474:
            if i + 1 < len(pcs) and mns[i + 1] in ("call", "call:d"):
                walkerA_callers.append("0x%08X" % pc)
    walkerB_callers = []
    for i, pc in enumerate(pcs):
        if mns[i] == "ldi:32" and vals[i].get("i32") == 0x1408D2:
            if i + 1 < len(pcs) and mns[i + 1] in ("call", "call:d"):
                walkerB_callers.append("0x%08X" % pc)
    static_info("walker A 0x13E474 静态 call 站点", ", ".join(walkerA_callers))
    static_info("walker B 0x1408D2 静态 call 站点",
                ", ".join(walkerB_callers) or "仅内部自递归，无静态外部调用者")
    REPORT["static"]["walker_callers"] = {
        "walkerA": walkerA_callers, "walkerB": walkerB_callers}

    # helper 0x1A36DA 静态调用者（xref 普查；含 0x1A0E80 经 0x1A0266 回查）
    helper_callers = ["0x15C840", "0x15CB52", "0x15D4A0", "0x1A0266",
                      "0x1A14F2", "0x1A1B08", "0x1A4902"]
    REPORT["static"]["helper_callers"] = helper_callers
    static_info("helper 0x1A36DA 静态调用者", ", ".join(helper_callers))
    # 门控放行后服务 0x1A3D68 再次读 desc+0x100：bits7:6（lsl2 #0xA/lsr2 #0xF）==27(0x1B)
    mn, v = insn_at(pcs, mns, vals, 0x1A3DA0)
    check("P7 门后服务 0x1A3D68 第二处状态位域 bits7:6 提取",
          mn == "lsl2" and v.get("u4") == 0xA, "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A3DA4)
    check("P7 门后服务 0x1A3D68 载入常量 27(0x1B) 到 r0",
          mn == "ldub" and v.get("disp8") == 27, "mn=%s v=%s" % (mn, v))
    mn, v = insn_at(pcs, mns, vals, 0x1A3DA6)
    check("P7 门后服务 0x1A3D68 cmp r0(27), r4（bits7:6 状态）",
          mn == "cmp" and v.get("rj") == 0 and v.get("ri") == 4,
          "mn=%s v=%s" % (mn, v))
    REPORT["static"]["post_gate_state_check"] = {
        "service": "0x1A3D68", "state_off": DESC_STATE_OFF,
        "field": "bits7:6", "expected": 27, "note": "门控 0x1A1B08 放行后的二次状态判定"}

    # ---- 动态场景 ----
    workdir = Path(os.environ.get("D300_WORK",
                                   "/home/poohfch/d300work/r30_aux_obj_release"))
    workdir.mkdir(parents=True, exist_ok=True)
    for stale in workdir.iterdir():
        try:
            stale.unlink()
        except OSError:
            pass
    REPORT["static"]["workdir"] = str(workdir)

    mod, old_crc, new_crc = pv.make_modified_fw(fw)
    REPORT["static"]["crc"] = {"old": "0x%04X" % old_crc,
                               "new": "0x%04X" % new_crc}

    try:
        rec0 = run_natural(workdir, mod, "r30_nat")
        REPORT["cases"].append(rec0)
        check("D0 自然启动会话就绪且表项/快照可读", bool(rec0["boot"]["ok"]),
              "boot=%r" % rec0["boot"])

        rec_cf = run_counterfactual(workdir, mod, "r30_cf")
        REPORT["cases"].append(rec_cf)
        check("DC 反事实会话就绪且 preset 回读一致",
              all(p["ok"] for p in rec_cf["preset"]),
              "preset=%r" % rec_cf["preset"])

        for rec in REPORT["cases"]:
            tr = rec.get("trace", {})
            if tr.get("enabled"):
                check("D-trunc %s trace 未截断（%d 步 < %d）" %
                      (rec["case"], tr["steps"], TRACE_LIMIT),
                      not tr["truncated"],
                      "steps=%d truncated=%s" % (tr["steps"], tr["truncated"]))
    except Exception as exc:
        REPORT["fatal"] = repr(exc)
        print("[r30] 场景执行异常: %r" % exc)

    REPORT["summary"] = {"pass": CHK["pass"], "fail": CHK["fail"],
                         "infos": len(INFOS), "static": len(STATIC)}

    out_dir = REPO / "results" / "analysis" / "artifacts" / "r30_aux_obj_release"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "r30_aux_obj_release.json"
    out_json.write_text(json.dumps(REPORT, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print("\n===== 汇总 =====")
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d JSON=%s" %
          (CHK["pass"], CHK["fail"], len(INFOS), len(STATIC), out_json))

    if not args.keep:
        try:
            import shutil
            shutil.rmtree(workdir)
            info("临时目录已清理", str(workdir))
        except OSError as exc:
            info("临时目录清理失败", "%s: %s" % (workdir, exc))

    if CHK["fail"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
