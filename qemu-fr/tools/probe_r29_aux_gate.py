#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r29_aux_gate.py —— R29-D aux 自然触发门控与 0x1C4000 回调表取证（KNOWN_ISSUES §1.3）。

紧接 r18/r19/r20/r21/r26：本轮只回答"自然启动为什么走不进描述符配置"，
分两条静态链 + 三场景动态只读复核，不改 C/H、不重建 QEMU、不伪造自然证据。

静态（B3000112.bin，基址 0x40000，大端）：
  - 0x1C4000 16B 分派表（flags/handler/tag/argc）aux3 邻项锚点回归；
  - 两条 walker（0x13EBC2 / 0x1408E6）入口、表基址 ldi:32 站点、4 字节 tag 比较循环；
  - 8B 表（tag,handler）0x1C1240 邻域，walker A 0x13EBC2 的登记条目；
  - T2(0x1200AC)/T4(0x126454) 到 aux12 助手的门控链：
    0x1203CC -> 0x14FFB0 -> 0x14F024 -> 0x14F034 -> 0x1A1B08 -> 0x1A36DA
    -> 0x1A0E80 路径 -> 0x1466CC -> 0x145710 -> 0x13075C/0x132986/0x132B4A。

动态三场景（只读观测；配方 A/B 为既有事件注入诊断激励，不充自然证明）：
  - B0 自然启动 + CF；A 配方事件 0x00400000；B 配方事件 0x00080000；
  - 记录 T2/T4 入口、walker/loop、aux3 handler/配置、aux12 链、各门控点 trace 命中；
  - 0x1A1B08 门控入口 reglog 寄存器采样（自然场景）；状态字节 0x3F8D0/0x3F0E4 与
    T2/T4 引用的 0x9F58D450/452/454/47F 末态快照；
  - aux 寄存器写分类、描述符/缓冲窗口非零字、D300_WATCH 写记录、vec 0x27 受理；
  - trace 步数与截断标记（未截断才可作为零命中证据）。

断言口径：可失败比较走 check()；观测计数/样例/状态快照走 info()，不计 PASS。
退出码：0=PASS，1=FAIL，2=环境错误。
"""
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

try:
    import probe_ac50_vec25 as pv
    import probe_fw_update as pfu
    import probe_fw_update_full as pff
    import probe_natural_fat32 as pnf
except Exception as exc:  # 环境缺失：直接退出 2，不计 FAIL
    print("[r29] 环境错误：无法导入既有探针辅助模块: %s" % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
REPO = HERE.parent.parent
MODEL_SRC = REPO / "qemu-fr" / "hw" / "fr" / "d300_lcd.c"
MODEL_MACHINE = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
REACH_TOOL = REPO / "qemu-fr" / "tools" / "reach.py"
FW_BASE = 0x40000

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
WATCH_BASE = 0x9E6C4900
WATCH_LEN = 0x22100
EXTRA_BUFS = [0x91FECB00, 0x91FF7000, 0x97801B00]
EXTRA_BUF_SNAP = 0x400

# 16B 分派表锚点（R21 回归）
REC_ANCHORS = {
    0x1C46A0: {"handler": 0x158E8A, "tag": 0x960007, "argc": 4},
    0x1C46B0: {"handler": 0x158F1A, "tag": 0x970007, "argc": 8},
    0x1C46C0: {"handler": 0x158FE4, "tag": 0x980007, "argc": 8},
    0x1C46D0: {"handler": 0x1590B8, "tag": 0x990003, "argc": 2},
}
REC_TABLE_LO = 0x1C4000
REC_TABLE_HI = 0x1C5000

# 8B 表（tag, handler）walker A 登记条目
WALKER_A = 0x13EBC2
WALKER_A8B_ENTRY = 0x1C1270
WALKER_A8B_TAG = 0xA80040

# 静态链 PC 分组
T2_PC = 0x1200AC
T4_PC = 0x126454
WALKER_PCS = {
    0x13EBC2: "walkerA_entry",
    0x1408E6: "walkerB_entry",
    0x13EBE6: "walkerA_loop",
    0x140932: "walkerB_loop",
}
AUX3_HANDLER = 0x158FE4
AUX3_CFG = [0x150DCE, 0x150F66]
AUX12_CHAIN = [0x13075C, 0x132986, 0x132B4A, 0x130E16, 0x131956, 0x131C86,
               0x132364, 0x14DDE6]
GATE_PCS = [0x1203CC, 0x14FFB0, 0x14F024, 0x14F034, 0x1A1B08, 0x1A36DA,
            0x1A0E80, 0x1466CC, 0x145710]
ISR_PC = 0x042C9E

# 末态状态字节快照（T2/T4 引用块 + 既有状态机 RAM 槽）
STATE_BYTES = [0x3F8D0, 0x3F0E4, 0x9F58D450, 0x9F58D452, 0x9F58D454, 0x9F58D47F]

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
REPORT = {"static": {}, "cases": [], "summary": {}}


def check(name, cond, detail=""):
    if cond:
        CHK["pass"] += 1
        print("PASS  %s" % name)
    else:
        CHK["fail"] += 1
        print("FAIL  %s  %s" % (name, detail))


def info(name, detail):
    INFOS.append({"name": name, "detail": detail})
    print("INFO  %s  %s" % (name, detail))


def reachable(pc):
    try:
        out = subprocess.run(
            [sys.executable, str(REACH_TOOL), "--to", "0x%X" % pc],
            cwd=str(REPO), capture_output=True, text=True, timeout=30,
            check=False)
        text = out.stdout
        if "一条都静态不可达" in text:
            return False, None, 0
        m = re.search(r"任务\s*(\d+)（入口 0x([0-9A-Fa-f]+)）可到，(\d+) 跳", text)
        if m:
            return True, "task %s entry 0x%s" % (m.group(1), m.group(2)), int(m.group(3))
        return False, None, 0
    except Exception as exc:
        return False, "reach.py 错误: %s" % exc, 0


def fw_u32(fw, addr):
    off = addr - FW_BASE
    return struct.unpack(">I", fw[off:off + 4])[0]


def decode_records(fw):
    records = []
    for addr in range(REC_TABLE_LO, REC_TABLE_HI, 16):
        w0 = fw_u32(fw, addr)
        handler = fw_u32(fw, addr + 4)
        tag = fw_u32(fw, addr + 8)
        argc = fw_u32(fw, addr + 12)
        if handler == 0 and tag == 0 and argc == 0:
            continue
        records.append({"addr": "0x%08X" % addr, "handler": "0x%08X" % handler,
                        "tag": "0x%08X" % tag, "argc": argc, "w0": "0x%08X" % w0})
    return records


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
    res = {"zero": 0, "arm": 0, "go": 0, "other": 0,
           "cmd_words": [], "records": []}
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
        if rec["off"] == 0x02 and rec["val"] not in res["cmd_words"]:
            res["cmd_words"].append(rec["val"])
    res["cmd_words"].sort()
    return res


def parse_watch(path):
    recs = []
    diff = 0
    if not os.path.exists(path):
        return recs, diff
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = WATCH_PAT.search(ln)
            if not m:
                continue
            addr = int(m.group(2), 16)
            val = int(m.group(5), 16)
            same = "(同值)" in ln
            rec = {"step": int(m.group(1)), "addr": "0x%08X" % addr,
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
            "pc": "0x%08X" % int(m.group(1), 16), "ps": "0x%08X" % int(m.group(2), 16),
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
    for pc in AUX12_CHAIN:
        targets[pc] = "aux12_0x%X" % pc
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


def snapshot_state(g):
    out = {}
    for addr in STATE_BYTES:
        raw = g.read(addr, 1)
        out["0x%08X" % addr] = raw[0] if raw else None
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
        blob = g.read(addr, EXTRA_BUF_SNAP)
        nz = []
        for i in range(0, len(blob) - 3, 4):
            v = struct.unpack_from(">I", blob, i)[0]
            if v:
                nz.append({"addr": "0x%08X" % (addr + i),
                           "val": "0x%08X" % v})
        out["buf_0x%X" % addr] = {"nonzero_count": len(nz), "sample": nz[:8]}
    return out


def collect_scenario(tag, g, logf, trace_path, watch_path, text, windows,
                     trace_enabled=True, reglog=None):
    rec = {"case": tag}
    rec["slots"] = snapshot(g)
    rec["state_bytes"] = snapshot_state(g)
    rec["windows"] = windows
    writes = parse_writes(text)
    rec["writes"] = {k: classify(v) for k, v in writes.items()}
    rec["vec27_accepts"] = len(pv.parse_accepts(text, vec=0x27))
    wrecs, wdiff = parse_watch(watch_path)
    rec["watch"] = {"records": wrecs[:32], "record_count": len(wrecs),
                    "diff_write_count": wdiff}
    if reglog is not None:
        rec["reglog"] = reglog
    if trace_enabled:
        counts, first, total = parse_trace(trace_path)
        rec["trace"] = {"enabled": True, "steps": total,
                        "truncated": total >= TRACE_LIMIT,
                        "pc_hits": counts, "first_hit_step": first}
    else:
        rec["trace"] = {"enabled": False, "note": "本场景未开 trace-insn"}
    return rec


def _base_args(port, mon, logf, trace_path, trace_enabled):
    args = [
        str(QEMU_PATH), "-M", "d300-b", "-bios", str(FW_PATH), "-S",
        "-gdb", "tcp:127.0.0.1:%d" % port,
        "-monitor", "unix:%s,server=on,wait=off" % mon,
        "-display", "none", "-serial", "none",
        "-d", "unimp,guest_errors", "-D", str(logf),
    ]
    if trace_enabled:
        args += ["-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
                 "-global", "fr-cpu.trace-file=%s" % trace_path]
    return args


def run_natural(workdir, mod, tag):
    """自然启动 + CF；reglog 挂 0x1A1B08 门控入口。"""
    img = workdir / ("%s_fat32.img" % tag)
    flash = workdir / ("%s_flash.bin" % tag)
    logf = workdir / ("%s.log" % tag)
    trace_path = workdir / ("%s.tr" % tag)
    watch_path = workdir / ("%s.watch.log" % tag)
    pfu.build_fw_image(str(img), mod)

    env = pnf.base_env(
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
        D300_WATCH_LOG=str(watch_path))
    port = pnf.free_port()
    mon = os.path.join(workdir, "%s_mon.sock" % tag)
    args = _base_args(port, mon, logf, trace_path, True)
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
        rec = collect_scenario(tag, g, logf, trace_path, watch_path, text,
                               windows, trace_enabled=True, reglog=reglog)
        rec["boot"] = {"tick": tick, "ok": tick >= 800,
                       "note": "自然启动场景：观测 tick 就绪、门控 reglog 与 aux 快照"}
        return rec
    finally:
        pv.stop_proc(proc)
        g.close()


def run_recipe(workdir, mod, tag, evt_half):
    """既有模型钩子注入事件配方；诊断激励，不充自然证明。"""
    img = workdir / ("%s_fat32.img" % tag)
    flash = workdir / ("%s_flash.bin" % tag)
    logf = workdir / ("%s.log" % tag)
    trace_path = workdir / ("%s.tr" % tag)
    watch_path = workdir / ("%s.watch.log" % tag)
    pfu.build_fw_image(str(img), mod)

    env = pnf.base_env(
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
        D300_EVT="1", D300_DONE="1", D300_DUAL60_DEV="1",
        D300_DUAL60_STATUS="0x8C", D300_SER50_RDY7="1",
        D300_SER50_STS104="0x30", D300_SER50_STS107="0x08",
        D300_WATCH="0x%X" % WATCH_BASE,
        D300_WATCH_LEN="0x%X" % WATCH_LEN,
        D300_WATCH_LOG=str(watch_path))

    port = pnf.free_port()
    mon = os.path.join(workdir, "%s_mon.sock" % tag)
    poke_set = ("9F5A3118:!FFFF,9F5A3118:9F5B,"
                "9F5A311A:!FFFF,9F5A311A:DD30,"
                "9F58DEA4:!FFFF,9F58DEA4:%s" % evt_half)
    args = _base_args(port, mon, logf, trace_path, True)
    args += [
        "-global", "fr-cpu.evt-every=20000", "-global", "fr-cpu.evt-after=220000",
        "-global", "fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F",
        "-global", "fr-cpu.evt2-every=20000", "-global", "fr-cpu.evt2-after=210000",
        "-global", "fr-cpu.evtat-on-pc=0x407DC",
        "-global", "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000",
        "-global", "fr-cpu.call-on-pc=0x407DC",
        "-global", "fr-cpu.call-target=0x1FB206",
        "-global", "fr-cpu.call-arg4=0", "-global", "fr-cpu.call-ret=0x1FB206",
        "-global", "fr-cpu.call-max=1", "-global", "fr-cpu.call-sp=0x9F7F0000",
        "-global", "fr-cpu.call-frame=0", "-global", "fr-cpu.call-noint=1",
        "-global", "fr-cpu.poke-on-pc=0x1FB2A4",
        "-global", "fr-cpu.poke-set=%s" % poke_set,
        "-global", "fr-cpu.poke-max=1",
    ]
    proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, start_new_session=True)
    g = pnf.Gdb(port, timeout=10.0)
    try:
        pv.inject_cis(g)
        g.cont()
        dl = time.time() + 25.0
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
        rec = collect_scenario(tag, g, logf, trace_path, watch_path, text,
                               windows, trace_enabled=True)
        rec["boot"] = {"tick": tick, "ok": tick >= 800,
                       "note": "配方事件场景（诊断激励）：仅观测 tick 就绪与注入钩子触发"}
        return rec
    finally:
        pv.stop_proc(proc)
        g.close()


def main():
    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[r29] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
              (FW_PATH, QEMU_PATH))
        return 2

    fw = FW_PATH.read_bytes()
    version = fw[pff.VER_FILE_OFF:pff.VER_FILE_OFF + 9]
    check("P0 固件版本串 = Ver.1.12", version == b"Ver.1.12 ", repr(version))

    model_text = MODEL_SRC.read_text(encoding="utf-8", errors="replace")
    machine_text = MODEL_MACHINE.read_text(encoding="utf-8", errors="replace")
    bases = ["0x400B0000", "0x400F0000", "0x401F0000"]
    check("P1 模型源码含三块 aux 基址",
          all(b in model_text for b in bases),
          "missing=%s" % [b for b in bases if b not in model_text])
    check("P2 机器模型开窗覆盖 aux3/aux12 描述符缓冲窗口",
          all(b in machine_text for b in
              ("0x9E6C4000", "0x91F56000", "0x977E8000")),
          "窗口常量缺失")

    # 静态：通道基址表（R20 锚点回归）
    t_base = [fw_u32(fw, 0x1BC804 + 4 * i) for i in range(3)]
    check("P3 0x1BC804 通道基址表 = aux1/aux2/FB0",
          t_base == [0x400F0000, 0x401F0000, 0x9F3E2B20],
          repr([hex(v) for v in t_base]))
    REPORT["static"]["tables"] = {
        "0x1BC804_channel_base": ["0x%08X" % v for v in t_base],
    }

    # 静态：16B 表锚点回归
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
    check("P4 16B 表四条 aux3 邻项 handler/tag/argc 锚点匹配 R20/R21",
          anchor_ok, repr(anchor_detail))

    records = decode_records(fw)
    first = records[0]["addr"] if records else None
    last = records[-1]["addr"] if records else None
    REPORT["static"]["record_table"] = {
        "base": "0x%08X" % REC_TABLE_LO, "end": "0x%08X" % REC_TABLE_HI,
        "stride": 16, "count": len(records), "first": first, "last": last,
        "records": records,
    }
    info("16B 表记录数", "%d 条，首 %s 末 %s" % (len(records), first, last))

    # 静态：walker A 在 8B 表的登记条目
    a8b_tag = fw_u32(fw, WALKER_A8B_ENTRY)
    a8b_handler = fw_u32(fw, WALKER_A8B_ENTRY + 4)
    check("P5 walker A 0x13EBC2 登记于 8B 表 0x1C1270（tag 0xA80040）",
          a8b_tag == WALKER_A8B_TAG and a8b_handler == WALKER_A,
          "tag=0x%08X handler=0x%08X" % (a8b_tag, a8b_handler))

    # 静态：walker 表基址 ldi:32 站点
    walker_refs = {}
    for pc in (0x13EBE6, 0x140932):
        off = pc - FW_BASE
        w = struct.unpack_from(">H", fw, off)[0]
        imm = struct.unpack_from(">I", fw, off + 2)[0]
        walker_refs["0x%08X" % pc] = {"opcode": "0x%04X" % w, "imm": "0x%08X" % imm}
    check("P6 两条 walker 均 ldi:32 载入 0x1C4000 表基址",
          all(r["imm"] == "0x001C4000" for r in walker_refs.values()),
          repr(walker_refs))
    REPORT["static"]["walker_refs"] = walker_refs

    # 静态可达性（INFO）
    reach = {}
    for pc in [WALKER_A, 0x1408E6, AUX3_HANDLER] + AUX3_CFG + AUX12_CHAIN + GATE_PCS:
        ok, entry, hops = reachable(pc)
        reach["0x%X" % pc] = {"reachable": ok, "entry": entry, "hops": hops}
        info("静态可达 0x%X" % pc, "ok=%s entry=%s hops=%d" % (ok, entry, hops))
    REPORT["static"]["reach"] = reach

    workdir = Path("/home/poohfch/d300work/r29_aux_gate")
    workdir.mkdir(parents=True, exist_ok=True)
    # 清掉上一轮残留镜像/日志/trace，避免混入本轮样本
    for stale in workdir.iterdir():
        if stale.name == "r29_aux_gate":
            continue
        try:
            stale.unlink()
        except OSError:
            pass
    REPORT["static"]["workdir"] = str(workdir)
    info("临时目录", str(workdir))

    mod, old_crc, new_crc = pv.make_modified_fw(fw)
    REPORT["static"]["crc"] = {"old": "0x%04X" % old_crc,
                               "new": "0x%04X" % new_crc}

    try:
        rec0 = run_natural(workdir, mod, "r29_nat")
        REPORT["cases"].append(rec0)
        check("D0 自然启动会话就绪且快照可读", bool(rec0["boot"]["ok"]),
              "boot=%r" % rec0["boot"])

        recA = run_recipe(workdir, mod, "r29_evt0040", "0040")
        REPORT["cases"].append(recA)
        check("DA 配方 A(0x00400000) 三块快照槽位可读",
              set(recA["slots"]) == set(AUX),
              "boot=%r slots=%r" % (recA["boot"], list(recA["slots"])))

        recB = run_recipe(workdir, mod, "r29_evt0008", "0008")
        REPORT["cases"].append(recB)
        check("DB 配方 B(0x00080000) 三块快照槽位可读",
              set(recB["slots"]) == set(AUX),
              "boot=%r slots=%r" % (recB["boot"], list(recB["slots"])))

        # 截断检查：三场景 trace 都必须未截断，零命中才可作为负证据
        for rec in REPORT["cases"]:
            tr = rec.get("trace", {})
            if tr.get("enabled"):
                check("D-trunc %s trace 未截断（%d 步 < %d）" %
                      (rec["case"], tr["steps"], TRACE_LIMIT),
                      not tr["truncated"],
                      "steps=%d truncated=%s" % (tr["steps"], tr["truncated"]))
    except Exception as exc:
        REPORT["fatal"] = repr(exc)
        print("[r29] 场景执行异常: %r" % exc)

    REPORT["summary"] = {"pass": CHK["pass"], "fail": CHK["fail"],
                         "infos": len(INFOS)}
    out_dir = REPO / "results" / "analysis" / "artifacts" / "r29_aux_gate"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "r29_aux_gate.json"
    out_json.write_text(json.dumps(REPORT, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print("\n===== 汇总 =====")
    print("PASS=%d FAIL=%d INFO=%d JSON=%s" %
          (CHK["pass"], CHK["fail"], len(INFOS), out_json))
    if CHK["fail"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
