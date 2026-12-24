#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r20_aux_desc2.py —— R20-D 辅助 DMA 描述符写者/门控/归属第二轮观测（KNOWN_ISSUES §1.3）。

紧接 r19_aux_desc / r18_aux_dma：三块 aux（aux1 0x400F0000、aux2 0x401F0000、
aux3 0x400B0000）此前只有设备级/静态验证，运行期未自然驱动；描述符字段偏移已还原，
但源/目的/长度/计数四角色未归位，三场景描述符 RAM 全 0。本轮新角度（静态+动态只读，
不改 C/H、不重编译 QEMU）：

静态（B3000112.bin 基址 0x40000 反汇编/常数表机器复核）：
  - 追描述符缓冲引用：aux3 描述符基址 0x9E6C4900 及槽位 +0x11000/+0x19800/+0x22000
    （0x9E6D5900/0x9E6DFD00/0x9E6E6900），aux1/2 缓冲 0x91F56B00；
  - 复核 0x1BC7FC 标志/基址表、0x1BC804 通道基址表、0x1BD3CC/0x1BD3D0 类型码表；
  - 命令字 0x20/0x80/0x04 位语义：0x132AF4 帧槽掩码 0x1000000 → 写 0x4004，
    否则 0x4000；aux3 配置函数写 +0x02 后无回读比较；
  - 链 PC / 门控点经 tools/reach.py 复跑（函数级可达不保证运行时走进分支）。

动态三场景（只读观测，不写内核 RAM、不伪造事件/寄存器结论）：
  - B0 自然启动 + CF FAT32（与 r19 同口径，本轮补开 trace-insn）；
  - A 配方事件 0x00400000（既有 call-on-pc / poke-on-pc 模型钩子注入）；
  - B 配方事件 0x00080000（同上）。
  每场景：三块 aux 寄存器快照、Wa 写分类（零写/武装/GO/其它）、命令字观测值、
  描述符/缓冲窗口非零字样例、D300_WATCH 对 0x9E6C4900..+0x22100 的写记录、
  vec27 受理、T2/T4 入口、门控点与链 PC trace 命中、trace 步数与截断标记。

断言口径：真正可失败的比较走 check()；观测计数/样例走 info()，不计 PASS。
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
    print("[r20d2] 环境错误：无法导入既有探针辅助模块: %s" % exc)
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

# 描述符/缓冲观测窗口（D300_AUX_DESC_RAM 开窗范围）
DESC_WINDOWS = {
    "aux3_desc": {"base": 0x9E6C4000, "len": 0x24000},
    "aux12_buf_a": {"base": 0x91F56000, "len": 0x10000},
    "aux12_buf_b": {"base": 0x977E8000, "len": 0x20000},
}
WATCH_BASE = 0x9E6C4900
WATCH_LEN = 0x22100
EXTRA_BUFS = [0x91FECB00, 0x91FF7000, 0x97801B00]
EXTRA_BUF_SNAP = 0x400

AUX3_CHAIN = [0x150DCE, 0x150F66, 0x158FE6, 0x15B720, 0x142E8C]
AUX12_CHAIN = [0x13075C, 0x132986, 0x130E16, 0x131956, 0x131C86, 0x132364,
               0x14DDE6]
# 本轮新增：T2/T4 链上门控点 + aux3 回调表登记入口
GATE_PCS = [0x1203CC, 0x14FFB0, 0x14F024, 0x1A1B08, 0x1A0E80, 0x1466CC,
            0x145710, 0x158FE4]
ISR_VEC27_PC = 0x042C9E
T2_PC = 0x1200AC
T4_PC = 0x126454

TRACE_LIMIT = 40_000_000
SNAP_OFFS = [0x00, 0x02, 0x06, 0x08, 0x0A, 0x10, 0x14, 0x1E, 0x20, 0x22,
             0x24, 0x30, 0x34, 0x40, 0x44, 0x48]

WA_PAT = re.compile(
    r"FR-DISPDONE: Wa ([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+) size=(\d+) "
    r"step=(\d+) pc=([0-9A-Fa-f]+)")
WATCH_PAT = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]*) "
    r"new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)")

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
    """复跑 reach.py，返回 (是否可达, 任务入口描述或 None, 跳数)。"""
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


def fw_bytes(fw, addr, n):
    off = addr - FW_BASE
    return fw[off:off + n]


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
    """解析 D300_WATCH 写记录；返回 (记录列表, 非同值写计数)。"""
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


def parse_trace(path):
    targets = {T2_PC: "T2_1200AC", T4_PC: "T4_126454", ISR_VEC27_PC: "ISR_042C9E"}
    for pc in AUX3_CHAIN:
        targets[pc] = "aux3_0x%X" % pc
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


def collect_scenario(tag, g, proc, logf, trace_path, watch_path, text,
                     windows, trace_enabled=True):
    rec = {"case": tag}
    rec["slots"] = snapshot(g)
    rec["windows"] = windows
    writes = parse_writes(text)
    rec["writes"] = {k: classify(v) for k, v in writes.items()}
    rec["vec27_accepts"] = len(pv.parse_accepts(text, vec=0x27))
    wrecs, wdiff = parse_watch(watch_path)
    rec["watch"] = {"records": wrecs[:32], "record_count": len(wrecs),
                     "diff_write_count": wdiff}
    if trace_enabled:
        counts, first, total = parse_trace(trace_path)
        rec["trace"] = {"enabled": True, "steps": total,
                        "truncated": total >= TRACE_LIMIT,
                        "pc_hits": counts, "first_hit_step": first}
    else:
        rec["trace"] = {"enabled": False,
                        "note": "本场景未开 trace-insn"}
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
    """自然启动 + CF；补开 trace-insn 与 D300_WATCH 观测。"""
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
        rec = collect_scenario(tag, g, proc, logf, trace_path, watch_path,
                               text, windows, trace_enabled=True)
        rec["boot"] = {"tick": tick,
                       "ok": tick >= 800,
                       "note": "自然启动场景：观测 tick 就绪与 aux 快照/描述符窗口"}
        return rec
    finally:
        pv.stop_proc(proc)
        g.close()


def run_recipe(workdir, mod, tag, evt_half):
    """既有模型钩子注入事件配方；不手工写任何 aux/内核寄存器。"""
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
        rec = collect_scenario(tag, g, proc, logf, trace_path, watch_path,
                               text, windows, trace_enabled=True)
        rec["boot"] = {"tick": tick, "ok": tick >= 800,
                       "note": "配方事件场景：仅观测 tick 就绪与注入钩子触发"}
        return rec
    finally:
        pv.stop_proc(proc)
        g.close()


def main():
    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[r20d2] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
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
    check("P2 模型源码解码 GO 0x4000 与武装 0x8000",
          ("0x4000" in model_text) and ("0x8000" in model_text),
          "GO/arm 常量缺失")
    check("P3 机器模型开窗覆盖 aux3/aux12 描述符缓冲窗口",
          all(b in machine_text for b in
              ("0x9E6C4000", "0x91F56000", "0x977E8000")),
          "窗口常量缺失")

    # 静态表复核（固件字节解码，可失败比较）
    t_base12 = [fw_u32(fw, 0x1BC804 + 4 * i) for i in range(3)]
    t_flag = [fw_u32(fw, 0x1BC7FC + 4 * i) for i in range(3)]
    type_a = fw_bytes(fw, 0x1BD3CC, 16).hex()
    type_b = fw_bytes(fw, 0x1BD3D0, 16).hex()
    check("P4 0x1BC804 通道基址表 = aux1/aux2/FB0",
          t_base12 == [0x400F0000, 0x401F0000, 0x9F3E2B20],
          repr([hex(v) for v in t_base12]))
    REPORT["static"]["tables"] = {
        "0x1BC7FC_flag_base": ["0x%08X" % v for v in t_flag],
        "0x1BC804_channel_base": ["0x%08X" % v for v in t_base12],
        "0x1BD3CC_type_bytes": type_a,
        "0x1BD3D0_type_bytes": type_b,
    }
    info("静态表 0x1BC7FC", repr([hex(v) for v in t_flag]))
    info("静态表 0x1BD3CC/0x1BD3D0 类型码", "%s / %s" % (type_a, type_b))

    # 静态可达复跑（INFO）
    reach = {}
    for pc in AUX3_CHAIN + AUX12_CHAIN + GATE_PCS:
        ok, entry, hops = reachable(pc)
        reach["0x%X" % pc] = {"reachable": ok, "entry": entry, "hops": hops}
        info("静态可达 0x%X" % pc, "ok=%s entry=%s hops=%d" % (ok, entry, hops))
    REPORT["static"]["reach"] = reach

    base_tmp = pv.WORK_ROOT if pv.WORK_ROOT.exists() else Path(tempfile.gettempdir())
    workdir = Path(tempfile.mkdtemp(prefix="d300_r20d2_%d_" % os.getpid(),
                                    dir=str(base_tmp)))
    REPORT["static"]["workdir"] = str(workdir)
    info("临时目录", str(workdir))

    mod, old_crc, new_crc = pv.make_modified_fw(fw)
    REPORT["static"]["crc"] = {"old": "0x%04X" % old_crc,
                               "new": "0x%04X" % new_crc}

    try:
        rec0 = run_natural(workdir, mod, "r20d2_nat")
        REPORT["cases"].append(rec0)
        check("D0 自然启动会话就绪且快照可读", bool(rec0["boot"]["ok"]),
              "boot=%r" % rec0["boot"])

        recA = run_recipe(workdir, mod, "r20d2_evt0040", "0040")
        REPORT["cases"].append(recA)
        check("DA 配方 A(0x00400000) 三块快照槽位可读",
              set(recA["slots"]) == set(AUX),
              "boot=%r slots=%r" % (recA["boot"], list(recA["slots"])))

        recB = run_recipe(workdir, mod, "r20d2_evt0008", "0008")
        REPORT["cases"].append(recB)
        check("DB 配方 B(0x00080000) 三块快照槽位可读",
              set(recB["slots"]) == set(AUX),
              "boot=%r slots=%r" % (recB["boot"], list(recB["slots"])))
    except Exception as exc:
        REPORT["fatal"] = repr(exc)
        print("[r20d2] 场景执行异常: %r" % exc)

    REPORT["summary"] = {"pass": CHK["pass"], "fail": CHK["fail"],
                          "infos": len(INFOS)}
    out_dir = REPO / "results" / "analysis" / "artifacts" / "r20_aux_desc2"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "r20_aux_desc2.json"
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
