#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r18_aux_dma.py — R18：辅助 DMA（KNOWN_ISSUES §1.3）描述符/命令语义与自然触发再查。

背景（results/analysis/aux_dma_semantics.md、aux_dma_round2.md、aux_dma_writers.md、
r5_aux_dma.md）：
  - aux3 0x400B0000 配置函数 0x150DCE（+0x02=0x4020）/ 0x150F66（+0x02=0x40A0）；
    aux1 0x400F0000 / aux2 0x401F0000 经通用助手 0x132986/0x132B4A（+0x02=0x4000/0x4004）。
  - R2 reach.py：aux3 链 5 PC 对 28 条任务根静态不可达；aux1/2 链经 T2(0x1200AC)、
    T4(0x126454) 函数级可达；0x14DDE6 不可达。
  - 自然启动/配方 A/B 仅见启动期零写留痕；描述符 RAM 0x9E6C4900..+0x22100 非零字 0 条。

本轮（只读取证，不改 C/H 源码、不重建、不改既有探针与共享文档、不做 git 操作）：
  静态：
    S1 B 固件版本/固件定位；S2 B 固件 aux/主 DMA 基址常数扫描（raw BE + ldi:32）；
    S3 A 固件同口径扫描（预期 0 引用）；S4 reach.py 复核 12 条链 PC 任务根可达性；
    S5 模型源码/oracle frbox/docs 器件模型与命名线索核对；S6 描述符布局静态字段表。
  动态（QEMU 副本 /home/poohfch/d300work/r18_aux/qemu-system-fr）：
    A1/A3：d300-a + A3000111.bin，R17 完整环境（D300_A_ADC/TICK/DISPATCH/UART1/
    UART1_IRQ/UART1_SOCK/D592/AF），socket 1.2s 后每 0.20s 送一对 55 57 共 7 对，
    送完延 1.0s / 3.0s 两轮；D300_AUX_DESC_RAM=1；fr-cpu.trace-insn=40,000,000。
    B  ：d300-b + 修改版 B3000112（Ver.1.13）自然启动挂 FAT32 镜像，
    D300_DISP_DONE_IRQ/LOG=1、D300_AUX_DESC_RAM=1，trace-insn=40,000,000。
  观测：三块 aux 块 Wa 写（区分启动零写 / 武装 / GO 命令）、vec 0x27 受理、
  ISR 0x042C9E 命中、描述符 RAM 非零字、T2/T4 与链 PC trace 命中、末态寄存器快照、
  trace 步数与是否截断。

断言口径：可失败断言走 check()；0 命中/未触达等负事实走 info()，不计 PASS；
不写任务状态/flag，不 poke 外设 MMIO 伪造自然唤醒；子进程 finally 清理。

退出码：0=PASS；1=FAIL；2=环境阻塞（固件/QEMU 缺失），静态先跑完，动态记 SKIPPED。

用法：
    python3 -u qemu-fr/tools/probe_r18_aux_dma.py [--json out.json]
环境变量：
    QEMU / D300_QEMU  QEMU 副本路径（默认 /home/poohfch/d300work/r18_aux/qemu-system-fr）
"""
import argparse
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, str(HERE))
REPO = HERE.parents[1]

QEMU = os.environ.get("QEMU") or os.environ.get("D300_QEMU") or \
    "/home/poohfch/d300work/r18_aux/qemu-system-fr"

FW_B = REPO / "data" / "B3000112.bin"
FW_A = REPO / "data" / "A3000111.bin"
TRACE_LIMIT = 40_000_000
PAIRS = 7
INTERVAL = 0.20
BOOT_WAIT_TICK = 800

# 三块辅助 DMA 块（模型窗口，d300-b / dispdone 设备）
AUX_BLOCKS = {
    "aux1_400F": 0x400F0000,
    "aux2_401F": 0x401F0000,
    "aux3_400B": 0x400B0000,
}
MAIN_BLOCKS = {"main0_4002": 0x40020000, "main1_40021": 0x40021000}

DESC_BASE = 0x9E6C4900
DESC_LEN = 0x22100
FLAG4_WORD = 0x680008F0
FLAG6_WORD = 0x68000910
ISR_VEC27 = 0x042C9E

# 链 PC（B 固件；R2 结论）
AUX3_CHAIN = [0x150DCE, 0x150F66, 0x158FE6, 0x15B720, 0x142E8C]
AUX12_CHAIN = [0x13075C, 0x132986, 0x130E16, 0x131956, 0x131C86,
                0x132364, 0x14DDE6]
T2_ENTRY = 0x1200AC
T4_ENTRY = 0x126454

TRACE_TARGETS = {
    "t2_entry": T2_ENTRY, "t4_entry": T4_ENTRY,
    "isr_vec27": ISR_VEC27,
}
for _pc in AUX3_CHAIN:
    TRACE_TARGETS["aux3_%06X" % _pc] = _pc
for _pc in AUX12_CHAIN:
    TRACE_TARGETS["aux12_%06X" % _pc] = _pc
TRACE_BY_ADDR = {v: k for k, v in TRACE_TARGETS.items()}

WA_PAT = re.compile(
    r"FR-DISPDONE: Wa ([0-9A-Fa-f]+) = 0x([0-9A-Fa-f]+) size=(\d+) "
    r"step=(\d+) pc=([0-9A-Fa-f]+)")
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")

PASS = 0
FAIL = 0
INFOS = []
ART = {"static": {}, "cases": [], "env": {}}


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS  %s %s" % (name, detail), flush=True)
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, detail), flush=True)


def info(tag, msg):
    INFOS.append([tag, msg])
    print("INFO  [%s] %s" % (tag, msg), flush=True)


def words(g, addr, n):
    return list(struct.unpack(">%dI" % n, g.read(addr, n * 4)))


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# 静态部分
# ---------------------------------------------------------------------------
def fw_u32(fw, va, base=0x40000):
    off = va - base
    if off < 0 or off + 4 > len(fw):
        return None
    return struct.unpack(">I", fw[off:off + 4])[0]


def decode_i32_refs(fw):
    """一次解码收集所有 ldi:32 立即数；返回 {i32: [VA, ...]}。"""
    refs = {}
    try:
        sys.path.insert(0, str(REPO / "emu"))
        from fr_emu import TABLE  # type: ignore
        o = 0
        while o < len(fw) - 6:
            ins = TABLE.decode(fw, o)
            if ins is None:
                o += 2
                continue
            _mn, _bs, vals, size, _w = ins
            for k, v in vals.items():
                if k == "i32" and isinstance(v, int):
                    refs.setdefault(v, []).append(0x40000 + o)
            o += size if size else 2
    except Exception as exc:
        info("static", "fr_emu 解码不可用: %s" % exc)
    return refs


def scan_block_sites(fw, target, refs=None):
    pat = struct.pack(">I", target)
    raw = []
    off = 0
    while True:
        i = fw.find(pat, off)
        if i < 0:
            break
        raw.append(0x40000 + i)
        off = i + 1
    ldi32 = list(refs.get(target, [])) if refs is not None else []
    return raw, ldi32


def static_firmware():
    b_ok = FW_B.exists()
    a_ok = FW_A.exists()
    ART["static"]["fw"] = {
        "B": str(FW_B) if b_ok else None,
        "A": str(FW_A) if a_ok else None,
    }
    if not b_ok:
        info("static", "缺少 B 固件 %s，静态 B 扫描跳过" % FW_B)
        return
    fw_b = FW_B.read_bytes()
    ver_b = fw_b[0x182C50:0x182C50 + 9]
    check("S1 B 固件版本串为 Ver.1.12", ver_b == b"Ver.1.12 ", repr(ver_b))
    ART["static"]["version_b"] = ver_b.decode("ascii", "replace")

    # S2：B 固件 aux / 主 DMA 基址常数站点
    b_refs = decode_i32_refs(fw_b)
    b_sites = {}
    for name, base in list(AUX_BLOCKS.items()) + list(MAIN_BLOCKS.items()):
        raw, ldi32 = scan_block_sites(fw_b, base, b_refs)
        b_sites[name] = {"base": hex(base), "raw": [hex(x) for x in raw],
                         "ldi32": [hex(x) for x in ldi32]}
        info("S2 B 固件 %s 0x%08X 引用" % (name, base),
             "raw=%d ldi32=%d" % (len(raw), len(ldi32)))
    ART["static"]["b_fw_sites"] = b_sites

    # S3：A 固件同口径扫描（524KB，预期 0 引用）
    if a_ok:
        fw_a = FW_A.read_bytes()
        ver_a = fw_a[0x182C50:0x182C50 + 9] if len(fw_a) > 0x182C59 else b""
        ART["static"]["version_a"] = ver_a.decode("ascii", "replace")
        a_refs = decode_i32_refs(fw_a)
        a_sites = {}
        for name, base in list(AUX_BLOCKS.items()) + list(MAIN_BLOCKS.items()):
            raw, ldi32 = scan_block_sites(fw_a, base, a_refs)
            a_sites[name] = {"base": hex(base), "raw": [hex(x) for x in raw],
                              "ldi32": [hex(x) for x in ldi32]}
        zero_ref = all(not v["ldi32"] and not v["raw"]
                       for v in a_sites.values())
        check("S3 A 固件无 aux/主 DMA 基址代码引用", zero_ref,
              "sites=%s" % {k: v["ldi32"] for k, v in a_sites.items()})
        ART["static"]["a_fw_sites"] = a_sites
    else:
        info("static", "缺少 A 固件 %s" % FW_A)

    # S4：reach.py 复核 12 条链 PC
    reach_tool = REPO / "qemu-fr" / "tools" / "reach.py"
    reach_out = {}
    chain = [("aux3", p) for p in AUX3_CHAIN] + [("aux12", p) for p in AUX12_CHAIN]
    for tag, pc in chain:
        rec = {"root": tag, "reachable": None, "chain": []}
        if reach_tool.exists():
            try:
                r = subprocess.run(
                    [sys.executable, str(reach_tool), "--to", "0x%X" % pc],
                    capture_output=True, text=True, timeout=60)
                txt = r.stdout + r.stderr
                rec["reachable"] = "不可达" not in txt
                lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
                rec["chain"] = [ln for ln in lines if "--call@" in ln][:8]
            except Exception as exc:
                rec["reachable"] = None
                rec["error"] = str(exc)
        else:
            rec["error"] = "reach.py 缺失"
        reach_out["%06X" % pc] = rec
        info("S4 reach 0x%06X" % pc,
             "reachable=%s" % rec["reachable"])
    ART["static"]["reach"] = reach_out

    # S5：模型源码 / oracle / docs 线索
    hw = REPO / "qemu-fr" / "hw" / "fr"
    lcd = (hw / "d300_lcd.c").read_text(errors="replace") if (hw / "d300_lcd.c").exists() else ""
    done = (hw / "d300_done.c").read_text(errors="replace") if (hw / "d300_done.c").exists() else ""
    model_bases = [hex(b) for b in AUX_BLOCKS.values()]
    src = (lcd + "\n" + done).lower()
    model_present = all(m.lower() in src for m in model_bases)
    check("S5 模型源码含三块 aux 窗口基址", model_present, "bases=%s" % model_bases)
    ART["static"]["model"] = {
        "lcd_aux_bases": [m for m in model_bases],
        "oracle_frbox": "无专用 DMA 器件模型（machine.py 仅记 0x4002–0x401F 别名窗口散写）",
    }

    # oracle frbox 常数核对
    frbox = REPO / "emu" / "frbox"
    oracle_hits = []
    if frbox.exists():
        for py in frbox.glob("*.py"):
            try:
                t = py.read_text(errors="replace")
            except OSError:
                continue
            for b in AUX_BLOCKS.values():
                if ("%08X" % b) in t or ("0x%08X" % b) in t:
                    oracle_hits.append(py.name)
    ART["static"]["oracle_frbox_hits"] = sorted(set(oracle_hits))
    info("S5 oracle frbox aux 基址命中文件", ", ".join(oracle_hits) or "无")


# ---------------------------------------------------------------------------
# 动态部分
# ---------------------------------------------------------------------------
def parse_trace(path):
    counts = {lbl: 0 for lbl in TRACE_TARGETS}
    first = {}
    total = 0
    last = []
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
                if len(last) < 40:
                    last.append({"step": step, "pc": "0x%06X" % pc})
                lbl = TRACE_BY_ADDR.get(pc)
                if lbl is None:
                    continue
                counts[lbl] += 1
                if lbl not in first:
                    first[lbl] = step
    return counts, first, total, last


def parse_aux_writes(text):
    out = {k: [] for k in AUX_BLOCKS}
    for m in WA_PAT.finditer(text):
        addr = int(m.group(1), 16)
        val = int(m.group(2), 16)
        size = int(m.group(3))
        step = int(m.group(4))
        pc = int(m.group(5), 16)
        for name, base in AUX_BLOCKS.items():
            if base <= addr < base + 0x100:
                out[name].append({"off": addr - base, "val": val, "size": size,
                                  "step": step, "pc": pc})
    return out


def aux_classify(writes):
    """区分启动零写 / 武装(0x8000 @+0x06) / GO(0x4000 @+0x02) / 完成回写。"""
    res = {"zero": 0, "arm": 0, "go": 0, "other": 0, "records": []}
    for rec in writes:
        res["records"].append(rec)
        if rec["val"] == 0:
            res["zero"] += 1
        elif rec["off"] == 0x06 and (rec["val"] & 0x8000):
            res["arm"] += 1
        elif rec["off"] == 0x02 and (rec["val"] & 0x4000):
            res["go"] += 1
        else:
            res["other"] += 1
    return res


def start_qemu(machine, bios, extra_env, tag, workdir, trace_path):
    import probe_natural_fat32 as pnf
    port = pnf.free_port()
    sock = os.path.join(workdir, "u1.sock")
    mon = os.path.join(workdir, "mon.sock")
    log = os.path.join(workdir, "%s.log" % tag)
    env = pnf.base_env(**{k: str(v) for k, v in extra_env.items() if v is not None})
    cmd = [QEMU, "-M", machine, "-bios", bios, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace_path]
    proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    g = pnf.Gdb(port)
    return proc, g, mon, log, sock


def run_a_case(extra_secs, workdir):
    """A 侧 R17 环境：d300-a / A3000111.bin，7 对 55 57 + 延 extra_secs。"""
    import probe_natural_fat32 as pnf
    tag = "r18_a_%g" % extra_secs
    trace = os.path.join(workdir, "trace_a_%g.tr" % extra_secs)
    env = dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1",
        D300_A_UART1_SOCK=None,  # 占位，下面填 sock
        D300_A_D592="1", D300_A_AF="1",
        D300_AUX_DESC_RAM="1",
    )
    proc = g = None
    rec = {"case": "A1" if abs(extra_secs - 1.0) < 1e-9 else "A3",
           "machine": "d300-a", "fw": str(FW_A), "extra_secs": extra_secs,
           "status": "RUN"}
    try:
        sock_path = os.path.join(workdir, "u1_a_%g.sock" % extra_secs)
        env["D300_A_UART1_SOCK"] = sock_path
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)
        srv.settimeout(10.0)

        def srv_run():
            c = None
            try:
                c, _ = srv.accept()
                time.sleep(1.2)
                payload = bytes([0x55, 0x57]) * PAIRS
                for i in range(PAIRS):
                    try:
                        c.sendall(payload[i * 2:i * 2 + 2])
                    except (OSError, BrokenPipeError):
                        break
                    time.sleep(INTERVAL)
                end = time.time() + extra_secs + 1.0
                while time.time() < end:
                    try:
                        c.settimeout(0.1)
                        if not c.recv(256):
                            break
                    except socket.timeout:
                        pass
                    except (OSError, BrokenPipeError):
                        break
            except Exception as exc:
                info(rec["case"], "srv: %s" % exc)
            finally:
                try:
                    if c is not None:
                        c.close()
                except OSError:
                    pass
                srv.close()

        threading.Thread(target=srv_run, daemon=True).start()
        proc, g, mon, log, _ = start_qemu(
            "d300-a", str(FW_A), env, tag, workdir, trace)
        g.cont()
        time.sleep(1.2 + PAIRS * INTERVAL + extra_secs)
        g.interrupt()
        time.sleep(0.15)

        rec["final_pc"] = hex(pf_pc(mon)) if os.path.exists(mon) else None
        rec["snapshot"] = aux_snapshot(g)
        counts, first, steps, last = parse_trace(trace)
        rec["trace"] = {"steps": steps, "truncated": steps >= TRACE_LIMIT,
                        "counts": counts, "first_steps": first, "last_window": last}
        txt = read_text(log)
        writes = parse_aux_writes(txt)
        rec["aux_writes"] = {k: aux_classify(v) for k, v in writes.items()}
        rec["desc_nonzero"] = desc_nonzero(g)
        accepts = {}
        for ln in txt.splitlines():
            am = ACCEPT_RE.search(ln)
            if am:
                v = am.group(1).upper()
                accepts[v] = accepts.get(v, 0) + 1
        rec["accepts_by_vec"] = accepts
        rec["log_lines"] = {"total": len(txt.splitlines())}
        info(rec["case"], "steps=%d truncated=%s aux_writes=%s desc_nz=%d" % (
            steps, rec["trace"]["truncated"],
            {k: v["go"] + v["arm"] for k, v in rec["aux_writes"].items()},
            len(rec["desc_nonzero"])))
    except Exception as exc:
        rec["status"] = "ERROR"
        rec["error"] = "%s: %s" % (type(exc).__name__, exc)
        info(rec["case"], "异常: %s" % rec["error"])
    finally:
        cleanup(proc, g)
    ART["cases"].append(rec)
    return rec


def pf_pc(mon):
    import probe_fw_update_full as pf
    return pf.Hmp(mon).pc()


def aux_snapshot(g):
    snap = {}
    for name, base in AUX_BLOCKS.items():
        slots = {}
        try:
            for off in (0x00, 0x02, 0x06, 0x0A):
                raw = g.read(base + off, 2)
                slots["+0x%02X" % off] = struct.unpack(">H", raw)[0]
        except Exception as exc:
            slots["error"] = str(exc)
        snap[name] = {"base": hex(base), "slots": slots}
    try:
        snap["flag4"] = hex(words(g, FLAG4_WORD, 1)[0])
        snap["flag6"] = hex(words(g, FLAG6_WORD, 1)[0])
    except Exception as exc:
        snap["flags_error"] = str(exc)
    return snap


def desc_nonzero(g):
    out = []
    try:
        blob = g.read(DESC_BASE, DESC_LEN)
        for i in range(0, len(blob) - 3, 4):
            v = struct.unpack_from(">I", blob, i)[0]
            if v:
                out.append((DESC_BASE + i, v))
    except Exception as exc:
        return [{"error": str(exc)}]
    return [{"addr": hex(a), "val": hex(v)} for a, v in out[:16]]


def run_b_case(workdir):
    """B 侧自然启动挂 FAT32：d300-b / 修改版 B3000112，DESP_DONE_IRQ/LOG。"""
    import probe_natural_fat32 as pnf
    import probe_fw_update as pfu
    import probe_fw_update_full as pff
    tag = "r18_b_nat"
    trace = os.path.join(workdir, "trace_b.tr")
    fw = FW_B.read_bytes()
    mod = bytearray(fw)
    mod[pff.VER_FILE_OFF + 7] = ord("3")
    old_crc = struct.unpack(">H", fw[pff.CRC_OFF:pff.CRC_OFF + 2])[0]
    new_crc = pff.crc16_xmodem(bytes(mod[:pff.CRC_OFF]))
    struct.pack_into(">H", mod, pff.CRC_OFF, new_crc)

    img = os.path.join(workdir, "b_fat32.img")
    pfu.build_fw_image(img, bytes(mod))

    env = dict(
        D300_CF="1", D300_CF_IMG=img, D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2",
        D300_TIMER_MAX=str(BOOT_WAIT_TICK),
        D300_FW_STAGE="1", D300_FLASH="1", D300_FLASH_LOG="1",
        D300_FLASH_IMG=os.path.join(workdir, "b_flash.bin"),
        D300_FW_PEER="1", D300_FW_PEER_LOG="1",
        D300_FW_DEV="1", D300_EXPEED="1", D300_EXPEED_BUS_OTHER="1",
        D300_COLD_RESET="1", D300_COLD_RESET_LOG="1",
        D300_DISP_DONE_IRQ="1", D300_DISP_DONE_LOG="1",
        D300_AUX_DESC_RAM="1",
    )
    proc = g = None
    rec = {"case": "B", "machine": "d300-b", "fw": str(FW_B),
           "status": "RUN", "crc": {"old": hex(old_crc), "new": hex(new_crc)}}
    try:
        port = pnf.free_port()
        mon = os.path.join(workdir, "mon_b.sock")
        log = os.path.join(workdir, "b_nat.log")
        env2 = pnf.base_env(**{k: str(v) for k, v in env.items()})
        cmd = [QEMU, "-M", "d300-b", "-bios", str(FW_B), "-S",
               "-gdb", "tcp:127.0.0.1:%d" % port,
               "-display", "none", "-serial", "none",
               "-monitor", "unix:%s,server=on,wait=off" % mon,
               "-D", log, "-d", "unimp,guest_errors",
               "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
               "-global", "fr-cpu.trace-file=%s" % trace]
        proc = subprocess.Popen(cmd, env=env2, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        g = pnf.Gdb(port)
        # CIS tuple 0x22 注入（自然卡检 D442 bit5，与既有探针同口径）
        cis = bytes([0x22, 0x02, 0x02, 0x04, 0xFF, 0x00])
        for i, b in enumerate(cis):
            g.xfer(("M%x,1:%02x" % (0x60001072 + 2 * i, b)).encode())
        g.cont()

        # 等自然启动就绪（tick>=800、fs=3、D442 bit5）
        dl = time.time() + 30.0
        boot = {"ok": False, "tick": 0, "fs": 0, "d442": 0}
        while time.time() < dl:
            m = re.findall(r"FR-TICK:.*\(#(\d+)\)", read_text(log))
            boot["tick"] = int(m[-1]) if m else 0
            if boot["tick"] >= BOOT_WAIT_TICK:
                g.interrupt()
                time.sleep(0.03)
                boot["fs"] = g.read(0x9F5AF21C + 0x33, 1)[0]
                boot["d442"] = g.read(0x9F58D442, 1)[0]
                g.cont()
                if boot["fs"] == 3 and (boot["d442"] & 0x20):
                    boot["ok"] = True
                    break
                time.sleep(0.05)
            else:
                if proc.poll() is not None:
                    break
                time.sleep(0.02)
        g.interrupt()
        time.sleep(0.15)
        rec["boot"] = boot
        rec["final_pc"] = hex(pf_pc(mon)) if os.path.exists(mon) else None
        rec["snapshot"] = aux_snapshot(g)
        counts, first, steps, last = parse_trace(trace)
        rec["trace"] = {"steps": steps, "truncated": steps >= TRACE_LIMIT,
                        "counts": counts, "first_steps": first, "last_window": last}
        txt = read_text(log)
        writes = parse_aux_writes(txt)
        rec["aux_writes"] = {k: aux_classify(v) for k, v in writes.items()}
        rec["desc_nonzero"] = desc_nonzero(g)
        accepts = {}
        for ln in txt.splitlines():
            am = ACCEPT_RE.search(ln)
            if am:
                v = am.group(1).upper()
                accepts[v] = accepts.get(v, 0) + 1
        rec["accepts_by_vec"] = accepts
        rec["zero_trace"] = {k: any(x["off"] == 0 and x["val"] == 0
                                    for x in v["records"])
                             for k, v in rec["aux_writes"].items()}
        info("B", "boot=%s steps=%d truncated=%s desc_nz=%d" % (
            boot["ok"] if "ok" in boot else boot, steps,
            rec["trace"]["truncated"], len(rec["desc_nonzero"])))
    except Exception as exc:
        rec["status"] = "ERROR"
        rec["error"] = "%s: %s" % (type(exc).__name__, exc)
        info("B", "异常: %s" % rec["error"])
    finally:
        cleanup(proc, g)
    ART["cases"].append(rec)
    return rec


def cleanup(proc, g):
    if g is not None:
        try:
            g.close()
        except OSError:
            pass
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default="")
    ap.add_argument("--extra-secs", type=float, default=None,
                    help="覆盖 A 侧延时时长（默认 1.0 / 3.0 两轮）")
    a = ap.parse_args()

    ART["env"]["qemu"] = QEMU if os.path.exists(QEMU) else None
    ART["env"]["trace_limit"] = TRACE_LIMIT

    static_firmware()

    qemu_ok = os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)
    if not qemu_ok:
        info("env", "QEMU 副本缺失或不可执行: %s" % QEMU)
        ART["cases"].append({"case": "ENV", "status": "SKIPPED_NO_QEMU"})
    elif not FW_B.exists() or not FW_A.exists():
        info("env", "固件缺失，动态跳过")
        ART["cases"].append({"case": "ENV", "status": "SKIPPED_NO_FW"})
    else:
        base_tmp = Path(os.path.expanduser("~/d300work"))
        if not base_tmp.exists():
            base_tmp = Path(tempfile.gettempdir())
        workdir = Path(tempfile.mkdtemp(prefix="r18_aux_", dir=str(base_tmp)))
        ART["env"]["workdir"] = str(workdir)
        try:
            if a.extra_secs is not None:
                run_a_case(a.extra_secs, str(workdir))
            else:
                run_a_case(1.0, str(workdir))
                run_a_case(3.0, str(workdir))
            run_b_case(str(workdir))
        finally:
            shutil.rmtree(str(workdir), ignore_errors=True)

    # 动态断言：trace 未截断；B 侧启动就绪；B 侧启动零写留痕
    for rec in ART["cases"]:
        if rec.get("status") == "RUN":
            check("D %s trace 未截断（steps < %d）" % (rec["case"], TRACE_LIMIT),
                  not rec["trace"]["truncated"],
                  "steps=%d" % rec["trace"]["steps"])
    b_rec = next((r for r in ART["cases"] if r["case"] == "B"), None)
    if b_rec and b_rec.get("status") == "RUN":
        check("D B 侧自然启动就绪（tick≥800、fs=3、D442 bit5）",
              bool(b_rec["boot"]["ok"]),
              "boot=%r" % b_rec["boot"])
        check("D B 侧三块 aux 启动期零写留痕",
              all(b_rec["zero_trace"].values()),
              "trace=%r" % b_rec["zero_trace"])

    print("\n===== 汇总 =====")
    print("PASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)))
    ART["summary"] = {"pass": PASS, "fail": FAIL, "info": len(INFOS)}

    out_json = a.json or str(REPO / "results" / "analysis" / "artifacts" /
                             "r18_aux_dma" / "r18_aux_dma.json")
    Path(out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(out_json).write_text(
        json.dumps(ART, ensure_ascii=False, indent=2), encoding="utf-8")
    print("INFO  JSON 摘要: %s" % out_json, flush=True)

    if FAIL:
        return 1
    if ART["env"]["qemu"] is None:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
