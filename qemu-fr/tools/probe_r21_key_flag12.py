#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r21_key_flag12.py —— R21-C：T7 命令帧收帧触发源（vec 0x37/0x38、
信号量 0x9F59EFB0、0x65000000 状态块、A106B=2 置位者、0x1641C4 服务任务入口）

静态解码 + 自然启动基线只读快照对照。不修改 qemu-fr/hw 下任何 C/H，不 rebuild，
不挂内核 RAM 字节 watch（R18 教训），gdbstub 全程只读。

自然基线环境（沿用 R20）：
  D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1
  D300_DUAL60_STATUS=0x8C D300_KEY=1；-global fr-cpu.tick-every=10000。

窗口：跑到 RUN_STEP_TARGET 步或 RUN_WALL_SEC 墙钟先到；trace-insn 上限
TRACE_LIMIT，写结论前校验 steps < limit（未截断）。

口径：静态推断与实测分开；0 命中只记“本窗口/本入口未观察到”，不声称任务已唤醒。
退出码：0=PASS 无 FAIL；1=有 FAIL；2=环境/用法错误。

用法：
  QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_r21_key_flag12.py [--keep]
"""
import argparse
import collections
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

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FW = REPO / "data" / "B3000112.bin"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import probe_natural_fat32 as pnf  # noqa: E402

QEMU_SRC = os.environ.get("QEMU", "/home/poohfch/qemu/build-fr/qemu-system-fr")
WORK_ROOT = Path(os.environ.get("R21_WORK", "/home/poohfch/d300work/r21_c"))
ART = REPO / "results" / "analysis" / "artifacts" / "r21_key_flag12"

TRACE_LIMIT = 40_000_000
RUN_STEP_TARGET = 30_000_000
RUN_WALL_SEC = 25.0
PRE = 1.2

# ---- 地址（R20 已证 + R21 静态解码） ----
GP = 0x9F59EE68                # GP 记录块基址
GP_GATE0 = GP + 0x00           # tid8 入口判断 [GP+0]
GP_FRAME = GP + 0x5C           # 帧头块
GP_CMD = GP + 0x62             # u16 命令码
GP_D64 = GP + 0x64
GP_PTR9C = GP + 0x9C
GP_CHK_A4 = GP + 0xA4

A106B = 0x9F5A106B            # handler gate 字节（期望 2）
SEM_BASE = 0x9F59EF50          # 收帧信号量/队列块
SEM_20 = SEM_BASE + 0x20       # 0x9F59EF70
SEM_40 = SEM_BASE + 0x40       # 0x9F59EFB0（0x170DB0 等待对象）
STATE_BLOCK = 0x65000000       # 固件自维护状态块（QEMU 未映射）
STATE_OFFS = (0x00, 0x114, 0x184, 0x18C, 0x1C0)

TASK_TABLE = 0x54C00
TASK_ROWS = 28
# k=7：tid 8，TCB 0x68000270，入口 0x170A64（GP 服务任务候选）
TID8_ROW = 7
TID8_TCB = 0x68000270
TID8_ENTRY = 0x170A64
SERVICE_FUNC = 0x1641B0        # GP 循环函数头（0x1641C4 为循环顶）
SERVICE_LOOP = 0x1641C4
SERVICE_ALT = 0x17383C         # tid8 入口的另一分支
SERVICE_REF = 0x170A72         # 0x1641B0 唯一 ldi:32 引用点
ALT_REF = 0x170A7C

ISR_VEC37 = 0x172E9E
ISR_VEC38 = 0x172F2A
HANDLER_100C = 0x167EC0
SETFLG_12_30 = 0x1680A6
LOOKUP_196C2A = 0x196C2A
LOOKUP_TABLE = 0x9F5B62F8

# trace-insn 站点表（label -> PC）
TRACE_PCS = {
    "tid8_entry_0x170A64": TID8_ENTRY,
    "service_func_0x1641B0": SERVICE_FUNC,
    "service_loop_0x1641C4": SERVICE_LOOP,
    "alt_path_0x17383C": SERVICE_ALT,
    "isr_vec37_0x172E9E": ISR_VEC37,
    "isr_vec38_0x172F2A": ISR_VEC38,
    "handler_0x167EC0": HANDLER_100C,
    "setflg_0x1680A6": SETFLG_12_30,
}

PASS, FAIL, INFOS, STATIC = [], [], [], []


def check(name, cond, detail=""):
    print("%s  %-74s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def info(name, detail=""):
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def static_info(name, detail=""):
    print("STATIC  %-70s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    STATIC.append(name)


# ================= ROM 静态解码 =================
sys.path.insert(0, str(REPO / "emu"))
from fr_emu import TABLE  # noqa: E402

BASE = 0x40000
data = FW.read_bytes()
BREAK_MN = ("call", "call:d", "bra", "bra:d", "jmp", "jmp:d", "int",
            "reti", "ret", "ret:d", "beq", "bne", "bpl", "bmi", "bvc", "bcs",
            "beq:d", "bne:d")


def _insns(buf):
    out, off = [], 0
    while off < len(buf) - 2:
        ins = TABLE.decode(buf, off)
        if ins is None:
            out.append({"pc": BASE + off, "mn": "??", "vals": {}, "size": 2})
            off += 2
            continue
        mn, _b, vals, size, _w = ins
        out.append({"pc": BASE + off, "mn": mn, "vals": dict(vals), "size": size})
        off += size
    return out


def _recover(ins, idx, lookback=18):
    regs = {}
    i = idx - 1
    while i >= 0 and idx - i <= lookback:
        v = ins[i]["vals"]
        mn = ins[i]["mn"]
        if mn in BREAK_MN:
            break
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            dst = next(("r%d" % v[k] for k in ("ri", "rj", "rs1", "rs2")
                        if k in v), None)
            if dst and v.get("i8", v.get("i20", v.get("i32"))) is not None:
                regs.setdefault(dst, v.get("i8", v.get("i20", v.get("i32")))
                                & 0xFFFFFFFF)
        elif mn == "mov" and v.get("rj") is not None and v.get("ri") is not None:
            dst, src = "r%d" % v["ri"], "r%d" % v["rj"]
            if src in regs:
                regs.setdefault(dst, regs[src])
        i -= 1
    return regs


def _ldi32_refs(ins, target):
    out = []
    for i, x in enumerate(ins):
        if x["mn"] != "ldi:32" or x["vals"].get("i32") != target:
            continue
        nxt = ins[i + 1]["mn"] if i + 1 < len(ins) else None
        role = "read" if nxt and nxt.startswith("ld") else (
            "write" if nxt and nxt.startswith("st") else "other")
        out.append({"pc": x["pc"], "next": nxt, "role": role})
    return out


def _task_table():
    rows = []
    for k in range(TASK_ROWS):
        a = TASK_TABLE + k * 0x1C
        tcb, ids, _f08, _f0C, entry, stack, _f18 = struct.unpack_from(
            ">IIIIIII", data, a - BASE)
        rows.append({"k": k, "tcb": tcb, "tid": ids >> 16, "index": ids & 0xFF,
                     "entry": entry, "stack": stack})
    return rows


def static_checks():
    ins = _insns(data)
    tbr = 0xEFC00
    vec = {}
    for v in range(0x10, 0x40):
        ea = tbr + (255 - v) * 4
        vec[v] = int.from_bytes(data[ea - BASE:ea - BASE + 4], "big")

    # S1 vec 0x37/0x38 ISR 入口
    check("STATIC vec 0x37 -> 0x172E9E / vec 0x38 -> 0x172F2A",
          vec.get(0x37) == ISR_VEC37 and vec.get(0x38) == ISR_VEC38,
          "0x37=0x%06X 0x38=0x%06X" % (vec.get(0x37, 0), vec.get(0x38, 0)))

    # S2 GP 服务函数 0x1641B0 的引用归属
    refs_b = _ldi32_refs(ins, SERVICE_FUNC)
    refs_alt = _ldi32_refs(ins, SERVICE_ALT)
    check("STATIC 0x1641B0 唯一 ldi:32 引用=0x170A72（tid8 入口内 call）",
          [r["pc"] for r in refs_b] == [SERVICE_REF] and refs_b[0]["next"] == "call",
          "refs=%s" % [(hex(r["pc"]), r["next"]) for r in refs_b])
    check("STATIC 0x17383C 备选分支引用=0x170A7C（同一 tid8 入口）",
          [r["pc"] for r in refs_alt] == [ALT_REF],
          "refs=%s" % [(hex(r["pc"]), r["next"]) for r in refs_alt])

    # S3 任务表：tid8 行；任何行入口都不等于服务函数/循环顶
    rows = _task_table()
    row = rows[TID8_ROW]
    check("STATIC 任务表 k=7 入口=0x170A64 / tid=8 / TCB=0x68000270",
          row["entry"] == TID8_ENTRY and row["tid"] == 8 and row["tcb"] == TID8_TCB,
          "entry=0x%06X tid=%d tcb=0x%08X" % (row["entry"], row["tid"], row["tcb"]))
    entries = {r["entry"] for r in rows}
    no_direct = SERVICE_FUNC not in entries and SERVICE_LOOP not in entries
    check("STATIC 任务表 28 项无入口直接指向 0x1641B0/0x1641C4",
          no_direct, "entries=%s" % sorted(hex(e) for e in entries
                                         if e in (SERVICE_FUNC, SERVICE_LOOP)))

    # S4 A106B 立即数写者：仅 0/1，无写 2 的站点
    a106b_writes = []
    for i, x in enumerate(ins):
        if x["mn"] != "ldi:32" or x["vals"].get("i32") != A106B:
            continue
        reg = x["vals"].get("ri")
        for j in range(i + 1, min(i + 3, len(ins))):
            y = ins[j]
            if y["mn"] == "stb" and y["vals"].get("rj") == reg:
                regs = _recover(ins, i)
                r0 = regs.get("r0")
                if r0 is None:  # 值在 ldi:32 之后、stb 之前的 ldi:8
                    for k in range(i + 1, j):
                        z = ins[k]
                        if z["mn"] == "ldi:8" and z["vals"].get("ri") == 0:
                            r0 = z["vals"].get("i8")
                            break
                a106b_writes.append({"pc": y["pc"], "val": r0})
                break
    vals = {w["val"] for w in a106b_writes if w["val"] is not None}
    check("STATIC A106B 直接 stb 写者值仅 0/1（无立即数写 2 的站点）",
          vals <= {0, 1}, "writes=%s vals=%s" % (
              [(hex(w["pc"]), w["val"]) for w in a106b_writes], sorted(vals)))
    static_info("A106B 直接写者清单",
                " ".join("0x%06X->%s" % (w["pc"], w["val"]) for w in a106b_writes))

    # S5 A106B 邻域宽存储（word/halfword）普查：无命中 0x6B 字节的宽写。
    # 仅认带基址寄存器 + r13 偏移的真内存存储；排除 dr1/寄存器保存、栈相对 st。
    MEM_ST = ("st", "stb", "sth")
    wider = []
    for i, x in enumerate(ins):
        if x["mn"] != "ldi:32":
            continue
        v = x["vals"].get("i32")
        if v is None or not (0x9F5A1060 <= v <= 0x9F5A1070):
            continue
        reg = x["vals"].get("ri")
        for j in range(i + 1, min(i + 10, len(ins))):
            y = ins[j]
            if y["mn"] in MEM_ST and y["vals"].get("rj") == reg and \
                    y["vals"].get("r13") is not None:
                offv = y["vals"].get("r13")
                wider.append({"base": v, "mn": y["mn"], "off": offv,
                              "pc": y["pc"]})
                break
    hit_wide = [w for w in wider if
                (w["mn"] == "st" and 0x9F5A1068 <= w["base"] <= 0x9F5A106B) or
                (w["mn"] == "sth" and 0x9F5A106A <= w["base"] <= 0x9F5A106B)]
    check("STATIC A106B 邻域无 word/halfword 宽写覆盖 0x6B 字节",
          len(hit_wide) == 0, "wide=%s" % [hex(w["pc"]) for w in hit_wide])
    static_info("A106B 邻域存储普查", "count=%s details=%s" % (
        len(wider), [hex(w["pc"]) for w in wider]))

    # S6 0x65000000 状态块 ldi:32 普查
    st_refs = []
    for i, x in enumerate(ins):
        if x["mn"] != "ldi:32":
            continue
        v = x["vals"].get("i32")
        if v is None or not (0x65000000 <= v < 0x65000200):
            continue
        nxt = ins[i + 1]["mn"] if i + 1 < len(ins) else None
        role = "read" if nxt and nxt.startswith("ld") else (
            "write" if nxt and nxt.startswith("st") else "other")
        st_refs.append({"pc": x["pc"], "addr": v, "role": role})
    n_store = sum(1 for r in st_refs if r["role"] == "write")
    static_info("0x65000000 状态块 ldi:32 普查",
                "total=%d read=%d store=%d other=%d" % (
                    len(st_refs),
                    sum(1 for r in st_refs if r["role"] == "read"),
                    n_store, sum(1 for r in st_refs if r["role"] == "other")))
    check("STATIC 0x65000000 块无立即数直写（写均为寄存器基址相对，V62 口径）",
          n_store == 0, "store_refs=%s" % [hex(r["pc"]) for r in st_refs
                                          if r["role"] == "write"])

    # S7 handler 0x167EC0 门控结构静态确认
    # 0x16808E cmp #2 r4；0x168092 ldi A106B；0x16809A cmp #2 r0；0x1680A6 set_flg
    def _mn_at(pc):
        i = next((x for x in ins if x["pc"] == pc), None)
        return i["mn"] if i else "??"
    gate_ok = (_mn_at(0x16808E) == "cmp" and _mn_at(0x168090) in ("bne", "bne:d") and
               _mn_at(0x168092) == "ldi:32" and _mn_at(0x16809A) == "cmp" and
               _mn_at(0x16809C) in ("bne", "bne:d") and _mn_at(0x1680A6) == "int")
    check("STATIC handler 0x167EC0：r4==2(0x16808E) 与 A106B==2(0x16809A) 双门控后 set_flg(0x1680A6)",
          gate_ok, "mn@0x16808E=%s @0x168090=%s @0x168092=%s @0x16809A=%s @0x16809C=%s @0x1680A6=%s" % (
              _mn_at(0x16808E), _mn_at(0x168090), _mn_at(0x168092),
              _mn_at(0x16809A), _mn_at(0x16809C), _mn_at(0x1680A6)))
    static_info("handler r4 来源", "r4 与 0x196C2A 检索（表 0x9F5B62F8，+4 步长，上界 0x18=6 槽）相关；r4==2 门控参数语义本轮未完全反推")

    # S8 既有模型 C 源码：无 fr_request_irq 字面量 0x37/0x38
    model_raisers = []
    hwdir = REPO / "qemu-fr" / "hw" / "fr"
    for f in hwdir.glob("*.c"):
        txt = f.read_text(errors="replace")
        for ln in txt.splitlines():
            if "fr_request_irq" in ln and re.search(r"0x3[78]\b", ln):
                model_raisers.append({"file": f.name, "line": ln.strip()})
    check("STATIC 模型 C 源码无 vec 0x37/0x38 字面量 raise",
          len(model_raisers) == 0, "raisers=%s" % model_raisers)

    return {
        "vectors": {"0x37": "0x%06X" % vec[0x37], "0x38": "0x%06X" % vec[0x38]},
        "service_refs": {"0x1641B0": [hex(r["pc"]) for r in refs_b],
                         "0x17383C": [hex(r["pc"]) for r in refs_alt]},
        "task_table": [{"k": r["k"], "tcb": "0x%08X" % r["tcb"],
                        "tid": r["tid"], "entry": "0x%06X" % r["entry"],
                        "stack": "0x%08X" % r["stack"]} for r in rows],
        "tid8_row": {"k": row["k"], "tcb": "0x%08X" % row["tcb"],
                     "tid": row["tid"], "entry": "0x%06X" % row["entry"],
                     "stack": "0x%08X" % row["stack"]},
        "a106b_writes": [{"pc": "0x%06X" % w["pc"], "val": w["val"]}
                         for w in a106b_writes],
        "state_block": {"total": len(st_refs), "store": n_store,
                        "refs": [{"pc": "0x%06X" % r["pc"],
                                  "addr": "0x%08X" % r["addr"], "role": r["role"]}
                                 for r in st_refs]},
        "handler_gate": {"cmp_r4_2": 0x16808E, "cmp_a106b_2": 0x16809A,
                          "setflg": 0x1680A6, "lookup": LOOKUP_196C2A,
                          "table": "0x%08X" % LOOKUP_TABLE},
        "model_raisers_vec37_38": model_raisers,
    }


# ================= 动态运行 =================
class Hmp:
    def __init__(self, path):
        self.path = path

    def cmd(self, text, wait=0.15):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(self.path)
        time.sleep(0.05)
        try:
            s.recv(65536)
        except socket.timeout:
            pass
        s.sendall((text + "\n").encode())
        time.sleep(wait)
        out = b""
        s.settimeout(0.3)
        while True:
            try:
                d = s.recv(65536)
                if not d:
                    break
                out += d
            except socket.timeout:
                break
        s.close()
        return out.decode(errors="replace")

    def pc(self):
        m = re.search(r"PC=([0-9a-fA-F]+)", self.cmd("info registers"))
        return int(m.group(1), 16) if m else None


def _trace_steps(path):
    if not path.exists():
        return 0
    n = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for _ in f:
            n += 1
    return n


def run_case(qemu, work, tag):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    logf = rd / "qemu.log"
    watch = rd / "watch.log"
    trace = rd / "trace.tr"
    mon = rd / "mon.sock"

    env = pnf.base_env(
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C", D300_KEY="1",
        # 内核 RAM（0x68000xxx）不挂 watch（R18）；只 watch SDRAM 门控/信号量。
        D300_WATCH=",".join("0x%X" % a for a in (
            A106B, GP_CMD, GP_PTR9C, SEM_40, SEM_20)),
        D300_WATCH_LEN="1",
        D300_WATCH_LOG=str(watch),
    )

    port = pnf.free_port()
    args = [str(qemu), "-M", "d300-b", "-bios", str(FW), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-monitor", "unix:%s,server=on,wait=off" % str(mon),
            "-display", "none", "-serial", "none",
            "-D", str(logf), "-d", "unimp,guest_errors",
            "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]

    p = g = None
    vals = {"tag": tag}
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        g.cont()
    except OSError as e:
        if p:
            p.terminate()
        raise AssertionError("QEMU/gdbstub 启动失败: %s" % e)

    try:
        deadline = time.time() + RUN_WALL_SEC
        time.sleep(PRE)
        g.interrupt()
        vals["flag12_bitmap"] = struct.unpack(
            ">I", g.read(0x68000970, 4))[0]
        g.cont()
        while time.time() < deadline:
            time.sleep(0.2)
            if _trace_steps(trace) >= RUN_STEP_TARGET:
                break
        g.interrupt()
        time.sleep(0.15)

        # 末态只读快照
        vals["a106b"] = g.read(A106B, 1)[0]
        vals["gp"] = {
            "gate0": struct.unpack(">I", g.read(GP_GATE0, 4))[0],
            "frame_blob": g.read(GP_FRAME, 0x14).hex(),
            "cmd_u16": struct.unpack(">H", g.read(GP_CMD, 2))[0],
            "d64": struct.unpack(">I", g.read(GP_D64, 4))[0],
            "ptr_9C": struct.unpack(">I", g.read(GP_PTR9C, 4))[0],
            "chk_A4": struct.unpack(">I", g.read(GP_CHK_A4, 4))[0],
        }
        vals["sem"] = {
            "0x9F59EF70": struct.unpack(">I", g.read(SEM_20, 4))[0],
            "0x9F59EFB0": struct.unpack(">I", g.read(SEM_40, 4))[0],
        }
        vals["state"] = {}
        for off in STATE_OFFS:
            vals["state"]["0x%08X" % (STATE_BLOCK + off)] = struct.unpack(
                ">I", g.read(STATE_BLOCK + off, 4))[0]
        blob = g.read(TID8_TCB, 0x20)
        vals["tid8_tcb"] = {
            "raw": blob.hex(),
            "backptr": struct.unpack_from(">I", blob, 0)[0],
            "state": struct.unpack_from(">I", blob, 8)[0],
            "wfmode": struct.unpack_from(">H", blob, 0x0E)[0],
            "waiptn": struct.unpack_from(">I", blob, 0x14)[0],
        }
        # 任务表 k=7 行快照（ROM/镜像只读区）
        row_blob = g.read(TASK_TABLE + TID8_ROW * 0x1C, 0x1C)
        vals["tid8_row"] = row_blob.hex()

        try:
            vals["final_pc"] = ("0x%06X" % Hmp(str(mon)).pc()) if mon.exists() else None
        except OSError:
            vals["final_pc"] = None

        txt = Path(logf).read_text(encoding="utf-8", errors="replace") if logf.exists() else ""
        accepts = collections.Counter()
        for ln in txt.splitlines():
            am = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+)", ln)
            if am:
                accepts[am.group(1).upper()] += 1
        vals["accepts"] = dict(accepts)
        vals["watch_txt"] = Path(watch).read_text(
            encoding="utf-8", errors="replace") if watch.exists() else ""

        wanted = {v: k for k, v in TRACE_PCS.items()}
        counts = {k: 0 for k in TRACE_PCS}
        first = {}
        total = 0
        if trace.exists():
            with open(trace, encoding="utf-8", errors="replace") as f:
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
                    lbl = wanted.get(pc)
                    if lbl is not None:
                        counts[lbl] += 1
                        if lbl not in first:
                            first[lbl] = step
        vals["trace"] = {"steps": total, "truncated": total >= TRACE_LIMIT,
                         "counts": counts, "first": first}
        return vals
    finally:
        if g:
            try:
                g.close()
            except OSError:
                pass
        if p:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
            if p.poll() is None:
                p.kill()


WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=\d+ old=([0-9a-f]+) "
    r"new=([0-9a-f]+)")
PC_RE = re.compile(r"pc=0x([0-9A-Fa-f]+)")


def parse_watch(txt):
    by = {}
    for line in txt.splitlines():
        if not line.startswith("W"):
            continue
        m = WATCH_RE.match(line)
        if not m:
            continue
        step, addr, old, new = m.groups()
        pm = PC_RE.search(line)
        pc = int(pm.group(1), 16) if pm else 0
        by.setdefault(int(addr, 16), []).append((int(step), pc, old, new))
    return by


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留临时目录")
    a = ap.parse_args()

    if not FW.is_file():
        print("环境错误：固件不存在: %s" % FW, flush=True)
        return 2
    if not Path(QEMU_SRC).is_file():
        print("环境错误：QEMU 不存在: %s" % QEMU_SRC, flush=True)
        return 2

    static = static_checks()

    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    qemu = WORK_ROOT / "qemu-system-fr.natural"
    if not qemu.is_file():
        shutil.copy2(QEMU_SRC, qemu)
        qemu.chmod(0o755)

    work = Path(tempfile.mkdtemp(prefix="r21_c_", dir=str(WORK_ROOT)))
    vals = run_case(qemu, work, "idle")

    # ---- 动态可失败断言 ----
    check("idle trace 未截断（steps < %d）" % TRACE_LIMIT,
          not vals["trace"]["truncated"],
          "steps=%d limit=%d" % (vals["trace"]["steps"], TRACE_LIMIT))
    check("idle vec 0x37/0x38 受理均为 0（自然基线无外设触发）",
          vals["accepts"].get("37", 0) == 0 and vals["accepts"].get("38", 0) == 0,
          "accepts=%s" % vals["accepts"])
    check("idle A106B 末态=0x00（期望 2 未出现）", vals["a106b"] == 0,
          "a106b=0x%02X" % vals["a106b"])
    check("idle GP 命令码 u16==0（自然基线无投递）",
          vals["gp"]["cmd_u16"] == 0, "cmd=0x%04X" % vals["gp"]["cmd_u16"])

    # 服务/ISR 站点命中为 INFO 口径（本窗口未观察到 ≠ 路径不可达）
    for k, c in vals["trace"]["counts"].items():
        info("idle trace %s" % k, "命中=%d 首达=%s" % (c, vals["trace"]["first"].get(k)))

    print("\n=== 末态快照（idle）===")
    info("idle GP 记录块",
         "gate0=0x%08X blob=%s cmd=0x%04X d64=0x%08X ptr9C=0x%08X chkA4=0x%08X" % (
             vals["gp"]["gate0"], vals["gp"]["frame_blob"], vals["gp"]["cmd_u16"],
             vals["gp"]["d64"], vals["gp"]["ptr_9C"], vals["gp"]["chk_A4"]))
    info("idle 信号量块", " ".join("%s=0x%08X" % (k, v) for k, v in vals["sem"].items()))
    info("idle 状态块", " ".join("%s=0x%08X" % (k, v) for k, v in vals["state"].items()))
    info("idle TCB tid8",
         "state=0x%08X wfmode=0x%04X waiptn=0x%08X backptr=0x%08X" % (
             vals["tid8_tcb"]["state"], vals["tid8_tcb"]["wfmode"],
             vals["tid8_tcb"]["waiptn"], vals["tid8_tcb"]["backptr"]))
    info("idle 受理向量", "accepts=%s" % vals["accepts"])
    info("idle ready/cur/finalPC",
         "finalPC=%s" % vals["final_pc"])

    by = parse_watch(vals["watch_txt"])
    if not by:
        info("idle watch 无写", "0 条")
    for addr, wrs in sorted(by.items()):
        for step, pc, old, new in wrs:
            info("idle watch 0x%06X" % addr,
                 "step=%d pc=0x%06X old=%s new=%s" % (step, pc, old, new))

    out = {
        "round": "R21-C",
        "date": "2026-12-24",
        "scene": "自然启动基线只读快照；vec 0x37/0x38、信号量/状态块、A106B 置位者、GP 服务任务入口",
        "scope": "T7 命令帧收帧触发源静态解码 + 自然基线对照；不改模型",
        "params": {
            "trace_limit": TRACE_LIMIT, "run_step_target": RUN_STEP_TARGET,
            "run_wall_sec": RUN_WALL_SEC, "pre_sec": PRE,
            "machine": "d300-b", "firmware": "data/B3000112.bin",
            "qemu_src": QEMU_SRC,
        },
        "static": static,
        "cases": {"idle": vals},
        "pass": len(PASS), "fail": FAIL, "infos": len(INFOS),
    }
    ART.mkdir(parents=True, exist_ok=True)
    outp = ART / "r21_key_flag12.json"
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    print("\nINFO  JSON 摘要: %s" % outp, flush=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)), flush=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
