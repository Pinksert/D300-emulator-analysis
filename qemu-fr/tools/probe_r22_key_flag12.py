#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r22_key_flag12.py — Round 22-B：T7 收帧源头激活链路静态复核 + 动态只读快照。

工作包（R22-B）：
  1. `[0x9F59EE68]` 置位者 + tid8（任务 8，TCB 0x68000270）启动/唤醒链；
  2. `A106B`（0x9F5A106B）==2 的置位路径；
  3. vec 0x37/0x38 ISR（0x172E9E / 0x172F2A）外设身份：0x40070000 段与
     0x65000000 状态块在 QEMU/frbox 模型中的覆盖情况；
  4. 动态复核：1 组自然 idle 基线（只读 GDB 快照 + trace-insn PC 计数）。

口径（与既有 R3/R5/R16 探针一致）：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，大端）；不改模型/C/H、不 rebuild、
    不 git 操作；探针侧不向 RAM/flag 强写（无 gdb M 写）。
  * 静态 ROM 可证 → check；观测/零命中 → info；动态不可用（无可用 QEMU 二进制）
    → 标 PENDING，不计 FAIL。
  * trace 必须确认 steps < limit 未截断后才能写“零命中”结论。

用法：
  D300_QEMU=/path/to/qemu-system-fr python3 probe_r22_key_flag12.py [--keep]
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))
from fr_emu import TABLE  # noqa: E402

import probe_natural_fat32 as pnf  # noqa: E402

FW = REPO / "data" / "B3000112.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r22_key_flag12"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r22_b"))
BASE = 0x40000
TRACE_LIMIT = 15_000_000

# ---- 地址常量（R5/R16 已证口径 + 本轮静态复核） ----
TASK_TABLE = 0x54C00
TASK_STRIDE = 0x1C
TCB_T8 = 0x68000270
T8_ENTRY = 0x170A64
T8_STACK = 0x9F807AA4
EE68 = 0x9F59EE68
EE64 = 0x9F59EE64
A106B = 0x9F5A106B
ANCHOR = 0x9F59EF50
TBR = 0xEFC00

SITES = {
    "setup_func_0x170672": 0x170672,
    "cleanup_func_0x170882": 0x170882,
    "sta_tsk8_0x170866": 0x170866,
    "ter_tsk8_0x1708F6": 0x1708F6,
    "tid8_entry_0x170A64": 0x170A64,
    "frame_loop_A_0x1641B0": 0x1641B0,
    "frame_loop_B_0x17383C": 0x17383C,
    "vec37_isr_0x172E9E": 0x172E9E,
    "vec38_isr_0x172F2A": 0x172F2A,
    "helper_0x4049E": 0x4049E,
    "retrieval_0x196C2A": 0x196C2A,
}

GATES = {
    "EE68": EE68,
    "EE64": EE64,
    "A106B": A106B,
    "anchor_0x9F59EF50": ANCHOR,
}

PASS, FAIL, INFOS, STATIC = [], [], [], []


def check(name, cond, detail=""):
    print("%s  %-70s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def info(name, detail=""):
    print("INFO  %-70s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def static_info(name, detail=""):
    print("STATIC  %-68s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    STATIC.append(name)


# ---- 固件载入 / 解码（紧凑结构：pc / mn / vals，mn intern 复用） ----
def decode(data):
    pcs, mns, vals = [], [], []
    inter = {}
    off = 0
    while off < len(data) - 2:
        r = TABLE.decode(data, off)
        if r is None:
            off += 2
            continue
        mn, _b, v, size, _w = r
        mn = inter.setdefault(mn, mn)
        pcs.append(BASE + off)
        mns.append(mn)
        vals.append(v)
        off += size
    return pcs, mns, vals


def u32(data, va):
    return struct.unpack_from(">I", data, va - BASE)[0]


def recover(pcs, mns, vals, idx, lookback=24):
    regs = {}
    i = idx
    while i >= 0 and idx - i <= lookback:
        v = vals[i]
        mn = mns[i]
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            dst = next(("r%d" % v[k] for k in
                        ("ri", "rj", "rs1", "rs2") if k in v), None)
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if dst and imm is not None:
                regs.setdefault(dst, imm & 0xFFFFFFFF)
        elif mn == "mov":
            dst = "r%d" % v.get("ri", -1)
            src = "r%d" % v.get("rj", -1)
            if src in regs:
                regs.setdefault(dst, regs[src])
        i -= 1
    return regs


def svc_sites(pcs, mns, vals):
    """(pc, svc, r4, r5, r6, r7) for int #0x40 sites."""
    rows = []
    for i, mn in enumerate(mns):
        if mn != "int":
            continue
        regs = recover(pcs, mns, vals, i)
        svc = regs.get("r12")
        if svc is None:
            continue
        rows.append((pcs[i], svc & 0xFF, regs.get("r4"), regs.get("r5"),
                     regs.get("r6"), regs.get("r7")))
    return rows


def _reg(v):
    return v.get("ri", v.get("rj"))


ST = ("stb", "sth", "st")


def classify_base_refs(pcs, mns, vals, target):
    """ldi:32 #target 站点 → (write_sites, read_sites)。

    write: (ldi_pc, store_pc, val)；仅当 store 基址寄存器与 ldi 目标寄存器一致。
    """
    writes, reads = [], []
    for i, mn in enumerate(mns):
        if mn != "ldi:32" or vals[i].get("i32") != target:
            continue
        reg = _reg(vals[i])
        hit = False
        for j in range(i + 1, min(i + 6, len(mns))):
            if mns[j] in ST and vals[j].get("rj") == reg:
                writes.append((pcs[i], pcs[j],
                               "r%d" % vals[j].get("ri", -1)))
                hit = True
                break
        if not hit:
            reads.append(pcs[i])
    return writes, reads


def branch_target(pc, v):
    for k in ("rel9", "rel12"):
        if k in v:
            from fr_emu import sx
            disp = sx(v[k], 8) * 2 if k == "rel9" else sx(v[k], 11) * 2
            return (pc + 2 + disp) & 0xFFFFFFFF
    return None


# ============================ 静态检查 ============================
def static_checks(data, pcs, mns, vals):
    idx = {pc: i for i, pc in enumerate(pcs)}

    # S1. 任务表 k=7：TCB / tid / entry / stack
    b = TASK_TABLE + 7 * TASK_STRIDE
    tcb = u32(data, b)
    meta = u32(data, b + 4)
    entry = u32(data, b + 0x10)
    stk = u32(data, b + 0x14)
    check("S1 任务表 k=7 TCB==0x68000270", tcb == TCB_T8, "tcb=0x%08X" % tcb)
    check("S1 任务表 k=7 tid==8", (meta >> 16) == 8, "meta=0x%08X" % meta)
    check("S1 任务表 k=7 entry==0x170A64", entry == T8_ENTRY,
          "entry=0x%06X" % entry)
    check("S1 任务表 k=7 stack==0x9F807AA4", stk == T8_STACK,
          "stack=0x%08X" % stk)

    # S2. tid8 入口 0x170A64 判 [EE68]==1 选帧循环
    i0 = idx[T8_ENTRY]
    seq = list(range(i0, i0 + 10))
    check("S2 0x170A64 ldi EE68",
          mns[i0] == "ldi:32" and vals[i0].get("i32") == EE68,
          "ins=%s" % vals[i0])
    bne = next((j for j in seq if mns[j].startswith("bne")), None)
    check("S2 EE68!=1 分支目标==0x170A7C",
          bne is not None and branch_target(pcs[bne], vals[bne]) == 0x170A7C,
          "bne=0x%06X" % pcs[bne] if bne else "缺失")
    callA = next((j for j in seq if mns[j].startswith("call")), None)
    check("S2 EE68==1 调用 0x1641B0",
          callA is not None and
          recover(pcs, mns, vals, callA).get("r12") == 0x1641B0,
          "callA=0x%06X" % pcs[callA] if callA else "缺失")
    ldiB = next((j for j in seq if mns[j] == "ldi:32" and
                 vals[j].get("i32") == 0x17383C), None)
    check("S2 备选帧循环 0x17383C 在入口内", ldiB is not None,
          "pc=0x%06X" % pcs[ldiB] if ldiB else "缺失")

    # S3/S4. sta_tsk / wup_tsk / ter_tsk / rsm_tsk 针对 tid 8
    sites = svc_sites(pcs, mns, vals)
    sta8 = [pc for pc, svc, r4, *_ in sites if svc == 0xE9 and r4 == 8]
    wup8 = [pc for pc, svc, r4, *_ in sites if svc == 0xD9 and r4 == 8]
    ter8 = [pc for pc, svc, r4, *_ in sites if svc == 0xE7 and r4 == 8]
    rsm8 = [pc for pc, svc, r4, *_ in sites if svc == 0xDD and r4 == 8]
    check("S3 sta_tsk(8) 唯一站点==0x170866", sta8 == [0x170866],
          "sta8=%s" % [hex(x) for x in sta8])
    check("S3 无 wup_tsk(8) 站点", wup8 == [], "wup8=%s" % [hex(x) for x in wup8])
    check("S4 ter_tsk(8) 站点==0x1708F6", ter8 == [0x1708F6],
          "ter8=%s" % [hex(x) for x in ter8])
    info("tid8 无 rsm_tsk(8) 站点", "rsm8=%s" % [hex(x) for x in rsm8])

    # S5. A106B 直接 stb 写者：仅 0/1/0，ROM 内无值=2 的直接写
    a_writes, a_reads = classify_base_refs(pcs, mns, vals, A106B)
    a_store_pcs = {w[1] for w in a_writes}
    check("S5 A106B 直接 stb 写者==0x170818/0x170838/0x198038",
          a_store_pcs == {0x170818, 0x170838, 0x198038},
          "writes=%s" % [(hex(a), hex(b), c) for a, b, c in a_writes])
    val2 = []
    for i, mn in enumerate(mns):
        if mn != "ldi:32" or vals[i].get("i32") != A106B:
            continue
        reg = _reg(vals[i])
        for j in range(i + 1, min(i + 6, len(mns))):
            if mns[j] == "stb" and vals[j].get("rj") == reg:
                regs = recover(pcs, mns, vals, i)
                if regs.get("r%d" % vals[j].get("ri", -1)) == 2:
                    val2.append(pcs[j])
                break
    check("S5 ROM 内无 A106B=2 的直接 stb 写", val2 == [],
          "val2=%s" % [hex(x) for x in val2])
    info("A106B 读站点数", "n=%d" % len(a_reads))
    static_info("A106B 宽写排查", "0x9F5A1060/64/6C/70 无 ldi:32 基址引用；0x9F5A1068 "
                "仅见读站点，未见覆盖 0x68..0x6B 的 32 位结构拷贝直接写点")

    # S6. vec 0x37/0x38 向量表
    ent37 = u32(data, TBR + (255 - 0x37) * 4)
    ent38 = u32(data, TBR + (255 - 0x38) * 4)
    check("S6 vec 0x37 handler==0x172E9E", ent37 == 0x172E9E, "0x%06X" % ent37)
    check("S6 vec 0x38 handler==0x172F2A", ent38 == 0x172F2A, "0x%06X" % ent38)

    # S7. helper 0x4049E 的 MMIO 写序列（ldi:32 端口 → sth/stb 已知值）
    h = idx[0x4049E]

    def pair(addr, store_mn, imm_val, wide):
        addr_kind = "i32" if wide else "i20"
        for j in range(h, h + 16):
            if mns[j] in ("ldi:32", "ldi:20") and vals[j].get(addr_kind) == addr:
                base = vals[j].get("ri")
                for k in range(j + 1, min(j + 3, len(mns))):
                    if mns[k] == store_mn and vals[k].get("rj") == base:
                        reg = "r%d" % vals[k].get("ri", -1)
                        regs = recover(pcs, mns, vals, k)
                        if regs.get(reg) == imm_val:
                            return True, pcs[k]
        return False, None

    ok1, pc1 = pair(0x40070012, "sth", 0xC0, True)
    ok2, pc2 = pair(0x4007000E, "sth", 0x2083, True)
    ok3, pc3 = pair(0x482, "stb", 0x23, False)
    check("S7 helper 写 0x40070012=0xC0", ok1, "sth @0x%06X" % (pc1 or 0))
    check("S7 helper 写 0x4007000E=0x2083", ok2, "sth @0x%06X" % (pc2 or 0))
    check("S7 helper 写直页 0x482=0x23", ok3, "stb @0x%06X" % (pc3 or 0))

    # S8. QEMU C 模型：0x4007xxxx 仅允许 Round 23-B 的默认关替身（D300_B_DEV700）；
    #     0x6500xxxx 仅允许 Round 27 的默认关观测窗口（D300_B_STAT6500，普通 RAM，
    #     非器件语义/不分流中断）。
    hw_dir = REPO / "qemu-fr" / "hw" / "fr"
    c_text = "".join(
        f.read_text(errors="replace") for f in hw_dir.glob("*.[ch]"))
    files_4007 = sorted(f.name for f in hw_dir.glob("*.[ch]")
                        if "0x4007" in f.read_text(errors="replace"))
    files_6500 = sorted(f.name for f in hw_dir.glob("*.[ch]")
                        if "0x6500" in f.read_text(errors="replace"))
    dev700_gate = ('d300_env_on("D300_B_DEV700")' in c_text and
                   "static void d300_add_dev700" in c_text)
    stat6500_gate = ('d300_env_on("D300_B_STAT6500")' in c_text and
                     'd300-b.stat6500' in c_text)
    no_4007 = "0x4007" not in c_text
    no_6500 = "0x6500" not in c_text
    ok_4007 = (not files_4007) or (files_4007 == ["nikon_d300.c"] and dev700_gate)
    ok_6500 = (not files_6500) or (files_6500 == ["nikon_d300.c"] and stat6500_gate)
    check("S8 QEMU hw/fr 的 0x4007xxxx 仅限 nikon_d300.c 的 D300_B_DEV700 默认关替身",
          ok_4007, "files=%s gate=%s" % (",".join(files_4007), dev700_gate))
    check("S8 QEMU hw/fr 的 0x6500xxxx 仅限 nikon_d300.c 的 D300_B_STAT6500 默认关观测窗口",
          ok_6500, "files=%s gate=%s" % (",".join(files_6500), stat6500_gate))

    # EE68 静态画像
    e_writes, e_reads = classify_base_refs(pcs, mns, vals, EE68)
    info("EE68 立即数基址站点", "write=%d read=%d" % (len(e_writes), len(e_reads)))
    static_info("EE68 直接基址写站点",
                ", ".join("0x%06X→0x%06X(%s)" % w for w in e_writes))
    i6d2 = idx[0x1706D2]
    check("EE68 条件置 1 站点 0x1706D2 stb r8,r4",
          mns[i6d2] == "stb" and vals[i6d2].get("rj") == 8 and
          vals[i6d2].get("ri") == 4)
    i_gate = idx[0x1706BE]
    check("EE68 置位门控 ldi 0x9F595AB0",
          mns[i_gate] == "ldi:32" and vals[i_gate].get("i32") == 0x9F595AB0)
    info("EE68=1 条件", "0x1706C4 btstl #1 [0x9F595AB0]，bne 延迟槽 r4=1；否则 r4=0")
    info("tid8 启动函数 0x170672 内 ref_tsk(tid=8)", "0x170692 int 0xEC，r5=8")
    info("tid8 清理函数 0x170882 内 wai_flg(12,0x1000000,2)", "0x170D8 int 0xD2")

    return {
        "task_table": {"tcb": hex(tcb), "tid": meta >> 16,
                       "entry": hex(entry), "stack": hex(stk)},
        "sta_tsk8": [hex(x) for x in sta8],
        "wup_tsk8": [hex(x) for x in wup8],
        "ter_tsk8": [hex(x) for x in ter8],
        "a106b_writes": [{"ldi": hex(a), "store": hex(b), "val": c}
                         for a, b, c in a_writes],
        "a106b_reads": [hex(x) for x in a_reads],
        "ee68_writes": [{"ldi": hex(a), "store": hex(b), "val": c}
                        for a, b, c in e_writes],
        "ee68_read_count": len(e_reads),
        "ee68_conditional_writer": {"pc": "0x1706D2", "gate": "0x9F595AB0 bit1",
                                   "val": "r4", "note": "bne 延迟槽 r4=1，否则 r4=0"},
        "vec37": hex(ent37), "vec38": hex(ent38),
        "model_has_4007": not no_4007, "model_has_6500": not no_6500,
    }


# ============================ 动态（只读快照） ============================
def find_qemu():
    cands = [os.environ.get("D300_QEMU"), os.environ.get("QEMU"),
             "/home/poohfch/qemu/build-fr/qemu-system-fr",
             "/home/user/qemu-system-fr-r4"]
    for c in cands:
        if c and Path(c).is_file():
            try:
                r = subprocess.run([c, "-version"], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=5)
                if r.returncode == 0:
                    return Path(c)
            except OSError as e:
                info("QEMU 二进制不可执行", "%s: %s" % (c, e))
                continue
    return None


def run_idle(qemu, work):
    rd = work / "idle"
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    trace = rd / "trace.tr"
    watch = rd / "watch.log"
    pnf.build_fat32_image(str(img), pnf.GEOM4)

    watch_addrs = ",".join("0x%X" % a for a in (EE68, A106B, EE64, ANCHOR))
    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C",
        D300_KEY="1", D300_KEY_LOG="1",
        D300_WATCH=watch_addrs, D300_WATCH_LEN="1", D300_WATCH_LOG=str(watch))
    port = pnf.free_port()
    args = [str(qemu), "-M", "d300-b", "-bios", str(FW), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf),
            "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]
    p = g = None
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        g.cont()
        time.sleep(6.0)
        g.interrupt()

        vals = {"bytes": {}, "tcbs": {}, "hits": {}, "trace_steps": 0,
                "truncated": None}
        for name, a in GATES.items():
            vals["bytes"][name] = g.read(a, 1)[0]
        blob = g.read(TCB_T8, 0x20)
        vals["tcbs"]["T8"] = {
            "backptr": struct.unpack_from(">I", blob, 0)[0],
            "state": struct.unpack_from(">I", blob, 8)[0],
            "wfmode": struct.unpack_from(">H", blob, 0x0E)[0],
            "waiptn": struct.unpack_from(">I", blob, 0x14)[0],
        }
        wanted = {v: k for k, v in SITES.items()}
        counts = {k: 0 for k in SITES}
        if trace.exists():
            with open(trace, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    parts = ln.split()
                    if len(parts) < 2:
                        continue
                    try:
                        pc = int(parts[1], 16)
                    except ValueError:
                        continue
                    vals["trace_steps"] += 1
                    if pc in wanted:
                        counts[wanted[pc]] += 1
        vals["hits"] = counts
        vals["truncated"] = vals["trace_steps"] >= TRACE_LIMIT
        if watch.exists():
            vals["watch"] = watch.read_text(encoding="utf-8", errors="replace")
        else:
            vals["watch"] = ""
        return vals
    finally:
        if g:
            g.close()
        if p:
            p.terminate()
            try:
                p.wait(timeout=5)
            except OSError:
                p.kill()
            if p.poll() is None:
                p.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    if not FW.is_file():
        print("环境错误：固件不存在: %s" % FW, flush=True)
        return 2

    data = FW.read_bytes()
    pcs, mns, vals = decode(data)
    static_result = static_checks(data, pcs, mns, vals)

    dynamic = {"status": "PENDING", "reason": ""}
    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r22_b_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))
        vals = run_idle(qemu, work)
        dynamic["status"] = "RUN"
        dynamic["truncated"] = vals["truncated"]
        dynamic["trace_steps"] = vals["trace_steps"]
        for name, b in vals["bytes"].items():
            info("idle 快照 %s" % name, "u8=0x%02X" % b)
        t8 = vals["tcbs"]["T8"]
        info("idle T8 TCB", "state=0x%08X wfmode=0x%04X waiptn=0x%08X" %
             (t8["state"], t8["wfmode"], t8["waiptn"]))
        check("动态 trace 未截断", vals["truncated"] is False,
              "steps=%d limit=%d" % (vals["trace_steps"], TRACE_LIMIT))
        for k, n in vals["hits"].items():
            info("idle PC 命中 %s" % k, "n=%d" % n)
        dynamic["samples"] = vals

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R22-B",
        "date": "2026-12-24",
        "scope": "T7 收帧源头：tid8 激活链 / EE68 置位者 / A106B=2 路径 / vec37-38 外设身份",
        "model_changed": False,
        "static": static_result,
        "dynamic": dynamic,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFOS), "STATIC": len(STATIC)},
    }
    (ART / "r22_key_flag12.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
