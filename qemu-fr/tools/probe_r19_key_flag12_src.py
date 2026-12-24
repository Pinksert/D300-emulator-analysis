#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r19_key_flag12_src.py — R19-B：T7 flag12 等待掩码上游置位来源 + GP 记录块/队列投递者静态归属与动态复查。

背景（KNOWN_ISSUES §1.2；R18-C、R5、cmd_0100c）：
  * T7（tid 7，入口 0x175192）阻塞在 0x175270 twai_flg(12, 0xA2A05E1C, OR=2)；
    flag12 对象 0x68000968、位图 0x68000970。bit5(0x20) 唯一立即数写者
    0x1680A6 set_flg(12,0x30)，位于命令 0x100C 处理器 0x167EC0。
  * GP 记录块 0x9F59EE68：命令码 u16 @+0x62(0x9F59EECA)、指针 u32 @+0x9C
    (0x9F59EF04)、校验 u32 @+0xA4(0x9F59EF0C)；队列锚点 0x9F58D088 / 0x9F58D078。
  * 本探针：① 全表静态扫描 flag 系统调用站点（set/clr/wai/pol/twai/ref），
    筛 flag12 且位模式与 0xA2A05E1C 有交集者，归属函数/调用者/是否落在 ISR 体；
    ② 静态复核 GP+0x62/+0x64/+0x9C/+0xA4 与 D078/D088 的直接地址引用读/写归属；
    ③ 自然启动环境长窗口 idle / 按 OK 两轮动态 trace 命中统计与只读快照。

场景口径（沿用 R18 推荐自然启动组合）：
  D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1
  D300_DUAL60_STATUS=0x8C D300_KEY=1；-global fr-cpu.tick-every=10000；
  不使用 D300_CF / D300_TIMER_TICK / D300_TIMER_MS / D300_TIMER_VEC。
  两轮：idle（keys=0x00）/ press（OK 线 keys=0x02，gdbstub M 写 KEY_MASK
  0x70000020）；gdbstub 全程只读观测，除 KEY_MASK 外不写 RAM/flag/TCB。
  窗口：跑到 30,000,000 步或 25s 墙钟先到为止；trace-insn 上限 40,000,000，
  校验 steps < limit 未截断。

口径：静态推断与实测分开；0 命中只记 INFO，不声称任务已唤醒。
退出码：0=PASS 无 FAIL；1=有 FAIL；2=环境/用法错误。

用法：
  QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_r19_key_flag12_src.py [--keep]
"""
import argparse
import bisect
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
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FW = REPO / "data" / "B3000112.bin"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import probe_natural_fat32 as pnf  # noqa: E402

QEMU_SRC = os.environ.get("QEMU", "/home/poohfch/qemu/build-fr/qemu-system-fr")
WORK_ROOT = Path(os.environ.get("R19_WORK", "/home/poohfch/d300work/r19_b"))
ART = REPO / "results" / "analysis" / "artifacts" / "r19_key_flag12_src"

TRACE_LIMIT = 40_000_000
RUN_STEP_TARGET = 30_000_000
RUN_WALL_SEC = 25.0
PRE = 1.2

# ---- 地址（R3/R4/R5/R18 实测口径） ----
CTL = 0x70000020
FLAG12_OBJ = 0x68000968
FLAG12_BITMAP = 0x68000970
READY = 0x68000004
CUR_TCB = 0x68000000
GP = 0x9F59EE68
GP_CMD = GP + 0x62            # 0x9F59EECA u16 命令码
GP_D64 = GP + 0x64            # 0x9F59EECC u32 分发锁存
GP_PTR9C = GP + 0x9C          # 0x9F59EF04 u32 非 0 才 call handler
GP_CHK_A4 = GP + 0xA4         # 0x9F59EF0C u32 一致性校验
QUEUE_A = 0x9F58D088
QUEUE_B = 0x9F58D078

TCBS = {"T5": 0x680001EC, "T7": 0x68000244,
        "T19": 0x68000454, "T22": 0x680004D8}

# 门控/状态字节（末态采样 + watch）
GATES = {
    "D09B": 0x9F58D09B, "A0284": 0x9F5A0284, "D08F": 0x9F58D08F,
    "A106B": 0x9F5A106B, "S05E": 0x9F59705E, "S05A": 0x9F59705A,
    "D451": 0x9F58D451, "D452": 0x9F58D452, "D453": 0x9F58D453,
    "D078": 0x9F58D078, "D098": 0x9F58D098,
}

# trace-insn 站点表（label -> PC）
TRACE_PCS = {
    # 任务入口
    "T5_entry_0x12DFAE": 0x12DFAE,
    "T7_entry_0x175192": 0x175192,
    "T19_entry_0x1963EC": 0x1963EC,
    "T22_entry_0x242DA0": 0x242DA0,
    # T7 链（R18）
    "twai12_block_0x175270": 0x175270,
    "pol12_bit5_0x1756FE": 0x1756FE,
    "ind_call_0x175714": 0x175714,
    "func_0x1961E0": 0x1961E0,
    "borh_A0284_0x1961E8": 0x1961E8,
    "starter_0x19636A": 0x19636A,
    "sta_tsk19_0x1963AE": 0x1963AE,
    "func2_0x196222": 0x196222,
    # T22 闸门 / launcher（R18 8 调用者）
    "gate_T22_0x137EB0": 0x137EB0,
    "caller_0x137EC4": 0x137EC4,
    "caller_0x138096": 0x138096,
    "caller_0x138114": 0x138114,
    "caller_0x13816A": 0x13816A,
    "caller_0x13818E": 0x13818E,
    "caller_0x1381BE": 0x1381BE,
    "caller_0x13826A": 0x13826A,
    "caller_0x19620E": 0x19620E,
    "launcher_0x242B8A": 0x242B8A,
    # 命令调度链（R18）
    "handler_0x1646A8": 0x1646A8,
    "sched_0x16BDA8": 0x16BDA8,
    "tbl_lookup_0x16BD86": 0x16BD86,
    "ind_call_0x16BE1C": 0x16BE1C,
    "handler_0x167EC0": 0x167EC0,
    "setflg_bit45_0x1680A6": 0x1680A6,
    # R19-B 静态置位候选站点（flag12，掩码交集；R5 §4.1 口径复核）
    "set_b2_0x171AEC": 0x171AEC,
    "set_b3_0x12F774": 0x12F774,
    "set_b4_0x1680B2": 0x1680B2,
    "set_b4_0x1680C8": 0x1680C8,
    "set_b14_0x12F0E0": 0x12F0E0,
    "set_b14_0x12F1F2": 0x12F1F2,
    "set_b10_0x12F2F6": 0x12F2F6,
    "set_b11_0x12F642": 0x12F642,
    "set_b12_0x1302E8": 0x1302E8,
    "set_b12_0x1354A2": 0x1354A2,
    "set_b21_0x1268C6": 0x1268C6,
    "set_b23_0x1201E2": 0x1201E2,
    "set_b25_0x12F738": 0x12F738,
    "set_b9_0x17CF62": 0x17CF62,
    "set_b9_0x199392": 0x199392,
    "set_b31_0x1203A8": 0x1203A8,
    "set_b29_0x19633A": 0x19633A,
    # GP/队列直接地址引用站点（静态归属：读/写复查）
    "GP_CMD_ref_0x16F560": 0x16F560,
    "GP_D64_ref_0x16F574": 0x16F574,
    "GP_CMD_ref_0x16F8D2": 0x16F8D2,
    "GP_D64_ref_0x16F8DE": 0x16F8DE,
    "GP_CMD_ref_0x16FA80": 0x16FA80,
    "GP_D64_ref_0x16FA8C": 0x16FA8C,
    "GP_CMD_ref_0x1792B0": 0x1792B0,
    "GP_CHK_A4_ref_0x19C7BA": 0x19C7BA,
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
MASK = 0xA2A05E1C
SVC_NAME = {0xD0: "set_flg", 0xD1: "clr_flg", 0xD2: "wai_flg",
            0x96: "pol_flg", 0x56: "twai_flg", 0xD4: "ref_flg",
            0xD9: "wup_tsk", 0xDA: "slp_tsk", 0xDB: "tslp_tsk"}
BREAK_MN = ("call", "call:d", "bra", "bra:d", "jmp", "jmp:d", "int",
            "reti", "ret", "ret:d", "beq", "bne", "bpl", "bmi", "bvc", "bcs",
            "beq:d", "bne:d")


def _insns(data):
    out, off = [], 0
    while off < len(data) - 2:
        ins = TABLE.decode(data, off)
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
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if dst and imm is not None:
                regs.setdefault(dst, imm & 0xFFFFFFFF)
        elif mn == "mov" and v.get("rj") is not None and v.get("ri") is not None:
            dst, src = "r%d" % v["ri"], "r%d" % v["rj"]
            if src in regs:
                regs.setdefault(dst, regs[src])
        i -= 1
    return regs


def _flag_sites(ins):
    rows = []
    for idx, x in enumerate(ins):
        if x["mn"] != "int":
            continue
        regs = _recover(ins, idx)
        svc = regs.get("r12")
        if svc is None:
            continue
        name = SVC_NAME.get(svc & 0xFF)
        if name is None:
            continue
        if name in ("set_flg", "clr_flg"):
            fid, pat = regs.get("r4"), regs.get("r5")
        elif name == "ref_flg":
            fid, pat = regs.get("r5"), None
        elif name in ("wai_flg", "pol_flg", "twai_flg"):
            fid, pat = regs.get("r5"), regs.get("r6")
        else:
            fid, pat = None, None
        rows.append({"pc": x["pc"], "svc": name, "fid": fid, "pat": pat,
                      "fid_known": fid is not None,
                      "pat_known": pat is not None})
    return rows


def _xref(ins):
    """返回 (函数入口集合, 调用者表 target->[site])。"""
    calls = set(); call_sites = []
    n = len(ins)
    for i, x in enumerate(ins):
        w = struct.unpack_from(">H", data, x["pc"] - BASE)[0]
        if (w & 0xF000) == 0xD000:
            d = w & 0xFFF; d -= 0x1000 if d & 0x800 else 0
            t = x["pc"] + 2 + d * 2
            if BASE <= t < BASE + len(data):
                calls.add(t); call_sites.append((x["pc"], t))
        if (w & 0xFFF0) == 0x9F80 and x["vals"].get("ri") is not None:
            if i + 1 < n and ins[i + 1]["mn"] in ("call", "call:d"):
                t = x["vals"]["i32"]
                calls.add(t); call_sites.append((ins[i + 1]["pc"], t))
    starts = sorted(c for c in calls if BASE <= c < BASE + len(data))
    callers = collections.defaultdict(list)
    for s, t in call_sites:
        callers[t].append(s)
    return starts, callers


def _vector_isrs(ins):
    """112 向量表；返回 {handler: vec} 与各 handler 体边界 (entry, end)。"""
    TBR = 0xEFC00
    handlers = {}
    for vec in range(256):
        ea = TBR + (255 - vec) * 4
        tgt = int.from_bytes(data[ea - BASE:ea - BASE + 4], "big")
        if BASE <= tgt < BASE + len(data):
            handlers[tgt] = vec
    bodies = []
    by = {x["pc"]: i for i, x in enumerate(ins)}
    for tgt, vec in handlers.items():
        i = by.get(tgt)
        end = tgt
        if i is not None:
            for k in range(i, min(i + 120, len(ins))):
                pc, mn = ins[k]["pc"], ins[k]["mn"]
                if mn in ("reti", "ret", "ret:d", "jmp", "jmp:d", "bra", "bra:d"):
                    end = pc; break
                end = pc
        bodies.append((tgt, end, vec))
    bodies.sort()

    def which(pc):
        for a, b, vec in bodies:
            if a <= pc <= b:
                return vec
        return None
    return handlers, bodies, which


def static_checks():
    global data
    ins = _insns(data)
    sites = _flag_sites(ins)
    starts, callers = _xref(ins)
    _h, _b, which = _vector_isrs(ins)

    # 任务表入口（R18 口径）
    t7 = None
    for i in range(24):
        a = 0x54C00 + i * 0x1C
        if struct.unpack_from(">I", data, a - BASE)[0] == 0x68000244:
            t7 = struct.unpack_from(">I", data, a - BASE + 0x10)[0]
            break
    check("STATIC T7 任务表入口==0x175192", t7 == 0x175192,
          "entry=%s" % ("0x%06X" % t7 if t7 else "未找到"))

    t5 = None
    for i in range(24):
        a = 0x54C00 + i * 0x1C
        if struct.unpack_from(">I", data, a - BASE)[0] == 0x680001EC:
            t5 = struct.unpack_from(">I", data, a - BASE + 0x10)[0]
            break
    check("STATIC T5 任务表入口==0x12DFAE", t5 == 0x12DFAE,
          "entry=%s" % ("0x%06X" % t5 if t5 else "未找到"))

    idx = next(i for i, x in enumerate(ins) if x["pc"] == 0x175270)
    regs = _recover(ins, idx)
    check("STATIC 0x175270 是 twai_flg 站点",
          (regs.get("r12") or 0) & 0xFF == 0x56,
          "svc=0x%02X" % ((regs.get("r12") or 0) & 0xFF))
    check("STATIC twai flag id==12", regs.get("r5") == 12, "r5=%s" % regs.get("r5"))
    check("STATIC twai 等待掩码==0xA2A05E1C", regs.get("r6") == MASK,
          "mask=0x%08X" % (regs.get("r6") or 0))
    check("STATIC twai mode==OR(2)", regs.get("r7") == 2, "mode=%s" % regs.get("r7"))

    obj = struct.unpack_from(">I", data, 0x551B0 + 4 + 16 * (12 - 1) - BASE)[0]
    check("STATIC flag12 对象==0x68000968", obj == FLAG12_OBJ,
          "obj=0x%08X" % obj)

    e0 = struct.unpack_from(">II", data, 0x1CA080 - BASE)
    e1 = struct.unpack_from(">II", data, 0x1CA030 - BASE)
    check("STATIC 命令表 0x100C0000→0x167EC0",
          e0[0] == 0x100C0000 and e0[1] == 0x167EC0,
          "0x1CA080=%08X,%08X" % e0)
    check("STATIC 命令表 0x10020000→0x1646A8",
          e1[0] == 0x10020000 and e1[1] == 0x1646A8,
          "0x1CA030=%08X,%08X" % e1)

    # ---- flag12 站点归属表 ----
    f12 = [s for s in sites if s["fid"] == 12]
    inter = [s for s in f12 if s["pat"] is not None and s["pat"] & MASK != 0]
    setter_inter = [s for s in inter if s["svc"] == "set_flg"]
    clr_inter = [s for s in inter if s["svc"] == "clr_flg"]

    def func_of(pc):
        j = bisect.bisect_right(starts, pc) - 1
        return starts[j] if j >= 0 else pc

    rows = []
    for s in sorted(inter, key=lambda z: (z["svc"], z["pc"])):
        fn = func_of(s["pc"])
        vec = which(s["pc"])
        rows.append({
            "pc": "0x%06X" % s["pc"], "svc": s["svc"], "fid": 12,
            "pat": ("0x%08X" % s["pat"]) if s["pat"] is not None else "reg",
            "inter": "0x%08X" % (s["pat"] & MASK) if s["pat"] is not None else None,
            "func": "0x%06X" % fn,
            "in_isr_vec": ("0x%X" % vec) if vec is not None else None,
            "callers": ["0x%06X" % c for c in callers.get(fn, [])[:8]],
        })

    b5 = sorted("0x%06X" % s["pc"] for s in setter_inter if s["pat"] & 0x20)
    check("STATIC bit5 立即数写者==仅 0x1680A6", b5 == ["0x1680A6"],
          "setters=%s" % b5)

    non_isr = [r for r in rows if r["in_isr_vec"] is not None]
    static_info("flag12 掩码交集站点总数", "set=%d clr=%d 共 %d" % (
        len(setter_inter), len(clr_inter), len(inter)))
    if non_isr:
        static_info("落在 ISR 体内的 flag12 站点", " %s" % non_isr)
    else:
        static_info("flag12 交集站点均不在 ISR 体", "0 个落在中断处理程序体（reti 边界）内")

    # ---- GP/队列直接地址引用读/写归属 ----
    targets = {"GP_CMD": GP_CMD, "GP_D64": GP_D64, "GP_PTR9C": GP_PTR9C,
               "GP_CHK_A4": GP_CHK_A4, "QUEUE_A": QUEUE_A, "QUEUE_B": QUEUE_B}
    gp_refs = []
    for x in ins:
        if x["mn"] != "ldi:32":
            continue
        imm = x["vals"].get("i32")
        if imm in targets.values():
            # 下一条：load=读，store=写；无法判定记 unknown
            nxt = next((y for y in ins if y["pc"] > x["pc"]), None)
            role = "unknown"
            if nxt is not None:
                if nxt["mn"].startswith("ld"):
                    role = "read"
                elif nxt["mn"].startswith("st"):
                    role = "write"
            fn = func_of(x["pc"]); vec = which(x["pc"])
            gp_refs.append({
                "pc": "0x%06X" % x["pc"],
                "target": next(k for k, v in targets.items() if v == imm),
                "role": role, "func": "0x%06X" % fn,
                "in_isr_vec": ("0x%X" % vec) if vec is not None else None,
            })

    a_ref = [r for r in gp_refs if r["target"] == "QUEUE_A"]
    static_info("QUEUE_A(0x9F58D088) 直接 ldi32 引用",
                "%d 处（其余经指针间接到达）" % len(a_ref))
    return {
        "mask": "0x%08X" % MASK,
        "flag12_sites": rows,
        "setter_inter_count": len(setter_inter),
        "clr_inter_count": len(clr_inter),
        "gp_queue_refs": gp_refs,
        "register_mode_sites": len([s for s in sites if not s["fid_known"]]),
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


def run_case(qemu, work, tag, keys=0x00):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    logf = rd / "qemu.log"
    watch = rd / "watch.log"
    trace = rd / "trace.tr"
    mon = rd / "mon.sock"
    env = pnf.base_env(
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C", D300_KEY="1",
        # FLAG12_BITMAP(0x68000970) 属内核 RAM 段，挂 D300_WATCH 会截断早期内核
        # 写、导致 boot 卡死（R18 实测）；该词只走 gdb 只读快照。
        D300_WATCH=",".join("0x%X" % a for a in list(GATES.values()) + [
            GP_CMD, GP_D64, GP_PTR9C, GP_CHK_A4, QUEUE_A, QUEUE_B]),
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
    vals = {"tag": tag, "keys": keys}
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        g.cont()
        boot_end = time.time() + PRE
        deadline = time.time() + RUN_WALL_SEC
        time.sleep(PRE)
        g.interrupt()
        vals["flag12_base"] = struct.unpack(
            ">I", g.read(FLAG12_BITMAP, 4))[0]
        vals["flag12_objs"] = _read_flag_table(g)
        g.cont()
        injected = False
        while time.time() < deadline:
            time.sleep(0.2)
            if keys and not injected and time.time() >= boot_end:
                g.interrupt()
                g.xfer(("M%x,1:%02x" % (CTL, keys)).encode())
                g.cont()
                injected = True
            if _trace_steps(trace) >= RUN_STEP_TARGET:
                break
        g.interrupt()
        time.sleep(0.15)

        vals["bytes"] = {n: g.read(a, 1)[0] for n, a in GATES.items()}
        vals["flag12"] = struct.unpack(">I", g.read(FLAG12_BITMAP, 4))[0]
        vals["ready"] = struct.unpack(">I", g.read(READY, 4))[0]
        vals["cur"] = struct.unpack(">I", g.read(CUR_TCB, 4))[0]
        vals["gp"] = {
            "cmd_u16": struct.unpack_from(">H", g.read(GP_CMD, 2), 0)[0],
            "d64": struct.unpack(">I", g.read(GP_D64, 4))[0],
            "ptr_9C": struct.unpack(">I", g.read(GP_PTR9C, 4))[0],
            "chk_A4": struct.unpack(">I", g.read(GP_CHK_A4, 4))[0],
        }
        vals["tcbs"] = {}
        for n, a in TCBS.items():
            blob = g.read(a, 0x20)
            vals["tcbs"][n] = {
                "raw": blob.hex(),
                "backptr": struct.unpack_from(">I", blob, 0)[0],
                "state": struct.unpack_from(">I", blob, 8)[0],
                "wfmode": struct.unpack_from(">H", blob, 0x0E)[0],
                "waiptn": struct.unpack_from(">I", blob, 0x14)[0],
            }
        try:
            vals["final_pc"] = ("0x%06X" % Hmp(str(mon)).pc()) if mon.exists() else None
        except OSError:
            vals["final_pc"] = None

        txt = Path(logf).read_text(encoding="utf-8", errors="replace") if logf.exists() else ""
        vals["disp"] = txt.count("FR-DISP:")
        vals["ser_word"] = "FR-SER50: ch0 收到 16 位字 0x2000" in txt
        vals["ser_evt"] = "FR-SER50: 读事件字节 0x6B000034 -> 0x01" in txt
        vals["d60_sts"] = "FR-DUAL60: ch0 读状态 +0x100 -> 0x8C" in txt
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


def _read_flag_table(g):
    """只读采样 flag1..20 的对象/位图（ROM 表 0x551B0）；越界对象记 None。"""
    out = {}
    for fid in range(1, 21):
        a = 0x551B0 + 4 + 16 * (fid - 1)
        obj = struct.unpack_from(">I", data, a - BASE)[0]
        if not (0x68000000 <= obj <= 0x68001000):
            out[str(fid)] = {"obj": "0x%08X" % obj, "bitmap": None}
            continue
        try:
            bm = struct.unpack(">I", g.read(obj + 8, 4))[0]
            out[str(fid)] = {"obj": "0x%08X" % obj, "bitmap": "0x%08X" % bm}
        except OSError:
            out[str(fid)] = {"obj": "0x%08X" % obj, "bitmap": None}
    return out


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
        by.setdefault(int(addr, 16), []).append(
            (int(step), pc, old, new))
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

    global data
    data = FW.read_bytes()
    static = static_checks()

    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    qemu = WORK_ROOT / "qemu-system-fr.natural"
    if not qemu.is_file():
        shutil.copy2(QEMU_SRC, qemu)
        qemu.chmod(0o755)

    work = Path(tempfile.mkdtemp(prefix="r19_b_", dir=str(WORK_ROOT)))

    idle = run_case(qemu, work, "idle", keys=0x00)
    press = run_case(qemu, work, "press", keys=0x02)

    # ---- 动态可失败断言 ----
    for tag, vals in (("idle", idle), ("press", press)):
        check("%s trace 未截断（steps < %d）" % (tag, TRACE_LIMIT),
              not vals["trace"]["truncated"],
              "steps=%d limit=%d" % (vals["trace"]["steps"], TRACE_LIMIT))
        check("%s 四个 TCB 读回长度完整" % tag,
              all(len(v["raw"]) == 0x40 for v in vals["tcbs"].values()),
              "tcbs=%s" % {k: len(v["raw"]) for k, v in vals["tcbs"].items()})
    for tag, vals in (("idle", idle), ("press", press)):
        for n, expect in (("T5", 0x100004), ("T7", 0x100004)):
            check("%s %s 状态==0x100004 WAITING（自然基线）" % (tag, n),
                  vals["tcbs"][n]["state"] == expect,
                  "state=0x%08X" % vals["tcbs"][n]["state"])
        for n in ("T19", "T22"):
            check("%s %s 状态==0x10 dormant（自然基线）" % (tag, n),
                  vals["tcbs"][n]["state"] == 0x10,
                  "state=0x%08X" % vals["tcbs"][n]["state"])

    # ---- INFO：站点命中 ----
    for tag, vals in (("idle", idle), ("press", press)):
        print("\n=== 站点命中表（%s，trace-insn 计数）===" % tag)
        for k, v in vals["trace"]["counts"].items():
            info("%s %s" % (tag, k), "命中=%d 首达=%s" % (
                v, vals["trace"]["first"].get(k)))

    # ---- INFO：末态快照 ----
    for tag, vals in (("idle", idle), ("press", press)):
        print("\n=== 末态快照（%s）===" % tag)
        bits = " ".join("b%d" % i for i in range(32) if vals["flag12"] >> i & 1)
        base = vals.get("flag12_base", 0)
        delta = vals["flag12"] & ~base
        dbits = " ".join("b%d" % i for i in range(32) if delta >> i & 1)
        info("%s flag12 位图" % tag,
             "base=0x%08X end=0x%08X 增量: %s 末态置位: %s" % (
                 base, vals["flag12"], dbits or "无", bits or "无"))
        for n, b in vals["bytes"].items():
            info("%s %s" % (tag, n), "u8=0x%02X" % b)
        for n, f in vals["tcbs"].items():
            info("%s TCB %s" % (tag, n),
                 "state=0x%08X wfmode=0x%04X waiptn=0x%08X backptr=0x%08X" %
                 (f["state"], f["wfmode"], f["waiptn"], f["backptr"]))
        info("%s GP 记录块" % tag,
             "cmd=0x%04X d64=0x%08X ptr9C=0x%08X chkA4=0x%08X" % (
                 vals["gp"]["cmd_u16"], vals["gp"]["d64"],
                 vals["gp"]["ptr_9C"], vals["gp"]["chk_A4"]))
        info("%s ready/cur" % tag,
             "ready=0x%08X cur=0x%08X finalPC=%s" % (
                 vals["ready"], vals["cur"], vals["final_pc"]))
        info("%s 自然基线外设" % tag,
             "disp=%d ser_word=%s ser_evt=%s d60_sts=%s accepts=%s" % (
                 vals["disp"], vals["ser_word"], vals["ser_evt"],
                 vals["d60_sts"], vals["accepts"]))

    # ---- INFO：watch 写者 ----
    for tag, vals in (("idle", idle), ("press", press)):
        by = parse_watch(vals["watch_txt"])
        if not by:
            info("%s watch 无写" % tag, "0 条")
            continue
        for addr, wrs in sorted(by.items()):
            for step, pc, old, new in wrs:
                info("%s watch 0x%06X" % (tag, addr),
                     "step=%d pc=0x%06X old=%s new=%s" % (step, pc, old, new))

    out = {
        "round": "R19-B",
        "date": "2026-12-24",
        "scene": "natural-boot（D300_DISPATCH/EXPEED_PORTS/SER50_IRQ/DUAL60_DEV=1, "
                 "DUAL60_STATUS=0x8C, KEY=1, tick-every=10000）",
        "scope": "T7 flag12 等待掩码上游置位来源；GP 记录块/队列投递者静态归属与动态复查",
        "params": {
            "trace_limit": TRACE_LIMIT, "run_step_target": RUN_STEP_TARGET,
            "run_wall_sec": RUN_WALL_SEC, "pre_sec": PRE,
            "machine": "d300-b", "firmware": "data/B3000112.bin",
            "qemu_src": QEMU_SRC,
        },
        "static": static,
        "cases": {"idle": idle, "press": press},
        "pass": len(PASS), "fail": FAIL, "infos": len(INFOS),
    }
    ART.mkdir(parents=True, exist_ok=True)
    outp = ART / "r19_key_flag12_src.json"
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    print("\nINFO  JSON 摘要: %s" % outp, flush=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)), flush=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
