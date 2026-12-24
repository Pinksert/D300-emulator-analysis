#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r20_key_flag12.py — R20：T7 flag12 上游命令帧收帧路径静态解码 + 既有模型入口投递对照。

背景（KNOWN_ISSUES §1.2；R18-C / R19-B / r5_t7_flag12 / cmd_0100c）：
  * T7（tid 7，入口 0x175192）阻塞在 0x175270 twai_flg(12, 0xA2A05E1C, OR=2)；
    flag12 对象 0x68000968、位图 0x68000970。bit5(0x20) 唯一立即数写者
    0x1680A6 set_flg(12,0x30)，位于命令 0x100C 处理器 0x167EC0。
  * 命令码 u16 @ GP+0x62(0x9F59EECA)；GP 记录块 0x9F59EE68；队列锚点
    0x9F58D088 / 0x9F58D078。
  * R19：24 个 set_flg(12) 交集站点在两轮长 trace 全 0 命中；上游命令帧未投递。

本轮新角度（静态 + 动态，只读，不改 C/H）：
  1. 静态完整解码收帧路径：0x16F2F2（收帧进栈缓冲）→ 0x16F020（拷贝进 GP+0x5C
     块）→ 0x1642BC 命令码高位门 → 0x16BDA8 调度器（表 0x1CA028，8B/项）→
     间接 call handler；定位调用者、帧字段偏移、触发源（vec 0x37/0x38 ISR、
     固件自维护状态块 0x65000000、信号量对象 0x9F59EFB0）；复核 0x9F5A106B 写者、
     队列锚点 0x9F58D078/0x9F58D088 归属。
  2. 枚举 d300-b 既有 env 输入口（SER50/EXPEED/EVT/CTR5C_SOCK/FW_PEER/FW_DEV/
     A 侧 UART socket），判断是否有 socket/字节输入口能让固件自然收到命令帧；
     最接近的 CTR5C Unix socket 做对照注入（明确标 [STUB]，不冒充自然双固件往返）：
       - stub_frame：整帧写入 IPC RX 缓冲 0x9F58D87C（vec 0）；
       - stub_byte ：逐字节进 EVT 0x61 状态机（vec 0x1B）。
     观测链：0x16F2F2 / 0x16F020 / GP+0x62==0x100C / 0x16BDA8 / 0x167EC0 /
     0x1680A6 / flag12 bit4/bit5 / 0x1756FE / 0x175714 / T7 TCB 唤醒 /
     T19/T22 TCB 与启动站点；断在哪一步、门控字节取值一并记录。

场景口径（沿用 R19 自然基线）：
  D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1
  D300_DUAL60_STATUS=0x8C D300_KEY=1；-global fr-cpu.tick-every=10000；
  不使用 D300_CF / D300_TIMER_TICK / D300_TIMER_MS / D300_TIMER_VEC。
  四轮：idle（keys=0x00）/ press（OK 线 keys=0x02）/ stub_frame / stub_byte。
  gdbstub 全程只读观测，除 KEY_MASK 0x70000020 外不写 RAM/flag/TCB；
  STUB 帧由模型 socket 路径写进 IPC 缓冲，不经 gdb 写 GP。
  窗口：跑到 30,000,000 步或 25s 墙钟先到为止；trace-insn 上限 40,000,000，
  校验 steps < limit 未截断。

口径：静态推断与实测分开；0 命中只记 INFO，不声称任务已唤醒。
退出码：0=PASS 无 FAIL；1=有 FAIL；2=环境/用法错误。

用法：
  QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_r20_key_flag12.py [--keep]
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
WORK_ROOT = Path(os.environ.get("R20_WORK", "/home/poohfch/d300work/r20_b"))
ART = REPO / "results" / "analysis" / "artifacts" / "r20_key_flag12"

TRACE_LIMIT = 40_000_000
RUN_STEP_TARGET = 30_000_000
RUN_WALL_SEC = 25.0
PRE = 1.2

# ---- 地址（R3/R4/R5/R18/R19 实测口径） ----
CTL = 0x70000020
FLAG12_OBJ = 0x68000968
FLAG12_BITMAP = 0x68000970
READY = 0x68000004
CUR_TCB = 0x68000000
GP = 0x9F59EE68
GP_FRAME = GP + 0x5C          # 0x9F59EE C4 帧头块（0x16F020 目的）
GP_CMD = GP + 0x62            # 0x9F59EECA u16 命令码
GP_D64 = GP + 0x64            # 0x9F59EECC u32 分发锁存
GP_PTR9C = GP + 0x9C          # 0x9F59EF04 u32 非 0 才 call handler
GP_CHK_A4 = GP + 0xA4         # 0x9F59EF0C u32 一致性校验
QUEUE_A = 0x9F58D088
QUEUE_B = 0x9F58D078
IPC_RX_BUF = 0x9F58D87C       # CTR5C 整帧 RX 缓冲（模型侧）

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
    # 收帧链（R20 静态解码）
    "recv_call_0x1641F2": 0x1641F2,
    "recv_stack_0x16F2F2": 0x16F2F2,
    "copy_call_0x16426A": 0x16426A,
    "copy_routine_0x16F020": 0x16F020,
    "disp_call_0x164316": 0x164316,
    "dispatcher_0x16BDA8": 0x16BDA8,
    "tbl_lookup_0x16BD86": 0x16BD86,
    "ind_call_0x16BE1C": 0x16BE1C,
    "handler_0x167EC0": 0x167EC0,
    "setflg_0x1680A6": 0x1680A6,
    "handler_0x1646A8": 0x1646A8,
    "setflg_b4_0x1680B2": 0x1680B2,
    # T7 链（R18/R19）
    "T7_entry_0x175192": 0x175192,
    "twai12_0x175270": 0x175270,
    "pol12_0x1756FE": 0x1756FE,
    "ind_call_0x175714": 0x175714,
    "starter_T19_0x1963AE": 0x1963AE,
    "starter_T22_0x242B92": 0x242B92,
    "T19_entry_0x1963EC": 0x1963EC,
    "T22_entry_0x242DA0": 0x242DA0,
    # IPC 对照路径（CTR5C/EVT）：0x1BC 状态机 + 0x12E/0x12F IPC 服务簇/vec 0x1B ISR
    "ipc_sm_0x1BC490": 0x1BC490,
    "ipc_dispatch_0x1BC480": 0x1BC480,
    "ipc_isr_0x12FDB4": 0x12FDB4,
    "ipc_consumer_0x12E312": 0x12E312,
    "ipc_consumer_0x12E424": 0x12E424,
    "ipc_consumer_0x12FBE0": 0x12FBE0,
    "ipc_consumer_0x12FD10": 0x12FD10,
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
MASK = 0xA2A05E1C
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


def _xref(ins):
    """返回调用者表 target -> [site]（相对 call + ldi:32/call:32 两类）。"""
    callers = collections.defaultdict(list)
    n = len(ins)
    for i, x in enumerate(ins):
        w = struct.unpack_from(">H", data, x["pc"] - BASE)[0]
        if (w & 0xF000) == 0xD000:
            d = w & 0xFFF
            d -= 0x1000 if d & 0x800 else 0
            t = x["pc"] + 2 + d * 2
            if BASE <= t < BASE + len(data):
                callers[t].append(x["pc"])
        if (w & 0xFFF0) == 0x9F80 and x["vals"].get("ri") is not None:
            if i + 1 < n and ins[i + 1]["mn"] in ("call", "call:d"):
                callers[x["vals"]["i32"]].append(ins[i + 1]["pc"])
    return callers


def _ldi32_refs(ins, target):
    """直接 ldi:32 引用 target 的站点 + 下一条指令（读/写粗判）。"""
    out = []
    for i, x in enumerate(ins):
        if x["mn"] != "ldi:32" or x["vals"].get("i32") != target:
            continue
        nxt = ins[i + 1]["mn"] if i + 1 < len(ins) else None
        role = "read" if nxt and nxt.startswith("ld") else (
            "write" if nxt and nxt.startswith("st") else "other")
        out.append({"pc": x["pc"], "next": nxt, "role": role})
    return out


def static_checks():
    ins = _insns(data)
    callers = _xref(ins)

    # 1) 收帧链调用者归属
    expect = {
        0x16F2F2: [0x1641F2],
        0x16F020: [0x16426A, 0x1643BE],
        0x16BDA8: [0x164316],
    }
    for t, sites in expect.items():
        got = sorted(callers.get(t, []))
        check("STATIC 0x%06X 调用者=%s" % (t, ["0x%06X" % s for s in sites]),
              got == sites, "got=%s" % ["0x%06X" % s for s in got])

    # 2) 命令调度表 0x1CA028（8B/项：cmd u16, pad u16, handler u32）
    table = {}
    for a in range(0x1CA028, 0x1CA0B8, 8):
        cmd, _pad, h = struct.unpack_from(">HHI", data, a - BASE)
        table[cmd] = h
    check("STATIC 命令表 0x100C -> 0x167EC0", table.get(0x100C) == 0x167EC0,
          "handler=0x%06X" % table.get(0x100C, 0))
    check("STATIC 命令表 0x1002 -> 0x1646A8", table.get(0x1002) == 0x1646A8,
          "handler=0x%06X" % table.get(0x1002, 0))

    # 3) 0x9F5A106B 直接写者：仅 0/1 两个立即数；无直接写 2 的站点
    a106b_writes = []
    for i, x in enumerate(ins):
        if x["mn"] != "ldi:32" or x["vals"].get("i32") != 0x9F5A106B:
            continue
        nxt = ins[i + 1] if i + 1 < len(ins) else None
        if nxt and nxt["mn"] == "stb":
            regs = _recover(ins, i)
            a106b_writes.append({"pc": nxt["pc"], "val": regs.get("r0")})
    vals = {w["val"] for w in a106b_writes}
    check("STATIC A106B 直接写者仅写 0/1（gate 期望 2 无直接写者）",
          vals <= {0, 1} and len(a106b_writes) == 2,
          "writes=%s" % [(hex(w["pc"]), w["val"]) for w in a106b_writes])

    # 4) 队列锚点归属
    qa = _ldi32_refs(ins, QUEUE_A)
    qb = _ldi32_refs(ins, QUEUE_B)
    qb_w = [r["pc"] for r in qb if r["role"] == "write"]
    check("STATIC QUEUE_A 0x9F58D088 无直接 ldi:32 引用", len(qa) == 0,
          "refs=%d" % len(qa))
    check("STATIC QUEUE_B 0x9F58D078 启发式写者=0x16503E/0x174BE4",
          set(qb_w) == {0x16503E, 0x174BE4},
          "writes=%s" % ["0x%06X" % p for p in qb_w])

    # 5) IPC 两段（0x1BC000..0x1BD000 状态机 + 0x12E000..0x130000 服务簇/vec0x1B ISR）
    #    不回链 GP 收帧/调度路径
    gp_targets = (0x16F2F2, 0x16F020, 0x1641C4, 0x16BDA8, 0x167EC0, 0x1646A8)
    leak = []
    for t in gp_targets:
        for s in callers.get(t, []):
            if (0x1BC000 <= s < 0x1BD000) or (0x12E000 <= s < 0x130000):
                leak.append((t, s))
    check("STATIC IPC 两段不调用 GP 收帧/调度例程", len(leak) == 0,
          "leak=%s" % [("0x%06X<-0x%06X" % z) for z in leak])

    # 6) 触发源：vec 0x37/0x38 是 GP+0x48 块的 ISR（R19 口径复核）；
    #    vec 0x1B 是 B 侧 IPC RX 字节 ISR 0x12FDB4（CTR5C 字节模式对照路径）
    TBR = 0xEFC00
    vec = {}
    for v in range(256):
        ea = TBR + (255 - v) * 4
        vec[v] = int.from_bytes(data[ea - BASE:ea - BASE + 4], "big")
    check("STATIC vec 0x37 -> 0x172E9E / vec 0x38 -> 0x172F2A",
          vec.get(0x37) == 0x172E9E and vec.get(0x38) == 0x172F2A,
          "0x37=0x%06X 0x38=0x%06X" % (vec.get(0x37, 0), vec.get(0x38, 0)))
    check("STATIC vec 0x1B -> 0x12FDB4（IPC RX 字节 ISR）",
          vec.get(0x1B) == 0x12FDB4, "0x1B=0x%06X" % vec.get(0x1B, 0))

    return {
        "callers": {("0x%06X" % k): ["0x%06X" % s for s in v]
                    for k, v in callers.items()
                    if k in expect},
        "table": {("0x%04X" % k): "0x%06X" % v for k, v in table.items()},
        "a106b_writes": [{"pc": "0x%06X" % w["pc"], "val": w["val"]}
                         for w in a106b_writes],
        "queue_a_refs": len(qa), "queue_b_writes": ["0x%06X" % p for p in qb_w],
        "ipc_leak": ["0x%06X<-0x%06X" % z for z in leak],
        "vectors": {"0x1B": "0x%06X" % vec[0x1B], "0x37": "0x%06X" % vec[0x37],
                    "0x38": "0x%06X" % vec[0x38]},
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


# [STUB] 最小对照帧：按 GP 帧头布局拼 12B（长度选择 0x10，cmd u16=0x100C）。
# 注意：整帧模式下模型只把它写进 IPC RX 缓冲 0x9F58D87C，不会进 GP 块。
STUB_FRAME = bytes([0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x10, 0x0C, 0x00, 0x00, 0x00, 0x00])


def run_case(qemu, work, tag, keys=0x00, stub=None):
    """stub=None 自然基线；'frame' 整帧 socket；'byte' 逐字节 socket。"""
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    logf = rd / "qemu.log"
    watch = rd / "watch.log"
    trace = rd / "trace.tr"
    mon = rd / "mon.sock"
    sock_path = None
    srv = conns = tx_out = stop = None
    env = pnf.base_env(
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C", D300_KEY="1",
        # FLAG12_BITMAP(0x68000970) 属内核 RAM，挂 D300_WATCH 会截断早期内核写
        # （R18 实测）；该词只走 gdb 只读快照。
        D300_WATCH=",".join("0x%X" % a for a in list(GATES.values()) + [
            GP_CMD, GP_D64, GP_PTR9C, GP_CHK_A4, QUEUE_A, QUEUE_B]),
        D300_WATCH_LEN="1",
        D300_WATCH_LOG=str(watch),
    )
    if stub:
        sock_path = str(rd / "ipc.sock")
        env["D300_EVT"] = "1"
        env["D300_CTR5C_SOCK"] = sock_path
        if stub == "byte":
            env["D300_CTR5C_BYTE_MODE"] = "1"
            env["D300_CTR5C_IRQ_VEC"] = "0x1B"
        else:
            env["D300_CTR5C_IRQ_VEC"] = "0"

    port = pnf.free_port()
    args = [str(qemu), "-M", "d300-b", "-bios", str(FW), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-monitor", "unix:%s,server=on,wait=off" % str(mon),
            "-display", "none", "-serial", "none",
            "-D", str(logf), "-d", "unimp,guest_errors",
            "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]

    if sock_path:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(4)
        srv.settimeout(0.2)
        conns, tx_out = [], []
        stop = threading.Event()

        def accept_loop():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                    c.settimeout(0.2)
                    conns.append(c)

                    def reader(conn):
                        while not stop.is_set():
                            try:
                                d = conn.recv(4096)
                                if not d:
                                    break
                                tx_out.append(d)
                            except socket.timeout:
                                continue
                            except OSError:
                                break
                    threading.Thread(target=reader, args=(c,), daemon=True).start()
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=accept_loop, daemon=True).start()

    p = g = None
    vals = {"tag": tag, "keys": keys, "stub": stub}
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
        vals["flag12_base"] = struct.unpack(">I", g.read(FLAG12_BITMAP, 4))[0]
        g.cont()
        injected = False
        while time.time() < deadline:
            time.sleep(0.2)
            if keys and not injected and time.time() >= boot_end:
                g.interrupt()
                g.xfer(("M%x,1:%02x" % (CTL, keys)).encode())
                g.cont()
                injected = True
            if stub and not injected and conns and time.time() >= boot_end:
                if stub == "byte":
                    for b in STUB_FRAME:
                        conns[0].sendall(bytes([b]))
                        time.sleep(0.05)
                else:
                    conns[0].sendall(STUB_FRAME)
                injected = True
            if _trace_steps(trace) >= RUN_STEP_TARGET:
                break
        g.interrupt()
        time.sleep(0.15)

        vals["bytes"] = {n: g.read(a, 1)[0] for n, a in GATES.items()}
        vals["flag12"] = struct.unpack(">I", g.read(FLAG12_BITMAP, 4))[0]
        vals["ready"] = struct.unpack(">I", g.read(READY, 4))[0]
        vals["cur"] = struct.unpack(">I", g.read(CUR_TCB, 4))[0]
        gp_blob = g.read(GP_FRAME, 0x14)
        vals["gp"] = {
            "frame_blob": gp_blob.hex(),
            "cmd_u16": struct.unpack_from(">H", gp_blob, 0x06)[0],
            "d64": struct.unpack(">I", g.read(GP_D64, 4))[0],
            "ptr_9C": struct.unpack(">I", g.read(GP_PTR9C, 4))[0],
            "chk_A4": struct.unpack(">I", g.read(GP_CHK_A4, 4))[0],
        }
        vals["ipc_rx"] = g.read(IPC_RX_BUF, len(STUB_FRAME)).hex()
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
        vals["sock_clients"] = len(conns) if conns is not None else 0
        vals["tx_out"] = b"".join(tx_out).hex() if tx_out else ""

        txt = Path(logf).read_text(encoding="utf-8", errors="replace") if logf.exists() else ""
        vals["disp"] = txt.count("FR-DISP:")
        vals["ser_word"] = "FR-SER50: ch0 收到 16 位字 0x2000" in txt
        vals["ser_evt"] = "FR-SER50: 读事件字节 0x6B000034 -> 0x01" in txt
        vals["d60_sts"] = "FR-DUAL60: ch0 读状态 +0x100 -> 0x8C" in txt
        vals["evt_rx"] = "FR-EVT: RX 读取 0x61" in txt
        vals["ipc_log"] = re.findall(r"D300-CTR5C: IPC RX[^\n]*", txt)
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
        if stop is not None:
            stop.set()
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
        if srv:
            try:
                srv.close()
            except OSError:
                pass


def _read_flag_table(g):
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
        by.setdefault(int(addr, 16), []).append((int(step), pc, old, new))
    return by


RX_CHAIN = ["recv_call_0x1641F2", "recv_stack_0x16F2F2", "copy_call_0x16426A",
            "copy_routine_0x16F020", "disp_call_0x164316", "dispatcher_0x16BDA8",
            "tbl_lookup_0x16BD86", "ind_call_0x16BE1C", "handler_0x167EC0",
            "setflg_0x1680A6", "handler_0x1646A8", "setflg_b4_0x1680B2"]
IPC_SM = ["ipc_sm_0x1BC490", "ipc_dispatch_0x1BC480", "ipc_isr_0x12FDB4",
          "ipc_consumer_0x12E312", "ipc_consumer_0x12E424",
          "ipc_consumer_0x12FBE0", "ipc_consumer_0x12FD10"]
IPC_CLUSTER = ["ipc_isr_0x12FDB4", "ipc_consumer_0x12E312",
               "ipc_consumer_0x12E424", "ipc_consumer_0x12FBE0",
               "ipc_consumer_0x12FD10"]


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

    work = Path(tempfile.mkdtemp(prefix="r20_b_", dir=str(WORK_ROOT)))

    cases = [
        ("idle", run_case(qemu, work, "idle", keys=0x00, stub=None)),
        ("press", run_case(qemu, work, "press", keys=0x02, stub=None)),
        ("stub_frame", run_case(qemu, work, "stub_frame", keys=0x00, stub="frame")),
        ("stub_byte", run_case(qemu, work, "stub_byte", keys=0x00, stub="byte")),
    ]
    vals_by = {tag: v for tag, v in cases}

    # ---- 动态可失败断言 ----
    for tag, vals in cases:
        check("%s trace 未截断（steps < %d）" % (tag, TRACE_LIMIT),
              not vals["trace"]["truncated"],
              "steps=%d limit=%d" % (vals["trace"]["steps"], TRACE_LIMIT))
        check("%s 四个 TCB 读回长度完整" % tag,
              all(len(v["raw"]) == 0x40 for v in vals["tcbs"].values()),
              "tcbs=%s" % {k: len(v["raw"]) for k, v in vals["tcbs"].items()})

    for tag in ("idle", "press"):
        vals = vals_by[tag]
        check("%s T7 状态==0x100004 WAITING（自然基线）" % tag,
              vals["tcbs"]["T7"]["state"] == 0x100004,
              "state=0x%08X" % vals["tcbs"]["T7"]["state"])
        for n in ("T19", "T22"):
            check("%s %s 状态==0x10 dormant（自然基线）" % (tag, n),
                  vals["tcbs"][n]["state"] == 0x10,
                  "state=0x%08X" % vals["tcbs"][n]["state"])
        check("%s flag12 位图保持 0x1（仅 bit0，自然基线）" % tag,
              vals["flag12"] == 0x1, "end=0x%08X" % vals["flag12"])
        check("%s GP 命令码 u16==0（自然基线无投递）" % tag,
              vals["gp"]["cmd_u16"] == 0, "cmd=0x%04X" % vals["gp"]["cmd_u16"])
        check("%s 收帧/调度链全部 0 命中（自然基线）" % tag,
              all(vals["trace"]["counts"][k] == 0 for k in RX_CHAIN),
              "counts=%s" % {k: vals["trace"]["counts"][k] for k in RX_CHAIN
                             if vals["trace"]["counts"][k]})
        check("%s IPC 状态机 0 命中（自然基线无 socket）" % tag,
              all(vals["trace"]["counts"][k] == 0 for k in IPC_SM),
              "counts=%s" % {k: vals["trace"]["counts"][k] for k in IPC_SM})

    # ---- [STUB] 对照场景：模型入口确实收到帧，但不到 GP 路径 ----
    sf = vals_by["stub_frame"]
    check("stub_frame CTR5C socket 已连接（1 客户端）",
          sf["sock_clients"] == 1, "clients=%d" % sf["sock_clients"])
    check("stub_frame [STUB] 整帧写入 IPC RX 缓冲 0x9F58D87C 精确匹配",
          sf["ipc_rx"] == STUB_FRAME.hex(),
          "got=%s exp=%s" % (sf["ipc_rx"], STUB_FRAME.hex()))
    check("stub_frame GP 命令码仍==0（帧未进 GP 块）",
          sf["gp"]["cmd_u16"] == 0, "cmd=0x%04X" % sf["gp"]["cmd_u16"])
    check("stub_frame 收帧/调度链仍全部 0 命中（入口与 GP 路径断开）",
          all(sf["trace"]["counts"][k] == 0 for k in RX_CHAIN),
          "counts=%s" % {k: sf["trace"]["counts"][k] for k in RX_CHAIN
                         if sf["trace"]["counts"][k]})

    sb = vals_by["stub_byte"]
    check("stub_byte CTR5C socket 已连接（1 客户端）",
          sb["sock_clients"] == 1, "clients=%d" % sb["sock_clients"])
    check("stub_byte [STUB] 模型日志记录 IPC RX 字节",
          len(sb["ipc_log"]) > 0, "logs=%s" % sb["ipc_log"][:3])
    check("stub_byte [STUB] vec 0x1B ISR 0x12FDB4 按字节被投递 12 次",
          sb["trace"]["counts"]["ipc_isr_0x12FDB4"] == 12,
          "hits=%d" % sb["trace"]["counts"]["ipc_isr_0x12FDB4"])
    check("stub_byte GP 命令码仍==0（字节未进 GP 块）",
          sb["gp"]["cmd_u16"] == 0, "cmd=0x%04X" % sb["gp"]["cmd_u16"])
    check("stub_byte 收帧/调度链仍全部 0 命中（入口与 GP 路径断开）",
          all(sb["trace"]["counts"][k] == 0 for k in RX_CHAIN),
          "counts=%s" % {k: sb["trace"]["counts"][k] for k in RX_CHAIN
                         if sb["trace"]["counts"][k]})

    # ---- INFO：站点命中表 ----
    for tag, vals in cases:
        print("\n=== 站点命中表（%s，trace-insn 计数）===" % tag)
        for k, v in vals["trace"]["counts"].items():
            info("%s %s" % (tag, k), "命中=%d 首达=%s" % (
                v, vals["trace"]["first"].get(k)))

    # ---- INFO：末态快照 ----
    for tag, vals in cases:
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
             "blob=%s cmd=0x%04X d64=0x%08X ptr9C=0x%08X chkA4=0x%08X" % (
                 vals["gp"]["frame_blob"], vals["gp"]["cmd_u16"],
                 vals["gp"]["d64"], vals["gp"]["ptr_9C"], vals["gp"]["chk_A4"]))
        info("%s IPC RX 缓冲" % tag, "0x9F58D87C=%s" % vals["ipc_rx"])
        info("%s ready/cur" % tag,
             "ready=0x%08X cur=0x%08X finalPC=%s" % (
                 vals["ready"], vals["cur"], vals["final_pc"]))
        info("%s 外设/受理" % tag,
             "disp=%d ser_word=%s ser_evt=%s d60_sts=%s evt_rx=%s accepts=%s" % (
                 vals["disp"], vals["ser_word"], vals["ser_evt"], vals["d60_sts"],
                 vals["evt_rx"], vals["accepts"]))
        info("%s [STUB] socket" % tag,
             "clients=%d ipc_log=%s" % (vals["sock_clients"], vals["ipc_log"][:3]))

    # ---- INFO：watch 写者 ----
    for tag, vals in cases:
        by = parse_watch(vals["watch_txt"])
        if not by:
            info("%s watch 无写" % tag, "0 条")
            continue
        for addr, wrs in sorted(by.items()):
            for step, pc, old, new in wrs:
                info("%s watch 0x%06X" % (tag, addr),
                     "step=%d pc=0x%06X old=%s new=%s" % (step, pc, old, new))

    out = {
        "round": "R20-B",
        "date": "2026-12-24",
        "scene": "自然启动基线 idle/press + CTR5C socket 整帧/逐字节 [STUB] 对照",
        "scope": "命令帧收帧路径静态解码；既有模型入口能否投递命令帧；GP 路径断点定位",
        "params": {
            "trace_limit": TRACE_LIMIT, "run_step_target": RUN_STEP_TARGET,
            "run_wall_sec": RUN_WALL_SEC, "pre_sec": PRE,
            "machine": "d300-b", "firmware": "data/B3000112.bin",
            "qemu_src": QEMU_SRC, "stub_frame": STUB_FRAME.hex(),
        },
        "static": static,
        "cases": {tag: v for tag, v in cases},
        "pass": len(PASS), "fail": FAIL, "infos": len(INFOS),
    }
    ART.mkdir(parents=True, exist_ok=True)
    outp = ART / "r20_key_flag12.json"
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    print("\nINFO  JSON 摘要: %s" % outp, flush=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)), flush=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
