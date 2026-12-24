#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r18_key_flag12.py — R18-C：物理按键到菜单导航链，T7 flag12 / T19 / T22 上游复查。

背景（KNOWN_ISSUES §1.2；r3_key_gate / r4_t19_chain / r5_t7_flag12 / cmd_0100c）：
  * T7（tid 7，入口 0x175192）阻塞在 0x175270 twai_flg(12, 0xA2A05E1C, OR=2)；
    flag12 对象 0x68000968、位图 0x68000970。bit5(0x20) 唯一立即数写者
    0x1680A6 set_flg(12,0x30)，位于命令 0x100C 处理器 0x167EC0。
  * 命令表 0x1CA028（8B/项）：0x100C0000→0x167EC0、0x10020000→0x1646A8；
    调度器 0x16BDA8（0x16BD86 查表、0x16BE1C 间接 call），记录块 GP=0x9F59EE68。
  * 静态下游：0x1756FE pol_flg(12,0x20,OR) → 0x175714 调 0x1961E0
    （0x1961E8 置 A0284 bit7）→ starter 0x19636A → 0x1963AE sta_tsk(19)
    → T19 入口 0x1963EC；T22 launcher 0x242B8A，8 处调用者见站点表。

场景口径（2026-12-24 修正）：
  * 动态场景沿用 probe_natural_boot_18.sh / probe_natural_boot_tasks.py 的推荐自然启动
    组合：D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1
    D300_DUAL60_STATUS=0x8C + `-global fr-cpu.tick-every=10000`；不再使用
    D300_CF / D300_TIMER_TICK / D300_TIMER_MS / D300_TIMER_VEC（旧组合在 step 191574
    reti 弹 PC=0 → 0xffffff90 空转，属场景偏差，已替换，见报告 §三.1）。
  * 两轮：idle（keys=0x00）/ press（OK 线 keys=0x02，gdbstub M 写 KEY_MASK
    0x70000020）；gdbstub 全程只读观测，除 KEY_MASK 外不写 RAM/flag/TCB。
  * 运行窗口：跑到 10,000,000 步或 8s 墙钟先到为止；trace-insn 上限 40,000,000，
    校验 steps < limit 未截断。

口径：静态推断与实测分开；0 命中只记 INFO，不声称任务已唤醒。

用法：
  QEMU=/home/poohfch/d300work/r18_key/qemu-system-fr.natural \
  python3 -u qemu-fr/tools/probe_r18_key_flag12.py [--keep]

退出码：0=PASS 无 FAIL；1=有 FAIL；2=环境/用法错误。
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
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FW = REPO / "data" / "B3000112.bin"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import probe_natural_fat32 as pnf  # noqa: E402

QEMU_SRC = os.environ.get("QEMU", "/home/poohfch/d300work/r18_key/qemu-system-fr.natural")
WORK_ROOT = Path(os.environ.get("R18_WORK", "/home/poohfch/d300work/r18_key"))
ART = REPO / "results" / "analysis" / "artifacts" / "r18_key_flag12"

TRACE_LIMIT = 40_000_000
RUN_STEP_TARGET = 10_000_000
RUN_WALL_SEC = 8.0
PRE = 1.2

# ---- 地址（R3/R4/R5 实测口径） ----
CTL = 0x70000020
FLAG12_OBJ = 0x68000968
FLAG12_BITMAP = 0x68000970
READY = 0x68000004
CUR_TCB = 0x68000000
GP = 0x9F59EE68                 # 命令记录块（cmd @+0x62, ptr @+0x9C, 校验 @+0xA4）
QUEUE_A = 0x9F58D088            # 任务记录队列（任务书锚点）
QUEUE_B = 0x9F58D078            # 既有探针观测锚点

TCBS = {"T5": 0x680001EC, "T7": 0x68000244,
        "T19": 0x68000454, "T22": 0x680004D8}

# 门控/状态字节（末态采样 + watch）
GATES = {
    "D09B": 0x9F58D09B,
    "A0284": 0x9F5A0284,
    "D08F": 0x9F58D08F,
    "A106B": 0x9F5A106B,
    "S05E": 0x9F59705E,
    "S05A": 0x9F59705A,
    "D451": 0x9F58D451,
    "D452": 0x9F58D452,
    "D453": 0x9F58D453,
    "D078": 0x9F58D078,
    "D098": 0x9F58D098,
}

# trace-insn 站点表（label -> PC）
TRACE_PCS = {
    # 任务入口
    "T5_entry_0x12DFAE": 0x12DFAE,
    "T7_entry_0x175192": 0x175192,
    "T19_entry_0x1963EC": 0x1963EC,
    "T22_entry_0x242DA0": 0x242DA0,
    # T7 链
    "twai12_block_0x175270": 0x175270,
    "pol12_bit5_0x1756FE": 0x1756FE,
    "ind_call_0x175714": 0x175714,
    "func_0x1961E0": 0x1961E0,
    "borh_A0284_0x1961E8": 0x1961E8,
    "starter_0x19636A": 0x19636A,
    "sta_tsk19_0x1963AE": 0x1963AE,
    "func2_0x196222": 0x196222,
    # T22 闸门 / 8 调用者 / launcher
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
    # 命令调度链
    "handler_0x1646A8": 0x1646A8,
    "sched_0x16BDA8": 0x16BDA8,
    "tbl_lookup_0x16BD86": 0x16BD86,
    "ind_call_0x16BE1C": 0x16BE1C,
    "handler_0x167EC0": 0x167EC0,
    "setflg_bit45_0x1680A6": 0x1680A6,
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
SVC_NAME = {0xD0: "set_flg", 0xD1: "clr_flg", 0xD2: "wai_flg",
            0x96: "pol_flg", 0x56: "twai_flg", 0xD4: "ref_flg"}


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
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            dst = next(("r%d" % v[k] for k in ("ri", "rj", "rs1", "rs2")
                        if k in v), None)
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if dst and imm is not None:
                regs.setdefault(dst, imm & 0xFFFFFFFF)
        elif mn == "mov":
            dst, src = "r%d" % v.get("ri", -1), "r%d" % v.get("rj", -1)
            if src in regs:
                regs.setdefault(dst, regs[src])
        i -= 1
    return regs


def decode_site(ins, pc):
    idx = next(i for i, x in enumerate(ins) if x["pc"] == pc)
    regs = _recover(ins, idx)
    svc = regs.get("r12")
    return {"svc": svc & 0xFF if svc is not None else None,
            "r5": regs.get("r5"), "r6": regs.get("r6"),
            "r7": regs.get("r7")}


def _flag12_sites(data, ins):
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
        fid = regs.get("r4") if name in ("set_flg", "clr_flg", "ref_flg") else regs.get("r5")
        pat = regs.get("r5") if name in ("set_flg", "clr_flg") else regs.get("r6")
        if fid is None or fid & 0xFF != 12 or pat is None:
            continue
        rows.append((x["pc"], name, fid & 0xFF, pat, regs.get("r7")))
    return rows


def static_checks(data):
    ins = _insns(data)

    t7_entry = None
    for i in range(24):
        a = 0x54C00 + i * 0x1C
        if struct.unpack_from(">I", data, a - BASE)[0] == 0x68000244:
            t7_entry = struct.unpack_from(">I", data, a - BASE + 0x10)[0]
            break
    check("STATIC T7 任务表入口==0x175192", t7_entry == 0x175192,
          "entry=%s" % ("0x%06X" % t7_entry if t7_entry else "未找到"))

    t5_entry = None
    for i in range(24):
        a = 0x54C00 + i * 0x1C
        if struct.unpack_from(">I", data, a - BASE)[0] == 0x680001EC:
            t5_entry = struct.unpack_from(">I", data, a - BASE + 0x10)[0]
            break
    check("STATIC T5 任务表入口==0x12DFAE", t5_entry == 0x12DFAE,
          "entry=%s" % ("0x%06X" % t5_entry if t5_entry else "未找到"))

    s = decode_site(ins, 0x175270)
    check("STATIC 0x175270 是 twai_flg 站点", s["svc"] == 0x56,
          "svc=0x%02X" % (s["svc"] or 0))
    check("STATIC twai flag id==12", s["r5"] == 12, "r5=%s" % s["r5"])
    check("STATIC twai 等待掩码==0xA2A05E1C", s["r6"] == 0xA2A05E1C,
          "mask=0x%08X" % (s["r6"] or 0))
    check("STATIC twai mode==OR(2)", s["r7"] == 2, "mode=%s" % s["r7"])

    obj = struct.unpack_from(">I", data, 0x551B0 + 4 + 16 * (12 - 1) - BASE)[0]
    check("STATIC flag12 对象==0x68000968", obj == FLAG12_OBJ,
          "obj=0x%08X" % obj)
    static_info("flag12 位图地址", "0x%06X" % (obj + 8))

    b5 = sorted(pc for pc, name, _fid, pat, _m in _flag12_sites(data, ins)
                if name == "set_flg" and pat & 0x20)
    check("STATIC bit5 立即数写者==仅 0x1680A6", b5 == [0x1680A6],
          "setters=%s" % [hex(x) for x in b5])

    e0 = struct.unpack_from(">II", data, 0x1CA080 - BASE)
    e1 = struct.unpack_from(">II", data, 0x1CA030 - BASE)
    check("STATIC 命令表 0x100C0000→0x167EC0",
          e0[0] == 0x100C0000 and e0[1] == 0x167EC0,
          "0x1CA080=%08X,%08X" % e0)
    check("STATIC 命令表 0x10020000→0x1646A8",
          e1[0] == 0x10020000 and e1[1] == 0x1646A8,
          "0x1CA030=%08X,%08X" % e1)

    idx = next(i for i, x in enumerate(ins) if x["pc"] == 0x175708)
    br = ins[idx]
    bne_target = None
    if br["mn"] in ("bne", "bne:d"):
        rel = br["vals"].get("rel12", br["vals"].get("rel9"))
        if rel is not None:
            from fr_emu import sx
            disp = sx(rel, 11) * 2 if "rel12" in br["vals"] else sx(rel, 8) * 2
            bne_target = (br["pc"] + 2 + disp) & 0xFFFFFFFF
    check("STATIC 0x175708 为 bne 且目标==0x175714",
          br["mn"] in ("bne", "bne:d") and bne_target == 0x175714,
          "mn=%s target=%s" % (br["mn"], hex(bne_target) if bne_target else "None"))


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
        # 推荐自然启动组合（probe_natural_boot_18.sh 口径）
        D300_DISPATCH="1",
        D300_EXPEED_PORTS="1",
        D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1",
        D300_DUAL60_STATUS="0x8C",
        D300_KEY="1",
        # 注意：FLAG12_BITMAP(0x68000970) 位于内核 RAM 0x68000000 段，
        # 把它挂到 D300_WATCH 的 1 字节影子窗口会截断早期内核写、导致 boot
        # 在 step ~191k 卡死（实测 disp=3/ser=False）；该词只走 gdb 只读快照。
        D300_WATCH=",".join("0x%X" % a for a in
                            list(GATES.values()) + [QUEUE_A, QUEUE_B]),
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
        # 启动稳定后取一次 flag12 位图基线快照（gdb 只读），与末态比对增量；
        # 内核 RAM 词不挂 watch，运行期写者 PC 归属只能由 ROM 静态站点给出。
        time.sleep(PRE)
        g.interrupt()
        vals["flag12_base"] = struct.unpack(
            ">I", g.read(FLAG12_BITMAP, 4))[0]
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
            "cmd_u16": struct.unpack_from(">H", g.read(GP + 0x62, 2), 0)[0],
            "ptr_9C": struct.unpack(">I", g.read(GP + 0x9C, 4))[0],
            "chk_A4": struct.unpack(">I", g.read(GP + 0xA4, 4))[0],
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

    data = FW.read_bytes()
    static_checks(data)

    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    qemu = WORK_ROOT / "qemu-system-fr.natural"
    if not qemu.is_file():
        shutil.copy2(QEMU_SRC, qemu)
        qemu.chmod(0o755)

    work = Path(tempfile.mkdtemp(prefix="r18_key_flag12_", dir=str(WORK_ROOT)))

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
    # 自然启动基线对照：T5/T7 应 alive（非 dormant 0x10），T19/T22 仍 dormant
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
             "cmd=0x%04X ptr9C=0x%08X chkA4=0x%08X" % (
                 vals["gp"]["cmd_u16"], vals["gp"]["ptr_9C"], vals["gp"]["chk_A4"]))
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
        "round": "R18-C",
        "date": "2026-12-24",
        "scene": "natural-boot（D300_DISPATCH/EXPEED_PORTS/SER50_IRQ/DUAL60_DEV=1, "
                 "DUAL60_STATUS=0x8C, tick-every=10000）；旧 CF+TIMER_TICK 场景已替换",
        "scope": "物理按键到菜单导航链：T7 flag12 / T19 / T22 上游复查（KNOWN_ISSUES §1.2）",
        "params": {
            "trace_limit": TRACE_LIMIT, "run_step_target": RUN_STEP_TARGET,
            "run_wall_sec": RUN_WALL_SEC, "pre_sec": PRE,
            "machine": "d300-b", "firmware": "data/B3000112.bin",
            "qemu_src": QEMU_SRC,
        },
        "static": {"pass": len([x for x in PASS if x.startswith("STATIC")]),
                   "fail": [x for x in FAIL if x.startswith("STATIC")]},
        "cases": {"idle": idle, "press": press},
        "pass": len(PASS), "fail": FAIL, "infos": len(INFOS),
    }
    ART.mkdir(parents=True, exist_ok=True)
    outp = ART / "r18_key_flag12.json"
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    print("\nINFO  JSON 摘要: %s" % outp, flush=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)), flush=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
