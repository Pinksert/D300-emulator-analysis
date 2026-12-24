#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r18_flag4_source.py — R18-B：Task6 flag4(0x780) 触发源继续溯源（KNOWN_ISSUES §1.1）。

R16 结论回顾：
  - 槽 0x3F07C=0xA93AE（vec 0x25）仅 2 写者；槽 0x3F020=0xA9560（vec 0x11）6 写者；
  - 回调 0xA93AE 门控 [0x560] bit3（0xA93EA btstl u4=8）：bit3=1 走 0xA93FA
    set_flg(4,0x400)，bit3=0 走 fallback 0xA9444 set_flg(4,0x400)；
  - [0x560] bit3 在 A 段无低字节直接置位写者；R16 10M trace 自然链下 vec 0x25/0x11
    受理 0、回调 0 命中、Task6 仍 WAITING。
  - R17 已证明 R16 的 10M trace 是截断伪影，且 D300_A_AF=1 后 Task1 会继续到 0xCE0D6
    （0x524 阻塞）。故 R18 在 R17 完整环境（含 AF=1）+ 40M trace 下重测两轮。

本探针静态复核 + 动态只读观测，不改 C 源码/不重建/不改既有探针与共享文档/不做 git 操作；
GDB 仅 cont/interrupt + 只读快照，不强写 RAM/flag 伪造唤醒。未发生事件只记 INFO/边界。

用法：
    python3 -u qemu-fr/tools/probe_r18_flag4_source.py [--no-dynamic] [--extra-secs 1.0]

退出码：0=PASS；1=有 FAIL；2=环境/用法错误。
"""
import argparse
import collections
import json
import os
import pickle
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

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_emu import TABLE

# base 两组用旧副本；xfer_on 组用主线新二进制副本（含 D300_A_XFER524/534 器件）。
# QEMU / QEMU_NEW 环境变量可分别覆盖。
QEMU = os.environ.get("QEMU") or "/home/poohfch/d300work/r18_flag4/qemu-system-fr"
QEMU_NEW = os.environ.get("QEMU_NEW") or "/home/poohfch/d300work/r18_flag4/qemu-system-fr.new"
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB11 = os.path.join(REPO, "data", "B3000111.bin")
FWB12 = os.path.join(REPO, "data", "B3000112.bin")
MODEL_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r18_flag4_source"

BASE_A = 0x80000
BASE_B = 0x40000
TBR_A = 0xFFC00
TBR_B = 0xEFC00
TRACE_LIMIT = 40_000_000
PAIRS = 7
INTERVAL = 0.20

PASS = 0
FAIL = 0
INFOS = []
CHECKS = []

DATA = open(FWA, "rb").read()
DB11 = open(FWB11, "rb").read()
DB12 = open(FWB12, "rb").read()


def check(name, cond, detail=""):
    global PASS, FAIL
    ok = bool(cond)
    if ok:
        PASS += 1
    else:
        FAIL += 1
    CHECKS.append({"name": name, "ok": ok, "detail": detail})
    print("%s  %s %s" % ("PASS" if ok else "FAIL", name, detail), flush=True)


def info(tag, msg):
    INFOS.append([tag, msg])
    print("INFO  [%s] %s" % (tag, msg), flush=True)


def di(data, base, addr):
    ins = TABLE.decode(data, addr - base)
    return ins[0], dict(ins[2])


def u32(img, base, addr):
    return struct.unpack(">I", img[addr - base:addr - base + 4])[0]


# ============================ 静态部分 ============================
def slot_sites(ins, slot):
    writers, readers, dead = [], [], []
    for i, (pc, mn, nb, v) in enumerate(ins):
        if mn == "ldi:20" and v.get("i20") == slot:
            ri = v.get("ri")
            kind = None
            for j in range(i + 1, min(len(ins), i + 4)):
                p2, m2, n2, v2 = ins[j]
                if m2 in ("st", "stb", "sth") and v2.get("rj") == ri:
                    writers.append(p2); kind = "w"; break
                if m2 in ("ld", "ldub", "lduh") and v2.get("rj") == ri:
                    readers.append(pc); kind = "r"; break
            if kind is None:
                dead.append(pc)
    return sorted(writers), sorted(readers), sorted(dead)


def static_analysis():
    ins = pickle.load(open("/home/poohfch/d300work/ins_A.pkl", "rb"))

    # S1 向量表：vec 0x11 -> 0x0809F0；vec 0x25 -> 0x080DDA（复核 R16）
    ent11 = u32(DATA, BASE_A, TBR_A + (255 - 0x11) * 4)
    ent25 = u32(DATA, BASE_A, TBR_A + (255 - 0x25) * 4)
    check("S1 vec 0x11 向量表入口 = 0x0809F0（槽 0x3F020 派发器）",
          ent11 == 0x0809F0, "0x%06X" % ent11)
    check("S1b vec 0x25 向量表入口 = 0x080DDA（槽 0x3F07C 派发器）",
          ent25 == 0x080DDA, "0x%06X" % ent25)

    # S2 槽 0x3F07C 写/读者复核（R16：2 写者 + 1 读槽派发器）
    w25, r25, d25 = slot_sites(ins, 0x3F07C)
    check("S2 槽 0x3F07C 写入者 = 注册 0xA8220 + 清槽 0xA82C2（复核 R16）",
          w25 == [0xA8220, 0xA82C2], "writers=%s" % [hex(x) for x in w25])
    check("S2b 槽 0x3F07C 读槽派发器 = 0x080DE2",
          r25 == [0x080DE2], "readers=%s" % [hex(x) for x in r25])

    # S3 槽 0x3F020 写/读者复核（R16：6 写者 + 1 读槽 + 1 死引用）
    w11, r11, d11 = slot_sites(ins, 0x3F020)
    exp_w11 = [0xA7FFA, 0xA822A, 0xA82B0, 0xA9416, 0xA958A, 0xA9646]
    check("S3 槽 0x3F020 写入者 = 6 处（复核 R16）",
          w11 == exp_w11, "writers=%s" % [hex(x) for x in w11])
    check("S3b 槽 0x3F020 读槽派发器 = 0x0809FA",
          r11 == [0x0809FA], "readers=%s" % [hex(x) for x in r11])
    check("S3c 槽 0x3F020 死引用仅 0xA802E",
          d11 == [0xA802E], "dead=%s" % [hex(x) for x in d11])
    store11 = [pc for pc, mn, nb, v in ins
               if 0xA8028 <= pc < 0xA80F0 and mn in ("st", "stb", "sth")
               and v.get("rj") == 11]
    check("S3d 0xA802E 的 r11 在函数内无写槽（排除误判注册点）",
          store11 == [], "stores_rj11=%s" % [hex(x) for x in store11])

    # S4 0x560..0x56F 立即数引用普查（A 段全镜像，含 i32/i20/dir10/dir9/dir8）
    refs = collections.defaultdict(list)
    for pc, mn, nb, v in ins:
        for k in ("i32", "i20", "i8", "dir10", "dir9", "dir8"):
            x = v.get(k)
            if isinstance(x, int) and 0x560 <= x <= 0x56F:
                refs[x].append((pc, mn, k))
    ref560 = sorted(pc for pc, mn, k in refs.get(0x560, []))
    other = {hex(a): [hex(p) for p, _, _ in v] for a, v in refs.items() if a != 0x560}
    check("S4a 0x560 基址立即数引用恰为 5 处（两份初始化 + 三份回调副本）",
          ref560 == [0xA81A8, 0xA8274, 0xA92F4, 0xA93B8, 0xA9560],
          "refs=%s" % [hex(x) for x in ref560])
    check("S4b 0x561..0x56F 无任何立即数引用（块内其余偏移不走立即数基址）",
          other == {}, "other=%s" % other)

    # S5 0x560 基址 RMW 复核（语义：*-l 低字节 u4；*-h 高半字节 u4<<4）
    FUNCS = {0xA81A6: (0xA826E, 4), 0xA8270: (0xA82CE, 8),
             0xA92E8: (0xA9392, 10), 0xA93AE: (0xA944C, 5),
             0xA9560: (0xA95F0, 4)}
    RMW = ("bandl", "bandh", "borl", "borh", "beorl", "beorh")
    rmw = []
    for a, (b, bri) in FUNCS.items():
        for pc, mn, nb, v in ins:
            if a <= pc < b and mn in RMW and v.get("ri") == bri:
                rmw.append((pc, mn, v.get("u4")))
    low_set = sorted({u for _, m, u in rmw if m in ("borl", "beorl") and u is not None})
    high_set = sorted({u for _, m, u in rmw if m in ("borh", "beorh") and u is not None})
    info("560_rmw", "0x560 基址 RMW：%s" %
         ["%08X %s u4=%s" % (p, m, u) for p, m, u in rmw])
    check("S5 0x560 基址低字节置位 RMW 无 u4=8（门控 bit3 0x08 无固件置位写者）",
          8 not in low_set, "low_set=%s high_set=%s" % (low_set, high_set))

    # S6 B 固件交叉比对：B 段 vec 0x11/0x25/0x27 处理器，A/B 不是同一中断
    def bvec(img, vec):
        ea = TBR_B + (255 - vec) * 4
        o = ea - BASE_B
        return u32(img, BASE_B, ea) if 0 <= o + 4 <= len(img) else 0
    b11_25, b11_11, b11_27 = bvec(DB11, 0x25), bvec(DB11, 0x11), bvec(DB11, 0x27)
    b12_25, b12_11 = bvec(DB12, 0x25), bvec(DB12, 0x11)
    info("B_xref", "B11 vec 0x11=0x%06X 0x25=0x%06X 0x27=0x%06X；B12 vec 0x11=0x%06X 0x25=0x%06X"
         % (b11_11, b11_25, b11_27, b12_11, b12_25))
    check("S6a B11/B12 的 vec 0x11/0x25 处理器一致（同内核族）",
          b11_11 == b12_11 and b11_25 == b12_25,
          "11=%06X/%06X 25=%06X/%06X" % (b11_11, b12_11, b11_25, b12_25))
    check("S6b A 侧 vec 0x25(0x080DDA) 与 B 侧 vec 0x25(0x042AD2) 不是同一处理器",
          ent25 != b11_25 and ent11 != b11_11,
          "A25=%06X B25=%06X A11=%06X B11=%06X" % (ent25, b11_25, ent11, b11_11))
    check("S6c B 侧 vec 0x25 = 0x042AD2（显示完成 set_flg(4,0x20000000)），与 A 侧无关",
          b11_25 == 0x042AD2, "0x%06X" % b11_25)

    # S7 模型侧普查：nikon_d300.c 无请求 vec 0x11/0x25 的器件
    model = open(MODEL_C, encoding="utf-8", errors="replace").read()
    req_lines = [ln.strip() for ln in model.splitlines() if "fr_request_irq" in ln]
    model_vecs = set()
    for ln in model.splitlines():
        m = re.search(r"fr_request_irq\([^,]+,\s*0x([0-9A-Fa-f]+)", ln)
        if m:
            model_vecs.add(int(m.group(1), 16))
        m = re.search(r"rx_vec\s*=\s*0x([0-9A-Fa-f]+)", ln)
        if m:
            model_vecs.add(int(m.group(1), 16))
    check("S7a 模型无 fr_request_irq(vec=0x11) 器件", 0x11 not in model_vecs,
          "model_vecs=%s" % sorted(hex(v) for v in model_vecs))
    check("S7b 模型无 fr_request_irq(vec=0x25) 器件", 0x25 not in model_vecs,
          "model_vecs=%s" % sorted(hex(v) for v in model_vecs))
    info("model_vec", "A 侧已建模请求源：%s" % sorted(hex(v) for v in model_vecs))
    info("model_region", "模型 MMIO 覆盖：0xAF/0x174/0x3F4/0x3FC/0x60/0x80/0x90/"
         "0x524/0x534/0x590-0x59F；0x560 块无器件模型")

    # S8 A 段 flag4 对象表复核（ROM 0xFE180：表头 count|stride，条目 0xFE184 起）
    fhdr = u32(DATA, BASE_A, 0xFE180)
    f4_entry = 0xFE184 + 16 * (4 - 1)
    f4_obj = u32(DATA, BASE_A, f4_entry)
    check("S8a A flag4 条目 = 0xFE1B4、对象 = 0x45C68",
          f4_entry == 0xFE1B4 and f4_obj == 0x45C68,
          "entry=0x%06X obj=0x%06X" % (f4_entry, f4_obj))
    check("S8b flag4 位模式字 = obj+8 = 0x45C70",
          f4_obj + 8 == 0x45C70, "pattern=0x%06X" % (f4_obj + 8))

    return {
        "slot_3F07C": {"writers": [hex(x) for x in w25], "readers": [hex(x) for x in r25]},
        "slot_3F020": {"writers": [hex(x) for x in w11], "readers": [hex(x) for x in r11],
                       "dead": [hex(x) for x in d11]},
        "refs_560_block": {hex(a): [hex(p) for p, _, _ in v] for a, v in refs.items()},
        "rmw_on_560": ["%08X %s u4=%s" % (p, m, u) for p, m, u in rmw],
        "model_vecs": sorted(hex(v) for v in model_vecs),
        "B_xref": {"11": hex(b11_11), "25": hex(b11_25), "27": hex(b11_27),
                   "12_11": hex(b12_11), "12_25": hex(b12_25)},
        "flag4": {"entry": hex(f4_entry), "obj": hex(f4_obj), "pattern": hex(f4_obj + 8)},
        "req_lines": req_lines,
    }


# ============================ 动态部分 ============================
TARGETS = [
    ("disp_vec25", 0x080DDA),
    ("disp_vec11", 0x0809F0),
    ("cb_vec25", 0xA93AE),
    ("cb_vec11", 0xA9560),
    ("set400_A", 0xA93FA),
    ("set400_B", 0xA9444),
    ("set100", 0xA93A6),
    ("task6_wai", 0xA7FC6),
    ("routine_A", 0xA81A6),
    ("routine_B", 0xA8270),
    ("chain_wait", 0xA7F14),
    ("ce0d6_entry", 0x0CE0D6),
    ("poll524_check", 0x0CE134),
    ("poll524_exit", 0x0CE138),
    ("xfer_loop_a", 0x0CA8F2),
    ("xfer_loop_b", 0x0CAABC),
    ("xfer_final", 0x0CAA9C),
]
TGT = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")


def parse_trace(path):
    counts = {lbl: 0 for lbl, _ in TARGETS}
    first = {}
    total = 0
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) < 2:
                    continue
                try:
                    step = int(parts[0]); pc = int(parts[1], 16)
                except ValueError:
                    continue
                total += 1
                lbl = TGT.get(pc)
                if lbl:
                    counts[lbl] += 1
                    if lbl not in first:
                        first[lbl] = step
    return counts, first, total


def run_case(tag, extra_secs, env_extra=None, qemu=QEMU):
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf
    env_extra = env_extra or {}

    tmp = tempfile.mkdtemp(prefix="r18_flag4_%s_" % tag)
    sock_path = os.path.join(tmp, "u1.sock")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    port = pnf.free_port()
    payload = bytes([0x55, 0x57]) * PAIRS

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    srv.settimeout(10.0)

    def srv_run():
        c = None
        try:
            c, _ = srv.accept()
            time.sleep(1.2)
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
            info("srv", "%s: %s" % (tag, exc))
        finally:
            try:
                if c is not None:
                    c.close()
            except OSError:
                pass
            srv.close()

    threading.Thread(target=srv_run, daemon=True).start()

    env = pnf.base_env(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path,
        D300_A_D592="1", D300_A_AF="1", **env_extra)
    cmd = [qemu, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    g = None
    try:
        g = pnf.Gdb(port)
        g.cont()
        time.sleep(1.2 + PAIRS * INTERVAL + extra_secs)
        g.interrupt()
        time.sleep(0.15)

        def words(addr, n):
            return list(struct.unpack(">%dI" % n, g.read(addr, n * 4)))

        b0560 = g.read(0x560, 1)[0]
        b45658 = g.read(0x45658, 1)[0]
        slot_25 = words(0x3F07C, 1)[0]
        slot_11 = words(0x3F020, 1)[0]
        slot_sh = words(0x3F0E4, 1)[0]
        t6 = words(0x045AD8, 8)
        t8 = words(0x04699C, 8)
        f4_obj = words(0x45C68, 6)
        pat4 = words(0x45C70, 1)[0]
        state_words = words(0x4561C, 4)
        state_bytes = list(g.read(0x4562C, 4))
        tbl551b0 = words(0x551B0, 1)[0]

        counts, first, steps = parse_trace(trace)
        for lbl, cnt in counts.items():
            if cnt:
                info("hit", "%s %s %d(first=%s)" % (tag, lbl, cnt, first.get(lbl)))

        lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        accepts = {}
        for ln in lines:
            am = ACCEPT_RE.search(ln)
            if am:
                v = am.group(1).upper()
                accepts[v] = accepts.get(v, 0) + 1
        info("accepts", "%s accepts=%s" % (tag, accepts))

        pc_final = pf.Hmp(mon).pc()
        info("final", "%s PC=%s" % (tag, hex(pc_final) if pc_final is not None else None))
        info("snapshot", "%s 0x560=0x%02X 0x45658=0x%02X slot25=0x%06X slot11=0x%06X "
              "slotSH=0x%06X pat4=0x%08X" % (tag, b0560, b45658, slot_25, slot_11,
                                            slot_sh, pat4))

        return {
            "case": tag,
            "qemu": qemu,
            "env_extra": env_extra,
            "final_pc": ("0x%06X" % pc_final) if pc_final is not None else None,
            "mem": {
                "b0560": "0x%02X" % b0560, "b45658": "0x%02X" % b45658,
                "slot_3F07C": "0x%06X" % slot_25, "slot_3F020": "0x%06X" % slot_11,
                "slot_3F0E4": "0x%06X" % slot_sh,
                "t6_45AD8": ["%08X" % x for x in t6],
                "t8_4699C": ["%08X" % x for x in t8],
                "flag4_obj_45C68": ["%08X" % x for x in f4_obj],
                "flag4_pattern_45C70": "0x%08X" % pat4,
                "state_4561C": ["%08X" % x for x in state_words],
                "state_4562C": ["%02X" % x for x in state_bytes],
                "tbl_551B0": "0x%08X" % tbl551b0,
            },
            "log": {"accepts_by_vec": accepts},
            "trace": {"steps": steps, "limit": TRACE_LIMIT,
                      "truncated": steps >= TRACE_LIMIT,
                      "counts": counts, "first_steps": first},
        }
    finally:
        if g is not None:
            try:
                g.close()
            except OSError:
                pass
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        shutil.rmtree(tmp, ignore_errors=True)


def dynamic_analysis(only="all"):
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        info("dynamic", "QEMU 不可执行，跳过动态观测（静态结论不受影响）: %s" % QEMU)
        return None
    cases = []
    # base 两组：旧副本（AF=1，不开 XFER524/534）
    if only in ("all", "base"):
        for attempt, tag in ((1, "r1"), (2, "r2")):
            try:
                cases.append(run_case(tag, EXTRA_SECS, env_extra={}, qemu=QEMU))
            except Exception as exc:
                info("dynamic", "%s 第 %d 次执行异常: %s" % (tag, attempt, exc))
                if attempt == 2:
                    raise
                time.sleep(1.0)
    # xfer_on 组：主线新二进制副本，额外开 XFER524/534 握手器件
    xfer_extra = {"D300_A_XFER524": "1", "D300_A_XFER534": "1"}
    if only in ("all", "xfer"):
        if os.path.isfile(QEMU_NEW) and os.access(QEMU_NEW, os.X_OK):
            cases.append(run_case("xfer_on", EXTRA_SECS, env_extra=xfer_extra,
                                  qemu=QEMU_NEW))
        else:
            info("dynamic", "QEMU_NEW 不可执行，跳过 xfer_on: %s" % QEMU_NEW)

    for c in cases:
        acc = c["log"]["accepts_by_vec"]
        cnt = c["trace"]["counts"]
        tag = c["case"]
        # D1 轨迹完整：未截断且步数在区间内
        check("D1[%s] 轨迹未截断（steps < 40M 且 steps > 0）" % tag,
              (not c["trace"]["truncated"]) and 0 < c["trace"]["steps"] < TRACE_LIMIT,
              "steps=%d truncated=%s" % (c["trace"]["steps"], c["trace"]["truncated"]))
        # D2 边界：vec 0x25/0x11 受理 0（自然链未触发该外设）
        check("D2[%s] 边界：vec 0x25 受理 = 0" % tag,
              acc.get("25", 0) == 0, "accepts25=%d" % acc.get("25", 0))
        check("D2b[%s] 边界：vec 0x11 受理 = 0" % tag,
              acc.get("11", 0) == 0, "accepts11=%d" % acc.get("11", 0))
        # D3 边界：派发器/回调/置位站点 PC 命中 0
        check("D3[%s] 边界：派发器 0x080DDA/0x0809F0 命中 0" % tag,
              cnt["disp_vec25"] == 0 and cnt["disp_vec11"] == 0,
              "25=%d 11=%d" % (cnt["disp_vec25"], cnt["disp_vec11"]))
        check("D3b[%s] 边界：回调 0xA93AE/0xA9560 命中 0" % tag,
              cnt["cb_vec25"] == 0 and cnt["cb_vec11"] == 0,
              "25=%d 11=%d" % (cnt["cb_vec25"], cnt["cb_vec11"]))
        check("D3c[%s] 边界：set_flg(4,0x400) 两站点 0xA93FA/0xA9444 命中 0" % tag,
              cnt["set400_A"] == 0 and cnt["set400_B"] == 0,
              "A=%d B=%d" % (cnt["set400_A"], cnt["set400_B"]))
        # D4 边界：Task6 仍 WAITING(flag4 0x780)，flag4 0x780 位仍为 0
        t6 = [int(x, 16) for x in c["mem"]["t6_45AD8"]]
        pat4 = int(c["mem"]["flag4_pattern_45C70"], 16)
        check("D4[%s] 边界：Task6 仍 WAITING(state&0xF=4, wait=0x780)，flag4 0x780 位为 0"
              % tag,
              (t6[2] & 0xF) == 4 and t6[5] == 0x780 and (pat4 & 0x780) == 0,
              "t6_state=%08X wait=%08X pat4=%08X" % (t6[2], t6[5], pat4))
        # D5 末态 PC 未跑飞（A ROM 0x80000..0xFFFFF）
        check("D5[%s] 末态 PC 落在 A 固件映射区间" % tag,
              c["final_pc"] is not None and
              0x80000 <= int(c["final_pc"], 16) <= 0xFFFFF,
              "PC=%s" % c["final_pc"])
        # Task8 TCB 0x4699C 前 8 字存档（xfer_on 对照基线）
        t8 = [int(x, 16) for x in c["mem"]["t8_4699C"]]
        info("t8", "%s Task8 TCB 0x4699C=%s" % (tag, ["%08X" % x for x in t8]))
        info("xfer_loop", "%s 0x0CA8F2=%d 0x0CAABC=%d 0x0CAA9C=%d" % (
            tag, cnt["xfer_loop_a"], cnt["xfer_loop_b"], cnt["xfer_final"]))
        if tag == "xfer_on":
            check("D6[xfer_on] Task8 TCB 0x4699C 前 8 字仍全 0",
                  all(x == 0 for x in t8),
                  "t8=%s" % ["%08X" % x for x in t8])
            check("D7[xfer_on] 越过 0x524/0x534 进入新循环（0x0CA8F2/0x0CAABC ≥1）",
                  cnt["xfer_loop_a"] >= 1 or cnt["xfer_loop_b"] >= 1,
                  "a=%d b=%d final=%d" % (cnt["xfer_loop_a"], cnt["xfer_loop_b"],
                                          cnt["xfer_final"]))

    return {"cases": cases}


def main():
    global EXTRA_SECS
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-dynamic", action="store_true", help="只跑静态断言")
    ap.add_argument("--only", choices=["all", "base", "xfer"], default="all",
                    help="只跑指定动态组（base 两组 / xfer_on 一组）")
    ap.add_argument("--extra-secs", type=float, default=1.0,
                    help="7 对字节送完后额外观测窗口（宿主秒）")
    a = ap.parse_args()
    EXTRA_SECS = a.extra_secs

    if not os.path.isfile(FWA):
        print("FAIL  缺少固件: %s" % FWA)
        return 2

    static_out = static_analysis()
    dyn_out = None
    if not a.no_dynamic:
        dyn_out = dynamic_analysis(only=a.only)

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R18-B",
        "date": "2026-12-24",
        "scope": "Task6 flag4(0x780) 触发源继续溯源：vec 0x11/0x25、槽 0x3F020/0x3F07C、"
                 "[0x560] bit3（KNOWN_ISSUES §1.1）",
        "model_changed": False, "git": "none",
        "params": {"trace_limit": TRACE_LIMIT, "pairs": PAIRS, "interval": INTERVAL,
                   "extra_secs": EXTRA_SECS, "qemu": QEMU, "qemu_new": QEMU_NEW,
                   "env": "ADC=1 TICK=1 TIMER_VEC=0x2B TIMER_MS=2 DISPATCH=1 "
                          "UART1=1 UART1_IRQ=1 UART1_SOCK=<sock> D592=1 AF=1",
                   "xfer_on_env": "base env + D300_A_XFER524=1 + D300_A_XFER534=1"},
        "static": static_out, "dynamic": dyn_out,
        "pass": PASS, "fail": FAIL, "infos": INFOS, "checks": CHECKS,
    }
    (ART / "r18_flag4_source.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2))
    print("\nINFO  JSON: %s" % (ART / "r18_flag4_source.json"), flush=True)
    print("PASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)), flush=True)
    print("SUMMARY PASS=%d FAIL=%d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
