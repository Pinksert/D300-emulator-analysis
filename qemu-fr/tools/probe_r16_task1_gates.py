#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r16_task1_gates.py — R16-B：Task1 从 wai_flg(3,0x2000) 返回点
0x081492 起的门控链核实 + A 侧低端端口区 0x40000..0x4005F 全镜像引用普查。

范围（KNOWN_ISSUES §1.1 P1 遗留）：
  * 静态：逐条反汇编 0x08148C（wai_flg svc 0x40）..0x081516（call @r12 → 0xAD144），
    列出门控读/测位（地址 + 位 + 掩码 + 跳转方向），核实 R15-A 初步候选清单
    0x4002A/0x40030/0x40039/0x4003F/0x4005F/0x40060 哪些在 A 镜像真实存在。
  * 静态：对 0x40000..0x4005F 做全 A 镜像立即数普查，按紧随指令分类读 / 写 /
    地址装载 / 其他；列出每个地址的写者 PC 与所在函数入口；全镜像无立即数写者的
    地址记为“固件侧无写者”边界，不命名设备。
  * 静态：核对 nikon_d300.c 对 d300-a.ram 的映射方式（源码文本，不改源码）。
  * 动态（可选，R15 同 env）：只读快照终态 0x40000..0x4005F，预期全 0；
    trace 统计返回点/下游站点命中数；未发生的观测按“边界：仍未…”记 PASS。

口径：
  * 位操作立即数是掩码：btstl/borl = u4（低半字节），btsth/borh = u4<<4（高半字节）。
  * 不修改 QEMU 源码/构建树，不改既有探针/文档/索引，不做 git 操作；GDB 仅 cont 与
    只读快照，不挂 Z0 断点；命中统计走 QEMU 逐指令 trace。
  * 探针含一次偶发竞态重试。

用法：
    python3 -u qemu-fr/tools/probe_r16_task1_gates.py [--extra-secs 2.0]
    python3 -u qemu-fr/tools/probe_r16_task1_gates.py --static-only   # 跳过动态

退出码：0 全部 PASS；1 有 FAIL；2 固件/QEMU 缺失。
"""
import argparse
import bisect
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

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
EMU_DIR = os.path.join(REPO, "emu")
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.environ.get("FWA", os.path.join(REPO, "data", "A3000111.bin"))
HDR_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
ART_DIR = Path(REPO) / "results" / "analysis" / "artifacts" / "r16_task1_gates"

FW_BASE = 0x80000
LOW_A, HIGH_A = 0x40000, 0x4005F

PASS = 0
FAIL = 0
INFOS = []
STATIC = {"census": {}, "window": [], "source": {}, "candidates": {}}


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS  %s %s" % (name, detail), flush=True)
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, detail), flush=True)


def info(topic, msg):
    INFOS.append([topic, msg])
    print("INFO  [%s] %s" % (topic, msg), flush=True)


def sx(x, n):
    if x >= (1 << (n - 1)):
        x -= (1 << n)
    return x


def load_firmware():
    with open(FWA, "rb") as f:
        return f.read()


def decode(data, pc):
    if pc < FW_BASE or pc - FW_BASE + 2 > len(data):
        return None
    from fr_emu import TABLE
    return TABLE.decode(data, pc - FW_BASE)


def decode_range(data, start, end):
    out = []
    pc = start
    while pc < end:
        t = decode(data, pc)
        if t is None:
            out.append((pc, "??", {}, 2))
            pc += 2
            continue
        mn, _, vals, nb, _ = t
        out.append((pc, mn, vals, nb))
        pc += nb
    return out


def census(data):
    """全镜像立即数普查：ldi:20/ldi:32 装载 0x40000..0x4005F，跟随最多 4 条指令
    做读/写/其他分类（允许一次 mov 寄存器影子传递）。"""
    WRITE_MEM = {"st", "sth", "stb", "borl", "borh", "bandl", "bandh",
                 "beorl", "beorh"}
    READ_MEM = {"ld", "lduh", "lduw", "ldub", "ldb", "btstl", "btsth"}
    by_pc = {}
    pc = FW_BASE
    while pc < FW_BASE + len(data):
        t = decode(data, pc)
        if t is None:
            pc += 2
            continue
        mn, _, vals, nb, _ = t
        by_pc[pc] = (mn, vals, nb)
        pc += nb

    entries = sorted(q for q, (m, _, _) in by_pc.items() if m in ("stm1", "enter"))

    def func_of(p):
        e = bisect.bisect_right(entries, p) - 1
        return entries[e] if e >= 0 else None

    refs = {}
    for pc, (mn, vals, nb) in by_pc.items():
        if mn not in ("ldi:20", "ldi:32"):
            continue
        reg = vals.get("ri")
        addr = next((val for val in vals.values()
                     if isinstance(val, int) and LOW_A <= val <= HIGH_A), None)
        if addr is None:
            continue
        shadows = {reg}
        tag, follow = "?", None
        seq = [q for q in sorted(by_pc) if pc < q <= pc + nb * 4]
        for q in seq:
            mn2, v2, nb2 = by_pc[q]
            if mn2 == "mov" and v2.get("rj") in shadows and "ri" in v2:
                shadows.add(v2["ri"])
                continue

            def base_hit(vv):
                return vv.get("ri") in shadows or vv.get("rj") in shadows

            if mn2 in WRITE_MEM and base_hit(v2):
                tag, follow = "W", "%08X %s %s" % (q, mn2, v2)
                break
            if mn2 in READ_MEM and base_hit(v2):
                tag, follow = "R", "%08X %s %s" % (q, mn2, v2)
                break
            if v2.get("ri") in shadows or v2.get("rj") in shadows:
                follow = "%08X %s %s" % (q, mn2, v2)
                break
        refs.setdefault(addr, {"W": [], "R": [], "?": []})
        refs[addr][tag].append({
            "pc": "0x%06X" % pc,
            "func": "0x%06X" % func_of(pc) if func_of(pc) is not None else None,
            "follow": follow,
        })
    return refs


# ---------------------------------------------------------------- 静态
def static_analysis(data):
    check("固件 A3000111.bin 存在", os.path.isfile(FWA), FWA)
    check("固件尺寸 = 0x80002", len(data) == 0x80002, "size=0x%X" % len(data))

    win = decode_range(data, 0x08148C, 0x081516)
    by_pc = {pc: (mn, vals, nb) for pc, mn, vals, nb in win}
    for pc, mn, vals, nb in win:
        STATIC["window"].append({"pc": "0x%06X" % pc, "mn": mn, "vals": vals})

    # ---- 1. 返回点前的 svc 与返回帧 ----
    def mn_at(pc):
        return by_pc.get(pc, (None, {}, 0))[0]

    def val_at(pc, k):
        return by_pc.get(pc, (None, {}, {}))[1].get(k)

    check("0x08148C r12=0xD2（wai_flg svc）",
          mn_at(0x08148C) == "ldi:8" and val_at(0x08148C, "i8") == 0xD2,
          "mn=%s i8=%s" % (mn_at(0x08148C), val_at(0x08148C, "i8")))
    check("0x081490 int 0x40", mn_at(0x081490) == "int",
          "vals=%s" % by_pc.get(0x081490, (None, {}, {}))[1])
    check("0x081492 返回帧 st [r13],r4", mn_at(0x081492) == "st",
          "vals=%s" % by_pc.get(0x081492, (None, {}, {}))[1])

    # ---- 2. 窗口内 ldi:20 门控地址逐条核实 ----
    expect_imm = {
        0x081496: 0x4001F,
        0x0814AC: 0x4001F,
        0x0814BC: 0x40009,
        0x0814C4: 0x400A0,
        0x0814DC: 0x400BF,
        0x0814EC: 0x40010,
        0x0814F4: 0x4000A,
    }
    for pc, exp in expect_imm.items():
        imm = val_at(pc, "i20")
        check("0x%06X ldi:20 = 0x%05X" % (pc, exp), imm == exp,
              "imm=0x%X" % (imm or 0))

    # ---- 3. 分支/调用目标逐条核实 ----
    def br_target(pc, rel, n):
        return pc + 2 + sx(rel, n) * 2

    # 0x08149A call direct rel12=386
    t = by_pc.get(0x08149A)
    check("0x08149A call → 0x0817A0",
          t and t[0] == "call" and
          br_target(0x08149A, t[1]["rel12"], 11) == 0x0817A0,
          "target=0x%06X" % br_target(0x08149A, t[1].get("rel12", 0), 11) if t else "NA")
    t = by_pc.get(0x0814C8)
    check("0x0814C8 call:d → 0x0817FC",
          t and t[0] == "call:d" and
          br_target(0x0814C8, t[1]["rel12"], 11) == 0x0817FC,
          "target=0x%06X" % br_target(0x0814C8, t[1].get("rel12", 0), 11) if t else "NA")
    t = by_pc.get(0x081514)
    check("0x081514 call → 0x081858（direct；r6=0x822F2 为参数/回调指针）",
          t and t[0] == "call" and
          br_target(0x081514, t[1]["rel12"], 11) == 0x081858,
          "target=0x%06X" % br_target(0x081514, t[1].get("rel12", 0), 11) if t else "NA")

    # 0x081516 寄存器调用 0xAD144（在窗口结束边界，单独解码）
    win2 = decode_range(data, 0x081516, 0x08151C)
    p16 = {pc: (mn, vals) for pc, mn, vals, nb in win2}
    check("0x081516 ldi:20 r12=0xAD144",
          p16.get(0x081516) and p16[0x081516][1].get("i20") == 0xAD144,
          "vals=%s" % p16.get(0x081516, (None, {}))[1])
    check("0x08151A call @r12",
          p16.get(0x08151A) and p16[0x08151A][0] == "call",
          "vals=%s" % p16.get(0x08151A, (None, {}))[1])

    # ---- 4. 窗口内位测试指令与掩码 ----
    bit_tests = [
        # PC, mn, u4, 期望掩码, 语义
        (0x0814A0, "btsth", 2, 0x20, "[0x3F0EB] bit5（r8=0x3F0EA，r8+1）"),
        (0x0814A8, "btsth", 1, 0x10, "[0x3F0EB] bit4"),
        (0x0814D0, "btsth", 2, 0x20, "[0x3F0EB] bit5（第二轮）"),
        (0x0814D8, "btsth", 1, 0x10, "[0x3F0EB] bit4（第二轮）"),
        (0x0814C0, "btsth", 8, 0x80, "[0x40009] bit7"),
        (0x0814F0, "btstl", 1, 0x01, "[0x40010] bit0"),
    ]
    for pc, mn, u4, mask, desc in bit_tests:
        t = by_pc.get(pc)
        got_mask = (u4 << 4) if mn == "btsth" else u4
        check("%s 0x%06X 掩码 0x%02X（%s）" % (mn, pc, mask, desc),
              t and t[0] == mn and t[1].get("u4") == u4 and got_mask == mask,
              "vals=%s" % (t[1] if t else {}))

    # 位写（置位）指令
    bit_writes = [
        (0x0814BA, "borh", 4, 0x40, "[0x3F0EB] bit6 置位"),
        (0x0814EA, "borh", 4, 0x40, "[0x3F0EB] bit6 置位（第二轮）"),
    ]
    for pc, mn, u4, mask, desc in bit_writes:
        t = by_pc.get(pc)
        check("%s 0x%06X 掩码 0x%02X（%s）" % (mn, pc, mask, desc),
              t and t[0] == mn and t[1].get("u4") == u4 and (u4 << 4) == mask,
              "vals=%s" % (t[1] if t else {}))

    # ---- 5. 全镜像普查 ----
    refs = census(data)
    for addr, rec in refs.items():
        STATIC["census"]["0x%05X" % addr] = {
            "writers": rec["W"],
            "readers": rec["R"],
            "other": rec["?"],
            "total": len(rec["W"]) + len(rec["R"]) + len(rec["?"]),
        }

    total_refs = sum(len(v["W"]) + len(v["R"]) + len(v["?"])
                     for v in refs.values())
    info("census", "0x40000..0x4005F 共 %d 个地址有立即数引用，合计 %d 条 ldi"
         % (len(refs), total_refs))

    # R15-A 初步候选清单核实
    present, absent = [], []
    for cand in (0x4002A, 0x40030, 0x40039, 0x4003F, 0x4005F, 0x40060):
        if cand in refs:
            present.append(cand)
        else:
            absent.append(cand)
    STATIC["candidates"] = {
        "present": ["0x%05X" % a for a in present],
        "absent": ["0x%05X" % a for a in absent],
    }
    check("R15 候选 0x4002A/0x40039/0x4005F/0x40060 镜像无立即数引用",
          absent == [0x4002A, 0x40039, 0x4005F, 0x40060],
          "absent=%s" % ["0x%05X" % a for a in absent])
    check("R15 候选 0x40030/0x4003F 镜像存在立即数引用",
          present == [0x40030, 0x4003F],
          "present=%s" % ["0x%05X" % a for a in present])

    # 0x40041/0x40042 写者与 R15 KNOWN 台账交叉核对
    w41 = sorted(int(x["pc"], 16) for x in refs.get(0x40041, {"W": []})["W"])
    w42 = sorted(int(x["pc"], 16) for x in refs.get(0x40042, {"W": []})["W"])
    expect_41 = sorted([0x84230, 0x848EE, 0x84AB6, 0x84B64, 0x84BBA, 0x875BA])
    expect_42 = sorted([0x82C92, 0x82CA8, 0x82DFE, 0x82E18, 0x85C2C, 0x85DEA])
    check("0x40041 六个 stb 写者与 R15 台账一致", w41 == expect_41,
          "writers=%s" % ["0x%X" % x for x in w41])
    check("0x40042 六个位写者与 R15 台账一致", w42 == expect_42,
          "writers=%s" % ["0x%X" % x for x in w42])

    # 窗口内直接读到的门控字节：普查写者数
    for addr, desc in [(0x4001F, "0x4001F 等价比较门控"),
                       (0x40009, "0x40009 bit7 门控"),
                       (0x40010, "0x40010 bit0 门控"),
                       (0x4000A, "0x4000A == 0xFF 门控")]:
        rec = refs.get(addr, {"W": [], "R": [], "?": []})
        n_w = len(rec["W"])
        check("%s 固件侧无立即数位写者（W=%d）" % (desc, n_w), n_w == 0,
              "W=%d R=%d other=%d" % (n_w, len(rec["R"]), len(rec["?"])))

    # 无任何写者的地址清单（边界记录）
    no_writer = ["0x%05X" % a for a in sorted(refs) if not refs[a]["W"]]
    info("boundary", "无立即数写者地址 %d 个：%s" % (len(no_writer), " ".join(no_writer)))

    # ---- 6. nikon_d300.c 映射方式核对（只读源码文本）----
    src = open(HDR_C, encoding="utf-8", errors="replace").read()
    STATIC["source"]["ram_base"] = "0x1000" if "FR_RAM_BASE    0x00001000" in src else "?"
    STATIC["source"]["a_ram_size"] = "0x7F000" if "D300A_RAM_SIZE 0x0007F000" in src else "?"
    check("源码 d300-a.ram 基址 FR_RAM_BASE=0x1000",
          "FR_RAM_BASE    0x00001000" in src)
    check("源码 d300-a.ram 长度 D300A_RAM_SIZE=0x7F000",
          "D300A_RAM_SIZE 0x0007F000" in src)
    check("源码 d300-a.ram 登记语句存在",
          'd300_map_ram(machine, "d300-a.ram", FR_RAM_BASE, D300A_RAM_SIZE)' in src)

    overlap = [int(m, 16) for m in re.findall(
        r"add_subregion(?:_overlap)?\([^,]+,\s*(0x[0-9A-Fa-f]+)", src)]
    in_block = [b for b in overlap if LOW_A <= b <= HIGH_A]
    STATIC["source"]["io_overlap_bases"] = ["0x%X" % b for b in overlap]
    check("0x40000..0x4005F 内无 IO 重叠窗口", in_block == [],
          "overlaps=%s in_block=%s" % (["0x%X" % b for b in overlap],
                                        ["0x%X" % b for b in in_block]))
    info("source", "IO 重叠基址：%s" % ["0x%X" % b for b in overlap])


# ---------------------------------------------------------------- 动态
def run_dynamic(extra_secs):
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf

    targets = [
        ("task1_entry", 0x08133A),
        ("t1_wai", 0x08148C),
        ("t1_resume", 0x081492),
        ("t1_aux_call", 0x08149A),
        ("init_call_1516", 0x081516),
        ("helper_a_17A0", 0x0817A0),
        ("helper_b_17FC", 0x0817FC),
        ("reg_1858", 0x081858),
        ("uart3_init_ad144", 0x0AD144),
    ]
    by_addr = {a: lbl for lbl, a in targets}

    tmp = tempfile.mkdtemp(prefix="r16_gates_")
    sock_path = os.path.join(tmp, "u1.sock")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    port = pnf.free_port()
    pairs, interval = 7, 0.20
    payload = bytes([0x55, 0x57]) * pairs

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    srv.settimeout(10.0)

    def srv_run():
        c = None
        try:
            c, _ = srv.accept()
            time.sleep(1.2)
            for i in range(pairs):
                try:
                    c.sendall(payload[i * 2:i * 2 + 2])
                except (OSError, BrokenPipeError):
                    break
                time.sleep(interval)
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
        except Exception as exc:  # 服务端异常只记录，不冒充成功
            info("srv", str(exc))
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
        D300_A_UART1="1", D300_A_UART1_IRQ="1",
        D300_A_UART1_SOCK=sock_path, D300_A_D592="1")
    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=10000000",
           "-global", "fr-cpu.trace-file=%s" % trace]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    g = None
    try:
        g = pnf.Gdb(port)
        g.cont()
        time.sleep(1.2 + pairs * interval + extra_secs)
        g.interrupt()
        time.sleep(0.15)

        low = list(g.read(LOW_A, HIGH_A - LOW_A + 1))
        gate_in_block = {0x40009, 0x4000A, 0x40010, 0x4001F, 0x40030,
                         0x4003E, 0x4003F, 0x40041, 0x40042}
        gate_bytes = {
            "0x40009": g.read(0x40009, 1)[0],
            "0x4000A": g.read(0x4000A, 1)[0],
            "0x40010": g.read(0x40010, 1)[0],
            "0x4001F": g.read(0x4001F, 1)[0],
            "0x40030": g.read(0x40030, 1)[0],
            "0x4003E": g.read(0x4003E, 1)[0],
            "0x4003F": g.read(0x4003F, 1)[0],
            "0x40041": g.read(0x40041, 1)[0],
            "0x40042": g.read(0x40042, 1)[0],
            "0x400A0": g.read(0x400A0, 1)[0],
            "0x400BF": g.read(0x400BF, 1)[0],
        }
        nonzero = [(LOW_A + i, b) for i, b in enumerate(low) if b != 0]
        gate_nonzero = [(a, b) for a, b in nonzero if a in gate_in_block]
        other_nonzero = [(a, b) for a, b in nonzero if a not in gate_in_block]
        info("dynamic-census", "块内非零字节 %d 个：%s" % (
            len(nonzero), ", ".join("0x%05X=0x%02X" % (a, b) for a, b in nonzero)))

        # trace 命中统计
        counts = {lbl: 0 for lbl, _ in targets}
        steps = 0
        if os.path.exists(trace):
            with open(trace, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    parts = ln.split()
                    if len(parts) < 2:
                        continue
                    try:
                        pc = int(parts[1], 16)
                    except ValueError:
                        continue
                    steps += 1
                    lbl = by_addr.get(pc)
                    if lbl:
                        counts[lbl] += 1

        lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        accepts = {}
        for ln in lines:
            am = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+)", ln)
            if am:
                v = am.group(1).upper()
                accepts[v] = accepts.get(v, 0) + 1
        d592 = sum(1 for ln in lines if "FR-A-D592:" in ln)
        info("dynamic", "trace steps=%d D592=%d accepts=%s" % (steps, d592, accepts))

        check("D1 门控链直接读取的块内字节终态全 0",
              not gate_nonzero,
              "gate_nonzero=%s" % ["0x%05X=0x%02X" % x for x in gate_nonzero])
        check("D2 窗口门控字节终态全 0",
              all(v == 0 for v in gate_bytes.values()),
              "bytes=%s" % gate_bytes)
        for lbl, cnt in counts.items():
            if lbl in ("t1_resume", "t1_aux_call", "init_call_1516",
                        "helper_a_17A0", "helper_b_17FC", "reg_1858",
                        "uart3_init_ad144"):
                check("边界：%s 仍未命中（cnt=%d）" % (lbl, cnt), cnt == 0,
                      "cnt=%d" % cnt)
        check("边界：Task1 入口 0x08133A 仅命中 1 次（R13 已闭环）",
              counts["task1_entry"] == 1, "cnt=%d" % counts["task1_entry"])
        check("R13 链：D592 事件 >= 1 次", d592 >= 1, "d592=%d" % d592)

        return {
            "low_block": ["0x%02X" % b for b in low],
            "other_nonzero": ["0x%05X=0x%02X" % (a, b) for a, b in other_nonzero],
            "gate_bytes": gate_bytes,
            "trace_hits": counts,
            "trace_steps": steps,
            "d592_events": d592,
            "accepts_by_vec": accepts,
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extra-secs", type=float, default=2.0)
    ap.add_argument("--static-only", action="store_true")
    a = ap.parse_args()

    if not os.path.isfile(FWA):
        print("FAIL  缺少固件: %s" % FWA)
        return 2

    data = load_firmware()
    static_analysis(data)

    dyn = None
    if not a.static_only:
        if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
            info("dynamic", "QEMU 不可执行，跳过动态: %s" % QEMU)
        else:
            last_exc = None
            for attempt in (1, 2):  # 偶发竞态重试一次
                try:
                    dyn = run_dynamic(a.extra_secs)
                    break
                except Exception as exc:
                    last_exc = exc
                    print("ERROR attempt %d: %s" % (attempt, exc), flush=True)
                    time.sleep(1.0)
            if dyn is None:
                print("FAIL  动态探针执行异常: %s" % last_exc)
                return 2

    ART_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "round": "R16", "subtask": "B",
        "date": "2026-12-24",
        "scope": "Task1 post-wai_flg gate chain + low port 0x40000..0x4005F census",
        "static": STATIC,
        "dynamic": dyn,
        "checks": {"pass": PASS, "fail": FAIL},
        "infos": INFOS,
    }
    (ART_DIR / "r16_task1_gates.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\nINFO  JSON: %s" % (ART_DIR / "r16_task1_gates.json"), flush=True)
    print("SUMMARY PASS=%d FAIL=%d" % (PASS, FAIL), flush=True)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
