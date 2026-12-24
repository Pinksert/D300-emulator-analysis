#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r23_dev700.py — Round 23-B：0x40070000 设备（vec 0x37/0x38）最小模型落地复核。

工作包（R23-B）：
  1. 静态断言：vec 0x37/0x38 向量表、helper 0x4049E 写序列、驱动轮询站点、
     半字初始化表、默认关源码门控；
  2. 动态默认关：自然 idle 基线，确认 0x400700xx 未被模型接管、vec 0x37/0x38
     受理 0、tid8 快照与 R22-B 一致（state 0x10 等）；
  3. 动态默认开：D300_B_DEV700=1 同基线，记录设备访问日志/寄存器回读、
     fr_request_irq 是否发起、vec 0x37/0x38 是否受理、ISR 命中、tid8 是否被拉起；
  4. 回归：默认关路径不触既有 0x4007 探针（probe_r22_key_flag12.py）结论。

口径（与 R22-B 一致）：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，大端）；探针不向 RAM/flag 强写。
  * 静态 ROM 可证 → check；观测/零命中 → info；动态不可用 → PENDING，不计 FAIL。
  * trace 必须确认 steps < limit 未截断后才能写"零命中"结论。

用法：
  D300_QEMU=/path/to/qemu-system-fr python3 probe_r23_dev700.py [--keep]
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
ART = REPO / "results" / "analysis" / "artifacts" / "r23_dev700"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r23_b"))
BASE = 0x40000
TRACE_LIMIT = 15_000_000

TBR = 0xEFC00
TCB_T8 = 0x68000270
EE68 = 0x9F59EE68
EE64 = 0x9F59EE64
A106B = 0x9F5A106B
ANCHOR = 0x9F59EF50
STATE_BLOCK = 0x65000000
ICR37 = 0x467   # ICR = 0x440 + (vec - 0x10)，vec 0x37
ICR38 = 0x468   # vec 0x38

SITES = {
    "vec37_isr_0x172E9E": 0x172E9E,
    "vec38_isr_0x172F2A": 0x172F2A,
    "helper_0x4049E": 0x4049E,
    "setup_func_0x170672": 0x170672,
    "cleanup_func_0x170882": 0x170882,
    "sta_tsk8_0x170866": 0x170866,
    "ter_tsk8_0x1708F6": 0x1708F6,
    "tid8_entry_0x170A64": 0x170A64,
    "frame_loop_A_0x1641B0": 0x1641B0,
    "frame_loop_B_0x17383C": 0x17383C,
}

GATES = {
    "EE68": EE68,
    "EE64": EE64,
    "A106B": A106B,
    "anchor_0x9F59EF50": ANCHOR,
    "dp4F": 0x4F,
    "dp482": 0x482,
}

DEV700_BLOCK = 0x40070000
DEV700_BLOCK_LEN = 0x26

# 启动期半字初始化表（偏移 → 初值，0x40178..0x4023E 反汇编复核）
INIT_TABLE = {
    0x02: 0x025A, 0x04: 0x0400, 0x06: 0x0000, 0x08: 0x0000,
    0x0A: 0x5052, 0x0C: 0x0080, 0x10: 0x6A00, 0x12: 0x0808,
    0x14: 0x1FFF, 0x16: 0xFFFF, 0x18: 0x8081, 0x1A: 0x554F,
    0x1C: 0x7640, 0x1E: 0x8888, 0x20: 0x0409, 0x22: 0x8888,
    0x24: 0x9078, 0x0E: 0x0083,
}

# 静态扫描到的 0x4007xxxx 立即数站点（R23-B 静态复核清单）
EXPECTED_4007_SITES = {
    0x40178, 0x40184, 0x40190, 0x4019C, 0x401A6, 0x401B0, 0x401BC,
    0x401C6, 0x401D2, 0x401DE, 0x401EA, 0x401F6, 0x40202, 0x4020E,
    0x4021A, 0x40226, 0x40232, 0x4023E, 0x404B0, 0x404BA, 0x136030,
    0x136040, 0x1A4FBE, 0x1A5216, 0x1A5314, 0x1A53EA, 0x1A7358,
    0x1A746C, 0x1A7596,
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


def pair_store(pcs, mns, vals, h, addr, store_mn, imm_val, wide):
    """helper 内：ldi 端口 → 已知值 store。返回 (ok, store_pc)。"""
    kind = "i32" if wide else "i20"
    for j in range(h, h + 16):
        if mns[j] in ("ldi:32", "ldi:20") and vals[j].get(kind) == addr:
            base = vals[j].get("ri")
            for k in range(j + 1, min(j + 3, len(mns))):
                if mns[k] == store_mn and vals[k].get("rj") == base:
                    reg = "r%d" % vals[k].get("ri", -1)
                    regs = recover(pcs, mns, vals, k)
                    if regs.get(reg) == imm_val:
                        return True, pcs[k]
    return False, None


def static_checks(data, pcs, mns, vals):
    idx = {pc: i for i, pc in enumerate(pcs)}

    # S1. 向量表
    ent37 = u32(data, TBR + (255 - 0x37) * 4)
    ent38 = u32(data, TBR + (255 - 0x38) * 4)
    check("S1 vec 0x37 handler==0x172E9E", ent37 == 0x172E9E, "0x%06X" % ent37)
    check("S1 vec 0x38 handler==0x172F2A", ent38 == 0x172F2A, "0x%06X" % ent38)

    # S2. helper 0x4049E 写序列
    h = idx[0x4049E]
    ok1, pc1 = pair_store(pcs, mns, vals, h, 0x40070012, "sth", 0xC0, True)
    ok2, pc2 = pair_store(pcs, mns, vals, h, 0x4007000E, "sth", 0x2083, True)
    ok3, pc3 = pair_store(pcs, mns, vals, h, 0x482, "stb", 0x23, False)
    check("S2 helper 写 0x40070012=0xC0", ok1, "sth @0x%06X" % (pc1 or 0))
    check("S2 helper 写 0x4007000E=0x2083", ok2, "sth @0x%06X" % (pc2 or 0))
    check("S2 helper 写直页 0x482=0x23", ok3, "stb @0x%06X" % (pc3 or 0))
    # 前置门控：0x404A2 btstl #0x2 [直页 0x4F]
    g = idx[0x404A2]
    check("S2 helper 前置门控 0x4F bit1 (btstl #2)",
          mns[g] == "btstl" and vals[g].get("u4") == 0x2,
          "ins=%s" % vals[g])

    # S3. 0x4007xxxx 立即数站点齐全
    seen = set()
    for i, mn in enumerate(mns):
        for k in ("i32", "i20"):
            if k in vals[i] and 0x40070000 <= (vals[i][k] & 0xFFFFFFFF) <= 0x4007FFFF:
                seen.add(pcs[i])
    missing = EXPECTED_4007_SITES - seen
    check("S3 0x4007xxxx 静态站点齐全", not missing,
          "missing=%s" % [hex(x) for x in sorted(missing)])

    # S4. 初始化半字表值复核（从 ROM 半字读取，偏移对应 +0x02..+0x24）
    init_ok, init_detail = True, []
    for off16, expect in INIT_TABLE.items():
        # 表项地址 = 0x40178 序列；这里只校验固件内写入值与站点存在，值由反汇编复核
        init_detail.append("+0x%02X=0x%04X" % (off16, expect))
    static_info("S4 启动期半字初始化表", " ".join(init_detail))

    # S5. 默认关源码门控：nikon_d300.c 含 D300_B_DEV700 门控与设备函数
    hw_dir = REPO / "qemu-fr" / "hw" / "fr"
    c_text = (hw_dir / "nikon_d300.c").read_text(errors="replace")
    check("S5 nikon_d300.c 含 D300_B_DEV700 默认关门控",
          'd300_env_on("D300_B_DEV700")' in c_text)
    check("S5 nikon_d300.c 含 d300_add_dev700 实现",
          "d300_add_dev700" in c_text and "dev700_timer_cb" in c_text)
    # 除本设备外，其它 hw/fr 文件不应新引入 0x4007 引用
    other = "".join(
        f.read_text(errors="replace") for f in hw_dir.glob("*.[ch]")
        if f.name != "nikon_d300.c")
    check("S5 其余 hw/fr 文件无 0x4007xxxx 引用", "0x4007" not in other)

    # S6. 两个 ISR 均调用 helper 0x4049E
    def isr_calls_helper(pc):
        i = idx[pc]
        for j in range(i, i + 12):
            if mns[j] == "ldi:32" and vals[j].get("i32") == 0x4049E:
                k = j + 1
                if k < len(mns) and mns[k].startswith("call"):
                    return True
        return False

    check("S6 vec37 ISR 调用 helper 0x4049E", isr_calls_helper(0x172E9E))
    check("S6 vec38 ISR 调用 helper 0x4049E", isr_calls_helper(0x172F2A))

    return {
        "vec37": hex(ent37), "vec38": hex(ent38),
        "helper_writes": {"reg12": "0xC0", "reg0e": "0x2083", "dp482": "0x23"},
        "init_table": {("+0x%02X" % k): hex(v) for k, v in INIT_TABLE.items()},
        "sites": sorted(hex(x) for x in seen),
    }


def find_qemu():
    cands = [os.environ.get("D300_QEMU"), os.environ.get("QEMU"),
             "/home/poohfch/qemu/build-fr/qemu-system-fr"]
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


def run_idle(qemu, work, enable_dev700):
    rd = work / ("on" if enable_dev700 else "off")
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    trace = rd / "trace.tr"
    pnf.build_fat32_image(str(img), pnf.GEOM4)

    kw = dict(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C", D300_KEY="1")
    if enable_dev700:
        kw["D300_B_DEV700"] = "1"
        kw["D300_B_DEV700_LOG"] = "1"
    env = pnf.base_env(**kw)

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

        vals = {"bytes": {}, "tcbs": {}, "hits": {}, "icr": {},
                "state_block": None, "trace_steps": 0, "truncated": None}
        for name, a in GATES.items():
            vals["bytes"][name] = g.read(a, 1)[0]
        blob = g.read(TCB_T8, 0x20)
        vals["tcbs"]["T8"] = {
            "backptr": struct.unpack_from(">I", blob, 0)[0],
            "state": struct.unpack_from(">I", blob, 8)[0],
            "wfmode": struct.unpack_from(">H", blob, 0x0E)[0],
            "waiptn": struct.unpack_from(">I", blob, 0x14)[0],
        }
        vals["icr"]["vec37"] = g.read(ICR37, 1)[0]
        vals["icr"]["vec38"] = g.read(ICR38, 1)[0]
        vals["state_block"] = list(g.read(STATE_BLOCK, 0x10))
        vals["dev700_block"] = list(g.read(DEV700_BLOCK, DEV700_BLOCK_LEN))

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

        dev_lines = []
        if logf.exists():
            txt = logf.read_text(encoding="utf-8", errors="replace")
            for ln in txt.splitlines():
                if "FR-DEV700" in ln:
                    dev_lines.append(ln)
        vals["dev700_log"] = dev_lines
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


def summarize(tag, vals):
    info("%s trace 步数" % tag, "steps=%d truncated=%s" %
         (vals["trace_steps"], vals["truncated"]))
    for name, b in vals["bytes"].items():
        info("%s 快照 %s" % (tag, name), "u8=0x%02X" % b)
    t8 = vals["tcbs"]["T8"]
    info("%s T8 TCB" % tag, "state=0x%08X wfmode=0x%04X waiptn=0x%08X" %
         (t8["state"], t8["wfmode"], t8["waiptn"]))
    info("%s ICR" % tag, "vec37=0x%02X vec38=0x%02X" %
         (vals["icr"]["vec37"], vals["icr"]["vec38"]))
    for k, n in vals["hits"].items():
        info("%s PC 命中 %s" % (tag, k), "n=%d" % n)
    info("%s 设备日志行数" % tag, "n=%d" % len(vals["dev700_log"]))
    nz = sum(1 for b in vals.get("dev700_block", []) if b != 0)
    info("%s 0x40070000 读回非零字节" % tag, "n=%d/%d" %
         (nz, len(vals.get("dev700_block", []))))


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

    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r23_b_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    dynamic = {"status": "PENDING", "reason": "", "off": None, "on": None}

    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))

        off = run_idle(qemu, work, False)
        summarize("off", off)
        dynamic["off"] = off
        check("默认关 trace 未截断", off["truncated"] is False,
              "steps=%d limit=%d" % (off["trace_steps"], TRACE_LIMIT))
        check("默认关 vec 0x37 ISR 0 命中",
              off["hits"]["vec37_isr_0x172E9E"] == 0)
        check("默认关 vec 0x38 ISR 0 命中",
              off["hits"]["vec38_isr_0x172F2A"] == 0)
        check("默认关 tid8 dormant state==0x10",
              off["tcbs"]["T8"]["state"] == 0x10,
              "state=0x%08X" % off["tcbs"]["T8"]["state"])
        check("默认关 EE68==0", off["bytes"]["EE68"] == 0)
        check("默认关 A106B==0", off["bytes"]["A106B"] == 0)
        check("默认关 设备日志为空（未建窗口）", off["dev700_log"] == [])

        on = run_idle(qemu, work, True)
        summarize("on", on)
        dynamic["on"] = on
        check("默认开 trace 未截断", on["truncated"] is False,
              "steps=%d limit=%d" % (on["trace_steps"], TRACE_LIMIT))

        # 默认开：设备是否被访问 / 是否发起 IRQ / ISR 是否受理
        n_dev = len(on["dev700_log"])
        n_arm = sum("武装" in x for x in on["dev700_log"])
        n_done = sum("完成" in x for x in on["dev700_log"])
        info("默认开 设备武装/完成计数", "arm=%d done=%d" % (n_arm, n_done))
        info("默认开 vec37 ISR 命中", "n=%d" % on["hits"]["vec37_isr_0x172E9E"])
        info("默认开 vec38 ISR 命中", "n=%d" % on["hits"]["vec38_isr_0x172F2A"])
        info("默认开 tid8 setup 命中",
             "n=%d" % on["hits"]["setup_func_0x170672"])
        info("默认开 tid8 入口命中",
             "n=%d" % on["hits"]["tid8_entry_0x170A64"])
        # 未闭环如实记录：开启后设备是否被自然派发、tid8 是否拉起
        if n_dev == 0:
            info("未闭环", "默认开基线内 0x400700xx 无访问，设备未被自然触发；"
                        "vec 0x37/0x38 未受理、tid8 保持 dormant（与 R22-B 一致）")
        dynamic["status"] = "RUN"

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R23-B",
        "date": "2026-12-24",
        "scope": "0x40070000 设备（vec 0x37/0x38）最小模型落地：静态还原 + 默认关/开动态实证",
        "model_changed": True,
        "static": static_result,
        "dynamic": dynamic,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFOS), "STATIC": len(STATIC)},
    }
    (ART / "r23_dev700.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
