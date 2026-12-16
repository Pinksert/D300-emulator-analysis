#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cop_diff.py —— 协处理器四条（copop / copld / copst / copsv）的 NOP 差分。

## 背景

这 4 条在固件里**没有真实实例**（按 2 字节步进扫到的全是数据区/立即数伪命中，
见 docs/insn-coverage.md §5.2），所以 insn_diff 的“从固件取真实字节”机制覆盖不到。
本工装在固件之外**按 cpu 定义的字段布局手工编码**，用同一个 stub 机制做差分：

* 编码（`emu/fr30.cpu:1585-1599` 的 cop-stub 宏 + `emu/fr30-opc.c` 的
  `ifmt_copop/copld/copst`）：
      32 位：OP1_9 OP2_F OP3_C/D/E/F  u4c:4  ccc:8  CRj:4  CRi:4
      半字首部：copop=0x9FC0  copld=0x9FD0  copst=0x9FE0  copsv=0x9FF0
      整字 = (0x9FC0/9FD0/9FE0/9FF0 << 16) | u4c<<16 | ccc<<8 | CRj<<4 | CRi
  每条用例构造后用 `TABLE.decode` 回读：mnem/base/4 字节/4 个字段必须全等。
* 两侧当前语义都是 **NOP**：
  Oracle `emu/fr_emu.py:932-934` 只 `unimpl_seen[mn] += 1` 后 return；
  QEMU `target/fr/insns-impl.c` 的 `trans_cop*` 直接 `return true`。
* 因此除了“与 Oracle 逐字段一致”（34 字段）之外，还**显式断言两侧都是 NOP**：
    - 寄存器 / PS / DR 均等于目标指令执行前（Oracle 在同一 stub 上停在
      `target_pc` 取得）；PC 恰好到 `loop_pc`；
    - 内存无写：Oracle 总线写日志全空且 RAM 窗口读回 0；QEMU 用
      `fr-cpu.memdump-*` dump 同一 RAM 窗口必须全 0；
    - 步数无变化：两侧执行完本条的 steps 等于同 setup 的 `nop` 对照组
      （QEMU 快照含 `steps`；Oracle 取 `c.steps`）；且 Oracle 前后只多 1 步；
    - Oracle 的 `unimpl_seen` 只增加 `{mnem: 1}`（stub 计数，非体系结构状态）。

## 用法（在 WSL 里跑；每次 QEMU 调用自行 flock 串行）

    python3 tools/cop_diff.py                 # 每条指令 8 组（共 32 组 + 1 组 nop 基线）
    python3 tools/cop_diff.py --cases 1       # coverage_ledger 用：每条 1 组
    python3 tools/cop_diff.py --cases 16 --seed 20261215
    python3 tools/cop_diff.py --only copop

退出码：0 = 全部 PASS；1 = 有失配/非 NOP；2 = 环境错误。
"""

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)                       # qemu-fr/
ROOT = os.path.dirname(SRC)                       # D300-emulator-analysis/
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "emu"))

import insn_diff as base                          # noqa: E402

QEMU = base.QEMU
BASE = base.BASE
ENTRY = base.ENTRY
TBR = base.TBR
MACHINE = base.MACHINE
M32 = base.M32

NAMES = ["copop", "copld", "copst", "copsv"]
OP_HALF = {"copop": 0x9FC0, "copld": 0x9FD0,
           "copst": 0x9FE0, "copsv": 0x9FF0}
OP_WORD = {
    "copop": 0x9FC00000, "copld": 0x9FD00000,
    "copst": 0x9FE00000, "copsv": 0x9FF00000,
}
OP3 = {"copop": 0xC, "copld": 0xD, "copst": 0xE, "copsv": 0xF}
# meta 里源/目标寄存器字段名（copld 的 j 侧叫 rjc，copst/copsv 的 i 侧叫 ric）
REG_FIELDS = {
    "copop": ("crj", "cri"),
    "copld": ("rjc", "cri"),
    "copst": ("crj", "ric"),
    "copsv": ("crj", "ric"),
}

# 默认 8 组字段池：u4c/ccc/regj/regi 各踩边界与典型位型
FIELD_POOL = [
    (0x0, 0x00, 0x0, 0x0),
    (0x1, 0x01, 0x1, 0x2),
    (0x2, 0x7F, 0x7, 0x8),
    (0x4, 0x80, 0x8, 0x7),
    (0x7, 0x55, 0x3, 0xC),
    (0x8, 0xAA, 0xC, 0x3),
    (0xE, 0xFE, 0xF, 0x1),
    (0xF, 0xFF, 0x4, 0xF),
]

MEM_ADDR = 0x00002000
MEM_LEN = 0x40
QEMU_LOCK = os.environ.get("QEMU_LOCK", "/home/poohfch/d300work/qemu.lock")
DEFAULT_TIMEOUT = 30.0


# --------------------------------------------------------------- 编码 / stub
def encode_cop(mnem, u4c, ccc, regj, regi):
    """按字段拼 32 位编码，并用 TABLE.decode 回读校验。返回 (bytes, errors)。"""
    errs = []
    rj_name, ri_name = REG_FIELDS[mnem]
    vals = {"u4c": u4c, "ccc": ccc, rj_name: regj, ri_name: regi}
    raw = base.encode(mnem, vals)
    if len(raw) != 4:
        return raw, ["编码长度 %d != 4" % len(raw)]
    word = int.from_bytes(raw, "big")
    want = OP_WORD[mnem] | (u4c << 16) | (ccc << 8) | (regj << 4) | regi
    if word != want:
        errs.append("编码 0x%08X != 布局公式 0x%08X" % (word, want))
    r = base.decode_word(raw, 0)
    if r is None:
        return raw, errs + ["TABLE.decode 不识别 0x%08X" % word]
    dmn, dbase, dvals, dsize, dword = r
    if dmn != mnem or dbase != OP_HALF[mnem] or dsize != 4 or dword != word:
        errs.append("回读不符：%s/0x%04X/size=%d/0x%08X"
                    % (dmn, dbase, dsize, dword))
    for k, v in (("u4c", u4c), ("ccc", ccc),
                 (rj_name, regj), (ri_name, regi)):
        if dvals.get(k) != v:
            errs.append("字段 %s 回读=%r 预期 %r" % (k, dvals.get(k), v))
    if dvals.get("op1") != 9 or dvals.get("op2") != 15 or dvals.get("op3") != OP3[mnem]:
        errs.append("固定字段 op1/op2/op3=%r/%r/%r 预期 9/15/%d"
                    % (dvals.get("op1"), dvals.get("op2"),
                       dvals.get("op3"), OP3[mnem]))
    return raw, errs


def build_stub(mnem, raw, target_base, state):
    """setup（同 insn_diff：PS/MDH/MDL + r0..r15）+ 目标 + bra . 自环。

    返回 (stub, target_pc, loop_pc, checks)。checks 的 target 期望 base 用
    target_base（32 位 cop 的 TABLE.decode 返回高 16 位模式 0x9FC0 等）。
    """
    b = bytearray()
    checks = []

    def emit(wbytes, want_mnem, want_base, tag):
        off = len(b)
        b.extend(wbytes)
        checks.append((off, want_mnem, want_base, tag))

    for val, dr in ((state["ps"], "ps"), (state["mdh"], "mdh"),
                    (state["mdl"], "mdl")):
        emit(base.encode("ldi32", {"ri": 0, "i32": val}),
             "ldi:32", 0x9F80, "ldi32->" + dr)
        if dr == "ps":
            emit(base.encode("mov2ps", {"ri": 0}), "mov", 0x0710, "mov r0,PS")
        else:
            rs1 = 4 if dr == "mdh" else 5
            emit(base.encode("mov2dr", {"rs1": rs1, "ri": 0}),
                 "mov", 0xB300, "mov r0,DR%d" % rs1)
    for i in range(16):
        emit(base.encode("ldi32", {"ri": i, "i32": state["r"][i]}),
             "ldi:32", 0x9F80, "ldi32 r%d" % i)

    target_pc = BASE + len(b)
    emit(raw, mnem, target_base, "TARGET")
    loop_pc = BASE + len(b)
    emit(base.encode("bra", {"label9": 0xFF}), "bra", 0xE000, "bra .")
    return bytes(b), target_pc, loop_pc, checks


def verify_stub(stub, checks):
    for off, want_mnem, want_base, tag in checks:
        r = base.decode_word(stub, off)
        if r is None:
            return "@0x%08X (%s) 解码失败" % (BASE + off, tag)
        mnem, b, _vals, _size, _word = r
        if mnem != want_mnem or b != want_base:
            return ("@0x%08X (%s) 解成 %s/0x%X，预期 %s/0x%X"
                    % (BASE + off, tag, mnem, b, want_mnem, want_base))
    return None


# --------------------------------------------------------------- 运行
def oracle_run(stub_path, stop_pc, max_steps=400):
    """同一 stub 在 Oracle 停在 stop_pc；返回 (state|None, info)。"""
    from frbox.machine import create

    m = create(MACHINE)
    m.reset()
    m.load(stub_path)
    c = m.cpu
    c.pc = ENTRY
    c.dr[0] = TBR
    c.run(max_steps=max_steps, stop_addrs=[stop_pc])
    info = {
        "pc": c.pc & M32,
        "steps": c.steps,
        "unimpl": dict(c.unimpl_seen),
        "halted": c.halted,
        "halt_reason": c.halt_reason,
        "writes": (len(m.bus.all_writes), len(m.bus.io_writes),
                   len(m.bus.writes_to_rom), len(m.bus.unmapped_writes)),
        "mem": bytes(m.bus.rd(MEM_ADDR + i, 1) & 0xFF for i in range(MEM_LEN)),
    }
    if (c.pc & M32) != stop_pc or c.halted:
        return None, info
    st = {
        "pc": c.pc & M32,
        "r": [x & M32 for x in c.r],
        "ps": {
            "c": c.c, "v": c.v, "z": c.z, "n": c.n, "i": c.i, "s": c.s,
            "t": c.t_, "d0": c.d0, "d1": c.d1, "ilm": c.ilm,
            "word": c.ps & M32,
        },
        "dr": {
            "tbr": c.dr[0] & M32, "rp": c.dr[1] & M32,
            "ssp": c.dr[2] & M32, "usp": c.dr[3] & M32,
            "mdh": c.mdh & M32, "mdl": c.mdl & M32,
        },
    }
    return st, info


def qemu_run(stub_path, loop_pc, dump_path, mem_path, timeout):
    """flock 串行跑一次 QEMU；返回 (norm_state|None, steps|None, mem|None, err)。"""
    env = dict(os.environ)
    env["D300_BOOT_STUB"] = "1"
    for p in (dump_path, mem_path):
        if os.path.exists(p):
            os.unlink(p)
    qcmd = [
        QEMU, "-M", MACHINE, "-bios", stub_path,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-global", "fr-cpu.dump-at=0x%X" % loop_pc,
        "-global", "fr-cpu.dump-file=%s" % dump_path,
        "-global", "fr-cpu.memdump-file=%s" % mem_path,
        "-global", "fr-cpu.memdump-addr=0x%X" % MEM_ADDR,
        "-global", "fr-cpu.memdump-len=0x%X" % MEM_LEN,
    ]
    # 每次 QEMU 调用都持同一把锁串行；timeout ≤ 60s（默认 30s）
    cmd = ["flock", "-w", "180", QEMU_LOCK,
           "timeout", "--foreground", "%ds" % int(round(timeout))] + qcmd
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True,
                           timeout=timeout + 15)
    except subprocess.TimeoutExpired:
        return None, None, None, "qemu 超时（%.0fs，flock 或 timeout 卡住）" % timeout
    if p.returncode != 0:
        tail = (p.stderr or p.stdout or "").strip().splitlines()[-3:]
        return None, None, None, "qemu rc=%d %s" % (p.returncode, " | ".join(tail))
    if not os.path.exists(dump_path):
        return None, None, None, "没有 dump 文件（dump-at 0x%X 没命中？）" % loop_pc
    snap = json.load(open(dump_path, encoding="utf-8"))
    if not os.path.exists(mem_path):
        return None, None, None, "没有 memdump 文件"
    mem = open(mem_path, "rb").read()
    return base.qemu_state_norm(snap), snap.get("steps"), mem, None


# --------------------------------------------------------------- 判定
def make_state(seed, k):
    return base.rand_state(random.Random(seed * 1000003 + k), k, mem_like=False)


def field_case(k, rnd):
    if k < len(FIELD_POOL):
        return FIELD_POOL[k]
    return (rnd.randrange(16), rnd.randrange(256),
            rnd.randrange(16), rnd.randrange(16))


def state_diff(a, b):
    """只比较寄存器/PS/DR（不看 pc），返回字段名列表。"""
    out = []
    if a["r"] != b["r"]:
        out.append("r")
    if a["ps"] != b["ps"]:
        out.append("ps")
    if a["dr"] != b["dr"]:
        out.append("dr")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=8,
                    help="每条指令用例数（默认 8；coverage_ledger 传 1）")
    ap.add_argument("--seed", type=int, default=20261215)
    ap.add_argument("--only", default=None,
                    help="只跑这些指令（逗号分隔：copop,copld,copst,copsv）")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                    help="单次 QEMU 的 timeout 秒数（≤60）")
    ap.add_argument("--max-fail-print", type=int, default=12)
    args = ap.parse_args()

    if args.timeout > 60:
        raise SystemExit("--timeout 必须 ≤60s")
    if not os.path.exists(QEMU):
        raise SystemExit("找不到 qemu-system-fr：%s" % QEMU)

    names = [x.strip() for x in args.only.split(",") if x.strip()] if args.only else list(NAMES)
    bad = [n for n in names if n not in NAMES]
    if bad:
        raise SystemExit("未知助记符：%s（只有 %s）" % (bad, NAMES))

    workbase = os.path.expanduser("~/d300work")
    os.makedirs(workbase, exist_ok=True)
    work = tempfile.mkdtemp(prefix="cov5_cop_", dir=workbase)
    t0 = time.time()
    try:
        for nm in names:
            if int(base.META[nm]["base"], 16) != OP_WORD[nm]:
                raise SystemExit("meta base 不符 %s: %s != 0x%08X"
                                 % (nm, base.META[nm]["base"], OP_WORD[nm]))

        # ---- nop 基线（同 setup，目标换成 nop）：取两侧标准步数 ----
        nop_raw = base.encode("nop")
        nop_r = base.decode_word(nop_raw, 0)
        if not nop_r or nop_r[0] != "nop":
            raise SystemExit("nop 编码自检失败")
        bstate = make_state(args.seed, 4)
        bstub, btpc, blpc, bchecks = build_stub(
            "nop", nop_raw, nop_r[1], bstate)
        berr = verify_stub(bstub, bchecks)
        if berr:
            raise SystemExit("nop 基线 stub 自检失败：%s" % berr)
        bsp = os.path.join(work, "baseline_nop.bin")
        with open(bsp, "wb") as f:
            f.write(bstub)
        bbefore, bbinfo = oracle_run(bsp, btpc)
        bafter, bainfo = oracle_run(bsp, blpc)
        if bbefore is None or bafter is None:
            raise SystemExit("nop 基线 Oracle 没跑到断点：%r / %r"
                             % (bbinfo, bainfo))
        bq, bqsteps, bqmem, bqerr = qemu_run(
            bsp, blpc, bsp[:-4] + ".json", bsp[:-4] + ".mem", args.timeout)
        if bqerr or bq is None:
            raise SystemExit("nop 基线 QEMU 失败：%s" % bqerr)
        if bq["pc"] != blpc:
            raise SystemExit("nop 基线 QEMU pc=0x%08X != 0x%08X" % (bq["pc"], blpc))
        base_osteps = bainfo["steps"]
        base_qsteps = bqsteps
        if base_osteps != bbinfo["steps"] + 1:
            raise SystemExit("nop 基线 Oracle 步数不自洽：before=%d after=%d"
                             % (bbinfo["steps"], base_osteps))
        if len(bqmem) != MEM_LEN or any(bqmem):
            raise SystemExit("nop 基线 QEMU memdump 非零/长度异常")
        if any(bainfo["writes"]) or any(bainfo["mem"]):
            raise SystemExit("nop 基线 Oracle 内存非零/有写日志：%r"
                             % (bainfo["writes"],))
        if state_diff(bbefore, bafter):
            raise SystemExit("nop 基线 Oracle 自身不是 NOP：%s"
                             % state_diff(bbefore, bafter))

        per = {nm: [0, 0] for nm in names}
        fail_detail = []
        brnd = random.Random(args.seed)

        for nm in names:
            for k in range(args.cases):
                u4c, ccc, regj, regi = field_case(k, brnd)
                state = make_state(args.seed, k)
                errs = []
                raw, eenc = encode_cop(nm, u4c, ccc, regj, regi)
                errs.extend(eenc)
                word = int.from_bytes(raw, "big")
                stub, tpc, lpc, checks = build_stub(
                    nm, raw, OP_HALF[nm], state)
                e = verify_stub(stub, checks)
                if e:
                    errs.append("stub 回读：" + e)
                sp = os.path.join(work, "%s_%02d.bin" % (nm, k))
                with open(sp, "wb") as f:
                    f.write(stub)

                before, binfo = oracle_run(sp, tpc)
                after, ainfo = oracle_run(sp, lpc)
                q, qsteps, qmem, qerr = qemu_run(
                    sp, lpc, sp[:-4] + ".json", sp[:-4] + ".mem",
                    args.timeout)

                if before is None:
                    errs.append("Oracle 没到 target_pc：%r" % (binfo,))
                if after is None:
                    errs.append("Oracle 没到 loop_pc：%r" % (ainfo,))
                if qerr:
                    errs.append("QEMU：" + qerr)
                if errs:
                    per[nm][1] += 1
                    fail_detail.append((nm, k, u4c, ccc, regj, regi,
                                        state, errs, None))
                    continue

                # 1) 34 字段差分（pc + r0..r15 + PS 11 位 + DR 6 项）
                d = base.diff_states(q, after)
                if d:
                    errs.append("34 字段失配 %s" % d)
                # 2) NOP：两侧均不改寄存器 / PS / DR
                for side, st in (("Oracle", after), ("QEMU", q)):
                    sd = state_diff(before, st)
                    if sd:
                        errs.append("%s 改了 %s（非 NOP）" % (side, sd))
                if before["pc"] != tpc:
                    errs.append("执行前 pc=0x%08X != target 0x%08X"
                                % (before["pc"], tpc))
                if after["pc"] != lpc or q["pc"] != lpc:
                    errs.append("执行后 pc Oracle=0x%08X QEMU=0x%08X != loop 0x%08X"
                                % (after["pc"], q["pc"], lpc))
                # 3) 步数：等于 nop 基线；Oracle 只多 1 步
                if ainfo["steps"] != binfo["steps"] + 1:
                    errs.append("Oracle 步数 before=%d after=%d（应 +1）"
                                % (binfo["steps"], ainfo["steps"]))
                if ainfo["steps"] != base_osteps:
                    errs.append("Oracle 步数=%d != nop 基线 %d"
                                % (ainfo["steps"], base_osteps))
                if qsteps != base_qsteps:
                    errs.append("QEMU steps=%r != nop 基线 %r"
                                % (qsteps, base_qsteps))
                # 4) Oracle stub 计数：只增加 {nm: 1}
                if binfo["unimpl"]:
                    errs.append("Oracle 执行前 unimpl 非空：%r" % (binfo["unimpl"],))
                if ainfo["unimpl"] != {nm: 1}:
                    errs.append("Oracle 执行后 unimpl=%r != {%r: 1}"
                                % (ainfo["unimpl"], nm))
                if ainfo["halted"] or after is None:
                    errs.append("Oracle halted：%s" % ainfo["halt_reason"])
                # 5) 内存无变化：Oracle 无写日志且 RAM 窗口 0；QEMU dump 全 0
                if any(ainfo["writes"]):
                    errs.append("Oracle 有内存写日志（ram/io/rom/unmapped）=%r"
                                % (ainfo["writes"],))
                if any(ainfo["mem"]):
                    errs.append("Oracle RAM 窗口 0x%X..+0x%X 非零"
                                % (MEM_ADDR, MEM_LEN))
                if qmem is None or len(qmem) != MEM_LEN or any(qmem):
                    errs.append("QEMU memdump 窗口 0x%X..+0x%X 非零/长度异常"
                                % (MEM_ADDR, MEM_LEN))

                if errs:
                    per[nm][1] += 1
                    fail_detail.append((nm, k, u4c, ccc, regj, regi,
                                        state, errs, d))
                else:
                    per[nm][0] += 1

        dt = time.time() - t0
        total_ok = sum(v[0] for v in per.values())
        total = sum(v[0] + v[1] for v in per.values())
        print("协处理器四条 NOP 差分（手工编码 32 位；无固件真实实例）")
        print("编码：0x9FC0/9FD0/9FE0/9FF0<<16 | u4c<<16 | ccc<<8 | regj<<4 | regi；"
              "每条均用 TABLE.decode 回读校验")
        print("用例：%d 条 × %d 组 = %d 组；种子 seed=%d；QEMU 串行（flock）耗时 %.2fs"
              % (len(names), args.cases, total, args.seed, dt))
        print("nop 基线：QEMU steps=%s，Oracle steps=%d；内存窗口 0x%X+0x%X 全 0"
              % (base_qsteps, base_osteps, MEM_ADDR, MEM_LEN))
        print("NOP 判据：34 字段一致 + 寄存器/PS/DR 不变 + PC 到 loop + "
              "内存写日志为空/dump 全 0 + 步数等于 nop 基线")
        print("\n逐助记符通过表：")
        for nm in names:
            ok, bad = per[nm]
            print("  %-12s %2d/%-2d  %s"
                  % (nm, ok, ok + bad, "PASS" if bad == 0 else "FAIL"))
        if fail_detail:
            print("\n失配/非 NOP 明细（前 %d 组）："
                  % min(len(fail_detail), args.max_fail_print))
            for nm, k, u4c, ccc, regj, regi, state, errs, d in \
                    fail_detail[:args.max_fail_print]:
                print("--- %s #%d u4c=0x%X ccc=0x%02X regj=%d regi=%d "
                      "ps=0x%08X mdh=0x%08X mdl=0x%08X"
                      % (nm, k, u4c, ccc, regj, regi,
                         state["ps"], state["mdh"], state["mdl"]))
                for e in errs:
                    print("    " + e)
                if d:
                    for field, qv, ov in d:
                        print("    %-10s qemu=%s oracle=%s"
                              % (field, base.fmt(qv), base.fmt(ov)))
        print("\n合计：%d/%d 组一致且两侧均为 NOP" % (total_ok, total))
        if total_ok != total or total == 0:
            print("FAIL：有失配或非 NOP 行为（见上）")
            return 1
        print("PASS：copop/copld/copst/copsv 与 Oracle 34 字段一致，且两侧均为 NOP")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
