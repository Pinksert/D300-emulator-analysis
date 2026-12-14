#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""branch_diff.py —— 条件分支差分：QEMU 与 Oracle 在同一起点执行「设标志 → 分支」。

## 为什么需要它

`tools/insn_diff.py` 要求「目标指令执行完之后有唯一下一条 PC」，所以只能覆盖
非控制流指令。条件分支恰恰没有：它执行完下一条 PC 由条件决定（两个方向），
且部分变体带延迟槽。本工装把“方向”变成显式坐标：

    stub: 设 PS/MDH/MDL + 设 r0..r15 → cmpi #u4,rN 造确定标志 →
          <目标条件分支> → 延迟槽(仅 :d) → 在**预期下一条 PC** 放 bra . 自环
    QEMU:  -global fr-cpu.dump-at=<预期下一条 PC>（翻译到该条时导出状态并退出）
    Oracle: frbox.machine.create('d300-b') + load(同一 stub) + run(stop_addrs=[预期 PC])

预期下一条 PC 以 `emu/fr_emu.py` 的实现为准（不是照手册猜）：

* 分支目标 `tgt = branch_pc + 2 + sx(rel9, 8) * 2`
  （`fr_emu.py` 第 850 行；`rel9` 是 8 位有符号，缩放到 2 字节）。
* 非延迟分支（`bgt/bhi/ble/bls/blt/bn/bno/bnv/bp/bv`）：
  - **taken**   → 下一条 PC = `tgt`
  - **not-taken** → 下一条 PC = `branch_pc + 2`
* 延迟分支（助记符带 `:d`：`bcd/beqd/bged/bhid/bled/blsd/bncd/bnod/bnvd/bvd`）：
  延迟槽在 `branch_pc + 2` 先执行一条 `nop`，然后：
  - **taken**   → 下一条 PC = `tgt`
  - **not-taken** → 下一条 PC = `branch_pc + 4`

## 判据（三层，缺一不可）

a. QEMU 真的 dump 到：有 dump 文件、非超时、快照 `steps > 0`；
b. dump 快照的 `pc` 等于预期下一条 PC；
c. 与 Oracle 同一 stub 跑出的 **34 个字段全等**（pc + r0..r15 + PS 11 位 + DR 6 项）。

## 判别力保证

* 每个方向用单独一份 stub，**在非预期方向的落点也放了 `bra .` 自环做护栏**：
  - taken stub：`branch_pc + 2`（仅 :d 的延迟槽是 nop 之后的 fallthrough）放护栏；
  - not-taken stub：`tgt` 放护栏。
  这样若 QEMU 或 Oracle 走错方向，会停在护栏自环上、永远到不了 dump-at，
  工装必然 FAIL（超时/没 dump），不会因为“填充 nop 顺路滑到目标”假通过。
* `--negctl <name>`：故意把**预期 PC 写错一个方向**（拿另一方向的 PC 当预期），
  必须 FAIL。这是本工装的区分力自测。

## 指令字节来源（不手写机器码）

* **目标分支**：在 `data/B3000111.bin` 里按 2 字节步进用 `TABLE.decode` 扫出的
  真实实例，原样取 `(word, size)`；只用位移为正且 `tgt > fallthrough` 的实例
  （否则两个方向落到同一 PC，方向不可分；也避免目标落回 setup 区）。
* **标志设置 `cmp #u4,Ri`（`cmpi`）**：同样取固件里存在的真实实例；只用 `u4 >= 1`
  的实例（这样 `C=1` / `V=1` 等标志状态都能由一个减法造出）。
  仅改写被比较寄存器的**初始值** `r[ri]`，不改 `cmpi` 本身字节。
* **延迟槽 / 填充**：固件里真实存在的 `nop`（`0x9FA0`，从固件扫到）。
* **自环停机点**：`bra .`，与 `insn_diff.py` 同一写法（`encode("bra", {"label9": 0xFF})`），
  并用 `verify_stub` 回读校验每条 stub 指令。

## 用法（WSL 里跑）

```bash
python3 tools/branch_diff.py                         # 20 条 × 双向，每方向 8 组
python3 tools/branch_diff.py --demo beqd             # 最小闭环（打印完整命令与两侧状态）
python3 tools/branch_diff.py --only beqd --cases 4
python3 tools/branch_diff.py --negctl beqd           # 区分力自测（写错方向必须 FAIL）
```

退出码：0 = 全部一致（或 --negctl 按预期 FAIL）；1 = 有失配；2 = 用法/环境错误。
"""

import argparse
import json
import os
import random
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
sys.path.insert(0, HERE)

import insn_diff as base                               # noqa: E402

META = base.META
FW_PATH = base.FW_PATH
QEMU = base.QEMU
WORK = os.environ.get("BRANCH_DIFF_WORK",
                      os.path.expanduser("~/d300work/branch_diff"))
BASE = base.BASE

# 本任务目标：insn_diff 实测做不了的 **21** 条条件分支（延迟 :d 与非延迟混合）
# 2026-12-15：原先这里漏了 `bge`（20 条）—— 由 `tools/coverage_ledger.py` 的总账发现：
# 168 条里剩 9 条无验收，其中 1 条正是 bge。补上后 21/21。
DEFAULT_NAMES = [
    "bcd", "beqd", "bge", "bged", "bgt", "bhi", "bhid", "ble", "bled",
    "bls", "blsd", "blt", "bn", "bncd", "bno", "bnod", "bnv",
    "bnvd", "bp", "bv", "bvd",
]

M32 = 0xFFFFFFFF
DIRECTIONS = ("taken", "not-taken")

# 四种由单条 `cmpi #u4,Ri`（u4>=1）必可达的标志状态。
# kinds -> (C, Z, N, V)；具体 Ri 初值按 u4 计算（见 flag_operand）。
FLAG_KINDS = ("pos", "zero", "neg", "ovf")
FLAGS_OF = {
    "pos":  (0, 0, 0, 0),      # Ri = u4+1 : 正且非零
    "zero": (0, 1, 0, 0),      # Ri = u4   : 结果为 0
    "neg":  (1, 0, 1, 0),      # Ri = u4-1 : 借位、负
    "ovf":  (0, 0, 0, 1),      # Ri = 0x80000000 : 有符号溢出
}


def flag_operand(kind, u4):
    """给定 cmp 的立即数 u4（>=1），返回能让 cmp 产生 kind 标志的 Ri 初值。"""
    if kind == "pos":
        return (u4 + 1) & M32
    if kind == "zero":
        return u4 & M32
    if kind == "neg":
        return (u4 - 1) & M32
    if kind == "ovf":
        return 0x80000000
    raise ValueError(kind)


def cmp_flags(ri_val, u4):
    """按 emu/fr_emu.py::_sub(ri_val, u4) 算 (C,Z,N,V)，用于自检派生值。"""
    a, b = ri_val & M32, u4 & M32
    s = a + (b ^ M32) + 1
    r = s & M32
    c = 0 if s > M32 else 1
    v = 1 if ((a ^ b) & (a ^ r) & 0x80000000) else 0
    z = 1 if r == 0 else 0
    n = (r >> 31) & 1
    return c, z, n, v


def cond_eval(cc, c, z, n, v):
    """与 emu/fr_emu.py:841-847 的条件字典同式。"""
    cond = {
        "ra": True, "no": False,
        "eq": bool(z), "ne": not z,
        "c": bool(c), "nc": not c,
        "n": bool(n), "p": not n,
        "v": bool(v), "nv": not v,
        "lt": bool(v ^ n), "ge": not (v ^ n),
        "le": bool((v ^ n) or z), "gt": not ((v ^ n) or z),
        "ls": bool(c or z), "hi": not (c or z),
    }.get(cc)
    if cond is None:
        raise ValueError("未知条件码 %r" % cc)
    return cond


def branch_info(fw, name):
    """返回分支元信息与固件可用实例列表。"""
    e = META[name]
    mnem = e["mnemonic"]
    delayed = mnem.endswith(":d")
    cc = mnem.split(":")[0][1:]
    good = []
    for off, word, size, _vals in fw.instances(name):
        r = base.decode_word(fw.raw, off)
        if r is None:
            continue
        m, b, vals, sz, w = r
        if m != mnem or b != int(e["base"], 16):
            continue
        disp = base.fr_emu.sx(vals["rel9"], 8)
        tgt_rel = 2 + 2 * disp                 # 相对 branch_pc（fr_emu.py:850）
        fall_rel = 4 if delayed else 2
        if tgt_rel <= fall_rel:
            continue                           # 方向不可分或目标落在分支前
        good.append({"off": off, "word": word, "size": size,
                     "disp": disp, "tgt_rel": tgt_rel})
    return {"name": name, "mnemonic": mnem, "base": int(e["base"], 16),
            "delayed": delayed, "cc": cc, "insts": good}


def setup_pools(fw):
    """收集固件里的 cmpi 与 nop 真实实例。"""
    cmp_pool = []
    seen = set()
    for off, word, size, _vals in fw.instances("cmpi"):
        r = base.decode_word(fw.raw, off)
        if r is None:
            continue
        mnem, b, vals, sz, w = r
        if mnem != "cmp" or b != 0xA800:
            continue
        if vals["u4"] < 1:
            continue
        if word in seen:
            continue
        seen.add(word)
        cmp_pool.append({"word": word, "size": size,
                         "u4": vals["u4"], "ri": vals["ri"]})
    nops = []
    for off, word, size, _vals in fw.instances("nop"):
        r = base.decode_word(fw.raw, off)
        if r and r[0] == "nop":
            nops.append((word, size))
            break
    if not nops:
        raise SystemExit("固件里找不到 nop 实例")
    # 延迟槽指令：固件里的真实 addn（不改标志，只改一个寄存器，便于验证延迟槽确实执行了）
    delays = []
    for off, word, size, _vals in fw.instances("addn"):
        r = base.decode_word(fw.raw, off)
        if r and r[0] == "addn" and r[3] == 2:
            delays.append({"word": word, "size": size,
                           "rj": r[2]["rj"], "ri": r[2]["ri"]})
            break
    if not delays:
        raise SystemExit("固件里找不到 addn 实例（延迟槽用）")
    return cmp_pool, nops[0], delays[0]


class StubBuilder:
    def __init__(self, fw, nop_word, nop_size, delay_inst):
        self.fw = fw
        self.nop_word = nop_word
        self.nop_size = nop_size
        self.delay_inst = delay_inst
        self.checks = []

    def emit_check(self, buf, word_bytes, want_mnem, want_base, tag):
        off = len(buf)
        buf.extend(word_bytes)
        self.checks.append((off, want_mnem, want_base, tag))

    def emit_nop(self, buf, tag):
        self.emit_check(buf, self.fw.word_bytes(self.nop_word, self.nop_size),
                        "nop", 0x9FA0, tag)

    def emit_delay(self, buf):
        # 延迟槽：真实 addn（rj,ri 来自固件实例），nop 之外的“可识别”副作用
        self.emit_check(buf, self.fw.word_bytes(self.delay_inst["word"],
                                                self.delay_inst["size"]),
                        "addn", 0xA200, "DELAY(addn r%d,r%d)"
                        % (self.delay_inst["rj"], self.delay_inst["ri"]))

    def emit_loop(self, buf, tag):
        # 与 insn_diff.build_stub 同一自环写法：bra .（label9=0xFF）
        self.emit_check(buf, base.encode("bra", {"label9": 0xFF}),
                        "bra", 0xE000, tag)

    def build(self, info, state, inst, cmp_inst, direction, flag_kind):
        """构造一份 stub。返回 (stub_bytes, branch_pc, expected_pc, check_list)。"""
        self.checks = []
        b = bytearray()

        # ---- 与 insn_diff.build_stub 同形的基础状态装载 ----
        for val, dr in ((state["ps"], "ps"), (state["mdh"], "mdh"),
                        (state["mdl"], "mdl")):
            self.emit_check(b, base.encode("ldi32", {"ri": 0, "i32": val}),
                            "ldi:32", 0x9F80, "ldi32->%s" % dr)
            if dr == "ps":
                self.emit_check(b, base.encode("mov2ps", {"ri": 0}),
                                "mov", 0x0710, "mov r0,PS")
            else:
                rs1 = 4 if dr == "mdh" else 5
                self.emit_check(b, base.encode("mov2dr", {"rs1": rs1, "ri": 0}),
                                "mov", 0xB300, "mov r0,DR%d" % rs1)
        for i in range(16):
            self.emit_check(b, base.encode("ldi32", {"ri": i, "i32": state["r"][i]}),
                            "ldi:32", 0x9F80, "ldi32 r%d" % i)

        # ---- 标志设置：真实固件里的 cmpi 字节 ----
        self.emit_check(b, self.fw.word_bytes(cmp_inst["word"], cmp_inst["size"]),
                        "cmp", 0xA800,
                        "cmpi #%d,r%d" % (cmp_inst["u4"], cmp_inst["ri"]))

        # ---- 目标分支（固件真实字节）----
        branch_pc = BASE + len(b)
        self.emit_check(b, self.fw.word_bytes(inst["word"], inst["size"]),
                        info["mnemonic"], info["base"], "BRANCH")
        target_pc = branch_pc + inst["disp"] * 2 + 2
        fall_pc = branch_pc + (4 if info["delayed"] else 2)
        expected_pc = target_pc if direction == "taken" else fall_pc

        if direction == "not-taken":
            if info["delayed"]:
                self.emit_delay(b)
            # 预期的下一条 PC：自环停机点
            assert BASE + len(b) == fall_pc
            self.emit_loop(b, "LOOP(expected)")
            # 护栏：若错误地 taken，会落到 target_pc 的自环上
            while BASE + len(b) < target_pc:
                self.emit_nop(b, "PAD")
            if BASE + len(b) == target_pc:
                self.emit_loop(b, "GUARD(taken)")
        else:
            if info["delayed"]:
                self.emit_delay(b)
                assert BASE + len(b) == fall_pc
                # 护栏：若错误地 not-taken，会掉进这里的自环
                self.emit_loop(b, "GUARD(not-taken)")
            else:
                # 非延迟分支的 fallthrough = branch_pc+2，同样放护栏
                assert BASE + len(b) == fall_pc
                self.emit_loop(b, "GUARD(not-taken)")
            # 填充到目标（taken 时不会经过）
            while BASE + len(b) < target_pc:
                self.emit_nop(b, "PAD")
            assert BASE + len(b) == target_pc
            self.emit_loop(b, "LOOP(expected)")

        return bytes(b), branch_pc, expected_pc, list(self.checks)


def run_qemu(sp, expected_pc, dump_path, timeout):
    """复用 insn_diff.qemu_state（内部带 D300_BOOT_STUB=1）。
    返回 (归一化快照, 命令, 错误, 原始 steps)。"""
    snap, cmd, err = base.qemu_state(sp, expected_pc, dump_path, timeout=timeout)
    if err:
        return None, cmd, err, None
    steps = int(snap.get("steps", 0))
    if steps <= 0:
        return None, cmd, "qemu 有 dump 但 steps=%s（没真正执行到预期 PC？）" % steps, steps
    if int(snap.get("pc", -1)) != expected_pc:
        return None, cmd, "qemu dump 的 pc=0x%X != 预期 0x%X" % (
            int(snap.get("pc", -1)), expected_pc), steps
    return base.qemu_state_norm(snap), cmd, None, steps


def build_cases(args, fw, infos, cmp_pool, nop_pair, delay_inst):
    rnd = random.Random(args.seed)
    builder = StubBuilder(fw, nop_pair[0], nop_pair[1], delay_inst)
    os.makedirs(WORK, exist_ok=True)
    stubdir = os.path.join(WORK, "stubs")
    if os.path.isdir(stubdir):
        shutil.rmtree(stubdir)
    os.makedirs(stubdir)

    cases = []
    skipped = []
    build_errs = []
    for name_idx, name in enumerate(infos):
        info = infos[name]
        if not info["insts"]:
            skipped.append((name, "固件里没有 `tgt > fallthrough` 的正位移实例"))
            continue
        order = list(range(len(info["insts"])))
        rnd.shuffle(order)

        for dir_idx, direction in enumerate(DIRECTIONS):
            # 该条件下这个方向可达的标志状态集合
            want = (direction == "taken")
            kinds = [k for k in FLAG_KINDS
                     if cond_eval(info["cc"], *FLAGS_OF[k]) == want]
            if not kinds:
                skipped.append(("%s:%s" % (name, direction),
                                "条件码 %s 恒为假，方向不可达" % info["cc"]))
                continue
            for k in range(args.cases):
                inst = info["insts"][order[(k + dir_idx * (len(order) // 3))
                                           % len(order)]]
                cmp_inst = cmp_pool[(k + name_idx + dir_idx * 3) % len(cmp_pool)]
                kind = kinds[k % len(kinds)]
                ri_val = flag_operand(kind, cmp_inst["u4"])
                # 自检：这个初值确实产生该标志状态
                got = cmp_flags(ri_val, cmp_inst["u4"])
                assert got == FLAGS_OF[kind], (kind, ri_val, got)

                # 首组用全 1 状态（让延迟槽 addn 的寄存器副作用可见），其余按
                # insn_diff 的固定形态轮换（含全 0、交替 ±max、交替 0/1、随机）。
                state_k = 1 if k == 0 else (0 if k == 1 else k)
                state = base.rand_state(rnd, state_k, mem_like=False)
                state["r"][cmp_inst["ri"]] = ri_val
                stub, bpc, exp_pc, checks = builder.build(
                    info, state, inst, cmp_inst, direction, kind)
                err = base.verify_stub(stub, checks)
                if err:
                    build_errs.append((name, direction, k, err))
                    continue
                sp = os.path.join(stubdir, "%s_%s_%02d.bin"
                                  % (name, direction.replace("-", ""), k))
                with open(sp, "wb") as f:
                    f.write(stub)
                cases.append({
                    "name": name, "direction": direction, "k": k,
                    "stub": sp, "branch_pc": bpc, "expected_pc": exp_pc,
                    "inst": inst, "cmp": cmp_inst, "kind": kind,
                    "state": state, "checks": checks,
                    "other_pc": (bpc + inst["tgt_rel"]) if direction == "not-taken"
                                else (bpc + (4 if info["delayed"] else 2)),
                })
    return cases, skipped, build_errs


def describe_case(case, info):
    dir_txt = case["direction"]
    return ("%s %s #%d 指令=0x%04X disp=%+d 分支@0x%08X 预期PC=0x%08X "
            "cmpi#%d,r%d(%s) 初态r[%d]=0x%08X ps=0x%08X mdh=0x%08X mdl=0x%08X"
            % (case["name"], dir_txt, case["k"], case["inst"]["word"],
               case["inst"]["disp"], case["branch_pc"], case["expected_pc"],
               case["cmp"]["u4"], case["cmp"]["ri"], case["kind"],
               case["cmp"]["ri"], case["state"]["r"][case["cmp"]["ri"]],
               case["state"]["ps"], case["state"]["mdh"], case["state"]["mdl"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=8,
                    help="每条指令每个方向的用例数（默认 8）")
    ap.add_argument("--seed", type=int, default=20261215)
    ap.add_argument("--only", default=None, help="只跑这些助记符（逗号分隔）")
    ap.add_argument("--jobs", type=int, default=10)
    ap.add_argument("--demo", default=None,
                    help="最小闭环：只跑该助记符的两个方向各 1 组，打印完整命令与两侧状态")
    ap.add_argument("--negctl", default=None,
                    help="区分力自测：把预期 PC 故意写错一个方向，必须 FAIL")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--max-fail-print", type=int, default=20)
    args = ap.parse_args()

    if not os.path.exists(QEMU):
        raise SystemExit("找不到 qemu-system-fr：%s（用 QEMU=... 指定）" % QEMU)
    if not os.path.exists(FW_PATH):
        raise SystemExit("缺固件 %s" % FW_PATH)

    fw = base.Firmware(FW_PATH)
    cmp_pool, nop_pair, delay_inst = setup_pools(fw)
    if not cmp_pool:
        raise SystemExit("固件里找不到 u4>=1 的 cmpi 实例")

    if args.demo:
        names = [args.demo]
    elif args.negctl:
        names = [args.negctl]
    elif args.only:
        names = [x.strip() for x in args.only.split(",") if x.strip()]
    else:
        names = list(DEFAULT_NAMES)
    bad = [n for n in names if n not in META]
    if bad:
        raise SystemExit("未知助记符名：%s" % bad)

    if args.demo or args.negctl:
        args.cases = 1

    infos = {}
    for n in names:
        info = branch_info(fw, n)
        infos[n] = info

    cases, skipped, build_errs = build_cases(
        args, fw, infos, cmp_pool, nop_pair, delay_inst)

    if not cases:
        print("没有可造出的分支用例。跳过项：")
        for who, why in skipped:
            print("  %s: %s" % (who, why))
        return 2

    # 分布式预检：print 一下用例规模
    t0 = time.time()

    # ---- QEMU ----
    def run_case_qemu(c):
        dump = c["stub"][:-4] + ".json"
        if args.negctl:
            exp = c["other_pc"]            # 故意写错方向！
            snap, cmd, err, steps = run_qemu(c["stub"], exp, dump,
                                             min(args.timeout, 2.0))
            return snap, cmd, err, exp, steps
        snap, cmd, err, steps = run_qemu(c["stub"], c["expected_pc"], dump,
                                         args.timeout)
        return snap, cmd, err, c["expected_pc"], steps

    qres = [None] * len(cases)
    with ThreadPoolExecutor(max_workers=args.jobs) as ex:
        futs = [ex.submit(run_case_qemu, c) for c in cases]
        for i, f in enumerate(futs):
            qres[i] = f.result()

    # ---- Oracle + 比对 ----
    results = []
    fail_detail = []
    for i, c in enumerate(cases):
        snap, cmd, qerr, exp_pc, _steps = qres[i]
        if qerr:
            results.append((c, False, qerr, None, None, None))
            fail_detail.append((c, qerr, None, None))
            continue
        if args.negctl:
            ost, oerr = base.oracle_state(c["stub"], exp_pc)
        else:
            ost, oerr = base.oracle_state(c["stub"], c["expected_pc"])
        if oerr:
            results.append((c, False, oerr, snap, None, None))
            fail_detail.append((c, oerr, snap, None))
            continue
        d = base.diff_states(snap, ost)
        if d:
            results.append((c, False, "字段失配", snap, ost, d))
            fail_detail.append((c, "字段失配 %s" % d, snap, ost))
        else:
            results.append((c, True, None, snap, ost, []))

    dt = time.time() - t0

    # ---- demo：打印完整最小闭环 ----
    if args.demo:
        print("=== 最小闭环：%s 两个方向各 1 组 ===" % args.demo)
        print("固件 %s；cmpi 候选 %d 种（u4>=1）；nop=0x%04X"
              % (base.FW_NAME, len(cmp_pool), nop_pair[0]))
        for i, c in enumerate(cases):
            info = infos[c["name"]]
            snap, cmd, qerr, exp_pc, steps = qres[i]
            print("\n--- [%s / %s] %s" % (c["name"], c["direction"],
                                          "延迟槽" if info["delayed"] else "非延迟"))
            print("目标指令（固件真实字节）：%s"
                  % base.disasm(fw, c["inst"]["word"], c["inst"]["size"]))
            print(describe_case(c, info))
            print("stub = %s（%d 字节）" % (c["stub"], os.path.getsize(c["stub"])))
            raw = open(c["stub"], "rb").read()
            print("stub 布局（逐条回读校验）：")
            for off, wm, wb, tag in c["checks"]:
                r = base.decode_word(raw, off)
                print("  @0x%08X  %-34s ; %s"
                      % (BASE + off, base.disasm(fw, r[4], r[3]) if r else "?",
                         tag))
            print("QEMU 命令：")
            print("  D300_BOOT_STUB=1 " + " ".join(cmd))
            if info["delayed"]:
                print("延迟槽指令（固件真实字节）：%s"
                      % base.disasm(fw, delay_inst["word"], delay_inst["size"]))
            if qerr:
                print("QEMU 结果：FAIL —— %s" % qerr)
            else:
                print("QEMU 快照（pc=0x%08X steps=%d）：" % (snap["pc"], steps))
                print(json.dumps(snap, indent=2, ensure_ascii=False))
            ost, oerr = base.oracle_state(c["stub"], c["expected_pc"])
            print("Oracle 状态（stop_addrs=[0x%08X]）：" % c["expected_pc"])
            print(json.dumps(ost, indent=2, ensure_ascii=False) if ost else oerr)
            if snap and ost:
                d = base.diff_states(snap, ost)
                print("逐字段比对：%s" % ("一致（%d 字段全等）" % base.count_fields()
                                         if not d else d))
            else:
                print("逐字段比对：FAIL（上面有错误）")
        ok = sum(1 for r in results if r[1])
        print("\n最小闭环结果：%d/%d 一致" % (ok, len(results)))
        return 0 if ok == len(results) else 1

    # ---- negctl：区分力自测 ----
    if args.negctl:
        print("=== 区分力自测（--negctl %s）：故意把预期 PC 写成另一方向 ==="
              % args.negctl)
        for i, c in enumerate(cases):
            snap, cmd, qerr, exp_pc, _steps = qres[i]
            print("--- %s/%s 真实预期=0x%08X，故意按 0x%08X 判："
                  % (c["name"], c["direction"], c["expected_pc"], exp_pc))
            if qerr:
                print("    FAIL（符合预期）：%s" % qerr)
            else:
                d = results[i][5]
                print("    意外通过？ diff=%s" % d)
        failed = sum(1 for r in results if not r[1])
        print("结果：%d/%d 组按预期 FAIL" % (failed, len(results)))
        if failed == len(results):
            print("区分力自测 PASS：写错预期 PC 方向必然 FAIL")
            return 0
        print("区分力自测 FAIL：写错方向却通过了，工装无区分力")
        return 1

    # ---- 汇总 ----
    per = {}
    for c, ok, why, snap, ost, d in results:
        key = (c["name"], c["direction"])
        per.setdefault(key, [0, 0])
        per[key][0 if ok else 1] += 1

    print("用例：%d 条助记符，%d 个方向条，共 %d 组；并发 %d；耗时 %.1fs"
          % (len(infos), len(per), len(cases), args.jobs, dt))
    print("种子 seed=%d；固件 %s；D300_BOOT_STUB=1；cmpi 实例 %d 种；"
          "nop=0x%04X；延迟槽 addn=0x%04X (r%d+=r%d)"
          % (args.seed, base.FW_NAME, len(cmp_pool), nop_pair[0],
             delay_inst["word"], delay_inst["ri"], delay_inst["rj"]))
    if build_errs:
        print("\n构建/回读校验失败 %d 组：" % len(build_errs))
        for e in build_errs[:5]:
            print("  %s %s #%d: %s" % e)
    print("\n逐方向通过表：")
    total_ok = total = 0
    names_seen = sorted({k[0] for k in per})
    for name in names_seen:
        for direction in DIRECTIONS:
            key = (name, direction)
            if key not in per:
                continue
            ok, badc = per[key]
            total_ok += ok
            total += ok + badc
            print("  %-6s %-9s %2d/%-2d  %s" % (
                name, direction, ok, ok + badc, "PASS" if badc == 0 else "FAIL"))

    if skipped:
        print("\n未做用例 / 跳过的方向：")
        for who, why in skipped:
            print("  %-18s %s" % (who, why))

    if fail_detail:
        print("\n失配明细（前 %d 组）：" % min(len(fail_detail), args.max_fail_print))
        for c, why, snap, ost in fail_detail[:args.max_fail_print]:
            print("--- %s %s #%d：%s" % (c["name"], c["direction"], c["k"], why))
            print("    %s" % describe_case(c, infos[c["name"]]))
            if snap and ost:
                for field, qv, ov in base.diff_states(snap, ost):
                    print("    %-10s qemu=%s oracle=%s"
                          % (field, base.fmt(qv), base.fmt(ov)))

    print("\n合计：%d/%d 组一致" % (total_ok, total))
    if total_ok != total:
        print("FAIL：有失配（见上）")
        return 1
    print("PASS：所有方向用例都与 Oracle 逐字段一致")
    return 0


if __name__ == "__main__":
    sys.exit(main())
