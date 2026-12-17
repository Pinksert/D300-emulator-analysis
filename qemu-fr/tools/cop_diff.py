#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cop_diff.py —— 协处理器四条（copop/copld/copst/copsv）的未找到陷阱差分。

## 背景与手册判据

D300 没有协处理器；手册 CM71-00101-5E §7.116-7.119（p229-236）与 §4.5.4（p48）规定：

* 四条指令的 #u4 指定协处理器不存在时触发 **coprocessor-not-found trap**：
    - 旧 PS 压系统栈；next PC（**PC+4**，4 字节指令之后）压栈；SSP -= 8；
    - `S <- 0`；`PC <- TBR + 3E0H`（倒序向量 #7：`TBR + (255-7)*4`）；
    - 手册未提 I / ILM 改写 → 按不变处理；N/Z/V/C Unchanged。
* **COPST/COPSV** 在陷阱激活前把**未定义值**写入 Ri（手册只列 R0–R14）；
  本实现约定未定义值写 0（Ri=15 不动栈指针）；COPOP/COPLD 不写通用寄存器。

两侧旧实现都是 NOP stub（CGEN 注释 `Leave the coprocessor insns as stubs for now`）；
2026-12-16 下午两侧同时按手册改为真陷阱：

* Oracle `fr_emu.py`：`copst/copsv` 先 `r[ric]=0`（ric<=14），再 `eit(7, None, keep_i=True)`；
* QEMU `insns-impl.c`：`trans_copst/copsv` 先 `movi cpu_r[ric]=0`（ric<15），
  四条都 `gen_helper_fr_cop_trap(pc_next+4)` + `DISAS_JUMP`；
  `helper.c` `HELPER(fr_cop_trap)` → `fr_eit_ex(env, 7, -1, ret_pc, false)`。

## 编码与 stub

固件里没有 cop* 真实实例（扫描到的都是数据/立即数伪命中，见 insn-coverage §5.2），
所以按字段布局手工编码并回读校验：

    32 位：OP1_9 OP2_F OP3_C/D/E/F  u4c:4 ccc:8 CRj:4 CRi:4
    半字首部：copop=0x9FC0 copld=0x9FD0 copst=0x9FE0 copsv=0x9FF0

每个用例一份 stub（B = BASE+128，setup 含 TBR 写 8 字节）：

    setup: ldi:32 #TBR,r0 ; mov r0,DR0 ; PS/MDH/MDL ; r0..r15
    B  : cop*（4 字节）
    B+4: bra .（护栏 = fall-through = 压栈的 ret_pc = PC+4）
    B+6: nop pad
    T  : B+8  ld @(0,R15),rA   （栈顶 ret_pc）
       B+10 ld @(4,R15),rB     （栈上旧 PS）
       B+12 bra .              （dump-at / stop_addrs）
       B+14 nop pad
       B+16 4 字节大端 T       （向量 #7 槽：TBR = vec_addr - 0x3E0）

rA/rB 自动避开 Ric（COPST/COPSV 的目标寄存器），使陷阱前写入的 Ri=0 保留在快照里。
用例轮转 S=0/1、I=0/1、ILM=0/0x1F/0x0A/0x04 与字段池；判据：
34 字段全等 + 语义自检（PS、r15/SSP/USP、栈顶 ret_pc/旧 PS、COPST/COPSV 的 Ri=0、
COPOP/COPLD 不写 GPR、dr.tbr）。

## 用法（在 WSL 里跑）

    python3 tools/cop_diff.py                 # 每条指令 8 组（共 32 组）
    python3 tools/cop_diff.py --cases 1       # coverage_ledger 用
    python3 tools/cop_diff.py --only copst

退出码：0 = 全部 PASS；1 = 有失配/语义自检失败；2 = 环境错误。
"""

import argparse
import json
import os
import tempfile
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)                       # qemu-fr/
ROOT = os.path.dirname(SRC)                       # D300-emulator-analysis/
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "emu"))

import insn_diff as base                          # noqa: E402

QEMU = base.QEMU
BASE = base.BASE
ENTRY = base.ENTRY
MACHINE = base.MACHINE
M32 = base.M32
PS_MASK = base.PS_MASK
SSP_INIT = 0x0003F000

NAMES = ["copop", "copld", "copst", "copsv"]
OP_HALF = {"copop": 0x9FC0, "copld": 0x9FD0,
           "copst": 0x9FE0, "copsv": 0x9FF0}
OP_WORD = {
    "copop": 0x9FC00000, "copld": 0x9FD00000,
    "copst": 0x9FE00000, "copsv": 0x9FF00000,
}
OP3 = {"copop": 0xC, "copld": 0xD, "copst": 0xE, "copsv": 0xF}
REG_FIELDS = {
    "copop": ("crj", "cri"),
    "copld": ("rjc", "cri"),
    "copst": ("crj", "ric"),
    "copsv": ("crj", "ric"),
}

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

WORK = os.environ.get("COP_DIFF_WORK",
                      os.path.expanduser("~/d300work/cop_diff"))
QEMU_LOCK = os.environ.get("QEMU_LOCK", os.path.join(tempfile.gettempdir(), "qemu-fr.lock"))
DEFAULT_TIMEOUT = 30.0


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
    if (dvals.get("op1") != 9 or dvals.get("op2") != 15
            or dvals.get("op3") != OP3[mnem]):
        errs.append("固定字段 op1/op2/op3=%r/%r/%r 预期 9/15/%d"
                    % (dvals.get("op1"), dvals.get("op2"),
                       dvals.get("op3"), OP3[mnem]))
    return raw, errs


def make_state(rnd, k, mnem, ric):
    state_k = 1 if k == 0 else (0 if k == 1 else k)
    st = base.rand_state(rnd, state_k, mem_like=False)
    s_bit = k & 1
    i_bit = (k >> 1) & 1
    ilms = (0x00, 0x1F, 0x0A, 0x04)
    ps = (st["ps"] & ~0x30) | (s_bit << 5) | (i_bit << 4)
    ps = (ps & ~0x001F0000) | (ilms[k % len(ilms)] << 16)
    r = list(st["r"])
    if s_bit == 0:
        r[15] = 0x00002000 + 4 * rnd.randrange(0, 0xD000)
    if mnem in ("copst", "copsv") and ric <= 14:
        r[ric] = (0xA5A50001 + k * 0x101 + ric) & M32 or 1
    st["r"] = r
    st["ps"] = ps & PS_MASK
    return st


def build_case(mnem, raw, state, ric, k):
    """返回 (stub, layout, checks, err)。"""
    if mnem in ("copst", "copsv") and ric <= 14:
        exclude = {15, ric}
    else:
        exclude = {15}
    cand = [i for i in range(15) if i not in exclude]
    if len(cand) < 2:
        return None, None, None, "没有可用的 handler 寄存器"
    rA, rB = cand[0], cand[1]
    setup_len = 120 + 8                 # setup + TBR(ldi32+mov=8)
    B = BASE + setup_len
    T = B + 8
    vec_abs = B + 16
    tbr = (vec_abs - 0x3E0) & M32
    lay = {
        "branch_pc": B, "target_pc": T, "expected_pc": B + 12,
        "guard_pc": B + 4, "fallthrough_pc": B + 4,
        "ret_pc": (B + 4) & M32, "vec_addr": vec_abs, "tbr": tbr,
        "reg_ret": rA, "reg_ps": rB, "ric": ric,
    }
    b = bytearray()
    checks = []

    def emit(wbytes, want_mnem, want_base, tag):
        off = len(b)
        b.extend(wbytes)
        checks.append((off, want_mnem, want_base, tag))

    emit(base.encode("ldi32", {"ri": 0, "i32": tbr}),
         "ldi:32", 0x9F80, "ldi32->tbr")
    emit(base.encode("mov2dr", {"rs1": 0, "ri": 0}),
         "mov", 0xB300, "mov r0,DR0(TBR)")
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
    if len(b) != B - BASE:
        return None, None, None, "setup 长度 %d != %d" % (len(b), B - BASE)

    emit(raw, mnem, OP_HALF[mnem], "TARGET")
    if len(b) != B + 4 - BASE:
        return None, None, None, "目标长度异常"
    emit(base.encode("bra", {"label9": 0xFF}), "bra", 0xE000,
         "GUARD(fallthrough)=ret_pc")
    emit(base.encode("nop"), "nop", 0x9FA0, "PAD")
    if len(b) != T - BASE:
        return None, None, None, "handler 起点异常"
    emit(base.encode("ldr15", {"udisp6": 0, "ri": rA}),
         "ld", 0x0300, "HANDLER ld @(0,R15),r%d(ret_pc)" % rA)
    emit(base.encode("ldr15", {"udisp6": 1, "ri": rB}),
         "ld", 0x0300, "HANDLER ld @(4,R15),r%d(PS)" % rB)
    emit(base.encode("bra", {"label9": 0xFF}), "bra", 0xE000,
         "LOOP(expected)")
    emit(base.encode("nop"), "nop", 0x9FA0, "PAD")
    if len(b) != vec_abs - BASE:
        return None, None, None, "向量槽位置异常"
    b.extend(T.to_bytes(4, "big"))
    stub = bytes(b)

    for off, wm, wb, tag in checks:
        r = base.decode_word(stub, off)
        if r is None:
            return None, None, None, "@0x%08X (%s) 解码失败" % (BASE + off, tag)
        m2, b2, _v, _s, _w = r
        if m2 != wm or b2 != wb:
            return None, None, None, ("@0x%08X (%s) 解成 %s/0x%X，预期 %s/0x%X"
                                      % (BASE + off, tag, m2, b2, wm, wb))
    return stub, lay, checks, None


def run_qemu(stub_path, expected_pc, dump_path, timeout):
    env = dict(os.environ)
    env["D300_BOOT_STUB"] = "1"
    if os.path.exists(dump_path):
        os.unlink(dump_path)
    qcmd = [
        QEMU, "-M", MACHINE, "-bios", stub_path,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-global", "fr-cpu.dump-at=0x%X" % expected_pc,
        "-global", "fr-cpu.dump-file=%s" % dump_path,
    ]
    cmd = ["flock", "-w", "180", QEMU_LOCK,
           "timeout", "--foreground", "%ds" % int(round(timeout))] + qcmd
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True,
                           timeout=timeout + 15)
    except subprocess.TimeoutExpired:
        return None, "qemu 超时（%.0fs）" % timeout
    if p.returncode != 0:
        tail = (p.stderr or p.stdout or "").strip().splitlines()[-3:]
        return None, "qemu rc=%d %s" % (p.returncode, " | ".join(tail))
    if not os.path.exists(dump_path):
        return None, "没有 dump 文件（dump-at 0x%X 没命中）" % expected_pc
    snap = json.load(open(dump_path, encoding="utf-8"))
    return base.qemu_state_norm(snap), None


def semantic_checks(c, snap, ost):
    errs = []
    lay = c["layout"]
    st = c["state"]
    mnem = c["name"]
    old_ps = st["ps"] & PS_MASK
    old_s = (old_ps >> 5) & 1
    old_i = (old_ps >> 4) & 1
    old_ilm = (old_ps >> 16) & 0x1F
    old_r15 = st["r"][15] & M32
    exp_ps = old_ps & ~0x20                      # S=0；I/ILM/NZVC 保持
    if old_s == 0:
        exp_sp = (old_r15 - 8) & M32
        exp_ssp_raw = SSP_INIT
        exp_usp_raw = 0
    else:
        exp_sp = (SSP_INIT - 8) & M32
        exp_ssp_raw = exp_sp
        exp_usp_raw = old_r15
    ric = lay["ric"]
    rA, rB = lay["reg_ret"], lay["reg_ps"]
    ret_pc = lay["ret_pc"]
    items = []
    for tag, s in (("q", snap), ("o", ost)):
        items += [
            ("pc(%s)" % tag, s["pc"], c["expected_pc"]),
            ("ps.word(%s)" % tag, s["ps"]["word"], exp_ps),
            ("ps.s(%s)" % tag, s["ps"]["s"], 0),
            ("ps.i(%s)" % tag, s["ps"]["i"], old_i),
            ("ps.ilm(%s)" % tag, s["ps"]["ilm"], old_ilm),
            ("r15(%s)" % tag, s["r"][15], exp_sp),
            ("dr.ssp(%s)" % tag, s["dr"]["ssp"], exp_ssp_raw),
            ("dr.usp(%s)" % tag, s["dr"]["usp"], exp_usp_raw),
            ("dr.tbr(%s)" % tag, s["dr"]["tbr"], lay["tbr"]),
            ("r%d=ret_pc(%s)" % (rA, tag), s["r"][rA], ret_pc),
            ("r%d=PS(%s)" % (rB, tag), s["r"][rB], old_ps),
        ]
        for i in range(15):
            if i in (rA, rB):
                continue
            if mnem in ("copst", "copsv") and i == ric and ric <= 14:
                want = 0
            else:
                want = st["r"][i] & M32
            items.append(("r%d(%s)" % (i, tag), s["r"][i], want))
    for what, got, want in items:
        if got != want:
            errs.append("%s=0x%08X != 0x%08X" % (what, got, want))
    if mnem in ("copst", "copsv") and ric <= 14:
        if (st["r"][ric] & M32) == 0:
            errs.append("Ri 初值本身就是 0，无法观测未定义写")
    return errs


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

    names = ([x.strip() for x in args.only.split(",") if x.strip()]
             if args.only else list(NAMES))
    bad = [n for n in names if n not in NAMES]
    if bad:
        raise SystemExit("未知助记符：%s（只有 %s）" % (bad, NAMES))

    os.makedirs(WORK, exist_ok=True)
    rnd = random.Random(args.seed)
    cases = []
    build_errs = []
    for name in names:
        for k in range(args.cases):
            u4c, ccc, regj, regi = FIELD_POOL[k % len(FIELD_POOL)]
            raw, errs = encode_cop(name, u4c, ccc, regj, regi)
            if errs:
                build_errs.append((name, k, "; ".join(errs)))
                continue
            state = make_state(rnd, k, name, regi)
            stub, lay, checks, err = build_case(name, raw, state, regi, k)
            if err:
                build_errs.append((name, k, err))
                continue
            sp = os.path.join(WORK, "%s_%02d.bin" % (name, k))
            with open(sp, "wb") as f:
                f.write(stub)
            cases.append({"name": name, "k": k, "stub": sp, "state": state,
                          "layout": lay, "expected_pc": lay["expected_pc"]})

    if not cases:
        print("没有可运行用例；构建失败 %d：" % len(build_errs))
        for e in build_errs[:5]:
            print("  %s#%d: %s" % e)
        return 2

    per = {}
    fail_detail = []
    for c in cases:
        name = c["name"]
        per.setdefault(name, [0, 0])
        dump = c["stub"][:-4] + ".json"
        snap, qerr = run_qemu(c["stub"], c["expected_pc"], dump, args.timeout)
        if qerr:
            per[name][1] += 1
            fail_detail.append((c, "QEMU: " + qerr))
            continue
        ost, oerr = base.oracle_state(c["stub"], c["expected_pc"])
        if oerr:
            per[name][1] += 1
            fail_detail.append((c, "Oracle: " + oerr))
            continue
        d = base.diff_states(snap, ost)
        serr = semantic_checks(c, snap, ost)
        if d or serr:
            why = ("34 字段失配 %s" % d if d
                   else "语义自检失败 %s" % serr)
            per[name][1] += 1
            fail_detail.append((c, why))
        else:
            per[name][0] += 1

    print("用例：%d 条指令 × %d 组 = %d 组；seed=%d；stub=%s"
          % (len(names), args.cases, len(cases), args.seed, WORK))
    if build_errs:
        print("构建/回读校验失败 %d 组：" % len(build_errs))
        for e in build_errs[:5]:
            print("  %s#%d: %s" % e)
    print("逐指令通过表（未找到陷阱向量 #7；COPST/COPSV 约定 Ri=0）：")
    total_ok = total = 0
    for name in names:
        ok, bad = per.get(name, [0, 0])
        total_ok += ok
        total += ok + bad
        print("  %-6s %2d/%-2d  %s  （压 PS/PC+4、S=0、I/ILM 不变、"
              "COPST/COPSV 陷阱前 Ri=0）"
              % (name, ok, ok + bad, "PASS" if bad == 0 else "FAIL"))
    if fail_detail:
        print("\n失配明细（前 %d 组）：" % min(len(fail_detail), args.max_fail_print))
        for c, why in fail_detail[:args.max_fail_print]:
            raw = open(c["stub"], "rb").read()
            word = int.from_bytes(raw[128:132], "big")
            print("--- %s #%d 指令=0x%08X ps=0x%08X r15=0x%08X"
                  % (c["name"], c["k"], word,
                     c["state"]["ps"], c["state"]["r"][15]))
            print("    %s" % why)
    print("\n合计：%d/%d 组一致" % (total_ok, total))
    if total_ok != total:
        print("FAIL：有失配（见上）")
        return 1
    print("PASS：copop/copld/copst/copsv 与 Oracle 34 字段一致且符合手册陷阱语义")
    return 0


if __name__ == "__main__":
    sys.exit(main())
