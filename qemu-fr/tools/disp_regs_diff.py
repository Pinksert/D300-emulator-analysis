#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""disp_regs_diff.py —— d300_disp 设备寄存器（0x3F4/0x3FC 编码器 + 0x44 锁存）微差分。

## 为什么需要

`probe_disp.sh` 只能用真实固件跑到 0x44 那半边；`0x3F4 -> 0x3FC` 优先级编码器在
固件黄金窗口里**没有观测点**（`FR-DISP: 优先级查询` 计数恒 0）。`device-acceptance.md`
§6 把这半边列为已知未覆盖点。

本工具用一条自制 FR 小程序（QEMU `-bios` stub / Oracle `load`）直接访问设备寄存器，
两侧在相同初态跑同一程序，比较：

* 34 字段快照（pc + r0..r15 + PS 11 位 + DR 6 项）全等；
* 输出寄存器结果符合手册式算术期望（前导零个数 `clz32(bitmap)` 等）。
* **证据分级（避免"射箭画靶子"）**：
  - 独立期望（11 组）：`clz32` 公式、逐字节大端拼装、0x3F8 空洞、0x44 锁存；
  - 共模契约（2 组）：**逐字节写中途实时编码**（case 3b）与**复位读 0x3FC=32**
    （case 4 的 r3）。Oracle `PrioEncoder` 在 2026-12-16 为对齐 QEMU 改过这两处
    （`read` 实时编码、`last_out=32`），所以这两组只是契约断言，**不是独立互证**
    或真机复位值证据。固件路径只观测到"先写位图再读 0x3FC"，复位读值未被固件证实。

## 用例

1. 字写入位图 → 读 0x3FC：`FFFFFFFF/80000000/50800000/00000001/00000000/00000002/...`
   期望 `clz32(v)`。
2. 逐字节写入 `50 00 80 00` 到 0x3F4..0x3F7（直接页字节路由）→ 读 0x3F4 得
   `0x50800000`、读 0x3FC 得 1。
3. 空洞与越界：写 0x3F8=FFFFFFFF 必须被忽略、读 0x3F8 回 0，且不影响位图与 0x3FC。
4. 复位值：位图 0 → 0x3F4 读 0、0x3FC 读 32。
5. 0x44 请求锁存：写 1 → 读回 1；写 0 → 读回 0。

QEMU 侧带 `D300_DISPATCH=1`（设备 opt-in）；Oracle 侧 `create('d300-b', dispatch=True)`
（同时挂 `DispatchRequest` 与 `PrioEncoder`）。

用法（WSL 里跑）：
    python3 tools/disp_regs_diff.py
退出码：0 = 全部 PASS；1 = 失配/语义不符；2 = 环境错误。
"""

import json
import os
import tempfile
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "emu"))

import insn_diff as base                          # noqa: E402

QEMU = base.QEMU
BASE = base.BASE
ENTRY = base.ENTRY
MACHINE = base.MACHINE
TBR = base.TBR
M32 = base.M32
WORK = os.environ.get("DISP_DIFF_WORK",
                      os.path.expanduser("~/d300work/disp_regs_diff"))
QEMU_LOCK = os.environ.get("QEMU_LOCK", os.path.join(tempfile.gettempdir(), "qemu-fr.lock"))


def clz32(v):
    v &= M32
    return 32 - v.bit_length()       # v=0 → 32


class Prog:
    def __init__(self):
        self.b = bytearray()
        self.checks = []
        # 把 r0..r15 初始化为 0：QEMU boot stub 跳转时会留下一两个入口寄存器值
        # （实测 r0=0x40000），而 Oracle 复位是全 0；不先拉齐会报无关的 34 字段差异。
        for i in range(16):
            self.ldi(i, 0)

    def emit(self, name, vals, want_mnem, want_base, tag):
        off = len(self.b)
        wb = base.encode(name, vals)
        self.b.extend(wb)
        self.checks.append((off, want_mnem, want_base, tag))

    def ldi(self, ri, val):
        self.emit("ldi32", {"ri": ri, "i32": val & M32},
                  "ldi:32", 0x9F80, "ldi32 r%d" % ri)

    def st(self, ri, rj):
        self.emit("st", {"ri": ri, "rj": rj}, "st", 0x1400,
                  "st r%d,@r%d" % (ri, rj))

    def stb(self, ri, rj):
        self.emit("stb", {"ri": ri, "rj": rj}, "stb", 0x1600,
                  "stb r%d,@r%d" % (ri, rj))

    def ld(self, ri, rj):
        self.emit("ld", {"ri": ri, "rj": rj}, "ld", 0x0400,
                  "ld @r%d,r%d" % (rj, ri))

    def ldub(self, ri, rj):
        self.emit("ldub", {"ri": ri, "rj": rj}, "ldub", 0x0600,
                  "ldub @r%d,r%d" % (rj, ri))

    def finish(self):
        loop_pc = BASE + len(self.b)
        self.emit("bra", {"label9": 0xFF}, "bra", 0xE000, "bra .")
        raw = bytes(self.b)
        for off, wm, wb, tag in self.checks:
            r = base.decode_word(raw, off)
            if r is None or r[0] != wm or r[1] != wb:
                raise RuntimeError("stub 回读失败 @0x%X (%s): %r"
                                   % (BASE + off, tag, r))
        return raw, loop_pc


def run_qemu(stub_path, loop_pc, dump_path, timeout=10.0):
    env = dict(os.environ)
    env["D300_BOOT_STUB"] = "1"
    env["D300_DISPATCH"] = "1"
    if os.path.exists(dump_path):
        os.unlink(dump_path)
    qcmd = [
        QEMU, "-M", MACHINE, "-bios", stub_path,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-global", "fr-cpu.dump-at=0x%X" % loop_pc,
        "-global", "fr-cpu.dump-file=%s" % dump_path,
    ]
    cmd = ["flock", "-w", "120", QEMU_LOCK,
           "timeout", "--foreground", "%ds" % int(round(timeout))] + qcmd
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True,
                           timeout=timeout + 10)
    except subprocess.TimeoutExpired:
        return None, "qemu 超时"
    if p.returncode != 0 or not os.path.exists(dump_path):
        return None, "qemu rc=%d 无 dump" % p.returncode
    snap = json.load(open(dump_path, encoding="utf-8"))
    return base.qemu_state_norm(snap), None


def oracle_state(stub_path, loop_pc):
    from frbox.machine import create

    m = create(MACHINE, dispatch=True)
    m.reset()
    m.load(stub_path)
    c = m.cpu
    c.pc = ENTRY
    c.dr[0] = TBR
    c.run(max_steps=400, stop_addrs=[loop_pc])
    if (c.pc & M32) != loop_pc or c.halted:
        return None, "Oracle 没停在 loop：pc=0x%08X halted=%s %s" % (
            c.pc, c.halted, c.halt_reason)
    return {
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
    }, None


def build_cases():
    cases = []

    def add(name, prog, exp, co_modeled=False):
        cases.append({"name": name, "prog": prog, "exp": exp,
                      "co_modeled": co_modeled})

    # 1. 字写入位图 -> 读 0x3FC
    for v in (0xFFFFFFFF, 0x80000000, 0x50800000, 0x00000001, 0x00000000,
              0x00000002, 0x00000004, 0x00010000):
        p = Prog()
        p.ldi(0, v)
        p.ldi(1, 0x3F4)
        p.st(0, 1)
        p.ldi(1, 0x3FC)
        p.ld(2, 1)
        add("word %08X -> 0x3FC" % v, p, {"r2": clz32(v)})

    # 2. 逐字节写 50 00 80 00 -> 0x50800000，读回位图与结果
    p = Prog()
    for i, bv in enumerate((0x50, 0x00, 0x80, 0x00)):
        p.ldi(0, bv)
        p.ldi(1, 0x3F4 + i)
        p.stb(0, 1)
    p.ldi(1, 0x3F4)
    p.ld(2, 1)
    p.ldi(1, 0x3FC)
    p.ld(3, 1)
    add("bytes 50 00 80 00", p, {"r2": 0x50008000, "r3": 1})

    # 3. 空洞/越界：写 0x3F8 被忽略、读回 0，不影响位图与 0x3FC
    p = Prog()
    p.ldi(0, 0x80000000)
    p.ldi(1, 0x3F4)
    p.st(0, 1)
    p.ldi(0, 0xFFFFFFFF)
    p.ldi(1, 0x3F8)
    p.st(0, 1)
    p.ld(2, 1)                 # hole read -> r2
    p.ldi(1, 0x3F4)
    p.ld(3, 1)                 # bitmap read -> r3
    p.ldi(1, 0x3FC)
    p.ld(4, 1)                 # prio -> r4
    add("hole 0x3F8 guard", p, {"r2": 0, "r3": 0x80000000, "r4": 0})

    # 3b. 逐字节写中途读：写 0x80 到 0x3F6（字节 2）→ 位图 0x00008000 → clz=16
    p = Prog()
    p.ldi(0, 0x80)
    p.ldi(1, 0x3F6)
    p.stb(0, 1)
    p.ldi(1, 0x3FC)
    p.ld(2, 1)
    add("partial byte live encode", p, {"r2": 16}, co_modeled=True)

    # 4. 复位值：位图 0 -> 0x3F4=0、0x3FC=32
    p = Prog()
    p.ldi(1, 0x3F4)
    p.ld(2, 1)
    p.ldi(1, 0x3FC)
    p.ld(3, 1)
    add("reset values", p, {"r2": 0, "r3": 32}, co_modeled=True)

    # 5. 0x44 请求锁存：写 1 读 1，写 0 读 0
    p = Prog()
    p.ldi(0, 1)
    p.ldi(1, 0x44)
    p.stb(0, 1)
    p.ldub(2, 1)
    p.ldi(0, 0)
    p.stb(0, 1)
    p.ldub(3, 1)
    add("0x44 latch 1->0", p, {"r2": 1, "r3": 0})

    return cases


def main():
    if not os.path.exists(QEMU):
        raise SystemExit("找不到 qemu-system-fr：%s" % QEMU)
    os.makedirs(WORK, exist_ok=True)
    cases = build_cases()
    ok_n = 0
    ok_ind = 0
    ok_cm = 0
    n_ind = sum(1 for c in cases if not c["co_modeled"])
    n_cm = len(cases) - n_ind
    fails = []
    for i, c in enumerate(cases):
        raw, loop_pc = c["prog"].finish()
        sp = os.path.join(WORK, "case_%02d.bin" % i)
        with open(sp, "wb") as f:
            f.write(raw)
        dump = sp[:-4] + ".json"
        snap, qerr = run_qemu(sp, loop_pc, dump)
        if qerr:
            fails.append((c["name"], "QEMU: " + qerr))
            continue
        ost, oerr = oracle_state(sp, loop_pc)
        if oerr:
            fails.append((c["name"], "Oracle: " + oerr))
            continue
        diff = base.diff_states(snap, ost)
        probs = []
        if diff:
            probs.append("34 字段失配 %s" % diff)
        for rk, want in c["exp"].items():
            idx = int(rk[1:])
            if snap["r"][idx] != want:
                probs.append("QEMU %s=0x%08X != 0x%08X" % (rk, snap["r"][idx], want))
            if ost["r"][idx] != want:
                probs.append("Oracle %s=0x%08X != 0x%08X" % (rk, ost["r"][idx], want))
        if probs:
            fails.append((c["name"], "; ".join(probs)))
        else:
            ok_n += 1
            if c["co_modeled"]:
                ok_cm += 1
            else:
                ok_ind += 1
            print("  OK%s  %-28s %s" % (
                "*" if c["co_modeled"] else " ",
                c["name"], " ".join("%s=0x%08X" % (k, v)
                                    for k, v in sorted(c["exp"].items()))))
    if fails:
        print("\n失败 %d 组：" % len(fails))
        for name, why in fails:
            print("  FAIL  %-28s %s" % (name, why))
        print("PASS %d/%d（独立 %d + 共模契约 %d），FAIL %d"
              % (ok_n, len(cases), ok_ind, ok_cm, len(fails)))
        return 1
    print("disp 寄存器微差分：%d/%d PASS = 独立期望 %d/%d + 共模契约 %d/%d"
          "（* = Oracle 与 QEMU 同源契约，非独立证据；0x3F4/0x3FC + 0x44，34 字段一致）"
          % (ok_n, len(cases), ok_ind, n_ind, ok_cm, n_cm))
    return 0


if __name__ == "__main__":
    sys.exit(main())
