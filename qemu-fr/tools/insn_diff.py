#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""insn_diff.py —— 单指令差分：QEMU 与 Oracle 在**同一初始状态**下各执行一条指令。

## 它解决什么

`parity_run.sh` 的 35 字段验收只覆盖固件实际走到的 57/168 条指令；未覆盖的 111 条
（乘除、进位链、位 RMW、块搬移、48 位分支变体…）跑多久都碰不到（见
`qemu-fr/docs/insn-coverage.md` §6：Oracle 连跑 90 万步，A 段只 45→46、B 段 55→55）。
`tools/div_semantics_test.py` 用**手工写期望值**的办法抓过 2 个真 bug；本工装是它的
自动化版本：**不需要手工写期望值** —— Oracle（`emu/fr_emu.py`，与出黄金快照同源）
就是参考实现。

## 机制（全部实测钉住）

1. `-bios <stub.bin>` 把 stub 装到 d300-b 的 ROM 基址 **0x00040000**
   （`hw/fr/nikon_d300.c` 的 `D300B_ROM_BASE`）。
   d300-b 的复位向量在 `TBR + 0x3FC = 0x000EFC00 + 0x3FC`，而 ROM 区是
   0x40000..0x740000 —— 小 stub 盖不到那里，PC 会被设成 0。
   所以本工装用板子自带的 `D300_BOOT_STUB=1`（`hw/fr/nikon_d300.c` 的
   `d300_install_boot_stub`）：复位 → 桩 → `jmp 0x00040000`，
   顺带把 TBR 设成固件期望的 0x000EFC00（与 Oracle 侧默认值一致）。
2. `-global fr-cpu.dump-at=ADDR -global fr-cpu.dump-file=F`：翻译到该 PC 的
   **那一条之前**导出状态并 `exit(0)`（`target/fr/helper.c:HELPER(fr_dump)`）。
   所以目标指令后面放一条 `bra .`（自环），`dump-at` 指它就等于
   **「这条指令执行完之后」的完整状态**。
3. Oracle 侧：`frbox.machine.create('d300-b')` 载入**同一份 stub**，
   `cpu.pc = 0x40000`，`run(stop_addrs=[自环 PC])`，取同样的字段。

## 指令字节从哪来

* **目标指令**：在固件 `data/B3000111.bin` 里按 2 字节步进用 `TABLE.decode`
  扫出**真实存在的实例**，取 `(word, size)` 原样写进 stub（不手写机器码）。
  每条助记符优先取 ≥32 个**不同实例**（操作数不同）；实例不够时用不同初始状态补足。
* **设置指令**（`ldi:32` / `mov Ri,PS` / `mov Ri,MDH` / `mov Ri,MDL`）：
  取固件里存在的同一 `(助记符, base)` 实例，**只改写立即数/寄存器号字段**，
  然后用 `TABLE.decode` 回读校验；不新造编码。

## 用法

```bash
# 全量（默认 B 段固件，每条 ≥32 组）
python3 tools/insn_diff.py

# 只跑几条 / 只跑 8 组
python3 tools/insn_diff.py --only div0s,div1,mul --cases 8

# 最小闭环证据（1 条指令、1 组状态，打印完整命令与两侧状态）
python3 tools/insn_diff.py --demo addn

# 退出码：0 = 全部一致；1 = 有失配；2 = 用法/环境错误
```

注意：脚本要在 **WSL/Linux** 里跑（qemu-system-fr 是 Linux 二进制）。
临时文件一律放 `$HOME/d300work/insn_diff`（WSL 的 `/tmp` 会在两次独立调用之间被清空）。
"""

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)                       # qemu-fr/
ROOT = os.path.dirname(SRC)                       # D300-emulator-analysis/
sys.path.insert(0, os.path.join(ROOT, "emu"))

import fr_emu                                       # noqa: E402

TABLE = fr_emu.TABLE

FW_NAME = "B3000111.bin"
FW_PATH = os.path.join(ROOT, "data", FW_NAME)
META_PATH = os.path.join(SRC, "target", "fr", "insns-meta.json")
IMPL_PATH = os.path.join(SRC, "target", "fr", "implemented.txt")

MACHINE = "d300-b"
BASE = 0x00040000        # d300-b ROM 基址（hw/fr/nikon_d300.c:D300B_ROM_BASE）
TBR = 0x000EFC00         # d300-b TBR（同上）；板级 boot stub 也会把它设成这个值
SSP = 0x0003F000         # d300-b SSP
ENTRY = BASE             # boot stub 跳到的地址
RAM_LO, RAM_HI = 0x00002000, 0x0003E000   # 只用 d300-b 低端 RAM（0x1000..0x40000）中间段

M32 = 0xFFFFFFFF
PS_MASK = 0x001F073F     # 与 target/fr/cpu.h 的 FR_PS_MASK 一致

QEMU = os.environ.get("QEMU", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
WORK = os.environ.get("INSN_DIFF_WORK", os.path.expanduser("~/d300work/insn_diff"))

# 控制流 / 陷阱：单指令机制测不了（它们改 PC，"执行完"没有唯一含义）
CONTROL_NAMES = {
    "bra", "brad", "jmp", "jmpd", "call", "calld", "callr", "callrd",
    "ret", "ret_d", "inte",
}

# 内存族：地址由寄存器内容算出，随机值可能落进 MMIO/设备窗口，两侧设备模型不同
# → 会假报。对这些助记符把寄存器初值都限制在低端 RAM 小段里（两侧都是全 0）。
MEM_PREFIX = ("ld", "st", "dmov")
MEM_NAMES = {
    "andb", "andh", "andm", "eor", "eorb", "eorh", "eorm",
    "or", "orb", "orh", "orm", "xchb",
    "bandl", "borl", "borh", "beorh",
}

BOUNDARY = [
    0x00000000, 0x00000001, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
    0x00000002, 0xFFFFFFFE, 0x00010000, 0x0000FFFF, 0x00008000,
    0x00000010, 0xFFFFFFF0, 0x40000000, 0xC0000000, 0x12345678, 0xDEADBEEF,
]

# `dmov @dir,R13` 是**绝对地址**（dir*scale ≤ 0xFFC），必然落在 0x0..0xFFC 的
# 直接页里。frbox 会给这一段挂 IO 设备（读回设备值），QEMU 那边 0x0..0xFFF 是
# 普通 RAM（读回 0）—— 这是**外设模型差异**，不是指令语义差异。所以这类指令的
# 实例要按 @dir 地址过滤：只保留两侧都是「普通内存」的地址。
DIR_LOAD_NAMES = {"dmov2r13", "dmov2r13h", "dmov2r13b"}
DIR_SCALE = {"dmov": 4, "dmovh": 2, "dmovb": 1}
DIR_KEY = {"dmov": "dir10", "dmovh": "dir9", "dmovb": "dir8"}


# --------------------------------------------------------------- 元数据 / 编码
def load_meta():
    meta = {}
    for e in json.load(open(META_PATH, encoding="utf-8")):
        meta[e["name"]] = e
    return meta


META = load_meta()


def declared_names():
    return [ln.strip() for ln in open(IMPL_PATH, encoding="utf-8")
            if ln.strip() and not ln.startswith("#")]


def encode(name, vals=None):
    """按 insns-meta.json 的 base/mask/fields 拼一条指令（只置字段位）。"""
    e = META[name]
    width = e["width"]
    word = int(e["base"], 16)
    vals = vals or {}
    for f in e["fields"]:
        arg = f["arg"]
        if arg not in vals:
            continue
        ln, lsb = f["len"], f["lsb"]
        word &= ~(((1 << ln) - 1) << lsb)          # 字段位先清零（base 里本来就该是 0）
        word |= (vals[arg] & ((1 << ln) - 1)) << lsb
    return word.to_bytes(width // 8, "big")


def decode_word(buf, off):
    """在给定缓冲区里按真实取指口径解码（48→32→16，与 Fr.fetch 一致）。"""
    return TABLE.decode(buf, off)


def _expand(mask, base, bits=16):
    free = [i for i in range(bits) if not (mask >> i) & 1]
    for c in range(1 << len(free)):
        w = base
        for j, bit in enumerate(free):
            if (c >> j) & 1:
                w |= 1 << bit
        yield w


def _fast_tables():
    """把 TABLE 的 16 位判定压成一张 w16->(mnem,base) 表，并记下 32/48 位前缀。

    TABLE.decode 每次都按 48→32→16 顺序扫 self.keys；固件 7MB、按 2 字节步进
    就是 367 万次解码（实测 47 s）。这里把「16 位时该是谁」预计算成一张表，
    只有首个半字落在 32/48 位前缀里时才回退到真解码 —— 语义与 TABLE.decode
    完全一致（优先级：48 位 > 32 位 > 16 位；同宽度 mask 位多者优先）。
    """
    own16 = {}
    prefix = set()
    for k in TABLE.keys:
        bitsize, mask, base = k
        if bitsize == 16:
            for w in _expand(mask, base):
                if w not in own16:
                    mnem, _fs = TABLE.idx[k]
                    own16[w] = (mnem, base)
        else:
            prefix.update(_expand(mask, base))
    # FR80 专有的 srch0/srch1/srchc 不在 binutils 的指令表里（fr_emu.FR80_ONLY），
    # TABLE.decode 在 16 位循环没命中后才查它。setdefault 保持同一优先级。
    for base, mnem in fr_emu.FR80_ONLY.items():
        for w in range(base, base + 16):
            own16.setdefault(w, (mnem, 0x97C0))
    return own16, prefix


def index_firmware(fw, cap=256):
    """扫描固件，建 (mnemonic, base) -> [(off, word, size, vals)] 索引。

    每个键最多留 cap 条实例（用于"操作数多样性"采样）；扫描走遍全文件，
    保证命中位置按地址升序、可复现。
    """
    own16, prefix = _fast_tables()
    idx = {}
    counts = {}
    n = len(fw)
    for off in range(0, n - 1, 2):
        w16 = (fw[off] << 8) | fw[off + 1]
        if w16 in prefix:
            r = TABLE.decode(fw, off)
            if not r:
                continue
            mnem, base, _vals, size, word = r
        else:
            hit = own16.get(w16)
            if hit is None:
                continue
            mnem, base = hit
            size, word = 2, w16
        key = (mnem, base)
        c = counts.get(key, 0)
        if c >= cap:
            continue
        counts[key] = c + 1
        idx.setdefault(key, []).append((off, word, size, None))
    return idx


def norm(s):
    return s.replace(":", "").replace("_", "")


class Firmware:
    def __init__(self, path):
        self.raw = open(path, "rb").read()
        self.idx = index_firmware(self.raw)

    def instances(self, name):
        e = META[name]
        key = (e["mnemonic"], int(e["base"], 16))
        got = self.idx.get(key)
        if got is None and name in ("srch0", "srch1", "srchc"):
            # FR80 专有三条不在这张表里：TABLE.decode 统一回 base=0x97C0
            got = self.idx.get((e["mnemonic"], 0x97C0))
        return got or []

    def word_bytes(self, word, size):
        return word.to_bytes(size, "big")

    def dir_plain(self, name):
        """这条 dmov 从 @dir 读到寄存器的用例，能用的实例。

        判据不是"是不是 IO 区"，而是**两侧读回值是否相同**：QEMU 的 0x0..0xFFF
        是普通 RAM（复位后全 0），所以只要 Oracle 那边对同一地址/宽度读回 0，
        初始内存状态就是同一份。实测 Oracle 直接页 2048 个 2 字节读里只有
        0x60 一处非 0（0x2000），所以只有落在它上面的实例被丢。
        返回 (可用实例, 被过滤掉的实例数)。
        """
        insts = self.instances(name)
        if name not in DIR_LOAD_NAMES:
            return insts, 0
        mnem = META[name]["mnemonic"]
        scale, dk = DIR_SCALE[mnem], DIR_KEY[mnem]
        bus = probe_bus()
        keep, drop = [], 0
        for rec in insts:
            off = rec[0]
            r = TABLE.decode(self.raw, off)
            a = (r[2].get(dk, 0) * scale) & M32
            if bus is not None and bus.rd(a, scale) != 0:
                drop += 1              # Oracle 读回设备值，QEMU 读回 0 → 不同初始内存
            else:
                keep.append(rec)
        return keep, drop


_PROBE = []


def probe_bus():
    """一个只用来查询地址映射的 Oracle 机器（不跑指令）。"""
    if not _PROBE:
        from frbox.machine import create
        m = create(MACHINE)
        m.reset()
        _PROBE.append(m.bus)
    return _PROBE[0]


# --------------------------------------------------------------- 状态
def rand_state(rnd, k, mem_like):
    """造一组初始状态。返回 dict：r[16] / ps 各位 / mdh / mdl。"""
    def rv():
        # 一半取边界值、一半取随机：既踩 0/1/±max，也保证有人味
        if rnd.random() < 0.5:
            return rnd.choice(BOUNDARY)
        return rnd.getrandbits(32)

    if mem_like:
        # 地址寄存器（r13/r14/r15…）也是数据操作数，统一压进低端 RAM 小段，
        # 保证任何 base+index / disp 组合都落在普通 RAM（两侧都全 0）。
        regs = [RAM_LO + rnd.randrange(0x1000) for _ in range(16)]
        regs = [x & ~3 for x in regs]
    else:
        regs = [rv() for _ in range(16)]
        for i in (13, 14, 15):                  # 即便不是内存族，也不让 SP 指到设备上
            regs[i] = RAM_LO + rnd.randrange(0x1000)

    if k == 0:
        regs = [0] * 16 if not mem_like else regs
    elif k == 1:
        regs = [M32] * 16 if not mem_like else regs
    elif k == 2 and not mem_like:
        regs = [0x7FFFFFFF if i % 2 == 0 else 0x80000000 for i in range(16)]
    elif k == 3 and not mem_like:
        regs = [0 if i % 2 == 0 else 1 for i in range(16)]

    # PS：随机每一位，但 S 固定 0（S=1 会换栈，R15/SSP/USP 口径会把用例搅乱）、
    # I 固定 0（本工装不注入中断）。ILM 随机。
    if k == 0:
        ps = 0
    elif k == 1:
        ps = PS_MASK & ~0x30                      # 除 S/I 外全 1
    else:
        ps = 0
        for bit in (0, 1, 2, 3, 8, 9, 10, 16, 17, 18, 19, 20):
            if rnd.getrandbits(1):
                ps |= 1 << bit
    ps &= PS_MASK & ~0x30

    if k == 0:
        mdh = mdl = 0
    elif k == 1:
        mdh = mdl = M32
    else:
        mdh, mdl = rv(), rv()

    return {"r": regs, "ps": ps, "mdh": mdh, "mdl": mdl}


# --------------------------------------------------------------- stub
def build_stub(fw, name, inst_word, inst_size, state):
    """返回 (stub_bytes, target_pc, loop_pc, check_list)。

    setup 顺序：
        ldi:32 #ps, r0 ; mov r0,PS
        ldi:32 #mdh,r0 ; mov r0,MDH
        ldi:32 #mdl,r0 ; mov r0,MDL
        ldi:32 #ri,rI  （i=0..15，覆盖掉上面用的 r0）
        <目标指令>
        bra .          （自环，dump-at 指这里 = 目标执行完之后）
    """
    b = bytearray()

    def emit(word_bytes):
        b.extend(word_bytes)

    def emit_check(word_bytes, want_mnem, want_base, tag):
        off = len(b)
        emit(word_bytes)
        check_list.append((off, want_mnem, want_base, tag))

    check_list = []

    for val, dr in ((state["ps"], "ps"), (state["mdh"], "mdh"), (state["mdl"], "mdl")):
        emit_check(encode("ldi32", {"ri": 0, "i32": val}), "ldi:32", 0x9F80, f"ldi32->{dr}")
        if dr == "ps":
            emit_check(encode("mov2ps", {"ri": 0}), "mov", 0x0710, "mov r0,PS")
        else:
            rs1 = 4 if dr == "mdh" else 5
            emit_check(encode("mov2dr", {"rs1": rs1, "ri": 0}), "mov", 0xB300, f"mov r0,DR{rs1}")

    for i in range(16):
        emit_check(encode("ldi32", {"ri": i, "i32": state["r"][i]}), "ldi:32", 0x9F80, f"ldi32 r{i}")

    target_pc = BASE + len(b)
    exp_base = 0x97C0 if name in ("srch0", "srch1", "srchc") else int(META[name]["base"], 16)
    emit_check(fw.word_bytes(inst_word, inst_size),
               META[name]["mnemonic"], exp_base, "TARGET")
    loop_pc = BASE + len(b)
    emit_check(encode("bra", {"label9": 0xFF}), "bra", 0xE000, "bra .")

    return bytes(b), target_pc, loop_pc, check_list


def verify_stub(stub, check_list):
    """用同一张表回读 stub：每条指令都必须解成预期的那一条（防 48 位误判）。"""
    for off, want_mnem, want_base, tag in check_list:
        r = decode_word(stub, off)
        if r is None:
            return f"@0x{BASE + off:08X} ({tag}) 解码失败"
        mnem, base, vals, size, word = r
        if want_mnem is not None:
            if mnem != want_mnem or base != want_base:
                return (f"@0x{BASE + off:08X} ({tag}) 解成 {mnem}/0x{base:X}，"
                        f"预期 {want_mnem}/0x{want_base:X}")
    return None


# --------------------------------------------------------------- QEMU
def qemu_state(stub_path, loop_pc, dump_path, timeout=30):
    env = dict(os.environ)
    env["D300_BOOT_STUB"] = "1"
    cmd = [
        QEMU, "-M", MACHINE, "-bios", stub_path,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-global", "fr-cpu.dump-at=0x%X" % loop_pc,
        "-global", "fr-cpu.dump-file=%s" % dump_path,
    ]
    if os.path.exists(dump_path):
        os.unlink(dump_path)
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, cmd, "qemu 超时（dump-at 没命中？）"
    if not os.path.exists(dump_path):
        tail = (p.stdout + p.stderr).strip().splitlines()[-4:]
        return None, cmd, "没有 dump 文件：rc=%d %s" % (p.returncode, " | ".join(tail))
    snap = json.load(open(dump_path, encoding="utf-8"))
    return snap, cmd, None


# --------------------------------------------------------------- Oracle
def oracle_state(stub_path, loop_pc, max_steps=400):
    from frbox.machine import create

    m = create(MACHINE)
    m.reset()
    m.load(stub_path)
    c = m.cpu
    c.pc = ENTRY                      # 跳过 boot stub，直接从 stub 头部开始
    c.dr[0] = TBR
    c.run(max_steps=max_steps, stop_addrs=[loop_pc])
    if c.pc != loop_pc:
        return None, "Oracle 没到自环：pc=0x%08X reason=%s" % (c.pc, c.halt_reason)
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


def qemu_state_norm(s):
    return {
        "pc": int(s["pc"]), "r": [int(x) for x in s["r"]],
        "ps": {k: int(v) for k, v in s["ps"].items()},
        "dr": {k: int(v) for k, v in s["dr"].items()},
    }


def diff_states(a, b):
    """返回 [(字段, qemu 值, oracle 值)]；a=QEMU, b=Oracle。"""
    d = []
    if a["pc"] != b["pc"]:
        d.append(("pc", a["pc"], b["pc"]))
    for i in range(16):
        if a["r"][i] != b["r"][i]:
            d.append(("r[%d]" % i, a["r"][i], b["r"][i]))
    for k in ("c", "v", "z", "n", "i", "s", "t", "d0", "d1", "ilm", "word"):
        if a["ps"].get(k) != b["ps"].get(k):
            d.append(("ps.%s" % k, a["ps"].get(k), b["ps"].get(k)))
    for k in ("tbr", "rp", "ssp", "usp", "mdh", "mdl"):
        if a["dr"].get(k) != b["dr"].get(k):
            d.append(("dr.%s" % k, a["dr"].get(k), b["dr"].get(k)))
    return d


def disasm(fw, word, size):
    r = decode_word(fw.word_bytes(word, size), 0)
    return "0x%0*X %s %s" % (size * 2, word, r[0] if r else "?", r[2] if r else "")


# --------------------------------------------------------------- 主流程
def uncovered_names(seen):
    dmap = {norm(x): x for x in declared_names()}
    return sorted(set(dmap) - {norm(x) for x in seen})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=32, help="每条助记符的用例数（默认 32）")
    ap.add_argument("--seed", type=int, default=20261215)
    ap.add_argument("--only", default=None, help="只跑这些助记符（逗号分隔，用 implemented.txt 的名字）")
    ap.add_argument("--jobs", type=int, default=6, help="并发 QEMU 进程数")
    ap.add_argument("--demo", default=None, help="只跑一条、只跑一组，打印完整命令与两侧状态")
    ap.add_argument("--case-index", type=int, default=5,
                    help="--demo 用第几组初始状态（默认 5，避开全 0 的平凡组）")
    ap.add_argument("--max-fail-print", type=int, default=20)
    ap.add_argument("--selftest", action="store_true",
                    help="比较器的自测：故意改 Oracle 状态的一个字段，必须被报出来")
    args = ap.parse_args()
    if args.selftest and not args.only:
        args.only = "addn"

    if not os.path.exists(QEMU):
        raise SystemExit("找不到 qemu-system-fr：%s（用 QEMU=... 指定）" % QEMU)
    if not os.path.exists(FW_PATH):
        raise SystemExit("缺固件 %s" % FW_PATH)

    fw = Firmware(FW_PATH)

    # 覆盖集合：约定与 tools/mnem_parity.py::coverage 完全一致
    # （implemented.txt 的名字去掉 ':' '_' 后与 Oracle 的助记符字符串比）。
    cov_cache = os.path.join(WORK, "covered.json")
    if os.path.exists(cov_cache):
        seen = json.load(open(cov_cache, encoding="utf-8"))
    else:
        seen = compute_covered()
        os.makedirs(WORK, exist_ok=True)
        json.dump(sorted(seen), open(cov_cache, "w"), ensure_ascii=False, indent=1)

    unc = uncovered_names(seen)
    if args.only:
        want = [x.strip() for x in args.only.split(",") if x.strip()]
        names = [n for n in want if n in META]
        bad = [n for n in want if n not in META]
        if bad:
            raise SystemExit("未知助记符名：%s" % bad)
    else:
        names = unc

    # 分类：控制流 / 固件无实例 / Oracle 未实现，先剔掉并记账
    planned, skipped = [], []
    drop_stats = {}
    for n in names:
        if n in CONTROL_NAMES or any(f["arg"] in ("label9", "label12") for f in META[n]["fields"]):
            skipped.append((n, "控制流（本机制测不了：执行完没有唯一下一条 PC）"))
            continue
        insts = fw.instances(n)
        if not insts:
            skipped.append((n, "固件里搜不到实例（base=%s）" % META[n]["base"]))
            continue
        insts, dropped = fw.dir_plain(n)
        if dropped:
            drop_stats[n] = (dropped, len(insts))
        if not insts:
            skipped.append((n, "@dir 实例全落在外设窗（两侧设备模型不同，不可比）"))
            continue
        planned.append((n, insts))

    if args.demo:
        planned = [p for p in planned if p[0] == args.demo]
        if not planned:
            raise SystemExit("--demo 指定的指令不在可测集合里：%s" % args.demo)
        args.cases = max(args.cases, args.case_index + 1)

    rnd = random.Random(args.seed)
    os.makedirs(WORK, exist_ok=True)
    stubdir = os.path.join(WORK, "stubs")
    if os.path.isdir(stubdir):
        shutil.rmtree(stubdir)
    os.makedirs(stubdir)

    # ---- 造用例
    cases = []            # (mnem, k, stub_path, target_pc, loop_pc, inst_word, size, state)
    build_errs = []
    for name, insts in planned:
        mem_like = name.startswith(MEM_PREFIX) or name in MEM_NAMES
        order = list(range(len(insts)))
        rnd.shuffle(order)
        for k in range(args.cases):
            off, word, size, _vals = insts[order[k % len(order)]]
            state = rand_state(rnd, k, mem_like)
            stub, tpc, lpc, checks = build_stub(fw, name, word, size, state)
            err = verify_stub(stub, checks)
            if err:
                build_errs.append((name, k, err))
                continue
            sp = os.path.join(stubdir, "%s_%02d.bin" % (name, k))
            with open(sp, "wb") as f:
                f.write(stub)
            cases.append((name, k, sp, tpc, lpc, word, size, state))

    t0 = time.time()

    # ---- QEMU（并发）
    def run_qemu(c):
        name, k, sp, tpc, lpc, word, size, state = c
        dump = sp[:-4] + ".json"
        snap, cmd, err = qemu_state(sp, lpc, dump)
        return snap, cmd, err

    snaps = {}
    cmds = {}
    qerrs = {}
    with ThreadPoolExecutor(max_workers=args.jobs) as ex:
        futs = {ex.submit(run_qemu, c): c for c in cases}
        for f in futs:
            c = futs[f]
            snap, cmd, err = f.result()
            key = (c[0], c[1])
            cmds[key] = cmd
            if err:
                qerrs[key] = err
            else:
                snaps[key] = qemu_state_norm(snap)

    # ---- Oracle（串行；每个用例一台新机器）
    fail_detail = []
    per = {}
    for c in cases:
        name, k, sp, tpc, lpc, word, size, state = c
        key = (name, k)
        per.setdefault(name, [0, 0])
        if key in qerrs:
            per[name][1] += 1
            continue
        ost, oerr = oracle_state(sp, lpc)
        if oerr:
            per[name][1] += 1
            continue
        d = diff_states(snaps[key], ost)
        if d:
            per[name][1] += 1
            fail_detail.append((name, k, word, size, state, snaps[key], ost, d))
        else:
            per[name][0] += 1

    dt = time.time() - t0

    # ---- 比较器自测（不依赖任何源码改动，只验证 diff_states 的分辨力）
    if args.selftest:
        name, k, sp, tpc, lpc, word, size, state = cases[0]
        key = (name, k)
        ost, oerr = oracle_state(sp, lpc)
        if oerr:
            print("自测失败：Oracle 没跑通 %s" % oerr)
            return 1
        d0 = diff_states(snaps[key], ost)
        ost["r"][2] ^= 1
        ost["ps"]["z"] ^= 1
        d1 = diff_states(snaps[key], ost)
        fields = [x[0] for x in d1]
        ok = (not d0) and fields == ["r[2]", "ps.z"]
        print("基线差异：%s" % (d0 or "无"))
        print("注入 r[2]^=1、ps.z^=1 后报出的字段：%s" % (fields or "无"))
        print("比较器自测：%s" % ("PASS" if ok else "FAIL"))
        return 0 if ok else 1

    # ---- demo / 报告
    if args.demo:
        pick = [c for c in cases if c[1] == args.case_index] or cases
        name, k, sp, tpc, lpc, word, size, state = pick[0]
        key = (name, k)
        print("=== 最小闭环：%s 一组（第 %d 组初始状态）===" % (name, k))
        print("目标指令（字节原样取自固件）：%s" % disasm(fw, word, size))
        print("stub = %s（%d 字节）" % (sp, os.path.getsize(sp)))
        print("目标 PC = 0x%08X，自环 PC（dump-at）= 0x%08X" % (tpc, lpc))
        print("初态：r=[%s]" % " ".join("%08X" % x for x in state["r"]))
        print("      ps=0x%08X mdh=0x%08X mdl=0x%08X"
              % (state["ps"], state["mdh"], state["mdl"]))
        print("\nQEMU 命令：")
        print("  D300_BOOT_STUB=1 " + " ".join(cmds[key]))
        print("\nQEMU 快照（helper.c:fr_dump）：")
        print(json.dumps(snaps[key], indent=2, ensure_ascii=False))
        ost, oerr = oracle_state(sp, lpc)
        print("\nOracle 状态（frbox create('d300-b') + run(stop_addrs=[loop]))：")
        print(json.dumps(ost, indent=2, ensure_ascii=False) if ost else oerr)
        d = diff_states(snaps[key], ost) if ost else [("oracle", oerr, None)]
        print("\n逐字段比对：%s" % ("一致（%d 个字段全等）" % count_fields() if not d else d))
        return 0 if ost and not d else 1

    # ---- 汇总
    print("用例：%d 条助记符 × %d 组 = %d 组；并发 %d；耗时 %.1fs"
          % (len(per), args.cases, len(cases), args.jobs, dt))
    print("种子 seed=%d；固件 %s；初始 PS.S=0、PS.I=0；内存族寄存器压在 RAM 0x%X..0x%X"
          % (args.seed, FW_NAME, RAM_LO, RAM_HI))
    if build_errs:
        print("\n构建/回读校验失败 %d 组：" % len(build_errs))
        for e in build_errs[:5]:
            print("  %s#%d: %s" % e)
    print("\n逐助记符通过表：")
    total_ok = total = 0
    for name in sorted(per):
        ok, bad = per[name]
        total_ok += ok
        total += ok + bad
        flag = "PASS" if bad == 0 else "FAIL"
        print("  %-12s %2d/%-2d  %s" % (name, ok, ok + bad, flag))

    if skipped:
        print("\n未做用例 / 跳过：")
        byreason = {}
        for n, why in skipped:
            byreason.setdefault(why, []).append(n)
        for why, ns in byreason.items():
            print("  [%s] %s" % (why, " ".join(ns)))

    if drop_stats:
        print("\n按 @dir 地址过滤掉的实例（Oracle 读回非 0、QEMU 读回 0）：")
        for n, (dropped, kept) in sorted(drop_stats.items()):
            print("  %-12s 丢弃 %d 条，保留 %d 条" % (n, dropped, kept))

    if fail_detail:
        print("\n失配明细（前 %d 组）：" % min(len(fail_detail), args.max_fail_print))
        for name, k, word, size, state, q, o, d in fail_detail[:args.max_fail_print]:
            print("--- %s #%d  指令 %s" % (name, k, disasm(fw, word, size)))
            print("    初态 r=[%s] ps=0x%08X mdh=0x%08X mdl=0x%08X"
                  % (" ".join("%08X" % x for x in state["r"]), state["ps"],
                     state["mdh"], state["mdl"]))
            for field, qv, ov in d:
                print("    %-10s qemu=%s oracle=%s" % (field, fmt(qv), fmt(ov)))

    print("\n合计：%d/%d 组一致" % (total_ok, total))
    if total_ok != total:
        print("FAIL：有失配（见上）")
        return 1
    print("PASS：所有可比对的指令都与 Oracle 逐字段一致")
    return 0


def count_fields():
    return 1 + 16 + 11 + 6


def fmt(v):
    return "0x%08X" % v if isinstance(v, int) else v


def compute_covered():
    """跑两段固件到验收断点，收集出现过的助记符（与 parity_baseline 同口径）。"""
    from frbox.machine import create

    seen = set()
    for name, fw, stop, mx in (("d300-a", "A3000111.bin", 0x000FE50C, 200000),
                               ("d300-b", "B3000111.bin", 0x000407D8, 400000)):
        path = os.path.join(ROOT, "data", fw)
        if not os.path.exists(path):
            continue
        m = create(name)
        m.reset()
        m.load(path)
        c = m.cpu
        c.trace_on = True
        m.run(max_steps=mx, stop_pcs=[stop], spin_guard=False)
        seen |= {t[3] for t in c.trace}
    return seen


if __name__ == "__main__":
    sys.exit(main())
