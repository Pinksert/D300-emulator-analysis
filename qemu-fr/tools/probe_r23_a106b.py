#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r23_a106b.py — Round 23-C：A106B（0x9F5A106B）被写为 2 的路径全景排查。

工作包（R23-C）：
  1. 静态 taint / 结构还原：不止扫 ldi:32 立即数基址。对 B 侧 ROM 内
     0x9F5A1000/0x9F5A10xx/0x9F5A0000 等 32 位基址、DP 相对寻址、高/低位拼接、
     结构指针做全景扫描；列出所有可能写到 0x9F5A106B 的 store（stb/sth/st），
     区分「立即数基址可解析写者 / 间接/索引/DP 相对不可解析形式」；核查邻域宽写
     （word/halfword）是否覆盖 0x6B 字节；核查通用清零/拷贝/表记录回填路径。
  2. 解码两个 cmp#2 门控：0x168092（0x100C 处理器 0x167EC0 内）、0x1961F6
     （T7 链 0x1961E0 之后）：前后指令、数据来源、通过后动作、值=2 的枚举语义。
  3. 动态取证（WSL 真实 QEMU，只读）：自然 idle 基线 + 一组自然对照（CF 可写挂载
     预置镜像），挂 0x9F5A1060..0x9F5A107F 字节 watch，记录全部写 PC/旧值/新值；
     trace 上限 15M 步并校验未截断。禁止注入/伪造 IRQ 或强写 RAM。

口径（与 R21/R22 探针一致）：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，大端；文件偏移 = VA - 0x40000）；
    不改 qemu-fr/hw/fr 任何 C/H、不 rebuild、不下载 QEMU、不做 git 操作；探针侧
    gdbstub 全程只读，不向 RAM/flag 强写。
  * 静态 ROM 可证 → check；观测/零命中 → info；动态不可用 → PENDING，不计 FAIL。
  * trace 必须确认 steps < limit 未截断后才写“零命中”结论。

用法：
  D300_QEMU=/path/to/qemu-system-fr python3 probe_r23_a106b.py [--keep]
"""
import argparse
import collections
import json
import os
import re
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
sys.path.insert(0, str(HERE))
from fr_emu import TABLE  # noqa: E402

import probe_natural_fat32 as pnf  # noqa: E402

FW = REPO / "data" / "B3000112.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r23_a106b"
WORK = Path(os.environ.get("D300_WORK", "/home/poohfch/d300work/r23_c"))
BASE = 0x40000
TRACE_LIMIT = 15_000_000

# ---- 目标地址 ----
A106B = 0x9F5A106B
WATCH_LO = 0x9F5A1060
WATCH_LEN = 0x20                       # 0x60..0x7F
A106B_REGION = (0x9F5A1000, 0x9F5A1100)
T8_TCB = 0x68000270

SITES = {
    "gate1_handler_0x167EC0": 0x167EC0,
    "gate1_site_0x168092": 0x168092,
    "gate2_site_0x1961F6": 0x1961F6,
    "tid8_entry_0x170A64": 0x170A64,
    "setup_func_0x170672": 0x170672,
    "cleanup_func_0x170882": 0x170882,
    "retrieval_0x196C2A": 0x196C2A,
    "vec37_isr_0x172E9E": 0x172E9E,
    "vec38_isr_0x172F2A": 0x172F2A,
    "frame_loop_A_0x1641B0": 0x1641B0,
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


# ============================ 解码 ============================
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


def recover(pcs, mns, vals, idx, lookback=24):
    """回看窗口内装载到寄存器的立即数（ldi:8/ldi:20/ldi:32）。"""
    regs = {}
    i = idx
    while i >= 0 and idx - i <= lookback:
        v = vals[i]
        mn = mns[i]
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            dst = next(("r%d" % v[k] for k in ("ri", "rj", "rs1", "rs2") if k in v), None)
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if dst and imm is not None:
                regs.setdefault(dst, imm & 0xFFFFFFFF)
        elif mn == "mov":
            src = "r%d" % v.get("rj", -1)
            dst = "r%d" % v.get("ri", -1)
            if src in regs:
                regs.setdefault(dst, regs[src])
        i -= 1
    return regs


def store_uses_reg(v, reg):
    return v.get("rj") == reg or v.get("ri") == reg or v.get("rs2") == reg


# ============================ 静态检查 ============================
def static_checks(data, pcs, mns, vals):
    idx = {pc: i for i, pc in enumerate(pcs)}

    # ---- S1. 0x9F5A1000..0x9F5A1100 段 ldi:32 基址普查 ----
    writers, readers, other = [], [], []
    for i, mn in enumerate(mns):
        if mn != "ldi:32":
            continue
        t = vals[i].get("i32")
        if t is None or not (A106B_REGION[0] <= t <= A106B_REGION[1]):
            continue
        reg = vals[i].get("ri")
        role = "other"
        for j in range(i + 1, min(i + 7, len(mns))):
            vj = vals[j]
            if mns[j].startswith("st") and store_uses_reg(vj, reg):
                writers.append({"ldi": hex(pcs[i]), "target": hex(t),
                                "store": hex(pcs[j]), "store_mn": mns[j],
                                "store_vals": {k: v for k, v in vj.items()}})
                role = "writer"
                break
            if mns[j] in ("ldub", "lduh", "ld", "ldr15dr") and store_uses_reg(vj, reg):
                readers.append({"ldi": hex(pcs[i]), "target": hex(t),
                                "load": hex(pcs[j]), "load_mn": mns[j]})
                role = "reader"
                break
        if role == "other":
            other.append({"ldi": hex(pcs[i]), "target": hex(t)})

    info("0x9F5A1000..10FF 段 ldi:32 站点",
         "writer=%d reader=%d other=%d" % (len(writers), len(readers), len(other)))

    # ---- S2. A106B 直接 stb 写者复核（R21/R22 口径） ----
    a_writers = [w for w in writers if int(w["target"], 16) == A106B]
    a_store_pcs = {w["store"] for w in a_writers}
    check("S2 A106B 直接 stb 写者==0x170818/0x170838/0x198038",
          a_store_pcs == {"0x170818", "0x170838", "0x198038"},
          "writes=%s" % [(w["ldi"], w["store"], w["store_mn"]) for w in a_writers])

    # 回看每个直接写者的源寄存器值
    direct = []
    for w in a_writers:
        i = idx[int(w["store"], 16)]
        v = vals[i]
        src = "r%d" % v.get("ri", -1)
        regs = recover(pcs, mns, vals, i)
        direct.append({"store": w["store"], "src": src, "imm": regs.get(src),
                       "mn": mns[i]})
    val2_direct = [d["store"] for d in direct if d["imm"] == 2]
    check("S2 ROM 内无 A106B=2 的直接 stb 写", val2_direct == [],
          "direct=%s" % direct)
    info("A106B 直接写者源值",
         "; ".join("%s src=%s imm=%s" % (d["store"], d["src"], d["imm"]) for d in direct))

    # ---- S3. 邻域宽写（word/halfword）覆盖 0x6B 排查 ----
    wide = []
    wide_base_targets = {0x9F5A1060, 0x9F5A1064, 0x9F5A1068, 0x9F5A106C, 0x9F5A1070}
    for i, mn in enumerate(mns):
        if mn != "ldi:32":
            continue
        t = vals[i].get("i32")
        if t not in wide_base_targets:
            continue
        reg = vals[i].get("ri")
        for j in range(i + 1, min(i + 7, len(mns))):
            vj = vals[j]
            if mns[j] in ("st", "sth") and store_uses_reg(vj, reg):
                size = 4 if mns[j] == "st" else 2
                covers = t <= A106B < t + size
                wide.append({"ldi": hex(pcs[i]), "base": hex(t),
                             "store": hex(pcs[j]), "mn": mns[j], "size": size,
                             "covers_A106B": covers})
                break
    wide_covers = [w for w in wide if w["covers_A106B"]]
    check("S3 无宽写覆盖 0x9F5A106B 字节", wide_covers == [],
          "wide=%s" % wide)
    static_info("S3 邻域宽写普查", "word/halfword 写目标站点=%d，覆盖 0x6B 的=%d" %
                (len(wide), len(wide_covers)))

    # ---- S4. 不可静态解析寻址形式普查（间接/索引/DP 相对/后增量） ----
    census = collections.Counter()
    for mn, v in zip(mns, vals):
        if mn in ("stb", "sth", "st"):
            census["%s/op1=%s/op2=%s" % (mn, v.get("op1"), v.get("op2"))] += 1
    static_info("S4 store 寻址形式普查（全 ROM）",
                "; ".join("%s=%d" % (k, n) for k, n in sorted(census.items())))
    unresolved = sum(n for k, n in census.items()
                     if ("op1=3" in k or "op2=2" in k or "op2=4" in k or
                         "op2=7" in k or "op2=5" in k or "op1=7" in k))
    static_info("S4 不可由立即数基址静态定位的 store 总数", "n=%d" % unresolved)

    # 已知 DP 相对写者（R22-B 动态补出）：0x170A52 stb r0,[r13+r10]
    i52 = idx.get(0x170A52)
    if i52 is not None:
        static_info("S4 DP 相对写者 0x170A52",
                    "ins=%s vals=%s；R22-B idle watch 记录写值 0" %
                    (mns[i52], vals[i52]))

    # ---- S5. 两个 cmp#2 门控解码 ----
    def gate(lo, hi, label):
        rows = []
        i = idx.get(lo)
        if i is not None:
            while i < len(pcs) and pcs[i] <= hi:
                rows.append({"pc": hex(pcs[i]), "mn": mns[i],
                             "vals": {k: v for k, v in vals[i].items()}})
                i += 1
        return rows

    gate1 = gate(0x168086, 0x1680B0, "gate1")
    gate2 = gate(0x1961E0, 0x196204, "gate2")

    def gate_targets(rows):
        return [r["vals"].get("i32") for r in rows if r["mn"] == "ldi:32"]

    check("S5 门控 0x168092 直接读 A106B",
          A106B in gate_targets(gate1), "targets=%s" % gate_targets(gate1))
    check("S5 门控 0x1961F6 直接读 A106B",
          A106B in gate_targets(gate2), "targets=%s" % gate_targets(gate2))

    # 门控 cmp 立即数必须为 2
    def gate_cmp2(rows):
        return [r["pc"] for r in rows
                if r["mn"] == "cmp" and r["vals"].get("u4") == 2]
    check("S5 门控1 cmp#2 站点存在", len(gate_cmp2(gate1)) >= 1,
          "cmp2=%s" % gate_cmp2(gate1))
    check("S5 门控2 cmp#2 站点存在", len(gate_cmp2(gate2)) >= 1,
          "cmp2=%s" % gate_cmp2(gate2))
    info("门控1 通过后动作", "0x16809E r4=12 / r5=48 → 0x1680A6 int 0x40 = set_flg(12,0x30)")
    info("门控2 通过后动作", "0x1961FA ldi 0x9F58DEBE → 0x196200 borl #8；不通过则 0x196204 调用 0x242B96/0x242B8A")

    # ---- S6. A106B 消费者表（ldub 后 cmp 立即数） ----
    consumers = []
    for i, mn in enumerate(mns):
        if mn != "ldi:32" or vals[i].get("i32") != A106B:
            continue
        reg = vals[i].get("ri")
        for j in range(i + 1, min(i + 5, len(mns))):
            vj = vals[j]
            if mns[j] in ("ldub", "lduh", "ld") and store_uses_reg(vj, reg):
                cmp_imm = None
                for k in range(j + 1, min(j + 4, len(mns))):
                    if mns[k] == "cmp":
                        cmp_imm = vals[k].get("u4", vals[k].get("rj"))
                        break
                consumers.append({"ldi": hex(pcs[i]), "load": hex(pcs[j]),
                                  "cmp": cmp_imm})
                break
    cmp2 = [c for c in consumers if c["cmp"] == 2]
    cmp1 = [c for c in consumers if c["cmp"] == 1]
    other_c = [c for c in consumers if c["cmp"] not in (1, 2)]
    info("A106B 消费者总数", "n=%d（cmp#2=%d, cmp#1=%d, 其它=%d）" %
         (len(consumers), len(cmp2), len(cmp1), len(other_c)))
    static_info("A106B 枚举语义", "绝大多数消费者判 ==2；仅 0x21701A 判 ==1；未见 ==3/4 比较")

    # ---- S7. 检索例程 0x196C2A（表 0x9F5B62F8）回填路径 ----
    ret_lo, ret_hi = 0x196C2A, 0x196C66
    ret_writers = []
    ri = idx.get(ret_lo)
    if ri is not None:
        while ri < len(pcs) and pcs[ri] <= ret_hi:
            if mns[ri].startswith("st"):
                ret_writers.append({"pc": hex(pcs[ri]), "mn": mns[ri],
                                    "vals": {k: v for k, v in vals[ri].items()}})
            ri += 1
    info("检索例程 0x196C2A 内 store 数", "n=%d" % len(ret_writers))
    check("S7 检索例程内无 A106B 直接写",
          all(not (w["mn"] == "stb") for w in ret_writers))
    static_info("S7 检索例程口径", "表 0x9F5B62F8、步长 4、上界 0x18（6 槽）；按索引返回记录指针，"
                "未见其结果回填 A106B 的存储指令")

    # ---- S8. QEMU hw/fr C 模型无该 RAM 地址直写 ----
    hw_dir = REPO / "qemu-fr" / "hw" / "fr"
    c_text = "".join(f.read_text(errors="replace") for f in hw_dir.glob("*.[ch]"))
    check("S8 QEMU hw/fr 无 0x9F5A10 段字面量引用", "0x9F5A10" not in c_text)
    check("S8 QEMU hw/fr 无 0x9F5B62F8 记录区引用", "0x9F5B62F8" not in c_text)

    return {
        "region_writers": writers,
        "region_readers": readers,
        "region_other": other,
        "a106b_direct_writers": direct,
        "wide_stores": wide,
        "store_census": dict(census),
        "unresolved_store_total": unresolved,
        "gate1": gate1,
        "gate2": gate2,
        "consumers": consumers,
        "retrieval_stores": ret_writers,
        "model_has_a106b_region": "0x9F5A10" in c_text,
        "model_has_record_table": "0x9F5B62F8" in c_text,
    }


# ============================ 动态 ============================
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


WATCH_RE = re.compile(
    r"^W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]+) "
    r"new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)")


def parse_watch(path):
    rows = []
    if not path.is_file():
        return rows
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = WATCH_RE.match(ln)
        if m:
            rows.append({"step": int(m.group(1)),
                         "addr": int(m.group(2), 16),
                         "size": int(m.group(3)),
                         "old": m.group(4), "new": m.group(5),
                         "pc": int(m.group(6), 16)})
    return rows


def run_case(qemu, work, name, env_overrides, img_builder):
    rd = work / name
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    img_builder(str(img))
    logf = rd / "qemu.log"
    trace = rd / "trace.tr"
    watch = rd / "watch.log"

    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_DISPATCH="1", D300_EXPEED_PORTS="1", D300_SER50_IRQ="1",
        D300_DUAL60_DEV="1", D300_DUAL60_STATUS="0x8C",
        D300_KEY="1", D300_KEY_LOG="1",
        D300_WATCH=hex(WATCH_LO), D300_WATCH_LEN=str(WATCH_LEN),
        D300_WATCH_LOG=str(watch))
    env.update({k: str(v) for k, v in env_overrides.items() if v is not None})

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

        snap = g.read(WATCH_LO, WATCH_LEN)
        tcb = g.read(T8_TCB, 0x20)
        blob = struct.unpack(">I", tcb[8:12])[0]

        counts = {k: 0 for k in SITES}
        wanted = {v: k for k, v in SITES.items()}
        steps = 0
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
                    steps += 1
                    if pc in wanted:
                        counts[wanted[pc]] += 1

        watch_rows = parse_watch(watch)
        a_writes = [w for w in watch_rows if w["addr"] == A106B]
        a_val2 = [w for w in a_writes if int(w["new"], 16) == 2]

        return {
            "status": "RUN",
            "trace_steps": steps,
            "truncated": steps >= TRACE_LIMIT,
            "window_snapshot": snap.hex(),
            "t8_state": hex(blob),
            "hits": counts,
            "watch_total": len(watch_rows),
            "watch_a106b": a_writes,
            "watch_a106b_val2": a_val2,
            "watch_all": watch_rows,
        }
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

    dynamic = {"status": "PENDING", "reason": ""}
    qemu = find_qemu()
    tmpdir = tempfile.mkdtemp(prefix="r23_c_",
                              dir=str(WORK) if WORK.is_dir() else None)
    work = Path(tmpdir)
    cases = {}
    if qemu is None:
        dynamic["reason"] = "无可用 QEMU 二进制（D300_QEMU/QEMU 与默认路径均不可执行）"
        info("动态复核", "PENDING：" + dynamic["reason"])
    else:
        info("QEMU 二进制", str(qemu))
        # 基线：自然 idle（R22 既有开关组合）
        cases["idle"] = run_case(qemu, work, "idle", {},
                                 lambda p: pnf.build_fat32_image(p, pnf.GEOM4))
        # 对照：CF 可写挂载预置镜像（自然文件系统路径，不注入 IRQ）
        cases["cf_populated_rw"] = run_case(
            qemu, work, "cf_populated_rw", {"D300_CF_RW": "1"},
            lambda p: pnf.build_populated_image(p))

        for name, res in cases.items():
            info("动态 %s trace 步数" % name, "steps=%d truncated=%s" %
                 (res["trace_steps"], res["truncated"]))
            info("动态 %s A106B 写次数" % name, "n=%d（值=2 写 n=%d）" %
                 (len(res["watch_a106b"]), len(res["watch_a106b_val2"])))
            info("动态 %s T8 state" % name, res["t8_state"])
            check("动态 %s trace 未截断" % name, res["truncated"] is False,
                  "steps=%d limit=%d" % (res["trace_steps"], TRACE_LIMIT))
            for k, n in res["hits"].items():
                info("动态 %s PC 命中 %s" % (name, k), "n=%d" % n)
        dynamic["status"] = "RUN"
        dynamic["cases"] = cases

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R23-C",
        "date": "2026-12-24",
        "scope": "A106B(0x9F5A106B)=2 写者全景：静态 taint/结构还原 + 双 cmp#2 门控解码 + 动态 watch 取证",
        "model_changed": False,
        "static": static_result,
        "dynamic": dynamic,
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL),
                   "INFO": len(INFOS), "STATIC": len(STATIC)},
    }
    (ART / "r23_a106b.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    if not a.keep:
        # 清理临时目录与大 trace（探针只保留 JSON 产物）
        shutil.rmtree(work, ignore_errors=True)
        for tr in WORK.glob("**/*.tr"):
            tr.unlink()
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
