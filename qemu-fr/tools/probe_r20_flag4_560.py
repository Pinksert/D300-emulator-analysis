#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r20_flag4_560.py — R20：Task6 flag4 等待链 `[0x560]` 簇静态语义解码、
vec 0x11/0x25 槽位派发链与 0x3F0E4 状态机上游条件复核（KNOWN_ISSUES §1.1 Task6 段）。

紧接 R19（`results/analysis/r19_flag4_560.md`）：R19 已证实 `[0x560]` bit3(0x08)
固件无置位站点、模型低 4K 为普通 RAM、模型无器件请求 vec 0x11/0x25。本轮新角度：
  1. 完整反汇编 init `0xA81A6/0xA8270` 与回调副本 `0xA92E8/0xA93AE/0xA9560`，
     逐条清点 `0x560..0x564/0x566/0x568`、`0x400/0x40A/0x42A`、`0xB0/0xB1/0xBE`、
     `0x40/0x41/0x06` 的读写、写值、位掩码与顺序；对照已建模 A 侧器件
     （0xAF AF / 0x174 ADC / 0x524/0x534 XFER / 0x590 D592）核对握手形态。
  2. vec 0x11(`0x0809F0`)/0x25(`0x080DDA`) 派发器槽值、默认桩 `0x081336`(ret)；
     槽 `0x3F020/0x3F07C/0x3F0E4` 各写者注册上下文与取值。
  3. 缺口位链：0x80/0x100/0x200 置位站点的门控条件（RAM 字节比较 / 状态机尾段），
     确认是否存在不依赖 vec 0x11/0x25 派发的置位路径。

动态（GDB 只读快照 + D300_WATCH 只读观测，不改 RAM、不伪造 IRQ）：
  - base：R19 基线 env；xfer_on：+XFER524/534；
  - diag_vec25 / diag_vec11：**STUB/诊断对照**——主 tick 仍走 vec 0x2B 保启动，
    用第二定时器 `D300_A_TICK2` 改投 0x25/0x11，让定时器 IRQ 打到已填槽位，仅观察
    `0xA93AE/0xA9560` 在 bit3=0 时的回退路径行为；不冒充自然外设事件，不用 GDB
    写 RAM 伪造状态。

用法：
    python3 -u qemu-fr/tools/probe_r20_flag4_560.py [--extra-secs 1.0]

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件/探针异常。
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
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))

QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
MODEL_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
ART = os.path.join(REPO, "results", "analysis", "artifacts", "r20_flag4_560")

BASE_A = 0x80000
TBR_A = 0xFFC00

BLOCK_LO = 0x550
BLOCK_HI = 0x57F
BLOCK_LEN = BLOCK_HI - BLOCK_LO + 1  # 48

TRACE_LIMIT = 40_000_000
PAIRS = 7
INTERVAL = 0.20

PASS = 0
FAIL = 0
INFOS = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS %s %s" % (name, detail))
    else:
        FAIL += 1
        print("FAIL %s %s" % (name, detail))


def info(name, detail):
    INFOS.append({"name": name, "detail": str(detail)})
    print("INFO %s %s" % (name, detail))


# ---------------------------------------------------------------------------
# 静态反汇编侧
# ---------------------------------------------------------------------------

def load_ins():
    pkl = os.environ.get("INS_A_PKL") or "/home/poohfch/d300work/ins_A.pkl"
    if not os.path.isfile(pkl):
        info("ins_pkl", "未找到 %s（静态反汇编降级为 INFO）" % pkl)
        return None
    import pickle
    with open(pkl, "rb") as f:
        return pickle.load(f)


def slot_writers(ins, slot):
    """ldi:20 把槽位载入 ri；后 4 条内 st[rj==槽位寄存器] 为写者。
    写者取值：回看最多 4 条内 ldi:20/ldi:8 到 st 值寄存器（记录 ri）。
    （与 fr_emu 派发一致：st 基址=r[rj]，值=r[ri]。）"""
    writers = []
    for i, (pc, mn, nb, v) in enumerate(ins):
        if mn == "ldi:20" and v.get("i20") == slot:
            slot_reg = v.get("ri")
            for j in range(i + 1, min(len(ins), i + 4)):
                p2, m2, n2, v2 = ins[j]
                if m2 in ("st", "stb", "sth") and v2.get("rj") == slot_reg:
                    val = None
                    for k in range(max(0, i - 4), i):
                        _, m3, _, v3 = ins[k]
                        if m3 in ("ldi:20", "ldi:8") and v3.get("ri") == v2.get("ri"):
                            val = (v3.get("i20") if m3 == "ldi:20" else v3.get("i8"))
                    writers.append((p2, val))
                    break
    return sorted(writers)


# 槽位写者期望：site -> 注册值（None = 清槽 0）
SLOT_WRITERS = {
    0x3F020: {  # vec 0x11 槽
        0xA7FFA: 0, 0xA822A: 0xA9560, 0xA82B0: 0, 0xA9416: 0xA9560,
        0xA958A: 0, 0xA9646: 0,
    },
    0x3F07C: {  # vec 0x25 槽
        0xA8220: 0xA93AE, 0xA82C2: 0,
    },
    0x3F0E4: {  # 状态机槽（A 侧；0xF37CA/0xF87D6/0xFB7CA 为高 ROM 另一核登记）
        0xA7F82: 0xA92E8, 0xA80F0: 0xA9616, 0xA813C: 0, 0xA8188: 0,
        0xA8F7A: 0xA95F2, 0xA9320: 0xA9616, 0xA939A: 0, 0xA957C: 0,
        0xA9606: 0, 0xA962A: 0, 0xF37CA: 0, 0xF87D6: 0, 0xFB7CA: 0,
    },
}

# 缺位点 set_flg(4, mask) 站点：site -> (mask, 归属)
SETFLG_SITES = {
    0xA93FA: (0x400, "vec25 回调 0xA93AE bit3 分支"),
    0xA9444: (0x400, "回调 0xA93AE fallback RAM 门控"),
    0xA93A6: (0x100, "cb_SH 尾段 0xA9392 状态机"),
    0xA9474: (0x80, "0x3F0E4 状态机分支 A"),
    0xA953E: (0x80, "0x3F0E4 状态机分支 B"),
    0xA9612: (0x200, "状态机尾段 0xA95F2"),
    0xA9636: (0x200, "状态机分支 0xA963A"),
    0xA9652: (0x200, "0xA963A 清槽后置位"),
    0xA8158: (0x200, "Task 路径 0xA8100"),
}

# 派发器入口（含兄弟槽 vec 0x12/0x26）
DISPATCHERS = {
    0x11: (0x0809F0, 0x3F020),
    0x12: (0x080A22, 0x3F024),
    0x25: (0x080DDA, 0x3F07C),
    0x26: (0x080E02, 0x3F080),
}


def static_analysis(ins):
    out = {"vec_table": {}, "slots": {}, "block_550_57f": {}, "setflg_sites": {},
           "model_regions": {}, "model_irq": {}, "dispatcher": {}}
    if ins is None:
        return out

    fwb = open(FWA, "rb").read()

    def u32(ea):
        o = ea - BASE_A
        return struct.unpack(">I", fwb[o:o + 4])[0]

    def vec_entry(vec):
        return u32(TBR_A + (255 - vec) * 4)

    # --- S1 向量表 ---
    vec_rows = {}
    for vec, (entry, slot) in DISPATCHERS.items():
        ent = vec_entry(vec)
        vec_rows[hex(vec)] = {"entry": hex(ent), "slot": hex(slot)}
        check("S1_vec%02x_entry" % vec, ent == entry,
              "vec 0x%02X -> 0x%06X" % (vec, ent))
    out["vec_table"] = vec_rows

    # --- S2 槽位写者与注册值 ---
    slot_rows = {}
    for slot, exp in SLOT_WRITERS.items():
        got = slot_writers(ins, slot)
        got_map = {pc: val for pc, val in got}
        slot_rows[hex(slot)] = {
            "writers": ["%06X=%s" % (p, ("0x%X" % v) if v else "0") for p, v in got],
            "expected": ["%06X=%s" % (p, ("0x%X" % v) if v else "0")
                         for p, v in sorted(exp.items())],
        }
        missing = [p for p in exp if p not in got_map]
        check("S2_slot_%05X_writers" % slot, not missing,
              "缺写者=%s；got=%s" % (missing, [hex(p) for p, _ in got]))
        mism = [("%06X got=%s exp=%s" % (p, got_map.get(p), v))
                for p, v in exp.items() if got_map.get(p) != v]
        check("S2b_slot_%05X_values" % slot, not mism, "不符=%s" % mism)
    out["slots"] = slot_rows

    # --- S3 派发器默认桩 0x081336 = ret ---
    stub = None
    for pc, mn, nb, v in ins:
        if pc == 0x081336:
            stub = mn
            break
    check("S3_default_stub_ret", stub == "ret", "0x081336=%s" % stub)
    out["dispatcher"]["default_stub"] = hex(0x081336)
    out["dispatcher"]["stub_mn"] = stub

    # --- S4 0x560 簇立即数引用 ---
    imm_refs = collections.defaultdict(list)
    for pc, mn, nb, v in ins:
        for k in ("i32", "i20", "i8"):
            x = v.get(k)
            if isinstance(x, int) and BLOCK_LO <= x <= BLOCK_HI:
                imm_refs[x].append((pc, mn, k))
    refs_560 = sorted(pc for pc, _, _ in imm_refs.get(0x560, []))
    check("S4_560_imm_refs",
          refs_560 == [0xA81A8, 0xA8274, 0xA92F4, 0xA93B8, 0xA9560],
          "0x560 引用=%s" % [hex(x) for x in refs_560])
    middle = {hex(a): [hex(p) for p, _, _ in v]
              for a, v in imm_refs.items() if 0x561 <= a <= 0x56F}
    check("S4b_561_56f_no_imm", middle == {}, "0x561..0x56F=%s" % middle)

    dmov_hits = []
    for pc, mn, nb, v in ins:
        if mn not in ("dmov", "dmovh", "dmovb"):
            continue
        for k, sc in (("dir10", 4), ("dir9", 2), ("dir8", 1)):
            x = v.get(k)
            if isinstance(x, int) and BLOCK_LO <= x * sc <= BLOCK_HI:
                dmov_hits.append((hex(pc), mn, hex(x * sc)))
    check("S4c_no_dmov_in_block", dmov_hits == [], "dmov=%s" % dmov_hits)
    out["block_550_57f"] = {
        "imm_refs_560": [hex(x) for x in refs_560],
        "imm_refs_561_56f": middle,
        "dmov_direct": dmov_hits,
    }

    # --- S6 set_flg 站点核对：r12=0xD0、r4=4、r5=mask ---
    idx = {t[0]: i for i, t in enumerate(ins)}
    site_rows = []
    for site, (mask, note) in sorted(SETFLG_SITES.items()):
        if site not in idx:
            site_rows.append({"site": hex(site), "present": False, "note": note})
            continue
        i = idx[site]
        reg = {}
        for j in range(max(0, i - 6), i):
            _, m2, _, v2 = ins[j]
            if m2 in ("ldi:8", "ldi:20", "ldi:32"):
                reg[v2["ri"]] = (v2.get("i8") if v2.get("i8") is not None
                                 else v2.get("i20") if v2.get("i20") is not None
                                 else v2.get("i32"))
        ok = reg.get(4) == 4 and reg.get(5) == mask and reg.get(12) == 0xD0
        site_rows.append({"site": hex(site), "present": True, "mask": hex(mask),
                          "r4": reg.get(4), "r5": reg.get(5), "r12": reg.get(12),
                          "ok": ok, "note": note})
    out["setflg_sites"] = site_rows
    missing = [r for r in site_rows if r["present"] and not r["ok"]]
    check("S6_setflg_sites_ok", not missing, "不符=%s" % missing)

    # --- S7 模型侧 MMIO 覆盖普查 ---
    src = open(MODEL_C, encoding="utf-8", errors="replace").read()
    region_re = re.compile(
        r"memory_region_add_subregion(?:_overlap)?\([^,]+,\s*(0x[0-9a-fA-F]+)")
    bases = sorted(set(int(m, 16) for m in region_re.findall(src)))
    in_block = [hex(b) for b in bases if BLOCK_LO <= b <= BLOCK_HI]
    out["model_regions"] = {"add_subregion_bases": [hex(b) for b in bases],
                            "overlays_in_550_57f": in_block}
    check("S7_no_io_region_in_block", in_block == [],
          "0x550..0x57F IO 覆盖=%s" % in_block)
    for label, base in (("XFER524", 0x524), ("XFER534", 0x534), ("ADC", 0x174),
                        ("CLZ", 0x3F4), ("AF", 0xAF), ("D592", 0x590)):
        check("S7_region_%s" % label, base in bases, "%s @ 0x%X" % (label, base))

    # --- S8 模型侧中断请求：无 vec 0x11/0x25 字面量 ---
    model_vecs = set()
    for ln in src.splitlines():
        m = re.search(r"fr_request_irq\([^,]+,\s*0x([0-9A-Fa-f]+)", ln)
        if m:
            model_vecs.add(int(m.group(1), 16))
        m = re.search(r"rx_vec\s*=\s*0x([0-9A-Fa-f]+)", ln)
        if m:
            model_vecs.add(int(m.group(1), 16))
    out["model_irq"] = {"literal_vecs": sorted(hex(v) for v in model_vecs)}
    check("S8_no_literal_11_25", 0x11 not in model_vecs and 0x25 not in model_vecs,
          "字面量 vec=%s" % sorted(hex(v) for v in model_vecs))
    info("S8_model_vec", "A 侧已建模请求源=%s"
         % sorted(hex(v) for v in model_vecs))
    return out


# ---------------------------------------------------------------------------
# 动态对照
# ---------------------------------------------------------------------------

TARGETS = [
    ("dispatcher25", 0x080DDA), ("slot25_reader", 0x080DE2),
    ("dispatcher11", 0x0809F0), ("slot11_reader", 0x0809FA),
    ("cb25", 0xA93AE), ("cb11", 0xA9560), ("cb_SH", 0xA92E8),
    ("cb_sh_tail", 0xA9392), ("cb11b", 0xA95F2), ("sm_0xA9616", 0xA9616),
    ("cb25_fallback", 0xA9402), ("cb25_bit3_branch", 0xA93EC),
    ("set400_a", 0xA93FA), ("set400_b", 0xA9444),
    ("set100", 0xA93A6), ("set80_a", 0xA9474), ("set80_b", 0xA953E),
    ("set200_a", 0xA9612), ("set200_b", 0xA9636), ("set200_c", 0xA9652),
    ("set200_task", 0xA8158),
    ("task6_wai", 0xA7FC6),
]
TGT = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")
WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=(\d+) old=([0-9A-Fa-f]*)"
    r" new=([0-9A-Fa-f]+)(?: \(同值\))? pc=0x([0-9A-Fa-f]+)")

# 额外快照的 RAM 状态字节 / 低 4K 配置字节
EXTRA_MEM = [0x40, 0x41, 0x06, 0xB0, 0xB1, 0xBE,
             0x4561C, 0x4561D, 0x45622, 0x45623, 0x45625, 0x45626,
             0x45627, 0x45658, 0x4565E]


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
                    step = int(parts[0])
                    pc = int(parts[1], 16)
                except ValueError:
                    continue
                total += 1
                lbl = TGT.get(pc)
                if lbl:
                    counts[lbl] += 1
                    if lbl not in first:
                        first[lbl] = step
    return counts, first, total


def parse_watch(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = WATCH_RE.search(ln)
            if not m:
                continue
            step, addr, size, old, new, pc = m.groups()
            rows.append({"step": int(step), "addr": int(addr, 16),
                          "size": int(size), "old": int(old, 16) if old else None,
                          "new": int(new, 16), "pc": int(pc, 16)})
    return rows


def run_case(tag, extra_secs, env_extra=None, diag=False, workdir=None):
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf
    env_extra = env_extra or {}

    tmp = os.path.join(workdir, tag)
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    sock_path = os.path.join(tmp, "u1.sock")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    watch = os.path.join(tmp, "watch.log")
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

    base_kw = dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path,
        D300_A_D592="1", D300_A_AF="1")
    base_kw.update(env_extra)
    env = pnf.base_env(**base_kw)
    env["D300_WATCH"] = "0x%X" % BLOCK_LO
    env["D300_WATCH_LEN"] = str(BLOCK_LEN)
    env["D300_WATCH_LOG"] = watch

    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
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

        block = list(g.read(BLOCK_LO, BLOCK_LEN))
        b0560 = block[0x560 - BLOCK_LO]
        slot_25 = words(0x3F07C, 1)[0]
        slot_11 = words(0x3F020, 1)[0]
        slot_sh = words(0x3F0E4, 1)[0]
        slot_12 = words(0x3F024, 1)[0]
        slot_26 = words(0x3F080, 1)[0]
        t6 = words(0x045AD8, 8)
        pat4 = words(0x45C70, 1)[0]
        extra = {hex(a): g.read(a, 1)[0] for a in EXTRA_MEM}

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

        watch_rows = parse_watch(watch)
        w560 = [r for r in watch_rows if r["addr"] == 0x560]
        w560_pcs = sorted({hex(r["pc"]) for r in w560})
        w560_bit3 = [hex(r["pc"]) for r in w560 if r["new"] & 0x08]
        w_by_addr = collections.Counter(hex(r["addr"]) for r in watch_rows)
        info("watch", "%s W 事件 %d 笔；0x560 %d 笔，写者 PC=%s；bit3 置位笔=%d"
             % (tag, len(watch_rows), len(w560), w560_pcs, len(w560_bit3)))

        pc_final = pf.Hmp(mon).pc()
        info("final", "%s PC=%s" % (tag, hex(pc_final) if pc_final is not None else None))
        info("snapshot", "%s 0x560=0x%02X slot25=0x%06X slot11=0x%06X slotSH=0x%06X "
             "slot12=0x%06X slot26=0x%06X pat4=0x%08X"
             % (tag, b0560, slot_25, slot_11, slot_sh, slot_12, slot_26, pat4))

        return {
            "case": tag,
            "diag": diag,
            "qemu": QEMU,
            "env_extra": env_extra,
            "final_pc": ("0x%06X" % pc_final) if pc_final is not None else None,
            "mem": {
                "block_550_57f": ["%02X" % b for b in block],
                "b0560": "0x%02X" % b0560,
                "slot_3F07C": "0x%06X" % slot_25,
                "slot_3F020": "0x%06X" % slot_11,
                "slot_3F0E4": "0x%06X" % slot_sh,
                "slot_3F024": "0x%06X" % slot_12,
                "slot_3F080": "0x%06X" % slot_26,
                "t6_45AD8": ["%08X" % x for x in t6],
                "flag4_pattern_45C70": "0x%08X" % pat4,
                "extra_bytes": extra,
            },
            "log": {"accepts_by_vec": accepts},
            "watch": {"writes": len(watch_rows), "by_addr": dict(w_by_addr),
                      "w560_count": len(w560), "w560_pcs": w560_pcs,
                      "w560_bit3_sites": w560_bit3},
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


def dynamic_checks(cases):
    by = {c["case"]: c for c in cases}
    base = by.get("base")
    check("D_base_present", base is not None, "基线组=%s" % list(by))
    if base is None:
        return

    for c in cases:
        tag = c["case"]
        diag = c["diag"]
        check("D1_%s_trace_not_truncated" % tag,
              not c["trace"]["truncated"],
              "steps=%d/%d" % (c["trace"]["steps"], TRACE_LIMIT))
        acc = c["log"]["accepts_by_vec"]
        counts = c["trace"]["counts"]
        t6 = c["mem"]["t6_45AD8"]
        booted = c["watch"]["writes"] > 0
        waiting = (int(t6[2], 16) & 0x00100004) != 0 and int(t6[5], 16) == 0x780

        if not diag:
            # 自然组：vec 0x11/0x25 必须 0 受理，链上站点全冷
            check("D2_%s_no_vec11_25" % tag,
                  acc.get("11", 0) == 0 and acc.get("25", 0) == 0,
                  "accepts=%s" % acc)
            hot = [lbl for lbl in ("dispatcher25", "slot25_reader", "dispatcher11",
                   "slot11_reader", "cb25", "cb11", "cb_SH", "cb_sh_tail",
                   "cb11b", "sm_0xA9616", "set400_a", "set400_b", "set100",
                   "set80_a", "set80_b", "set200_a", "set200_b", "set200_c",
                   "set200_task") if counts.get(lbl, 0)]
            check("D3_%s_chain_sites_cold" % tag, not hot, "命中=%s" % hot)
        else:
            # STUB 诊断组：定时器 IRQ 必须真的打进已填槽，派发器/回调被命中；
            # 但 bit3=0 回退路径不得置起 flag4 任何位，0x560 bit3 仍为 0。
            vec = "25" if "25" in tag else "11"
            cb = "cb25" if vec == "25" else "cb11"
            disp = "dispatcher25" if vec == "25" else "dispatcher11"
            check("D2d_%s_accepts_vec" % tag, acc.get(vec, 0) > 0,
                  "accepts=%s" % acc)
            check("D3d_%s_dispatcher_hit" % tag, counts.get(disp, 0) > 0,
                  "%s hits=%d" % (disp, counts.get(disp, 0)))
            check("D3d_%s_cb_hit" % tag, counts.get(cb, 0) > 0,
                  "%s hits=%d" % (cb, counts.get(cb, 0)))
            info("diag_fallback", "%s fallback 0xA9402=%d bit3 分支 0xA93EC=%d"
                 % (tag, counts.get("cb25_fallback", 0),
                    counts.get("cb25_bit3_branch", 0)))

        pat4_val = int(c["mem"]["flag4_pattern_45C70"], 16)
        if diag:
            # STUB 诊断组：回调被定时器人工驱动，允许其在自身 RAM 门控下置起
            # 0x400 等非阻塞位；只断言 R19 缺口的 0x80/0x100/0x200 三个位仍为 0，
            # 其余状态如实记录为 INFO，不冒充自然完成。
            info("diag_state", "%s T6[2]=%s T6[5]=%s pat4=0x%08X"
                 % (tag, t6[2], t6[5], pat4_val))
            check("D4d_%s_gap_bits_clear" % tag, (pat4_val & 0x380) == 0,
                  "pat4=0x%08X（缺口位 0x80/0x100/0x200）" % pat4_val)
            check("D4d_%s_task6_waiting_flag" % tag,
                  (int(t6[2], 16) & 0x00100004) != 0 or not booted,
                  "t6[2]=%s booted=%s" % (t6[2], booted))
        else:
            check("D4_%s_task6_waiting" % tag, waiting or not booted,
                  "t6[2]=%s t6[5]=%s booted=%s" % (t6[2], t6[5], booted))
            check("D4b_%s_pat4_zero" % tag, pat4_val == 0,
                  "pat4=%s" % c["mem"]["flag4_pattern_45C70"])
        pc = int(c["final_pc"], 16) if c["final_pc"] else 0
        check("D5_%s_pc_in_a_rom" % tag, BASE_A <= pc < BASE_A + 0x80000,
              "PC=%s" % c["final_pc"])
        check("D6_%s_560_bit3_clear" % tag,
              (int(c["mem"]["b0560"], 16) & 0x08) == 0,
              "[0x560]=%s" % c["mem"]["b0560"])
        check("D7_%s_watch_no_bit3" % tag,
              not c["watch"]["w560_bit3_sites"],
              "bit3 写者=%s" % c["watch"]["w560_bit3_sites"])

    # 自然组之间块签名一致；诊断组单列（回调被 STUB 定时器驱动，可能改写簇内 RMW）
    natural = [c for c in cases if not c["diag"]]
    booted = [c for c in natural if c["watch"]["writes"] > 0]
    degraded = [c["case"] for c in natural if c["watch"]["writes"] == 0]
    b560 = {c["case"]: c["mem"]["b0560"] for c in booted}
    check("D8_560_stable_natural", len(set(b560.values())) == 1,
          "自然组 0x560=%s；退化组=%s" % (b560, degraded))
    block_sig = {c["case"]: tuple(c["mem"]["block_550_57f"]) for c in booted}
    check("D8b_block_stable_natural", len(set(block_sig.values())) == 1,
          "自然组 48 字节签名数=%d" % len(set(block_sig.values())))
    info("D8_degraded", "未跑到块初始化的自然组=%s" % degraded)
    info("D8_block", "已初始化自然组 0x550..0x57F 终态=%s"
         % booted[0]["mem"]["block_550_57f"] if booted else "无已初始化组")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extra-secs", type=float, default=1.0)
    args = ap.parse_args()

    if not os.path.isfile(FWA):
        print("SKIP 固件缺失: %s" % FWA)
        return 2
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        print("SKIP QEMU 缺失: %s" % QEMU)
        return 2

    ins = load_ins()
    static = static_analysis(ins)

    cases = []
    if os.path.isfile(QEMU):
        workdir = "/home/poohfch/d300work/r20_c"
        shutil.rmtree(workdir, ignore_errors=True)
        os.makedirs(workdir, exist_ok=True)
        cases.append(run_case("base", args.extra_secs, {}, False, workdir))
        cases.append(run_case("xfer_on", args.extra_secs,
                              {"D300_A_XFER524": "1", "D300_A_XFER534": "1"},
                              False, workdir))
        # STUB/诊断：主 tick 仍走 vec 0x2B 保启动；第二定时器 TICK2 改投
        # vec 0x25 / 0x11，打到已填槽，仅观察 bit3=0 回退路径行为。
        cases.append(run_case("diag_vec25", args.extra_secs,
                              {"D300_A_TICK2": "1", "D300_TIMER2_VEC": "0x25",
                               "D300_TIMER2_MS": "200", "D300_TIMER2_MAX": "5"},
                              True, workdir))
        cases.append(run_case("diag_vec11", args.extra_secs,
                              {"D300_A_TICK2": "1", "D300_TIMER2_VEC": "0x11",
                               "D300_TIMER2_MS": "200", "D300_TIMER2_MAX": "5"},
                              True, workdir))
        dynamic_checks(cases)

    os.makedirs(ART, exist_ok=True)
    result = {"pass": PASS, "fail": FAIL, "infos": INFOS,
              "static": static, "dynamic": cases}
    with open(os.path.join(ART, "r20_flag4_560.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print("== R20 结果: PASS=%d FAIL=%d ==" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
