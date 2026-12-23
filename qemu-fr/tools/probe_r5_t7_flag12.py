#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r5_t7_flag12.py —— R5：T7 等待点 / flag12 控制块与置位者定位。

链路（静态推断，待动态复核）：
  flag12 某等待位置位 → T7 twai_flg(12, 0xA2A05E1C, OR, 永久) 唤醒
    → T7 状态机 → 0x175714 / 0x196222 → 0x1961E0（A0284 bit7 RMW，
      前置 A106B==2）→ starter 0x19636A：clr_flg(16,0) + sta_tsk(19)
      @0x1963AE → T19 入口 0x1963EC。

口径（与 R3/R4 一致）：
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，大端）；不改任何模型/源码。
  * 静态推断与实测分开标注：ROM 可证的标 STATIC，需跑 QEMU 的标 PENDING。
  * 不向 flag / RAM 强写伪造唤醒；探针侧不发出任何对 0x68000970 的 M 写。
  * 无 QEMU 二进制时：只跑 ROM 静态检查，打印 STATIC/PENDING，退出码 2，
    不产生动态 PASS。

用法：
  QEMU=/path/to/qemu-system-fr 或 D300_QEMU=/path/to/...
  python3 probe_r5_t7_flag12.py [--keep]
"""
import argparse
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FW = REPO / "data" / "B3000112.bin"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import probe_natural_fat32 as pnf  # noqa: E402

# ---- 候选 QEMU 二进制（环境变量优先） ----
QEMU_CANDIDATES = [
    os.environ.get("D300_QEMU"),
    os.environ.get("QEMU"),
    "/home/poohfch/qemu/build-fr/qemu-system-fr",
    "/home/poohfch/d300work/qemu-system-fr-r4",
]

# ---- 地址（R3/R4 实测口径） ----
CTL = 0x70000020
FLAG12_OBJ = 0x68000968        # flag12 控制块（sentinel）
FLAG12_BITMAP = 0x68000970     # 标志字 = obj+8
TASK_TABLE = 0x54C00
TASK_STRIDE = 0x1C

TCBS = {"T7": 0x68000244, "T5": 0x680001EC,
        "T19": 0x68000454, "T22": 0x680004D8}

# T7 体内/链上站点（trace-insn 计数）
TRACE_PCS = {
    "T7_entry_0x175192": 0x175192,
    "tslp_0x1751EA": 0x1751EA,
    "twai12_block_0x175270": 0x175270,
    "pol14_0x1752A6": 0x1752A6,
    "pol12_bit4_0x17566E": 0x17566E,
    "twai12_0x1756D8": 0x1756D8,
    "pol12_bit5_0x1756FE": 0x1756FE,
    "ind_call_0x175714": 0x175714,
    "func_0x1961E0": 0x1961E0,
    "borh_A0284_0x1961E8": 0x1961E8,
    "starter_0x19636A": 0x19636A,
    "sta_tsk19_0x1963AE": 0x1963AE,
    "T19_entry_0x1963EC": 0x1963EC,
    "func2_0x196222": 0x196222,
}

# 门控/状态字节（末态采样）
GATES = {
    "D09B": 0x9F58D09B,
    "A0284": 0x9F5A0284,
    "D08F": 0x9F58D08F,
    "A106B": 0x9F5A106B,
    "S05E": 0x9F59705E,
    "S05A": 0x9F59705A,
    "D451": 0x9F58D451,
    "D452": 0x9F58D452,
    "D453": 0x9F58D453,
}

PASS, FAIL, INFOS, STATIC = [], [], [], []


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def info(name, detail=""):
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def static_info(name, detail=""):
    print("STATIC  %-70s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    STATIC.append(name)


# ---- ROM 静态解码 ----
sys.path.insert(0, str(REPO / "emu"))
from fr_emu import TABLE  # noqa: E402

BASE = 0x40000
SVC_NAME = {0xD0: "set_flg", 0xD1: "clr_flg", 0xD2: "wai_flg",
            0x96: "pol_flg", 0x56: "twai_flg", 0xD4: "ref_flg"}


def load_fw():
    return FW.read_bytes()


def u32(data, va):
    return struct.unpack_from(">I", data, va - BASE)[0]


def _insns(data):
    out, off = [], 0
    while off < len(data) - 2:
        ins = TABLE.decode(data, off)
        if ins is None:
            out.append({"pc": BASE + off, "mn": "??", "vals": {}, "size": 2})
            off += 2
            continue
        mn, _b, vals, size, _w = ins
        out.append({"pc": BASE + off, "mn": mn, "vals": dict(vals),
                    "size": size})
        off += size
    return out


def _recover(ins, idx, lookback=18):
    regs = {}
    i = idx - 1
    while i >= 0 and idx - i <= lookback:
        v = ins[i]["vals"]
        mn = ins[i]["mn"]
        if mn in ("ldi:8", "ldi:20", "ldi:32"):
            dst = next(("r%d" % v[k] for k in ("ri", "rj", "rs1", "rs2")
                        if k in v), None)
            imm = v.get("i8", v.get("i20", v.get("i32")))
            if dst and imm is not None:
                regs.setdefault(dst, imm & 0xFFFFFFFF)
        elif mn == "mov":
            dst, src = "r%d" % v.get("ri", -1), "r%d" % v.get("rj", -1)
            if src in regs:
                regs.setdefault(dst, regs[src])
        i -= 1
    return regs


def decode_site(data, pc):
    """返回某 int 站点的 svc 号与 r5/r6/r7 恢复值。"""
    ins = _insns(data)
    idx = next(i for i, x in enumerate(ins) if x["pc"] == pc)
    regs = _recover(ins, idx)
    svc = regs.get("r12")
    return {"svc": svc & 0xFF if svc is not None else None,
            "r5": regs.get("r5"), "r6": regs.get("r6"),
            "r7": regs.get("r7")}


def _flag12_sites(data, ins=None):
    """全镜像 flag12 立即数站点：(pc, svc_name, id, pat, mode)。"""
    if ins is None:
        ins = _insns(data)
    rows = []
    for idx, x in enumerate(ins):
        if x["mn"] != "int":
            continue
        regs = _recover(ins, idx)
        svc = regs.get("r12")
        if svc is None:
            continue
        name = SVC_NAME.get(svc & 0xFF)
        if name is None:
            continue
        id_reg = "r4" if name in ("set_flg", "clr_flg", "ref_flg") else "r5"
        pat_reg = "r5" if name in ("set_flg", "clr_flg") else "r6"
        fid = regs.get(id_reg)
        pat = regs.get(pat_reg)
        if fid is None or fid & 0xFF != 12 or pat is None:
            continue
        rows.append((x["pc"], name, fid & 0xFF, pat, regs.get("r7")))
    return rows


def bit5_setters(data, ins=None):
    return sorted(pc for pc, name, _fid, pat, _m in
                  _flag12_sites(data, ins)
                  if name == "set_flg" and pat & 0x20)


def t5_waits_flag12(data, ins=None):
    for pc, name, _fid, _pat, _m in _flag12_sites(data, ins):
        if 0x12DFAE <= pc < 0x12E500 and name in ("wai_flg", "twai_flg"):
            return True
    return False


def static_checks(data):
    """ROM 可证项；每条都是可失败断言。"""
    ins = _insns(data)

    # 1. T7 任务表：按 TCB 0x68000244 定位记录，entry 字段 == 0x175192
    t7_entry = None
    for i in range(24):
        a = TASK_TABLE + i * TASK_STRIDE
        if u32(data, a) == 0x68000244:
            t7_entry = u32(data, a + 0x10)
            break
    check("STATIC T7 任务表入口==0x175192", t7_entry == 0x175192,
          "entry=%s" % ("0x%06X" % t7_entry if t7_entry else "未找到记录"))

    # 2. 0x175270 处 twai_flg(12, 0xA2A05E1C, OR=2)
    idx = next(i for i, x in enumerate(ins) if x["pc"] == 0x175270)
    regs = _recover(ins, idx)
    svc = regs.get("r12")
    check("STATIC 0x175270 是 twai_flg 站点",
          svc is not None and (svc & 0xFF) == 0x56,
          "svc=0x%02X" % (svc & 0xFF if svc is not None else 0))
    check("STATIC twai flag id==12", regs.get("r5") == 12, "r5=%s" % regs.get("r5"))
    check("STATIC twai 等待掩码==0xA2A05E1C",
          regs.get("r6") == 0xA2A05E1C,
          "mask=0x%08X" % (regs.get("r6") or 0))
    check("STATIC twai mode==OR(2)", regs.get("r7") == 2, "mode=%s" % regs.get("r7"))

    # 3. flag12 控制块：obj = 0x551B0+4+16*(id-1)，位图=obj+8
    obj = u32(data, 0x551B0 + 4 + 16 * (12 - 1))
    check("STATIC flag12 对象==0x68000968", obj == FLAG12_OBJ,
          "obj=0x%08X" % obj)
    static_info("flag12 位图地址", "0x%06X" % (obj + 8))

    # 4. bit5(0x20) 立即数 set_flg(12) 写者清单
    b5 = bit5_setters(data, ins)
    check("STATIC bit5 立即数写者==仅 0x1680A6", b5 == [0x1680A6],
          "setters=%s" % [hex(x) for x in b5])

    # 5. T5 体内不含 flag12 等待站点
    check("STATIC T5 体内不等待 flag12", not t5_waits_flag12(data, ins),
          "flag12 site present=%s" % t5_waits_flag12(data, ins))


# ---- 动态运行 ----
def run_case(work, tag, keys=0x00, pre=1.2, post=2.4, trace_limit=2_000_000):
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img = rd / "img.bin"
    logf = rd / "qemu.log"
    watch = rd / "watch.log"
    trace = rd / "trace.tr"
    pnf.build_fat32_image(str(img), pnf.GEOM4)

    watch_addrs = ",".join("0x%X" % a for a in
                           list(GATES.values()) + [FLAG12_BITMAP])
    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_MAX="0",
        D300_KEY="1", D300_KEY_LOG="1",
        D300_WATCH=watch_addrs, D300_WATCH_LEN="1",
        D300_WATCH_LOG=str(watch))
    port = pnf.free_port()
    args = [str(QEMU), "-M", "d300-b", "-bios", str(FW), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf),
            "-global", "fr-cpu.trace-insn=%d" % trace_limit,
            "-global", "fr-cpu.trace-file=%s" % str(trace)]
    p = g = None
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        g.cont()
        time.sleep(pre)
        g.interrupt()
        if keys:
            g.xfer(("M%x,1:%02x" % (CTL, keys)).encode())
            g.cont()
        time.sleep(post)
        g.interrupt()

        vals = {"bytes": {}, "tcbs": {}, "trace_hits": {}, "tcb_fields": {}}
        for name, a in GATES.items():
            vals["bytes"][name] = g.read(a, 1)[0]
        vals["flag12"] = struct.unpack(">I", g.read(FLAG12_BITMAP, 4))[0]
        for n, a in TCBS.items():
            blob = g.read(a, 0x20)
            vals["tcbs"][n] = blob
            vals["tcb_fields"][n] = {
                "backptr": struct.unpack_from(">I", blob, 0)[0],
                "state": struct.unpack_from(">I", blob, 8)[0],
                "wfmode": struct.unpack_from(">H", blob, 0x0E)[0],
                "waiptn": struct.unpack_from(">I", blob, 0x14)[0],
            }
        m = re.findall(r"FR-TICK:.*\(#(\d+)\)", Path(logf).read_text(
            encoding="utf-8", errors="replace"))
        vals["tick"] = int(m[-1]) if m else 0
        vals["watch"] = Path(watch).read_text(
            encoding="utf-8", errors="replace") if watch.exists() else ""

        wanted = {v: k for k, v in TRACE_PCS.items()}
        counts = {k: 0 for k in TRACE_PCS}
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
                    if pc in wanted:
                        counts[wanted[pc]] += 1
        vals["trace_hits"] = counts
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
            # 残留进程确认
            try:
                rc = p.poll()
                if rc is None:
                    p.kill()
            except OSError:
                pass


WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9A-Fa-f]+) size=\d+ old=([0-9a-f]+) "
    r"new=([0-9a-f]+)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留临时目录")
    a = ap.parse_args()

    if not FW.is_file():
        print("环境错误：固件不存在: %s" % FW, flush=True)
        return 2

    data = load_fw()
    static_checks(data)

    global QEMU
    QEMU = next((Path(x) for x in QEMU_CANDIDATES
                  if x and Path(x).is_file()), None)

    if QEMU is None:
        print("\nPENDING：未找到可执行 QEMU 二进制（已查 D300_QEMU/QEMU 与两个"
              "默认路径），本轮不跑动态采样。", flush=True)
        print("静态断言 PASS=%d；待 Windows/WSL 侧用快照二进制实跑后补动态项。"
              % len(PASS), flush=True)
        return 2

    work = Path(tempfile.mkdtemp(prefix="r5_t7_flag12_"))
    if not a.keep:
        import shutil
        shutil.rmtree(work, ignore_errors=True)

    idle = run_case(work, "idle", keys=0x00)
    press = run_case(work, "press", keys=0x02)

    # ---- 动态可失败断言（负对照：T19/T22 仍 DORMANT） ----
    for tag, vals in (("idle", idle), ("press", press)):
        for t in ("T19", "T22"):
            st = vals["tcb_fields"][t]["state"]
            check("%s %s TCB+8==0x10（未被拉起）" % (tag, t), st == 0x10,
                  "state=0x%08X" % st)

    # ---- INFO：站点命中 / 末态采样 ----
    def hit_row(tag, vals):
        print("\n=== 站点命中表（%s，trace-insn 计数）===" % tag)
        for k, v in vals["trace_hits"].items():
            info("%s %s" % (tag, k), "命中=%d" % v)

    hit_row("idle", idle)
    hit_row("press", press)

    print("\n=== 末态采样 ===")
    for tag, vals in (("idle", idle), ("press", press)):
        info("%s flag12 位图" % tag, "u32=0x%08X" % vals["flag12"])
        for n, b in vals["bytes"].items():
            info("%s %s" % (tag, n), "u8=0x%02X" % b)
        for n, f in vals["tcb_fields"].items():
            info("%s TCB %s" % (tag, n),
                 "state=0x%08X wfmode=0x%04X waiptn=0x%08X backptr=0x%08X" %
                 (f["state"], f["wfmode"], f["waiptn"], f["backptr"]))

    # 探针侧不向 RAM/flag 写任何值（无 gdb M 写），这里把 watch 到的
    # flag12 位图写逐条记为 INFO（均为固件内 set_flg/clr_flg 路径产生）。
    for tag, vals in (("idle", idle), ("press", press)):
        writes = [ln for ln in vals["watch"].splitlines()
                  if ln.startswith("W") and WATCH_RE.match(ln)]
        fake = [ln for ln in writes if FLAG12_BITMAP == int(
            WATCH_RE.match(ln).group(2), 16)]
        info("%s flag12 位图写次数（固件源）" % tag, "n=%d" % len(fake))
        for ln in fake[:6]:
            info("%s flag12 位图写" % tag, ln)

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
