#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""op_sim.py —— 在真实 D300 固件上执行“操作步骤”并记录画面/状态变化。

两条路径（都不重建 QEMU、不改固件）：
  1) cursor（默认，路径 A）：把屏幕上下文 C 的 u16 光标字段（C+0x0C 或 C+0x0E）
     置成目标值（绝对写入：先清位再置位），随后在空闲点 0x407DC 伪调用屏幕
     step（默认 0x1FB206）重绘；每个操作步骤产出 before/after FB0 与差异统计。
     ops：DOWN/UP/HOME/END/SET:n（每次 +/-1 或跳到指定行号）。
  2) call（路径 B）：伪调用一个固件动作/设置函数（如 0x19C3A4 语言装载器），
     可选 --pair-baseline 先跑基线（只跑 step）再跑动作，比较画面或状态字节。

约束：所有 QEMU 串行（fcntl.flock 全局锁 ~/d300work/qemu.lock），每个 QEMU
进程 start_new_session + 超时 killpg，单次默认 timeout 12s（<=15s）。
"""
import argparse
import fcntl
import hashlib
import json
import os
import signal
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WORK = Path(os.environ.get("D300_WORK", str(Path.home() / "d300work")))
if not WORK.exists():
    WORK = Path.home() / "d300work"
QEMU = Path(os.environ.get("D300_QEMU",
                           str(Path.home() / "qemu/build-fr/qemu-system-fr")))
FW = REPO / "data" / "B3000111.bin"
LOCK = WORK / "qemu.lock"

CTX_ADDR = 0x9F5A3118          # u32[0x9F5A3118] = 当前屏幕上下文 C
FB_ADDR = 0x9F3E2B20
FB_LEN = 0x70800               # FB0(640x480) + FB1(320x240) + FB2(320x240)
FB0_LEN = 0x4B000
FB1_LEN = 0x12C00
SEGS = [("fb0", 0, FB0_LEN, 640, 480),
        ("fb1", FB0_LEN, FB1_LEN, 320, 240),
        ("fb2", FB0_LEN + FB1_LEN, FB1_LEN, 320, 240)]

DEFAULT_TARGET = 0x1FB206      # 屏幕 11 的 step 主体（完整屏外壳）
IDLE_PC = 0x407DC              # 空转任务 PC：poke/call 注入点
DEFAULT_STEPS = 12000000
DEFAULT_TIMEOUT = 12.0

QEMU_ENV = {
    "D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1",
    "D300_SER50_RDY7": "1", "D300_SER50_STS104": "0x30",
    "D300_SER50_STS107": "0x08",
    "D300_EXPEED": "1", "D300_DUAL60_DEV": "1",
    "D300_DUAL60_STATUS": "0x8C",
    "D300_LCD": "1", "D300_LCD_LOG": "1",
}


def log(msg):
    print(msg, flush=True)


def parse_int(s):
    return int(str(s), 0)


# ---------------------------------------------------------------- poke 编码
def word_abs(addr, val):
    """16 位大端绝对写：先 !FFFF 清，再按位或值（poke-set 只支持 OR/AND-NOT）。"""
    val &= 0xFFFF
    a = "%08X" % (addr & 0xFFFFFFFF)
    if val == 0:
        return ["%s:!FFFF" % a]
    return ["%s:!FFFF" % a, "%s:%04X" % (a, val)]


def u32_abs(addr, val):
    return word_abs(addr, (val >> 16) & 0xFFFF) + word_abs(addr + 2, val & 0xFFFF)


def build_poke(ctx, field, value, extra):
    entries = []
    if ctx is not None:
        entries += u32_abs(CTX_ADDR, ctx)
    if field is not None and value is not None:
        entries += word_abs(field, value)
    if extra:
        for e in extra.split(","):
            e = e.strip()
            if e:
                entries.append(e)
    if len(entries) > 8:
        raise SystemExit("ERROR: poke-set 共 %d 组 > 8：%s" %
                         (len(entries), ",".join(entries)))
    return entries


# ---------------------------------------------------------------- 图像/差异
def png_gray_bytes(data, w, h):
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    rows = b"".join(b"\x00" + data[y * w:(y + 1) * w] for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" +
            chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b""))


def fb_stats(data):
    if data is None:
        return None
    return {
        "len": len(data),
        "nonzero": sum(1 for b in data if b),
        "md5": hashlib.md5(data).hexdigest(),
    }


def pixel_diff(a, b, w=640, h=480):
    if a is None or b is None or len(a) != len(b) or len(a) != w * h:
        return {"ok": False, "changed_pixels": 0, "pass": False}
    changed = 0
    max_delta = 0
    sum_delta = 0
    x0, y0, x1, y1 = w, h, -1, -1
    diff = bytearray(w * h)
    for i in range(w * h):
        d = a[i] - b[i]
        if d:
            changed += 1
            ad = d if d > 0 else -d
            if ad > max_delta:
                max_delta = ad
            sum_delta += ad
            diff[i] = 255 if ad > 96 else 128
            x = i % w
            y = i // w
            if x < x0:
                x0 = x
            if x > x1:
                x1 = x
            if y < y0:
                y0 = y
            if y > y1:
                y1 = y
    res = {
        "ok": True,
        "changed_pixels": changed,
        "changed_ratio": round(changed / float(w * h), 6),
        "max_abs_delta": max_delta,
        "mean_abs_delta": round(sum_delta / float(w * h), 4),
        "bbox": [x0, y0, x1, y1] if changed else None,
        "pass": changed > 0,
    }
    return res, bytes(diff)


def byte_diff(a, b):
    if a is None or b is None or len(a) != len(b):
        return {"ok": False, "changed_bytes": 0, "pass": False}
    offs = [i for i in range(len(a)) if a[i] != b[i]]
    return {
        "ok": True,
        "len": len(a),
        "changed_bytes": len(offs),
        "changed_offsets_head": offs[:32],
        "pass": len(offs) > 0,
    }


# ---------------------------------------------------------------- QEMU 运行
def run_qemu(tag, poke_entries, call, mem_addr, mem_len, steps, timeout):
    """单次 QEMU：持全局锁 → 单会话进程 → 超时 killpg → 读 raw/json/log → 清理临时。"""
    args = [
        "-M", "d300-b", "-bios", str(FW),
        "-global", "fr-cpu.tick-every=200",
        "-global", "fr-cpu.tick-after=200000",
        "-global", "fr-cpu.evt-every=20000",
        "-global", "fr-cpu.evt-after=220000",
        "-global", "fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F",
        "-global", "fr-cpu.evt2-every=20000",
        "-global", "fr-cpu.evt2-after=210000",
        "-global", "fr-cpu.evtat-on-pc=0x%X" % IDLE_PC,
        "-global", "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000",
        "-global", "fr-cpu.poke-on-pc=0x%X" % IDLE_PC,
        "-global", "fr-cpu.poke-set=" + ",".join(poke_entries),
        "-global", "fr-cpu.poke-max=1",
    ]
    if call is not None:
        args += [
            "-global", "fr-cpu.call-on-pc=0x%X" % IDLE_PC,
            "-global", "fr-cpu.call-target=0x%X" % call["target"],
            "-global", "fr-cpu.call-arg4=0x%X" % call["arg4"],
            "-global", "fr-cpu.call-ret=0x%X" % call["ret"],
            "-global", "fr-cpu.call-max=1",
            "-global", "fr-cpu.call-sp=0x9F7F0000",
            "-global", "fr-cpu.call-frame=%d" % call["frame"],
            "-global", "fr-cpu.call-noint=1",
        ]
    raw_path = WORK / (tag + ".raw")
    log_path = WORK / (tag + ".log")
    js_path = WORK / (tag + ".json")
    for p in (raw_path, log_path, js_path):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
    args += [
        "-global", "fr-cpu.dump-at-step=%d" % steps,
        "-global", "fr-cpu.dump-file=%s" % js_path,
        "-global", "fr-cpu.memdump-file=%s" % raw_path,
        "-global", "fr-cpu.memdump-addr=0x%X" % mem_addr,
        "-global", "fr-cpu.memdump-len=0x%X" % mem_len,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-d", "unimp", "-D", str(log_path),
    ]
    env = os.environ.copy()
    env.update(QEMU_ENV)
    result = {"tag": tag, "rc": None, "elapsed_s": 0.0, "timed_out": False,
              "poke": ",".join(poke_entries)}
    if call is not None:
        result["call"] = call
    t0 = time.time()
    with open(LOCK, "a+") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            p = subprocess.Popen([str(QEMU)] + args,
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL,
                                 env=env, start_new_session=True)
            try:
                rc = p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait()
                rc = 124
                result["timed_out"] = True
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)
    result["elapsed_s"] = round(time.time() - t0, 3)
    result["rc"] = rc
    try:
        result["qemu_json"] = json.loads(js_path.read_text())
    except Exception:
        result["qemu_json"] = None
    raw = None
    if raw_path.exists():
        raw = raw_path.read_bytes()
    result["raw_len"] = len(raw) if raw is not None else 0
    if log_path.exists():
        try:
            lines = log_path.read_text(errors="replace").splitlines()
            keep = [ln for ln in lines
                    if ("FR-CALL" in ln or "FR: poke" in ln or "内存快照" in ln
                        or "FR-POKE" in ln or "FR: EVT" in ln)]
            result["log_key_lines"] = keep[:8]
        except Exception:
            pass
    for p in (raw_path, log_path, js_path):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
    return result, raw


def analyze_mem(raw, mem_addr, mem_len):
    if raw is None or len(raw) != mem_len:
        return {"raw_len": len(raw) if raw is not None else 0,
                "mem_addr": "0x%08X" % mem_addr, "mem_len": mem_len,
                "complete": False}, None, None
    out = {"raw_len": len(raw), "mem_addr": "0x%08X" % mem_addr,
           "mem_len": mem_len, "complete": True,
           "mem_md5": hashlib.md5(raw).hexdigest()}
    if not (mem_addr == FB_ADDR and mem_len == FB_LEN):
        out["head_hex"] = raw[:min(len(raw), 64)].hex()
    fb0 = None
    if mem_addr == FB_ADDR and mem_len == FB_LEN:
        out["fb"] = {}
        for nm, off, ln, w, h in SEGS:
            st = fb_stats(raw[off:off + ln])
            out["fb"][nm] = st
            if nm == "fb0":
                fb0 = raw[off:off + ln]
        out["fb0_nonzero"] = out["fb"]["fb0"]["nonzero"]
        out["fb0_md5"] = out["fb"]["fb0"]["md5"]
    return out, raw, fb0


# ---------------------------------------------------------------- 主流程
def main():
    ap = argparse.ArgumentParser(
        description="D300 固件真实屏幕操作模拟（cursor 光标操作 / call 动作调用）")
    ap.add_argument("--mode", choices=["cursor", "call"], default="cursor")
    ap.add_argument("--ctx", help="屏幕上下文 C，如 0x9F5B71F0")
    ap.add_argument("--field", default="0xC",
                    help="cursor 模式：光标 u16 字段相对 C 的偏移（默认 0xC；可 0xE）")
    ap.add_argument("--ops", default="DOWN",
                    help="cursor 模式：逗号分隔操作序列 DOWN,UP,HOME,END,SET:n")
    ap.add_argument("--start", type=lambda s: parse_int(s), default=0,
                    help="cursor 模式：初始光标值（默认 0）")
    ap.add_argument("--step", default="0x1FB206",
                    help="step 函数/基线调用的目标（默认 0x1FB206）")
    ap.add_argument("--target", default=None,
                    help="call 模式：被调用的固件函数地址（默认 --step）")
    ap.add_argument("--arg4", default="0", help="call 模式：r4 实参（默认 0）")
    ap.add_argument("--ret", default=None,
                    help="call 模式：返回地址（默认 0x407DC；语言切换示例用 0x1FB206）")
    ap.add_argument("--frame", type=int, default=0,
                    help="call 模式：call-frame（默认 0，与真函数入口自带的 enter 匹配）")
    ap.add_argument("--pair-baseline", action="store_true",
                    help="call 模式：先跑一次“只调 --step、不调 --target”的基线再跑动作，做前后对比")
    ap.add_argument("--extra-poke",
                    help="追加到 poke-set 的原样项，如 9F5A01E2:00FF（注意总组数<=8）")
    ap.add_argument("--steps", type=lambda s: parse_int(s), default=DEFAULT_STEPS,
                    help="仿真步数/内存快照时刻（默认 12000000）")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                    help="单次 QEMU 超时秒数（默认 12，硬上限 15）")
    ap.add_argument("--mem-addr", default="0x9F3E2B20", help="每次快照的内存起始")
    ap.add_argument("--mem-len", default="0x70800", help="每次快照的内存长度")
    ap.add_argument("--out", required=True, help="输出目录")
    ap.add_argument("--prefix", required=True, help="产物文件名前缀（如 op_playlist）")
    ap.add_argument("--no-baseline", action="store_true",
                    help="cursor 模式：不先跑初始状态（用于快速探测单个状态）")
    ap.add_argument("--no-diff-png", action="store_true", help="不输出差异 PNG")
    ap.add_argument("--tag", default=None, help="~/d300work 临时前缀（默认 op_<prefix>_<pid>）")
    args = ap.parse_args()

    if args.timeout > 15.0:
        raise SystemExit("ERROR: 单次 timeout 必须 <= 15s（安全规则）")
    if not FW.exists():
        raise SystemExit("ERROR: 固件不存在: %s" % FW)
    if not QEMU.exists():
        raise SystemExit("ERROR: QEMU 不存在: %s" % QEMU)
    WORK.mkdir(parents=True, exist_ok=True)
    outdir = Path(args.out)
    if not outdir.is_absolute():
        outdir = REPO / outdir
    outdir.mkdir(parents=True, exist_ok=True)

    step_target = parse_int(args.step)
    if args.mode == "call":
        if args.target is None:
            raise SystemExit("ERROR: call 模式需要 --target")
        target = parse_int(args.target)
        arg4 = parse_int(args.arg4)
        ret = parse_int(args.ret) if args.ret else IDLE_PC
        call = {"target": target, "arg4": arg4, "ret": ret,
                "frame": args.frame}
        ctx = parse_int(args.ctx) if args.ctx else None
        mem_addr = parse_int(args.mem_addr)
        mem_len = parse_int(args.mem_len)
        tagbase = args.tag or ("op_%s_%d" % (args.prefix, os.getpid()))
        summary = {
            "tool": "qemu-fr/tools/op_sim.py", "mode": "call",
            "ctx": "0x%08X" % ctx if ctx is not None else None,
            "target": "0x%08X" % target, "arg4": arg4,
            "ret": "0x%08X" % ret, "frame": args.frame,
            "steps": args.steps, "mem_addr": "0x%08X" % mem_addr,
            "mem_len": mem_len, "runs": 0,
        }
        before = None
        raw_b = None
        fb0_b = None
        if args.pair_baseline:
            bpoke = build_poke(ctx, None, None, args.extra_poke)
            base_call = {"target": step_target, "arg4": 0,
                         "ret": IDLE_PC, "frame": 0}
            res_b, raw_b = run_qemu(tagbase + "_base", bpoke, base_call,
                                    mem_addr, mem_len, args.steps,
                                    args.timeout)
            summary["runs"] += 1
            an_b, _, fb0_b = analyze_mem(raw_b, mem_addr, mem_len)
            before = {"run": res_b, "analysis": an_b}
            if fb0_b is not None:
                png_path = outdir / (args.prefix + "_before_fb0.png")
                png_path.write_bytes(png_gray_bytes(fb0_b, 640, 480))
                before["png"] = str(png_path)
        poke = build_poke(ctx, None, None, args.extra_poke)
        res, raw = run_qemu(tagbase + "_call", poke, call,
                            mem_addr, mem_len, args.steps, args.timeout)
        summary["runs"] += 1
        an, _, fb0 = analyze_mem(raw, mem_addr, mem_len)
        after = {"run": res, "analysis": an}
        if fb0 is not None:
            png_path = outdir / (args.prefix + "_after_fb0.png")
            png_path.write_bytes(png_gray_bytes(fb0, 640, 480))
            after["png"] = str(png_path)
        summary["before"] = before
        summary["after"] = after
        ok = bool(res["rc"] == 0 and an.get("complete"))
        if before is not None:
            if fb0_b is not None and fb0 is not None:
                pd = pixel_diff(fb0_b, fb0)
                if isinstance(pd, tuple):
                    diff, diff_img = pd
                    if not args.no_diff_png and diff["changed_pixels"] > 0:
                        dpath = outdir / (args.prefix + "_diff.png")
                        dpath.write_bytes(png_gray_bytes(diff_img, 640, 480))
                        diff["diff_png"] = str(dpath)
                else:
                    diff = pd
            else:
                diff = byte_diff(raw_b, raw)
                if diff.get("changed_bytes"):
                    offs = diff["changed_offsets_head"]
                    diff["changed_bytes_hex"] = [
                        "%08X:%02X->%02X" % (
                            mem_addr + o,
                            raw_b[o] if raw_b else 0,
                            raw[o] if raw else 0) for o in offs[:16]]
                    diff["before_head_hex"] = (raw_b or b"")[:32].hex()
                    diff["after_head_hex"] = (raw or b"")[:32].hex()
            summary["diff"] = diff
            ok = ok and bool(before["run"]["rc"] == 0) and bool(diff.get("pass"))
        summary["pass"] = ok
        js_name = args.prefix + "_result.json"
        (outdir / js_name).write_text(
            json.dumps(summary, ensure_ascii=False, indent=1) + "\n",
            encoding="utf-8", newline="\n")
        log("rc=%s raw_len=%d elapsed=%.2fs runs=%d pass=%s -> %s" %
            (res["rc"], res["raw_len"], res["elapsed_s"], summary["runs"],
             summary["pass"], outdir / js_name))
        if before is not None:
            log("before: " + json.dumps(before["analysis"], ensure_ascii=False))
            log("diff: " + json.dumps(summary.get("diff"), ensure_ascii=False))
        log("after: " + json.dumps(after["analysis"], ensure_ascii=False))
        return 0 if summary["pass"] else 1

    # ---------------- cursor 模式 ----------------
    if not args.ctx:
        raise SystemExit("ERROR: cursor 模式需要 --ctx")
    ctx = parse_int(args.ctx)
    field_off = parse_int(args.field)
    field_addr = ctx + field_off
    mem_addr = parse_int(args.mem_addr)
    mem_len = parse_int(args.mem_len)
    is_fb = (mem_addr == FB_ADDR and mem_len == FB_LEN)

    state_vals = []
    state_ops = []
    cur = args.start
    if not args.no_baseline:
        state_vals.append(cur)
        state_ops.append("BASE")
    for tok in [t.strip() for t in args.ops.split(",") if t.strip()]:
        t = tok.upper()
        if t == "DOWN":
            cur += 1
        elif t == "UP":
            cur -= 1
        elif t == "HOME":
            cur = 0
        elif t == "END":
            raise SystemExit("ERROR: END 需要知道列表长度，请用 SET:n")
        elif t.startswith("SET:"):
            cur = parse_int(t[4:])
        elif t == "BASE":
            pass
        else:
            raise SystemExit("ERROR: 未知操作 %r（支持 DOWN/UP/HOME/SET:n/BASE）" % tok)
        if cur < 0:
            raise SystemExit("ERROR: 光标值 <0：%s" % tok)
        state_vals.append(cur)
        state_ops.append(tok)
    if not state_vals:
        raise SystemExit("ERROR: 没有要执行的操作")

    tagbase = args.tag or ("op_%s_%d" % (args.prefix, os.getpid()))
    summary = {
        "tool": "qemu-fr/tools/op_sim.py", "mode": "cursor",
        "ctx": "0x%08X" % ctx, "field": "C+0x%02X" % field_off,
        "field_addr": "0x%08X" % field_addr,
        "step": "0x%08X" % step_target,
        "steps": args.steps, "mem_addr": "0x%08X" % mem_addr,
        "mem_len": mem_len, "runs": 0, "states": [], "steps_out": [],
    }

    cache = {}   # value -> state record (含 fb0 bytes)
    records = []
    t_all = time.time()
    for idx, (val, opname) in enumerate(zip(state_vals, state_ops)):
        label = ("s0_base" if idx == 0 and opname == "BASE"
                 else "s%d_%s" % (idx, opname.replace(":", "").lower()))
        if val in cache:
            rec = dict(cache[val])
            rec["reused"] = True
            rec["label"] = label
        else:
            poke = build_poke(ctx, field_addr, val, args.extra_poke)
            call = {"target": step_target, "arg4": 0,
                    "ret": IDLE_PC, "frame": 0}
            res, raw = run_qemu(tagbase + "_" + label, poke, call,
                                mem_addr, mem_len, args.steps, args.timeout)
            summary["runs"] += 1
            an, raw2, fb0 = analyze_mem(raw, mem_addr, mem_len)
            rec = {"label": label, "cursor_value": val, "op": opname,
                   "run": res, "analysis": an, "_fb0": fb0, "reused": False}
            cache[val] = rec
        rec = dict(rec)
        rec["label"] = label
        rec["op"] = opname
        rec["index"] = idx
        fb0 = rec.pop("_fb0")
        if fb0 is not None:
            png_path = outdir / ("%s_%s_fb0.png" % (args.prefix, label))
            png_path.write_bytes(png_gray_bytes(fb0, 640, 480))
            rec["png"] = str(png_path)
            rec["_fb0"] = fb0
        records.append(rec)

    # diff 相邻状态
    for i in range(1, len(records)):
        prev, cur_r = records[i - 1], records[i]
        step_rec = {
            "index": i, "op": cur_r["op"],
            "from": prev["cursor_value"], "to": cur_r["cursor_value"],
            "before_label": prev["label"], "after_label": cur_r["label"],
            "before_png": prev.get("png"), "after_png": cur_r.get("png"),
            "before_fb0_nonzero": prev["analysis"].get("fb0_nonzero"),
            "after_fb0_nonzero": cur_r["analysis"].get("fb0_nonzero"),
            "before_fb0_md5": prev["analysis"].get("fb0_md5"),
            "after_fb0_md5": cur_r["analysis"].get("fb0_md5"),
        }
        if is_fb:
            if prev.get("_fb0") is not None and cur_r.get("_fb0") is not None:
                pd = pixel_diff(prev["_fb0"], cur_r["_fb0"])
                if isinstance(pd, tuple):
                    diff, diff_img = pd
                    diff["changed"] = diff["changed_pixels"] > 0
                    if not args.no_diff_png and diff["changed_pixels"] > 0:
                        dpath = outdir / ("%s_%s_diff.png" %
                                          (args.prefix, cur_r["label"]))
                        dpath.write_bytes(png_gray_bytes(diff_img, 640, 480))
                        diff["diff_png"] = str(dpath)
                else:
                    diff = pd
                step_rec["diff"] = diff
                step_rec["pass"] = bool(cur_r["run"]["rc"] == 0 and
                                        diff.get("pass"))
            else:
                step_rec["diff"] = {"ok": False, "changed_pixels": 0,
                                    "pass": False}
                step_rec["pass"] = False
        else:
            step_rec["pass"] = bool(cur_r["run"]["rc"] == 0 and
                                    cur_r["analysis"].get("complete"))
        summary["steps_out"].append(step_rec)
        log("%s step%d %s S%d->S%d changed=%s bbox=%s nz=%s->%s md5=%s->%s" % (
            "PASS" if step_rec["pass"] else "FAIL", i, cur_r["op"],
            prev["cursor_value"], cur_r["cursor_value"],
            step_rec.get("diff", {}).get("changed_pixels"),
            step_rec.get("diff", {}).get("bbox"),
            step_rec["before_fb0_nonzero"], step_rec["after_fb0_nonzero"],
            (step_rec["before_fb0_md5"] or "-")[:12],
            (step_rec["after_fb0_md5"] or "-")[:12]))

    for rec in records:
        rec.pop("_fb0", None)
        summary["states"].append(rec)
    summary["total_elapsed_s"] = round(time.time() - t_all, 2)
    summary["pass"] = all(s["pass"] for s in summary["steps_out"]) and \
        all(s["run"]["rc"] == 0 for s in summary["states"])
    js_path = outdir / (args.prefix + "_result.json")
    js_path.write_text(json.dumps(summary, ensure_ascii=False, indent=1) + "\n",
                       encoding="utf-8", newline="\n")
    log("runs=%d total=%.2fs pass=%s -> %s" %
        (summary["runs"], summary["total_elapsed_s"], summary["pass"], js_path))
    return 0 if summary["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
