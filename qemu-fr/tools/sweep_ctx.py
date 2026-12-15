#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sweep_ctx.py —— 安全批量扫描候选屏幕上下文 C（避免 timeout 孤儿 QEMU）。

用法（WSL）：
    python3 qemu-fr/tools/sweep_ctx.py --lo 0x9F5B84A0 --hi 0x9F5B8FFF \
        --jobs 3 --timeout 3.5 [--force]

机制：
  * 候选来自 ROM：data/B3000111.bin 中落在 [lo,hi] 的 4 字节对齐 0x9F5Bxxxx 字面量；
  * 默认跳过 ~/d300work 里已有 raw 覆盖的上下文（文件名含其 hex，或画廊 ITEMS）；
  * 每个候选 `bash probe_call_ui_fb.sh 12000000 sw_<HEX> 1 0x1FB206 0 0x<HEX>`，
    子进程用独立进程组；超时后 killpg(SIGKILL)，不会留下孤儿 qemu；
  * 结束后按 FB0 非零输出汇总，并写 ~/d300work/sweep_<lo>_<hi>.json。
"""
import argparse
import concurrent.futures
import glob
import hashlib
import json
import os
import re
import signal
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
FW = os.path.join(ROOT, "data", "B3000111.bin")
PROBE = os.path.join(HERE, "probe_call_ui_fb.sh")
WSK = os.path.expanduser("~/d300work")


def cand_from_rom(lo, hi):
    d = open(FW, "rb").read()
    vals = set()
    for i in range(len(d) - 4):
        if d[i] == 0x9F and d[i + 1] == 0x5B:
            v = struct.unpack(">I", d[i:i + 4])[0]
            if v % 4 == 0 and lo <= v <= hi:
                vals.add(v)
    return sorted(vals)


def tested_contexts():
    """从 ~/d300work/*.raw 文件名与 probe_ui_ctx.sh 的 ITEMS 收集已测上下文。"""
    tested = set()
    for p in glob.glob(os.path.join(WSK, "*.raw")):
        m = re.search(r"9[fF]5[bB]([0-9a-fA-F]{4})", os.path.basename(p))
        if m:
            tested.add(0x9F5B0000 | int(m.group(1), 16))
    # 画廊 ITEMS（名字 -> ctx）
    try:
        txt = open(os.path.join(HERE, "probe_ui_ctx.sh"), encoding="utf-8").read()
        m = re.search(r'^ITEMS="([^"]+)"', txt, re.M)
        if m:
            for it in m.group(1).split():
                name, ctx, _ = it.split(":")
                tested.add(int(ctx, 16))
    except OSError:
        pass
    return tested


def run_one(ctx, timeout):
    tag = "sw_%08X" % ctx
    raw = os.path.join(WSK, tag + ".raw")
    for f in (raw, os.path.join(WSK, tag + ".json"), os.path.join(WSK, tag + ".log")):
        try:
            os.unlink(f)
        except OSError:
            pass
    t0 = time.time()
    p = subprocess.Popen(
        ["bash", PROBE, "12000000", tag, "1", "0x1FB206", "0", "0x%X" % ctx],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True)
    timed_out = False
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    dt = time.time() - t0
    nz = None
    md5 = None
    if os.path.exists(raw):
        data = open(raw, "rb").read()
        if len(data) >= 0x4B000:
            fb0 = data[:0x4B000]
            nz = sum(1 for b in fb0 if b)
            md5 = hashlib.md5(fb0).hexdigest()
    return {"ctx": ctx, "tag": tag, "timeout": timed_out, "sec": round(dt, 2),
            "nz": nz, "md5": md5}


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x9F5B6000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x9F5B8FFF)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--timeout", type=float, default=3.5)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--max", type=int, default=0)
    ap.add_argument("--cands-file", default="")
    a = ap.parse_args(argv)

    os.makedirs(WSK, exist_ok=True)
    if a.cands_file:
        txt = open(a.cands_file).read()
        cands = sorted({int(x, 16) for x in re.findall(r"[0-9A-Fa-f]{8,}", txt)})
    else:
        cands = cand_from_rom(a.lo, a.hi)
    tested = set() if a.force else tested_contexts()
    tried_file = os.path.join(WSK, "sweep_tried.json")
    tried = set()
    if not a.force and os.path.exists(tried_file):
        try:
            tried = set(json.load(open(tried_file)))
        except Exception:
            tried = set()
    tested |= tried
    todo = [c for c in cands if c not in tested]
    print("range %08X..%08X: %d candidates, %d already tested, %d to run (jobs=%d timeout=%.1f)" %
          (a.lo, a.hi, len(cands), len(cands) - len(todo), len(todo), a.jobs, a.timeout),
          flush=True)
    if a.max:
        todo = todo[:a.max]

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futs = {ex.submit(run_one, c, a.timeout): c for c in todo}
        for i, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            r = fut.result()
            results.append(r)
            tried.add(r["ctx"])
            if i % 5 == 0:
                try:
                    json.dump(sorted(tried), open(tried_file, "w"))
                except OSError:
                    pass
            flag = "NZ" if r["nz"] else ("TO" if r["timeout"] else "--")
            print("[%3d/%3d] %08X %s nz=%s md5=%s %.1fs" %
                  (i, len(todo), r["ctx"], flag, r["nz"], (r["md5"] or "")[:8], r["sec"]),
                  flush=True)
    try:
        json.dump(sorted(tried), open(tried_file, "w"))
    except OSError:
        pass
    outp = os.path.join(WSK, "sweep_%08X_%08X.json" % (a.lo, a.hi))
    json.dump(results, open(outp, "w"))
    nz = [r for r in results if r["nz"]]
    print("done: %d ran, %d nonzero -> %s" % (len(results), len(nz), outp))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
