#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ul_analyze.py —— unlock_idle 实验的统一分析：PC 集合差、页聚合、助记符种类、设备写。

用法：
    python3 tools/ul_analyze.py ~/d300work/ul_base ~/d300work/ul_evt07_b4 ...

每个参数是前缀（不含 .tr/.json/.log）。第一个视为基线。
输出：
  * 每份轨迹：行数 / 唯一 PC / 关键 PC 命中
  * 与基线的 PC 集合差：新增 PC 数、新增 PC 落在哪些 0x1000 页（页 -> 新 PC 数 / 执行次数）
  * 助记符种类（用 emu/fr_emu.py 的 TABLE 解码镜像里每条指令）
  * .log 里的设备写：FR-IOLOG W 行数（显示/DMA）、FR-IOLOG R 行数
"""
import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
EMU = os.path.join(ROOT, "emu")
sys.path.insert(0, EMU)

import fr_emu  # noqa: E402

FW = os.path.join(ROOT, "data", "B3000111.bin")
FW_BASE = 0x40000
_fw = open(FW, "rb").read()

KEY = [0x15C89A, 0x15C8D8, 0x15C8DC, 0x15C8E6, 0x15C8EC, 0x15C8EE, 0x15CE6E,
       0x15CF98, 0x15CFEC, 0x15CFF0, 0x15D02C, 0x15D0B6, 0x15D0FE, 0x15D12C,
       0x407DC, 0x4068A, 0x41B0A, 0x41EBA, 0x50000000]


def load(prefix):
    tr = prefix + ".tr"
    rows = []
    for ln in open(tr):
        p = ln.split()
        if len(p) < 2:
            continue
        rows.append((int(p[0]), int(p[1], 16)))
    return rows


_mnem_cache = {}


def mnemonic(pc):
    if pc in _mnem_cache:
        return _mnem_cache[pc]
    off = pc - FW_BASE
    if off < 0 or off + 6 > len(_fw):
        _mnem_cache[pc] = "?"
        return "?"
    try:
        ins = fr_emu.TABLE.decode(_fw, off)
        mn = ins[0] if ins else "?"
    except Exception:
        mn = "?"
    _mnem_cache[pc] = mn
    return mn


def log_stats(prefix):
    lg = prefix + ".log"
    n_w = n_wr = n_rd = n_poke = n_evt = n_evtfire = 0
    samples = []
    if os.path.exists(lg):
        for ln in open(lg, errors="replace"):
            if "FR-IOLOG: W" in ln:
                n_w += 1
                if len(samples) < 3:
                    samples.append(ln.strip())
            elif "FR-IOLOG: R" in ln:
                n_rd += 1
            if "FR: poke" in ln:
                n_poke += 1
            if "FR-EVTAT: 投" in ln:
                n_evtfire += 1
            if "FR-EVTAT: " in ln and "排程已装载" in ln:
                n_evt += 1
    return dict(iolog_w=n_w, iolog_r=n_rd, poke=n_poke,
                evt_load=n_evt, evt_fire=n_evtfire, samples=samples)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    prefixes = sys.argv[1:]
    data = {}
    for pref in prefixes:
        rows = load(pref)
        c = collections.Counter(pc for _, pc in rows)
        data[pref] = (rows, c)
    base_pref = prefixes[0]
    _, cbase = data[base_pref]
    base_pcs = set(cbase)
    base_mn = {mnemonic(pc) for pc in base_pcs}

    for pref in prefixes:
        rows, c = data[pref]
        ls = log_stats(pref)
        mns = {mnemonic(pc) for pc in c}
        print("=" * 78)
        print("%s  行数=%d 唯一PC=%d 步区间=%s..%s"
              % (os.path.basename(pref), len(rows), len(c),
                 rows[0][0] if rows else "-", rows[-1][0] if rows else "-"))
        print("  助记符种类=%d (基线=%d, 新增=%s)"
              % (len(mns), len(base_mn), sorted(mns - base_mn)))
        print("  log: iolog_W=%d iolog_R=%d poke=%d evtat装载=%d evtat投递=%d"
              % (ls["iolog_w"], ls["iolog_r"], ls["poke"],
                 ls["evt_load"], ls["evt_fire"]))
        for s in ls["samples"]:
            print("    sample:", s)
        print("  关键 PC:")
        for a in KEY:
            l = [s for s, pc in rows if pc == a]
            print("    0x%06X n=%-4d %s" % (a, len(l),
                                            ("steps=" + str(l[:4])) if l else ""))

        if pref == base_pref:
            continue
        new_pcs = sorted(set(c) - base_pcs)
        lost_pcs = sorted(base_pcs - set(c))
        new_exec = sum(c[pc] for pc in new_pcs)
        print("  PC 集合差 vs 基线: 新增 %d 个唯一 PC（执行 %d 次），消失 %d 个"
              % (len(new_pcs), new_exec, len(lost_pcs)))
        pages = collections.Counter()
        page_exec = collections.Counter()
        for pc in new_pcs:
            pages[pc & ~0xFFF] += 1
            page_exec[pc & ~0xFFF] += c[pc]
        print("  新增 PC 按 0x1000 页聚合（前 20，按执行次数）：")
        for pg, ex in page_exec.most_common(20):
            print("    0x%06X-0x%06X 新PC %3d 个 执行 %6d 次"
                  % (pg, pg + 0xFFF, pages[pg], ex))
        if lost_pcs:
            lp = collections.Counter(pc & ~0xFFF for pc in lost_pcs)
            print("  消失 PC 页聚合（前 10）：",
                  [(hex(k), v) for k, v in lp.most_common(10)])


if __name__ == "__main__":
    main()
