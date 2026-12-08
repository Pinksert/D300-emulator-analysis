#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""两条逐指令 trace 的覆盖对比：新增执行了哪些代码、调了哪些系统调用。

    python3 tools/cov_diff.py 旧.tr 新.tr [--top N]

输入就是 `-global fr-cpu.trace-file=...` 产出的那三列（step pc envpc seq）。
输出四段：

1. 唯一 PC 数 + 新增/丢失的 4KB 页
2. 新增段聚类（间隔 <= 16 字节算同一段），每段给前几条反汇编
3. 新增段里出现的系统调用（`ldi:8 #imm, r12` + `extsb r12` 识别）
4. 新增段里引用的应用区地址（`ldi:32 #addr, rN`，0x120000–0x1B0000）

为什么要按段聚类而不是只报"多了多少条 PC"：固件里一个新分支往往意味着
一个函数被调到了，段起点就是那个函数的入口，比"多 1400 条指令"可读得多。
"""
import argparse
import collections
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                    # qemu-fr/
EMU = os.path.join(os.path.dirname(ROOT), "emu")
sys.path.insert(0, EMU)

import fr_dis  # noqa: E402

SVC = {
    0xE9: "sta_tsk", 0xEB: "ext_tsk", 0xE5: "chg_pri", 0xE7: "ter_tsk",
    0xD0: "set_flg", 0xD1: "clr_flg", 0xD2: "wai_flg", 0x96: "pol_flg",
    0xC9: "sig_sem", 0xCB: "wai_sem", 0x95: "preq_sem",
    0xC1: "snd_msg", 0xC3: "rcv_msg", 0x94: "prcv_msg",
    0xDA: "slp_tsk", 0xDB: "tslp_tsk", 0xD9: "wup_tsk", 0xD8: "can_wup",
    0xA3: "ret_tmr", 0xBB: "ret_int", 0xBD: "chg_ilm", 0xBC: "ref_ilm",
    0xAD: "set_tim", 0xAC: "get_tim", 0xAB: "dly_tsk",
    0xE2: "dis_dsp", 0xE3: "ena_dsp", 0xE4: "rot_rdq",
    0xE8: "get_tid", 0xEC: "ref_tsk", 0xF0: "get_ver", 0xF4: "ref_sys",
}


def load_pcs(path):
    out = set()
    with open(path, encoding="utf-8") as f:
        for ln in f:
            parts = ln.split()
            if len(parts) >= 2:
                try:
                    out.add(int(parts[1], 16))
                except ValueError:
                    continue
    return out


def find_fw():
    for d in ("data", os.path.join("..", "data"),
              os.path.join("..", "D300-emulator-analysis", "data")):
        p = os.path.join(os.path.dirname(ROOT), d, "B3000111.bin")
        if os.path.exists(p):
            return p
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args()

    old = load_pcs(args.old)
    new = load_pcs(args.new)
    added = sorted(new - old)
    lost = sorted(old - new)

    print("唯一 PC：旧 %d / 新 %d" % (len(old), len(new)))
    print("新增 %d 条，丢失 %d 条" % (len(added), len(lost)))

    po = {p >> 12 for p in old}
    pn = {p >> 12 for p in new}
    got = sorted(pn - po)
    gone = sorted(po - pn)
    print("新增 4KB 页：%s" % (" ".join("0x%03X" % x for x in got) or "无"))
    print("丢失 4KB 页：%s" % (" ".join("0x%03X" % x for x in gone) or "无"))

    if not added:
        return 0

    fw = find_fw()
    if fw is None:
        print("找不到 B3000111.bin，跳过反汇编部分")
        return 0
    data = open(fw, "rb").read()

    # --- 聚类 ---
    runs, cur = [], [added[0]]
    for x in added[1:]:
        if x - cur[-1] <= 16:
            cur.append(x)
        else:
            runs.append(cur)
            cur = [x]
    runs.append(cur)
    big = [r for r in runs if len(r) >= 6]
    print("\n新增段（>=6 条）共 %d 段，列出前 %d 段：" % (len(big), args.top))
    for r in big[:args.top]:
        s, e = r[0], r[-1]
        print("  %08X..%08X  %3d 条" % (s, e, len(r)))
        for t in fr_dis.disasm_addr(data, s, min(e + 2, s + 16), 0x40000)[:3]:
            print("      " + t)

    # --- 系统调用 ---
    svc = collections.Counter()
    for pc in added:
        t = fr_dis.disasm_addr(data, pc, pc + 8, 0x40000)
        if len(t) >= 2 and "ldi:8" in t[0] and ", r12" in t[0] and "extsb" in t[1]:
            m = re.search(r"#0x([0-9A-Fa-f]+)", t[0])
            if m:
                svc[int(m.group(1), 16)] += 1
    if svc:
        print("\n新增段里出现的系统调用：")
        for v, n in svc.most_common(12):
            print("  svc %02X  %-9s  x%d" % (v, SVC.get(v, "?"), n))

    # --- 引用的应用区地址 ---
    ref = collections.Counter()
    for pc in added:
        t = fr_dis.disasm_addr(data, pc, pc + 8, 0x40000)
        if not t:
            continue
        m = re.search(r"ldi:32\s+#0x([0-9A-Fa-f]+), r(\d+)", t[0])
        if m:
            v = int(m.group(1), 16)
            if 0x120000 <= v < 0x1B0000:
                ref[v] += 1
    if ref:
        print("\n新增段引用的应用区地址（top %d）：" % args.top)
        for v, n in ref.most_common(args.top):
            print("  %08X  x%d" % (v, n))

    return 0


if __name__ == "__main__":
    sys.exit(main())
