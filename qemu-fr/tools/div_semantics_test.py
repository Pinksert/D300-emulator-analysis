#!/usr/bin/env python3
"""div_semantics_test.py —— div0s/div1/div2 的定向语义验收（对 Oracle）。

为什么需要它：`parity_run` 的 35/35 只比终点寄存器，而 A/B 两段固件
**64% 的指令从未执行**（`tools/mnem_hist.py` 实测 60/168），全部除法都在未覆盖区。
所以除法的正确性靠固件跑不出来，只能构造用例直接比。

做法：
  1. 生成一个极小的 C 宿主程序，`#include "fr_div.h"`（**与 QEMU 同一份头**）；
  2. 用 Python 按 Oracle 语义（emu/fr_emu.py:617-652 逐行对照）算期望值；
  3. 逐条比较，任何一条不符即非零退出。

用法（在 WSL / Linux 里）：
    python3 tools/div_semantics_test.py
    python3 tools/div_semantics_test.py --n 20000 --seed 7
"""
import argparse
import os
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)                 # qemu-fr/
INC = os.path.join(SRC, "target", "fr")

M32 = 0xFFFFFFFF

HARNESS = r"""
#include <stdio.h>
#include <stdint.h>
#include "fr_div.h"

int main(void)
{
    unsigned n;

    if (scanf("%u", &n) != 1) {
        return 2;
    }
    while (n--) {
        unsigned op;
        uint32_t a, b;

        if (scanf("%u %u %u", &op, &a, &b) != 3) {
            return 2;
        }
        if (op == 0) {                      /* div0s: a=mdl b=d */
            uint32_t d0, d1;

            fr_div0s_bits(a, b, &d0, &d1);
            printf("%u %u\n", d0, d1);
        } else if (op == 2) {               /* div0s 的 PS 更新: a=ps b=mdl, 第三个数=d */
            uint32_t dd, d0, d1;

            if (scanf("%u", &dd) != 1) {
                return 2;
            }
            fr_div0s_bits(b, dd, &d0, &d1);
            printf("%u\n", fr_div0s_ps(a, d0, d1));
        } else {                            /* div1/div2 一步: a=mdh b=d */
            uint32_t d1v, res, carry;

            if (scanf("%u", &d1v) != 1) {
                return 2;
            }
            res = fr_div_step(a, b, d1v, &carry);
            printf("%u %u %u\n", res, carry, res == 0 ? 1u : 0u);
        }
    }
    return 0;
}
"""


def oracle_div0s(mdl, d):
    d0 = (mdl >> 31) & 1
    d1 = d0 ^ ((d >> 31) & 1)
    mdh = M32 if d0 else 0
    return d0, d1, mdh


def oracle_div_step(mdh, d, d1):
    """div1/div2 共用的试算（Oracle: s = mdh ± d，Python 任意精度）。"""
    if d1:
        s = mdh + d
        res = s & M32
        c = 1 if s > M32 else 0
    else:
        s = mdh - d
        res = s & M32
        c = 1 if s < 0 else 0
    return res, c, (1 if res == 0 else 0)


def build(dst):
    csrc = os.path.join(dst, "h.c")
    exe = os.path.join(dst, "h")
    with open(csrc, "w") as f:
        f.write(HARNESS)
    r = subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-I" + INC, csrc, "-o", exe],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        raise SystemExit("编译失败（fr_div.h 有语法/告警问题）")
    return exe


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=4000, help="随机组数（默认 4000）")
    ap.add_argument("--seed", type=int, default=20261215)
    args = ap.parse_args()

    rnd = random.Random(args.seed)
    cases = []           # (op, a, b, [c], expected...)
    for _ in range(args.n):
        mdl = rnd.getrandbits(32)
        d = rnd.getrandbits(32)
        d0, d1, _ = oracle_div0s(mdl, d)
        cases.append((0, mdl, d, [], (d0, d1)))

        ps = rnd.getrandbits(32)
        exp_ps = (ps & ~(0x3 << 9)) | (d1 << 10) | (d0 << 9)
        cases.append((2, ps, mdl, [d], (exp_ps,)))

        mdh = rnd.getrandbits(32)
        dd = rnd.getrandbits(32)
        d1v = rnd.getrandbits(1)
        res, c, z = oracle_div_step(mdh, dd, d1v)
        cases.append((1, mdh, dd, [d1v], (res, c, z)))

    # 文档里的关键点：有符号除法里"mdh=0x80000000, d=1"必须不借位
    cases.append((1, 0x80000000, 1, [0], (0x7FFFFFFF, 0, 0)))
    cases.append((1, 0x80000000, 1, [1], (0x80000001, 0, 0)))
    # div0s 覆盖"上次异号、本次同号" → D1 必须被清
    cases.append((0, 0x80000000, 0x00000001, [], (1, 1)))
    cases.append((0, 0x7FFFFFFF, 0x00000001, [], (0, 0)))
    # PS 里原本 D1=1，这次 div0s 应把它清成 0（旧掩码会留下）
    cases.append((2, 0x00000600, 0x7FFFFFFF, [0x00000001], (0x00000000,)))
    # 反过来：原本 D0=1、这次同号，D1 也要按 d0^sign(d) 重算
    cases.append((2, 0x00000200, 0x80000000, [0x00000001], (0x00000600,)))

    with tempfile.TemporaryDirectory() as td:
        exe = build(td)
        inp = ["%d" % len(cases)]
        for op, a, b, extra, _ in cases:
            inp.append("%d %d %d%s" % (op, a, b,
                                       ("".join(" %d" % e for e in extra))))
        r = subprocess.run([exe], input="\n".join(inp) + "\n",
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit("宿主程序异常 rc=%d %s" % (r.returncode, r.stderr))
        out = [ln.split() for ln in r.stdout.strip().splitlines()]

    bad = 0
    for (op, a, b, extra, exp), got in zip(cases, out):
        got = tuple(int(x) for x in got)
        if got != tuple(exp):
            bad += 1
            if bad <= 10:
                print("MISMATCH op=%d a=0x%08X b=0x%08X %s: qemu=%s oracle=%s"
                      % (op, a, b, extra, got, exp))
    print("用例 %d 组，失配 %d 组" % (len(cases), bad))
    if bad:
        raise SystemExit(1)
    print("PASS：div0s 的 D1:D0 掩码与 div1/div2 的无符号借位都与 Oracle 一致")


main()
