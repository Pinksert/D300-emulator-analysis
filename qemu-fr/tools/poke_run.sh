#!/usr/bin/env bash
#
# poke_run.sh —— 用 poke 探针保持若干标志位，量"哪条任务真的被推动"。
#
#   bash tools/poke_run.sh                       # 默认：flag8 b31 + flag17 b1 + flag14 b31
#   POKE_SET="0x68000930:0x8000" bash tools/poke_run.sh
#   POKE_HOOK=0x1A4E56 POKE_MAX=4000 STEPS=2000000 bash tools/poke_run.sh
#
# 为什么用 poke 而不是 setflg-on-pc（docs §65.1）：
#   setflg-on-pc 在 helper 里 fr_eit(0x40,…)，等于在任意 PC 强行插一次系统调用 ——
#   挂 ISR 入口会把派发打塌（派发 1、唯一 PC 1399）。poke 只做一次 16 位 OR，
#   语义是"这一位已经被人置过"，不碰内核。
#
# 为什么必须**持续** poke（§67.1）：
#   只 poke 4 次实测**完全无效** —— 那些位在等待者到来之前就被 clr_flg 清掉了。
#   实测把 poke-max 提到几千（每遇到挂钩 PC 就补一次）才有效果。
#
# 地址怎么来的（§51.5 / §61.5 的等待图）：
#   flag 对象 = 0x680008B8 + (id-1)*0x10，标志字在对象 +8（32 位、大端）。
#     flag 8  → 0x68000930  任务 1  等 bit31 → 高半字 0x8000
#     flag 17 → 0x680009C0  任务 16 等 bit1  → 低半字 0x0002（地址 0x680009C2）
#     flag 14 → 0x68000990  任务 20 等 bit31 → 高半字 0x8000
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
QEMU=${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}
BIOS=${BIOS:-$HOME/d300work/B3000111.bin}
OUT=${OUT:-$HOME/d300work/poke}
STEPS=${STEPS:-2000000}
TICK=${TICK:-2000}
HOOK=${POKE_HOOK:-0x1A4E56}
MAX=${POKE_MAX:-4000}
SET=${POKE_SET:-"0x68000930:0x8000,0x680009C2:0x0002,0x68000990:0x8000"}
VECS=${EVT2_VECS:-0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F}

env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 \
    "$QEMU" -M d300-b -bios "$BIOS" \
    -global "fr-cpu.tick-every=$TICK" -global fr-cpu.tick-after=200000 \
    -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
    -global "fr-cpu.evt2-vecs=$VECS" -global fr-cpu.evt2-every=20000 \
    -global fr-cpu.evt2-after=210000 \
    -global "fr-cpu.poke-on-pc=$HOOK" -global "fr-cpu.poke-set=$SET" \
    -global "fr-cpu.poke-max=$MAX" \
    -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=$OUT.json" \
    -global "fr-cpu.trace-insn=$STEPS" -global "fr-cpu.trace-file=$OUT.tr" \
    -display none -serial none -monitor none -d unimp -D "$OUT.log" >/dev/null 2>&1

python3 - "$OUT.tr" "$OUT.log" <<'PY'
import collections
import sys

tr, log = sys.argv[1], sys.argv[2]
c = collections.Counter()
n = 0
for ln in open(tr):
    p = ln.split()
    if len(p) >= 2:
        c[int(p[1], 16)] += 1
        n += 1
pokes = sum(1 for ln in open(log) if "poke" in ln)

print("poke 日志 %d 行；唯一 PC %d；空闲 %.1f%%；派发 %d；池初始化 %d"
      % (pokes, len(c), 100.0 * c[0x407DC] / max(n, 1), c[0x40E18], c[0x179328]))
print("关键点：任务16入口 %d / 流水线启动 0x14D418 %d / set_flg(6,0x1E0) %d"
      % (c[0x14B776], c[0x14D418], c[0x14D43A]))
PY

echo
echo "轨迹与日志：$OUT.tr / $OUT.log"
echo "按任务区间对比：先跑一次基线（NO 不 poke）再比，见 docs §67.2 的表。"
