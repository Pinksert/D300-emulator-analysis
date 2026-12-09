#!/usr/bin/env bash
#
# tick_sweep.sh —— 扫系统节拍（vec 0x18）的速率，看"拍更密"能不能把系统推得更远。
#
#   bash tools/tick_sweep.sh                       # 默认 20000 5000 2000 1000，各 100 万步
#   STEPS=2000000 TICKS="20000 10000" bash tools/tick_sweep.sh
#
# 背景（docs §61.4）：200 万步里空闲自环占 70%，50 万步之后稳定在 97%。
# 系统当前是"每 tick-every 条指令一拍 → 派发一两次 → 回空闲"，所以第一个要试的
# 变量就是拍频：拍太慢 → 没机会跑；拍太快 → 时间全花在 ISR 上（§50.4 的甜点）。
#
# 判据（每档都打同一组数）：
#   唯一 PC         —— 覆盖面
#   空闲占比        —— 0x407DC / 总条数
#   派发            —— 0x40E18
#   描述符循环      —— 0x179328（§61.2，900 圈的池初始化）
#   流水线启动 0x14D418 / 分配 0x17938A —— 这两条一旦非 0，说明系统真的往前走了一节
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
QEMU=${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}
BIOS=${BIOS:-$HOME/d300work/B3000111.bin}
OUTDIR=${OUTDIR:-$HOME/d300work/ticksweep}
STEPS=${STEPS:-1000000}
TICKS=${TICKS:-"20000 5000 2000 1000"}
VECS=${EVT2_VECS:-0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F}

mkdir -p "$OUTDIR"
echo "== tick 速率扫描（每档 $STEPS 步）=="
printf '%-8s %7s %8s %6s %6s %9s %9s\n' TICK 唯一PC 空闲占比 派发 池初始化 流水线0x14D418 分配0x17938A

for T in $TICKS; do
    OUT="$OUTDIR/t$T"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 \
        "$QEMU" -M d300-b -bios "$BIOS" \
        -global "fr-cpu.tick-every=$T" -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000  -global fr-cpu.evt-after=220000 \
        -global "fr-cpu.evt2-vecs=$VECS" -global fr-cpu.evt2-every=20000 \
        -global fr-cpu.evt2-after=210000 \
        -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=$OUT.json" \
        -global "fr-cpu.trace-insn=$STEPS"  -global "fr-cpu.trace-file=$OUT.tr" \
        -display none -serial none -monitor none -d unimp -D "$OUT.log" \
        >/dev/null 2>&1

    python3 - "$OUT.tr" "$T" <<'PY'
import collections
import sys

tr, tag = sys.argv[1], sys.argv[2]
c = collections.Counter()
n = 0
try:
    for ln in open(tr):
        p = ln.split()
        if len(p) >= 2:
            c[int(p[1], 16)] += 1
            n += 1
except FileNotFoundError:
    print("%-8s 轨迹缺失（QEMU 没跑起来）" % tag)
    raise SystemExit(0)

idle = 100.0 * c[0x407DC] / max(n, 1)
print("%-8s %7d %7.1f%% %6d %6d %9d %9d"
      % (tag, len(c), idle, c[0x40E18], c[0x179328], c[0x14D418], c[0x17938A]))
PY
done

echo
echo "轨迹与日志在 $OUTDIR/"
echo "单档细看：python3 tools/trace_metrics.py $OUTDIR/t20000.tr"
