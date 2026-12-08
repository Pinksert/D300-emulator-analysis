#!/usr/bin/env bash
#
# ps_trace.sh —— 一次跑出「每次 int #0x40 之前的 PS」与「ILM 变化」（docs §38）
#
#   bash tools/ps_trace.sh                 # 默认 300k 步
#   STEPS=600000 bash tools/ps_trace.sh
#   ENV_EXTRA="-global fr-cpu.inject-arm-pc=0x407aa" bash tools/ps_trace.sh
#
# 输出两类行（都在 QEMU 的 -D 日志里，需要 -d unimp）：
#   FR: INT pc=… ps=… sp=… steps=…     每次进内核之前取样（前 80 条）
#   FR: ILM 0x1f -> 0x1e ps=… pc=… …    ILM 变化（stilm 与 reti 两条路，前 40 条）
#
# 为什么要有这个脚本：这两个探针默认关（D300_PSDBG=1 才开），而判读它们需要
# 固定的一组注入参数 —— 注入点落在内核里会把帧的 PS 带坏，落在应用区才是
# 我们要看的样子（docs §36/§37）。
#
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
QEMU=${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}
BIOS=${BIOS:-$HOME/d300work/B3000111.bin}
MACH=${MACH:-d300-b}
STEPS=${STEPS:-300000}
LOG=${LOG:-$HOME/d300work/pstrace.log}
ENV_EXTRA=${ENV_EXTRA:-}

if [ ! -x "$QEMU" ]; then echo "找不到 $QEMU" >&2; exit 1; fi
if [ ! -f "$BIOS" ]; then echo "找不到固件 $BIOS" >&2; exit 1; fi

rm -f "$LOG"

# shellcheck disable=SC2086
env D300_PSDBG=1 "$QEMU" -M "$MACH" -bios "$BIOS" \
    -global fr-cpu.inject-at-step=192500 \
    -global fr-cpu.inject-every=2000 \
    -global fr-cpu.inject-lo=0x100000 \
    -global fr-cpu.inject-hi=0x1C0000 \
    $ENV_EXTRA \
    -global fr-cpu.dump-at-step="$STEPS" \
    -global fr-cpu.dump-file="$HOME/d300work/pstrace.json" \
    -display none -serial none -monitor none \
    -d unimp -D "$LOG" >/dev/null 2>&1

echo "== 每次 int 之前的 PS（前 12 条）=="
grep "FR: INT" "$LOG" | head -12
echo
echo "== ILM 变化（全部）=="
grep "FR: ILM" "$LOG"
echo
echo "== 统计 =="
printf '  INT 取样 %s 条；ILM 变化 %s 条\n' \
    "$(grep -c 'FR: INT' "$LOG")" "$(grep -c 'FR: ILM' "$LOG")"
echo "  完整日志：$LOG"
