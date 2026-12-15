#!/usr/bin/env bash
# ul_run.sh —— unlock_idle 的单次实验：基线开关 + 可选的 evtat / poke 注入。
#
#   TAG=evt_b4 EVT=1 EVTSET=1100000:7:10      bash tools/ul_run.sh
#   TAG=poke_b4 POKESET=68000922:0010 POKEPC=0x407DC bash tools/ul_run.sh
#
# 变量：
#   STEPS   跑多少步（默认 2000000）
#   EVTSET  evtat-set，格式 STEP:FLGID:BITS（十六进制）
#   EVTPC   evtat 火焰点 PC（默认 0x4068A，内核主循环）
#   POKESET poke-set，ADDR:MASK[,...]（十六进制，`!` 前缀=清位）
#   POKEPC  poke 门控 PC（默认 0x407DC，空闲钩子，命中率最高）
#   POKEMAX poke 次数上限（默认 40000000）
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
QEMU=${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}
BIOS=${BIOS:-$HOME/d300work/B3000111.bin}
STEPS=${STEPS:-2000000}
TAG=${TAG:?need TAG}
EVTSET=${EVTSET:-}
EVTPC=${EVTPC:-0x4068A}
POKESET=${POKESET:-}
POKEPC=${POKEPC:-0x407DC}
POKEMAX=${POKEMAX:-40000000}
OUT=${OUT:-$HOME/d300work/ul_$TAG}

EXTRA=()
if [ -n "$EVTSET" ]; then
  EXTRA+=(-global "fr-cpu.evtat-on-pc=$EVTPC" -global "fr-cpu.evtat-set=$EVTSET")
fi
if [ -n "$POKESET" ]; then
  EXTRA+=(-global "fr-cpu.poke-on-pc=$POKEPC" -global "fr-cpu.poke-set=$POKESET"
          -global "fr-cpu.poke-max=$POKEMAX")
fi

env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 \
    D300_SER50_STS104=0x30 D300_EXPEED=1 \
  "$QEMU" -M d300-b -bios "$BIOS" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.dump-at-step=$STEPS -global fr-cpu.dump-file=$OUT.json \
  -global fr-cpu.trace-insn=$STEPS -global fr-cpu.trace-file=$OUT.tr \
  "${EXTRA[@]}" \
  -display none -serial none -monitor none -d unimp -D "$OUT.log" >/dev/null 2>&1
echo "rc=$? tag=$TAG steps=$STEPS evt='$EVTSET' poke='$POKESET' -> $OUT.{tr,json,log}"
