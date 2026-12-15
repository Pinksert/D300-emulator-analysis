#!/usr/bin/env bash
# ul_base.sh —— unlock_idle 实验的基线：既定开关组合，无 poke，跑到 $STEPS 步。
#   STEPS=2000000 TAG=base bash tools/ul_base.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
QEMU=${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}
BIOS=${BIOS:-$HOME/d300work/B3000111.bin}
STEPS=${STEPS:-2000000}
TAG=${TAG:-base}
OUT=${OUT:-$HOME/d300work/ul_$TAG}

env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 \
    D300_SER50_STS104=0x30 D300_EXPEED=1 \
  "$QEMU" -M d300-b -bios "$BIOS" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.dump-at-step=$STEPS -global fr-cpu.dump-file=$OUT.json \
  -global fr-cpu.trace-insn=$STEPS -global fr-cpu.trace-file=$OUT.tr \
  -display none -serial none -monitor none -d unimp -D "$OUT.log" >/dev/null 2>&1
echo "rc=$? tag=$TAG steps=$STEPS -> $OUT.tr / $OUT.json / $OUT.log"
