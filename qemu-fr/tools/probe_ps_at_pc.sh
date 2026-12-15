#!/bin/bash
# probe_ps_at_pc.sh —— 看某个 PC 执行时的 PS（判断注入为何被丢：I=0 还是 ILM）
# 用法: bash tools/probe_ps_at_pc.sh 0x40B6A 220000
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
PC="${1:-0x40B6A}"
STEPS="${2:-220000}"
LOG="$HOME/d300work/pspc.log"
rm -f "$LOG" "$HOME/d300work/pspc.json"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
    D300_SER50_IRQ=1 D300_DUAL60_RAM=1 \
  "$QEMU" -M d300-b -bios "$FW" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file="$HOME/d300work/pspc.json" \
  -global fr-cpu.reglog-on-pc="$PC" -global fr-cpu.reglog-max=2 \
  -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1
echo "rc=$?  PC=$PC"
grep "FR: REG" "$LOG" | head -2
