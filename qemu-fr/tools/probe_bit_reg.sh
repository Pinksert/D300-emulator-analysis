#!/bin/bash
# probe_bit_reg.sh <BITS-hex> <PC-hex> <STEPS> —— 在指定 PC 打寄存器，看 wai_flg 返回的 r0 是什么
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
BITS="${1:-80000}"; PC="${2:-0x15D148}"; STEPS="${3:-1200000}"
LOG="$HOME/d300work/bitreg.log"; rm -f "$LOG" "$HOME/d300work/bitreg.json"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
  "$QEMU" -M d300-b -bios "$FW" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set="110000:7:$BITS" \
  -global fr-cpu.reglog-on-pc="$PC" -global fr-cpu.reglog-max=1 \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file="$HOME/d300work/bitreg.json" \
  -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1
echo "rc=$? bits=$BITS pc=$PC"
grep "FR: REG" "$LOG" | head -1
