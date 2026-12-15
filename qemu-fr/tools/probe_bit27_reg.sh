#!/bin/bash
# probe_bit27_reg.sh —— 在 0x15D15C（bit27 支）打寄存器，找出 0x15D16A `ldub r9,r0` 读的地址与值
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1500000}"
LOG="$HOME/d300work/b27reg.log"; rm -f "$LOG" "$HOME/d300work/b27reg.json"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
  "$QEMU" -M d300-b -bios "$FW" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=110000:7:8000000 \
  -global fr-cpu.reglog-on-pc=0x15D15C -global fr-cpu.reglog-max=1 \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file="$HOME/d300work/b27reg.json" \
  -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1
echo "rc=$?"
grep "FR: REG" "$LOG" | head -1
