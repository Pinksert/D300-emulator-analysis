#!/bin/bash
# probe_bit27_reg2.sh —— 看 0x15D16C（ldub 之后）时 r0/r9/r13 的值；可带 poke 84A4
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1200000}"
POKE="${2:-}"
LOG="$HOME/d300work/b27r2.log"; rm -f "$LOG" "$HOME/d300work/b27r2.json"
EXTRA=(-global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=110000:7:8000000)
if [ -n "$POKE" ]; then EXTRA+=(-global "fr-cpu.poke-on-pc=0x407DC" -global "fr-cpu.poke-set=$POKE" -global fr-cpu.poke-max=1); fi
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
  "$QEMU" -M d300-b -bios "$FW" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  "${EXTRA[@]}" \
  -global fr-cpu.reglog-on-pc=0x15D16C -global fr-cpu.reglog-max=1 \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file="$HOME/d300work/b27r2.json" \
  -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1
echo "rc=$? poke='$POKE'"
grep "FR: REG" "$LOG" | head -1
grep "poke-set" "$LOG" | head -1
