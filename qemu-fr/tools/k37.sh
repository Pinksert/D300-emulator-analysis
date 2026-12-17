#!/bin/bash
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 D300_DUAL60_RAM=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=1300000 -global fr-cpu.dump-file=/tmp/k37.json \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=60000100:8C00 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.reglog-on-pc=0x1A3706 -global fr-cpu.reglog-max=2 \
  -display none -serial none -monitor none 2>/tmp/k37.err >/dev/null

echo "清忙 1A376C:"; grep -c "REG pc=0x001a3706" /tmp/k37.err || true
echo "置忙 1A3760:"; grep -c "REG pc=0x001a3760" /tmp/k37.err || true
echo "json bytes:"; ls -la /tmp/k37.json 2>/dev/null | cut -d" " -f5
echo "err head:"; head -2 /tmp/k37.err
