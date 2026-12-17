#!/bin/bash
# k19b.sh — 采唤醒那次（steps>2.8M）的就绪插入寄存器
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=3000000 -global fr-cpu.dump-file=/tmp/k19b.json \
  -global fr-cpu.poke-on-pc=0x4068A -global fr-cpu.poke-set=68000972:0010 -global fr-cpu.poke-max=9000000 \
  -global fr-cpu.evtat-on-pc=0x4068A -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -global fr-cpu.reglog-on-pc=0x41864 -global fr-cpu.reglog-max=400 \
  -display none -serial none -monitor none -d unimp -D /tmp/k19b.log >/dev/null 2>&1

echo "=== 记录条数 ==="
grep -c "REG pc" /tmp/k19b.log
echo "=== steps > 2700000 的记录 ==="
grep "REG pc" /tmp/k19b.log | awk -F'steps=' '{split($2,a,"）"); if (a[1]+0 > 2700000) print}' | head -6
