#!/bin/bash
# k19e.sh — 在 PC 跑飞的那条（0x3A580）采全部寄存器
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=3000000 -global fr-cpu.dump-file=/tmp/k19e.json \
  -global fr-cpu.poke-on-pc=0x4068A -global fr-cpu.poke-set=68000972:0010 -global fr-cpu.poke-max=9000000 \
  -global fr-cpu.evtat-on-pc=0x4068A -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -global fr-cpu.reglog-on-pc=0x406A4 -global fr-cpu.reglog-max=600 \
  -display none -serial none -monitor none -d unimp -D /tmp/k19e.log >/dev/null 2>&1

echo "=== 0x406A4 处（索引来源）steps>=2801400 ==="
grep "REG pc" /tmp/k19e.log | grep "steps=28014" | head -4
echo "=== 最后 2 条 ==="
grep "REG pc" /tmp/k19e.log | tail -2
echo "=== 0x406B2 附近静态（dispatch 出口）参考 ==="
