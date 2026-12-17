#!/bin/bash
# k35.sh — 6M 步，清位 poke 让门≠3，盯清 0 与空闲出口（不写 unimp 日志，避免拖慢）
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 D300_DUAL60_RAM=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=3000000 -global fr-cpu.dump-file=/tmp/k35.json \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,844E:!00FF \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.reglog-on-pc=0x1A3D96 -global fr-cpu.reglog-max=2 \
   -display none -serial none -monitor none 2>/tmp/k35.err >/dev/null

echo "== 清+0x4F(0x1A376C):"; grep -c "REG pc=0x001a3d96" /tmp/k35.err || true
echo "== 空闲出口(0x1A3D96):"; grep -c "REG pc=0x001a3d96" /tmp/k35.err || true
echo "== steps:"; grep -o "steps=[0-9]*" /tmp/k35.err | tail -1 || true
