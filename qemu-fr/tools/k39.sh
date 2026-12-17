#!/bin/bash
# k39.sh — 1.8M 步，reglog 单点（无 trace），验证 poke 60000100=0x8C 后的分支
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
PC="${1:-0x1A3706}"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 D300_DUAL60_RAM=1 D300_SER50_STS107=0x08 D300_SER50_STS104=0x04 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=1800000 -global fr-cpu.dump-file=/tmp/k39.json \
  -global fr-cpu.poke-on-pc=0x4068A -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100,9F5A1068:8000,60000100:8C00 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.reglog-on-pc="$PC" -global fr-cpu.reglog-max=3 \
  -display none -serial none -monitor none 2>/tmp/k39.err >/dev/null

echo "堵点 PC=$PC 命中:"
grep -c "REG pc=0x$(echo $PC | cut -c3- | tr 'A-F' 'a-f')" /tmp/k39.err || true
echo "json bytes:"; ls -la /tmp/k39.json 2>/dev/null | cut -d" " -f5
echo "err head:"; head -2 /tmp/k39.err
