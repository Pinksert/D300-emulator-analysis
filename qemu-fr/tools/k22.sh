#!/bin/bash
# k22.sh — 在 sys_wai_flg handler 入口 0x41B0A 采样 r4..r7，判定 r7 语义
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
    D300_SER50_STS100=0x0C D300_SER50_STS107=0x08 D300_SER50_STS104=0x04 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=3000000 -global fr-cpu.dump-file=/tmp/k22.json \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100,9F5A1068:8000,9F5A10EE:0100 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -global fr-cpu.reglog-on-pc=0x41B0A -global fr-cpu.reglog-max=40 \
  -display none -serial none -monitor none -d unimp -D /tmp/k22.log >/dev/null 2>&1

echo "=== wai_flg 调用参数（r4=ptr r5=flgid r6=ptn r7=?）==="
grep "REG pc" /tmp/k22.log | head -14
