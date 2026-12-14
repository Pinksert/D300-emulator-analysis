#!/bin/bash
# k23.sh — 「任务 19 → 任务 17 记录链」那条线的标准复现配置（从 §88/§96 的命令固化成文件）
#
# 这个文件的存在本身就是为了解决一个问题：k23 的配置此前只散落在会话历史里，
# 没法复现 —— 本轮我按记忆重建了三次都对不上（0x1A3706 在 1.8M 步内一次没执行）。
# 以后所有"和 k23 对比"的实验都以本文件为基线，不要凭记忆敲。
#
# 用法：bash tools/k23.sh [可选: 覆盖 poke60000100 的值, 如 8C00]
set -u
cd /home/poohfch/d300work

VAL="${1:-0C00}"        # 60000100 的 poke 值：0C00=k23 原值；8C00=§102 猜的"给 bit7"变体

env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
    D300_DUAL60_RAM=1 D300_SER50_STS107=0x08 D300_SER50_STS104=0x04 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=3000000 -global fr-cpu.dump-file=/tmp/k23base.json \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100,9F5A1068:8000,60000100:$VAL \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -global fr-cpu.reglog-on-pc=0x1A3706 -global fr-cpu.reglog-max=3 \
  -display none -serial none -monitor none 2>/tmp/k23base.err >/dev/null

echo "== 基线 $(basename $0) val=$VAL"
echo -n "0x1A3706 命中: "; grep -c "REG pc=0x001a3706" /tmp/k23base.err || true
echo -n "dump steps:  "; python3 -c "import json;print(json.load(open('/tmp/k23base.json')).get('steps'))" 2>/dev/null || echo "(no json)"
