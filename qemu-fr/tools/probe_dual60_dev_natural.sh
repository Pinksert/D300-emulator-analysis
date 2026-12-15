#!/bin/bash
# probe_dual60_dev_natural.sh —— 用正式双通道控制器模型（D300_DUAL60_DEV=1 + STATUS=0x8C）
# 替代「D300_DUAL60_RAM=1 + poke 60000100:8C00」，重放自然链路：
#   bit31 唤醒 → tick 0x15CBB2 写 u8[0x84A2]=1 → 圈末阻塞 → bit27 唤醒 →
#   0x15D15C(84A2!=0) → 0x17339C/0x19A1CC/0x14F994 子系统 → 返回 → 循环头 #3
# 用法: bash tools/probe_dual60_dev_natural.sh [STEPS=2400000]
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-2400000}"
TAG="${2:-devnat}"
tr="$HOME/d300work/uln_$TAG.tr"; log="$HOME/d300work/uln_$TAG.log"
rm -f "$tr" "$log" "$HOME/d300work/uln_$TAG.json"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
    D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
  "$QEMU" -M d300-b -bios "$FW" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.evtat-on-pc=0x407DC \
  -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000" \
  -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file="$HOME/d300work/uln_$TAG.json" \
  -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
echo "[$TAG] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0) 日志行=$(wc -l < "$log" 2>/dev/null || echo 0)"
