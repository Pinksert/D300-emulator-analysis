#!/bin/bash
# probe_unlock_long.sh —— 把「注入 vec 0x2C + 事件 bit0=1」的唤醒实验跑长，看任务 21 第二圈会走到哪
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-3000000}"
IC="${2:-1035291}"
TAG="${3:-long}"
tr="$HOME/d300work/uln3_$TAG.tr"; log="$HOME/d300work/uln3_$TAG.log"
rm -f "$tr" "$log" "$HOME/d300work/uln3_$TAG.json"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
    D300_SER50_IRQ=1 D300_DUAL60_RAM=1 D300_SER50_EVT_PIN=9c400:1 \
  "$QEMU" -M d300-b -bios "$FW" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.inject-at-step="$IC" -global fr-cpu.inject-vec=0x2C -global fr-cpu.inject-level=0x08 \
  -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file="$HOME/d300work/uln3_$TAG.json" \
  -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
echo "[$TAG] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0) 日志行=$(wc -l < "$log" 2>/dev/null || echo 0)"
