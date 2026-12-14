#!/bin/bash
# probe_read_pcs.sh — 数一组 PC 在本配置下执行了几次（reglog 探针）
#
#   bash tools/probe_read_pcs.sh [步数]
#
# 用途：判断"某个读点到底有没有被执行"，从而区分
#   * 固件没走到那段代码（探针 0 次是真相）
#   * 探针本身没工作（假阴性 —— 本仓库已踩过 3 次）
# 所以每个 PC 都配一个**阳性对照** 0x1200AC（主任务入口，必然执行）。
set -u
cd "$HOME/d300work" || exit 2
STEPS="${1:-3000000}"
FW=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/data/B3000111.bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
# 最后一个必须有：阳性对照
PCS="0x12545C 0x12548E 0x1254C0 0x1254A4 0x1254EE 0x1200AC"

for PC in $PCS; do
    log="$HOME/d300work/rd_${PC}.log"
    rm -f "$log"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
        D300_SER50_REPLY=0xFFFF \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/rd.json" \
        -global "fr-cpu.reglog-on-pc=$PC" -global fr-cpu.reglog-max=3 \
        -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
    # grep -c 在 0 命中时会返回 1，但**仍然打印 0**；别再 `|| echo 0`（会多打一行）
    n=$(grep -c "REG pc=" "$log" 2>/dev/null)
    printf '  %-10s -> %s 次\n' "$PC" "$n"
done
