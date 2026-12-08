#!/usr/bin/env bash
#
# dump_queues.sh —— 在"挂队自旋"那一刻转储内核的四个队列 + 相关节点（docs §43）
#
#   bash tools/dump_queues.sh                 # 默认：0x68000120 起 96 字节
#   ONPC=0x40eb6 ADDR=0x68000168 LEN=64 bash tools/dump_queues.sh
#   ADDR=0x680008d0 LEN=96 bash tools/dump_queues.sh
#   AT=223290 bash tools/dump_queues.sh       # 从第几步之后才允许转储
#
# 为什么要这个脚本：§40 用 dumpmem-on-pc 看队列时，样本点选在 0x40CD2（循环头），
# 而那条 PC 在自旋里跑 3 万多次，`static done` 只会打**第一次**（那时队列还空着），
# 于是得出"队列是空的"这种误导性结论。把 after 设到第 4 次挂队之后，才看得到
# 真正卡住时的链表。
#
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
QEMU=${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}
BIOS=${BIOS:-$HOME/d300work/B3000111.bin}
MACH=${MACH:-d300-b}
ADDR=${ADDR:-0x68000120}
LEN=${LEN:-96}
AT=${AT:-900000}
ONPC=${ONPC:-0x40CD2}
STEPS=${STEPS:-260000}
LOG=${LOG:-$HOME/d300work/queues.log}

[ -x "$QEMU" ] || { echo "找不到 $QEMU" >&2; exit 1; }
[ -f "$BIOS" ] || { echo "找不到固件 $BIOS" >&2; exit 1; }

rm -f "$LOG"

"$QEMU" -M "$MACH" -bios "$BIOS" \
    -global fr-cpu.inject-at-step=192500 \
    -global fr-cpu.inject-every=2000 \
    -global fr-cpu.inject-lo=0x100000 \
    -global fr-cpu.inject-hi=0x1C0000 \
    -global "fr-cpu.dump-at-step=$STEPS" \
    -global fr-cpu.dump-file="$HOME/d300work/queues.json" \
    -global "fr-cpu.dumpmem-on-pc=$ONPC" \
    -global "fr-cpu.dumpmem-after=$AT" \
    -global "fr-cpu.dumpmem-addr=$ADDR" \
    -global "fr-cpu.dumpmem-len=$LEN" \
    -display none -serial none -monitor none \
    -d unimp -D "$LOG" >/dev/null 2>&1

sed -n '/转储/,/^$/p' "$LOG"
