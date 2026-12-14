#!/bin/bash
# dbg_wait500.sh —— 盯 0x120472 那个"等 500 节拍"的循环到底哪一环不动。
#
# 背景（expeed_7000.md §8.6 的卡点）：
#   主任务初始化链 0x12013A call 0x120472 后不返回；
#   0x120756 循环头里 0x12079E call 0x40492 读 [0x68000114]，
#   与循环前 0x120754 存下的 r9 相减，<=0x1F4(500) 就回循环头。
#   而 0x68000114 是 64 位节拍计数器的低半（vec 0x18 ISR 0x40A44 用
#   ldi:32 #0x68000110 + add #1 / addc 维护），所以它"没有写点"是假象。
#
# 用法：bash tools/dbg_wait500.sh 0x120756 [tick] [steps]
#   reglog 走 qemu_log_mask(LOG_UNIMP) —— **必须** -d unimp，否则静默（§104.4）
set -u

PC="${1:-0x120756}"
TICK="${2:-200}"
STEPS="${3:-600000}"

cd "$HOME/d300work" || exit 1
LOG="/tmp/dbg_wait500.log"
rm -f "$LOG"

env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 \
    D300_EXPEED=1 D300_EXPEED_TRACE=1 \
  "$HOME/qemu/build-fr/qemu-system-fr" -M d300-b -bios B3000111.bin \
  -global "fr-cpu.tick-every=$TICK" -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file=/tmp/dbg_wait500.json \
  -global "fr-cpu.reglog-on-pc=$PC" -global fr-cpu.reglog-max=40 \
  -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1

python3 - "$PC" <<'EOF'
import sys
pc = int(sys.argv[1], 16)
key = "REG pc=0x%08x" % pc
hits = []
for line in open("/tmp/dbg_wait500.log", errors="ignore"):
    if key in line:
        hits.append(line.rstrip())
print("%s 命中 %d 次（reglog-max=40）" % (sys.argv[1], len(hits)))
for h in hits[:12]:
    print("  ", h)
steps = None
for line in open("/tmp/dbg_wait500.log", errors="ignore"):
    if "steps=" in line:
        steps = line.strip()
print("最后:", steps)
EOF
