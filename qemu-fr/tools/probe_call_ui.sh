#!/bin/bash
# probe_call_ui.sh —— 用新探针 `call-on-pc` 从空闲点直接伪调用一个固件函数/块
#
#   bash tools/probe_call_ui.sh [TARGET=0x1FB472] [FRAME=28] [SP=0x9F7F0000]
#                               [STEPS=1800000] [TAG=callui] [NOINT=0]
#
# 探针（target/fr 新增，默认全关）：
#   -global fr-cpu.call-on-pc=0x407DC   触发点（空闲自旋）
#   -global fr-cpu.call-target=<addr>   伪调用目标
#   -global fr-cpu.call-arg4=<v>        设 r4
#   -global fr-cpu.call-frame=<N>       模拟 enter #N（r14=oldSP, r15-=N*4；0=不做）
#   -global fr-cpu.call-sp=<addr>       换成外部安全栈（0=沿用当前 r15）
#   -global fr-cpu.call-ret=<addr>      RP（0=下一条 PC）
#   -global fr-cpu.call-max=1           只劫持一次
#   -global fr-cpu.call-noint=1         劫持时清 PS.I（屏蔽节拍中断；调试用，不恢复）
# 触发时 helper 打的日志：`FR-CALL: 在 pc=... 劫持 → call ...`（需要 -d unimp）。
#
# 本脚本还会在触发前 poke u32[0x9F5A3118] = 0x9F5BDD30（ui_events.md §3.2 的
# 播放/记录列表对话框上下文 C），所以能直接喂给 0x1FB472。
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
TARGET="${1:-0x1FB472}"
FRAME="${2:-28}"
SP="${3:-0x9F7F0000}"
STEPS="${4:-1800000}"
TAG="${5:-callui}"
NOINT="${6:-0}"
LOG="$HOME/d300work/$TAG.log"; TR="$HOME/d300work/$TAG.tr"
rm -f "$LOG" "$TR" "$HOME/d300work/$TAG.json"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
    D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
  timeout 120 "$QEMU" -M d300-b -bios "$FW" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.evtat-on-pc=0x407DC \
  -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000" \
  -global fr-cpu.poke-on-pc=0x407DC \
  -global fr-cpu.poke-set=9F5A3118:9F5B,9F5A311A:DD30 -global fr-cpu.poke-max=1 \
  -global fr-cpu.call-on-pc=0x407DC -global "fr-cpu.call-target=$TARGET" \
  -global fr-cpu.call-ret=0x407DC -global fr-cpu.call-max=1 \
  -global "fr-cpu.call-frame=$FRAME" -global "fr-cpu.call-sp=$SP" \
  -global "fr-cpu.call-noint=$NOINT" \
  -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$TR" \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file="$HOME/d300work/$TAG.json" \
  -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1
echo "rc=$? 轨迹行=$(wc -l < "$TR" 2>/dev/null || echo 0)"
grep "FR-CALL" "$LOG" | head -2
python3 - "$TR" "$STEPS" <<'EOF'
import collections, sys
tr, steps = sys.argv[1], int(sys.argv[2])
rows = []
for line in open(tr, errors="ignore"):
    f = line.split()
    if len(f) >= 4:
        try:
            rows.append((int(f[0]), int(f[1], 16)))
        except ValueError:
            pass
c = collections.Counter(pc for _, pc in rows)
bad = sum(1 for _, pc in rows if pc > 0x2000000)
print("总行=%d 跑飞(>0x2000000)行=%d 末pc=0x%08X" % (len(rows), bad, rows[-1][1] if rows else 0))
for nm, a in (("target", 0x1FB472), ("1629E4", 0x1629E4), ("1FB4B6", 0x1FB4B6),
              ("1FB4C6", 0x1FB4C6), ("1FB4CA", 0x1FB4CA), ("1FB50C", 0x1FB50C),
              ("24A4E6", 0x24A4E6), ("24B284", 0x24B284), ("407DC", 0x407DC)):
    print("  %-8s %d" % (nm, c[a]))
EOF
