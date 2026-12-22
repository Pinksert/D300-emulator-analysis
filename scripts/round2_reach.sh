#!/bin/bash
# Round2: 批量 reach.py 任务根可达性（aux3 / aux1-2 链各 PC）
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-p3"
cd "$WT/qemu-fr" || exit 1
OUT="$WT/results/analysis/round2_logs/reach_chain.txt"
: > "$OUT"
for pc in 0x150DCE 0x150F66 0x158FE6 0x15B720 0x142E8C 0x13075C 0x132986 0x130E16 0x131956 0x132364 0x131C86 0x14DDE6; do
  {
    echo "== $pc =="
    python3 tools/reach.py --to "$pc" 2>&1 | grep -E "任务根|不可达|可达|<-|->" | head -16
  } | tee -a "$OUT"
done
echo "done -> $OUT"
