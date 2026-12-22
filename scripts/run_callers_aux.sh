#!/bin/bash
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
OUT="$HOME/d300work/callers_aux.log"
cd "$WT" || exit 1
{
  echo "===== 0x120CE2 所在函数入口与调用者 ====="
  python3 scripts/callers_aux.py --entry 0x120CE2
  echo
  echo "===== 0x150DCE / 0x150F66 调用者（两层） ====="
  python3 scripts/callers_aux.py --callers 0x150DCE,0x150F66
  echo
  echo "===== 三块辅助块直接引用（含 ISR 外） ====="
  python3 scripts/callers_aux.py --refs 0x400F0000,0x401F0000,0x400B0000,0x40020000,0x40021000
} > "$OUT" 2>&1
echo "exit=$?  out=$OUT"
wc -l "$OUT"
