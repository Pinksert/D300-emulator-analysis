#!/bin/bash
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
FW="$WT/data/B3000112.bin"
OUT="$HOME/d300work/disasm_aux3.log"
cd "$WT" || exit 1
{
  echo "===== 0x150DC0 .. 0x150F40（aux3 写者 #1 全序） ====="
  python3 emu/fr_dis.py 0x150DC0 0x150F40 --fw "$FW"
  echo
  echo "===== 0x150F60 .. 0x151020（aux3 写者 #2 全序） ====="
  python3 emu/fr_dis.py 0x150F60 0x151020 --fw "$FW"
} > "$OUT" 2>&1
echo "exit=$?"
wc -l "$OUT"
