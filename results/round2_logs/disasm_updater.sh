#!/bin/bash
set -u
cd "/mnt/d/Documents/Workbuddy/D300模拟器/wt-p5"
FW=data/B3000112.bin
OUT=results/round2_logs/updater_disasm.log
{
  echo "===== updater ROM 0x28117C .. 0x281C00（SDRAM 0x9F58BC20 起） ====="
  python3 emu/fr_dis.py 0x28117C 0x281C00 --fw "$FW"
} > "$OUT" 2>&1
wc -l "$OUT"
