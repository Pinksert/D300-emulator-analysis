#!/bin/bash
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
FW="$WT/data/B3000112.bin"
OUT="$HOME/d300work/disasm_wave2.log"
cd "$WT" || exit 1
python3 emu/fr_dis.py 0x120E40 0x120E90 --fw "$FW" > "$OUT" 2>&1
cat "$OUT"
