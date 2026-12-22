#!/bin/bash
# 反汇编辅助 DMA 块引用点附近的固件代码；日志落到 ~/d300work。
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
FW="$WT/data/B3000112.bin"
OUT="$HOME/d300work/disasm_aux.log"
cd "$WT" || exit 1
{
  echo "===== ISR 0x042C9E .. 0x042D60 (vec 0x27) ====="
  python3 emu/fr_dis.py 0x042C9E 0x042D60 --fw "$FW"
  echo
  echo "===== 0x120CC0 .. 0x120D80 (三辅助块配置点) ====="
  python3 emu/fr_dis.py 0x120CC0 0x120D80 --fw "$FW"
  echo
  echo "===== 0x150D80 .. 0x150FE0 (0x400B0000 引用 #2/#3) ====="
  python3 emu/fr_dis.py 0x150D80 0x150FE0 --fw "$FW"
  echo
  echo "===== 0x281300 .. 0x2813D0 (ldi:20 低 20 位匹配) ====="
  python3 emu/fr_dis.py 0x281300 0x2813D0 --fw "$FW"
} > "$OUT" 2>&1
echo "exit=$?  out=$OUT"
wc -l "$OUT"
