#!/bin/bash
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
FW="$WT/data/B3000112.bin"
OUT="$HOME/d300work/disasm_pool.log"
cd "$WT" || exit 1
{
  echo "===== 0x1BC7E0 .. 0x1BC830（字面池 0x400F0000/0x401F0000 @0x1BC804/8） ====="
  python3 emu/fr_dis.py 0x1BC7E0 0x1BC830 --fw "$FW"
  echo
  echo "===== 0x224480 .. 0x2244C0（0x401F0000 @0x2244AE） ====="
  python3 emu/fr_dis.py 0x224480 0x2244C0 --fw "$FW"
  echo
  echo "===== 0x307DC0 .. 0x307DF0（0x400F0000 @0x307DDD） ====="
  python3 emu/fr_dis.py 0x307DC0 0x307DF0 --fw "$FW"
  echo
  echo "===== 0x326F90 .. 0x326FC0（0x400F0000 @0x326FB2） ====="
  python3 emu/fr_dis.py 0x326F90 0x326FC0 --fw "$FW"
} > "$OUT" 2>&1
echo "exit=$?"
wc -l "$OUT"
