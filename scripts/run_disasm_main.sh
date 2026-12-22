#!/bin/bash
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
FW="$WT/data/B3000112.bin"
OUT="$HOME/d300work/disasm_main.log"
cd "$WT" || exit 1
{
  echo "===== 主 DMA 配置函数 0x146710 .. 0x1468C0（对照寄存器布局） ====="
  python3 emu/fr_dis.py 0x146710 0x1468C0 --fw "$FW"
  echo
  echo "===== 0x158FE6 函数（0x150DCE 调用者 #1） 0x158FE6 .. 0x159400 ====="
  python3 emu/fr_dis.py 0x158FE6 0x159400 --fw "$FW"
  echo
  echo "===== 0x15B720 函数（0x150DCE 调用者 #2） 0x15B720 .. 0x15C600 ====="
  python3 emu/fr_dis.py 0x15B720 0x15C600 --fw "$FW"
  echo
  echo "===== 0x142E8C 函数（0x150F66 上层） 0x142E8C .. 0x142F20 ====="
  python3 emu/fr_dis.py 0x142E8C 0x142F20 --fw "$FW"
} > "$OUT" 2>&1
echo "exit=$?  out=$OUT"
wc -l "$OUT"
