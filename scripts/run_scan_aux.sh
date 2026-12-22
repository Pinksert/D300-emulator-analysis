#!/bin/bash
# 静态扫描辅助 DMA 块地址引用；日志落到 ~/d300work（/tmp 会随 VM 重启清空）。
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
OUT="$HOME/d300work/scan_aux_dma.log"
cd "$WT" || exit 1
python3 -u scripts/scan_aux_dma.py > "$OUT" 2>&1
echo "exit=$?  out=$OUT"
wc -l "$OUT"
