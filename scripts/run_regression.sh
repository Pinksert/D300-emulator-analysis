#!/bin/bash
# 回归：probe_ac50_vec25.py（33 断言）+ probe_vec25_delay_dma.py（56 断言）。
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
export QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr
cd "$WT" || exit 1

echo "===== probe_ac50_vec25.py ====="
python3 -u qemu-fr/tools/probe_ac50_vec25.py 2>&1 | tee "$HOME/d300work/reg_ac50.log"
echo "ac50_exit=${PIPESTATUS[0]}"

echo "===== probe_vec25_delay_dma.py ====="
python3 -u qemu-fr/tools/probe_vec25_delay_dma.py 2>&1 | tee "$HOME/d300work/reg_delay.log"
echo "delay_exit=${PIPESTATUS[0]}"
