#!/bin/bash
# 复跑三条探针：aux 新探针 + 两条回归探针。日志落 ~/d300work。
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
export QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr
cd "$WT" || exit 1

echo "===== probe_aux_dma_writers.py ====="
python3 -u qemu-fr/tools/probe_aux_dma_writers.py 2>&1 | tee "$HOME/d300work/probe_aux_writers.log"
echo "aux_exit=${PIPESTATUS[0]}"

echo "===== probe_ac50_vec25.py ====="
python3 -u qemu-fr/tools/probe_ac50_vec25.py 2>&1 | tee "$HOME/d300work/reg_ac50.log"
echo "ac50_exit=${PIPESTATUS[0]}"

echo "===== probe_vec25_delay_dma.py ====="
python3 -u qemu-fr/tools/probe_vec25_delay_dma.py 2>&1 | tee "$HOME/d300work/reg_delay.log"
echo "delay_exit=${PIPESTATUS[0]}"
