#!/bin/bash
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
export QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr
cd "$WT" || exit 1
python3 -u qemu-fr/tools/probe_aux_dma_writers.py 2>&1 | tee "$HOME/d300work/probe_aux_writers.log"
