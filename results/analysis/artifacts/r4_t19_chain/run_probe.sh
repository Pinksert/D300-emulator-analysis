#!/bin/bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
export QEMU=/home/poohfch/d300work/qemu-system-fr-r3
python3 -u qemu-fr/tools/probe_r4_t19_chain.py --keep > results/analysis/artifacts/r4_t19_chain/probe_r4_t19_chain.out 2>&1
echo "EXIT=$?"
