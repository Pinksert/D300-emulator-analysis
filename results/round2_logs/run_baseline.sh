#!/bin/bash
# P5 round-2 baseline reproduction (internal, not a gate).
set -u
cd "/mnt/d/Documents/Workbuddy/D300模拟器/wt-p5"
export QEMU=/home/poohfch/qemu-w5/build-fr/qemu-system-fr
export D300_QEMU=$QEMU
export BIOS=/home/poohfch/d300work/B3000112.bin
LOG=results/round2_logs
mkdir -p "$LOG"

run() {
  local name="$1"; shift
  echo "=== $name :: $*"
  python3 -u qemu-fr/tools/"$@" 2>&1 | tee "$LOG/$name.log"
  echo "--- $name rc=${PIPESTATUS[0]}"
}

run full_sst      probe_fw_update_full.py
run faults_sst    probe_fw_update_faults.py
run faults_spn    probe_fw_update_faults.py --flash-profile spansion_gl064a
run negative_sst  probe_fw_update_negative.py
run flash_model   probe_flash_model.py
