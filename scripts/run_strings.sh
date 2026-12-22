#!/bin/bash
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
cd "$WT" || exit 1
python3 scripts/scan_strings.py > "$HOME/d300work/strings_aux.log" 2>&1
wc -l "$HOME/d300work/strings_aux.log"
