#!/bin/bash
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma"
cd "$WT" || exit 1
python3 scripts/callers_chain.py 0x120CD4 0x150DCE 0x150F66 > "$HOME/d300work/callers_chain.log" 2>&1
cat "$HOME/d300work/callers_chain.log"
