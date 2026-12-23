#!/bin/bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
python3 results/analysis/artifacts/r4_t19_chain/dis_r4.py svc > results/analysis/artifacts/r4_t19_chain/svc_sites.out 2>&1
grep -E "sta_tsk|wup_tsk|ref_tsk" results/analysis/artifacts/r4_t19_chain/svc_sites.out
