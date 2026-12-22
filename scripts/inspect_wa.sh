#!/bin/bash
set -u
L=$(ls -t "$HOME"/d300work/d300_aux_* -d | head -1)
grep -E 'FR-DISPDONE: Wa' "$L/aux_nat.log"
