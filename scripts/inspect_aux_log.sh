#!/bin/bash
set -u
L=$(ls -t "$HOME"/d300work/d300_aux_* -d | head -1)
echo "dir=$L"
ls -la "$L"
for f in "$L"/*.log; do
  echo "--- $f"
  echo "LCD W 4004: $(grep -cE 'FR-LCD: W 4004' "$f")"
  echo "DMA Wd 4002: $(grep -cE 'FR-DISPDONE: Wd 4002' "$f")"
  echo "aux Wa: $(grep -cE 'FR-DISPDONE: Wa 400' "$f")"
  grep -E 'FR-LCD: W 4004|FR-DISPDONE: Wd 4002' "$f" | head -5
done
