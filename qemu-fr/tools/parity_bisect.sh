#!/usr/bin/env bash
# 逐个检查点跑 QEMU，比较 steps 与若干寄存器（定位第一处分歧）
set -uo pipefail
if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
FW="$SRC/../D300-emulator-analysis/data/A3000111.bin"
OUT="$SRC/tests/actual"
TIMEOUT="${TIMEOUT:-30}"

for f in "$OUT"/frbox-step*.json; do
    pc=$(python3 -c 'import json,sys;print("%08x"%json.load(open(sys.argv[1]))["pc"])' "$f")
    want=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["steps"])' "$f")
    q="$OUT/qemu-step${want}.json"
    rm -f "$q"
    timeout "$TIMEOUT" "$QEMU" -M d300-a -bios "$FW" \
        -global "fr-cpu.dump-at=0x$pc" -global "fr-cpu.dump-file=$q" \
        -display none -serial none -monitor none >/dev/null 2>&1
    if [ ! -s "$q" ]; then
        echo "step $want  pc=0x$pc  MISS"
        continue
    fi
    got=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["steps"])' "$q")
    if [ "$got" = "$want" ]; then
        echo "step $want  pc=0x$pc  steps=OK"
    else
        echo "step $want  pc=0x$pc  steps=$got  <== 分歧（差 $((got - want))）"
    fi
done
