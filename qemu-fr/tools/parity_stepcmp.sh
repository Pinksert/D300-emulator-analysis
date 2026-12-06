#!/usr/bin/env bash
# 按「已执行指令数」逐点比较 frbox 与 QEMU 的全部 35 个字段。
#
#   bash tools/parity_stepcmp.sh 20 50 100 500 2000 5000 10000 43000
#
# frbox 侧：Machine.step() 走 N 步后取状态（含时钟 tick）。
# QEMU 侧：dump-at-step=N —— insn_count 在每条指令执行完之后才自增，
#          所以 N 就是「执行完 N 条」的那一刻，与 frbox 的 steps 同口径。
set -uo pipefail
if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
FW="$SRC/../D300-emulator-analysis/data/A3000111.bin"
OUT="$SRC/tests/actual"
TIMEOUT="${TIMEOUT:-30}"
mkdir -p "$OUT"

[ "$#" -gt 0 ] || { echo "用法：parity_stepcmp.sh N [N ...]"; exit 2; }

for n in "$@"; do
    pad=$(printf "%06d" "$n")
    golden="$OUT/frbox-step$pad.json"
    if [ ! -f "$golden" ]; then
        python3 "$SRC/tools/parity_steps.py" "$n" >/dev/null 2>&1 || {
            echo "step $n  frbox 采集失败"; continue; }
    fi
    q="$OUT/qemu-step$n.json"
    rm -f "$q"
    timeout "$TIMEOUT" "$QEMU" -M d300-a -bios "$FW" \
        -global "fr-cpu.dump-at-step=$n" \
        -global "fr-cpu.dump-file=$q" \
        -display none -serial none -monitor none >/dev/null 2>&1
    if [ ! -s "$q" ]; then
        echo "step $n  MISS（QEMU 没跑到该步数）"
        continue
    fi
    out=$(python3 "$SRC/tools/parity_diff.py" "$golden" "$q" --quiet 2>&1)
    tail1=$(printf '%s\n' "$out" | tail -1)
    if printf '%s\n' "$out" | grep -q "差异 0"; then
        echo "step $n  OK    ($tail1)"
    else
        echo "step $n  分歧：$(printf '%s\n' "$out" | grep -c 'DIFF') 个字段"
        printf '%s\n' "$out" | grep "DIFF" | head -4
    fi
done
