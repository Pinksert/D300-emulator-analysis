#!/usr/bin/env bash
# 跑「多点检查」：对 tests/golden/checkpoints/index.json 里每个点，
# 用 QEMU 的 dump-at-step 导出 35 字段并与 Oracle 快照逐字段比。
#
#   bash tools/parity_checkpoints.sh             # 全部点
#   bash tools/parity_checkpoints.sh d300-a      # 只跑一段
#   TIMEOUT=180 bash tools/parity_checkpoints.sh # 放宽超时（B 段点多时有用）
#
# 与 parity_run.sh 的分工：
#   parity_run.sh        两个终点（含 stop_pc，判"是否真的到了"）
#   parity_checkpoints   沿途多个点，判"是不是一路都对"
set -uo pipefail
if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
OUT="$SRC/tests/golden/checkpoints"
ACTUAL="$SRC/tests/actual"
DIFF="$SRC/tools/parity_diff.py"
TIMEOUT="${TIMEOUT:-120}"
ONLY="${1:-}"

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }
[ -f "$OUT/index.json" ] || {
    echo "找不到 $OUT/index.json，先生成：python3 tools/parity_checkpoints.py"; exit 2; }
mkdir -p "$ACTUAL"

fw_of() {
    case "$1" in
        d300-a) echo "A3000111.bin" ;;
        d300-b) echo "B3000111.bin" ;;
        *) echo "" ;;
    esac
}
fw_path() {
    local f="$1" d
    for d in "$SRC/../data" "$SRC/../D300-emulator-analysis/data" "$SRC/data"; do
        [ -f "$d/$f" ] && { echo "$d/$f"; return 0; }
    done
    return 1
}

total=0
bad=0
# 逐条读 index（用 python 输出 "machine steps file"）
while read -r machine steps file; do
    [ -n "$machine" ] || continue
    if [ -n "$ONLY" ] && [ "$machine" != "$ONLY" ]; then
        continue
    fi
    total=$((total + 1))
    fw=$(fw_of "$machine")
    fwpath=$(fw_path "$fw") || { echo "  MISS 固件 $fw"; bad=$((bad + 1)); continue; }
    q="$ACTUAL/qemu-${machine}-${steps}.json"
    rm -f "$q"
    timeout "$TIMEOUT" "$QEMU" -M "$machine" -bios "$fwpath" \
        -global "fr-cpu.dump-at-step=$steps" \
        -global "fr-cpu.dump-file=$q" \
        -display none -serial none -monitor none >/dev/null 2>&1
    if [ ! -s "$q" ]; then
        echo "  MISS $machine step=$steps（QEMU 没跑到）"
        bad=$((bad + 1))
        continue
    fi
    out=$(python3 "$DIFF" "$OUT/$file" "$q" --quiet 2>&1)
    if printf '%s\n' "$out" | grep -q "差异 0"; then
        steps_line=$(printf '%s\n' "$out" | tail -1)
        echo "  OK   $machine step=$steps（$steps_line）"
    else
        echo "  DIFF $machine step=$steps"
        printf '%s\n' "$out" | grep "DIFF\|MISSING" | head -4 | sed 's/^/       /'
        bad=$((bad + 1))
    fi
done < <(python3 - "$OUT/index.json" <<'PY'
import json, sys
for e in json.load(open(sys.argv[1], encoding="utf-8")):
    print(e["machine"], e["steps"], e["file"])
PY
)

echo
if [ "$bad" -eq 0 ]; then
    echo "多点检查通过：$total/$total 个检查点 35/35 一致。"
    exit 0
fi
echo "多点检查失败：$bad/$total 个点有差异或没跑到。"
exit 1
