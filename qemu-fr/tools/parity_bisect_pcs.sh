#!/usr/bin/env bash
# 对 tests/actual/frbox-pc*.json 每个检查点，跑一次 QEMU 的 dump-at，
# 只报 steps（首次执行到该 PC 的指令数）。口径相同，不等即分歧。
set -uo pipefail
if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
FW="$SRC/../D300-emulator-analysis/data/A3000111.bin"
OUT="$SRC/tests/actual"
TIMEOUT="${TIMEOUT:-15}"

dump_field() {
    python3 - "$1" "$2" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))[sys.argv[2]])
PY
}

for f in "$OUT"/frbox-pc*.json; do
    [ -f "$f" ] || continue
    pc=$(python3 - "$f" <<'PY'
import json, sys
print("%08x" % json.load(open(sys.argv[1], encoding="utf-8"))["pc"])
PY
)
    want=$(dump_field "$f" steps)
    q="$OUT/q.json"
    rm -f "$q"
    timeout "$TIMEOUT" "$QEMU" -M d300-a -bios "$FW" \
        -global "fr-cpu.dump-at=0x$pc" -global "fr-cpu.dump-file=$q" \
        -display none -serial none -monitor none >/dev/null 2>&1
    if [ ! -s "$q" ]; then
        echo "0x$pc want=$want MISS"
        continue
    fi
    got=$(dump_field "$q" steps)
    if [ "$got" = "$want" ]; then
        echo "0x$pc want=$want got=$got  OK"
    else
        echo "0x$pc want=$want got=$got  <== 差 $((want - got))"
    fi
done
