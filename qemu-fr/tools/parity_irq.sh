#!/usr/bin/env bash
#
# 中断注入验收：对 tests/golden/irq/index.json 里每个用例，
# 用 QEMU 的注入口 + dump-at-step 导出 35 字段，与 Oracle 快照逐字段比。
#
#   bash tools/parity_irq.sh              # 全部
#   bash tools/parity_irq.sh d300-a       # 只跑一段
#   TIMEOUT=120 bash tools/parity_irq.sh
#
# 每次运行三个注入开关（CPU property，不改 QEMU 核心）：
#   -global fr-cpu.inject-at-step=N    执行完第 N 条后请求一次中断
#   -global fr-cpu.inject-vec=0x3F     向量号
#   -global fr-cpu.inject-level=0x1E   级别号（受理条件是 level < ILM）
#
# 与 parity_run.sh 的分工：
#   parity_run.sh   CPU 语义（不注入）
#   parity_irq.sh   EIT / ILM 仲裁 / 换栈这一整条中断路径
set -uo pipefail
if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
GOLDEN="$SRC/tests/golden/irq"
ACTUAL="$SRC/tests/actual"
DIFF="$SRC/tools/parity_diff.py"
TIMEOUT="${TIMEOUT:-120}"
ONLY="${1:-}"

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }
[ -f "$GOLDEN/index.json" ] || {
    echo "找不到 $GOLDEN/index.json，先生成：python3 tools/irq_baseline.py"; exit 2; }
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
# index 里每条：machine inject_at vec level steps file
while read -r machine at vec level steps file; do
    [ -n "$machine" ] || continue
    if [ -n "$ONLY" ] && [ "$machine" != "$ONLY" ]; then
        continue
    fi
    total=$((total + 1))
    fw=$(fw_of "$machine")
    fwpath=$(fw_path "$fw") || { echo "  MISS 固件 $fw"; bad=$((bad + 1)); continue; }
    q="$ACTUAL/irq-${machine}-v${vec}-l${level}-s${steps}.json"
    rm -f "$q"

    timeout "$TIMEOUT" "$QEMU" -M "$machine" -bios "$fwpath" \
        -global "fr-cpu.inject-at-step=$at" \
        -global "fr-cpu.inject-vec=0x$vec" \
        -global "fr-cpu.inject-level=0x$level" \
        -global "fr-cpu.dump-at-step=$steps" \
        -global "fr-cpu.dump-file=$q" \
        -display none -serial none -monitor none >/dev/null 2>&1

    label="$machine vec=0x$vec lvl=0x$level +$((steps - at))"
    if [ ! -s "$q" ]; then
        echo "  MISS $label（没有快照：没跑到第 $steps 步）"
        bad=$((bad + 1))
        continue
    fi
    if python3 "$DIFF" "$GOLDEN/$file" "$q" --quiet >/tmp/irq-diff.txt 2>&1; then
        echo "  OK   $label（35/35 字段一致，steps=$steps）"
    else
        echo "  DIFF $label"
        grep -E "差异|DIFF|->" /tmp/irq-diff.txt | head -6 | sed 's/^/       /'
        bad=$((bad + 1))
    fi
done < <(python3 -c "
import json,sys
for e in json.load(open('$GOLDEN/index.json', encoding='utf-8')):
    print(e['machine'], e['inject_at'], '%02X' % e['vec'], '%02X' % e['level'],
          e['steps'], e['file'])
")

echo
if [ "$bad" -eq 0 ]; then
    echo "中断注入验收通过：$total/$total 个用例 35/35 字段一致。"
    exit 0
fi
echo "中断注入验收失败：$bad/$total 个用例有差异。"
exit 1
