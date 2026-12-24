#!/usr/bin/env bash
#
# 「系统活着吗」一页报告：跑一遍带事件源的配置，把这一轮关心的几个数字
# 一次算完，省得每次手工 grep。
#
#   bash tools/alive_report.sh              # 默认 1,000,000 步
#   STEPS=3000000 bash tools/alive_report.sh
#   ARM=0 MASK=0 bash tools/alive_report.sh # 关掉事件位，做对照
#
# 输出（同时写到 results/realos/alive_report.md）：
#   - 注入请求 / 受理中断 次数，受理时退回地址的分布
#   - 5 个等距采样点的 pc / r15 / ps（栈在动就说明真的在跑）
#   - 是否触发过 PC=0（启动链走到头）
#
# 判据：只要「受理中断 > 0」且「采样 pc 落在 0x40000–0x740000」，
# 就算系统在被事件驱动着跑；恒在 0x407DC 说明事件没送到。
set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
QEMU="${QEMU:-$QEMU_SRC/build-fr/qemu-system-fr}"
MACH="${MACH:-d300-b}"
STEPS="${STEPS:-1000000}"
INJECT="${INJECT:-1000}"     # 每 N 条指令请求一次
ARM="${ARM:-0x407aa}"        # 等这条 PC 执行过才开打（0 = 不等）
SETADDR="${SETADDR:-0x68000130}"
MASK="${MASK:-0x0100}"       # 待处理位图上置哪一位（0 = 不置）
ONPC="${ONPC:-0}"            # 按 PC 触发：每执行一次这条指令就注入（0 = 关）
TIMEOUT="${TIMEOUT:-180}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$SRC/.." && pwd)"
OUT="$ROOT/results/realos"
mkdir -p "$OUT"

case "$MACH" in
    d300-a) FW_NAME=A3000111.bin ;;
    d300-b) FW_NAME=B3000111.bin ;;
    *) echo "未知机型：$MACH" >&2; exit 2 ;;
esac
for d in "$ROOT/data" "$ROOT/D300-emulator-analysis/data" "$SRC/data"; do
    if [ -f "$d/$FW_NAME" ]; then FW="$d/$FW_NAME"; break; fi
done
[ -n "${FW:-}" ] || { echo "找不到 $FW_NAME" >&2; exit 2; }
[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh" >&2; exit 2; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

log="$OUT/alive_report.log"
rm -f "$log"

# 1) 带日志跑一遍，拿请求/受理流水
timeout "$TIMEOUT" "$QEMU" -M "$MACH" -bios "$FW" \
    -global "fr-cpu.inject-every=$INJECT" \
    -global "fr-cpu.inject-arm-pc=$ARM" \
    -global "fr-cpu.inject-on-pc=$ONPC" \
    -global "fr-cpu.inject-set-addr=$SETADDR" \
    -global "fr-cpu.inject-set-mask=$MASK" \
    -global "fr-cpu.pc0-stop=1" \
    -global "fr-cpu.dump-at-step=$STEPS" \
    -global "fr-cpu.dump-file=$tmp/end.json" \
    -display none -serial none -monitor none \
    -d unimp -D "$log" >/dev/null 2>&1

# 注意：grep -c 没命中时也会打印 0 并返回 1，所以**不能**写成 `|| echo 0`
# （那样会得到 "0\n0"，后面的整数比较直接报错）。
[ -f "$log" ] || : > "$log"
n_req=$(grep -c "注入请求" "$log")
n_ack=$(grep -c "受理中断" "$log")
pc0=$(grep -c "取指地址 0x00000000" "$log")

{
    echo "# 系统存活报告（$MACH）"
    echo
    echo "配置：inject-every=$INJECT  arm-pc=$ARM  on-pc=$ONPC  位图 $SETADDR |= $MASK  上限 $STEPS 步"
    echo
    echo "| 指标 | 值 |"
    echo "|---|---|"
    echo "| 注入请求 | $n_req |"
    echo "| 受理中断 | $n_ack |"
    echo "| 撞到 PC=0 | $pc0 |"
    echo
    echo "受理时退回地址分布（top 6）："
    echo '```'
    grep -o "ret=0x[0-9a-f]*" "$log" 2>/dev/null | sort | uniq -c | sort -rn | head -6
    echo '```'
} > "$OUT/alive_report.md"

# 2) 等距采样 5 个点，看栈是否在动
{
    echo
    echo "| 步数 | pc | r15 | ps |"
    echo "|---|---|---|---|"
} >> "$OUT/alive_report.md"

for k in 20 40 60 80 100; do
    n=$(( STEPS * k / 100 ))
    [ "$n" -gt 0 ] || continue
    snap="$tmp/s$k.json"
    timeout "$TIMEOUT" "$QEMU" -M "$MACH" -bios "$FW" \
        -global "fr-cpu.inject-every=$INJECT" \
        -global "fr-cpu.inject-arm-pc=$ARM" \
        -global "fr-cpu.inject-on-pc=$ONPC" \
        -global "fr-cpu.inject-set-addr=$SETADDR" \
        -global "fr-cpu.inject-set-mask=$MASK" \
        -global "fr-cpu.dump-at-step=$n" \
        -global "fr-cpu.dump-file=$snap" \
        -display none -serial none -monitor none >/dev/null 2>&1
    [ -s "$snap" ] || { echo "| $n | - | - | 没跑到 |" >> "$OUT/alive_report.md"; continue; }
    python3 - "$snap" "$n" >> "$OUT/alive_report.md" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("| %s | 0x%08x | 0x%08x | 0x%08x |"
      % (sys.argv[2], d["pc"], d["r"][15], d["ps"]["word"]))
PY
done

cat "$OUT/alive_report.md"
echo
echo "已写入 $OUT/alive_report.md（日志 $log）"

if [ "$n_ack" -gt 0 ] && [ "$pc0" -eq 0 ]; then
    echo "判定：被事件驱动着在跑（受理 $n_ack 次，未撞 PC=0）"
    exit 0
fi
echo "判定：没跑起来（受理 $n_ack 次，PC=0 命中 $pc0 次）"
exit 1
