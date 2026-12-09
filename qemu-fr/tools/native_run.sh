#!/usr/bin/env bash
#
# native_run.sh —— 打开"请求调度寄存器 0x44"，**不注入任何中断**地裸跑（docs §49）
#
#   bash tools/native_run.sh                 # 60 万步
#   STEPS=2000000 bash tools/native_run.sh
#   NO_DISP=1 bash tools/native_run.sh       # 对照：不建 0x44 设备
#
# 输出：唯一 PC / 跑到几条任务 / 派发次数 / 队列自旋次数（用 trace_metrics.py）。
#
# 背景（一句话）：内核换任务时是往直接页 0x44 写 1（普通内存写，不是 int），
# 固件从不读它 —— 这是硬件寄存器。我们一直没建它，于是"派发"只能靠外部注入
# 中断来戳；建上之后任务才第一次**自己**换起来（53 次派发、17/28 条任务上场）。
#
set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"

QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
MACH="${MACH:-d300-b}"
BIOS="${BIOS:-$HOME/d300work/B3000111.bin}"
STEPS="${STEPS:-600000}"
OUT="${OUT:-$HOME/d300work/native}"
LOG="${LOG:-$OUT.log}"

[ -x "$QEMU" ] || { echo "找不到 $QEMU" >&2; exit 2; }
[ -f "$BIOS" ] || { echo "找不到固件 $BIOS" >&2; exit 2; }
rm -f "$OUT.tr" "$LOG"

DISP_ENV="D300_DISPATCH=1"
[ "${NO_DISP:-0}" = "1" ] && DISP_ENV="D300_DISPATCH="

# shellcheck disable=SC2086
env $DISP_ENV "$QEMU" -M "$MACH" -bios "$BIOS" \
    -global "fr-cpu.dump-at-step=$STEPS" \
    -global "fr-cpu.dump-file=$OUT.json" \
    -global "fr-cpu.trace-insn=$STEPS" \
    -global "fr-cpu.trace-file=$OUT.tr" \
    -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1

[ -s "$OUT.tr" ] || { echo "没生成轨迹，看 $LOG" >&2; exit 1; }

echo "== 调度设备 $( [ -n "$DISP_ENV" ] && echo 开 || echo 关 ) =="
printf '  调度请求 %s 次；受理中断 %s 次\n' \
    "$(grep -c '设备请求' "$LOG")" "$(grep -c '受理中断' "$LOG")"
python3 "$HERE/trace_metrics.py" "$OUT.tr"
