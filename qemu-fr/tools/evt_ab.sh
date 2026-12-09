#!/usr/bin/env bash
#
# evt_ab.sh —— 事件通道设备 0x60 的 A/B（docs §51）
#
#   bash tools/evt_ab.sh                 # 默认 80 万步、tick/evt 各 20000
#   STEPS=400000 EVT=10000 bash tools/evt_ab.sh
#
# 对比两种"事件位"语义：
#   oneshot  老语义：应答（写 0x62）后事件位清除、不重装
#            —— §48.4 记的现象：客户机一写 0x02 就把 bit5 抹掉，之后 0x1B
#               全走"没有事件"那条死路
#   rearm    新语义：事件位 latch 归设备所有（客户机写不进来），应答后立刻重装
#            = 真设备"持续采样、事件位 latch 到被应答为止"
#
# 判据：
#   受理1B    ISR 真被调起来几次
#   看到事件  ISR 读 0x60 时 `& 0xE0` 非 0 几次（= 走 set_flg 那条路）
#   set_flg   轨迹里 0x41A48 的执行次数
#   挂队/自旋 队列是否还被撑爆（§43 那条死锁）
#
set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
MACH="${MACH:-d300-b}"
BIOS="${BIOS:-$HOME/d300work/B3000111.bin}"
STEPS="${STEPS:-800000}"
EVT="${EVT:-20000}"
TICK="${TICK:-20000}"
EVT_AFTER="${EVT_AFTER:-220000}"
TICK_AFTER="${TICK_AFTER:-200000}"
OUTDIR="${OUTDIR:-$HOME/d300work/evtab}"

[ -x "$QEMU" ] || { echo "找不到 $QEMU" >&2; exit 2; }
[ -f "$BIOS" ] || { echo "找不到固件 $BIOS" >&2; exit 2; }
mkdir -p "$OUTDIR"

echo "steps=$STEPS  tick=$TICK  evt=$EVT（tick-after=$TICK_AFTER evt-after=$EVT_AFTER）"
printf '%-8s %7s %8s %6s %6s %6s %8s %8s %8s\n' \
    配置 唯一PC 任务 派发 挂队 自旋 set_flg ISR入口 set_flg路径

for tag in oneshot rearm; do
    EXTRA=""
    [ "$tag" = oneshot ] && EXTRA="D300_EVT_ONESHOT=1"
    LOG="$OUTDIR/$tag.log"
    TR="$OUTDIR/$tag.tr"
    rm -f "$LOG" "$TR"

    # shellcheck disable=SC2086
    env D300_DISPATCH=1 D300_EVT=1 $EXTRA "$QEMU" -M "$MACH" -bios "$BIOS" \
        -global "fr-cpu.tick-every=$TICK" -global "fr-cpu.tick-after=$TICK_AFTER" \
        -global "fr-cpu.evt-every=$EVT"  -global "fr-cpu.evt-after=$EVT_AFTER" \
        -global "fr-cpu.dump-at-step=$STEPS" \
        -global "fr-cpu.dump-file=$OUTDIR/$tag.json" \
        -global "fr-cpu.trace-insn=$STEPS" \
        -global "fr-cpu.trace-file=$TR" \
        -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1

    [ -s "$TR" ] || { echo "$tag: 没生成轨迹（看 $LOG）" >&2; continue; }

    stat="$(python3 "$HERE/trace_metrics.py" "$TR" 2>/dev/null)"
    upc="$(printf '%s\n' "$stat" | grep -o '唯一 PC [0-9]*' | awk '{print $3}')"
    tasks="$(printf '%s\n' "$stat" | grep -o '任务 [0-9]* / [0-9]*' | awk '{print $2"/"$4}')"

    counts="$(python3 - "$TR" <<'PY'
import sys, collections
c = collections.Counter()
for ln in open(sys.argv[1]):
    p = ln.split()
    if len(p) >= 2:
        c[int(p[1], 16)] += 1
# 派发 / 挂队 / 自旋 / set_flg / ISR 入口 / ISR 走到 int #0x40
print(c[0x40E18], c[0x40CBE], c[0x40CD2], c[0x41A48], c[0x12FDB4], c[0x12FDE8])
PY
)"
    # shellcheck disable=SC2086
    set -- $counts
    printf '%-8s %7s %8s %6s %6s %6s %8s %8s %8s\n' \
        "$tag" "${upc:--}" "${tasks:--}" "$1" "$2" "$3" "$4" \
        "$5" \
        "$6"
done
