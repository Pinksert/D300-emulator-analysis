#!/usr/bin/env bash
#
# 事件位扫描：把 REALOS 待处理位图 0x68000130 的 16 个位逐一置上，
# 看注入之后固件往哪走。目的不是"猜语义"，而是**用行为把位分类**：
# 有些位对应的 handler 槽是注册过的（走下去还在 ROM 里），有些是空的
# （一按就跳进 RAM 当代码执行）。后者说明那条路上还需要建模别的设备。
#
#   bash tools/evbit_sweep.sh                  # 16 个位全扫
#   STEP=214000 bash tools/evbit_sweep.sh      # 换采样步数
#   ARM=0x407aa bash tools/evbit_sweep.sh      # 先等 REALOS 派发（推荐）
#
# 判据：
#   ROM  = 0x00040000–0x00740000（固件镜像），走在这里算"有 handler"
#   RAM  = 0x68000000 起（内核 RAM），走在这里算"跑飞"
#   其它 = 也算跑飞
#
# 退出码：0 = 扫完（结果本身不代表通过）；2 = 环境问题。
set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
QEMU="${QEMU:-$QEMU_SRC/build-fr/qemu-system-fr}"
MACH="${MACH:-d300-b}"
AT="${AT:-210000}"          # 注入发生在第几条指令之后
STEP="${STEP:-214000}"      # 采样点（必须 > AT）
ARM="${ARM:-0x407aa}"
TIMEOUT="${TIMEOUT:-60}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"

case "$MACH" in
    d300-a) FW_NAME=A3000111.bin ;;
    d300-b) FW_NAME=B3000111.bin ;;
    *) echo "未知机型：$MACH" >&2; exit 2 ;;
esac
for d in "$SRC/../data" "$SRC/../D300-emulator-analysis/data" "$SRC/data"; do
    if [ -f "$d/$FW_NAME" ]; then FW="$d/$FW_NAME"; break; fi
done
[ -n "${FW:-}" ] || { echo "找不到 $FW_NAME" >&2; exit 2; }
[ -x "$QEMU" ] || { echo "找不到 $QEMU" >&2; exit 2; }

OUT="${OUT:-$SRC/tests/actual}"
mkdir -p "$OUT"

printf "%-6s %-10s %-10s %-8s %s\n" "bit" "mask" "pc" "r15" "判断"
for n in $(seq 0 15); do
    mask=$((1 << n))
    mh=$(printf "0x%04x" "$mask")
    snap="$OUT/evbit.$MACH.$n.json"
    rm -f "$snap"
    timeout "$TIMEOUT" "$QEMU" -M "$MACH" -bios "$FW" \
        -global fr-cpu.inject-at-step="$AT" \
        -global "fr-cpu.inject-arm-pc=$ARM" \
        -global "fr-cpu.inject-set-addr=0x68000130" \
        -global "fr-cpu.inject-set-mask=$mh" \
        -global "fr-cpu.dump-at-step=$STEP" \
        -global "fr-cpu.dump-file=$snap" \
        -display none -serial none -monitor none >/dev/null 2>&1
    if [ ! -s "$snap" ]; then
        printf "%-6s %-10s %-10s %-8s %s\n" "$n" "$mh" "-" "-" "没跑到采样点"
        continue
    fi
    python3 - "$snap" "$n" "$mh" <<'PY'
import json, sys
path, n, mh = sys.argv[1], sys.argv[2], sys.argv[3]
d = json.load(open(path))
pc, r15 = d["pc"], d["r"][15]
if 0x40000 <= pc < 0x740000:
    verdict = "ROM 内（handler 已注册）"
elif 0x68000000 <= pc < 0x68010000:
    verdict = "跑飞（跳进内核 RAM）"
else:
    verdict = "跑飞（其它区域）"
print("%-6s %-10s %-10s %-8s %s" % (n, mh, "0x%08x" % pc, "0x%08x" % r15, verdict))
PY
done
