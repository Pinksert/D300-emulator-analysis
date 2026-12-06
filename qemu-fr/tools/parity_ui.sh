#!/usr/bin/env bash
#
# 屏显验收：跑 qemu-system-fr -M d300-b，把 d300-ui 重建出的画面导成
# PPM + .txt，再交给 parity_ui.py 与 Oracle（frbox.bdisp）逐条比对。
#
#   bash tools/parity_ui.sh                       # 默认 PLAYBACK MENU
#   MENU="SHOOTING MENU" bash tools/parity_ui.sh
#   STEPS=191519 bash tools/parity_ui.sh          # 跑满整段再导出（默认真实导出点在 realize）
#
# 说明：屏幕内容全部来自固件 ROM（描述符表 0x1BC020、文案池 0x3A7FC0），
# 是静态数据，所以导出发生在设备 realize 时（固件装载之后），
# 不依赖跑到某个 PC。STEPS 只用于顺便验证整段语义仍然一致。
#
# 退出码：0 = 文本一致；1 = 不一致；2 = 环境问题。

set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
BUILD="${BUILD:-$QEMU_SRC/build-fr}"
QEMU="$BUILD/qemu-system-fr"
TIMEOUT="${TIMEOUT:-20}"
MENU="${MENU:-PLAYBACK MENU}"
STEPS="${STEPS:-}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
ACTUAL="$SRC/tests/actual"

FW_DIRS=("$SRC/../data" "$SRC/../D300-emulator-analysis/data" "$SRC/data")

find_fw() {
    local f="$1" d
    for d in "${FW_DIRS[@]}"; do
        if [ -f "$d/$f" ]; then
            echo "$d/$f"
            return 0
        fi
    done
    return 1
}

if [ ! -x "$QEMU" ]; then
    echo "找不到 $QEMU；先 bash tools/wsl_build.sh"
    exit 2
fi

FW="$(find_fw B3000111.bin)" || {
    echo "找不到 B3000111.bin（候选：${FW_DIRS[*]}）"
    exit 2
}

mkdir -p "$ACTUAL"
OUT="$ACTUAL/ui-b.ppm"
rm -f "$OUT" "$OUT.txt"

extra=()
if [ -n "$STEPS" ]; then
    extra+=(-global "fr-cpu.dump-at-step=$STEPS"
            -global "fr-cpu.dump-file=$ACTUAL/ui-b.steps.json")
fi

echo "== 机器 d300-b =="
echo "  固件 $FW"
echo "  导出 $OUT"
timeout "$TIMEOUT" "$QEMU" -M d300-b -bios "$FW" \
    -global "d300-ui.dump-file=$OUT" \
    "${extra[@]}" \
    -display none -serial none -monitor none >/dev/null 2>&1
rc=$?
# 124 = 跑到超时（固件进 idle 自旋），这是正常的；导出在 realize 时就已完成
echo "  qemu rc = $rc（124 = 超时，正常）"

if [ ! -s "$OUT" ]; then
    echo "  [FAIL] 没有导出 PPM"
    exit 1
fi
if [ ! -s "$OUT.txt" ]; then
    echo "  [FAIL] 没有导出 .txt"
    exit 1
fi

python3 "$HERE/parity_ui.py" --menu "$MENU" "$OUT.txt"
exit $?
