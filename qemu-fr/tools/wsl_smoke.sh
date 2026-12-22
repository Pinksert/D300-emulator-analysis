#!/usr/bin/env bash
#
# 烟雾测试：用编好的 qemu-system-fr 跑 A 段，确认「取指 → 长度表 → 48 位
# 解码窗口 → trans 派发」四段链路是通的。
#
#   bash tools/wsl_smoke.sh                 # 默认 ~/qemu/build-fr
#   QEMU_SRC=/opt/qemu bash tools/wsl_smoke.sh
#   TIMEOUT=20 bash tools/wsl_smoke.sh      # 改等待秒数
#
# 阶段 1 的预期：CPU 停在 0x000FC000 的第一条 48 位 ldi:32，日志出现
#   FR: ldi:32（48 位）尚未实现 @0x000fc000
# 阶段 2 之后这条会消失，脚本改为提示「未再出现未实现指令」。

set -uo pipefail

# 同 wsl_build.sh：清掉从 Windows 继承的 PATH，避免 /mnt/* 下的 shim 抢先
if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
BUILD="${BUILD:-$QEMU_SRC/build-fr}"
QEMU="$BUILD/qemu-system-fr"
TIMEOUT="${TIMEOUT:-10}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"

say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 1; }

FW=""
for c in "$SRC/../data/A3000111.bin" \
         "$SRC/../D300-emulator-analysis/data/A3000111.bin" \
         "$SRC/data/A3000111.bin"; do
    [ -f "$c" ] && { FW="$c"; break; }
done
[ -n "$FW" ] || { echo "找不到 A3000111.bin（试过 data/ 三个位置）"; exit 1; }

LOG="$(mktemp -t fr-smoke.XXXXXX.log)"
say "运行 -M d300-a"
echo "qemu = $QEMU"
echo "firm  = $FW"
echo "log   = $LOG"

# 必须带 guest_errors：未实现指令走的是 qemu_log_mask(LOG_GUEST_ERROR)，
# 只开 unimp 是看不到 "尚未实现" 的（固件装载那条才是 LOG_UNIMP）。
timeout "$TIMEOUT" "$QEMU" \
    -M d300-a -bios "$FW" \
    -display none -serial none -monitor none \
    -d unimp,guest_errors -D "$LOG"
rc=$?
# 124 = 被 timeout 杀掉，说明 CPU 停住了（阶段 1 的正常结局）
echo "退出码 $rc（124 = 超时杀掉，正常）"

say "日志摘录"
if [ -s "$LOG" ]; then
    grep -n "FR:\|D300:" "$LOG" | head -10 || tail -5 "$LOG"
else
    echo "(日志为空)"
fi

say "判定"
if grep -q "尚未实现 @0x000fc000" "$LOG"; then
    echo "PASS：48 位窗口取指与 trans 派发已通，第一条正是 ldi:32 @0x000fc000"
    exit 0
elif grep -q "尚未实现" "$LOG"; then
    echo "FAIL：链路通，但停在了非预期未实现指令（预期 @0x000fc000）"
    grep -n "尚未实现" "$LOG" | head -5
    exit 1
else
    echo "UNKNOWN：没有出现未实现提示。阶段 2 之后这属于预期，"
    echo "         阶段 1 请先确认 D300: 固件 ... 已装载 出现在日志里，"
    echo "         且 -d 带了 guest_errors（否则 FR: 尚未实现 不会被打印）"
    grep -n "D300:" "$LOG" | head -5
    exit 1
fi
