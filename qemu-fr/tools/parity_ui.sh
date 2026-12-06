#!/usr/bin/env bash
#
# 屏显验收：跑 qemu-system-fr -M d300-b，把 d300-ui 重建出的画面导成
# PPM + .txt，再交给 parity_ui.py 与 Oracle（frbox.bdisp）逐条比对。
#
#   bash tools/parity_ui.sh                       # 默认跑全部 6 个菜单
#   MENU="PLAYBACK MENU" bash tools/parity_ui.sh  # 只跑一个
#   STEPS=191519 bash tools/parity_ui.sh          # 顺便跑满整段再导出
#
# 六个菜单 = 实机六个选项卡，也是固件文案池里的六段（PLAYBACK / SHOOTING /
# CUSTOM SETTING / SETUP / RETOUCH / MY MENU），每段都要求
# 「描述符统计 3 项 + 词条逐条」为 0 差异。
#
# 说明：屏幕内容全部来自固件 ROM（描述符表 0x1BC020、文案池 0x3A7FC0），
# 是静态数据，所以导出发生在设备 realize 时（固件装载之后），
# 不依赖跑到某个 PC。STEPS 只用于顺便验证整段语义仍然一致。
#
# 退出码：0 = 全部菜单文本一致；1 = 有差异；2 = 环境问题。

set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
BUILD="${BUILD:-$QEMU_SRC/build-fr}"
QEMU="$BUILD/qemu-system-fr"
TIMEOUT="${TIMEOUT:-20}"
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

MENUS=("PLAYBACK MENU" "SHOOTING MENU" "CUSTOM SETTING MENU" \
       "SETUP MENU" "RETOUCH MENU" "MY MENU")
if [ -n "${MENU:-}" ]; then
    MENUS=("$MENU")
fi

mkdir -p "$ACTUAL"
fail=0
total=0
pass=0

for idx in "${!MENUS[@]}"; do
    menu="${MENUS[$idx]}"
    out="$ACTUAL/ui-m$idx.ppm"
    rm -f "$out" "$out.txt"

    extra=()
    if [ -n "$STEPS" ]; then
        extra+=(-global "fr-cpu.dump-at-step=$STEPS"
                -global "fr-cpu.dump-file=$ACTUAL/ui-m$idx.steps.json")
    fi

    echo
    echo "== 菜单 $((idx + 1))/${#MENUS[@]}：$menu =="
    timeout "$TIMEOUT" "$QEMU" -M d300-b -bios "$FW" \
        -global "d300-ui.dump-file=$out" \
        -global "d300-ui.menu=$menu" \
        "${extra[@]}" \
        -display none -serial none -monitor none >/dev/null 2>&1
    rc=$?
    # 124 = 跑到超时（固件进 idle 自旋），正常；导出在 realize 时已完成
    echo "  qemu rc = $rc（124 = 超时，正常）"

    total=$((total + 1))
    if [ ! -s "$out" ] || [ ! -s "$out.txt" ]; then
        echo "  [FAIL] 没有导出 PPM/.txt"
        fail=$((fail + 1))
        continue
    fi

    if python3 "$HERE/parity_ui.py" --menu "$menu" --quiet "$out.txt"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
    fi
done

echo
if [ "$fail" -eq 0 ]; then
    echo "屏显验收通过：$pass/$total 个菜单的文本与 Oracle 完全一致。"
    exit 0
fi
echo "屏显验收失败：$fail/$total 个菜单有差异。"
exit 1
