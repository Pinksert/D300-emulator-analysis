#!/usr/bin/env bash
#
# 起模拟器并让画面"能看见"。
#
#   bash tools/run-ui.sh                 # d300-b，VNC 监听 :1（5901）
#   bash tools/run-ui.sh --n 2           # 换 VNC 显示号 → 5902
#   bash tools/run-ui.sh --gtk           # 有 gtk 后端时直接开窗口
#   bash tools/run-ui.sh --menu "SETUP MENU" --sel 3
#
# 背景：这版 QEMU 只编了 `-display none` / `dbus`，**没有 gtk/sdl**
# （`-display help` 可见）。但 `CONFIG_VNC=y` 是有的 —— VNC 不是 `-display`
# 的后端，而是独立的 `-vnc` 选项，所以 help 里看不到它。
#
# 因此默认走 VNC：WSL2 会把 localhost:590x 转发到 Windows，
# 再用 tools/d300_view.py（自带极简 RFB 客户端）看画面。
#
# 如果哪天装了 libgtk-3-dev 并重新 configure，脚本会自动优先用 gtk。

set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
BUILD="${BUILD:-$QEMU_SRC/build-fr}"
QEMU="$BUILD/qemu-system-fr"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$SRC/.." && pwd)"
FW_DIRS=("$ROOT/data" "$ROOT/D300-emulator-analysis/data" "$SRC/data")

MACH=d300-b
FWNAME=B3000111.bin
VNCN=1
MENU=""
SEL=""
POPUP=""
FORCE_GTK=0

while [ $# -gt 0 ]; do
    case "$1" in
        --n)        VNCN="$2"; shift 2 ;;
        --menu)     MENU="$2"; shift 2 ;;
        --sel)      SEL="$2"; shift 2 ;;
        --popup)    POPUP=true; shift ;;
        --gtk)      FORCE_GTK=1; shift ;;
        --a)        MACH=d300-a; FWNAME=A3000111.bin; shift ;;
        -h|--help)  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)          echo "未知参数：$1" >&2; exit 2 ;;
    esac
done

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }

fw=""
for d in "${FW_DIRS[@]}"; do
    if [ -f "$d/$FWNAME" ]; then fw="$d/$FWNAME"; break; fi
done
[ -n "$fw" ] || { echo "找不到固件 $FWNAME"; exit 2; }

extra=()
[ -n "$MENU" ]  && extra+=(-global "d300-ui.menu=$MENU")
[ -n "$SEL" ]   && extra+=(-global "d300-ui.sel=$SEL")
[ -n "$POPUP" ] && extra+=(-global "d300-ui.popup=$POPUP")

DISPLAYS="$("$QEMU" -display help 2>&1 || true)"
have() { printf '%s' "$DISPLAYS" | grep -qx "$1"; }

if [ "$FORCE_GTK" -eq 1 ] || have gtk; then
    echo "用 GTK 窗口直接显示（$MACH）"
    exec "$QEMU" -M "$MACH" -bios "$fw" -display gtk -monitor none -serial none "${extra[@]}"
elif have sdl; then
    echo "用 SDL 窗口直接显示（$MACH）"
    exec "$QEMU" -M "$MACH" -bios "$fw" -display sdl -monitor none -serial none "${extra[@]}"
else
    echo "这版 QEMU 没有 gtk/sdl，改用 VNC（$MACH）"
    echo "  VNC 地址：localhost:$((5900 + VNCN))（WSL2 会转发到 Windows）"
    echo "  看画面：  python qemu-fr/tools/d300_view.py --port $((5900 + VNCN))"
    echo "  只抓一张：python qemu-fr/tools/d300_view.py --port $((5900 + VNCN)) --grab shot.png"
    echo
    exec "$QEMU" -M "$MACH" -bios "$fw" -display none -vnc ":$VNCN" \
        -monitor none -serial none "${extra[@]}"
fi
