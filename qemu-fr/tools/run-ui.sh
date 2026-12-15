#!/usr/bin/env bash
#
# 起模拟器并让画面"能看见"。
#
#   bash tools/run-ui.sh                 # d300-b，VNC 监听 :1（5901）
#   bash tools/run-ui.sh --n 2           # 换 VNC 显示号 → 5902
#   bash tools/run-ui.sh --gtk           # 有 gtk 后端时直接开窗口
#   bash tools/run-ui.sh --menu "SETUP MENU" --sel 3
#   bash tools/run-ui.sh --vram          # d300-ui 镜像模式：显示**固件自己画的帧缓冲**
#                                        # （0x9F3E2B20，值→灰），用 call-on-pc 从空闲点
#                                        # 调 0x1FB206 约 12M 步后出现完整屏幕（-- 未登録 [OK]）
#                                        # 并停留在屏内事件循环，窗口里能一直看
#   bash tools/run-ui.sh --vram --ctx 0x9F5B6ED0
#                                        # 仅与 --vram 一起用：指定屏幕上下文 C
#                                        # （默认 0x9F5BDD30，poke 进 u32[0x9F5A3118]）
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
VRAM=0
CTX="0x9F5BDD30"
CTX_SET=0

while [ $# -gt 0 ]; do
    case "$1" in
        --n)        VNCN="$2"; shift 2 ;;
        --menu)     MENU="$2"; shift 2 ;;
        --sel)      SEL="$2"; shift 2 ;;
        --popup)    POPUP=true; shift ;;
        --gtk)      FORCE_GTK=1; shift ;;
        --vram)     VRAM=1; shift ;;
        --ctx)      CTX="$2"; CTX_SET=1; shift 2 ;;
        --a)        MACH=d300-a; FWNAME=A3000111.bin; shift ;;
        -h|--help)  sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)          echo "未知参数：$1" >&2; exit 2 ;;
    esac
done

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }

if [ "$CTX_SET" -eq 1 ] && [ "$VRAM" -ne 1 ]; then
    echo "--ctx 只能与 --vram 一起使用" >&2; exit 2
fi
case "$CTX" in
    0x[0-9A-Fa-f]*|0X[0-9A-Fa-f]*)
        case "${CTX#0[xX]}" in *[!0-9A-Fa-f]*|"") echo "无效的 --ctx 十六进制值：$CTX" >&2; exit 2 ;; esac
        [ "${#CTX}" -le 10 ] || { echo "--ctx 超出 32 位：$CTX" >&2; exit 2; } ;;
    *) echo "无效的 --ctx 十六进制值：$CTX" >&2; exit 2 ;;
esac

fw=""
for d in "${FW_DIRS[@]}"; do
    if [ -f "$d/$FWNAME" ]; then fw="$d/$FWNAME"; break; fi
done
[ -n "$fw" ] || { echo "找不到固件 $FWNAME"; exit 2; }

extra=()
[ -n "$MENU" ]  && extra+=(-global "d300-ui.menu=$MENU")
[ -n "$SEL" ]   && extra+=(-global "d300-ui.sel=$SEL")
[ -n "$POPUP" ] && extra+=(-global "d300-ui.popup=$POPUP")

if [ "$VRAM" -eq 1 ]; then
    # 与 tools/probe_call_ui_fb.sh 同一套配置：设备开齐 + 空闲点伪调屏幕 11 真入口
    export D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
        D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
        D300_LCD=1 D300_LCD_LOG=1 D300_UI_VRAM=1
    CTXHEX=$(printf '%08X' $((CTX)))
    CTXHI="${CTXHEX:0:4}"; CTXLO="${CTXHEX:4:4}"
    extra+=(
      -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000
      -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000
      -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F
      -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000
      -global fr-cpu.evtat-on-pc=0x407DC
      -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000"
      -global fr-cpu.poke-on-pc=0x407DC
      -global "fr-cpu.poke-set=9F5A3118:$CTXHI,9F5A311A:$CTXLO"
      -global fr-cpu.poke-max=1
      -global fr-cpu.call-on-pc=0x407DC -global fr-cpu.call-target=0x1FB206
      -global fr-cpu.call-ret=0x407DC -global fr-cpu.call-max=1
      -global fr-cpu.call-frame=0 -global fr-cpu.call-sp=0x9F7F0000
      -global fr-cpu.call-noint=1
    )
fi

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
