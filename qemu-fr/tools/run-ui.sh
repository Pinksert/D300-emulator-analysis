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
#   bash tools/run-ui.sh --op           # 真固件屏 + 运行时操作通道（隐含 --vram）：
#                                        # 启动 QEMU 时带 fr-cpu.live-cmd-file，并清空
#                                        # tools/op_live_cmd.txt；d300_view.py --op 把
#                                        # 按键按 tools/op_keymap.json 的命令写进该文件
#                                        # （keymap 默认骨架为空，不注入任何 RAM 写）
#   bash tools/run-ui.sh --op --live-cmd /tmp/op.txt --keymap tools/op_keymap.json
#                                        # 自定义 live-cmd 文件与按键映射表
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
OP=0
LIVE_CMD=""
LIVE_CMD_SET=0
KEYMAP=""
KEYMAP_SET=0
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
        --op)       OP=1; VRAM=1; shift ;;
        --live-cmd) LIVE_CMD="$2"; LIVE_CMD_SET=1; shift 2 ;;
        --keymap|--keys-file) KEYMAP="$2"; KEYMAP_SET=1; shift 2 ;;
        --ctx)      CTX="$2"; CTX_SET=1; shift 2 ;;
        --a)        MACH=d300-a; FWNAME=A3000111.bin; shift ;;
        -h|--help)  sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)          echo "未知参数：$1" >&2; exit 2 ;;
    esac
done

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }

if [ "$CTX_SET" -eq 1 ] && [ "$VRAM" -ne 1 ]; then
    echo "--ctx 只能与 --vram 一起使用" >&2; exit 2
fi
if [ "$LIVE_CMD_SET" -eq 1 ] || [ "$KEYMAP_SET" -eq 1 ]; then
    if [ "$OP" -ne 1 ]; then
        echo "--live-cmd/--keymap 只能与 --op 一起使用" >&2; exit 2
    fi
fi
LIVE_CMD="${LIVE_CMD:-$HERE/op_live_cmd.txt}"
KEYMAP="${KEYMAP:-$HERE/op_keymap.json}"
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
    # --op：屏幕 step 结束后回到 0x1FB206 自身（重入画新屏）而不是空闲点；
    # 这样 live-cmd 注入一个事件切屏后，固件会立刻绘制新上下文。
    CALL_RET=0x407DC
    [ "$OP" -eq 1 ] && CALL_RET=0x1FB206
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
      -global "fr-cpu.call-ret=$CALL_RET" -global fr-cpu.call-max=1
      -global fr-cpu.call-frame=0 -global fr-cpu.call-sp=0x9F7F0000
      -global fr-cpu.call-noint=1
    )
fi

if [ "$OP" -eq 1 ]; then
    # 运行时操作通道：QEMU 在 0x407DC 命中点和每 4096 条指令处节流读 live-cmd 文件
    # （文件上限 16KB、内容变化才执行、只写可写 RAM）。启动前清空，避免旧命令被重放。
    mkdir -p "$(dirname "$LIVE_CMD")" || {
        echo "无法创建 live-cmd 目录：$LIVE_CMD" >&2; exit 2
    }
    : > "$LIVE_CMD" || {
        echo "无法初始化 live-cmd 文件：$LIVE_CMD" >&2; exit 2
    }
    # live-cmd 命中共享出队函数 0x138CA0 入口（所有事件等待包装器都经此调用，写完
    # DEA0/DEA4 后本次出队立即读到，避免采样落到 0x138CE0 出队返回延迟槽等竞态点）；
    # 并用 live-cmd-rp-lo/hi 按 RP(dr1) 限定只在 UI 等待包装器 0x138D4C..0x139130
    # 的调用点应用，避免其它任务抢先命中 0x138CA0 把事件拿走（实测约 1/8 偶发吞事件）。
    extra+=(
      -global "fr-cpu.live-cmd-file=$LIVE_CMD"
      -global "fr-cpu.live-cmd-pc=0x138CA0"
      -global "fr-cpu.live-cmd-rp-lo=0x138D4C"
      -global "fr-cpu.live-cmd-rp-hi=0x139130"
      -global "fr-cpu.live-cmd-every=0"
      -global "fr-cpu.live-cmd-poll-ms=20"
    )
    echo "操作通道：live-cmd=$LIVE_CMD（已清空；keymap=$KEYMAP）"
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
    if [ "$OP" -eq 1 ]; then
        echo "  可操作控制台：python qemu-fr/tools/d300_view.py --op --port $((5900 + VNCN))"
        echo "    浏览器打开 http://127.0.0.1:8765/（点击虚拟相机按键；键盘 M=MENU / 方向键 / Enter=OK / Esc=返回）"
        echo "    （keymap 默认 qemu-fr/tools/op_keymap.json；如自定义了 --live-cmd/--keymap，viewer 传同样参数）"
    else
        echo "  看画面：  python qemu-fr/tools/d300_view.py --port $((5900 + VNCN))"
        echo "    （浏览器控制台；点击虚拟按键走 VNC 键盘转发）"
    fi
    echo "  只抓一张：python qemu-fr/tools/d300_view.py --port $((5900 + VNCN)) --grab shot.png"
    echo
    exec "$QEMU" -M "$MACH" -bios "$fw" -display none -vnc ":$VNCN" \
        -monitor none -serial none "${extra[@]}"
fi
