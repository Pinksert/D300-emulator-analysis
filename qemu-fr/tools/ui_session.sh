#!/usr/bin/env bash
#
# ui_session.sh —— D300 可操作 Web 控制台的 QEMU 会话辅助脚本（供 start-d300.bat 调用）
#
#   bash qemu-fr/tools/ui_session.sh start   N [timeout_s=20]
#       若 VNC 端口 5900+N 已在监听 → 打印 REUSED、退出码 3（复用，不重复启动）
#       否则后台启动 run-ui.sh --op --n N（setsid 脱离终端，日志 /tmp/d300_ui_N.log，
#       PID 写 /tmp/d300_ui_N.pid），等 VNC 端口就绪 → 退出码 0
#       失败（进程提前退出/超时）→ 退出码 1，bat 负责打印 logtail
#   bash qemu-fr/tools/ui_session.sh stop    N      停掉本脚本启动的 QEMU 会话（按 pid 文件）
#   bash qemu-fr/tools/ui_session.sh stop-all       停掉所有 /tmp/d300_ui_*.pid 记录的会话
#   bash qemu-fr/tools/ui_session.sh logtail N [lines=25]
#   bash qemu-fr/tools/ui_session.sh status  N
#
# 约定：PID 文件里的进程在 exec 后 comm 应为 qemu-system-fr（run-ui.sh 最终 exec QEMU），
# 只有 comm 匹配才 kill，避免 PID 复用误杀；QEMU 已在跑但 pid 文件缺失（手工启动）时
# 不碰它（start 会因端口被占用而停在 REUSED 之前？不会：端口监听即 REUSED，见 start）。
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
RUN_UI="$HERE/run-ui.sh"

CMD="${1:-}"
N="${2:-1}"
case "$N" in
    ''|*[!0-9]*) echo "ui_session: invalid display number: $N" >&2; exit 2 ;;
esac
if [ "$N" -lt 1 ] || [ "$N" -gt 99 ]; then
    echo "ui_session: display number out of range (1..99): $N" >&2
    exit 2
fi

VNC_PORT=$((5900 + N))
PIDF="/tmp/d300_ui_${N}.pid"
LOGF="/tmp/d300_ui_${N}.log"

port_open() {
    ss -ltn 2>/dev/null | grep -q ":${VNC_PORT} "
}

read_pid() {
    cat "$PIDF" 2>/dev/null || true
}

pid_is_qemu() {
    local p="${1:-}" c
    [ -n "$p" ] || return 1
    c="$(ps -p "$p" -o comm= 2>/dev/null | tr -d '[:space:]')"
    [ "$c" = "qemu-system-fr" ]
}

stop_n() {
    local p i
    p="$(read_pid)"
    if pid_is_qemu "$p"; then
        kill "$p" 2>/dev/null || true
        for i in $(seq 1 30); do
            kill -0 "$p" 2>/dev/null || break
            sleep 0.1
        done
        if pid_is_qemu "$p"; then
            kill -9 "$p" 2>/dev/null || true
        fi
    fi
    rm -f "$PIDF"
}

stop_all() {
    local f p killed=0
    for f in /tmp/d300_ui_*.pid; do
        [ -e "$f" ] || continue
        p="$(cat "$f" 2>/dev/null || true)"
        if pid_is_qemu "$p"; then
            kill "$p" 2>/dev/null || true
            killed=$((killed + 1))
        fi
        rm -f "$f"
    done
    echo "STOPPED: ${killed} session(s)"
}

logtail() {
    local lines="${1:-25}"
    if [ -f "$LOGF" ]; then
        tail -n "$lines" "$LOGF"
    else
        echo "(no log: $LOGF)"
    fi
}

start_n() {
    local timeout="${1:-20}" loops i p
    if port_open; then
        echo "REUSED: VNC port ${VNC_PORT} already listening (display :${N})"
        return 3
    fi
    stop_n >/dev/null 2>&1 || true
    rm -f "$PIDF" "$LOGF"
    # setsid 脱离 wsl.exe 的终端/会话；内层 bash 先写 PID 再 exec run-ui.sh，
    # run-ui.sh 最后 exec qemu-system-fr → PID 始终不变，写进 PIDF 的就是 QEMU。
    (
        cd "$ROOT" || exit 1
        exec setsid bash -c 'echo $$ > "$1"; shift; exec bash "$@"' _ \
            "$PIDF" "$RUN_UI" --op --n "$N" > "$LOGF" 2>&1 < /dev/null
    ) &
    loops=$(( timeout * 10 ))
    i=0
    while [ "$i" -lt "$loops" ]; do
        if port_open; then
            p="$(read_pid)"
            echo "READY: VNC port ${VNC_PORT} pid=${p:-?} log=${LOGF}"
            return 0
        fi
        p="$(read_pid)"
        if [ -n "$p" ] && ! kill -0 "$p" 2>/dev/null; then
            echo "FAILED: pid ${p} exited before VNC port ${VNC_PORT} opened" >&2
            return 1
        fi
        sleep 0.1
        i=$(( i + 1 ))
    done
    echo "TIMEOUT: VNC port ${VNC_PORT} not listening after ${timeout}s" >&2
    return 1
}

case "$CMD" in
    start)
        start_n "${3:-20}"
        exit $?
        ;;
    stop)
        stop_n
        echo "STOPPED: display :${N} (port ${VNC_PORT})"
        exit 0
        ;;
    stop-all)
        stop_all
        exit 0
        ;;
    logtail)
        logtail "${3:-25}"
        exit 0
        ;;
    status)
        p="$(read_pid)"
        if port_open; then
            echo "RUNNING: VNC port ${VNC_PORT} pid=${p:-?} qemu=$(ps -p "${p:-0}" -o comm= 2>/dev/null | tr -d '[:space:]')"
            exit 0
        fi
        echo "NOT_RUNNING: VNC port ${VNC_PORT} pid=${p:-none}"
        exit 1
        ;;
    *)
        echo "usage: ui_session.sh <start N [timeout]|stop N|stop-all|logtail N [lines]|status N>" >&2
        exit 2
        ;;
esac
