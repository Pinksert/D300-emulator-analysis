#!/usr/bin/env bash
# rebuild.sh —— 在 WSL 内把 qemu-fr/ 装入 ~/qemu 并增量编译 qemu-system-fr。
#
#   bash tools/rebuild.sh          # install_into_qemu.py + ninja
#
# 由 Windows 侧调用时注意：wsl.exe bash -lc '...$VAR...' 会把变量吞掉，
# 所以一律走这个脚本文件。
set -euo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
BUILD="$QEMU_SRC/build-fr"
JOBS="${JOBS:-$(nproc)}"

python3 "$SRC/tools/install_into_qemu.py" "$QEMU_SRC"
if [ ! -f "$BUILD/build.ninja" ]; then
    echo "未找到 $BUILD/build.ninja，先运行 tools/wsl_build.sh" >&2
    exit 2
fi
ninja -C "$BUILD" -j"$JOBS" qemu-system-fr
