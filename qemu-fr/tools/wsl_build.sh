#!/usr/bin/env bash
#
# 在 WSL 里把 fr-softmmu 装进 QEMU 并编译出 qemu-system-fr。
#
#   bash tools/wsl_build.sh                 # 默认 ~/qemu + v8.2.0，保持 -Werror
#   bash tools/wsl_build.sh --clone         # ~/qemu 不存在就浅克隆 v8.2.0
#   bash tools/wsl_build.sh --no-werror     # 编译期降级（仅排错用）
#   QEMU_SRC=/opt/qemu bash tools/wsl_build.sh
#
# 需要：build-essential ninja-build pkg-config python3
#       libglib2.0-dev libpixman-1-dev
# 依赖缺失时只打印 apt 命令，不自动 sudo（避免卡在密码提示）。

set -euo pipefail

# 清掉从 Windows 继承的 PATH。WorkBuddy / PortableGit 的 shim 目录会被带进
# WSL，可能让 pkg-config、git、sh 解析到 /mnt/* 下的 Windows 版本。
if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_VER="${QEMU_VER:-v8.2.0}"
QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
JOBS="${JOBS:-$(nproc)}"
DO_CLONE=0
WERROR=1

while [ $# -gt 0 ]; do
    case "$1" in
        --clone)    DO_CLONE=1; shift ;;
        --no-werror) WERROR=0; shift ;;
        -j)         JOBS="$2"; shift 2 ;;
        -h|--help)  sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)          echo "未知参数：$1" >&2; exit 2 ;;
    esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"          # qemu-fr/（或 qemu-fr-phase1/）
BUILD="$QEMU_SRC/build-fr"

say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

say "环境检查"
for t in gcc ninja python3 pkg-config git; do
    command -v "$t" >/dev/null || { echo "缺 $t"; exit 1; }
done
if ! pkg-config --exists glib-2.0 pixman-1 2>/dev/null; then
    cat <<'EOF'
缺 glib/pixman 开发包，先执行：
  sudo apt update
  sudo apt install -y build-essential ninja-build pkg-config git \
                      libglib2.0-dev libpixman-1-dev python3-venv
EOF
    exit 1
fi
echo "gcc      $(gcc -dumpfullversion)"
echo "ninja    $(ninja --version)"
echo "python3  $(python3 -V 2>&1 | awk '{print $2}')"
echo "nproc    $JOBS"

say "QEMU 源码树：$QEMU_SRC"
if [ ! -f "$QEMU_SRC/scripts/decodetree.py" ]; then
    if [ "$DO_CLONE" = 1 ]; then
        git clone --depth 1 -b "$QEMU_VER" \
            https://github.com/qemu/qemu.git "$QEMU_SRC"
    else
        echo "找不到 $QEMU_SRC/scripts/decodetree.py"
        echo "先克隆，或加 --clone 让本脚本代劳："
        echo "  git clone --depth 1 -b $QEMU_VER https://github.com/qemu/qemu.git $QEMU_SRC"
        exit 1
    fi
fi

say "装入 target/fr + hw/fr + configs，并补 QEMU_ARCH_FR"
python3 "$SRC/tools/install_into_qemu.py" "$QEMU_SRC"

say "configure（target-list=fr-softmmu）"
CFG=(--target-list=fr-softmmu --disable-docs)
if [ "$WERROR" = 0 ]; then
    CFG+=(--disable-werror)
    echo "注意：已显式关闭 -Werror，只用于排错，交付前请去掉 --no-werror 重编"
fi
mkdir -p "$BUILD"
( cd "$BUILD" && "$QEMU_SRC/configure" "${CFG[@]}" )

say "ninja -j$JOBS"
ninja -C "$BUILD" -j "$JOBS" qemu-system-fr

say "完成"
ls -l "$BUILD/qemu-system-fr"
echo "下一步：bash $SRC/tools/wsl_smoke.sh"
