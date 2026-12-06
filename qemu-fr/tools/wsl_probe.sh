#!/bin/bash
# WSL 环境探针：只用绝对路径与系统 PATH，避免 Windows 继承的 PATH 干扰。
# 用法（从 Windows 侧）：wsl -- bash /mnt/d/.../tools/wsl_probe.sh
set -u
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

echo "== os =="
. /etc/os-release
echo "$PRETTY_NAME  kernel=$(uname -r)"

echo
echo "== toolchain (system PATH) =="
for t in gcc g++ make ninja python3 pkg-config git bison flex; do
    p=$(command -v "$t" 2>/dev/null || true)
    if [ -n "$p" ]; then
        v=$("$t" --version 2>/dev/null | head -1)
        printf '  %-11s %-22s %s\n' "$t" "$p" "$v"
    else
        printf '  %-11s MISSING\n' "$t"
    fi
done

echo
echo "== devel libs (system pkg-config) =="
for m in glib-2.0 gthread-2.0 pixman-1; do
    if /usr/bin/pkg-config --exists "$m" 2>/dev/null; then
        printf '  %-12s %s\n' "$m" "$(/usr/bin/pkg-config --modversion "$m")"
    else
        printf '  %-12s MISSING\n' "$m"
    fi
done

echo
echo "== dpkg status =="
for p in build-essential libglib2.0-dev libpixman-1-dev ninja-build pkg-config; do
    s=$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null || echo "not-installed")
    printf '  %-20s %s\n' "$p" "$s"
done

echo
echo "== qemu source =="
if [ -d "$HOME/qemu" ]; then
    echo "  ~/qemu exists: $HOME/qemu"
    ( cd "$HOME/qemu" && git describe --tags 2>/dev/null || echo "  (no tag)" )
else
    echo "  ~/qemu MISSING"
fi

echo
echo "== disk / cpu =="
df -h "$HOME" | tail -1
nproc

echo
echo "== network to github =="
if timeout 15 git ls-remote --heads https://github.com/qemu/qemu.git v8.2.0 >/dev/null 2>&1; then
    echo "  git ls-remote github.com: OK"
else
    echo "  git ls-remote github.com: FAILED"
fi
