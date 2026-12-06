#!/usr/bin/env bash
#
# 把仓库收口成「QEMU 唯一运行时」的布局，并提交/推送。
#
#   bash scripts/repo-layout-qemu.sh              # 检查 + 提交（不推送）
#   bash scripts/repo-layout-qemu.sh --push       # 检查 + 提交 + 推送
#   bash scripts/repo-layout-qemu.sh --check      # 只检查，不提交
#
# 做四件事：
#   1. 校验 qemu-fr/ 的核心文件与 tests/golden/ 的黄金快照都在位
#   2. 跑静态自检（check_phase1.py），不过就停
#   3. 确认 emu/ 仍带「只读 Oracle」标注（emu/README.md + NOTICE.md）
#   4. git add/commit，可选直连推送（本机代理对 GitHub POST 会 502）
#
# 不删除任何文件：emu/、data/ 原样保留。

set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO" || exit 1

PUSH=0
CHECK_ONLY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --push)  PUSH=1; shift ;;
        --check) CHECK_ONLY=1; shift ;;
        -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "未知参数：$1" >&2; exit 2 ;;
    esac
done

say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
fail=0

say "1. qemu-fr/ 核心文件"
need=(
    qemu-fr/target/fr/cpu.h
    qemu-fr/target/fr/cpu.c
    qemu-fr/target/fr/cpu-qom.h
    qemu-fr/target/fr/cpu-param.h
    qemu-fr/target/fr/translate.c
    qemu-fr/target/fr/helper.c
    qemu-fr/target/fr/helper.h
    qemu-fr/target/fr/fr_ops.h
    qemu-fr/target/fr/insns-impl.c
    qemu-fr/target/fr/implemented.txt
    qemu-fr/target/fr/insns16.decode
    qemu-fr/target/fr/insns32.decode
    qemu-fr/target/fr/insns48.decode
    qemu-fr/target/fr/Kconfig
    qemu-fr/hw/fr/nikon_d300.c
    qemu-fr/hw/fr/meson.build
    qemu-fr/hw/fr/Kconfig
    qemu-fr/configs/targets/fr-softmmu.mak
    qemu-fr/configs/devices/fr-softmmu/default.mak
    qemu-fr/tools/gen_decodetree.py
    qemu-fr/tools/install_into_qemu.py
    qemu-fr/tools/check_phase1.py
    qemu-fr/tools/wsl_build.sh
    qemu-fr/tools/wsl_smoke.sh
    qemu-fr/tools/parity_baseline.py
    qemu-fr/tools/parity_diff.py
    qemu-fr/tests/golden/d300-a.000fe50c.json
    qemu-fr/tests/golden/d300-b.000407d8.json
    README.md
)
for f in "${need[@]}"; do
    if [ -e "$f" ]; then
        printf '  OK   %s\n' "$f"
    else
        printf '  MISS %s\n' "$f"
        fail=1
    fi
done

say "2. Oracle 标注"
for f in emu/README.md emu/NOTICE.md emu/fr_emu.py emu/fr30.cpu; do
    if [ -e "$f" ]; then
        printf '  OK   %s\n' "$f"
    else
        printf '  MISS %s\n' "$f"
        fail=1
    fi
done
if grep -q "只读 Oracle" emu/README.md 2>/dev/null; then
    echo "  OK   emu/README.md 已声明只读 Oracle"
else
    echo "  WARN emu/README.md 缺少「只读 Oracle」声明"
    fail=1
fi

say "3. 静态自检"
if command -v python3 >/dev/null 2>&1; then
    chk=$(python3 qemu-fr/tools/check_phase1.py 2>&1)
    printf '%s\n' "$chk" | tail -3
    if printf '%s\n' "$chk" | grep -q "\[FAIL\]"; then
        echo "  自检有 FAIL，停止。"
        fail=1
    fi
else
    echo "  SKIP 没有 python3"
fi

if [ "$fail" -ne 0 ]; then
    echo
    echo "布局检查未通过，已停止。"
    exit 1
fi
if [ "$CHECK_ONLY" -eq 1 ]; then
    echo
    echo "检查通过（--check，未提交）。"
    exit 0
fi

say "4. 提交"
git add -A
if git diff --cached --quiet; then
    echo "  没有需要提交的改动。"
else
    git commit -q -m "docs: make qemu-fr the repository core, demote emu to read-only oracle

- root README rewritten around qemu-system-fr (fr-softmmu): project
  positioning, directory boundaries (qemu-fr/ = product, emu/ = oracle,
  tests/golden/ = yardstick), WSL build/smoke commands, three-stage
  roadmap with executable acceptance criteria.
- emu/README.md: explicit 'read-only oracle' notice; keeps fr30.cpu and
  frbox only for gen_decodetree.py and parity_baseline.py.
- scripts/repo-layout-qemu.sh: idempotent layout check (core files,
  golden snapshots, oracle notice, static self-check) + commit/push.
- No files deleted: emu/, data/ stay as-is."
    git --no-pager log --oneline -1
fi

if [ "$PUSH" -eq 1 ]; then
    say "5. 推送（直连，绕开本机 HTTP 代理）"
    if HTTP_PROXY= HTTPS_PROXY= http_proxy= https_proxy= \
        GIT_TERMINAL_PROMPT=0 timeout 120 \
        git -c http.proxy= -c https.proxy= push origin main; then
        echo "  推送成功。"
    else
        echo "  推送失败；网络恢复后重跑：bash scripts/repo-layout-qemu.sh --push"
        exit 1
    fi
fi

echo
echo "完成。"
