#!/usr/bin/env bash
#
# 只读守卫：确认 oracle（emu/frbox）没有被改动过。
#
# 背景见 docs/transition-plan.md：emu/frbox 已降级为 oracle（黄金快照产出方），
# 允许修 bug，不允许加功能。这个脚本把"只读"变成可执行的检查，而不是口头约定。
#
# 做法：记录 emu/ 子树的 git tree hash。第一次运行会生成锁文件（bootstrap），
# 之后每次比较；不等就打印差异摘要并返回 1。
#
#   bash scripts/check-oracle-frozen.sh            # 检查
#   bash scripts/check-oracle-frozen.sh --update   # 明确接受当前状态为新基线
#
# 退出码：0 = 未改动 / 1 = 有改动 / 2 = 环境问题

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
LOCK="$ROOT/docs/oracle.lock"
SUBTREE="emu"

cd "$ROOT" || { echo "进不去 $ROOT"; exit 2; }
git rev-parse --git-dir >/dev/null 2>&1 || { echo "不是 git 仓库"; exit 2; }

cur="$(git rev-parse "HEAD:$SUBTREE" 2>/dev/null)" || {
    echo "取不到 HEAD:$SUBTREE 的 tree hash"
    exit 2
}

if [ "${1:-}" = "--update" ]; then
    {
        echo "# oracle 只读锁：emu/ 子树的 tree hash"
        echo "# 由 scripts/check-oracle-frozen.sh 生成；改基线用 --update"
        echo "$cur  $SUBTREE"
    } > "$LOCK"
    echo "OK   锁文件已更新为当前 HEAD（$cur）"
    exit 0
fi

if [ ! -f "$LOCK" ]; then
    {
        echo "# oracle 只读锁：emu/ 子树的 tree hash"
        echo "# 由 scripts/check-oracle-frozen.sh 生成；改基线用 --update"
        echo "$cur  $SUBTREE"
    } > "$LOCK"
    echo "OK   首次生成锁文件 docs/oracle.lock（$cur）"
    exit 0
fi

want="$(grep -v '^#' "$LOCK" | awk 'NF{print $1; exit}')"
[ -n "$want" ] || { echo "锁文件为空，删掉重跑"; exit 2; }

if [ "$cur" = "$want" ]; then
    echo "OK   oracle 未改动（$cur）"
    exit 0
fi

echo "FAIL oracle（$SUBTREE/）相对锁文件已改动"
echo "      锁内：$want"
echo "      当前：$cur"
echo
echo "      改动摘要："
git diff --stat "$want" "$cur" -- "$SUBTREE" 2>/dev/null | tail -20
echo
echo "      若是有意为之（修 bug / 接受新基线），跑："
echo "        bash scripts/check-oracle-frozen.sh --update"
exit 1
