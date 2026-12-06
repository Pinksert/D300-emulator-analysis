#!/usr/bin/env bash
#
# 一键核验「远端到底有没有收到推送」。
#
# 用途：GitHub 网页有时会返回缓存页面（提交数停在旧值、根目录看不到新目录），
# 这时不要靠肉眼判断，用这个脚本直接问 API 和 raw。
#
#   bash scripts/verify-remote.sh
#   bash scripts/verify-remote.sh --full     # 额外列出根目录每个条目
#
# 判定四项：
#   1. refs/heads/main 的 SHA == 本地 HEAD
#   2. 仓库 default_branch == main（否则网页首页展示的是另一个分支）
#   3. 根 tree 里含 qemu-fr/
#   4. raw README 的首行是 QEMU 版标题
#
# 退出码：0 = 四项全过；1 = 有任一项不符。

set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

FULL=0
[ "${1:-}" = "--full" ] && FULL=1

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

REMOTE_URL="$(git remote get-url origin)"
SLUG="$(printf '%s' "$REMOTE_URL" | sed -E 's#.*github\.com[:/]([^/]+/[^/.]+)(\.git)?#\1#')"
BRANCH="$(git rev-parse --abbrev-ref HEAD)"
LOCAL_SHA="$(git rev-parse HEAD)"

# 网络口径：本机直连与代理**会交替失效**（2026-12-06 实测：15:57 直连能推，
# 16:13 直连 github:443 超时、必须走默认代理）。所以这里不再二选一，统一
# "先直连、失败再走环境代理"，两个方向都试过才算失败。
curl_api() {
    curl -fsS --noproxy '*' -H 'Accept: application/vnd.github+json' "$@" 2>/dev/null \
        || curl -fsS -H 'Accept: application/vnd.github+json' "$@"
}

echo "仓库      : $SLUG"
echo "本地分支  : $BRANCH"
echo "本地 HEAD : ${LOCAL_SHA:0:8}"
echo

fail=0
ok()   { printf '  OK   %s\n' "$1"; }
bad()  { printf '  FAIL %s\n' "$1"; fail=$((fail + 1)); }

# ---- 1. 远端 ref ----------------------------------------------------------
# 先直连（-c http.proxy= 清掉代理），不行再走环境代理
REMOTE_SHA="$(HTTP_PROXY= HTTPS_PROXY= http_proxy= https_proxy= \
    git -c http.proxy= -c https.proxy= ls-remote origin "refs/heads/$BRANCH" 2>/dev/null \
    | awk '{print $1}' | head -1)"
if [ -z "$REMOTE_SHA" ]; then
    REMOTE_SHA="$(git ls-remote origin "refs/heads/$BRANCH" 2>/dev/null \
        | awk '{print $1}' | head -1)"
    [ -n "$REMOTE_SHA" ] && echo "       （直连不通，本次经代理取 ref）"
fi

if [ -z "$REMOTE_SHA" ]; then
    bad "取不到 refs/heads/$BRANCH（网络或权限）"
elif [ "$REMOTE_SHA" = "$LOCAL_SHA" ]; then
    ok "refs/heads/$BRANCH == 本地 HEAD（${REMOTE_SHA:0:8}）"
else
    bad "refs/heads/$BRANCH = ${REMOTE_SHA:0:8}，本地 = ${LOCAL_SHA:0:8}（还没推上去）"
fi

# ---- 2. 默认分支 ----------------------------------------------------------
META="$(curl_api "https://api.github.com/repos/$SLUG" 2>/dev/null)"
DEF="$(printf '%s' "$META" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("default_branch",""))' 2>/dev/null)"
PUSHED="$(printf '%s' "$META" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("pushed_at",""))' 2>/dev/null)"

if [ "$DEF" = "$BRANCH" ]; then
    ok "default_branch = $BRANCH（网页首页展示的就是这个分支）"
else
    bad "default_branch = ${DEF:-?}，而工作分支是 $BRANCH（首页会显示另一个分支）"
fi
[ -n "$PUSHED" ] && echo "       最后推送时间：$PUSHED"

# ---- 3. 根目录是否含 qemu-fr ---------------------------------------------
TREE="$(curl_api "https://api.github.com/repos/$SLUG/git/trees/$BRANCH" 2>/dev/null)"
if printf '%s' "$TREE" | grep -q '"path": *"qemu-fr"'; then
    ok "根 tree 含 qemu-fr/"
else
    bad "根 tree 里没有 qemu-fr/"
fi
if [ "$FULL" = "1" ]; then
    printf '%s' "$TREE" | python3 -c '
import json,sys
for e in json.load(sys.stdin)["tree"]:
    print("       %-6s %s" % (e["type"], e["path"]))' 2>/dev/null
fi

# ---- 4. raw README --------------------------------------------------------
FIRST="$(curl -fsS --noproxy '*' "https://raw.githubusercontent.com/$SLUG/$BRANCH/README.md" 2>/dev/null | head -1)"
case "$FIRST" in
    *QEMU*) ok "raw README 首行是 QEMU 版：$FIRST" ;;
    "")     bad "raw README 取不到" ;;
    *)      bad "raw README 首行不像新版：$FIRST" ;;
esac

echo
if [ "$fail" -eq 0 ]; then
    echo "远端已同步。若网页仍显示旧内容，是浏览器/GitHub 页面缓存："
    echo "  Ctrl+Shift+R 强制刷新，或开无痕窗口，或加 ?v=$(date +%s) 参数。"
    echo "  直达：https://github.com/$SLUG/tree/$BRANCH/qemu-fr"
    exit 0
fi
echo "有 $fail 项不符，按上面提示处理（多数情况是 git push 没成功）。"
exit 1
