#!/bin/bash
# insn_diff_negctl.sh —— 单指令差分工装的**正对照**：把 div0s 的掩码改回旧写法，
# 同一套用例必须 FAIL；跑完自动还原并重编译。
#
# 为什么用 div0s：它的 D1 掩码 bug 是历史上真抓到过的（tools/div_semantics_test.py
# 12,006 组抓 2 个真 bug）。旧写法 `~(0x2u << 8)` 只清 bit9（D0），D1 为 0 时
# bit10 保持旧值；新写法 `~(0x3u << 9)` 同时清 D0/D1。
#
# 注：这段掩码现在在 `target/fr/fr_div.h`（fr_div0s_ps），不在 helper.c 里
# —— helper.c 只调用它。本脚本按实际位置改 / 还原。
#
# 用法（WSL 里）：
#   bash tools/insn_diff_negctl.sh
# 退出码：0 = 正对照成立（旧写法确实 FAIL 且已还原）；>0 = 出问题
set -uo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"     # qemu-fr/
ROOT="$(dirname "$SRC")"
QSRC="${QEMU_SRC:-$HOME/qemu}"
HDR="$SRC/target/fr/fr_div.h"
BAK="$HOME/d300work/fr_div.h.insnbak"
QEMU="$QSRC/build-fr/qemu-system-fr"

mkdir -p "$HOME/d300work"
cp "$HDR" "$BAK" || { echo "备份失败"; exit 2; }

restore() {
    cp "$BAK" "$HDR"
    python3 "$SRC/tools/install_into_qemu.py" "$QSRC" >/dev/null 2>&1
    ninja -C "$QSRC/build-fr" -j 12 qemu-system-fr >/dev/null 2>&1
    echo "[negctl] 已还原 fr_div.h 并重编译"
}
trap restore EXIT

python3 - "$HDR" <<'EOF'
import sys
p = sys.argv[1]
d = open(p, encoding="utf-8").read()
old = "return (ps & ~(0x3u << 9)) | (d1 << 10) | (d0 << 9);"
new = "return (ps & ~(0x2u << 8)) | (d1 << 10) | (d0 << 9);"
if old not in d:
    sys.stderr.write("没找到 div0s 的新掩码表达式，源码已变？\n")
    raise SystemExit(2)
open(p, "w", encoding="utf-8", newline="\n").write(d.replace(old, new))
print("[negctl] 已把 fr_div0s_ps 的掩码临时改回旧写法 ~(0x2u << 8)")
EOF

python3 "$SRC/tools/install_into_qemu.py" "$QSRC" >/dev/null 2>&1 || exit 2
ninja -C "$QSRC/build-fr" -j 12 qemu-system-fr >/dev/null 2>&1 || { echo "重编译失败"; exit 2; }

echo "[negctl] 旧写法下跑 div0s 用例（期望 FAIL）："
QEMU="$QEMU" python3 "$SRC/tools/insn_diff.py" --only div0s --cases 8 --jobs 1 2>&1 | tail -20
rc=${PIPESTATUS[0]}
echo "[negctl] insn_diff 退出码 = $rc"
if [ "$rc" -ne 0 ]; then
    echo "[negctl] 正对照成立：工装能对上「旧 div0s 掩码」这个真回归"
else
    echo "[negctl] 意外：旧写法也全过 —— 工装没有区分力，需要重新评估"
    exit 3
fi
exit 0
