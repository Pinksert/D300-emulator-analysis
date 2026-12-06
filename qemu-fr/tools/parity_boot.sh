#!/usr/bin/env bash
#
# boot stub 验收：证明"复位 → 桩 → 固件"这条链
#   ① 轨迹里依次出现 桩的四条指令 → 固件入口；
#   ② 除 steps 外的 34 个字段与黄金快照**完全一致**；
#   ③ steps 恰好比黄金多 4（桩的 4 条指令），不多不少。
#
#   bash tools/parity_boot.sh            # 默认验 d300-b
#
# 为什么 steps 允许 +4：桩是我们自己写的替身（不是原始 bootloader），
# 它执行 4 条指令后才把控制权交给固件。这个 4 是**可解释的定值**，
# 不是"差一点"；其余 34 个字段必须逐位相同，才说明多这一跳对固件
# 的可观测状态零影响。
#
# 退出码：0 = 三条全过；1 = 有断言失败；2 = 环境问题。

set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
BUILD="${BUILD:-$QEMU_SRC/build-fr}"
QEMU="$BUILD/qemu-system-fr"
TIMEOUT="${TIMEOUT:-60}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
GOLDEN="$SRC/tests/golden"
ACTUAL="$SRC/tests/actual"
DIFF="$HERE/parity_diff.py"

FW_DIRS=("$SRC/../data" "$SRC/../D300-emulator-analysis/data" "$SRC/data")

find_fw() {
    local f="$1" d
    for d in "${FW_DIRS[@]}"; do
        if [ -f "$d/$f" ]; then echo "$d/$f"; return 0; fi
    done
    return 1
}

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }

MACH="${1:-d300-b}"
FWNAME="B3000111.bin"
[ "$MACH" = "d300-a" ] && FWNAME="A3000111.bin"

fwpath=$(find_fw "$FWNAME") || { echo "找不到固件 $FWNAME"; exit 2; }
golden=$(ls "$GOLDEN/$MACH".*.json 2>/dev/null | head -1)
[ -n "$golden" ] || { echo "缺黄金快照 $GOLDEN/$MACH.*.json"; exit 2; }

mkdir -p "$ACTUAL"
stop=$(python3 -c 'import json,sys;print("%08x"%json.load(open(sys.argv[1]))["stop_pc"])' "$golden")
out="$ACTUAL/$MACH.bootstub.$stop.json"
trace="$ACTUAL/$MACH.bootstub.$stop.trace"
rm -f "$out" "$trace"

echo "== $MACH boot stub 验收 =="
echo "  stop   = 0x$stop"
echo "  firm   = $fwpath"

D300_BOOT_STUB=1 timeout "$TIMEOUT" "$QEMU" \
    -M "$MACH" -bios "$fwpath" \
    -global "fr-cpu.dump-at=0x$stop" \
    -global "fr-cpu.dump-file=$out" \
    -global "fr-cpu.trace-insn=8" \
    -global "fr-cpu.trace-file=$trace" \
    -display none -serial none -monitor none >/dev/null 2>&1
qrc=$?
[ "$qrc" -eq 0 ] && [ -s "$out" ] || { echo "  [FAIL] 没跑到 0x$stop（rc=$qrc）"; exit 1; }

# ---- ① 复位链轨迹 ----
rc_all=0
expect=(007f0400 007f0406 007f0408 007f040e 00040000)
echo "  -- 复位链 --"
i=0
while read -r _step pc _rest; do
    want="${expect[$i]:-}"
    [ -z "$want" ] && break
    if [ "$pc" = "$want" ]; then
        echo "     $pc  OK"
    else
        echo "     $pc  期望 $want  [FAIL]"
        rc_all=1
    fi
    i=$((i + 1))
done < "$trace"
if [ "$i" -lt 5 ]; then
    echo "  [FAIL] 轨迹只有 $i 条，链没走完"
    rc_all=1
fi

# ---- ② 除 steps 外 34 字段 ----
echo "  -- 34 字段（忽略 steps）--"
python3 "$DIFF" "$golden" "$out" --ignore steps --quiet
drc=$?
[ "$drc" -eq 0 ] || rc_all=1

# ---- ③ steps 恰好 +4 ----
gs=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["steps"])' "$golden")
as=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["steps"])' "$out")
delta=$((as - gs))
echo "  -- 步数 --"
echo "     golden=$gs  stub=$as  delta=$delta"
if [ "$delta" -ne 4 ]; then
    echo "  [FAIL] 期望 delta=4（桩的 4 条指令）"
    rc_all=1
fi

if [ "$rc_all" -eq 0 ]; then
    echo "  boot stub 验收通过：链完整、34/34 字段一致、步数 +4 可解释。"
else
    echo "  boot stub 验收失败。"
fi
exit "$rc_all"
