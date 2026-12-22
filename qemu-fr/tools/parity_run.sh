#!/usr/bin/env bash
#
# 阶段 2 的验收台：用 qemu-system-fr 跑到黄金快照里的同一个 PC，
# 导出 35 个字段，再和 tests/golden/*.json 逐字段比。
#
#   bash tools/parity_run.sh              # A + B 两段都跑
#   bash tools/parity_run.sh d300-a       # 只跑一段
#   TIMEOUT=60 bash tools/parity_run.sh   # 语义没补齐时会一直跑，别等太久
#
# 原理：CPU 有两个 property
#   dump-at   = 停机 PC（0 表示关闭）
#   dump-file = 快照输出路径
# 用 -global 传给板级 init 里创建的那个 fr-cpu。translate.c 翻译到
# pc == dump-at 的那条指令时插入 fr_dump()，helpers 里写 JSON 后 exit(0)。
# 探针在 insn_count 自增之前，所以 steps 与 frbox 的 stop_pcs 口径一致。
#
# 退出码：0 = 所有用例 35/35 一致；1 = 有差异或没跑到；2 = 环境问题。

set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
BUILD="${BUILD:-$QEMU_SRC/build-fr}"
QEMU="${D300_QEMU:-$BUILD/qemu-system-fr}"
TIMEOUT="${TIMEOUT:-60}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"          # qemu-fr/（或 qemu-fr-phase1/）
GOLDEN="$SRC/tests/golden"
ACTUAL="$SRC/tests/actual"
DIFF="$HERE/parity_diff.py"

# 固件搜索路径（与 wsl_smoke.sh 同三个候选，顺序不变）
FW_DIRS=("$SRC/../data" "$SRC/../D300-emulator-analysis/data" "$SRC/data")

find_fw() {
    local f="$1" d
    for d in "${FW_DIRS[@]}"; do
        if [ -f "$d/$f" ]; then
            echo "$d/$f"
            return 0
        fi
    done
    return 1
}

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }
[ -d "$GOLDEN" ] || { echo "找不到 $GOLDEN"; exit 2; }

# 机器 -> 固件
declare -A FW=([d300-a]=A3000111.bin [d300-b]=B3000111.bin)

mkdir -p "$ACTUAL"
if [ "$#" -gt 0 ]; then
    CASES=("$@")
else
    CASES=(d300-a d300-b)
fi

rc_all=0
for name in "${CASES[@]}"; do
    fw="${FW[$name]:-}"
    if [ -z "$fw" ]; then
        echo "[$name] 未知机器"; rc_all=1; continue
    fi
    fwpath=$(find_fw "$fw") || { echo "[$name] 找不到固件 $fw（试过 ${FW_DIRS[*]}）"; rc_all=1; continue; }
    golden=$(ls "$GOLDEN/$name".*.json 2>/dev/null | head -1)
    if [ -z "$golden" ]; then
        echo "[$name] 缺黄金快照（tests/golden/$name.*.json）"; rc_all=1; continue
    fi
    stop=$(python3 -c 'import json,sys;print("%08x"%json.load(open(sys.argv[1]))["stop_pc"])' "$golden")
    out="$ACTUAL/$name.$stop.json"
    log="$ACTUAL/$name.$stop.log"
    rm -f "$out" "$log"

    echo
    echo "== $name =="
    echo "  golden = $golden"
    echo "  stop   = 0x$stop"
    echo "  firm   = $fwpath"
    timeout "$TIMEOUT" "$QEMU" \
        -M "$name" -bios "$fwpath" \
        -global "fr-cpu.dump-at=0x$stop" \
        -global "fr-cpu.dump-file=$out" \
        -display none -serial none -monitor none \
        -d unimp,guest_errors -D "$log" >/dev/null 2>&1
    qrc=$?
    # 0 = 写到快照退出；124 = 超时；其它 = halt/异常提前退出
    echo "  qemu rc = $qrc（0 = 命中并写快照，124 = 没跑到）"

    if [ ! -s "$out" ]; then
        echo "  [MISS] 没有快照，说明没执行到 0x$stop"
        if [ -s "$log" ]; then
            echo "  最后 3 条 FR: 日志："
            grep "FR: " "$log" | tail -3 | sed 's/^/    /'
        else
            echo "  （日志为空）"
        fi
        rc_all=1
        continue
    fi

    steps=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["steps"])' "$out")
    echo "  steps  = $steps"
    python3 "$DIFF" "$golden" "$out" --quiet
    drc=$?
    [ "$drc" -eq 0 ] || rc_all=1
done

echo
if [ "$rc_all" -eq 0 ]; then
    echo "全部用例 35/35 一致。"
else
    echo "还有差异或未跑到（阶段 2 未完成时属预期）。"
fi
exit "$rc_all"
