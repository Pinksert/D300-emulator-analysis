#!/usr/bin/env bash
#
# 指令分布验收台：把「QEMU 执行的指令分布」与黄金快照的 mnemonics 直方图逐项比。
#
#   bash tools/parity_mnem.sh              # A + B 两段
#   bash tools/parity_mnem.sh d300-b       # 只跑一段
#   bash tools/parity_mnem.sh --negctl     # 反向对照：故意破坏输入，必须 FAIL
#
# 为什么需要它：
#   parity_run.sh 只比 35 个标量/寄存器字段，**不覆盖"走过哪些指令"**——
#   寄存器可能被后续指令覆盖回同一个值，而中间走了完全不同的路。
#   黄金快照里其实一直带着完整直方图（parity_baseline.py 写的），
#   但 QEMU 侧 dump 的 mnemonics 是硬编码空 {}，所以那份 Oracle 一直空转。
#   本台用 `-global fr-cpu.trace-insn` 抓 PC 轨迹，再用 Oracle 解码表反解，
#   补上这一维（细则见 tools/mnem_parity.py 的文件头）。
#
# 退出码：0 = 两段都逐项一致；1 = 有差异；2 = 环境问题。

set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
BUILD="${BUILD:-$QEMU_SRC/build-fr}"
QEMU="$BUILD/qemu-system-fr"
TIMEOUT="${TIMEOUT:-120}"
WORK="${WORK:-$HOME/d300work/mnem}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
GOLDEN="$SRC/tests/golden"
TOOL="$HERE/mnem_parity.py"

FW_DIRS=("$SRC/../data" "$SRC/../D300-emulator-analysis/data" "$SRC/data")

find_fw() {
    local f="$1" d
    for d in "${FW_DIRS[@]}"; do
        [ -f "$d/$f" ] && { echo "$d/$f"; return 0; }
    done
    return 1
}

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }
[ -d "$GOLDEN" ] || { echo "找不到 $GOLDEN"; exit 2; }
mkdir -p "$WORK"

NEGCTL=0
CASES=()
for a in "$@"; do
    case "$a" in
        --negctl) NEGCTL=1 ;;
        d300-a|d300-b) CASES+=("$a") ;;
        *) echo "用法：bash tools/parity_mnem.sh [d300-a|d300-b] [--negctl]"; exit 2 ;;
    esac
done
[ "${#CASES[@]}" -gt 0 ] || CASES=(d300-a d300-b)

declare -A FW=([d300-a]=A3000111.bin [d300-b]=B3000111.bin)

# 跑一段：$1=机器 $2=轨迹文件 $3=额外 -global（可空）
run_case() {
    local name="$1" tr="$2" extra="${3:-}"
    local fwpath golden stop steps out log
    fwpath=$(find_fw "${FW[$name]}") || { echo "[$name] 找不到固件"; return 2; }
    golden=$(ls "$GOLDEN/$name".*.json 2>/dev/null | head -1)
    [ -n "$golden" ] || { echo "[$name] 缺黄金快照"; return 2; }
    stop=$(python3 -c 'import json,sys;print("%08x"%json.load(open(sys.argv[1]))["stop_pc"])' "$golden")
    steps=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["steps"])' "$golden")
    out="$WORK/$name.json"
    log="$WORK/$name.err"
    rm -f "$tr" "$out" "$log"

    # 注意：**不设任何 D300_* 环境变量** —— 与 parity_run.sh 同配置，
    # 否则指令流本来就该不同（那就是另一件事，见 --negctl 的第二组）。
    # shellcheck disable=SC2086
    timeout "$TIMEOUT" env $extra "$QEMU" \
        -M "$name" -bios "$fwpath" \
        -global "fr-cpu.trace-insn=$steps" -global "fr-cpu.trace-file=$tr" \
        -global "fr-cpu.dump-at=0x$stop" -global "fr-cpu.dump-file=$out" \
        -display none -serial none -monitor none 2>"$log" >/dev/null
    local rc=$?
    if [ ! -s "$tr" ]; then
        echo "[$name] 没产出轨迹（rc=$rc）"; head -2 "$log"; return 2
    fi
    local lines
    lines=$(wc -l < "$tr")
    # 没跑完（timeout/异常）时 trace 可能是**部分文件** —— 那会伪装成"指令分布有差异"。
    # 历史上"探针看起来在工作、其实没跑完"已经踩过三次，这里直接卡死。
    if [ "$lines" -ne "$steps" ]; then
        echo "== $name == 轨迹行 $lines != 黄金 steps $steps（rc=$rc）—— 没跑完或被截断，判环境错误"
        head -2 "$log" | sed 's/^/    /'
        return 2
    fi
    echo "== $name ==  stop=0x$stop steps=$steps 轨迹行=$lines"
    python3 "$TOOL" "$golden" "$tr"
    local rc1=$?
    # 第二层判据：逐条 PC 序列（比直方图强，能抓控制流不同）
    python3 "$HERE/parity_seq.py" "$name" --trace "$tr" --quiet | sed 's/^/  /'
    local rc2=${PIPESTATUS[0]}
    [ "$rc1" -eq 0 ] && [ "$rc2" -eq 0 ]
    return $?
}

rc_all=0
for name in "${CASES[@]}"; do
    run_case "$name" "$WORK/$name.tr" "" || rc_all=1
    echo
done

if [ "$NEGCTL" -eq 1 ]; then
    # 两组反向对照，都必须 FAIL —— 否则这个"一致"没有信息量。
    echo "---- 反向对照 1：把轨迹截掉尾部 100 条（模拟提前停机）----"
    name="${CASES[0]}"
    head -n -100 "$WORK/$name.tr" > "$WORK/$name.trunc.tr"
    golden=$(ls "$GOLDEN/$name".*.json | head -1)
    if python3 "$TOOL" "$golden" "$WORK/$name.trunc.tr" >/dev/null 2>&1; then
        echo "  [BAD] 截断后仍判 PASS —— 比对不严格"
        rc_all=1
    else
        echo "  [OK] 截断后判 FAIL（比对是严格的）"
    fi

    echo
    echo "---- 反向对照 2：把 A 段的轨迹喂给 B 段的黄金（张冠李戴）----"
    a_tr="$WORK/d300-a.tr"; b_gold=$(ls "$GOLDEN/d300-b".*.json | head -1)
    if [ -s "$a_tr" ] && [ -n "$b_gold" ] && \
       python3 "$TOOL" "$b_gold" "$a_tr" >/dev/null 2>&1; then
        echo "  [BAD] 张冠李戴仍判 PASS —— 比对没看内容"
        rc_all=1
    else
        echo "  [OK] 张冠李戴判 FAIL（比对认得出内容不对）"
    fi

    echo
    echo "---- 反向对照 3：把 A 段轨迹喂给 B 段的序列比对 ----"
    if [ -s "$WORK/d300-a.tr" ] && \
       python3 "$HERE/parity_seq.py" d300-b --trace "$WORK/d300-a.tr" --quiet >/dev/null 2>&1; then
        echo "  [BAD] 张冠李戴仍判 PASS —— 序列比对没看内容"
        rc_all=1
    else
        echo "  [OK] 张冠李戴判 FAIL（序列比对认得出内容不对）"
    fi

    echo
    echo "---- 观察 3（不是对照）：开 D300_DISPATCH=1 重跑，看窗口内指令流是否变化 ----"
    for nm in "${CASES[@]}"; do
        if run_case "$nm" "$WORK/$nm.disp.tr" "D300_DISPATCH=1" >"$WORK/obs.log" 2>&1; then
            echo "  $nm：指令分布不变 —— 黄金窗口内还没走到调度器（设备配置在此窗口无影响）"
        else
            echo "  $nm：指令分布变了 —— 该配置在窗口内就介入了执行路径"
            grep -E "助记符种类" "$WORK/obs.log" | head -2 | sed 's/^/     /'
        fi
    done
fi

echo
if [ "$rc_all" -eq 0 ]; then
    if [ "$#" -gt 0 ]; then
        echo "指令分布 + PC 序列验收通过（$*）。"
    else
        echo "指令分布 + PC 序列验收通过。"
    fi
else
    echo "指令分布有差异或环境问题。"
fi
exit "$rc_all"
