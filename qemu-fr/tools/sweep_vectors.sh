#!/bin/bash
# 全量测出「向量号 -> 真实处理器入口」。
#
# 原理：注入一次中断，QEMU 的 fr_cpu_exec_interrupt 会打一行
#   FR: 受理中断 vec=0x3F lvl=30 ret=0x... -> 0x00040d32（steps=...）
# 其中的 `-> 0x...` 就是分派后的真实入口。
#
# 注入点放在启动早期（step 2000），所以每次只需两千多步 —— 秒级完成，
# 不必等 boot 结束（那要 16 万步）。
#
# 并发跑（默认 16 路），否则 64 次串行要十几分钟。
#
# 用法：bash tools/sweep_vectors.sh [QEMU] [BIOS] [STEP] [并发数]

set -u

QEMU="${1:-/home/poohfch/qemu/build-fr/qemu-system-fr}"
BIOS="${2:-data/B3000111.bin}"
STEP="${3:-2000}"
JOBS="${4:-16}"
OUT=/tmp/vec_sweep_out

rm -rf "$OUT"
mkdir -p "$OUT"

run_one() {
    v="$1"
    hex=$(printf '0x%02X' "$v")
    log="$OUT/log_$v.txt"
    res="$OUT/res_$v.txt"

    timeout 120 "$QEMU" -M d300-b -bios "$BIOS" \
        -global fr-cpu.inject-at-step="$STEP" \
        -global fr-cpu.inject-vec="$hex" \
        -global fr-cpu.inject-level=0x1E \
        -display none -serial none -monitor none \
        -d unimp \
        > "$log" 2>&1

    line=$(grep -m1 '受理中断' "$log" 2>/dev/null)
    if [ -z "$line" ]; then
        printf '%-6s %-10s %s\n' "$hex" "-" "未受理" > "$res"
        return
    fi
    tgt=$(printf '%s' "$line" | sed -n 's/.*-> \(0x[0-9A-Fa-f]*\).*/\1/p')
    steps=$(printf '%s' "$line" | sed -n 's/.*steps=\([0-9]*\).*/\1/p')
    printf '%-6s %-10s steps=%s\n' "$hex" "${tgt:--}" "${steps:-?}" > "$res"
}

echo "QEMU=$QEMU"
echo "BIOS=$BIOS  inject-at-step=$STEP  并发=$JOBS"
echo
printf '%-8s %-10s %s\n' "vec" "handler" "备注"

batch=0
for v in $(seq 0 63); do
    run_one "$v" &
    batch=$((batch + 1))
    if [ "$batch" -ge "$JOBS" ]; then
        wait
        batch=0
    fi
done
wait

for v in $(seq 0 63); do
    cat "$OUT/res_$v.txt" 2>/dev/null
done

echo
echo "提示：handler 列里出现最多的那个地址 = 未注册/默认路径。"
