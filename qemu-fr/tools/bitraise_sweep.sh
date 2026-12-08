#!/usr/bin/env bash
#
# bitraise_sweep.sh —— 扫待处理位图 0x68000130，看哪个位能驱动内核自己的
# 定时器/队列模块（docs §44）。
#
#   bash tools/bitraise_sweep.sh              # 新位字节 8 位（0x0100..0x8000）
#   STEPS=300000 bash tools/bitraise_sweep.sh
#   BITS="0x0100 0x8000" bash tools/bitraise_sweep.sh
#   BITS="0x01 0x80" bash tools/bitraise_sweep.sh      # 累积字节 0x131 的 8 位
#
# ⚠️ 字节序：入口 0x40D32 用 `xchb r12, r13` 从 **0x68000130**（这个字里的
# **高地址侧**那个字节）原子读-清"新到的位"，再 `orb` 进 **0x68000131**
# （累积字节）。而注入侧是 `cpu_stw_data()` 写 **16 位大端**，所以：
#
#     u8[0x68000130] bit n  <=  mask = 0x0100 << n     ← 新位（默认扫这个）
#     u8[0x68000131] bit n  <=  mask = 0x01   << n     ← 累积字节
#
# 这条一开始写反过（把 0x0100 当成累积位），§44.1 有更正与反证。
#
# 判据：每个位跑一遍 30 万步，数 6 个 PC 的执行次数
#   0x40CFC 处理"有活要干"的 put 例程（内含 0x40D2C borl #0x4）
#   0x40B60 出队 0x68000128（放行自旋的 bit2）
#   0x40A44 tick 计数（0x68000110 += [+4]+1）
#   0x40A60 / 0x40AD0 出队 0x68000118 / 0x68000120
#   0x40CEA 超时队插入成功
# 全 0 就说明这个位不归定时器管；有非 0 就把对应位记下来；
# 唯一 PC 掉到 1400 以下基本就是"跑飞"（reti 弹到数据地址，见 §44.3）。
#
set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"

QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
MACH="${MACH:-d300-b}"
BIOS="${BIOS:-$HOME/d300work/B3000111.bin}"
STEPS="${STEPS:-300000}"
BITS="${BITS:-0x0100 0x0200 0x0400 0x0800 0x1000 0x2000 0x4000 0x8000}"
WORK="${WORK:-$HOME/d300work/bitraise}"

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh" >&2; exit 2; }
[ -f "$BIOS" ] || { echo "找不到固件 $BIOS" >&2; exit 2; }
mkdir -p "$WORK"

printf '%-8s %8s %8s %8s %8s %8s %8s   %s\n' \
    "mask" 0x40CFC 0x40B60 0x40A44 0x40A60 0x40AD0 0x40CEA "唯一PC/任务"

for b in $BITS; do
    tr="$WORK/b$b.tr"
    rm -f "$tr"
    "$QEMU" -M "$MACH" -bios "$BIOS" \
        -global fr-cpu.inject-at-step=192500 \
        -global fr-cpu.inject-every=2000 \
        -global fr-cpu.inject-lo=0x100000 \
        -global fr-cpu.inject-hi=0x1C0000 \
        -global fr-cpu.inject-set-addr=0x68000130 \
        -global "fr-cpu.inject-set-mask=$b" \
        -global "fr-cpu.dump-at-step=$STEPS" \
        -global "fr-cpu.dump-file=$WORK/b$b.json" \
        -global "fr-cpu.trace-insn=$STEPS" \
        -global "fr-cpu.trace-file=$tr" \
        -display none -serial none -monitor none >/dev/null 2>&1

    python3 - "$tr" "$b" <<'PY'
import collections, sys
path, b = sys.argv[1], sys.argv[2]
cnt = collections.Counter()
try:
    f = open(path)
except OSError:
    print("%-8s  轨迹没生成" % b); raise SystemExit
for ln in f:
    p = ln.split()
    if len(p) >= 2:
        cnt[int(p[1], 16)] += 1
keys = [0x40CFC, 0x40B60, 0x40A44, 0x40A60, 0x40AD0, 0x40CEA]
print("%-8s %8d %8d %8d %8d %8d %8d   %d PC" %
      (b, *[cnt[k] for k in keys], len(cnt)))
PY
done

echo
echo "轨迹在 $WORK/*.tr；判据与结论见 docs/realos-dispatch.md §44。"
