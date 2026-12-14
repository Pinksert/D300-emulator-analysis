#!/usr/bin/env bash
#
# capture_disp_init.sh —— 抓 0x4004_0000（显示控制器）/ 0x4002_0000（DMA）的初始化写。
#
# 背景（results/analysis/expeed_7000.md §4.4）：
#   * 0x7000_0000 是 8 个 16 位端口的 GPIO 组，只跑位串行，**不是像素通路**；
#   * 640×480 / 640×320 / 480×640 / 720×480、以及每帧 0x4B000 的偏移，都在
#     0x14C07E（中断处理）里写给 0x4004_0000；
#   * 0x146710 再把 (w,h) 写给 0x4002_0000 的 DMA 通道。
#   这两块原本没映射，写全落空 —— 本脚本用 D300_EXPEED_TRACE=1 建"只记录"
#   窗口，把序列抓下来。**它不模拟显示控制器，也不产生像素。**
#
#   bash tools/capture_disp_init.sh                # 300 万步
#   STEPS=6000000 TICK=2000 bash tools/capture_disp_init.sh
#
# 产物：
#   $OUTDIR/iolog.log     FR-IOLOG 的 W/R 行（地址 + 值 + step + 近似 pc）
#   $OUTDIR/iolog.json    最终快照（与其它脚本同口径）
#   $OUTDIR/iolog.tr      可选，TRACE=1 时才有（3M 步约 240MB，默认关）
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
QEMU=${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}
BIOS=${BIOS:-$HOME/d300work/B3000111.bin}
OUTDIR=${OUTDIR:-$HOME/d300work/iolog}
STEPS=${STEPS:-3000000}
TICK=${TICK:-2000}
TRACE=${TRACE:-0}
VECS=${EVT2_VECS:-0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F}

mkdir -p "$OUTDIR"
O="$OUTDIR/iolog"

TRACE_ARGS=()
if [ "$TRACE" = 1 ]; then
    TRACE_ARGS=(-global "fr-cpu.trace-insn=$STEPS" -global "fr-cpu.trace-file=$O.tr")
fi

echo "== 抓显示控制器/DMA 初始化（$STEPS 步，tick=$TICK）=="
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 \
    D300_EXPEED=1 D300_EXPEED_PORTS=1 D300_EXPEED_TRACE=1 \
    "$QEMU" -M d300-b -bios "$BIOS" \
    -global "fr-cpu.tick-every=$TICK" -global fr-cpu.tick-after=200000 \
    -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
    -global "fr-cpu.evt2-vecs=$VECS" -global fr-cpu.evt2-every=20000 \
    -global fr-cpu.evt2-after=210000 \
    -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=$O.json" \
    "${TRACE_ARGS[@]}" \
    -display none -serial none -monitor none -d unimp -D "$O.log" >/dev/null 2>&1
rc=$?

echo "qemu rc=$rc（0 = 命中并写快照，124 = 没跑到 $STEPS）"
echo "日志：$O.log"
echo
echo "== 0x4004_0000 / 0x4002_0000 的写（按地址排序）=="
grep -E '^FR-IOLOG: W' "$O.log" | sed 's/^FR-IOLOG: //' | sort -k2,2 | awk '{print}' | head -80
echo
echo "== 计数 =="
printf 'W=%s R=%s\n' "$(grep -c 'FR-IOLOG: W' "$O.log" || true)" \
                     "$(grep -c 'FR-IOLOG: R' "$O.log" || true)"
echo "== 发射机（通道 B）前 40 帧 =="
grep 'FR-EXPEED-B:' "$O.log" | head -40
