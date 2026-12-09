#!/usr/bin/env bash
#
# expeed_ab.sh —— EXPEED 寄存器块（0x70000000）开/关的 A/B。
#
#   bash tools/expeed_ab.sh                 # 200 万步，tick=2000
#   STEPS=1000000 TICK=20000 bash tools/expeed_ab.sh
#
# 为什么要这个 A/B（docs §63）：
#   0x70000000 这一组寄存器在本机原本**没有映射**（写被吞、读恒 0）。建了之后
#   客户机读回的是写入值，驱动看到的状态从"恒 0"变成"上次写进去的命令字"，
#   行为会变 —— 必须量出来它是变好还是变坏，不能只看"设备被访问了"。
#
# 判据（和 tick_sweep 同一组）：
#   唯一 PC / 空闲占比 / 派发 / 池初始化 0x179328 / 流水线 0x14D418 / 分配 0x17938A
# 另外打 EXPEED 的两个计数：发送字节（0x19EF00 调用次数）、接收字节（0x19EF3C）。
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
QEMU=${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}
BIOS=${BIOS:-$HOME/d300work/B3000111.bin}
OUTDIR=${OUTDIR:-$HOME/d300work/expeed_ab}
STEPS=${STEPS:-2000000}
TICK=${TICK:-2000}
VECS=${EVT2_VECS:-0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F}

mkdir -p "$OUTDIR"
echo "== EXPEED 开/关（$STEPS 步，tick=$TICK）=="
printf '%-8s %7s %8s %6s %6s %8s %8s %s\n' 配置 唯一PC 空闲占比 派发 池初始化 流水线 分配 读/写命令

for tag in off on; do
    O="$OUTDIR/$tag"
    if [ "$tag" = on ]; then
        expeed=1
    else
        expeed=
    fi
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 \
        D300_EXPEED="$expeed" \
        "$QEMU" -M d300-b -bios "$BIOS" \
        -global "fr-cpu.tick-every=$TICK" -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global "fr-cpu.evt2-vecs=$VECS" -global fr-cpu.evt2-every=20000 \
        -global fr-cpu.evt2-after=210000 \
        -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=$O.json" \
        -global "fr-cpu.trace-insn=$STEPS" -global "fr-cpu.trace-file=$O.tr" \
        -display none -serial none -monitor none -d unimp -D "$O.log" >/dev/null 2>&1

    python3 - "$O.tr" "$O.log" "$tag" <<'PY'
import collections
import sys

tr, log, tag = sys.argv[1], sys.argv[2], sys.argv[3]
c = collections.Counter()
n = 0
try:
    for ln in open(tr):
        p = ln.split()
        if len(p) >= 2:
            c[int(p[1], 16)] += 1
            n += 1
except FileNotFoundError:
    print("%-8s 轨迹缺失" % tag)
    raise SystemExit(0)

reads = writes = 0
try:
    for ln in open(log):
        if "FR-EXPEED: 读命令" in ln:
            reads += 1
        elif "FR-EXPEED: 写命令" in ln:
            writes += 1
except FileNotFoundError:
    pass

print("%-8s %7d %7.1f%% %6d %6d %8d %8d %5d/%-5d"
      % (tag, len(c), 100.0 * c[0x407DC] / max(n, 1), c[0x40E18],
         c[0x179328], c[0x14D418], c[0x17938A], reads, writes))
PY
done

echo
echo "轨迹与日志在 $OUTDIR/"
