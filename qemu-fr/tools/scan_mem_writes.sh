#!/bin/bash
# scan_mem_writes.sh —— 用 d300_watch 扫几个候选内存区，看固件有没有在哪儿"画"
#
# 背景：显示控制器 0x40040000 的初始化能跑到（详见 docs/display-controller.md），
# 但 270 笔写里没有帧缓冲指针，0x40020000 也只被写了 4 个 0。
# 于是直接把候选 RAM 区全挂上字节级写入监视，看有没有"整页级"的密集写
# （一帧 8bpp 640×480 = 307,200 B ≈ 75 页；1bpp 也要 38,400 B ≈ 10 页）。
#
# 用法：bash tools/scan_mem_writes.sh [步数]
set -u

STEPS="${1:-10000000}"
cd "$HOME/d300work" || exit 1

run_one() {          # $1=base $2=len $3=标签
    local base=$1 len=$2 tag=$3
    local log="/tmp/w_$tag.log"
    rm -f "$log"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
        D300_WATCH="$base" D300_WATCH_LEN="$len" D300_WATCH_LOG="$log" \
      "$HOME/qemu/build-fr/qemu-system-fr" -M d300-b -bios B3000111.bin \
      -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
      -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
      -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
      -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
      -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=/tmp/w_$tag.json" \
      -display none -serial none -monitor none >/dev/null 2>&1
    python3 - "$log" "$tag" "$STEPS" <<'EOF'
import re, sys, collections, json, os
path, tag, steps = sys.argv[1], sys.argv[2], sys.argv[3]
pages = collections.Counter()
n = 0
if os.path.exists(path):
    for line in open(path, errors="ignore"):
        m = re.search(r"addr=0x([0-9a-f]+)", line)
        if line.startswith("W ") and m:
            n += 1
            pages[int(m.group(1), 16) & ~0xfff] += 1
jp = "/tmp/w_%s.json" % tag
ran = "?"
if os.path.exists(jp):
    try:
        ran = json.load(open(jp)).get("steps")
    except Exception:
        pass
top = pages.most_common(5)
print("%-6s 写=%-7d 页=%-4d steps=%-9s 最密: %s" % (
    tag, n, len(pages), ran,
    ", ".join("%08X:%d" % (p, c) for p, c in top) or "-"))
EOF
}

run_one 0x1000     0x3F000    lowram
run_one 0x68000000 0x20000    kern
run_one 0x9F550000 0x30000    nodes
run_one 0x9F580000 0x280000   sdram
run_one 0x9F800000 0x40000    ustk
