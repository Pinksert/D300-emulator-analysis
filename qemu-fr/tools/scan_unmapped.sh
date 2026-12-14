#!/bin/bash
# scan_unmapped.sh —— 把"未映射的候选 VRAM 区"用 d300_watch 占住，看固件有没有往里写。
#
# 背景：所有**已映射** RAM（低端 0x1000-0x40000、kern 0x68000000、nodes 0x9F550000、
# SDRAM 0x9F580000、ustk 0x9F800000）都扫过，10M 步内没有任何一帧大小的密集写；
# 固件也不在 0x4004/0x4002 写指针。所以只剩"像素写到未映射的窗口、被静默吞掉"这条。
# QEMU 对未映射写不报 -d guest_errors（实测 0 行），但 d300_watch 能把区域"占住"，
# 于是写就变成可见的 IO 访问。
#
# 用法：bash tools/scan_unmapped.sh [步数]
set -u
STEPS="${1:-3000000}"
cd "$HOME/d300work" || exit 1

probe() {   # $1=base $2=len $3=tag
    local log="/tmp/um_$3.log"
    rm -f "$log"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
        D300_WATCH="$1" D300_WATCH_LEN="$2" D300_WATCH_LOG="$log" \
      "$HOME/qemu/build-fr/qemu-system-fr" -M d300-b -bios B3000111.bin \
      -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
      -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
      -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
      -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
      -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=/tmp/um_$3.json" \
      -display none -serial none -monitor none >/dev/null 2>&1
    python3 - "$log" "$3" <<'EOF'
import re, sys, collections, os
path, tag = sys.argv[1], sys.argv[2]
pages, n = collections.Counter(), 0
if os.path.exists(path):
    for line in open(path, errors="ignore"):
        m = re.search(r"addr=0x([0-9a-f]+)", line)
        if line.startswith("W ") and m:
            n += 1
            pages[int(m.group(1), 16) & ~0xfff] += 1
top = pages.most_common(4)
print("%-10s 写=%-7d 页=%-4d %s" % (tag, n, len(pages),
      ", ".join("%08X:%d" % (p, c) for p, c in top) or "-"))
EOF
}

probe 0x40000000 0x100000 A_4000_1M
probe 0x50000000 0x100000 A_5000_1M
probe 0x60000000 0x100000 A_6000_1M
probe 0x70000000 0x10000  A_7000_64K
