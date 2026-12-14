#!/bin/bash
# probe_ser50_hw2b.sh — hw2 的**直接**运行验证
#
#   bash tools/probe_ser50_hw2b.sh [步数,默认 3000000]
#
# 原理（反汇编实证）：
#   0x12545C  写函数：逐位把数据摆到 +0x05 bit3，再 borh #0x2 拉高 CLK(bit5)
#   0x1254C0  读函数：每拍 0x1254D6 拉高 CLK（器件此时把应答位摆到 bit1），
#             紧接着 0x1254DE `btstl #0x2` 读 u8[0x50000105] 的 bit1，
#             读到 1 就 or 进 r5，再 lsl #1 —— r5 就是收满 16 位的字。
#   0x1254EE  ret:d（累加完成）
#
# ⇒ 在 0x1254EE 用 reglog 取 r5：
#     D300_SER50_REPLY=0xFFFF → r5 应当 0xFFFF
#     D300_SER50_REPLY=0x0000 → r5 应当 0x0000
#   两者不同 = 固件**真的读到了**器件摆上来的 bit1 = hw2（保留 DATA_IN）生效。
#   两者相同 = 要么 hw2 没生效，要么这条链没跑到（配 0x1254DE 计数一起看）。
set -u
cd "$HOME/d300work" || exit 2
STEPS="${1:-3000000}"
FW=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/data/B3000111.bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"

for R in 0xFFFF 0x0000; do
    tag="${R#0x}"
    log="$HOME/d300work/hw2b_$tag.log"
    rm -f "$log" "$HOME/d300work/hw2b_$tag.json"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
        D300_SER50_REPLY="$R" \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/hw2b_$tag.json" \
        -global fr-cpu.reglog-on-pc=0x1254EE -global fr-cpu.reglog-max=4 \
        -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
done

python3 - <<'EOF'
import json, os, re, glob
for tag in ("FFFF", "0000"):
    log = os.path.expanduser("~/d300work/hw2b_%s.log" % tag)
    t = open(log, errors="ignore").read() if os.path.exists(log) else ""
    regs = re.findall(r"REG pc=0x001254ee.*?r5=0x([0-9a-f]{8})", t)
    steps = "-"
    j = os.path.expanduser("~/d300work/hw2b_%s.json" % tag)
    if os.path.exists(j):
        steps = json.load(open(j))["steps"]
    print("REPLY=%s  ret:d@0x1254EE 命中 %d 次  r5=%s  steps=%s"
          % (tag, len(regs), " ".join(regs) if regs else "(无)", steps))
EOF
