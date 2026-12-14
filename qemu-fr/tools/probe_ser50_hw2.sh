#!/bin/bash
# probe_ser50_hw2.sh — hw2（ser50 应答位别被客户机写覆盖）的运行验证
#
#   bash tools/probe_ser50_hw2.sh [步数,默认 3000000]
#
# 判据：`D300_SER50_REPLY=0xFFFF` 时，每个时钟沿器件把 DATA_IN(bit1) 摆成 1，
#       固件应当读到 bit1=1；`0x0000` 时恒 0。若两种配置的固件路径/读到值
#       完全一样，说明"写覆盖应答位"仍在发生（hw2 没生效或本轮没走到）。
#
# 只看两样东西：
#   * `FR-SER50-B ... data=1` —— 时钟沿上数据线确实是 1（器件摆上去了）
#   * `读 0x105 -> 0x..`      —— 固件**读回**来的字节（bit1 有没有被保留）
set -u
cd "$HOME/d300work" || exit 2
STEPS="${1:-3000000}"
FW=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/data/B3000111.bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"

for R in 0xFFFF 0x0000; do
    tag="${R#0x}"
    log="$HOME/d300work/hw2_$tag.log"
    rm -f "$log"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
        D300_SER50_REPLY="$R" D300_SER50_TRACE=1 \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/hw2_$tag.json" \
        -display none -serial none -monitor none \
        -d unimp -D "$log" >/dev/null 2>&1
    echo "REPLY=$R  rc=$?"
done

python3 - <<'EOF'
import json, re, os
for tag in ("FFFF", "0000"):
    log = os.path.expanduser("~/d300work/hw2_%s.log" % tag)
    t = open(log, errors="ignore").read() if os.path.exists(log) else ""
    clocks = len(re.findall(r"FR-SER50-B ", t))
    data1 = len(re.findall(r"FR-SER50-B .*data=1", t))
    done = t.count("应答完一轮")
    reads = [ln for ln in t.splitlines() if "读 0x105" in ln or "读0x105" in ln]
    rd1 = sum(1 for ln in reads if re.search(r"-> 0x[0-9a-fA-F]*[2367abefABEF]$", ln))
    j = os.path.expanduser("~/d300work/hw2_%s.json" % tag)
    steps = pc = "-"
    if os.path.exists(j):
        d = json.load(open(j))
        steps, pc = d["steps"], "0x%08X" % d["pc"]
    print("REPLY=%s  时钟沿=%-6d data=1 沿=%-6d 应答完一轮=%-4d 读105=%-4d 其中bit1=1:%-4d steps=%s pc=%s"
          % (tag, clocks, data1, done, len(reads), rd1, steps, pc))
EOF
