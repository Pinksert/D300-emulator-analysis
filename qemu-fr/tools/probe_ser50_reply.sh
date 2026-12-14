#!/bin/bash
# probe_ser50_reply.sh —— 验证器件应答位是否真的能被固件读到
#
# 修的是 hw/fr/d300_ser50.c 的写路径：旧实现 `regs[off] = b` 会把
# ser50_clock_rise() 刚写进去的 DATA_IN(bit1) 覆盖掉，于是固件 `btstl #0x2`
# 恒 0、应答 100% 不可观测。
#
# 判据：给全 1 与全 0 两种应答，固件路径**必须不同**（它读得到才可能不同）。
# 修复前两者会完全一样。
#
# 用法：bash tools/probe_ser50_reply.sh [步数]
set -u
STEPS="${1:-400000}"
cd "$HOME/d300work" || exit 1

for v in 0xFFFF 0x0000; do
    tag="${v#0x}"
    env D300_SER50_REPLY="$v" D300_SER50_RDY7=1 \
      "$HOME/qemu/build-fr/qemu-system-fr" -M d300-b -bios B3000111.bin \
      -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
      -global "fr-cpu.dump-at-step=$STEPS" \
      -global "fr-cpu.dump-file=$HOME/d300work/sr_$tag.json" \
      -display none -serial none -monitor none -d unimp \
      -D "$HOME/d300work/sr_$tag.log" >/dev/null 2>&1
    python3 - "$v" "$HOME/d300work/sr_$tag.json" <<'EOF'
import json, sys
v, p = sys.argv[1], sys.argv[2]
d = json.load(open(p))
print("reply=%-7s steps=%-7d pc=0x%08X r0=0x%08X r4=0x%08X"
      % (v, d["steps"], d["pc"], d["r"][0], d["r"][4]))
EOF
done

# 再数一次"应答完一轮"日志，确认应答路径确实走过
for v in 0xFFFF 0x0000; do
    tag="${v#0x}"
    printf "  reply=%s 应答日志 %s 条\n" "$v" \
        "$(grep -c '应答完一轮' "$HOME/d300work/sr_$tag.log" 2>/dev/null || echo 0)"
done
