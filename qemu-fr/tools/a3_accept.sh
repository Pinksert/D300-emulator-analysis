#!/bin/bash
# a3_accept.sh —— 先回答一个问题：inject-at-step 到底有没有被受理？
#
# 做法：同一窗口（195000 步）跑 baseline 与注入两遍，比较**出现过的 PC 集合**。
# 注入了但没受理 ⇒ 两遍逐条相同（这正是之前 600 步窗口看到的现象）。
#
# 用法：bash tools/a3_accept.sh [inject_at] [steps]
set -u
AT="${1:-190789}"
STEPS="${2:-195000}"
LVL="${3:-0x00}"
VEC="${4:-0x3F}"
cd "$HOME/d300work" || exit 1

run() {   # $1=tag  其余=额外参数
    local tag=$1; shift
    # 必须与轨迹来源同配置（D300_DISPATCH 等），否则指令流对不上
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
    "$HOME/qemu/build-fr/qemu-system-fr" -M d300-b -bios B3000111.bin \
      -global "fr-cpu.trace-insn=$STEPS" \
      -global "fr-cpu.trace-file=$HOME/d300work/c_$tag.tr" \
      -global "fr-cpu.dump-at-step=$((STEPS + 8))" \
      -global "fr-cpu.dump-file=$HOME/d300work/c_$tag.json" \
      -display none -serial none -monitor none "$@" >/dev/null 2>&1
}

run base
run inj -global "fr-cpu.inject-at-step=$AT" \
        -global fr-cpu.inject-vec=$VEC -global fr-cpu.inject-level=$LVL

python3 - "$HOME/d300work/c_base.tr" "$HOME/d300work/c_inj.tr" "$AT" <<'EOF'
import sys

def pcs(path):
    out = []
    for line in open(path, errors="ignore"):
        p = line.split()
        if len(p) >= 2:
            try:
                out.append(int(p[1], 16))
            except ValueError:
                pass
    return out

a, b, at = pcs(sys.argv[1]), pcs(sys.argv[2]), sys.argv[3]
print("inject_at=%s  baseline %d 条  inject %d 条" % (at, len(a), len(b)))
sa, sb = set(a), set(b)
new = sorted(sb - sa)
print("只出现在注入版里的 PC：%d 个" % len(new))
for pc in new[:10]:
    print("   0x%08X" % pc)
same = a[:min(len(a), len(b))] == b[:min(len(a), len(b))]
print("前 %d 条逐条相同：%s" % (min(len(a), len(b)), same))
EOF
