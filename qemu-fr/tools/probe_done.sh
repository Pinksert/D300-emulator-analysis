#!/bin/bash
# probe_done.sh —— `d300_done`（0x401C0078 完成位）的断言型 gate
#
#   bash tools/probe_done.sh
#
# 为什么需要：`device_sensitivity.py` 的矩阵把 `d300_done` 判为**35/35 盲**
# （黄金窗口里连基址都没构造过），而它唯一的使用者就是 vec 0x29 的 ISR：
#
#   0x1A5436  ldi:32 #0x401C0000, r5
#   0x1A543C  ldi:8   #0x78, r13
#   0x1A543E  lduh    r5, r4        ; r4 = u16[0x401C0078]   ← 设备在这里
#   0x1A5440  sth     r5, r4        ; 写回应答（读-清）
#   0x1A5446  and     #0x8000, r4
#   0x1A5448  beq  → 0x1A5458       ; bit15==0 → 什么都不做
#   0x1A544A  ...                   ; bit15==1 → set_flg(6, 0x10000)，放行 7 个任务
#
# 断言（三条，缺一不可）：
#   A. 开 D300_DONE=1 并注入 vec 0x29 → ISR **入口** 0x1A5432 至少 1 次（证明中断送达）；
#   B. 同一配置 → **bit15 支** 0x1A544A 至少 1 次（证明设备确实给了 bit15）；
#   C. **反向对照**：不开 D300_DONE 时，A 仍成立（中断照样送达）而 B 必须为 0
#      —— 否则说明 B 的命中跟设备无关。
#
# C 里" A 仍成立"是关键：它排除"没跑到"这种假阴性（本仓库踩过三次）。
set -u
mkdir -p "$HOME/d300work"
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FW="$SRC/data/B3000111.bin"
STEP=191621          # 注入点（应用区 I=1）
STEPS=230000

run_case() {             # $1=tag  $2=是否开 D300_DONE
    local tag="$1"
    local on="$2"
    local tr="$HOME/d300work/done_$tag.tr"
    local e=""
    [ "$on" = 1 ] && e="D300_DONE=1"
    rm -f "$tr" "$HOME/d300work/done_$tag.json"
    # shellcheck disable=SC2086
    env D300_DISPATCH=1 D300_EVT=1 D300_SER50_RDY7=1 D300_SER50_STS104=0x30 \
        D300_EXPEED=1 $e \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        -global fr-cpu.inject-at-step="$STEP" \
        -global fr-cpu.inject-vec=0x29 -global fr-cpu.inject-level=0x00 \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/done_$tag.json" \
        -display none -serial none -monitor none >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0)"
}

echo "== A/B：D300_DONE=1，注入 vec 0x29 =="; run_case on 1
echo "== C：不开 D300_DONE（反向对照），同样注入 =="; run_case off 0

python3 - <<'EOF'
import json, os

WANT = {0x1A5432: "ISR入口", 0x1A544A: "bit15 支", 0x1A5458: "无事件返回"}


def counts(tag):
    p = os.path.expanduser("~/d300work/done_%s.tr" % tag)
    c = {k: 0 for k in WANT}
    n = 0
    if os.path.exists(p):
        for line in open(p, errors="ignore"):
            f = line.split()
            if len(f) < 2:
                continue
            try:
                pc = int(f[1], 16)
            except ValueError:
                continue
            n += 1
            if pc in c:
                c[pc] += 1
    j = os.path.expanduser("~/d300work/done_%s.json" % tag)
    steps = json.load(open(j))["steps"] if os.path.exists(j) else 0
    return c, n, steps


on, n_on, s_on = counts("on")
off, n_off, s_off = counts("off")
print()
print("开  : " + "  ".join("%s=%d" % (v, on[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d" % (n_on, s_on))
print("关  : " + "  ".join("%s=%d" % (v, off[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d" % (n_off, s_off))
print()

ok_a = on[0x1A5432] >= 1
ok_b = on[0x1A544A] >= 1
ok_c = off[0x1A5432] >= 1 and off[0x1A544A] == 0
print("A 开设备时 ISR 入口 >=1        : %s" % ("PASS" if ok_a else "FAIL"))
print("B 开设备时 bit15 支 >=1        : %s" % ("PASS" if ok_b else "FAIL"))
print("C 关设备时 入口>=1 且 bit15==0 : %s" % ("PASS" if ok_c else "FAIL"))
print()
if ok_a and ok_b and ok_c:
    print("PASS：d300_done 的 bit15 确实放行 ISR，且该放行依赖设备存在（对照成立）")
    raise SystemExit(0)
print("FAIL：d300_done 断言不成立（见上面三行）")
raise SystemExit(1)
EOF
