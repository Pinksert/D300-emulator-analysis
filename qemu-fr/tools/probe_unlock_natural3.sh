#!/bin/bash
# probe_unlock_natural3.sh —— 验证「gate1 已开（step 633,729）后，vec 0x2C 能自然走到 set_flg(7,bit31) 并唤醒任务 21」
#
# 背景（前轮实证）：
#   * 29 次 vec 0x2C 全发生在 step 269k–565k，而 0x1A3706 在 step 633,729 才把
#     u8[0x60000103] 写成 0xFF ⇒ gate1（0x1A4924 beq:d 判 &8）到那时才打开。
#   * 上一轮用 inject-at-step=1,200,000 注入失败，不是注入机制坏，而是那条
#     insn_count 恰好落在 tick ISR 里（pc=0x40b6a），I/ILM 门槛丢弃。
#   * 本轮改在「空闲自旋 0x407DC」的 insn_count 上注入（PS=0x001f0030：I=1、ILM=0x1F）。
#   * ISR 0x42E72 读 u8[0x6B000034] 的 bit0 才调 0x1A4902；该字节平时=0（读清），
#     所以加默认关测试开关 D300_SER50_EVT_WR=1，用 poke 在空闲时写入 0x01。
#
# 判据（三条）：
#   A 基线（同配置、无注入无 poke）：0x42E72=29（历史事件）、0x1A4928=0、0x1A49EA=0、循环头 0x15C8DC=1
#   B 注入+事件字节=1：0x42E72>=30、0x1A4928>=1（gate1 通过）、0x1A49EA>=1（set_flg(7,bit31)）、
#     **0x15C8DC>=2**（任务 21 被自然唤醒、跑第二圈）
#   C 阴性对照（注入但事件字节=0，不 poke）：0x42E72>=30 但 0x1A4902 不增、0x1A49EA=0、循环头仍 1
#
# 用法：bash tools/probe_unlock_natural3.sh [步数,默认 1400000]
set -u
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1400000}"

run() {                 # $1=tag $2=extra-globals $3=extra-env
    local tag="$1"
    local extra="${2:-}"
    local xenv="${3:-}"
    local tr="$HOME/d300work/uln3_$tag.tr"
    local log="$HOME/d300work/uln3_$tag.log"
    rm -f "$tr" "$log" "$HOME/d300work/uln3_$tag.json"
    # shellcheck disable=SC2086
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
        D300_SER50_IRQ=1 D300_DUAL60_RAM=1 $xenv \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        $extra \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/uln3_$tag.json" \
        -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0) 日志行=$(wc -l < "$log" 2>/dev/null || echo 0)"
}

echo "== A 基线（同配置，不注入不 poke）=="
run base ""

# 从 A 的轨迹里挑一个落在空闲自旋 0x407DC、且离 1,030,000 之后的 insn_count 作注入点
IC=$(python3 - <<'EOF'
ic = []
import os
for line in open(os.path.join(os.path.expanduser("~"), "d300work", "uln3_base.tr"), errors="ignore"):
    x = line.split()
    if len(x) >= 4:
        try:
            n = int(x[0]); pc = int(x[1], 16)
        except ValueError:
            continue
        if pc == 0x407DC and n > 1030000:
            ic.append(n)
            if len(ic) >= 20:
                break
print(ic[0] if ic else 0)
EOF
)
echo "  注入点 insn_count = $IC"
if [ "${IC:-0}" -eq 0 ]; then
    echo "  找不到空闲自旋 insn_count，退出"; exit 1
fi

echo "== B 注入 vec0x2C + 事件字节=1（EVT_PIN=9c400:1，gate1 开后钉住 bit0）=="
run inj_ev \
    "-global fr-cpu.inject-at-step=$IC -global fr-cpu.inject-vec=0x2C -global fr-cpu.inject-level=0x08" \
    "D300_SER50_EVT_WR=1 D300_SER50_EVT_PIN=9c400:1"

echo "== C 阴性对照：注入 vec0x2C 但事件字节=0（不 poke，EVT_WR 仍开）=="
run inj_noev \
    "-global fr-cpu.inject-at-step=$IC -global fr-cpu.inject-vec=0x2C -global fr-cpu.inject-level=0x08" \
    "D300_SER50_EVT_WR=1"

python3 - <<'EOF'
import os, collections

WANT = {0x42E72: "vec2C入口", 0x1A4902: "ISR子函数", 0x1A4924: "gate1判",
        0x1A4928: "gate1通过", 0x1A49EA: "set_flg7_bit31", 0x15C8DC: "任务21循环头",
        0x15CFEC: "wai_flg7", 0x15CFF0: "唤醒后", 0x1A3706: "写+103装配"}


def stats(tag):
    p = os.path.expanduser("~/d300work/uln3_%s.tr" % tag)
    c = collections.Counter()
    n = 0
    if os.path.exists(p):
        for line in open(p, errors="ignore"):
            x = line.split()
            if len(x) >= 2:
                try:
                    pc = int(x[1], 16)
                except ValueError:
                    continue
                n += 1
                if pc in WANT:
                    c[pc] += 1
    return n, c


for tag in ("base", "inj_ev", "inj_noev"):
    n, c = stats(tag)
    print("%-8s 条=%-8d %s" % (tag, n, "  ".join("%s=%d" % (WANT[k], c[k]) for k in WANT)))

# 注入落地证据：日志里有没有 "注入请求 vec=0x2C"
log = os.path.expanduser("~/d300work/uln3_inj_ev.log")
if os.path.exists(log):
    hits = [ln.strip() for ln in open(log, errors="ignore") if "注入请求" in ln or "EVT_WR" in ln]
    print("inj_ev 日志相关行（前 6）:")
    for h in hits[:6]:
        print("  " + h)
EOF
