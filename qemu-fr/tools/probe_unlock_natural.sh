#!/bin/bash
# probe_unlock_natural.sh —— 自然唤醒路径：开 `D300_SER50_IRQ` 后 vec 0x2C 的 ISR 会不会
# 走到 `0x1A49EA`（set_flg(7, bit31/23)）从而把任务 21 放行。
#
#   bash tools/probe_unlock_natural.sh [步数,默认 1500000]
#
# 依据（反汇编 0x1A49C0–0x1A49EC）：
#   0x1A49CA lsl #3,r0         ; r0 = ch*8
#   0x1A49CC ldi:8 #7,r4       ; flag id 7
#   0x1A49CE ldi:32 #0x20000000,r5 ; lsr r0,r5 → set_flg(7, 0x20000000>>(8*ch))  @0x1A49DA
#   0x1A49DE ldi:32 #0x80000000,r5 ; lsr r0,r5 → set_flg(7, 0x80000000>>(8*ch))  @0x1A49EA
# 而 0x88880018（任务 21 等的图案）含 bit31 与 bit23 ⇒ ch0 的第二个 set_flg 正好放行。
#
# 对照：不开 D300_SER50_IRQ 时，vec 0x2C 不请求 ⇒ ISR 不跑 ⇒ 0x1A49EA 应为 0。
set -u
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1500000}"

run() {               # $1=tag  $2=是否开 SER50_IRQ
    local tag="$1"
    local on="$2"
    local tr="$HOME/d300work/uln_$tag.tr"
    local e=""
    [ "$on" = 1 ] && e="D300_SER50_IRQ=1"
    rm -f "$tr" "$HOME/d300work/uln_$tag.json"
    # shellcheck disable=SC2086
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 $e \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/uln_$tag.json" \
        -display none -serial none -monitor none >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0)"
}

echo "== A 不开 SER50_IRQ（对照）=="; run off 0
echo "== B 开 SER50_IRQ=1 ==";        run on 1

python3 - <<'EOF'
import os

WANT = {0x42E72: "vec0x2C入口", 0x1A4902: "SER事件处理", 0x1A49EA: "set_flg(7,bit31)",
        0x15C8DC: "任务21循环头", 0x15CFEC: "wai_flg(7)"}


def load(tag):
    p = os.path.expanduser("~/d300work/uln_%s.tr" % tag)
    pcs = []
    if os.path.exists(p):
        for line in open(p, errors="ignore"):
            f = line.split()
            if len(f) >= 2:
                try:
                    pcs.append(int(f[1], 16))
                except ValueError:
                    pass
    return pcs


for t in ("off", "on"):
    pcs = load(t)
    c = {k: pcs.count(k) for k in WANT}
    print("%-4s 条数=%-8d %s" % (t, len(pcs),
                                 "  ".join("%s=%d" % (v, c[k]) for k, v in WANT.items())))
print()
off, on = load("off"), load("on")
ok_a = off.count(0x1A49EA) == 0 and off.count(0x42E72) == 0
ok_b = on.count(0x42E72) >= 1 and on.count(0x1A49EA) >= 1
ok_c = on.count(0x15C8DC) >= 2
print("A 不开时 vec0x2C/0x1A49EA 都为 0 : %s" % ("PASS" if ok_a else "FAIL"))
print("B 开后 ISR 跑到 0x1A49EA        : %s" % ("PASS" if ok_b else "FAIL"))
print("C 任务21 循环头 >=2（真被放行）  : %s" % ("PASS" if ok_c else "FAIL"))
print()
if ok_a and ok_b and ok_c:
    print("PASS：自然路径成立 —— vec0x2C 的 ISR 跑到底就会 set_flg(7,bit31) 放行任务 21")
    raise SystemExit(0)
print("FAIL：自然路径没走通（看上面三行各自是 0 还是非 0）")
raise SystemExit(1)
EOF
