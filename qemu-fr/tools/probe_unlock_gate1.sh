#!/bin/bash
# probe_unlock_gate1.sh —— 自然唤醒的第二道门：`u8[0x60000103] & 8` 谁来置？
#
#   bash tools/probe_unlock_gate1.sh [步数,默认 1500000]
#
# 反汇编（0x1A4902 的 ISR 主体）：
#   0x1A491A ldi:20 #0x103,r13 ; 0x1A491E ldub r11,r10  ; r10 = u8[desc+0x103]
#   0x1A4920 ldi:8 #0x8,r0      ; 0x1A4922 and r10,r0
#   0x1A4924 beq:d → 0x1A49EE   ; **bit3==0 就整段跳过**
#   0x1A4926 … 0x1A49CA … 0x1A49EA set_flg(7, 0x80000000>>(8*ch))   ← 放行任务 21 的那一句
#
# ⇒ 只有 `u8[desc+0x103] & 8 != 0` 时 ISR 才会走到 set_flg(7,bit31)。
# 本轮测：开 SER50_IRQ=1 的前提下，把 u8[0x60000100] 摆成几种值（0C/8C/不摆），
# 看 gate1 会不会被打开、0x1A49EA 会不会响、任务 21 循环头是否到 2。
set -u
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1500000}"

run() {                 # $1=tag  $2=poke值（空=不摆）
    local tag="$1"
    local val="${2:-}"
    local tr="$HOME/d300work/ulg_$tag.tr"
    local poke=()
    if [ -n "$val" ]; then
        poke=(-global fr-cpu.poke-on-pc=0x4068A -global "fr-cpu.poke-set=60000100:$val" -global fr-cpu.poke-max=40000000)
    fi
    rm -f "$tr" "$HOME/d300work/ulg_$tag.json"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 D300_SER50_IRQ=1 \
        D300_DUAL60_RAM=1 \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        "${poke[@]}" \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/ulg_$tag.json" \
        -display none -serial none -monitor none >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0)"
}

echo "== none：不摆 60000100 =="; run none ""
echo "== 0C：poke 60000100:0C00 =="; run v0c "0C00"
echo "== 8C：poke 60000100:8C00 =="; run v8c "8C00"

python3 - <<'EOF'
import os

# ⚠️ 0x1A4924 是 `beq:d`，它的**延迟槽**是 0x1A4926（总是执行）——
#    真"过门"的判据是 **0x1A4928**（延迟槽之后才到的第一条）。
WANT = {0x1A4924: "gate1判(beq)", 0x1A4928: "gate1通过", 0x1A49EA: "set_flg(7,bit31)",
        0x1A3706: "启动装配", 0x15C8DC: "任务21循环头", 0x42E72: "vec0x2C入口"}


def load(tag):
    p = os.path.expanduser("~/d300work/ulg_%s.tr" % tag)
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


for t in ("none", "v0c", "v8c"):
    pcs = load(t)
    c = {k: pcs.count(k) for k in WANT}
    print("%-5s 条数=%-8d %s" % (t, len(pcs),
                                 "  ".join("%s=%d" % (v, c[k]) for k, v in WANT.items())))
print()
print("说明：gate1 通过 = 0x1A4928 被执行（0x1A4926 只是 beq:d 的延迟槽，总是执行，不能当判据）")
EOF
