#!/bin/bash
# probe_unlock_natural2.sh —— 验证「gate1 开了之后再来的 vec 0x2C 能自然放行任务 21」
#
#   bash tools/probe_unlock_natural2.sh [步数,默认 1300000]
#
# 上一支脚本查明（实证）：
#   * `0x1A3706` 在 step **633,729** 执行，其 `0x1A371A/0x1A3720` 把 `u8[desc+0x103]` 写成 **0xFF**
#     ⇒ 从那一刻起 gate1（`0x1A4924` 的 `beq:d`，判 `u8[desc+0x103]&8`）应当放行；
#   * 而 29 次 vec 0x2C 全发生在 269,274–565,279 —— **都在 gate1 打开之前**，所以全被跳过。
#
# 预测：**在 633,739 之后**再来一次 vec 0x2C（且事件字节 `u8[0x6B000034]` bit0=1），
#       ISR 就会走 0x1A4928 → … → **0x1A49EA `set_flg(7, 0x80000000>>8*ch)`** → 任务 21 被放行（循环头 >=2）。
#
# 做法：`inject-at-step=1200000`（属于空闲期）+ `inject-vec=0x2C`；
#       事件字节用 `poke-on-pc=0x407DC`（空闲自旋，1,027,718 之后反复命中）写 1。
# 对照：只注入不 poke 事件字节 → ISR 读到 0 → 不应调用 0x1A4902。
set -u
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1300000}"

run() {                 # $1=tag  $2=extra-gliobal 串
    local tag="$1"
    local extra="${2:-}"
    local tr="$HOME/d300work/ul2_$tag.tr"
    rm -f "$tr" "$HOME/d300work/ul2_$tag.json"
    # shellcheck disable=SC2086
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
        D300_SER50_IRQ=1 D300_DUAL60_RAM=1 \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        $extra \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/ul2_$tag.json" \
        -display none -serial none -monitor none >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0)"
}

INJ="-global fr-cpu.inject-at-step=1200000 -global fr-cpu.inject-vec=0x2C -global fr-cpu.inject-level=0x08"
POKE="-global fr-cpu.poke-on-pc=0x407DC -global fr-cpu.poke-set=6B000034:0100 -global fr-cpu.poke-max=64"

echo "== A 只在 1.2M 注入 vec0x2C（不 poke 事件字节）=="
run noev "$INJ"
echo "== B 注入 + poke 事件字节（0x6B000034=1）=="
run ev "$INJ $POKE"

python3 - <<'EOF'
import os

WANT = {0x42E72: "vec0x2C入口", 0x1A4924: "gate1判", 0x1A4928: "gate1通过",
        0x1A49EA: "set_flg(7,bit31)", 0x15C8DC: "任务21循环头"}


def load(tag):
    p = os.path.expanduser("~/d300work/ul2_%s.tr" % tag)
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


for t in ("noev", "ev"):
    pcs = load(t)
    c = {k: pcs.count(k) for k in WANT}
    print("%-5s 条数=%-8d %s" % (t, len(pcs),
                                 "  ".join("%s=%d" % (v, c[k]) for k, v in WANT.items())))
print()
ev = load("ev")
noev = load("noev")
ok = (ev.count(0x1A4928) >= 1 and ev.count(0x1A49EA) >= 1 and ev.count(0x15C8DC) >= 2)
print("B：gate1 通过>=1、set_flg(7,bit31)>=1、循环头>=2 : %s"
      % ("PASS" if ok else "FAIL"))
print("A（不 poke 事件字节）：0x1A49EA 应为 0 : %s"
      % ("PASS" if noev.count(0x1A49EA) == 0 else "FAIL"))
print()
if ok:
    print("PASS：gate1 打开后再来的 vec 0x2C 能经 0x1A49EA 自然放行任务 21")
    raise SystemExit(0)
print("FAIL：预测不成立（看上面的计数）")
raise SystemExit(1)
EOF
