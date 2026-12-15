#!/bin/bash
# probe_record_chain.sh —— 记录链（0x198670 → 0x198692 → 0x1986A4 → 0x198728）的
# SER50 STS107 bit3 门控 A/B
#
#   bash tools/probe_record_chain.sh
#
# 背景（docs/realos-dispatch.md §85 / §89）：
#   0x198670 是记录链总入口，第一道门读 u8[0x50000107] 的 bit3（`btstl #0x8`）。
#   这个字节固件从不写，只能由器件模型驱动（D300_SER50_STS107）。
#   本脚本在"自然链路"配置（dual60 STATUS=0x8C + bit31/bit27 两次事件）上
#   对比 STS107=0x08 与 0x00，验证：
#   A. 开 STS107=0x08：记录链**第一次自然**过第一道门（0x198692 >= 1），
#      并走到第二道门 0x198698（u8[0x9F5A1068] bit7，仍为 0 → 0x1986A4 == 0）；
#   B. 关 STS107（=0）：0x198686 照样被走到（防"没跑到"），但 0x198692 == 0。
#
# 说明：第二道门之后要 `poke 9F5A1068:8000` 才通（§85.5 / §89.3）；本脚本只测
# 器件模型能自然打开的那一道门（STS107 bit3），不 poke。
set -u
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-2400000}"

run_case() {             # $1=tag  $2=STS107(hex or empty)
    local tag="$1"
    local sts="$2"
    local tr="$HOME/d300work/rec_$tag.tr"
    local log="$HOME/d300work/rec_$tag.log"
    local e=""
    [ -n "$sts" ] && e="D300_SER50_STS107=$sts"
    rm -f "$tr" "$log" "$HOME/d300work/rec_$tag.json"
    # shellcheck disable=SC2086
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 $e \
        D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        -global fr-cpu.evtat-on-pc=0x407DC \
        -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000" \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/rec_$tag.json" \
        -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0)"
}

echo "== A：STS107=0x08（bit3 置位）=="; run_case on 0x08
echo "== B：STS107 不设（反向对照）=="; run_case off ""

python3 - "$STEPS" <<'EOF'
import json, os, sys

STEPS = int(sys.argv[1])
WANT = {
    0x198670: "记录链入口",
    0x198686: "门1判(btstl)",
    0x198692: "过门1",
    0x198698: "门2判",
    0x1986A4: "过门2",
    0x198728: "198728",
}


def counts(tag):
    p = os.path.expanduser("~/d300work/rec_%s.tr" % tag)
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
    j = os.path.expanduser("~/d300work/rec_%s.json" % tag)
    steps = json.load(open(j))["steps"] if os.path.exists(j) else 0
    return c, n, steps


on, n_on, s_on = counts("on")
off, n_off, s_off = counts("off")
print()
print("开(0x08): " + "  ".join("%s=%d" % (v, on[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d" % (n_on, s_on))
print("关(不设): " + "  ".join("%s=%d" % (v, off[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d" % (n_off, s_off))
print()

ok_a = (on[0x198692] >= 1 and on[0x1986A4] == 0
        and s_on >= STEPS)
ok_b = (off[0x198686] >= 1 and off[0x198692] == 0
        and s_off >= STEPS)
print("A 开：门1 自然通过(>=1) 且门2 仍 0      : %s" % ("PASS" if ok_a else "FAIL"))
print("B 关：门1 走到但未通过(==0) 且跑满步数  : %s" % ("PASS" if ok_b else "FAIL"))
print()
if ok_a and ok_b:
    print("PASS：记录链第一道门由 SER50 STS107 bit3 自然控制（反向对照成立）")
    raise SystemExit(0)
print("FAIL：记录链门控断言不成立（见上面两行）")
raise SystemExit(1)
EOF
