#!/bin/bash
# probe_record_writer.sh —— 记录链硬门 `u8[0x9F5A310B]` 的**自然写者** A/B
#
#   bash tools/probe_record_writer.sh
#
# 背景（results/analysis/record_writer.md §一/§六）：
#   `u8[0x9F5A310B]` 的唯一写者是 `0x19930A`（函数 `0x199272` 内）。
#   `0x199272` 的唯一调用点 `0x1982BC` 在 `0x198272` 里，入口先做
#   `pol_flg(14, bit25=0x02000000, 2)`；未命中就跳 `0x1982DA`（永远到不了 call）。
#   实测：补上 flag 14 bit25 + `u8[0x9F5A1069]!=0` + `u8[0x9F5A0D42] bit7`
#   后函数被调用并写了 310B=1；其后 `0x198728` 过 310B 门，但仍卡在
#   `u8[0x9F5A0D51]∈{2,3}` / `u8[0x9F5A0D00]=0xD`（§89.1）。
#
# 断言（三条）：
#   A. 开（加 evtat flag14 bit25）：`0x19930A` >= 1 且 `0x1982BC` >= 1；
#   B. 关（去掉 bit25，其余 poke 相同）：`0x1982BC == 0` 且 `0x19930A == 0`，
#      而 `0x198272` 照常执行（>=1，防"没跑到"）；
#   C. 两边都跑满 STEPS 步（dump 落地）。
#
# 注意：poke 写的是 16 位对齐字：`9F5A1068:8001` = 高字节 `0x80`（1068 bit7，开 gate2）
#       + 低字节 `0x01`（1069=1）。**不能**写奇地址 `9F5A1069:0001`——那会置 106A=1，
#       而 106A=1 会让运行不在 dump-at-step 停机（见报告 §六.2）。
set -u
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-2800000}"

run_case() {             # $1=tag  $2=是否加 flag14 bit25 evtat (1/0)
    local tag="$1"
    local on="$2"
    local tr="$HOME/d300work/rw_$tag.tr"
    local ev="110000:7:80000000,190000:7:8000000"
    [ "$on" = 1 ] && ev="$ev,1B0000:E:2000000"
    rm -f "$tr" "$HOME/d300work/rw_$tag.json"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
        D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        -global fr-cpu.poke-on-pc=0x407DC \
        -global "fr-cpu.poke-set=9F5A1068:8001,9F5A0D42:8000" \
        -global fr-cpu.poke-max=4000000 \
        -global fr-cpu.evtat-on-pc=0x407DC \
        -global "fr-cpu.evtat-set=$ev" \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/rw_$tag.json" \
        -display none -serial none -monitor none >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0)"
}

echo "== A：加 flag14 bit25 + poke 1068:8001/0D42:8000 =="; run_case on 1
echo "== B：去掉 bit25（反向对照，其余相同）=="; run_case off 0

python3 - "$STEPS" <<'EOF'
import json, os, sys

STEPS = int(sys.argv[1])
WANT = {
    0x198272: "198272入口",
    0x1982BC: "call199272",
    0x199296: "读310B",
    0x19930A: "写310B=1",
    0x198670: "记录链入口",
    0x1986A4: "过门2",
    0x198728: "198728",
    0x19878C: "19878C",
}


def counts(tag):
    p = os.path.expanduser("~/d300work/rw_%s.tr" % tag)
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
    j = os.path.expanduser("~/d300work/rw_%s.json" % tag)
    steps = json.load(open(j))["steps"] if os.path.exists(j) else 0
    return c, n, steps


on, n_on, s_on = counts("on")
off, n_off, s_off = counts("off")
print()
print("开: " + "  ".join("%s=%d" % (v, on[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d" % (n_on, s_on))
print("关: " + "  ".join("%s=%d" % (v, off[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d" % (n_off, s_off))
print()

ok_a = on[0x19930A] >= 1 and on[0x1982BC] >= 1 and on[0x198728] >= 1
ok_b = (on[0x198272] >= 1 and off[0x198272] >= 1
        and off[0x1982BC] == 0 and off[0x19930A] == 0)
ok_c = s_on >= STEPS and s_off >= STEPS
print("A 开：0x1982BC>=1 且 0x19930A>=1       : %s" % ("PASS" if ok_a else "FAIL"))
print("B 关：入口照常但 0x1982BC==0/310A==0   : %s" % ("PASS" if ok_b else "FAIL"))
print("C 两边都跑满 %d 步                    : %s" % (STEPS, "PASS" if ok_c else "FAIL"))
print()
if ok_a and ok_b and ok_c:
    print("PASS：flag14 bit25 是 0x199272→0x19930A 写 310B=1 的必要前置（反向对照成立）")
    raise SystemExit(0)
print("FAIL：记录链写者断言不成立（见上面三行）")
raise SystemExit(1)
EOF
