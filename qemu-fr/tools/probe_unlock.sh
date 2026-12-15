#!/bin/bash
# probe_unlock.sh —— 复现「投 flag7 bit31 能把任务 21 唤醒一圈」（unlock_idle 的结论）
#
#   bash tools/probe_unlock.sh [步数,默认 1300000]
#
# 判据（三条）：
#   A 基线：循环头 0x15C8DC 只 1 次，之后 0x15CFEC 阻塞不再回；
#   B 投 bit31（evtat-on-pc=0x407DC evtat-set=110000:7:80000000）：0x15C8DC >= 2（第二圈）；
#   C 阴性对照：投一个不在图案里的位（7:4 = bit2）→ 与基线逐 PC 相同（0 新 PC）。
#
# ⚠️ evtat-set 里的 **step 是十六进制**（110000 = 1,114,112）。
# ⚠️ 火焰点必须用 0x407DC（空闲自旋）。用 0x4068A 会把固件打重启（见 unlock_idle.md）。
set -u
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1300000}"

run() {                 # $1=tag  $2=额外 -global 串（可为空）
    local tag="$1"
    local extra="${2:-}"
    local tr="$HOME/d300work/ulr_$tag.tr"
    rm -f "$tr" "$HOME/d300work/ulr_$tag.json"
    # shellcheck disable=SC2086
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        $extra \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/ulr_$tag.json" \
        -display none -serial none -monitor none >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0)"
}

echo "== A 基线 =="
run base ""
echo "== B 投 flag7 bit31（0x110000:7:80000000）=="
run bit31 "-global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=110000:7:80000000"
echo "== C 阴性对照：投 bit2（7:4，不在图案里）=="
run bit2 "-global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=110000:7:4"

python3 - <<'EOF'
import os

WANT = {0x15C8DC: "循环头", 0x15CFEC: "wai_flg(7)", 0x15CFF0: "唤醒后",
        0x407DC: "空闲自旋", 0x1A49EA: "set_flg(7,bit31)"}


def load(tag):
    p = os.path.expanduser("~/d300work/ulr_%s.tr" % tag)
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


d = {t: load(t) for t in ("base", "bit31", "bit2")}
print()
for t in ("base", "bit31", "bit2"):
    c = {k: d[t].count(k) for k in WANT}
    print("%-6s 条数=%-8d %s" % (t, len(d[t]),
                                 "  ".join("%s=%d" % (v, c[k]) for k, v in WANT.items())))
print()
base_set, b31_set, b2_set = set(d["base"]), set(d["bit31"]), set(d["bit2"])
print("B 相对 A 新增的 PC 数：%d" % len(b31_set - base_set))
print("C 相对 A 新增的 PC 数：%d（应为 0）" % len(b2_set - base_set))
print("C 与 A 逐条相同：%s" % (d["bit2"] == d["base"]))
print()
ok_a = d["base"].count(0x15C8DC) == 1
ok_b = d["bit31"].count(0x15C8DC) >= 2
ok_c = d["bit2"] == d["base"]
print("A 基线循环头=1   : %s" % ("PASS" if ok_a else "FAIL"))
print("B 投 bit31 后 >=2 : %s" % ("PASS" if ok_b else "FAIL"))
print("C 阴性对照 0 新 PC: %s" % ("PASS" if ok_c else "FAIL"))
print()
if ok_a and ok_b and ok_c:
    print("PASS：投 flag7 bit31 能唤醒任务 21 再走一圈；阴性对照证明是位本身起作用")
    raise SystemExit(0)
print("FAIL：解锁结论复现不出来")
raise SystemExit(1)
EOF
