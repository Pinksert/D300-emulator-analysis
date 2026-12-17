#!/bin/bash
# probe_dev5c.sh —— `d300_dev5c`（0x5C002000 门铃/完成器件）的断言型 gate（带反向对照）
#
#   bash tools/probe_dev5c.sh
#
# 为什么需要：`device_sensitivity.py` 把 `d300_dev5c` 判为 35/35 盲（黄金窗口里
# 一次都没构造基址）。它是任务 17 那条链的完成事件源：
#
#   任务 17 → 0x138432 → 0x1A4B42 → 0x1A4B88（wai_sem(34) → clr_flg(17,0xFD)
#            → twai_flg(17, ptn=2, mode=2, timeout) → sig_sem(34)）
#   写 0x5C002000 命令 0x52 = 门铃 → 请求 vec 0x33（ISR 0x1A4C3E）
#   ISR 判 u16[0x5C002000]&8 完成位 / u8[0x5C002001]&0x30 → set_flg(17,0x2) @0x1A4CAC
#
# 断言（三条，缺一不可）：
#   A. 开 D300_DEV5C=1：vec 0x33 的 ISR 入口 `0x1A4C3E` >= 1（证明门铃确实触发了中断）；
#   B. 同一配置：set_flg 站点 `0x1A4CAC` >= 1（证明 ISR 走到了放行那一步）；
#   C. **反向对照**：不开 D300_DEV5C（同配置同步数）：
#      `0x1A4B88`（任务 17 的等待点）两边都 >= 1（**防"没跑到"**：两边都确实走到了等待），
#      而 `0x1A4C3E == 0` 且 `0x1A4CAC == 0` —— 命中依赖器件存在。
set -u
mkdir -p "$HOME/d300work"
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1500000}"

run_case() {             # $1=tag  $2=是否开 DEV5C
    local tag="$1"
    local on="$2"
    local tr="$HOME/d300work/d5c_$tag.tr"
    local log="$HOME/d300work/d5c_$tag.log"
    local e=""
    [ "$on" = 1 ] && e="D300_DEV5C=1"
    rm -f "$tr" "$log" "$HOME/d300work/d5c_$tag.json"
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
        -global fr-cpu.dump-file="$HOME/d300work/d5c_$tag.json" \
        -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0) 日志行=$(wc -l < "$log" 2>/dev/null || echo 0)"
}

echo "== A/B：D300_DEV5C=1 =="; run_case on 1
echo "== C：不开 D300_DEV5C（反向对照）=="; run_case off 0

python3 - <<'EOF'
import json, os

WANT = {
    0x1A4B88: "任务17等待点",
    0x1A4C3E: "vec33 ISR入口",
    0x1A4CAC: "set_flg(17,2)",
    0x1A4C62: "判完成位",
}


def counts(tag):
    p = os.path.expanduser("~/d300work/d5c_%s.tr" % tag)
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
    j = os.path.expanduser("~/d300work/d5c_%s.json" % tag)
    steps = json.load(open(j))["steps"] if os.path.exists(j) else 0
    log = os.path.expanduser("~/d300work/d5c_%s.log" % tag)
    t = open(log, errors="ignore").read() if os.path.exists(log) else ""
    return c, n, steps, t.count("FR-DEV5C")


on, n_on, s_on, g_on = counts("on")
off, n_off, s_off, g_off = counts("off")
print()
print("开: " + "  ".join("%s=%d" % (v, on[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d FR-DEV5C行=%d" % (n_on, s_on, g_on))
print("关: " + "  ".join("%s=%d" % (v, off[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d FR-DEV5C行=%d" % (n_off, s_off, g_off))
print()

ok_a = on[0x1A4C3E] >= 1 and s_on >= 1500000
ok_b = on[0x1A4CAC] >= 1
ok_c = (off[0x1A4B88] >= 1 and off[0x1A4C3E] == 0 and off[0x1A4CAC] == 0
        and on[0x1A4B88] >= 1)
print("A 开：ISR 入口>=1 且跑满步数          : %s" % ("PASS" if ok_a else "FAIL"))
print("B 开：set_flg 站点>=1                 : %s" % ("PASS" if ok_b else "FAIL"))
print("C 关：两边都到等待点，但 ISR/set_flg==0: %s" % ("PASS" if ok_c else "FAIL"))
print()
if ok_a and ok_b and ok_c:
    print("PASS：d300_dev5c 的门铃确实触发 vec 0x33 并走到 set_flg(17,2)（反向对照成立）")
    raise SystemExit(0)
print("FAIL：d300_dev5c 断言不成立（见上面三行）")
raise SystemExit(1)
EOF
