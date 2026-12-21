#!/bin/bash
# probe_dual60.sh —— `d300_dual60` 双通道控制器模型的断言型 gate（带反向对照）
#
#   bash tools/probe_dual60.sh
#
# 为什么需要：`d300_dual60.c` 是上一轮新增的正式器件模型（`D300_DUAL60_DEV=1` 建
# 0x60000000/0x61000000 两个通道，`D300_DUAL60_STATUS=<hex>` 驱动 `+0x100` 只读状态字节）。
# 它让自然链路第一次不靠 poke 就能走通，但 `device-acceptance.md` §13 的规矩是：
# **每个器件模型都得有一条会响、且能反向对照的断言**。
#
# 器件在链路上的位置（实证，见 results/analysis/natural_chain.md）：
#   0x1A36DA(ch) 读 u8[0x60000100] 的 bits[3:2] == 3
#     → tick 0x15CB52 的 0x15CBB2 把 u8[0x84A2] 置 1
#     → 任务 21 的 bit27 支 0x15D15C 判 u8[0x84A2] != 0 → 0x17339C/0x19A1CC/0x14F994 子系统
#
# 断言（四条，缺一不可）：
#   A. 开器件且 STATUS=0x8C：两次 evtat（bit31 @0x110000、bit27 @0x190000）后，
#      `0x15C8DC`（任务 21 循环头）>= 2 —— 证明两次唤醒都发生了（防"没跑到"）；
#   B. 同一配置：`0x15CBB2`（tick 写 u8[0x84A2]=1）>= 1 且 `0x17339C`（子系统）>= 1
#      —— 证明状态字节 0x8C 真的把链路推过了门；
#   C. **反向对照**：同一配置只把 `D300_DUAL60_STATUS` 改成 0x00（器件仍在）：
#      `0x15C8DC` 仍 >= 2（唤醒照旧）而 `0x15CBB2 == 0`、`0x17339C == 0`
#      —— 证明 B 的命中依赖状态字节，不是"注入本身就走到那"；
#   D. `FR-DUAL60` 日志中 `+0x100` 的读回值必须等于所设 STATUS（8C 全读 8C / 00 全读 00）。
set -u
mkdir -p "$HOME/d300work"
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1700000}"

run_case() {             # $1=tag  $2=STATUS(hex)  $3=是否开 DEV(1/0)
    local tag="$1"
    local st="$2"
    local dev="$3"
    local tr="$HOME/d300work/d60_$tag.tr"
    local log="$HOME/d300work/d60_$tag.log"
    local e=""
    [ "$dev" = 1 ] && e="D300_DUAL60_DEV=1 D300_DUAL60_STATUS=$st"
    rm -f "$tr" "$log" "$HOME/d300work/d60_$tag.json"
    # shellcheck disable=SC2086
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 $e \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        -global fr-cpu.evtat-on-pc=0x407DC \
        -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000" \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/d60_$tag.json" \
        -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
    echo "  [$tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0) 日志行=$(wc -l < "$log" 2>/dev/null || echo 0)"
}

echo "== A/B：D300_DUAL60_DEV=1 STATUS=0x8C =="; run_case on 0x8C 1
echo "== C：D300_DUAL60_DEV=1 STATUS=0x00（反向对照）=="; run_case zero 0x00 1

python3 - <<'EOF'
import json, os

WANT = {
    0x15C8DC: "循环头",
    0x15CBB2: "写84A2=1",
    0x17339C: "子系统入口",
    0x15D15C: "bit27支",
    0x19A1CC: "子系统2",
    0x14F994: "子系统3",
}


def counts(tag):
    p = os.path.expanduser("~/d300work/d60_%s.tr" % tag)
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
    j = os.path.expanduser("~/d300work/d60_%s.json" % tag)
    steps = json.load(open(j))["steps"] if os.path.exists(j) else 0
    log = os.path.expanduser("~/d300work/d60_%s.log" % tag)
    t = open(log, errors="ignore").read() if os.path.exists(log) else ""
    reads = t.count("读状态 +0x100 -> ")
    rd8c = t.count("读状态 +0x100 -> 0x8C")
    rd00 = t.count("读状态 +0x100 -> 0x00")
    return c, n, steps, (t.count("FR-DUAL60"), reads, rd8c, rd00)


on, n_on, s_on, d_on = counts("on")
zero, n_zero, s_zero, d_zero = counts("zero")
print()
print("开(0x8C): " + "  ".join("%s=%d" % (v, on[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d FR-DUAL60 行/读100/读8C/读00=%s" % (n_on, s_on, d_on))
print("零(0x00): " + "  ".join("%s=%d" % (v, zero[k]) for k, v in WANT.items())
      + "  轨迹=%d steps=%d FR-DUAL60 行/读100/读8C/读00=%s" % (n_zero, s_zero, d_zero))
print()

ok_a = on[0x15C8DC] >= 2 and s_on >= 1700000
ok_b = on[0x15CBB2] >= 1 and on[0x17339C] >= 1
ok_c = zero[0x15C8DC] >= 2 and zero[0x15CBB2] == 0 and zero[0x17339C] == 0
ok_d = (d_on[1] >= 1 and d_on[2] == d_on[1]
        and d_zero[1] >= 1 and d_zero[3] == d_zero[1])
print("A 开 0x8C：两次唤醒（循环头>=2）且跑满步数 : %s" % ("PASS" if ok_a else "FAIL"))
print("B 开 0x8C：写84A2>=1 且 子系统>=1          : %s" % ("PASS" if ok_b else "FAIL"))
print("C 改 0x00：循环头>=2 但 写84A2==0/子系统==0: %s" % ("PASS" if ok_c else "FAIL"))
print("D +0x100 的读回值就是 STATUS（8C全部读8C/00全部读00）: %s" % ("PASS" if ok_d else "FAIL"))
print()
if ok_a and ok_b and ok_c and ok_d:
    print("PASS：d300_dual60 的 +0x100 状态字节确实驱动链路，且该驱动依赖模型存在（对照成立）")
    raise SystemExit(0)
print("FAIL：d300_dual60 断言不成立（见上面四行）")
raise SystemExit(1)
EOF
