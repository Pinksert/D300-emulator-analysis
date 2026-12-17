#!/bin/bash
# probe_lcd.sh —— `d300_lcd` 显示控制器模型的**断言型** gate（带反向对照）
#
#   bash tools/probe_lcd.sh
#
# 为什么需要：`device_sensitivity.py` 的矩阵显示 `d300_lcd` 在黄金窗口里只被执行到一次
# "载入基址"，窗口外的 270 笔初始化在 35/35 里完全看不见 —— 也就是说这个模型
# 从加进来起只有"截图 + 一条日志"，**没有任何会响的断言**。
#
# 断言（三条都要成立）：
#   A. 开 D300_LCD=1 跑到 700k 步，日志必须出现 `FR-LCD: 固件编程几何 640x480`
#      —— 这条只有在**寄存器模型真的收到了固件那 270 笔写**时才可能出现；
#   B. 同一配置下 dump 必须落地且 steps >= 700000（证明"跑到了"，不是"没命中"）；
#   C. **反向对照**：不开 D300_LCD 时，同一日志**不得**出现该行（设备不在，写落进未映射）。
#      C 不成立就说明这个断言可能只是"日志里有句话"，不依赖模型。
set -u
mkdir -p "$HOME/d300work"
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FW="$SRC/data/B3000111.bin"
STEPS=700000

run_case() {              # $1=tag  $2=是否开 D300_LCD
    local tag="$1"
    local on="$2"
    local log="$HOME/d300work/lcd_$tag.log"
    local e=""
    [ "$on" = 1 ] && e="D300_LCD=1"
    rm -f "$log" "$HOME/d300work/lcd_$tag.json"
    # shellcheck disable=SC2086
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 $e \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/lcd_$tag.json" \
        -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
}

echo "== 开 D300_LCD=1 =="
run_case on 1
echo "== 关 D300_LCD（反向对照）=="
run_case off 0

python3 - <<'EOF'
import json, os, re

def info(tag):
    log = os.path.expanduser("~/d300work/lcd_%s.log" % tag)
    t = open(log, errors="ignore").read() if os.path.exists(log) else ""
    m = re.search(r"FR-LCD: 固件编程几何\s+(\d+)x(\d+)", t)
    j = os.path.expanduser("~/d300work/lcd_%s.json" % tag)
    steps = json.load(open(j))["steps"] if os.path.exists(j) else 0
    return (("%sx%s" % m.groups()) if m else None), steps, t.count("FR-LCD"), len(t)

geo_on, steps_on, lines_on, _ = info("on")
geo_off, steps_off, lines_off, _ = info("off")
print()
print("开  : 几何=%-9s steps=%-7d FR-LCD 行=%d" % (geo_on, steps_on, lines_on))
print("关  : 几何=%-9s steps=%-7d FR-LCD 行=%d" % (geo_off, steps_off, lines_off))
print()
ok_a = geo_on == "640x480"
ok_b = steps_on >= 700000
ok_c = geo_off is None
print("A 几何 640x480          : %s" % ("PASS" if ok_a else "FAIL"))
print("B 跑到 700k 步          : %s" % ("PASS" if ok_b else "FAIL"))
print("C 关掉时没有该行（对照）: %s" % ("PASS" if ok_c else "FAIL"))
print()
if ok_a and ok_b and ok_c:
    print("PASS：d300_lcd 的几何解码可断言，且该断言依赖设备真的在（反向对照成立）")
    raise SystemExit(0)
print("FAIL：d300_lcd 断言不成立（见上面三行）")
raise SystemExit(1)
EOF
