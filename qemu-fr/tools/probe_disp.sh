#!/bin/bash
# probe_disp.sh —— `d300_disp`（0x44 请求调度 / 0x3F4 优先级编码器）的断言型 gate
#
#   bash tools/probe_disp.sh
#
# 为什么需要：`device_sensitivity.py` 把 `d300_disp` 判为 35/35 盲（黄金窗口里
# 0 次引用 0x44/0x3F4）。它是"内核调度器能正确换任务"的前提：写 0x44=1 挂 vec 0x3F、
# 写 0 撤销请求；另一半 0x3F4/0x3FC 是优先级编码器。
#
# 断言（三条，缺一不可）：
#   A. 开 D300_DISPATCH=1 跑 300k 步：日志 `FR-DISP: 请求调度` >= 1 且
#      `FR-DISP: 撤销调度请求` >= 1（固件两种写都真的发生了）；
#   B. 同一配置跑满步数（防"没跑到"）；
#   C. **反向对照**：不开 D300_DISPATCH（同配置同步数）：两边都跑满 300k 步，
#      而 FR-DISP 行数为 0 —— 命中依赖模型存在。
#
# ⚠️ 如实记：`FR-DISP: 优先级查询` 在固件的**所有**已跑配置里都是 0（300k–2.4M 步、
#    ul_base / uln_devnat / d60_on … 当前固件路径没有观测点）。因此本 gate 后半段
#    调用 `tools/disp_regs_diff.py`：自制 FR 小程序直接访问 0x3F4/0x3FC 与 0x44，
#    做 QEMU vs Oracle 微差分（字写/逐字节/中途读/空洞越界/复位值/锁存）；固件路径
#    的查询计数仍打印出来，不隐藏。
set -u
mkdir -p "$HOME/d300work"
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FW="$SRC/data/B3000111.bin"
STEPS="${1:-300000}"

run_case() {             # $1=tag  $2=是否开 DISPATCH
    local tag="$1"
    local on="$2"
    local log="$HOME/d300work/disp_$tag.log"
    local e=""
    [ "$on" = 1 ] && e="D300_DISPATCH=1"
    rm -f "$log" "$HOME/d300work/disp_$tag.json"
    # shellcheck disable=SC2086
    env $e \
        "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/disp_$tag.json" \
        -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
    echo "  [$tag] rc=$? 日志行=$(wc -l < "$log" 2>/dev/null || echo 0)"
}

echo "== A/B：D300_DISPATCH=1 =="; run_case on 1
echo "== C：不开 D300_DISPATCH（反向对照）=="; run_case off 0

python3 - "$STEPS" <<'EOF'
import json, os, sys

STEPS = int(sys.argv[1])


def info(tag):
    log = os.path.expanduser("~/d300work/disp_%s.log" % tag)
    t = open(log, errors="ignore").read() if os.path.exists(log) else ""
    j = os.path.expanduser("~/d300work/disp_%s.json" % tag)
    steps = json.load(open(j))["steps"] if os.path.exists(j) else 0
    return (t.count("FR-DISP: 请求调度"), t.count("FR-DISP: 撤销调度请求"),
            t.count("FR-DISP: 优先级查询"), steps, t.count("FR-DISP"))


req_on, can_on, pri_on, s_on, n_on = info("on")
req_off, can_off, pri_off, s_off, n_off = info("off")
print()
print("开: 请求调度=%-4d 撤销=%-4d 优先级查询=%-3d steps=%-7d FR-DISP行=%d"
      % (req_on, can_on, pri_on, s_on, n_on))
print("关: 请求调度=%-4d 撤销=%-4d 优先级查询=%-3d steps=%-7d FR-DISP行=%d"
      % (req_off, can_off, pri_off, s_off, n_off))
print()

ok_a = req_on >= 1 and can_on >= 1
ok_b = s_on >= STEPS
ok_c = s_off >= STEPS and req_off == 0 and can_off == 0 and n_off == 0
print("A 开：请求调度>=1 且 撤销>=1        : %s" % ("PASS" if ok_a else "FAIL"))
print("B 开：跑满 %d 步                    : %s" % (STEPS, "PASS" if ok_b else "FAIL"))
print("C 关：跑满步数且 FR-DISP 全 0（对照）: %s" % ("PASS" if ok_c else "FAIL"))
print()
if pri_on == 0:
    print("（观察，非判据）优先级查询=0：0x3F4/0x3FC 编码器这半边目前没有观测点")
print()
if ok_a and ok_b and ok_c:
    print("PASS：d300_disp 的 0x44 请求/撤销调度确实被固件走到，且命中依赖模型存在（反向对照成立）")
    raise SystemExit(0)
print("FAIL：d300_disp 断言不成立（见上面三行）")
raise SystemExit(1)
EOF
fw_rc=$?

# 固件路径走不到 0x3F4/0x3FC 编码器半边（查询恒 0）；用自制 FR 小程序直接访问设备寄存器
# 做 QEMU vs Oracle 微差分（字写/逐字节写/中途读/空洞越界/复位值/0x44 锁存）。
echo
echo "== 优先级编码器 / 0x44 锁存微差分（QEMU vs Oracle，D300_DISPATCH=1 / dispatch=True）=="
python3 "$SRC/qemu-fr/tools/disp_regs_diff.py"
reg_rc=$?

if [ "$fw_rc" -eq 0 ] && [ "$reg_rc" -eq 0 ]; then
    echo "PASS：d300_disp 固件 0x44 链路 + 0x3F4/0x3FC 编码器微差分全部通过"
    exit 0
fi
echo "FAIL：d300_disp gate 失败（固件检查 rc=$fw_rc，寄存器微差分 rc=$reg_rc）"
exit 1
