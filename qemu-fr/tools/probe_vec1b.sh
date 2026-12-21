#!/bin/bash
# probe_vec1b.sh —— 0x60 事件字节的四方裁定（跨 QEMU/Oracle 断言闸门）
#
#   bash tools/probe_vec1b.sh
#
# 目的：`0x60` 在两侧模型里曾经含义不同（QEMU=d300_evt 事件字节 / Oracle=UART SSR
# 且复位成 TDRE 0x20），光看读回值不足以裁定。这里用**固件自己的 ISR** 当裁判：
#
#   0x12FDD0 dmovb #96 → r0 = u8[0x60]；`and #0xE0` 为 0 走 0x12FDEE（无事件）
#                                       非 0 走 0x12FDDA（有事件，随后 set_flg(3,0x20)）
#
# 四种配置各注入一次 vec 0x1B（step=191621，应用区 I=1），数两个分支各执行几次：
#   A) QEMU，不开 D300_EVT      → 0x60 是普通 RAM，应读回 0 ⇒ 无事件支
#   B) QEMU，开 D300_EVT=1      → 0x60 bit5 由设备持有 ⇒ 有事件支
#   C) Oracle（frbox）空闲      → SSR 复位已改为 0x00（与 QEMU 默认一致）⇒ 无事件支
#   D) Oracle 先塞 1 字节       → RDRF(bit6) 置位 ⇒ 有事件支
#
# ⚠ 证据边界（避免"射箭画靶子"）：
#   C/D 的 Oracle 侧 `dev_serial` SSR 复位值已在 2026-12-15 从 0x20 改成 0x00 以对齐
#   QEMU 默认（0x60 读 0），因此 **C 不是对"0x60 复位真值"的独立裁定**；本探针只能
#   证明：在该模型约定下，固件 ISR 的 `u8[0x60]&0xE0` 分支可由设备状态驱动；A/B 的
#   QEMU 开/关 D300_EVT 对照仍是独立的设备因果证据。硬件 0x60 复位值未获真机验证。
#
# 断言（四条全过才 PASS）：
#   A: 无事件=1 有事件=0   B: 有事件=1 无事件=0
#   C: 无事件=1 有事件=0   D: 有事件=1 无事件=0
#   四次 ISR 入口都=1、轨迹条数都=229999（防"没跑到"）
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export SRC="$(cd "$HERE/../.." && pwd)"
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p "$HOME/d300work"
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
FW="$SRC/data/B3000111.bin"
STEP=191621          # 注入点（应用区，I=1）
STEPS=230000         # 轨迹长度

run_qemu() {          # $1=tag  $2=是否开 D300_EVT(1/0)
    local tag="$1"
    local evt="$2"
    local tr="$HOME/d300work/v1b_$tag.tr"
    local e=""
    [ "$evt" = 1 ] && e="D300_EVT=1"
    rm -f "$tr"
    # shellcheck disable=SC2086
    env D300_BOOT_STUB=1 $e "$QEMU" -M d300-b -bios "$FW" \
        -global fr-cpu.trace-insn="$STEPS" -global fr-cpu.trace-file="$tr" \
        -global fr-cpu.inject-at-step="$STEP" \
        -global fr-cpu.inject-vec=0x1B -global fr-cpu.inject-level=0x00 \
        -global fr-cpu.dump-at-step="$STEPS" \
        -global fr-cpu.dump-file="$HOME/d300work/v1b_$tag.json" \
        -display none -serial none -monitor none >/dev/null 2>&1
    echo "  [qemu $tag] rc=$? 轨迹行=$(wc -l < "$tr" 2>/dev/null || echo 0)"
}

echo "== QEMU A：不开 D300_EVT =="; run_qemu A 0
echo "== QEMU B：D300_EVT=1 ==";   run_qemu B 1
echo "== Oracle C/D：raise_irq(0x1B)，C=不塞数据 / D=先塞 1 字节 =="
for TAG in C D; do
python3 - "$STEP" "$STEPS" "$TAG" <<'EOF'
import sys, os
step, steps, tag = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
sys.path.insert(0, os.path.join(os.environ["SRC"], "emu"))
from frbox.machine import create
m = create("d300-b"); m.reset(); m.load(os.path.join(os.environ["SRC"], "data", "B3000111.bin"))
cpu = m.cpu
cpu.trace_on = True
m.run(max_steps=step, stop_pcs=[], spin_guard=False)
if tag == "D":
    # 真塞一个接收字节 → 置 RDRF(bit6)。2026-12-16 F1 起串口中断线已接进
    # ICU（serial.irq = icu.raise_line），push_rx 自身就请求一次 vec 0x1B；
    # 不能再手工 raise_irq（否则重复注入两次 ISR，第二次 SSR 已被清）。
    m.serial.push_rx(0x41)
else:
    m.raise_irq(0x1B)
m.run(max_steps=steps - cpu.steps, stop_pcs=[], spin_guard=False)
pcs = [t[0] for t in cpu.trace]
open(os.path.expanduser("~/d300work/v1b_%s.tr" % tag), "w").write(
    "".join("%d %08x 0 0\n" % (i + 1, pc) for i, pc in enumerate(pcs)))
print("  [oracle %s] steps=%d 轨迹行=%d" % (tag, cpu.steps, len(pcs)))
EOF
done

python3 - <<'EOF'
import collections, os, sys
WANT = {0x12FDD0: "读0x60", 0x12FDDA: "有事件支", 0x12FDEE: "无事件支",
        0x12FE10: "reti", 0x12FDB4: "ISR入口"}
counts = {}
for tag, who in (("A", "QEMU 无EVT"), ("B", "QEMU EVT=1"),
                 ("C", "Oracle 空闲"), ("D", "Oracle 有数据")):
    p = os.path.expanduser("~/d300work/v1b_%s.tr" % tag)
    c = collections.Counter()
    n = 0
    if os.path.exists(p):
        for line in open(p, errors="ignore"):
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                pc = int(parts[1], 16)
            except ValueError:
                continue
            n += 1
            if pc in WANT:
                c[pc] += 1
    counts[tag] = (n, c)
    detail = "  ".join("%s=%d" % (v, c[k]) for k, v in WANT.items())
    print("%-11s 条数=%-7d %s" % (who, n, detail))

WANT_N = 229999
def check(tag, who, want_event):
    n, c = counts[tag]
    ev = c[0x12FDDA]
    no = c[0x12FDEE]
    ok = (n == WANT_N and c[0x12FDB4] == 1 and c[0x12FDD0] == 1 and
          (ev == 1 and no == 0 if want_event else ev == 0 and no == 1))
    print("%s %-11s 应走%s: %s" % (
        "PASS" if ok else "FAIL", who,
        "有事件支" if want_event else "无事件支", "PASS" if ok else "FAIL"))
    return ok

ok = True
ok &= check("A", "QEMU 无EVT", False)
ok &= check("B", "QEMU EVT=1", True)
ok &= check("C", "Oracle 空闲", False)
ok &= check("D", "Oracle 有数据", True)
print("0x60 事件字节四方检查通过（A/B 为 QEMU 设备开关因果对照；C/D 为与 QEMU 对齐后的共模契约，非硬件复位值独立证据）。" if ok
      else "0x60 事件字节四方裁定失败。")
sys.exit(0 if ok else 1)
EOF
