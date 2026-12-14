#!/bin/bash
# probe_vec1b.sh —— 同一个 vec 0x1B，三方各走哪条支（0x60 语义裁定的行为级证据）
#
#   bash tools/probe_vec1b.sh
#
# 目的：`0x60` 在两侧模型里含义不同（QEMU=d300_evt 事件字节 / Oracle=UART SSR 且复位成 0x20），
# 光看读回值不足以裁定。这里用**固件自己的 ISR** 当裁判：
#
#   0x12FDD0 dmovb #96 → r0 = u8[0x60]；`and #0xE0` 为 0 走 0x12FDEE（无事件）
#                                       非 0 走 0x12FDDA（有事件，随后 set_flg(3,0x20)）
#
# 三种配置各注入一次 vec 0x1B（step=191621，应用区 I=1），数两个分支各执行几次：
#   A) QEMU，不开 D300_EVT      → 0x60 是普通 RAM，应读回 0 ⇒ 无事件支
#   B) QEMU，开 D300_EVT=1      → 0x60 bit5 由设备持有 ⇒ 有事件支
#   C) Oracle（frbox）          → SSR 复位 0x20（TDRE）⇒ 若模型如上所述，必然有事件支
#
# 判据：若 C 与 B 一致而与 A 不同，说明 Oracle **永远产生不出"无事件"这个正常空闲态**
# —— 那就是 Oracle 侧模型的问题（见 docs/insn-coverage.md §7.1 裁定）。
set -u
cd "$HOME/d300work" || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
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
    m.serial.push_rx(0x41)          # 真塞一个接收字节 → 应置 RDRF(bit6) → 有事件
m.raise_irq(0x1B)
m.run(max_steps=steps - cpu.steps, stop_pcs=[], spin_guard=False)
pcs = [t[0] for t in cpu.trace]
open(os.path.expanduser("~/d300work/v1b_%s.tr" % tag), "w").write(
    "".join("%d %08x 0 0\n" % (i + 1, pc) for i, pc in enumerate(pcs)))
print("  [oracle %s] steps=%d 轨迹行=%d" % (tag, cpu.steps, len(pcs)))
EOF
done

python3 - <<'EOF'
import collections, os
WANT = {0x12FDD0: "读0x60", 0x12FDDA: "有事件支", 0x12FDEE: "无事件支",
        0x12FE10: "reti", 0x12FDB4: "ISR入口"}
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
    detail = "  ".join("%s=%d" % (v, c[k]) for k, v in WANT.items())
    print("%-11s 条数=%-7d %s" % (who, n, detail))
EOF
