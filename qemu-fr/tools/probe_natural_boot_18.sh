#!/usr/bin/env bash
# probe_natural_boot_18.sh —— 验证自然启动组合下 RealOS 18/29 任务与核心外设链路
#
# 组合：D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1
#       D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C + tick-every=10000 (10M 步)
# 断言：
#   1. FR-SER50 ch0 自然收到 16 位字 0x2000 并读回事件字节 0x6B000034 -> 0x01
#   2. FR-DUAL60 ch0/ch1 完成初始化且 ch0 读回 +0x100 -> 0x8C
#   3. FR-DISP 调度次数 >= 1100
#   4. 0x68000000 内核 RAM 中非 DORMANT 任务 == 18（17 个等待态应用任务 + Task 29 空闲）
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
BIOS="${BIOS:-$ROOT/data/B3000111.bin}"
STEPS="${STEPS:-10000000}"

if [ ! -x "$QEMU" ]; then
    echo "FAIL: qemu-system-fr not found at $QEMU" >&2
    exit 2
fi
if [ ! -f "$BIOS" ]; then
    echo "FAIL: B3000111.bin not found at $BIOS" >&2
    exit 2
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

D300_DISPATCH=1 \
D300_EXPEED_PORTS=1 \
D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 \
D300_DUAL60_STATUS=0x8C \
timeout "${TIMEOUT:-30}" "$QEMU" \
    -M d300-b -bios "$BIOS" -display none -serial none -monitor none \
    -d unimp -D "$TMP/unimp.log" \
    -global fr-cpu.tick-every=10000 \
    -global fr-cpu.dump-at-step="$STEPS" \
    -global fr-cpu.dump-file="$TMP/dump.txt" \
    -global fr-cpu.memdump-addr=0x68000000 \
    -global fr-cpu.memdump-len=2048 \
    -global fr-cpu.memdump-file="$TMP/kern.bin" \
    </dev/null >/dev/null 2>&1

python3 - "$TMP/unimp.log" "$TMP/kern.bin" << 'PY'
import sys

log_path, kern_path = sys.argv[1], sys.argv[2]
with open(log_path, "r", errors="replace") as f:
    log = f.read()
with open(kern_path, "rb") as f:
    k = f.read()

def u32(off):
    return int.from_bytes(k[off:off + 4], "big")

disp_cnt = log.count("FR-DISP:")
ser_word = "FR-SER50: ch0 收到 16 位字 0x2000" in log
ser_evt = "FR-SER50: 读事件字节 0x6B000034 -> 0x01" in log
d60_init = "FR-DUAL60: ch0 写 off=0x002 val=0x82" in log and "FR-DUAL60: ch1 写 off=0x002 val=0x82" in log
d60_sts = "FR-DUAL60: ch0 读状态 +0x100 -> 0x8C" in log

base_tcb = 0x270 - 7 * 0x2C
alive = 0
waiting = 0
for tid in range(1, 30):
    off = base_tcb + (tid - 1) * 0x2C
    if off + 0x2C > len(k):
        break
    stat = u32(off + 0x08)
    if stat != 0x10:
        alive += 1
        if stat == 0x100004:
            waiting += 1

ok = (
    ser_word
    and ser_evt
    and d60_init
    and d60_sts
    and disp_cnt >= 1100
    and alive == 18
    and waiting == 17
)
status = "PASS" if ok else "FAIL"
print(
    f"{status}: natural boot 10M (alive={alive}/29 waiting={waiting} "
    f"disp={disp_cnt} ser_word={ser_word} ser_evt={ser_evt} "
    f"d60_init={d60_init} d60_sts={d60_sts})"
)
sys.exit(0 if ok else 1)
PY
