#!/usr/bin/env bash
#
# 启动链终点探针：跑 d300-b，首次取指到 0x00000000 就停。
#
#   bash tools/pc0_probe.sh                  # 默认 1 秒内出结论
#   INJECT=1000 bash tools/pc0_probe.sh      # 带周期注入（会进 REALOS 派发链）
#   INJECT=1000 ARM=0x407aa bash tools/pc0_probe.sh
#                                            # 注入等派发器跑过一次再开打：
#                                            # 系统不再停在 0x407DC，跑满上限
#   MACH=d300-a bash tools/pc0_probe.sh      # 换机型
#
# 为什么要单独一个脚本：不给注入时固件把自己停在 0x407DC 的 `bra -2`（空闲），
# 给注入之后会一路派发到应用、最后在 0x14E832 的 `ret` 上弹回 PC=0。
# 之后 QEMU 会从 0 开始每 2 字节取一条（0x0000 = `ld r0,r0`），每个地址都是
# 新 TB，TB 缓存被打爆 —— 实测第 270k 步就要 12 秒以上，看起来像卡死。
# pc0-stop 把这段变成一句可判定的话。
#
# 退出码：0 = 命中了 PC=0 并写出快照；1 = 没命中（跑满上限）；2 = 环境问题。
set -uo pipefail

# 清掉从 Windows 继承的 PATH（理由见 wsl_build.sh 顶部）
if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
QEMU="${QEMU:-$QEMU_SRC/build-fr/qemu-system-fr}"
MACH="${MACH:-d300-b}"
INJECT="${INJECT:-0}"
ARM="${ARM:-0}"
MAXSTEP="${MAXSTEP:-4000000}"
TIMEOUT="${TIMEOUT:-30}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"          # qemu-fr/

case "$MACH" in
    d300-a) FW_NAME=A3000111.bin ;;
    d300-b) FW_NAME=B3000111.bin ;;
    *) echo "未知机型：$MACH（只支持 d300-a / d300-b）" >&2; exit 2 ;;
esac

for d in "$SRC/../data" "$SRC/../D300-emulator-analysis/data" "$SRC/data"; do
    if [ -f "$d/$FW_NAME" ]; then FW="$d/$FW_NAME"; break; fi
done
[ -n "${FW:-}" ] || { echo "找不到 $FW_NAME（试过 $SRC/../data 等）" >&2; exit 2; }
[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh" >&2; exit 2; }

OUT="${OUT:-$SRC/tests/actual}"
mkdir -p "$OUT"
snap="$OUT/pc0.$MACH.json"
log="$OUT/pc0.$MACH.log"
rm -f "$snap" "$log"

inj=()
if [ "$INJECT" != "0" ]; then
    inj+=(-global "fr-cpu.inject-every=$INJECT")
fi
# ARM=PC：注入等这条 PC 被执行过才开打（0x407AA = REALOS 派发器）
if [ "$ARM" != "0" ]; then
    inj+=(-global "fr-cpu.inject-arm-pc=$ARM")
fi

echo "机型 $MACH  注入 ${INJECT}（0 = 不开）  门槛 ${ARM}（0 = 不设）  上限 $MAXSTEP 步"
timeout "$TIMEOUT" "$QEMU" -M "$MACH" -bios "$FW" \
    "${inj[@]}" \
    -global "fr-cpu.pc0-stop=1" \
    -global "fr-cpu.dump-at-step=$MAXSTEP" \
    -global "fr-cpu.dump-file=$snap" \
    -display none -serial none -monitor none \
    -d guest_errors -D "$log" >/dev/null 2>&1
rc=$?

grep -h "取指地址" "$log" 2>/dev/null | sed 's/^/  /'

if [ ! -s "$snap" ]; then
    echo "  [MISS] 没有快照：$MAXSTEP 步内没取指到 0（rc=$rc）"
    exit 1
fi

python3 - "$snap" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print("  steps = %d" % d["steps"])
print("  pc    = 0x%08x" % d["pc"])
print("  r15   = 0x%08x   rp = 0x%08x" % (d["r"][15], d["dr"]["rp"]))
print("  ps    = 0x%08x (ilm=%d)" % (d["ps"]["word"], d["ps"]["ilm"]))
if d["pc"] != 0:
    print("  （停在上限，不是 PC=0：说明这次没走到终点）")
    sys.exit(1)
PY
exit $?
