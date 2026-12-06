#!/usr/bin/env bash
#
# 画面输出闸门：把几个界面状态各导一张 640x480 的 PPM，并断言
#   ① 尺寸正好 640x480；
#   ② 不是纯色（颜色数 >= 4）；
#   ③ 有实际内容（非背景色像素占比 >= 3%）。
#
#   bash tools/ui_shots.sh            # 生成到 results/ui/
#
# 为什么需要它：文本一致性（parity_ui.sh）只能证明"该有哪几行字"，
# 证明不了"画布真的画上了"。这个闸门挡的是"渲染函数静默失效、窗口一片黑"
# 这类问题 —— 那种情况下文本 dump 依然全对。
#
# 退出码：0 = 全部通过；1 = 有断言失败；2 = 环境问题。

set -uo pipefail

if printf '%s' "${PATH:-}" | grep -q '/mnt/'; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

QEMU_SRC="${QEMU_SRC:-$HOME/qemu}"
BUILD="${BUILD:-$QEMU_SRC/build-fr}"
QEMU="$BUILD/qemu-system-fr"
TIMEOUT="${TIMEOUT:-60}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$SRC/.." && pwd)"
OUT="$ROOT/results/ui"
FW_DIRS=("$ROOT/data" "$ROOT/D300-emulator-analysis/data" "$SRC/data")

find_fw() {
    local f="$1" d
    for d in "${FW_DIRS[@]}"; do
        if [ -f "$d/$f" ]; then echo "$d/$f"; return 0; fi
    done
    return 1
}

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }
fw=$(find_fw B3000111.bin) || { echo "找不到 B3000111.bin"; exit 2; }
golden=$(ls "$SRC/tests/golden"/d300-b.*.json 2>/dev/null | head -1)
[ -n "$golden" ] || { echo "缺黄金快照"; exit 2; }
stop=$(python3 -c 'import json,sys;print("%08x"%json.load(open(sys.argv[1]))["stop_pc"])' "$golden")

mkdir -p "$OUT"

# 名称|菜单|选中行|浮层|帮助浮层
SHOTS=(
    "play0|PLAYBACK MENU|0|false|false"
    "my20|MY MENU|20|false|false"
    "mypop|MY MENU|3|true|false"
    "setup0|SETUP MENU|0|false|false"
    "help|SHOOTING MENU|3|false|true"
)

fail=0
for spec in "${SHOTS[@]}"; do
    IFS='|' read -r name menu sel popup help <<< "$spec"
    ppm="$OUT/$name.ppm"
    rm -f "$ppm"

    timeout "$TIMEOUT" "$QEMU" -M d300-b -bios "$fw" \
        -global "fr-cpu.dump-at=0x$stop" \
        -global "fr-cpu.dump-file=$OUT/$name.json" \
        -global "d300-ui.dump-file=$ppm" \
        -global "d300-ui.menu=$menu" \
        -global "d300-ui.sel=$sel" \
        -global "d300-ui.popup=$popup" \
        -global "d300-ui.help=$help" \
        -display none -serial none -monitor none >/dev/null 2>&1

    if [ ! -s "$ppm" ]; then
        echo "  [FAIL] $name：没有产出 PPM"
        fail=1
        continue
    fi

    python3 - "$ppm" "$name" <<'PY' || fail=1
import sys, collections

path, name = sys.argv[1], sys.argv[2]
raw = open(path, "rb").read()

# 解析 P6 头
parts, idx = [], 0
while len(parts) < 4:
    while idx < len(raw) and raw[idx:idx + 1].isspace():
        idx += 1
    if raw[idx:idx + 1] == b"#":
        while idx < len(raw) and raw[idx] != 0x0A:
            idx += 1
        continue
    start = idx
    while idx < len(raw) and not raw[idx:idx + 1].isspace():
        idx += 1
    parts.append(raw[start:idx])
idx += 1

magic, w, h, maxv = parts[0], int(parts[1]), int(parts[2]), int(parts[3])
pix = raw[idx:]
ok = True

if magic != b"P6":
    print("  [FAIL] %s：不是 P6（%r）" % (name, magic)); ok = False
if (w, h) != (640, 480):
    print("  [FAIL] %s：尺寸 %dx%d，期望 640x480" % (name, w, h)); ok = False
if maxv != 255:
    print("  [FAIL] %s：maxval=%d" % (name, maxv)); ok = False

n = w * h
if len(pix) < n * 3:
    print("  [FAIL] %s：像素数据不足（%d < %d）" % (name, len(pix), n * 3)); ok = False
else:
    cnt = collections.Counter()
    for i in range(0, n * 3, 3):
        cnt[pix[i:i + 3]] += 1
    colors = len(cnt)
    bg = cnt.most_common(1)[0]
    ratio = 1.0 - bg[1] / n
    if colors < 4:
        print("  [FAIL] %s：只有 %d 种颜色（疑似纯色）" % (name, colors)); ok = False
    elif ratio < 0.03:
        print("  [FAIL] %s：非主色像素只占 %.1f%%（疑似空画面）" % (name, ratio * 100)); ok = False
    else:
        print("  OK   %-8s %dx%d  颜色 %-4d  非主色 %.1f%%" %
              (name, w, h, colors, ratio * 100))
sys.exit(0 if ok else 1)
PY
done

if [ "$fail" -eq 0 ]; then
    echo
    echo "画面闸门通过：五张状态图都是 640x480、有内容、非纯色。"
    echo "产物：$OUT/{play0,my20,mypop,setup0,help}.ppm"
else
    echo
    echo "画面闸门失败，见上面的 [FAIL]。"
fi
exit "$fail"
