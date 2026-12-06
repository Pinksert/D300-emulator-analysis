#!/usr/bin/env bash
#
# 建模缺口审计：把"固件访问了、但 QEMU 没建模的地址"变成可回归的判据。
#
#   bash tools/parity_audit.sh
#
# 判据（不是"看起来没问题"）：
#
#   * **未映射读必须为 0**。读未映射区 QEMU 返回 0，这会静默改变控制流，
#     而 35 字段快照不一定抓得到 —— 属于"看起来对、其实错了"的典型来源。
#   * 未映射**写**允许存在，只统计并按区块列出。理由是写进去就丢了，
#     只要固件不读回，对行为无影响（下面的报告会同时给出"读=0"来支撑）。
#   * **未实现指令必须为 0**。有的话说明 168 条编码里还有洞。
#
# 退出码：0 = 三条判据全过；1 = 有未映射读或未实现指令；2 = 环境问题。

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
GOLDEN="$SRC/tests/golden"
ACTUAL="$SRC/tests/actual"
FW_DIRS=("$SRC/../data" "$SRC/../D300-emulator-analysis/data" "$SRC/data")

find_fw() {
    local f="$1" d
    for d in "${FW_DIRS[@]}"; do
        if [ -f "$d/$f" ]; then echo "$d/$f"; return 0; fi
    done
    return 1
}

[ -x "$QEMU" ] || { echo "找不到 $QEMU，先跑 tools/wsl_build.sh"; exit 2; }
mkdir -p "$ACTUAL"

rc_all=0
for name in d300-a d300-b; do
    case "$name" in
        d300-a) fw=A3000111.bin ;;
        d300-b) fw=B3000111.bin ;;
    esac
    fwpath=$(find_fw "$fw") || { echo "[$name] 找不到固件 $fw"; rc_all=1; continue; }
    golden=$(ls "$GOLDEN/$name".*.json 2>/dev/null | head -1)
    [ -n "$golden" ] || { echo "[$name] 缺黄金快照"; rc_all=1; continue; }

    stop=$(python3 -c 'import json,sys;print("%08x"%json.load(open(sys.argv[1]))["stop_pc"])' "$golden")
    log="$ACTUAL/$name.audit.log"
    out="$ACTUAL/$name.audit.json"
    rm -f "$log" "$out"

    # 只开 guest_errors：unimp 会混进"未实现指令"以外的噪声
    timeout "$TIMEOUT" "$QEMU" -M "$name" -bios "$fwpath" \
        -global "fr-cpu.dump-at=0x$stop" \
        -global "fr-cpu.dump-file=$out" \
        -display none -serial none -monitor none \
        -d guest_errors -D "$log" >/dev/null 2>&1
    qrc=$?

    echo "== $name =="
    if [ "$qrc" -ne 0 ] || [ ! -s "$out" ]; then
        echo "  [FAIL] 没跑到 0x$stop（rc=$qrc）"
        rc_all=1
        continue
    fi

    python3 - "$log" <<'PY'
import re, sys, collections

log = sys.argv[1]
text = open(log, encoding="utf-8", errors="replace").read()
lines = text.splitlines()

pat = re.compile(r"Invalid (read|write) at addr 0x([0-9a-fA-F]+), size (\d+)")
reads = writes = 0
regions = collections.Counter()
for l in lines:
    m = pat.search(l)
    if not m:
        continue
    if m.group(1) == "read":
        reads += 1
        print("  未映射读：%s" % l.strip())
    else:
        writes += 1
        regions[(int(m.group(2), 16) >> 16) << 16] += 1

unimpl = [l for l in lines if "尚未实现" in l]

print("  未映射读：%d    未映射写：%d    未实现指令：%d" % (reads, writes, len(unimpl)))
if writes:
    print("  未映射写按 64KB 区块（允许，但要看得见）：")
    for base, n in sorted(regions.items()):
        print("    0x%08X  %d 次" % (base, n))
for l in unimpl[:5]:
    print("  未实现：%s" % l.strip())

bad = reads > 0 or unimpl
if bad:
    print("  [FAIL] %s" % ("有未映射读（会静默返回 0）" if reads else "")
          + (" " if reads and unimpl else "")
          + ("有未实现指令" if unimpl else ""))
sys.exit(1 if bad else 0)
PY
    [ $? -eq 0 ] || rc_all=1
    echo
done

if [ "$rc_all" -eq 0 ]; then
    echo "审计通过：无未映射读、无未实现指令。"
    echo "（未映射写只统计不拦截：写进去即丢弃，且报告已证明读=0。）"
else
    echo "审计失败，见上面的 [FAIL]。"
fi
exit "$rc_all"
