#!/bin/bash
# a3_negctl.sh —— A3 的**反向对照**：把修复改回旧写法，同一用例必须"失败"。
#
# 判据：
#   修复后  reti 之后第一条 = 分支目标 0x1A4E00，延迟槽 0x1A4DFA 只执行 1 次
#   改回旧写法 reti 之后第一条 = 延迟槽 0x1A4DFA（分支被吞），或延迟槽执行 2 次
#
# 用法（在 WSL 里跑；会临时改源码、重编译、跑完自动还原）：
#   bash tools/a3_negctl.sh
set -uo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QSRC="${QEMU_SRC:-$HOME/qemu}"
TR="$SRC/target/fr/translate.c"
BAK="$HOME/d300work/translate.c.a3bak"

mkdir -p "$HOME/d300work"
cp "$TR" "$BAK" || exit 2

restore() {
    cp "$BAK" "$TR"
    python3 "$SRC/tools/install_into_qemu.py" "$QSRC" >/dev/null 2>&1
    ninja -C "$QSRC/build-fr" -j 12 qemu-system-fr >/dev/null 2>&1
}
trap restore EXIT

python3 - "$TR" <<'EOF'
import sys
p = sys.argv[1]
d = open(p, encoding="utf-8").read()
old = """tcg_constant_i32(ctx->base.is_jmp == DISAS_NEXT ?
                                                 ctx->base.pc_next : 0)"""
new = "tcg_constant_i32(ctx->base.pc_next)"
if old not in d:
    sys.stderr.write("没找到 A3 的表达式，源码已变？\n")
    raise SystemExit(2)
open(p, "w", encoding="utf-8", newline="\n").write(d.replace(old, new))
print("A3 已临时改回旧写法（无条件 pc_next）")
EOF

python3 "$SRC/tools/install_into_qemu.py" "$QSRC" >/dev/null 2>&1
ninja -C "$QSRC/build-fr" -j 12 qemu-system-fr >/dev/null 2>&1 || exit 2

bash "$SRC/tools/a3_accept.sh" 191621 205000 0x1E 0x18 | tail -3

python3 - "$HOME/d300work/c_inj.tr" "$SRC/../data/B3000111.bin" <<'EOF'
import sys
sys.path.insert(0, str(__import__("pathlib").Path(sys.argv[2]).parent))
import importlib.util, pathlib
root = pathlib.Path(sys.argv[2]).parent.parent
spec = importlib.util.spec_from_file_location("fr_emu", root / "emu" / "fr_emu.py")
fr = importlib.util.module_from_spec(spec); spec.loader.exec_module(fr)
fw = open(sys.argv[2], "rb").read(); BASE = 0x40000
def mnem(pc):
    r = fr.TABLE.decode(fw, pc - BASE) if 0 <= pc - BASE < len(fw) - 5 else None
    return r[0].split(":")[0] if r else "?"
pcs = []
for line in open(sys.argv[1], errors="ignore"):
    p = line.split()
    if len(p) >= 2:
        try: pcs.append(int(p[1], 16))
        except ValueError: pass
i = pcs.index(0x1A4DF8)
for k in range(i, len(pcs)):
    if mnem(pcs[k]) == "reti":
        after = pcs[k+1] if k + 1 < len(pcs) else 0
        print("旧写法：reti 之后第一条 = 0x%08X，延迟槽 0x1A4DFA 执行 %d 次"
              % (after, pcs.count(0x1A4DFA)))
        if after == 0x1A4E00 and pcs.count(0x1A4DFA) == 1:
            print("意外：旧写法也回到了目标 —— 本用例没有区分力，A3 的修复需要重新评估")
        else:
            print("符合预期：旧写法把延迟槽当返回地址（分支被吞）")
        break
else:
    print("窗口内没有 reti，无法判断")
EOF
