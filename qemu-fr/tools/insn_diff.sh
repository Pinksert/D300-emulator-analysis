#!/bin/bash
# insn_diff.sh —— tools/insn_diff.py 的薄包装（WSL 里跑）。
#
#   bash tools/insn_diff.sh                 # 默认：每条助记符 32 组、并发 10
#   bash tools/insn_diff.sh --cases 128
#   bash tools/insn_diff.sh --only div0s --cases 8
#   bash tools/insn_diff.sh --demo addn --case-index 5
#
# QEMU 二进制默认 ~/qemu/build-fr/qemu-system-fr，可用 QEMU=... 覆盖。
set -uo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"     # qemu-fr/
export QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
exec python3 "$SRC/tools/insn_diff.py" --jobs "${JOBS:-10}" "$@"
