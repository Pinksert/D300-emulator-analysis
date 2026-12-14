#!/bin/bash
# try_exp26.sh —— 给 EXPEED 的 reg 0x26 不同应答，看固件是否从"轮询"变成"往下走"
#
# 背景（docs/display-controller.md §9）：
#   300 万步内通道 A 只有 79 条命令，其中 73 条是 read reg=0x26，全部拿回 5 字节 0。
#   固件在 0x19EC9C 里连续读 5 字节（0x19ECD0–0x19ED10），然后返回。
#   假设：这是在等 EXPEED 报"就绪"，回 0 就永远等。
#
# 判据（任一变化都说明应答影响了后续）：
#   * 通道 A 命令总数、reg 分布变化
#   * 通道 B 出现帧（FR-EXPEED-B）
#   * 0x4002/0x4004 写笔数变化（用 D300_EXPEED_TRACE=1 抓）
#
# 用法：bash tools/try_exp26.sh [步数]
set -u
STEPS="${1:-3000000}"
cd "$HOME/d300work" || exit 1

try_one() {   # $1=标签  $2=5 个字节（hex，空格分隔）
    local tag=$1; shift
    local f="/tmp/rp_$tag.txt" log="/tmp/rp_$tag.log"
    printf '26 %s\n' "$*" > "$f"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_EXPEED=1 \
        D300_EXPEED_LOG=1 \
      "$HOME/qemu/build-fr/qemu-system-fr" -M d300-b -bios B3000111.bin \
      -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
      -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
      -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
      -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
      -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=/tmp/rp_$tag.json" \
      -global "d300-expeed.replay=$f" \
      -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1

    local ncmd nb n26 nload
    ncmd=$(grep -c '读命令\|写命令' "$log" 2>/dev/null || echo 0)
    nb=$(grep -c 'FR-EXPEED-B: 帧' "$log" 2>/dev/null || echo 0)
    n26=$(grep -c '读命令 reg=38' "$log" 2>/dev/null || echo 0)
    nload=$(grep -c '已装载 replay' "$log" 2>/dev/null || echo 0)
    printf '%-14s 装载=%s 命令=%-4s 其中reg38=%-4s B帧=%s\n' "$tag" "$nload" "$ncmd" "$n26" "$nb"
}

try_one base     00 00 00 00 00
try_one ff       FF FF FF FF FF
try_one b1       01 00 00 00 00
try_one b2       00 01 00 00 00
try_one b3       00 00 00 00 01
try_one b8       08 00 00 00 00
try_one b80      80 00 00 00 00
