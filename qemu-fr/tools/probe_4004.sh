#!/bin/bash
# probe_4004.sh —— 判定"显示初始化要不要先有 0x4004 窗口"
#
# 现象：iolog（D300_EXPEED_TRACE=1，建 0x4002+0x4004 两个只记录窗口）在时，
#       0x40040000 有 270 笔写；只用 d300_watch 占住 0x40040000 时，0 笔。
# 要分清是"读回值不同"还是"日志开关不同"。
#
# 用法：bash tools/probe_4004.sh
set -u
cd "$HOME/d300work" || exit 1

COMMON=(-M d300-b -bios B3000111.bin
        -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000
        -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F
        -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000
        -global fr-cpu.dump-at-step=2000000 -display none -serial none -monitor none)

BASEENV=(D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1
         D300_SER50_STS104=0x30 D300_EXPEED=1)

run_case() {   # $1=标签  其余=额外 env / 参数
    local tag=$1; shift
    rm -f "/tmp/p_$tag.watch" "/tmp/p_$tag.qemu"
    env "${BASEENV[@]}" "$@" \
        D300_WATCH=0x40040000 D300_WATCH_LEN=0x1000 D300_WATCH_LOG="/tmp/p_$tag.watch" \
      "$HOME/qemu/build-fr/qemu-system-fr" "${COMMON[@]}" \
      -global "fr-cpu.dump-file=/tmp/p_$tag.json" >/dev/null 2>&1
    local w=0 i=0
    [ -f "/tmp/p_$tag.watch" ] && w=$(grep -c '^W ' "/tmp/p_$tag.watch")
    [ -f "/tmp/p_$tag.qemu" ] && i=$(grep -c 'FR-IOLOG: W' "/tmp/p_$tag.qemu")
    echo "$tag: watch=$w  iolog=$i"
}

# 1) 只占 0x4004（不建 iolog，不开 -d）
run_case only_watch
# 2) 只占 0x4004 + 开 -d unimp
run_case watch_unimp -d unimp
# 3) 建 iolog（0x4002+0x4004）+ 开 -d unimp
rm -f /tmp/p_trace.qemu
env "${BASEENV[@]}" D300_EXPEED_TRACE=1 \
  "$HOME/qemu/build-fr/qemu-system-fr" "${COMMON[@]}" \
  -global fr-cpu.dump-file=/tmp/p_trace.json \
  -d unimp -D /tmp/p_trace.qemu >/dev/null 2>&1
echo "trace_unimp+unimp: iolog=$(grep -c 'FR-IOLOG: W' /tmp/p_trace.qemu)"
