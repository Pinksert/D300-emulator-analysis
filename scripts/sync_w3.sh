#!/bin/bash
# 把工作树 fr 覆盖层同步到 qemu-w3 构建树，然后 ninja 重建。
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-auxdma/qemu-fr"
W3="/home/poohfch/qemu-w3"
cp -r "$WT/hw/fr/." "$W3/hw/fr/"
cp -r "$WT/target/fr/." "$W3/target/fr/"
cd "$W3" || exit 1
ninja -C build-fr qemu-system-fr
