#!/bin/bash
# probe_call_ui_fb.sh —— 调 0x1FB472（播放列表动作派发块）走到绘制结束，
# 用 fr-cpu.memdump-* 把显示缓冲（VRAM 区）原样 dump 出来并转成 PNG。
#
#   bash tools/probe_call_ui_fb.sh [STEPS=1630000] [TAG=fb] [HIJACK=1]
#                               [TARGET=0x1FB472] [FRAME=28] [CTX=0x9F5BDD30]
#   HIJACK=0 时不带 call-on-pc（反向对照：同配置跑同一步数，帧缓冲应全 0）
#   TARGET=0x1FB206 时用 FRAME=0（它自己做 enter #28，是真函数入口）
#   CTX 是 poke 进 u32[0x9F5A3118] 的屏幕上下文 C（默认播放入口 0x9F5BDD30）
#
# 依赖：
#   - call-on-pc / call-frame / call-sp / call-noint（target/fr 探针，默认关）
#   - memdump-file / memdump-addr / memdump-len（同上）
#   - nikon_d300.c 的 0x9F370000 VRAM 映射（本轮补）
# 输出：~/d300work/fb.raw（0x9F3E2B20 起 0x70800 = FB0+FB1+FB2）
#       ~/d300work/fb0.png（640×480 8bpp 灰） / fb1.png / fb2.png（320×240）
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-1630000}"
TAG="${2:-fb}"
HIJACK="${3:-1}"
TARGET="${4:-0x1FB472}"
FRAME="${5:-28}"
CTX="${6:-0x9F5BDD30}"
CTXHEX=$(printf '%08X' $((CTX)))
CTXHI="${CTXHEX:0:4}"; CTXLO="${CTXHEX:4:4}"
LOG="$HOME/d300work/$TAG.log"; RAW="$HOME/d300work/$TAG.raw"
rm -f "$LOG" "$RAW" "$HOME/d300work/$TAG.json"
EXTRA=()
if [ "$HIJACK" = "1" ]; then
    EXTRA=(
      -global fr-cpu.call-on-pc=0x407DC -global "fr-cpu.call-target=$TARGET"
      -global fr-cpu.call-ret=0x407DC -global fr-cpu.call-max=1
      -global "fr-cpu.call-frame=$FRAME" -global fr-cpu.call-sp=0x9F7F0000
      -global fr-cpu.call-noint=1)
fi
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
    D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
    D300_LCD=1 D300_LCD_LOG=1 \
  timeout --foreground 120 "$QEMU" -M d300-b -bios "$FW" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.evtat-on-pc=0x407DC \
  -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000" \
  -global fr-cpu.poke-on-pc=0x407DC \
  -global "fr-cpu.poke-set=9F5A3118:$CTXHI,9F5A311A:$CTXLO" -global fr-cpu.poke-max=1 \
  "${EXTRA[@]}" \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file="$HOME/d300work/$TAG.json" \
  -global fr-cpu.memdump-file="$RAW" \
  -global fr-cpu.memdump-addr=0x9F3E2B20 -global fr-cpu.memdump-len=0x70800 \
  -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1
echo "rc=$? raw=$(stat -c %s "$RAW" 2>/dev/null || echo 0) 日志=$(wc -l < "$LOG" 2>/dev/null || echo 0)"
grep "内存快照" "$LOG" | head -2
python3 - "$RAW" "$HOME/d300work/$TAG" <<'EOF'
import sys, zlib, struct, os
raw_path, out_base = sys.argv[1], sys.argv[2]
raw = open(raw_path, "rb").read()
segs = [("fb0", 0, 0x4B000, 640, 480),
        ("fb1", 0x4B000, 0x12C00, 320, 240),
        ("fb2", 0x4B000 + 0x12C00, 0x12C00, 320, 240)]
def png_gray(path, data, w, h):
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    rows = b"".join(b"\x00" + data[y*w:(y+1)*w] for y in range(h))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)) \
        + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b"")
    open(path, "wb").write(png)
print("raw len=0x%X" % len(raw))
for nm, off, ln, w, h in segs:
    data = raw[off:off+ln]
    nz = sum(1 for b in data if b)
    print("  %s 0x%X..0x%X len=0x%X %dx%d 非零=%d (%.1f%%)" %
          (nm, 0x9F3E2B20+off, 0x9F3E2B20+off+ln, ln, w, h, nz, 100.0*nz/ln))
    if len(data) == w*h:
        png_gray("%s_%s.png" % (out_base, nm), data, w, h)
        print("    -> %s_%s.png" % (out_base, nm))
EOF
