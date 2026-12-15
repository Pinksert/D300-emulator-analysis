#!/bin/bash
# probe_partial_test.sh —— fixB 受控单次实验：在 0x1FB206 屏幕绘制前后附加 poke/evtat，
# 调查被排除的局部/重叠画面能否通过补全局状态恢复为完整屏幕。
#
#   bash tools/probe_partial_test.sh TAG CTX [EXTRA_POKE]
#
#   TAG        输出文件前缀（写到 ~/d300work/<TAG>.raw/.json/.log 与 _fb0/1/2.png）
#   CTX        屏幕上下文 C（poke 到 u32[0x9F5A3118]）
#   EXTRA_POKE 追加到 poke-set 的项（如 "9F5B7BCC:0001,9F597034:0001"）；最多共 8 组
#
# 与 probe_call_ui_fb.sh 同配置（12M 步、call-noint=1、0x407DC 伪调用 0x1FB206），
# 但一次只跑一个 QEMU，内部 timeout --foreground 30；外部调用方应再包 start_new_session
# 并在超时时 killpg。实验脚本不并行、不留孤儿 QEMU。
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
TAG="${1:-fixB_test}"
CTX="${2:-0x9F5B7BC0}"
EXTRA_POKE="${3:-}"
STEPS="${STEPS:-12000000}"
CTXHEX=$(printf '%08X' $((CTX)))
CTXHI="${CTXHEX:0:4}"; CTXLO="${CTXHEX:4:4}"
POKE="9F5A3118:$CTXHI,9F5A311A:$CTXLO"
if [ -n "$EXTRA_POKE" ]; then
    POKE="$POKE,$EXTRA_POKE"
fi
LOG="$HOME/d300work/$TAG.log"; RAW="$HOME/d300work/$TAG.raw"
rm -f "$LOG" "$RAW" "$HOME/d300work/$TAG.json"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
    D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
    D300_LCD=1 D300_LCD_LOG=1 \
  timeout --foreground 30 "$QEMU" -M d300-b -bios "$FW" \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.evtat-on-pc=0x407DC \
  -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000" \
  -global fr-cpu.poke-on-pc=0x407DC \
  -global "fr-cpu.poke-set=$POKE" -global fr-cpu.poke-max=1 \
  -global fr-cpu.call-on-pc=0x407DC -global fr-cpu.call-target=0x1FB206 \
  -global fr-cpu.call-ret=0x407DC -global fr-cpu.call-max=1 \
  -global fr-cpu.call-frame=0 -global fr-cpu.call-sp=0x9F7F0000 \
  -global fr-cpu.call-noint=1 \
  -global fr-cpu.dump-at-step="$STEPS" -global fr-cpu.dump-file="$HOME/d300work/$TAG.json" \
  -global fr-cpu.memdump-file="$RAW" \
  -global fr-cpu.memdump-addr=0x9F3E2B20 -global fr-cpu.memdump-len=0x70800 \
  -display none -serial none -monitor none -d unimp -D "$LOG" >/dev/null 2>&1
rc=$?
echo "rc=$rc raw=$(stat -c %s "$RAW" 2>/dev/null || echo 0) log=$(wc -l < "$LOG" 2>/dev/null || echo 0) poke=$POKE"
python3 - "$RAW" "$HOME/d300work/$TAG" <<'EOF'
import sys, zlib, struct, os, hashlib, json
raw_path, out_base = sys.argv[1], sys.argv[2]
raw = open(raw_path, "rb").read() if os.path.exists(raw_path) else b""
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
    md5 = hashlib.md5(data).hexdigest()[:12] if len(data) else "-"
    print("  %s len=0x%X 非零=%d md5=%s" % (nm, len(data), nz, md5))
    if len(data) == w*h and nz:
        png_gray("%s_%s.png" % (out_base, nm), data, w, h)
EOF
exit $rc
