#!/bin/bash
# probe_lang.sh —— 语言切换实验探针（受控 call-on-pc + poke-set + 帧缓冲/内存 dump）
#
#   bash tools/probe_lang.sh STEPS TAG [CTX=0x9F5BDD30] [TARGET=0x1FB206]
#                           [ARG4=0] [RET=0x407DC] [POKESET_EXTRA] [MEMADDR] [MEMLEN] [FRAME=0]
#
# 与 probe_call_ui_fb.sh 相同的 env / tick / evt / call-noint 配置，区别：
#   - TARGET/ARG4/RET 都可配（用于 call 链：先 0x19C3A4(arg4=语言case) 再返回 0x1FB206）
#   - POKESET_EXTRA 追加到 poke-set（总组数上限 8，超出报错）
#   - MEMADDR/MEMLEN 可选（默认仍是 FB0 窗口 0x9F3E2B20/0x70800，并转 PNG）
#   - 用 python start_new_session + killpg 做超时清理，确保不残留 QEMU
# 输出：~/d300work/$TAG.log / $TAG.raw / $TAG.json（FB 窗口时另出 $TAG_fb0.png 等）
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-12000000}"
TAG="${2:-langB}"
CTX="${3:-0x9F5BDD30}"
TARGET="${4:-0x1FB206}"
ARG4="${5:-0}"
RET="${6:-0x407DC}"
EXTRA_POKE="${7:-}"
MEMADDR="${8:-0x9F3E2B20}"
MEMLEN="${9:-0x70800}"
FRAME="${10:-0}"
TIMEOUT_S="${LANG_PROBE_TIMEOUT:-60}"

CTXHEX=$(printf '%08X' $((CTX)))
CTXHI="${CTXHEX:0:4}"; CTXLO="${CTXHEX:4:4}"
POKE="9F5A3118:$CTXHI,9F5A311A:$CTXLO"
if [ -n "$EXTRA_POKE" ]; then
    POKE="$POKE,$EXTRA_POKE"
fi
NPOKE=$(awk -F, '{print NF}' <<<"$POKE")
if [ "$NPOKE" -gt 8 ]; then
    echo "ERROR: poke-set 共 $NPOKE 组 > 8：$POKE" >&2
    exit 2
fi

LOG="$HOME/d300work/$TAG.log"; RAW="$HOME/d300work/$TAG.raw"
rm -f "$LOG" "$RAW" "$HOME/d300work/$TAG.json" "$HOME/d300work/${TAG}_fb0.png" \
      "$HOME/d300work/${TAG}_fb1.png" "$HOME/d300work/${TAG}_fb2.png"

ARGS=(
  -M d300-b -bios "$FW"
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000
  -global fr-cpu.evtat-on-pc=0x407DC
  -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000"
  -global fr-cpu.poke-on-pc=0x407DC
  -global "fr-cpu.poke-set=$POKE" -global fr-cpu.poke-max=1
  -global fr-cpu.call-on-pc=0x407DC -global "fr-cpu.call-target=$TARGET"
  -global "fr-cpu.call-arg4=$ARG4" -global "fr-cpu.call-ret=$RET"
  -global fr-cpu.call-max=1 -global fr-cpu.call-sp=0x9F7F0000
  -global "fr-cpu.call-frame=$FRAME" -global fr-cpu.call-noint=1
  -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=$HOME/d300work/$TAG.json"
  -global "fr-cpu.memdump-file=$RAW"
  -global "fr-cpu.memdump-addr=$MEMADDR" -global "fr-cpu.memdump-len=$MEMLEN"
  -display none -serial none -monitor none -d unimp -D "$LOG"
)

env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
    D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
    D300_LCD=1 D300_LCD_LOG=1 \
  python3 - "$QEMU" "$TIMEOUT_S" "${ARGS[@]}" <<'PY'
import os, signal, subprocess, sys
qemu, timeout_s = sys.argv[1], float(sys.argv[2])
args = sys.argv[3:]
p = subprocess.Popen([qemu] + args, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)
try:
    rc = p.wait(timeout=timeout_s)
except subprocess.TimeoutExpired:
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    p.wait()
    rc = 124
print("runner_rc=%d" % rc)
PY
rc=$?
echo "rc=$rc raw=$(stat -c %s "$RAW" 2>/dev/null || echo 0) 日志=$(wc -l < "$LOG" 2>/dev/null || echo 0)"
grep -E "FR-CALL|FR: poke|内存快照" "$LOG" | head -4
python3 - "$RAW" "$HOME/d300work/$TAG" "$MEMADDR" "$MEMLEN" <<'PY'
import sys, zlib, struct, os, hashlib
raw_path, out_base, maddr, mlen = sys.argv[1], sys.argv[2], int(sys.argv[3], 0), int(sys.argv[4], 0)
if not os.path.exists(raw_path):
    print("no raw"); sys.exit(0)
raw = open(raw_path, "rb").read()
print("raw len=0x%X addr=0x%08X md5=%s" % (len(raw), maddr, hashlib.md5(raw).hexdigest()[:12]))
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
if maddr == 0x9F3E2B20 and len(raw) == 0x70800:
    for nm, off, ln, w, h in segs:
        data = raw[off:off+ln]
        nz = sum(1 for b in data if b)
        print("  %s 0x%X..0x%X len=0x%X %dx%d 非零=%d (%.1f%%)" %
              (nm, maddr+off, maddr+off+ln, ln, w, h, nz, 100.0*nz/ln))
        if len(data) == w*h:
            png_gray("%s_%s.png" % (out_base, nm), data, w, h)
            print("    -> %s_%s.png" % (out_base, nm))
else:
    nz = sum(1 for b in raw if b)
    print("  mem 0x%08X..0x%08X len=0x%X 非零=%d" % (maddr, maddr+len(raw), len(raw), nz))
PY
