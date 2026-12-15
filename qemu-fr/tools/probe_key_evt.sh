#!/bin/bash
# probe_key_evt.sh —— 按键/事件注入受控探针（call-on-pc + poke-set + evtat + memdump）
#
# 用法（由外层 flock + timeout 包住，禁止并发）：
#   bash tools/probe_key_evt.sh STEPS TAG [CTX] [TARGET] [ARG4] [RET] [FRAME] \
#        [POKE_ON_PC] [POKE_SET] [POKE_MAX] [EVTAT_ON_PC] [EVTAT_EXTRA] \
#        [MEMADDR] [MEMLEN] [REGLOG_PC] [TRACE_INSNS]
#
#   STEPS        dump 步数（默认 12000000）
#   TAG          产物前缀：~/d300work/$TAG.{log,raw,json}
#   CTX          可选：非空且 POKE_SET 为空时，在 POKE_ON_PC（默认 0x407DC）把
#                u32[0x9F5A3118] 精确写成 CTX（clear+set 共 4 组 poke）
#   TARGET       0x407DC 劫持后调用的入口（默认 0x1FB206；0x1FB206 自带 enter #28，FRAME=0）
#   ARG4         调用时 r4（默认 0）
#   RET          返回点（默认 0x407DC；链式技巧：TARGET=0x19C3A4 ARG4=N RET=0x1FB206）
#   FRAME        call-frame（默认 0；调 0x1FB472 这类函数中段时给 28）
#   POKE_ON_PC   非空时启用 poke-on-pc；POKE_SET 是完整的 poke-set 串（≤8 组）
#   POKE_MAX     poke 上限（默认 1）
#   EVTAT_ON_PC  默认 0x407DC；EVTAT_EXTRA 追加到基线 evtat-set 后面
#                （基线：110000:7:80000000,190000:7:8000000，最多再 6 条）
#   MEMADDR/MEMLEN  内存 dump 窗口（默认 FB0：0x9F3E2B20 / 0x4B000）
#   REGLOG_PC    可选：该 PC 上打一条寄存器快照（REGLOG_MAX=1），用于核对帧指针
#   TRACE_INSNS  可选：非 0 时开启 fr-cpu.trace-insn，前 N 条指令逐条写 $TAG.tr
#                （格式 "step pc tb_pc seq"，用于核对注入后的分支是否走到）
#
# 说明：
#   - 每次运行用 python3 start_new_session + killpg 做超时清理，单次默认 20s
#     （KEYEVT_TIMEOUT 可改），超时 rc=124，不残留 qemu。
#   - 输出：控制台打印 rc、raw 长度、FB0 非零/md5（或指定内存窗口的 md5/hexdump），
#     并在 FB0 窗口时生成 $TAG_fb0.png。
set -u
cd "$HOME/d300work" || exit 2
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
STEPS="${1:-12000000}"
TAG="${2:-keyevt}"
CTX="${3:-}"
TARGET="${4:-0x1FB206}"
ARG4="${5:-0}"
RET="${6:-0x407DC}"
FRAME="${7:-0}"
POKE_ON_PC="${8:-}"
POKE_SET="${9:-}"
POKE_MAX="${10:-1}"
EVTAT_ON_PC="${11:-0x407DC}"
EVTAT_EXTRA="${12:-}"
MEMADDR="${13:-0x9F3E2B20}"
MEMLEN="${14:-0x4B000}"
REGLOG_PC="${15:-}"
TRACE_INSNS="${16:-0}"
TIMEOUT_S="${KEYEVT_TIMEOUT:-20}"
# 占位符 "-" 表示空（wsl/Windows 命令行不能稳定传空串）
for _v in CTX POKE_ON_PC POKE_SET EVTAT_EXTRA REGLOG_PC; do
    eval "[ \"\${$_v}\" = '-' ] && $_v=''"
done

if [ -n "$CTX" ] && [ -z "$POKE_SET" ]; then
    CTXHEX=$(printf '%08X' $((CTX)))
    CTXHI="${CTXHEX:0:4}"; CTXLO="${CTXHEX:4:4}"
    POKE_SET="9F5A3118:!FFFF,9F5A3118:$CTXHI,9F5A311A:!FFFF,9F5A311A:$CTXLO"
    POKE_ON_PC="${POKE_ON_PC:-0x407DC}"
fi
if [ -n "$POKE_ON_PC" ] && [ -z "$POKE_SET" ]; then
    echo "ERROR: POKE_ON_PC 给了但 POKE_SET 为空" >&2
    exit 2
fi

EVTAT_SET="110000:7:80000000,190000:7:8000000"
if [ -n "$EVTAT_EXTRA" ]; then
    EVTAT_SET="$EVTAT_SET,$EVTAT_EXTRA"
fi

LOG="$HOME/d300work/$TAG.log"; RAW="$HOME/d300work/$TAG.raw"
rm -f "$LOG" "$RAW" "$HOME/d300work/$TAG.json" "$HOME/d300work/${TAG}_fb0.png" \
      "$HOME/d300work/$TAG.tr"

ARGS=(
  -M d300-b -bios "$FW"
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000
  -global "fr-cpu.evtat-on-pc=$EVTAT_ON_PC"
  -global "fr-cpu.evtat-set=$EVTAT_SET"
  -global fr-cpu.call-on-pc=0x407DC
  -global "fr-cpu.call-target=$TARGET"
  -global "fr-cpu.call-arg4=$ARG4"
  -global "fr-cpu.call-ret=$RET"
  -global fr-cpu.call-max=1 -global fr-cpu.call-sp=0x9F7F0000
  -global "fr-cpu.call-frame=$FRAME" -global fr-cpu.call-noint=1
  -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=$HOME/d300work/$TAG.json"
  -global "fr-cpu.memdump-file=$RAW"
  -global "fr-cpu.memdump-addr=$MEMADDR" -global "fr-cpu.memdump-len=$MEMLEN"
  -display none -serial none -monitor none -d unimp -D "$LOG"
)
if [ -n "$POKE_ON_PC" ]; then
    ARGS+=(
      -global "fr-cpu.poke-on-pc=$POKE_ON_PC"
      -global "fr-cpu.poke-set=$POKE_SET"
      -global "fr-cpu.poke-max=$POKE_MAX"
    )
fi
if [ -n "$REGLOG_PC" ]; then
    ARGS+=(
      -global "fr-cpu.reglog-on-pc=$REGLOG_PC"
      -global fr-cpu.reglog-max=1
    )
fi
if [ "$TRACE_INSNS" != "0" ]; then
    ARGS+=(
      -global "fr-cpu.trace-insn=$TRACE_INSNS"
      -global "fr-cpu.trace-file=$HOME/d300work/$TAG.tr"
    )
fi

env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
    D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
    D300_LCD=1 D300_LCD_LOG=1 \
  python3 - "$QEMU" "$TIMEOUT_S" "${ARGS[@]}" <<'PY'
import os, signal, subprocess, sys, time
qemu, timeout_s = sys.argv[1], float(sys.argv[2])
args = sys.argv[3:]
t0 = time.time()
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
print("runner_rc=%d elapsed=%.2fs" % (rc, time.time() - t0))
PY
rc=$?
echo "rc=$rc raw=$(stat -c %s "$RAW" 2>/dev/null || echo 0) 日志=$(wc -l < "$LOG" 2>/dev/null || echo 0)"
grep -aE "FR-CALL|FR: poke|FR-EVTAT|FR: REG|内存快照" "$LOG" | head -8
python3 - "$RAW" "$HOME/d300work/$TAG" "$MEMADDR" "$MEMLEN" <<'PY'
import sys, zlib, struct, os, hashlib
raw_path, out_base, maddr, mlen = sys.argv[1], sys.argv[2], int(sys.argv[3], 0), int(sys.argv[4], 0)
if not os.path.exists(raw_path):
    print("no raw"); sys.exit(0)
raw = open(raw_path, "rb").read()
print("raw len=0x%X addr=0x%08X md5=%s" % (len(raw), maddr, hashlib.md5(raw).hexdigest()[:12]))
def png_gray(path, data, w, h):
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    rows = b"".join(b"\x00" + data[y*w:(y+1)*w] for y in range(h))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)) \
        + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b"")
    open(path, "wb").write(png)
if maddr == 0x9F3E2B20 and len(raw) >= 0x4B000:
    segs = [("fb0", 0, 0x4B000, 640, 480),
            ("fb1", 0x4B000, 0x12C00, 320, 240),
            ("fb2", 0x4B000 + 0x12C00, 0x12C00, 320, 240)]
    for nm, off, ln, w, h in segs:
        if off + ln > len(raw):
            break
        data = raw[off:off+ln]
        nz = sum(1 for b in data if b)
        print("  %s 0x%X..0x%X len=0x%X %dx%d 非零=%d (%.1f%%) md5=%s" %
              (nm, maddr+off, maddr+off+ln, ln, w, h, nz, 100.0*nz/ln,
               hashlib.md5(data).hexdigest()[:12]))
        if nm == "fb0":
            png_gray("%s_fb0.png" % out_base, data, w, h)
            print("    -> %s_fb0.png" % out_base)
else:
    nz = sum(1 for b in raw if b)
    print("  mem 0x%08X..0x%08X len=0x%X 非零=%d md5=%s" %
          (maddr, maddr+len(raw), len(raw), nz, hashlib.md5(raw).hexdigest()[:12]))
    for i in range(0, min(len(raw), 0x400), 16):
        line = raw[i:i+16]
        print("  +%04X  %-47s  %s" % (i, line.hex(" "),
              "".join(chr(b) if 32 <= b < 127 else "." for b in line)))
PY
