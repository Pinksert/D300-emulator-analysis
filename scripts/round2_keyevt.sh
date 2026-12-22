#!/bin/bash
# round2_keyevt.sh —— 辅助 DMA 第二轮：经真实固件事件分派（call-on-pc 注入）
# 跑两条现有自然输入路径（配方 A：0x00400000 切播放菜单；配方 B：0x00080000 动作块），
# 观测三辅助 DMA 块 Wa 写序列与 aux3 描述符 RAM 非零字。
#
# 用法：
#   bash scripts/round2_keyevt.sh TAG EVENT_WORD_HALF [STEPS]
#     TAG            产物前缀（~/d300work/$TAG.{log,raw}）
#     EVENT_WORD     事件字高半字（0040 / 0008 / 0080 / 4000）
#     STEPS          dump 步数（默认 25000000）
#
# 与 probe_key_evt.sh 的差异：QEMU 用私有构建树 qemu-w3，固件用 B3000112.bin，
# 内存窗口默认 FB0 0x9F3E2B20（VRAM 已建模，核对事件重绘指纹）；描述符 RAM
# 0x9E6C4900 在模型里未映射，由 pv 探针 gdb 快照复测。
set -u
WT="/mnt/d/Documents/Workbuddy/D300模拟器/wt-p3"
QEMU="/home/poohfch/qemu-w3/build-fr/qemu-system-fr"
FW="$WT/data/B3000112.bin"
WORK="$HOME/d300work"
TAG="${1:?TAG}"
EVT="${2:?EVENT_WORD_HALF}"
STEPS="${3:-25000000}"
# FB0 窗口（VRAM 已建模）：核对事件分派确实跑到重绘；描述符 RAM 0x9E6C4900
# 在模型里未映射（只读回 0），由 pv 探针 gdb 快照复测。
MEMADDR="0x9F3E2B20"
MEMLEN="0x4B000"
TIMEOUT_S="${KEYEVT_TIMEOUT:-25}"

LOG="$WORK/$TAG.log"; RAW="$WORK/$TAG.raw"
rm -f "$LOG" "$RAW"

ARGS=(
  -M d300-b -bios "$FW"
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000
  -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000
  -global "fr-cpu.evtat-on-pc=0x407DC"
  -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000"
  -global fr-cpu.call-on-pc=0x407DC
  -global "fr-cpu.call-target=0x1FB206"
  -global "fr-cpu.call-arg4=0"
  -global "fr-cpu.call-ret=0x1FB206"
  -global fr-cpu.call-max=1 -global fr-cpu.call-sp=0x9F7F0000
  -global fr-cpu.call-frame=0 -global fr-cpu.call-noint=1
  -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=$WORK/$TAG.json"
  -global "fr-cpu.memdump-file=$RAW"
  -global "fr-cpu.memdump-addr=$MEMADDR" -global "fr-cpu.memdump-len=$MEMLEN"
  -global "fr-cpu.poke-on-pc=0x1FB2A4"
  -global "fr-cpu.poke-set=9F5A3118:!FFFF,9F5A3118:9F5B,9F5A311A:!FFFF,9F5A311A:DD30,9F58DEA4:!FFFF,9F58DEA4:$EVT"
  -global fr-cpu.poke-max=1
  -display none -serial none -monitor none -d unimp -D "$LOG"
)

env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
    D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
    D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
    D300_DISP_DONE_IRQ=1 D300_DISP_DONE_LOG=1 \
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

# 三辅助块 Wa 写序列（400B0000 / 400F0000 / 401F0000）
echo "--- aux Wa 写序列 ---"
grep -aE "FR-DISPDONE: Wa (400B0000|400F0000|401F0000)" "$LOG" | head -20 || true

# 描述符 RAM 非零字数 + 首条非零样例
python3 - "$RAW" "$MEMADDR" "$MEMLEN" <<'PY'
import sys, struct, hashlib
raw_path, maddr, mlen = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0)
try:
    raw = open(raw_path, "rb").read()
except OSError:
    print("no raw"); sys.exit(0)
nz = []
for i in range(0, len(raw) - 3, 4):
    v = struct.unpack_from(">I", raw, i)[0]
    if v:
        nz.append((maddr + i, v))
print("mem 0x%08X..+0x%X len=0x%X 非零 u32=%d md5=%s" %
      (maddr, mlen, len(raw), len(nz), hashlib.md5(raw).hexdigest()[:12]))
for a, v in nz[:8]:
    print("  +0x%04X 0x%08X = 0x%08X" % (a - maddr, a, v))
PY
