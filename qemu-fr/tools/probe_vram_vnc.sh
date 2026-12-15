#!/bin/bash
# probe_vram_vnc.sh —— 真实显示链路端到端：固件帧缓冲 → d300-ui vram 模式 → VNC → 客户端像素
#
#   与 probe_vram_window.sh 的区别：
#     * 那个走 fr_dump 停机钩子 + 人工导出 PPM（同 d300_ui_render_vram 路径）；
#     * 这个真正起动 QEMU（-display none -vnc :47），用 call-on-pc 从空闲点调屏幕 11
#       真入口 0x1FB206，等固件自己把帧画进 0x9F3E2B20，然后**用纯 Python RFB 客户端**
#       连 VNC 抓一帧，逐像素检查客户端收到的就是固件画面（值→灰）。
#
#   断言（默认上下文 CTX=0x9F5BDD30 playlist）：
#     A VNC 握手成功、framebuffer 640x480，抓到的像素全为灰度（R==G==B）
#     B 非零像素 >130000、暗面板值 29 >100000、亮像素 >=200 >10000（与屏幕 S 断言同量级）
#     C 进程在抓帧时仍存活（说明屏内事件循环在跑，不是画完即退）
#   追加断言（非默认上下文 CTX=0x9F5B6ED0 display_opts）：
#     D 同一链路下 640x480 全灰度，且非零像素数精确等于该上下文 FB0 非零数 191972
#     E 抓帧时 QEMU 仍存活
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$SRC/.." && pwd)"
WSK="$HOME/d300work"
mkdir -p "$WSK"
QEMU="${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}"
FW="${FW:-$ROOT/data/B3000111.bin}"
[ -f "$FW" ] || FW="$SRC/data/B3000111.bin"
VDISPLAY="${VDISPLAY:-47}"
VDISPLAY2="${VDISPLAY2:-48}"
PYCLIENT="$WSK/v_vram_vnc_client.py"
QPID=""

cleanup() {
    if [ -n "$QPID" ]; then
        kill "$QPID" 2>/dev/null
        wait "$QPID" 2>/dev/null
    fi
    rm -f "$PYCLIENT" "$WSK"/v_vram_vnc_*.log
}
trap cleanup EXIT

cat >"$PYCLIENT" <<'EOF'
import socket, struct, sys, time, os
port, qpid, mode, expect, tag, ctxhex = (
    int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], int(sys.argv[4]),
    sys.argv[5], sys.argv[6])

def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise ConnectionError("eof")
        buf += c
    return buf

def grab_once():
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(3)
    ver = recv_exact(s, 12)
    assert ver.startswith(b"RFB "), ver
    s.sendall(b"RFB 003.008\n")
    n = recv_exact(s, 1)[0]
    types = recv_exact(s, n)
    if n == 0:
        ln = struct.unpack(">I", recv_exact(s, 4))[0]
        raise RuntimeError("server refused: " + recv_exact(s, ln).decode("latin1"))
    assert 1 in types, ("no None auth", types)
    s.sendall(b"\x01")
    if struct.unpack(">I", recv_exact(s, 4))[0] != 0:
        raise RuntimeError("auth failed")
    s.sendall(b"\x01")                      # shared=1
    w, h = struct.unpack(">HH", recv_exact(s, 4))
    recv_exact(s, 16)                       # server pixel format
    nlen = struct.unpack(">I", recv_exact(s, 4))[0]
    recv_exact(s, nlen)
    # SetPixelFormat: 32bpp depth24 little-endian truecolor, R/G/B shift 16/8/0
    fmt = struct.pack(">BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
    s.sendall(b"\x00\x00\x00\x00" + fmt)
    # SetEncodings: only raw (0)
    s.sendall(struct.pack(">BxHi", 2, 1, 0))
    # FramebufferUpdateRequest non-incremental full screen
    s.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, w, h))
    while True:
        mtype = recv_exact(s, 1)[0]
        if mtype == 0:                      # FramebufferUpdate
            recv_exact(s, 1)
            nrect = struct.unpack(">H", recv_exact(s, 2))[0]
            pix = bytearray(w * h * 4)
            covered = False
            for _ in range(nrect):
                rx, ry, rw, rh, enc = struct.unpack(">HHHHi", recv_exact(s, 12))
                if enc != 0:
                    raise RuntimeError("unexpected encoding %d" % enc)
                data = recv_exact(s, rw * rh * 4)
                for yy in range(rh):
                    dst = ((ry + yy) * w + rx) * 4
                    pix[dst:dst + rw * 4] = data[yy * rw * 4:(yy + 1) * rw * 4]
                covered = True
            s.close()
            if not covered:
                continue
            return w, h, bytes(pix)
        elif mtype == 1:                    # SetColourMapEntries
            recv_exact(s, 3)
            ncol = struct.unpack(">H", recv_exact(s, 2))[0]
            recv_exact(s, ncol * 6)
        elif mtype == 2:                    # Bell
            continue
        elif mtype == 3:                    # ServerCutText
            recv_exact(s, 3)
            ln = struct.unpack(">I", recv_exact(s, 4))[0]
            recv_exact(s, ln)
        else:
            raise RuntimeError("unknown msg %d" % mtype)

deadline = time.time() + 30
res = None
last = ""
while time.time() < deadline and alive(qpid):
    try:
        w, h, pix = grab_once()
    except Exception as e:
        # 启动瞬间 ConnectionRefused / 帧还没画完时的 timeout 都属正常，继续轮询
        last = "%s: %s" % (type(e).__name__, e)
        time.sleep(0.2)
        continue
    gray = all(pix[i] == pix[i + 1] == pix[i + 2] for i in range(0, len(pix), 4))
    vals = [pix[i + 2] for i in range(0, len(pix), 4)]   # R == gray value
    nz = sum(1 for v in vals if v)
    d29 = sum(1 for v in vals if v == 29)
    hi = sum(1 for v in vals if v >= 200)
    if mode == "default":
        good = nz > 130000 and d29 > 100000 and hi > 10000 and gray
        if good:
            res = (w, h, gray, nz, d29, hi)
            break
        last = "frame nz=%d d29=%d hi=%d gray=%s" % (nz, d29, hi, gray)
    else:
        # exact：等固件画完（非零且灰度）、且非零像素数达到期望值
        if gray and nz > 0 and nz == expect:
            res = (w, h, gray, nz, d29, hi)
            break
        last = "frame nz=%d (expect=%d) d29=%d hi=%d gray=%s" % (nz, expect, d29, hi, gray)
    time.sleep(0.2)

alive_after = alive(qpid)
ok = True
if res is None:
    print("未抓到完整固件帧[ctx=0x%s]（last=%s alive=%s）" % (ctxhex, last, alive_after))
    ok = False
else:
    w, h, gray, nz, d29, hi = res
    if mode == "default":
        print("VNC 抓帧[ctx=0x%s]: %dx%d 全灰度=%s 非零=%d 暗面板29=%d 亮>=200=%d" %
              (ctxhex, w, h, gray, nz, d29, hi))
        a = (w, h) == (640, 480) and gray
        b = nz > 130000 and d29 > 100000 and hi > 10000
        c = alive_after
        print("A VNC 帧 640x480 且全为灰度（固件 8bpp 值→灰）        : %s" % ("PASS" if a else "FAIL"))
        print("B 非零>130000 / 值29>100000 / 亮>=200>10000             : %s" % ("PASS" if b else "FAIL"))
        print("C 抓帧时 QEMU 仍存活（屏幕事件循环在跑）                : %s" % ("PASS" if c else "FAIL"))
        ok = a and b and c
    else:
        print("VNC 抓帧[ctx=0x%s]: %dx%d 全灰度=%s 非零=%d 期望精确=%d 暗面板29=%d 亮>=200=%d" %
              (ctxhex, w, h, gray, nz, expect, d29, hi))
        d = (w, h) == (640, 480) and gray and nz == expect
        e = alive_after
        print("D 非默认 ctx=0x%s 帧 640x480 全灰度且非零像素==%d  : %s" %
              (ctxhex, expect, "PASS" if d else "FAIL"))
        print("E 抓帧时 QEMU 仍存活（屏幕事件循环在跑）                : %s" % ("PASS" if e else "FAIL"))
        ok = d and e
if ok:
    print("VNC 真实画面端到端断言通过（%s ctx=0x%s）。" % (tag, ctxhex))
else:
    print("VNC 真实画面端到端断言失败（%s ctx=0x%s）。" % (tag, ctxhex))
sys.exit(0 if ok else 1)
EOF

run_case() {   # $1=CTX $2=VDISPLAY $3=mode $4=expected_nz $5=tag
    local CTX="$1" VDISP="$2" MODE="$3" EXPNZ="$4" TAG="$5"
    local CTXHEX CTXHI CTXLO VPORT LOG
    CTXHEX=$(printf '%08X' $((CTX)))
    CTXHI="${CTXHEX:0:4}"; CTXLO="${CTXHEX:4:4}"
    VPORT=$((5900 + VDISP))
    LOG="$WSK/v_vram_vnc_${TAG}.log"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
        D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
        D300_LCD=1 D300_LCD_LOG=1 D300_UI_VRAM=1 \
      "$QEMU" -M d300-b -bios "$FW" \
      -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
      -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
      -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
      -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
      -global fr-cpu.evtat-on-pc=0x407DC \
      -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000" \
      -global fr-cpu.poke-on-pc=0x407DC \
      -global "fr-cpu.poke-set=9F5A3118:$CTXHI,9F5A311A:$CTXLO" -global fr-cpu.poke-max=1 \
      -global fr-cpu.call-on-pc=0x407DC -global fr-cpu.call-target=0x1FB206 \
      -global fr-cpu.call-ret=0x407DC -global fr-cpu.call-max=1 \
      -global fr-cpu.call-frame=0 -global fr-cpu.call-sp=0x9F7F0000 \
      -global fr-cpu.call-noint=1 \
      -display none -vnc ":$VDISP" -serial none -monitor none \
      >"$LOG" 2>&1 &
    QPID=$!
    python3 "$PYCLIENT" "$VPORT" "$QPID" "$MODE" "$EXPNZ" "$TAG" "$CTXHEX"
    local rc=$?
    kill "$QPID" 2>/dev/null
    wait "$QPID" 2>/dev/null
    QPID=""
    rm -f "$LOG"
    return $rc
}

rc=0
run_case 0x9F5BDD30 "$VDISPLAY"  default 136361 default          || rc=1
run_case 0x9F5B6ED0 "$VDISPLAY2" exact   191972 display_opts     || rc=1

if [ "$rc" -eq 0 ]; then
    echo "VNC 真实画面端到端断言通过。"
else
    echo "VNC 真实画面端到端断言失败。"
fi
exit "$rc"
