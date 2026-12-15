#!/bin/bash
# probe_ui_fb_src.sh —— 验证 d300-ui vram 模式可配置源帧缓冲几何（FB1/FB2 320x240）
#
#   用 -global d300-ui.fb-w=320 -global d300-ui.fb-h=240 -global d300-ui.fb-addr=...
#   让 vram 模式读 320x240 的 FB1(0x9F42DB20) / FB2(0x9F440720)，按最近邻 2x2
#   放大到 640x480 显示表面。D300_UI_PPM 导出最终显示表面。
#
#   断言（对 FB1、FB2 各一次，均劫持 0x1FB206，12M 步）：
#     - 导出 PPM 640x480 全灰度；
#     - 每个表面像素 == 源 FB 对应字节（x//2, y//2），0 差异；
#     - 源 FB 非零像素数 > 75000（防全黑）；
#     - dump steps == 12000000。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WSK="$HOME/d300work"
mkdir -p "$WSK"
QEMU="$HOME/qemu/build-fr/qemu-system-fr"
SRC=/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
FW="$SRC/data/B3000111.bin"
SSTEPS=12000000
TARGET=0x1FB206
FRAME=0

run_one() {
    local tag="$1" fbaddr="$2" ppm="$3"
    local log="$WSK/$tag.log" raw="$WSK/$tag.raw" js="$WSK/$tag.json"
    rm -f "$log" "$raw" "$js" "$ppm"
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 D300_SER50_STS107=0x08 \
        D300_EXPEED=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
        D300_LCD=1 D300_LCD_LOG=1 \
        D300_UI_VRAM=1 D300_UI_PPM="$ppm" \
      timeout 120 "$QEMU" -M d300-b -bios "$FW" \
      -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
      -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
      -global fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F \
      -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 \
      -global fr-cpu.evtat-on-pc=0x407DC \
      -global "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000" \
      -global fr-cpu.poke-on-pc=0x407DC \
      -global fr-cpu.poke-set=9F5A3118:9F5B,9F5A311A:DD30 -global fr-cpu.poke-max=1 \
      -global fr-cpu.call-on-pc=0x407DC -global "fr-cpu.call-target=$TARGET" \
      -global fr-cpu.call-ret=0x407DC -global fr-cpu.call-max=1 \
      -global "fr-cpu.call-frame=$FRAME" -global fr-cpu.call-sp=0x9F7F0000 \
      -global fr-cpu.call-noint=1 \
      -global d300-ui.fb-w=320 -global d300-ui.fb-h=240 \
      -global "d300-ui.fb-addr=$fbaddr" \
      -global fr-cpu.dump-at-step="$SSTEPS" -global fr-cpu.dump-file="$js" \
      -global fr-cpu.memdump-file="$raw" \
      -global fr-cpu.memdump-addr=0x9F3E2B20 -global fr-cpu.memdump-len=0x70800 \
      -display none -serial none -monitor none -d unimp -D "$log" >/dev/null 2>&1
}

PPM1="$WSK/f_fb1_surf.ppm"
PPM2="$WSK/f_fb2_surf.ppm"
run_one f_fb1 0x9F42DB20 "$PPM1"
run_one f_fb2 0x9F440720 "$PPM2"

python3 - "$WSK/f_fb1" "$WSK/f_fb2" "$PPM1" "$PPM2" "$SSTEPS" <<'EOF'
import sys, json

base1, base2, ppm1, ppm2, ssteps = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])

def steps_of(p):
    try:
        return json.load(open(p + ".json")).get("steps")
    except Exception:
        return None

def load_raw(p):
    try:
        return open(p + ".raw", "rb").read()
    except OSError:
        return b""

def load_ppm(p):
    try:
        data = open(p, "rb").read()
    except OSError:
        return None, b""
    if not data.startswith(b"P6\n"):
        return None, b""
    nl = data.index(b"\n", 3)
    w, h = map(int, data[3:nl].split())
    nl2 = data.index(b"\n", nl + 1)
    return (w, h), data[nl2 + 1:]

# FB1/FB2 在 0x9F3E2B20 起 0x70800 dump 中的偏移
ors = [("FB1", base1, ppm1, 0x4B000, 0x9F42DB20, 0x12C00),
       ("FB2", base2, ppm2, 0x4B000 + 0x12C00, 0x9F440720, 0x12C00)]
ok = True
for name, base, pppm, off, addr, ln in ors:
    raw = load_raw(base)
    src = raw[off:off + ln]
    (w, h), pix = load_ppm(pppm)
    steps = steps_of(base)
    nz = sum(1 for b in src if b) if len(src) == 320 * 240 else 0
    gray_ok = ((w, h) == (640, 480) and len(pix) == 640 * 480 * 3)
    all_gray = gray_ok and all(pix[3*i] == pix[3*i+1] == pix[3*i+2] for i in range(640 * 480))
    mism = -1
    if gray_ok and len(src) == 320 * 240:
        mism = 0
        for y in range(480):
            sy = y // 2
            for x in range(640):
                v = src[sy * 320 + (x // 2)]
                i = (y * 640 + x) * 3
                if pix[i] != v or pix[i+1] != v or pix[i+2] != v:
                    mism += 1
                    if mism > 5:
                        break
            if mism > 5:
                break
    a1 = gray_ok and all_gray
    a2 = gray_ok and len(src) == 320 * 240 and mism == 0
    a3 = nz > 75000
    a4 = steps == ssteps
    print("%s 源 0x%08X 320x240: 表面=%dx%d 全灰度=%s 非零=%d 与源不一致=%d steps=%s" %
          (name, addr, w or -1, h or -1, a1, nz, mism, steps))
    print("%s-1 PPM 640x480 全灰度                          : %s" % (name, "PASS" if a1 else "FAIL"))
    print("%s-2 表面逐像素 == 源%s 2x2 最近邻放大（0 差异）  : %s" % (name, name, "PASS" if a2 else "FAIL"))
    print("%s-3 源%s 非零像素 > 75000                        : %s" % (name, name, "PASS" if a3 else "FAIL"))
    print("%s-4 steps == %d                               : %s" % (name, ssteps, "PASS" if a4 else "FAIL"))
    ok = ok and a1 and a2 and a3 and a4
print("可配置帧缓冲源几何断言通过。" if ok else "可配置帧缓冲源几何断言失败。")
sys.exit(0 if ok else 1)
EOF
rc=$?
rm -f "$WSK"/f_fb1.* "$WSK"/f_fb2.* "$PPM1" "$PPM2" "$WSK"/f_fb1_surf.ppm "$WSK"/f_fb2_surf.ppm
exit $rc
