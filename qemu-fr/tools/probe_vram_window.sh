#!/bin/bash
# probe_vram_window.sh —— 固件帧缓冲镜像进 QEMU 显示表面（d300-ui vram 模式）
#
#   背景：d300-ui 默认把 ROM 描述符表"结构化重建"成菜单画面（d300_ui.c 头部注释），
#   但固件自己的绘制代码其实会写 0x9F3E2B20 的 640x480 8bpp 帧缓冲（FB0）。
#   本脚本验证新加的 vram 模式（-global d300-ui.vram=on 或 D300_UI_VRAM=1）：
#   QEMU 显示表面里逐像素就是客户机 FB0 的内容（值→灰直读；真实调色板未解出）。
#
#   A（劫持 0x1FB206，12M 步）：D300_UI_VRAM=1 + D300_UI_PPM=... 让 fr_dump 停机前
#      同步显示表面并把**显示表面**导出 PPM。
#   B（不劫持，同 12M 步）：帧缓冲全 0 ⇒ 显示表面也必须全黑（反证不是重建图：
#      重建图有彩色像素和 PLAYBACK MENU 字样，不会全黑）。
#
#   断言：
#     A1 PPM 尺寸 640x480；每个像素 R==G==B 且 == 客户机原始 FB0 对应字节（0 差异）
#     A2 非零像素 > 130000（与 probe_ui_fb.sh 的 S 断言同量级）
#     A3 日志有 "D300-UI: vram 模式"
#     B  未劫持 PPM 全 0
#     C  两次 dump steps == 12000000
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WSK="$HOME/d300work"
SSTEPS=12000000
PPM_A="$WSK/vram_surf.ppm"
PPM_B="$WSK/vram_neg.ppm"
rm -f "$PPM_A" "$PPM_B"

export D300_UI_VRAM=1
export D300_UI_PPM="$PPM_A"
bash "$HERE/probe_call_ui_fb.sh" "$SSTEPS" vramA 1 0x1FB206 0 >/dev/null 2>&1
export D300_UI_PPM="$PPM_B"
bash "$HERE/probe_call_ui_fb.sh" "$SSTEPS" vramB 0 >/dev/null 2>&1

python3 - "$WSK/vramA" "$WSK/vramB" "$PPM_A" "$PPM_B" "$SSTEPS" <<'EOF'
import sys, json
baseA, baseB, ppmA, ppmB, ssteps = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])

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
    nl2 = data.index(b"\n", nl + 1)      # "255\n" 的换行
    return (w, h), data[nl2 + 1:]

ra, rb = load_raw(baseA), load_raw(baseB)
sa, sb = steps_of(baseA), steps_of(baseB)
fb0 = ra[:0x4B000]
(w, h), pixA = load_ppm(ppmA)
(wn, hn), pixB = load_ppm(ppmB)
ok = True

# A1: 显示表面逐像素 == 客户机 FB0（灰度）
gray_ok = (w, h) == (640, 480) and len(pixA) == 640 * 480 * 3 and len(fb0) == 640 * 480
mism = 0
if gray_ok:
    for i, v in enumerate(fb0):
        if pixA[3*i] != v or pixA[3*i+1] != v or pixA[3*i+2] != v:
            mism += 1
            if mism > 5:
                break
else:
    mism = -1
nzA = sum(1 for b in fb0 if b) if len(fb0) == 640 * 480 else 0
a1 = gray_ok and mism == 0
a2 = nzA > 130000
try:
    logA = open(baseA + ".log", "r", errors="replace").read()
except OSError:
    logA = ""
a3 = "D300-UI: vram 模式" in logA
print("A 劫持显示表面: %dx%d 像素=%d FB0非零=%d 与FB0不一致=%d vram日志=%s" %
      (w or -1, h or -1, len(pixA) // 3, nzA, mism, a3))
print("A1 显示表面逐像素 == 固件 FB0（灰度直读，0 差异）  : %s" % ("PASS" if a1 else "FAIL"))
print("A2 显示表面非零像素 > 130000                        : %s" % ("PASS" if a2 else "FAIL"))
print("A3 QEMU 日志确认 d300-ui 进入 vram 模式             : %s" % ("PASS" if a3 else "FAIL"))
b_ok = (wn, hn) == (640, 480) and len(pixB) == 640 * 480 * 3 and max(pixB, default=1) == 0
print("B 未劫持显示表面: %dx%d 最大像素=%d（应全 0）         : %s" %
      (wn or -1, hn or -1, max(pixB, default=-1), "PASS" if b_ok else "FAIL"))
c_ok = sa == ssteps and sb == ssteps
print("C 两次 dump steps == %d                              : %s" % (ssteps, "PASS" if c_ok else "FAIL"))
ok = a1 and a2 and a3 and b_ok and c_ok
print("帧缓冲镜像进显示表面断言通过。" if ok else "帧缓冲镜像进显示表面断言失败。")
sys.exit(0 if ok else 1)
EOF
