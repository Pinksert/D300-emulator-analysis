#!/bin/bash
# probe_ui_fb.sh —— 帧缓冲绘制断言（带反向对照）
#
#   A（劫持）：call-on-pc 从空闲点调 0x1FB472，跑 4.3M 步，dump 0x9F3E2B20 起
#              0x70800（FB0 640×480 + FB1/FB2 320×240）—— 应看到固件自己画出的
#              对话框（OK 图标 + 面板 + 文字），FB0 非零 >5 万、白底(255) >4 万。
#   B（反向对照）：除不带 call-on-pc 外完全相同、同跑 4.3M 步 —— 帧缓冲应全 0。
#   两次都核对 dump 的 steps == 4300000（防"没跑到"）。
#
# 用法：bash tools/probe_ui_fb.sh   （输出 A/B/C 判定 + 末行 PASS/FAIL）
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STEPS=4300000
WSK="$HOME/d300work"
bash "$HERE/probe_call_ui_fb.sh" "$STEPS" uiA 1 >/dev/null 2>&1
bash "$HERE/probe_call_ui_fb.sh" "$STEPS" uiNeg 0 >/dev/null 2>&1
SSTEPS=12000000
bash "$HERE/probe_call_ui_fb.sh" "$SSTEPS" uiS 1 0x1FB206 0 >/dev/null 2>&1
python3 - "$WSK/uiA" "$WSK/uiNeg" "$STEPS" "$WSK/uiS" "$SSTEPS" <<'EOF'
import sys, json, collections
baseA, baseN, steps, baseS, ssteps = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5])
ok = True
def load_raw(p):
    try:
        return open(p + ".raw", "rb").read()
    except OSError:
        return b""
def steps_of(p):
    try:
        return json.load(open(p + ".json")).get("steps")
    except Exception:
        return None
ra, rn = load_raw(baseA), load_raw(baseN)
sa, sn = steps_of(baseA), steps_of(baseN)
fb0A, fb1A, fb2A = ra[:0x4B000], ra[0x4B000:0x4B000+0x12C00], ra[0x4B000+0x12C00:]
nzA = sum(1 for b in fb0A if b)
wA = sum(1 for b in fb0A if b == 255)
nzB = sum(1 for b in rn[:0x70800] if b) if rn else -1
print("A 劫持  : steps=%s fb0非零=%d 白底255=%d fb1全非零=%s" %
      (sa, nzA, wA, all(fb1A) and len(fb1A) == 0x12C00))
print("B 未劫持: steps=%s fb0+fb1+fb2 非零=%d (raw=%d 字节)" % (sn, nzB, len(rn)))
a_ok = sa == steps and nzA > 50000 and wA > 40000 and all(fb1A) and all(fb2A)
b_ok = sn == steps and len(rn) == 0x70800 and nzB == 0
print("A 劫持时固件把对话框画进 FB0 且 320x240 副本被填满 : %s" % ("PASS" if a_ok else "FAIL"))
print("B 不劫持同一步数帧缓冲全 0（反向对照）             : %s" % ("PASS" if b_ok else "FAIL"))
rs = load_raw(baseS); ss = steps_of(baseS)
f0 = rs[:0x4B000]
nzS = sum(1 for b in f0 if b)
d29 = sum(1 for b in f0 if b == 29)
hiS = sum(1 for b in f0 if b >= 200)
print("S 入口1FB206: steps=%s fb0非零=%d 暗面板29=%d 亮像素>=200=%d" % (ss, nzS, d29, hiS))
s_ok = ss == ssteps and nzS > 130000 and d29 > 100000 and hiS > 10000
print("S 真入口 0x1FB206 画出完整屏幕（-- 未登録 + OK）   : %s" % ("PASS" if s_ok else "FAIL"))
print("C 三次都真的跑到 dump 步数（防没跑到）             : %s" %
      ("PASS" if sa == steps and sn == steps and ss == ssteps else "FAIL"))
ok = a_ok and b_ok and s_ok and sa == steps and sn == steps and ss == ssteps
print("帧缓冲绘制断言通过。" if ok else "帧缓冲绘制断言失败。")
sys.exit(0 if ok else 1)
EOF
