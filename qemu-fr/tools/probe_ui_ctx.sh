#!/bin/bash
# probe_ui_ctx.sh —— 同一屏幕 step 函数（0x1FB206）在不同上下文 C 下画出不同真实界面
#
#   0x1FB206 是屏幕 11 的 step 主体；它用全局 C=u32[0x9F5A3118] 决定当前屏幕。
#   本轮把 C 换成 ROM 初始化过的其它屏幕上下文，仍从空闲点 0x407DC 伪调用
#   0x1FB206（12M 步、call-noint=1），固件自己画出不同的真实屏幕（不是重建图）：
#
#     C=0x9F5BDD30  播放入口（默认）          FB0 非零 136,361   -- 未登録 [OK]
#     C=0x9F5B6D20  自拍定时菜单               FB0 非零 109,736   2秒/3秒/5秒/10秒
#     C=0x9F5B6DB0  播放/再開菜单              FB0 非零  81,003   再開 / インターバル設定 / 終了
#     C=0x9F5B6DD0  删除确认对话框             FB0 非零  37,603   メモリーカード内のデータを…
#     C=0x9F5B6CE0  开始/间隔设置              FB0 非零  53,374   開始 / インターバル設定
#
#   断言：五张画面都跑到 12,000,000 步、FB0 非零像素与上表逐一相等、
#         FB1 全满（76,800）、五张 FB0 内容 md5 互不相同。
#   输出 PNG：~/d300work/ctx_<name>_fb0.png
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WSK="$HOME/d300work"
STEPS=12000000
ITEMS="playlist:0x9F5BDD30:136361 timer:0x9F5B6D20:109736 playback:0x9F5B6DB0:81003 delete_confirm:0x9F5B6DD0:37603 interval:0x9F5B6CE0:53374"

for it in $ITEMS; do
    name="${it%%:*}"; rest="${it#*:}"; ctx="${rest%%:*}"; want="${rest##*:}"
    out=$(bash "$HERE/probe_call_ui_fb.sh" "$STEPS" "ctx_$name" 1 0x1FB206 0 "$ctx" 2>&1)
    nz=$(printf '%s\n' "$out" | awk '/  fb0 /{for(i=1;i<=NF;i++) if($i ~ /^非零=/){sub("非零=","",$i); sub(/\(.*/,"",$i); print $i; exit}}')
    echo "  $name C=$ctx fb0非零=$nz (期望 $want)"
done

python3 - "$WSK" "$STEPS" "$ITEMS" <<'EOF'
import hashlib, json, os, sys
wsk, steps, items = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ok = True
hashes = []
for it in items.split():
    name, ctx, want = it.split(":"); want = int(want)
    try:
        raw = open(os.path.join(wsk, "ctx_%s.raw" % name), "rb").read()
        st = json.load(open(os.path.join(wsk, "ctx_%s.json" % name))).get("steps")
    except Exception as e:
        print("FAIL %-14s 读取失败 %s" % (name, e)); ok = False; continue
    fb0 = raw[:0x4B000]; fb1 = raw[0x4B000:0x4B000 + 0x12C00]
    nz = sum(1 for b in fb0 if b)
    fb1_full = len(fb1) == 0x12C00 and all(fb1)
    h = hashlib.md5(fb0).hexdigest()[:12]
    hashes.append(h)
    good = st == steps and nz == want and fb1_full
    print("%s %-14s C=%s steps=%s fb0非零=%-6d(期望 %d) fb1全满=%s md5=%s" %
          ("PASS" if good else "FAIL", name, ctx, st, nz, want, fb1_full, h))
    ok &= good
uniq = len(set(hashes)) == len(hashes)
print("%s 五张画面内容 md5 互不相同（%d 个不同）" % ("PASS" if uniq else "FAIL", len(set(hashes))))
ok &= uniq
print("多上下文真实屏幕画廊断言通过。" if ok else "多上下文真实屏幕画廊断言失败。")
sys.exit(0 if ok else 1)
EOF
