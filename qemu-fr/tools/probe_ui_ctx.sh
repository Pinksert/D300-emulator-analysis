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
#     C=0x9F5B6ED0  回放显示选项 4 项           FB0 非零 191,972   設定終了/フォーカスポイント/ハイライト/RGBヒストグラム/撮影情報
#     C=0x9F5B6BC0  回放显示选项 2 项           FB0 非零  80,484   設定終了/撮影情報/日付
#     C=0x9F5B6E00  する/しない 确认           FB0 非零  81,699   する / しない[OK]
#     C=0x9F5B6E40  帧前进方式（带图标）         FB0 非零  80,617   後ろのコマ/前のコマ/直前コマ送り方向に従う
#     C=0x9F5B6F80  解除隐藏项确认              FB0 非零  62,715   非表示設定を一括解除しますか? はい/いいえ
#     C=0x9F5B6B10  解除打印标记确认            FB0 非零  61,995   プリント指定を一括解除しますか? はい/いいえ
#     C=0x9F5B66D0  修图菜单（7 项带图标）       FB0 非零 206,085   D-ライ/赤目補正/トリミング/モノトーン/フィルター効果/カラーカスタマイズ/編集前後の画像表示
#     C=0x9F5B6790  天空/暖色调选择             FB0 非零  55,261   スカイライト / ウォームトーン
#     C=0x9F5B6830  黑白/棕褐/冷色调选择        FB0 非零  85,725   白黒 / セピア / クール
#     C=0x9F5B6690  通用 はい/いいえ 框         FB0 非零  54,046   はい / いいえ[OK]
#     C=0x9F5B7030  文件夹选择                  FB0 非零  79,007   ND300 / 全てのフォルダー / 記録中のフォルダー[OK]
#     C=0x9F5B70C0  删除全部确认                FB0 非零  63,720   全ての画像を削除します。よろしいですか? はい/いいえ[OK]
#     C=0x9F5B7150  删除张数确认                FB0 非零  63,276   削除しますか? 0 枚 / はい / いいえ[OK]
#     C=0x9F5B71F0  快速调整菜单                FB0 非零 164,761   クイック調整：輪郭強調/コントラスト/明るさ/色の濃さ(彩度)/色合い(色相)
#     C=0x9F5B7270  轮廓/滤镜调整菜单           FB0 非零 136,444   輪郭強調：輪郭強調/コントラスト/明るさ/フィルター効果/調色
#     C=0x9F5B74F0  命名槽位列表 C8..C1         FB0 非零 215,578   C8 未登録 / C1 未登録（箭头）... C7 未登録
#     C=0x9F5B79B0  文件夹条目列表              FB0 非零 191,631   -- 未登録 ×4 + OK
#     C=0x9F5B7CF0  ISO 列表 A                FB0 非零 216,998   1100/1600/2200/200[OK]/HI 0.5/HI 1/560/800
#     C=0x9F5B7DE0  ISO 列表 B                FB0 非零 193,414   L0 1/200[OK]/400/800/1600/3200/HI 1
#     C=0x9F5B8200  快门速度菜单                FB0 非零 218,688   1/… 1/640秒/1/500秒/1/400秒/1/320秒/1/250秒/1/200秒/1/1000秒
#     C=0x9F5B8900  「01 未登録」单条列表       FB0 非零 191,341   01 未登録 [OK]
#
#   断言：二十六张画面都跑到 12,000,000 步、FB0 非零像素与上表逐一相等、
#         FB1 非零 ≥75,000、二十六张 FB0 内容 md5 互不相同。
#   输出 PNG：~/d300work/ctx_<name>_fb0.png
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WSK="$HOME/d300work"
STEPS=12000000
ITEMS="playlist:0x9F5BDD30:136361 timer:0x9F5B6D20:109736 playback:0x9F5B6DB0:81003 delete_confirm:0x9F5B6DD0:37603 interval:0x9F5B6CE0:53374 display_opts:0x9F5B6ED0:191972 display_opts2:0x9F5B6BC0:80484 yesno:0x9F5B6E00:81699 frame_advance:0x9F5B6E40:80617 clear_hidden:0x9F5B6F80:62715 clear_print:0x9F5B6B10:61995 retouch:0x9F5B66D0:206085 sky_tone:0x9F5B6790:55261 bw_tone:0x9F5B6830:85725 yesno2:0x9F5B6690:54046 folder_select:0x9F5B7030:79007 delete_all:0x9F5B70C0:63720 delete_count:0x9F5B7150:63276 quick_adjust:0x9F5B71F0:164761 sharpness:0x9F5B7270:136444 slot_list:0x9F5B74F0:215578 folder_list:0x9F5B79B0:191631 iso1:0x9F5B7CF0:216998 iso2:0x9F5B7DE0:193414 shutter:0x9F5B8200:218688 mymenu:0x9F5B8900:191341"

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
    fb1_nz = sum(1 for b in fb1 if b)
    fb1_full = len(fb1) == 0x12C00 and fb1_nz >= 75000
    h = hashlib.md5(fb0).hexdigest()[:12]
    hashes.append(h)
    good = st == steps and nz == want and fb1_full
    print("%s %-14s C=%s steps=%s fb0非零=%-6d(期望 %d) fb1非零=%d md5=%s" %
          ("PASS" if good else "FAIL", name, ctx, st, nz, want, fb1_nz, h))
    ok &= good
uniq = len(set(hashes)) == len(hashes)
print("%s 二十六张画面内容 md5 互不相同（%d 个不同）" % ("PASS" if uniq else "FAIL", len(set(hashes))))
ok &= uniq
print("多上下文真实屏幕画廊断言通过。" if ok else "多上下文真实屏幕画廊断言失败。")
sys.exit(0 if ok else 1)
EOF
