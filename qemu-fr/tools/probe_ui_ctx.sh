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
#   断言：全部画面（当前 180 张）都跑到 12,000,000 步、FB0 非零像素与 ITEMS 逐一相等、
#         FB1 非零 ≥75,000、各张 FB0 内容 md5 互不相同。
#   ITEMS 每项 name:ctx:fb0_nonzero[:step[:fb1_min]]，step 缺省 0x1FB206（屏幕 11 step），
#   fb1_min 缺省 75000；start_pause/char_input 用其它屏幕 step（0x216870 / 0x227A62），
#   它们只部分更新 FB1，故 fb1_min 设 40000。
#   输出 PNG：~/d300work/ctx_<name>_fb0.png
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WSK="$HOME/d300work"
STEPS=12000000
ITEMS="playlist:0x9F5BDD30:136361 timer:0x9F5B6D20:109736 playback:0x9F5B6DB0:81003 delete_confirm:0x9F5B6DD0:37603 interval:0x9F5B6CE0:53374 display_opts:0x9F5B6ED0:191972 display_opts2:0x9F5B6BC0:80484 yesno:0x9F5B6E00:81699 frame_advance:0x9F5B6E40:80617 clear_hidden:0x9F5B6F80:62715 clear_print:0x9F5B6B10:61995 retouch:0x9F5B66D0:206085 sky_tone:0x9F5B6790:55261 bw_tone:0x9F5B6830:85725 yesno2:0x9F5B6690:54046 folder_select:0x9F5B7030:79007 delete_all:0x9F5B70C0:63720 delete_count:0x9F5B7150:63276 quick_adjust:0x9F5B71F0:164761 sharpness:0x9F5B7270:136444 slot_list:0x9F5B74F0:215578 folder_list:0x9F5B79B0:191631 iso1:0x9F5B7CF0:216998 iso2:0x9F5B7DE0:193414 shutter:0x9F5B8200:218688 mymenu:0x9F5B8900:191341 gain_setting:0x9F5B8010:80484 yesno_opt_no:0x9F5B8060:81699 liveview_mode:0x9F5B80D0:80594 release_mode:0x9F5B8110:80535 handheld_tripod:0x9F5B8160:79757 iso3:0x9F5B83D0:137428 yesno_opt_yes:0x9F5B8440:81849 iso4:0x9F5B8480:216998 sharp_level:0x9F5B85D0:107828 sharp_level2:0x9F5B8670:109571 color_space:0x9F5B86D0:81610 edit_register:0x9F5B8710:107970 register_menu:0x9F5B8770:80569 slot_list2:0x9F5B87C0:218688 empty_title:0x9F5B89F0:192217 empty_dash:0x9F5B8A20:165721 delete_picture:0x9F5B8A50:76524 delete_picture2:0x9F5B8BB0:76524 u6610:0x9F5B6610:164054 u7b60:0x9F5B7B60:108015 u93b0:0x9F5B93B0:221979 u9490:0x9F5B9490:137044 u9570:0x9F5B9570:218688 u9c20:0x9F5B9C20:194063 u9df0:0x9F5B9DF0:80371 u9e30:0x9F5B9E30:80186 u9e70:0x9F5B9E70:79156 u9ec0:0x9F5B9EC0:80468 u9f00:0x9F5B9F00:145916 u9f50:0x9F5B9F50:220334 u9ff0:0x9F5B9FF0:31283 ua040:0x9F5BA040:79344 ua120:0x9F5BA120:138435 ua190:0x9F5BA190:110876 ua2f0:0x9F5BA2F0:111550 ua370:0x9F5BA370:218604 ua950:0x9F5BA950:80047 ua990:0x9F5BA990:80110 uaa10:0x9F5BAA10:106705 uaab0:0x9F5BAAB0:79667 uab70:0x9F5BAB70:50623 uabb0:0x9F5BABB0:108506 uac10:0x9F5BAC10:218688 uad10:0x9F5BAD10:47721 uad50:0x9F5BAD50:136378 uadc0:0x9F5BADC0:218688 uaeb0:0x9F5BAEB0:46351 uaef0:0x9F5BAEF0:135192 ub0d0:0x9F5BB0D0:80624 ub110:0x9F5BB110:106730 ub170:0x9F5BB170:80787 ub1c0:0x9F5BB1C0:79644 ub210:0x9F5BB210:80971 ub250:0x9F5BB250:108630 ub2b0:0x9F5BB2B0:108310 ub310:0x9F5BB310:81849 ub350:0x9F5BB350:109315 ub570:0x9F5BB570:220605 ub650:0x9F5BB650:220409 ub700:0x9F5BB700:80431 ub740:0x9F5BB740:106507 ub820:0x9F5BB820:81323 ub860:0x9F5BB860:81004 ub8a0:0x9F5BB8A0:81849 ub920:0x9F5BB920:191682 uba30:0x9F5BBA30:81355 uba80:0x9F5BBA80:136244 ubaf0:0x9F5BBAF0:108614 ubb50:0x9F5BBB50:221091 ubc50:0x9F5BBC50:76414 ubc90:0x9F5BBC90:80004 ubd70:0x9F5BBD70:136518 ube30:0x9F5BBE30:81489 ubf20:0x9F5BBF20:193026 ubff0:0x9F5BBFF0:81765 uc070:0x9F5BC070:81966 uc100:0x9F5BC100:108413 uc160:0x9F5BC160:109760 uc1c0:0x9F5BC1C0:80543 uc200:0x9F5BC200:81723 uc420:0x9F5BC420:137710 uc4f0:0x9F5BC4F0:161817 uc570:0x9F5BC570:191385 uc600:0x9F5BC600:108326 uc690:0x9F5BC690:134442 uc730:0x9F5BC730:106814 uc7c0:0x9F5BC7C0:106516 uc8a0:0x9F5BC8A0:144873 ucb10:0x9F5BCB10:53338 ucbd0:0x9F5BCBD0:82502 ucc40:0x9F5BCC40:143609 ucdd0:0x9F5BCDD0:79582 uce60:0x9F5BCE60:166294 uce80:0x9F5BCE80:79054 ucea0:0x9F5BCEA0:138216 ucec0:0x9F5BCEC0:54046 ucee0:0x9F5BCEE0:108356 ucf20:0x9F5BCF20:53854 ucf60:0x9F5BCF60:24515 ud110:0x9F5BD110:105902 ud250:0x9F5BD250:115180 ud5f0:0x9F5BD5F0:108356 ud650:0x9F5BD650:80456 ud6c0:0x9F5BD6C0:81375 ud700:0x9F5BD700:81476 ud740:0x9F5BD740:164100 ud800:0x9F5BD800:81699 ud840:0x9F5BD840:109255 ud8a0:0x9F5BD8A0:80717 ud8e0:0x9F5BD8E0:65606 ud920:0x9F5BD920:81375 ud960:0x9F5BD960:108364 ud9c0:0x9F5BD9C0:83690 udad0:0x9F5BDAD0:134071 udbb0:0x9F5BDBB0:80704 udc70:0x9F5BDC70:107946 uddf0:0x9F5BDDF0:191972 ude70:0x9F5BDE70:139300 udf30:0x9F5BDF30:106926 udfc0:0x9F5BDFC0:138216 ue040:0x9F5BE040:81125 ue0a0:0x9F5BE0A0:79468 ue100:0x9F5BE100:61293 ue1d0:0x9F5BE1D0:80327 ue250:0x9F5BE250:80484 ue3e0:0x9F5BE3E0:107657 ue480:0x9F5BE480:80829 ue510:0x9F5BE510:109838 ue570:0x9F5BE570:81741 ue5b0:0x9F5BE5B0:25502 ue600:0x9F5BE600:81546 ue640:0x9F5BE640:107785 ue6d0:0x9F5BE6D0:65376 ue870:0x9F5BE870:81642 ue9b0:0x9F5BE9B0:82090 ued00:0x9F5BED00:108911 ued60:0x9F5BED60:81310 uf230:0x9F5BF230:136536 uf2a0:0x9F5BF2A0:191818 uf330:0x9F5BF330:80585 uf370:0x9F5BF370:81033 uf3c0:0x9F5BF3C0:223106 uf530:0x9F5BF530:220933 uf670:0x9F5BF670:223230 uf990:0x9F5BF990:106032 ufa50:0x9F5BFA50:222976 ufba0:0x9F5BFBA0:108115 ufc00:0x9F5BFC00:222976 u7bc0:0x9F5B7BC0:167232 u7c40:0x9F5B7C40:136444 u9150:0x9F5B9150:165282 u9280:0x9F5B9280:192501 start_pause:0x9F5B6CE0:168487:0x216870:40000 char_input:0x9F5B9520:152695:0x227A62:40000"

for it in $ITEMS; do
    IFS=':' read -r name ctx want step fb1min <<< "$it"
    step="${step:-0x1FB206}"
    out=$(bash "$HERE/probe_call_ui_fb.sh" "$STEPS" "ctx_$name" 1 "$step" 0 "$ctx" 2>&1)
    nz=$(printf '%s\n' "$out" | awk '/  fb0 /{for(i=1;i<=NF;i++) if($i ~ /^非零=/){sub("非零=","",$i); sub(/\(.*/,"",$i); print $i; exit}}')
    echo "  $name C=$ctx step=$step fb0非零=$nz (期望 $want)"
done

python3 - "$WSK" "$STEPS" "$ITEMS" <<'EOF'
import hashlib, json, os, sys
wsk, steps, items = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ok = True
hashes = []
for it in items.split():
    parts = it.split(":"); name, ctx, want = parts[0], parts[1], parts[2]; want = int(want)
    step = parts[3] if len(parts) > 3 and parts[3] else "0x1FB206"
    fb1min = int(parts[4]) if len(parts) > 4 and parts[4] else 75000
    try:
        raw = open(os.path.join(wsk, "ctx_%s.raw" % name), "rb").read()
        st = json.load(open(os.path.join(wsk, "ctx_%s.json" % name))).get("steps")
    except Exception as e:
        print("FAIL %-14s 读取失败 %s" % (name, e)); ok = False; continue
    fb0 = raw[:0x4B000]; fb1 = raw[0x4B000:0x4B000 + 0x12C00]
    nz = sum(1 for b in fb0 if b)
    fb1_nz = sum(1 for b in fb1 if b)
    fb1_full = len(fb1) == 0x12C00 and fb1_nz >= fb1min
    h = hashlib.md5(fb0).hexdigest()[:12]
    hashes.append(h)
    good = st == steps and nz == want and fb1_full
    print("%s %-14s C=%s step=%s steps=%s fb0非零=%-6d(期望 %d) fb1非零=%d md5=%s" %
          ("PASS" if good else "FAIL", name, ctx, step, st, nz, want, fb1_nz, h))
    ok &= good
uniq = len(set(hashes)) == len(hashes)
print("%s 画面内容 md5 互不相同（%d 个不同）" % ("PASS" if uniq else "FAIL", len(set(hashes))))
ok &= uniq
print("多上下文真实屏幕画廊断言通过。" if ok else "多上下文真实屏幕画廊断言失败。")
sys.exit(0 if ok else 1)
EOF
