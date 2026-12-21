#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""op_keymap_build.py —— 生成 op_keymap.json（D300 可操作控制台状态化按键表）。

2026-12-17 起操作表覆盖全部主按键：MENU/PLAY/DELETE/INFO/THUMB/BACK +
方向键/OK。除播放菜单 9 项外，还可切到固件里真实存在的若干屏幕上下文
（再生 / 开始 / 间隔 / 显示选项 / 修图菜单 / 删除确认 / 文件夹等），
并新增 Setup 第 20 行ファームウェアバージョン → 屏幕 266（CTX_FWVER）。

每个状态在公共按键（MENU/PLAY/DELETE/INFO/THUMB/LEFT/RIGHT）之外再定义
本状态的 UP/DOWN/OK/BACK 含义。命令使用两种：

  * 普通 live-cmd：W16/W32/...（播放菜单 6C30 的布局/分页修正）
  * 伪命令 SCREEN <ctx> [row]：由 d300_view.OpChannel 展开成
      ZERO 0x9F3E2B20 0x4B000        （清固件帧缓冲 640x480x8bpp）
      W32 0x9F5A3118 <ctx>           （切换屏幕上下文 C）
      W16 <ctx+0x0C> <row>           （可选：列表光标行）
      W32 0x9F7EFFE0 1               （置屏幕外壳的“需重绘”局部标志）
      W16 0x9F58DEA0 0 ; W16 0x9F58DEA2 0 ; W32 0x9F58DEA4 0x08000000
                                     （重入状态机 0x1FB24E 重绘新 C）
  这条重绘路径只改显示相关内存（帧缓冲、上下文 C、光标行、重绘/状态机标志），
  不修改拍摄/播放业务状态；它是界面级模拟，**不是**向固件注入物理按键事件。

用法：
    python3 qemu-fr/tools/op_keymap_build.py [--out qemu-fr/tools/op_keymap.json]
    python3 qemu-fr/tools/op_keymap_build.py --print-stats
"""
import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUT = os.path.join(HERE, "op_keymap.json")

# ------------------------------------------------------------------ 上下文
CTX_PLAYLIST = 0x9F5BDD30
CTX_MENU = 0x9F5B6C30
# 相机菜单选择根屏（PDF p.24-28：再生/撮影/カスタム/セットアップ/画像編集 五个菜单）
CTX_MENU_ROOT = 0x9F5BF230      # 5 行菜单选择屏（C+0x0C 光标有效，默认 5/5）
CTX_MENU_SHOOT = 0x9F5BFA50     # 撮影メニュー（固件原始可见行 19，需改 8 防叠字）
CTX_MENU_CUSTOM = 0x9F5BF530    # カスタムメニュー（8 项）
CTX_MENU_SETUP = 0x9F5BF3C0     # セットアップメニュー（固件原始可见行 21，需改 7 防叠字）
# 屏幕方法表 idx=266 的 Firmware-Version 屏上下文（ROM/RAM 方法表 idx266，
# 屏幕文本含 A/B 版本与「確認終了 [OK]」）。这里只是显示层上下文切换+重绘模拟，
# 不是物理按键扫描/真实按键事件注入。
CTX_FWVER = 0x9F5BCF60
SETUP_VER_ROW = 20              # Setup 21 行中第 20 行（0-based）= ファームウェアバージョン
MENU_ROOT_MAX = 4
SHOOT_ROWS = 8
CUSTOM_ROWS = 8
SETUP_ROWS = 7
CTX_PLAYBACK = 0x9F5B6DB0
CTX_START = 0x9F5B6CE0
CTX_TIMER = 0x9F5B6D20
CTX_DISPLAY = 0x9F5B6ED0
CTX_FOLDER_SELECT = 0x9F5B7030
CTX_FOLDER_LIST = 0x9F5B79B0
CTX_SLOT_LIST = 0x9F5B74F0
CTX_DELETE_ALL = 0x9F5B70C0
CTX_CLEAR_HIDDEN = 0x9F5B6F80
CTX_CLEAR_PRINT = 0x9F5B6B10
CTX_FRAME_ADVANCE = 0x9F5B6E40
CTX_RETOUCH = 0x9F5B66D0
CTX_SKY_TONE = 0x9F5B6790
CTX_BW_TONE = 0x9F5B6830
# 「する / しない」两态：两个上下文的默认高亮分别落在 する / しない
CTX_YN_SURU = 0x9F5B8440
CTX_YN_SHINAI = 0x9F5B8060

MENU_LAYOUT = 0x9F5BFDF0
MENU_REC_P1 = 0x9F5B6C50
MENU_REC_P2 = 0x9F5B6C60
MENU_VISIBLE = 8

# 播放菜单 9 项（menu0..menu8）OK 目标状态
MENU_OK_TARGET = {
    0: "delall",        # 削除 -> 全ての画像を削除しますか? はい/いいえ
    1: "foldersel",     # 再生フォルダー設定
    2: "clearhidden",   # 非表示設定 -> 非表示設定を一括解除しますか?
    3: "disp0",         # 再生画面設定 -> フォーカスポイント/ハイライト/RGB/撮影情報
    4: "yn4_suru",      # 撮影直後の画像確認 -> する/しない
    5: "frame_adv",     # 削除後の次再生画像 -> 後ろのコマ/前のコマ/直前コマ送り方向
    6: "yn6_suru",      # 縦位置自動回転 -> する/しない
    7: "start0",        # スライドショー -> 開始/インターバル設定
    8: "clearprint",    # プリント指定(DPOF) -> 一括解除しますか?
}


def screen(ctx, row=None):
    """一条 SCREEN 伪命令（由 OpChannel 展开成 ZERO/上下文/重绘事件）。"""
    if row is None:
        return "SCREEN 0x%08X" % ctx
    return "SCREEN 0x%08X 0x%02X" % (ctx, row)


def menu_cmds(item):
    """播放菜单项 item(0..8) 的干净画面：页1项0..7 / 页2项1..8。"""
    if item == 0:
        rec, row = MENU_REC_P1, 0
    else:
        rec, row = MENU_REC_P2, item - 1
    return [
        "W32 0x9F5B6C48 0x%08X" % MENU_LAYOUT,
        "W16 0x9F5B6C3A 0x%04X" % MENU_VISIBLE,
        "W32 0x9F5B6C4C 0x%08X" % rec,
        "W16 0x9F5B6C3C 0x%04X" % row,
        "W16 0x9F5B6C3E 0x0000",
        screen(CTX_MENU),
    ]


def row_cmds(ctx, visible=None, row=None):
    """菜单列表屏：必要时先改 C+0x0A 可见行数，再切屏并写光标行。"""
    cmds = []
    if visible is not None:
        cmds.append("W16 0x%08X 0x%04X" % (ctx + 0x0A, visible))
    cmds.append(screen(ctx, row))
    return cmds


def ent(cmds, goto=None):
    d = collections.OrderedDict([("cmds", list(cmds))])
    if goto:
        d["goto"] = goto
    return d


def globals_for():
    """所有状态共享的全局跳转（状态里可用同名键覆盖）。"""
    return {
        # PDF p.24-28：MENU 打开相机菜单，默认落在「撮影メニュー」而不是相册菜单
        "MENU": ([screen(CTX_MENU_ROOT, 1)], "menuroot1"),
        "PLAY": ([screen(CTX_PLAYBACK, 0)], "playback0"),
        "DELETE": ([screen(CTX_DELETE_ALL)], "delall"),
        "INFO": ([screen(CTX_DISPLAY, 0)], "disp0"),
        "THUMB": ([screen(CTX_SLOT_LIST)], "slots"),
        "LEFT": ([screen(CTX_RETOUCH, 0)], "retouch0"),
        "RIGHT": ([screen(CTX_MENU_ROOT, 1)], "menuroot1"),
    }


def make_state(extra):
    """全局按键 + 本状态覆盖/新增（值为 (cmds, goto) 或 (cmds, None)）。"""
    table = globals_for()
    table.update(extra)
    out = collections.OrderedDict()
    for k in sorted(table):
        cmds, goto = table[k]
        out[k] = ent(cmds, goto)
    return out


def build_states():
    states = collections.OrderedDict()

    # ---------------------------------------------------------- 相机菜单根屏（5 个菜单）
    # PDF p.24-28：按 MENU 进入相机菜单，默认高亮「撮影メニュー」；↑/↓ 换菜单，
    # ▶/OK 进入所选菜单列表，MENU/BACK/◀ 退出菜单。
    root_enter = {
        0: (menu_cmds(0), "menu0"),                       # 再生メニュー
        1: (row_cmds(CTX_MENU_SHOOT, SHOOT_ROWS, 0), "shoot0"),
        2: (row_cmds(CTX_MENU_CUSTOM, None, 0), "custom0"),
        3: (row_cmds(CTX_MENU_SETUP, SETUP_ROWS, 0), "setup0"),
        4: ([screen(CTX_RETOUCH, 0)], "retouch0"),        # 画像編集メニュー
    }
    for row in range(MENU_ROOT_MAX + 1):
        enter_cmds, enter_goto = root_enter[row]
        extra = {
            "UP": ([screen(CTX_MENU_ROOT, max(row - 1, 0))],
                   "menuroot%d" % max(row - 1, 0)),
            "DOWN": ([screen(CTX_MENU_ROOT, min(row + 1, MENU_ROOT_MAX))],
                     "menuroot%d" % min(row + 1, MENU_ROOT_MAX)),
            "OK": (enter_cmds, enter_goto),
            "RIGHT": (enter_cmds, enter_goto),
            "LEFT": ([screen(CTX_PLAYLIST)], "playlist"),
            "BACK": ([screen(CTX_PLAYLIST)], "playlist"),
            "MENU": ([screen(CTX_PLAYLIST)], "playlist"),
        }
        states["menuroot%d" % row] = make_state(extra)

    # ---------------------------------------------------------- 撮影 / カスタム / セットアップ菜单列表
    setup_ver_cmds = row_cmds(CTX_MENU_SETUP, SETUP_ROWS, SETUP_VER_ROW)
    for name, ctx, visible, rows, back_row in (
            ("shoot", CTX_MENU_SHOOT, SHOOT_ROWS, SHOOT_ROWS, 1),
            ("custom", CTX_MENU_CUSTOM, None, CUSTOM_ROWS, 2),
            ("setup", CTX_MENU_SETUP, SETUP_ROWS, SETUP_ROWS, 3)):
        for row in range(rows):
            cmds = row_cmds(ctx, visible, row)
            extra = {
                "UP": (row_cmds(ctx, visible, max(row - 1, 0)),
                       "%s%d" % (name, max(row - 1, 0))),
                "DOWN": (row_cmds(ctx, visible, min(row + 1, rows - 1)),
                         "%s%d" % (name, min(row + 1, rows - 1))),
                "OK": (cmds, "%s%d" % (name, row)),
                "RIGHT": (cmds, "%s%d" % (name, row)),
                "LEFT": ([screen(CTX_MENU_ROOT, back_row)],
                         "menuroot%d" % back_row),
                "BACK": ([screen(CTX_MENU_ROOT, back_row)],
                         "menuroot%d" % back_row),
                "MENU": ([screen(CTX_PLAYLIST)], "playlist"),
            }
            if name == "setup":
                # Setup 原始 21 行，既有 setup0..6 仍保持前 7 行原绑定不变；
                # 额外提供翻页键到第 20 行（ファームウェアバージョン）状态。
                extra["PAGEDOWN"] = (setup_ver_cmds, "setupver")
            states["%s%d" % (name, row)] = make_state(extra)

    # ---------------------------------------------------------- Setup 版本行 / Firmware-Version 屏 266
    # 版本行 OK 后切到屏幕 266 上下文 C=0x9F5BCF60（显示层模拟，非物理按键扫描）。
    states["setupver"] = make_state({
        "UP": (setup_ver_cmds, "setupver"),
        "DOWN": (setup_ver_cmds, "setupver"),
        "OK": ([screen(CTX_FWVER)], "firmware"),
        "RIGHT": ([screen(CTX_FWVER)], "firmware"),
        "LEFT": ([screen(CTX_MENU_ROOT, 3)], "menuroot3"),
        "BACK": ([screen(CTX_MENU_ROOT, 3)], "menuroot3"),
        "MENU": ([screen(CTX_PLAYLIST)], "playlist"),
    })
    states["firmware"] = make_state({
        "UP": ([screen(CTX_FWVER)], "firmware"),
        "DOWN": ([screen(CTX_FWVER)], "firmware"),
        "OK": (setup_ver_cmds, "setupver"),
        "RIGHT": ([screen(CTX_FWVER)], "firmware"),
        "LEFT": (setup_ver_cmds, "setupver"),
        "BACK": (setup_ver_cmds, "setupver"),
        "MENU": ([screen(CTX_PLAYLIST)], "playlist"),
    })

    # ---------------------------------------------------------- 顶层 playlist
    states["playlist"] = make_state({
        # 顶层：MENU 进相机菜单根屏（撮影メニュー高亮）；OK 选文件夹，BACK 顶层重绘
        "UP": ([screen(CTX_MENU_ROOT, 1)], "menuroot1"),
        "DOWN": ([screen(CTX_MENU_ROOT, 1)], "menuroot1"),
        "OK": ([screen(CTX_FOLDER_SELECT)], "foldersel"),
        "BACK": ([screen(CTX_PLAYLIST)], "playlist"),
        "LEFT": ([screen(CTX_RETOUCH, 0)], "retouch0"),
        "RIGHT": ([screen(CTX_MENU_ROOT, 1)], "menuroot1"),
        "MENU": ([screen(CTX_MENU_ROOT, 1)], "menuroot1"),
    })

    # ---------------------------------------------------------- 播放菜单 9 项
    for i in range(9):
        ok_target = MENU_OK_TARGET[i]
        ctx_ok = {
            "delall": CTX_DELETE_ALL, "foldersel": CTX_FOLDER_SELECT,
            "clearhidden": CTX_CLEAR_HIDDEN, "disp0": CTX_DISPLAY,
            "yn4_suru": CTX_YN_SURU, "frame_adv": CTX_FRAME_ADVANCE,
            "yn6_suru": CTX_YN_SURU, "start0": CTX_START,
            "clearprint": CTX_CLEAR_PRINT,
        }[ok_target]
        extra = {
            "UP": (menu_cmds(max(i - 1, 0)), "menu%d" % max(i - 1, 0)),
            "DOWN": (menu_cmds(min(i + 1, 8)), "menu%d" % min(i + 1, 8)),
            "LEFT": (menu_cmds(0), "menu0"),
            "RIGHT": (menu_cmds(1), "menu1"),
            "OK": ([screen(ctx_ok)], ok_target),
            "MENU": ([screen(CTX_PLAYLIST)], "playlist"),
            "BACK": ([screen(CTX_PLAYLIST)], "playlist"),
        }
        states["menu%d" % i] = make_state(extra)

    # ---------------------------------------------------------- 再生（PLAY）
    for row in range(3):  # 0=再生 1=2s インターバル設定 2=終了
        ok_target = ("start0", "timer", "playlist")[row]
        ok_ctx = (CTX_START, CTX_TIMER, CTX_PLAYLIST)[row]
        extra = {
            "OK": ([screen(ok_ctx, 0 if ok_target == "start0" else None)],
                   ok_target),
            "BACK": ([screen(CTX_PLAYLIST)], "playlist"),
            "UP": ([screen(CTX_PLAYBACK, max(row - 1, 0))],
                   "playback%d" % max(row - 1, 0)),
            "DOWN": ([screen(CTX_PLAYBACK, min(row + 1, 2))],
                     "playback%d" % min(row + 1, 2)),
        }
        states["playback%d" % row] = make_state(extra)

    # ---------------------------------------------------------- スライドショー开始
    for row in range(2):  # 0=開始 1=インターバル設定
        extra = {
            "UP": ([screen(CTX_START, 0)], "start0"),
            "DOWN": ([screen(CTX_START, 1)], "start1"),
            "OK": ([screen(CTX_TIMER)], "timer"),
            "BACK": ([screen(CTX_PLAYBACK, 0)], "playback0"),
        }
        states["start%d" % row] = make_state(extra)

    # ---------------------------------------------------------- 间隔选择（2/3/5/10 秒）
    states["timer"] = make_state({
        "OK": ([screen(CTX_START, 0)], "start0"),
        "BACK": ([screen(CTX_START, 0)], "start0"),
    })

    # ---------------------------------------------------------- 播放画面设定（再生画面設定）
    for row in range(5):  # 0=設定終了 1=フォーカスポイント 2=ハイライト 3=RGB 4=撮影情報
        extra = {
            "UP": ([screen(CTX_DISPLAY, max(row - 1, 0))],
                   "disp%d" % max(row - 1, 0)),
            "DOWN": ([screen(CTX_DISPLAY, min(row + 1, 4))],
                     "disp%d" % min(row + 1, 4)),
            # OK：0=設定終了で playlist に戻る；1..4 は同じ行で留まる
            "OK": (([screen(CTX_PLAYLIST)], "playlist") if row == 0 else
                   ([screen(CTX_DISPLAY, row)], "disp%d" % row)),
            "BACK": ([screen(CTX_PLAYLIST)], "playlist"),
        }
        states["disp%d" % row] = make_state(extra)

    # ---------------------------------------------------------- 删除确认 / 文件夹选择
    states["delall"] = make_state({
        "OK": ([screen(CTX_PLAYLIST)], "playlist"),
        "BACK": ([screen(CTX_PLAYLIST)], "playlist"),
        "MENU": (menu_cmds(0), "menu0"),
    })
    states["foldersel"] = make_state({
        "OK": ([screen(CTX_PLAYLIST)], "playlist"),
        "BACK": ([screen(CTX_PLAYLIST)], "playlist"),
        "MENU": (menu_cmds(1), "menu1"),
    })

    # ---------------------------------------------------------- 非表示設定 / DPOF 确认
    states["clearhidden"] = make_state({
        "OK": (menu_cmds(2), "menu2"),
        "BACK": (menu_cmds(2), "menu2"),
        "MENU": (menu_cmds(2), "menu2"),
    })
    states["clearprint"] = make_state({
        "OK": (menu_cmds(8), "menu8"),
        "BACK": (menu_cmds(8), "menu8"),
        "MENU": (menu_cmds(8), "menu8"),
    })
    states["frame_adv"] = make_state({
        "OK": (menu_cmds(5), "menu5"),
        "BACK": (menu_cmds(5), "menu5"),
        "MENU": (menu_cmds(5), "menu5"),
    })

    # ---------------------------------------------------------- する/しない 对（4=撮影直後の画像確認, 6=縦位置自動回転）
    for item, pre in ((4, "yn4"), (6, "yn6")):
        back_cmds = (menu_cmds(item), "menu%d" % item)
        for st, ctx, other in ((pre + "_suru", CTX_YN_SURU, pre + "_shinai"),
                               (pre + "_shinai", CTX_YN_SHINAI, pre + "_suru")):
            extra = {
                "UP": ([screen(CTX_YN_SURU)], pre + "_suru"),
                "DOWN": ([screen(CTX_YN_SHINAI)], pre + "_shinai"),
                "OK": back_cmds,
                "BACK": back_cmds,
                "MENU": back_cmds,
            }
            states[st] = make_state(extra)

    # ---------------------------------------------------------- 缩略图 / 文件夹（静态列表）
    states["slots"] = make_state({
        "OK": ([screen(CTX_FOLDER_LIST)], "folders"),
        "BACK": ([screen(CTX_PLAYLIST)], "playlist"),
    })
    states["folders"] = make_state({
        "OK": ([screen(CTX_PLAYLIST)], "playlist"),
        "BACK": ([screen(CTX_SLOT_LIST)], "slots"),
        "MENU": (menu_cmds(1), "menu1"),
    })

    # ---------------------------------------------------------- 修图菜单 D-ライティング（7 项）
    for row in range(7):
        extra = {
            "UP": ([screen(CTX_RETOUCH, max(row - 1, 0))],
                   "retouch%d" % max(row - 1, 0)),
            "DOWN": ([screen(CTX_RETOUCH, min(row + 1, 6))],
                     "retouch%d" % min(row + 1, 6)),
            "BACK": ([screen(CTX_PLAYLIST)], "playlist"),
            "LEFT": ([screen(CTX_PLAYLIST)], "playlist"),
            "RIGHT": (menu_cmds(0), "menu0"),
        }
        if row == 0:      # D-ライティング -> スカイライト / ウォームトーン
            extra["OK"] = ([screen(CTX_SKY_TONE)], "skytone")
        elif row == 3:    # モノトーン -> 白黒 / セピア / クール
            extra["OK"] = ([screen(CTX_BW_TONE)], "bwtone")
        else:
            extra["OK"] = ([screen(CTX_RETOUCH, row)], "retouch%d" % row)
        states["retouch%d" % row] = make_state(extra)

    states["skytone"] = make_state({
        "OK": ([screen(CTX_RETOUCH, 0)], "retouch0"),
        "BACK": ([screen(CTX_RETOUCH, 0)], "retouch0"),
    })
    states["bwtone"] = make_state({
        "OK": ([screen(CTX_RETOUCH, 3)], "retouch3"),
        "BACK": ([screen(CTX_RETOUCH, 3)], "retouch3"),
    })
    return states


def build_doc():
    doc = collections.OrderedDict()
    doc["_comment"] = (
        "D300 按键 -> live-cmd 命令表（start-d300.bat / run-ui.sh --op + "
        "d300_view.py --op，由 tools/op_keymap_build.py 生成）。"
        "状态覆盖：playlist（默认「-- 未登録 [OK]」播放列表对话框）；"
        "menuroot0..4（相机菜单根屏，按 PDF：再生/撮影/カスタム/セットアップ/画像編集）、"
        "shoot0..7（撮影メニュー列表）、custom0..7（カスタムメニュー）、"
        "setup0..6（セットアップメニュー前 7 行，额外 PAGEDOWN 翻到 setupver）、"
        "setupver（Setup 第 20 行ファームウェアバージョン）、"
        "firmware（屏幕 266 C=0x9F5BCF60，確認終了 [OK]；上下文切换重绘模拟）、"
        "menu0..menu8（再生メニュー 9 项：0削除 1再生フォルダー設定 2非表示設定 "
        "3再生画面設定 4撮影直後の画像確認 5削除後の次再生画像 6縦位置自動回転 "
        "7スライドショー 8プリント指定(DPOF)）、playback0..2（再生/インターバル設定/終了）、"
        "start0..1（開始/インターバル設定）、timer（2/3/5/10 秒）、"
        "disp0..4（設定終了/フォーカスポイント/ハイライト/RGBヒストグラム/撮影情報）、"
        "delall（削除确认）、foldersel（再生フォルダー：ND300/全て/記録中）、"
        "clearhidden、clearprint、frame_adv、yn4_* / yn6_*（する/しない）、"
        "slots（C8..C1）、folders、retouch0..6（D-ライティング/赤目補正/トリミング/"
        "モノトーン/フィルター効果/カラーカスタマイズ/編集前後の画像表示）、skytone、bwtone。"
        "每个状态都带全局键：MENU(播放菜单 page1)、PLAY(再生)、DELETE(削除确认)、"
        "INFO(再生画面設定)、THUMB(槽列表)、LEFT(修图菜单)、RIGHT(播放菜单 page1)；"
        "并在本状态定义 UP/DOWN/OK/BACK。"
    )
    doc["_state_schema"] = (
        "{\"initial_state\":\"<name>\", \"states\": {\"<name>\": {\"<KEY>\": "
        "{\"cmds\":[\"...\"], \"goto\":\"<next state>\"} }}}；"
        "每个状态只列自己的键，没有顶层 keys。"
    )
    doc["_command_format"] = (
        "每行一条：# 起为注释。W8/16/32 赋值；OR/AND/ADD/SUB 8/16/32；"
        "INC8/16/32 ADDR MAX（旧值<MAX 则 +1）；DEC8/16/32 ADDR MIN（旧值>MIN 则 -1）；"
        "ZERO ADDR LEN 清零可写 RAM；ADDR:VAL16 = OR16；"
        "SCREEN <ctx> [row] 伪命令：d300_view 展开为清帧缓冲+切上下文 C+可选行号"
        "+置重绘标志+事件 0x08000000（重绘该固件屏幕）。"
        "只写可写 RAM（拒 ROM/MMIO/跨区），大端；W16/... 2 字节对齐、W32/... 4 字节对齐。"
    )
    doc["_tokens"] = (
        "d300_view.py 识别的按键名：UP DOWN LEFT RIGHT OK(Enter) BACK(Esc) "
        "BS(Backspace) MENU(M) PLAY(P) DELETE(D) INFO(I) THUMB(T) "
        "PAGEUP PAGEDOWN HOME END TAB SPACE"
    )
    doc["initial_state"] = "playlist"
    doc["states"] = build_states()
    doc["keys"] = collections.OrderedDict()
    return doc


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--print-stats", action="store_true")
    a = ap.parse_args()
    doc = build_doc()
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
        f.write("\n")
    total = sum(len(v) for v in doc["states"].values())
    print("op_keymap: %d states, %d key bindings, %d bytes -> %s"
          % (len(doc["states"]), total, os.path.getsize(a.out), a.out))
    if a.print_stats:
        for s in ("playlist", "menuroot1", "shoot0", "menu0", "playback0", "disp0", "retouch0"):
            print("%-10s %s" % (s, sorted(doc["states"][s])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
