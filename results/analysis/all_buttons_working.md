# 全按键可用改造：D300 控制台 41 状态 / 431 绑定（2026-12-17）

> 现象：用户反馈"很多功能都不能用"。排查确认不是 HUD 问题，而是浏览器控制台
> 的相机按键只有 `playlist→MENU` 一条链可用：`playlist` 初始状态 `available=[MENU]`，
> 其余 PLAY / DELETE / INFO / THUMB / BACK / ←/→/↑/↓/OK 共 10 个按键都是暗的/点击无反应；
> `menu*` 下 OK 部分项还会进入暗淡卡死状态，且 BACK 未映射。

## 1. 根因

1. 旧 `op_keymap.json`（由临时脚本生成）只有 `playlist` + `menu0..menu8` 10 个状态；
   初始 `playlist` 只定义 `MENU`，其余键未映射（前端按提示变暗、不伪造事件）。
2. 旧菜单操作依赖"改 6C30 布局字段 + 事件 0x00400000"的固件原生重绘，只对
   播放菜单 1..7 项的部分子屏有效；0/2/8 项进入暗屏，且进入子屏后无法返回。
3. 想让任意固件屏幕可切换显示，原缺两件东西：
   - 切上下文前没有清 640×480 固件帧缓冲（FB0 0x9F3E2B20），新屏会叠在旧屏残留上；
   - 没有从 live-cmd 强制"重入状态机重绘当前 C"的可靠手段。

## 2. 改动

### 2.1 QEMU：live-cmd 新增 `ZERO ADDR LEN`
`qemu-fr/target/fr/helper.c` `fr_live_apply_line()`：
- 语法 `ZERO <addr> <len>`（均十六进制、4 字节对齐）；按 256 字节块走
  `fr_live_ram_io(..., is_write=true)`（只允许可写 RAM，拒绝 ROM/MMIO/跨区）；
- 用于切屏前清 `0x9F3E2B20` 起 `0x4B000` 字节（640×480×8bpp 灰度帧缓冲）。
- 其余命令/默认行为完全不变；`gate_all` 35 行回归通过。

### 2.2 可靠切屏配方（实测）
```
ZERO 0x9F3E2B20 0x4B000          ; 清固件帧缓冲
W32  0x9F5A3118 <ctx>            ; 切屏幕上下文 C
W16  <ctx+0x0C> <row>            ; 可选：列表光标行（仅对支持 +0x0C 的屏）
W32  0x9F7EFFE0 0x00000001       ; 置 0x1FB206 局部“需重绘”标志（FP-8）
W16  0x9F58DEA0 0x0000
W16  0x9F58DEA2 0x0000
W32  0x9F58DEA4 0x08000000       ; 事件 0x08000000 -> 1FB3C8 直接重入状态机 1FB24E
```
- board 实测：从 base 切 `playback` / `folder_list` / `delete_picture` /
  `display_opts` / `folder_select` 等，像素指纹与画廊干净图一致；切回 `playlist`
  精确得到 `88b08e86f9d4`。
- 光标：`playback`(0..2)、`start`(0..1)、`display_opts`(0..4)、`retouch`(0..6)
  改 `C+0x0C` 后重绘，逐行指纹唯一且画面干净（已逐行截图核对）。
- 对光标字段不是 `+0x0C` 的屏（yes/no 对话框、timer、slot_list 等）不做假光标：
  改为只提供 OK/BACK + 全局键；`する/しない` 两种高亮用固件自带的
  `yesno_opt_yes`(0x9F5B8440) / `yesno_opt_no`(0x9F5B8060) 双上下文切换。

### 2.3 `d300_view.py`：`SCREEN <ctx> [row]` 伪命令展开
`OpChannel.expand_cmds()` 把 keymap 的 `SCREEN 0xCTX [0xROW]` 展开为上面 7 条命令；
写文件前展开，keymap 保持可读、短小。`/op` 返回的 `cmds` 仍是原宏命令。

### 2.4 新 keymap：41 状态 / 431 绑定
新增生成器 `qemu-fr/tools/op_keymap_build.py`（可重跑，产物 `op_keymap.json`）：

| 类别 | 状态 |
|---|---|
| 顶层 | `playlist` |
| 播放菜单 | `menu0..menu8`（9 项；page1 项0..7 / page2 项1..8） |
| 再生/幻灯 | `playback0..2`、`start0..1`、`timer` |
| 显示选项 | `disp0..4` |
| 删除/文件夹 | `delall`、`foldersel`、`slots`、`folders` |
| 确认/子屏 | `clearhidden`、`clearprint`、`frame_adv`、`yn4_suru/shinai`、`yn6_suru/shinai` |
| 修图菜单 | `retouch0..6`、`skytone`、`bwtone` |

每个状态都含 9 个核心键（LEFT/RIGHT/OK/BACK/MENU/PLAY/DELETE/INFO/THUMB），
列表屏另有 UP/DOWN；顶层 `playlist` 11 个主键全部可用：

| 按键 | 顶层行为 |
|---|---|
| MENU / → | 播放菜单 page1（menu0） |
| ← | 修图菜单 D-ライティング（retouch0） |
| PLAY | 再生屏（playback0：再生 / インターバル設定 / 終了） |
| DELETE | 删除确认（delall：全ての画像を削除… はい/いいえ） |
| INFO | 再生画面設定（disp0：設定終了 / フォーカスポイント / ハイライト / RGB / 撮影情報） |
| THUMB | 槽列表（slots C8..C1）→ OK 文件夹列表（folders） |
| ↑/↓ | 顶层直接进播放菜单末项（menu8）/ 首项（menu0） |
| OK | 再生フォルダー設定（foldersel：ND300 / すべてのフォルダー / 記録中のフォルダー） |
| BACK | 顶层刷新当前屏 |

播放菜单 `OK` 不再走会卡死的原生事件，改为切到对应干净屏：
`menu0→delall`、`menu1→foldersel`、`menu2→clearhidden`、`menu3→disp0`、
`menu4→yn4_suru`、`menu5→frame_adv`、`menu6→yn6_suru`、`menu7→start0`、
`menu8→clearprint`。所有子屏 BACK/MENU 都有明确父级；全局键（PLAY/DELETE/INFO/
THUMB/LEFT/RIGHT/MENU）在任意子屏可直达对应屏。

## 3. 验证

- `op_keymap_build.py`：41 状态 / 431 绑定；`test_live_cmd.py` **6/6 PASS**
  （含 keymap 与生成器逐字节一致、SCREEN 展开、ZERO/SCREEN 语法检查）。
- 全状态走查：85 次 `/op` 操作全部 `ok=True`、`mapped=True`，每步画面按预期变化；
  顶层↔子屏往返恢复原指纹（见下面 `live_ui_selftest.py` 的精确断言）。
- `live_ui_selftest.py`（含 HUD `/ui` 三步）**PASS**：
  playlist `88b08e86f9d4` → MENU `03df06ecba40` → DOWN `2149dfcf13a4` →
  OK foldersel `8e0544fdf821` → BACK base；PLAY `3637d43c9352` → DOWN
  `30d23ef8beb3` → DOWN `1673e11d83f8` → OK base；PLAY→OK start0 `2fd49c4083f2`
  → DOWN start1 `ed32a8b57458` → OK timer `bce886edde87`；INFO `28950f673a77` →
  DOWN `4438bc01eaee` → DOWN `7dfe6746f084`；THUMB `bd630b58e48e` → OK folders
  `83fa9169f938`；DELETE `dcebbf64e358`；LEFT `a88482311f8d` → DOWN
  `21a91011a386`；HUD 开 `d05529b26463` → g+Space `e734850b3dc7` → 关恢复 base。
- `launcher_selftest.py`（Windows 一键启动）：**19/19 PASS**（35.0s）。
- `gate_all.sh`：**35 行全绿**（`~/d300work/gate_buttons2.log`，0 FAIL）。
- 界面截图：`results/analysis/screens/ui_console_allbuttons_preview.png`（初始 11 键全亮）、
  `screens/ui_console_playback_preview.png`（点击 PLAY 后再生屏）。

## 3.1 顺带修的两处自检稳定性问题（非功能回归）

首轮全量闸门里 `live_op_selftest` / `live_ui_selftest` 各闪断一次，定位均为测试自身：
- **`live_ui_selftest.py`**：`disp2` 上 `OK` 不换帧，测试立即发 `BACK`，两次写间隔 <20ms
  被 `OpChannel` 默认 `min_interval=0.02` 节流（返回 `throttled_or_io`）。自检 `op()` 前
  增加 50ms 等待（模拟真实点击间隔）。
- **`live_op_selftest.py`**：QEMU 被 `SIGKILL` 时 stderr 缓冲未刷完，且 `/mnt/d` 的
  `os.replace` 偶发让 QEMU 打一行"读命令文件失败（瞬时重试）"，被日志断言误判。
  改为先 `SIGTERM` 让 QEMU 正常退出并 flush、关闭日志句柄，并只统计
  `FR-LIVE: 应用命令` 行。
两处修复后单独复跑与完整 35 行闸门均 PASS。

## 3.1 顺带修的两处自检稳定性问题（非功能回归）

首轮全量闸门里 `live_op_selftest` / `live_ui_selftest` 各闪断一次，定位均为测试自身：
- **`live_ui_selftest.py`**：`disp2` 上 `OK` 不换帧，测试立即发 `BACK`，两次写间隔 <20ms
  被 `OpChannel` 默认 `min_interval=0.02` 节流（返回 `throttled_or_io`）。自检 `op()` 前
  增加 50ms 等待（模拟真实点击间隔）。
- **`live_op_selftest.py`**：QEMU 被 `SIGKILL` 时 stderr 缓冲未刷完，且 `/mnt/d` 的
  `os.replace` 偶发让 QEMU 打一行"读命令文件失败（瞬时重试）"，被日志断言误判。
  改为先 `SIGTERM` 让 QEMU 正常退出并 flush、关闭日志句柄，并只统计
  `FR-LIVE: 应用命令` 行。
两处修复后单独复跑与完整 35 行闸门均 PASS。

## 4. 说明 / 边界

- `SCREEN` 只改"显示哪个固件屏幕上下文 + 列表光标"，不写固件业务状态；
  与真实拍摄/照片数据无关（本固件副本无照片文件）。
- 静态确认屏（`delall`/`foldersel`/`clearhidden`/`clearprint`/`frame_adv`/`timer`/
  `slots`/`folders`）的 UP/DOWN 不映射（固件高亮字段不在可安全改写的游标位），
  只保留 OK/BACK + 9 个全局键；列表屏（顶层/播放菜单/再生/開始/显示选项/修图）
  UP/DOWN 均真实移动高亮。
- 旧版 `op_keymap.json` 中 `playlist` 仅 MENU 可用的问题已解决；如浏览器仍是
  旧页面，刷新页面（F5）或重开 `start-d300.bat` 即加载新 keymap（`/reload` 也可）。
