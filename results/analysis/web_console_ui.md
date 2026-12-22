# 可操作 Web 控制台（d300_view.py + d300_console.html）

日期：2026-12-16 深夜
基线：`37d8147`（d300_disp 微差分）之后

## 1. 目标与结果

需求：把模拟器做成"可操作的界面"——不只看 VNC 画面，而是能像操作相机一样点击按键，
实时驱动真实固件切屏。

- **入口**
  ```bash
  # 终端 1（WSL）：QEMU + D300 设备 + live-cmd 操作通道
  bash qemu-fr/tools/run-ui.sh --op --n 1

  # 终端 2（Windows / WSL 均可；浏览器模式无需 Pillow）
  python qemu-fr/tools/d300_view.py --op --port 5901
  # 浏览器打开 http://127.0.0.1:8765/
  ```
- **2026-12-17 相机 HUD 集成**：工具栏新增「相机 HUD」按钮（快捷键 `Tab`，
  `?hud=1` 自动展开）；打开后侧栏出现 30 键「相机与镜头模拟 · HUD 按键」面板，
  按键走新后端 `/ui`（原始 QEMU UI 键，绕过 keymap、不写 live-cmd），在 `--op`
  的固件帧缓冲镜像上叠加显示；HUD 开关/关闭后固件画面逐像素恢复。详见
  `results/analysis/gemini_integration.md`。
- **2026-12-17 全键可用**：旧版只有 `playlist→MENU` 可用、其余 10 键暗；
  现由 `op_keymap_build.py` 生成 41 状态 / 431 绑定，顶层 11 键全亮，
  MENU/PLAY/DELETE/INFO/THUMB/LEFT/RIGHT/BACK 全可切换真实固件屏幕，
  细节见 `results/analysis/all_buttons_working.md`。
- **控制台界面**（`qemu-fr/tools/d300_console.html`）：
  - 左侧：640×480 实时固件 LCD（VNC Raw 帧，无插值像素化显示）；
  - 右上状态：连接状态、模式（状态化 keymap / 只读画面）、当前 keymap 状态（如
    `playlist` / `menu0..menu8`）、VNC 分辨率；
  - 右侧相机按键：`MENU / PLAY / DEL / INFO / THUMB / BACK` + 方向盘 + `OK`；
    当前状态可用键高亮（琥珀色），未映射键变暗，点击时提示"当前状态未映射，
    不伪造事件"；
  - 状态卡：操作通道、当前状态、可用按键 chips、keymap 文件、live-cmd 文件；
  - 操作日志：每次按键的时间、token、状态切换与完整 live-cmd 命令列表；
  - 工具栏：刷新状态、重载 keymap、保存当前画面 PNG、全屏显示；
  - 键盘快捷键：`M`=MENU、`P`=PLAY、`D`=DELETE、`I`=INFO、`T`=THUMB、
    方向键、`Enter`=OK、`Esc`=BACK、`PgUp/PgDn` 等。
- **实测链路（2026-12-17 全键可用改造后，`live_ui_selftest.py` 全自动抓帧验证）**：
  - 初始 `playlist` 11 个主键全部可用（`available=[BACK,DELETE,DOWN,INFO,LEFT,MENU,OK,PLAY,RIGHT,THUMB,UP]`）；
  - MENU → `menu0`（`03df06ecba40`）→ DOWN → `menu1`（`2149dfcf13a4`）→ OK →
    `foldersel`（`8e0544fdf821`）→ BACK → `playlist`（`88b08e86f9d4`）；
  - PLAY → `playback0`（`3637d43c9352`）→ DOWN `playback1`（`30d23ef8beb3`）→ DOWN
    `playback2`（`1673e11d83f8`）→ OK 回 `playlist`；PLAY → OK `start0`（`2fd49c4083f2`）
    → DOWN `start1`（`ed32a8b57458`）→ OK `timer`（`bce886edde87`）→ BACK 链返回；
  - INFO → `disp0`（`28950f673a77`）→ DOWN `disp1`（`4438bc01eaee`）→ DOWN `disp2`
    （`7dfe6746f084`）→ BACK；THUMB → `slots`（`bd630b58e48e`）→ OK `folders`
    （`83fa9169f938`）→ BACK×2；DELETE → `delall`（`dcebbf64e358`）→ BACK；
    LEFT → `retouch0`（`a88482311f8d`）→ DOWN `retouch1`（`21a91011a386`）→ BACK；
  - PAGEUP（未映射）不写 live-cmd；`/ui` HUD 开关/操作/恢复逐像素回到 base；
    `/reload` 保留状态。
  旧指纹 `6d99da34d467`（原生子菜单叠层）已由 `8e0544fdf821`（清屏后独立
  再生フォルダー設定屏）替代；改造说明见 `results/analysis/all_buttons_working.md`。

## 2. 后端改动（`qemu-fr/tools/d300_view.py`）

### 2.1 `OpChannel`

- `press_token(token, source="api")`：按当前状态查 keymap → 原子写 live-cmd →
  若条目带 `goto` 则切换状态；返回 JSON 友好结果
  `{ok, mapped, token, state, prev_state, goto, cmds, reason}`；
  未映射返回 `ok=false, mapped=false, reason="unmapped"`，**不写文件**。
- `available_tokens()`：当前状态可用 token ∪ 顶层 `keys` 兜底。
- `snapshot()`：`/status` 用（mode/state/initial_state/states/available/
  mapped_by_state/keymap/live_cmd）。
- `reload_keymap()`：重新读取 keymap 文件，旧状态仍存在则保留，否则回初始态。
- `on_key()` 改为调用 `press_token()`（保留原 VNC keysym → token 语义与 keyup 消耗）。

### 2.2 HTTP API

| 路径 | 方法 | 作用 |
|---|---|---|
| `/` | GET | `d300_console.html` 控制台页面 |
| `/status` | GET | 操作通道 + VNC 状态 JSON（op/state/available/mapped_by_state/vnc/version） |
| `/version` | GET | 帧序号（前端轮询，变化才拉 `/frame`） |
| `/frame` | GET | 当前帧 RGB 原始字节（`w*h*3`） |
| `/op` | POST | body=token，调用 `press_token`，返回结果 + `status` |
| `/reload` | POST | 重载 keymap，返回最新 `/status` |
| `/key` | POST | `keysym,down`：无 `--op` 时/未映射时 VNC 键盘转发 |

### 2.3 浏览器模式去 Pillow 依赖

`blit_rgb(frame, w, rects)` 直接把 VNC Raw（32bpp RGBX 小端）每像素前 3 字节拼进
RGB bytearray；`Image` 改为可选导入，只有 `--grab` / `--tk` 需要 Pillow。
这样 WSL 里没有 Pillow 也能跑 Web 控制台（`live_ui_selftest.py` 就在 WSL 内直接起
`d300_view.py` 验证）。

## 3. 验收

### 3.1 端到端 `live_ui_selftest.py`（入 `gate_all.sh` 第 33 行"可操作界面"）

起真实 QEMU（与 `live_op_selftest` 同配置、自动空闲 VNC 端口）+ `d300_view.py --op`；
纯 HTTP 访问：

- `GET /`：含 `id="cv"`、`data-token="MENU"/"OK"`、`pressToken` 等；
- `GET /status`：`op=true`、`state=playlist`、`available=["MENU"]`、`vnc 640×480`；
- `GET /frame`：初始画面与每一步操作后的画面 md5/nz 与预期一致；
- `POST /op MENU/DOWN/OK/MENU/UP`：全部 `ok=true`；可用键随状态切换；
- `POST /op LEFT`（未映射）：`ok=false, mapped=false, reason=unmapped`，
  live-cmd 文件内容未被改写；状态不变；
- `POST /reload`：`ok=true`，状态保留 `menu`；
- 结束时 QEMU/Web viewer 均存活，killpg 清理后无残留 `qemu-system-fr`。
- 实测结果：`live_ui_selftest.py` PASS（`results/analysis/artifacts/live_ui_selftest.json`）；
  `gate_all.sh` 扩到 **33 行全绿**（`~/d300work/gate_36.log`，4m30s）。

### 3.2 单元测试 `test_live_cmd.py`（6 项全过）

新增 `test_ui_channel_methods`：`available_tokens/snapshot/press_token/reload_keymap`
以及未映射不写文件、`on_key` keyup 消耗、reload 保留状态并生效新映射；静态检查扩展
到 `d300_console.html` 与 `/status` `/op` `/reload` `press_token` `blit_rgb`。

### 3.3 视觉预览

无头 Edge 实拍：`results/analysis/screens/ui_console_preview.png`（playlist 初始态：
画面 "— 未登録 [OK]"，MENU 琥珀高亮，其余按键变暗，右侧状态/日志正常）。

## 4. 用法提示

- 默认 `op_keymap.json` 只包含已实测映射（2026-12-17 画面修复后）：
  - `playlist`：`MENU` → 写播放菜单 page1 参数并切状态 `menu0`；
  - `menu0..menu8`：对应播放菜单 9 项光标（`menu0`=削除 … `menu8`=プリント指定(DPOF)）；
    `UP/DOWN` 移到目标项所在页/行（page1 项0..7、page2 项1..8，每次重写布局
    `0x9F5BFDF0`/可见行 8/记录表基址/行号）并写 `0x00400000` 重绘；`OK` 写 `0x04000000`
    动作事件（状态保持）；`MENU` 重写当前页/行 + `0x00400000` 关闭子菜单/重绘（光标保留）。
    详见 `menu_cleanup.md`。
- 想加新按键：编辑 `qemu-fr/tools/op_keymap.json` 后点界面"重载 keymap"（`/reload`），
  无需重启 QEMU；未验证的键保持未映射，未映射按键不会写入伪造命令。
- 无 `--op` 启动时控制台自动降级为只读画面 + VNC 键转发（适合 d300_ui 重建界面模式）。
