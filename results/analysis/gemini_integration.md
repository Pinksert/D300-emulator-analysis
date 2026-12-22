# Gemini 分析补丁合入报告（2026-12-17）

> 来源：`gemini/01-target-fr-fixes.patch`、`02-hw-fr-fixes.patch`、
> `03-d300-ui-cam.patch`、`04-tools-portability.patch` 及合并版
> `gemini/qemu-fr-fixes.patch`（81 文件，+1573 / -154）。
>
> 全部 4 个分组 patch 依次 `git apply` 干净应用；合并版与 4 个分组 patch 的文件集合
> 完全一致（81/81）。本轮除合入外还做了两件事：① 让 Gemini 新增的相机 HUD 能在
> `--op` 的 Web 控制台里真正看到并操作；② 把 `/ui` 通道纳入端到端自检与全量闸门。

## 1. 合入内容（按子系统）

### 1.1 target/fr（01）

| 改动 | 说明 |
|---|---|
| 调试环境变量缓存 | `D300_TLBLOG` / `D300_IRQ_DEBUG` / `D300_TICKLOG` / `FR_TB_DEBUG` 由逐条 `getenv()` 改为一次性缓存（`fr_env_on()`，`'0'` 视为关） |
| `fr_cancel_irq(env, vec)` | 新增：清 `irq_pend[vec]`，无剩余请求时清 `CPU_INTERRUPT_HARD`；`d300_disp` 写 0 撤销请求时调用，避免旧请求留到下次开中断 |
| `fr_callprobe` 帧语义 | `call_frame` 改为与 `trans_enter` 同口径：`R14→[R15-4]`（大端 4 字节）、`R14=R15-4`、`R15-=frame*4`；`call-target=0x1FB206` 时若 `u32[0x9F5A3118]==0` 打印警告（防解引用空指针跑飞） |
| 日志字段修正 | `fr_raise_irq` 注入日志改打印 `irq_vec/irq_level`（原来误打 `inject_vec/inject_level`） |
| 条件分支直跳 | `fr_branch` 记录 `has_cond_branch/target/fallthrough/cond`，TB 出口 `DISAS_JUMP` 走 `translator_use_goto_tb` 直连（槽 0=跳转、槽 1=顺序），否则回退 `lookup_and_goto_ptr` |
| 指令计数批量化 | `fr_needs_exact_insn()`：无逐指令探针（`dump_at/dump_step/trace/inject/tick/evt/live-cmd`）时不在每条指令 `addi cpu_insn,1`，而在 TB 出口一次加 `num_insns`；有探针时保持逐条精确 |
| `regset-set` 精确解析 | 仅当当前 PC 命中 `PC:REG:VAL,...` 里的 PC 时才插 `fr_regset` helper（原先只要字符串非空每条指令都插）；结果按字符串指针缓存 |
| 高地址取指保护 | `pc >= 0xFFFF0000` 时不再进入 `translator_lduw`（会反复穿透 unassigned_mem 重译），直接 `fr_illegal` + `DISAS_NORETURN` |
| 设备 reset | 配合 02 的 `qemu_register_reset`，各设备复位时撤销/清零中断与寄存器 |

### 1.2 hw/fr（02）

- **越界判断防无符号回绕**：`iolog` / `lcd` / `watch` 的 `off + size > SIZE` 改为
  `size > SIZE || off > SIZE - size`。
- **复位回调**：`d300_disp`、`d300_dev5c`、`d300_evt`、`d300_done`、`d300_dual60`、
  `d300_ser50`、`d300_watch`、`d300_clk` 全部注册 `qemu_register_reset`，清零状态并
  （带 IRQ 的）`fr_cancel_irq`；`d300_disp` 撤销请求也调 `fr_cancel_irq`。
- `d300_ctr5c_read`：同一次读内多次取 `now` 改为一次取并复用（多字节读时间一致）。
- `d300_dual60`：新增 `ctrl_writes` 计数，控件区（0x100..0x106）前 64 次写也打 unimp 日志。
- `d300_expeed`：读命令日志区分是否来自 replay 表。
- `d300_ser50`：仅注释/默认值说明修正为 0x08（`SER50_EVT_LVL` 本就是 0x08，行为不变）。

### 1.3 相机与镜头模拟 HUD（03）

- 新增 `qemu-fr/hw/fr/d300_cam.h`：4 支 F 卡口镜头（DX 18-200 VR、50/1.4G、
  24-70/2.8、70-200/2.8 VR）、模式 P/S/A/M、快门 19 档、光圈 16 档、ISO、曝光补偿、
  白平衡/画质/释放模式/测光/AF/AF 区/闪光/包围、VR/LV/保护/删除/放大/半按/释放、
  EV100、景深（超焦距/近远限）。
- `d300_ui.c`：Tab 打开 HUD、`Esc` 关闭、按键控制全部参数（M、`[`/`]`、`,`/`.`、
  `-`/`=`、I、W、Q、R、E、A、F、L、B、N、P、K、BS、Z、S、G、`;`/`'`、`/`/`\`、V、Space）；
  新增属性 `cam/lens/mode/focal/iso/shutter/aperture/vr`；帧缓冲渲染加 `fb_prev`
  脏帧跳过与 1:1 / 2x 快速路径；文本裁剪；`dc->reset` +
  `qemu_register_reset(d300_ui_reset_cb)` 让 `system_reset` 恢复干净画面；
  `fb-w/fb-h` 非法值回退 640×480。

### 1.4 tools 可移植性（04）

- 硬编码 `/home/poohfch/d300work`、`/mnt/d/.../D300-emulator-analysis` 改为
  `$HOME/d300work`、脚本相对路径（`$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)`）、
  `tempfile.gettempdir()` 锁路径。
- `gate_all.sh`：子脚本一律 `bash --norc --noprofile "$PWD/tools/..."`；
  “多上下文真实屏幕”需 `$HOME/d300work/ctx_*.raw`，缺失 SKIP（`GATE_REQUIRE_CTX=1` 强制）；
  新增第 32 行「相机 HUD 与复位」(`test_d300_cam_qmp.py`) 与第 33 行「自然启动 18 任务」
  (`probe_natural_boot_18.sh`)，总 **35 行**。
- `check_phase1.py` 增加对新复位/取消中断/边界写法的护栏检查。

## 2. 本轮补充集成：让相机 HUD 在 Web 控制台可用

Gemini 原版在 `D300_UI_VRAM=1`（`run-ui.sh --op` / `start-d300.bat` 默认）下：
`d300_ui_kbd()` 第一行就 `if (s->vram) return;`，且 `gfx_update` 只画固件帧缓冲，
HUD 只存在于非 vram 的合成菜单模式。因此 Web 控制台既看不到也操作不了 HUD。

本轮改动（不改固件、不改 35/35 基线）：

1. **`d300_ui.c`**：
   - 把 HUD 绘制抽为 `d300_ui_draw_cam_hud(DisplaySurface *sf, const D300UIState *s)`；
   - 相机按键分发抽为 `d300_ui_cam_key(s, key)`（Tab 开关、Esc 关、机身/镜头键），
     菜单导航与相机键彻底分离；
   - 新增 `d300_ui_repaint(s)`：vram 模式强制重画固件帧缓冲并在 `cam_hud` 时叠加 HUD；
     非 vram 保持原菜单渲染；
   - `d300_ui_kbd` 在 vram 模式不再全部 return，允许相机键（重绘不碰固件状态）；
   - `d300_ui_gfx_update` 帧缓冲变化时若 `cam_hud` 打开，同步重叠加 HUD 再刷屏。
2. **`d300_view.py`**：新增 `POST /ui`（body `keysym,down`）→ 直接
   `vnc.key()`，绕过 `OpChannel`（因此不受 keymap 映射/拦截影响，也不写 live-cmd）。
3. **`d300_console.html`**：
   - 工具栏按钮 **「相机 HUD」**（`Tab` 快捷开关；`?hud=1` 打开页面自动展开）；
   - 隐藏侧栏卡片 **「相机与镜头模拟 · HUD 按键」**：30 个按钮（全部按键，`Esc 关 HUD`）；
   - 物理键盘：`Tab` 开关 HUD；HUD 开启时字母/标点/Backspace 直达 `/ui`，
     `Esc` 关 HUD；关闭后恢复原有 `M/P/D/I/T` 等映射；
   - 按钮/面板走 `postUiKey`，与 `/op` live-cmd 完全隔离。
4. **测试**：
   - `live_ui_selftest.py` 新增步骤：`/ui` Tab 开 HUD → `g`+`Space` 画面再变 →
     Tab 关恢复 `menu0` 原始指纹 `03df06ecba40`，并断言 live-cmd 文件未被改写；
   - `test_live_cmd.py` 源码静态检查补 `/ui`、`btnHud`、`data-ui-key`、`postUiKey`；
   - 新截证据图：`results/analysis/screens/cam_hud_web_open.png`、
     `screens/cam_hud_web_op.png`、`screens/ui_console_cam_preview.png`。

## 3. 实测结果

| 项目 | 结果 |
|---|---|
| `tools/rebuild.sh`（WSL，QEMU 重建） | 成功（47 步，无警告/错误） |
| `tools/check_phase1.py` | 阶段 1 静态自检通过（51 文件齐全、168 个 trans_*） |
| `tools/test_d300_cam_qmp.py` | **PASS** `h0=3b36f0b9 h1=a6389a89 h2=57f39b98` |
| `tools/live_ui_selftest.py`（含 HUD 三步） | **PASS**；HUD 开 md5 `530d600585e0` → g+Space `e0ce95ccbf91` → 关恢复 `03df06ecba40` |
| `tools/test_live_cmd.py` | **6/6 PASS** |
| `tools/launcher_selftest.py`（Windows 一键启动） | **19/19 PASS**（34.1s） |
| `emu/fr_selftest.py` | 全过 |
| `emu/frbox_selftest.py`（前轮全量） | 5838/5838（SKIP 3，0 FAIL） |
| `gate_all.sh` | **35 行全绿**（`~/d300work/gate_gemini2.log`；0 FAIL / 0 SKIP，覆盖 168/168） |

关键画面指纹（`--op` 固件帧缓冲镜像 + HUD）：
- 初始播放列表 `136,361 / 88b08e86f9d4`（不变）；
- 播放菜单 page1 `222,976 / 03df06ecba40`、page2 项1 `2149dfcf13a4`、
  子菜单 `214,079 / 6d99da34d467`（全部与修复前基线一致）；
- HUD 开在播放列表上：`d05529b26463`；`g`+`Space` 后 `e734850b3dc7`；
  Tab 关逐像素恢复 `88b08e86f9d4`。

## 4. 说明与注意

- 相机/镜头模型是 **UI 层交互仿真**，不写固件 RAM、不改 35/35 黄金或 168 条覆盖；
  HUD 叠加只发生在显示表面，`--op` 下关掉 HUD 后画面与固件帧缓冲逐像素一致（已断言）。
- `fr_needs_exact_insn()` 的批量计数只在“没有任何逐指令探针/节拍”时生效；
  所有 35 字段、检查点、指令差分、live-cmd 测试均带探针或事件，因此口径不变。
- `gate_all.sh` 中“多上下文真实屏幕”依赖 `~/d300work/ctx_*.raw`（本机存在，实测执行
  且 180 画面全 PASS）；干净机器缺夹具时会显示 SKIP，设 `GATE_REQUIRE_CTX=1` 可强制。
- 使用方式：`start-d300.bat` → 浏览器控制台点「相机 HUD」或按 `Tab`
  （或打开 `http://127.0.0.1:8765/?hud=1`）→ 点右侧 30 键面板或键盘操作
  → `Esc`/`Tab` 关闭。
