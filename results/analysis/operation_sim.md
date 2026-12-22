# 真实固件屏幕上的“操作模拟”最小闭环（op_sim）

日期：2026-12-16　仓库：`D300-emulator-analysis`　固件：`data/B3000111.bin`
工具：`qemu-fr/tools/op_sim.py`（操作执行器）、`qemu-fr/tools/op_selftest.sh`（一键自检）
数据：`results/analysis/artifacts/operation_sim.json`、`results/analysis/artifacts/op_*_result.json`、`results/analysis/screens/op_*.png`

## 0. 结论摘要

- **已打通两条真实的“操作 → 画面/状态变化”路径**：
  - **路径 A（光标/状态机级，8 个操作步骤）**：对 4 个真实屏幕上下文，通过 `poke-set` 绝对写
    `u32[0x9F5A3118]=C` 与 `u16[C+0x0C]`（或 `C+0x0E`）光标字段，再让屏幕 step `0x1FB206`
    重新绘制；每个 `DOWN` 步骤都让真实固件界面产生预期变化（选中行高亮移动 / 标题项变化），
    8/8 PASS（含与 `partial_recovery.md` 已知结果逐像素 md5 对齐）。
  - **路径 B（动作/函数调用级，2 个验证）**：
    - `0x19C3A4(r4=12)` + 返回 `0x1FB206`：语言资源切换动作让 playlist 画面变化
      （FB0 136361→137209 非零像素，1848 px 变化，bbox `[146,70,257,105]`），PASS。
    - `0x24A4E6(r4=0)`（动作表 879..888 的回调，case1）：直接执行确认动作，状态字节
      `u8[0x9F5A1375]` 由 `00`→`06`（并写入时间戳字节），0.52s 完成未挂起，PASS。
- **未打通路径 C（事件队列/键扫描级）**：`0x1FB206` 事件字 `FP-4` 每轮清零、事件分支静态不可达
  （`ui_events.md` §1.4）；直接调 `0x1FB472` 派发块在 playlist ctx 上已知会挂（90s 超时），
  本轮按安全规则未重试。记录为后续工作。
- 总 QEMU 运行次数 **36 次**（≤40），每次单进程串行、全局 `flock`、单次 timeout 12s（≤15s）、
  `start_new_session` 超时 `killpg`；收尾 `pgrep -c -x qemu-system-fr = 0`。

## 1. 可行操作机制与证据

### 1.1 路径 A：上下文光标字段 + 重绘（已实现为默认 `cursor` 模式）

机制（全部实证）：

1. `0x407DC`（空转 PC）处 `fr-cpu.poke-on-pc` 先按 `poke-set` 修改 RAM：
   - `0x9F5A3118`（u32 大端）绝对写入屏幕上下文 `C`（`!FFFF` 清位后再按位或目标值）；
   - `C+0x0C` 或 `C+0x0E`（u16 大端）绝对写入光标/项索引值。
   - `poke-set` 最多 8 组，单次 `u32` 绝对写占 4 组、`u16` 占 2 组，共 6 组（实测日志
     `FR: poke-set 6 组（本拍改了 3 组）`）。
2. 同一 PC 处 `fr-cpu.call-on-pc` 伪调用 `0x1FB206`（`call-sp=0x9F7F0000`、`call-frame=0`、
   `call-noint=1`、`call-max=1`），固件自己按 `C+0x12` 索引屏幕方法表画完整外壳+屏幕内容。
3. 12,000,000 步快照 dump `0x9F3E2B20` 起 `0x70800`（FB0 640×480 灰度 + FB1 + FB2），
   转 PNG 并对相邻步骤做逐像素 diff（变化数、包围盒、最大灰度差）。

四个上下文的实证结论：

| 上下文 | 字段 | 现象 | 依据 |
|---|---|---|---|
| `0x9F5B66D0` retouch（修图菜单 7 项） | `C+0x0C` | 选中行高亮逐行下移：D-ライ→赤目補正→トリミング | 8 步 PASS；基线 FB0 非零 206085、md5 `8e07ba77b2e5` 与画廊一致 |
| `0x9F5B6ED0` display_opts（回放显示选项） | `C+0x0C` | 选中行 設定終了→フォーカスポイント(▶設定)→ハイライト | 基线 191972 / `28950f673a77` 与画廊一致 |
| `0x9F5B71F0` quick_adjust（快速调整菜单） | `C+0x0E` | 标题项名称 クイック調整→輪郭強調→コントラスト | `C+0x0C=1` 与基线像素完全相同（md5 `aba384bcaca2`），`C+0x0E` 才生效 |
| `0x9F5B7BC0` u7bc0（空列表态快速调整，局部屏） | `C+0x0C` | 亮带/单行参数移动：S1=「輪郭強調」164316/`bb8057255b2f`，S2=「コントラスト」165584/`c55339a2f216` | 与 `partial_recovery.md` 表格逐项一致 |

补充观察：对 `0x9F5B66D0` retouch，`C+0x0E=1` 改变的是标题栏显示项（赤目補正+图标），列表行高亮仍由
`C+0x0C` 控制；即 `+0x0C` 是列表行光标，`+0x0E` 更像“当前项/标题项”索引（与 `ui_bridge.md` 中
`S = +0x0E + +0x0C` 的描述一致，具体分配随屏幕族而异）。

语义边界：这是“把菜单状态机的光标状态置为目标值后让固件重绘”，等价于按 DOWN 后状态机应该写出的状态，
但**没有经过按键矩阵扫描/事件队列**（见 §1.3）。

### 1.2 路径 B：动作/设置函数调用（`call` 模式，`--pair-baseline` 出前后对比）

```bash
# 语言装载动作：日语基线 → 中文资源槽 12（r4=12），返回 0x1FB206 重绘 playlist 屏
python3 qemu-fr/tools/op_sim.py --mode call --ctx 0x9F5BDD30 \
  --target 0x19C3A4 --arg4 12 --ret 0x1FB206 --pair-baseline \
  --out results/analysis --prefix op_lang_cn

# 动作表回调 case1：C=0x9F5BDD30，E3=1、E4=0x0A、E6[0]=0，直接调 0x24A4E6
python3 qemu-fr/tools/op_sim.py --mode call --ctx 0x9F5BDD30 \
  --target 0x24A4E6 --arg4 0 --ret 0x407DC --pair-baseline \
  --extra-poke '9F5A01E2:!00FF,9F5A01E2:0001,9F5A01E4:!FF00,9F5A01E4:0A00' \
  --mem-addr 0x9F5A1360 --mem-len 0x100 \
  --out results/analysis --prefix op_action_ok
```

结果：

| 动作 | 目标/入参 | 前后对比 | 判定 |
|---|---|---|---|
| 语言切换 `0x19C3A4` | `r4=12`，`ret=0x1FB206`，C=playlist | FB0 非零 136361→137209；md5 `88b08e86f9d4`→`60f04bcd7306`；变化 1848 px，bbox `[146,70,257,105]`（标题「未登録」→中文变体缺字框；与 `artifacts/language_switch.json` lang_idx12 的 137209 一致） | PASS |
| 确认动作回调 `0x24A4E6` | C=playlist，S=0，E3=1→写值 6，E4=0x0A，E6[0]=0 | 内存 `0x9F5A1360..` 快照：`9F5A1375 00→06`（`ui_bridge.md` §2.2 case1 落点），并写时间戳 `9F5A136E..1373 = 63 0B 1E 17 3B 3B`、清 `9F5A1360..1363 FF→00`；0.52s 无挂起 | PASS |

说明：`0x24A4E6` 尾部两次 `int #0x40` 在本配置（`call-noint=1`）下未导致挂起，回调完整返回 `0x407DC`，
随后正常跑到 12M 步快照；这比 `ui_bridge.md` 原先“没有 μITRON 桩不要直接进回调”的担忧更乐观。

### 1.3 未打通/放弃的路径（记录证据）

- **直接调 `0x1FB472` 动作派发块**：已知在 playlist 上下文会挂死（长时间无输出，前序 90s 超时），
  本轮遵守单次 timeout ≤15s 规则未重复尝试。
- **事件字注入 `0x1FB206`**：`ui_events.md` §1.4 已证 `FP-4` 事件字在两处写 0 且无外部非零写者，
  `0x80000/0x4000000/0x200` 等动作派发分支不可达，因此不投事件字。
- **固件键扫描/事件环形队列（路径 C）**：未找到可安全触发消费的入口（`0x137xxx` 扫描状态机 + 环形队列
  `0x9F58DE48/44/4C` + sem14）；`0x1FBC30` 事件泵消费依赖内核任务调度，本轮未验证。后续可结合
  keysrc/opfront 的发现扩展。

## 2. `op_sim.py` 用法

```bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis

# 光标操作链（默认 cursor 模式）：先跑基线 S0，再逐步 DOWN/UP/HOME/SET:n
python3 qemu-fr/tools/op_sim.py --ctx 0x9F5B66D0 --field 0x0C --ops 'DOWN,DOWN' \
  --out results/analysis --prefix op_retouch

# 只测单个状态（省基线运行）
python3 qemu-fr/tools/op_sim.py --ctx 0x9F5B71F0 --field 0x0E --no-baseline \
  --ops 'SET:2' --out results/analysis --prefix op_quick_adjust_s2

# 动作调用模式
python3 qemu-fr/tools/op_sim.py --mode call --ctx 0x9F5BDD30 \
  --target 0x19C3A4 --arg4 12 --ret 0x1FB206 --pair-baseline \
  --out results/analysis --prefix op_lang_cn
```

主要参数：

- `--ctx`：屏幕上下文 C（写入 `u32[0x9F5A3118]`）。
- `--field`：cursor 模式光标的 `u16` 偏移（默认 `0xC`，可 `0xE`）；`--start` 初始值（默认 0）。
- `--ops`：`DOWN,UP,HOME,SET:n,BASE`；`DOWN`=+1、`UP`=-1、`HOME`=0、`SET:n`=指定行号；
  光标值不得为负；相同状态自动复用结果不重复跑 QEMU。
- `--step`（默认 `0x1FB206`）、`--steps`（默认 12000000）、`--timeout`（默认 12，硬拒绝 >15）。
- `--mode call`：`--target`、`--arg4`、`--ret`（默认 0x407DC）、`--frame`；`--pair-baseline`
  先跑“只调 `--step`”的基线；`--extra-poke` 追加原样 poke 项（总组数 ≤8 校验）。
- `--mem-addr/--mem-len`：快照区默认 FB（`0x9F3E2B20/0x70800`），可换任意 RAM 区间做状态字节验证。
- `--out`/`--prefix`：产物目录与前缀（PNG、diff PNG、`<prefix>_result.json`）。
- 安全实现：`fcntl.flock` 全局锁 `~/d300work/qemu.lock`；`Popen(start_new_session=True)` + 超时
  `os.killpg(SIGKILL)`；所有 QEMU 临时文件（`op_<prefix>_*` 前缀）运行后删除；不修改任何共享文件。

## 3. 场景清单（10 项验证：8 个光标操作步骤 + 2 个动作级）

| # | 名称 | 上下文 C | 操作 | 操作前 PNG | 操作后 PNG | FB0 非零（前→后） | md5 前12（前→后） | 变化统计 | 判定 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | retouch step1 | `0x9F5B66D0` | `C+0x0C` DOWN 0→1 | `screens/op_retouch_s0_base_fb0.png` | `screens/op_retouch_s1_down_fb0.png` | 206085→205397 | `8e07ba77b2e5`→`f096f61dba3e` | 51456 px，bbox `[52,24,587,127]`，maxΔ255 | PASS |
| 2 | retouch step2 | `0x9F5B66D0` | `C+0x0C` DOWN 1→2 | `screens/op_retouch_s1_down_fb0.png` | `screens/op_retouch_s2_down_fb0.png` | 205397→205596 | `f096f61dba3e`→`737d639b3a66` | 51456 px，bbox `[52,80,587,183]`，maxΔ255 | PASS |
| 3 | display_opts step1 | `0x9F5B6ED0` | `C+0x0C` DOWN 0→1 | `screens/op_display_opts_s0_base_fb0.png` | `screens/op_display_opts_s1_down_fb0.png` | 191972→190832 | `28950f673a77`→`4438bc01eaee` | 51456 px，bbox `[52,90,587,241]`，maxΔ255 | PASS |
| 4 | display_opts step2 | `0x9F5B6ED0` | `C+0x0C` DOWN 1→2 | `screens/op_display_opts_s1_down_fb0.png` | `screens/op_display_opts_s2_down_fb0.png` | 190832→192010 | `4438bc01eaee`→`7dfe6746f084` | 51456 px，bbox `[52,194,587,345]`，maxΔ255 | PASS |
| 5 | quick_adjust step1 | `0x9F5B71F0` | `C+0x0E` DOWN 0→1 | `screens/op_quick_adjust_s0_base_fb0.png` | `screens/op_quick_adjust_s1_down_fb0.png` | 164761→164316 | `aba384bcaca2`→`1d460d636528` | 4187 px，bbox `[70,104,295,139]`，maxΔ234 | PASS |
| 6 | quick_adjust step2 | `0x9F5B71F0` | `C+0x0E` DOWN 1→2 | `screens/op_quick_adjust_s1_down_fb0.png` | `screens/op_quick_adjust_s2_down_fb0.png` | 164316→165584 | `1d460d636528`→`cad432ef21d8` | 3154 px，bbox `[70,104,291,139]`，maxΔ234 | PASS |
| 7 | u7bc0 step1 | `0x9F5B7BC0` | `C+0x0C` DOWN 0→1 | `screens/op_u7bc0_s0_base_fb0.png` | `screens/op_u7bc0_s1_down_fb0.png` | 167232→164316 | `77482f9e6f3c`→`bb8057255b2f` | 51456 px，bbox `[52,98,587,197]`，maxΔ209 | PASS |
| 8 | u7bc0 step2 | `0x9F5B7BC0` | `C+0x0C` DOWN 1→2 | `screens/op_u7bc0_s1_down_fb0.png` | `screens/op_u7bc0_s2_down_fb0.png` | 164316→165584 | `bb8057255b2f`→`c55339a2f216` | 51456 px，bbox `[52,150,587,249]`，maxΔ209 | PASS |
| 9 | 语言切换动作 | `0x9F5BDD30` | call `0x19C3A4(12)` @ret `0x1FB206` | `screens/op_lang_cn_before_fb0.png` | `screens/op_lang_cn_after_fb0.png` | 136361→137209 | `88b08e86f9d4`→`60f04bcd7306` | 1848 px，bbox `[146,70,257,105]`，maxΔ234 | PASS |
| 10 | 确认回调动作 | `0x9F5BDD30` | call `0x24A4E6(0)`，E3=1/E4=0x0A/E6[0]=0 | 基线内存 `artifacts/op_action_ok_result.json` `before` | 动作后内存 `after` | —（256B RAM 快照） | mem md5 `128c9f69a37f`→`aac7cc170a89` | 11 字节变化：`9F5A1375 00→06` 等 | PASS |

每步的差异可视化 PNG：`op_<name>_s<k>_down_diff.png`（或 `screens/op_lang_cn_diff.png`），差异图像素三值化
（Δ>96 为 255，否则 128，未变为 0）。

## 4. 一键自检 `op_selftest.sh`

```bash
bash qemu-fr/tools/op_selftest.sh   # 退出码 0/非零
```

- 固定跑 2 个场景共 3 次 QEMU：retouch `DOWN`（2 次）+ quick_adjust `SET:2`（1 次），只写临时目录
  `~/d300work/op_selftest_<pid>` 并清理。
- 断言：`result.pass=True`、`runs` 数、FB0 非零像素（206085/205397、165584）、md5 前缀
  （`8e07ba77b2e5`/`f096f61dba3e`/`cad432ef21d8`）、变化像素数 51456 与 bbox `[52,24,587,127]`。
- 结尾在全局锁内检查无残留 `qemu-system-fr`（`pgrep -c -x` 应为 0）。实测 PASS。
- 未接入 `gate_all.sh`（按要求由 team-lead 决定）。

## 5. 产物文件清单

- 工具：`qemu-fr/tools/op_sim.py`、`qemu-fr/tools/op_selftest.sh`
- 汇总：`results/analysis/operation_sim.md`（本文件）、`results/analysis/artifacts/operation_sim.json`
- 逐场景结果 JSON：`results/analysis/artifacts/op_{retouch,display_opts,quick_adjust,u7bc0,lang_cn,action_ok}_result.json`
- PNG（`results/analysis/`，共 23 个）：
  - `op_retouch_{s0_base,s1_down,s2_down}_fb0.png` + `op_retouch_s{1,2}_down_diff.png`
  - `op_display_opts_{s0_base,s1_down,s2_down}_fb0.png` + `op_display_opts_s{1,2}_down_diff.png`
  - `op_quick_adjust_{s0_base,s1_down,s2_down}_fb0.png` + `op_quick_adjust_s{1,2}_down_diff.png`
  - `op_u7bc0_{s0_base,s1_down,s2_down}_fb0.png` + `op_u7bc0_s{1,2}_down_diff.png`
  - `op_lang_cn_{before,after}_fb0.png` + `screens/op_lang_cn_diff.png`
- 临时文件（`op_*` 前缀）已清理：`~/d300work/optest`、探索图 `op_probe_*.png`、`/tmp/opout_*`。

## 6. 资源与安全合规

- QEMU 仅用既有 `~/qemu/build-fr/qemu-system-fr`，未重建/未运行 `rebuild.sh/ninja/install_into_qemu.py`。
- 全程串行、每进程持 `/home/poohfch/d300work/qemu.lock`（fcntl.flock 与 `flock` 命令互斥）；
  单次 timeout 最大 12s（≤15s），超时 `killpg` 单进程组；未 `pkill` 他人进程。
- 未改动共享文件：`README.md`、`qemu-fr/docs/*`、`probe_ui_ctx.sh`、`probe_lang.sh`、
  `artifacts/ui_gallery_manifest.json`、`gate_all.sh`；未 git commit。
- 本轮累计 QEMU 运行 36 次（探索 13 + 交付 6 场景 14 + 自检 3 轮 9），收尾 `pgrep -c -x qemu-system-fr = 0`。

## 7. 未定项与后续建议

1. **路径 C（真实按键注入）**：仍未打通。建议结合 keysrc/opfront 结果，若找到 `0x137xxx` 键扫描状态机
   的输入位/环形队列消费方式，可在 `op_sim.py` 增加 `--mode key`；当前光标级操作可视为其“状态等价”替代。
2. **屏幕族字段语义**：`+0x0C`（列表行光标）与 `+0x0E`（当前项/标题索引）在不同屏幕族作用不同
   （`quick_adjust` 用 `+0x0E`，`retouch` 两者都有可见效果），建议把每个 manifest 上下文的光标字段
   归属做成表，扩充更多屏幕的 DOWN/UP 场景（如 timer、slot_list、ISO 列表）。
3. **动作表回调**：`0x24A4E6` 直接调用在 `call-noint=1` 下安全，可继续验证 E3=2/3/4 的 case 落点
   （写 1/2/3/4）及 889..894（`0x24B284`）对应的上下文；这属于动作级“OK/返回”语义的扩展。
4. **多步递进的一致性**：当前每步是同一确定性启动下的独立 QEMU 运行（状态由 poke 设置），
   不是单进程内连续按键；若后续要验证“连续按键后固件自己累积状态”，需要能在一次运行内多次注入
   （fr-cpu 目前 `call-max` 只允许一次异常调用，需另找事件/钩子入口）。
5. **自检接入**：`op_selftest.sh` 可按需由 team-lead 加进 `gate_all.sh`（每轮约 3 次 QEMU、约 2-5s）。

---

## 7. 后续：运行时实时操作通道（同日接入）

在离线 `op_sim.py` 之外，随后接入的 QEMU `fr-cpu.live-cmd-file` 运行时通道 +
`run-ui.sh --op` + `d300_view.py --op` 已把“事件注入 → 真固件切屏 → VNC 实时更新”打通
（实测 MENU 事件 `0x00400000`：播放列表 136,361/`88b08e86f9d4` → 播放菜单
222,976/`2569c1470806`，`live_op_selftest.py` PASS）。详见 `live_operation.md`、
`interactive_ops_design.md` §5、`key_event_injection.md`。本文件的光标/动作 10 项验证仍是
离线确定性路径（每次一屏一次 QEMU）。
