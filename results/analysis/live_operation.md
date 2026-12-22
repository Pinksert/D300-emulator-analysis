> **【2026-12-17 修订】播放菜单画面已修复**：本文 2026-12-16 记录的是当时 C=0x9F5B6C30
> 原始上下文直接渲染的结果（指纹 `2569c1470806` 等），该画面文字/图标严重重叠；根因与修复
> （布局头 0x9F5BFDF0、可见行 8、记录表分页、`menu0..menu8` 状态）见
> `results/analysis/menu_cleanup.md` 与 handover §9.17。下文"17 项"实为 9 项。

# 实时操作模拟（live-cmd 通道 + 固件事件注入）结果

日期：2026-12-16（凌晨续）　固件：`data/B3000111.bin`　QEMU：`~/qemu/build-fr/qemu-system-fr`（已重编译）

## 0. 结论

- **打通“运行时按键/事件 → 真固件切屏 → VNC/帧缓冲实时更新”**：
  - 新 QEMU 探针 `fr-cpu.live-cmd-file`（`qemu-fr/target/fr/{cpu.h,cpu.c,helper.h,helper.c,translate.c}`）
    让**运行中的 QEMU** 在空闲 PC（`0x407DC`）/每 4096 步节流读取一个小文本命令文件，
    把 `W8/W16/W32`、`OR/AND` 写到客户机可写 RAM（默认关闭、不改 PC/寄存器/MMIO）。
  - 新前端 `run-ui.sh --op` + `d300_view.py --op` + `op_keymap.json`：查看器按键 → 写 live-cmd
    → QEMU 应用 → 固件重绘 → VNC 显示新屏。
  - 实测（`live_op_selftest.py`，PASS，约 1.5s 全流程）：
    1. `run-ui.sh --op` 起 `d300-b`/VNC，默认 `ctx=0x9F5BDD30` 播放列表对话框
       `-- 未登録 [OK]`：FB0 非零 136,361，md5 `88b08e86f9d4`（VNC 抓帧一致）；
    2. 写入 live-cmd：
       ```
       W32 0x9F58DEA0 0x00000000
       W32 0x9F58DEA4 0x00400000
       ```
       固件屏幕事件等待循环 `0x139076` 从回退槽 `0x9F58DEA4` 取到事件 `0x00400000`
       → `0x1FB5C4` 分派 → `u32[0x9F5A3118]=0x9F5B6C30`；`call-ret=0x1FB206` 重入重绘；
    3. VNC 下一帧：真实固件「播放菜单」屏 `削除 / プリント指定(DPOF) / 非表示設定 / 再生画面設定 / …`：
       FB0 非零 **222,976**，md5 **`2569c1470806`**（与 `key_event_injection.md` 静态探针结果一致）。
  - 证据图：`screens/live_op_before_fb0.png`（播放列表对话框）→ `screens/live_op_after_menu_fb0.png`（播放菜单）。

## 1. 关键修复（本轮实测发现）

1. **`fr_live_ram_io` 的 `plen` 入/出参**：QEMU 8.2 `address_space_translate()` 把 `plen` 当
   入/出参（`address_space_translate_internal` 用 `min(section, *plen)`），初版传 `0` 导致
   全部命令被拒（`plen < width`）。改为 `hwaddr plen = width;` 并在 RCU 读锁内翻译；
   实测所有可写 RAM 区域（SDRAM/VRAM/nodes…）写入成功。
2. **`run-ui.sh --op` 的返回点**：原 `--vram` 的 `call-ret=0x407DC` 会让事件分派后
   `0x1FB206` 返回空闲点、不再重绘；`--op` 模式改为 `call-ret=0x1FB206`（step 返回后重入自身），
   事件切屏后立刻绘制新上下文。非 `--op` 的 `--vram` 行为不变（仍 `0x407DC`）。
3. **事件回退槽门槛**：`0x139076` 条件是 `E & (E ^ u32[0x9F58DEA0]) != 0`；
   连续发送事件时先把 `0x9F58DEA0` 清 0 再写 `0x9F58DEA4=E`，避免重复/包含事件被挡。
4. 默认 `op_keymap.json` 填入**唯一已实测**的 `MENU` 键（上述两条命令），其余键保持为空；
   `test_live_cmd.py` 改为白名单校验（MENU 精确匹配，其余必须空）。

## 2. 入口与文件

| 文件 | 作用 |
|---|---|
| `qemu-fr/tools/run-ui.sh --op [--ctx C] [--n N]` | 起真固件 VNC + live-cmd 通道（隐含 --vram；清空 live-cmd；`call-ret=0x1FB206`） |
| `qemu-fr/tools/d300_view.py --op [--port 59xx]` | 查看 + 按键：按 `op_keymap.json` 写 live-cmd（`M`=MENU 等 token 映射见 `interactive_ops_design.md`） |
| `qemu-fr/tools/op_keymap.json` | 已验证 `MENU` → `W32 DEA0=0; W32 DEA4=0x00400000` |
| `qemu-fr/tools/live_op_selftest.py` | 无人工干预的实时端到端自检（自动选空闲 VNC 端口、纯 Python RFB 抓帧、killpg） |
| `results/analysis/artifacts/live_op_selftest.json` | 自检结果（前后非零像素/md5/命令/日志证据/PASS） |
| `qemu-fr/target/fr/*`（5 文件） | live-cmd 探针实现（含本轮 plen/RCU 修复） |
| `qemu-fr/tools/probe_key_evt.sh` + `key_event_injection.md/.json` | 静态事件注入配方（同一切屏事件，25M 步 dump；15+ 实验矩阵与失败边界） |
| `qemu-fr/tools/op_sim.py` + `op_selftest.sh` + `operation_sim.md/.json` | **离线操作模拟**：8 个光标操作步骤（4 上下文 DOWN 移动高亮/标题）+ 2 个动作调用（语言切换、`0x24A4E6` 确认写状态）全 PASS |

## 3. 当前能力边界（诚实清单）

- 已**实证**的实时按键：`MENU`（`0x00400000`），在默认播放列表屏切到播放菜单；
  `0x80000`/`0x800000` 动作派发在菜单屏上使画面变暗（中间态/无后续，不可作为稳定操作）；
  `0x40000000` 会造成 PC 跑飞（实测 pc=0xfffffff8，需重启会话），不要放进 keymap。
- 真实**按键矩阵/扫描状态机**（`0x137C72/0x1381F6/0x1382B2`、任务 7 `0x175192`、
  键位掩码表）未完成逆向；硬件键位寄存器/来源未定（`key_input_path.md` 未产出）。
- 交互按键表目前只有 `MENU`；方向/OK/返回 的实时事件码尚未确定（`0x1FB206` 内
  `0x100/0x200` 等分支需配合 flags/上下文，实测无稳定画面变化）。
- `live-cmd` 只有绝对写/OR/AND，无相对加减/函数调用；`op_sim.py` 的光标/动作序列是
  离线一屏一次 QEMU 的确定性验证路径，不是 60fps 交互路径。
- QEMU 新编译已包含 live-cmd；`gate_all.sh` 追加 2 行（`实时操作事件`、`固件操作模拟`）→ 共 28 行。

## 4. 复现

```bash
# 一键实时自检（自动挑空闲 VNC 端口，约 1-3s）
cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
python3 qemu-fr/tools/live_op_selftest.py --port 0

# 手工交互（WSL 起 QEMU，Windows/浏览器打开 d300_view.py --op）
bash qemu-fr/tools/run-ui.sh --op --n 57
python3 qemu-fr/tools/d300_view.py --op --port 5957     # 按 M（MENU）触发切屏

# 离线操作模拟自检
bash qemu-fr/tools/op_selftest.sh
```


---

## 5. 扩展（01:40）：ADD/SUB/INC/DEC + 状态化 keymap，UP/DOWN 实时导航实测

上面 §3 的“仅 MENU”已扩展为**播放菜单上下移动**：

1. **live-cmd 新命令**（`helper.c` + 重建）：`ADD/SUB` 8/16/32（模宽度加减）；`INC8/16/32 ADDR MAX`
   （旧值 < MAX 才 +1）与 `DEC8/16/32 ADDR MIN`（旧值 > MIN 才 -1）——带边界饱和，避免越界光标。
2. **`d300_view.py` OpChannel 状态化 keymap**：支持
   `{"initial_state":"playlist","states":{...,"MENU":{"cmds":[...],"goto":"menu"}}}`；
   只在当前状态匹配按键、成功写文件后按 `goto` 切状态，顶层 `keys` 可作全局兜底；旧平铺格式保持兼容。
3. **`op_keymap.json` 现为状态化**：
   - `playlist`（默认 C=0x9F5BDD30）：`MENU` → 清 `0x9F58DEA0`、写事件 `0x00400000` → 切到 `menu`；
   - `menu`（固件 C=0x9F5B6C30，播放菜单 17 项，光标 `u16[0x9F5B6C3C]`=0..16）：
     `DOWN` → `INC16 0x9F5B6C3C 0x0010` + 清 DEA0/写 DEA4=0x00400000（事件令屏幕 step 返回并重入重绘）；
     `UP` → `DEC16 0x9F5B6C3C 0x0000` + 同上。
   - 光标 0→1 实测：高亮从「削除」移到「再生フォルダー設定」（FB0 非零 222,976，md5 `3cbf21b1d7b4`）；
     1→0 回到 `2569c1470806`；`DEC16` 在 0 时保持 0（逐像素回到菜单初始屏）；光标 8 高亮「プリント指定(DPOF)」。
4. **`live_op_selftest.py` 升级为 4 步端到端**（仍 ~3.5s，PASS）：
   `before 88b08e86f9d4` → `MENU 2569c1470806` → `DOWN 3cbf21b1d7b4` → `UP 2569c1470806`；
   产物新增 `screens/live_op_after_down_fb0.png` / `screens/live_op_after_up_fb0.png`；`gate_all.sh` 仍 28 行全绿。
5. `test_live_cmd.py` 扩到 5 项（新增 ADD/SUB/INC/DEC 参考语义与状态化 OpChannel 单测）。
   边界不变：其它方向/OK/返回/其它屏的键仍待按键硬件通路或更多事件码实测。


---

## 6. 扩展（01:45）：OK 打开子菜单 + MENU 返回，6 步端到端自检

1. **新实证事件 `0x04000000` = 播放菜单内的“确认/OK”**：
   - 光标 1（再生フォルダー設定）上注入清 DEA0/写 DEA4=0x04000000 → 打开**再生フォルダー設定子菜单**
     `ND300 / 全てのフォルダー / 記録中のフォルダー [OK]`（FB0 214,079 / md5 `ed9bc2753d66`）；
   - 光标 0（削除）上注入 → 菜单变暗（删除处理/不可用态，FB0 222,976 / md5 `a8bbfb84170f`）。
2. **MENU 事件在子菜单中作“关闭子菜单/返回菜单”**：重发 `0x00400000`（清 DEA0 后写 DEA4）→
   回到播放菜单且光标保留在项 1（md5 `3cbf21b1d7b4`）。
3. `op_keymap.json` `menu` 状态增 `OK`（写 0x04000000）与 `MENU`（写 0x00400000）；状态仍是 menu。
4. `live_op_selftest.py` 扩为 **6 步**（PASS，~4s）：
   `88b08e86f9d4`(播放列表) → MENU → `2569c1470806`(菜单) → DOWN → `3cbf21b1d7b4`(项1) → OK
   → `ed9bc2753d66`(文件夹子菜单) → MENU → `3cbf21b1d7b4`(菜单项1) → UP → `2569c1470806`(项0)。
   新图：`screens/live_op_after_ok_submenu_fb0.png`、`screens/live_op_after_back_fb0.png`。
5. 额外事件扫描（`probe_key_evt.sh`，C=0x9F5B6C30，25M 步静态）：
   `0x00100000`→224,934/`43c76c8d5a91`（列表滚动/过渡中间态）；`0x00200000`→209,816/`3bcdd45e28cd`
   （右侧显示各项当前值/图标的视图）；`0x400/0x800/0x100/0x200` 无变化（与菜单基线同）；
   `0x00080000`/`0x00800000` 在该 ctx 单独注入 8s 超时（动作路径需配合上下文，勿直接映射）。


### 6.1 稳定性修复（live-cmd 命中点改安全 PC）

- 旧配置 `live-cmd-pc=0x407DC + live-cmd-every=4096` 会在任意 PC 采样：若命中
  `0x138CE0`（`0x138CA0` 出队的 `ret:d` 延迟槽）等竞态点，写 `DEA4` 时旧事件已装入
  `r4`，会偶发吞掉新事件（实测 MENU/OK 步骤约 1/3 失败）。
- 改为 `live-cmd-pc=0x139082`（屏幕事件等待 `0x139076` 循环内、`call 0x138CA0` 之前）
  且 `live-cmd-every=0`：写 `DEA0/DEA4` 后紧接 dequeue 读取，无竞态。
- 连跑 `live_op_selftest.py` **8/8 PASS**（含 MENU/DOWN/OK/BACK/UP 六步，总耗时约 2-4s）。


---

## 7. 实时操作命中点最终修正（03:00）：0x138CA0 + RP 调用者过滤

上一轮把 `live-cmd-pc` 从 `0x139082` 改成共享出队入口 `0x138CA0` 后，虽然覆盖了
切换屏幕后的等待包装器，但 8 次实时自检里有 1 次偶发失败（OK 步骤 `FR-LIVE`
已应用 `0x04000000` 但固件没进子菜单）：`0x138CA0` 也被其它任务/其它调用点共用，
事件可能被非 UI 等待者抢先读走。试过把命中点放在 UI 等待函数 `0x138D4C` 入口，
但该函数只在首次等待时进入一次（之后在内部循环），`FR-LIVE` 0 次、全部失败。

最终方案：
1. QEMU `fr-cpu.live-cmd-rp-lo` / `live-cmd-rp-hi`（默认 0/0 = 不过滤）：在 `live-cmd-pc`
   命中点用运行期 `cpu_rp`（call 设置的返回地址，dr1）做 `[lo,hi)` 过滤，再决定是否调用
   `fr_live_cmd`。`translate.c` 用两条 `tcg_gen_brcondi_i32` 包住 helper；默认关闭零开销。
2. `run-ui.sh --op` 与 `live_op_selftest.py`：`live-cmd-pc=0x138CA0` +
   `live-cmd-rp-lo=0x138D4C` + `live-cmd-rp-hi=0x139130`（UI 等待包装器调用点
   `0x138DAC/0x138E9C/0x138F0E/0x13908C/0x1390CC/0x139104` 均落在区间内）。
3. 实测：
   - `live_op_selftest.py` 连续 **6/6 PASS**（每步 md5 与 `qemu_left=0` 一致）；
   - 非默认屏 `ctx=0x9F5B7030`（folder_select）连发 3 个 `0x00100000` 事件：
     `FR-LIVE` 3/3 应用、画面三次变化（修复前该屏后续命令在 `0x139082` 下不生效，
     这正是原先进 `0x138CA0` 的原因）。

**属性汇总**（`cpu.h/cpu.c`）：`live-cmd-file`（默认关）、`live-cmd-pc`（默认 0x407DC）、
`live-cmd-rp-lo/hi`（默认 0/0）、`live-cmd-every`（默认 0）、`live-cmd-poll-ms`（默认 20）。
