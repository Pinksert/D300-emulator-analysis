# 固件把 UI 画进了帧缓冲：`call-on-pc` 走到 `0x1FB472` 绘制完成，dump 出真实对话框

固件 `data/B3000111.bin`（基址 `0x40000`，大端）。本轮全部是**运行期实证**：
QEMU 侧用探针 `call-on-pc`（`target/fr`，默认关）从空闲自旋 `0x407DC` 伪调用
`0x1FB472`；用新加的 `-d guest_errors` 统计未映射访问；用新加的 `fr-cpu.memdump-*`
把 `0x9F3E2B20` 起的帧缓冲 dump 出来转 PNG（`screens/ui_dialog_fb0.png` / `screens/ui_dialog_fb1.png`）。

---

## 三条结论

1. **上一轮"绘制被 tick 抢占后未返回"是误读：它只是没跑完。**
   加 `call-noint=1`（劫持时清 `PS.I`，屏蔽节拍中断）后，`0x1629E4` 连续跑
   **192,484 步**（1,436,783 → 1,629,267）正常返回 `0x1FB4B4`，整条链走到
   `0x1FB4B6`（`borl #8,0x9F58F2E9`）→ `0x1FB4C6`（`set_flg(17,8)`）→
   `0x1FB4CA`（`tslp_tsk(50)`）→ `0x1FB50C`（call 动作表）→ **`0x24A4E6`**
   → `0x23973A(0x60D6)`，随后固件自己画出整屏对话框。
   （不加 `call-noint` 时 tick 每 200 步抢占一次，空闲任务每次只分到 0.2% 的切片，
  `0x1627E2` 在 25 万步里只前进 38 次迭代 —— 看起来像"卡死"，其实是慢。）

2. **发现并修掉一个 1.875MB 的内存映射缺口：`0x9F370000–0x9F54FFFF` 是显示帧缓冲。**
   这次运行用 `-d guest_errors` 数出 **100,102 笔**未映射访问落在
   `0x9F3E2B20..0x9F44805C`（`write4` 46,747 / `read4` 46,748 / `write1` 6,607），
   全部被 unassigned **丢弃** —— 等于 CPU 画出来的画面被模型吞了。
   QEMU 加 `d300_map_ram("d300-b.vram", 0x9F370000, 0x1E0000)`，
   Oracle `extra_ram` 同步加 `(0x9F370000, 0x1E0000, "ram-vram")`；
   之后同一运行的该窗口未映射访问 **0 笔**（总 invalid 行 103,502 → 3,400），
   `gate_all.sh` **20 行**全部仍绿。

3. **帧缓冲里是固件自己画的真实界面像素**：`0x9F3E2B20` 是一块 **640×480、1 字节/像素**
   的缓冲（`0x4B000` 字节）；`0x9F42DB20` / `0x9F440720` 是两块 **320×240**
   （`0x12C00`）的 1/2 缩放副本。4.3M 步的 dump（`screens/ui_dialog_fb0.png`）里能清楚看到：
   **右上角 `OK` 按钮图标 + 白色面板 + 日文提示框**
   「ワイヤレストランスミッターが / 接続されていません。」（"无线发射器未连接。"）。
   ⇒ `display-controller.md` §7.2 的"CPU 从头到尾没有把任何一帧点阵写进内存"**只对
   那 1000 万步自然窗口成立**（窗口里根本没跑到 UI 绘制代码）；帧缓冲一直存在，只是
   之前没映射、也没被走到。

---

## 一、修复后的完整时序（`c13.tr`，4.35M 步，`call-noint=1`）

| 步数 | PC / 事件 | 说明 |
|---|---|---|
| 1,436,753 | 0x407DC | `FR-CALL` 劫持：r15=外部栈 `0x9F7F0000`、`enter #28`、RP=0x407DC |
| 1,436,783 | 0x1629E4 | 进入绘制函数（`r4=rect`，`r5=0x50`）；把 **OK 图标**画到 FB0 |
| 1,629,267 | 0x1FB4B6 | `call 0x1629E4` 返回后第一条：`borl #8,0x9F58F2E9` |
| 1,629,273 | 0x1FB4C6 | `set_flg(17, 8)`（`int #0x40`, svc 0xD0） |
| 1,630,691 | 0x1FB4CA | `tslp_tsk(50)`（svc 0xDB；在本次强制关中断/伪造帧下 194 步就返回） |
| 1,630,885 | 0x1FB4D4 | 重算 S / 动作表索引 |
| 1,630,909 | 0x1FB50C | `call:d r0` → 动作表 879 的回调 |
| 1,630,911 | 0x24A4E6 | 动作回调；1,630,941 调 `0x23973A(0x60D6)`（命令派发） |
| 1,630,911–3.0M | 0x161xxx | 从 `0x1619A4` 填充循环开始重绘整屏（白色面板 + 背景） |
| 3.0M–4.35M | `0x1B5D1A` / `0x160198` | 字形/图标逐像素 blit（`0x1B64xx` 循环）+ FB0→FB1/FB2 1/2 缩放 |
| 4,300,000 | dump | FB0 正文字完整：OK 图标 + 面板 + 两行日文 |

> 与上一轮 `insn_diff`/`realos-dispatch.md` §111 的差异见 §五：上一轮把"没返回"归因于
> 抢占后调度不再选它，实测是**没跑完**（被抢占拖慢了 1000 倍以上）。

## 二、内存映射缺口与修复

**证据（`-d guest_errors`，同配置同 2M 步，仅改映射前后）**

| 指标 | 修前 | 修后 |
|---|---|---|
| 未映射访问总条数（解析 `Invalid write/read`） | 103,423 | 3,321 |
| 其中落在 `0x9F370000–0x9F54FFFF` | **100,102** | **0** |
| 该窗口地址范围 | `0x9F3E2B20..0x9F44805C` | — |
| 读写构成（修前） | write4 46,747 / read4 46,748 / write1 6,607 | — |

**缓冲区三块（地址常量来自绘制代码 `0x160198/0x1602BC/0x1629E4` 等）**

| 名称 | 基址 | 大小 | 几何 | 说明 |
|---|---|---|---|---|
| FB0 | `0x9F3E2B20` | `0x4B000` = 307,200 | 640×480 × 1B | 主帧缓冲：0=背景、255=面板、文字抗锯齿值 24..88 |
| FB1 | `0x9F42DB20` | `0x12C00` = 76,800 | 320×240 × 1B | FB0 的 1/2 缩放（值映射不同：背景=96、面板=128） |
| FB2 | `0x9F440720` | `0x12C00` = 76,800 | 320×240 × 1B | 与 FB1 同内容 |
| （0x1F 区还引用） | `0x9F372320` / `0x9F3BD320` | 0x4B000 间隔 | — | 本轮未走到，同窗口一起覆盖 |

**修复**：`qemu-fr/hw/fr/nikon_d300.c` 加 `D300B_VRAM_BASE=0x9F370000` /
`D300B_VRAM_SIZE=0x1E0000`（上界正好接 nodes 区 `0x9F550000`），
`emu/frbox/machine.py` 的 `extra_ram` 同步加 `ram-vram`。

## 三、帧缓冲 dump 的逐时刻画面（PNG 在仓库）

| 步数 | FB0 非零 | FB0 内容 | FB1/FB2 非零 |
|---|---|---|---|
| 1,630,000 | 2,367 (0.8%) | 只有右上角 `OK` 图标 | 823 (1.1%) |
| 3,000,000 | 46,044 (15.0%) | `OK` 图标 + 白色面板（x=80..559, y=180..~272） | 76,800 (100%) |
| 3,600,000 | 57,266 (18.6%) | 面板 + 第一行日文中段（绘制到一半） | 76,800 (100%) |
| **4,300,000** | **53,395 (17.4%)** | **完整对话框**：OK 图标 + 白底(255×50,027) + 两行日文 | 76,800 (100%) |

最终 4.3M 的像素统计：FB0 非零 bbox `x=80..587, y=64..299`；白底(255) bbox
`x=80..559, y=180..299`（50027 像素）。FB1/FB2 前两值 `96:60,393`、`128:15,818`，
非 mode bbox `x=40..293, y=32..153`，正好是 FB0 元素坐标 ×1/2。

![对话框（FB0 640×480 灰度直读）](screens/ui_dialog_fb0.png)

## 四、反向对照与新增验收（`probe_ui_fb.sh`，已接入 `gate_all.sh` 第 20 行）

- **A（劫持）**：`call-noint=1` 调 `0x1FB472`，跑 4.3M 步 dump → FB0 非零 53,395、白底
  50,027、FB1/FB2 全满；
- **B（不劫持）**：去掉 `call-on-pc`，其余配置与步数完全相同 → raw 460,800 字节**全 0**；
- **C（防没跑到）**：两次 dump JSON 的 `steps` 都是 4,300,000。

```
A 劫持  : steps=4300000 fb0非零=53395 白底255=50027 fb1全非零=True
B 未劫持: steps=4300000 fb0+fb1+fb2 非零=0 (raw=460800 字节)
A/B/C 全 PASS
```

## 五、局限与更正

1. **更正 §111 的结论**：不是"被 tick 抢占后未返回"，是**绘制要 ~192k 步（后续整屏
   ~2.7M 步）**，不关中断时被每 200 步一次的 tick 切成碎片，进度极慢。`call-noint=1`
   （清 `PS.I`）让被调块一口气跑完；它不自动恢复 `PS.I`，只用于观察副作用。
2. **`0x1FB472` 是 `0x1FB206` 内部的块，不是函数入口**：我们靠 `call-frame=28` +
   外部栈拼出一个合成帧；绘制完成、回调跑完后，**返回路径是坏的**：在 VRAM 未映射
   的 `c11` 运行里，~4,429,800 步 `reti` 返回到 `0x470`，随后在 0 区线性滑到 `0x8366`
   自旋（`4.5M` 步的运行在 120s 超时）。所以本实验**只取渲染完成那一刻的帧缓冲**，
   不把后续流程当固件真实行为。
3. **8bpp 值到 RGB 的映射未知**：PNG 按 `值→灰度` 直读，文字/图标形状清楚；
   `display-controller.md` 说的"显示控制器/EXPEED 负责出像素"是否再读这块缓冲，未验证。
4. **仍未映射的外设（修后残留 3,321 笔）**：`0x40040000` 显示控制器 105 写/4 读
   （本次没开 `D300_LCD`）、`0x40010000/0x40011000` 771×2 写、`0x5C002000` 门铃
   （没开 `D300_DEV5C`）、`0x6F000000` 108 笔等 —— 它们是下一步。
5. 复现：
   ```bash
   cd qemu-fr && bash tools/probe_ui_fb.sh          # 断言 + A/B 对照（~1s）
   bash tools/probe_call_ui_fb.sh 4300000 fb 1     # dump + 转 PNG 到 ~/d300work/fb_*.png
   ```


---

## 六、从真入口 `0x1FB206` 调到完整屏幕：`-- 未登録 [OK]`（9M/12M 稳定）

上一节的 `0x1FB472` 是 `0x1FB206` 中途的块（需要合成帧）。改从**真函数入口**
`0x1FB206`（`FRAME=0`：它自己做 `stm1/st dr1/enter #28`，`RP` 由探针给、`ld dr1/ret`
会正常回；外部栈 `0x9F7F0000`、`call-noint=1`）调用，12M 步 dump 出完整屏幕：

![播放/记录列表屏幕（FB0 640×480 灰度直读）](screens/ui_screen_fb0.png)

- 屏幕内容：**标题栏「-- 未登録」+ 右上角 `OK` 按钮 + 暗色面板**（面板值 29，白底/图标
  值 96..238 抖动）；FB0 非零 136,361 像素，暗面板 29 有 113,632 像素，亮像素(≥200) 16,381。
- **9M 与 12M 两帧逐字节相同（0 差异）** ⇒ 屏幕绘制已稳定完成、不是还在画。
- 时序（`m4.tr`，4.1M 步轨迹）：
  - 1,436,754 入口 `0x1FB206` → 1,436,761 `0x138C2C`（清事件队列）→ 1,436,926 `0x1F597E`
    （`ref_tsk(0x17)`）→ 1,437,050 `0x138D18` → 1,437,067 状态机 `0x1FB24E`；
  - 1,437,082 `0x14CD98` 返回后，1,437,599 调 **`0x161CE4`**（背景面板填充 + 写 FB0/FB1/FB2）；
    **一直到 2,347,262 才返回**（耗时 **909,663 步**，`0x1619A4` 系列的三缓冲填充循环）；
  - 2,347,262 `0x1FB2A4` 调屏幕方法表 `+4` 初始化钩子（`0x2167BA`，250 步内执行完），
    2,347,512 `0x1FB2C6` 调 3 次 `0x1FB1D8` 画标题/按钮；之后进入屏幕内循环，画面不再变。
- **UI 绘制阶段不写显示控制器**：开 `D300_LCD=1 D300_LCD_LOG=1` 跑整段，`FR-LCD: W` 共
  **270 笔，全部是启动窗口 step 574,987–576,266 的初始化**（`late > 1M = 0`），
  也就是说这次屏幕渲染只改 `0x9F3E2B20` 之后的 RAM 帧缓冲，不经过 `0x40040000` 寄存器。
- 记入 `probe_ui_fb.sh` 的 **S 断言**：入口 `0x1FB206`、12M 步、FB0 非零 >13 万 /
  暗面板29 >10 万 / 亮像素(≥200) >1 万 / `steps==12000000`，现与 A/B 一起进 `gate_all.sh`。

**仍存在的局限**：`call-noint=1` 期间屏幕自身的内层循环停在 `0x406xx` 的内核服务壳里
（9M/12M 的 dump JSON `pc=0x406c0/0x406a0`），没有回到 `call-ret=0x407DC`；但帧缓冲
已完整且稳定，可直接作为画面证据。另外 `probe_call_ui_fb.sh` 现在默认带
`D300_LCD=1 D300_LCD_LOG=1`（让 0x4004 的 109 笔访问落入显示控制器模型而不是 unassigned），
并支持第 4/5 参 `TARGET/FRAME`。

---

## 七、把固件帧缓冲接进 QEMU 显示表面（`d300-ui` 的 vram 模式）

§六 之前，QEMU 窗口里看到的是 `d300_ui.c` 的**结构化重建图**（ROM 文案池 + 7×12 点阵），
头部注释还写着"这不是固件渲染出来的像素"。现在给 `d300-ui` 加了**镜像模式**：

- 开关：`-global d300-ui.vram=on` 或环境变量 `D300_UI_VRAM=1`（默认关，重建模式逐字节不变）；
  帧缓冲地址可用 `-global d300-ui.fb-addr=` 改，默认 `0x9F3E2B20`（FB0）。
- 行为：每次 `gfx_update` / `invalidate`（以及 realize 时）从客户机内存读 640×480 字节 FB0，
  按 **值→灰度**（R=G=B=v）写入 QEMU 显示表面并 `dpy_gfx_update_full`；
  键盘事件在 vram 模式下不动作（不覆盖固件画面）。
- 停机同步：`fr_dump` 退出前通过弱符号 `d300_ui_vram_on_stop()` 让 vram 模式再同步一次显示表面；
  若环境变量 `D300_UI_PPM` 非空，把**显示表面本身**（不是客户机内存）导出 PPM 供自动验收。
- 本模式不改变任何设备/CPU 行为，只在显示层读内存。

**验收（`tools/probe_vram_window.sh`，已接入 `gate_all.sh` 第 21 行）**

| 用例 | 配置 | 结果 |
|---|---|---|
| A 劫持 | `TARGET=0x1FB206 FRAME=0`、12M 步、`D300_UI_VRAM=1` | 显示表面 640×480 / 307,200 像素，逐像素 R=G=B 且 == 客户机 FB0 原始字节，**不一致 0**；FB0 非零 136,361；日志有 `D300-UI: vram 模式` |
| B 不劫持 | 同 12M 步、去掉 `call-on-pc` | 显示表面最大像素 **0**（全黑）——反证窗口内容不是重建图而只来自固件写入 |
| C 防没跑到 | 两次 dump `steps` | 都是 12,000,000 |

`gate_all.sh` 现 **21 行全绿**。

**仍存在的边界**：8bpp 值到 RGB 的真实映射（调色板/LUT）仍未解出，当前一律按灰度；
验收走的是 `fr_dump` 停机钩子触发的同步 + PPM 导出，交互窗口的周期性 `gfx_update`
走同一 `d300_ui_render_vram()` 路径但没有图形环境自动截屏测试；画面本身仍是
`call-on-pc` 合成上下文里固件画出来的（自然运行还没走到 UI 入口）。

---

## 八、更正 §六 的"0x406xx 没回到 call-ret"局限：那是屏幕事件循环 + 公共异常入口采样，不是卡死

§六 写"`call-noint=1` 期间屏幕自身的内层循环停在 `0x406xx` 的内核服务壳里，没有回到
`call-ret=0x407DC`"。本轮复核：

- **屏幕 step 本来就不返回**：`0x1FB206` 是屏幕 11 的 step 主体（`ui_events.md` §1.1），
  函数内 `0x1FB24E` 状态分发循环 + `0x1FB510` 自递归，只有切屏才从 `0x1FB604` 退出；
  停在屏内循环是设计行为，不是"没返回"。
- **`0x406xx` 是公共异常/系统调用入口，不是内核忙等壳**：反汇编
  `0x406A0..0x406E2` = 以 `0x40660` 的半字跳转表分发服务（`lduh r12,r12; add r13,r12;
  call r12`）→ `0x404E6` → `0x406C0` 恢复 `r0..r10` → `0x406E2 reti`。
- **采样证明在动**：同配置 12,000,000 步 dump 的现场是 `pc=0x406A0, rp=0x13908C`，
  多跑 200 步（12,000,200）后 `pc=0x138CE0`（回到用户态事件队列代码）、`r15=0x9F7EFF94`、
  `ssp=0x8400`；9,000,000 / 9,000,200 两步也分别落在 `0x406C0` 与 `0x4067C`。
  ⇒ dump 恰好落在短小的异常入口内只是采样瞬间，12M 帧内容（9M/12M 逐字节相同）也不受影响。

---

## 九、真实显示链路端到端：固件帧缓冲 → QEMU 显示表面 → VNC → 客户端像素

`probe_vram_window.sh` 走的是 fr_dump 停机钩子 + PPM 导出；本轮再补一条**真正窗口/网络显示**
链路（`tools/probe_vram_vnc.sh`，已接入 `gate_all.sh` #24）：

- 启动真 QEMU：`-display none -vnc :47`，全套探针配置（`D300_UI_VRAM=1` + `call-on-pc`
  在空闲点 `0x407DC` 调真入口 `0x1FB206`、`call-noint=1`），**不设 dump-at-step**，
  QEMU 一直跑（停在屏内事件循环）。
- 纯 Python RFB 3.8 客户端（无第三方依赖）连 `127.0.0.1:5947`，SetPixelFormat(32bpp RGB)、
  SetEncodings(raw)、请求整屏，轮询直到固件把帧画完。
- 实测抓到：640×480、全像素 R=G=B、**非零 136,361 / 值 29 暗面板 113,632 / 亮≥200 16,381**
  （与 `screens/ui_screen_fb0.png` 的 FB0 统计逐项相同）；抓帧时 QEMU 进程仍存活（屏内循环持续跑）。

同时给 `tools/run-ui.sh` 加 `--vram`：交互时直接 `bash tools/run-ui.sh --vram`，
再用 `d300_view.py` 看 VNC 画面，窗口里看到的就是固件帧缓冲（约 12M 步后出现，
约 1–2 秒内稳定）。

踩坑记录：手写 RFB 时 `SetEncodings` 的 encoding 是 32 位（`>BxHi`），写成 16 位会让
QEMU 卡在等消息剩余字节、永远不回 FramebufferUpdate（表现为握手成功但取帧超时）。

---

## 十、多上下文真实屏幕：同一 `0x1FB206` 换 C 画出五张不同的固件界面

`0x1FB206` 是屏幕 11 的 step 主体，它读全局 `C = u32[0x9F5A3118]` 决定当前屏幕
（`ui_events.md` §2）。`probe_call_ui_fb.sh` 新增第 6 参 `CTX`（默认 `0x9F5BDD30`），
可把 C 换成 ROM 初始化过的其它屏幕上下文；仍从空闲点 `0x407DC` 伪调用 `0x1FB206`
（12M 步、`call-noint=1`），固件就会画出**不同的真实界面**（不是重建图）：

| 名称 | C | FB0 非零 | FB0 md5 前 12 位 | 画面内容 | PNG |
|---|---|---|---|---|---|
| playlist（默认） | `0x9F5BDD30` | 136,361 | `88b08e86f9d4` | 标题「-- 未登録」+ OK + 暗色列表 | `screens/ui_screen_fb0.png` |
| timer | `0x9F5B6D20` | 109,736 | `bce886edde87` | 自拍定时菜单：2秒/3秒/5秒/10秒，首行高亮+OK | `screens/ui_ctx_timer_fb0.png` |
| playback | `0x9F5B6DB0` | 81,003 | `3637d43c9352` | 再開 / インターバル設定 / 終了 + OK | `screens/ui_ctx_playback_fb0.png` |
| delete_confirm | `0x9F5B6DD0` | 37,603 | `a34568a040bd` | 确认对话框：メモリーカード内のデータを全て削除します。よろしいですか？ + 感叹号图标 | `screens/ui_ctx_delete_confirm_fb0.png` |
| interval | `0x9F5B6CE0` | 53,374 | `2fd49c4083f2` | 開始[OK] / インターバル設定 | `screens/ui_ctx_interval_fb0.png` |

![自拍定时菜单（C=0x9F5B6D20）](screens/ui_ctx_timer_fb0.png)

**断言（`probe_ui_ctx.sh`，已接入 `gate_all.sh` #25）**：五个上下文各跑 12M 步 →
`steps==12000000`、FB0 非零像素与上表**逐一精确相等**、FB1 全满 76,800、五张 FB0
内容 md5 互不相同。实测全 PASS。

**边界如实记录**：
- 这些画面仍是 `call-on-pc` 合成调用上下文里固件自己画的；换 C 只是给屏幕函数不同的
  数据上下文，不代表真机从某个菜单点击进入该屏的完整状态机路径。
- 某些候选上下文不在本画廊里：`0x9F5B6C30`（222,976 非零）画出的列表文字有明显重叠
  （像切屏/滚动中的过渡态）；`0x9F5B6D80` / `0x9F5B6B70` / `0x9F5B6B90` 的 FB0 全 0 而 FB1
  全满（背景全黑）；`0x9F5B6D00` / `0x9F5B6D40` 在该配置下 12M 步没产出快照（未细查）。

---

## 十一、屏幕画廊扩到 11 张（第二批 6 张完整界面）

按 §十 的方法继续扫 `0x9F5B6xxx` 的其它上下文，新增 6 张**完整、无重叠**的真实固件界面
（`probe_ui_ctx.sh` 现已覆盖 11 个上下文，全部 12M 步、FB0 非零精确匹配、md5 互异）：

| 名称 | C | FB0 非零 | md5 前 12 位 | 画面内容 | PNG |
|---|---|---|---|---|---|
| display_opts | `0x9F5B6ED0` | 191,972 | `28950f673a77` | 「設定終了」+ OK：フォーカスポイント / ハイライト / RGBヒストグラム / 撮影情報（带复选框，首行高亮） | `screens/ui_ctx_display_opts_fb0.png` |
| display_opts2 | `0x9F5B6BC0` | 80,484 | `e924b7b82f32` | 「設定終了」+ OK：撮影情報 / 日付 | `screens/ui_ctx_display_opts2_fb0.png` |
| yesno | `0x9F5B6E00` | 81,699 | `c10851299fd1` | する / しない（しない高亮）+ OK | `screens/ui_ctx_yesno_fb0.png` |
| frame_advance | `0x9F5B6E40` | 80,617 | `bf2ef6c59b53` | 带帧/播放图标的三项：後ろのコマ / 前のコマ / 直前コマ送り方向に従う | `screens/ui_ctx_frame_advance_fb0.png` |
| clear_hidden | `0x9F5B6F80` | 62,715 | `4b3c75a45775` | 感叹号 + 「非表示設定を一括解除しますか?」+ はい / いいえ[OK] | `screens/ui_ctx_clear_hidden_fb0.png` |
| clear_print | `0x9F5B6B10` | 61,995 | `f0cda0ad4c4d` | 感叹号 + 「プリント指定を一括解除しますか?」+ はい / いいえ[OK] | `screens/ui_ctx_clear_print_fb0.png` |

![回放显示选项（C=0x9F5B6ED0）](screens/ui_ctx_display_opts_fb0.png)

![解除隐藏项确认（C=0x9F5B6F80）](screens/ui_ctx_clear_hidden_fb0.png)

**补充观察**：
- 确认对话框（clear_hidden/clear_print）的 FB1 非零 75,712（有 1,088 个值为 0 的边角），
  所以 `probe_ui_ctx.sh` 的 FB1 断言改为“非零 ≥75,000”，其余 9 张仍是 76,800 全满。
- 同批扫到的其它候选未纳入：`0x9F5B6E60/6EB0/6EF0/6D80/6B70/6B90/6BF0` 只有 title/局部或全黑；
  `0x9F5B6AD0/6C50/6C60` 只画出标题/首行（重叠或截断，像过渡态）；
  `0x9F5B6F40/6F60/6FA0/6FC0/6FE0/6A10/6A50/6A70/6A90/6AF0/6B30/6B50/6BB0/6C00`
  在 12M 步内没产出快照；`0x9F5B6E00` 与 `0x9F5B6E90` 内容相同（后者未重复列为条目）。

---

## 十二、画面输出并行完善（2026-12-15 晚，四路收口）

1. **d300-ui 的 vram 模式支持可配置帧缓冲几何**：新增属性 `fb-w`/`fb-h`（默认 640/480，
   旧行为不变）；源比显示表面小时按最近邻放大（目标 `(x,y)` 取源
   `(x*fb_w/width, y*fb_h/height)`，320×240→640×480 即 2×2 块）。这样 FB1
   `0x9F42DB20` / FB2 `0x9F440720` 的 320×240 缓冲也能进 QEMU 显示表面。
   - 新断言 `tools/probe_ui_fb_src.sh`（**gate_all #26**）：对 FB1、FB2 各跑一次
     12M 步劫持配置，`D300_UI_PPM` 导出的 640×480 显示表面全灰度、逐像素 == 源缓冲
     2×2 最近邻放大（**0 差异**）、源非零 76,800、steps=12,000,000；实测试验全 PASS。
2. **实时 VNC 多画面**：`tools/run-ui.sh --vram --ctx <hex>` 可指定任意屏幕上下文
   （默认 `0x9F5BDD30`，poke 到 `u32[0x9F5A3118]`）；`tools/probe_vram_vnc.sh` 增加
   非默认上下文断言：ctx=`0x9F5B6ED0`（回放显示选项）VNC 抓帧 640×480 全灰度、非零
   **精确 191,972**、值29 75,040、亮≥200 26,817，抓帧时 QEMU 仍存活；默认上下文
   断言保持原样。运行 `bash tools/run-ui.sh --vram --ctx 0x9F5B6ED0` 即可交互查看。
3. **屏幕画廊总览图**：新工具 `tools/ui_contact_sheet.py`（纯 Python 手写 PNG）把 11 张
   画面缩 1/2 排成 4 列网格 → `results/analysis/screens/ui_gallery_contact_sheet.png`（1320×752）。
   追加扫描的候选（6A70..6C00 等）FB0 全 0，未发现新的完整屏幕。
4. **8bpp 色彩映射调查**（`results/analysis/fb_color_mapping.md` +
   `tools/fb_color_analysis.py`）：
   - 显示控制器 270 笔初始化写里**没有 256 项调色板**，只有四组几何 + 两块 56 字节同形表
     （`+0x400/+0xC00`，疑似 gamma/色彩校正，语义仍未定）；
   - **FB1 与 FB2 不是同内容**（例：ctx_playlist 有 34,094/76,800 字节不同；面板区
     FB1=135、FB2=125，文字区 FB1=108、FB2=161）——更正 §二“FB2 与 FB1 同内容”的说法；
   - FB0(2x,2y)→FB1 无固定逐值查表：11 个画面合并 36 个 FB0 值中 6 个对应多个 FB1 值；
   - ⇒ 继续按 值→灰 直读作为明确近似，等真机/EXPEED 捕获再补调色板。

`gate_all.sh` 现 **26 行全绿**。

---

## 十三、屏幕画廊扩到 15 张：中段上下文（0x9F5B65xx–6Axx）新增 4 张完整界面

对 ROM 中 0x9F5B6500–0x9F5B6AFF 的 57 个 4 字节对齐候选指针做并行扫描
（每候选 `timeout 4`，12M 步、C=候选、0x1FB206），9 个产出 raw、7 个 FB0 非零、5 张
完整清晰（`0x9F5B6690` 与 `0x9F5B69D0` 同图），把其中 4 张新完整界面加入画廊：

| 名称 | C | FB0 非零 | md5 前 12 位 | 画面内容 | PNG |
|---|---|---|---|---|---|
| retouch | `0x9F5B66D0` | 206,085 | `8e07ba77b2e5` | 修图菜单（7 项带图标，首行高亮）：D-ライ / 赤目補正 / トリミング / モノトーン / フィルター効果 / カラーカスタマイズ / 編集前後の画像表示 | `screens/ui_ctx_retouch_fb0.png` |
| sky_tone | `0x9F5B6790` | 55,261 | `34a271076a2c` | スカイライト[OK] / ウォームトーン | `screens/ui_ctx_sky_tone_fb0.png` |
| bw_tone | `0x9F5B6830` | 85,725 | `07b9ef231e34` | 白黒[OK] / セピア / クール | `screens/ui_ctx_bw_tone_fb0.png` |
| yesno2 | `0x9F5B6690` | 54,046 | `0a0a0b1cce4e` | 通用确认框：はい[OK] / いいえ | `screens/ui_ctx_yesno2_fb0.png` |

![修图菜单（C=0x9F5B66D0）](screens/ui_ctx_retouch_fb0.png)

- `probe_ui_ctx.sh` 现覆盖 **15 个上下文**（全部 12M 步、FB0 非零逐一精确匹配、
  FB1 非零≥75,000、15 张 md5 互异，全 PASS）。
- `ui_contact_sheet.py` 重新生成 15 格总览：`results/analysis/screens/ui_gallery_contact_sheet.png`
  （1320×1000，4 列 × 4 行，最后一行 3 格）。
- 未纳入：`0x9F5B6604`（51724，菜单标题文字被截在左边界外/错位）、`0x9F5B69F0`
  （108361，文字重叠）、`0x9F5B69D0`（与 6690 同 md5）；其余 48 个候选在 4s 内无 raw
  （多数不是屏幕上下文指针或会跑飞）。

---

## 十四、屏幕画廊扩到 26 张：高段上下文（0x9F5B70xx–8Fxx）新增 11 张

继续扫 ROM 高段 `0x9F5B7000–0x9F5B8FFF` 的 238 个 4 字节对齐候选（并行 `timeout 4`，
12M 步、C=候选、0x1FB206；中途 WSL 因并发过高重启，已有 41 个 raw 足以筛出 21 个唯一
画面）。把 11 张完整清晰界面加入画廊（总数 15 → **26 张**）：

| 名称 | C | FB0 非零 | md5 前 12 位 | 画面内容 | PNG |
|---|---|---|---|---|---|
| folder_select | `0x9F5B7030` | 79,007 | `8e0544fdf821` | ND300 / 全てのフォルダー / 記録中のフォルダー[OK] | `screens/ui_ctx_folder_select_fb0.png` |
| delete_all | `0x9F5B70C0` | 63,720 | `dcebbf64e358` | 感叹号 + 全ての画像を削除します。よろしいですか? + はい / いいえ[OK] | `screens/ui_ctx_delete_all_fb0.png` |
| delete_count | `0x9F5B7150` | 63,276 | `ae665406b170` | 感叹号 + 削除しますか? / 0 枚 + はい / いいえ[OK] | `screens/ui_ctx_delete_count_fb0.png` |
| quick_adjust | `0x9F5B71F0` | 164,761 | `aba384bcaca2` | クイック調整：輪郭強調 / コントラスト / 明るさ / 色の濃さ(彩度) / 色合い(色相) | `screens/ui_ctx_quick_adjust_fb0.png` |
| sharpness | `0x9F5B7270` | 136,444 | `de2372880687` | 輪郭強調：輪郭強調 / コントラスト / 明るさ / フィルター効果 / 調色 | `screens/ui_ctx_sharpness_fb0.png` |
| slot_list | `0x9F5B74F0` | 215,578 | `bd630b58e48e` | 命名槽位列表：C8 未登録 … C1 未登録（高亮+箭头）… C7 未登録 | `screens/ui_ctx_slot_list_fb0.png` |
| folder_list | `0x9F5B79B0` | 191,631 | `83fa9169f938` | 文件夹条目：-- 未登録 ×4 + OK | `screens/ui_ctx_folder_list_fb0.png` |
| iso1 | `0x9F5B7CF0` | 216,998 | `cd3f097845bb` | ISO 列表 A：1100/1600/2200/200[OK]/HI 0.5/HI 1/560/800 | `screens/ui_ctx_iso1_fb0.png` |
| iso2 | `0x9F5B7DE0` | 193,414 | `c0dedd9ac9c2` | ISO 列表 B：L0 1/200[OK]/400/800/1600/3200/HI 1 | `screens/ui_ctx_iso2_fb0.png` |
| shutter | `0x9F5B8200` | 218,688 | `c74fac8e3139` | 快门速度菜单：1/… 1/640秒/1/500秒/1/400秒/1/320秒/1/250秒/1/200秒/1/1000秒 | `screens/ui_ctx_shutter_fb0.png` |
| mymenu | `0x9F5B8900` | 191,341 | `652ef2c16e33` | 01 未登録 [OK] 单条列表 | `screens/ui_ctx_mymenu_fb0.png` |

![快门速度菜单（C=0x9F5B8200）](screens/ui_ctx_shutter_fb0.png)

![ISO 列表（C=0x9F5B7CF0）](screens/ui_ctx_iso1_fb0.png)

- `probe_ui_ctx.sh` 现覆盖 **26 个上下文**（全部 12M 步、FB0 非零逐一精确匹配、
  FB1 非零≥75,000、26 张 md5 互异，全 PASS）。
- `ui_contact_sheet.py` 重生成 26 格总览：`results/analysis/screens/ui_gallery_contact_sheet.png`
  （1320×1744，4 列 × 7 行，最后一行 2 格）。
- 未纳入：`0x9F5B7BC0/7C40` 只有标题+空白大面板（无条目）、`0x9F5B7010/7100/7190` 标题被
  截断、`0x9F5B7050/8500` 26081、`0x9F5B8300` 24033、`0x9F5B7ED0/7F00/7F20` 等只有
  标题/局部（重叠或截断）；低段 `0x9F5B6150/62D4` 同样只有标题/首行被裁。
- 说明：高段全量扫描因一次并发过高导致 WSL 重启（只完成前 41 个候选），但已有结果已
  覆盖本轮新增；后续若继续扩画廊建议并发不超过 4。

---

## 十五、全量屏幕画廊：174 张真实固件界面（运行期 RAM 结构扫描 + 目视筛选）

### 方法（不再靠 ROM 字面量暴力猜）

1. **运行期 RAM dump**：在 step 1,400,000（开机完成、未劫持）用 `fr-cpu.memdump-*`
   导出 `0x9F5B0000–0x9F5BFFFF` 64KB（`ram_5b.bin`）。
2. **上下文结构模板**：26 个已知上下文里 20 个符合模板（16 字节对齐；`+0x0c==0`；
   `+0x06` 低 16 位==1；`+0x08` 高低 16 位相等（N,N）；`+0x10` 高 16 位==0（idx 在
   `+0x12`）；`+0x14/+0x18/+0x1c` 都指向 `0x9F5Bxxxx`）。在 64KB 中命中 **257** 个候选。
   （另有 6 个已知上下文是不同模板：retouch/sky_tone/bw_tone/delete_confirm/
   quick_adjust/sharpness —— 它们已在画廊中，不影响。）
3. **安全批量验证**：新工具 `qemu-fr/tools/sweep_ctx.py`（`--cands-file`，并发 2、
   timeout 4s，子进程独立进程组超时 `killpg`，不再产生孤儿 QEMU；`probe_call_ui_fb.sh`
   的 `timeout` 改为 `--foreground` 配合）。257 个候选中 191 个未测 → 实跑 191、184 个
   FB0 非零；汇总全部历史 raw 得 **212 个唯一画面**。
4. **目视筛选**：把 168 张不在原画廊的唯一画面拼成 9 张 4×5 总览小页逐页目检，
   剔除标题截断/文字重叠/空面板/过渡态，选出 **130 张完整清晰界面**；合并原有 44 张
   → 画廊 **174 张**。

### 结果与资产

- `qemu-fr/tools/probe_ui_ctx.sh` 现覆盖 **174 个上下文**，逐一断言：
  `steps==12000000`、FB0 非零像素精确匹配、FB1 非零≥75,000、174 张 md5 互不相同。
  实测 `PASS` 174 条、`FAIL` 0 条。
- 每张 PNG：`results/analysis/ui_ctx_<name>_fb0.png`（174 张；原有语义名保留，新增
  130 张用 `u<ctx低16位>` 命名，如 `u93b0`）。
- 逐项清单：`results/analysis/artifacts/ui_gallery_manifest.json`（name/ctx/fb0_nonzero/hash/
  来源/总览小页格位）。
- 总览拼图：`results/analysis/screens/ui_gallery_contact_sheet.png`（174 格，自动切 1/4 缩放
  8 列，1334×2778）。
- 覆盖的界面类别（目检可见）：拍摄菜单（画质/尺寸/RAW/白平衡/ISO/快门/闪光/
  AF/测光/间隔/自拍…）、播放菜单（删除/文件夹/显示选项/幻灯片…）、自定义菜单
  (a1..a7)、设置菜单（网络/无线/打印/日期/语言/电池/HDMI…）、修图菜单
  （D-ライティング/赤目/トリミング/モノトーン/カラーカスタマイズ…）、确认对话框等。

### 未纳入（约 38 张唯一画面）与后续

- 典型原因：标题栏被截断（如 6150/6250/6604/6C10/7010/7100/7190 等）、文字重叠
  （6C30/69F0/7E90 等）、仅标题+空面板或仅一行按钮（7BC0/7C40 等）、过渡/动画中间态。
- 若后续要恢复这些：多数不像缺数据，而像缺少真实菜单导航时由外围状态机设置的
  滚动/过渡全局（与 §十二 色彩/上下文讨论一致）；可针对单个候选做全局 poke 实验。
- 工具注意：`probe_call_ui_fb.sh` 现在用 `timeout --foreground 120`，外部并发脚本
  超时必须对子进程组 kill（`sweep_ctx.py` 已实现），否则 `timeout` 杀 bash 不会杀
  QEMU 子进程；并行度建议 ≤3，避免 WSL 内存压力重启。

---

## 十六、画廊扩到 180 张：替代模板 + 其它屏幕 step + HTML/分页 + 局部修补结论

### 1. 替代上下文模板（4 张新屏）

主扫描模板（§十五）漏掉的 6 个已知上下文（retouch/sky_tone/bw_tone/delete_confirm/quick_adjust/sharpness）用的是不同结构。扫描同模板候选后补出 4 张完整界面：

| 名称 | C | FB0 非零 | md5 前 12 位 | 画面内容 | PNG |
|---|---|---|---|---|---|
| u7bc0 | `0x9F5B7BC0` | 167,232 | `77482f9e6f3c` | 「クイック調整」标题栏 + 空列表（空列表状态） | `screens/ui_ctx_u7bc0_fb0.png` |
| u7c40 | `0x9F5B7C40` | 136,444 | `788cce9811aa` | 「輪郭強調」标题栏 + 空列表（空列表状态） | `screens/ui_ctx_u7c40_fb0.png` |
| u9150 | `0x9F5B9150` | 165,282 | `60f81004cf91` | 画质图标+「スタンダード」选择条，下方空列表 | `screens/ui_ctx_u9150_fb0.png` |
| u9280 | `0x9F5B9280` | 192,501 | `80cb6fc96354` | 图像风格菜单：SD スタンダード / NL ニュートラル / VI ビビッド / MC モノクローム | `screens/ui_ctx_u9280_fb0.png` |

（`0x9F5B7BC0/7C40` 之前被当作“空面板”排除，本轮重新判定：标题栏完整、无重叠，是有效的空列表屏。`scan_alt_template.md/.json`）

### 2. 屏幕方法表 353 项 / 130 个 step 与其它 step 出图（2 张新屏）

`results/analysis/screen_table_other_steps.md`（`artifacts/other_steps.json`）把屏幕方法表彻底解完：
- 表在 ROM `0x273628` / RAM `0x9F5B38CC`，**353 项（idx 0..352）**、每项 12B（+0 flag/+4 init/+8 step）；
  idx 53 是空槽不是结尾；共 **130 个不同 step**，`0x20702A` 被 150 项共用，`0x1FB206` 仅 idx 11。
- 上下文 `u16[C+0x12]` 覆盖 2..351（manifest 里 166 个不同 idx），与表长互相印证。
- `0x1FB206` 是完整“外壳”；多数其它 step 只负责局部重绘，直接调只画一行/底栏或立即返回。
- 但测试到 **2 个能自足画出新完整屏的其它 step**（`probe_ui_ctx.sh` 的 ITEMS 现在支持第 4 段可选 `step`）：

| 名称 | step | C | FB0 非零 | 画面内容 | PNG |
|---|---|---|---|---|---|
| start_pause | `0x216870`（idx 9） | `0x9F5B6CE0` | 168,487 | 開始 [OK] / 開始後の一時停止 → OK ? | `screens/ui_ctx_start_pause_fb0.png`（另存 `screens/ui_ctx_step_9_6ce0_fb0.png`） |
| char_input | `0x227A62`（idx 51） | `0x9F5B9520` | 152,695 | 字符输入画面：字符表 / 输入区 / カーソル / 入力 / 決定 | `screens/ui_ctx_char_input_fb0.png`（另存 `screens/ui_ctx_step_51_9520_fb0.png`） |

其它测试过的 step：idx 12 只画「2 秒」、idx 3 只画「削除」标题+图标+滚动条、idx 49/5 只画底栏、idx 4 只画「選択画像削除」单行、idx 48 只画「2500 K」+滚动条、idx 10 立即返回。它们依赖 `+4` init 钩子先画列表或运行期状态，不是独立完整屏。

### 3. HTML 画廊与分页总览

新 `qemu-fr/tools/ui_gallery_pages.py`（纯 Python，无 PIL）：
- `results/analysis/screens/ui_gallery_page_01..09.png`：每页 20 张，4 列 × 5 行，1/2 缩放，1320×1272，顺序与 manifest 一致，页面顶部有标题条；
- `results/analysis/artifacts/ui_gallery_pages.json`：每页索引区间/name/ctx/来源；
- `results/analysis/ui_gallery.html`（单文件，相对路径引用 PNG）：响应式网格、搜索框、按 ctx/name 过滤、点击放大，内嵌 manifest 数据。

主总览 `screens/ui_gallery_contact_sheet.png` 同步为 **180 格**（8 列 1/4 缩放，1334×2904）。

### 4. 局部/重叠画面修补结论（38 张未收录）

`results/analysis/partial_recovery.md` + `artifacts/partial_recovered.json`（`probe_partial_test.sh`，38 次串行 QEMU、无残留）：
- 对 38 张未收录唯一画面逐一试 `poke C+0x0C/+0x0E` 光标等状态，**没有一张恢复成完整多行菜单**。
- 有效但不完整的观察：`7BC0/7C40` 的 C+0x0C=1..5 可显示单行参数；`6630/69F0`（idx=2 钩子会清零 C+0x0C）改 C+0x0E 可改选中行但标题条仍裁切；`81A0` C+0x0C=1 只清选中行；`6C30/7E90/E2D0/F0C0/BCD10/6C10/6604` 光标 poke 无变化。
- 判断：这些地址多数是描述符/数据项而非独立屏幕上下文，或依赖运行期动态列表/滚动过渡状态；当前 180 张已覆盖可独立出图的屏幕。`probe_ui_ctx.sh` 对 180 项断言 PASS（2 个其它 step 的 FB1 非零 42,753/45,563，故其 fb1_min 设为 40,000；其余 178 张 FB1≥75,000）。

---

## 十七、画廊三语界面 + 固件 15 套语言资源 / 切换机制（2026-12-16 凌晨 3）

### 1. HTML 画廊本地化（langC 队）

`qemu-fr/tools/ui_gallery_pages.py` 生成器升级，重生成 `results/analysis/ui_gallery.html`（59,944 字节，UTF-8，LF）：
- 顶部新增 **中文 / English / 日本語** 切换（`#lang-switch`，43 个文案 key ×3 语完整；含搜索/字段/来源/计数/lightbox/分页/空态/回退链）；
- 支持 `data-i18n` 静态文案 + JS `T()` 动态文案，`<html lang>` / 标题随语言更新；localStorage `d300_ui_gallery_lang` 记忆 + 浏览器语言回退 + 缺失 key 回退中文→英文→key；
- 既有功能保持：180 条 manifest、搜索/按 name/ctx 过滤、来源过滤、lightbox 上一张/下一张/Esc/backdrop、9 张分页 PNG/总览、相对路径 PNG、无外链。
- 分页 PNG / `artifacts/ui_gallery_pages.json` 重新生成后与旧字节一致。

### 2. 固件语言资源结构（静态 + 探针）

**15 套语言资源**（`results/analysis/language_blocks.md` / `artifacts/language_blocks.json`，工具 `qemu-fr/tools/lang_blocks.py`）：
- 语言表装载器 `0x19C3A4`：入参 `r4`=语言槽 0..14，jump table `0x1CFAB0`（15 分支）；每分支把 **4 张字符串表**基址写入 `u32[0x9F5B65FC +4/+8/+0xC/+0x10]`；首表表头首字节为 0 则不装载。
- 槽 0..14：Polski / Suomi / Deutsch / English / Español / Français / Italiano / Nederlands / Português / Русский / Svenska / 中文 A / 中文 B / 日本語 / 한국어（每个都实测到四张表基址与首条文案样例）。
- 设置字段：`u8[0x9F595AB0]` bits 3..6 为 4 位语言编号（写入口 `0x178B8A`：`(old & 0x87)|(r8<<3)`）；`0x21A228` 读它 → `u16[0x1C8934]` 置换表 `[2,3,...,14,0,1]` → 槽号 → `0x19C3A4`。
- 当前生效（step 1.4M RAM dump）：`0x9F5B6600..660C = 0x406BF0/0x406BD4/0x4067B8/0x406180` → 槽 13 日本語；但设置字节值为 `0x09`（id=1→槽 3 English），说明开机默认写表与设置字段读取路径不同源。

**动态探针**（新 `qemu-fr/tools/probe_lang.sh`：可配 TARGET/ARG4/RET + 追加 poke + 任意 RAM dump，killpg 清理；`language_switch.md/.json`）：
- `TARGET=0x19C3A4 ARG4=13 → RET=0x1FB206`（播放屏 `C=0x9F5BDD30`）：与日文基线 PNG **逐像素相同**（FB0 136,361）→ 装载器调用正确。
- `ARG4=11/12`（中文 A/B）：标题 `未登□`（FB0 136,399 / 137,209）→ CJK 字形码可走同一渲染器，日文字库缺 1 字。
- `ARG4=0/3/14`（Polski/English/한국어）：标题 `-- □□□`，三者逐像素相同（FB0 136,220）→ 表确已切换（RAM dump 实证 `0x9F5B6600..` 变为目标语言 4 表），但拉丁/谚文字符未命中字模。
- `TARGET=0x21A228` + poke `9F595AB0:6800`（id=13）：dump `0x9F5B6000` 四表变为 `0x43A698/0x43A67C/0x43A260/0x439C28`（槽 0 Polski），全链路实证。
- **开放项**：要得到真正英文/拉丁界面还缺字体/编码模式切换（另一个全局或初始化调用）；`0x19C3A4` 只切字符串表。证据图 `screens/lang_probe_idx3_tofu_fb0.png` / `screens/lang_probe_idx12_cn_fb0.png`。

---

## 十八、操作模拟：离线操作 + 实时事件切屏（2026-12-16 凌晨 4）

从“只出画面”走到“能模拟操作”，两条路径都已实证；详见 `operation_sim.md`、`key_event_injection.md`、`live_operation.md`、`interactive_ops_design.md`。

### 1. 离线操作（op_sim.py，10/10 PASS）

- **光标/状态机级（8 步）**：绝对写 `u32[0x9F5A3118]=C` 与 `u16[C+0x0C]`/`C+0x0E` 后伪调 `0x1FB206` 重绘：
  - `0x9F5B66D0` retouch `C+0x0C` DOWN ×2：高亮 D-ライ→赤目補正→トリミング；
  - `0x9F5B6ED0` display_opts `C+0x0C` DOWN ×2；`0x9F5B71F0` quick_adjust 用 `C+0x0E`（标题项）；
  - `0x9F5B7BC0` u7bc0 `C+0x0C` DOWN ×2（与 `partial_recovery.md` md5 对齐）。
- **动作级（2 步）**：`0x19C3A4(r4=12)+ret=0x1FB206`（语言切中文，像素差 1,848）；直接调 `0x24A4E6(r4=0)`
  （E3=1/E4=0x0A/E6[0]=0 → `u8[0x9F5A1375] 00→06`，0.52s 不挂起）。`op_selftest.sh` 断言 14 项 PASS。
- 已知直接调 `0x1FB472` 会挂 90s（未重试）。

### 2. 事件注入（probe_key_evt.sh，15+ 次实测）

- `0x1FB206` 每轮经 `0x138D4C` 从事件等待循环取事件；本环境 `twai_sem(14,-1)` 返回 −17（−EINVAL 类），
  `0x138CA0` 出队失败返回 `u32[0x9F58DEA4]`；`0x139076` 门槛 `E & (E ^ u32[0x9F58DEA0]) != 0`。
- 在 `0x1FB2A4` 处 poke `0x9F58DEA4=0x00400000`、`RET=0x1FB206`：6.15M 步 `0x1FB5C4` 命中
  → C 切到 `0x9F5B6C30` → 25M 步得到真实「播放菜单」屏（FB0 222,976 / md5 `2569c1470806`，
  相对基线 136,361 / `88b08e86f9d4` 变化 182,594 px）。`0x80000/0x800000` 走 `0x1FB472` 动作块；
  `0x20000000` 需清 DEA0，否则空转；`0x40000000` 会跑飞（勿用）。

### 3. 实时通道（QEMU `fr-cpu.live-cmd-file` + `run-ui.sh --op`，端到端 PASS）

- QEMU 新增 live-cmd 探针：运行期在 `0x407DC`/每 4096 步节流读小文件，`W8/W16/W32/OR/AND` 只写
  可写 RAM；默认关闭；RCU + `plen` 入参修复后写入正常。
- `run-ui.sh --op` 用 `call-ret=0x1FB206` 重入重绘；`d300_view.py --op` 按 `op_keymap.json` 把键写成命令。
- `live_op_selftest.py`（纯 Python RFB 抓帧，自动选端口）：播放列表 136,361/`88b08e86f9d4`
  → live-cmd 写 `W32 0x9F58DEA0 0` + `W32 0x9F58DEA4 0x00400000` → 0.4-0.7s 后 VNC 帧为播放菜单
  222,976/`2569c1470806`；PASS。证据图 `screens/live_op_before_fb0.png` / `screens/live_op_after_menu_fb0.png`。

### 4. 边界

- 按键矩阵/扫描硬件路径未解（任务 7 等静态分析见 `task7_dispatch.md`），真实方向/OK/返回的实时
  事件码未定；当前 keymap 仅 MENU 一键；live-cmd 无相对加减/函数调用。


---

## 十九、交互操作扩到真实导航：MENU/UP/DOWN（2026-12-16 凌晨 5）

* live-cmd 增 `ADD/SUB/INC(MAX)/DEC(MIN)` 8/16/32；`d300_view.py` keymap 支持状态机；
  `op_keymap.json` 状态化：`playlist`—MENU（事件 0x00400000）→ `menu`，`menu`—UP/DOWN 改
  `u16[0x9F5B6C3C]`（0..16，播放菜单 17 项）+ 重发事件重绘。
* 实测：初始播放列表 `136,361/88b08e86f9d4` → MENU → 播放菜单 `222,976/2569c1470806`
  → DOWN → 高亮「再生フォルダー設定」`222,976/3cbf21b1d7b4` → UP → 回到 `2569c1470806`。
  `live_op_selftest.py` 4 步 PASS（~3.5s）；`test_live_cmd.py` 5 项 PASS；`gate_all.sh` 28 行。
* 光标 8 对应「プリント指定(DPOF)」、光标 16 有效；超界（20）仍能画但非合法项 → 用 DEC/INC 限幅。
* 边界：其它屏/其它键（OK/返回/左右/功能键）尚未映射；真实按键扫描通路仍待逆向。


---

## 二十、交互操作三键：MENU / UP / DOWN / OK（2026-12-16 凌晨 6）

* 实时实测：`playlist` MENU→`menu`；`menu` UP/DOWN 移高亮（0..16）；**OK（事件 0x04000000）**
  在项 1 打开再生フォルダー設定子菜单（`ND300 / 全てのフォルダー / 記録中のフォルダー [OK]`，
  214,079 / `ed9bc2753d66`）、在项 0 变暗处理态；MENU 重发 0x00400000 关闭子菜单回菜单（光标保留）。
* `live_op_selftest.py` 6 步 PASS：`88b08e86f9d4 → 2569c1470806 → 3cbf21b1d7b4 → ed9bc2753d66 → 3cbf21b1d7b4 → 2569c1470806`。
  新图 `screens/live_op_after_ok_submenu_fb0.png` / `screens/live_op_after_back_fb0.png`；`test_live_cmd.py` 5 项 PASS。
* 其它事件扫描：0x00100000/0x00200000 产生不同菜单视图（过渡/带值视图）；0x80000/0x800000 在该 ctx 单独注入挂起。
