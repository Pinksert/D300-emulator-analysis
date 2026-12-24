# KNOWN_ISSUES 整理前全文归档（2026-12-24）

> 本文为 2026-12-24 整理 `KNOWN_ISSUES.md` 前的完整快照，保留 Round 1–17 的原始取证记录、基线表与历史编号；当前活跃问题与精简入口见 [`../../KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md)。更早的 KI#1–#422 全量历史台账见 [`known-issues-history.md`](known-issues-history.md)。

## Known Issues

> 2026-12-22 整理：本文件只维护**当前**仍开放的已知问题、验证边界与高频方法论陷阱。
> 原 `KNOWN_ISSUES.md` 的完整历史台账（KI#1–#422，约 6,700 行，含 NikonEmulator 与
> frbox 0.97 时代逐轮记录）已归档到
> [`docs/archive/known-issues-history.md`](known-issues-history.md)；
> 旧文档中所有“`KNOWN_ISSUES.md` 第 N 条 / KI#N”引用均指该归档文件，编号保持原样未改。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

### 当前基线（2026-12-23）

| 项 | 现状 | 依据 |
|---|---|---|
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](../../README.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维全绿：71 通过、0 SKIP、0 失败、0 `KNOWN-FLAKY`**（Round 3 后复跑，本机存在 `$HOME/d300work/ctx_*.raw` 故 `多上下文真实屏幕` 实测通过；缺该夹具时该维 SKIP，为 70 通过 + 1 SKIP。`BIOS=data/B3000112.bin`，原 Spansion 故障回归已转硬断言并实测通过） | `gate_all.sh` 2026-12-23 实测（`GATE_TIERS: SPEC=37 PARITY=8 BASELINE=5 STUB=21`）、[`results/analysis/ctr5c_ipc_byte_mode.md`](../../results/analysis/ctr5c_ipc_byte_mode.md) |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](../../README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务处于 dormant/等待外部事件 | [`README.md`](../../README.md)、[`qemu-fr/docs/code-review-handover.md`](../../qemu-fr/docs/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、180 张屏幕画廊、Web 控制台 + live-cmd | [`results/analysis/README.md`](../../results/analysis/README.md)、[`ui_gallery.html`](../../results/analysis/ui_gallery.html) |
| 专题报告 | **120 篇**（`results/analysis/*.md`，不含该目录 README；R5 5 篇、R6 1 篇、R7 1 篇、R8 `r8_wup_bp.md`、R9 `r9_task5_gate.md`、R10 `r10_status_shadow.md`、R11 `r11_uart86_rx_byte.md`、R12 `r12_uart_cycle7.md`、R13 `r13_d592_natural.md`、R14 `r14_flag4_sites.md`、R15 `r15_task1_ipc.md`/`r15_flag4_chain.md`/`r15_a_vec25.md`、R16 `r16_task1_sched.md`/`r16_task1_gates.md`/`r16_flag4_src.md`） | [`results/analysis/README.md`](../../results/analysis/README.md) |

> 历史结论中“QEMU 跑不了”“frbox 没有 gdbstub”“像素输出未接上”“覆盖率 0.144%”等只描述
> 早期阶段，不再代表当前树；逐条校准与原文见归档。

---

### 一、当前开放问题与验证边界（按优先级）

#### 1. `[OPEN]` A↔B 真实 IPC 通信尚未打通（P1，当前最明确的缺口）

- **现状**：`qemu-fr/tools/d300_ab_bridge.py` 已能同时启动 `d300-a`/`d300-b`，正常模式为
  透明字节流代理（`proxy_selftest()` 验证合法/短/坏帧原样转发、发送端零回包），并单独验证
  `0x0ACFA0` 帧编解码（好帧 `04 00 FB -> FRAME_OK`、坏校验 `FRAME_BAD_CKSUM`），默认只到
  `[CODEC/SKELETON]`；`--byte-mode` 自动启用 A-CPU UART3 socket 且 A 侧周期中断默认不限拍
  （原 50 拍在 100ms 虚拟时间后停拍），但 1.2s 窗口内仍没有捕获到真实 A→B 固件转发字节或 B 端
  vec `0x1B` RX 命中，按诚实口径返回 **rc=2 `INCOMPLETE [NO_REAL_AB_TRAFFIC]`**，不算通过。
- **本轮 A-CPU 动态注入取证**（详见 [`d300_ab_ipc_static_audit.md`](../../results/analysis/d300_ab_ipc_static_audit.md) §7）：
  向 `d300-a` UART3 Unix socket 注入 16 组候选帧（含 `01 03 01 02 03 F5`）后，A 日志逐字节出现
  `FR-A-UART[0x00090]: rx` 与 `vec=0x24` 中断，`0x41952` 接收缓冲保存全部字节、`u16[0x4184A]`
  计数正确、`u8[0x41A63]=0xFF`；但 RX 状态 `u8[0x41A5B]` 保持 0、`u16[0x41844/0x41848/0x4184C]`
  保持 0、A TX 日志为 0、周期中断返回 PC 持续 `0x000FE510`，未观察到协议任务 `0x0ACC32` 进入解析。
  阻塞点因此收敛为**固件协议任务唤醒/解析握手尚未满足**，ISR/接收缓冲命中不能冒充 A↔B 贯通。
- **Round 2 新增取证**（详见 [`d300_ab_ipc_round2.md`](../../results/analysis/d300_ab_ipc_round2.md)）：
  - **A 协议任务 `0x0ACC32` 唤醒链**：入口在 ROM（任务表指针 `0xFE0E4`，数据/TCB 块 `0x4699C`），
    RX ISR `0x0AD28E` 帧完成/异常路径在 `0xAD396`、`0xAD3FC` 调 `sys_wup_tsk(8)` 唤醒任务 8，
    任务体内 `0xACC96` 调 `sys_chg_pri(8,1)`；长度/状态槽位 `0x41844/48/4C`、`0x41A5B` 的非零初值
    由协议任务/组帧函数（`0xACE50/ACF88/ACFEE/ACFF6/ACFFC`）设置，ISR 只在既有上下文上推进。
    运行时 TCB `0x4699C` 全零、`0x41A5B=0` → **任务 8 未被 RealOS 创建/启动**，注入帧只能走退化
    state-0 校验和路径、帧完成条件不满足，不触发 `wup_tsk(8)`。
  - **2026-12-22 静态校准（任务 8 启动站点）**：`0x0ACC00` 实为 `ldi:8 #2, r4` 调 `0x0AD408`；
    真正的 `sys_sta_tsk(8,0)`（`r12=0xFFFFFFE9`）位于 **`0x0ACB28`**（回调 `0x0ACAFE` 内）与
    **`0x0ACC12`**（回调 `0x0ACBDA` 内），经 `ldi:20` 注册到定时器/TX 完成回调入口：
    `0x0ACAFE` 共 9 处（`0x0ACB30/0x0ACBB8/0x0ACBC6/0x0ACCF4/0x0ACD02/0x0ACD32/0x0AD206/0x0AD53A/0x0AD544`），
    `0x0ACBDA` 共 4 处（`0x0ACCB4/0x0ACD20/0x0AD1F2/0x0AD4FC`）。
    其中 `0x0AD1F2..0x0AD20E` 在配置 UART3（`0x4534`/`0x8712`）后同时挂接 `0x0ACBDA`/`0x0ACAFE`
    并置位 `0x41A57 |= 0x02`；`0x0AD4F2..0x0AD546` 检查待发命令位图 `0x3F8C6`（10B）与 `0x41A5F`
    （有待发位以 `r5=1` 挂 `0x0ACAFE`，全空以 `r5=2` 挂 `0x0ACAFE`，并前置挂 `0x0ACBDA`；所在函数 `0x0AD4CC` 有 3 处相对 `call:d` 调用者：`0x0ACD70`/`0x0AD470`/`0x0AD4F8`）。
    实测 `d300-a` 带 `D300_A_TICK=1`（此前误写为 `D300_TIMER_TICK=1`）+`D300_A_UART=1` 自然运行 `1.5s` 后，
    `0x41844..0x4184F`、`0x41A56..0x41A64`、`0x3F8C6..0x3F8CF` 及 Task 8 TCB `0x4699C..0x469B3` 仍全 `0x00`。
    静态扫全镜像 `ldi:20` 命中 `0x3F8C6..0x3F8CF` 共 **79 处**，按后续指令细分为 **46 处写者**（`borl`/`borh`/`bandl`/`bandh`/`st`，集中于 `0x08889E/0x0888B8/0x089800/0x089A6C/0x090AF4` 与 `0x09DB8C..0x0A011C` 功能子系统）与 **33 处读/其他引用**，确认为 80 位通用 A→B 待发命令位图，而非单一漏建寄存器。
  - **B 侧逐字节 TX 端到端**：`probe_ctr5c_ipc.py` 增至 **17/17 PASS**（用例 16：guest 写 EVT
    `0x61=0x5A` + kick `+0x00=0x000B` → socket 实收 `0x5A`、`sent=1`；用例 17 负对照写 `0xA5`
    实收 `0xA5`，排除模型固定值）；`bridge --byte-mode` 仍诚实返回 rc=2。
- **B-CPU CTR5C 帧口**（`d300_ctr5c.c` + `d300_evt.c/.h`）已实现：
  - `D300_CTR5C_SOCK` Unix Socket 整帧模式：kick `+0x00 <- 0x000B` 触发 TX，RX 写
    `0x9F58D87C`，默认 IRQ vec 0；
  - `D300_CTR5C_BYTE_MODE=1`（建议 `D300_EVT=1`）逐字节 RX FIFO，经 1ms 虚拟定时器节拍喂
    `d300_evt_set_rx_byte()`，默认 vec `0x1B`（B3000111 `0xEFF90 -> 0x12FDB4`），ISR 写
    `+0x00=0x0000` 清 in-flight 后 200us 再喂下一字节；写 `+0x00=0x000B` 取
    `d300_evt_get_tx_byte()` 发 1 字节。
  - 已实测：`probe_ctr5c_ipc.py` **17/17 PASS**（整帧 TX/RX、负对照、向量表、原生
    `0x12FDB4` 状态机三例、byte-mode RX `0x5A` 经 EVT `0x60/0x61` 读回三例、逐字节 TX
    端到端 `0x5A`/`0xA5` 正负对照两例）。
  - **边界**：逐字节 RX 喂入/读回与逐字节 TX 端到端（stub 夹具）已验证；原生状态机是在覆写
    复位桩的测试环境验证，逐字节 TX 也仍是 stub 夹具而非自然双固件流量。
  - 真实双固件 A↔B 流量仍未通（`--byte-mode` rc=2），不要把 stub 字节回发当成自然往返。
- **A↔B 命令表静态审计**（本轮新增，见
  [`results/analysis/d300_ab_ipc_static_audit.md`](../../results/analysis/d300_ab_ipc_static_audit.md)）：
  - A-CPU `A3000111.bin` UART3 RX 逐字节状态机 `0x0AD28E..0x0AD460`、校验失败 `0x41A56 |= 0x02`、
    字节完成/超时回调 `0x0AD408(2,0)`/`0x0AD58E(2,0,0x0AD74C)` + `int #0x40`（`svc=0xD9/0xEC`）、
    组帧与 `(0xFF - sum(body)) & 0xFF` 校验（`0x0ACE00..0x0AD030`）已静态定位；
  - **B 表 `0x1BC020`**：70 项（`cmd 0x00..0x45`），16B/项，于 `0x1BC480` 结束（紧接 vec `0x20`/`0x1B` 跳转表），唯一直接引用 **`0x12E26C`**（B 侧 TX 组包分发器：`dir=0` 写长度 `0`；`dir=1` 从 `entry->buf` 按字节拷 `entry->len` 到 TX 缓冲 `@r10`，再次确认 **`dir=1` = B→A**；`dir=2` 走 `0x0F`/`0x44` 等特例）。另有第二张 12B/项镜像描述符表 **`0x1CA778..0x1CAA60`**（**62 项** `(cmd, ptr, len)`，以 `cmd=0xFF` 结尾，**62/62 与主表 `0x1BC020` `(buf, len)` 精确一致**；`0x9F56BA20` 全镜像仅 6 处引用且集中于 `0x16F362..0x16FA4E` 小端包头通道，属主机/PTP 容器侧对 IPC 缓冲的镜像暴露，如 `0x31→0x9F58D09B(1B)`、`0x32→0x9F58D098(3B)`、`0x33→0x9F58D097(1B)`），唯一直接引用 **`0x178FE6`**（先经 `0x175A82` 校验 `0x9F59EE68` 状态 `+0xC4`/`+0x5C==0x18`，越界或错态报 `0x2005`/`0x201E`/`0x201D`；再调 `0x175B28(2, entry->ptr, entry->len)`：`mode=1` 走 **`0x16F488`**（经 `0x170F3E` 从 **`0x9F56BA20`** 收 12B 包头并做 LE/BE 字节序翻转），`mode!=1` 走 **`0x16F356`**（往 **`0x9F56BA20`** 写 LE 长度、`+0x04=0x0200` 与 `0x9F59EE68+0x62`），失败报 `0x2007`——解释了 B 侧为何无 `0x9F58D09B` 直接立即数写点）；
  - **A 表 `0x0E6908`**：80 项（`cmd 0x00..0x4F`），12B/项，`0x46..0x4F` 全为空占位；
  - 方向映射：B→A 24 项、A→B 41 项、空/特殊（`dir=2`）5 项；**完全匹配 59/70（84.3%），差异/特殊 11 项**：
    `0x0a, 0x11, 0x1f, 0x20, 0x22, 0x23, 0x28, 0x3a, 0x41, 0x42, 0x44`；
  - 差异项已核对到 B 侧实际访问：`0x11`（A 9B/B 12B，仅读 `buf[4..7]`，未访问 `+9..+11`）、
    `0x23`（1B/20B，B 处理函数单条 `RET`，`0x12dd9e` 按 20B 整块初始化/拷贝）、`0x3a`（4B/12B，
    `cmd 0x39` 尾部写 4B 后调 `0x12e6f8(0x3a)`）、`0x42`（3B/4B，只置 `r4=0x0c/r5=0x08/int #0x40`
    后 `RET`，不解引用缓冲）、`0x41`（3B/4B，仅两处直接引用，尾 1B 语义未证实）、`0x22`
    （106B/108B，A 复用 `0x41b5f` 120B，尾 2B 语义未证实）。其余 `0x0a/0x1f/0x20/0x28/0x44`
    仍为表结构/空项口径差异；`0x20` 是 A 侧变长特例（`len=u8[0x3F5CD]`, `src=0x3F4C8`）。
  - **边界**：该报告为全程静态反汇编，不含动态帧往返；`0x11/0x22/0x41` 尾部字节语义未证实，
    不能把 11 项差异直接判成固件 bug 或已对齐。
- **2026-12-23 上层调用与动态覆盖突破**：补扫 `ldi:20` 间接调用确认 **`0x0AD144`** 并非死代码，
  其上层调用点位于 A-CPU 启动函数 **`0x081400`** 内的 **`0x081516`**（`ldi:20 #0xad144, r12; call @r12`；
  前置调 `0x0822F2(1,8)`，返回后调 `0x08266C/0x088A24/0x0E134C/0x0DCCE4/0x09C94A` 并 `svc=0xE9`）。
  同时修正环境变量口径：`d300_a_init` 实际读取 **`D300_A_TICK=1`**（默认 `D300_TIMER_VEC=0x18`），
  旧记录误写 `D300_TIMER_TICK=1` 导致 A 侧定时器从未启用。三组 `1.5s` `-d in_asm` 实测对比：
  未启用时 **487 TB**（复位链 `0x0FC000→0x0F8010→0x080044→0x0804FA(止于 0x080586)→jmp 0x0FE426→idle 0x0FE510`）；
  `D300_A_TICK=1` 默认 `vec 0x18`（`0x080B4A`）为 **493 TB**（仅增 `0x081336`）；
  `D300_A_TICK=1 D300_TIMER_VEC=0x2B`（`0x080588`）跃升至 **857 TB（+76%）**，点亮 `0x8d..0xd6xxx` 11 段新代码，
  但 `0x08133A`（Task 1，`0x045A28` 状态 `0x10` DORMANT、`0x0462EC` 已预填上下文）、`0x081516`、`0x0AD144`、`0x0ACC32` 仍未命中，
  且 `0x3F8C6..0x3F8CF`、`0x41A56..0x41A64`、`0x4699C` 仍全 0。
- **2026-12-23 Task 1 触发链闭环**：核查 `d300_ab_bridge.py` 原使用 `D300_A_TICK=1` + `D300_TIMER_VEC=0x3F`（现已改回安全的 `0x2b` 并保留 `D300_A_ADC=1`，A-CPU 保持 `pc=0xfe510` 不再跑飞，`--byte-mode` 仍诚实返回 `rc=2`）；
  实测 `vec 0x3F`（`0x0FE776`）1.5s `-d in_asm` 为 **549 TB**（低于 `vec 0x2B` 的 857 TB，且 `0x08083A/0x082334/0x08133A` 均未命中）。
  **2026-12-23 突破：`0x080824..0x080838` 精确解码与 `D300_A_ADC=1` 根因闭环**：
  对照 `qemu-fr/target/fr/insns16.decode` 完成精确解码：`vec 0x2B` 入口 `0x08059E..0x0805AE`
  每次递增半字计数器 `u16[0x3F018]` 并载入 `r8`；`0x080824..0x080830` 为节流守卫
  `((r8 + 0x1F) & 0x3F) == 0`（即 `u16[0x3F018] % 64 == 0x21`，每 64 拍放行一次到 `0x080832`）。
  此前未开 `D300_A_ADC=1` 时，`vec 0x2B` 首次进入即调 `0x09C968`（`RP=0x080784`）写 `0x00176=0x77`、
  置 `0x00174` bit1 并在 `0x09C97A`（`btsth #4, @0x00174; beq 0x09C976`）**持 `PS=0x00120004`（`I=0, ILM=18`）死等**，
  导致 `FR-A-TICK` 触发 982 次却仅被 `FR: 受理中断` 受理 1 次，`u16[0x3F018]` 卡死在 `0x0009`（单注 `0x3F40C=0x02` 亦无法推进）。
  补开已有的 **`D300_A_ADC=1`**（`nikon_d300.c` `d300_a_adc_write` 写 bit1 自动置 bit6）后，A/B 实测（`D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2`）：
  - 仅开 `D300_A_ADC=1`（自然运行、无内存注入）：`u16[0x3F018]` 平稳递增至 `0x0405`（1029 拍），总 TB **876 → 1001**，**自然命中 `0x080832`**（`btstl #2, @0x3F40C`）；
  - 叠加诊断注入 `0x3F40C=0x02`（unix gdbstub，非自然启动）：总 TB **1001 → 1058（+57）**，**实际进入 `0x08083A → 0x082334`**；
    在 `0x082334` 内走 `0x082334→0x08234a→0x082356→0x08235a..0x082364`（`int #0x40`, **`r12=0xFFFFFFEC` 即 `sys_ref_tsk`**，入口 `0x000FEC28`；此前误记为 `fn 0xCC` 与 `cmp #1`）。
    实测断点 `Z0,82366,2` 抓栈证实 `r14-12..r14-4`（`0x46104..0x4610C`）返回 **`{0x00000000, tskpri=0x00000004, tskstat=0x00000002}`**；
    反汇编 `0x000FEC58..0x000FEC72` 证实：非当前任务若 `tcb->tskstat & 0x1F == 0`（`0x45A28+8`），`sys_ref_tsk` 将其映射为 **`0x02`（`TTS_RDY` 就绪）**；
    而 `0x082368..0x08236C` 判 `cmp #0x10, r0; bne 0x0823BA`（仅 `0x10` `TTS_DMT` 休眠态才调 `0x082380`/`0x0823B4` `sys_sta_tsk(1,1)`, `r12=0xFFFFFFE9`）。
    因此跳过 `sys_sta_tsk(1,1)` 系 **Task 1 已处于就绪态（`0x02`）而非休眠态**；随后在 `nikon_d300.c` 新增**默认关闭**的 `D300_A_TICK2=1` 双定时器开关（复用 `D300ATick` / `d300_a_ticks[]` 复位路径，
    读 `D300_TIMER2_VEC` 默认 `0x3F` / `D300_TIMER2_LVL` 默认 `0x12` / `D300_TIMER2_MS` 默认 `10` / `D300_TIMER2_MAX` 默认 `0`），
    重编链接 `qemu-system-fr`（`rc=0`）后实测 `D300_A_ADC=1` 双拍组合：
    - 同时启动（`2B=2ms`, `3F=5ms/10ms`, `lvl=17/18`）：**实测抓取 `vec 0x3F`（`0x000FE776`）完整执行流确认其并非安全周期拍**：
      `0x000FE776` 在首次受理（`steps=40990`）后经 `0x000FE830..0x000FE8EC`（末尾 `8d70 83df 9730`）执行 **`reti` 直接跳入 RAM 就绪队列指针表 `0x000459A0`**
      （非代码区：`000459fc 000459fc ...`），逐条"执行"数据滑落至 `0x000459FC`（`0x00045988`）并残留 `PS=0x00040120`（`I=0, ILM=4`），
      随后 `FR-A-TICK` 触发 338 次仅受理 1 次，**彻底跑飞并饿死 `vec 0x2B`**（`u16[0x3F018]` 停在 `0x0001..0x0002`，总 TB `675..821`；`d300_ab_bridge.py` 现用 `D300_TIMER_VEC=0x3F` 亦存在同一缺陷）。
      已核查 `qemu-fr/target/fr/fr_ops.h`（`fr_eit_ex` 158-187 / `fr_reti` 196-214）与 `insns-impl.c`（`trans_stm1` 999-1015 / `trans_ldm1` 963-979）均**符合 FR 规范、无压弹栈 bug**；
      反汇编 `0x000FE86E..0x000FE8EC` 证实：跑飞系 `0x000FE884/0x000FE896` 执行 RealOS **任务上下文切换**（`st r15, @(r14,0)` → `ld @(r14,0), r15`），
      切到尚未具备合法 `vec 0x3F` 中断帧的新任务栈 `0x045A28/0x045A4C` 后，`0x000FE8EC` `ldm1 #0x70` + `reti` 从 `SSP=0x04616C` 附近弹出了 `0x000459A0`；
    - 错峰启动（`2B=2ms`, `3F=200ms` + 诊断注入 `0x3F40C=0x02`）：`vec 0x2B` 命中 `0x080832→0x08083A→0x082334`（`u16[0x3F018]=0x0056`、总 TB **`1138`**），
      `vec 0x3F` 也命中 `0x0FE776`，但 `0x082380`/`0x0823B4`（`sys_sta_tsk(1,1)`）与 Task 1（`0x08133A`）**仍未命中**，`0x045A28` 保持 `00045a28 00045a28 00000010 00040000`（`TTS_DMT=0x10`）。
    （**2026-12-23 二次校准 `0x0459FC` vs `0x045A28`**：断点 `Z0,82364,2`/`Z0,82366,2` 抓 `0x0FE00C` 证实
    `0x0FE00C = {max_tid=0x000c, stride=0x001c, tcb_base=0x000459fc}`、`tid=1` 项 `0x0FE020 = {entry=0x08133a, sp=0x0462ec, exinf=0, tcb=0x045a28}`；
    `sys_ref_tsk(1)` 实际读 **`0x0459FC`（Task 1 TCB 起始）**：`0x0459FC+8`（`0x045A04`）= **`0x00000000`** → 被 `0x000FEC68` 映射为 **`0x02`（`TTS_RDY`）**，
    `0x0459FC+12`（`0x045A08`）= `0x00040000`（`tskpri=4`）；而 `0x045A28`（`+8=0x00000010`、`+12=0x00040000`）是相邻块/子表，**并非 `sys_ref_tsk(1)` 读取的 `tskstat` 字节**。
    同时确认 `0x0823C2`（`0x08234E`）与 `0x082450`（`0x082354`）在错峰实测中均返回 **`r4=1`（放行）**，跳过 `sys_sta_tsk(1,1)` 的唯一分支点即 `0x082366..0x08236C`。
    进一步诊断注入 **`0x3F40C=0x02` + `0x045A04=0x00000010`**（仅诊断探针，非自然启动）：`0x082366` 放行进入 **`0x08236E..0x082384` 单 TB**（`OBJD-T` 实证 `ce9c978c1f40` 即 `sys_sta_tsk(1,1)` → **`0x000FEA38`**），
    自动将 `0x3F40C` 清回 `0x00`、将 `0x045A04` 从 `0x10` 置回 `0x00`（`TTS_RDY`），总 TB 增至 **`1067`**；
    但 `0x045980`（`curr_tcb`）仍停在 idle `0x00045C0C`，**未切入 Task 1（`0x08133A`）**。
    **2026-12-23 反汇编 `0x000FEA38`（`sys_sta_tsk`）锁定最后缺口**：
    `0x000FEA7E..0x000FEA86` 判 `tcb->tskstat & 0x10` 后调 `0x000FEA90` → `0x000FEC96`（`call:d d8ff`）入就绪队列，并写入 `0x000FE250`/`0x001F0030`；
    全 `0x0FE000..0x0FF000` RealOS ROM 共有 **7 处 `dmovb r13, @0x044`（`1a44`）**（清零 `0x0FE8CA/0x0FE8EA`，置位请求分发 `0x0FEA7C/0x0FEACA/0x0FEB54/0x0FECC2/0x0FECF0`）；
    **`d300_b_init` 已接 `D300_DISPATCH=1`（`0x44` 请求调度），而 `d300_a_init` 未接入 `0x44` 调度触发器**，导致 `sys_sta_tsk` 写 `0x44=1` 仅落入普通 MMIO RAM、不触发合法的延迟分发中断。）
  静态追通 Task 1 启动函数 **`0x082334`**（内含 `0x082380`/`0x0823B4` 两处 `sys_sta_tsk(1,1)`，先判 `u8[0x3F7B5]`、`0x3F0EA`/`0x3F40C`
  及 `sys_ref_tsk(1)` 的 `TTS_DMT` `0x10` 位）：其调用点为 **`0x08083A`**（位于 **`vec 0x2B`** `0x080588` 事件分发器内），
  入口守卫为 **`0x080832` `btstl #2, @0x3F40C`**（紧邻 `btstl #4 → 0x09771A`、`btstl #8 → 0x087736`）；
  全镜像 `0x3F40C` 共 29 处 `ldi:20` 引用，其中置位 `bit1`（`borl #2`）的 3 处写者已定位至同一子系统（`0x40041/0x40042` 与 `0x45575..0x455EE`）：
  **`0x083A6A`**（函数 `0x083A38`，4 处调用 `0x085CF0/0x085E92/0x086BCA/0x086F46`，判 `0x40042` bit3 与 `0x45575` bit6，存 `0x40042→0x455D2`、`sys_set_flg(9,0x100)` 后置位）、
  **`0x084240`**（清 `0x40041=0` 与 `0x45586` bit0 后置位）、
  **`0x085D84`**（函数 `0x085BF4` 内，更新 `0x4557F/0x45582/0x45575` 后置位并调 `svc=0xD9(1)` 唤醒任务 1）；清零为 `0x0819DE`。
  `nikon_d300.c` 中 `d300-a.ram`（`0x001000+0x7F000`）将 **`0x40000..0x4005F`** 整段视为普通零初始化 RAM、无任何 MMIO 建模；
  而 `A3000111.bin` 对该段存在密集 `ldi:20` 访问（如 `0x4000A` 87 处、`0x4003F` 52 处、`0x4002C` 49 处、`0x4003E` 39 处、
  `0x40042` 36 处、`0x40041` 22 处、`0x40040` 8 处及 `0x4004E..0x40056` 连续 9B 阵列），属 A 侧独立低端端口/状态区
  （区别于 B 侧显示控制器 `0x40040000`），仿真中读 `0x40042` bit3 恒为 0。
  进一步分类扫描确认二者均被 A 固件自身读写（属软件可读写状态/命令镜像区，非只读外部输入端口）：
  **`0x40041`**（22 处：读 11、`stb` 写 6 于 `0x84230/0x848ee/0x84ab6/0x84b64/0x84bba/0x875ba`、其他 5）；
  **`0x40042`**（36 处：紧接读 7、RMW 写 6、其他 23；其中 **`0x82c92`/`0x82dfe` `borl #8`** 置位 `0x083A38` 所需的 bit3，`0x85dea` `bandl #8` 清零）。
  `0x82c92` 与 `0x82dfe` 均位于同一函数 **`0x082C06`**（仅 2 处调用：**`0x084034`**、**`0x0840EC`**，
  互为对称分支：`0x082B98↔0x082BB4` 配对调用 `0x082C06`，判 `@r8` bit2/bit1）；
  函数内按 `0x40010` bit6、`@r9 & 1/2` 与 `@r8` bit7/bit3 成对置位 `0x40042` bit3（`0x08`）或 bit2（`0x04`）。
  `0x084034`/`0x0840EC` 所在函数入口为 **`0x083B78`**（紧接 `0x083A72` 函数末尾 `0x083B76 ret`；
  `0x083A72` 由 Task 1 `0x0813E8` 直接调用，而 `0x083B78` 全镜像无直接 `call:d`/`bxx`/`ldi:20`/`u32` 引用，
  应经相对偏移/跳转表或间接状态机进入）。
- **2026-12-23 Round 3：A 侧 0x44 请求调度建模与 Task 1 入口静态闭环**（详见
  [`r3_a_dispatch.md`](../../results/analysis/r3_a_dispatch.md)、[`r3_a_task1_entry.md`](../../results/analysis/r3_a_task1_entry.md)）：
  - `nikon_d300.c` 的 `d300_a_init` 新增默认关闭的 **`D300_A_DISPATCH=1`**（`d300_create_cpu()` 之后
    调 `d300_add_disp(machine,&cpu->env)`，与 B 侧 `D300_DISPATCH=1` 共用同一套 0x44/0x3F4/0x3FC 模型；
    disp 自带 reset 清 latch/bmp 并撤销 vec 0x3F，不挂定时器）。`info mtree` 核验：关时无 disp 窗口，
    开时精确出现 `0x44 d300.disp.req` 与 `0x3F4..0x3FF d300.disp.prio`。
  - 自然运行（`D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2 D300_A_DISPATCH=1`，1.5s）：
    vec 0x3F 受理 0→**7 次**、FR-DISP 24 条（9 请求/7 撤销/7 优先级查询）；Task 1 入口 `0x08133A` 命中 0→**1 次**
    （R3 截断口径记为“11 条指令后回到 vec 0x2B 调度器”，R4 宽窗口纠正：实为运行约 2 千步后在 `wai_flg(flag3,0x2000)` 阻塞，见 §一.6 Round 4）。但 `0x082334`/`0x082380`/`0x0823B4`/Task 8 `0x0ACC32` 仍全 0 命中，
    `curr_tcb` 仍 idle `0x45C0C`，Task 1 TCB 状态 `0x100004`（WAITING），相邻块 `0x045A28` 仍 `0x10`（DORMANT），
    Task 8 TCB `0x4699C` 全 0，协议块 `0x41844..0x4184F`/`0x41A56..0x41A64` 全 0；三场景均无跑飞
    （RAM 数据区 PC 0 行、trace 无 `0x459A0`/`0xFE8EC`，终态 `PC=0xFE510/SSP=0x4616C/PS=0x1F0030`）。
  - 诊断注入（dispatch 开 + 0.6s 后 gdbstub 写 `0x3F40C=0x02`、`0x045A04=0x10`，仅诊断、不冒充自然启动）：
    注入读回一致，tskstat 被内核自身改回 `0x100004`、`0x3F8CC=0x04` 出现；Task 1 触发点/sta_tsk/Task 8 仍全 0，
    仍无跑飞；vec 0x3F 受理 20 次。
  - 静态入口闭环（INFO，全镜像扫描）：`0x083B78` 唯一静态入口是 **`0x083ABE` rel12 `call`**（所在函数 `0x083A72`），
    可达链 `Task 1 0x08133A → 0x0813E8 call @r12 → 0x083A72 → 0x083ABE → 0x083B78`；全镜像无 rel9 分支、
    无 `ldi:20/32`、无 u32 指针表引用，校准旧记「0x083B78 无直接调用」；`0x3F40C` bit1 静态确认 4 处写者
    `0x083A6A/0x084240/0x085D84` 及新补 `0x0819E2`（函数 `0x08199A`，解码为 `borl #2` 置位，与旧记「清零」
    不符，待动态复核）；`0x3F8C6..0x3F8CF` 共 79 处引用，按后续指令分为 42 处 RMW 写 / 27 处读测 / 10 处其他，
    聚成 14 个函数簇，最靠近启动的候选为 `0x09DC94`（cmd `0x03`，由 `0x081400` 的 `0x0816E2` 直调），
    但首位置位的真正外部触发源静态未闭环。
- **2026-12-23 Round 4：A 协议任务 8 创建/唤醒链定位**（详见 [`r4_a_task8.md`](../../results/analysis/r4_a_task8.md)，
  `probe_r4_a_task8.py` **20 PASS + 90 INFO**，5 场景各 1.5s 只读快照）：
  - 动态：`nat_base`（TICK+UART+ADC）、`nat_dispatch`（+DISPATCH）、`nat_tick2`（+TICK2）、
    `nat_full`（DISPATCH+TICK2）、`diag_uart3`（+UART3 IRQ 无对端帧）五场景中 9 个链上 PC
    `0x0ACAFE/0x0ACBDA/0x0ACB28/0x0ACC12/0x0AD1F2/0x0AD4CC/0x0AD4F2/0x0AD28E/0x0ACC32` 命中**全 0**；
    `0x41A57=0x00`、`0x41A5F=0x00`、位图 `0x3F8C6..0x3F8CF` 10B 全 0、Task 8 TCB `0x4699C` 6 字全 0。
  负对照：无帧时 RX ISR/Task8 入口 0 命中、TCB 全 0。`D300_A_TICK2=1` 单独（+TICK+UART+ADC）触发 143 次
    vec 0x3F 仅受理 1 次并复现坏槽跑飞（`0x459FC`、`PS=0x40120`），是既有不稳定替身路径，不接近任务 8 链。
  - 静态：`0x0ACBDA` 注册进回调表 `0x3F028/0x3F02C`，由 **vec `0x13/0x14`** 跳板 `0x080A54/0x080A86` 分发
    （注册助手 `0x0AD58E`，门控端口 `0x41/0x43`）；`0x0ACAFE` 进表 `0x3F040/0x3F044`，由 **vec `0x19/0x1A`**
    跳板 `0x080B78/0x080BA6` 分发（注册助手 `0x0AD67C`，门控端口 `0x56/0x57`）；RX ISR `0x0AD28E` 进表
    `0x3F078`，由 vec `0x24` 跳板 `0x080DB2` 分发（端口 `0x90..0x93`）。
  - **模型缺口**：现有 A 侧模型只驱动 vec `0x2B`(TICK)、`0x3F`(TICK2/DISPATCH)、`0x23`(UART1)、`0x24`(UART3)，
    **没有任何旋钮请求 vec `0x13/0x14/0x19/0x1A`**，端口 `0x41/0x43`、`0x56/0x57` 落在 `0x0000..0x0FFF` 但未被
    映射（读回 0）。且回调表要等 Task 8 体/初始化链（`0x081400→0x0AD144`，依赖 Task 1 被调度）运行后才填充，
    空表上直接提 vec 0x13/0x19 只会落默认桩 `0x081336`。⇒ 先解 Task 1 准入（见 §一.6 Round 4），再补
    vec `0x13/0x14/0x19/0x1A` 通道 ISR 建模。端口真实外设身份与表槽位↔通道号映射仍未闭环（INFO）。
- **2026-12-23 Round 5：A 侧 Task 1 门控下移——flag3 bit13 走信箱转发链，卡在 Task 5 处理链**（详见 [`r5_a_flag3.md`](../../results/analysis/r5_a_flag3.md)，`probe_r5_a_flag3.py` **18 PASS + INFO**，Windows WSL 既有 `build-fr/qemu-system-fr` 实跑 `D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2 D300_A_DISPATCH=1`，3.0s/约 4.0M 步）：
  - 静态：flag3 对象表 ROM `0xFE180` → 条目 `0xFE1A4` → RAM 对象 `0x45C58`，位模式字 `0x45C60`(+0x08)、等待掩码 `0x45C64`；`set_flg(3,…)` 全镜像仅 2 处（`0x0A63AC/0x0A63E2`，任务 5 循环体），写值为运行时半字 `[0x3FE56]`；Task 5 唯一接收点 `rcv_msg(1)` `0x0A6324`，收消息抄入 `0x3FE48` 后 `set_flg(3, 缓冲槽半字)`（`mode 2`=OR 不清位）。
  - 动态：Task1 入口 `0x08133A` 命中 1；投递点 `0x08179C`（15 处 `snd_msg(1)` 中唯一命中）命中 1；`wai_flg(3,0x2000)` 命中 1 后阻塞。Task5 入口 `0x0A62FE` 命中 1；`rcv_msg` `0x0A6324` 命中 1（在 syscall 内阻塞等待 Task1 的 `0x08179C` 消息，唤醒后续跑 `0x0A6326`）；缓冲 `0x3FE48..0x3FE5F = 00000000 00000000 80000000 00C02000` → `0x3FE56=0x2000`；Task5 越过 `0x0A6358 wai_flg(2,0x4000)` 进入处理链 `0x0A64BC → 0x0A67C2`（svc 0xD8）；3s 内该处理链未返回，`set_flg(3)` 两站点命中 0、`0x45C60` 终态仍 `0x00000000`、Task1 TCB 仍 WAITING。
  - **结论**：首条自然消息不是缺上游（就是 Task1 自己发的）；当前卡点下移为 **Task5 收到消息后 `0x0A64BC→0x0A67C2` 处理链未走回 `set_flg(3,0x3FE56)`**（链内是否再等其它 flag/sem/外设待下一轮挂断点）。
- **2026-12-23 Round 5：A 侧 vec 0x13/0x14/0x19/0x1A 四向量映射与 QEMU 实跑**（详见 [`r5_a_vec13.md`](../../results/analysis/r5_a_vec13.md)，`probe_r5_a_vec13.py` **29 PASS + 54 INFO**）：
  - 静态：vec 0x13=ROM 槽 `0x0FFFB0`→跳板 `0x080A54`→槽 `0x3F028`→助手 `0x0AD58E`→端口 `0x41/0x43`→回调 `0x0ACBDA`→ICR `0x443`；0x14=`0x0FFFAC`→`0x080A86`→`0x3F02C`→同助手→ICR `0x444`；0x19=`0x0FFF98`→`0x080B78`→`0x3F040`→助手 `0x0AD67C`→端口 `0x56/0x57`→回调 `0x0ACAFE`→ICR `0x449`；0x1A=`0x0FFF94`→`0x080BA6`→`0x3F044`→ICR `0x44A`。模型 `D300_TIMER_VEC` 无白名单（`irq_pend[256]`），现有模型只驱动 `0x2B/0x3F/0x23/0x24`，`0x41/0x43/0x56/0x57` 未映射。
  - 动态（`D300_A_TICK=1` + `D300_TIMER_VEC=0x13/0x14/0x19/0x1A`，1.5s）：四向量均被受理（各自 ~1300 次）、跳板各命中 219~225 次、均落默认桩 `0x081336` 同次数，终态回 idle `0xfe510`；`neg_off`/`nat_2b` 目标受理 0；业务回调 `0x0ACBDA/0x0ACAFE` 与四回调槽均 0（槽空）。`0x14` 在 QEMU 侧也受理（与 frbox Python 模型的 ICR `0x1F` 屏蔽态不同口径，待核对仲裁级别来源）。
- **2026-12-23 Round 6：Task5 处理链卡点定性——`0xA6810 slp_tsk`，`wup_tsk(5)` 六站点未命中**（详见 [`r6_task5_slp.md`](../../results/analysis/r6_task5_slp.md)，`probe_r6_task5_wait.py` **10 PASS + 2 INFO**，Windows WSL `build-fr` 实跑；同时修复 `gate_all.sh`/`probe_ctr5c_ipc.py` 的 QEMU 路径自动解析，`env -u QEMU` 单跑 `probe_ctr5c_ipc.py` **17 PASS**）：
  - Task5 在 `0x0A6810` 执行 `svc 0xDA = slp_tsk` 睡眠（不是路径超 4M 步）；TCB `0x45AAC`=`00045990 … 00010004 00020000 FFFF0000 … 00046680 …`，栈 `0x46680=0x0A6812`（返回点）、`0x4667C=0x0A64C8`（调用者）；1.5/3/5/8s 采样 TCB 逐字不变。
  - A 镜像 `wup_tsk(5)` 静态仅 6 站点：`0x0A68AC/0x0A690E/0x0A6960/0x0A698E/0x0A69D0/0x0A6A2C`，2.6M 步 trace 命中全 0；Task6（入口 `0x0A6A30`，TCB `0x45AD8`）命中 1 次后自身 WAITING（`0x00100004`，等待引用 `+0x14=0x780`），Task1 仍等 flag3 `0x2000`、`0x45C60=0`、终态 PC `0xFE510`。`set_flg(3)` 两站点命中 0。
  - **下一步**：追 `wup_tsk(5)` 六站点调用者与 Task6 `wai_flg(0x780)` 上游置位者；A vec 0x13/14/19/1A 空槽、T7 flag12、辅助 DMA 回填、SER50 口径维持 R5 结论，无新伪结论。
- **2026-12-24 Round 17：更正 R16「Task1 唤醒后未被调度」误判——长 trace 复现调度返回，并定位 AF(0x0AF) 与 0x524 两个轮询阻塞点**（详见 [`r17_task1_resume.md`](../../results/analysis/r17_task1_resume.md)，`probe_r17_task1_resume.py` **24 PASS / 0 FAIL / 32 INFO**，两组只读对照 `af_off` / `af_on`，trace 上限 40M，实跑 21,731,119 / 22,528,248 步均未截断）：
  - **更正 R16-A**：R16 的 `fr-cpu.trace-insn=10,000,000` 在 `0x081492` 之前截断，其 B1/B2/B4「0x081492/0x08149A/0x081516/0x0AD144 零命中」为伪影；40M trace 下**两组**均命中各 1 次，Task1 确实被 `set_flg(3,0x2000)` 唤醒并调度回返回点。`set_flg` 有等待者分支 `0xFED5A` 命中 1/3 次、就绪入队助手 `0xFEFAE` 2/4 次；R16「0xFED5A..0xFEDAE 未遍历」仅因窗口只保留最后一次空链 set_flg（走 `0xFEDB0`）。
  - **更正 R16-B6**：`0x459A0/0x459A4` 是优先级 3 就绪队列头/尾哨兵槽，不是 TCB 初始槽；终态 `[0x459A0]=[0x459A4]=0x459FC`、TCB `0x459FC` 的 `+0x00/+0x04` 均回指 `0x459A0`（已双向入队）；空队列槽（`0x45988/0x45990/0x45998/0x459A8/0x459B0/0x459B8`）才自指。调度器 `0xFE830..0xFE844` 读位图 `0x45984`→写 `0x3F4`→读 `0x3FC=3`→取 `0x45988+3*8=0x459A0` 得 TCB `0x459FC`；`0xFE86A` 比对选中/当前 TCB，`0xFE8BE` 写回当前 TCB；trace 命中 `0xFE844` 36/45、`0xFE86A` 36/44、`0xFE8BE` 35/41。
  - **新阻塞 #1（0x0AF bit7，R16 探针未开既有器件）**：`af_off` 下 Task1 经 `0x081492→0x08149A→0x081516→0x0AD144` 后进入 `0x0DCD2C/30/32` 自环，反复 `BTSTH #8,@0xAF` 等 bit7（`[0xAF]=0x02`，仅置 bit1），轮询约 152 万次无出口；模型已有默认关 `D300_A_AF=1`（写 bit1→置 bit7），开启后 `0x0DCD34` 出口命中并执行到 `0x081534`（`0x0DCCE4` 返回）。
  - **新阻塞 #2（0x524 bit6）**：`af_on` 越过 AF 后进入 `0x0CE0D6`：`0x0CE132 BORL #2,@0x524` 置 bit1，随后 `0x0CE134 BTSTH #4,@0x524`（mask 0x40）↔ `0x0CE136 BEQ 0x0CE134` 自环；实测轮询约 202 万次、`0x0CE138` 0 次，终态 `[0x524]=0x02`。`0x524` 在低 4K `d300-a.mmio` 为普通 RAM、无器件模型；下一步需查手册/追同组寄存器（`0x521/0x526/0x527/0x528`）与外部完成源，证据不足不造器件。
  - **边界/Task8**：两组 Task8 TCB `0x4699C` 前 8 字仍全 0、`0x0ACB28/0x0ACC12/0x0ACC32` 仍 0 命中；Task1 已到更后的 `0x0CE136` 轮询，但 Task8 创建链仍未到达。
  - **审计/闸门**：未改 QEMU 模型/未重建；`audit_assertions.py qemu-fr/tools` PASS（131 个探针 0 FAIL、75 条既有 WARN）；干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` **71 维中 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，`gate_r17.log`）。
- **2026-12-24 Round 16（⚠ R17 已更正动态结论，见上条）：Task1 唤醒后未入队根因收敛 + 返回点门控链核实 + Task6 两回调槽写者普查**（详见 [`r16_task1_sched.md`](../../results/analysis/r16_task1_sched.md) **18 PASS**、[`r16_task1_gates.md`](../../results/analysis/r16_task1_gates.md) **37 静态 + 11 动态断言**、[`r16_flag4_src.md`](../../results/analysis/r16_flag4_src.md) **48 PASS**）：
  - **动态（R16-A）**：7 次真实 UART1 RX IRQ(vec 0x23)+7 次 D592(vec 0x1E) → `0x3FF99=0x80` → flag3 `0x2000` → Task1 脱离 WAITING 的链复测成立；`0x44=1` 请求站点 13/17 次、vec `0x3F` 受理 36 次、调度器入口 `0xFE776` 11/15 次，但 `0x081492/0x08149A/0x081516/0x0AD144/0x0ACB28/0x0ACC12/0x0ACC32` 仍全部 **0 命中**。trace 显示内核 set_flg 只走 `0xFED2C→0xFEC7A→0xFED3E..42→0xFEDB0`，等待者匹配/入队分支 `0xFED5A..0xFEDAE` 未遍历，双链表插入助手 `0xFEFB0` 唤醒段 0 次；Task1 TCB 链指针仍为初始槽 `0x459A0/0x459A0`，就绪队列 6 个哨兵均自指空队列；候选为 TCB state=0 被调度器视为非就绪/入队分支未走（待内部快照确认）。
  - **静态+动态（R16-B）**：逐条核实 `0x08148C..0x08151C` `wai_flg` 返回后门控链（`0x3F0EB` bit5/bit4/bit6、`0x40009` bit7、辅助表 `0x0817A0/0x0817FC`），并普查 A 侧低端 `0x40000..0x4005F` 引用；同一自然链下 `0x081492` 及其下游仍 0 命中，块内直接读取字节终态全 0，位语义/设备归属未闭环不命名器件。
  - **静态+动态（R16-C）**：槽 `0x3F07C`(vec 0x25/回调 `0xA93AE`) 全镜像仅 2 个写者（注册 `0xA8220`、清槽 `0xA82C2`）；槽 `0x3F020`(vec 0x11/回调 `0xA9560`) 6 个写者（`0xA822A/0xA9416/0xA7FFA/0xA82B0/0xA958A/0xA9646`）；两回调无 A 段直接 call 者；`[0x560]` bit3 无低字节置位写者（仅 bit7/bit1 RMW）；自然链下 vec 0x25/0x11 受理均 0、Task6 仍 WAITING(flag4=0)。
  - **审计/闸门**：未改 QEMU 模型/未重建；`audit_assertions.py qemu-fr/tools` **PASS**（130 个探针文件 0 FAIL、75 条既有 WARN 不阻断）；干净 `env -u QEMU bash tools/gate_all.sh` **71 维 71 通过、0 SKIP、0 失败**（`~/d300work/gate_r16.log`）。
- **2026-12-24 Round 15：Task1 唤醒后未续跑的动态定位（§1.1）+ Task6 flag4 静态链补全 + A 侧 vec 0x25 事件源边界**（详见 [`r15_task1_ipc.md`](../../results/analysis/r15_task1_ipc.md) **18 PASS**、[`r15_flag4_chain.md`](../../results/analysis/r15_flag4_chain.md) **37 PASS**、[`r15_a_vec25.md`](../../results/analysis/r15_a_vec25.md) **10 PASS**）：
  - **动态（R13 自然链复测 + 延长观测 4s，共约 6.4s 虚拟时间）**：7 对 UART1 字节 → 7 次真实 RX IRQ(vec 0x23) + 7 次 `D300_A_D592` 事件/vec 0x1E → `0x3FF99=0x80` → `flag3=0x2000` → Task1 脱离 WAITING；但 `wai_flg` 返回点 `0x081492/0x08149A`、`0x081516`、`0x0AD144`（UART3 回调槽注册）、Task8 站点 `0x0ACB28/0x0ACC12`、Task8 入口 `0x0ACC32` 全部 **0 命中**；Task8 TCB `0x4699C`、协议块 `0x41844..0x4184F`、RX 状态块 `0x41A56..0x41A64`、A→B 待发位图 `0x3F8C6..0x3F8CF` 仍全 0，无 A 侧 UART3 日志。trace 显示 `0x08148C`（`wai_flg` svc 0x40）→ `0xFE3C0` RealOS 保存/调度链 → idle `0xFE510`：**Task1 唤醒后上下文未被再次调度到返回点**（TCB state=`0x00000000`、wait_ref=`0x00002000`）。未闭环：TCB state=0 语义与 vec 0x3F 调度链（`0xFE776/0xFE8D0`）是否未将唤醒任务重新入就绪队列；`0x081492` 后的门控位 `0x4002A/0x40030/0x40039/0x4003F/0x4005F/0x40060` 置位来源。
  - **方法口径**：GDB `Z0` 断点在固件映射段会扰动 guest（重复命中、7 次 RX IRQ 与 D592 事件全 0）；本轮改用 `-global fr-cpu.trace-insn` 逐指令 trace 做 PC 命中统计，GDB 仅 cont + 只读快照（10M 步上限内未截断）。
  - **静态（Task6 `wai_flg(4,0x780)`）**：四 bit 的 `set_flg(4,*)` 站点/槽/向量映射补全——vec `0x11`→`0x0809F0`→槽 `0x3F020`（`0xA9560`，函数体无 int、清 `0x3F0E4`/自注销 `0x3F020` 的状态迁移回调，门控 `0x45625` vs `0x45622`）；vec `0x23/0x24/0x25/0x26/0x28` → `0x080D8A/0x080DB2/0x080DDA/0x080E02/0x080E2A` → 槽 `0x3F074/0x3F078/0x3F07C/0x3F080/0x3F084(88)`；`0x3F0E4` 共享槽 `0xA92E8` 自切换 `0xA9616`；`0x80`=`A9474/A953E`、`0x100`=`A93A6`、`0x200`=`A9612/A9636/A9652`(+任务路径 `A8158`)、`0x400`=`A93FA/A9444`。`0x45658` 全镜像立即数引用 3 处（`A6F22` 清零 stb / `A93BC` / `A989A`），无立即数位操作置位者。
  - **门控归属更正（R15-C）**：`0xA93EA btstl #8` 的地址寄存器是 `r5=0x560`（低 4K MMIO），门控位是 `[0x560]` bit3（**更正 R14 记的 `0x45658` bit3**）；`0x45658` 是 RAM 状态字节（`r7` 载入，该回调副本未参与门控）。`0x560` 块立即数引用 5 处（2 初始化 + 3 回调副本），固件只配置/清低 nibble/置 bit7，**无 mask `0x08` 写者**（bit3 疑为外设挂起位）；全 A 段无 B 侧风格高地址 MMIO（`0x4002xxxx/0x4006xxxx/0x500xxxxx/0x6Bxxxxxx/0x9Fxxxxxx` 0 命中）→ vec 0x25 不是 A 侧显示/DMA 完成中断（B 侧 vec 0x25=`0x042AD2` 才是 `D300_DISP_DONE_IRQ`）；槽 0 默认路径 `0x081336` 仅 `ret`。证据不足：不造伪事件/伪寄存器、不加 `D300_A_*` 器件模型（未改模型、未重建）。
  - **模型同步**：Round 13 的 `D300_A_D592` 器件代码此前只写入 WSL 构建树 `/home/poohfch/qemu/hw/fr/nikon_d300.c` 未进仓库，本轮补提交 `qemu-fr/hw/fr/nikon_d300.c`，repo 与构建树一致（默认关基线不变）。
  - **下一步**：① 追 Task1 唤醒后未被调度到 `0x081492` 的根因（TCB state 语义 / vec 0x3F 调度链）；② 取 FR MB91F109 外设手册对齐低 4K 寄存器组（`0x524/0x534/0x560/0x570/0x582/0x592/0x5A2`）到 vec 表；③ vec `0x11`（槽 `0x3F020`）设备源。
- **2026-12-23 Round 13：A 侧 `0x592/0x595` 器件建模（`D300_A_D592=1` 默认关）+ 自然 vec `0x1E` 打通 Task5→flag3→Task1**（详见 [`r13_d592_natural.md`](../../results/analysis/r13_d592_natural.md)，`probe_r13_d592_natural.py` **8 PASS**）：
  - 模型：`hw/fr/nikon_d300.c` 增加默认关器件 `d300-a.d592`（`0x590..0x59F` priority 3）；固件 `0x592|=3` 且置 `0x595` bit4 后 0.2ms 置 `0x595` bit0 并 `fr_request_irq(env,0x1E,0x10)`；写清 bit0 时 `fr_cancel_irq`。`0x595` bit0 门控正好对齐 vec `0x1E` ISR `0x080C52` 的 `btstl #1`。
  - 无断点/无 GDB 改写/无 `D300_A_TICK2` 的自然实测：7 对 UART1 字节（0.2s 间隔）→ **7 次真实 RX IRQ + 7 次器件 vec `0x1E` 受理** → 7 次 `0xA652A` 第二等待 → `0xA64E2` 置 `0x3FF99=0x80` → `0xA63E2 set_flg(3,0x2000)` → `flag3=0x2000`、Task1 脱离等待（state 0）。UART1 `0x8f` 重武装 `0x0c` 8 次 / `0x0f` 7 次；Task5 完成后回主循环等待（state `0x00400004`）。
  - **边界**：Task6 仍 WAITING（`0x00100004`，wait `0x780`，`flag4=0`）；本轮链只到 Task5→flag3→Task1，Task6 `set_flg(4)` 触发源仍是下一步重点。
- **2026-12-23 Round 12：Task5 七轮状态机闭环——UART1 重武装在 Task5 侧；`bit0=1` 需第二等待 `0xA64EA`/vec 0x1E；受控替身已打通 `set_flg(3)` 与 T5/T1/T6 链**（详见 [`r12_uart_cycle7.md`](../../results/analysis/r12_uart_cycle7.md)，`probe_r12_uart_rearm.py` **11 PASS**、`probe_r12_cycle7.py` **18 PASS**、`probe_r12_rx_stall.py` **6 PASS**）：
  - UART1 重武装路径：RX ISR `0xA6938` 末尾 `0xA6958 dmovb @0x8f` 写 `0`（关 RX 使能并使模型 `rx_pending_irq=0`）；Task5 下一次 `0xA67C2` 在 `0xA67C6` 写 `0x8f=0x0c`（bit2 FCR reset 清 FIFO/pending，bit0=0），`0xA67E8` 设阈值 `0x8c=2`，`0xA67EE/0xA67F0` 对 `0x8f` 执行 `borl #1/#2` 重新使能 RX/IRQ。**重武装不在 RX ISR 内**，所以单靠串口灌字节只会产生 1 次 RX IRQ。
  - 关键新发现：`0x3FF98` bit0=1 时 `0xA64CC` 调用 `0xA64EA`（不是直接 `r8++` 回环）；`0xA64EA` 写回调槽 `0x3F054=0xA6A1A`、置 `0x595` bit4、写 `0x592 |= 3`，末尾 `0xA652A` `svc 0xDA slp_tsk` 睡第二等待。需 vec `0x1E` 事件：A 向量表 vec `0x1E -> 0x080C52`，ISR 以 `btstl #1 @0x595` 门控、清 bit0 后 call 槽 `0xA6A1A`，其 `svc 0xD9` 调 `wup_tsk(5)`；Task5 回到 `0xA64CE` 才 `r8++`，再回 `0xA64C6` 调 `0xA67C2` 重武装并睡 `0xA6810`。
  - 因此每轮 = 「UART1 RX 奇数对」+「vec `0x1E` 设备完成」；7 对 RX + 7 次 vec `0x1E` 后 `0xA64E2 borh #8 @0x3FF99` 置 bit7；本次走 Task5 调用者 `0xA638A` 返回 `0xA638C` 门，经 `0xA63C0/0xA63E2 set_flg(3,0x2000)`，`flag3=0x2000`；T5/T1/T6 均脱离 WAITING（T5=0、T1=0、T6=0x10，flag4 被消费=0）。
  - **边界（受控替身）**：QEMU A 侧未实现 `0x592/0x595` 器件，也无自然 vec `0x1E` 源；`probe_r12_cycle7.py` 用 `D300_A_TICK2` vec `0x1E` 定时 + GDB 在 `0xA652A` 置 `0x595` bit0 模拟设备事件（UART1 RX 是真实模型 7 次 IRQ），不声称自然器件已闭合。`probe_r12_rx_stall.py` 证明无 vec `0x1E` 时慢速 12 对字节仅 1 次 RX IRQ、T5/T1/T6 仍 WAITING、bit7=0/flag3=0（卡在 `0xA652A`）。
  - **下一步**：给 A 侧 `0x592/0x595` 器件建模（写 `0x592|=3` 后完成时置 `0x595` bit0 并请求 vec `0x1E`）；继续追 Task6 `set_flg(4)` 槽位触发源、A vec 回调槽、T7 flag12→T19/T22、辅助 DMA 回填、SER50 边界（维持 R5~R11 口径）。
- **2026-12-23 Round 11：更正 R10——`0x86` 是 UART1 MMIO 寄存器（基址 0x80 的 +6/+7），`0x3FF98` = UART1 接收字节**（详见 [`r11_uart86_rx_byte.md`](../../results/analysis/r11_uart86_rx_byte.md)，`probe_r11_uart86_writers.py` **3 PASS** + `probe_r11_odd_state.py` **3 PASS**）：
  - `dmovh @0x86` 16 位大端读 UART1 `regs[6]`(0x86) 与 `regs[7]`(0x87, `dr_off`=RDR/TDR)；读 RDR 会从 rx_buf 弹出下一字节到 `regs[7]`，故 `r13` 低字节 = 下一个 UART1 接收字节。R10 的 `AA/11/22/33` 即注入序列 `55 AA 00 11 22 33 44 55 66` 中的字节；GDB 读 `0x86` 自身也消耗一个 RX 字节，导致停点间变化。R10「共享/异步状态字」机制判断错误，已撤回。
  - `D300_WATCH=0x86` 0 写是因 UART1 MemoryRegion(priority 2) 遮住 watch(priority 0)，并非无写者；断点实证 `0xA6804` 写 5（半字 0x0005 写 `regs[6]=0, regs[7]=5`），`0xA680A` 写 0；19 个 `dmovh op1=1 @0x86` 写者全在 Task5/状态机（`0xA658E..0xA6A06`、`0x0F875C`）。
  - 全 `0x55` 奇数流：`0x3FF98=0x55`、`0x3FE64=0x0055`（bit0=1），但 flag3=0、`0x3FF99=0`；因门需同一 `0xA64BC` 调用内 **7 次唤醒且每次 bit0=1**（`r8` 到 7 才 `0xA64E2` 置 bit7），而单次 UART 注入只产生 1 次 RX IRQ（`rx_pending_irq` 需固件清 `regs[0x0f] bit0`/FCR 才重武装）。
  - **下一步**：找能重复唤醒 Task5 7 次的自然事件或 UART RX IRQ 重武装寄存器序列；继续追 `0x3F0E4`/`0x3F07C` 状态机对 Task6 `set_flg(4)` 的触发；A vec 槽/T7/aux DMA/SER50 维持 R5~R10 口径。
- **2026-12-23 Round 10：`0x3FF98` 是直接页 `0x86` 状态影子；`0xA6938` 写入源 = `*(u16*)0x86` 低字节；门需 bit0 连续 7 次为 1 才置 `0x3FF99` bit7**（详见 [`r10_status_shadow.md`](../../results/analysis/r10_status_shadow.md)，`probe_r10_handler_bp.py` **7 PASS**、`probe_r10_watch_src.py` **PASS**）：
  - 反汇编 `0xA6938`：`dmovh @0x86→r13`、两次 `mov→r0` 后 `0xA694A stb` 把低字节写入 `0x3FF98`。**`0x3FF98` 不是 handler 计算的状态，而是直接页 `0x86` 低字节的还原/影子**。
  - 断点实证：入口 `0xA6938` 时 `0x86=0x00AA`；`0xA694A` 处 `r0==r13`（采样 0xAA，另一次 0x11/0x22）；`0xA64C8` 门现场 `0x3FF98` 可为 `0xAA`(bit0=0) 或 `0x11`(bit0=1)。停点间 `0x86` 读值出现 `AA→22→33` 变化，而 A 侧 `D300_WATCH=0x86` 全程 **0 写**：`0x86` 由异步/另一 CPU(B) 共享状态更新，不是 A 侧 UART1 ISR 写入；具体写者待追。
  - 门逻辑修正：`0xA64C8 btstl#1` bit0=1 时 `call 0xA64EA` 并 `r8++`；`0xA64D6 cmp r8,7; blt rel9=246 → 0xA64C8` 回环，仅当 **bit0 连续 7 次为 1（r8>=7）** 才落到 `0xA64E2 borh#8` 置 `0x3FF99` bit7。本次 bit0=1 时 r8=1 仍不够，最终 flags=0、T5 WAITING。
  - `0x3FF98↔0x86` 是保存/还原对：`0xA6530` 在 `0xA658E` 写 1 到 `0x86`，`0xA6590/94` 再把 `*(u8*)0x3FF98` 存回 `0x86`；`0x86` 其余写者 `0xA68C0/6/CC/E6/0xA699C/0xA69EA/0xA6A06/0x0F875C` 均在 Task5/状态机代码。
  - Task6 `set_flg(4)` 站点函数/槽位：`0xA93A6`→`0xA92E8`@`0x3F0E4`（`0xA7F82`）；`0xA9636`→`0xA9616`@`0x3F0E4`（`0xA80F0`，`0xA9320` 自切换）；`0xA9652`→`0xA963A`（`0xA8108`+r11）；`0xA9612`→`0xA95F2`（`0xA8F72`）；`0xA93FA`→`0xA93AE`@`0x3F07C`（`0xA8220`）；`0xA9474/0xA953E`→`0xA944C`；`0xA9444`→`0xA9402`；`0xA9560`→`0x3F020`（`0xA8222`）。
  - **下一步**：追 `0x86` 异步/B 侧写者与 bit0=1 持续 7 轮的条件；沿 `0x3F0E4`/`0x3F07C` 状态机找 `set_flg(4)` 触发者；A vec 槽/T7/aux DMA/SER50 维持 R5~R9 口径。
- **2026-12-23 Round 9：Task5 正常完成门 `0x3FF98` bit0 → `0x3FF99` bit7 → `set_flg(3)`**（详见 [`r9_task5_gate.md`](../../results/analysis/r9_task5_gate.md)，`probe_r9_task5_gate.py` **11 PASS / 0 FAIL** + `r9_watch.log` 动态写记录）：
  - `set_flg(3)` 门：Task5 `0xA6308` 载 `r9=0x3FF99`，`0xA638C btsth u4=8`（mask `0x80`=bit7）；bit7=0 → `beq 0xA63B4` 跳过 `set_flg(3)`；bit7=1 → `0xA63A0 set_flg(2,0x4000)`、`0xA63AC set_flg(3,0x2000)`、`0xA63B2 ext_tsk`。
  - 置 bit7 唯一点 `0xA64E2 borh u4=8`（`r0=0x3FF99` 由 `0xA64DE` 载入），但前有 `0x3FF98` bit0 硬门：`0xA64C0` 载 `r9=0x3FF98`，`0xA64C8 btstl u4=1`（mask `0x01`）测 bit0，bit0=0 时 `beq 0xA64D2`→`0xA64DC blt 0xA64E4` return，**不置 bit7**。
  - 动态 `D300_WATCH`：`0x3FF98` 在 `pc=0xA694A`（`0xA6938` handler，`0xA6946 stb`）`00→AA`；`0x3FF99` 在 `pc=0xA6700`（`borh u4=2`，mask `0x20`）`00→20`；全程无 `0xA64E2` 写。`0xAA` bit0=0 ⇒ `0x3FF99` bit7 恒 0 ⇒ `0xA638C` 门恒跳过 ⇒ `set_flg(3)` 在现有 UART1 回调路径下结构性不可达，Task5 唤醒后回环再等待。其它写者：`0xA6700`→bit5、`0xA6978 borh u4=4`→bit6；读点 `0xA6452 btstl u4=12`（mask `0x0C`）。
  - **下一步**：追 `0x3FF98` bit0 正常置位源（`0xAA` 各 bit 语义）；Task6 `set_flg(4)` 其余站点槽位/调用者（已确认 `0x3F07C=0x0A93AE` 含 `0xA93FA set_flg(4,0x400)`）。A vec 槽/T7/aux DMA/SER50 维持 R5~R8 口径。
- **2026-12-23 Round 7：Task6 `wai_flg(4,0x780)` 等待点 + `wup_tsk(5)` 回调槽 `0x3F074` 定位**（详见 [`r7_task6_callback.md`](../../results/analysis/r7_task6_callback.md)，`probe_r7_task6_callback.py` **9 PASS + 1 INFO**）：
  - Task6 在 `0x0A7FC6 wai_flg(flag=4, mask=0x780, mode=2)`；flag4 对象 `0x45C68` 模式字 0、等待队列指向 TCB `0x45AD8`。覆盖 0x780 的 `set_flg(4)` 站点（`0xA9474/0xA953E` bit7、`0xA93A6` bit8、`0xA9612/0xA9636/0xA9652` bit9、`0xA93FA/0xA9444` bit10）1.2M 步 trace 命中全 0。
  - `wup_tsk(5)` 六站点位于共享回调处理函数 `0xA687A/0xA6964` 等；函数指针写入回调槽 `0x3F074`（Task5 路径 `0xA66CC→0xA66D4` 写 `0x000A687A`，相邻 `0x3F07C=0x0A93AE` 是 `set_flg(4,0x400)` 所在函数）。vec 0x23（UART1 RX）ISR `0x080D8A` 读取槽 `0x3F074` 非 0 即 call；动态 `D300_A_UART1=1 D300_A_UART1_IRQ=1` 注入 9 字节后 vec 0x23 被受理进 `0x080D8A`，但 T5/T6/T1 仍 WAITING、flag3/flag4=0、槽仍 `0x0A687A`（`0xA687A` 内 `btstl` 事件位未满足，候选状态字节 `0x3FF99` bit7，待断点确认）。
  - **下一步**：断点确认 `0x080D8A` 是否 call `0xA687A` 与 `0xA6892 btstl` 判据；追状态位（候选 `0x3FF99` bit7）与 `set_flg(4)` 八站点调用者/同表回调槽。A vec 槽/T7/aux DMA/SER50 维持 R5/R6 口径。
- **2026-12-23 Round 8：断点实证 vec 0x23 ISR→回调槽 `0x3F074`→`wup_tsk(5)@0xA6960`；Task5 被唤醒但仍不到 `set_flg(3)`**（详见 [`r8_wup_bp.md`](../../results/analysis/r8_wup_bp.md)，`probe_r8_wup_bp.py` **9 PASS + 2 INFO**，gdbstub Z0 断点）：
  - Z0 断点依次命中 `0x080D8A`（vec 0x23 ISR）与 `0x0A6960`（`wup_tsk(5)` svc 站点）；**ISR 停点时 `0x3F074=0x000A6938`**（R7 采到的 `0x000A687A` 是 Task5 唤醒后重新注册值）；`0x0A6938` 路径无条件执行到 `0x0A6960`，**R7「槽指 0xA687A 且被 0xA6892 btstl 挡住」猜测不适用本次 UART1 IRQ 路径，已撤回**。
  - Task5 确实被唤醒，返回 `0x0A6812→0x0A64C8`；该处 `btstl` 测 `0x3FF98` bit0（终值 `0x3FF98=0xAA`，bit0=0；`0x3FF99=0x20`，R7 候选 bit7 未出现），随后回环/再注册 `0x3F074=0x000A687A` 并再次等待；`set_flg(3)` 两站点 `0x0A63AC/0x0A63E2` 未命中，`0x45C60=0`。
  - 终态：T5/T1/T6 均 WAITING（T1 wait `0x2000`、T6 wait `0x780`）、flag4 位模式 0、PC `0xFE510`。下一步：追 `0x3FF98=0xAA` 各 bit 语义/写入者与 `0xA64C8` 分支条件（正常完成源）；Task6 `set_flg(4)` 八站点调用者/同表回调槽继续。
- **下一步**：定位进入 `0x083B78` 的跳转表/分发表以及 `0x455D4`/`0x40010` 触发条件，（从而经 `vec 0x2B → 0x08083A → 0x082334` 拉起 Task 1 与 `0x0AD144`），并追踪 10B 待发命令位图 `0x3F8C6..0x3F8CF`
  （全镜像 79 处 `ldi:20` 引用）在何种外设/状态条件下被置位，使任务 8 在自然启动/真实外设事件下被创建，
  再用真实双固件帧验证 70 项命令表与 11 项差异；保留 `--byte-mode` 未完成时 rc=2 的诚实口径。

#### 2. `[OPEN]` 物理按键到菜单导航仍阻塞（P1）

- 物理输入线 → 任务 17 主循环 `0x137B12` → `0x138A2C` 打包 `DEE1/DEA4` 逐键复算一致；
  按 OK（线 `0x02`）得 `DEA4=0x04000000`；但事件环状态机 `0x137ED4`/`0x1382BE`、入队
  `0x138C72`、出队 `0x138CA0`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽
  全 0、`C=0`、FB0 全零 md5 不变；按 OK 仍无界面变化（matrix 84/84、nav2 15/15 回归不变）。
- `sem14` 对象存在但无等待者（boot `0x408F4` 已建，空等待队列、count=0；内核 sem 入口 `0x41978`
  8 轮命中 0 次）；任务 7 `TCB+0x14=0xA2A05E1C` 是 flag12 等待掩码而非栈数据。
- **R3 收敛的即时闸门**（详见 [`key_physical_nav_r3.md`](../../results/analysis/key_physical_nav_r3.md)）：
  状态机 A 入口前两道 `ref_tsk` 闸 `0x13852A`(T19)/`0x13850C`(T22)；运行期 T19(TCB `0x68000454`)、
  T22(TCB `0x680004D8`) 的 `TCB+8` 均为 `0x00000010`（dormant/未启动，对照等待态 T7/T17 为
  `0x00100004`），闸门返回 0 挡住状态机 A。`d300_watch` 多地址 + PC 记录（`D300_WATCH=addr1,addr2`
  共享日志、回调行尾 `pc=`）实测：四个门控字节 `C61C/D4DC/5AAE/705A` 在启动与按键期间无非零写
  （仅 boot 清零 `0x40384` 与 C61C 清零站点 `0x127174` 各写一次 0）。
- **上游未定位**：T19 启动器在 tid2 `0x1200AC` 被状态字节 `0x9F58D09B` 掩码 `0x80` 闸挡
  （`D09B=0x00`，`beq` 跳过 `sta_tsk(0x13)`），其后 `wai_flg(3,0x400000,OR)` 等待链的置位者
  `0x12ECF8` 未观察到运行。
- **2026-12-22 静态进展（关联 §1.1 IPC）**：
  - 状态字节 **`0x9F58D09B`** 正是 IPC 命令 **`cmd 0x31`**（B→A，1B，表项 `0x1BC330`）的缓冲区；
    其处理函数 **`0x12ECE2`** 在 `0x9F58D09B & 0x80` 置位时清零 `0x9F58D08F` 并调
    `sys_set_flg(3, 0x00400000)`——说明 T19 菜单门控直接依赖 A↔B IPC `cmd 0x31`。全镜像引用核对：`0x9F58D09B` **10 处**（除 IPC 表 `0x1BC330` 与第二描述符表 `0x1CA9BC` `(0x31, 0x9F58D09B, 1)` 外，其余 8 处全为 `btsth #0x8` 只读测试——**B 侧无直接写 `0x9F58D09B & 0x80` 点**，证明 B 侧无直接 `borh`/赋值写入该位；对照 A 侧表项 `0x0E6B54` 为 `w0=0x0001 w1=0x1E05 p1=0x3FA94 p2=0x41CA3`，`ldi:20` 引用 `p1`=`0x0A1F76`、`p2`=`0x082632/0x0A1F70`，A 侧 `0x0A1F70..0x0A1F8C` 实测把 `p2`（`0x41CA3`）拷入 `p1`（`0x3FA94`）并置 `0x3F24D |= 0x01`、`0x3F8EC |= 0x80`、清 `0x3F8D6 &= ~0x02`，**确认 `dir=1` 确实为 B→A**；因此 B 侧未见直接立即数写点意味着 `0x9F58D09B` 应经结构体基址+偏移或 DMA/表拷贝写入（而非 A→B 回写），仍待真实双固件帧复核）、`0x9F58D08F` **19 处**（于 `0x122452/0x122480`、`0x138702/0x138718`、`0x138874/0x138884`、`0x1389F0/0x138A00`、`0x17530E/0x17531A`、`0x19625A/0x19626A` 成对出现）；`0x9F5A0284`（`0x137EC2` 附近 T22 门控）**63 处**（含 `0x137EB2`、`0x166DCA..0x16F2C0`、`0x1961A2..0x19671A`）。
  - 全镜像扫描 `sys_sta_tsk(0x16, ...)`（`ce9c 978c 1f40`）已定位 **T22 唯一直接启动站点 `0x242B8E`**，
    所在 4 指令封装函数 **`0x242B8A`**（`mov r4,r5; ldi:8 #0x16,r4; sys_sta_tsk; ret`）共有 **8 处**
    直接引用：按键任务 17/事件环周边 7 处（`0x137EC4/0x138096/0x138114/0x13816A/0x13818E/0x1381BE/0x13826A`）
    及 `0x19620E`（**校准**：`0x137EB0..0x137ECC` 实为 `btsth #0x8, @0x9F5A0284; beq 0x137EC2`——即 **`0x9F5A0284 & 0x80 == 0`** 时才调 `0x242B8A(5)` 启动 T22，bit7=1 则跳至 `0x13832C`，并非无条件调用）。
    另扫 `0x9F58D000..0x9F58D0A0` 确认 `0x9F58D09B` 仅 8 处只读 `btsth`，紧邻基址 `0x9F58D08C`（`0x12E46E`）/
    `0x9F58D08D`（`0x12E214`/`0x1790B2`）均落入 B 侧 IPC/PTP 收发函数簇：
    `0x12E204..0x12E252` 校验 `0x9F58DA83 < 0x46`（70 项命令表）并经 `0x9F58D97C` 收包；
    `0x12E45E..0x12E48A` 在 `0x9F58DA82 & 0x20` 时写入/拷贝 `0x9F58D08C`（紧接 CTR5C `0x5C003000` / SER50 `0x50000000`）；
    `0x1790A4..0x1790DC` 经 `0x175B28`（PTP 镜像路径）写 `0x9F58D08D` 并拷入 `0x9F58D28D`、清 `flag12` `0x10000000`——
    说明 `0x9F58D09B` 确为经通用 IPC/PTP 拷贝路径写入的缓冲，而非漏掉的硬编码写点。
    T19/T22 上游唤醒事件仍未定位（`0x9F58C61C` bit0..3 锁存及 bit5/7 未见直接写入点已并入 §1.6 核验），
    现有证据不足以点名具体外设寄存器/中断/状态位漏建；41 条外部设备 ISR 全程未受理（`isr_runtime.md`），已受理向量仅
  `0x18/0x2C/0x3F`。新探针 `probe_key_nav3.py` 5 PASS + 19 INFO。
- **2026-12-23 Round 3 门控补证**（详见 [`r3_key_gate.md`](../../results/analysis/r3_key_gate.md)，
  `probe_r3_key_gate.py` **6 PASS + 67 INFO**，idle / 按 OK 两轮）：
  - **极性校准**：`0x137EB0` 实测 `btsth #0x8`（掩码 0x80 = bit7）+ `e304 bne → 0x137EC2`，
    即 **`0x9F5A0284` bit7=1 才跳 launcher `0x242B8A`**，bit7=0 走 `0x13832C`（旧记「bit7=0 才调」方向写反；
    本轮只改文档，真机帧仍待复核）。
  - T22 唯一启动封装 `0x242B8A` 的 8 处调用者已逐一拆出前置条件（报告 §三表）：`0x137EC4`(r4=5，本地帧≠0 且 A0284 bit7=1)、
    `0x138096`(B)、`0x138114`(2，DEEA≠0/DEE8=0/D453 bit6=0)、`0x13816A`(0，r8=0x20000000)、`0x13818E`(1，r8=0x40000000)、
    `0x1381BE`(4，r9 bit5=0 且 D451 bit5=0)、`0x13826A`(5，本地帧≠0 且 705A=0)、`0x19620E`(6，先置 A0284 bit7 且 A106B≠2)。
    两轮实测 launcher/入口 `0x242DA0` 命中 0，T22 TCB `0x680004D8`+8 = `0x10`。
  - T19：闸门 `0x120322`（任务 2，`btsth #0x8, 0x9F58D09B`）之后是 `wai_sem(0x13)/sig_sem(0x13)` 对，**不是启动任务**；
    全镜像 14 个 `sta_tsk` 站点 tid 为 5,9,10,11,17,16,1,27,28,7,25,23,23,22，无 0x13，也未定位 tid 0x13 的 `wup_tsk`；
    T19 的直接启动站点仍未闭环。
  - `0x9F58D09B` 8 处直接引用（7 test + 1 LD）、**0 处直写**，写监听两轮 0 次；`0x9F5A0284` bit7 唯一直接置位 RMW 在
    **`0x1961E8`**（`borh #0x8, r4`，函数 `0x1961E0`，调用者 `0x175714`），该站点 trace 命中 0；同一函数内先置 A0284 bit7
    （`0x1961E8`）后测 D09B bit7（`0x196268`），两者是并列上游闸门。
  - 反事实：cmd 0x31 帧到达 B 时 handler `0x12ECE2` 仅清 `0x9F58D08F`、置 flag3 bit22（`0x400000`）并翻开 D09B bit7，
    **不触碰 A0284 → 拉不起 T22**；T19 闸门会开，但直接启动站点未定位，不能判定被拉起。handler `0x12ECE2`、
    分发器 `0x12E26C`/`0x12E200` 两轮命中均为 0。
- **2026-12-23 Round 4：T19/T22 阻塞链上游定位**（详见 [`r4_t19_chain.md`](../../results/analysis/r4_t19_chain.md)，
  `probe_r4_t19_chain.py` **10 PASS + 130 INFO**，idle / 按 OK 两轮）：
  - **分发器入口 = 任务表驱动，非 ISR/向量**：`0x12E200/0x12E26C` 属于函数 `0x12E1EC`，唯一静态调用者 `0x12DFD0`
    在 **T5 任务入口 `0x12DFAE`**（TCB `0x680001EC`）；TBR=0xEFC00 的 48 个真实 handler 无一指向分发器或 `0x12ECE2`；
    vec 0x1B→`0x12FDB4` 只 ack 硬件/置 flag。
  - **RX 回填**：D083 cmd 字节唯一直接写者 `0x12F77A`（函数 `0x12F6BA`，主表项 `0x1BC40C`：buf `0x9F58CE64`、len 0x20、
    dir 0），从 D87C 环（相邻 `0x9F58D8FC`）取帧拼装；D09B bit7 仍无固件直接 stb/RMW 置位站点，由通用 IPC/PTP
    拷贝路径按对端帧回填，handler `0x12ECE2` 只是消费者。
  - **T19 激活路径**：entry `0x1963EC` 仅被任务表 `0x54E08` 引用；函数体 14 条 svc 全挂 **flag 16**（`wai_flg/clr_flg/set_flg`），
    **不含 wai/sig_sem(0x13)、sta_tsk、wup_tsk**；全镜像无 `wup_tsk` 站点；唯一静态启动链
    `T7 0x175192 → 0x175714 → 0x1961E0 → starter 0x19636A（clr_flg(16,0)+sta_tsk(19)@0x1963AE）→ 0x1963EC`。
  - **A0284 上游**：唯一 bit7 置位 RMW `0x1961E8`（`borh #0x8`）；`0x1961E0` 先 `st r8→A0284`、置 bit7、清 bit1，
    `A106B==2` 才 RMW `S05E` bit3，再 `tslp_tsk(5)`；调用者 `0x175714` 在 T7 循环（前置判据含
    `pol_flg(12, bit5, OR)`）。两轮实测 T5/T7 入口各命中 1 次后 WAITING（TCB `0x00100004`），
    T19/T22 TCB+8=`0x10` 保持，D09B/A0284/D08F/A106B/S05E/S05A/D451-453 全 0，D87C/BA20 缓冲全 0。
  - 未闭环（INFO）：T7 阻塞在 flag12 等待、置位事件源未拆；T5 等待的来源未拆；ISR `0x12FDB4` 自然启动未触发；
    8 处 `sta_tsk(22)` 调用者所在大函数边界未定位；本轮固件直读的 vec 0x1B/0x37/0x38 映射（`0x12FDB4`/`0x172E9E`/`0x172F2A`）
    与 r3 记录的序号口径未 reconcile。
- **2026-12-23 Round 5：T7 flag12 → T19/T22 静态追源 + 动态复核**（详见 [`r5_t7_flag12.md`](../../results/analysis/r5_t7_flag12.md)，`probe_r5_t7_flag12.py` **12 PASS + 62 INFO**，Windows WSL `build-fr` 实跑 idle/按 OK 两轮）：
  - T7 阻塞点 `0x175270 twai_flg(12, 0xA2A05E1C, OR=2)`，等待位=2,3,4,9,10,11,12,14,21,23,25,29,31；flag12 对象 `0x68000968`、位图 `0x68000970`（表 `0x551B0`）。
  - bit5(`0x20`，`0x1756FE` 轮询判据) 唯一立即数写者：`0x1680A6 set_flg(12,0x30)`（bit4+5），位于命令 `0x100C` 处理器 `0x167EC0`；bit4 另有 `0x1680B2/0x1680C8`。T5 不等 flag12（只等 flag3 `0x2/0x1/0x9/0x74`+sem17），与 T7 不同链。
  - 唤醒链（静态）：`flag12 → T7 → 0x1756FE → 0x175714 → 0x1961E0(A0284 bit7) → starter 0x19636A clr_flg(16,0)+sta_tsk(19)@0x1963AE → 0x1963EC`；T22 走 `0x242B8A`（8 处调用者）。
  - 动态（R5 探针场景）：T19/T22 TCB+8 均 `0x10`（4 条动态断言 PASS）；T7 入口 `0x175192`、`tslp 0x1751EA`、`twai12 0x175270`、`pol12 0x1756FE`、`0x175714`、`0x1961E0`、`0x1963EC` 等命中**全 0**（T7 根本未进入）；位图 `0x68000970=0`、`A0284/A106B/S05E/S05A/D451-453/D09B` 全 0；watch 仅 2 条内核初始化同值 `00→00` 写（pc `0x0407F4/0x040936`），无 bit4/5 置位写。注：R4 转引的 T7/T5 TCB `0x00100004` 与位图 `0x00000001` 在本场景未复现（场景/时刻差异）；「谁置 bit4/bit5」仍待 T7 能自然进入后再 trace。
- 仅 `keys` bit1（`0x02 -> DEE1 0x04 -> 事件 0x04000000`）有 OK/确认/动作证据；其余物理键名
  与 mode2 语义未定；见 [`key_physical_nav.md`](../../results/analysis/key_physical_nav.md)、
  [`key_physical_nav_r2.md`](../../results/analysis/key_physical_nav_r2.md)、
  [`key_matrix_full.md`](../../results/analysis/key_matrix_full.md)。

#### 3. `[OPEN]` 辅助 DMA 通道只有设备级/模型级验证，运行期未自然驱动（P1）

- `d300_lcd.c` 辅助 DMA 块已补真实固件写序列：aux3 `+0x06` bit `0x8000` 武装 + `+0x02`
  bit `0x4000` GO（`0x4020/0x40A0`）触发；aux1/aux2 `+0x02` `0x4000/0x4004` 触发；保留
  `+0x00` 非 0 写回退（仅旧探针兼容）。
- 探针：`probe_aux_dma_writers.py` **13 PASS + 2 INFO**、`probe_aux_dma_semantics.py`
  **9 PASS + 10 INFO**、`probe_vec25_delay_dma.py` **56 PASS**；Round 2 自然路径复测
  `probe_aux_dma_round2.py` **5 PASS + 21 INFO**（12 条链 PC reglog 0/12，负证据记 INFO）。
- **静态可达性（Round 2，`tools/reach.py --to`，28 任务根）**：aux3 链 5 PC 对全部任务根
  **静态不可达**（上层 `0x1F/0x20` 子系统在现有轨迹未执行）；aux1/2 链经任务 2（`0x1200AC`）
  与任务 4（`0x126454`）函数级可达，`0x14DDE6` 不可达；函数级可达不保证运行时走该分支，
  静态图不含函数指针表/计算跳转/事件环。
- **自然触发尝试**（[`aux_dma_round2.md`](../../results/analysis/aux_dma_round2.md)）：boot+CF、
  配方 A（事件 `0x00400000` 切播放菜单）、配方 B（事件 `0x00080000` 动作块）三场景，辅助块
  Wa 日志只有启动期零写者留痕，无武装位/GO 命令写；描述符 RAM `0x9E6C4900..+0x22100` 非零字
  0 条。
- **未闭环**：aux3 与 aux1/2 的真实外设身份（成像/预览搬运、USB/MTP-PTP、HDMI 候选均无代码侧
  闭环）未定；描述符字段归属（源/目的/长度）未解码；命令字 `0x20/0x40/0x80` 位级含义未解码；
  描述符缓冲 `0x9E6C4900/0x91F56B00/0x97801B00/0x977E8900` 在模型 RAM 地图空洞内，即便链
  跑通也无法现抓；模型仍是“写命令即完成”的零延迟近似；见
  [`aux_dma_semantics.md`](../../results/analysis/aux_dma_semantics.md)。
- **2026-12-23 与 `vec 0x27` / `d300_lcd.c` 对齐核验**：`vec 0x27`（`0x00042C9E`）逐位对应 `d300_lcd.c` 模型定义（`0x40021FFE`/`0x400F000A`/`0x401F000A` bit15→`flag4` `0x80000`/`0x100000`/`0x200000`、`0x400B0006` bit7→`flag6` `0x20000`）；`aux3` 描述符字段偏移已按 `0x150DCE` 写指令固化在 `d300_lcd.c:386-391`（`+0x08/+0x0A←desc+0x1C/+0x1E`、`+0x10/+0x20/+0x30←base+0x11000/+0x19800/+0x22000`、`+0x14/+0x24/+0x34←desc+0x18`、`+0x1E/+0x22←desc+0x04`、`+0x40←r11`、`+0x44=0`、`+0x48=0x2C00`），已新增默认关观测窗口 **`D300_AUX_DESC_RAM=1`**（`nikon_d300.c`，映射 `0x9E6C4000+0x24000`、`0x91F56000+0x10000`、`0x977E8000+0x20000`），`D300_AUX_DESC_RAM=1` 已重链验证（`-M d300-b` `info mtree`：关时无映射，开时精确映射 `0x91f56000–0x91f65fff`/
`0x977e8000–0x97807fff`/`0x9e6c4000–0x9e6e7fff`；`probe_aux_dma_round2.py` 开/关均 `PASS=5 FAIL=0 INFO=21`）。
静态对比 `B3000111.bin` 两处 `aux3` 写入链（VA `0x150DCE` 与 `0x150F66`，文件偏移 `0x110DCE`/`0x110F66`）：
两者均设 `r9=0x400B0000`、`r10=0x9E6C4900`、三段 `0x8800` 步进偏移 `+0x11000/+0x19800/+0x22000`、
`+0x44=0`、`+0x48=0x2C00`、武装 `+0x06=0x8080`、等 `flag6` `0x20000` 后往 **`+0x02` 写回 `0x0020`**；
差异在于 Writer #1（`0x150DCE`）写 **`+0x02=0x4020`** 且先调 `0x14651A(0x23, 0, base+0x08800, ...)`，
Writer #2（`0x150F66`）写 **`+0x02=0x40A0`**（多出 bit7 `0x80`）并跳过 `0x14651A` 直接填 `desc+0x1C/+0x1E/+0x18`。
据此确认 **`0x0020` 完成后仍保留（持续使能/模式位）、`0x4000` 为 GO、`0x0080` 区分两条子路径**；
调用图已核实：Writer #1（`0x150DCE`，`+0x02=0x4020`）有 2 处调用（**`0x159384`**、**`0x15C5C4`**），
Writer #2（`0x150F66`，`+0x02=0x40A0`）有 1 处调用（**`0x141F3E`**）；
辅助函数 **`0x14651A`** 为 9 处共用的缓冲/描述符合并助手（调 `0x12590C(8)`，读 `desc+0x14/+0x16/+0x10/+0x04`，
带 `0x20080` 调 **`0x146892`**）；进一步反汇编 **`0x146892`**（全镜像 9 处 `call:d` 调用，集中于 `0x14647C..0x1466B6`）
确认其直接操作 **`0x40020000`/`0x40021000`**（主显示/2D 图像 DMA 块，写 `+0x00=0x8000` 及 `+0x06/+0x08/+0x0A/+0x0C` 并调 `0x1B6342`），
证实 `aux3` Writer #1（`0x150DCE`）与 **`0x40020000`/`0x40021000` 同属一条 2D 缓冲/图像搬运管线**；
三处调用者（`0x159384/0x15C5C4/0x141F3E`）`±0x120` 字节内均无其他 `0x40/0x50/0x60/0x70xx` MMIO 直接引用，
属纯上层编排代码；`aux3` 具体硬件外设名、`0x0080` 语义与真实 SDRAM 归属仍未闭环。
- **2026-12-23 Round 5：辅助 DMA 静态修链与口径纠正**（详见 [`r5_aux_dma.md`](../../results/analysis/r5_aux_dma.md)，`probe_r5_aux_dma.py` **12 PASS + 16 INFO**）：
  - 静态：Writer#1（`0x150DCE`，`+0x02=0x4020`）调用者 `0x159384/0x15C5C4`，Writer#2（`0x150F66`，`+0x02=0x40A0`）调用者 `0x141F3E`；aux3 上层链静态仍不可达（自递归簇 `0x157C70/0x158FE6` 与互递归簇 `0x15B720/0x15BEE2/0x15B86E/0x15C230`；Writer#2 链入 `0x1F/0x20` 未执行子系统）。
  - **口径纠正**：R3 `r3_b_flag6.md` 记为读 `0x40180000` bit15 的站点 `0x1A5436` 实际加载 `0x401C0000+0x78`（vec 0x29 ISR `0x1A5432` → `set_flg(6,0x10000)`）；`0x40180000..+0x1000` 代码侧 `ldi:32` 引用 0 条、模型未映射（身份 INFO）。`0x401C0000` 代码侧 6 站点、`d300_done.c` 已建模；`d300_lcd.c` 与固件 vec 0x27 ISR 四块位/flag 位逐条一致。
  - 动态：5 个自然配方（R5.1 boot+CF、R5.2 事件 `0x00400000`、R5.3 事件 `0x00080000`、R5.4 屏 261/vec25、R5.5 自然启动+DISP_DONE_IRQ）在 Windows WSL 拉起会话，但探针观测回填尚未接线（只打印「会话已启动」），**动态项仍不计入 BASELINE**；下一步接线后补跑。

#### 4. `[OPEN]` 外设时序与硬件细节仍是近似模型（P2）

- **串口（SER50/UART）**：QEMU 已有 `d300_ser50.c` 寄存器/位边沿/事件与应答桩，A-CPU UART0/1/3
  有 7/7 回归（UART3 4 字节逐字节 vec `0x24` IRQ）。Round 2 补了一层**默认关**的模型级位时序
  （`D300_SER50_BAUD=1`；`D300_SER50_BAUD_HZ` 推模型 bit 周期、`D300_SER50_STALL_BITS` 看门狗）：
  记录 busy/empty 边沿、`tx_bits_sent`/`rx_samples` 计数、虚拟时钟帧时间戳与停滞锁存，读回
  `+05` bit2=busy、bit4=stall；探针 `probe_ser50_baud_timing.py` **8/8 PASS**（武装、计数不越界、
  边沿顺序、时间戳单调、应答奇偶对照、位周期反比、停滞只落 busy 通道）。**仍开放**：未做脱离
  客户机 CLK 的自主逐位波形引擎；未建模停止位；位周期是模型旋钮、帧时长由客户机节拍决定
  （实测两档波特率帧时长比 ≈1.0），不代表硅级波形/电气特性；稀疏边沿下看门狗可误报；
  A-CPU UART BGR 分频仅记日志、未参与移位/完成时序；`mode 11` 边界见 `BUILD.md` 历史记录。见
  [`ser50_baud_timing.md`](../../results/analysis/ser50_baud_timing.md)。
- **SER50 固件引用核对**：`B3000111.bin` 全镜像共 **93 处** `ldi:32` 引用 `0x50000000..0x50000020`/`0x50000100..0x50000110`
  （启动初始化 `0x040000..0x0402D4` 访问 `+0x00/+0x01/+0x04/+0x06/+0x08/+0x0A` 及 `+0x104..+0x10A`），
  无标准异步 UART 波特率分频寄存器证据，因此维持 `D300_SER50_BAUD_HZ` 为显式模型旋钮而非猜测硅级寄存器。
- **显示/DMA 完成延迟**：`D300_DISP_DONE_DELAY_US`/`D300_DISP_DMA_DELAY_US` 是虚拟时钟定时器近似，
  忙中重装、写 0 取消、reset 取消已验证；不等于真实硬件总线时序。
- **CTR5C 节拍**：1ms 轮询 + 200us 字节间隔是模型节拍，不是波特率级时序。
- **EXPEED**：`0x70000000` 段与位串行/端口影子有模型和 `expeed_7000.md` 取证；真实 EXPEED
  芯片内部状态机/像素管线未做硅级建模，B↔EXPEED 硬件对话仍是替身/近似。
- **Flash 型号**：固件只核对高 16 位厂商 ID `0x00BF`，真实硅型号未确认；Spansion profile 为
  可配置器件假设（默认关）。

#### 5. `[OPEN]` Flash/升级链路剩余的验证边界（P2）

- 已覆盖：整颗 8MB flash 模型、无替身整体 `0x17AC50` 升级、SST/Spansion profile、故障/掉电/负路径
  （全流程 12/12、Spansion 15/15、Spansion ac50 28/28、SST/Spansion faults 均 5/5、negative 80/80、Flash 98/98；已全部恢复为硬断言）。
- **Round 2 补充**（详见 [`flash_upgrade_round2.md`](../../results/analysis/flash_upgrade_round2.md)）：
  - **失败/回滚**：静态反汇编 B 固件升级库（擦除 `0x2816C8`、编程 `0x2817A6`、调用方
    `0x281546/0x28158E`）+ 故障注入探针确认：失败后有限重试、经 `r4` 非零返回中止扇区循环；
    `svc -8/-7` 为 `sys_loc_cpu`/`sys_unl_cpu`（临界区锁/解锁，非错误码上报）；模型侧断言上 1MB
    记录区全 0xFF、无旧固件整份回拷（`probe_fw_failure_rollback.py` **6/6 PASS**）。
  - **长忙虚拟时序**：0.5s 扇区擦除 / 60us 字编程在 `QEMU_CLOCK_VIRTUAL` 上按虚拟时钟到期并落盘，
    `busy done` 记 `virt_us` 与配置窗口一致、墙钟不线性放大（`probe_flash_longbusy.py` **13/13
    PASS**）；64s 整片擦除在现有 1.6s tick 预算内不可能到期，仅作负证据。
  - **CIS tuple 0x22**：固件解析 `0x1A1CC0 → 0x1A1DD4`，判定 `data0==2 && (data1&4)!=0`；
    `D300_CF_CIS22` 默认 OFF，仅模型可配置替身；d442 正/负对照 28/28 PASS。
- 仍未验证（保留 OPEN）：① 真机 CF 卡是否含 `0x22` tuple 未做硬件读取；② 真机失败后错误记录区/
  坏块表/UI 上报与固件回滚逻辑未建模（“不写记录区、不回拷”目前仅模型侧断言）；③ 64s 级整片擦除
  端到端未跑；④ **Spansion `TIMING=1` 故障回归已定位并修复，`gate_all.sh` 已恢复为硬断言**：
  现场 GDB 中断证实 **`0x9F58C27C`** 并非卡死/忙轮询死锁，而是 Spansion 字编程解锁序列首条指令
  `caa1`（`ldi:8 #0xaa, r1`，随后写 `0x00AA->0x40AAA`、`0x0055->0x40554`、`0x00A0->0x40AAA`）；
  根因是 `probe_fw_update_faults.py` 默认 **`timeout_s=25.0`** 墙钟偏短，Spansion 7MB 编程在尾声
  （剩 `~627K..730K`）被提前截断，故表现成“有时 5/5、有时停在 `0x9F58C27C`”。
  叠加 `d300_flash.c` 中 `FLASH_BUSY_PROG` 的 JEDEC DQ7# 取反修复（`~tv & 0x80`）与覆写前恢复保护，
  将 `timeout_s` 调至 `60.0` 后连续 2 轮实测均为 **`5/5 PASS`（`RC=0`，`pc=0x9f58bf88`，
  `max_polls=411/222`，`warns=0`，`diff=2`/`0`）**；SST 默认 `5/5 PASS`，`probe_flash_model.py`
  `98/98 PASS`，`probe_flash_longbusy.py` `13/13 PASS`。见 [`spansion_fw_update_faults.md`](../../results/analysis/spansion_fw_update_faults.md)、
  [`d442_event22_chain.md`](../../results/analysis/d442_event22_chain.md)。

#### 6. `[OPEN]` RealOS 自然启动仍未覆盖全部任务/路径（P2）

- 推荐自然启动组合为 18/29 任务运行（17 等待态 + 空闲 Task 29）。Round 2 新增
  `probe_natural_boot_tasks.py`（**9 PASS / 0 FAIL / 1 INFO**）逐项取证（详见
  [`natural_boot_tasks_round2.md`](../../results/analysis/natural_boot_tasks_round2.md)）：
  - `alive=18`：任务 1,2,3,4,5,6,7,9,10,11,16,17,20,21,26,27,28,29；`dormant=11`（入口命中 0）：
    **8,12,13,14,15,18,19,22,23,24,25**。
  - 等待态阻塞对象：flag6 族 T4/T6/T9/T10/T11/T27/T28；flag3 T5/T17/T26；flag5 T3、flag8 T1、
    flag12 T7、flag17 T16、flag14 T20；信号量 T2=sem21、T21=sem24。
  - **两条模型缺口（代码级证据）**：① flag6 显示/采集族无生产者：全 ROM 实扫 `sys_set_flg(6, ...)`
    （`c064 ... cd0c 978c 1f40`）共 **68 处**（此前“7 个”仅覆盖 ISR 等子集），含任务 2 内 `0x1201C6/0x12031A/0x120394`、
    `0x1220A6..0x124DB8` 共 39 处及高位掩码 `0x042D3E/0x15B4D6/0x1A5450`；自然启动均未命中，置位 flag6 的
    ISR `0x1E/0x1F/0x27` 四次运行全部 0 受理（模型只受理 `0x18/0x1B/0x29/0x33/0x3F`）；② 显示队列生产端缺失：
    T24 活动队列唯一入队站点 `0x198B88` 0 命中（全镜像无直接 `u32` 函数指针引用），vec `0x2B`/`0x37`/`0x38` 全 0 受理。
    **6 个未受理 ISR 向量入口首段外设归属（静态核对 `TBR=0x0EFC00`）**：
    - `vec 0x1E`=`0x12D710`（清 `0x38`=0xFE、控 `0x3A` bits[1:0]）：精确对应 **`0x50000104` bit4（`0x10`）双边沿状态机**，
      以 `0x9F58C61C` bit3（`0x08`）记录电平；上升沿置位后调 `sys_set_flg(5, 0x04)`，若 `0x9F58C61C & 0x20` 且
      `0x9F58C747 != 0` 则置 **`sys_set_flg(6, 0x4000)`**，若 `0x9F58C61C & 0x80` 则调 `0x12929C`；下降沿清 bit3
      并按 `0x9F58C61C & 0x20` / `0x9F58C747` 置 `flag5 |= 0x04` 或 `0x0400`（后者为 0 时还清 `0x7000000C` bit3）。
    - `vec 0x1F`=`0x12D7E6`（清 `0x38`=0xFD、控 `0x3A` bits[3:2]）：精确对应 **`0x50000104` bit5（`0x20`）双边沿状态机**，
      以 `0x9F58C61C` bit2（`0x04`）记录电平；上升沿累加 `0x9F58C610`、调 `0x040492` 写入 `0x9F58C614`、
      置 `sys_set_flg(5, 0x02)`（`0x9F58C61C & 0x20 && 0x9F58C747==0` 时改置 `flag5 |= 0x0200` 并置 `0x9F58C747=1`），
      当 `0x9F58C61C & 0x80` 且 `0x9F58C610 == 1` 时置 **`sys_set_flg(6, 0x4000)`**；下降沿清 bit2，若
      `0x50000107` bit7（`0x80`）为 0 且 `0x9F58C747==0` 且 `(0x9F58C61C & 0x80)==0` 则调 `0x127288`，否则置 `flag5 |= 0x02`。
    - `vec 0x27`=`0x042C9E`（§1.3 aux 完成中断源映射）：W1C 检查 4 处完成位——`0x40021FFE` bit15(`0x8000`)→
      `sys_set_flg(4, 0x00080000)`、`0x400F000A`（aux1）bit15→`flag4 |= 0x00100000`、`0x401F000A`（aux2）bit15→
      `flag4 |= 0x00200000`、`0x400B0006`（aux3）bit7(`0x80`)→**`sys_set_flg(6, 0x00020000)`**。
    - `vec 0x2B`=`0x042E1C`（`0x6B000030` 事件分发）：先置 `0x045B |= 0x1F`，读 `u32[0x6B000030]`；
      若 bit0 为 1 则调 `0x0017171E`，随后将 `0x045B` 低 5 位写回 `0x18`（`(v & 0xE0) | 0x18`）后 `reti`。
    - `vec 0x37`=`0x172E9E`（`0x9F59EF50` 传输/DMA 完成状态机，投递 **`flag13`**）：调 `0x04049E`，
      判 `u32[0x9F59EF50+0x20]`：`==2` 读 `+0x48/+0x44` 并以 `r4=0x65000184`、`r7=2` 调后段；
      `==3` 累加 `+0x24 += +0x44`，若 `+0x28 > 0` 续传，否则置 `sys_set_flg(13, 0x80000000)`；
      其余置 `sys_set_flg(13, 0x20000000)`。
    - `vec 0x38`=`0x172F2A`（`0x9F59EF50` 伴随中断，清 `0x0D42` bit14，投递 **`flag13`**）：先清
      `0x0D42 &= ~0x4000` 并调 `0x04049E`；当 `u32[+0x20]==3` 时判 `(+0x54 >> 1) & 1`：
      为 `1` 则累加 `+0x24 += +0x44`（`+0x28 <= 0` 时清 `+0x54` bits[2:1] 并置 `sys_set_flg(13, 0x80000000)`）；
      为 `2` 以 `r7=0` 调后段；否则置 `sys_set_flg(13, 0x20000000)`。
    - 旁证：SER50 通道 0 就绪位 `u8[0x50000100]` bits[3:2] 未被模型驱动。
    - **`0x9F58C61C` 位定义与自然启动四组对照（2026-12-23）**：全镜像 `B3000111.bin` 共 24 处直接引用——
      `0x12D3E8` 随 `0x50000107` bit5 翻转 bit0（`0x01`，下降沿且 `& 0x80` 时置 `flag5 |= 0x10`）；
      `0x12D692` 随 `0x50000107` bit7 翻转 bit1（`0x02`，上升沿置 `flag5 |= 0x08`，下降沿且 `& 0x80 == 0` 调 `0x127288`）；
      `vec 0x1F` / `vec 0x1E` 分别随 `0x50000104` bit5 / bit4 翻转 bit2 / bit3；
      `0x12D462` 直接清零 `0x9F58C61C = 0`（并写 `0x5C003018=0x352C7`、`0x5C003010=0x0B`、`0x9F58C618=1`、`0x9F58C610=0`）；
      `0x12CE90` 仅测 bit7（为 1 时置 `0x9F58D097 |= 0x03` 并尾调 `0x12E6F8(0x33)`）；
      `0x12A664`/`0x12B3A2`/`0x12C288` 仅测 bit5/bit7，其间 `0x1250B0`/`0x124FB8`→`0x12507A` 实为 `0x50000106` 上 8 位位串行发送（bit6=`DATA`、bit5=`CLK`）；
      邻近 `0x12D940` 写 `0x9F58C618=2`、`0x5C003018=0x3E093`、`0x5C003010=0x0B`、`0x50000106 |= 0x21`。
      **未见任何直接立即数写入点置位 bit5（`0x20`）/bit7（`0x80`）**（待查基址+偏移或 DMA/表拷贝写入）。
      推荐自然启动 10M 步下四组对照 `D300_SER50_STS104=0x00/0x10/0x20/0x30`：`0x9F58C61C`、`0x9F58C747`、
      `0x9F58C610`、`0x9F58C614` 均恒为 `0`（`unimp` 中 `0x104` 各 1 行），证明单靠静态拉高 `0x50000104` bit4/5
      或强发 `vec 0x1E/0x1F` 无法满足 `flag6 |= 0x4000` 上游门控，故未改动 `d300_ser50.c`。
    - **全量门禁实测（2026-12-23，基于 `c76a1c4` + 本补丁，`BIOS=data/B3000112.bin`）**：
      `gate_all.sh` 全部 **71 维唯一验收项实测 70 通过、1 SKIP（`多上下文真实屏幕`，缺 `ctx_*.raw`）、0 失败、0 KNOWN-FLAKY**
      （前 39 维中 `B-CPU IPC帧口/逐字节RX` 初次缺 `PATH`，补入后重跑 `PASS=17 FAIL=0`）。
- **2026-12-22 静态补充（dormant 直接 `sys_sta_tsk` 站点）**：全镜像字面量扫描
  `ce9c 978c 1f40` 命中 **`T22`=`0x242B8E`**、**`T23`=`0x1F4E2E`/`0x1F5464`**（前序读取
  `0x9F595AB3` 或置 `sys_set_flg(0x11, 0x08)`）、**`T25`=`0x19600A`**（前序置
  `sys_set_flg(0x0B, 0xF0000000)`）；其余 `T8/T12..T15/T18/T19/T24` 未在短窗口命中字面量 `r4`，
  可能经表驱动/变量传参启动。
- **2026-12-23 Round 3 flag6 门控补证**（详见 [`r3_b_flag6.md`](../../results/analysis/r3_b_flag6.md)，
  `probe_r3_b_flag6.py` **3 PASS + 15 INFO**，自然启动 800 tick）：
  - 等待侧 7 个任务全部阻塞在 flag6（T4 `0x4000`、T6 `0x2000`、T9 `0x20`、T10 `0x40`、T11 `0x80`、T27 `0x100`、
    T28 `0x200`，状态字均 `0x100004`）；生产侧 `vec 0x1E/0x1F/0x27` 自然启动受理均为 0。
  - `0x9F58C61C` bit5(`0x20`)/bit7(`0x80`) 在 ROM 内**无写点**：24 处直接引用全在代码段；唯一直接写是 `0x127174`
    整字节清 0；状态机只翻转 bit0–3；基址+偏移扫描 `0x9F58C600..0x9F58C760` 的写入只落在 `C630/C631/C632/C633/C746/C747`；
    位串行 `0x12507A/0x1250B0` 只操作 `0x50000106` CLK/DATA。⇒ 这两位由模型尚未建模的外部应答通道置位（INFO）。
  - **模型缺口**：ROM 向量槽 `0xEFF84→0x12D710`（vec 0x1E）、`0xEFF80→0x12D7E6`（vec 0x1F）已就位，
    不是向量表未注册；`d300_ser50.c` 的 `fr_request_irq` 只走 `irq_vec`（默认 `0x2C`），`0x50000104` bit4/5 仅由
    `D300_SER50_STS104` 静态镜像提供，**无边沿检测、无 0x1E/0x1F 请求出口**；全 `hw/fr` 树无 0x1E/0x1F 的
    `fr_request_irq` 调用。vec 0x27 四个 DMA 完成位（`0x40020000` bit15、`0x400B0000`+0x06 bit0x80、
    `0x401F0000`+0x0A bit15、`0x400B0006` bit0x80）均未置位。
  - `0x15B4D6`(0x8000)/`0x1A5454`(0x10000) 高位掩码站点门控字节与 `0x40180000` 块模型仍未钉到寄存器级。
- **2026-12-23 Round 3 dormant 启动站点清单**（详见 [`r3_dormant_sites.md`](../../results/analysis/r3_dormant_sites.md)，
  `probe_r3_dormant_sites.py` **4 PASS + 49 INFO**）：11 个 dormant 任务入口命中仍全 0、TCB+8 均 `0x10`；
  字面量 `sta_tsk` 站点已定位 T8=`0x170866`、T18=`0x17306A`、T19=`0x1963AE`、T22=`0x242B92`、
  T23=`0x1F4E32/0x1F51FA/0x1F5468`、T24=`0x1985B2`、T25=`0x19600E`（旧记 `0x242B8E/0x1F4E2E/0x1F5464/0x19600A`
  是其前一条 `ldi r12` PC，复核一致）；T12–T15 由同一表驱动启动器 **`0x130B2C`** 批量拉起
  （ROM 表 `0x1BD070=[12,13]`、`0x1BD068=[14,15]`，r4 来自表项而非字面量）；T24 唯一入队站点 `0x198B88`
  位于函数 `0x19894E`，链 `0x198670 → 0x1987F6 → 0x198892 → 0x19894E → 0x198B88`，实测 `0x198670` 进 4 次
  但 `0x1987F6` 未放行，活动队列头 `0x9F5A0CE0` 自指（空）、空闲池非空，卡在首层门控（`0x9F5A0D51=0`、
  `0x9F5A106A=0`、`0x9F5A0CBC=0`）；触发事件未钉到寄存器级。
- **2026-12-23 Round 4：A 侧 Task 1 真正阻塞点（纠正 Round 3 口径）**（详见
  [`r4_a_task1_chain.md`](../../results/analysis/r4_a_task1_chain.md)，`probe_r4_a_task1_chain.py` **17 PASS + 90 INFO**）：
  - 宽窗口 trace（±120 步）显示 Task 1 并非“11 条指令即返回”：`0xFE8D0 reti` → `0x08133A` → `0x081302` →
    初始化函数 `0x081400`，任务体运行约 2 千步后在 **`sys_wai_flg(flag 3, 掩码 0x2000, mode 2)`**（svc 0xD2，
    调用点 `0x08148C`）阻塞，内核保存上下文回 idle。
  - TCB 状态字 `0x100004` 的内核写者 PC = **`0xFEFE0`**（`st #8,r8`，r8 于 `0xFEE32` 装入），属阻塞入队/保存路径
    `0xFEE24..0xFEFE4`；同路径：`0xFEE2C` 等待掩码、`0xFEE2E` 等待引用、`0xFEFE2/FEFE4` 保存区指针。
    TCB `0x0459FC` 字段对齐：`+0x00/+0x04` 保存区指针（`0x459A0`→`0x45C58`）、`+0x08` 状态字 0x00100004、
    `+0x0C` 优先级、`+0x10` 等待掩码、`+0x14` 等待引用 0x2000、`+0x18` 栈顶 `0x462B8`、`+0x1C` 哨兵。
  - 3.0s/4M 步长观测 Task 1 仍只进入 1 次，下游 `0x082334`/`0x082380`/`0x0823B4`/`0x0ACC32` 全 0；阻塞根因：
    模型内没有外设/中断把 flag 3 的 `0x2000` 置位（dispatcher 事件标志 `0x3F402/404/407/40E` 实测全 0）。
    Task 1 未走到回调注册 `0x0AD144`，Task 8 的 `sta_tsk(8,0)` 自然无从发起。未闭环：flag3 的 RAM 控制块与置位 ISR 未拆出。
- **2026-12-23 Round 4：SER50 `0x50000104` bit4/bit5 边沿中断模型（默认关）**（详见
  [`r4_ser50_edge.md`](../../results/analysis/r4_ser50_edge.md)，`probe_r4_ser50_edge.py` **15 PASS + 22 INFO**）：
  - `d300_ser50.c/.h` 新增默认关闭的 `D300_SER50_STS104_IRQ=1`（配 `D300_SER50_STS104_EDGE_BIT=0x10/0x20`、
    `D300_SER50_STS104_EDGE_MS=<ms>` 一次性虚拟时钟 STUB、`D300_SER50_STS104_LVL=0x08`）：bit4/bit5 发生 0→1 时
    `fr_request_irq(vec 0x1E/0x1F)`、1→0 时 `fr_cancel_irq`，读回 bit4/5 取模型电平；reset 清电平/挂起/计数并撤销
    两向量；默认关时基线逐位不变（A/B 负对照实证）。
  - 实测：C（bit4）vec 0x1E 受理 1 次、ISR `0x12D710` 命中；D（bit5）vec 0x1F 受理 1 次、ISR `0x12D7E6` 命中、
    `0x9F58C61C=0x04`（bit2 观察到置位）；E 复位后 PC=`0x40000`、`0x104 & 0x30==0`、`0x1E/0x1F` 增量 0。
  - **R5 校准（2026-12-23，详见 [`r5_ser50_bit3.md`](../../results/analysis/r5_ser50_bit3.md)，`probe_r5_ser50_bit3.py` 9 PASS + 15 INFO）**：
    ① **R4 正文「`0x1E` 路径 C61C bit3 未置位」为笔误，已撤回**——R4 归档 `artifacts/r4_ser50_edge/results.json`
    记录 `C gate C61C=0x08`、`D gate C61C=0x04`；R5 在 Windows WSL 既有 `build-fr` 复跑 `probe_r4_ser50_edge.py` 15 PASS，
    C=`0x08`、D=`0x04`。② 新探针 `probe_r5_ser50_bit3.py`（默认 `EDGE_MS=151` 避开 tick 网格）**9 PASS 0 FAIL**：
    C vec 0x1E 受理 1、ISR `0x12D710`、`STS104=0x5F`、`C61C=0x08`；D vec 0x1F 受理 1、ISR `0x12D7E6`、`STS104=0x6F`、`C61C=0x04`；
    A 负对照不受理。③ 发现测量竞态：`EDGE_MS=150` 恰与 `D300_TIMER_MS=2` 的 tick 整点重合时，同级 tick 可在 ISR 体锁存前抢占，
    造成偶发假阴性（C 或 D 的 C61C 采样为 0）；探针/回归勿把 EDGE_MS 设在 tick 整点。④ `0x38/0x3A` 是 ISR 内绝对地址
    中断口，不是 `0x50000104` 通道内偏移。**模型未改**（`d300_ser50.c/.h` 保持 bb326f7）。保留边界：STUB 定时刺激、非自然事件；
    C61C bit5/7、`0x9F58C747`、`0x9F58C610` 未由器件侧写出；**不声称 `set_flg(5,0x04)` 之后 flag6 已置位或任务已唤醒**。
  - 既有回归复核：`probe_ser50_baud_timing.py` 8/8、`probe_ctr5c_ipc.py` 17/17、`probe_r3_b_flag6.py` 3 PASS + 15 INFO。
- 未闭环：各 dormant 任务的具体外设寄存器/就绪位未钉到寄存器级（事件源归类 INFO）；T12–T15
  间接启动路径是否还有其它入口未排除；本轮未做注入式伪唤醒。历史上 V90–V104 的 frbox 任务图谱/
  表驱动启动结论已归档，当前 QEMU 侧仍需逐个用真实外设事件打通；不能用“门控字节可见/探针可达”
  代替自然事件链已验证。参见 [`README.md`](../../README.md) 与
  [`qemu-fr/docs/code-review-handover.md`](../../qemu-fr/docs/code-review-handover.md)。

#### 7. `[BOUNDARY]` 测试夹具、替身与观测口径（不冒充规格证明）

- **共模契约**：Oracle↔QEMU 的 35/35 逐位一致包含历史上两侧一起修到同一手册口径的设备细节
  （如 `PrioEncoder`、`dev_serial` SSR），只能说明一致，不等于独立规格证据；独立证据以手册定向
  测试与带反向对照的器件 gate 为准。
- **替身/夹具**：`D300_FW_PEER`/`D300_FW_DEV`/`D300_DEV5C`、`D300_CF_CIS22`、`D300_DUAL60_STATUS`、
  `D300_EVT`、`D300_CTR5C_SOCK`、`D300_DISP_DONE_IRQ`、`D300_DISP_DONE_DELAY_US`、
  `D300_SER50_BAUD*` 等均为可配置夹具/模型入口；`evtat-set`、`D300_TIMER_TICK`、
  `D300_TICK_INJECT` 等是测试桩。完整环境变量/桩入口清点见
  [`boundary_audit_round2.md`](../../results/analysis/boundary_audit_round2.md) 与
  `results/analysis/artifacts/boundary_audit_round2.json`；未文档化项以 `tools/audit_boundaries.py`
  为准（2026-12-22 实测 `source_sites=1870`、`env_total=420`、`device_vars=106`、
  `documented=368`、**`undocumented_device=0`**、`undocumented_tooling=52`、`doc_only=22`），
  此前 8 个未进 README 的设备夹具已清零；这些夹具在结论中仍一律带条件限定，不计入独立规格证据。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由增强后的
  `audit_assertions.py` 拦截（当前扫 **96 个 `.py` 探针文件 PASS**，62 条 WARN 已于 2026-12-23 完成逐条分类：2 条 `[V4]` 为 `probe_fw_failure_rollback.py:99/115` 长度失败分支的显式 `False` 断言误报，39 条 `[W1]` 为 `close/kill/unlink` 清理，18 条 `[W1]` 为 GDB `interrupt()`/detach、轮询/日志采集或冗余 `import`（其余检查仍靠 `None` 判失败），原 3 处可选加固（`d300_view.py:605/614` 改为返回 `400`/`502`、`probe_vec25_delay_dma.py:758` 将 `g.cont()` 失败纳入断言 `cont_ok`）已修复，另删 `probe_fw_update_ac50.py:575` 冗余 `import argparse`，剩余 58 条均为无害清理/误报），
  `audit_assertions_selftest.py` 以 13 条坏样例 + 7 条合法样例做负/正对照；不得再以恒真记录充数。
- **屏幕证据**：180 个上下文/画廊像素用于回归与展示，不代表固件全部约 7MB 代码路径已覆盖；
  早期“覆盖率 0.144%”是 frbox 20M 步采样，已作废且不可作为当前度量。
- **模型自证**：`+0x00` 旧辅助 DMA 触发、CTR5C 整帧/逐字节人工注入帧、`d300_ab_bridge.py` 的
  `[CODEC/SKELETON]` 都属于模型/协议自检，不是自然固件往返证明。

#### 8. `[WONTFIX]` 范围外/结构性限制

- 只针对 Nikon D300（A/B 两段 FR 芯片）；其他机型/镜头/EXPEED 真机行为不保证。
- D700 官方 v1.01/v1.02 固件是**明文**大端 FR 固件（不是密文），已补充归档到 `D300-64GB-FAT32-analysis` 的 `firmware/` 目录并完成 64 GB FAT32 前后版本对比；旧台账“D700 固件解不出来/仍是密文”的结论已作废（仅 D300S 官方包是 XOR 容器）。
- 不提供版权固件分发许可保证；`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 不承诺周期精确/硅级时序；所有外设延迟、引脚电气特性、模拟成像链路均未完整建模。
- Round 2 边界核对：§一.8 四条均未发现代码/文档越界承诺；旧 D700 密文/覆盖率 0.144%/QEMU
  跑不了等过期声明只存在于历史归档或已校准说明中（详见
  [`boundary_audit_round2.md`](../../results/analysis/boundary_audit_round2.md)）。

---

### 二、关键历史结论索引（已修复/已校准，详情见归档）

| 主题 | 当前结论 | 当前证据 |
|---|---|---|
| 运行时迁移 | 早期 NikonEmulator 5 处上游补丁与 frbox 线均已退场；QEMU `qemu-fr` 是唯一运行时 | `README.md`、归档 §一/§六 |
| D700 固件 | 官方 v1.01/v1.02 为明文 FR（非密文）；已归档于 `D300-64GB-FAT32-analysis/firmware/`，用于 64 GB FAT32 before/after 静态对比 | [`D300-64GB-FAT32-analysis`](https://github.com/Pinksert/D300-64GB-FAT32-analysis/tree/main/firmware) |
| 指令语义 | 168/168 编码、A/B 黄金快照 35/35、检查点 13/13 | `README.md`、`gate_all.sh` |
| UI/帧缓冲 | 已映射 VRAM/FB0 并导出 180 个真实屏幕；旧“像素未接上”作废 | `ui_framebuffer.md`、`ui_gallery.html` |
| CF/Flash/升级 | 整颗 8MB 模型 + 真实 `0x17AC50`/记录区/主升级闭环；Spansion profile 可用（默认关） | `fw_update_ac50_context.md`、`spansion_*.md`、`cf-fw-update-chain.md` |
| 显示/DMA 自然入口 | vec 0x25/0x27、屏 261 回调、延迟/忙中重装/reset 已回归 | `ac50_vec25_natural_entry.md`、`vec25_delay_aux_screen261.md` |
| 按键矩阵 | 7 根输入线 + mode2 + ROM 键码表 84/84；R3 收敛到 T19/T22 dormant 闸门，自然导航仍阻塞（见 §1.2） | `key_matrix_full.md`、`key_physical_nav*.md` |
| B-CPU IPC/EVT | CTR5C socket 帧口、逐字节 RX/TX 端到端、EVT `0x60/0x61` 锁存已实现并 17/17 PASS；真实链路未通（见 §1.1） | `ctr5c_ipc_byte_mode.md`、`d300_ab_ipc_static_audit.md`、`d300_ab_ipc_round2.md` |
| 辅助 DMA | 三块窗口/状态位/W1C/vec27 语义与 aux3/aux1/2 写序列已建模；自然流程 0 命中（见 §1.3） | `aux_dma_writers.md`、`aux_dma_semantics.md`、`aux_dma_round2.md` |
| 串口位时序 | SER50 默认关的模型级位时序层（边沿/计数/虚拟时间戳/停滞锁存），8/8 PASS；非自主逐位波形（见 §1.4） | `ser50_baud_timing.md` |
| Flash 失败/长忙 | 失败路径无记录落盘/无回拷 6/6、长忙虚拟时钟 13/13、CIS22 边界复核（见 §1.5） | `flash_upgrade_round2.md` |
| 29 任务状态 | 11 个 dormant 任务逐项溯源（8/12/13/14/15/18/19/22/23/24/25），flag6/显示队列两条模型缺口 | `natural_boot_tasks_round2.md` |
| 断言审计 | 恒真断言检测增强（自比较/assertTrue(True)/宽捕获 WARN）+ 负对照自测 13 坏/7 好 + 边界清点工具 | `test_tautology_audit.md`、`boundary_audit_round2.md` |
| frbox 历史 | V1–V104（KI#1–#422）任务/flag/工具链结论保留在归档；当前实现以 QEMU 口径为准 | `docs/archive/known-issues-history.md` |

---

### 三、高频方法论陷阱（保留自历史台账，避免重踩）

1. **CPU 地址 ≠ 文件偏移**：B 段基址 `0x40000`、A 段基址 `0x80000`；读固件文件先减基址。
2. **FR 位操作立即数是掩码，不是位号**：`BANDL #0xD` 只清 bit1、`BTSTL #0x4` 测 bit2；
   看到 `#N` 先按掩码算，别当位号。
3. **μITRON 参数顺序两套**：`wai_flg`/`twai_flg` 的 flag 号在 **R5**（R6=等待模式、R7=等模式、
   R4=输出指针）；`set_flg`/`clr_flg` 的 flag 号在 **R4**（R5=位模式）。混用会读出假 flag 号。
4. **“没执行” ≠ “不存在”**：否定结论前必须全固件静态扫描；运行时没命中可能只是 ISR/任务没跑。
5. **覆盖率上界不能写死**：按文件实际长度计算；常数 `0xC0000` 曾把 `0x12xxxx` 大片代码排除。
6. **中断向量表倒序**：`TBR + (255 - n) * 4`（TBR=0xEFC00）；正序查会得到无关 ISR。
7. **文字区被读 ≠ 界面变化**：校验必须看事件环/帧缓冲/ISR 命中，不要用“读到了帮助文本”当渲染证据。
8. **CPU 探针插在指令之后**：改“下一条要读的寄存器”要往前挪一条；PC 计数遇到延迟槽会
   出现“11 次 vs 0 次”类假差异。
9. **设备窗口重叠是静默的**：后注册窗口会覆盖邻居；改地址窗口前先查现有 MemoryRegion。
10. **“射箭画靶子”**：`check(..., True)`、`or True`、模型自定入口自证都不算自然行为验证；
    报告里必须明确区分 SPEC/PARITY/BASELINE/STUB 和观测 INFO。
11. **硬件/工具代码同源**：Oracle 与 QEMU 共模契约不能当独立规格；核心结论要给独立静态/手册证据。

---

### 四、数据与产物现状

`data/` 目录：

| 文件 | 大小 | 说明 |
|---|---:|---|
| `B3000112.bin` | 7,340,032 B | D300 1.12B 修改版固件（64GB FAT32 修复 v3），QEMU 探针与闸门主要镜像 |
| `B3000111.bin` | 7,340,032 B | 官方 D300 B 段 1.11B 固件，兼容性分析与差分审计 |
| `A3000111.bin` | 524,290 B | 官方 D300 A 段固件，A-CPU 与 A↔B IPC 静态审计 |
| `d300_b.asm` | 37,393 B | `data/B3000111.bin` 局部反汇编资料 |
| `realos-systemcalls.properties` | 6,102 B | RealOS 系统调用编号表 |
| `README.md` | 1,305 B | 数据来源与校验说明 |

`results/` 受版本控制的产物（Round 4 时为 536 个，R5 新增 5 探针 + 5 报告 + `r5_*` artifacts，最新清单以 `results/analysis/README.md` 为准）：PNG 245、TXT 150、MD 95、JSON 22、LOG 19、SH 2、
BIN 2、HTML 1；其中 `results/analysis/`
含 **111 篇专题报告** + `ui_gallery.html`（180 条屏幕索引）+ `screens/`（243 张 PNG）+
`artifacts/`（JSON/日志、`r3_a_dispatch/`、`r4_a_task1_chain/`、`r4_a_task8/`、`r4_t19_chain/`、`r4_ser50_edge/`、`r5_a_flag3/`、`r5_a_vec13/`、`r5_aux_dma/`、`r5_ser50_bit3/`、`r5_t7_flag12/` 等子目录）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。
当前清单与生成方式见
[`results/analysis/README.md`](../../results/analysis/README.md) 和 [`results/README.md`](../../results/README.md)。

---

### 五、历史归档与引用

- 完整旧版：[`docs/archive/known-issues-history.md`](known-issues-history.md)
  （原 `KNOWN_ISSUES.md` 2026-12-22 整理前全文，KI#1–#422，含 `03-frbox.md` 引用与历史重复条目）。
- 旧文档里的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指向该归档；当前活跃问题以本文件为准。
- 相关入口：[`README.md`](../../README.md) · [`qemu-fr/docs/`](../../qemu-fr/docs/README.md) ·
  [`results/analysis/README.md`](../../results/analysis/README.md) · [`docs/README.md`](../README.md)。