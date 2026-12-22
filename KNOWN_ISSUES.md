# Known Issues

> 2026-12-22 整理：本文件只维护**当前**仍开放的已知问题、验证边界与高频方法论陷阱。
> 原 `KNOWN_ISSUES.md` 的完整历史台账（KI#1–#422，约 6,700 行，含 NikonEmulator 与
> frbox 0.97 时代逐轮记录）已归档到
> [`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)；
> 旧文档中所有“`KNOWN_ISSUES.md` 第 N 条 / KI#N”引用均指该归档文件，编号保持原样未改。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

## 当前基线（2026-12-22）

| 项 | 现状 | 依据 |
|---|---|---|
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](README.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **70 维中 70 通过，0 SKIP，0 失败**（`SPEC=36 PARITY=8 BASELINE=5 STUB=21`）+ 1 维显式 `KNOWN-FLAKY`（Spansion 故障回归已知非确定，不计通过） | `~/d300work/gate_70.log`、[`results/analysis/ctr5c_ipc_byte_mode.md`](results/analysis/ctr5c_ipc_byte_mode.md) |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务处于 dormant/等待外部事件 | [`README.md`](README.md)、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、180 张屏幕画廊、Web 控制台 + live-cmd | [`results/analysis/README.md`](results/analysis/README.md)、[`ui_gallery.html`](results/analysis/ui_gallery.html) |
| 专题报告 | **84 篇**（`results/analysis/*.md`，不含该目录 README） | [`results/analysis/README.md`](results/analysis/README.md) |

> 历史结论中“QEMU 跑不了”“frbox 没有 gdbstub”“像素输出未接上”“覆盖率 0.144%”等只描述
> 早期阶段，不再代表当前树；逐条校准与原文见归档。

---

## 一、当前开放问题与验证边界（按优先级）

### 1. `[OPEN]` A↔B 真实 IPC 通信尚未打通（P1，当前最明确的缺口）

- **现状**：`qemu-fr/tools/d300_ab_bridge.py` 已能同时启动 `d300-a`/`d300-b`，正常模式为
  透明字节流代理（`proxy_selftest()` 验证合法/短/坏帧原样转发、发送端零回包），并单独验证
  `0x0ACFA0` 帧编解码（好帧 `04 00 FB -> FRAME_OK`、坏校验 `FRAME_BAD_CKSUM`），默认只到
  `[CODEC/SKELETON]`；`--byte-mode` 自动启用 A-CPU UART3 socket 且 A 侧周期中断默认不限拍
  （原 50 拍在 100ms 虚拟时间后停拍），但 1.2s 窗口内仍没有捕获到真实 A→B 固件转发字节或 B 端
  vec `0x1B` RX 命中，按诚实口径返回 **rc=2 `INCOMPLETE [NO_REAL_AB_TRAFFIC]`**，不算通过。
- **本轮 A-CPU 动态注入取证**（详见 [`d300_ab_ipc_static_audit.md`](results/analysis/d300_ab_ipc_static_audit.md) §7）：
  向 `d300-a` UART3 Unix socket 注入 16 组候选帧（含 `01 03 01 02 03 F5`）后，A 日志逐字节出现
  `FR-A-UART[0x00090]: rx` 与 `vec=0x24` 中断，`0x41952` 接收缓冲保存全部字节、`u16[0x4184A]`
  计数正确、`u8[0x41A63]=0xFF`；但 RX 状态 `u8[0x41A5B]` 保持 0、`u16[0x41844/0x41848/0x4184C]`
  保持 0、A TX 日志为 0、周期中断返回 PC 持续 `0x000FE510`，未观察到协议任务 `0x0ACC32` 进入解析。
  阻塞点因此收敛为**固件协议任务唤醒/解析握手尚未满足**，ISR/接收缓冲命中不能冒充 A↔B 贯通。
- **Round 2 新增取证**（详见 [`d300_ab_ipc_round2.md`](results/analysis/d300_ab_ipc_round2.md)）：
  - **A 协议任务 `0x0ACC32` 唤醒链**：入口在 ROM（任务表指针 `0xFE0E4`，数据/TCB 块 `0x4699C`），
    RX ISR `0x0AD28E` 帧完成/异常路径在 `0xAD396`、`0xAD3FC` 调 `sys_wup_tsk(8)` 唤醒任务 8，
    任务体内 `0xACC96` 调 `sys_chg_pri(8,1)`；长度/状态槽位 `0x41844/48/4C`、`0x41A5B` 的非零初值
    由协议任务/组帧函数（`0xACE50/ACF88/ACFEE/ACFF6/ACFFC`）设置，ISR 只在既有上下文上推进。
    运行时 TCB `0x4699C` 全零、`0x41A5B=0` → **任务 8 未被 RealOS 创建/启动**，注入帧只能走退化
    state-0 校验和路径、帧完成条件不满足，不触发 `wup_tsk(8)`；上游 `sys_sta_tsk(8,0)` 在 `0xACC00`，
    其调度者/阻塞条件未定位。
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
  [`results/analysis/d300_ab_ipc_static_audit.md`](results/analysis/d300_ab_ipc_static_audit.md)）：
  - A-CPU `A3000111.bin` UART3 RX 逐字节状态机 `0x0AD28E..0x0AD460`、校验失败 `0x41A56 |= 0x02`、
    字节完成/超时回调 `0x0AD408(2,0)`/`0x0AD58E(2,0,0x0AD74C)` + `int #0x40`（`svc=0xD9/0xEC`）、
    组帧与 `(0xFF - sum(body)) & 0xFF` 校验（`0x0ACE00..0x0AD030`）已静态定位；
  - **B 表 `0x1BC020`**：70 项（`cmd 0x00..0x45`），16B/项，于 `0x1BC480` 结束（紧接 vec `0x20`/`0x1B` 跳转表）；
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
- **下一步**：定位 `0xACC00`（`sys_sta_tsk(8,0)`）的上游调度者/阻塞条件，让任务 8 在自然启动/
  真实外设事件下被创建，再用真实双固件帧验证 70 项命令表与 11 项差异；保留 `--byte-mode`
  未完成时 rc=2 的诚实口径。

### 2. `[OPEN]` 物理按键到菜单导航仍阻塞（P1）

- 物理输入线 → 任务 17 主循环 `0x137B12` → `0x138A2C` 打包 `DEE1/DEA4` 逐键复算一致；
  按 OK（线 `0x02`）得 `DEA4=0x04000000`；但事件环状态机 `0x137ED4`/`0x1382BE`、入队
  `0x138C72`、出队 `0x138CA0`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽
  全 0、`C=0`、FB0 全零 md5 不变；按 OK 仍无界面变化（matrix 84/84、nav2 15/15 回归不变）。
- `sem14` 对象存在但无等待者（boot `0x408F4` 已建，空等待队列、count=0；内核 sem 入口 `0x41978`
  8 轮命中 0 次）；任务 7 `TCB+0x14=0xA2A05E1C` 是 flag12 等待掩码而非栈数据。
- **R3 收敛的即时闸门**（详见 [`key_physical_nav_r3.md`](results/analysis/key_physical_nav_r3.md)）：
  状态机 A 入口前两道 `ref_tsk` 闸 `0x13852A`(T19)/`0x13850C`(T22)；运行期 T19(TCB `0x68000454`)、
  T22(TCB `0x680004D8`) 的 `TCB+8` 均为 `0x00000010`（dormant/未启动，对照等待态 T7/T17 为
  `0x00100004`），闸门返回 0 挡住状态机 A。`d300_watch` 多地址 + PC 记录（`D300_WATCH=addr1,addr2`
  共享日志、回调行尾 `pc=`）实测：四个门控字节 `C61C/D4DC/5AAE/705A` 在启动与按键期间无非零写
  （仅 boot 清零 `0x40384` 与 C61C 清零站点 `0x127174` 各写一次 0）。
- **上游未定位**：T19 启动器在 tid2 `0x1200AC` 被状态字节 `0x9F58D09B` 掩码 `0x80` 闸挡
  （`D09B=0x00`，`beq` 跳过 `sta_tsk(0x13)`），其后 `wai_flg(3,0x400000,OR)` 等待链的置位者
  `0x12ECF8` 未观察到运行；T22 启动站点与 T19/T22 上游唤醒事件未定位。现有证据不足以点名具体
  外设寄存器/中断/状态位漏建；41 条外部设备 ISR 全程未受理（`isr_runtime.md`），已受理向量仅
  `0x18/0x2C/0x3F`。新探针 `probe_key_nav3.py` 5 PASS + 19 INFO。
- 仅 `keys` bit1（`0x02 -> DEE1 0x04 -> 事件 0x04000000`）有 OK/确认/动作证据；其余物理键名
  与 mode2 语义未定；见 [`key_physical_nav.md`](results/analysis/key_physical_nav.md)、
  [`key_physical_nav_r2.md`](results/analysis/key_physical_nav_r2.md)、
  [`key_matrix_full.md`](results/analysis/key_matrix_full.md)。

### 3. `[OPEN]` 辅助 DMA 通道只有设备级/模型级验证，运行期未自然驱动（P1）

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
- **自然触发尝试**（[`aux_dma_round2.md`](results/analysis/aux_dma_round2.md)）：boot+CF、
  配方 A（事件 `0x00400000` 切播放菜单）、配方 B（事件 `0x00080000` 动作块）三场景，辅助块
  Wa 日志只有启动期零写者留痕，无武装位/GO 命令写；描述符 RAM `0x9E6C4900..+0x22100` 非零字
  0 条。
- **未闭环**：aux3 与 aux1/2 的真实外设身份（成像/预览搬运、USB/MTP-PTP、HDMI 候选均无代码侧
  闭环）未定；描述符字段归属（源/目的/长度）未解码；命令字 `0x20/0x40/0x80` 位级含义未解码；
  描述符缓冲 `0x9E6C4900/0x91F56B00/0x97801B00/0x977E8900` 在模型 RAM 地图空洞内，即便链
  跑通也无法现抓；模型仍是“写命令即完成”的零延迟近似；见
  [`aux_dma_semantics.md`](results/analysis/aux_dma_semantics.md)。

### 4. `[OPEN]` 外设时序与硬件细节仍是近似模型（P2）

- **串口（SER50/UART）**：QEMU 已有 `d300_ser50.c` 寄存器/位边沿/事件与应答桩，A-CPU UART0/1/3
  有 7/7 回归（UART3 4 字节逐字节 vec `0x24` IRQ）。Round 2 补了一层**默认关**的模型级位时序
  （`D300_SER50_BAUD=1`；`D300_SER50_BAUD_HZ` 推模型 bit 周期、`D300_SER50_STALL_BITS` 看门狗）：
  记录 busy/empty 边沿、`tx_bits_sent`/`rx_samples` 计数、虚拟时钟帧时间戳与停滞锁存，读回
  `+05` bit2=busy、bit4=stall；探针 `probe_ser50_baud_timing.py` **8/8 PASS**（武装、计数不越界、
  边沿顺序、时间戳单调、应答奇偶对照、位周期反比、停滞只落 busy 通道）。**仍开放**：未做脱离
  客户机 CLK 的自主逐位波形引擎；未建模停止位；位周期是模型旋钮、帧时长由客户机节拍决定
  （实测两档波特率帧时长比 ≈1.0），不代表硅级波形/电气特性；稀疏边沿下看门狗可误报；
  A-CPU UART BGR 分频仅记日志、未参与移位/完成时序；`mode 11` 边界见 `BUILD.md` 历史记录。见
  [`ser50_baud_timing.md`](results/analysis/ser50_baud_timing.md)。
- **显示/DMA 完成延迟**：`D300_DISP_DONE_DELAY_US`/`D300_DISP_DMA_DELAY_US` 是虚拟时钟定时器近似，
  忙中重装、写 0 取消、reset 取消已验证；不等于真实硬件总线时序。
- **CTR5C 节拍**：1ms 轮询 + 200us 字节间隔是模型节拍，不是波特率级时序。
- **EXPEED**：`0x70000000` 段与位串行/端口影子有模型和 `expeed_7000.md` 取证；真实 EXPEED
  芯片内部状态机/像素管线未做硅级建模，B↔EXPEED 硬件对话仍是替身/近似。
- **Flash 型号**：固件只核对高 16 位厂商 ID `0x00BF`，真实硅型号未确认；Spansion profile 为
  可配置器件假设（默认关）。

### 5. `[OPEN]` Flash/升级链路剩余的验证边界（P2）

- 已覆盖：整颗 8MB flash 模型、无替身整体 `0x17AC50` 升级、SST/Spansion profile、故障/掉电/负路径
  （全流程 12/12、Spansion 15/15、Spansion ac50 28/28、faults 5/5*、negative 80/80、Flash 98/98；*Spansion faults 当前非确定，见下）。
- **Round 2 补充**（详见 [`flash_upgrade_round2.md`](results/analysis/flash_upgrade_round2.md)）：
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
  端到端未跑；④ **Spansion `TIMING=1` 忙窗口全流程故障回归终态非确定**（第二轮 2/5、3/5，第三轮
  复现 run1 5/5 / run2 case4 FAIL / run3 case1 FAIL，卡在 `0x9F58C27C` 忙轮询或 `0x2817D8/0x2817F2`
  字编程轮询；受控实验把 `PROG_US=60` 打开后例程虽到终端自旋但镜像 diff≈4.26M，指向模型忙窗
  与固件 DQ7# 轮询节拍竞态、本轮未确定性闭环）。`gate_all.sh` 已把该维度显式标为
  `KFLAKY`/`GATE_KNOWN_FLAKY` **不计入通过数/失败数**，不冒充绿；待核对忙窗内目标地址 DQ7# 呈现
  后再恢复硬断言。见 [`spansion_fw_update_faults.md`](results/analysis/spansion_fw_update_faults.md)、
  [`d442_event22_chain.md`](results/analysis/d442_event22_chain.md)。

### 6. `[OPEN]` RealOS 自然启动仍未覆盖全部任务/路径（P2）

- 推荐自然启动组合为 18/29 任务运行（17 等待态 + 空闲 Task 29）。Round 2 新增
  `probe_natural_boot_tasks.py`（**9 PASS / 0 FAIL / 1 INFO**）逐项取证（详见
  [`natural_boot_tasks_round2.md`](results/analysis/natural_boot_tasks_round2.md)）：
  - `alive=18`：任务 1,2,3,4,5,6,7,9,10,11,16,17,20,21,26,27,28,29；`dormant=11`（入口命中 0）：
    **8,12,13,14,15,18,19,22,23,24,25**。
  - 等待态阻塞对象：flag6 族 T4/T6/T9/T10/T11/T27/T28；flag3 T5/T17/T26；flag5 T3、flag8 T1、
    flag12 T7、flag17 T16、flag14 T20；信号量 T2=sem21、T21=sem24。
  - **两条模型缺口（代码级证据）**：① flag6 显示/采集族无生产者：全 ROM 7 个置位点自然启动全 0
    命中，置位 flag6 的 ISR `0x1E/0x1F/0x27` 四次运行全部 0 受理（模型只受理 `0x18/0x1B/0x29/
    0x33/0x3F`）；② 显示队列生产端缺失：T24 活动队列唯一入队站点 `0x198B88` 0 命中，vec
    `0x2B`/`0x37`/`0x38` 全 0 受理。旁证：SER50 通道 0 就绪位 `u8[0x50000100]` bits[3:2] 未被模型驱动。
- 未闭环：各 dormant 任务的具体外设寄存器/就绪位未钉到寄存器级（事件源归类 INFO）；T12–T15
  间接启动路径是否还有其它入口未排除；本轮未做注入式伪唤醒。历史上 V90–V104 的 frbox 任务图谱/
  表驱动启动结论已归档，当前 QEMU 侧仍需逐个用真实外设事件打通；不能用“门控字节可见/探针可达”
  代替自然事件链已验证。参见 [`README.md`](README.md) 与
  [`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/code-review-handover.md)。

### 7. `[BOUNDARY]` 测试夹具、替身与观测口径（不冒充规格证明）

- **共模契约**：Oracle↔QEMU 的 35/35 逐位一致包含历史上两侧一起修到同一手册口径的设备细节
  （如 `PrioEncoder`、`dev_serial` SSR），只能说明一致，不等于独立规格证据；独立证据以手册定向
  测试与带反向对照的器件 gate 为准。
- **替身/夹具**：`D300_FW_PEER`/`D300_FW_DEV`/`D300_DEV5C`、`D300_CF_CIS22`、`D300_DUAL60_STATUS`、
  `D300_EVT`、`D300_CTR5C_SOCK`、`D300_DISP_DONE_IRQ`、`D300_DISP_DONE_DELAY_US`、
  `D300_SER50_BAUD*` 等均为可配置夹具/模型入口；`evtat-set`、`D300_TIMER_TICK`、
  `D300_TICK_INJECT` 等是测试桩。完整环境变量/桩入口清点见
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md) 与
  `results/analysis/artifacts/boundary_audit_round2.json`；未文档化项以 `tools/audit_boundaries.py`
  为准（当前 8 个设备夹具未进 README 环境表：`D300_CLK_DEBUG`、`D300_CTR5C_IRQ_LVL`、
  `D300_DEV5C_CMD/STAT0/STAT/LEVEL`、`D300_EXPEED_B_REPLY`、`D300_EXPEED_TRACE_R`），这些夹具在
  结论中一律带条件限定，不计入独立规格证据。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由增强后的
  `audit_assertions.py` 拦截（当前扫 **96 个 `.py` 探针文件 PASS**，62 条宽捕获 WARN 待人工复核），
  `audit_assertions_selftest.py` 以 13 条坏样例 + 7 条合法样例做负/正对照；不得再以恒真记录充数。
- **屏幕证据**：180 个上下文/画廊像素用于回归与展示，不代表固件全部约 7MB 代码路径已覆盖；
  早期“覆盖率 0.144%”是 frbox 20M 步采样，已作废且不可作为当前度量。
- **模型自证**：`+0x00` 旧辅助 DMA 触发、CTR5C 整帧/逐字节人工注入帧、`d300_ab_bridge.py` 的
  `[CODEC/SKELETON]` 都属于模型/协议自检，不是自然固件往返证明。

### 8. `[WONTFIX]` 范围外/结构性限制

- 只针对 Nikon D300（A/B 两段 FR 芯片）；其他机型/镜头/EXPEED 真机行为不保证。
- D700 官方 v1.01/v1.02 固件是**明文**大端 FR 固件（不是密文），已补充归档到 `D300-64GB-FAT32-analysis` 的 `firmware/` 目录并完成 64 GB FAT32 前后版本对比；旧台账“D700 固件解不出来/仍是密文”的结论已作废（仅 D300S 官方包是 XOR 容器）。
- 不提供版权固件分发许可保证；`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 不承诺周期精确/硅级时序；所有外设延迟、引脚电气特性、模拟成像链路均未完整建模。
- Round 2 边界核对：§一.8 四条均未发现代码/文档越界承诺；旧 D700 密文/覆盖率 0.144%/QEMU
  跑不了等过期声明只存在于历史归档或已校准说明中（详见
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)）。

---

## 二、关键历史结论索引（已修复/已校准，详情见归档）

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

## 三、高频方法论陷阱（保留自历史台账，避免重踩）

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

## 四、数据与产物现状

`data/` 目录：

| 文件 | 大小 | 说明 |
|---|---:|---|
| `B3000112.bin` | 7,340,032 B | D300 1.12B 修改版固件（64GB FAT32 修复 v3），QEMU 探针与闸门主要镜像 |
| `B3000111.bin` | 7,340,032 B | 官方 D300 B 段 1.11B 固件，兼容性分析与差分审计 |
| `A3000111.bin` | 524,290 B | 官方 D300 A 段固件，A-CPU 与 A↔B IPC 静态审计 |
| `d300_b.asm` | 37,393 B | `data/B3000111.bin` 局部反汇编资料 |
| `realos-systemcalls.properties` | 6,102 B | RealOS 系统调用编号表 |
| `README.md` | 1,305 B | 数据来源与校验说明 |

`results/` 受版本控制的产物共 536 个：PNG 245、TXT 150、MD 95、JSON 22、LOG 19、SH 2、
BIN 2、HTML 1；其中 `results/analysis/`
含 **91 篇专题报告** + `ui_gallery.html`（180 条屏幕索引）+ `screens/`（243 张 PNG）+
`artifacts/`（21 个 JSON/日志）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。
当前清单与生成方式见
[`results/analysis/README.md`](results/analysis/README.md) 和 [`results/README.md`](results/README.md)。

---

## 五、历史归档与引用

- 完整旧版：[`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)
  （原 `KNOWN_ISSUES.md` 2026-12-22 整理前全文，KI#1–#422，含 `03-frbox.md` 引用与历史重复条目）。
- 旧文档里的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指向该归档；当前活跃问题以本文件为准。
- 相关入口：[`README.md`](README.md) · [`qemu-fr/docs/`](qemu-fr/docs/README.md) ·
  [`results/analysis/README.md`](results/analysis/README.md) · [`docs/README.md`](docs/README.md)。