# Known Issues

> 2026-12-24 整理：本文件只维护**当前**仍开放的已知问题、验证边界与高频方法论陷阱；逐轮取证细节已移入 [`docs/archive/known-issues-round-log.md`](docs/archive/known-issues-round-log.md)（2026-12-24 整理前全文快照，含 Round 1–17；Round 18 起见 `docs/progress-log.md`），更早的 KI#1–#422 台账见 [`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)。旧文档中的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指上述归档文件；当前活跃问题以本文件为准。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

## 当前基线（2026-12-25）

| 项 | 现状 | 依据 |
|---|---|---|
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](README.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维全绿：71 通过、0 SKIP、0 失败、0 `KNOWN-FLAKY`**（`GATE_TIERS: SPEC=37 PARITY=8 BASELINE=5 STUB=21`；干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh`，Round 36 复跑 `gate_r36.log`：**71/71 全绿**（`env -u QEMU VDISPLAY=47 VDISPLAY2=49`）；Round 37 复跑 `gate_r37.log`：**71/71 全绿**（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）；Round 38 复跑 `gate_r38.log`：**71/71 全绿**（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）；Round 39 复跑 `gate_r39.log`：**71/71 全绿**（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）；Round 40 复跑 `gate_r40.log`：**71/71 全绿**（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）；Round 41 复跑 `gate_r41.log`：**71/71 全绿**（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）；Round 43 复跑 `gate_r43.log`：**71/71 全绿**（`GATE_EXIT=0`）；Round 44 复跑 `gate_r44.log`：**71/71 全绿**（`GATE_EXIT=0`）） | `gate_all.sh`、[`README.md`](README.md) |
| 断言审计 | `audit_assertions.py qemu-fr/tools` **PASS：214 个工具 0 FAIL / 75 条既有 WARN**；恒真/伪证据由 AST 扫描拦截，观测记录列为 INFO | `qemu-fr/tools/audit_assertions.py`、`test_tautology_audit.md` |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务 dormant/等外部事件 | [`README.md`](README.md)、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、Web 控制台 + live-cmd（71 状态 / 768 绑定） | [`results/analysis/README.md`](results/analysis/README.md)、[`ui_gallery.html`](results/analysis/ui_gallery.html) |
| 专题报告 | **205 篇**（`results/analysis/*.md`，不含该目录 README）+ `screens/` 243 张 PNG + `artifacts/`（`r3_*`–`r32_*`） | [`results/analysis/README.md`](results/analysis/README.md) |
| 最近提交 | Round 44（2026-12-26，三路窄化单问；未改 C/H、未重建；1 例 B 自然启动 QEMU + 两路纯静态）：R44-A 自然启动 10,855,765 步未截断，`0x40250 stb` 命中（step 166，r0=0x50000104 r1=0x7F，末态读回 0x7F），`0x1204A6` bit1=1 跳过 `0x1204AC`，`0x14E6E2` 因 `0x9F58F4A4=1` 执行；`0x9F58F4A4` 写者 `0x14E6B4`（step 220,551 0→1）+ 早期同值零化 `0x40384`；`0x17ABA2/0x17AC2E` 窗口内命中 0。R44-B `0x0E3E30` = 连续 51 项表 `0x0E3C5C` 第 39 项，reader `0x0898AA`/`0x089AD2` 均以 `ldi:20 0x0E3C5C` 为基址，`0x08AE2C` 5 处调用点均紧跟 `call @r12`。R44-C A 侧 int #0x40 svc 0xE9→`0x0FEA38`、0xEC→`0x0FEC28`、0xE8→`0x0FEC08`，默认桩 `0x0FE3B8/0x0FE3BC=ret:d`，与 B `0x414C8`/`0x417EC` 同构；审计 214 探针 0 FAIL/75 既有 WARN；干净 `gate_all.sh` 71/71（`gate_r44.log`） | `git log` |

> 历史结论中“QEMU 跑不了”“frbox 没有 gdbstub”“像素输出未接上”“覆盖率 0.144%”等只描述
> 早期阶段，不再代表当前树；逐条校准与原文见归档。

---

## 一、当前开放问题与验证边界（按优先级）

### 1. `[OPEN]` A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链尚未闭环（P1）

**A↔B 真实 IPC 现状**

- `qemu-fr/tools/d300_ab_bridge.py` 能同时拉起 `d300-a`/`d300-b` 并做透明字节流代理；帧编解码
  `0x0ACFA0` 自检通过（好帧 `04 00 FB -> FRAME_OK`、坏校验 `FRAME_BAD_CKSUM`），默认只到
  `[CODEC/SKELETON]`；`--byte-mode` 自动启用 A-CPU UART3 socket，但 1.2s 窗口内无真实 A→B
  固件转发字节或 B 端 vec `0x1B` RX 命中，按诚实口径返回 **rc=2 `INCOMPLETE [NO_REAL_AB_TRAFFIC]`**。
- **B-CPU CTR5C 帧口已实现并有回归**：`D300_CTR5C_SOCK` 整帧模式、`D300_CTR5C_BYTE_MODE=1`
  逐字节 RX FIFO + 1ms 虚拟定时器喂 `d300_evt_set_rx_byte()`、写 `+0x00=0x000B` 逐字节 TX；
  `probe_ctr5c_ipc.py` **17/17 PASS**（整帧 TX/RX、负对照、向量表、原生 `0x12FDB4` 状态机三例、
  byte-mode RX→EVT `0x60/0x61` 三例、逐字节 TX `0x5A`/`0xA5` 正负对照两例）。
  **边界**：逐字节 TX/RX 端到端均为 stub 夹具，不是自然双固件往返。
- **A 协议任务 8 未被创建**：`0x0ACC32` 是 ROM 任务 8（TCB `0x4699C`〔Round 22-A 更正：`0x4699C` 实为栈块，真实 TCB 为 `0x45B30`，见下〕，RX ISR 帧完成/异常
  `0x0AD396/0x0AD3FC` 调 `sys_wup_tsk(8)`）；真正 `sys_sta_tsk(8,0)` 位于 `0x0ACB28`（回调
  `0x0ACAFE` 内）与 `0x0ACC12`（回调 `0x0ACBDA` 内）。自然启动与 Round 17 两组长 trace 下
  Task 8 TCB 仍全 0，`0x0ACB28/0x0ACC12/0x0ACC32` 0 命中。
- **命令表静态审计**：B 表 `0x1BC020` 70 项（16B/项）、A 表 `0x0E6908` 80 项（12B/项）；
  方向 B→A 24、A→B 41、空/特殊 5；完全匹配 59/70（84.3%），差异/特殊 11 项
  `0x0a/0x11/0x1f/0x20/0x22/0x23/0x28/0x3a/0x41/0x42/0x44`。报告为全程静态，未做动态帧往返；
  `0x11/0x22/0x41` 尾部字节语义未证实，不能把差异直接判成固件 bug。
- 详见 [`d300_ab_ipc_static_audit.md`](results/analysis/d300_ab_ipc_static_audit.md)、
  [`ctr5c_ipc_byte_mode.md`](results/analysis/ctr5c_ipc_byte_mode.md)、
  [`d300_ab_ipc_round2.md`](results/analysis/d300_ab_ipc_round2.md)。

**A 侧 Task1 启动链：已越过 `0x524/0x534` 并走完软件循环，当前等待 flag9 `0xE000`（`0x0815C6`）**

- **任务调度链本身已验证（Round 17 更正 R16）**：40M 逐指令 trace（`af_off`/`af_on` 两组约
  21.7M/22.5M 步，均未截断）证明 Task1 经 `set_flg(3,0x2000)` 唤醒后确实入优先级 3 就绪队列
  （哨兵 `0x459A0/0x459A4` 均指 TCB `0x459FC`，TCB `+0/+4` 回指 `0x459A0`），调度器
  `0xFE830..0xFE844` 选中并返回 `0x081492 → 0x08149A → 0x081516 → 0x0AD144`。R16 的 10M trace
  在返回点前截断，其“唤醒后未调度/未入队”结论作废。
- **阻塞 #1（已越过）**：`0x0DCD2C/30/32` 轮询 `[0xAF]` bit7（约 152 万次无出口）；开启既有
  默认关器件 `D300_A_AF=1`（写 bit1→置 bit7）后经 `0x0DCD34` 执行到 `0x081534`。
- **阻塞 #2/#3（Round 18 已放行，模式近似非硅级确认）**：`0x0CE0D6`（由 `0x08157E` 经 Task1
  调用）先 `0x0CE132 BORL #2,@0x524` 置 bit1，随后 `0x0CE134 BTSTH #4,@0x524`（mask `0x40`）
  ↔ `0x0CE136 BEQ 0x0CE134` 自环；放行后同类轮询 `0x0CA89C/9E/A0` 卡 `[0x534]` bit6
  （R17 实测 0x524 轮询约 202 万次、`[0x524]=0x02`）。oracle `emu/frbox/dev_xfer.py` 已把
  `0x524`/`0x534` 与 `0xAF`/`0x174` 同列为“启动位 `0x02`→完成位 `0x40/0x80`”握手近似模型。
  据此在 `nikon_d300.c` 新增两个**默认关**同构器件：`D300_A_XFER524=1`（1 字节映射 `0x000524`）
  与 `D300_A_XFER534=1`（`0x000534`），写 bit1(`0x02`) 后读回完成位 bit6(`0x40`)，不发中断、
  不改默认行为；仅作模式近似，不代表已确认硅级外设身份。`probe_r18_task1_xfer.py` 三组对照
  （**22 PASS / 0 FAIL / 82 INFO**，trace 21.2M/21.1M/25.6M 均未截断）：base 复现 `0x0CE136`
  轮询 2,027,035 次；`xfer524` 越过 0x524（出口 1，`[0x524]=0x42`）后卡 `0x534` 轮询 2,077,926
  次；`xfer_both` 越过 0x534（出口 5，`[0x534]=0x42`）并进入 `0x0CA8F2` 清数组循环 /
  `0x0CAABC` 扫描循环（终态 PC `0x0CAA9C`）。
- **Round 19 定位当前等待点（`r19_task1_after534.md`，21 PASS / 0 FAIL / 119 INFO，三组 trace
  20.39M/21.52M/22.43M 上限 80M 未截断）**：`0x0CAA9C` 并非循环/等待点，而是通用位域解码小
  函数 `0x0CAA7C` 内 `bra` 分支；`0x0CA83A` 函数入口校正（R18 记的 `0x0CA838` 是上一函数延迟
  槽 `ld r8`），`0x0CA8F2`（30 字节清 `0xEF538` 数组，上界 `0x1E`）与 `0x0CAABC`（4 元素扫描，
  上界 3）都是有界 RAM 软件循环。**Task1 已进入新的等待 `wai_flg(9, 0xE000, mode 2)`（站点
  `0x0815C6`，返回点 `0x0815C8` 命中 0）**，TCB `0x459FC` state `0x00100004`、等待掩码
  `0x0000E000`、等待链哨兵 `0x45CB8`（= flag9 对象，ROM 指针表 `0xFE204`，与静态 R5=9 互证）。
  `0xE000` 三位静态写者均为帧/回调路径（三组命中全 0）：`0x08231A set_flg(9,0x8000)`、
  `0x0825BA set_flg(9,0x2000)`（`0x41A66` 三字节==`0xAA` 帧头成立分支）、`0x0825D4
  set_flg(9,0x4000)`（不成立分支）；帧缓冲 `0x41A66` 全 0、搬运站点 `0x0A1760` 0 命中。
  **Task8 创建链仍未到达**：`0x0ACB28/0x0ACC12/0x0ACC32` 三组 0 命中，Task8 TCB `0x4699C` 前
  8 字全 0。本轮未发现新的可由寄存位/事件依据支撑的握手位，**未改模型、未重建**。
- **Round 20 处理器表/派发器闭环（`r20_task1_flag9.md`，23 PASS / 0 FAIL / 89 INFO，base 17.27M +
  xfer_both 22.09M 上限 80M 未截断）**：`0x3F15C` 为 25×4B handler 指针表，Task1 init 经
  `0x0AD144` 实际装填（20 个非空、idx 0/18/19/20/23 留空，xfer_both 终态快照与静态逐项一致）；
  **唯一派发器 `0x0AD112`** 按命令号 `[0x41A5E]`×12 查命令表 `0xE6908`→handler 索引→表项 call，
  唯一调用者 `0x0ACC9C` 位于 Task8 入口 `0x0ACC32`。`0x0825BA/0x0825D4` 都在表 idx1 handler
  `0x82572` 内（`0x41A66/67/68==0xAA` 判据），`0x08231A` 在 `0x417F4` 计数回调 `0x822F2` 内
  （Task1 init `0x081514` 注册计数 8，事件块 `0x0808A4` 递减到 3 未到 0）；`0x41A66` 无直接写者，
  帧区引用全落在不可达的 Task8 RX 编解码簇 `0xACCxx/0xADxx`；`0x0823xx` 回调槽链与 `0x417EC`
  链已推进。结论：**Task8 未创建 → 派发器 0 命中 → 表内 20 handler 全 0**；要自然打通 flag9
  `0xE000` 仍需 A↔B 帧通道或 Task8 创建源（模型未改）。更早等待点：`0x400` 由 `0x082278` 置位
  （命中 1）；`0x40100` AND 等待的 `0x10000/0x100` 瞬时置位来源未完全闭环（列入遗留）。
- **Round 21-A `0x40100` 位源闭环 + `0x41A66` 写者复核（`r21_task1_40100.md`，12 PASS / 0 FAIL / 10 INFO，base 20.19M / xfer_both 24.06M，上限 80M 未截断）**：反汇编复核 `0x081594` `r6=262400=0x40100`，**更正 R20 位掩码误标：两位实为 `0x40000` + `0x100`**（`0x10000` 属另一条 `wai(9,0x10000,2)` 链 `0x081790/0x082064`）。`0x40000` 置位源 `0x08298E`（函数 `0x0827BA`，`set_flg(9,0x40000)`）xfer/base 各命中 1（首步 17,226,427）；`0x100` 放行位源 `0x082774`（函数 `0x08266C`，`set_flg(9,0x100)`）两组各 1、在等待进入前已置位；同函数第二站点 `0x0827E0` 两组 0 命中。等待后 Task1 自身 `0x0815AE clr_flg(9,~0x100)` 1 次，五个全字清除站点 0；终态 `0x40704=0x40000|0x400|0x100|0x4`（`0x40000` 仍在位）；`0x082AE2`（函数 `0x082A3C`）在自清除后再置 `0x100`（xfer 1，不参与本次判定）。时序：`0x082774`(17,205,128)→`0x08298E`(17,226,427)→`wai(0x400)`→`wai(0x40100)` 进/返(17,227,646/733)→自清除→`0x082AE2`→`wai(0xE000)` 阻塞。`0x41A66/67/68` 静态仅 4 处读（`0x082586`、`0x0A1760/6C/78`）、零直接写/RMW，`qemu-fr` C/H 无器件/DMA 写低 RAM；动态两组终态 `00 00 00`（写者只可能在不可达 Task8 RX 状态机，本窗口未观察到）。边界：`wai` 内核 R7 bit1 分支语义未逐 operand 重建、寄存器传参 set/clr 站点静态漏网、`0x0827E0`/`0x08298E` 的完整状态门控未落到具体 RAM 位。
- **Round 22-A A 侧 Task8 描述表/回调槽/触发位（`r22_task8_create.md`，22 PASS / 0 FAIL / 8 INFO，base 20.79M / xfer_both 24.15M 上限 80M 未截断）**：A 侧任务描述表在 ROM `0xFE010`（表头 `0xFE00C`=`0x000C001C`：count=12、stride=`0x1C`，7 字/项，12 应用任务 + 1 idle；与 B 侧 `0x54BFC` 同布局），Task8 为第 7 条记录 `0xFE0D4`：tid=8、优先级 4、入口 `0x0ACC32`、**真实 TCB `0x45B30`**、栈块 `0x4699C`。**更正既往口径**：此前记的 “Task8 TCB `0x4699C`” 实为记录 w5 栈块；真正 TCB `0x45B30` 已被内核 boot 建表初始化（w0/w1 自指 `0x45B30`、状态字 `0x10` 休眠、w9 回指 `0xFE0D4`），栈块全 0（任务从未运行）。Task8 不是无表项，而是已建表保持休眠。两个创建回调无直接 call、仅经向量槽调用：回调 A `0x0ACAFE`（经注册器 `0x0AD67C` 挂 vec 0x19/0x1A 槽 `0x3F040/0x3F044`）判 `0x41A56` bit7（掩码 `0x80`）→ `ref_tsk(8)==0x10` → `sta_tsk(8,0)`@`0x0ACB28`；回调 B `0x0ACBDA`（经 `0x0AD58E` 挂 vec 0x13/0x14 槽 `0x3F028/0x3F02C`）判 `0x41A56` bit6（掩码 `0x40`）→ `sta_tsk(8,0)`@`0x0ACC12`。跳板/槽/ICR：vec 0x13→`0x080A54`/`0x3F028`/`0x44C`、0x14→`0x080A86`/`0x3F02C`/`0x450`、0x19→`0x080B78`/`0x3F040`/`0x464`、0x1A→`0x080BA6`/`0x3F044`/`0x468`（空槽落默认桩 `0x081336`）。动态两组：init 簇 `0x0ACFEC` 启动期预填 `0x3F028=0x0ACBDA`、`0x3F040=0x0ACAFE`（`0x3F02C/0x3F044` 仍 0）；`0x0ACC32/0x0ACAFE/0x0ACBDA/0x0ACB28/0x0ACC12/0x0AD112` 命中全 0；vec 0x13/0x14/0x19/0x1A 全程未受理（受理仅 0x2B/0x3F/0x23/0x1E）。注册器 `0x0AD58E`/`0x0AD67C` 分别对直接页 `0x41/0x43`、`0x56/0x57` 做 RMW 使能/屏蔽，oracle frbox 与 QEMU A 侧均未映射，外设身份静态无证据。缺口：补能 raise vec 0x13/0x14/0x19/0x1A 的 A 侧通道（触发候选 `0x41A56` bit6/7 与位图 `0x3F8C6`），身份未落实前不空桩注入。
- **Round 24-A A 侧 `0x0050..0x0057` RLT50 默认关最小模型与 Task8 诊断链路（`r24_rlt50.md`，71 PASS / 0 FAIL / 22 INFO）**：交接文档 §三 的本地发现落地为 `nikon_d300.c` 默认关 `D300_A_RLT50`（仅 `D300_A_RLT50=1` 挂 `0x0050..0x0057` 8B 影子窗口：TMRLR `0x50..0x51`、TMCSR `0x56..0x57`，默认 vec `0x19`/lvl `0x10`，`delay=(TMRLR+1)*1000ns`，写 `TRG` bit0=1 且 `CNTE`=1 单次武装，`TRG` 自清修复固件重装后无法周期重触发；旋钮 `D300_A_RLT50_VEC/_LVL/_DELAY_US/_LOG`）。静态复核：Task8 状态机 `0x0ACAFE..0x0AD558` 内直接 `call` 目标 `0x0AD58E` 9 处、`0x0AD67C` 7 处，`ldi:20` 载入点 5/6 处；init 尾部 `0x0AD1F8/0x0AD1FC/0x0AD20A` 三 call 与 `0x0AD6B6/6C0/6CA/6D4` 四重装常量（`0x04E1/0x1869/0x61A7/0xC34F`）复核一致；**更正 R23-B 的 B 侧 helper 极性口径**：`0x0404A2 btstl #2` + `0x0404A4 bne→0x0404AA`，bit1=1 走早退分支，跳过后续 `0x40070012=0xC0` 写块。动态：默认关 RLT50 日志 0 行、`0x50..0x57=186900000000000b`、Task8 TCB `state=0x10`/SP=0/栈全 0、自然 17.2M 步未截断 `cb_a/cb_b/entry8/slp_int/u3_isr/wup8` 全 0；仅开 RLT50 3.2s 得 157 arm/156 fire/156 次 vec 0x19 受理、CB_A 156 命中、`TMCSR` 末态 `0x0A`（TRG 自清），Task8 仍休眠；`D300_A_RLT50_VEC=0x1A/_LVL=0x11/_DELAY_US=300/_LOG=1` 旋钮覆盖生效（banner `vec=0x1a lvl=0x11 delay=300000ns log=1`、wr=11/rd=12、vec 0x1A 受理 1 次）。诊断拉起：RLT50 + `D300_A_TICK2=1`（vec 0x13，2400ms）在 `0x0ACE84 int #0x40` 只读观测 `0x45980=0x45B30`、TCB+8 `0x10→0`、TCB+24 SP `0→0x4699C`、终态 `state=0x00010004`/栈 29/64 非零；UART3 vec 0x24 喂 `01 00 FE` 后 `u3_isr=3/wup8=3/ret8=1/t8_rx=5/t8_tmr=5`，Task1 侧 `0x08231A/0x0815C8/0x0815E0/0x081622` 各 1 命中、flag9 值 `0x00048704`（bit15=0x8000 置位），`0x0AD112/0x082572` 仍 0。**边界**：全部动态结论来自 QEMU 诊断激励（RLT50 替身 + TICK2 + 手工 UART 帧），不等同真实硬件或自然启动；`D300_A_RLT50` 非硅级周期精确模型；自然链路仍需真实 `0x41A56` bit6/7 与 vec 0x13/0x19 raise 外设身份证据。
- **Round 25-A Task8 唤醒返回 `0x0ACC72` 后的派发链阻塞（`r25_task8_dispatch.md`，21 PASS / 0 FAIL / 19 INFO，full 35,996,346 / second_frame 39,996,091 / long 35,319,938 步均未截断）**：R24 full 组同一诊断激励下 Task8 确被 UART3 唤醒并返回 `0x0ACC72`（`entry8=1/ret8=1/slp_int=1/u3_isr=3/wup8=3`），但返回后两道 `btstl #8` 均判 `[0x41A56]` bit3（reglog `0x0ACC8C`: r8=`0x41A56`、r10=`0x41A5E`、r12=`0xAD5EA`）；终态 `0x41A56=0x0C`（bit3=1）使两道 `bne` 均 taken，第二道跳到 path_b `0x0ACD58`，经 `0x0AD4CC(2)/0x0AD0F4(1)` 帧处理、`0x0AD726(2)/0x0ACEF2(1)`、helper `0x0ACEAC(1)` 进入二次休眠包装 `0x0ACFEA` → `slp_tsk 0x0AD028`（TCB8 state 回落 `0x10`、SP `0x4697C`、栈 32/64 非零）。**未到达**：向前校验段 `0x0AD030` 0、`sys_chg_pri(8,1)@0x0ACC9A` 0、派发器 `0x0AD112` 0、cmd1 handler `0x082572` 0。静态闭环：`0x0AD112` 唯一直接调用者 `0x0ACC9C`，`[0x41A5E]×12`→命令表 `0xE6908`（b3 索引×4→`0x3F15C`），cmd1 条目 `b1=3/b3=1/b8=0x41A66`→`0x082572`；帧头 `0x41A66/67/68` **全 ROM 无写者**（读者仅 `0x082586` 三字节 `==0xAA` 判据与 `0x0A1760/6C/78` 转存 `0x3F8FB/FC/FD`），命令号 `0x41A5E` 写者仅 `0x0ACC4E`（入口清零）与 `0x0ACED8`（helper `0x0ACEAC`）。诊断对照：补发第二帧 `02 00 00` 后 vec 0x24 受理仍 3、`wup8` 仍 3、帧区/协议块逐字节不变；延长 6s 终态一致。**边界**：全部动态结论为诊断激励（RLT50 替身 + TICK2 vec 0x13 + 手工 UART1/UART3 帧）；`0x41A56` bit3 清位者、`0x41A66..68` 填充者、第二轮帧未被消费的原因未闭环；TCB 状态字 `0x10` 的 RealOS 权威语义未确认。
- **Round 27-A 派发索引公式与 `0x41A66..68` 来源（`r27_task8_cmd1.md`，42 PASS / 0 FAIL / 55 INFO，10 例 trace 35.99–39.99M 未截断）**：派发器 `0x0AD112` 索引公式确认——命令号 `[0x41A5E]`×12 查命令表 `0xE6908`，项内 b3 作 handler 索引×4 查 `0x3F15C`（运行时由 `0x0AD144` 装填，cmd1 槽 `0x082572`，空槽 idx 0/18/19/20/23）；帧头 `0x41A66..68=FE 00 00` 来源为校验段 `0x0AD030` 的 `0x0AD0A2 call:d 0x0AD700` 以 `stb@0x0AD716` 自 RX 缓冲 `0x41952` 逐字节拷入（FE 来自 UART3 帧 `01 00 FE`，ISR 不写帧头）；**更正** R26：`0x0825BC` 是成功路径 bra，失败块入口 `0x0825BE`（`0x0825C4` 清槽+`0x0825D4 set_flg(9,0x4000)`），成功 `0x0825BA set_flg(9,0x2000)`；三字节 `0xAA` 比较经 r9=`0x41A66`+r13 偏移。自然放行例走失败（`flg4000=1`）；live-cmd `W8` 写 `AA AA AA` 的 `cf_aa` 诊断反事实下成功路径命中 `flg2000=1`（仅诊断）。遗留：`0xAA` 自然填入路径未观测。
- **Round 27-C flag9 `0x8000` 计数回调链（`r27_flag9_8000.md`，13 PASS / 0 FAIL / 24 INFO，五例 trace 22.7–40.0M 未截断）**：静态链闭环——Task1 init `0x081514→0x081858` 写计数 `0x417F8=8`、回调槽 `0x417F4=0x0822F2`、置门控 `0x3F40D` bit2；唯一递减站点 `0x0822D8`；归零经槽 call `0x0822F2`→`0x08231A set_flg(9,0x8000)`。自然/tick 链上游门控事件少、计数停在 3；长窗口 `diag_full_long`（~40M 步）复现归零、`0x08231A` 命中、flag9=`0x00048704`、Task1 `ret_e000=1`；短窗（3.6s 截断）的“未置位”表象已归因为观测窗口敏感性。计数 poke 为 1 的反事实下归零置位并唤醒 Task1（诊断激励）。`diag_pregate` 计数=7 已排除读取/写者问题（无第二写者）。
- **Round 29-C 链 B 门控/兄弟链写者闭环（`r29_flag9_upstream.md`，13 PASS / 0 FAIL / 20 INFO / 9 STATIC，6 例 trace 18–40M 未截断）**：`0x3F40D` bit2 置位唯一站点 `0x08186C`（注册函数 `0x081858`，唯一直接调用者 `0x081514`），清位仅 `0x081870`（注册早退，动态 0 命中）与 `0x0822E4`（`0x0822CE` cb_dec_B 归零 ack，仅长例 1 次）；自然例注册后 bit2 一直保持 `0x04`、无周期清-置路径；**更正 R28 标注**：`0x081BF0 bandl u4=7` 清的是 bit3（第三链），非 bit2。两个替身 handler（vec 0x13 `0x0ACBDA`、vec 0x19 `0x0ACAFE`）函数体不引用 `0x3F402..D`；去 TICK2 后 vec19 受理 191 次、`cb_dec_b` 仍 5 → 替身不直接驱动链 B。`0x3F407` bit7 handler `0x0AF6C8` 不碰 `0x3F40D`，递减自有状态字节 `0x458FF` 后置 flag10（非 flag9）、尾部清自身 bit7，为独立链。dmov/绝对写/门控常量载入 R13-R15/ROM 指针均 0。遗留：长例尾部 23–40M 步多出的 3 次递减（5→8）事件身份未定位（三对照窗 18–22M 未覆盖尾部）；`0x3F407` bit7 上游事件类型与 ROM 指针表 `0x0E6CC8/CCC/CE0` 未解析；基址+Disp/跨函数指针表/块拷贝写为静态不可解析项。
- **Round 29-B Task8 校验段/拷贝簇/0xAA 成功路径与 0x3F8FB 回填（`r29_task8_cmd1validate.md`，26 PASS / 0 FAIL / 30 INFO，四例 trace 36–40M 未截断）**：校验段 `0x0AD030` 五处判断（J1 proto 计数 `0x4184A`≤0 早退；J2 命令表项 b0；J3 计数<表项 b1 时置 `0x41A57` bit6 非退出；J4 状态字节 `0x41A5B`==1 才置 bit6；J5 cmd==0x1F 早退），失败均经 `0x0AD0A6→0x0AD0B0` 早退。拷贝簇 `0x0AD700`（R6 计数/R5 源/R4 目的，同序升序）从 RX `0x41954` 起 3 字节拷到 `0x41A66`：UART3 `01 00 FE` → RX `01 00 FE` → 帧头 `FE 00 00`；**注入 `01 00 AA AA AA`（诊断激励）→ 帧头 `AA AA AA`、校验段/派发/cmd1 各 1 次、`succ_a/succ_b=1`、`set_flg(9,0x2000)=1`、失败块/flg4000=0、镜像 `0x3F8FB..FD=aaaaaa`**——AA 成功路径经真实固件拷贝/校验/handler 链路成立，但帧字节仍是手工 UART3 注入，真实成功帧格式未观测。回填簇 `0x0A1758` 在 `0x3F8D0` bit1=1 时单向拷贝 `0x41A66..68`→`0x3F8FB/FC/FD`，唯一直接调用者 `0x0A157C`（簇 `0x0A156C` 无 ROM 调用者/指针，运行时间接槽）；**静态未发现 `0x3F8D0` bit1 置位站点**。位图 bit1/2/5/6 站点已归位但语义证据不足；多帧仅消费一次（pregate u3_isr=9 而校验段/派发/cmd1 各 1）精确阻塞条件未闭环。遗留：真实成功帧格式、`0x3F8D0` bit1 置位者、位图事件源、第二帧阻塞条件。
- **Round 30-B Task8 下一门：`0x3F8D0` bit1 置位者与多帧阻塞（`r30_task8_nextgate.md`，21 PASS / 0 FAIL / 38 INFO / 3 STATIC，三例 trace 39.99M 级未截断）**：动态 watch（等价性对照通过）抓到 `0x3F8D0` 唯一非初始化写 step 19,522,894 `00→02`，写指令 `0x0AD0C8` 位于通用置位 helper `0x0AD0B0`（`lsl`/`extub`/`orb` 按位号参数化置位），唯一 ROM 直接调用者 `0x0AD0A6`（校验段 `0x0AD030` 尾部 `call:d 0x0AD0B0`）；静态直接 RMW 置位站点仍 0（R29 未覆盖寄存器间接 `orb` 形态）。多帧 `pregate_repro`（三帧，u3_isr=6/wup8=6/t8_rx=10）Task8 入口 `0x0ACC32`/gate1/gate2/`0x0AD028` 各 2 次、path_b `0x0ACD58` 1 次、校验段/派发器/cmd1 各 1 次：第一遍走 fwd_call→校验→派发→cmd1 失败块，第二遍走 path_b 二次休眠，其余唤醒停在 ISR/wup 层；终态 proto u16 `0x4184A=0x0000`、`0x41A5B=0`、`0x41A5E=0`、`0x41A62=0x03`、位图 `2020`，精确阻塞（计数未重装 vs bit3 未再清）仍未闭环。`0x41A56/57` 9 站点复核，动态命中 `0x0ACB20=2`、`0x0AD442=2`、`0x0ACC50=2`、`0x0AD204=1`，其余 0，语义仍不下定论。**更正 R29**：`0x0A156C` 非运行期 RAM 回调槽——ROM u32 表与终态 RAM 扫描均 0，唯一到达路径是内联 `r12` 分派 `0x09898C ldi:20 r12=0xA156C → 0x098990 call r12`（函数 `0x098924`，调用者 `0x0988E2`；上层簇 `0x0988DE` 无直接 ROM 调用者）。
- **Round 30-C flag9 长例尾段/`0x3F407` bit7 上游闭环（`r30_flag9_tail_bit7.md`，10 PASS / 0 FAIL / 17 INFO / 9 STATIC，5 例 trace 22.3–40.0M 均未截断）**：**回答 R29 遗留**——第 6–8 次递减（5→8）不是替身抬升：`diag_no_both`（`accepts19=0/accepts13=0`）38.41M 步仍 `cb_dec_b=8`、计数 `0x417F8` 归零、`0x08231A` 1 次，去 RLT50/去 TICK2 两对照同为 8 次，第 6–8 次落在 24.25M/25.56M/26.96M（全激励 24.41M/25.78M/27.15M）；自然基线 22.30M 步/vec2B=1745 只到 5 次，38.0–38.4M/3184–3223 到 8 次、间隔约 1.36–1.45M 步 → 归 vec `0x2B` 定时器自然累积（窗口长度效应）。`0x3F407` bit7 置位 6 处（`0x0AD7FC/0x0AEC2E/0x0AECD6/0x0AEDA2/0x0AF45C/0x0B7FE2`）、清位 6 处（`0x0AD816/0x0AE124/0x0AEE5E/0x0AF030/0x0AF2EC/0x0AF72C`）；`0x458FF` 为倒计时字节（重武装 `0xFA=250`，写者 `0x0AD7BE/0x0AEBC4/0x0AEC84/0x0AED1E/0x0AF436`，handler `0x0AF6C8` 读-减-回写归零置 flag10，三掩码条件：`0x800`（`0x458D9` bit1=0、`0x44C91` bit5=0）/`1`（bit1=1）/`0x200`（bit5=1））；ROM 表 `0x0E6CC0..0x0E6CEC` 12 项 u32，`0x0E6CC8=0x0AEBC4`、`0x0E6CCC=0x0AEC84`、`0x0E6CE0=0x0AED1E`，基址 `0x0AEB66`（函数 `0x0AE4B8`），另间接调用点 `0x0ADEAC` 载入 `0x0AF436`；助手 `0x0B03E4/0x0B05E2` 为有符号半字插值 `sth` 回写（系数 `0xB/0x15`、`asr 5`）。遗留：`0x0AD7BE` 分派入口、表索引来源、助手表基址、bit7 外设事件类型仍未定。
- **Round 26-A gate2 时序修正与反事实放行（`r26_task8_gate.md`，33 PASS / 0 FAIL / 26 INFO，baseline / poke_gate2_post / poke_pregate 三例 trace 均未截断）**：`translate.c fr_tr_translate_insn` 的诊断 helper（dumpmem/reglog/pslog/splog/poke）在 `decode_insnN()` 之后 append，属**指令执行后**语义：挂 gate2 `0x0ACC8C` 的 poke 在 `btstl` 判定后才清位（负对照：`changed=1`、终态 `0x41A56=0x04`、`path_b=1`）；延迟槽 `0x0ACC8A` 的 poke 不触发（`groups=0`）；`0x0ACC80/7C` 清得过早被 `0xACEAC` 重新置位。修正口径：**gate1 `0x0ACC72` 现场 `0x41A56=0x20`（bit3=0）并未阻挡**，bit3 由两闸门之间 helper `0x0ACEAC` 的 `borl #0xA`（`0x0ACEDA`）重新置位，真正阻挡在 gate2；把清位锚定在 `0x0ACC84`（`ldi:20 r12,0xAD5EA`）后 gate2 现场 `0x41A56=0x24`（bit3=0）、`path_b=0`，**向前链路 `0x0ACC90/fwd_call`、`0x0AD030`、`0x0ACC9A sys_chg_pri`、`0x0ACC9C`、`0x0AD112`、`0x082572 cmd1` 全部逐条命中**；放行现场帧 `24 20 00 00 00 02 00 01 01 00 00 00 03 FF 00 00 FE 00 00`、`0x41A5E=0x01`、`0x41A66..68=FE 00 00`、镜像 `0x3F8FB=000000`，终态命令号清 0、TCB8 `state=0x00010004`/SP=`0x46974`、`slp_fn=2/t8_tmr=350`、无 UART 应答。**放行后第一道新阻塞 = cmd1 读者簇 `0x082572` 的三字节 `0xAA` 帧头判据**（帧头为 `FE 00 00`）；`0xFE` 帧头写入路径全 ROM 无直接 `st` 站点，未定位。静态：`0x41A56` bit3 置位者 8 处 / 清位者 7 处（无宽写覆盖）；`0x0AD030` 103 条指令检查 `0x4184A` proto 计数、`0x41A5E` 命令号、`0x41A5B`、`0x41A57` 等，任一不过走 `0x0AD0A6→0x0AD0B0` 早退；`0x3F8FB/FC/FD` 仅由 `0x0A176A/76/82` 从 `0x41A66..68` 单向拷贝（`0x0A1758` 簇唯一调用者 `0x0A157C call:d`，触发 `0x3F8D0` bit1）；handler 表 `0x3F15C` 仅记录 ROM 原始字，索引映射未闭环。边界：全部动态为诊断激励+内存反事实（poke 清位），不等同自然启动/真机；帧头填充者、handler 表映射待后续。
- **Round 25-C 跨机型对照：A 侧 RLT50 常量表与端口簇（`r25_cross_model.md`，23 PASS / 0 FAIL / 14 INFO，纯静态）**：D300/D3/D3X/D300S 四个干净 A 模块在紧凑窗口内以 `ldi:20` 载入同一组四常量 `0x04E1/0x1869/0x61A7/0xC34F`（站点 D300 `0x0AD6B6/6C0/6CA/6D4`、D3 `0xAAE18/22/2C/36`、D3X `0xAAE1A/24/2E/38`、D300S `0xADD80/8A/94/9E`；第二副本 `0x04E1` 同在另一函数内），`0x56/0x57`、`0x41/0x43` RMW 簇共现（**确证**到常量表+端口簇）；`0x0AD58E/0x0AD67C` 函数级等价与 vec 0x13/0x19 槽绑定未做控制流/运行期对照（**候选**）。D700 A 段线性解码未对齐（`??` 1.78%），仅 raw BE16 部分命中，列候选、不作代码级证据。外设名称无字符串/手册旁证，不定名。
- **Round 23-A A 侧 Task8 触发通道与低 4K 端口身份复核（`r23_a_task8_trigger.md`，36 PASS / 0 FAIL / 11 INFO，base/xfer_both 各约 19.998M 步未截断）**：**四个目标向量在现有模型中均无已知 raise 者，硅片身份仍未定位**。oracle `emu/frbox/` 真实器件只绑 `0x18`(tick18)/`0x23`(evt)/`0x2B`(irq2b)；`dev_bits.py` 是合成事件桩（自写位图再 raise 0x13/0x19），不构成物理器件证据，0x14/0x1A 无任何桩。QEMU A 侧 `d300_a_init` 字面量向量仅 `0x1E/0x3C/0x23/0x24`（节拍 env 可配 0x2B/0x18/0x3F），C 静态扫描确认不含 0x13/0x14/0x19/0x1A；低 4K `0x40/0x41/0x43/0x56/0x57` 两侧均未映射（影子 RAM）。端口 RMW 序列：`0x0AD58E`（vec 0x13/0x14 通道）RMW `0x41/0x43`；`0x0AD67C`（vec 0x19/0x1A 通道）RMW `0x56/0x57`，末态 `0x57=0x0B`，按子类型载入 `0x04E1/0x1869/0x61A7/0xC34F` 四个比较常量（形态接近定时器/捕获通道，无旁证）；`0x40` 仅启动清零例程写 0 一次。**更正位图口径**：`0x41A56` 是 16 位字（低 `0x41A56`/高 `0x41A57`）；自然 idle 快照 `0x41A56=0x00`、`0x41A57=0x20`，CB_B 门控 bit6(0x40)、CB_A 门控 bit7(0x80) 均为 0。动态只读（base/xfer_both）：vec 0x13/14/19/1A 受理 0；entry8/cb_a/cb_b/sta_a/sta_b 命中 0；槽位 `0x3F028=0x0ACBDA`、`0x3F02C=0`、`0x3F040=0x0ACAFE`、`0x3F044=0`；TCB 状态 `0x10`、栈块全 0；`D300_A_XFER524/534` 开关不改变端口访问形态。**结论：证据不足，不出有规格的器件模型（仅支持“默认关：不建 MMIO、不 raise 向量”的保守形态）**；遗留：0x0AD58E 的 10 个/0x0AD67C 的 7 个调用方需逐个人工复核、端口 bit 真实方向无证据、0x41A56 bit6/7 物理置位事件源未复现、0x57 比较常量落点未解析。
- **Round 21-B Task6 簇/兄弟槽/高 ROM 副本/低 4K 候选（`r21_flag4_560.md`，70 PASS / 0 FAIL / 42 INFO，四组最高 21.15M/40M 未截断）**：`0x570..0x57F` 直接立即数引用 67 处全部落在 `0x839xx/0x841xx/0x85xxx/0x86xxx`（vec 0x26 独立簇：RAM `0x45580..0x455F0`、端口 `0x570/0x572/0x576`、代表回调 `0x859A0` 槽 `0x3F080`），`0xA8000..0xA9FFF` 内 0 命中，与 flag4/`0x560` 无静态交互。**更正 R20“高 ROM 另一核”措辞**：A 镜像 524,290 B=`0x80002`（模型映射 `0x80000..0x100002`），`0xF37CA/0xF87D6/0xFB7CA`（清 `0x3F0E4`）与 `0xF8678`（清 `0x3F024`）均在 A 镜像内、是 `ldi 槽; st` 清槽的高代码块重复副本（经跳转表派发、无直接 call 调用者）。vec 0x12 槽 `0x3F024` 回调 `0x8E87E/0x8E91A`（访问端口 `0x590`/`0x06`/`0x41`/`0x43`、RAM `0x3FF8C/0x3F7C8`），vec 0x26 槽 `0x3F080` 回调 `0x859A0/0x85AAC/0x86508/0x8656C/0x865EA`。低 4K 字节 `0x40/0x41/0x06/0xB0/0xB1/0xBE` 站点普查（含寄存器复用误报上界）：`0x40` 224/49、`0x41` 76/46、`0x06` 582/102、`0xB0` 32/17、`0xB1` 35/28、`0xBE` 10/4；`0xBE` 在 0x560 机器内唯一真站点 `0xA92EC`（4 笔 `lduh` 读）；这些地址模型无 IO 覆盖、无器件请求 vec 0x11/0x12/0x25/0x26，仍缺 B 侧/真机寄存器表证据，不臆断端口。状态机 RAM 字节：`0x4565E` 立即数写者/读者均 0，`0x45658` 仅 `0xA94E0`(cb25)/`0xA998C` 两写者；缺口位 `0x80/0x100/0x200` 上游全在 RAM 比较，纯 RAM 状态机缺外部事件不能自推进。动态自然组 vec 0x11/0x12/0x25/0x26 受理全 0、兄弟槽 0、`[0x560]=0x80`、`flag4=0`；诊断组 TICK2→0x25/0x11 打到派发器/回调（cb25×1/cb11×1）但缺口位仍 0（diag25 的 `0x400` 为 RAM 默认值比较产物，非自然完成）。
- **Round 22-C 低 4K 端口/`0x560` 簇外设身份复核（`r22_flag4_560.md`，27 PASS / 0 FAIL / 18 INFO，base 17.66M / xfer_on 21.50M 未截断）**：**证据强度不足，本轮不落地默认关器件模型**。oracle 侧：`emu/frbox/dev_ctrl40.py` 的 `BASE=0x40000000` 是高位窗口，文件名 “40” 与端口 `0x40` 纯属同名巧合；`DirectPage(0x0000-0x0FFF)` 仅挂 timer `0x10-0x18`、serial `0x60-0x68`，候选低端口 `0x06/0x40/0x41/0x43/0x56/0x57/0xB0/0xB1/0xBE/0x560-0x563` 均无 oracle 器件定义。模型侧：MMIO 基址 `{0xAF,0x174,0x3F4,0x524,0x534,0x590}`，字面量 IRQ 向量 `{0x1E,0x23,0x24,0x3C}`，不请求 vec `0x11/0x12/0x25/0x26`；候选低端口全部无 IO 覆盖（影子 RAM）。静态译码复核 66/66 站点全一致：0x560 簇（cb11 `0xA9560`/cb25 `0xA93AE`/cb_SH `0xA92E8`）寄存器面 `0x560`（读/写/bit3 测试）、`0x562`（多位 RMW）、`0x563`（读/写/RMW），伴生 `0x41/0x40/0xB1/0x06/0xBE`（`lduh`×4）；cb12 簇（vec 0x12）访问 `0x06/0x41/0x43/0x593/0x595`；`0x41/0x43`→vec `0x13/0x14`、`0x56/0x57`→vec `0x19/0x1A` 沿用 r5 先验。B 固件 0x5xx 块立即数引用全 0，仅 `0x51A3A` 一例同构读 `0xBE/0x56`，无 B 侧 vec/槽位绑定，跨侧命名未闭环。动态两组（无注入、无伪造 IRQ）：vec `0x11/0x12/0x25/0x26` 受理 0，回调链站点 0 命中，`[0x560]=0x80`、bit3=0、`0x45C70=0`、Task6 仍 park `0xA7FC6`；watch 自然写 `0x40:1,0x41:4,0x43:3,0x56:2,0x57:8,0xB1:2,0xBE:1,0x560:1,0x561:1,0x562:7,0x563:5`，`0x06/0xB0/0x570/0x572/0x576/0x590` 簇 0。遗留：缺 FR30/真机寄存器表与 B 侧驱动绑定，`0x06/0x40/0xB0/0xB1/0xBE/0x562/0x563` 位语义与握手方向未闭环。
- **Round 25-C 跨机型对照：A 侧 `0x560..0x563` 簇（`r25_cross_model.md`，23 PASS / 0 FAIL / 14 INFO，纯静态，候选级）**：D300/D3/D3X/D300S 四个干净 A 模块 `0x560/0x562/0x563` 站点数完全一致（11/18/8），`0x41/0x43/0xB1/0xBE` 伴生端口与 `0x570/0x572` 兄弟簇站点共现，形态与基线 `0xA92E8/0xA93AE/0xA9560` 三回调窗口同构；`0x40/0x06/0xB0/B1` 等宽口径含寄存器复用误报（如 d300_A `0xB1=446`），不能逐站点当外设访问；vec 0x11/0x12/0x25/0x26 回调槽在运行期 RAM，静态模块内不可对照；D700 A 段线性解码未对齐（`??` 1.78%），无代码级证据。位语义/握手方向与自然事件源仍未闭环，维持不落器件模型。
- **Task6 `flag4=0x780` 仍 WAITING（Round 19 复核，Round 20 补 `[0x560]` 簇语义）**：等待点 `0x0A7FC6 wai_flg(4,0x780,2)`；
  A vec 0x25 槽 `0x3F07C=0xA93AE` 仅 2 写者（注册 `0xA8220`、清槽 `0xA82C2`），vec 0x11 槽
  `0x3F020=0xA9560` 6 写者。**R19-C 复核**：A 侧 TBR=`0xFFC00`（`0xEFC00` 是 B 侧 TBR）；
  `[0x560]` bit3（0x08）在固件侧与模型侧均无置位者——固件仅 `0xA8242/A93EE borh u4=8` 置 bit7、
  `0xA95C4 borl u4=1` 置 bit1，watch 唯一一笔写 `0xA822E` `00→80`；模型低 4K `0x000..0xFFF`
  为普通零初始化 RAM，`0x550..0x57F` 内 0 个 IO overlay（邻近仅默认关 `0x524/0x534`），
  `fr_request_irq` 字面量向量仅 `0x1E/0x23/0x24`，**无器件请求 vec 0x11/0x25**；即使 bit3 置起，
  flag4 还缺 `0x100`（`0xA93A6` 共享尾部）与 `0x80/0x200`（`0x3F0E4` 状态机回调
  `0xA9474/A953E/A9612/A9636/A9652/A8158`，依赖另一组未建模外设完成事件）。6 组对照 trace
  11.69M–24.50M 未截断，vec 0x11/0x25 受理 0、派发器/回调/9 个 set_flg 站点 0 命中，
  `[0x560]=0x80`、Task6 TCB `state=0x00100004/wait=0x780`、flag4 位模式字 `0x45C70=0` 不变
  （`probe_r19_flag4_560.py` 71 PASS / 0 FAIL / 58 INFO）。R18-B 三组 40M trace 已排除截断/AF
  伪影，R19 维持该结论。**R20-B 复核（`r20_flag4_560.md`，60 PASS / 0 FAIL / 36 INFO，四组最高
  20.68M/40M 未截断）**：0x560 簇读写集中在 init `0xA81A6/0xA8270` 与回调 `0xA92E8/0xA93AE/0xA9560`，
  `[0x560]` bit3 仍无固件置位站点；vec 0x11/0x25 均为通用槽位派发（槽 0x3F020/0x3F07C，空槽落
  默认桩 `0x081336`=ret），缺口位 `0x80/0x100/0x200` 站点全在 `0x3F0E4` 状态机 RAM 字节
  `0x4561C..0x45627` 门控内、无绕过派发路径；模型仍无 vec 0x11/0x25 请求源。STUB 诊断
  （`D300_A_TICK2` 改投 0x25/0x11）打到派发器+已填槽回调（bit3=0 走回退；diag_vec25 的 `0x400`
  是未初始化 RAM 比较产物、非自然完成），缺口三位仍全 0；候选低 4K 字节
  `0x40/0x41/0x06/0xB0/0xB1/0xBE` 在模型中均无 IO 覆盖，无静态依据直接补 MMIO 设备模型。
- **低端端口区**：`0x40000..0x4005F` 当前为普通零初始化 RAM、无 MMIO 建模；A 侧 vec
  `0x13/0x14/0x19/0x1A` 槽 `0x3F028/2C/40/44` 依赖端口 `0x41/0x43/0x56/0x57`，模型无对应通道；
  空槽注入只会落默认桩 `0x081336`（R5 实测）。
- 详见 [`r26_task8_gate.md`](results/analysis/r26_task8_gate.md)、[`r26_aux_cross.md`](results/analysis/r26_aux_cross.md)、[`r25_task8_dispatch.md`](results/analysis/r25_task8_dispatch.md)、[`r25_cross_model.md`](results/analysis/r25_cross_model.md)、[`r24_rlt50.md`](results/analysis/r24_rlt50.md)、[`r23_a_task8_trigger.md`](results/analysis/r23_a_task8_trigger.md)、[`r22_task8_create.md`](results/analysis/r22_task8_create.md)、[`r22_flag4_560.md`](results/analysis/r22_flag4_560.md)、[`r21_task1_40100.md`](results/analysis/r21_task1_40100.md)、[`r21_flag4_560.md`](results/analysis/r21_flag4_560.md)、[`r20_task1_flag9.md`](results/analysis/r20_task1_flag9.md)、
  [`r20_flag4_560.md`](results/analysis/r20_flag4_560.md)、
  [`r19_task1_after534.md`](results/analysis/r19_task1_after534.md)、
  [`r19_flag4_560.md`](results/analysis/r19_flag4_560.md)、
  [`r18_task1_xfer.md`](results/analysis/r18_task1_xfer.md)、
  [`r18_flag4_source.md`](results/analysis/r18_flag4_source.md)、
  [`r17_task1_resume.md`](results/analysis/r17_task1_resume.md)、
  [`r16_task1_gates.md`](results/analysis/r16_task1_gates.md)、
  [`r16_flag4_src.md`](results/analysis/r16_flag4_src.md)、
  [`r15_flag4_chain.md`](results/analysis/r15_flag4_chain.md)、
  [`r15_a_vec25.md`](results/analysis/r15_a_vec25.md)、
  [`r13_d592_natural.md`](results/analysis/r13_d592_natural.md)、
  [`r14_flag4_sites.md`](results/analysis/r14_flag4_sites.md)。

**已完成的前序链路（供后续复用）**

- 7 对 UART1 字节（0.2s 间隔）→ 7 次真实 RX IRQ(vec 0x23) + 7 次 `D300_A_D592` 事件(vec 0x1E)
  → `0x3FF99=0x80` → `0xA63E2 set_flg(3,0x2000)`；Task5 七轮状态机（`0xA64C8` bit0 连续 7 次
  为 1、`0xA64EA` 第二等待、UART1 重武装在 Task5 侧）已由 R12/R13 实证。
- 完整逐轮记录（R3–R17 的长 trace、门控链、写者普查、命令表审计等）见
  [`docs/archive/known-issues-round-log.md`](docs/archive/known-issues-round-log.md) §1 与
  [`docs/progress-log.md`](docs/progress-log.md)。

### 2. `[OPEN]` 物理按键到菜单导航仍阻塞（P1）

- 物理输入线 → 任务 17 主循环 `0x137B12` → `0x138A2C` 打包 `DEE1/DEA4` 逐键复算一致；
  按 OK（线 `0x02`）得 `DEA4=0x04000000`；但事件环状态机 `0x137ED4`/`0x1382BE`、入队
  `0x138C72`、出队 `0x138CA0`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽全 0、
  `C=0`、FB0 全零 md5 不变；按 OK 仍无界面变化（matrix 84/84、nav2 15/15 回归不变）。
- `sem14` 对象存在但无等待者（boot `0x408F4` 已建，空等待队列、count=0）；任务 7
  `TCB+0x14=0xA2A05E1C` 是 flag12 等待掩码而非栈数据。
- **即时闸门**：状态机 A 入口两道 `ref_tsk` 闸 `0x13852A`(T19)/`0x13850C`(T22)；运行期
  T19(TCB `0x68000454`)、T22(TCB `0x680004D8`) 的 `TCB+8` 均为 `0x00000010`（dormant），
  挡住状态机 A。四个门控字节 `C61C/D4DC/5AAE/705A` 在启动与按键期间无非零写。
- **上游未闭环（Round 18 修正自然启动基线）**：按 `probe_natural_boot_tasks.py` 推荐组合
  （`D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1
  D300_DUAL60_STATUS=0x8C`、`D300_KEY=1`、`-global fr-cpu.tick-every=10000`，不用
  `D300_CF`/`D300_TIMER_*`）重跑 idle/press 两轮（12.80M/11.66M 步，均未截断）完整复现自然启动
  基线：T7 入口 `0x175192` 命中 1（step 384,447），进入 `0x175270 twai_flg(12,0xA2A05E1C,OR=2)`
  等待（命中 2，首达 446,702）；TCB `0x68000244` state `0x00100004`、waiptn `0xA2A05E1C`、
  backptr `0x68000968`（flag12 对象）；T5 入口 `0x12DFAE` 1，TCB `0x680001EC` WAITING；
  T19/T22 TCB 仍 `0x10` dormant，入口 `0x1963EC`/`0x242DA0` 0 命中。**窗口内 T7 未被唤醒**：
  `0x1756FE`（pol bit5）、`0x175714`、间接 `0x1961E0`、starter `0x19636A`/`0x1963AE`、T22
  网关/八调用者/launcher、命令调度链 `0x16BDA8`/`0x167EC0`/`0x1680A6`/`0x1646A8` 全部 0 命中。
  flag12 位图 `0x68000970` 基线=末态 `0x1`（仅 bit0），bit5(0x20) 未置位；按 OK（线 `0x02`）
  两轮状态完全一致。静态复核：命令表 `0x1CA080→0x167EC0`（0x100C）、`0x1CA030→0x1646A8`
  （0x1002）；0x100C handler 需 `r4==2` 且 `[0x9F5A106B]==2` 才到 `0x1680A6 set_flg(12,0x30)`；
  `0x175708 bne` 目标 = `0x175714`，但 `pol_flg` 返回极性仍待 T7 越过 `0x1756FE` 后由 trace 定论；
  命令 0x100C/0x1002 投递者未定位（GP 块 `0x9F59EE68` 末态全 0，队列锚点无入队写）。
- **Round 19 静态全表 + 长窗口复核（`r19_key_flag12_src.md`，22 PASS / 0 FAIL / 178 INFO）**：
  24 个 `set_flg(12, 掩码交集)` 站点（17 外部立即数 + 7 个 T7 自踢 + 1 reg-mode 核定站点
  `0x1680B2`）在两轮长 trace（idle 39.98M 步、press 32.87M 步，均 < 40M 上限未截断）全部 0 命中；
  112 向量 ISR 体内无任何 `set_flg(12,*)` 站点（ISR 发出的 set_flg 针对 flag 17/5/3/4/6），
  **不存在比 0x100C handler 更早的 ISR 直连置位路径**；GP+0x62 命令码 4 处直接地址引用均为读侧，
  命令码写入走收帧拷贝 `0x16F020` 帧头+6 路径；QUEUE_A `0x9F58D088` 0 处直接 `ldi:32`，
  QUEUE_B `0x9F58D078` 72 处引用（启发式 2 写 `0x16503E/0x174BE4`）。两轮受理 vec 仅
  `0x18/0x3F/0x2C`，`0x2B/0x37/0x38`（GP+0x48 块）仍 0 受理；flag12 位图保持 `0x1`、T7
  `state 0x100004/waiptn 0xA2A05E1C/wfmode 2`、T19/T22 dormant，按 OK 状态不变。
- **Round 20 命令帧收帧链（`r20_key_flag12.md`，42 PASS / 0 FAIL / 260 INFO；idle 39.83M /
  press 33.13M / stub_frame 34.20M / stub_byte 35.83M 均 < 40M 未截断）**：GP 收帧链静态闭合
  `0x1641C4→0x1641F2→0x16F2F2→0x16426A→0x16F020→0x1642BC(cmd&0xFF00==0x1000)→0x164316→
  0x16BDA8→表 0x1CA028（8B/项，18 项 0x1001..0x100F/0x1014..0x1016）`；`0x100C→0x167EC0`、
  `0x1002→0x1646A8`；帧头+6 u16=命令码 `GP+0x62`。**既有模型无入口能把 GP 命令帧自然投递**：
  SER50/EXPEED 只有 reply 位、FW_PEER 仅 `0xD44B`、CTR5C socket 接另一套 IPC 簇（`0x12E/0x12F`，
  静态 xref 与 GP 链无交叉调用）；stub_frame/stub_byte 对照实测 GP 链 12 站 0 命中、
  `GP+0x62=0x0000`。断点：①收帧触发源未激活（vec `0x37/0x38` 0 受理、信号量 `0x9F59EFB0`
  未唤醒、`0x65000000` 状态块未映射读 0）；②`A106B=0x00`（期望 2；直接写者仅 `0x170818→0`、
  `0x170838→1`，间接写仍未定位）。QUEUE_B 写者 `0x16503E`（入队）/`0x174BE4`；T7 四轮恒 WAITING。
- **Round 21-C 服务任务/收帧源复核（`r21_key_flag12.md`，14 PASS / 0 FAIL / 21 INFO + 4 STATIC，idle 33.91M/40M 未截断）**：**服务任务归属闭合**——GP 循环函数头 `0x1641B0`（循环顶 `0x1641C4`）唯一 `ldi:32` 引用在 `0x170A72`（call），备选 `0x17383C` 唯一引用在 `0x170A7C`，两处均在 **tid8 任务入口 `0x170A64`** 内；任务表 `0x54C00`（28 项×0x1C）k=7：TCB `0x68000270`、tid=8、entry `0x170A64`、栈 `0x9F807AA4`；入口判 `[0x9F59EE68]==1` 选 `0x1641B0` 否则 `0x17383C`。**vec 0x37/0x38** ISR `0x172E9E/0x172F2A` 共享 helper `0x4049E`（测直页 `0x4F` bit2；非 0 写 MMIO `0x40070012=0xC0`、`0x4007000E=0x2083`、直页 `0x482=0x23`），锚控制块 `0x9F59EF50`（`+0x20=0x9F59EF70`、`+0x40=0x9F59EFB0`），按状态字 2/3 分支读字段并碰 `0x65000184/0x65000000`，错误路径 `int 0x40` r4=0xD；模型 C 源码无 0x37/0x38 字面量 raise，外设身份无直接 MMIO 证据不下结论。**`0x65000000`**：32 处 `ldi:32` 引用（28 读/4 其他/0 立即数直写），偏移 `0x00/0x180/0x184/0x18C/0x1C0`，与 docs V62 口径一致（固件自维护状态块、QEMU 未映射读 0），不匹配任何既有模型 MMIO 基址。**`A106B`** 立即数 `stb` 写者仅 `0x170818→0`/`0x170838→1`/`0x198038→0`，邻域无 word/halfword 宽写覆盖 `0x6B`，动态 watch 另见间接写 `0x170A52`（值 0）；**写 2 的 ROM 路径未定位**。`0x167EC0` 双门控 `0x16808E cmp#2 r4`→`bne` 与 `0x168092 ldi A106B`→`cmp#2 r0`→`bne:d`，通过才 `0x1680A6 int 0x40 set_flg(12,0x30)`；r4 与检索例程 `0x196C2A`（表 `0x9F5B62F8`、+4 步长、上界 0x18=6 槽）相关，`r4==2` 语义未闭合。动态 idle：受理仅 `0x18=3141/0x3F=1493/0x2C=1`，`0x37/0x38=0`，`A106B=0`、GP 命令码 0、信号量块 `0x9F59EF70/0x9F59EFB0` 全 0、状态块 5 抽样 0、tid8 TCB state `0x10` dormant，8 个观测站点全 0 命中。边界：ICR `0x467/0x468` 直页级别/使能未快照，tid8 启动/唤醒站点与 `[0x9F59EE68]==1` 置位者未定位。
- **Round 22-B tid8 激活链/EE68 置位者/A106B=2/vec 0x37-0x38 外设（`r22_key_flag12.md`，23 PASS / 0 FAIL / 23 INFO + 2 STATIC，idle 14,997,492 步 < 15M 未截断）**：tid8 任务表 k=7 TCB `0x68000270`、tid 8、入口 `0x170A64`、栈 `0x9F807AA4`；ROM 内唯一 `sta_tsk(8,0)`@`0x170866`（函数 `0x170672` 内），无 `wup_tsk(8)`、无 `rsm_tsk(8)`，`ter_tsk(8)`@`0x1708F6`（函数 `0x170882` 内）。`0x170672` 先 `ref_tsk(8)`@`0x170692`（状态≠`0x10` 则跳 `0x17087E`）再 `sta_tsk(8,0)`；`0x170882` 先 `ref_tsk(8)`（dormant 则跳 `0x170A48`），否则 `wai_flg(12,0x1000000,2)` 后 `ter_tsk(8)`。两函数在 ROM 内无相对调用边、无 32 位函数指针（静态派发者未定位，属运行期回调/消息表派发）。**EE68**（`0x9F59EE68`）：8 处立即数基址写全为清零，153 处读；唯一条件置 1 站点 `0x1706D2`（`stb r8,r4`），门控 `0x9F595AB0` bit1（`bne` 延迟槽 `r4=1`，否则 `r4=0`），非 tid8 自置。**A106B=2 仍未定位**：直接 `stb` 写者仅 `0x170818←0`、`0x170838←1`、`0x198038←0`，ROM 内无值=2 的直接字节写、无覆盖 `0x68..0x6B` 的 32 位宽写；两个 `cmp#2` 门控 `0x168092`（`0x100C` 处理器 `0x167EC0` 内）、`0x1961F6`（T7 链 `0x1961E0` 后）。动态 idle watch 仅见同值 0 写：`pc=0x40384`（启动清零）、`pc=0x198038`、`pc=0x170A52`（tid8 入口前 DP 相对清零，静态 `ldi:32` 扫描漏检，R21-C 曾记为间接写），idle 下 A106B 全程 0，值 2 仅在非 idle 触发路径产生。**vec 0x37/0x38**：向量表 `0xEFF20→0x172E9E`、`0xEFF1C→0x172F2A`；共享 helper `0x4049E` 写 `0x40070012=0xC0`、`0x4007000E=0x2083`、直页 `0x482=0x23`；QEMU `hw/fr` C 对 `0x4007xxxx`/`0x6500xxxx` 0 引用，frbox `ctrl40` 稀疏窗口覆盖 `0x40000000–0x40FFFFFF` 但 `0x400700xx` 无解码、读回 0、不产生中断。动态 idle 快照：EE68=EE64=A106B=锚块 `0x9F59EF50`=0x00；T8 TCB `state=0x10` dormant、`wfmode=0`、`waiptn=0xFFFFFFFF`；PC 命中 `0x170882`=1、`0x4049E`=1，其余（`0x170672/0x170866/0x1708F6/0x170A64/0x1641B0/0x17383C/0x172E9E/0x172F2A/0x196C2A`）全 0。**最小模型缺口**：`0x40070000` 半字寄存器面（+0x0E/+0x12，bit7 忙位）+ 完成时 vec 0x37/0x38 请求中断；外设类型（传输/DMA/传感定时）静态不能定性，证据不足不落模型。
- **Round 23-B B 侧 0x40070000 设备默认关最小模型落地（`r23_dev700.md`，20 PASS / 0 FAIL / 48 INFO + 1 STATIC，`D300_B_DEV700` 默认关基线 14,997,492 步未截断）**：静态复核 vec 0x37/0x38 向量表（`0xEFF20→0x172E9E`、`0xEFF1C→0x172F2A`）、helper `0x4049E`（前置门控直页 `0x4F` bit1；写 `+0x12=0xC0`、`+0x0E=0x2083`、直页 `0x482=0x23`；**R24 静态复核更正：`0x0404A4 bne→0x0404AA` 为 bit1=1 早退分支，跳过后续 `0x40070012=0xC0` 写块，原记“bit1=0 提前返回”极性相反**）、19 项启动半字初始化表、29 个 `0x4007xxxx` 站点；`+0x12` bit7(0x80)/bit15(0x8000) 为两路忙/完成位，固件置位后轮询到设备清 0（bit7 轮询站点 `0x136040/0x1A506A/0x1A52AA/0x1A53BA/0x1A540E/0x1A7368/0x1A747C`，bit15 置位轮询 `0x1A50A6/0x1A53EA` 路径）；`0x65000000` 状态块由 ISR 后置消费，与本寄存器面无直接写关系；外设类型（DMA/传输/传感定时）静态不可证，模型不猜。实现：`qemu-fr/hw/fr/nikon_d300.c` 新增 `d300_add_dev700`（+206 行），仅 `D300_B_DEV700=1` 时挂载 `0x40070000/0x100` 半字窗口（大端、影子寄存器回读、忙位上升沿挂虚拟定时器、到期清位并 `fr_request_irq(vec 0x37/0x38, lvl 0x18)`；诊断旋钮 `D300_B_DEV700_VEC/LVL/DELAY/LOG`），默认关不建窗口、既有行为逐位一致；增量编译 `bash qemu-fr/tools/rebuild.sh` 通过（未改 meson/未新增文件）。动态：默认关与 R22-B 基线逐位一致（vec 0x37/0x38 受理 0、tid8 `0x10`、EE68/A106B/锚块 0）；默认开窗口注册成功、启动初始化写入被影子接收并回读吻合（28/38 字节非零），但 idle 基线内 helper 被 `0x4F` bit1 门控（=0），`+0x12` 忙位无上升沿、完成中断未发起、ISR 0 命中、tid8 未拉起。**近似口径**：bit7↔vec 0x37 / bit15↔vec 0x38 绑定、自动清位方式、bit6 含义为近似；遗留：需要能置 `0x4F` bit1=1 并触发 `+0x12` 忙位的夹具闭环完成中断→ISR→tid8 唤醒链路；`r22_key_flag12.py` S8 断言已同步为“0x4007xxxx 仅限 nikon_d300.c 的 D300_B_DEV700 默认关替身”。
- **Round 23-C A106B=2 写者全景 taint 复核（`r23_a106b.md`，12 PASS / 0 FAIL / 33 INFO + 6 STATIC，idle 14,997,492 步 + cf_populated_rw 14,997,606 步均未截断）**：**写者仍未定位**。静态可解析写者仅 3 处（`0x170818←0`、`0x170838←1`、`0x198038←0`），因字面量基址扫描漏掉的 `0x170A52` 已由 R22-B 动态 watch 纳入（仍为清零）；`0x106x` 段无 word/halfword 宽写覆盖 `0x6B`，同页其它立即数基址写者（`0x1F4/0x1FC/0x238/0x23C/0x240/0x284/0x2B2/0xCB8/0xCBC/0xCC8/0xCD0/0xCD8/0xD00/0xD01/0x1360/0x10FC/0x1068`）偏移不可达 `0x6B`。双门控解码：`0x168092`（handler `0x167EC0`，先 `cmp#2 r4` 再读 A106B `cmp#2`，通过后 `set_flg(12,0x30)`）；`0x1961F6`（T7 链，先操作 `0x9F5A0284` 再读 A106B `cmp#2`，通过后置位 `0x9F58DEBE` 位 8，否则走 `0x242B96/0x242B8A` 旁路）。枚举语义：33 个消费者 32 个判 `==2`、1 个（`0x21701A`）判 `==1`，无 `==3/4`；`0`=空闲、`1`=过渡/武装、`2`=活跃/就绪。动态：两组均只看到 A106B 写 3 次全 `00`、值=2 写 0；tid8 `0x10` dormant，门控/handler/入口/检索例程 `0x196C2A`/vec 0x37/0x38/GP 循环 0 命中；对照例仅邻居 `0x9F5A106A` 被 `0x199152` 间接置 `01`。缺口：运行时装载结构指针间接 `stb`（194,580 条索引/间接/相对/后增量 store 静态不可定位）、记录/消息队列/快照表整体回填、未触发的 ISR/任务回调；需真实上游收帧事件（vec 0x37/0x38 受理、tid8 唤醒、传输完成）才能自然走到写者，本轮不足以判为模型缺陷。
- **Round 25-B `0x40070000`（vec 0x37/0x38）完成中断→ISR→tid8 链阻塞定位（`r25_dev700_chain.md`，31 PASS / 0 FAIL / 122 INFO + 1 STATIC，off/on idle 14,997,492 步 < 15M 未截断）**：静态复核 helper `0x4049E` 极性（`0x404A2 btstl #2 [0x4F]` + `0x404A4 bne→0x404AA`，bit1=1 早退；bit1=0 写 `0x40070012=0xC0`/`0x4007000E=0x2083`/直页 `0x482=0x23`）；直接写者 `0x40070012`←`0x401DC`(init 0x0808)/`0x404B8`(0xC0)，`0x4007000E`←`0x40246`(0x0083)/`0x404C4`(0x2083)，`0x482`←`0x400EE`(3)/`0x404CC`(0x23)；9 个轮询站点归入函数入口（bit7 六路/bit15 三路）。**直页 `0x4F` bit1 置位者静态不可解析**：全 ROM 无 GP 相对 store 写 0x4F（`0x40–0x5F` GP 写者仅 0x41/0x40/0x58/0x59/0x5C），idle 快照 `0x4F=0x1A`（bit1=0）、`0x482=0x03`；`0x170672`/`0x170882` 无 ROM 相对调用者与 32 位函数指针（运行期回调/消息表派发）。动态：off/on 自然基线 trace 14,997,492 步未截断，ISR `0x172E9E/0x172F2A`、`0x170672/0x170866`、tid8 入口 `0x170A64`、GP 循环 `0x1641B0/0x1641C4`、EE68/锚块 EF50/EF70/EFB0 全 0，TCB `0x68000270` dormant `0x10`，gate5AB0=0x09（bit1=0）；诊断注入 vec 0x37/0x38 各 1 次后对应 ISR 命中 1、helper 命中 2（基线 1+注入 1）、ISR 链 `0x172E42/0x172E70` 各 1，但 `0x170672` 仍 0、sta_tsk(8) 0、tid8 仍 dormant、状态块 `0x65000000/0x65000184` 读回 0（未走上报分支 `0x172D12`）→ **阻塞在 ISR 受理后、tid8 派发前**；`0x9F595AB0` bit1=0 使 `0x1706C4` 门控不通过，`0x1706D2` 不置 EE68。**边界**：注入组仅为 QEMU 诊断观测（`inject-vec`），不充作自然启动/真机证明；bit7↔0x37/bit15↔0x38 绑定与 W1C 语义为近似；0x6500 状态块模型未映射。
- **Round 26-B `0x40070000` 链更正与派发/门控复核（`r26_dev700_dispatch.md`，42 PASS / 0 FAIL / 311 INFO + 5 STATIC，off/on 自然 14,997,492 步未截断）**：**更正 helper `0x4049E` 流程**——`0x404A2 btstl #2`（bit1）→ `0x404A4 bne` 早退 `0x404AA ret`，未命中路径为 `0x404A6 ldi r13=27 → 0x404A8 dmovh #78 → 0x404AA ret`；写块 `0x404AC`（`+0x12=0xC0`/`+0x0E=0x2083`/`0x482=0x23`）是**独立入口**，无 ROM 相对调用/跳转/32 位指针，R24「bit1=0 落写块」推断未获解码支持。自然 `0x4F=0x1A` 的 bit1 **已为 1**（R25 “bit1=0”为算术笔误），自然 helper 命中 1 次（step 384889）走早退、写块三站点全 0。**更正 gate5AB0 门控位**：`0x1706C4 btstl #1` 掩码 `0x01`=**bit0**（非 bit1），`0x1706C6 bne:d → 0x1706CC` 跳过 `0x1706D2` 写 EE68；唯一 GP 可解析 RMW 写者 `0x178BE8` 位于状态机 `0x17827E`（自身无相对调用者），r8 由 `0x178B96` 从 `0x9F59EED4` 装字、`0x178BE6 call:d→0x21A228`。**派发者仍未定位**：`0x170672/0x170882` 无 ROM 相对调用者/32 位指针，运行期 RAM 只读扫描（`0x68000000..0x68000600`、`0x9F580000..0x9F5A2000`）对 `{0x170672,0x170882,0x170A64,0x1263E0}` 0 命中；tid8 表 k=7 记录 `0x54CC4`（TCB `0x68000270`/入口 `0x170A64`/栈 `0x9F807AA4`），`0x170672/0x170882` 不是任务入口；状态块 `0x65000184` 唯一装载站点 `0x172ECA`（vec37 ISR 内），模型未映射读 0。`0x4F` 扩大普查：位操作/立即数寄存器间接写 0；`dmovb` 写 `0x4F` 5 处（`0x332846/0x524354/0x525A84/0x52BA06/0x53CA8E`）；store 寻址形式 244,342 条不可全静态解析。动态反事实：`poke 4F:0200` OR 幂等（仍 `0x1A`）；`4F:!0200` 改 1 组后终态恢复 `0x1A`、写块仍 0；`cfB` poke 挂 `0x1706BE` 因 setup 函数 `0x170672` 不可达未触发（无 `FR: poke` 行、gate 仍 `0x09`、`0x1706D2` 0、EE68=0）；写性对照（自然 PC `0x4049E` 清 gate bit0 持久化 `0x08`）证明 poke 通道与地址可写、B 失败因 PC 不可达。边界：全部动态为诊断注入/内存反事实；`0x6500` 状态块、`0x4F` 恢复写者、写块入口与派发表编码待后续。
- **Round 27-B 上游/恢复写者与状态块（`r27_dev700_upstream.md`，45 PASS / 0 FAIL / 510 INFO + 16 STATIC，off/on/watch 14,997,492 步未截断）**：派发者扩大普查仍未定位（已排除 u32 直指针、相对分支、16B/8B 成组表 handler；半字/base+offset 表项、1,187 未回收间接调用、运行期回调表留边界）。`watch 0x4F` 等价性对照通过（步数/命中/快照与无 watch 基线一致）→ 恢复写归因有效：自然 `0x4F` 仅 `00→1B@0x40460`、`1B→1A@0x4047A`，poke 清位后恢复路径 `18→1B@0x404A8`、`1B→1A@0x4047A`（**不在**写块 `0x404AC`）。状态块 `0x65000000` 观测窗口已落地为默认关 `D300_B_STAT6500`（`0x190`B：覆盖最高常量偏移 `0x184` 与 max disp `0xFF`，留 `0x0C` 冗余；纯 RAM，无器件语义/中断）；开窗自然启动行为与基线逐位一致（ISR 0 命中、sb 全 0、RAM 可写持久化）；比较状态字实为锚块 `0x9F59EF70`（`0x172EBC ld r4=[r8]`）而非 `0x65000184`（后者是 ==2 分支上报参数地址）；poke `0x9F59EF72:0002`+inject vec37 → `0x172D12`、`0x172ECA` 各 1 命中，但下游 `0x170672/0x170866/0x170A64` 仍 0、TCB 仍 dormant；置 3 未触发 `0x172BEA`（比较读宽/内层 `ldub cmp #1` 门控未闭环）；gate 上游 7 站点自然启动全 0。
- **Round 29-A vec37/vec38 状态字 ==3 分支动态闭环（`r29_dev700_state3_dyn.md`，38 PASS / 0 FAIL / 171 INFO / 8 STATIC，7 例 trace 均 14,997,492 步 < 15M 未截断）**：**字段地址修正 R28 先验**——vec37 `EF70=3` 后须门控字 **`EF78`>0** 才 `call 0x172BEA`；vec38 `EF70=3` 后读字节 **`EFA4`** 字段 `(byte>>1)&3`：==1 还须 `EF78`>0 进 BEA，==2 不经 `EF78` 直达 `0x172DAA`；`EF74` 为读-改-写回累加字，`EFC4` 两路径均不读。修正预置后反事实 `BEA=1/DAA=1` 命中（v2/v3），但 7 例 `0x170672/0x170866/0x1708F6/0x170A64` 全 0、T8 TCB `0x68000270` 仍 `0x10` dormant；`0x170882` 7 例各 1 次为自然背景命中（非本链派发）。`0x65000000/0x65000184` 终态全 0。静态：`BEA→DAA→E70`、`D12→E42` 为帧槽填写/清零叶子，无 `int 0x40`、无间接调用、无直达 tid8 派发；B/A 段 u32 指针、相对分支、178 组 16B/8B 表均无 `0x170672/0x170882`，运行期两 RAM 窗口 u32 指针与半字候选 0，1,187 间接调用未回收 → **派发者仍未定位（OPEN）**。遗留：`EF74/EF94/EF98` 自然写者与 `EFA4` 位定义、`0x17827E` 进入路径、`0x6500` 状态块模型未映射。
- **Round 30-A dev700 锚块/门控状态机/`0x6500` 状态块普查（`r30_dev700_gate_writers.md`，5 PASS / 0 FAIL / 14 INFO / 15 STATIC，自然基线 14,997,492 步未截断）**：锚块 `0x9F59EF50..EFC8` 字段写者——EF70 状态字/EF78 门控字/EF94/EF98 无立即数基址或基址+位移直接写者，EF74 仅 vec37/vec38 两个 ISR RMW 回写（`0x172EEE`/`0x172F74`，EF74=EF74+EF94），EFA4 唯一恢复写站点 `0x171640 btstl`（函数 `0x171184`，另有 `0x1715E8 btsth` 只读）。gate 状态机 `0x17827E` 与兄弟 `0x178B92` 相对 call/恢复间接 call/u32 指针均 0，进入点仍只能在运行期回调槽/未展开间接；助手 `0x242B96` 为 svc 0x40 包装（`0xEC sys_ref_tsk`、`0x0A` 未知名目、`0xE7 sys_ter_tsk`），`0x21A228` 为 gate5AB0 字节 RMW（掩 `0x87` 置 bit3）；`0x1706C4 btstl #1` 测试并置 gate5AB0 bit0，`0x1706D2` 把旧 bit0 镜像写 `EE68`，bit0 上游置位者未闭环。`0x65000000..+0x190` 状态块 13 写/26 读（偏移 `+0x000/+0x008/+0x010/+0x020/+0x070`）；**更正/补记 R29**：BEA 叶子 `0x172BEA` 体内有 2 处 6500 写（`0x172C14` +0x000 OR `0x1000000` 回写、`0x172C1A` +0x020），DAA/D12 链体内 0 写；等待器实际入口 `0x175A82/0x16F25A`（R27 标签偏 0x60/0xE0）；自然基线全 0、gate5AB0=`0x09`、tid8 dormant。
- **Round 25-C 跨机型对照：B 侧 `0x40070000` 设备（`r25_cross_model.md`，目标 2，**确证**）**：D300/D3/D3X/D300S/D700 五个 B 模块 helper 三件套逐站点同构——门控 `btstl #2`（`0x404A2/0x404D8/0x40466/0x404A2/0x404A0`）、`+0x12=0xC0`、`+0x0E=0x2083`、`0x482=0x23`（`0x404B8/C4/CC` 等对应站点）；启动期半字初始化表偏移/初值五机型一致（D3X 仅 `+0x0A/+0x14/+0x1A/+0x20` 四处不同：`0x5092/0x3FFF/0x555A/0x0405`）；`0x4007xxxx` 引用 29–37 处、初始化表 33–42 站点；五个 A 段对 `0x4007xxxx` 0 引用。**设备类别（DMA/传输/传感定时）无字符串或手册旁证，不定性**；`+0x12` 清位方式静态不可区分。
- **方法学陷阱（R18-C 实证）**：把内核 RAM 词 `0x68000970` 挂进 `D300_WATCH` 的 1 字节影子
  窗口会截断/重定向早期内核写，B 启动在 ~191k 步 `reti PC=0 → 0xffffff90` 卡死；内核 RAM
  应改用 GDB 只读快照观测（SDRAM/MMIO 地址可正常挂 watch）。
- 详见 [`r26_dev700_dispatch.md`](results/analysis/r26_dev700_dispatch.md)、[`r25_dev700_chain.md`](results/analysis/r25_dev700_chain.md)、[`r25_cross_model.md`](results/analysis/r25_cross_model.md)、[`r23_dev700.md`](results/analysis/r23_dev700.md)、[`r23_a106b.md`](results/analysis/r23_a106b.md)、[`r22_key_flag12.md`](results/analysis/r22_key_flag12.md)、[`r21_key_flag12.md`](results/analysis/r21_key_flag12.md)、[`r20_key_flag12.md`](results/analysis/r20_key_flag12.md)、
  [`r19_key_flag12_src.md`](results/analysis/r19_key_flag12_src.md)、
  [`r18_key_flag12.md`](results/analysis/r18_key_flag12.md)、
  [`key_physical_nav.md`](results/analysis/key_physical_nav.md)、
  [`key_physical_nav_r2.md`](results/analysis/key_physical_nav_r2.md)、
  [`key_physical_nav_r3.md`](results/analysis/key_physical_nav_r3.md)、
  [`r3_key_gate.md`](results/analysis/r3_key_gate.md)、
  [`r4_t19_chain.md`](results/analysis/r4_t19_chain.md)、
  [`r5_t7_flag12.md`](results/analysis/r5_t7_flag12.md)。

### 3. `[OPEN]` 辅助 DMA 通道只有设备级/模型级验证，运行期未自然驱动（P1）

- `d300_lcd.c` 辅助 DMA 块已补真实固件写序列：aux3 `+0x06` bit `0x8000` 武装 + `+0x02`
  bit `0x4000` GO（`0x4020/0x40A0`）触发；aux1/aux2 `+0x02` `0x4000/0x4004` 触发；保留
  `+0x00` 非 0 写回退（仅旧探针兼容）。
- 回归：`probe_aux_dma_writers.py` **13 PASS + 2 INFO**、`probe_aux_dma_semantics.py`
  **9 PASS + 10 INFO**、`probe_vec25_delay_dma.py` **56 PASS**；R2 自然路径
  `probe_aux_dma_round2.py` **5 PASS + 21 INFO**（12 条链 PC reglog 0/12）。
- **静态可达性（R2，`tools/reach.py --to`，28 任务根）**：aux3 链 5 PC 对全部任务根静态不可达；
  aux1/2 链经任务 2（`0x1200AC`）与任务 4（`0x126454`）函数级可达，`0x14DDE6` 不可达。
- **自然触发尝试**：boot+CF、配方 A（事件 `0x00400000`）、配方 B（事件 `0x00080000`）三场景，
  辅助块 Wa 日志只有启动期零写者留痕，无武装位/GO 命令写；描述符 RAM
  `0x9E6C4900..+0x22100` 非零字 0 条。
- **Round 18 复核（`r18_aux_dma.md`，8 PASS / 0 FAIL / 21 INFO，三场景 trace 20.92M/27.14M/11.23M
  均未截断）**：静态可达性维持 R2（aux3 5 PC 全任务根不可达；aux1/2 6 PC 经 T2 `0x1200AC`/T4 `0x126454`
  函数级可达；`0x14DDE6` 不可达）；A 固件 `A3000111.bin` 对三块 aux/主 DMA 基址零代码引用，且
  `d300-a` 不实例化 dispdone/aux 设备（A 侧“0 条”仅窗口未映射口径）；B 自然启动 T2/T4 入口各
  命中 1 次但下游配置函数分支未走入，aux 块无武装/GO 写、描述符 RAM 非零 0、vec 0x27 受理 0、
  ISR `0x042C9E` 0 命中。命令字位级仅部分推断：`0x4000`=GO、`0x0020`=完成后保留、`0x0080`=
  子路径选择；`0x40` 位与源/目的/长度字段归属仍未证。
- **Round 19 描述符/命令字静态解码（`r19_aux_desc.md`，6 PASS / 0 FAIL / 13 INFO）**：aux3 配置
  函数 `0x150DCE/0x150F66` 与 aux1/2 助手 `0x132986/0x132B4A` 的寄存器写入序列已逐槽还原为
  偏移/位宽/取值来源表（描述符 `+0x04/+0x18/+0x1C/+0x1E` 半字与缓冲指针 `+0x11000/+0x19800/
  +0x22000`），但**源/目的/长度/计数四个语义角色未归位**（三场景描述符 RAM 全 0，无真实样本）。
  命令字位：`0x4000`=GO、`0x8000`=武装（写在状态槽 `+0x06/+0x0A` 而非 `+0x02`）静态+模型一致；
  `0x20/0x80/0x04` 为未证推断；`0x40` 全固件无取值、无证据。`d300_lcd.c` 三块 0x100 影子窗口
  只解释 GO 与武装/状态位，仍是“写命令即完成”零延迟 stub（不取描述符、不搬数据）。配方 A/B
  trace 7.51M/7.71M 步未截断，T2/T4 各 1 命中、12 个链 PC 全 0、vec 0x27 受理 0；aux3 五条链
  对 28 任务根仍不可达。
- **Round 20 描述符写者/门控复核（`r20_aux_desc2.md`，8 PASS / 0 FAIL / 23 INFO，三场景 9.29M /
  7.10M / 5.72M < 40M 未截断）**：aux3 调用者真正入口 `0x158FE4` 登记在 16B 回调描述符表
  `0x1C46C4`（`{0x158FE4, tag 0x980007, argc=8, 0}`，同表 `0x1C46A4/B4/D4`；游走代码
  `0x13EBE6/0x140932`），**不在** `0x1CA080` 的 `0x10xx` 命令表；`0x15B720` 全固件无指针引用，
  `0x142E8C` 仅 `0x2003C2`（未执行区）。`0x04` 位来自帧槽 bit24（`0x132AF4` 掩码 `0x1000000`
  → 写 `0x4004`，否则 `0x4000`）；aux3 写 `+0x02` 后无回读比较。`0x1BC804` 通道基址表
  `[0x400F0000,0x401F0000,0x9F3E2B20]`；缓冲 `0x91F56B00` 代码引用 5 站点。三场景三缓冲窗口
  +邻近缓冲非零字全 0、`D300_WATCH`（`0x9E6C4900` len `0x22100`）0 条 W 记录、vec 0x27 受理 0、
  T2/T4 各 1 命中、自然组门控 `0x1A1B08→0x1A0E80` 断；aux3 候选子系统仍未能钉死（保持 INFO）。
- **Round 21-D 描述符表/维度表解码（`r21_aux_desc3.md`，15 PASS / 0 FAIL / 24 INFO，三场景 9.92M / 7.13M / 7.20M 未截断）**：`0x1C4000` 分派表区间 `0x1C4360..0x1C4C80`、**16B/条共 146 条**，布局 `+0x00` flags、`+0x04` handler、`+0x08` tag、`+0x0C` argc；aux3 邻项（条目基址）`0x1C46A0→0x158E8A/0x960007/4`、`0x1C46B0→0x158F1A/0x970007/8`、`0x1C46C0→0x158FE4/0x980007/8`（即 R20 记的 handler 字段 `0x1C46C4`）、`0x1C46D0→0x1590B8/0x990003/2`；tag 字节 `b2≡0`、`b3∈{1,2,3,4,5,7,8,A}`、`b0/b1` 分组/序号；游走 `0x13EBC2/0x1408E6` 为整 32 位 tag 逐字节相等比较、无位域掩码，精确位域语义未闭合（INFO）。`0x1BCE48` 维度表 9 条三缓冲子项 + 尾项 `0x1BCF44`（每条 `ptr,w1,w2,w3,d1,d2,d3`），维度字=`(宽<<16)|高`：首组 160×96 / 160×120 / 80×120 等小尺寸，尾项 576×288 / 570×375 / 285×375，首项 `w2=0x4B00=160×120`；分辨率对表 `0x1BCD80` 含 640×480（FB/UI）与 4288×2144（传感器半幅），三小缓冲与 FB0/传感器不重合；`w1/w3/步长/行数` 角色未归位。`0x13075C` 两源对象半字 `+0x10/+0x12/+0x14/+0x16` 经助手 `0x132986/0x132B4A` 写帧槽 `+0x10/+0x14/+0x20/+0x24/+0x30/+0x34/+0x40/+0x44/+0x50/+0x54/+0x60/+0x70` 等，源/目的/长度/计数四角色仍未完全归位。ISR `0x042C9E` 交叉核对 PASS：aux3 通道 `0x400B0000` 状态偏移 `+0x06`、完成位 `0x8000`、调度位 `0x200000`（aux1 `0x80000`/aux2 `0x100000`）。字符串无证据把 handler 簇 `0x15807A..0x159D18` 绑定 USB/MTP-PTP/HDMI/成像，aux3 归属维持 INFO/未定；动态三场景 6 开窗缓冲非零字 0、watch 0、vec27 0、walker/handler/ISR/助手全 0 命中。
- **Round 26-C 辅助 DMA 跨机型静态对照（`r26_aux_cross.md`，33 PASS / 0 FAIL / 22 INFO，纯静态；外部 D3/D3X/D300S/D700 固件只读未入库）：五个 B 模块六项目标全部确证同构**——① 通道基址表邻接序列 `[0x400F0000,0x401F0000]`+第三项 RAM 描述符（表址 d300 `0x1BC804`、d3 `0x1C950C`、d3x `0x1CBEB0`、d300s `0x1EF7A0`、d700 `0x1C0604`）；② 16B 分派表四锚点条目（tag `0x960007/0x970007/0x980007/0x990003`，argc 4/8/8/2，handler 各机型落代码区）；③ 维度表打包字（160×96/160×120/80×120 三缓冲 + 尾项 576×288/570×375/285×375）；④ 640×480 分辨率对；⑤ 覆盖三块 aux 基址的 ISR 等价簇（每模块两簇：ISR 轮询簇 + 复位零写簇）；⑥ aux3 两处配置站点（间距跨机型一致 `0x198`，D300 `0x150DD4/0x150F6C`）。tag b0 分组跨机型近乎相同，旁证五模块共用同一内部事件/命令分派表。**A 段负对照**：五个 A 段对三块 aux 基址原始 u32 0 命中（与 R18 一致）。**差异（INFO）**：基址表前邻标志对 D300/D300S `[0x100000,0x200000]` vs D3/D3X/D700 `[0x20000,0x40000]`；4288×2144/3232×1632 仅 D300 邻表检出（D300S 未命中 4288×2144 待核）；第三项 RAM 描述符指针机型相关；aux1/aux2 助手未代码级重建。**外设身份仍 INFO/未定**：成像/预览搬运、USB-MTP-PTP、HDMI 均弱候选，无字符串/手册旁证；`0x20/0x40/0x80` 命令位与描述符源/目的/长度/计数角色无新旁证。本次对照结论仍是静态同构，不改变上述未闭环状态。
- **Round 29-D aux 自然触发门控与 0x1C4000 walker（`r29_aux_gate.md`，13 PASS / 0 FAIL / 24 INFO，三场景 10.05M/6.92M/8.05M 步未截断）**：**断点定位在 T2 链路对象状态门控 `0x1A1B08`**——自然例 T2/T4 入口各 1 命中并走到 `0x1A1B08`（1 次），helper `0x1A36DA` 返回 0（对象状态 top2 位 !=3），经 `0x1A1B34 bne` 走错误出口（`r4=0xFFFFFCD1`），其后 `0x1A0E80/0x1466CC/0x145710` 与 aux12 助手 `0x132986/0x132B4A` 全 0 命中。三场景三块 aux 槽位全 0、无武装/GO 写、描述符/缓冲窗非零字 0、vec 0x27 受理 0、ISR `0x042C9E` 0 命中。静态：16B 分派表 `0x1C4000..0x1C4FF0` 共 **253 条**（R21 旧口径 146 条为子集）；8B 登记表 `0x1C1240+`（walker A `0x13EBC2` 登记 `0x1C1270`/tag `0xA80040`）；两条 walker（A 起点 `0x13E474`，有外部调用者 `0x13FE32/0x1411D8/0x141308/0x14147C`；B 起点 `0x1408D2` 仅自递归）均先调 `0x1421D8` 再整 32 位 tag 逐字节比较；aux3 配置与 walker B 对任务根不可达。未闭环：触发 tag `0x960007/0x970007/0x980007/0x990003` 的事件/命令来源未定位（walker 上游在函数指针表/事件环 ROM 边）；`0x1A1B08` 对象表（基址 `0x8400`，索引 `r9*0x50`）对象基址与状态字段写者未定位（未做 poke 反事实）；aux 外设身份仍未归属。
- **Round 30-D aux 门控对象订正 / 自然门控已走过 / 最小反事实放行（`r30_aux_obj_release.md`，22 PASS / 0 FAIL / 0 INFO / 5 STATIC，nat 11,177,415 / cf 10,390,640 步未截断）**：**订正 R29**——helper `0x1A36DA` 取 `desc=u32[0x8400+ch*0x50]`，读器件状态字节 `u8[desc+0x100]` 的 **bits3..2**（非“对象首字 top2 位”）与 3 比较；门控 `0x1A1B08` 放行条件 = helper 非零 **OR `u8[0x84A2]≠0`**，失败出口 `0x1A1B36`（`r4=0xFFFFFCD1`，清 `[0x84A2]`）；0x84A2 写者 `0x15C868(0)/0x15CBB2(1, 任务21)/0x15CDCE(0)`，`0x84A1` 无 ROM 写者。自然启动：desc0=`0x60000000`、desc1=`0x61000000`，末态 `0x60000100=0x2C`（bits3..2=3）、`0x61000100=0x80`（bits3..2=2）、`[0x84A2]=1`、`[0x84A1]=0`，门控命中 1/helper 4、门后 `0x1A378E/0x1A363A/0x1A37CA/0x1A1C16/0x1A1DEE/0x1A3898/0x1A1E80/0x1A3916` 各 1 → **门控分支自然已走过**，但 aux1/2/3 仅零写、武装/GO 0 次、vec27 0。反事实（poke `desc+0x100` 置 bits3..2=3，诊断激励）与 nat 逐项一致 → 单凭该状态位不能打通武装链；**门后第一处新阻塞** `0x1A3D68` 再读 `desc+0x100` 判 **bits7:6==27(0x1B)**（末态 0/2 不匹配），另有 `0x1A363A` 判 `[0x84A1]==1`（末态 0），固件对 `desc+0x100` 无 store 站点（判器件状态只读寄存器，由模型器件窗 0x60000000/0x61000000 提供）。walker B `0x1408D2` 仍无静态外部调用者；tag `0x960007/0x970007/0x980007/0x990003` 为 `0x1C4000` 表记录，调用点 tag 来自队列消息体字段（entry+0x5C 字、+0x8D 字节移位 OR，掩 `0xFFFFFF0F`），ROM 无常量生成站点。
- **未闭环**：aux3 与 aux1/2 真实外设身份（成像/预览搬运、USB/MTP-PTP、HDMI 候选）未定；
  描述符字段归属（源/目的/长度）与命令字 `0x20/0x40/0x80` 位级含义未解码；描述符缓冲在模型
  RAM 空洞内，已加默认关 `D300_AUX_DESC_RAM=1` 观测窗口；模型仍是“写命令即完成”的零延迟近似。
- 详见 [`r21_aux_desc3.md`](results/analysis/r21_aux_desc3.md)、[`r20_aux_desc2.md`](results/analysis/r20_aux_desc2.md)、
  [`r19_aux_desc.md`](results/analysis/r19_aux_desc.md)、
  [`r18_aux_dma.md`](results/analysis/r18_aux_dma.md)、
  [`aux_dma_semantics.md`](results/analysis/aux_dma_semantics.md)、
  [`aux_dma_round2.md`](results/analysis/aux_dma_round2.md)、
  [`aux_dma_writers.md`](results/analysis/aux_dma_writers.md)、
  [`r5_aux_dma.md`](results/analysis/r5_aux_dma.md)。

### 4. `[OPEN]` 外设时序与硬件细节仍是近似模型（P2）

- **串口（SER50/UART）**：已有寄存器/位边沿/事件与应答桩，A-CPU UART0/1/3 有 7/7 回归
  （UART3 4 字节逐字节 vec `0x24` IRQ）；`D300_SER50_BAUD=1` 为默认关的模型级位时序层，
  `probe_ser50_baud_timing.py` **8/8 PASS**。**仍开放**：未做脱离客户机 CLK 的自主逐位波形引擎；
  未建模停止位；位周期是模型旋钮，帧时长由客户机节拍决定；稀疏边沿下看门狗可误报；
  A-CPU UART BGR 分频仅记日志、未参与移位/完成时序。
- **SER50 固件引用核对**：`B3000111.bin` 共 93 处 `ldi:32` 引用 `0x50000000..0x50000020` /
  `0x50000100..0x50000110`，无标准异步 UART 波特率分频寄存器证据，维持 `D300_SER50_BAUD_HZ`
  为显式模型旋钮。
- **显示/DMA 完成延迟**：`D300_DISP_DONE_DELAY_US`/`D300_DISP_DMA_DELAY_US` 是虚拟时钟定时器
  近似，忙中重装/写 0 取消/reset 取消已验证，不等于真实硬件总线时序。
- **CTR5C 节拍**：1ms 轮询 + 200us 字节间隔是模型节拍，不是波特率级时序。
- **EXPEED**：`0x70000000` 段与位串行/端口影子有模型和取证；真实 EXPEED 芯片内部状态机/像素
  管线未做硅级建模，B↔EXPEED 硬件对话仍是替身/近似。
- **Flash 型号**：固件只核对高 16 位厂商 ID `0x00BF`，真实硅型号未确认；Spansion profile 为
  可配置器件假设（默认关）。
- 详见 [`ser50_baud_timing.md`](results/analysis/ser50_baud_timing.md)。

### 5. `[OPEN]` Flash/升级链路剩余的验证边界（P2）

- 已覆盖：整颗 8MB flash 模型、无替身整体 `0x17AC50` 升级、SST/Spansion profile、故障/掉电/
  负路径（全流程 12/12、Spansion 15/15、Spansion ac50 28/28、SST/Spansion faults 均 5/5、
  negative 80/80、Flash 98/98；已全部恢复为硬断言）。
- **已定位的 Spansion 故障回归根因**：`probe_fw_update_faults.py` 原默认 `timeout_s=25.0`
  偏短，7MB 编程尾声被截断，表现为停在 `0x9F58C27C` 的“偶发失败”；叠加 `d300_flash.c`
  的 JEDEC DQ7# 取反修复与覆写前恢复保护，`timeout_s` 调至 60s 后连续 2 轮 5/5 PASS（`RC=0`，
  `pc=0x9f58bf88`，`warns=0`）。SST 默认 5/5、Flash 98/98、长忙 13/13 均通过。
- **R2 补充**：失败路径有限重试、`svc -8/-7` 为临界区锁/解锁非错误码；上 1MB 记录区全 0xFF、
  无旧固件整份回拷（`probe_fw_failure_rollback.py` 6/6）；长忙 0.5s/60us 按虚拟时钟到期落盘
  （`probe_flash_longbusy.py` 13/13）；CIS tuple 0x22 默认关替身（d442 正/负对照 28/28）。
- **仍未验证（保留 OPEN）**：① 真机 CF 卡是否含 `0x22` tuple 未做硬件读取；② 真机失败后
  错误记录区/坏块表/UI 上报与固件回滚逻辑未建模（“不写记录区、不回拷”目前仅模型侧断言）；
  ③ 64s 级整片擦除端到端未跑。
- 详见 [`flash_upgrade_round2.md`](results/analysis/flash_upgrade_round2.md)、
  [`spansion_fw_update_faults.md`](results/analysis/spansion_fw_update_faults.md)、
  [`d442_event22_chain.md`](results/analysis/d442_event22_chain.md)。

### 6. `[OPEN]` RealOS 自然启动仍未覆盖全部任务/路径（P2）

- 推荐自然启动组合为 **18/29 任务**运行（17 等待态 + 空闲 Task 29）。
  `probe_natural_boot_tasks.py` **9 PASS / 0 FAIL / 1 INFO**。
- `alive=18`：任务 1,2,3,4,5,6,7,9,10,11,16,17,20,21,26,27,28,29；`dormant=11`（入口命中 0）：
  **8,12,13,14,15,18,19,22,23,24,25**。
- 等待态阻塞对象：flag6 族 T4/T6/T9/T10/T11/T27/T28；flag3 T5/T17/T26；flag5 T3、flag8 T1、
  flag12 T7、flag17 T16、flag14 T20；信号量 T2=sem21、T21=sem24。
- **两条模型缺口（代码级证据）**：① flag6 显示/采集族无生产者：全 ROM 实扫
  `sys_set_flg(6, ...)` 共 68 处，自然启动均未命中；置位 flag6 的 ISR `0x1E/0x1F/0x27`
  自然启动 0 受理。② 显示队列生产端缺失：T24 活动队列唯一入队站点 `0x198B88` 0 命中；
  vec `0x2B/0x37/0x38` 全 0 受理。
- **SER50 `0x50000104` bit4/bit5 边沿模型**：默认关 `D300_SER50_STS104_IRQ=1`（配
  `_EDGE_BIT`/`_EDGE_MS`/`_LVL`）实现 bit4/bit5 上升沿请求 vec `0x1E/0x1F`、下降沿撤销；
  `probe_r4_ser50_edge.py` 15 PASS、`probe_r5_ser50_bit3.py` 9 PASS（`EDGE_MS=151` 避开 tick
  整点，避免同级抢占假阴性；C=`0x08`、D=`0x04`）。**边界**：STUB 刺激不是自然事件；
  `C61C` bit5/7、`0x9F58C747`、`0x9F58C610` 未由器件侧写出，不声称 flag6 已置位或任务已唤醒。
- **dormant 启动站点已定位**：T8=`0x170866`、T18=`0x17306A`、T19=`0x1963AE`、T22=`0x242B92`、
  T23=`0x1F4E32/0x1F51FA/0x1F5468`、T24=`0x1985B2`、T25=`0x19600E`；T12–T15 由表驱动启动器
  `0x130B2C` 批量拉起（`0x1BD070=[12,13]`、`0x1BD068=[14,15]`）。历史 V90–V104 的 frbox
  任务图谱/表驱动启动结论在归档中；QEMU 侧仍需逐个用真实外设事件打通，不能用“门控字节可见/
  探针可达”代替自然事件链验证。
- 详见 [`natural_boot_tasks_round2.md`](results/analysis/natural_boot_tasks_round2.md)、
  [`r3_dormant_sites.md`](results/analysis/r3_dormant_sites.md)、
  [`r3_b_flag6.md`](results/analysis/r3_b_flag6.md)、
  [`r4_ser50_edge.md`](results/analysis/r4_ser50_edge.md)、
  [`r5_ser50_bit3.md`](results/analysis/r5_ser50_bit3.md)。

### 7. `[BOUNDARY]` 测试夹具、替身与观测口径（不冒充规格证明）

- **共模契约**：Oracle↔QEMU 的 35/35 逐位一致包含历史上两侧一起修到同一手册口径的设备细节
  （如 `PrioEncoder`、`dev_serial` SSR），只能说明一致，不等于独立规格证据；独立证据以手册
  定向测试与带反向对照的器件 gate 为准。
- **替身/夹具**：`D300_FW_PEER`/`D300_FW_DEV`/`D300_DEV5C`、`D300_CF_CIS22`、
  `D300_DUAL60_STATUS`、`D300_EVT`、`D300_CTR5C_SOCK`、`D300_DISP_DONE_IRQ`、
  `D300_DISP_DONE_DELAY_US`、`D300_SER50_BAUD*`、`D300_A_D592`、`D300_A_TICK2`、
  `D300_A_XFER524`/`D300_A_XFER534` 等均为可配置夹具/模型入口；`evtat-set`、`D300_TIMER_TICK`、
  `D300_TICK_INJECT` 等是测试桩。完整环境变量/桩入口清点见
  `results/analysis/artifacts/boundary_audit_round2.json` 与
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)；未文档化项以
  `tools/audit_boundaries.py` 为准（Round 18 实测 `device_vars=121`、`undocumented_device=1`，
  为既有探针 `D300_R5_EXTRA_SCEN`）。这些夹具在结论中仍一律带条件限定，不计入独立规格证据。
  Round 23 实测 `audit_assertions.py` 覆盖 **153 个工具**；Round 24 覆盖 **154 个工具**；Round 25 覆盖 **157 个工具**；Round 26 覆盖 **160 个工具**；Round 27 覆盖 **163 个工具**（0 FAIL / 75 条既有 WARN）；Round 28 覆盖 166、Round 29 覆盖 170、Round 30 覆盖 174、Round 31 覆盖 178、Round 32 覆盖 181、Round 33 覆盖 184、Round 34 覆盖 187、Round 35 覆盖 190、Round 36 覆盖 193、Round 37 覆盖 196、Round 38 覆盖 199、Round 39 覆盖 202、Round 40 覆盖 205。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由
  `audit_assertions.py` 拦截（当前 `qemu-fr/tools` **208 个 `.py` 工具 PASS，75 条既有 WARN**
  为清理/轮询/误报等待复核）；`audit_assertions_selftest.py` 以 13 条坏样例 + 7 条合法样例做
  负/正对照；不得再以恒真记录充数。
- **屏幕证据**：180 个上下文/画廊像素用于回归与展示，不代表固件全部约 7MB 代码路径已覆盖；
  早期“覆盖率 0.144%”是 frbox 20M 步采样，已作废且不可作为当前度量。
- **模型自证与替身**：`+0x00` 旧辅助 DMA 触发、CTR5C 整帧/逐字节人工注入帧、
  `d300_ab_bridge.py` 的 `[CODEC/SKELETON]`、`D300_A_TICK2` vec 0x3F 坏槽跑飞路径都不是自然
  固件往返/自然事件证明；`D300_A_AF=1` 是既有默认关器件，R17 探针显式开启；
  `D300_A_XFER524`/`D300_A_XFER534` 是 R18 新增默认关的同构握手**模式近似**器件（非硅级身份
  确认），须在结论中带条件说明；R19 四条线均未新增模型器件/未改 C 源码；Round 22 三条线（R22-A/B/C）同样未改
  `qemu-fr/hw/fr` C/H、未新增模型器件，沿用既有已验二进制，仅新增 3 支只读探针与报告；Round 23-B
  改写 `qemu-fr/hw/fr/nikon_d300.c`（+206 行，仅 `D300_B_DEV700=1` 时挂载 0x40070000 默认关替身）并
  `bash qemu-fr/tools/rebuild.sh` 增量重编，默认关路径与既有二进制逐位一致；R23-A/C 未改 C/H。Round 24
  改写 `qemu-fr/hw/fr/nikon_d300.c` 新增默认关 `D300_A_RLT50`（仅 `D300_A_RLT50=1` 挂 0x0050..0x0057
  重载定时器替身，旋钮 `_VEC/_LVL/_DELAY_US/_LOG`）并增量重编；`D300_A_RLT50`、`D300_A_TICK2` 与手工
  UART 帧均为诊断激励，不是自然事件证明。Round 25 三支探针（R25-A/B/C）**均未改 C/H、未重建、未新增模型器件**：
  R25-A 动态用 R24 既有诊断激励（`D300_A_RLT50` + `D300_A_TICK2` + 手工 UART1/UART3 帧）做只读观测；R25-B 的
  `inj37/inj38` 为 QEMU `inject-vec` 诊断注入，不充自然启动；R25-C 为纯静态跨机型对照（外部 D3/D3X/D300S/D700
  固件只读、未复制进仓库），外设名称一律不定性。Round 26 三支探针（R26-A/B/C）**同样未改 C/H、未重建、未新增模型器件**：
  R26-A 用既有 `fr-cpu.poke-*` 在 `0x0ACC84` 做内存反事实清 `0x41A56` bit3（并记录诊断 helper 指令执行后语义）；
  R26-B 的 `poke/inject-vec` 为 QEMU 诊断激励；R26-C 为纯静态跨机型对照（外部固件只读、未入库）。Round 27 改写 `qemu-fr/hw/fr/nikon_d300.c` 新增默认关观测窗口 `D300_B_STAT6500`（仅 `D300_B_STAT6500=1` 时映射 `0x65000000+0x190` 纯 RAM，无器件语义/中断、默认关不建窗口，已增量重编并通过全量 gate）；R27-A/C 未改 C/H；R27-A 的 `cf_aa`（live-cmd 写 `AA AA AA`）与 R27-C 的计数 poke、R27-B 的 `watch/poke/inject-vec` 均为 QEMU 诊断激励/内存反事实，不充自然启动或真机证明；状态块窗口观测不可表述为器件模型。Round 28 三支探针（R28-A/B/C）**均未改 C/H、未重建、未新增模型器件**：R28-A 的 `AA AA AA` live-cmd 直写与自然帧头失败对照、R28-C 的 `diag_full_long`/替身通道、R28-B 的静态-only 结论都在边界内；Round 29 四支探针（R29-A/B/C/D）同样**未改 C/H、未重建、未新增模型器件**：R29-A 的 `inject-vec`/`poke-set`（门控字 `EF78`/字节字段 `EFA4`/状态字预置）与 7 例动态均为诊断激励/内存反事实；R29-B 的 RLT50+TICK2+手工 UART3 帧（含 `01 00 AA AA AA` 成功路径）与 `0x0ACC84` poke 清位均为诊断激励，虽经真实固件拷贝/校验/handler 链路但不代表自然协议帧或真机；R29-C 的替身对照与 `cfa_hold_bit2` poke 反事实不充自然证明；R29-D 两配方沿用 `call-on-pc/poke-on-pc/evtat-on-pc/evt2-vecs` 模型钩子，不充自然启动证明。Round 30 四支探针（R30-A/B/C/D）同样**未改 C/H、未重建、未新增模型器件**：R30-A 仅一例自然只读快照（GDB，无 inject/poke/watch）；R30-B 的 RLT50/TICK2/手工 UART3 帧/poke 清位与 `D300_WATCH=0x3F8D0` 影子区（开/关等价性对照通过）均为诊断激励/内存反事实；R30-C 的 `diag_*` 对照沿用 RLT50/TICK2 替身（未挂 gdb 软断点，避免单步屏蔽中断扭曲定时器时序）；R30-D 的 nat/cf 两例为自然配方 + M 包预置/poke-on-pc 反事实（诊断激励），不充自然启动或真机证明。Round 31 四支探针（R31-A/B/C/D）同样**未改 C/H、未重建、未新增模型器件**：R31-A 的 RLT50/TICK2/手工 UART3 三帧/poke 与 reglog 现场均为诊断激励；R31-B 两例为自然启动只读（12 个观测 PC、0x6500/AB0 快照），poke bit0 为诊断反事实；R31-C 的 `natural_xfer` 为自然配方，`diag_full_long/diag_no_both` 为 RLT50/TICK2 诊断激励；R31-D 的 nat 为自然配方，`cf84a1/cfdesc` 为 preset/poke 反事实，`watchb` 为监视模型边界例（均不充自然启动或真机证明）。Round 32 为轻量静态轮：四路取证子任务预算耗尽中止（无探针、无 QEMU 运行、无动态实证，如实记录），无 C/H 改动；`r32_static_tables.md` 为纯静态字节解析（表项与表边界立即数），候选 walker 段仅列为未闭环线索，不充动态证明。Round 33 三支窄化单问探针（R33-A/B/C）同样未改 C/H、未重建：R33-A 与 R33-B 动态数据来自 R31 repro_base / baseline 工件回放（0 例新 QEMU 运行），R33-C 为 1 例自然配方 + `poke-set 84A0:0001` @ `0x1A3656` 诊断反事实（不充自然启动证明）。Round 34 三支窄化单问探针（R34-A/B/C）同样 **未改 C/H、未重建**：R34-A 为 1 例 poke-on-pc `84A0:0001` @ `0x1A3656` 诊断反事实（自然例对照只读复用 R31 工件），R34-B 为 R31 repro_base 工件回放（0 例新 QEMU），R34-C 为 1 例自然配方只读快照（GDB 断点登记/只读快照不写内存）；均不充自然启动或真机证明。Round 35 三支探针（R35-A/B/C）同样 **未改 C/H、未重建**：R35-A 为 1 例 poke-on-pc `84A0:0001` @ `0x1A3656` 诊断反事实（10,635,038 步，自然例对照只读复用 R31 工件），R35-B 为 R31/R34 工件回放（0 例新 QEMU），R35-C 为纯静态 + R33/R34 工件回放（0 例新 QEMU）；均不充自然启动或真机证明。Round 36 三支探针（R36-A/B/C）同样 **未改 C/H、未重建**：R36-A 为 1 例 poke-on-pc `84A0:0001` @ `0x1A3656` 诊断反事实（10,509,314 步，自然例对照只读复用 R31 工件），R36-B 为 R31/R34/R35 工件回放（0 例新 QEMU），R36-C 为纯静态 + R31 工件回放（0 例新 QEMU）；均不充自然启动或真机证明。Round 37 三支探针（R37-A/B/C）同样 **未改 C/H、未重建**：R37-A 为 1 例无 poke 自然启动只读采样（10,826,069 步，dumpmem/GDB 读），R37-B 为 1 例 R31 repro_base 配方诊断激励运行（14,999,941 步，未截断），R37-C 为 R31 工件回放 + 1 例全窗 watch 诊断激励运行（14,998,768 步，未截断）；均不充自然启动或真机证明。Round 38 三支探针（R38-A/B/C）同样 **未改 C/H、未重建**：R38-A 为 1 例 `inject-vec 0x19` @step 1,500,000 + 槽 `0x3F040` 半字 OR 预置 `0x0AD430` 的诊断激励/内存反事实运行（14,999,981 步，未截断；gdbstub `M` 包写槽在模型落到的 backing 与 CPU/dumpmem 读取路径不可见，改用模型 `inject-set/inject-set2` 半字 OR 通路），R38-B 为纯静态 + R37-C 工件回放（0 例新 QEMU），R38-C 为纯静态（0 例新 QEMU）；均不充自然启动或真机证明。Round 39 三支探针（R39-A/B/C）同样 **未改 C/H、未重建、0 例新 QEMU**（纯源码只读 + 固件静态 + 既有工件回放）；R39-A 的 `hw/fr` 源码普查只证明模型侧 raise 路径身份，不充硅级外设证明；R39-C 的填充写者为静态译码 + 数值吻合，不算动态闭环。Round 40 三支探针（R40-A/B/C）同样 **未改 C/H、未重建**：R40-A 为 1 例 R31/R37 repro_base 配方 + `D300_WATCH` 影子区 `0x3F5CD` 诊断激励实跑（14,998,761 步，未截断，duration 3s 停），R40-B 与 R40-C 为纯静态 + R31/R37/R38 既有工件回放（0 例新 QEMU）；均不充自然启动或真机证明。

### 8. `[WONTFIX]` 范围外/结构性限制

- 只针对 Nikon D300（A/B 两段 FR 芯片）；其他机型/镜头/EXPEED 真机行为不保证。
- D700 官方 v1.01/v1.02 固件是**明文**大端 FR 固件（不是密文），已补充归档到
  `D300-64GB-FAT32-analysis` 的 `firmware/` 目录并完成 64 GB FAT32 前后版本对比；旧台账
  “D700 固件解不出来/仍是密文”的结论已作废（仅 D300S 官方包是 XOR 容器）。
- 不提供版权固件分发许可保证；`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与
  回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 不承诺周期精确/硅级时序；所有外设延迟、引脚电气特性、模拟成像链路均未完整建模。
- Round 2 边界核对：§一.8 四条均未发现代码/文档越界承诺；旧 D700 密文/覆盖率 0.144%/QEMU
  跑不了等过期声明只存在于历史归档或已校准说明中（详见
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)）。

---

## 二、关键历史结论索引（已修复/已校准，详情见归档）

| 主题 | 当前结论 | 当前证据 |
|---|---|---|
| 运行时迁移 | 早期 NikonEmulator 5 处上游补丁与 frbox 线均已退场；QEMU `qemu-fr` 是唯一运行时 | `README.md`、归档 |
| D700 固件 | 官方 v1.01/v1.02 为明文 FR（非密文）；已归档于 `D300-64GB-FAT32-analysis/firmware/`，用于 64 GB FAT32 before/after 静态对比 | [`D300-64GB-FAT32-analysis`](https://github.com/Pinksert/D300-64GB-FAT32-analysis/tree/main/firmware) |
| 指令语义 | 168/168 编码、A/B 黄金快照 35/35、检查点 13/13 | `README.md`、`gate_all.sh` |
| UI/帧缓冲 | 已映射 VRAM/FB0 并导出 180 个真实屏幕；旧“像素未接上”作废 | `ui_framebuffer.md`、`ui_gallery.html` |
| CF/Flash/升级 | 整颗 8MB 模型 + 真实 `0x17AC50`/记录区/主升级闭环；Spansion profile 可用（默认关） | `fw_update_ac50_context.md`、`spansion_*.md`、`cf-fw-update-chain.md` |
| 显示/DMA 自然入口 | vec 0x25/0x27、屏 261 回调、延迟/忙中重装/reset 已回归 | `ac50_vec25_natural_entry.md`、`vec25_delay_aux_screen261.md` |
| 按键矩阵 | 7 根输入线 + mode2 + ROM 键码表 84/84；R3–R5 收敛到 T19/T22 dormant 与 T7 flag12 闸门，自然导航仍阻塞（见 §1.2） | `key_matrix_full.md`、`key_physical_nav*.md`、`r5_t7_flag12.md` |
| B-CPU IPC/EVT | CTR5C socket 帧口、逐字节 RX/TX 端到端、EVT `0x60/0x61` 锁存已实现并 17/17 PASS；真实链路未通（见 §1.1） | `ctr5c_ipc_byte_mode.md`、`d300_ab_ipc_static_audit.md`、`d300_ab_ipc_round2.md` |
| A 侧 Task1 调度链 | R18 放行 `D300_A_XFER524/534`；R19 定位 Task1 进入 **`wai_flg(9,0xE000,2)`@`0x0815C6`**；R20 证实 `0x3F15C` 25 项 handler 表已由 `0x0AD144` 填表、派发器 `0x0AD112` 仅由 Task8 入口调用；R21 更正 `0x08159A` 等待掩码为 `0x40000`+`0x100`（非 `0x10000`+`0x100`），放行位源 `0x08298E`(`0x40000`)/`0x082774`(`0x100`) 命中 1 且等待后自清 `0x100`，`0x41A66` 零写者（仅读）；R22-A 定位 A 侧任务描述表 `0xFE010`（12 应用任务 + idle），Task8 记录 `0xFE0D4`：入口 `0x0ACC32`、**真实 TCB `0x45B30`**（更正：`0x4699C` 为栈块）已 boot 初始化但保持 `0x10` 休眠，两路创建回调 `0x0ACAFE`/`0x0ACBDA` 经 vec 0x19/0x1A 与 0x13/0x14 槽预填，门控 `0x41A56` bit7/bit6，动态 0 命中；低 4K `0x41/0x43/0x56/0x57` 注册器无模型映射；R23-A 复核 vec 0x13/0x14/0x19/0x1A 在 oracle/QEMU 均无 raise 者（`dev_bits.py` 为合成桩），`0x41A56` 为 16 位字（idle `0x41A56=0x00/0x41A57=0x20`，门控 bit6/bit7=0），端口 RMW 仅还原到掩码层，身份仍未定、不出器件模型；R24 落默认关 `D300_A_RLT50`（`0x0050..0x0057`）并在诊断激励下拉起 Task8→UART3 唤醒返回 `0x0ACC72`；R25-A 定位返回后被 `0x41A56` bit3 闸门导向 path_b `0x0ACD58` 二次休眠（`0x0AD030/0x0AD112/0x082572` 0 命中，帧头 `0x41A66..68` 全 ROM 无写者）；R25-C 跨机型证 RLT50 常量表/端口簇 4 个 A 模块同构 | `r23_a_task8_trigger.md`、`r22_task8_create.md`、`r21_task1_40100.md`、`r20_task1_flag9.md`、`r19_task1_after534.md`、`r18_task1_xfer.md` |
| Task6 flag4/回调槽 | R19/R20 确认 `[0x560]` bit3 无固件/模型写者、无 vec 0x11/0x25 请求源；R20 还原 0x560 簇 5 函数与 `0x3F0E4` 状态机门控；R21 确认 `0x570..0x57F` 属 vec 0x26 独立簇（与 flag4 无关）、`0xF37CA/0xF87D6/0xFB7CA/0xF8678` 是 A 镜像内高块清槽副本（更正“另一核”）、低 4K 候选字节仍无模型 IO 覆盖，自然组全 0 命中；R22-C 复核 oracle 无低 4K 控制器件（`dev_ctrl40.py` 的 `BASE=0x40000000` 与端口 `0x40` 同名巧合）、模型无 `0x11/0x12/0x25/0x26` 请求源、66/66 站点一致，基址/动态组维持全 0，证据不足不落默认关器件；R23-A 复核端口归属仍无旁证（`0x57` 比较常量 `0x04E1/0x1869/0x61A7/0xC34F` 仅形态近定时器/捕获）；R25-C 四个 A 模块 `0x560/0x562/0x563` 站点 11/18/8 一致、伴生端口与兄弟簇共现，仅候选级旁证 | `r23_a_task8_trigger.md`、`r22_flag4_560.md`、`r21_flag4_560.md`、`r20_flag4_560.md`、`r19_flag4_560.md`、`r18_flag4_source.md` |
| 辅助 DMA | 三块窗口/状态位/W1C/vec27 语义与 aux3/aux1/2 写序列已建模；R19 解码字段偏移与命令字（`0x4000`=GO、`0x8000`=武装）；R20 定位 aux3 调用者 `0x158FE4` 登记于回调表；R21 解出 `0x1C4000` 表 146 条/16B 布局、`0x1BCE48` 维度字 `(宽<<16)|高`（160×120 等小尺寸）与 ISR `0x042C9E` 完成/调度位，源/目的/长度/计数四角色与子系统归属仍未定（INFO） | `r21_aux_desc3.md`、`r20_aux_desc2.md`、`r19_aux_desc.md`、`r18_aux_dma.md` |
| 物理按键自然基线 | R19 全表 24 个 `set_flg(12)` 站点 + ISR 体内无 flag12 置位；R20 闭合 GP 收帧链并确认模型无入口投递；R21 定位 GP 循环由 **tid8 任务入口 `0x170A64`** 拉起（任务表 `0x54C00` k=7，TCB `0x68000270`）、vec 0x37/0x38 ISR/`0x65000000` 状态块引用形态、`A106B` 仅 0/1 直接写者（写 2 路径未定位），idle 基线 tid8 dormant、受理 `0x37/0x38=0`；R22-B 定位 ROM 唯一 `sta_tsk(8)`@`0x170866`（`0x170672` 内，无 `wup_tsk/rsm_tsk(8)`）、`ter_tsk(8)`@`0x1708F6`（`0x170882` 内），EE68 唯一条件置 1 站点 `0x1706D2`（门控 `0x9F595AB0` bit1），idle 动态快照 tid8 `0x10`、EE68/A106B/锚块=0、`0x170882`/`0x4049E` 各 1 命中，`0x40070000` 设备为最小模型缺口；R23-B 在 `nikon_d300.c` 落地默认关替身 `D300_B_DEV700`（0x40070000 半字影子 + 忙位上升沿清位并 `fr_request_irq` vec 0x37/0x38 lvl 0x18，+206 行，增量重编），默认关与基线逐位一致，默认开窗口/初始化表回读吻合但 idle 下 `0x4F` bit1=0 无忙位触发，ISR→tid8 链路未闭环；R23-C 全页 taint 复核 A106B=2 仍未定位（写者仅 0/1/0 直接站点，33 消费者 32 判 ==2、1 判 ==1，枚举 0 空闲/1 过渡/2 就绪，194,580 条间接 store 不可定位）；R25-B 复核 helper `0x4F` bit1 早退极性/直接写者/9 轮询站点，诊断注入 vec 0x37/0x38 后 ISR→helper 推进但 `0x170672` 未派发、tid8 仍 `0x10`、`0x4F` bit1 无静态写者；R25-C 确证 `0x40070000` 寄存器面 5 个 B 模块同构 | `r23_dev700.md`、`r23_a106b.md`、`r22_key_flag12.md`、`r21_key_flag12.md`、`r20_key_flag12.md`、`r19_key_flag12_src.md`、`r18_key_flag12.md` |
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
6. **中断向量表倒序**：`TBR + (255 - n) * 4`（B 侧 TBR=0xEFC00，A 侧 TBR=0xFFC00，改错会
   读到非法入口）；正序查会得到无关 ISR。
7. **文字区被读 ≠ 界面变化**：校验必须看事件环/帧缓冲/ISR 命中，不要用“读到了帮助文本”当渲染证据。
8. **CPU 探针插在指令之后**：改“下一条要读的寄存器”要往前挪一条；PC 计数遇到延迟槽会
   出现“11 次 vs 0 次”类假差异。
9. **设备窗口重叠是静默的**：后注册窗口会覆盖邻居；改地址窗口前先查现有 MemoryRegion。
10. **“射箭画靶子”**：`check(..., True)`、`or True`、模型自定入口自证都不算自然行为验证；
    报告里必须明确区分 SPEC/PARITY/BASELINE/STUB 和观测 INFO。
11. **硬件/工具代码同源**：Oracle 与 QEMU 共模契约不能当独立规格；核心结论要给独立静态/手册证据。
12. **trace 窗口不够长会制造假阴性**：R16 用 10M trace 误判 Task1 未续跑，R17 扩到 40M 后推翻；
    报告零命中前必须确认 trace 未截断，并优先用只读长窗口/对照组复核。
13. **内核 RAM 挂字节 watch 会破坏启动**：把 B 侧内核 RAM 词 `0x68000970` 挂进 `D300_WATCH`
    的 1 字节影子窗口会截断早期内核写，boot 在 ~191k 步 `reti PC=0` 后卡死（R18-C 单地址
    bisect 定位）；内核 RAM 用 GDB 只读快照，勿挂 watch。
14. **诊断钩子是“指令执行后”语义**：`translate.c fr_tr_translate_insn` 把 `dumpmem/reglog/pslog/splog/poke`
    等 helper 的 `gen_helper_*` 放在 `decode_insnN()` 之后，`-global fr-cpu.poke-on-pc=<PC>` 的清位发生在该 PC 指令
    执行完之后（对 `btstl`/`bne` 类判定来不及）；要影响某条指令，锚到它的**前一条普通指令**；分支延迟槽 PC 上的
    poke 不触发（R26-A 实测 `0x0ACC8A` groups=0，`0x0ACC84` 有效）。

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

`results/analysis/` 当前含 **164 篇专题报告**（`*.md`，不含 README）+ `ui_gallery.html`
（180 条屏幕索引）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志与 `r3_*`–`r27_*`
子目录）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。完整清单与生成方式见
[`results/analysis/README.md`](results/analysis/README.md) 和 [`results/README.md`](results/README.md)。

---

## 五、历史归档与引用

- [`docs/archive/known-issues-round-log.md`](docs/archive/known-issues-round-log.md)：2026-12-24
  整理前 `KNOWN_ISSUES.md` 全文快照（含 Round 1–17 原始长记录、旧基线与旧 §1.1 全部细节）。
- [`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)：原
  `KNOWN_ISSUES.md` 2026-12-22 整理前全文（KI#1–#422，含 `03-frbox.md` 引用与历史重复条目）。
- 旧文档里的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 指向上述归档；当前活跃问题以本文件为准。
- 相关入口：[`README.md`](README.md) · [`docs/progress-log.md`](docs/progress-log.md) ·
  [`qemu-fr/docs/`](qemu-fr/docs/README.md) · [`results/analysis/README.md`](results/analysis/README.md) ·
  [`docs/README.md`](docs/README.md)。

## Round 28 补充记录（2026-12-25，三路只读取证；未改 C/H、未重建）

- 验证：干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` → **71/71 通过、0 SKIP、0 失败**（`gate_r28.log`）；`audit_assertions.py qemu-fr/tools` → **166 个探针 0 FAIL / 75 条既有 WARN**（新增 3 个探针无新增 WARN）。
- **R28-A（`r28_task8_cmd1aa.md`，44 PASS / 0 FAIL / 19 INFO，3 例 trace 未截断）**：cmd1 handler `0x082572`（46 条指令全解码）只比较帧头 `0x41A66..68` 三字节 == `0xAA`：成功置状态字 A `0x3F0EA` bit3 / B `0x3F5D4` bit7 并 `set_flg(9,0x2000)`；失败清 idx1 handler 槽 `0x3F160`、清状态字位并 `set_flg(9,0x4000)`；不读帧其余字节、不组 TX 应答。全镜像 `0xAA` 立即数仅 9 处（3 处在比较内），无 `0xAAAAAA` 原始三连字节、无向 `0x41952/0x41A66/0x3F8FB` 立即数直写 → `0xAA AA AA` 自然填入路径未闭环。位图 bit1 置位 `0x0ACEA2/0x0ACEDA`、bit2 `0x0AD442`、`0x0ACC50` 清低 bit0..3；`0x41A56` bit5 置位 `0x0ACB20/0x0ACC0A`、`0x41A57` bit5 置位 `0x0AD204`/清 `0x0AD566`。动态（诊断激励/反事实）：poke 放行后自然帧头 `FE 00 00` 走失败块（flg4000=1）；live-cmd 直写 `AA AA AA` 才走成功块（flg2000=1）——不等同自然/真机；三帧注入后 u3_isr=6，但校验段/派发器/handler 只进入一次，第二/三帧停留 RX 缓冲与 ISR 层，再次唤醒 Task8 条件未闭环。遗留：真实成功帧格式、校验段 `0x4184A/0x41A5B/0x41A5E` 条件语义、位图 bit1/2/5 物理事件源、TCB 状态字 `0x10` 语义、`0x3F8FB` 回填路径。
- **R28-C（`r28_flag9_upstream.md`，10 PASS / 0 FAIL / 20 INFO / 5 STATIC，两例 trace 未截断）**：A 侧 timer ISR `0x080588`（vec 0x2B）为大型轮询 ISR，按 `0x3F402..0x3F40D` 线性位域 cascade `btstl/btsth` 门控各段 handler；已建 42+ 条门控映射表。链 B 唯一入口 `0x0808A0`（`0x3F40D` bit2 → `0x0822CE`）；兄弟 bit0 `0x080892→0x0A9822`、bit3 `0x0808AE→0x0824F8`、bit5 `0x0808BC→0x0DDE0C`。动态：`natural_xfer` 受理 `2B=1744/3F=47/23=7/1E=7`，`cb_dec_B=5`、计数 `0x417F8` 8→3、`cb_f4=0/0x08231A=0`、flag9=`0x00040704`；`diag_full_long` 受理 `2B=7141/3F=59/23=7/1E=7/13=6/19=20/24=3`，`cb_dec_B=8`、计数归零、`cb_f4=1/0x08231A=1`、flag9=`0x00048704`；`0x3F40D` bit2 测试进入 自然 14/长例 27、通过派发 自然 5/长例 8，其他 bit0/3/5 两例均 0 派发。第 6–8 次递减与 `0x19/0x13` 替身通道时间共存，但静态无替身直接写 `0x3F40D` bit2 的站点 → 候选未闭环；`0x3F407` 终态均 `0x80`（bit7 handler `0x0AF6C8` 长例 567 次/自然 147 次）。遗留：`0x3F40D` 清位 RMW 站点上下游、替身 handler 挂探针判定自周期 vs 外部、基址+Disp/间接写扫描、`0x3F407` bit7 上游事件类型。
- **R28-B（`r28_dev700_state3.md`，静态-only：18 PASS / 0 FAIL / 0 INFO / 9 STATIC；4 个动态用例未启动）**：vec37/vec38 外层状态字比较均为 32-bit `ld` 相等比较（vec37 `0x172EBC`，vec38 `0x172F56`，锚块 `0x9F59EF70`），无符号扩展/无掩码——R27 读宽边界静态闭环。vec37 `==2 → call:d 0x172D12`，`==3 → 0x172EE2` 递增后须内层计数字（锚块 +0x04 路径）`>0` 才 `call → 0x172BEA`（`0x172EF4 cmp #0; ble` 跳过）；vec38 `==3` 后读内层字节（锚块 `0x9F59EFC4`）字段 `(byte>>1)&3`：`==1 → 0x172BEA`（另需计数字>0）、`==2 → 0x172DAA`，其余落 `int 0x40`；`0x172F82/86` 清该字节 bit1。R27 预置 ==3 未命中 `0x172BEA` 根因是内层计数字（boot 0）/字节字段未预置，不是读宽或极性。`0x172D12` 唯一调用 `0x172E42` 帧槽清零，无 `int 0x40`、无间接调用，静态未见通向 `0x170672/0x170882` 路径；`0x172BEA` 为独立函数入口，体内三处 `call:d` 均回 `0x172DAA`。gate 上游置位链在兄弟函数 `0x178B92`（`call 0x175AE2` r4==0 → `[0x9F59EED0]<15` → `call 0x242B96` → 掩 `0x87` 并入 D0 字段 → `call 0x21A228` → `stb 0x9F595AB0`）；状态机 `0x17827E` 仍无 ROM 相对调用者。遗留：4 个动态预案（`on_stat6500`、`cf37_poke_s2`、`cf37_poke_s3`、`cf38_poke_s3`）未跑，计数字/字节地址待 reglog 实测，派发者 `0x170672/0x170882` 仍未定位（半字低 16 位候选 `0x170672:3/0x170882:5/0x170A64:395`）。
- 本轮三路均只读取证（未改 C/H、未重建 QEMU 二进制）；新增 3 探针、3 报告、3 工件目录；`results/analysis/` 专题报告 157 篇（含 README）、artifacts 目录 83 个。清理：`~/d300work` 仅保留 `B3000112.bin`、`ctx_*`、`gate_*.log`（1.9G → 498M）。

## Round 29 补充记录（2026-12-25，四路只读取证；未改 C/H、未重建）

- 验证：干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` → **71/71 通过、0 SKIP、0 失败（GATE_EXIT=0）**（`gate_r29.log`）；`audit_assertions.py qemu-fr/tools` → **170 个探针 0 FAIL / 75 条既有 WARN**（新增 4 个探针无新增 WARN）；四个新探针 `py_compile` 通过。
- **R29-A（`r29_dev700_state3_dyn.md`，38 PASS / 0 FAIL / 171 INFO / 8 STATIC，7 例 trace 14,997,492 步均未截断）**：vec37 `EF70=3` 后须门控字 `EF78`>0 才 `call 0x172BEA`；vec38 `EF70=3` 后读 `EFA4` 字段 `(byte>>1)&3`（==1 需 `EF78`>0 进 BEA，==2 直达 `0x172DAA`）；**更正 R28 先验字段 `EF74/EFC4` → `EF78/EFA4`**（`EF74` 为 RMW 累加字，`EFC4` 不读）。修正预置后反事实 `BEA=1/DAA=1` 命中，但 `0x170672/0x170866/0x1708F6/0x170A64` 7 例全 0、T8 TCB 仍 `0x10`；`0x170882` 各 1 次为自然背景命中；`0x65000000/0x65000184` 终态全 0。静态 `BEA→DAA→E70`、`D12→E42` 为帧槽叶子，无 `int 0x40`/间接调用/直达 tid8；派发者仍未定位（B/A 段 u32 指针、相对分支、178 组 16B/8B 表、RAM 两窗 u32/半字均 0；1,187 间接调用未回收）。全部 inject/poke 为诊断激励/内存反事实。
- **R29-B（`r29_task8_cmd1validate.md`，26 PASS / 0 FAIL / 30 INFO，四例 trace 36–40M 未截断）**：校验段 `0x0AD030` 五判断（J1 `0x4184A`≤0 早退、J2 表项 b0、J3 计数<表项 b1 置 `0x41A57` bit6 非退出、J4 `0x41A5B`==1 置 bit6、J5 cmd==0x1F 早退），失败均经 `0x0AD0A6→0x0AD0B0`。拷贝簇 `0x0AD700` 同序升序从 RX `0x41954` 拷 3 字节到 `0x41A66`（`01 00 FE`→`FE 00 00`）；UART3 注入 `01 00 AA AA AA`（诊断）→ 帧头 `AA AA AA`、校验/派发/cmd1 各 1、成功站点 `succ_a/succ_b=1`、`flg2000=1`、flg4000=0、镜像 `0x3F8FB..FD=aaaaaa`。回填簇 `0x0A1758` 由 `0x0A157C`（簇 `0x0A156C`，运行时间接槽）唯一调用，`0x3F8D0` bit1=1 才拷贝；**静态无 `0x3F8D0` bit1 置位站点**。位图语义未定；多帧仅消费一次（u3_isr=9 而业务链各 1）阻塞条件未闭环。
- **R29-C（`r29_flag9_upstream.md`，13 PASS / 0 FAIL / 20 INFO / 9 STATIC，6 例 18–40M 未截断）**：`0x3F40D` bit2 置位唯一 `0x08186C`，清位仅 `0x081870`（早退 0 命中）与 `0x0822E4`（长例归零 ack 1 次）；自然例注册后保持 `0x04` 无周期清置；**更正 R28：`0x081BF0 bandl u4=7` 清 bit3 非 bit2**；替身 handler 不引用门控、去 TICK2 后 `cb_dec_b` 仍 5 → 不直接驱动链 B；`0x3F407` bit7 handler `0x0AF6C8` 独立链（递减 `0x458FF` 后置 flag10、清自身 bit7）。遗留：长例尾部 23–40M 多出的 3 次递减事件身份、`0x3F407` bit7 上游与 `0x0E6CC8/CCC/CE0` 归属、基址+Disp/跨函数表/块拷贝写未覆盖。
- **R29-D（`r29_aux_gate.md`，13 PASS / 0 FAIL / 24 INFO，三场景 10.05M/6.92M/8.05M 未截断）**：断点 `0x1A1B08` → helper `0x1A36DA` 返回 0（对象状态 top2 !=3）→ `0x1A1B34 bne` 错误出口 `r4=0xFFFFFCD1`；下游全 0。16B 表 `0x1C4000..0x1C4FF0` 253 条、8B 登记表 `0x1C1240+`；walker A `0x13E474` 有外部调用者，walker B `0x1408D2` 仅自递归；tag 触发源与 `0x1A1B08` 对象表写者未定位。
- 本轮四路均只读取证（未改 C/H、未重建 QEMU 二进制）；新增 4 探针、4 报告、4 工件目录；`results/analysis/` 专题报告 160 篇（另含 README）、artifacts 顶层目录 64 个。清理：`~/d300work` 删除本轮 gate 临时输出/工作目录后仅保留 `B3000112.bin`、`ctx_*`、`gate_*.log`（1.9G → 498M，释放约 1.4G；无残留 qemu-system-fr 进程，仓库 `__pycache__` 已清）。

## Round 30 补充记录（2026-12-25，四路只读取证；未改 C/H、未重建）

- 验证：干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` → **71/71 通过、0 SKIP、0 失败（GATE_EXIT=0）**（`gate_r30.log`）；`audit_assertions.py qemu-fr/tools` → **174 个探针 0 FAIL / 75 条既有 WARN**（新增 4 个探针无新增 WARN）；四个新探针 `py_compile` 通过。
- **R30-A（`r30_dev700_gate_writers.md`，5 PASS / 0 FAIL / 14 INFO / 15 STATIC，自然基线 14,997,492 步未截断）**：锚块字段写者——EF70/EF78/EF94/EF98 无直接写者；EF74 仅 vec37/vec38 ISR RMW 回写（`0x172EEE`/`0x172F74`）；EFA4 唯一恢复写站点 `0x171640 btstl`（函数 `0x171184`），另 `0x1715E8 btsth` 只读。`0x17827E`/`0x178B92` 的相对 call、ldi:32 恢复间接 call、B/A 段 u32 指针均 0（入口仍未定位）；`0x242B96` 为 svc 0x40 包装（`0xEC sys_ref_tsk`/`0x0A` 未知名目/`0xE7 sys_ter_tsk`）、`0x21A228` 为 gate5AB0 字节 RMW；`0x1706C4 btstl #1` 测试并置 bit0、`0x1706D2` 把旧 bit0 镜像写 EE68（bit0 上游置位者未闭环）。`0x6500` 状态块恢复 13 写/26 读（偏移 +0x000/+0x008/+0x010/+0x020/+0x070）；补记 BEA 叶子 2 写（`0x172C14` +0x000 OR `0x1000000`、`0x172C1A` +0x020），DAA/D12 无 6500 写；等待器入口更正 `0x175A82`/`0x16F25A`（R27 标签偏 0x60/0xE0）；自然基线全 0、gate5AB0=`0x09`、tid8 dormant。
- **R30-B（`r30_task8_nextgate.md`，21 PASS / 0 FAIL / 38 INFO / 3 STATIC，三例 trace 39.99M 级未截断）**：`0x3F8D0` bit1 置位者实证定位——watch 唯一非初始化写 step 19,522,894 `00→02`，写指令 PC `0x0AD0C8` 位于通用置位 helper `0x0AD0B0`（`lsl`/`extub`/`orb` 位号参数化置位），唯一 ROM 直接调用者 `0x0AD0A6`（校验段 `0x0AD030` 尾部 `call:d 0x0AD0B0`）；静态直接 RMW 置位站点仍 0（watch 等价性对照通过）。三帧多帧 `pregate_repro`（u3_isr=6/wup8=6/t8_rx=10）：Task8 入口 `0x0ACC32`/gate1/gate2/`0x0AD028` 各 2 次，path_b `0x0ACD58` 1 次，校验段/派发器/cmd1 各 1 次——第一遍 fwd_call→校验→派发→cmd1 失败块，第二遍 path_b 二次休眠，其余唤醒停在 ISR/wup 层；终态 proto u16 `0x4184A=0x0000`、`0x41A5B=0`、`0x41A5E=0`、`0x41A62=0x03`、位图 `2020`，第二遍精确阻塞（计数未重装 vs bit3 未再清）未闭环。位图 9 站点复核（动态命中 `0x0ACB20=2`、`0x0AD442=2`、`0x0ACC50=2`、`0x0AD204=1`，余 0）。**更正 R29**：`0x0A156C` 非运行期 RAM 回调槽——ROM u32 表/终态 RAM 扫描均 0，唯一到达路径为内联 `r12` 分派 `0x09898C ldi:20 r12=0xA156C → 0x098990 call r12`（函数 `0x098924`，调用者 `0x0988E2`；上层簇 `0x0988DE` 无直接 ROM 调用者）。
- **R30-C（`r30_flag9_tail_bit7.md`，10 PASS / 0 FAIL / 17 INFO / 9 STATIC，5 例 trace 22.3–40.0M 未截断）**：长例第 6–8 次递减（5→8）**排除替身抬升**——`diag_no_both`（`accepts19=0/accepts13=0`）38.41M 步仍 `cb_dec_b=8`、计数 `0x417F8` 归零、`0x08231A` 1 次；去 RLT50/去 TICK2 同为 8 次；第 6–8 次落在 24.25M/25.56M/26.96M（全激励 24.41M/25.78M/27.15M），自然基线 22.30M 步/vec2B=1745 只到 5 次、38.0–38.4M/3184–3223 到 8 次 → 归 vec `0x2B` 定时器自然累积（窗口长度效应，间隔约 1.36–1.45M 步；UART3 驱动是否间接贡献未单独隔离）。`0x3F407` bit7 置位 6 处（`0x0AD7FC/0x0AEC2E/0x0AECD6/0x0AEDA2/0x0AF45C/0x0B7FE2`）、清位 6 处（`0x0AD816/0x0AE124/0x0AEE5E/0x0AF030/0x0AF2EC/0x0AF72C`）；`0x458FF` 为倒计时字节、重武装 `0xFA=250`（写者 `0x0AD7BE/0x0AEBC4/0x0AEC84/0x0AED1E/0x0AF436`），handler `0x0AF6C8` 递减归零置 flag10（三掩码 `0x800`/`1`/`0x200`）；ROM 表 `0x0E6CC0..0x0E6CEC` 12 项 u32：`0x0E6CC8=0x0AEBC4`、`0x0E6CCC=0x0AEC84`、`0x0E6CE0=0x0AED1E`，基址 `0x0AEB66`（函数 `0x0AE4B8`），另 `0x0ADEAC` 载入 `0x0AF436`；助手 `0x0B03E4/0x0B05E2` 为有符号半字插值回写（系数 `0xB/0x15`、`asr 5`）。遗留：`0x0AD7BE` 分派入口、表索引来源、助手表基址、bit7 外设事件类型未定。
- **R30-D（`r30_aux_obj_release.md`，22 PASS / 0 FAIL / 0 INFO / 5 STATIC，nat 11,177,415 / cf 10,390,640 步未截断）**：**订正 R29 门控语义**——helper `0x1A36DA` 取 `desc=u32[0x8400+ch*0x50]`，读 `u8[desc+0x100]` 的 **bits3..2** 与 3 比较（非“对象首字 top2 位”）；门控 `0x1A1B08` 放行 = helper 非零 OR `[0x84A2]≠0`，失败出口 `0x1A1B36`（`r4=0xFFFFFCD1`，清 `[0x84A2]`）。自然启动：desc0=`0x60000000`/desc1=`0x61000000`，末态 `0x60000100=0x2C`（bits3..2=3）、`0x61000100=0x80`（bits3..2=2）、`[0x84A2]=1`、`[0x84A1]=0`，门控命中 1/helper 4、门后 8 站点各 1 → **门控分支自然已走过**，但 aux 仅零写、武装/GO 0 次、vec27 0。反事实（poke `desc+0x100` 置 bits3..2=3，诊断激励）与 nat 逐项一致 → 单凭该状态位不能打通武装链；**门后第一处新阻塞** `0x1A3D68` 判 `desc+0x100` **bits7:6==27(0x1B)**（末态 0/2），另有 `0x1A363A` 判 `[0x84A1]==1`（末态 0）；固件对 `desc+0x100` 无 store 站点（判器件状态只读，由模型器件窗 0x60000000/0x61000000 提供）。walker B `0x1408D2` 仍无静态外部调用者；tag `0x960007/0x970007/0x980007/0x990003` 为 `0x1C4000` 表记录，调用点 tag 来自队列消息体字段（entry+0x5C 字、+0x8D 字节移位 OR，掩 `0xFFFFFF0F`），ROM 无常量生成站点。
- 本轮四路均只读取证（未改 C/H、未重建 QEMU 二进制）；新增 4 探针、4 报告、4 工件目录；`results/analysis/` 专题报告 164 篇（另含 README）、artifacts 顶层目录 68 个。清理：`~/d300work` 仅保留 `B3000112.bin`、`ctx_*`、`gate_*.log`（本轮各探针 work 目录与临时 trace 已删；无残留 qemu-system-fr 进程，仓库 `__pycache__` 已清）。

## Round 31 补充记录（2026-12-25，四路只读取证；未改 C/H、未重建）

- 验证：干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` → **70/71 通过、1 失败（VNC 真实画面 display_opts）；失败原因为系统占用 VNC 端口 5948/5952（QEMU `-vnc :48` 报 `Failed to find an available port: Address already in use`），单维以 `VDISPLAY2=49` 复跑通过（default ctx + display_opts D/E 全 PASS），判定环境性占用、非模型回归**（`gate_r31.log`）；`audit_assertions.py qemu-fr/tools` → **178 个探针 0 FAIL / 75 条既有 WARN**（新增 4 个探针无新增 WARN）；四个新探针 `py_compile` 通过。
- **R31-A（`r31_task8_tail.md`，9 PASS / 0 FAIL / 1379 INFO / 4 STATIC，11 例 trace 39.99M 级均未截断）**：Q1 `0x0AD0B0` 位号实参——两次 reglog 实证入口 `R4=1`（bit1）、`R5=0x3F8D0`、`R6=0xFF`、`R7=0x41A62`、`R8=0x41A5E`；静态 `0x0AD09C ld R4,[R5]`（命令表 `0xE6908+cmd*12`，cmd1 w0=`0x00031E01` 低 3 位=1），但 `0x0AD0A2 call 0x0AD700` 夹在中间、`0x0AD712` 把 R4 当指针用（`mov R4,R0; add R4,#1`）→ 位号取自表项还是子过程归一化**未闭环**（未抓 `0x0AD0A6` 独立快照）。Q2 三帧 `repro_base` 钉死第二遍走向：第二遍 gate1（step 27,208,398）现场 `0x41A56=0x20`（bit3=0）落空走失败块，gate2（step 27,341,271）现场 `0x41A56=0x2C`（bit3=1）→ bne 走 path_b `0x0ACD58`；bit3 在两闸门间由 `0x0AD442`（`0x0AD430 borl #0xC`）置位（20→2c），`0x0ACC50 bandl #0xF0`（24→20，step 28,429,834）清位；proto u16 `0x4184A` 高字节 00→00 全程无重装、低字节仅由 `0x0AD360` 逐 RX 字节 +1 与 `0x0ACE5E` 清零；「计数未重装 vs bit3 未再清」两候选仍未细分。Q3 `0x0988DE` 簇入口：`0x0988DE` 本体 PC 全部用例 0 命中；簇内 `0x0988E2/0x098924/0x098990` 在 natural_long 首步 14,308,951 各 1 次（早于首个 Task8 入口）、aa_5b 各 2 次、`0x0A176A` 1 次 → 启动早期自治路径、与 Task8 无关；静态 u32/u16 指针 0、ldi 入槽仅 `0x09898C`、两张表/向量槽 0，入口仍未定位。Q4 位图 `0x3F8C6..0x3F8CF`：仅 `0x3F8C6` bit2 被改写（置位 `0x09DB90 borl #4`，helper `0x09DB70`；清零 `0x0ACFE6 andb`，helper `0x0ACFC2`），其余 8 字节 11 例全零非零改写、natural_long 零写。全部动态为 RLT50/TICK2/手工 UART3 帧/poke 诊断激励。
- **R31-B（`r31_dev700_entry.md`，5 PASS / 0 FAIL / 30 INFO / 14 STATIC，baseline_natural 14,997,492 / long_natural 39,993,673 步均未截断）**：`0x17827E` 实为 `0x17827A` 函数序言（`stm1 #0xF0`→`st Rs2`）后的 `enter #7` **续点**，相对/间接 call、B/A u32、任务表、TBR、8B 描述符表全 0；真正序言起点 `0x17827A`、`0x178B92` 各仅在描述符表 `0x1CA6B0`（stride 8）出现一次（key `0xFD800000`/`0xFC810000`），派发基址未定位。gate5AB0 共 7 写站点/4 个 btst 只读点，**绝对 bit0 置位点 0**，唯一 bit0 置位点为计算基址 `0x1204AC`（`r10=0x9F595AAC+4→AB0`，`borl #1`，函数 `0x120476`），自然 0 命中；`0x21A228` 回写 AB0（**更正 R30**：回写 `0x9F595AB0` 而非 AB4，掩 `0x87|0x08` 保留 bit0、置 bit3）；`0x1706C4 btstl` 是只读测试（**更正 R30**“测试并置 bit0”口径）；`0x14E6E2` 基址来自缓冲指针链，不可归因 AB0。12 个观测 PC 两例全 0 命中、`0x6500` 块前 16 字节全 0；**自然 AB0 终态 `0x09`（bit0=1、bit3=1）**，与 R28/R30 台账“bit0=0”的口径差异待决；poke bit0 为 no-op（诊断）。
- **R31-C（`r31_flag9_dispatch.md`，5 PASS / 0 FAIL / 12 INFO / 8 STATIC，natural_xfer 22,008,620 / diag_full_long 39,996,548 / diag_no_both 38,424,024 步均未截断）**：`0x0AD7BE` 真实入口 `0x0AD7C0`（`0x0AD7BE ld` 是调用方延迟槽）；门控 `[0x44C90+2]` bit7 与 `[0x458D9]` bit7/6/5 全通过才 `0x0AD7FC borh u4=8` 置 bit7、重武装 `0x458FF=0xFA`、`int 0xD2`、尾部 `0x0AD816` 清位；三例动态均经状态分派器 `0x0AD752` 的 `call:d 0x0AD7C0` 进入（`0x0AD752→0x0AD7FC` 顺序一致），`0x0AD752` 本体无直接 call/ldi/ROM 指针 → 根入口为 RAM 注册槽**未闭环**。事件码分派器 `0x0AEBAA` 读 RAM `0x3F4CA`，`索引=0x3F4CA−0x20`、`×4 + 表基址 0x0E6CC8` 取指针间接调用；表 `0x0E6CC8..0x0E6D0C` 共 **18 项**（code `0x20..0x31`；`0x0E6CC0/CC4=0x00041A65` 为 RAM 数据）→ **更正 R30 的“12 项”口径**；`0x3F4CA` 在 A/B 固件均无直接 store/RMW（7 处引用全读）→ 写者未定位。bit7 上游：自然主源仅 `0x0AD7FC`（三例各 1 次，一次性引导事件，非周期定时器/UART），`0x0AF45C`（`0x0AF436`）自然 0、两个诊断例各 2 次（剥离 RLT50/TICK2 后仍命中），其余 4 站点三例 0；handler `0x0AF6C8` 命中随 vec `0x2B` 节拍累积（与 2B 受理同向、与 vec19/13/24 无关）；bit7 外设类型未定（候选 vec2B 节拍内务标志）。`0x458FF`/flag10 链与 flag9 链 B 独立、仅共享 vec2B 节拍。
- **R31-D（`r31_aux_state.md`，22 PASS / 0 FAIL / 3 INFO / 6 STATIC，nat / cf84a1 / cfdesc / watchb 四例；反事实与边界例均为诊断激励，不充自然/真机）**：**订正 R30**——`0x1A3D68` 循环逐条复核：`0x1A3D9E ldub [r11]` → `0x1A3DA0 lsl2 #0xA`（移 26）→ `0x1A3DA2 lsr2 #0xF`（移 31）提取的是 **bit5（1 位）**，不是 bits7:6；`0x1A3DA4 ldr14ub r0,[R14+27]` 的 27 是**栈帧位移 disp8**，不是常量 0x1B；捕获例 r11=0x1F40（内部对象，非 0x60000000 器件窗）→ R30“读 desc+0x100 取 bits7:6==27”两处译码均不成立；helper `0x1A36DA` bits3:2 才是 `0x2C→3 / 0x80→2`。门后 8 站点自然访问序 `0x1A1B08(941443)→0x1A378E(941485)→0x1A363A(1541249)→0x1A37CA→0x1A1C16→0x1A1DEE→0x1A3898→0x1A1E80→0x1A3916(1555560)`；`0x1A363A` 自然 `[0x84A1]=0` 走 else 分支（desc+0x8/+0x10/+0x24）。`desc+0x100` 来源（源码只读）：`0x60000000`=CF 控制器窗（`d300_cf.c` `CF_R_SLOT_STATUS=0x100`，ch0 默认 `0x2C`），`0x61000000`=第二通道（present=false、status=`0x80`）；该字节**只读**、guest 写被丢弃、模型无状态机改写 → 当前模型缺“器件就绪/状态翻转”旋钮，自然固件无法改写。`[0x84A1]`：全 ROM 52 处 `0x84A0..0x84A3` 引用，仅 `0x1A3656` 读 `0x84A1`、无 ROM 写者；`watchb` 边界例在停滞前只抓到同值清零写、无非零写；`cf84a1`（preset `[0x84A1]=1`）被早期 RAM 清零覆写回 0、`cfdesc`（poke `60000100/61000100`）被模型只读丢弃，两反事实下游命中与 nat 逐项一致、aux 武装/GO 0 次、vec27 0。**新记录边界**：`d300-watch` 监视器读不回落到 SDRAM（shadow 全零），在活 RAM `0x84A0` 挂窗会把早期读 diverted 到全零 shadow，boot 在到 gate 前停滞（`watchb` 200,736 步，gate/body 0 命中）→ 该区无法在可达自然例内做透明写监视。
- 本轮四路均只读取证（未改 C/H、未重建 QEMU 二进制）；新增 4 探针、4 报告、4 工件目录；`results/analysis/` 专题报告 168 篇（另含 README）、artifacts 顶层目录 72 个。清理：`~/d300work` 仅保留 `B3000112.bin`、`ctx_*`、`gate_*.log`（本轮各探针 work 目录与临时 trace 已删；无残留 qemu-system-fr 进程，仓库 `__pycache__` 已清）。

## Round 32 补充记录（2026-12-25，轻量静态轮；四路取证未执行，未改 C/H、未重建）

- **执行情况（如实挂账）**：首轮四路宽任务因墙钟预算耗尽在环境核验后中止、无产出；16:45 重启为三支窄化单问（每路单问 + 步数上限）后落地 A/B/C 三份（见下）。**未执行**：dev700 描述符表 walker / gate5AB0 bit0 写 watch（R31-B 遗留）与 aux 最早未通过门（R31-D 遗留），转下一轮（沿用 R31 起点事实）。
- **静态补充（`r32_static_tables.md`，纯字节解析 data/ 镜像，无动态）**：
  1. A 侧事件码表 `0x0E6CC8`（code 0x20..0x31，18 项 dword handler）：0x20→0x0AEBC4、0x21→0x0AEC84、0x22→0x0B57F8、0x23→0x0B5F2C、0x24→0x0B6B4C、0x25→0x0B6D66、0x26→0x0AED1E、0x27→0x0AF922、0x28→0x0B0314、0x29→0x0B109C、0x2A→0x0B130E、0x2B→0x0B148A、0x2C→0x0B169C、0x2D→0x0B146C、0x2E→0x0B2EC4、0x2F→0x0B3740、0x30→0x0B3850、0x31→0x0B3900；无一等于 `0x0AD752`/`0x0AD7C0`（事件派发与状态分派链无直接 handler 关系）；表后 `0x0E6D10/0x0E6D14` 另有 0x0B3AFA(0x32)/0x0AF7C6(0x33) 两项，表长可能 >18 待核。
  2. B 侧 (key, handler) 表：运行时 `0x1CA570..0x1CA768` 连续 **64 项**（8B/项，key 大端 u32 + handler；B 文件加载基址 0x40000）；含 `0x1CA6D0: 0xFD800000→0x17827A`、`0x1CA6D8: 0xFC810000→0x178B92`，全表 handler 在 `0x176F84..0x17926C`。
  3. 表边界立即数仅 4 处：`0x1CA560@0x1782B2`、`0x1CA568@0x17829C`（在 `0x17827A` 体内邻域）、`0x1CA570@0x1792AA`、`0x1CA778@0x178FE6`；表项地址 `0x1CA6D0/D8` 无立即数引用。候选 walker 段：`0x179270` 段（引表首 `0x1CA570` + `ldi r12=0x175A82`）、`0x178FD8` 段（读 `0x9F59EE68`、引表尾 `0x1CA778` + `ldi r12=0x175A82`）——**未闭环**，下一轮解码与动态验证。
- **干净环境 gate 71/71**：`env -u QEMU VDISPLAY=47 VDISPLAY2=49 bash qemu-fr/tools/gate_all.sh`（`gate_r32.log`；本轮 5947..5952 实测全空闲）。
- `audit_assertions.py qemu-fr/tools`：**181 个探针文件 0 FAIL / 75 条既有 WARN**；新增 3 探针（`probe_r32_task8_frame2.py` / `probe_r32_flag9_eventmap.py` / `probe_r32_aux_84a1.py`）`py_compile` 通过、无新增 WARN。
- **R32-A（`r32_task8_frame2.md`，21 PASS / 0 FAIL / 11 INFO / 1 STATIC；本轮 0 例新 QEMU 运行，回放 R31 repro_base 工件 39,995,520 步、`truncated=False`）**：首分岔判定钉死 **PC `0x0ACC8C`（gate2 `btstl #8 R8`，R8=`0x41A56` 测 bit3）**——首遍 gate2（step 15,240,695）`0x41A56=0x24`（bit3=0）→ 不跳 → `0x0ACC90 call 0x0AD030` 校验段成功消费；第二遍 gate2（step 27,341,271）`0x41A56=0x2C`（bit3=1）→ bne 命中 → `0x0ACD58` path_b 不消费；gate1 `0x0ACC72` 两遍同为 `0x20`、不是分岔点。来源：置位者 `0x0AD442`（func `0x0AD430`，`borl #0xC`，20→2C）；`0x0ACC50 bandl #0xF0` 只在入口 gate1 前运行，gate1→gate2 区间不再跑；首遍 bit3 靠诊断 poke `0x0ACC84`（2C→24，poke_max=1）清掉，第二/三遍该区间无固件清位站点 → bit3 未再被清。proto `0x4184A` 高字节全程 00 无重装，低字节 `0x4184B` 由 `0x0ACE5E`（helper `0x0ACE4A`）清零、`0x0AD360` 逐 RX 字节 +1 到 03；proto 早退在 gate2 成功分支之后，不是分岔原因。遗留：helper `0x0AD5EA`（`0x0ACC88 call:d`）是否本应清 bit3 未观测（需在 `0x0ACC88`/`0x0AD5EA` 入口抓 R4/R8 与返回值）；`0x0AD442` 置位时序与三帧内容逐字节对应未对照。
- **R32-B（`r32_flag9_eventmap.md`，0 PASS / 0 FAIL / 9 STATIC / 2 INFO；纯静态，0 例 QEMU）**：18 项 handler 逐项结构映射（体长 / RAM 状态字 / 固件内嵌数据表 / 代码调用）；18 项 handler 只操作 RAM 状态块与固件内嵌配置/字节表，未引用任何已编目 SoC MMIO 寄存器、未调用已知 vec ISR 入口；`0x3F407` bit7 判为固件内部事件/状态标志（候选 ITRON/事件队列族 flag7/flag10 链，由 RAM 状态机经 `0x0E6CC8` 分派），不是 vec 0x2B 节拍源（`0x080588`/`0x042E1C`）的直接镜像——外设身份不能定名（标不确定）；自然主源仍仅 `0x0AD7FC` 一次。
- **R32-C（`r32_aux_84a1.md`，6 PASS / 0 FAIL / 2 INFO / 3 STATIC；本轮 0 例新 QEMU，继承 R31 自然例 10,703,985 步与监视边界例 200,736 步，均未截断）**：`[0x84A1]` 无直接立即数 ROM 写者，唯一直接引用是读者 `0x1A3656`（ldub）；自然启动末态 `[0x84A1]=0`、未观测到非零写（邻近 `0x84A0` 基址字写点 `0x15C844/0x1A250A/0x1A26B6` 理论覆盖但执行值未在透明监视下闭环）；清零来自模型 `D300_COLD_RESET` memset（无 PC）+ guest 早期零写 `PC=0x403AE`（32 位写 `0x84A0..0x84A3`，old=new=0）与 `PC=0x40408`（`0x84A4..0x84A7`）；静态分支：`[0x84A1]==1` 时 `0x1A3662/666/668` 走 `desc+0xC/+0x10` 且 `r0=1→desc+0x24`，`!=1` 跳 `0x1A3670` 走 `desc+0x8/+0x10/+0x24` else 路径（自然例）。遗留：透明 SDRAM 写监视受限，寄存器计算地址/间接 RMW 写未完全排除。

## Round 33 补充记录（2026-12-25，三路窄化单问；未改 C/H、未重建）

- **R33-A（`r33_task8_ad5ea.md`，14 PASS / 0 FAIL / 6 INFO / 1 STATIC；0 例新 QEMU，回放 R31 repro_base 39,995,520 步 `truncated=False`）**：站点链 `0x0ACC84 ldi R12=0xAD5EA` → `0x0ACC88 call:d R12` → `0x0ACC8C btstl #8 R8`（gate2）；helper `0x0AD5EA`（→`0x0AD64C ret`，27 条指令）首条 `ldi R5=0x3F078`，按 R4==1/≠1 向 `*0x3F078` 写 `0xAD28E`/0，位运算只用 R0 局部掩码槽 `0x90..0x93`，立即数地址集合 {`0x3F078`,`0x90`..`0x93`,`0xAD28E`,`0xFFFFFF1F`} **不含 `0x41A56`** → helper 不负责清 bit3、即使被调也不会清；R31 工件未监控 `0x0ACC88`/`0x0AD5EA`（命中 0），三遍 gate2 入口寄存器残留 R5=`0x3F078`、R12=`0xAD5EA`、R8=`0x41A56`、R4=2 仅间接旁证 → 第二遍 helper 是否被调用证据不足。结论：第二遍 bit3 未清＝固件 gate1→gate2 区间本就无清 bit3 站点（首遍是诊断 poke `0x0ACC84` 2c→24）。遗留：≤15M 窗口挂 `0x0ACC88`/`0x0AD5EA` 断点抓 R4/R8/返回值；`0x3F078` 槽语义未解析。
- **R33-B（`r33_dev700_walker.md`，10 PASS / 0 FAIL / 4 INFO / 4 STATIC；0 例新跑，复用 R31 baseline_natural 14,997,492 / long_natural 39,993,673 步工件 `truncated=false`）**：`proven_walker=false`。段 #1 `0x17926C..0x1792EB`：`0x1792A8 ldi r4=0x1CA570`（表首）、`0x17926E ldi r12=0x175A82`、`0x179274 call:d r12`、`0x1792C8 add r4,#8`（步长 8 与表一致）、`0x1792DA ld r0,[r4]` + `0x1792DC call r0`（候选分派点；取 key 还是 handler 槽未闭环，匹配条件对照 `0x9F59EECA`）；段 #2 `0x178FD2..0x17905B`：`0x178FD6 ldi r4=0x9F59EE68`、`0x178FE4 ldi r8=0x1CA778`、`0x178FEA ldi r12=0x175A82`、`0x178FF0 call:d r12`、`0x179006 add r8,#12`（步长 0xC 与本表 8B/项不符 → 更像另一张链表遍历）。动态：R31 已监控 `0x17827A=0`、`0x178B92=0`、`0x175A82=0`；两段 walker PC 未被 R31 监控（None）。遗留：≤15M 自然短跑纳入 `0x179270`/`0x178FD8` 监控；译码 `0x1792DC` 前后确认分派槽位；读 `0x175A82` 内部。
- **R33-C（`r33_aux_84a1_cf.md`，7 PASS / 0 FAIL / 8 INFO / 2 STATIC；poke 例 10,417,495 步、对照 R31 自然例 10,703,985 步，均未截断）**：poke-on-pc `84A0:0001` @ `0x1A3656` 命中（steps=1,524,745）；末态 `0x84A0=0, 0x84A1=1, 0x84A2=1, 0x84A3=0`（对照 `0x84A1=0`）；`0x1A3660 bne` 走 ==1 fall-through：`0x1A3662/666/668` 各 1 次（首达 1,524,749/751/752），`0x1A3670` 同次调用亦 1 次（1,524,756；静态 `0x1A366E` 应无条件跳过 else，归属遗留）；**aux 仍未武装/GO**（aux1/2/3 arm=0、go=0、vec27_accepts=0、三个 desc/缓冲窗口非零计数全 0、器件状态 `0x60000100=0x2C`、`0x61000100=0x80` 与自然例一致）→ `[0x84A1]=1` 进入相等 desc 分支但不打通 aux，阻塞仍在器件就绪状态/下游派发。遗留：reglog 解码错位致 desc 基址与 `r0=1→desc+0x24` 写回未钉死；`0x1A3670` 归属需 66E/670 各挂 reglog 的第二例闭环。
- **验证**：新增 3 探针（`probe_r33_task8_ad5ea.py` / `probe_r33_dev700_walker.py` / `probe_r33_aux_84a1_cf.py`）`py_compile` 通过；`audit_assertions.py qemu-fr/tools` **184 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=47 VDISPLAY2=49`）**71/71（0 SKIP / 0 失败）**，`gate_r33.log` GATE_EXIT=True。

## Round 34 补充记录（2026-12-25，三路窄化单问；未改 C/H、未重建）

- **R34-A（`r34_aux_downstream.md`，8 PASS / 0 FAIL / 14 INFO / 2 STATIC；1 例 poke-on-pc `84A0:0001` @ `0x1A3656` 配方 11,029,506 步 `truncated=False`，对照只读复用 R31 自然例 10,703,985 步）**：poke 例链站点首达 `0x1A1B08`=984,400、`0x1A378E`=984,442、`0x1A363A`=1,633,783、`0x1A3660`（bne:d `[0x84A1]` 分支）=1,633,796、`0x1A3662`=1,633,797、`0x1A366E`=1,633,803、`0x1A3670`=1,633,804、`0x1A37CA`=1,633,809、`0x1A1C16`=1,633,842、`0x1A1DEE`=1,635,259、`0x1A1E80`=1,635,641、终站 `0x1A3916`=1,648,095，**唯一未达链站点 `0x1A3898`（desc 写函数入口，n=0/null）**；对照自然例 9/9 全达 → poke 未降低终端到达深度但绕开 `0x1A3898`。调控该站点的门（静态）：dispatcher `0x1A1B08` 内 `0x1A1B98 ldub r0,[r10]`（`r10=r4+0x8400`）→ `0x1A1B9A cmp r0,#1` → `0x1A1B9C bne:d → 0x1A1BAC`，`r0==1` 才落入 `0x1A1BA0 ldi r12=0x1A389E → call r12` 与 `0x1A1BAA ldi r12=0x1A3898 → call r12`；poke 例该门未过（bne 已跳）。探针按“后继 PC 未入 reached 集”自动首报的是 `0x1A1D10 cmp r0,#1` / `0x1A1D12 beq`（`0x1A1C16` 服务循环 helper 内，后继为无条件 bra 共享尾续 → 更像循环控制分支；reglog 槽位错位不可干净读出当时值）。aux 仍未武装/GO：aux1/2/3 arm=0/go=0（zero 写 2/2/1）、vec27_accepts=0、三个 desc/缓冲窗非零计数 0、器件状态 `0x60000100=0x2C`、`0x61000100=0x80` 与自然例一致，末态 `[0x84A0..84A3]=0/1/1/0`。遗留：`0x1A1B98` 守卫字节当时值与 `r4` 上下文基址未捕获、`0x1A3898` 调用者栈帧归属、reglog 错位、`0x1A3670` 归属沿 R33。
- **R34-B（`r34_task8_ad430.md`，20 PASS / 0 FAIL / 5 INFO / 2 STATIC；0 例新 QEMU，回放 R31 repro_base 工件 39,995,520 步 `truncated=False`）**：第二遍 `0x0AD442`（func `0x0AD430`，`borl #0xC R8`，R8=`0x41A56`）step **27,340,602** 现场 **20→2c**；首遍 step **15,240,339** 同样 20→2c，随后被诊断 poke `0x0ACC84`（step 15,240,681，2c→24）清掉 → 首遍并非没走到；函数体 `0x0AD442` 之前无 cmp/分支门控（进入即无条件置位），真正门控是“是否被调用”。gate1→gate2 区间第二/三遍仅 `0x0AD442` 一笔、无其他固件写 `0x41A56`（首遍另有一笔 poke，非固件）。调用者：A/B 段相对 call/call:d 直连 `0x0AD430` 0 处、u32BE 表项指针 0；唯一载入 `0x0AD424 ldi:20 R4=0xAD430`（`0x0AD408` 逐 RX 字节入口的 R4≠2 分支）→ `0x0AD428 call 0x0AD67C`，helper `0x0AD67C` 在 R5≠0、R4≠0 时把 R4 写入槽 **`0x3F040`**；读槽 `0x3F040` 后间接调用 `0x0AD430` 的派发站点静态面/工件均未定位。可置 bit3 的静态站点 5 处（`0x0AD322 borl #9`、`0x0AD35A borl #9`、`0x0AD3FA borl #8`、`0x0AD442 borl #C`、`0x0AD66E borl #8`），repro_base 仅 0x0AD442 三遍各 1 笔。遗留：在 `0x0AD430` 入口/返回与间接调用点挂断点抓返回地址、R4/R5/R8 实参与 `0x3F040` 槽内容（或放开步数窗口），其余 4 站点触发条件。
- **R34-C（`r34_dev700_walker_dyn.md`，2 PASS / 0 FAIL / 16 INFO / 3 STATIC；1 例 baseline_natural 自然启动 14,997,492 步 `truncated=false`）**：两段候选 walker 自然启动 **0 命中**——段 #1 `0x179270/274/2A8/2DA/2DC/2C8`、段 #2 `0x178FD6/FE4/FEA/FF0/179006` 全部 n=0、首达 None；复核站点 `0x175A82/0x17827A/0x178B92` 亦 n=0（与 R31 基线一致）；候选分派点 `0x1792DC call r0` 未执行，Z0 断点下发回复 OK 但 g 包空、FR 目标无 gdbstub 寄存器视图 → r0 不可读。静态：表项 `0x1CA768`（key `0xFCFF0000`）handler 槽 = `0x17926C`（段 #1 序言起点），即段 #1 虽登记在表内但自然启动未匹配该 key；表窗口 64 有效项 + `0x1CA770` 零哨兵。0 命中仅覆盖单例 ≤15M 步自然启动，不排除按键/卡插入/中断/第二帧等激励。遗留：段 #1 入口上游调用者与 key 比较译码、段 #2 步长 0xC 遍历对象、FR gdbstub 寄存器读路径或 dump-at-step。
- **验证**：新增 3 探针（`probe_r34_aux_downstream.py` / `probe_r34_task8_ad430.py` / `probe_r34_dev700_walker_dyn.py`）`py_compile` 通过；`audit_assertions.py qemu-fr/tools` **187 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=47 VDISPLAY2=49`）**71/71（0 SKIP / 0 失败）**，`gate_r34.log` GATE_EXIT=True。

## Round 35 补充记录（2026-12-25，三路窄化单问；未改 C/H、未重建）

- **R35-A（`r35_aux_gate.md`，5 PASS / 0 FAIL / 8 INFO / 3 STATIC；1 例 poke-on-pc `84A0:0001` @ `0x1A3656` 配方 10,635,038 步 `truncated=False`，对照只读复用 R31 自然例 10,703,985 步）**：守卫链静态确认 `0x1A1B98 ldub r0,[r10]` → `0x1A1B9A cmp r0,#1` → `0x1A1B9C bne:d`（rel9=6 → `0x1A1BAC`）；`r0==1` 不跳（fall-through 调 `0x1A381E`）、`r0!=1` 跳 `0x1A1BAC` 后调 `0x1A3898`；帧入口 `0x1A1B08`，prologue `0x1A1B14 ldi:32 r10=0x8400` → `0x1A1B1C add r10,r4`；帧内 7 个 `r12` 间接调用目标 `0x1A36DA/0x1A378E/0x1A363A/0x1A37CA/0x1A381E/0x1A3898/0x1A3916`；静态存表站点 `0x1A1B36 stb r0,[r8=0x84A2]`（仅 r4==0）与 `0x1A1B44 st r0,[r10]`（清零）；`0x8400..0x84BF` 表行共 272 个立即数载入点、104 个存数站点。动态：reader 时刻转储 `0x8400..0x84BF` 整表，poke 激励唯一翻写 `0x84A1`（自然 0→poke 1，邻字节 `0x84A2=1` 两例一致）；链站点自然 9/9（含 `0x1A3898`=1），poke 例 `0x1A3898`=0、其余 8 站与终站 `0x1A3916`=1 → 行为与 `0x84A1` 一致。reglog 槽位错位（r10=0/r4=512/r13=0x8400）→ 守卫字节有效地址由表转储+poke 反推为候选 `0x84A1`，非干净寄存器闭环；未开 `d300.watch`（会覆盖低 SDRAM 污染被测状态，沿 R31 `watchb`）；继承 R31 记录：`0x84A0..0x84A3` 仅 `PC 0x403AE` 同值清零、自然例 `0x84A1` 全程 0、未见固件置 1 写者 → poke 例的 1 来自激励本身。遗留：reglog 错位、`0x84A1` 固件置 1 写者 PC/条件、`0x84B4/0x84BC` 差异归属。
- **R35-B（`r35_slot3f040.md`，10 PASS / 0 FAIL / 4 INFO / 1 STATIC；0 例新 QEMU，回放 R31 repro_base 39,995,520 步 `truncated=False` 与 R34 工件）**：槽 `0x3F040` 写者 3 处（A 段）：`0x0AD69C st [R6],R4` 注册回调（R5≠0 且 R4≠0）、`0x0AD6EA` 与 `0x0AD6FE` 清槽写 0；读者 1 组 `0x080B8C ld R0,[R4]`（R4=0x3F040）→ `0x080B8E cmp R0,0` / `0x080B90 beq` → `0x080B92 ld R0,[R4]` → **`0x080B94 call @R0`（读槽后间接派发唯一静态候选）**；立即数载入 `0x3F040` 仅 3 处（`0x080B82 R4`、`0x0AD67C R6`、`0x0AD6F8 R12`），B 段 0；表项 u32BE 0 命中；A/B 段寄存器间接 call/call:d 共 3006 处，与本槽相关仅 `0x080B94`。R31 watch 集合不含 `0x3F040..0x3F043`，第二遍窗口 13 笔事件中该槽 0 笔 → 派发目标动态未钉死；缺三条观测：`0x080B8C` 读出 R0 是否=0x0AD430、`0x0AD430` 入口栈返回地址是否=0x080B94 之后、`0x0AD67C` 写槽时 R4/R5 现场。
- **R35-C（`r35_walker_table.md`，14 PASS / 0 FAIL / 2 INFO / 6 STATIC；纯静态 + 回放 R33/R34 工件，0 例新 QEMU）**：表 `0x1CA570..0x1CA770`（64 项 + 零哨兵）为 B 镜像内联只读常量表，随 `B3000112.bin` 装载，静态未见任何 guest 代码运行期填充/拷贝/改写；表基址 `ldi:32` 仅 2 处且均为读取遍历者：`0x1792A8 r4=0x1CA570`（段 #1）、`0x178FE4 r8=0x1CA778`（段 #2）；指向表区间的 `dmov` 直接写 0 站；64 个 handler 指针 `0x176F84..0x17926C` 各仅内联出现 1 次（无第二副本）；`0x17926C` 除表槽 `0x1CA76C` 外无其他 u32/`ldi:32` 引用（A 镜像 0），`0x17827A`/`0x178B92` 同理。遗留：运行期 NOR 编程/擦除改写可能（未动态验证）、key 匹配译码与分派入口、段 #2 步长 0xC 遍历对象。
- **验证**：新增 3 探针（`probe_r35_aux_gate.py` / `probe_r35_slot3f040.py` / `probe_r35_walker_table.py`）`py_compile` 通过；`audit_assertions.py qemu-fr/tools` **190 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=47 VDISPLAY2=49`）**71/71（0 SKIP / 0 失败）**，`gate_r35.log` GATE_EXIT=0。

## Round 36 补充记录（2026-12-25，三路窄化单问；未改 C/H、未重建）

- **R36-A（`r36_aux_guard.md`，8 PASS / 0 FAIL / 8 INFO / 3 STATIC；1 例 poke 配方 10,509,314 步 `truncated=False`，对照只读复用 R31 自然例 10,703,985 步）**：**更正 R35-A 守卫字节**——R35 的 `parse_reglog` 槽位 off-by-one（把 `ps` 当 r0，GPR 整体左移一格）；对照 `target/fr/helper.c` `fr_reglog` 行序 `pc ps r0..r15`，修正为 `ps<-g2, rK<-g(3+K)`。修正后 reader `0x1A1B98` 现场真实寄存器：`r13=0x24, r10=0x8400, r3=0x200, r4=0, ps=0x1F0034`；`ldub r0,[r10]` 属 r13 寻址族 → 有效地址 = `r13 + r10` = **`0x8424`**，reader 时刻字节 = **`0x01`**（末态同 `0x01`），与 `cmp r0,#1` 通、`0x1A3898`=0 一致。`0x84A1` 为 poke `84A0:0001` 唯一翻写字节（poke=1/自然=0）属激励副作用，**不是**守卫字节；R35-A 报告正文 `0x84B4/0x84BC` poke=1 为笔误，JSON 转储与 R36 复核均 00/00。遗留：自然例 `0x8424` 未采样（R31 清单不含该字节）、`0x8424` 固件置 1 写者 PC/条件（未开被动 watch）、`r3=0x200` 与行选择（MDL）对应未复核。
- **R36-B（`r36_dispatch_entry.md`，15 PASS / 0 FAIL / 7 INFO / 2 STATIC；0 例新 QEMU，回放 R31 repro_base 39,995,520 步 `truncated=False`）**：槽 `0x3F040` 派发例程入口 = **vec 0x19 ISR stub，入口 `0x080B78`（A 段）**；向量表 A 段 TBR `0x000FFC00` 倒序槽 `TBR+(255-0x19)*4 = 0x000FFF98` 表项 `0x080B78`（B 段 vec 0x19 表项 `0x042A5E` 无关对照）；stub `0x080B78..0x080BA4`：`0x080B82 ldi:20 R4=0x3F040` → `0x080B8C ld R0,[R4]` → `0x080B8E cmp R0,0`/`0x080B90 beq` → `0x080B92 ld R0,[R4]` → `0x080B94 call @R0` → 空槽共享尾 `0x081336` → `0x080BA4 reti`；邻桩 vec 0x18→`0x080B4A`/槽 `0x3F03C`、vec 0x1A→`0x080BA6`/槽 `0x3F044`；全镜像除向量表槽外 0 个 u32BE 指针指向 `0x080B78`，无相对 call/branch 直入。触发源：QEMU 模型侧唯一 raise vec 0x19 的是 RLT50 最小模型（直接页 `0x0050..0x0057`，`D300_A_RLT50_VEC` 默认 0x19；硅级外设身份未闭环）；R31 repro_base（RLT50 开）vec 0x19 受理 **1139** 次，natural_long（RLT50 关）**0** 次；上游软件语义位对应 `0x41A56` bit8（回调内判定）。遗留：硅级定时器/事件源未定位；未挂 `0x080B78`/`0x080B94` 入口/返回断点，第二遍 step 27,340,602 经本 stub 调起 `0x0AD430` 缺直接记录（需放开步数窗口）。
- **R36-C（`r36_proto4184a.md`，5 PASS / 0 FAIL / 68 INFO / 4 STATIC；0 例新 QEMU，回放 R31 repro_base 39,995,520 步 `truncated=False`）**：覆盖窗 `0x41848..0x4184F` 静态基址可回收写站点 5 个（A 段）：`0x0ACE5E sth @0x4184A ←0`（proto u16 清零，唯一直接寻址 proto H/L 的站点）、`0x0ACE44 stb @0x4184E`、`0x0ACE56 sth @0x4184C ←1`、`0x0ACFF4 sth @0x41848 ←2`、`0x0AD004 sth @0x4184C`；B 段 0；静态不可回收缺口 A 17,769 / B 260,492 个计算基址站点挂账。动态（R31 工件）：`0x0AD360`（proto 增量站点，旧 u16+1）与 `0x0AD36C`（兄弟 4184C/D）、`0x080518`（boot step 22,612 同值 00→00）。**结论：静态无 proto 计数重装为 1 站点（无低字节写 0x01、无整字 0x0001/0x0100）；`0x4184A` 高字节全程 00、无重装命中**；`0x4184B` 写 01 仅来自 `0x0AD360` 增量。缺口：watch 仅覆盖 4184A..D（41848/49/4E/4F 未挂 watch）；工件 4 笔 step>total_steps 记录已单列。
- **验证**：新增 3 探针（`probe_r36_aux_guard.py` / `probe_r36_dispatch_entry.py` / `probe_r36_proto4184a.py`）`py_compile` 通过；`audit_assertions.py qemu-fr/tools` **193 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=47 VDISPLAY2=49`）**71/71（0 SKIP / 0 失败）**，`gate_r36.log` GATE_EXIT=0。

## Round 37 补充记录（2026-12-25，三路窄化单问；未改 C/H、未重建）

- **R37-A（`r37_aux_guard_writer.md`，5 PASS / 0 FAIL / 8 INFO / 5 STATIC；1 例无 poke 自然启动只读采样 10,826,069 步 `truncated=False`，boot tick=800）**：**自然值**：自然启动例下 reader 时刻（`0x1A1B98 ldub r0,[r10]`，`r13=0x24, r10=0x8400` → 有效地址 `0x8424`）dumpmem 窗 `0x8400` 偏移 `0x24` = **`0x00`**，末态 gdbstub 回读 `0x00`；R36-A poke 例该字节 `0x01` 属诊断激励口径，不等同自然/真机。**写者静态普查**：直接立即数基址、写宽覆盖 `0x8424` 的站点 A=0、B=0，无 32 位字面量指针 `0x8424`；寄存器间接/运行期 `mul/add` 合成基址的存储站点静态不可回收（A=17,854，B=260,337）；`0x8400` 行记录写者族 near_base 样本 B=10。**遗留**：`0x8424` 定点置 1 写者 PC/指令/条件未闭环（被动写 watch 曾污染低 SDRAM，本轮未启用）；兄弟字段 `0x8423`(reader/post 0x98)、`0x8425`(post 0x30)、`0x8426`(post 0x20) 含义未解析；`r3=0x200` 与行选择对应未复核。
- **R37-B（`r37_vec19_stub.md`，6 PASS / 0 FAIL / 9 INFO / 0 STATIC；1 例 R31 repro_base 配方诊断运行，`total_steps=14,999,941`、`truncated=False`、停止原因 `step_cap`）**：7 个锚点（`0x080B78/82/8C/94/96/98/BA4`）trace 命中全 0——stub 入口 `0x080B78` 与 `0x080B94 call @R0` 在 15M 步窗口内**未进入**；vec `0x19` 受理 0 次，RLT50 `arms=0 / fires=0 / underflow=0`（窗口内固件未武装直接页 `0x0050..0x0057`）；槽 `0x3F040` 停住值 `0x00000000`（看门狗 4 次写槽均在 step 9802、PC `0x080516` 引导早期零化，old/new 00；注册站 `0x0AD69C` 未到达）；`0x080B94` 未走到，call 目标/R0 未取得，`0x080BA4 reti` 命中 0；本例其他受理 `2B=1707, 3F=7, 13=1`。边界：R31 首遍 task8 链 entry8 `14,906,811` → gate1 `15,107,153` → gate2/disp `15,240,695/15,240,981`，本例停在 `14,999,941`（刚过 entry8、未到 gate1）；RLT50 武装与非空派发落在 15M 上限之外（R34-B 第二遍 27,340,602 才保留槽值）。遗留：硅级物理外设身份；非空派发 `0x080B94 → 0x0AD430` 需 >15.24M 窗口补抓入口/调用/返回；栈上逐次返回地址未逐条采样。
- **R37-C（`r37_proto_window_fullwatch.md`，6 PASS / 0 FAIL / 105 INFO / 3 STATIC；R31 工件回放 + 1 例全窗 watch 实跑 `trace_limit=15,000,000`、`total_trace_steps=14,998,768`、`truncated=False`、`stopped_by=duration`，实跑全窗 69 笔 watch 记录）**：**更正 R36-C 异常记录定性**——4 条 `step>total_steps=39,995,520` 记录（`0x04184C/4D @0x0ACE56`、`0x04184A/4B @0x0ACE5E`，step 172,523,166/169）是同一次 repro_base 运行尾部真实写记录，不是混入别用例序列、也不是探针拼接 bug；`insn_pc=None` 因 trace.tr 在 `insn_count > trace_limit=40,000,000` 后停写（`helper.c:742`），watch 日志不受该门控（`d300_watch.c:113`，`fopen("w")` 每次截断）；`insn_pc=None` 14 条与 `step>40M` 14 条集合完全重合；R36-C 把 `total_steps`（trace.tr 行数）当步数上限是分母用错。**回放澄清**：0x41848/49/4E/4F 在 R31 工件中 0 条记录仅因未挂 watch（锚点 `0x4184A` len=4），不是「实测未写入」。**全窗 watch（锚点 `0x41848` len=8）首次动态命中**：`0x41849` `00→02` @ step 56,266,410（`0x0ACFF4` sth 低字节，`0x41848` 高字节恒 00）、`0x4184E` `00→02` @ step 153,290,172（`0x0ACE44` stb）、`0x4184F` `00→06` @ step 153,295,156（`0x0ACF2A` stb，基址运行期计算，R36-C 静态不可回收类首次动态命中）；变值写各只在首次落盘发生，后续遍次同值保持；已覆盖字节 4184A/B 各 14 笔、4184C/D 各 10 笔。遗留：`0x0ACF2A` r10 指针来源与 `06` 字段语义；实跑超界步骤 insn_pc 未与 trace.tr 交叉；不可回收站点（A 17,769 / B 260,492）纯静态无法排除窗口写入。
- **验证**：新增 3 探针（`probe_r37_aux_guard_writer.py` / `probe_r37_vec19_stub.py` / `probe_r37_proto_window_fullwatch.py`）`py_compile` 通过、真实运行退出 0；`audit_assertions.py qemu-fr/tools` **196 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71（0 SKIP / 0 失败）**，`gate_r37.log` GATE_EXIT=0。

## Round 38 补充记录（2026-12-26，三路窄化单问；未改 C/H、未重建）

- **R38-A（`r38_vec19_closure.md`，6 PASS / 0 FAIL / 10 INFO / 0 STATIC；1 例受控运行 14,999,981 步 `truncated=False`，停止原因 `step_cap`；注入 vec 0x19 @ step 1,500,000）**：**动态闭合 R36-B/R37-B 派发链**——stub 入口 `0x080B78` 进入 314 次（首步 1,500,002）；`0x080B82`（1,500,007）R4=`0x3F040`；`0x080B8C`（1,500,010）dumpmem 槽字节 `00 0A D4 30` = `0x0AD430`；`0x080B94 call @R0`（1,500,014）R0=`0x000AD430`、R4=`0x0003F040`，call 目标 `0x0AD430`（1,500,015，仅进入 1 次）；`0x0AD442 borl #0xC R8`（1,500,021，R8=`0x41A56`，位图 `0x41A56` bit8）命中 1 次；回调体 `0x0AD468/0x0AD4B2/0x0AD4BA`（1,500,159/248/252）；`0x0AD4CA ret`（1,500,256）→ stub `0x080B96`（1,500,257）→ `0x080BA4 reti`（1,500,263）。后续 RLT50 替身 arms=317/fires=317、vec 0x19 受理合计 318，reglog 后续 call 目标依次 `0x0AD4F4`、`0x000ACAFE`（重复），`0x0AD430` 本体仅进入 1 次；停住时刻槽值 `0x000ACAFE`。**边界**：`inject-vec 0x19`（force=1 绕过 I/ILM）与槽 `0x3F040` 预置均属诊断激励/内存反事实（gdbstub `M` 包写槽在模型落到的 backing 与 CPU/dumpmem 读取路径不可见 → 改用模型 `inject-set/inject-set2` 半字 OR），不充自然启动、自然注册或真机时序证明。遗留：硅级外设身份（位图 `0x41A56` bit8 自然 raise 源）；探针软停阈值未在 1,500,263 闭环后截断，跑到 trace 上限（early-stop 待收紧）；后续 `0x0AD4F4/0x0ACAFE` 槽值来源未追踪；栈上返回地址未指令级采样。
- **R38-B（`r38_proto_byte06.md`，12 PASS / 0 FAIL / 14 INFO / 8 STATIC；0 例新 QEMU，纯静态 + R37-C 工件回放）**：`0x0ACF2A` = `stb r0, @(r13, r10)`（寄存器+寄存器寻址，op2=2）；`r10` 指针链静态回收：`0x0ACEF8 ldi:20 r10, 268366` → `0x4184E`，`0x0ACF28 ldi:8 r13, 1` → 有效地址 `r13+r10 = 0x4184F`（与动态命中字节对上）；写入的 `06` 来自 `0x0ACF26 ldub r0,[r4]`，`r4=0x3F5CD`（`ldi:20 @0x0ACF08`），为运行期从 RAM/MMIO 加载的字节，固件内无对应立即数，枚举/索引/位图/状态码定性未闭环；函数体 `0x0ACEF2..0x0ACF98`（序言 `stm1@0x0ACEF2`/`st@0x0ACEF4`/`enter@0x0ACEF6`，收尾 `leave@0x0ACF98`），构建 RAM `0x4184x` 描述符块（同块还写 `0x41844/4E/4F`、`0x41A5E/61`）；A/B 直接 `call` 调用点 n=0、32 位字面量函数指针 n=0，入口经间接调度（未回收）。回放：`0x4184F` 4 笔，变值写仅 `00→06 @step 153,295,156 watch_pc=0x000ACF2A`；同遍写序 `4184E=02@172` → `4184F=06@156` → `41848/9=2@649`。遗留：`06` 字段语义（需 reglog 抓 `0x3F5CD` 源内容）、调用者/调度表入口、`0xE6908`/`0x3F4C8` 源缓冲运行期内容。
- **R38-C（`r38_aux_row_layout.md`，11 PASS / 0 FAIL / 1 INFO / 7 STATIC；0 例新 QEMU，纯静态，动态值继承 R37/R31 自然例工件）**：**行选择公式 `行基址 = 0x8400 + orig_r4*0x50`**——指令证据 `1A1B10 ldi:8 r0=0x50` → `1A1B12 mul r0,r9`（MDL=0x50*r9）→ `1A1B14 ldi:32 r10=0x8400` → `1A1B1A mov r4,MDL` → `1A1B1C add r10,r4`；行内偏移 `r13`（`1A1B96 ldi:8 r13=0x24`），有效地址 `r13+r10`（r13 寻址族 bs=0x200）。**行号取自入口 `r9`（orig_r4），不是 `r3`**：派发帧 `0x1A1B08..0x1A1BEA` 全量扫描无任何指令引用 `r3`，`0x200=512` 若当行号 ×0x50=`0x6400` 落在表外；旁证读者 `0x1A452E ldub r0,[r0]` 同公式第二次出现（r13=0x46），stride 0x50 由 R31 desc `0x8400/0x8450` 差交叉印证。**字段表**（R37 自然例 reader/post 值，直接写者均 0）：`0x8423`(偏移 0x23) 0x98/0x98；`0x8424`(0x24) 0x00/0x00；`0x8425`(0x25) 0x00/0x30；`0x8426`(0x26) 0x00/0x20。**写者候选**：直接立即数基址覆盖四字节写站点 A=0/B=0；`0x8400` 行写者族邻近站点 B=10（`0x04080A/0x040820/0x1A23C2/0x1A2436/0x1A2DA8/0x1A2F24/0x1A3028/0x1A31C4/0x1A35CE/0x1A3C8E`，属邻近样本≠定点写者）；不可回收存储站点 A=17,854/B=260,337；行基址可回收读者 B=110、表内立即数载入点 B=272/A=1。遗留：`r3=0x200` 语义（疑似服务通道/块选择号，经 int 0x40 helper 传递）；`0x8423/25/26` 定点读者/写者与行族读者行内偏移；字段位段语义（0x98/0x30/0x20）；`0x8425/26` reader 时刻 0、末态非零的填充写者路径；`0x8424` 定点置 1 写者动态未复核（透明 SDRAM 写监视受限）。
- **验证**：新增 3 探针（`probe_r38_vec19_closure.py` / `probe_r38_proto_byte06.py` / `probe_r38_aux_row_layout.py`）`py_compile` 通过、真实运行退出 0；`audit_assertions.py qemu-fr/tools` **199 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71（0 SKIP / 0 失败）**，`gate_r38.log` GATE_EXIT=0。

## Round 39 补充记录（2026-12-26，三路窄化单问；未改 C/H、未重建、0 例新 QEMU）

- **R39-A（`r39_vec19_source.md`，7 PASS / 0 FAIL / 20 INFO / 6 STATIC；0 例 QEMU，纯源码只读 + 固件静态）**：`/home/poohfch/qemu/hw/fr/` 共 18 个有效 `fr_request_irq` 调用点（剔除注释行）：**唯一默认 raise vec 0x19 的路径**是 RLT50 最小重载定时器替身——回调 `d300_a_rlt50_timer_cb`（`nikon_d300.c` line 441）→ `fr_request_irq(s->env, s->vec, s->level)`，默认 vec=**0x19**、lvl=**0x10**（line 583，可被 `D300_A_RLT50_VEC/_LVL` 覆盖），**默认关**（仅 `D300_A_RLT50` 置位才实例化，line 1611–1612），挂 0x0050..0x0057 八字节寄存器影子，周期 `(TMRLR+1)*1000ns` 虚拟时钟；其余 17 个生产者全部指向别的 vec（CF 0x3C+/tick、IPC 0x1B、dev5c、显示 0x3F、LCD 0x25/0x27、ser50 0x1E/0x1F、dev700 0x37/0x38、tick、UART rx、d592 0x1E），**字面量 0x19 直传调用点 0 处**；core 侧 `target/fr/helper.c:2064 fr_request_irq` 是唯一受理入口，`inject_force/from_inject` 为独立诊断注入路径（绕过 PS I/ILM）。固件静态只闭环软件链：槽 `0x0FFF98=0x080B78` → stub → 槽 `0x3F040` → 回调 `0x0AD430` → `0x0AD442 borl #0xC R8`（R8=`0x41A56`，mask 0xC = byte 内 bit2/bit3，**更正 R36「bit8」表述**；R34 已是 bit2/bit3），A 段无 `0x000AD430` 绝对指针。**结论与边界**：硅级定时器/事件源自然 raise vec 0x19 **不能闭环**；RLT50 是寄存器影子 + 虚拟定时器的最小替身模型，不是真机周期/优先级/中断控制器建模，不得表述为真实 D300 定时器/串口/CF/显示外设；固件使用形态（0x50..0x57、重载常数 1250/6250/25000/50000）像真实 FR30 重载定时器，真机时钟源/节拍/优先级未标定（推断）。遗留：真实事件源 → vec 0x19 映射（需真机手册/时序）；重载常数对应真机节拍与优先级；`0x0AD430` 上层调用者与回调完整业务语义；R38 后续 `0x0AD4F4/0x000ACAFE` 槽值来源。
- **R39-B（`r39_byte06_src.md`，11 PASS / 0 FAIL / 15 INFO / 10 STATIC；0 例 QEMU，纯静态 + R37-C/R38 工件回放 + R27/IPC 审计交叉）**：**`0x3F5CD` 归属**——不在 A 镜像 `[0x80000,0x100002)`、B 镜像 `[0x40000,0x740000)` 区间内，属 A 侧低 RAM/MMIO 运行期结构块，固件镜像无静态初值；与 `0x3F15C` handler 表、`0x3F4C8` 载荷源缓冲、`0x3F5D4/0x3F8C6` 位图、`0x3F8FB..0x3F9A3` TX 载荷镜像同处低 RAM 带 `[0x3F000,0x3F9FF)`；A 段 21 处 `ldi:20` 引用该基址、B 段 0 处、32 位字面量 A/B 均 0。**06 来源与含义**：链 `0x0ACF08 ldi:20 r4,0x3F5CD` → `0x0ACF26 ldub r0,[r4]` → `0x0ACF28 ldi:8 r13,1` → `0x0ACF2A stb r0,@(r13,r10)`（EA=`0x4184F`）；据 R27 §2.7 / IPC 审计 §1.2.4，`0x3F5CD` 是 **cmd 0x20 变长帧的载荷长度字节（计数/长度）**，非枚举/状态码/索引/位图；`06`=长度 6，`0x4184F` 为 TX 描述符 `0x4184x` 内的长度字段。**`0x4184F` 读者**：直达站点 5 处（全 A 段）——`0x0ACE44` 写 `0x4184E`（命令号）；`0x0ACE7C`、`0x0ACFB0` 两处 ldub 读的是 `0x4184E`；`0x0ACFBE add r5,1` 向 `0x4184F` 偏移但未见直接 ldub；`0x0AD21A` 经 `call:d` 进子过程，读者未回收；R37 工件仅记写事件。推断：`0x4184F` 疑由 TX 启动段 `0x0ACFEA..0x0AD02E`/校验段 `0x0ACFA0` 按描述符消费。遗留：`0x3F5CD` 运行期写者站点与写入事件（13 候选写者/8 候选读者为启发式分类）；`0x4184F` 直达读者及长度换算用法；`0x0ACEF2` 函数间接调度入口（R38 遗留）。
- **R39-C（`r39_aux_fields_rw.md`，11 PASS / 0 FAIL / 1 INFO / 5 STATIC；0 例 QEMU，纯静态，动态值继承 R37 自然例工件）**：三字节（`0x8423`/`0x8425`/`0x8426`）静态读写站点——纯 `@Rj` 直接立即数基址写者覆盖者 A=0、B=0；可回收行基址读者 B=110，按回溯 12 条内 `r13` 立即数命中 0x23/25/26 的读者 A=0、B=0（三字节定点读者静态未回收）；不可回收存储站点 A=7,168 / B=33,524。**填充写者（静态回收，条件填充块 `0x1A3C6A..0x1A3CA2`，`ret:d @0x1A3C68`）**：`0x1A3C8E stb r0,[r4]`（`1A3C8A ldi r13=0x25`、`1A3C8C ldi r0=0x30`）写 `row+0x25=0x30`；`0x1A3C96 stb r0,[r4]`（`1A3C94 bra:d` 延迟槽；`1A3C92 ldi r13=0x26`、`1A3C90 ldi r0=0x20`）写 `row+0x26=0x20`；守卫 `row+0x41==0`（`1A3C7E`）、`row+0x28==1`（`1A3C86`）；数值与 R37 末态 `0x8425=0x30`、`0x8426=0x20` 吻合——**静态译码+数值吻合，执行时序/入口调用点/行号取值未动态复核，不算动态闭环**。`0x8423=0x98`（reader/post 同值）写者不在本块，首次写入路径未定位。**位段含义未证**：未定位到把 `0x98/0x30/0x20` 分解为子位段的 `band/bor/beor` 掩码或 `btst` 位测试。遗留同上。
- **验证**：新增 3 探针（`probe_r39_vec19_source.py` / `probe_r39_byte06_src.py` / `probe_r39_aux_fields_rw.py`）`py_compile` 通过、真实运行退出 0；其中 R39-A 探针 `check()` 参数顺序修正为 `check(name, cond, detail)`（符合审计口径，PASS=7 不变）；`audit_assertions.py qemu-fr/tools` **202 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71（0 SKIP / 0 失败）**，`gate_r39.log` GATE_EXIT=0。

## Round 40 补充记录（2026-12-26，三路窄化单问；未改 C/H、未重建）

- **R40-A（`r40_3f5cd_writer.md`，9 PASS / 0 FAIL / 35 INFO / 8 STATIC；1 例受控实跑 14,998,761 步 `truncated=False`、`stopped_by=duration` 3.0s，watch `0x3F5CD` len=1；诊断激励）**：静态普查——可回收写者 **15 处（A=15，B=0）**、读者 8、邻域写站点 20（立即数=10、loaded=3、computed=2）；立即数 6 直写 n=0；A 段 `ldi:20` 引用 `0x3F5CD` 21 处、B=0，32 位字面量 0。10 处立即数写者只写 1/2/3（与 06 不符），非立即数候选 5 处：computed `0x08859E`、`0x089CFE`；loaded `0x089E8E`、`0x089F50`、`0x08AEEC`。实跑：`0x3F5CD` 仅 1 笔同值写（step 11577，`00→00`，watch_pc=`0x00080518`，insn_pc=`0x080516`，boot 早期），**变值写 n=0**，结束读回 `0x00`；15M 步窗口未复现 `06` 写入。**结论：`0x3F5CD=06` 的写者与条件未闭环**（候选为上述 5 处非立即数站点或基址不可回收/寄存器间接 store）；已闭环部分：`06` 经 `0x0ACF26 ldub r0,[r4]`→`0x0ACF2A stb` 拷入 TX 描述符 `0x4184F`，为变长帧载荷长度，载荷本体源缓冲 `0x3F4C8`。遗留：06 具体写者/条件、RX 侧长度原始来源、写入函数间接调度入口、寄存器间接 store 未计入。
- **R40-B（`r40_8423_writer.md`，9 PASS / 0 FAIL / 2 INFO / 6 STATIC；0 例新 QEMU，纯静态，继承 R31/R37 工件）**：`0x8423=0x98` **写者未闭环**——可回收类别内 0 个定点站点（纯 `@Rj` 直接基址覆盖 A=0/B=0；r13 族行基址回收至 `0x8400..0x84BF` 且偏移 0x23 者 A=0/B=0；行基址合成函数内偏移 0x23 存储 0 条）。普查基数：A 段存储 30,215（不可回收 25,903）、B 段 284,366（不可回收 279,680）；r13=0x23 站点 A=24/B=3（基址均不可回收）；源立即数 `0x98` 站点 A=3/B=16（基址均不可回收）；填充块内 7 条存储偏移为 0x25/0x26/0x28，无 0x23（复核 R39-C）。**填充块 `0x1A3C6A..0x1A3CA2` 调用者**：唯一静态回收调用点 `0x1A221E call:d @r12`（loader `0x1A2218 ldi:32 r12=0x1A3C6C`），位于调用帧 `1A1E84..1A2238`，条件 `1A2214 cmp r10,#0` + `1A2216 bne:d`（r10≠0 跳过）；直接 call/分支命中 0，字面量 `0x1A3C6C` 仅该 ldi 编码处，无独立 ROM 指针表。**自然进入无直接证据**：R37 nat（10,826,069 步）与 R31 nat（10,703,985 步）trace 监控清单均不含块入口/写者 PC，仅数值旁证（reader 0→末态 0x30/0x20 与块内值吻合）；调用帧 `1A1E84` 两例均被 chain 监控命中，但 `1A221E` 条件调用是否取用未监控。遗留：不可回收 store 未排除、守卫自然触发时序、RAM 构造函数指针/向量表间接入口、0x98/0x30/0x20 位段语义。
- **R40-C（`r40_slot3f040_vals.md`，13 PASS / 0 FAIL / 12 INFO / 6 STATIC；0 例新 QEMU，纯静态 + R38/R31/R39 工件回放）**：**写槽 `0x3F040` 无第四处**——immediate 可达写者仍 R35-B 三处：`0x0AD69C st [R6],R4`（注册回调指针，R6=0x3F040，R5≠0 且 R4≠0 才写）、`0x0AD6EA st [R6],R0`、`0x0AD6FE st [R12],R0`（清槽）；立即数载入点仅 `0x080B82`（读路径）、`0xAD67C`（helper）、`0xAD6F8`（清槽入口）；B 段 0 处。**`0x0AD4F4`**：A 段合法函数头，经调用点 `0xAD4EC call 0xAD67C`（前 `0xAD4E8 ldi:20 R4=0xAD4F4`）→ `0xAD69C` 入槽，属 `0xADxxx` 派发族、与 `0xAD430` 为兄弟通道回调，体内引用 `0xACBDA`、字段指针 `0x3F8C6`。**`0x0ACAFE`**：A 段合法函数头，经 `0xAD20A`（载入 `0xAD206`）、`0xAD53E`（`0xAD53A`）、`0xAD548`（`0xAD544`）三处 → `0xAD67C` → `0xAD69C` 入槽；序言 R8=`0x41A56`，位图 `0x41A56`/定时器 `0x0050` 状态机模块回调；`0x0ACB28` 位于 `0xACAFE` 函数体内（高 nibble 分支段），`0x0ACBDA` 为同族被引用入口，`0xAD74C` 为裸 `ret` 空桩；u32BE 绝对指针 A/B 均 0 命中（指针只经 ldi:20 入寄存器）。**R38 回放一致**：`0x080B94` 站点 R0=`0xAD430`×1（注入反事实预置）、`0xAD4F4`×1、`0xACAFE`×30，R4 全=`0x3F040`、R5 全=0；槽终值 `0xACAFE`；R38 槽写 watch=0，两次 stub 间隔内具体哪个调用点实写无动态记录。遗留：RAM 指针表/帧相对寻址间接写槽、helper R5 实时值、`0xAD4F4`/`0xACAFE` 函数体执行与返回路径动态观测、槽位 watch/断点逐笔钉住。
- **验证**：新增 3 探针（`probe_r40_3f5cd_writer.py` / `probe_r40_8423_writer.py` / `probe_r40_slot3f040_vals.py`）`py_compile` 通过、真实运行退出 0；`audit_assertions.py qemu-fr/tools` **205 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71（0 SKIP / 0 失败）**，`gate_r40.log` GATE_EXIT=0。

## Round 41 补充记录（2026-12-26，三路窄化单问；未改 C/H、未重建）

- **R41-A（`r41_3f5cd_candidates.md`，18 PASS / 0 FAIL / 18 INFO / 13 STATIC；0 例新 QEMU，纯静态 + 既有工件/快照回放）**：承接 R40-A，`0x3F5CD=06` 的 5 个非立即数候选在 A 段译码流全部存在且均为 `stb` 直写：loaded（源 `0x3F4C8` 载荷缓冲）`0x089E8E`/`0x089F50`/`0x08AEEC`、read-modify-write `0x089CFE`、computed `0x08859E`。函数入口 `{0x0884FE,0x089CF2,0x089E6E,0x089F0A,0x08AEB4}` 与 TX 读者链 `{0x0ACDC0,0x0ACE4E,0x0ACEF6,0x0ACFA0}` 无同名交集、无直接 `call` 相交（只经共享低 RAM 字段 `0x3F5CD`/`0x3F4C8` 间接相连）；既有工件 JSON/watch PC/ctx 快照中候选站点执行命中 n=0；R37 回放 `0x4184F` 4 笔写、变值写仅 `00→06 @step 153,295,156 @0x0ACF2A`。间接入口：`0x89CF2` 入回调槽 `0x3F048`（`0x0883B4`/`0x0897A4`）、`0x89E6E`/`0x89F0A` 见 ROM 描述符表 `0x0E3C60/0x0E3C84`、`0x8AEB4` 入口未回收。**结论：`0x3F5CD=06` 的写者与条件仍未闭环**（静态不可判定哪一站服务 cmd 0x20；不可回收寄存器间接 store 未覆盖，本清单为下界）。
- **R41-B（`r41_1a221e_trigger.md`，7 PASS / 0 FAIL / 9 INFO / 4 STATIC；1 例自然启动 QEMU 被动采样 11,042,134 步 `truncated=False`、boot tick=800）**：**填充块自然触发动态闭环**——帧入口 `0x1A1E80` step 1,564,546，`0x1A1E84 enter #576`；条件点 `0x1A2214 cmp r10,#0` step 1,577,150，reglog 采样 `r10=0x00000000/r4=0x00000000/ps=0x001F0034`（r3=0x17、r5=0x100、r13=0x28）；r10==0 → `0x1A2216 bne:d` 不取 → loader `0x1A2218 ldi:32 r12=0x1A3C6C`（1,577,960）→ `0x1A221E call:d @r12`（1,577,961）→ 填充块入口 `0x1A3C6C`（1,577,963）→ 守卫 `0x1A3C7E/0x1A3C86`、`0x1A3C8E`（row+0x25=0x30，1,577,978）、`0x1A3C96`（row+0x26=0x20，1,577,982）、`ret:d 0x1A3C68`（1,577,983）各命中 1 次 → 返回后 `mov r10,r4`/`cmp`/`mov r4,r10` → `leave 0x1A2232`（1,577,989）；全链路每个锚点计数=1。boot 后 gdb `0x8423=0x98(152)`、`0x8425=0x30(48)`、`0x8426=0x20(32)`，与 R37 自然例一致，**R39-C 填充写者动态闭环**（`0x8425/0x8426` 来源 = 填充块 `0x1A3C8E`/`0x1A3C96` 经 `0x1A221E` 自然进入）；`0x8423=0x98` 不属本块，写者仍未定位。静态：r10 由 `0x1A2212 mov r10,r4` 定值（r4 来自前序兄弟调用 `0x1A2D82` 返回，取值来源未静态还原），r10!=0 经 `bne:d` 跳 `0x1A2224` 跳过填充块；帧入口唯一直接调用 `0x1A1BB2 call:d`；读者帧 `0x1A1B08` 经 `0x14F06C`（loader `0x14F066`）/`0x1A454C`（loader `0x1A4546`）间接进入。
- **R41-C（`r41_slot3f040_watch.md`，6 PASS / 0 FAIL / 13 INFO / 2 STATIC；1 例 R38-A 受控配方 QEMU：`inject-vec 0x19` @step 1,500,000 + 槽 `0x3F040` 预置 `0x0AD430`，14,999,919 步 `truncated=False`、`stopped_by=wall_clock`；诊断激励/内存反事实）**：**槽 `0x3F040` 逐笔写 watch 动态归因**——trace 锚点 W1 `0x0AD69C st [R6],R4` 317 次、W2 `0x0AD6EA st [R6],R0` 2 次、W3 `0x0AD6FE st [R12],R0` 0 次；watch 原始字节 1,284 条 → 重放 321 笔写入（落盘前 50 笔归因：W1 46、W2 2、inject 预置 1、boot 第四候选 1）。写槽序列：step 9802 同值零化 `0x080516`（old=new=0，唯一第四处候选）→ 1,500,000 预置 `0x000AD430`（dumpmem 1,500,010 字节 `00 0a d4 30`）→ 1,500,045 W2 清槽 → 1,500,195 W1 注册 `0x0AD4F4` → 1,802,685 W2 清槽 → 1,802,752 W1 注册 `0x0ACAFE` → 后续 W1 同值 `0x0ACAFE` 反复注册；终值 watch=gdb=`0x000ACAFE`。`0x0AD4F4` 函数体 entry=1（体段 29 PC 全命中）、`0x0ACAFE` entry=316（体段 24 PC 全命中，含 `0x0ACB28`），call 站点 `0x080B94` R0 采样 `0xAD430×1→0xAD4F4×1→0xACAFE×30`、R4 全 `0x3F040`、R5 全 0；vec 0x19 受理 318、RLT50 arms/fires 317/317。**结论：三处静态写者中 W1/W2 动态归因成立，W3 窗口内未执行，无变值第四写者**（窗口外 RAM 指针表/帧相对寻址间接写面不排除）。
- **验证**：新增 3 探针（`probe_r41_3f5cd_candidates.py` / `probe_r41_1a221e_trigger.py` / `probe_r41_slot3f040_watch.py`）`py_compile` 通过、真实运行退出 0（R41-B 修复组织阶段 `run_natural()` 的 `pnf.base_env` 解包 bug；R41-C 移除宽捕获 `except: pass` 并单实例重跑）；`audit_assertions.py qemu-fr/tools` **208 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71（0 SKIP / 0 失败）**（`gate_r41.log`，GATE_EXIT=0）；清理 `~/d300work` 仅保留 `B3000112.bin`、`ctx_*`、`gate_*.log`。
- **遗留**：R41-A 三个 loaded 站点哪一个实际写 `06` 与触发命令、间接调度入口（`0x3F048` 回调/ROM 表 `0x0E3C60/0x0E3C84`）、`0x3F7C8` 族算术来源、不可回收 store；R41-B `0x1A2D82` 返回 r4 的决定条件/`0x8423=0x98` 写者、守卫字段与位段语义、r9 行号单独 reglog；R41-C `0xAD4F4/0xACAFE` 回调业务语义与 R5 实时值、窗口外间接写槽、`0x080516` 零化归属、硅级事件源→vec 0x19；前轮遗留（`0x3F5CD=06` 写者、`0x8424` 定点写者、`r3=0x200` 语义、gate5AB0 bit0 口径、`0x0AD752` 根入口、`0x3F4CA` 写者、walker key 匹配译码）仍挂账。

## Round 42 补充记录（2026-12-26，三路窄化单问；未改 C/H、未重建；三路均 0 例新 QEMU）

- **R42-A（`r42_a_ipc.md`，29 PASS / 0 FAIL / 2 INFO / 9 STATIC；0 例新 QEMU，纯静态 + 既有工件回放）**：`0x3F5CD=06` 三个 loaded 候选的间接调度来源静态闭环——描述符表族 `0x0E3C5C`（12B/项，tag/ptr）中 `0x0E3C60=0x089E6E`（AR）、`0x0E3C84=0x089F0A`（AU），仅两处读表代码 `0x0898AA`/`0x089AD2`，上游汇入 ROM 任务表 `0xFE03C` 的任务入口 `0x089632`；槽 `0x3F048` 6 处注册写者（`0x0883BC/0x088430/0x088A8A/0x0897AC/0x089858/0x089A12`，其中两处注册 `0x089CF2`），读者为 vec `0x1B` 跳板 `0x080BD4`（向量槽 `0xFFF90`）→取槽→`call r0`，即 vec `0x1B`→`0x089CF2`（RMW 写者 `0x089CFE`）；`0x08AEB0`（含 `0x08AEEC`）由 `0x08AE78` 调用、外层 `0x08AE2C` 见第二段表 `0x0E3E30..`（MA..MO 项 ptr 全 `0x08AE2C`）；命令表 cmd `0x20` 条目 `0x0E6A88`，TX 组帧 `0x0ACEF6` 读长度槽 `0x3F5CD`/源 `0x3F4C8`；TX/IPC 区无调用/i20 边落入候选集合，既有工件动态命中 0。**结论：间接调度入口（表/槽/vec 跳板）静态闭环；三候选实际写 `06` 的触发命令、任务 `0x089632` 准入、槽清槽与 vec `0x1B` 事件源仍 OPEN**。`0x08AEB4` 无独立入口引用（仅 `0x08AEB0` 内 `enter` 点）。
- **R42-B（`r42_b_1a2d82.md`，8 PASS / 0 FAIL / 6 INFO / 3 STATIC；0 例新 QEMU，纯静态 + 既有工件回放）**：`0x1A2D82` 完整 48 条指令静态闭环——入口 `stm1/st/enter #8`、`ret @0x1A2DE4`；行基址 `0x8400+ch*0x50`（`mul #0x50` + `0x8400`），只读 `u8[entry+0x3E]`（cmp #1）、读/条件写 `u16[entry+0x28]`（`=1`），无 `+0x23/24/25/26/41` 直接访存；调用点 `0x1A220E call r12` 返回后 `0x1A2212 mov r10,r4`，仅 `r4==0` 才进填充块 `0x1A3C6C`（0=放行）。**`0x8423=0x98` 跨宽度存写普查**：B 段无 `0x8420..0x8426` 绝对地址载入点；可回收行基址站点内无 `stb` 写 `0x8423`、无 `sth/st` 覆盖 `0x8423`；行初始化 `0x1A359C` 写偏移 `{0x04,0x08,0x0C,0x10,0x14,0x18,0x1C,0x20,0x24}` 不含 0x23；ROM 无 `+0x23==0x98` 同构模板。`0x8423=0x98` 写者仍未定位。
- **R42-C（`r42_c_gate5ab0.md`，25 PASS / 0 FAIL / 7 INFO / 6 STATIC；0 例新 QEMU，纯静态 + 既有工件回放）**：**gate5AB0（`0x9F595AB0`）bit0 上游静态闭环到 B 任务 2 入口 `0x1200AC`**——`0x1706C4 btstl #1` 测的是 bit0（掩码 `0x01`，更正 R22 记作 bit1），结果经 `0x1706D2` 写 `0x9F59EE68`=1/0；任务 2 直线初始化直接调用 2 个 bit0 置位站：`0x1204AC borl #1,r10`（`r10=0x9F595AAC+4`，函数 `0x120472`，唯一调用者 `0x12013A`，条件 `0x1204A6 btstl #2 @0x50000104`，bit1=1 时 `0x1204F0` 跳过）与 `0x14E6E2 borl #1,r0`（函数 `0x14E622`，`r11=0x9F595AAC→r0+4`，任务 2 `0x1200DA`→`0x1200E0 call r12` 进入，条件 `u8[0x9F58F4A4]≠0` 否则 `beq 0x14E6F2` 跳过；块内另置 AB0 bit3 `0x14E6DC`、AAC bit2 `0x14E6F0`）。第三候选 `0x21ABC4 borl #1,r6`（函数 `0x21AB66`，同函数 `0x21AB9A bandl #0xFE` 条件清 bit0；仅 u32 字面量引用 `0x272250/0x27225C`，无 rel12 调用者，表分发入口未闭）。其余直接 AB0 写者（`0x178BE8`、`0x21A228` 兜底）以 `0x87` 保留 bit0；自然值 `0x09`（bit0=1/bit3=1）与任务 2 置位链一致。分派表 `0x1CA6C0` 含 handler `0x178B92`/`0x17827A`，表基址无字面量引用，dispatcher 未定位。**OPEN**：`0x50000104` bit1、`0x9F58F4A4` 自然字节值、两站运行期命中与 `0x21AB66` 表入口未直接观测。
- **验证**：新增 3 探针（`probe_r42_a_ipc.py` / `probe_r42_b_1a2d82.py` / `probe_r42_c_gate5ab0.py`）`py_compile` 通过、真实运行退出 0（纯静态，无 QEMU 启动）；`audit_assertions.py qemu-fr/tools` **211 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU ...`）**70/71（0 SKIP，1 失败）**：失败项为 PARITY `Flash长忙虚拟时序` 的 `LB2 编程 busy done 虚拟耗时落在微秒级窗口（0..200us）`，现场 `done=(19572,223) wall=1.001s`（超窗 23us，宿主负载抖动）；随后单独干净重跑 `probe_flash_longbusy.py` **13/13 PASS**（`done=(6164,92)`），确认该失败为时序抖动而非代码回归；`gate_r42.log` 已保留但不计为通过，下一轮须复跑干净 gate 全绿。清理 `~/d300work` 仅保留 `B3000112.bin`、`ctx_*`、`gate_*.log`。
- **遗留**：R42-A 三候选实际写 `06` 的触发命令/任务 `0x089632` 准入/槽 `0x3F048` 清槽/vec `0x1B` 事件源；R42-B `0x8423=0x98` 写者、不可回收/结构体基址写面、`0x1A2D82` 子函数返回码与外设条件；R42-C `0x50000104` bit1 与 `0x9F58F4A4` 自然值及两站运行期命中、`0x21AB66` 表分发入口与 `0x21AB9A` 清位条件、`0x1CA6C0` dispatcher；前轮遗留（`0x3F5CD=06` 写者与 RX 侧长度原始来源、`0x8424` 定点写者、`0xAD4F4/0xACAFE` 业务语义与 R5 值、`r3=0x200` 语义、`0x0AD752` 根入口、`0x3F4CA` 写者、walker key 译码）仍挂账。

## Round 43 补充记录（2026-12-26，三路窄化单问；未改 C/H、未重建；纯静态 + 既有工件回放，0 例新 QEMU）

- **R43-A（`r43_triple_static.md`；A 段表 `0x0E3E30`）**：12 项（12B/项）全解码——MA/MB/MC/MD/MI/MO（flags 0003/0004/8003/8004/0001/0039，extra 高字 0/1/2/3/5/D）ptr 全 `0x08AE2C`；SS/QQ/UQ/US/UU/qa 指向 `0x08B036/0x08B028/0x08B03E/0x08B08A/0x08B0A0/0x08B100`。A 镜像字面量普查：`0x0E3E30`/`0x08AEB0`/`0x08AEB4`/`0x08AE78` 均 **n=0**；`0x08AE2C` n=6 全在表前 6 项 ptr 字段（`0xE3E34..0xE3E70`，非代码引用）。**结论：表内容确证，但表 reader 与 `0x08AEB4` 独立入口在字面量面不可见（需基址+偏移/间接寻址），仍 OPEN**。
- **R43-B（`r43_triple_static.md`；B 段 `0x9F58F4A4` / `0x50000104`）**：`0x9F58F4A4` 全 B 镜像仅 1 处字面量引用——`0x14E624 ldi:32`（i32 字段 `0x14E626`，位于函数入口 `0x14E622 stm1` 内，与 R42-C 读取站 `0x14E6C6 ldub` 同函数）。`0x50000104` 共 5 处字面量、均为 `ldi:32`：`0x40248` 后随 `0x4024E ldi:8 #0x7F`→`0x40250 stb`（早期写 `0x7F` 候选，`stb` 目标操作数语义未确认）；`0x1204A0`→`0x1204A6 btstl u4=2`（R42-C 门控，bit1）；`0x1751F8`→`0x1751FE btstl u4=2`（bit1，后随 `0x175200 beq`/`0x175202 ldi:32 #0x120F24`）；`0x17AB9C`→`0x17ABA2 btsth u4=4`；`0x17AC28`→`0x17AC2E btsth u4=4`（后两处 bit4，后续 `ldi:8 #0x01`/`#0x80`）。**结论：`0x50000104` 条件读 4 处 + 早期 `stb 0x7F` 写候选 1 处；若该 `stb` 确写本地址则 boot 置 bit0..6 全 1，与 `0x1204A6` bit1 跳过条件潜在冲突；运行期位值、真正写者与 `0x1204AC` 门控是否执行仍 OPEN**。
- **R43-C（`r43_triple_static.md`；A 段 `0x0ACAFE` trap 站）**：`0x0ACAFE..0x0ACB2E` 线性 24 条（与 R41-C `fn_acafe/pcs_hit` 24 PC 对齐），含两处 `int #0x40`：`0x0ACB16`（前置 `0x0ACB0E ldi:8 #0xEC→r12`、`0x0ACB12 ldi:8 #8→r5`，svc `0xEC`）与 `0x0ACB2C`（`0x0ACB24 ldi:8 #8→r4`、`0x0ACB26 ldi:8 #0→r5`、`0x0ACB28 ldi:8 #0xE9→r12`，svc `0xE9`=sys_sta_tsk(8,0)，与既有 `0xACC00` 同 svc 口径）。R41-C 受控 watch 工件回放：24 PC 含两 trap 站均命中。**结论：受控例中 Task8 创建 trap（`0x0ACB2C`）确实执行；但该次未检查 Task8 TCB，自然启动 TCB8 仍全 0 的原因（内核返回码/参数保持/准入/重复创建拒绝）仍 OPEN**。
- **验证**：新增 1 探针 `probe_r43_triple_static.py`（18 PASS / 0 FAIL / 3 INFO / 3 STATIC，纯静态 + 工件回放、0 例新 QEMU）`py_compile` 通过、运行退出 0；`audit_assertions.py qemu-fr/tools` **212 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71 全绿（0 SKIP，0 失败）**（`gate_r43.log`，GATE_EXIT=0）。清理 `~/d300work` 仅保留 `B3000112.bin`、`ctx_*`、`gate_*.log`。
- **遗留**：A 段表 `0x0E3E30` reader 与 `0x08AEB4` 入口；B 段 `0x50000104` 运行期位值/真正写者（含 `0x40250 stb` 目标语义）、`0x9F58F4A4` 自然字节值；`0x0ACAFE` 两 trap 站在自然/受控运行中的 r4/r5/r12 实测值与 Task8 TCB 关系；R42 及以前遗留（`0x3F5CD=06` 触发、`0x8423=0x98` 写者、`0x21AB66` 表入口、A↔B 真实 IPC、Task8/flag9、aux DMA 等）继续挂账。

## Round 44 补充记录（2026-12-26，三路窄化单问；未改 C/H、未重建；1 例 B 自然启动 + 两路纯静态）

- **R44-A（`r44_a_bdyn.md`，7 PASS / 0 FAIL / 5 INFO / 2 STATIC；1 例 `d300-b` 自然启动 10,855,765 步未截断 tick=800、`B3000112.bin` 原样；道具：trace 锚点、reglog@`0x40250`、`D300_WATCH=0x9F58F4A4` len=1、结束前 gdb 读）**：静态站点 `0x40248 ldi:32 r0=0x50000104 → 0x4024E ldi:8 r1=0x7F → 0x40250 stb [r0]=r1`（同块后续写 `0x50000204=0x09`、`0x50000304=0x00`，更正 R43-B 摘要中对立即数的误记）。动态：trace `0x40248`@164、`0x4024E`@165、`0x40250`@166 各 1 次；reglog `r0=0x50000104 r1=0x7F r15=0x8400 ps=0x00100004`；结束读回 `0x50000104=0x7F`（`gpio 0x7000000A=0x0A` bit4=0；自然配方 `D300_FW_DEV=1` 走 `(regs&~sts104)|sts104` 分支 bit1 保留、bit6=1，关闭该开关时默认 R_CFG 分支会用 `CFG_STATUS=0x42` 清 bit1/bit6——该读回仅对本配方成立，真机未验证）。`0x1204A6 btstl u4=2` 命中 1 @257,385，bit1=1 → `0x1204AC borl` 命中 0（跳过）；`0x14E624`@220,254 → `0x14E6C6 ldub`@220,993 → `0x14E6E2 borl #1` 命中 1 @221,007（读到 `u8[0x9F58F4A4]=1` 走非零路径）；`0x1751FE btstl u4=2` 命中 1 @422,181；`0x17ABA2/0x17AC2E` 窗口内命中 0。`0x9F58F4A4` watch 两笔写：step 99,170 pc `0x40384` 00→00（同值零初始化）、step 220,551 pc `0x14E6B4` 00→**01**（函数 `0x14E622` 内，前置 `0x14E6B0 ldi:8 #1 r0` → `0x14E6B4 stb [r8]=r0`，r8=0x9F58F4A4），末读 `01`。**结论：R43-B 的 `stb` 目标语义与 `0x50000104` 运行期读回（该配方）、`0x9F58F4A4` 自然值与写者 `0x14E6B4`、`0x1204AC` 跳过 / `0x14E6E2` 执行在自然启动例中闭环；`0x17ABA2/0x17AC2E` 触发条件仍未闭环**。
- **R44-B（`r44_bc_static.md`，A 段表族 `0x0E3C5C` + `0x08AE2C` 调用点；纯静态 0 例新 QEMU）**：`0x0E3E30` 不是独立表——`0x0E3C5C` 起 12B/项连续 51 项（idx0 AR→0x089E6E、idx3 AU→0x089F0A、idx39..44 MA/MB/MC/MD/MI/MO→0x08AE2C、idx45..50 SS/QQ/UQ/US/UU/qa→0x08B036/0x08B028/0x08B03E/0x08B08A/0x08B0A0/0x08B100，结束于 `0x0E3EC0`）；`0x0E3E30 == 0x0E3C5C + 39*12`。A 全镜像 `ldi:20/ldi:32` 普查：`0x0E3E30` n=0、`0x0E3C5C` n=2（`0x0898B6`/`0x089AD8`）、`0x08AE2C` n=5（`0x088170/0x088512/0x0896A6/0x08992E/0x089944`，下一条均为 `call`/`call:d @r12`）、`0x08AE78/0x08AEB0/0x08AEB4` n=0、`0x0E3EE4` n=1 @`0x08A65A`（表外）。两个 reader 均以 `ldi:20 0x0E3C5C` 为基址：`0x0898AA` 按 `u8[0x3FE66]×12` 单条查表（`0x0E3C5C+39×12=0x0E3E30` 落 MA 项），`0x089AD2` 以 `idx=0..255`、tag 比较扫描（本段无显式越界检查，255 会越出 51 项表尾）。**结论：R43-A 的"第二段表 0x0E3E30 reader 未见"由该表族与两个 reader 解释；5 个 `0x08AE2C` 调用点中实际服务命令 0x20/写 `0x3F5CD=06` 的站点仍未闭环**。
- **R44-C（`r44_bc_static.md`，A 侧 int #0x40 svc 表；纯静态 0 例新 QEMU）**：A TBR `0xFFC00`，vec 0x40 槽 `0xFFEFC` u32BE=`0x0FE3C0`；入口 `lsl r12,#1 → ldi:32 r13=0x0FE3B8 → lduh → extsh → add → call @r12`（16 位有符号偏移）。svc 0xE9(−23) 项 `0x0FE38A=0x0680 → 0x0FEA38`（sys_sta_tsk）、0xEC(−20) `0x0FE390=0x0870 → 0x0FEC28`（sys_ref_tsk）、0xE8(−24) `0x0FE388=0x0850 → 0x0FEC08`（sys_get_tid）；默认桩 `0x0FE3B8/0x0FE3BC=ret:d`，对照 svc 0xF9(−7) 落回默认桩。`0x0FEA38` 与 B `0x414C8` 前 27 条助记符/归一化操作数全同（仅 rel9 分支位移不同；常量 A `0x0FE00C`/`0x45980`/`0x459F1` ↔ B `0x54BFC`/`0x68000000`/`0x68000131`，第二常量相对首常量偏移 A=0x71、B=0x131）；`0x0FEC28` 与 B `0x417EC` 同构（B 在 idx19 多 1 条 `nop`，去掉后 29 条全同）。调用侧 `0x0ACB16` 前 `0x0ACB0E ldi:8 #0xEC`+`0x0ACB14 extsb`；`0x0ACB2C` 前 `0x0ACB24 #8 r4`/`0x0ACB26 #0 r5`/`0x0ACB28 #0xE9`+`0x0ACB2A extsb`。**结论：A 侧 svc 0xE9/0xEC 是完整实现不是空桩；这不能推出 Task8 已创建——自然 TCB8 仍 0x10 的原因是 `0x0ACB28/0x0ACC12` 未自然到达，受控 trap 命中后 TCB8 是否变化仍留待动态实测**。
- **验证**：新增 2 探针 `probe_r44_a_bdyn.py`（7 PASS / 0 FAIL / 5 INFO / 2 STATIC，1 例自然启动真实退出 0）、`probe_r44_bc_static.py`（24 PASS / 0 FAIL / 1 INFO / 4 STATIC，纯静态退出 0）`py_compile` 通过；`audit_assertions.py qemu-fr/tools` **214 个探针 0 FAIL / 75 条既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71 全绿（0 SKIP，0 失败）**（`gate_r44.log`，GATE_EXIT=0）；未改 C/H、未重建。清理 `~/d300work` 仅保留 `B3000112.bin`、`ctx_*`、`gate_*.log`。
- **遗留**：R44-A `0x17ABA2/0x17AC2E` 自然触发条件、`0x21AB66` 表入口/`0x21AB9A` 清位、`0x50000104` 读回在 `D300_FW_DEV=0`/真机下语义、`0x14E622` 比较循环业务含义；R44-B 5 个 `0x08AE2C` 调用点与命令 0x20/`0x3F5CD=06` 的关系、`0x3F048` 清槽/vec 0x1B 事件源；R44-C 受控 trap 命中后 Task8 TCB/内核返回码实测、`0x0ACC12` 路径与自然触发条件；前轮遗留（`0x3F5CD=06` 写者与 RX 长度来源、`0x8423=0x98` 写者、`0x8424` 定点写者、A↔B 真实 IPC、Task1/Task6/flag9、aux DMA 等）继续挂账。
