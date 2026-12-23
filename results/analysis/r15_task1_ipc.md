# R15：Task1 被 flag3(0x2000) 唤醒后的走向追踪（§1.1 A↔B 真实 IPC，动态实证）

日期：2026-12-24（Round 15）
探针：`qemu-fr/tools/probe_r15_task1_ipc.py`（18 PASS / 0 FAIL，INFO 3）
产物：`results/analysis/artifacts/r15_task1_ipc/r15_task1_ipc.json`
基线：Round 13 `r13_d592_natural.md`（7 轮自然链闭环，set_flg(3) → Task1 唤醒）
QEMU：`/home/poohfch/qemu/build-fr/qemu-system-fr`（2026-12-24 02:39 构建，未重编译）；固件 `data/A3000111.bin`（A 段基址 0x80000）。

## 1. 场景与方法

复刻 R13 自然链，**不改 QEMU 源码、不重建、不写内存、不加额外注入**：

- 环境：`D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2 D300_A_DISPATCH=1 D300_A_UART1=1 D300_A_UART1_IRQ=1 D300_A_UART1_SOCK=<临时 sock> D300_A_D592=1`。
- socket 1.2s 后每 0.20s 送一对 `55 57`，共 7 对；送完后再延长 4.0s 观测窗口（总虚拟时间约 6.4s，`2B` 受理 ≈ 3.2k 拍）。
- 目标 PC 命中计数走 QEMU 逐指令 trace（`-global fr-cpu.trace-insn=10000000 -global fr-cpu.trace-file=…`）；GDB 仅用于续跑（`cont`）与终态只读快照，**不挂 Z0 断点、不改内存**。

> 断点方法取舍：初版改用 GDB `Z0` 软件断点后 guest 被扰动——`0x08133A` 重复命中 13 次、7 次 RX IRQ 与 D592 事件全 0、终态 PC 跑入 RAM 数据区（对照 R8/R12 的断点站点在 RAM `0xA6xxx` 段，本批目标站点多在固件映射段）。因此改用 trace 计数，避免断点补丁影响 TB/指令执行。

## 2. 结论摘要

1. **R13 已闭环链复测成立**：7 对 UART1 字节 → 7 次真实 RX IRQ(vec 0x23) → 7 次 D592 器件事件与 vec 0x1E 受理 → `0x3FF99` bit7=1 → `flag3=0x00002000` → Task1 脱离 WAITING。
2. **Task1 唤醒后没有走向 IPC 初始化链**：唤醒返回点 `0x081492/0x08149A` 均 0 命中；上游静态目标 `0x081516`（→`0x0AD144` UART3 回调槽注册/配置）、Task8 启动站点 `0x0ACB28/0x0ACC12`、Task8 入口 `0x0ACC32` 全部 0 命中；Task8 TCB `0x4699C` 全 0，80 位 A→B 待发位图 `0x3F8C6..0x3F8CF` 与协议槽 `0x41844..0x4184F`、RX 状态块 `0x41A56..0x41A64` 仍全 0；日志无 A 侧 UART3（0x0009x）记录。
3. **Task1 停在哪**：trace 显示 `wai_flg` 站点 `0x08148C`（约 step 46k）→ `0x08148E/0x081490`（svc 0x40 进内核）→ `0xFE3C0` RealOS 内核调度/上下文保存链 → 回到 idle `0xFE510` 自循环（`bra rel9=255`）。**唤醒后 Task1 上下文没有被再次调度到返回点 `0x081492`**；TCB 终态 state=`0x00000000`、wait_ref=`0x00002000`。
4. **Task6 边界保持**：仍 WAITING（state `0x00100004`、wait `0x00000780`），`flag4=0x00000000`；本链只打通 Task5→flag3→Task1，Task6 的 flag4 触发源仍是独立开放项。

## 3. 证据表

### 3.1 目标 PC 命中计数（trace）

| 标签 | 地址 | 命中 | 语义 |
| --- | --- | --- | --- |
| task1_entry | `0x08133A` | 1 | Task1 入口，唤醒前进入一次 |
| t1_wai_flg | `0x08148C` | 1 | `wai_flg(3,0x2000)` svc 阻塞点（R4/R5 口径） |
| t1_resume | `0x081492` | 0 | wai_flg 返回点，唤醒后未再进入 |
| t1_aux_call | `0x08149A` | 0 | 返回后辅助调用，未进入 |
| init_call_1516 | `0x081516` | 0 | `0x081400` 内 `ldi:20 #0xad144, r12; call @r12` |
| uart3_init_ad144 | `0x0AD144` | 0 | UART3 回调槽注册/配置函数入口 |
| sta_tsk8_acb28 | `0x0ACB28` | 0 | `sys_sta_tsk(8,0)` 回调站点 A（`r12=0xE9; int 0x40`） |
| sta_tsk8_acc12 | `0x0ACC12` | 0 | `sys_sta_tsk(8,0)` 回调站点 B |
| task8_entry | `0x0ACC32` | 0 | Task8 入口（stm1 帧） |

命中顺序：`0x08133A`（约 step 44k）→ `0x08148C`（约 step 46k，各次运行宿主调度抖动 ±1k 步），之后再无目标站点命中。

### 3.2 结束内存快照（只读）

| 对象 | 地址 | 字/字节值 |
| --- | --- | --- |
| Task1 TCB | `0x0459FC` | `000459A0 000459A0 00000000 00040002 00000000 00002000 000462B8 FFFFFFFF` |
| Task5 TCB | `0x045AAC` | `00045CD8 00045CD8 00400004 00020000 00000000 FFFFFFFF` |
| Task6 TCB | `0x045AD8` | `00045C68 00045C68 00100004 00040002 00000000 00000780` |
| Task8 TCB | `0x4699C`（8 字） | 全 `00000000`（未被 RealOS 创建） |
| 协议长度/状态槽 | `0x41844..0x4184F` | 全 `00` |
| RX 状态块 | `0x41A56..0x41A64` | 全 `00`（含 `0x41A57=0x00`） |
| A→B 待发位图 | `0x3F8C6..0x3F8CF` | 全 `00`（10B / 80 位） |
| UART3 影子区 | `0x90..0x9F` | `00 80 83 43 00 31 00 00 00 00 00 00 00 00 00 00`（RAM 影子，见 §4） |
| 链状态字节 | `0x3FF98` / `0x3FF99` | `0x57` / `0x80` |
| flag3 / flag4 | `0x45C58` / `0x45C68` | `0x00002000` / `0x00000000` |

### 3.3 日志计数

| 计数项 | 次数 |
| --- | --- |
| 真实 UART1 RX IRQ `raise RX IRQ vec=0x23` | 7 |
| `FR-A-D592:` 器件事件 | 7 |
| 受理中断 vec 0x1E | 7 |
| 受理中断 vec 分布 | `2B≈3.2k（3207/3222，宿主调度抖动）, 3F=36, 23=7, 1E=7` |
| A 侧 UART3 `FR-A-UART[0x0009x]` 行 | 0 |
| UART1 `FR-A-UART[0x0008x]` 行 | 155 |
| UART tx 日志行（来自 UART1 模型） | 14 |
| trace 指令步 | 9,999,241（接近 10M 上限，未截断） |
| 终态 PC（HMP 快照） | `0x0DCD32`（条件分支站点）；trace 尾部为 idle `0xFE510` 自循环 |

## 4. 边界与口径

- 未改 QEMU 源码、未重建二进制、未写内存；无 GDB 内存改写，无 `D300_A_TICK2` 之类替身，socket 仅送 R13 已用的 `55 57` 成对字节。
- trace 上限 10M 步，实记 9,999,241 步；全部目标命中落在 step ≤ 47k，尾部为 idle `0xFE510` 重复，结论不依赖未记录的尾部。
- 本轮**未使能** `D300_A_UART3`（无 UART3 socket/模型挂载）：`0x90..0x9F` 是 RAM 影子，非模型寄存器；其中非零字节 `80/83/43/31` 不能解读为 UART3 状态值。`0x90=0x00` 也没有模型初始 TDRE 位（模型 UART3 默认 `regs[0]|=0x02`）。
- 14 行 tx 日志出自 UART1 模型（0x0008x），不是 A↔B UART3 帧。
- S 系列为 R13 链复测（可失败断言）；B 系列为边界如实断言：观测为 0 时按“边界：仍未…”记 PASS，不把未发生的 IPC 推进写成成功。
- 探针含一次偶发竞态重试；多轮重复跑均为 18 PASS / 0 FAIL。

## 5. 下一步

1. **Task1 唤醒后未被再次调度的根因**：核对 TCB 字段语义（`state=0x00000000` 对应 READY/DORMANT 还是其他），追 `0xFE776/0xFE8D0`（vec 0x3F 调度链）与优先级；确认唤醒是否只消费了 flag、任务上下文未重新入就绪队列。
2. **续跑后的门控位**：静态反汇编 `0x081492` 之后主体（`0x0814A0` 起的 `btsth/bne/beq` 分支），其门控引用 `0x4002A/0x40030/0x40039/0x4003F/0x4005F/0x40060` 等状态字节，逐个确认哪些尚未置位、由哪条事件链置位。
3. 若 Task1 能续跑，再验证 `0x081516 → 0xAD144` 是否填充 UART3 回调槽并挂接 `0x0ACB28/0x0ACC12`，进而 `sys_sta_tsk(8)` 创建 Task8、`0x0ACC32` 进入协议解析。
4. Task6 `flag4=0x780` 触发源（R10/R14 站点 `0x3F07C=0xA93AE`、`0x3F0E4` 状态机、vec 0x25 派发器 `0x080DDA`）仍是独立开放项，与本轮 A↔B IPC 链分开推进。
