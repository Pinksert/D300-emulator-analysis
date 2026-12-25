# R40-A — 0x3F5CD 写者普查：谁把长度字节写成 06、条件与 06 来源

- 轮次：Round 40-A（窄单问，承接 R39-B 遗留）
- 日期：2026-12-26
- 探针：`qemu-fr/tools/probe_r40_3f5cd_writer.py`
- 工件：`results/analysis/artifacts/r40_3f5cd_writer/r40_3f5cd_writer.json`
- QEMU 动态运行：**1 例**（watch `0x3F5CD` len=1；trace_limit 15,000,000；duration 3.0s；truncated=False；未触顶）
- 基线：仓库 HEAD c4c222f；固件 A `data/A3000111.bin`（基址 0x80000）、固件 B `data/B3000112.bin`（基址 0x40000）
- 边界：诊断激励（RLT50/TICK2/手工 UART3/poke/影子区）下的静态普查、既有工件回放与受控实跑；不等同自然启动、真机时序或真机行为；**未刷写机身固件**，未改 C/H、未重建、未下载、未 git。

## 1. 结论先行（按证据分级）

### 1.1 实测（本轮 1 例受控实跑）
1. 实跑配方复用 R31/R37 repro_base：QEMU `/home/poohfch/qemu/build-fr/qemu-system-fr`，`-M d300-a -bios FWA`；U3 帧 `[01 00 FE] / [02 00 00] / [03 00 00]`，poke `0x41A56:!800`（on_pc 0x0ACC84，max=1）；watch `0x3F5CD` len=1。
2. 结果：`total_trace_steps=14,998,761`，`truncated=false`，`stopped_by=duration`（3.0s）；UART1 发 7 包、UART3 发 3 包。
3. `0x3F5CD` 本轮仅记录 **1 笔同值写**：`step=11577`，`old=00 → new=00`（same=True），`watch_pc=0x00080518`，`insn_pc=0x080516`；**变值写 n=0**；实跑结束 gdb 读回 `0x3F5CD=0x00`。
4. 即在本配方、本 15M 步窗口内，**未观测到把 `0x3F5CD` 置成 06 的写事件**；本轮 1 例实跑未能在动态侧闭环写者。

### 1.2 静态可证（反汇编 + 既有工件回放）
1. **`0x3F5CD` 不在任一固件镜像区间**：A `[0x80000,0x100002)`、B `[0x40000,0x740000)`，`0x3F5CD=259341` 在两者之外，属 A 侧低 RAM/MMIO 运行期结构块，固件镜像内无静态初值（探针 PASS×2）。
2. **引用站点**：A 段 **21 处** `ldi:20` 立即数装载 `0x3F5CD`，B 段 **0 处**；A/B 固件内 32 位字面量 `0x3F5CD` 均为 **0**。
3. **可回收写者候选（下界，非全集）**：基址可由 `ldi` 链回收、有效地址精确落到 `0x3F5CD` 的 store 共 **15 处（A=15，B=0）**，全部为 `stb direct@Rj`；按源寄存器生产者分：**立即数 10、运行期加载 3、计算/其他 2**。
4. **没有立即数 6 直写 `0x3F5CD` 的站点**：15 处立即数生产者只取 1/2/3（imm=1 五处、imm=2 三处、imm=3 两处），`imm=6` 计数 n=0。即 06 不可能由这 10 处立即数站点写入。
5. **可回收读者 8 处（A=8，B=0）**；邻域 `[0x3F5C0,0x3F5FF)` 内可回收写站点 20 条（布局线索，非 `0x3F5CD` 本身）。
6. **06 读出链（复核 R37/R39）**：R37 工件 `0x4184F` 共 4 笔写记录，变值写仅 1 笔 `00→06 @step 153,295,156`，`watch_pc=0x000ACF2A`；对应 `0x0ACF08 ldi:20 r4,0x3F5CD` → `0x0ACF26 ldub r0,[r4]` → `0x0ACF2A stb r0,@(r13,r10)`（EA=0x4184F）。06 是运行期从 `0x3F5CD` 读出后拷入 TX 描述符，**不是固件内立即数**。

### 1.3 推断（未实证，标注）
- `0x3F5CD` 与邻域 `0x3F5CC/0x3F5CE/0x3F5D0/0x3F5D2/0x3F5D5…` 字节同属低 RAM 命令/状态块；据 R27 §2.7 与 A↔B IPC 静态审计 §1.2.4，`cmd 0x20` 为变长特例，`len=u8[0x3F5CD]`、`src=0x3F4C8`，故 `0x3F5CD` 是**变长帧载荷长度字节（计数/长度）**，不是枚举、状态码、索引或位图位；运行期值 `06` = 载荷长度 6，载荷本体自 `0x3F4C8` 源缓冲拷出。

### 1.4 遗留（未闭环，不编造）
1. **06 具体由哪一静态候选站点、在何条件下写入 `0x3F5CD`**：本轮实跑窗口内未复现变值写；静态侧仅能把范围缩到 5 处非立即数候选（3 loaded + 2 computed），或一个基址不可回收/寄存器间接的站点（见 §2 下界说明）。
2. **长度值在 RX/命令处理侧的原始来源字段**：即 6 这个计数最初从哪个接收缓冲/字段算得，本轮未定位。
3. 写入 `0x3F5CD` 的函数经哪张调度表/向量被间接进入。
4. 本轮静态普查只覆盖基址可回收站点；寄存器间接、基址不可回收的 store 未计入，清单为**下界**。

## 2. 静态普查方法与口径

- 解码口径对齐 `emu/fr_emu.py` 取址分支：store direct `@Rj`（0x1400/0x1500/0x1600）、store r13off（0x1000/0x1100/0x1200）、store disp（0x3000 disp10×4 / 0x5000 disp9×2 / 0x7000 disp8×1）；load 族对称。
- 基址回收：回溯基址寄存器最近一条 `ldi:20`（16 位装载）形成可回收字面量；r13 偏移额外回收 r13 的 `ldi:8`；disp 族叠加立即数偏移×scale。基址回溯不到即记为不可回收，**不计入**写/读清单，也不据此断言。
- 源寄存器生产者分类：`immediate`（回溯到 `ldi:8` 立即数）、`loaded`（回溯到 `ldub` 运行期加载）、`computed/reg_move/unknown`（add2/sub 计算或其他）。
- 下界提醒：实跑命中的 boot 早期写者 `0x080518` 未出现在 15 处可回收清单内，说明确存在基址不可回收/寄存器间接的写站点；静态清单不覆盖这一类。

## 3. 可回收写者候选清单（15 处，A 段，direct@Rj → 0x3F5CD）

| PC | 指令 | 源 | 生产者 | 基址装载 | 所属函数序言 |
|---|---|---|---|---|---|
| 0x08859E | stb | r0 | computed（add2 @0x08859C，前序含 sub/ldub） | ldi:20 @0x088596 | 0x0884FE |
| 0x08978A | stb | r0 | immediate imm=1 | ldi:20 @0x089772 | 0x089770 |
| 0x0898F0 | stb | r0 | immediate imm=1 | ldi:20 @0x0898EC | 0x089830 |
| 0x0899FE | stb | r0 | immediate imm=1 | ldi:20 @0x0899FA | 0x089908 |
| 0x089A66 | stb | r0 | immediate imm=1 | ldi:20 @0x089A62 | 0x089908 |
| 0x089CFE | stb | r0 | computed（add2 @0x089CFC，自读 ldub[0x3F5CD]） | ldi:20 @0x089CF2 | 0x089BEA |
| 0x089E8E | stb | r0 | loaded ldub[r6] @0x089E88 | ldi:20 @0x089E8A | 0x089BEA |
| 0x089F50 | stb | r0 | loaded ldub[r4] @0x089F4A | ldi:20 @0x089F4C | 0x089F0A |
| 0x08A1CA | stb | r0 | immediate imm=2 | ldi:20 @0x08A1C2 | 0x08A102 |
| 0x08A9BA | stb | r0 | immediate imm=2 | ldi:20 @0x08A9B4 | 0x08A8E6 |
| 0x08AD06 | stb | r0 | immediate imm=3 | ldi:20 @0x08AD00 | 0x08ACB6 |
| 0x08AD62 | stb | r0 | immediate imm=2 | ldi:20 @0x08AD5C | 0x08AD1C |
| 0x08AEEC | stb | r9 | loaded ldub[r5] @0x08AEE6 | ldi:20 @0x08AEE8 | 0x08AEB4 |
| 0x08B090 | stb | r0 | immediate imm=1 | ldi:20 @0x08B08A | 0x08AFC8 |
| 0x08B21E | stb | r0 | immediate imm=3 | ldi:20 @0x08B21A | 0x08B1B8 |

- 能产出非 1/2/3、理论上可承载长度值的候选仅 5 处：`0x08859E`、`0x089CFE`（computed）、`0x089E8E`、`0x089F50`、`0x08AEEC`（loaded）。
- 立即数 10 处写入的是 1/2/3，与 06 不符；不得据静态表断言其中某处在运行期写了 6。

## 4. 可回收读者清单（8 处，A 段，ldub → 0x3F5CD）

| PC | 指令 | 目标寄存器 | 基址装载 | 所属函数序言 |
|---|---|---|---|---|
| 0x088382 | ldub | r0 | ldi:20 @0x08836C | 0x088362 |
| 0x089CF6 | ldub | r0 | ldi:20 @0x089CF2 | 0x089BEA |
| 0x089D00 | ldub | r0 | ldi:20 @0x089CF2 | 0x089BEA |
| 0x089D06 | ldub | r0 | ldi:20 @0x089CF2 | 0x089BEA |
| 0x089E90 | ldub | r0 | ldi:20 @0x089E8A | 0x089BEA |
| 0x089EA0 | ldub | r0 | ldi:20 @0x089E8A | 0x089BEA |
| 0x0AAE22 | ldub | r0 | ldi:20 @0x0AAE1E | 0x0AA69C |
| 0x0ACF22 | ldub | r0 | ldi:20 @0x0ACF08 | 0x0ACEF6 |

其中 `0x0ACF22`（即 R39 记录的 `0x0ACF26` 解码口径）为已闭环的 06 读出点；其余读者在状态块读回/比较路径，用途本轮未展开。

## 5. 既有工件回放

- R31 repro_base trace：truncated=False，39,995,520 步，157 条 watch 写；R37 live：14,998,768 步，truncated=False，stopped_by=duration 3.0s，69 条写；R37 回放 `0x4184F` 共 4 笔，唯一变值写 `00→06 watch_pc=0x000ACF2A`（insn_pc=None，step 超 trace_limit）。
- R31/R37/R38/R39 JSON 内 `3F5CD` 出现次数：r31=0、r37=0、r38=3、r39=37，均为静态引用/字段，**无 `0x3F5CD` 写事件回放**。既有 watch 锚点为 `0x41A56/4184A/41A5B/41A5E/41A60/3F8C6` 与 `0x41848` len=8 窗，此前从未 watch `0x3F5CD`；本轮是首次对 `0x3F5CD` 挂 watch。

## 6. 受控实跑记录（1 例）

| 项 | 值 |
|---|---|
| qemu | /home/poohfch/qemu/build-fr/qemu-system-fr |
| trace_limit | 15,000,000 |
| 实际步数 | 14,998,761 |
| truncated | false（未触顶） |
| stopped_by | duration（3.0s） |
| watch | 0x3F5CD，len=1 |
| watch 记录 | 1 笔（step=11577，old=00 new=00 same=True，watch_pc=0x00080518，insn_pc=0x080516） |
| 变值写 | n=0 |
| 读回最终值 | 0x00 |
| UART1 发包 | 7 |
| UART3 发包 | 3 |

说明：`0x080518` 这笔 boot 早期同值写不在 §3 的 15 处可回收清单内，属基址不可回收/寄存器间接站点；同值写不改变长度字节，不构成 06 的写入证据。

## 7. 对本轮三问的直接回答

1. **谁把 `0x3F5CD` 写成 06？** 未闭环。静态可回收写者下界 15 处，其中 10 处只写立即数 1/2/3、与 06 不符；剩余候选为 3 处 loaded（`0x089E8E/0x089F50/0x08AEEC`）与 2 处 computed（`0x08859E/0x089CFE`），或基址不可回收/寄存器间接站点。本轮实跑窗口内未复现变值写，watch_pc 未能锁定真实写者。
2. **什么条件下写 6？** 静态不可判定。按语义（R27 §2.7 / IPC §1.2.4），该长度字节在 `cmd 0x20` 变长帧的命令处理/组帧路径上被置位；触发该命令的具体 RX 条件与分支未定位（遗留）。
3. **06 是载荷长度复制自哪里？** 已闭环部分：06 = 运行期从 `0x3F5CD` 读出的字节，经 `0x0ACF26 ldub` → `0x0ACF2A stb` 拷入 TX 描述符 `0x4184F`；`0x3F5CD` 字段语义为变长帧载荷长度，载荷本体源缓冲 `0x3F4C8`。未闭环部分：长度计数值 6 在 RX/命令侧由哪个原始字段/缓冲算得，本轮未定位。

## 8. 工件路径

- 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r40_3f5cd_writer.py`
- 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r40_3f5cd_writer.md`
- 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r40_3f5cd_writer/r40_3f5cd_writer.json`（16.7 KB，≤1MB；writers/readers/neighbors 截前 50 + total）

## 9. 复核工件引用

- R39-B：`results/analysis/r39_byte06_src.md`、`artifacts/r39_byte06_src/r39_byte06_src.json`
- R38-B：`results/analysis/r38_proto_byte06.md`、`artifacts/r38_proto_byte06/r38_proto_byte06.json`
- R37-C：`probe_r37_proto_window_fullwatch.py`、`artifacts/r37_proto_window_fullwatch/r37_proto_window_fullwatch.json`
- R27 §2.7、A↔B IPC 静态审计 §1.2.4（命令 0x20 变长特例 `len=u8[0x3F5CD]`、`src=0x3F4C8`）
