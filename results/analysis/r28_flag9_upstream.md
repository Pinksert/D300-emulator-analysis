# R28-C flag9 `0x8000` 计数回调链上游门控取证（ISR cascade / 门控字节写者普查）

- 日期：2026-12-25
- 探针：`qemu-fr/tools/probe_r28_flag9_upstream.py`
- 工件：`results/analysis/artifacts/r28_flag9_upstream/r28_flag9_upstream.json`
- 探针计数：**10 PASS / 0 FAIL / 20 INFO / 5 STATIC**（两例：`natural_xfer` 自然基线、`diag_full_long` 全激励长窗口；两组 trace 均 `truncated=False`）
- 固件：`data/A3000111.bin`，基址 `0x80000`，TBR `0xFFC00`
- 审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 0 FAIL，新文件未新增 WARN（存量 75 条 WARN 不变）

> **边界声明**：本轮只读取证——未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` 的 C/H，未跑重建，未做任何 git 写操作，未改 KNOWN_ISSUES/README/既有报告。动态仅用 PC 探针/锚点 `dumpmem` 只读快照，未对 A 侧内核 RAM 挂字节 watch、未写 RAM 伪造事件/IRQ。`diag_full_long` 的动态结论来自 QEMU 诊断激励替身（RLT50 vec `0x19`、TICK2 vec `0x13`、手工 UART 帧），**不等同真实 D300 硬件时序、自然启动路径或真机行为**。静态普查只覆盖立即数寻址与位 RMW；基址+Disp 写、块拷贝、间接写本轮不可解析，已在 §3.3 标注为缺口。

## 1. 背景与本轮目标

R27-C（`r27_flag9_8000.md`）已静态闭环链 B：注册 `0x081514 → 0x081858`，计数 `0x417F8=8`，回调槽 `0x417F4=0x0822F2`，递减包装 `0x0822CE`（回写站点 `0x0822D8`），归零经槽 call `0x0822F2 → 0x08231A set_flg(9,0x8000)`。R27 遗留：① 门控字节 `0x3F402..0x3F40D` 各 bit 上游写站点与外设寄存器位未追溯；② 长窗口第 6–8 次 `cb_dec_B` 派发驱动事件未定位；③ 自然基线为何只 5 次派发、与全激励差异归因未明；④ 缺失事件身份未定。

本轮在不改模型的前提下：静态反汇编 timer ISR `0x080588` cascade，逐位映射测试站点与 handler；全镜像普查门控字节写者；动态只读对照自然基线与全激励长窗口的位测试/派发计数、计数快照与受理向量。

## 2. 静态取证

### 2.1 ISR `0x080588` cascade 结构

`0x080588`（vec `0x2B`，R20/R27 动态绑定）是一段大型轮询 ISR（出口 `reti 0x080968` / `ret:d 0x0809BA`）。prologue 后依次 `ldi` 装载 `0x3F40E / 0x3F404 / 0x3F407 / 0x3F018`，随后按 `0x3F402 → 0x3F405 → 0x3F406 → 0x3F407 → 0x3F408 → 0x3F409 → 0x3F40A → 0x3F40B → 0x3F40C → 0x3F40D` 的位域逐段 `btstl/btsth` 测试，不通过即 `beq/bne` 跳过本段 handler。cascade 为线性顺序：前段字节/位未通过会跳过后续段，因此越靠后的门控段，测试站点进入次数越少（见 §3.2 动态计数）。

位测试语义（沿用 `emu/fr_emu.py` 头注）：`u4` 是掩码不是位号；`btstl` 测低 nibble，`btsth` 测高 nibble（bit = 4 + log2(u4)）。`beq` 后随测试：bit 置位时不跳转（通过）；`bne` 后随测试：bit 置位时跳转（通过）。

### 2.2 门控字节位映射表（测试站点 PC → handler）

完整机器码/掩码字段见 JSON `static.gate_map`。

| 门控字节 | bit | 测试站点 | 指令 | 分支 | 派发 handler |
|---|---|---|---|---|---|
| 0x3F402 | 3 | 0x0805B4 | btstl u4=8 | beq:d | 0x0AC260 |
| 0x3F402 | 6 | 0x0805C4 | btsth u4=4 | beq | 0x0AD3C8 |
| 0x3F402 | 7 | 0x0805D2 | btsth u4=8 | beq | 0x0AF61C |
| 0x3F403 | 0 | 0x080972 | btstl u4=1 | beq | 0x0E1E58 |
| 0x3F403 | 1 | 0x08097C | btstl u4=2 | beq | 0x0AF756 |
| 0x3F403 | 2 | 0x080986 | btstl u4=4 | beq | 0x0875DE |
| 0x3F403 | 3 | 0x080990 | btstl u4=8 | beq | 0x0AC010 |
| 0x3F403 | 4 | 0x08099A | btsth u4=1 | beq | 0x0CF54C |
| 0x3F403 | 5 | 0x0809A4 | btsth u4=2 | beq | 0x0875C2 |
| 0x3F403 | 6 | 0x0809AE | btsth u4=4 | beq | 0x08A1D4 |
| 0x3F404 | 0 | 0x0805F8 | btstl u4=1 | beq | 0x0A9656 |
| 0x3F404 | 1 | 0x080602 | btstl u4=2 | beq | **0x08223A（cb_dec_A 链 A）** |
| 0x3F404 | 2 | 0x08060C | btstl u4=4 | beq | 0x0CEA86 |
| 0x3F404 | 3 | 0x080616 | btstl u4=8 | beq | 0x0C104A |
| 0x3F404 | 6 | 0x080620 | btsth u4=4 | beq | 0x0AF734 |
| 0x3F404 | 7 | 0x08062A | btsth u4=8 | beq | 0x0AF64C |
| 0x3F405 | 1 | 0x080638 | btstl u4=2 | beq | 0x096BF8 |
| 0x3F405 | 2 | 0x080646 | btstl u4=4 | beq | 0x0966DE |
| 0x3F405 | 3 | 0x080654 | btstl u4=8 | beq | 0x085106 |
| 0x3F405 | 6 | 0x080662 | btsth u4=4 | beq | 0x089D3C |
| 0x3F405 | 7 | 0x080670 | btsth u4=8 | bne | 0x089D62 |
| 0x3F406 | 0 | 0x080690 | btstl u4=1 | beq | 0x0E1DF4 |
| 0x3F406 | 1 | 0x08069E | btstl u4=2 | beq | 0x0DDD9A |
| 0x3F406 | 2 | 0x0806AC | btstl u4=4 | beq | 0x0DDDC0 |
| 0x3F407 | 0 | 0x0806CA | btstl u4=1 | beq | 0x0973D0 |
| 0x3F407 | 1 | 0x0806D4 | btstl u4=2 | beq | 0x08C636 |
| 0x3F407 | 3 | 0x0806DE | btstl u4=8 | beq | 0x0E2C56 |
| 0x3F407 | 4 | 0x0806E8 | btsth u4=1 | beq | 0x088024 |
| 0x3F407 | 6 | 0x0806F2 | btsth u4=4 | beq | 0x0E3082 |
| 0x3F407 | 7 | 0x0806FC | btsth u4=8 | beq | 0x0AF6C8 |
| 0x3F408 | 0 | 0x08070A | btstl u4=1 | bne | 0x0852CA |
| 0x3F409 | 1 | 0x080738 | btstl u4=2 | beq | 0x0CEACA |
| 0x3F409 | 2 | 0x080746 | btstl u4=4 | beq | 0x089DCA |
| 0x3F409 | 4 | 0x080754 | btsth u4=1 | bne | 0x091370 |
| 0x3F40A | 0 | 0x080794 | btstl u4=1 | beq | 0x0A975E |
| 0x3F40A | 3 | 0x0807A2 | btstl u4=8 | beq | 0x0CEB04 |
| 0x3F40A | 6 | 0x0807B0 | btsth u4=4 | beq | 0x0DDCCA |
| 0x3F40A | 7 | 0x0807BE | btsth u4=8 | bne | 0x08C2AA |
| 0x3F40B | 0 | 0x0807F2 | btstl u4=1 | beq | 0x0D97F6 |
| 0x3F40B | 3 | 0x080800 | btstl u4=8 | beq | 0x08540A |
| 0x3F40B | 4 | 0x08080E | btsth u4=1 | bne | 0x087686 |
| 0x3F40C | 1 | 0x080836 | btstl u4=2 | beq | 0x082334 |
| 0x3F40C | 2 | 0x080844 | btstl u4=4 | beq | 0x09771A |
| 0x3F40C | 3 | 0x080852 | btstl u4=8 | beq | 0x087736 |
| 0x3F40C | 5 | 0x080860 | btsth u4=2 | beq | 0x084900 |
| 0x3F40C | 6 | 0x08086E | btsth u4=4 | beq | 0x0AC9E2 |
| **0x3F40D** | 0 | 0x080892 | btstl u4=1 | beq | 0x0A9822 |
| **0x3F40D** | **2** | **0x0808A0** | **btstl u4=4** | **beq** | **0x0822CE（cb_dec_B 链 B）** |
| **0x3F40D** | 3 | 0x0808AE | btstl u4=8 | beq | 0x0824F8 |
| **0x3F40D** | 5 | 0x0808BC | btsth u4=2 | beq | 0x0DDE0C |

### 2.3 门控字节写者普查

普查方法：全镜像扫描立即数 `ldi:20` 装载目标门控字节，向后跟踪 15 条指令内的 `stb/sth/st` 直写、`bandl/bandh/borl/borh/beorl/beorh` 位 RMW、`btstl/btsth` 测试。**未发现任何直写（`store=0`）站点**；写动作全部为位 RMW。各字节 RMW 站点数与链 B 相关站点如下（完整 PC/掩码/位号见 JSON `static.writers`）：

| 门控字节 | RMW 站点数 | 链上已知站点 | 归类（静态可证部分） |
|---|---|---|---|
| 0x3F402 | 12 | — | ROM `0x0A/0x0AC/0x0AD/0x0AF` 段 handler 位 RMW |
| 0x3F403 | 25 | — | ROM `0x08/0x0A/0x0C/0x0D/0x0E` 段 handler 位 RMW |
| 0x3F404 | 18 | 0x081758 `borl u4=2`（registrar A 置位）；0x08175C / 0x082250 `bandl`（链 A 清位） | 链 A 门控 + 其余 ROM 段 handler |
| 0x3F405 | 12 | — | ROM `0x08/0x09/0x0B` 段 handler 位 RMW |
| 0x3F406 | 10 | — | ROM `0x0D/0x0E` 段 handler 位 RMW |
| 0x3F407 | 19 | — | ROM `0x08/0x09/0x0A/0x0B/0x0E` 段 handler 位 RMW |
| 0x3F408 | 1 | 0x08765E `borl u4=1` | 单一置位站点 |
| 0x3F409 | 11 | — | ROM `0x08/0x09/0x0C/0x0D/0x0CF` 段 handler 位 RMW |
| 0x3F40A | 16 | — | ROM `0x08/0x0A/0x0C/0x0D/0x0CF` 段 handler 位 RMW |
| 0x3F40B | 7 | — | ROM `0x08/0x0D` 段 handler 位 RMW |
| 0x3F40C | 20 | — | ROM `0x08/0x09/0x0A/0x0AC` 段 handler 位 RMW |
| **0x3F40D** | 14 | 0x08186C `borl u4=4`（registrar B 置 bit2）；0x081870 `bandl u4=11`（registrar B 早退清位）；0x081BEC `borl u4=8`（第三链置 bit3）；0x081BF0 `bandl u4=7`（清 bit2）；0x0822E4 `bandl u4=11`（cb_dec_B 归零清位）；余 0x0A8CC6 / 0x0A8E96 / 0x0A900E / 0x0A90C4 / 0x0A910C / 0x0A9264 / 0x0A986A / 0x0DC3EC / 0x0DD2EE | 链 B/第三链门控 + ROM `0x0A/0x0D` 段 handler |

**分类结论（静态）**：
- `borl/borh` = 置位站点，`bandl/bandh` = 清位站点；本轮未把任何 RMW 站点进一步绑定到具体外设寄存器/中断向量。
- 周期自生 vs 外部事件：静态证据不足以判定。RMW 站点分布在多个 ROM 服务段，缺少对应 MMIO 读回/向量绑定链路；按缺口如实记录，不落器件模型。
- **不可解析项**：基址+Disp 偏移写、栈/结构体间接写、块拷贝对这些字节的影响，本轮静态扫描无法覆盖；JSON `static.writers` 仅含立即数可解析站点。

### 2.4 链 B 派发条件逐条指令（`0x3F40D` bit2 路径）

```
0x08088E  ldi:20  r0 = 0x3F40D              ; 门控字节基址
0x080892  btstl   r0, u4=1                  ; bit0 测试（兄弟链 0x0A9822）
0x080894  beq     跳过                       ; bit0 未置位则跳过
0x080896  ldi:20  r12 = 0x0A9822 / call r12
0x08089C  ldi:20  r0 = 0x3F40D
0x0808A0  btstl   r0, u4=4                  ; bit2 测试（掩码 0x04）
0x0808A2  beq:d   跳过                       ; bit2=0 → 不派发链 B
0x0808A4  ldi:20  r12 = 0x0822CE
0x0808A8  call    r12                        ; → cb_dec_B 0x0822CE
0x0808AA  ldi:20  r0 = 0x3F40D
0x0808AE  btstl   r0, u4=8                  ; bit3（兄弟链 0x0824F8）
0x0808B2  ldi:20  r12 = 0x0824F8 / call r12
0x0808B8  ldi:20  r0 = 0x3F40D
0x0808BC  btsth   r0, u4=2                  ; bit5（兄弟链 0x0DDE0C）
0x0808C0  ldi:20  r12 = 0x0DDE0C / call r12
```

`cb_dec_B 0x0822CE` 内（R27 已闭环，本轮复核一致）：`0x0822D4 lduh` 读计数 `0x417F8` → 减 1 → `0x0822D8 sth` 回写（递减唯一站点）；非零返回；归零则 `0x0822E4 bandl 0x3F40D u4=0xB` 清 bit2，读槽 `0x417F4` 并间接 call → `0x0822F2` → `0x08231A set_flg(9,0x8000)`。

**上游条件链**：链 B 派发唯一入口是 ISR `0x080588` 内 `0x0808A0` bit2 测试通过。bit2 的置位者静态为 registrar B `0x08186C`；运行中另有 `0x081BF0`、`0x0A8E96`、`0x0A90C4`、`0x0A9264`、`0x0A986A` 等清位 RMW 站点。bit2 在两次派发之间被清/置的回路对应哪类事件，本轮未追溯到外设。

## 3. 动态取证

环境基线（A 侧，R20/R26/R27 既定）：`-M d300-a -bios data/A3000111.bin`；`D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2 D300_A_DISPATCH=1 D300_A_UART1=1(+IRQ) D300_A_D592=1 D300_A_AF=1 D300_A_XFER524=1 D300_A_XFER534=1`；夹具 1.2s 起步 + 7 对 `55 57`（间隔 0.20s）+ 观测窗口。长例追加 `D300_A_UART3=1(+IRQ) D300_A_RLT50=1 D300_A_TICK2=1 D300_TIMER2_VEC=0x13 D300_TIMER2_MS=2400` 与 UART3 帧 `01 00 FE`。trace 上限 40M，两例均显式校验 `truncated=False`。

> 说明：任务书括号内的 `D300_DISPATCH / D300_EXPEED_PORTS / D300_SER50_IRQ / D300_DUAL60_DEV / D300_DUAL60_STATUS / D300_KEY / tick-every=10000` 组合经模型源码核对属 B 侧（d300-b / B3000112）器件开关，与 R27-C 边界声明一致；本轮 A 侧 Task1 观测沿用上述 A 侧既定基线，未套用该 B 侧组合。

### 3.1 用例结果汇总

| 用例 | 步数 | truncated | cnt_B | 槽 `0x417F4` | `0x3F40D` | flag9 | `cb_dec_B` | `dec_writeback` | `block_a4` | `cb_f4` | `0x08231A` |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `natural_xfer` | 22,083,145 | False | 3 | `0x000822F2` | `0x04` | `0x00040704` | 5 | 5 | 5 | 0 | 0 |
| `diag_full_long` | 39,996,433 | False | 0 | `0x00000000` | `0x00` | `0x00048704` | 8 | 8 | 8 | 1 | 1 |

### 3.2 关键门控位测试 / 派发计数

| 站点（0x3F40D） | 自然 测试进入 | 自然 通过派发 | 长例 测试进入 | 长例 通过派发 |
|---|---|---|---|---|
| bit0 `0x080892` → 0x0A9822 | 14 | 0 | 27 | 0 |
| **bit2 `0x0808A0` → 0x0822CE** | **14** | **5** | **27** | **8** |
| bit3 `0x0808AE` → 0x0824F8 | 14 | 0 | 27 | 0 |
| bit5 `0x0808BC` → 0x0DDE0C | 14 | 0 | 27 | 0 |

对照计数：ISR 入口 `0x080588` 自然 1744 / 长例 3452；链 A `cb_dec_A 0x08223A` 两例均 60；`0x0AF61C` 两例均 4；`0x0AF6C8` 自然 147 / 长例 567；`0x0CF54C` 两例均 1。其余门控段测试站点进入次数沿 cascade 递减（自然 1744→872→436→218→109→54→27，长例 3452→1726→863→431→216→108→54），与 §2.1 线性跳过结构一致。

### 3.3 受理向量直方图与门控快照

| 向量 | natural_xfer | diag_full_long | 含义 |
|---|---|---|---|
| 0x2B | 1744 | 7141 | TICK 定时器（父 ISR `0x080588`） |
| 0x3F | 47 | 59 | dispatch 调度 |
| 0x23 | 7 | 7 | UART1 RX |
| 0x1E | 7 | 7 | D592 |
| 0x19 | 0 | 20 | RLT50 替身（诊断激励，默认关） |
| 0x13 | 0 | 6 | TICK2 替身（诊断激励，默认关） |
| 0x24 | 0 | 3 | UART3 RX（诊断激励帧） |

门控字节终态快照（`0x3F402..0x3F40D`，十六进制）：
- 自然：`00 00 00 00 00 80 00 00 00 00 00 04`
- 长例：`00 00 00 00 00 80 00 00 00 00 00 00`

两例 `0x3F407` 终态均 `0x80`；`0x3F40D` 自然保留 `0x04`（bit2 仍置位、计数未归零），长例归零清位为 `0x00`。

### 3.4 第 6–8 次递减归属判断

- 自然基线：`cb_dec_B` 5 次，计数 8→3；无 `0x19/0x13/0x24` 受理。
- 长例：`cb_dec_B` 8 次，计数 8→0；受理含 `0x19=20`、`0x13=6`、`0x24=3`。差额 3 次递减落在 R27-C 记录的 23M–40M 步区间。
- 静态普查未发现 `0x19/0x13` 替身处理程序直接写 `0x3F40D` 或其 bit2 的站点；链 B 派发唯一入口仍是 ISR 内 `0x0808A0`。因此：**长例多出的 3 次递减与 `0x19/0x13` 诊断替身通道在时间上共存，但静态链路未证实替身直接置位门控 bit2；二者之间是否经中间 handler 间接抬升门控位，本轮证据不足，记为候选而非确证。**

## 4. 结论与遗留

### 4.1 证据分层

**确证（静态 + 动态一致）**
1. 链 B 派发唯一入口是 timer ISR `0x080588` 内 `0x0808A0`（`0x3F40D` bit2），通过后 `call 0x0822CE`；bit0/bit3/bit5 为兄弟链，本轮两例均 0 派发。
2. 自然基线复现计数 8→3（`cb_dec_B=5`、回写 5、槽保持 `0x0822F2`、`0x8000` 未置位、无 `0x19/0x13` 受理）；全激励长窗口计数归零、`cb_f4/0x08231A` 各 1、`0x8000` 置位、Task1 由 `0xE000` 唤醒。
3. 计数 `0x417F8` 写者静态仅 `0x081864`（初值）与 `0x0822D8`（递减回写）；槽 `0x417F4` 写者仅 `0x08186A / 0x08230E / 0x082326`。
4. 门控字节 `0x3F402..0x3F40D` 全部为位 RMW 写，未发现直写站点；cascade 线性跳过结构与动态测试进入次数递减一致。

**候选（中等证据，未闭环）**
5. 长例多出的 3 次递减与 `0x19/0x13` 诊断替身通道时间共存；是否由替身经中间 handler 间接抬升 `0x3F40D` bit2，静态无直接写站点证据，列为候选。
6. `0x3F407` 两例终态均 `0x80`，其 bit7 handler `0x0AF6C8` 长例派发 567 次（自然 147 次），速率与激励强度相关；该位上游事件类型未追溯。

**推测 / 缺口（不臆断）**
7. 各 RMW 站点对应的外设寄存器位、中断向量与周期/外部属性未绑定；是否对应一台尚未建模的慢外设（机身状态、按键、对焦/测光、CF 卡或其他串行通道），静态证据不足，不落器件模型。
8. 基址+Disp 写、间接写、块拷贝对门控字节的影响本轮不可解析。

### 4.2 遗留与下一步

- 追溯 `0x3F40D` 各清位 RMW 站点（`0x081BF0`、`0x0A8E96`、`0x0A90C4`、`0x0A9264`、`0x0A986A` 等）所属 handler 与上游向量，判断 bit2 置/清回路是周期定时事件还是外部事件计数。
- 在 `0x19/0x13` 替身 handler 内挂只读 PC 探针，观察其是否间接触达门控 RMW 站点，区分“诊断替身驱动”与“timer-ISR 自周期事件”。
- 补基址+Disp/间接写扫描，覆盖本轮不可解析的写路径。

## 5. 复现命令

```bash
# 动态取证（两例，trace 上限 40M；产物 JSON 落工件目录）
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r28_flag9_upstream.py

# 断言审计（应 0 FAIL、WARN 维持 75 条）
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

探针环境变量（可选）：`D300_R28_KEEP=1` 保留各例大 trace/临时目录（默认结束即清理）；`D300_R28_WORK` 覆盖临时工作目录（默认 `/home/poohfch/d300work/r28_flag9_upstream`）。

## 6. 清理说明

- 探针默认结束即删除临时工作目录 `/home/poohfch/d300work/r28_flag9_upstream`（各例 trace/日志/err）；本轮未保留大 trace。
- 保留 `~/d300work` 根下 `B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件；未删除用户文件，未改动既有仓库文件。
- 本轮临时脚本与运行日志（`d300_r28_tmp/`、`r28_run.log`）在收尾时一并删除；释放空间以收尾 `du` 记录为准（见回信）。
