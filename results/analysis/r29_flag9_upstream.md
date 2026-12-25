# R29-C flag9 `0x8000` 计数回调链上游取证（0x3F40D bit2 / 0x3F407 bit7 写者与事件溯源）

- 日期：2026-12-25
- 探针：`qemu-fr/tools/probe_r29_flag9_upstream.py`
- 工件：`results/analysis/artifacts/r29_flag9_upstream/r29_flag9_upstream.json`
- 探针计数：**13 PASS / 0 FAIL / 20 INFO / 9 STATIC**（6 例：`natural_xfer` 自然基线、`diag_full_long` 全激励长窗口、`diag_no_rlt50`、`diag_no_tick2`、`diag_no_both`、`cfa_hold_bit2` 诊断反事实；各例 trace 均 `truncated=False`）
- 固件：`data/A3000111.bin`，基址 `0x80000`，TBR `0xFFC00`，大端
- 审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 0 FAIL，新文件未新增 WARN（存量 75 条 WARN 不变）

> **边界声明**：本轮只读取证——未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` 的 C/H，未跑重建，未做任何 git 写操作，未改 KNOWN_ISSUES / README / 既有报告。动态仅用 PC 探针锚点 `dumpmem` 只读快照与入口采样（logw），未对 A 侧内核 RAM 挂字节 watch、未写 RAM 伪造事件/IRQ。`diag_full_long` 与三个对照例的动态结论来自 QEMU 诊断激励替身（RLT50 vec `0x19`、TICK2 vec `0x13`、手工 UART 帧），**不等同真实 D300 硬件时序、自然启动路径或真机行为**；`cfa_hold_bit2` 为 poke 反事实例，其结论不充自然证明。静态普查覆盖立即数寻址、位 RMW、`dmov` 绝对直写、常量载入寄存器集合与 ROM 数据指针；基址+Disp 写、块拷贝、跨函数间接表写本轮不可解析，已在 §2.3 标注为缺口。

## 1. 结论速览

### 1.1 已闭环（确证）

1. **`0x3F40D` bit2（链 B 门控）置位站点唯一**：`0x08186C`（`borl u4=4`，注册函数体，入口 `0x081858`，R27 已验证唯一直接调用者 `0x081514`）。动态 6 例该站点各 firing **1 次**（注册时刻），无其他置位站点。
2. **`0x3F40D` bit2 清位站点共 2 处**：
   - `0x081870`（`bandl u4=11`，注册函数早退分支）——6 例动态 **0 命中**，实际未被走过；
   - `0x0822E4`（`bandl u4=11`，cb_dec_B 归零 ack，位于 handler `0x0822CE`，经 ISR `0x0808A8` 间接调用）——仅 `diag_full_long` firing **1 次**，对应计数归零后的 ack。
3. **自然例 bit2 在注册后一直保持置位**：logw 采样显示进入 `0x0808A0` 时 `0x3F40D` 由 `0x00`（注册前）变为 `0x04`（注册后），此后未再被清除；自然例不存在"周期性清位再置位"的路径。自然例 14 次 bit2 测试中，9 次发生在注册前（现场 `0x00`，不通过），5 次在注册后（现场 `0x04`，通过并派发）。
4. **两个替身 handler 静态不引用任何门控字节**：vec `0x13` 槽 `0x3F028=0x0ACBDA`、vec `0x19` 槽 `0x3F040=0x0ACAFE`，函数体均不触达 `0x3F402..0x3F40D`；对照例中 vec `0x19` 代理受理 191 次、handler `0x0ACAFE` 命中 191 次，`cb_dec_b` 仍为 5（与双替身皆去的对照例相同），**替身不直接驱动链 B 递减**。
5. **`0x3F407` bit7 handler `0x0AF6C8` 与链 B 无直接交互**：函数体不引用 `0x3F40D`；它递减自有状态字节 `0x458FF`，经 `int 0x40`（`r12=0xD0`，`R4=10`）置 flag10 位（`0x800/0x200/1`），尾部 `0x0AF72C` 清自身门控 bit7，属独立链。
6. **直写/dmov 扫描为空**：全镜像无 `dmov/dmovh/dmovb` 绝对地址直写 `0x3F402..0x3F40D`；无绝对 `stb/sth/st` 直写门控字节；门控常量只载入 R0..R11，**从不载入 R13/R14/R15**；ROM 数据区 u32 指向门控/计数槽的指针为 0。

### 1.2 未闭环（候选 / 缺口）

1. **第 6–8 次递减的驱动事件身份未定位**：三个对照窗为 18.3–21.7M 步，未覆盖 `diag_full_long` 23M–40M 步的尾部；全激励长例多出的 3 次递减（5→8）发生在尾部窗口，其上游外设事件/状态位本轮未观测到。替身经其他任务/状态间接抬升门控位的路径不能排除，但无静态证据。
2. **`0x3F407` bit7 的上游事件类型未追溯**：6 处置位站点所属函数（`0x0AD7BE`、`0x0AEBC4`、`0x0AEC84`、`0x0AED1E`、`0x0AF436`、`0x0B7F6C`）的语义、调用来源与 ROM 指针表 `0x0E6CC8/0x0E6CCC/0x0E6CE0` 的归属未解析。
3. **不可解析形态**：基址+Disp、R13+Rj、R15+udisp6、跨函数函数指针表写、块拷贝写对门控字节的影响本轮静态不可覆盖；如后续出现新的写者嫌疑，需先补这一类扫描。

### 1.3 对 R28 标注的一处修正

R28 报告把 `0x081BF0`（`bandl u4=7`）标为清 `0x3F40D` bit2。按 fr30 语义：`bandl` 以掩码低 nibble 做 AND（`0b111` 保留 bit0/1/2、清 bit3），该站点清的是 **bit3**（第三链 `0x081BDE` 的门控），与 bit2 无关。bit2 清位站点以本节 §1.1 第 2 条为准。

## 2. 静态写者普查

### 2.1 `0x3F40D`（链 B bit2 所在字节）写者分类

共 15 个位 RMW 站点，无直写、无 dmov。语义分类如下（函数入口为向前首个 `br`/函数边界；间接调用者格式 `调用PC(ldi@载入点)`）：

| PC | 指令 | 掩码 | 分类 | 所属函数 | 调用者 | 语义判定 |
|---|---|---|---|---|---|---|
| `0x08186C` | `borl` | u4=4 | **set bit2** | 注册函数 `0x081858`（census 起点 `0x081856`） | 直接 `0x081514`（R27 已闭环） | 链 B 注册时挂上门控；动态唯一置位站点 |
| `0x081870` | `bandl` | u4=11 | **clear bit2** | 同上 | —（早退分支内） | 注册失败/早退时摘门控；动态 0 命中 |
| `0x0822E4` | `bandl` | u4=11 | **clear bit2** | ISR handler `0x0822CE`（cb_dec_B） | 间接 `0x0808A8(ldi@0x0808A4)` | 计数归零后 ack，清 pending；仅长例 firing 1 次 |
| `0x081BEC` | `borl` | u4=8 | set bit3 | `0x081BDE`（第三链） | 直接 `0x081B8A`、`0x081BA8` | 第三链注册/激活 |
| `0x081BF0` | `bandl` | u4=7 | clear bit3 | `0x081BDE` | 直接 `0x081B8A`、`0x081BA8` | 第三链 ack/早退（R28 误标为 bit2，见 §1.3） |
| `0x0A8CC6` | `borl` | u4=1 | set bit0 | `0x0A8C32` | — | 兄弟链 bit0 激活 |
| `0x0A8E96` | `bandl` | u4=14 | clear bit0 | `0x0A8DEC` | 间接 `0x0A6DC6(ldi@0x0A6DC2)` | 兄弟链 ack |
| `0x0A900E` | `borl` | u4=1 | set bit0 | `0x0A8FDC` | 间接 `0x0A6ABE(ldi@0x0A6ABA)` | 兄弟链激活 |
| `0x0A90C4` | `bandl` | u4=14 | clear bit0 | `0x0A8FDC` | 间接 `0x0A6ABE(ldi@0x0A6ABA)` | 兄弟链 ack |
| `0x0A910C` | `borl` | u4=1 | set bit0 | `0x0A90F6` | 间接 `0x0A6CF2(ldi@0x0A6CEE)` | 兄弟链激活 |
| `0x0A9132` | `bandl` | u4=14 | clear bit0 | `0x0A90F6` | 间接 `0x0A6CF2(ldi@0x0A6CEE)` | 兄弟链 ack |
| `0x0A9264` | `bandl` | u4=14 | clear bit0 | `0x0A9248` | 间接 `0x081B06`、`0x0896F6`、`0x0DB3B0`（各 ldi@前址） | 兄弟链 ack |
| `0x0A986A` | `bandl` | u4=14 | clear bit0 | ISR handler `0x0A9822` | 间接 `0x08089A(ldi@0x080896)` | bit0 链 ISR 尾部清 pending |
| `0x0DC3EC` | `bandh` | u4=13 | clear bit5 | `0x0DC37E` | 间接 `0x0DB67A`、`0x0DB694`、`0x0DCC5A`、`0x0DCCB2`（各 ldi@前址） | bit5 链 ack |
| `0x0DD2EE` | `borh` | u4=2 | set bit5 | `0x0DD222` | — | bit5 链激活 |

兄弟链（bit0 handler `0x0A9822`、bit3 handler `0x0824F8`、bit5 handler `0x0DDE0C`）在 6 例动态中 handler 命中均为 0，与 R28 一致。

### 2.2 `0x3F407`（bit7 所在字节）写者分类

共 19 个位 RMW 站点，无直写、无 dmov。bit7（0x80）相关 12 处：

| PC | 指令 | 掩码 | 分类 | 所属函数 | 调用者 / 指针 |
|---|---|---|---|---|---|
| `0x0AD7FC` | `borh` | u4=8 | **set bit7** | `0x0AD7BE` | 无直接调用者；与下方 `0x0AD816` 同函数成对 |
| `0x0AD816` | `bandh` | u4=7 | **clear bit7** | `0x0AD7BE` | 同上 |
| `0x0AEC2E` | `borh` | u4=8 | **set bit7** | `0x0AEBC4` | ROM 指针 `0x0E6CC8` |
| `0x0AECD6` | `borh` | u4=8 | **set bit7** | `0x0AEC84` | ROM 指针 `0x0E6CCC` |
| `0x0AEDA2` | `borh` | u4=8 | **set bit7** | `0x0AED1E` | ROM 指针 `0x0E6CE0` |
| `0x0AF45C` | `borh` | u4=8 | **set bit7** | `0x0AF436` | 间接 `0x0ADEAC(ldi@0x0ADEA8)`、`0x0AEB6A(ldi@0x0AEB66)` |
| `0x0B7FE2` | `borh` | u4=8 | **set bit7** | `0x0B7F6C` | — |
| `0x0AE124` | `bandh` | u4=7 | **clear bit7** | `0x0AE08A` | 间接 `0x0AEBBE`、`0x0AEC3C`、`0x0AECE4`、`0x0AEDB6`（各 ldi@前址） |
| `0x0AEE5E` | `bandh` | u4=7 | **clear bit7** | `0x0AEE00` | 间接 `0x0AD7B6(ldi@0x0AD7B2)` |
| `0x0AF030` | `bandh` | u4=7 | **clear bit7** | `0x0AEFF6` | — |
| `0x0AF2EC` | `bandh` | u4=7 | **clear bit7** | `0x0AF2A2` | 间接 `0x081A3E`、`0x081AFA`、`0x0896FC`（各 ldi@前址） |
| `0x0AF72C` | `bandh` | u4=7 | **clear bit7** | ISR handler `0x0AF6C8` | 间接 `0x080704(ldi@0x080700)` |

其余位站点（bit4 `0x087D4A`/`0x088092`，bit1 `0x08C630`/`0x08C644`，bit0 `0x097486`，bit6 `0x0E2F9A`/`0x0E302E`）与链 B 无关，明细见 JSON `static.writers`。

### 2.3 可达性扫描（直写 / 间接 / 表寻址）

| 扫描项 | 结果 | 证据 |
|---|---|---|
| `dmov/dmovh/dmovb` 绝对地址直写 `0x3F402..0x3F40D` | **0 条** | JSON `static.dmov_writes=[]`；STATIC 计数 |
| 绝对 `stb/sth/st` 直写门控字节 | **0 条** | 各字节 `writers` 中 `kind=direct_store` 为空 |
| 门控常量载入寄存器集合 | R0(175)、R1(2)、R2(1)、R3(1)、R4(4)、R5(2)、R6(7)、R7(2)、R8(4)、R9(7)、R10(5)、R11(4)；**R12/R13/R14/R15 均未载入** | JSON `static.loaded_regs` |
| R14+disp / R13+Rj / R15+udisp6 形态静态可达性 | **不可达**（基址寄存器无门控常量载入） | JSON `static.disp_reachable_regs={}` |
| ROM 数据区 u32 指针指向门控字节 / 计数槽 0x417F8 / 回调槽 0x417F4 | **0 个** | JSON `static.rom_ptrs={gate:[],cnt_cb:[]}` |

> 缺口：函数运行时经寄存器间接（基址来自任务上下文/外设基址表）写入、以及跨函数指针表调用的写者，本轮静态无法穷举；动态也未挂字节级 watch（按既有安全套路，内核 RAM 不挂 `D300_WATCH` 影子窗口）。

## 3. 动态事件序列

### 3.1 六例总览

配置沿用 R28：base env（ADC/TICK/TICK2B 向量 `0x2B`/`A_DISPATCH/UART1/D592/AF/XFER524/XFER534）；`diag_full_long` 追加 UART3、RLT50 vec `0x19`、TICK2 vec `0x13`、`D300_TIMER2_MS=2400` 与 UART3 帧 `01 00 FE`；桩 `PAIRS=7` 对 `55 57`，`INTERVAL=0.20s`，起步 1.2s，`TRACE_LIMIT=40,000,000`。

| 用例 | 诊断 | 步数 | 计数 `0x417F8` | cb_dec_b | `0x3F40D` | `0x3F407` | flag9 | cb_f4 / setflg | bit2 测试 | 受理（向量:次数） |
|---|---|---|---|---|---|---|---|---|---|---|
| `natural_xfer` | 否 | 22,365,087 | 3（8→3） | 5 | 04 | 80 | 0x00040704 | 0 / 0 | 14 | 2B:1739, 3F:47, 23:7, 1E:7 |
| `diag_full_long` | 否 | 39,996,320 | **0** | **8** | 00 | 80 | 0x00048704 | **1 / 1** | 26 | 2B:7499, 3F:67, 19:264, 13:6, 24:3, 23:7, 1E:7 |
| `diag_no_rlt50` | 否 | 19,101,708 | 3 | 5 | 04 | 80 | 0x00040704 | 0 / 0 | 14 | 2B:1736, 13:1, 3F:47, 23:7, 1E:7 |
| `diag_no_tick2` | 否 | 21,735,099 | 3 | 5 | 04 | 80 | 0x00040704 | 0 / 0 | 14 | 2B:1742, 19:191, 3F:46, 23:7, 1E:7 |
| `diag_no_both` | 否 | 18,263,849 | 3 | 5 | 04 | 80 | 0x00040704 | 0 / 0 | 14 | 2B:1734, 3F:46, 23:7, 1E:7 |
| `cfa_hold_bit2` | **是（反事实）** | 21,700,511 | 4 | 4 | 04 | 80 | 0x00040704 | 0 / 0 | 13 | 2B:1721, 3F:47, 23:7, 1E:7 |

补充动态计数：ISR `0x080588` 入口命中（isr_2b）自然 1739 / 长例 3295 / 对照 1734–1742 / 反事实 1721；handler `0x0AF6C8` 命中 148 / 535 / 148 / 148 / 148 / 147；计数回写站点 `0x0822D8` 命中与 cb_dec_b 一致（5 / 8 / 5 / 5 / 5 / 4）。

### 3.2 `0x3F40D` 改写事件（RMW firing 明细）

- **6 例共同 firing**：`0x08186C`（set bit2，×1）；其余共同站点属其他门控字节——`0x081758`（`0x3F404` bit1 置，×4）、`0x082250`（`0x3F404` bit1 清，×4）、`0x0826EC`（`0x3F40C` bit5 清，×1）、`0x0ADE5C`（`0x3F402` bit7 置，×1）、`0x0AF63C`（`0x3F402` bit7 清，×1）、`0x0AD7FC`（`0x3F407` bit7 置，×1）、`0x0CF572`（`0x3F403` bit4 清，×1）。
- **仅 `diag_full_long` 额外 firing**：`0x0822E4`（清 bit2，×1，归零 ack）；`0x0AF72C`（`0x3F407` bit7 清，×2）；`0x0AD816`（`0x3F407` bit7 清，×1）；`0x0AF45C`（`0x3F407` bit7 置，×2）；`0x0AF3FE`（`0x3F404` bit7 清，×1）。
- **全程 0 命中**：`0x081870`（bit2 早退清位）、`0x081BF0`（bit3 清位）及全部 bit0/bit5 站点。

### 3.3 进入 `0x0808A0` 时 bit2 现场值（logw 采样）

| 用例 | 采样步序 | `0x3F40D` 现场 | 说明 |
|---|---|---|---|
| `natural_xfer` | 870,796 | 0x00 | 注册前进入，bit2 未置位，测试不通过 |
| `natural_xfer` | 17,209,788 | 0x04 | 注册后进入，bit2 置位，测试通过 |
| `diag_full_long` | 877,935 | 0x00 | 注册前 |
| `diag_full_long` | 17,422,048 | 0x04 | 注册后 |
| `diag_full_long` | 28,596,919 | 0x00 | 归零 ack（`0x0822E4`）后，bit2 被清 |

对照例与反事实例未挂 logw（短窗，结论以 RMW firing 与终态快照为准）。

## 4. 替身对照与归属判断

### 4.1 三个最小对照（短窗 ~18–22M 步）

| 对照 | 保留 / 去除 | 代理受理 | 替身 handler 命中 | cb_dec_b | 计数 | 与 `no_both` 对比 |
|---|---|---|---|---|---|---|
| `diag_no_rlt50` | 去 RLT50（vec 0x19），留 TICK2（vec 0x13） | 13:1 | `0x0ACBDA` ×1 | 5 | 3 | 持平 |
| `diag_no_tick2` | 留 RLT50（vec 0x19），去 TICK2（vec 0x13） | 19:191 | `0x0ACAFE` ×191 | 5 | 3 | **持平**：191 次代理流量未多转化一次链 B 递减 |
| `diag_no_both` | 两替身皆去 | 无 | 无 | 5 | 3 | 基线 |

**判断（现有证据支持的部分）**：
- 静态侧：两个替身函数体不引用 `0x3F402..0x3F40D` 任何门控字节（JSON `static.proxy_gate_refs`）；
- 动态侧：vec `0x19` 代理密集受理（191 次）时链 B 递减次数与双替身皆去的基线相同；
- 据此**排除"替身 handler 直接写门控 bit2 驱动链 B"**这一最直接的路径。

**不能排除的部分**：对照窗未覆盖长例尾部（23M–40M 步），替身是否经其他任务/状态间接抬升门控位、或长例尾部多出的 3 次递减是否来自外部真实外设事件，本轮无观测证据，记为缺口（§6）。

### 4.2 反事实例 `cfa_hold_bit2`（诊断，不充自然证明）

- 激励方式：在 ISR `0x080588` 入口经 poke 强制 `0x3F40D=0x04`（保持 bit2，上限 64 次）；不改变固件模型。
- 结果：cb_dec_b=4、计数 4、isr_2b=1721、bit2 测试 13，未随 bit2 保持而多派发递减。
- 解读：cascade 为线性顺序，前段门控段不通过时根本到不了 `0x0808A0`；强制保持 bit2 不能把前段缺失的事件补回来。该例仅用于验证门控顺序约束，**不代表自然启动或真机行为**。

## 5. `0x3F407` bit7 与 handler `0x0AF6C8`

### 5.1 handler 函数体（`0x0AF6C8`，经 ISR `0x0806FC` `btsth u4=8` 派发）

反汇编要点（JSON `static.handler_0AF6C8`）：

1. 读状态字节 `0x458FF`，减 1 回写（`stb @r4`）；判零 / 判 bit1 分支。
2. 调助手 `0x0B03E4`（直接调用者 `0x0AF674`、`0x0AF6E8`、`0x0AF7C0`）与 `0x0B05E2`（直接调用者 `0x0AF6EA`）；两助手为查表/算术回写型（`lduh`/`extsh` 查表 + `sth` 回写），具体表语义未解析。
3. 清状态位：`0x44C90` bit7（`bandh 7`）、`0x458F0` bit0（`bandl 14`）、`0x44C90` bit6（`bandh 14`）；测试 `0x458D9` bit2 分支。
4. 三次 `int 0x40`（`r12=0xD0`，sys_set_flg）：`R4=10`（flag10），`R5=0x800` / `1` / `0x200`——**置的是 flag10，不是 flag9**。
5. 尾部 `0x0AF72C bandh u4=7` 清 `0x3F407` bit7（ack 自身门控）。
6. 函数体**不引用 `0x3F40D` 及 `0x417F8/0x417F4`**，与链 B 无直接交互。

### 5.2 bit7 上游现状

- 动态：自然例 `0x0AD7FC`（置 bit7）firing 1 次，终态 `0x3F407=0x80`；长例额外有 `0x0AD816`（清）×1、`0x0AF45C`（置）×2、`0x0AF72C`（清）×2，终态仍 `0x80`。
- 未解析：成对 set/clear 的 `0x0AD7BE` 函数语义；三个带 ROM 指针表（`0x0E6CC8/0x0E6CCC/0x0E6CE0`）的函数 `0x0AEBC4/0x0AEC84/0x0AED1E` 归属；bit7 对应的外设事件类型（采集/对焦/时序类）未定位。

## 6. 边界与遗留

### 6.1 本轮边界

- 未改任何 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` C/H；未重建 QEMU；未跑 git；未改 KNOWN_ISSUES.md、README*.md、results/analysis/README.md、docs/progress-log.md。
- 动态观测为 PC 探针计数 + 只读 `dumpmem` 快照/入口采样；未挂内核 RAM 字节 watch。诊断激励例（RLT50/TICK2/手工 UART 帧）与反事实 poke 例均不等同真机/自然启动。
- 静态证据标注为 STATIC 计数；动态命中标注为 INFO；PASS 断言均可失败（计数/终态/受理向量/截断标志），未把观测记录或恒真条件充作断言。

### 6.2 遗留问题（转入下一轮候选）

1. **长例尾部 3 次递减的事件身份**：需要覆盖 23M–40M 步尾部的长窗对照（或在尾部区间挂 PC/状态采样），定位 `0x0822CE` 第 6–8 次派发前的上游事件；继续排查替身经任务/状态间接抬升门控的可能。
2. **`0x3F407` bit7 上游**：解析 `0x0AD7BE` 成对 set/clear 语义、ROM 指针表 `0x0E6CC8/CC/CE0` 与三个带指针函数的归属，判定 bit7 对应外设事件。
3. **不可解析写形态**：补基址+Disp、R13/R15 间接、跨函数指针表与块拷贝写的扫描；若后续出现新的门控写者嫌疑，优先核对这些路径。
4. **助手表语义**：`0x0B03E4` / `0x0B05E2` 的查表索引与回写字段含义未解析。

### 6.3 复现命令

```bash
D300_QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
  PYTHONDONTWRITEBYTECODE=1 \
  python3 -u qemu-fr/tools/probe_r29_flag9_upstream.py
```

审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 0 FAIL。
