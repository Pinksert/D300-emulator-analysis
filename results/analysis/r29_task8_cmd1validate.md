# Round 29-A：Task8 cmd1 校验段语义 / 0xAA AA AA 帧头来源 / 0x3F8FB 回填链取证

- 日期：2026-12-25（CST）
- 探针：`qemu-fr/tools/probe_r29_task8_cmd1validate.py`（自包含，复用 R27/R28 的 Gdb/base_env/free_port/Hmp 框架与 trace/锚点/reglog/poke 写法）
- 证据 JSON：`results/analysis/artifacts/r29_task8_cmd1validate/r29_task8_cmd1validate.json`
- 计数：**PASS=26，FAIL=0，INFO=30**（静态断言计入 PASS；观测项记 INFO）
- 断言审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 170 个探针文件 **0 FAIL**，WARN 75 条（与 R28 基线一致，本轮新增文件未新增 FAIL/WARN）
- 本轮边界：只新增探针、本报告与 JSON 工件；未改任何既有 C/H 文件、未重建 QEMU、未做 git 写操作、未改 KNOWN_ISSUES/README/既有报告。

## 0. 边界声明（务必先读）

所有动态结论均来自 QEMU 诊断激励 / 内存反事实：RLT50 替身、TICK2 向量 0x13（2400ms）、手工注入 UART3 帧、poke 直改 RAM 位图。**不等同自然启动、不等同真机行为**；探针未刷写任何机身固件。本轮 `aa_5b` 用例虽经**真实固件 ISR→拷贝→校验→派发→handler** 链路得到 AA AA AA 成功路径，但帧字节仍是手工 UART3 注入的诊断激励，不代表协议自然成功帧已经观测到。

静态证据口径：`ldub rj,ri` 地址=R[rj]、目的=R[ri]；`cmp R[ri],R[rj]` 标志=R[ri]−R[rj]。校验段内部分判断为寄存器相对寻址，表项索引与计数字节/半字极性未能完全坐实之处，下文标注「静态推断」，未当作定论。

## 1. 结论速览

1. **校验段 0x0AD030 共 5 处判断**（J1–J5，详见 §2）：proto 计数 0x4184A、命令号 0x41A5E、命令表项 b0/b1、状态字节 0x41A5B、命令号是否等于 0x1F；任一退出判断命中均经 0x0AD0A6 → 0x0AD0B0 辅助簇后 `ret:d`，不进入派发。
2. **帧头 0x41A66..68 来自 RX 缓冲 0x41954 起 3 字节**，由拷贝簇 0x0AD700 按 RX 升序逐字节拷到命令表项 p2=0x41A66；长度取表项 b1=3。UART3 帧 `01 00 FE` 落入 [0x41952]=01、[0x41953]=00、[0x41954]=FE，故帧头为 FE 00 00（剩余两字节读未占用的 00）。
3. **AA AA AA 可经真实拷贝/校验/派发/handler 链路自然出现**（`aa_5b`，手工注入 `01 00 AA AA AA`）：RX=`0100aaaaaa`、帧头=`aaaaaa`、cmd1 handler 命中、成功站点 succ_a/succ_b=1、`set_flg(9,0x2000)`=1、失败块与 flg4000=0、镜像 0x3F8FB..FD=`aaaaaa`。帧字节来源仍是诊断注入。
4. **0x3F8FB 镜像回填链**：簇 0x0A1758 在 0x3F8D0 bit1=1 时把 0x41A66..68 单向拷到 0x3F8FB/FC/FD，唯一直接调用者是 0x0A157C（簇 0x0A156C）；0x0A156C 在 ROM 内无直接调用者、无 ROM 指针，属运行时间接槽注册，上游静态未闭环。**静态未发现 0x3F8D0 bit1 的置位站点**，置位者间接/未闭环。
5. 位图 0x41A56/57 的 bit1/bit2/bit5/bit6 站点沿用 R28 普查结果（§5），候选语义（帧接收/处理中/待重试/发送忙）证据不足，本轮不下定论；模型侧无可自然置位这些位的已建模器件。
6. 多帧注入只被业务体消费一次（pregate 例 u3_isr=9、wup8=9，校验段/派发/cmd1 各 1 次）；精确阻塞条件（计数未重装 vs bit3 未再清）未闭环（§6）。

## 2. 校验段 0x0AD030 逐条条件表

入口寄存器基线（段首 `ldi:20` 装配）：R8=0x41A5E（命令号字节）、R5=0xE6908（命令表）、R6=0x4184A（proto 计数半字）、R7=0x41A62（帧长度字段）。命令表 idx1 项：`00 03 1e 01 00 03 f8 fb 00 04 1a 66`，b1=3（比较/拷贝长度）、b3=1（handler 表索引）、p1=0x3F8FB、p2=0x41A66。

| # | PC（指令） | 读取地址 / 值 | 比较 | 失败 / 分支去向 | 语义与备注 |
|---|---|---|---|---|---|
| J1 | 0x0AD040 `lduh R0,[0x4184A]`；0x0AD046 `cmp R0,0` | u16 [0x4184A] proto 计数 | R0 与 0 | 0x0AD048 `ble 0x0AD0A6` | 计数 ≤ 0 走早退；>0 继续（方向按 FR30 `ble` 语义静态推断） |
| J2 | 0x0AD04A `ldub R0,[0x41A5E]`；×12 → R4=表项；0x0AD058 `ldub R0,[R4]` | 命令表项 b0 | R0 与 0 | 0x0AD05C `ble 0x0AD0A6` | 表项 b0 判据方向为静态推断；cmd1 项 b0=0x00。命令号 0x41A5E 经 ×12 选表项 |
| J3 | 0x0AD060 `lduh R0,[0x4184A]`；0x0AD062 `ldub R1,[R4]`（表项 b1=长度 3）；0x0AD064 `cmp R0,R1` | proto 计数 vs 表项 b1 | R0−R1 | 0x0AD066 `blt 0x0AD072` | 计数 < 长度时落到 0x0AD072 置 0x41A57 bit6；**非退出分支** |
| J4 | 0x0AD068 R12=0x41A5B；0x0AD06C `ldub R0,[0x41A5B]`；0x0AD06E `cmp R0,1` | 状态字节 0x41A5B | R0 与 1 | 0x0AD070 `bne 0x0AD078` | !=1 跳过置位；==1 落到 0x0AD072，`borh #4` 置 0x41A57 bit6(0x40) |
| J5 | 0x0AD08A `ldub R0,[0x41A5E]`；0x0AD08C `cmp R1,R0`（R1=0x1F） | 命令号 0x41A5E | R0 与 0x1F | 0x0AD08E `beq 0x0AD0A6` | cmd==0x1F 走早退；其余命令号继续 |

通过后的装配与拷贝：

- 0x0AD090 命令号 ×12 重算表项；0x0AD09C `ld R4`=表项 p2（=0x41A66，帧缓冲目的）；0x0AD09E R5=0x41954（RX 载荷源）；0x0AD0A2 `call:d 0x0AD700` 拷载荷。
- 0x0AD0A4 `ldub R6,[0x41A62]`（帧长度）；0x0AD0A6 `call:d 0x0AD0B0`（位图/状态辅助簇）；0x0AD0A8 回读命令号；0x0AD0AC `ret:d`。
- 0x0AD0B0 簇内依次测 0x3F8D0、0x3F8DA 等位（0x0AD0B4/0x0AD0D2/0x0AD0F8 `cmp ...0`，`beq` 退出），属状态/位图收尾，不做命令比较。

**观测到的通过态入口快照**（`aa_5b` 在 0x0AD030 锚点转储帧区 0x13 字节）：0x41A5B=0x02、0x41A5E=0x01、0x41A62 入口=0xFF、帧头入口=000000（拷贝在入口之后完成）。J1/J2/J3 的精确数值阈值部分依赖寄存器相对索引与半字/字节宽度判定，本轮未在入口时点抓 proto 计数与 RX 载荷的独立快照，列为边界（§7）。

### 2.1 相关地址静态写者/读者普查（来自 JSON `addr_sites`）

| 地址 | 角色 | 站点 PC |
|---|---|---|
| 0x4184A | proto 计数半字 | 0x0ACE58、0x0AD03A（读）、0x0AD264、0x0AD29C |
| 0x41A5B | 状态字节 | 0x0ACC48、0x0ACEAC、0x0AD068（读）、0x0AD236、0x0AD2AC、0x0AD2BC、0x0AD2C6 |
| 0x41A5E | 命令号字节 | 0x0A4574、0x0A4580、0x0A459E、0x0A45AA、0x0A45B6、0x0ACC3E、0x0ACEB4、0x0ACF04、0x0AD032（读）、0x0AD112（派发读）、0x0AD72A |
| 0x41952 | RX 缓冲基址 | 0x088712、0x089A28、0x0ACE86、0x0AD2A8（ISR 写） |
| 0x41954 | RX 载荷源 | 仅 0x0AD09E（校验段装配源址） |
| 0x41A62 | 帧长度字段 | 校验段 0x0AD042/0x0AD0A4 |
| 0x41A66 | 帧缓冲头 | 读者 0x082586（cmd1 handler）、0x0A1760（镜像簇） |
| 0x3F8FB | 镜像字节 0 | 写者 0x0A1766（`stb` 0x0A176A） |

自然启动快照（`baseline_neg` 终态）：proto 块=`000300040000ff…`、位图 0x41A56/57=`0c00`、状态 0x41A5B=0x02、命令号 0x41A5E=0x01、长度 0x41A62=0x00、帧头 000000、镜像 000000、门控 0x3F8D0=00000000。

## 3. 拷贝簇 0x0AD700 与帧头来源

### 3.1 拷贝逻辑（静态反汇编）

寄存器约定：R6=计数、R5=源址、R4=目的址。

| PC | 指令 | 动作 |
|---|---|---|
| 0x0AD700 | `cmp R6,0` | 计数判零 |
| 0x0AD702 | `ble 0x0AD724` | ≤0 直接返回 |
| 0x0AD710 | `ldub R1,[R5]` | 读源字节 |
| 0x0AD716 | `stb R1,[R4]` | 写目的字节 |
| 0x0AD714 / 0x0AD718 | 目的/源各 +1 | 指针升序 |
| 0x0AD71C | R6−1；0x0AD720 `bne:d` | 计数未归零回环 |
| 0x0AD724 | `ret` | 结束 |

调用者（JSON `callers`）：0x0ACF42、0x0ACF64、0x0ACF7A、0x0AD0A2（校验段）。校验段调用点装配：源=0x41954、目的=表项 p2=0x41A66、长度=表项 b1=3。

### 3.2 为什么 `01 00 FE` 得到 FE 00 00

UART3 ISR（vec 0x24）逐字节把帧写入 RX 缓冲 0x41952 起（0x0AD2A8 装配 0x41952，0x0AD2B0 `stb` 写入）。实测 RX 终态：

- 帧 `01 00 FE` → [0x41952]=01、[0x41953]=00、[0x41954]=FE；[0x41955]、[0x41956] 本轮未被占用，读出 00。
- 拷贝自 0x41954 起 3 字节 → 0x41A66=FE、0x41A67=00、0x41A68=00，即帧头 `FE 00 00`。

方向为**同序拷贝**（源升序 → 目的升序），不存在逆序；因此要让帧头成为 AA AA AA，按载荷位置应在 RX[2..4] 放入 AA（即帧首两字节为命令/状态位，第三字节起为载荷）。

### 3.3 0xAA 立即数普查（沿用 R28，本轮静态复核）

- 全镜像 `ldi:8 #0xAA` 共 9 处：3 处在 cmd1 handler 比较内（0x082592/0x08259C/0x0825A6），其余 6 处写无关缓冲；无 `0xAAAAAA` 连续三连原始字节；未发现向 0x41952 / 0x41A66..68 / 0x3F8FB 的立即数直写站点。本轮 `addr_sites` 复核：0x41A66 仅被读、0x3F8FB 唯一写者来自镜像簇拷贝，无立即数直写。

## 4. UART3 注入动态结果

四个用例 trace 均 `truncated=False`（steps 与中断受理计数见 JSON `cases`）。poke 通道在 0x0ACC84 锚点清 0x41A56 bit3（诊断手段）。

| 用例 | 注入帧（UART3） | RX 终态 0x41952.. | 帧头 0x41A66..68 | 校验段 0x0AD030 | 派发 0x0AD112 | cmd1 0x082572 | 成败站点 | 镜像 0x3F8FB..FD | 0x3F8D0 |
|---|---|---|---|---|---|---|---|---|---|
| baseline_neg | `01 00 FE`（无 poke） | `0100fe00…` | 000000 | 0 | 0 | 0 | 未到 handler | 000000 | 00000000 |
| pregate_repro | `01 00 FE` / `02 00 00` / `03 00 00`（poke 清 bit3） | `030000…` | fe0000 | 1 | 1 | 1 | 失败：fail_be=1、flg4000=1，succ_a/b=0、flg2000=0 | 000000 | 02000000 |
| aa_3b | `AA AA AA` | `aaaaaa00…` | 000000 | 0* | 0 | 0 | 未到 handler | 000000 | 00000000 |
| aa_5b | `01 00 AA AA AA`（poke 清 bit3） | `0100aaaaaa` | aaaaaa | 1 | 1 | 1 | 成功：succ_a=1、succ_b=1、flg2000=1；fail_be=0、flg4000=0 | aaaaaa | 00000000 |

\* aa_3b 本轮 Task8 业务体未被调度到（entry8=0、gate1=0），校验段未进入；RX 中虽持有 AA，但未产生对「3 字节裸帧是否被接受」的有效结论。该用例只记录 RX 落位与负向不变量。

### 4.1 aa_5b 命中链（headline，诊断注入）

PC 命中：入口 0x0ACC32 → gate1 0x0ACC72 → 放行 0x0ACC90 → 校验段 0x0AD030 → `sys_chg_pri` 0x0ACC96 → 派发调用点 0x0ACC9C → 派发器 0x0AD112 → cmd1 handler 0x082572 → 成功站点 0x0825AC / 0x0825AE / 0x0825BA（`set_flg(9,0x2000)`）。

- 帧头=aaaaaa；命令号终态 0x41A5E=0x00、状态 0x41A5B=0x00、长度 0x41A62=0x03。
- 镜像簇命中 2 次（mirror_fn=2、mirror_call=2），镜像三字节写 stb 0x0A176A/0x0A1776/0x0A1782 各命中 1 次，终态镜像=`aaaaaa`；0x3F8D0 终态 00000000（bit1 经镜像簇 0x0A1794 清除）。
- 对照 pregate_repro：自然帧头 FE 00 00 走失败块 flg4000=1，镜像保持 000000，与 R28 结论一致。

## 5. 0x3F8FB 回填链

### 5.1 镜像簇 0x0A1758（静态）

| PC | 指令 | 动作 |
|---|---|---|
| 0x0A1758 | R0=0x3F8D0 | 门控/位图字 |
| 0x0A175C | `btstl #2` | 测 bit1(0x02)；0x0A175E `beq 0x0A1796` 为 0 跳过拷贝 |
| 0x0A1760/0x0A1764 | 读 0x41A66 | 帧头字节 0 |
| 0x0A1766/0x0A176A | 写 0x3F8FB | 镜像字节 0 |
| 0x0A176C/0x0A1770/0x0A1772/0x0A1776 | 0x41A67 → 0x3F8FC | 镜像字节 1 |
| 0x0A1778/0x0A177C/0x0A177E/0x0A1782 | 0x41A68 → 0x3F8FD | 镜像字节 2 |
| 0x0A1784 | 置 0x3F24F bit0 | 后续状态标志 |
| 0x0A178A | 置 0x3F8ED bit0 | 后续状态标志 |
| 0x0A1790/0x0A1794 | `bandl #13`（mask 0xFD） | 清 0x3F8D0 bit1、bit3；0x0A1796 `ret` |

方向单向：帧头 0x41A66..68 → 镜像 0x3F8FB..FD；本簇不回写帧头。

### 5.2 调用者簇 0x0A156C

- 0x0A156C 序言 `st rs2`；0x0A156E R0=0x3F8EB，0x0A1574 写 0、0x0A1578 写 1；0x0A1576/0x0A157A 装配 R13=1/2。
- 0x0A157C `call:d 0x0A1758`（镜像簇，唯一直接调用点）。
- 其后 0x0A1580..0x0A15BE 为一串间接调用（目标由 R12 从表内载入，含 0x0A1594/0x0A159A 等 `call r12`）；0x0A15C0 测 0x3F0EA bit1，命中则 0x0A15C8 `call 0x0A15CE`；0x0A15CA `ret`。
- **调用者普查**：0x0A156C 在 ROM 内无直接 `call` 调用者；ROM 内对 0x0A156C 的指针扫描为空（JSON `ptr_scan`）。该簇由运行时间接槽/回调表注册，上游触发条件静态未闭环。

### 5.3 0x3F8D0 站点普查（静态）

| PC | 指令 | 位/动作 |
|---|---|---|
| 0x0A175C | `btstl #2` | 读测 bit1(0x02) |
| 0x0A1794 | `bandl #13`（mask 0xFD） | 清 bit1、bit3 |
| 0x0A179E | `btsth #2` | 读测 bit5(0x20) |
| 0x0A1946 | `bandh #13`（mask 0xDF） | 清 bit0,1,2,3,4,6,7 |
| 0x0A1A36 | `btsth #8` | 读测 bit7(0x80) |
| 0x0A1B22 | `bandh #7`（mask 0x7F） | 清 bit0..6 |
| 0x0AD0B0 | 读 R5 | 校验段收尾辅助 |

**静态未发现对 0x3F8D0 bit1(0x02) 的 `bor/borl/borh` 置位站点**；bit1 的置位者位于间接路径或未编码簇，本轮无法闭环。动态侧：pregate_repro 终态 0x3F8D0=0x02000000（低字节 0x02），aa_5b 终态 00000000（拷贝后被 0x0A1794 清位）；镜像拷贝仅在 stb 命中时发生（aa_5b），bit1 与「是否拷贝」的确切对应关系仍受上游未闭环影响，列为边界。

## 6. 位图 0x41A56 / 0x41A57 站点与候选语义

沿用 R28 静态普查，本轮复核站点归属：

| 字 / 位 | 置位站点 | 清位站点 | 备注 |
|---|---|---|---|
| 0x41A56 bit1(0x02) | 0x0ACEA2 `borl #0xA`（bits1,3）；0x0ACEDA `borl #0xA`（bits1,3，helper 0x0ACEAC） | 0x0ACC50 `bandl #0xF`（清低 bit0..3） | 候选：帧接收/处理中，未闭环 |
| 0x41A56 bit2(0x04) | 0x0AD442 `borl #0xC`（bits2,3） | 0x0ACC50 `bandl #0xF` | 候选：待重试/发送忙，未闭环 |
| 0x41A56 bit5(0x20) | 0x0ACB20 `borh #0x2`（簇 0x0ACAFE）；0x0ACC0A `borh #0x2`（簇 0x0ACBD8） | 静态未见清位站点 | 候选：处理中标志，未闭环 |
| 0x41A57 bit5(0x20) | 0x0AD204 `borh #0x2`（簇 0x0AD144） | 0x0AD566 `bandh #0xD`（保留 0xDF，清 bit5，簇 0x0AD550） | 候选：应答/镜像忙，未闭环 |
| 0x41A57 bit6(0x40) | 0x0AD076 `borh #4`（校验段 J3/J4 路径） | — | 校验段内按计数/状态置位，见 §2 |

观测快照：baseline 位图=`0c00`；pregate/aa_5b（poke 清 bit3 后）位图=`2020`。上述位的物理事件源（哪个任务/ISR/器件在何条件下执行置位站点）本轮未逐位闭环；QEMU 模型侧无可自然置位这些位的已建模器件，观测到的位变化经 ISR 路径或 poke 诊断手段产生。语义候选不构成结论。

## 7. 多帧只消费一次

pregate_repro 受理 3 帧（`01 00 FE`/`02 00 00`/`03 00 00`），计数：u3_isr=9、wup8=9、t8_rx=15，但校验段 0x0AD030=1、派发 0x0AD112=1、cmd1=1 各仅一次。第二、第三帧停留在 RX/ISR 层，业务体未再次进入校验段。

- 可能原因（均未闭环）：proto 计数块 0x4184A、状态字节 0x41A5B 未在二次唤醒时重装为新帧初值；或 0x41A56 bit3 未再被清。
- 终态观测：0x41A5B=0x00、0x41A5E=0x00、0x41A62=0x03、位图=`2020`。需在二次唤醒路径加入口锚点抓 proto/状态/位图快照才能区分，本轮未追加探针（避免改模型与扩大范围）。

## 8. 边界与遗留

1. **AA 自然填入路径**：静态无 0xAA 立即数直写 RX/帧头/镜像；`aa_5b` 的 AA 来自手工 UART3 注入。真实协议成功帧的帧首格式、是否经其它总线/主机回送应答帧进入 RX，仍未观测到。候选方向：其它总线入口、帧编解码簇 0x0ACFA0 及其调用簇变换后回填、别的 handler 联动回填——均为 INFO，未闭环。
2. **校验段精确阈值**：J1/J2/J3 的表项索引、计数宽度（字节/半字）与比较极性部分为寄存器相对推断；入口时点 proto 计数与 RX 载荷未独立快照。
3. **0x3F8D0 bit1 置位站点**：静态未发现；0x0A156C 上游为运行时间接槽，未闭环。镜像触发条件与 bit1 的确切对应关系待补间接槽注册点取证。
4. **位图 bit1/bit2/bit5 物理事件源**未落实；候选语义（帧接收/处理中/待重试/发送忙）不下定论。
5. **第二帧未消费的精确阻塞条件**未闭环（计数重装 vs bit3 再清）。
6. 0x3F8FB 镜像与帧头的联动时序：镜像簇在 bit1=1 时拷贝，但上游何时置 bit1、为何 pregate 簇进入却未拷贝，本轮证据不足。
7. 启动窗口调度存在抖动：个别用例 Task8 业务体本轮未被调度到（如 aa_3b、baseline 调度观测项）；负向不变量（校验段/派发/handler 0 命中、帧头全 0）在这些用例仍成立，闸门/业务体是否走到记 INFO。

## 9. 复现与清理

```bash
# 复跑探针（work dir 默认 /home/poohfch/d300work/r29_task8_cmd1validate）
D300_QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
  PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r29_task8_cmd1validate.py

# 断言审计（期望 0 FAIL）
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

本轮临时 work 目录（`/home/poohfch/d300work/r29_task8_cmd1validate`，含 scratch 脚本与 r29_* trace 子目录）在收尾时删除；保留 `~/d300work/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件。交付物仅：本报告、JSON 工件、探针脚本。
