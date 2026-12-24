# R18-C：物理按键 → 菜单导航链，T7 flag12 / T19 / T22 上游复查（KNOWN_ISSUES §1.2）

- 日期：2026-12-24（自然启动场景修正后重跑）
- 探针：`qemu-fr/tools/probe_r18_key_flag12.py`
- 数据：`results/analysis/artifacts/r18_key_flag12/r18_key_flag12.json`
- 固件：`data/B3000112.bin`；机型 `-M d300-b`
- QEMU 副本：`/home/poohfch/d300work/r18_key/qemu-system-fr.natural`（复制自 `/home/poohfch/qemu/build-fr/qemu-system-fr`，2026-12-24 11:55，34,046,448 B，md5 `ff251fdfd890bca13ad267bea497a149`；含默认关的 D300_A_XFER524/XFER534 字符串，A 侧器件仅 `d300_a_init` 安装，b 机型不创建）
- 上游报告：`r5_t7_flag12.md`、`r4_t19_chain.md`、`r3_key_gate.md`、`key_physical_nav_r3.md`、`cmd_0100c.md`

## 〇、场景偏差修正记录（先于结论）

本轮初版沿用 R4/R5 的 `D300_CF=1` + GEOM4 + `D300_TIMER_TICK=1/MS=2/VEC=0x2B` 组合，两轮均在 step ~191,520 reti 弹出 PC=0 后进入 `0xffffff90` 空转，T7/T5 入口 0 命中，未复现既有 B 侧自然启动基线（T7/T5 应 alive/WAITING）。经对照 `probe_natural_boot_tasks.py` / `probe_natural_boot_18.sh` 推荐组合逐项隔离，本轮修正为：

- 环境：`D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C` + `D300_KEY=1`；
- 命令行：`-global fr-cpu.tick-every=10000`；**不再使用** `D300_CF` / `D300_CF_IMG` / `D300_TIMER_TICK` / `D300_TIMER_MS` / `D300_TIMER_VEC`，也不挂任何 `D300_A_*` 惰性变量与 UART1 socket 喂帧线程。

**隔离定位到的卡死根因（INFO，非固件回归）**：把内核 RAM 词 `0x68000970`（flag12 位图，位于 `0x68000000` 内核段）挂进 `D300_WATCH` 的 1 字节影子窗口后，早期内核写被截断/重定向，boot 在 step ~191k 卡死（bisect 单地址复测：disp=3、ser=False、d60=False）。SDRAM/MMIO 地址挂 watch 不受影响；`0x68000970` 改为仅走 gdb 只读快照，不再进 watch 表。移除该 watch 后自然启动基线完整复现（见 §3.1）。

> 旧 191,520 步 CF/TIMER 场景已标记为“场景偏差已修正”，其快照/命中结论作废，以下结论一律以推荐自然启动场景为准。

## 一、结论先行

1. **自然启动基线复现成功**：两轮（idle / 按 OK）外设链路与 `probe_natural_boot_18.sh` 基线一致——`FR-SER50` 收到 16 位字并读回事件字节、`FR-DUAL60` 完成初始化并读回 `0x8C`、`FR-DISP` 调度上千次；T5/T7 状态 `0x00100004`（WAITING），T19/T22 状态 `0x00000010`（dormant），与既有基线 alive/waiting 集合吻合。
2. **T7 已进入等待位，但窗口内未被唤醒**：T7 入口 `0x175192` 命中 1（首达 step 384,447），随后 `twai_flg(12, 0xA2A05E1C, OR=2)` 阻塞点 `0x175270` 命中 2（首达 446,702）；TCB 等待位模式 `waiptn=0xA2A05E1C`、等待对象 backptr=`0x68000968`（flag12 对象）。其后 `pol_flg(12, bit5)` 站点 `0x1756FE`、间接调 `0x175714` 均 0 命中；bit5 立即数写者 `0x1680A6`（`set_flg(12,0x30)`）0 命中，T7 一直停在等待态。**不能声称 T7 被 flag12 某位唤醒。**
3. **T19 / T22 上游链全程未启动**：T19 入口 `0x1963EC`、T22 入口 `0x242DA0` 0 命中；T22 闸门 `0x137EB0`、八处调用者、launcher `0x242B8A`；T19 starter/`sta_tsk(19)`；命令调度链 `0x16BDA8`/`0x16BD86`/`0x16BE1C`、handler `0x167EC0`/`0x1646A8` 全部 0 命中。
4. **flag12 位图**：基线快照与末态均为 `0x00000001`（仅 bit0 置位），两轮增量为 0；bit5（0x20）未置位。bit0 来自早期初始化，运行期写者 PC 归属因内核 RAM 词未挂 watch 而不可由 trace 给出（静态写者见 §2.3）。
5. **按键注入未改变状态**：press 轮经 gdbstub 向 KEY_MASK `0x70000020` 写 `0x02`（OK 线），两轮 TCB/门控/位图/GP 块快照完全一致；按键事件未进入固件事件打包路径。
6. **审计**：`audit_assertions.py qemu-fr/tools` → **PASS**，135 个探针文件 0 FAIL；75 条 WARN 均为既有文件的 W1/V4，本探针无新增 WARN/FAIL。本轮 `PASS=23，FAIL=0，INFO=120`（静态 ROM 复核 11 项 PASS + 1 项 INFO；动态可失败断言 12 项 PASS）。

> 口径：gdbstub 全程只读观测；唯一允许写是 KEY_MASK 控制口 `0x70000020`（OK 线 `0x02`）；未强写 RAM、未写 flag、未写 TCB、未冒充自然路径。

## 二、静态部分（B3000112.bin 反汇编复核，本轮仍 PASS）

### 2.1 任务表入口（ROM 复核）

| 任务 | TCB | 入口 | 断言 |
|---|---|---|---|
| T5 | `0x680001EC` | `0x12DFAE` | PASS |
| T7 | `0x68000244` | `0x175192` | PASS |
| T19 | `0x68000454` | `0x1963EC` | 记录（基线 dormant） |
| T22 | `0x680004D8` | `0x242DA0` | 记录（基线 dormant） |

### 2.2 命令调度链：GP 记录块 `0x9F59EE68` → 调度器 `0x16BDA8` → 表项 handler

- **调度器 `0x16BDA8`**（R4/cmd_0100c 口径复核）：`0x16BDB4` 读 `u16[GP+0x62]` 命令码；`0x16BD86` 在表 `0x1CA028`（8B/项：`+0 u16 命令码 / +2 u16 子码 / +4 u32 handler`）查表；0 命中默认分支 `0x16BDF2`；`0x16BE1C` 间接 `ld [记录+4],r0` / `0x16BE20 call r0`。
- **命令表复核（本轮实测字节）**：

| 表地址 | 命令码 | handler | 断言 |
|---|---|---|---|
| `0x1CA080` | `0x100C0000` | `0x167EC0` | PASS |
| `0x1CA030` | `0x10020000` | `0x1646A8` | PASS |
| `0x1CA028` | `0x10010000` | `0x1644E8` | 记录（cmd_0100c 特例支） |

- **handler `0x167EC0`（0x100C 处理器）前置条件**（沿用 `cmd_0100c.md`，本轮反汇编复核不冲突）：无寄存器实参，入口覆盖 `r4=GP`；`r4` 来自 `0x196C2A` 扫表 `0x9F5B62F8`（6 项，返回 1 基下标，无匹配 0）；`r4==2` 才进入 bit4/bit5 分支。bit5 置位站点 `0x1680A6`（`set_flg(12,0x30)`）附加前置：`[0x9F5A106B]==2`、`r4==2`，且按 A0284 bit8 / `[0x9F5A0290]` 匹配关系决定置 bit4 还是 bit4+bit5；`r4==5` 支路 `set_flg(16,0x8000000)` 后 `tslp_tsk(5)`。
- **handler `0x1646A8`（0x1002 处理器）**：`0x1646AA` 取队列锚点 `0x9F58D078`、`0x1646B0` 取 GP；`0x1646DE` 写 `[GP+0x9C]`、`0x1646F8` 写 `[GP+0xA0]`。**口径存疑（INFO）**：`cmd_0100c.md §2.2` 记 0x1002 为特例分支（报 `0x2003/0x201E`，不调表项 handler）；与表项映射 `0x1646A8` 并存，取舍未闭环。
- **投递者（谁把 0x100C/0x1002 填进 GP 记录块）**：**未定位**。末态 GP 块 `+0x62/+0x9C/+0xA4` 全 0；队列锚点 `0x9F58D088/0x9F58D078` 运行期无命令入队写（见 §3.5）。

### 2.3 T7 等待位与 `0x1756FE` 分支方向复核

- `0x175270 twai_flg(12, 0xA2A05E1C, OR=2)`：flag id=12、等待掩码 `0xA2A05E1C`、mode=OR(2)，三项 PASS；掩码位集：bits 2,3,4,9,10,11,12,14,21,23,25,29,31。
- `0x1756FE pol_flg(12, 0x20, OR=2)`：返回经 `0x175704` 拷到 `r4`；`0x175706 cmp #0,r4`；`0x175708 bne` 目标静态复核 = `0x175714`（PASS，`mn=bne`）。反汇编层面：`r4≠0` 跳 `0x175714`（间接调 `0x1961E0`），`r4==0` 落穿 `0x17570A`（调 `0x196222` 旁支）。
- **极性仍未闭环（INFO）**：`pol_flg` 返回值“位命中=0 还是非 0”取决于内核 syscall 约定；本轮 T7 未进入 `0x1756FE`，无法由 trace 定论。
- 静态写者：bit5 唯一立即数写者 `0x1680A6`（0x100C handler 内，PASS）；掩码其余位（2,3,4,9,…）写者本轮未全表扫描（INFO）。

### 2.4 T22 launcher `0x242B8A` 八处调用者边界与使能条件（静态，沿用 R3）

launcher 本体：`mov r4,r5; ldi 0x16,r4; ldi 0xE9,r12; extsb; int 0x40` = `sta_tsk(ttid=0x16=T22)`。八处调用者：#1–#7 同属任务 17 状态机大块（`0x137E6A–0x1382A0`），#8 在 `0x1961E0` 相邻函数。

| # | 调用 PC | r4 参数 | 前置条件（静态） |
|---|---|---|---|
| 1 | `0x137EC4` | `0x5` | 本地帧 `var[r15-12]≠0`；`0x137EB0` 测 A0284 bit7，bne=1 才入 launcher |
| 2 | `0x138096` | `0xB` | 无前置位测；先 svc 块（clr_flg），置 D452 bit6 后入队再调 launcher |
| 3 | `0x138114` | `0x2` | `DEEA≠0` 且 `DEE8==0`；D453 bit6=0 |
| 4 | `0x13816A` | `0x0` | `r11==0`；状态字 `r8==0x20000000` |
| 5 | `0x13818E` | `0x1` | 状态字 `r8==0x40000000`；D453 bit6=0 |
| 6 | `0x1381BE` | `0x4` | 状态字 `r8==0x8000000`；`r9` bit5=0；D451 bit5=0 |
| 7 | `0x13826A` | `0x5` | 本地帧 `var[r15-12]≠0`；`0x9F59705A==0` |
| 8 | `0x19620E` | `0x6` | 入口先 RMW A0284（`borh #0x8` 置 bit7、`bandl #0xD` 清 bit3）；`[0x9F5A106B]≠2` 才入 launcher |

## 三、动态部分（两轮：idle / 按 OK，推荐自然启动组合）

### 3.1 运行参数与基线外设

- 环境：`D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C D300_KEY=1`；命令行 `-global fr-cpu.tick-every=10000`；trace-insn 上限 `40,000,000`，步目标 `10,000,000`，墙钟窗口 8s，启动稳定期 `PRE=1.2s`。
- watch 表仅覆盖 SDRAM/MMIO 门控与队列锚点；`0x68000970`（内核 RAM）不挂 watch（见 §〇）。
- 基线外设快照（与 `probe_natural_boot_18.sh` 判据一致）：

| 轮次 | FR-DISP 调度 | SER50 收字 | SER50 事件字节 | DUAL60 状态 | 中断接受（vec 次数） |
|---|---|---|---|---|---|
| idle | 1396 | True | True | True | `0x18`:1256, `0x3F`:662, `0x2C`:1 |
| press | 1290 | True | True | True | `0x18`:1141, `0x3F`:610, `0x2C`:1 |

### 3.2 trace 步数与截断校验（可失败断言）

| 轮次 | steps | limit | truncated | 断言 |
|---|---|---|---|---|
| idle | 12,804,315 | 40,000,000 | 否 | PASS |
| press | 11,659,370 | 40,000,000 | 否 | PASS |

两轮均越过 10M 步目标，未触 40M 截断；末态 PC=`0x0407DC`（健康任务循环，非 `0xFFFFFF90` 空转）。

### 3.3 站点 PC 命中表（trace-insn 计数）

| PC | 站点 | idle | press | 首达（idle） |
|---|---|---|---|---|
| `0x12DFAE` | T5 入口 | 1 | 1 | 256,461 |
| `0x175192` | T7 入口 | 1 | 1 | 384,447 |
| `0x175270` | `twai_flg(12, 0xA2A05E1C, OR=2)` 阻塞点 | 2 | 2 | 446,702 |
| `0x1756FE` | `pol_flg(12, bit5)` | 0 | 0 | — |
| `0x175714` | 间接 call `0x1961E0` | 0 | 0 | — |
| `0x1963EC` | T19 入口 | 0 | 0 | — |
| `0x1961E0` | A0284 RMW 函数 | 0 | 0 | — |
| `0x1961E8` | borh A0284 bit7 | 0 | 0 | — |
| `0x19636A` | T19 starter | 0 | 0 | — |
| `0x1963AE` | `sta_tsk(19)` | 0 | 0 | — |
| `0x196222` | 旁支函数 | 0 | 0 | — |
| `0x137EB0` | T22 闸门（A0284 bit7） | 0 | 0 | — |
| `0x137EC4` | T22 调用者 #1 | 0 | 0 | — |
| `0x138096` | 调用者 #2 | 0 | 0 | — |
| `0x138114` | 调用者 #3 | 0 | 0 | — |
| `0x13816A` | 调用者 #4 | 0 | 0 | — |
| `0x13818E` | 调用者 #5 | 0 | 0 | — |
| `0x1381BE` | 调用者 #6 | 0 | 0 | — |
| `0x13826A` | 调用者 #7 | 0 | 0 | — |
| `0x19620E` | 调用者 #8 | 0 | 0 | — |
| `0x242B8A` | T22 launcher | 0 | 0 | — |
| `0x1646A8` | 0x1002 handler | 0 | 0 | — |
| `0x16BDA8` | 调度器 | 0 | 0 | — |
| `0x16BD86` | 命令表查找 | 0 | 0 | — |
| `0x16BE1C` | 间接 call handler | 0 | 0 | — |
| `0x167EC0` | 0x100C handler | 0 | 0 | — |
| `0x1680A6` | `set_flg(12,0x30)` bit4+5 | 0 | 0 | — |

### 3.4 末态快照（两轮一致）

| 采样点 | 地址 | idle | press |
|---|---|---|---|
| flag12 位图（基线→末态） | `0x68000970` | `0x00000001→0x00000001`，增量无 | `0x00000001→0x00000001`，增量无 |
| D09B（T19 闸 bit7） | `0x9F58D09B` | `0x00` | `0x00` |
| A0284（T22 闸 bit7） | `0x9F5A0284` | `0x00` | `0x00` |
| D08F | `0x9F58D08F` | `0x00` | `0x00` |
| A106B | `0x9F5A106B` | `0x00` | `0x00` |
| S05E | `0x9F59705E` | `0x00` | `0x00` |
| S05A | `0x9F59705A` | `0x00` | `0x00` |
| D451 | `0x9F58D451` | `0x00` | `0x00` |
| D452 | `0x9F58D452` | `0x00`（无写记录） | `0x00`（无写记录） |
| D453 | `0x9F58D453` | `0x00` | `0x00` |
| D078 | `0x9F58D078` | `0xA0` | `0xA0` |
| D098 | `0x9F58D098` | `0x00` | `0x00` |
| GP 记录块 cmd | `GP+0x62` | `0x0000` | `0x0000` |
| GP ptr9C | `GP+0x9C` | `0x00000000` | `0x00000000` |
| GP chkA4 | `GP+0xA4` | `0x00000000` | `0x00000000` |
| 就绪位图 | `0x68000004` | `0x00000000` | `0x00000000` |
| 当前 TCB | `0x68000000` | `0x6800060C` | `0x6800060C` |
| 末态 PC | — | `0x0407DC` | `0x0407DC` |

TCB 快照（backptr / state / wfmode / waiptn）：

| TCB | 地址 | idle / press |
|---|---|---|
| T5 | `0x680001EC` | backptr `0x680008D8`，state `0x00100004`，wfmode `0x0002`，waiptn `0x00000074` |
| T7 | `0x68000244` | backptr `0x68000968`，state `0x00100004`，wfmode `0x0002`，waiptn `0xA2A05E1C` |
| T19 | `0x68000454` | backptr `0x68000454`，state `0x00000010`，wfmode `0x0000`，waiptn `0xFFFFFFFF` |
| T22 | `0x680004D8` | backptr `0x680004D8`，state `0x00000010`，wfmode `0x0000`，waiptn `0xFFFFFFFF` |

### 3.5 队列 / 门控写观测（watch，SDRAM/MMIO 地址）

- 队列 `0x9F58D088`：1 条 boot 清零写（step 106,103，`pc=0x040384`，`00→00` 同值）；无运行期入队。
- 队列 `0x9F58D078`：step 106,115 boot 清零（`00→00`）；step 257,294 `pc=0x1204D0` 写 `00→A0`（末态 `0xA0` 的来源，非命令入队站点）。
- 门控/状态字节：`0x040384` boot 结构体清零（A106B、A0284、S05E、S05A、D451、D453、D098、D08F），全 `00→00` 同值。
- A106B 运行期两次写：step 446,313 `pc=0x198038`、step 1,549,286 `pc=0x170A52`，均 `00→00` 同值，未置位。
- D09B 本轮无任何写记录；D452 无写记录。
- flag12 位图 `0x68000970` 不在 watch 表；运行期写者 PC 归属不可由 watch 给出，静态写者见 §2.3。

### 3.6 按键注入有效性（INFO）

- press 轮经 gdbstub `M` 写 KEY_MASK `0x70000020=0x02`（OK 线）；idle/press 两轮门控、TCB、位图、GP 块快照完全一致。按键扫描链在当前窗口内未产生命令记录，OK 事件未进入固件事件打包路径（T19/T22 仍 dormant、GP cmd=0）。

## 四、审计与产物

- `audit_assertions.py qemu-fr/tools`：**PASS**，135 文件 0 FAIL；75 条 WARN（既有 W1 宽捕获 / V4 字面量条件，本探针无新增）。
- 探针：`qemu-fr/tools/probe_r18_key_flag12.py`
- 结果 JSON：`results/analysis/artifacts/r18_key_flag12/r18_key_flag12.json`（两轮站点计数/首达、TCB 原始 64B 与解析、位图基线/末态、门控/GP/队列快照、watch 原文、trace 步数/截断标记、环境参数）
- 临时运行目录：`/home/poohfch/d300work/r18_key/r18_key_flag12__xiag1tw/`（idle/press 各 `qemu.log`、`trace.tr`、`watch.log`）；QEMU 副本 `/home/poohfch/d300work/r18_key/qemu-system-fr.natural`。

## 五、未闭环下一步

1. **T7 唤醒条件**：T7 阻塞在 `twai_flg(12, 0xA2A05E1C, OR=2)`；窗口内 bit5 未置位、`0x1756FE` 未到达。需在能触发 0x100C 命令的上游路径打通后，观察掩码其余位（2,3,4,9,10,11,12,14,21,23,25,29,31）的置位站点与 T7 是否被唤醒。
2. **GP 记录块投递者**：静态定位谁把 `0x100C/0x1002` 命令码填进 `0x9F59EE68`（+0x62/+0x9C/+0xA4），以及队列 `0x9F58D088/078` 的入队站点；当前末态三块全 0，调度器 `0x16BDA8` 一次未命中。
3. **`0x1756FE` 支路极性**：进入 T7 等待位站点后，由 trace 定论 `pol_flg` 返回值极性与 `bne` 实际走向；核对内核 `pol_flg` syscall 返回码约定。
4. **0x1002 特例口径**：对照 `cmd_0100c.md §2.2` 与 `0x1646A8` 反汇编，澄清 0x1002 是走表项 handler 还是 `0x2003/0x201E` 特例返回。
5. **bit 位写者全表**：除 bit5 外，`0xA2A05E1C` 其余位的 set/clr 站点尚未全表扫描。
6. **T22 调用者谓词采样**：#4 状态字 `r8`、#7 的 `0x9F59705A` 谓词在后续轮次纳入快照；“S0908”锚点地址待上游确认后补采。
7. **XFER524 对比轮**：新二进制已含 R18 xfer 器件，但仅 A 侧安装；待 A 侧启动链打通后，再按 `D300_A_XFER524=1` 补 A↔B 链路对比。
