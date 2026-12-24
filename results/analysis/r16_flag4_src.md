# R16-C：Task6 wai_flg(4,0x780) 触发源——槽 0x3F07C / 0x3F020 注册链与 [0x560] bit3 门控

- 日期：2026-12-24
- 范围：R15 遗留问题。Task6（TCB 0x045AD8）在 0xA7FC6 `wai_flg(4,0x780,2)` 等待 flag4；追两个中断槽位回调：0x3F07C=0xA93AE（vec 0x25）、0x3F020=0xA9560（vec 0x11），以及回调内部门控 [0x560] bit3。
- 方法：A 段全量反汇编缓存 `/home/poohfch/d300work/ins_A.pkl` + `emu/fr_emu.TABLE` 解码；静态全镜像扫描立即数引用；动态复刻 R13/R15 自然链 env，QEMU 逐指令 trace 统计 PC 命中，GDB 仅做只读快照。
- 口径：未改 QEMU 源码/构建树，未改既有探针/文档/索引，未做 git add/commit/push；未发生观测记边界，数值记 INFO。

## 0. 结论速览

1. **槽 0x3F07C（vec 0x25，回调 0xA93AE）全镜像仅 2 个写者**：注册 0xA8220（routine A 0xA81A6 内）、清槽 0xA82C2（routine B 0xA8270 内）；唯一读槽者是派发器 0x080DE2。
2. **槽 0x3F020（vec 0x11，回调 0xA9560）全镜像 6 个写者**：注册 0xA822A、重注册 0xA9416（在 0xA93AE 回调体内条件安装）、清槽 0xA7FFA（Task6 唤醒后）、清槽 0xA82B0（routine B）、自注销 0xA958A（0xA9560 体内）、清槽 0xA9646（0xA963A 回调）；唯一读槽者是派发器 0x0809FA。0xA802E 是 r11 载入 0x3F020 的死引用，函数内无任何写槽，已排除误判。
3. **两个回调均无 A 段直接 call 调用者**，纯经槽位间接派发；注册/清槽例程由 Task6 等待链体内调用：routine A 唯一直接调用者 0xA7F52，routine B 唯一直接调用者 0xA8010。
4. **门控 [0x560] bit3**：0xA93EA `btstl u4=8`（低字节掩码 0x08）测位；bit3=1 才走 0xA93FA `set_flg(4,0x400)`；bit3=0 跳 fallback 0xA9402，经 RAM 状态字节比较后在 0xA9444 第二个 `set_flg(4,0x400)`。
5. **bit3 在 A 段固件中无低字节置位写者**：0x560 基址上 RMW 仅 0xA8242/0xA93EE `borh u4=8`（高半字节 0x80，bit7）与 0xA95C4 `borl u4=1`（bit1）；没有 `borl/beorl u4=8`。bit3 疑为外部/外设挂起位（边界）。
6. **动态自然链（7 对 0x55/0x57，~4s，trace 9,999,241 步未截断）**：vec 0x25、0x11 受理均 0 次；派发器/回调/两个 0x400 站点 PC 命中均 0；Task6 仍 WAITING（TCB6 state 0x00100004，wait=0x780），flag4=0。快照 [0x560]=0x80（bit7 置、bit3=0），槽位仍持 0xA93AE / 0xA9560 / 0xA92E8。

## 1. 向量表与派发器

A 向量表 0xFFC00+(255-v)*4：

| vec | 入口 ISR | 槽位 | 回调 |
|-----|----------|------|------|
| 0x11 | 0x0809F0 | 0x3F020 | 0xA9560 |
| 0x25 | 0x080DDA | 0x3F07C | 0xA93AE |

- 0x0809F0 读槽 0x3F020（0x0809FA `ld` r12）；0x080DDA 读槽 0x3F07C（0x080DE2 `ld` r12）。
- 两派发器空槽默认出口均回到 0x081336 空返 stub（R15 已记，本轮复核一致）。

## 2. 槽位写者全镜像扫描证据

扫描口径：`ldi:20` 装载槽地址后 3 条内出现 `st/stb/sth` 且 `rj` 等于装载寄存器记写入；出现 `ld/ldub/lduh` 记读槽；其余记死引用。

### 2.1 槽 0x3F07C（vec 0x25 / 0xA93AE）

| 类别 | PC | 指令 | 说明 |
|------|----|------|------|
| 注册 | 0xA8218→0xA821C→0xA8220 | `r0=0xA93AE; r12=0x3F07C; st` | routine A 0xA81A6 内安装回调 |
| 清槽 | 0xA82BC→0xA82BE→0xA82C2 | `r0=0; r12=0x3F07C; st` | routine B 0xA8270 内清零 |
| 读槽 | 0x080DE2 | `ld r12,[0x3F07C]` | vec 0x25 派发器 0x080DDA |

### 2.2 槽 0x3F020（vec 0x11 / 0xA9560）

| 类别 | PC | 指令 | 说明 |
|------|----|------|------|
| 注册 | 0xA8222→0xA8226→0xA822A | `r0=0xA9560; r12=0x3F020; st` | routine A 0xA81A6 内安装回调 |
| 重注册 | 0xA940E→0xA9412→0xA9416 | `r0=0xA9560; r12=0x3F020; st` | 0xA93AE 回调 fallback 分支内，条件 [0x4561D]&0x10==0 |
| 清槽（唤醒后） | 0xA7FF4→0xA7FF6→0xA7FFA | `r0=0; r12=0x3F020; st` | Task6 等待链体内，脱离等待后 |
| 清槽 | 0xA82AA→0xA82AC→0xA82B0 | `r0=0; r12=0x3F020; st` | routine B 0xA8270 内清零 |
| 自注销 | 0xA9584→0xA9586→0xA958A | `r0=0; r12=0x3F020; st` | 0xA9560 回调体内 |
| 清槽 | 0xA9640→0xA9642→0xA9646 | `r0=0; r12=0x3F020; st` | 0xA963A 回调体内 |
| 读槽 | 0x0809FA | `ld r12,[0x3F020]` | vec 0x11 派发器 0x0809F0 |
| 死引用 | 0xA802E | `r11=0x3F020` | 函数 0xA8028..0xA80F0 内 r11 后续无存取；非注册点 |

### 2.3 调用链上下文（Task6 任务体）

- ROM 任务描述符：TCB6 0x045AD8 位于 0xFE09C；任务入口 0xA6A30（0xFE0AC），栈 0x000467D0（0xFE0B0）。
- routine A（0xA81A6）唯一直接调用者 0xA7F52；routine B（0xA8270）唯一直接调用者 0xA8010，二者均在等待链函数 0xA7F14 体内。
- 0xA7F14 体内序列：0xA7F52 调用 routine A 安装两槽 → 0xA7F7A/0xA7F7E 把 0xA92E8 装入共享槽 0x3F0E4（**更正 R15 标注：此处是安装回调，不是清槽**）→ 0xA7FB0 svc 0xBD → 0xA7FB8 r6=0x780、0xA7FC0 r5=4、0xA7FC2 r7=2、0xA7FC6 `int 0x40 = wai_flg(4,0x780,2)` → 唤醒后 0xA7FF6 清 0x3F020 → 0xA8010 调用 routine B 清两槽。
- 边界：0xA7F14 相对任务入口 0xA6A30 的间接调用路径未在 A 段静态闭环（0xA6A30 反复调用 0xA8F58，0xA7F14 无 A 段直接 call 者）。

## 3. 回调 0xA93AE（vec 0x25）流分析与门控

### 3.1 函数范围与上下文寄存器

- 入口 0xA93AE `stm1`；上下文：r4=0x4562C、r6=0xB0、r5=0x560（门控块）、r7=0x45658、r2=0x45626、r3=0x3F0E4、r10=0x4561C、r11=0x400。
- 0xA93DC/0xA93DE 先清共享槽 0x3F0E4。

### 3.2 门控 [0x560] bit3

| PC | 指令 | 作用 |
|----|------|------|
| 0xA93E2 | `ldub r0,[r5=0x560]` | 读门控字节 |
| 0xA93E8 | `stb [r5],r0`（清低 nibble） | 回写清理低半字节 |
| 0xA93EA | `btstl u4=8, r5` | 测 bit3（低字节掩码 0x08） |
| 0xA93EC | `beq rel9=10 → 0xA9402` | bit3=0 跳 fallback |
| 0xA93EE | `borh u4=8, r5` | bit3=1 路径后置回 bit7（高半字节 0x80，非 bit3） |

语义口径（emu/fr30.cpu）：`*-l` 低字节掩码直接取 u4；`*-h` 高半字节掩码 u4<<4。`btstl u4=8` 测低字节 0x08（bit3）；`borh u4=8` 置高半字节 0x80（bit7）。

### 3.3 两条 set_flg(4,0x400) 路径

- **bit3=1（门通过）路径，唯一 0x400 站点 0xA93FA**：0xA93F0 r4=4、0xA93F2 r5=0x400、0xA93F6 r12=0xD0、0xA93FA `int 0x40`。随后 0xA93FC r12=0xA955C（共享 ldm1/ret 尾），jmp 出口。
- **bit3=0 fallback 路径，第二个 0x400 站点 0xA9444**：0xA9402 起先判 [0x4561D]&0x10（非零跳过重注册）；为零则 0xA940E 把 0xA9560 重装入 0x3F020；再判 [0x4561C]&0x40；RAM 状态字节比较（0x45625 vs 0x45622 族）相等后 0xA943A r4=4、0xA943C r5=0x400、0xA9444 `int 0x40`，再 jmp 0xA935C 共享尾。
- **0xA9444 无独立入口/直接调用者**：它是 0xA93AE 回调体内部分支站点；完整调用链为 vec 0x25 ISR 0x080DDA → [0x3F07C]=0xA93AE → 0xA9402 分支 → 0xA9444。

### 3.4 共享尾与出口

- 0xA935C 条件状态迁移后，0xA9394 清 0x3F0E4，0xA939C r4=4、0xA939E r5=0x100、0xA93A6 `int 0x40 = set_flg(4,0x100)`，0xA93A8 ldm1、0xA93AC ret。
- 0xA93AE 体内另一条出尾 0xA955C/0xA955E（与 0xA9560 回调共用 epilogue）。

## 4. 回调 0xA9560（vec 0x11）

- 范围 0xA9560..0xA95F0，上下文 r4=0x560、r5=0x45625、r6=0xB0。
- 0xA9576/0xA9578/0xA957C 清共享槽 0x3F0E4；0xA9584/0xA9586/0xA958A 自注销槽 0x3F020。
- **体内 `int` 数 = 0**：不直接置 flag4，只做 RAM 状态字节（0x45625/0x45622/0x45626/0x45623）比较与迁移，ret 出口。

## 5. 0x560 块读写站点分类

`ldi:20 i20=0x560` 直接引用恰 5 处：

| PC | 函数 | 基址寄存器 | 角色 |
|----|------|-----------|------|
| 0xA81A8 | routine A 0xA81A6 | r4 | 初始化配置 0x560 块（stb/sth/borh/st） |
| 0xA8274 | routine B 0xA8270 | r8 | 清理路径 |
| 0xA92F4 | 共享状态机 0xA92E8 | r10 | 状态迁移 |
| 0xA93B8 | 回调 0xA93AE | r5 | 门控读/清/测/回置 |
| 0xA9560 | 回调 0xA9560 | r4 | 状态迁移 |

0x560 基址上 RMW 全量枚举（探针 S13 INFO）：

| PC | 指令 | u4 | 半字节 | 语义 |
|----|------|----|--------|------|
| 0xA8242 | borh | 8 | 高半字节 | 置 bit7（0x80），初始化配置 |
| 0xA93EE | borh | 8 | 高半字节 | 置 bit7（0x80），门通过回置 |
| 0xA95C4 | borl | 1 | 低字节 | 置 bit1（0x02） |

- **没有 `borl/beorl u4=8`**：低字节门控位 bit3（0x08）在 A 段固件内无置位写者。
- 边界：静态扫描只覆盖立即数基址；寄存器基址 + 偏移的间接读写无法在不跑模型的前提下完全排除；0x560..0x56F 块内其他偏移（0x561..0x56F）的固件写者未逐一闭环。

## 6. vec 0x11 / 0x25 设备源普查

模型侧 `qemu-fr/hw/fr/nikon_d300.c`（A 侧）已建模中断请求源：timer（vec 0x18/0x3F/0x2B，env D300_TIMER_VEC）、D592 事件件 0x1E、UART1 RX 0x23、UART3 RX 0x24、ADC 0x174。
- 全文件无 `fr_request_irq(vec=0x11)`、无 `fr_request_irq(vec=0x25)`（探针 S14/S14b，hits=0）。
- 固件侧也未发现对 0x11/0x25 对应 MMIO 的配置立即数。
- **边界**：vec 0x11 与 0x25 的真实外设身份/通道/挂起位语义未证实；A 侧模型未建模，自然链不会触发。

## 7. 动态观测（R13/R15 自然链 env）

env：D300_A_ADC=1、D300_A_TICK=1、D300_TIMER_VEC=0x2B、D300_TIMER_MS=2、D300_A_DISPATCH=1、D300_A_UART1=1、D300_A_UART1_IRQ=1、D300_A_UART1_SOCK=<unix sock>、D300_A_D592=1；7 对 0x55/0x57，interval 0.20s，收尾 4s；trace-insn=10,000,000。

- 受理中断统计（log 正则 `受理中断 vec=0xXX`）：0x2B≈3223–3224（定时器 tick，两次复跑 ±1 抖动）、0x3F=36、0x23=7、0x1E=7；**0x25=0、0x11=0**。
- PC trace 命中：派发器 0x080DDA/0x0809F0、回调 0xA93AE/0xA9560、站点 0xA93FA/0xA9444/0xA93A6 全部 0。
- 只读快照：[0x560]=0x80、0x45658=0x00、0x3F07C=0x0A93AE、0x3F020=0x0A9560、0x3F0E4=0x0A92E8；TCB6=00045C68/00045C68/00100004/00040002/00000000/00000780（WAITING，wait=0x780）；flag4 字=0。
- trace 9,999,241 步，未截断；final PC=0x0DCD32。

## 8. 已证实 / 边界未闭环

**已证实**
- 两槽位全部写者/读槽者 PC 与安装/注销语义（§2，探针 S1–S3d）。
- 两回调无 A 段直接 call 者，仅槽位间接派发（S12）。
- 0xA93FA 是 bit3=1 门通过路径上唯一 0x400 站点；0xA9444 是 fallback RAM 门控分支站点，无独立调用者（S7、S8）。
- 0xA9560 体内无 `int`，不直接置 flag4（S10）。
- 0x560 基址低字节无 bit3 固件置位写者（S13）；模型无 0x11/0x25 请求源（S14）。
- 自然链下 vec 0x25/0x11 零受理、回调零命中、Task6 仍 WAITING（B1–B6）。

**边界（未闭环，不造伪事件）**
- vec 0x11、0x25 的真实外设身份与通道；[0x560] bit3 的置位主体（外部挂起位/外设 DMA/显示引擎均未排除）。
- 0xA7F14 相对任务入口 0xA6A30 的间接调用路径。
- 0x560..0x56F 块间接基址 + 偏移读写；B 固件未交叉比对。
- 未做模型改动或中断注入，自然链下无法观测门控 bit3=1 的实际走向。

## 9. 产物与复跑

- 探针：`qemu-fr/tools/probe_r16_flag4_src.py`
- 报告：`results/analysis/r16_flag4_src.md`（本文件）
- JSON：`results/analysis/artifacts/r16_flag4_src/r16_flag4_src.json`
- 复跑：`cd <repo> && timeout 300 python3 -u qemu-fr/tools/probe_r16_flag4_src.py`
- 审计：`python3 qemu-fr/tools/audit_assertions.py`——129 个探针文件 0 FAIL；本探针无 WARN。
- 结果：SUMMARY PASS=48 FAIL=0（静态 S1–S14 共 42 条，动态 B1–B6 共 6 条）。
