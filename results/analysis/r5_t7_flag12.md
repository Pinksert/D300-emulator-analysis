# R5：T7 等待点 / flag12 控制块与置位者定位

- 固件：`data/B3000112.bin`（B 段基址 `0x40000`，大端；文件偏移 = VA − `0x40000`）
- 只读快照：`qemu-system-fr-r4`（main `bb326f7`）；本轮未改任何 C/H 源码、未重建模型、未提交 git。
- 环境说明：静态在云主机完成；**动态已在本地 Windows WSL 用既有 `build-fr/qemu-system-fr` 实跑**
  （12 PASS / 0 FAIL / 62 INFO，其中 8 条静态、4 条动态；输出见 `artifacts/r5_t7_flag12/r5_probe_dynamic.out`）。
  静态结论基于 ROM 反汇编，证据脚本与输出见 `artifacts/r5_t7_flag12/`。
- 口径沿用 R3/R4：任务表 `0x54C00`，记录步长 `0x1C`；TCB 字段 `+0` TCB/背指、`+4` 队列链、
  `+8` 状态字、`+0x0E` wfmode、`+0x14` waiptn、`+0x18` 保存 SP、`+0x20` 保存 R13。

---

## 1. 结论先行

1. **T7 当前阻塞在 `0x175270` 的 `twai_flg(12, 0xA2A05E1C, OR, 超时由 r13 传入)`**，
   即等待 flag12 的位 2/3/4/9/10/11/12/14/21/23/25/29/31 中任意一位被置位（OR 匹配）。
   静态复核：svc `0x56`、`r5=12`、`r6=0xA2A05E1C`、`r7=2`（探针 8 条 STATIC 断言全 PASS）。
2. **flag12 控制块：对象 `0x68000968`，标志字（位图）`0x68000970`**（对象表 `0x551B0`，
   `obj = 0x551B0 + 4 + 16*(id-1)`，位图 = `obj+8`）。R3 实测 T7 TCB 背指即 `0x68000968`，
   `+0x14=0xA2A05E1C`、`+0x0E=0x0002`（OR 等待），与 ROM 静态一致。
3. **唤醒后链路（静态推断，待动态复核）**：
   `flag12 等待位置位 → T7 从 0x175270 唤醒 → 状态机走到 0x1756FE pol_flg(12,0x20,OR)
   → 0x175714 调 0x1961E0 → 0x1961E0 写 A0284 bit7（前置 A106B==2）→ starter 0x19636A
   `clr_flg(16,0)` + `sta_tsk(19)` @0x1963AE → T19 入口 0x1963EC`。
   T22 启动走 launcher `0x242B8A`，8 处调用者（`0x137EC4/0x138096/0x138114/0x13816A/
   0x13818E/0x1381BE/0x13826A/0x19620E`）。
4. **bit5（`0x20`，0x1756FE 轮询判据）的立即数写者全镜像仅 `0x1680A6`**
   （`set_flg(12, 0x30)`，同时置 bit4+bit5），位于命令 `0x100C` 处理器 `0x167EC0` 内。
   bit4（`0x10`）另有 `0x1680B2`、`0x1680C8` 两个立即数写者。
5. **T5（入口 `0x12DFAE`，分发器所在任务）不等待 flag12**：体内全部等待对象为 flag3
   （掩码 `0x2/0x1/0x9/0x74` 等）与 sem17（`wai_sem 0x11`）。T5 与 T7 是两条不同上游链。
6. 未闭环：等待位中具体是哪一位被哪条上游事件置位、`0x196222` 侧是否汇入 `0x1961E0`、
   寄存器模式 flag 站点运行时是否写 flag12，均需在有快照二进制的环境补跑（见 §7）。

---

## 2. T7 等待点表（入口 `0x175192` 起，反汇编区间 `0x175192–0x17588E`）

| PC | svc | flag id | 掩码 / 参数 | mode / 超时 | 角色 | 证据 |
|---|---|---|---|---|---|---|
| `0x1751B8` | `clr_flg` (0xD1) | 12 | `0xFF7FFFFF` | — | 入口清状态位 | STATIC |
| `0x1751EA` | `tslp_tsk` (0xDB) | — | — | timeout `0x14` | 入口短睡 | STATIC |
| `0x17522A` | `set_flg` (0xD0) | 12 | `0x80000000` | — | T7 自 kick bit31 | STATIC |
| `0x17524E` | `set_flg` (0xD0) | 14 | `0x20000000` | — | 通知 flag14 | STATIC |
| **`0x175270`** | **`twai_flg` (0x56)** | **12** | **`0xA2A05E1C`** | **OR(2)；超时 r13 传入** | **主阻塞点（当前实测 WAITING）** | STATIC + R3/R4 实测 |
| `0x1752A6` | `pol_flg` (0x96) | 14 | `0x10000000` | OR(2) | 唤醒后轮询 flag14 | STATIC |
| `0x1752BE` | `clr_flg` (0xD1) | 12 | `0xFF7FFFFF` | — | 清状态位 | STATIC |
| `0x175308` | `tslp_tsk` (0xDB) | — | — | timeout `0x32` | 状态机短睡 | STATIC |
| `0x175338` | `set_flg` (0xD0) | 12 | `0x80000000` | — | 自 kick bit31 | STATIC |
| `0x17534E` | `set_flg` (0xD0) | 14 | `0x00800000` | — | 通知 flag14 | STATIC |
| `0x175364` | `twai_flg` (0x56) | 14 | `0x10000000` | OR(2) | 等 flag14 | STATIC |
| `0x175382` | `clr_flg` (0xD1) | 12 | `0xDFFFFFFF` | — | 清状态位 | STATIC |
| `0x1753A2` | `set_flg` (0xD0) | 12 | `0x80000000` | — | 自 kick bit31 | STATIC |
| `0x1753B8` | `clr_flg` (0xD1) | 12 | `0x000000FB` | — | 清状态位 | STATIC |
| `0x1753F8` | `set_flg` (0xD0) | 12 | `0x80000000` | — | 自 kick bit31 | STATIC |
| `0x175414` | `clr_flg` (0xD1) | 12 | `0x7FFFFFFF` | — | 清状态位 | STATIC |
| `0x17543E` | `tslp_tsk` (0xDB) | — | — | timeout `0x14` | 状态机短睡 | STATIC |
| `0x17544C` | `set_flg` (0xD0) | 12 | `0x80000000` | — | 自 kick bit31 | STATIC |
| `0x1754A4` | `set_flg` (0xD0) | 14 | `0x80000000` | — | 通知 flag14 | STATIC |
| `0x1754B6` | `tslp_tsk` (0xDB) | — | — | timeout `0x14` | 状态机短睡 | STATIC |
| `0x1754C4` | `set_flg` (0xD0) | 12 | `0x80000000` | — | 自 kick bit31 | STATIC |
| `0x1754F0` | `set_flg` (0xD0) | 14 | `0x80000000` | — | 通知 flag14 | STATIC |
| `0x175514`–`0x17562C` | `clr_flg` (0xD1) | 12 | `0xFBFF/0xBFFF/0xFDFF/0xF7/0xF7FF/0xEFFF/0xDFFF/0xFDFF` | — | 逐位清状态 | STATIC |
| `0x17566E` | `pol_flg` (0x96) | 12 | `0x00000010`（bit4） | OR(2) | 轮询 bit4 | STATIC |
| `0x17568C` | `clr_flg` (0xD1) | 12 | `0x000000CF` | — | 清状态位 | STATIC |
| `0x1756D8` | `twai_flg` (0x56) | 12 | `0x80800000` | OR(2) | 等 flag12 bit31/bit23 | STATIC |
| **`0x1756FE`** | **`pol_flg` (0x96)** | **12** | **`0x00000020`（bit5）** | **OR(2)** | **轮询 bit5；分支到 `0x175714`/`0x196222`** | STATIC |
| `0x175726` | `clr_flg` (0xD1) | 12 | `0x000000CF` | — | 清状态位 | STATIC |
| `0x175870` | `set_flg` (0xD0) | 12 | `0x80000000` | — | 自 kick bit31 | STATIC |
| `0x17588E` | `tslp_tsk` (0xDB) | — | — | timeout `0x0A` | 循环尾短睡 | STATIC |

**分支条件（0x1756FE 之后，静态解码）**：`int` 返回码在 `r12`，`0x175704` 拷到 `r4`，
`0x175706` `cmp r4,#0`；`0x175708` `bne` 跳过 `0x175714` 调用。
- `0x17570A` 调 `0x196222`（`func2` 侧）；
- `0x175714` 调 `0x1961E0`（`func`，A0284 RMW + starter）。
> INFO：`bne` 方向与 R4 既有记录在「bit5 置位/未置位 → 哪条支路」上表述不一致，
> 静态已把两条支路入口都列入 trace 站点；R5 实跑中 T7 入口及 `0x1756FE` 命中均为 0（T7 未运行），
> 该支路方向仍待 T7 能自然进入后由 trace 定论。

**实测阻塞点佐证（R4 两轮 trace，转引）**：T7 入口 `0x175192` idle/press 各命中 1 次；
其后 `0x175714`、`0x1961E0`、`0x1961E8`、`0x19636A`、`0x1963AE`、`0x1963EC`、`0x196222`
全部命中 0；T7 TCB+8=`0x00100004`（WAITING）。与「阻塞在 `0x175270` 主等待」一致。

---

## 3. flag12 控制块与位图

| 项 | 值 | 来源 |
|---|---|---|
| 对象表基址 | `0x551B0` | ROM（内核 lookup `0x41840`） |
| 索引公式 | `obj = 0x551B0 + 4 + 16*(id-1)` | 内核 `set_flg` 收尾序列复核（isr_wake §4） |
| flag12 对象 | `0x68000968` | 静态读 ROM `0x55264`；R3 实测 TCB 背指一致 |
| 标志字（位图） | `0x68000970`（= `obj+8`） | 静态 + R3/R4 采样 |
| R4 实测位图 | idle `0x00000001`、press `0x00000001` | R4 探针输出（转引，本轮未复跑） |

- 位图 `0x1` = bit0 置位；bit0 **不在** T7 等待掩码 `0xA2A05E1C` 内，来自其它协议位
  （T7 体外 `0x175904` 族 `set_flg(12,0x1)` / `clr_flg(12,...)` 站点，归属待跑）。
- 等待掩码 `0xA2A05E1C` 分解：bit 2,3,4,9,10,11,12,14,21,23,25,29,31。

---

## 4. flag12 置位站点表（全镜像 ROM 扫描）

### 4.1 等待位 → 立即数 `set_flg(12, …)` 写者

| 等待位 | 掩码 | 立即数写者 PC | 归属（静态推断） |
|---|---|---|---|
| bit2 | `0x04` | `0x171AEC`（pat `0x04`） | 任务 `0x170A64` 族（表项 idx7） |
| bit3 | `0x08` | `0x12F774`（pat `0x08`） | IPC/状态机簇 `0x12EC68` 族（任务 `0x12CE7C` 体） |
| bit4 | `0x10` | `0x1680A6`(`0x30`)、`0x1680B2`(`0x10`)、`0x1680C8`(`0x10`) | 命令 `0x100C` 处理器 `0x167EC0` |
| bit9 | `0x200` | `0x17CF62`(`0x200`)、`0x199392`(`0x200`) | 辅助簇（归属待跑） |
| bit10 | `0x400` | `0x12F2F6`(`0x400`) | IPC 簇 `0x12EC68` |
| bit11 | `0x800` | `0x12F642`(`0x800`) | IPC 簇 `0x12EC68` |
| bit12 | `0x1000` | `0x1302E8`(`0x1000`)、`0x1354A2`(`0x1000`) | 任务 `0x1301E4` / `0x1352EA` 族 |
| bit14 | `0x4000` | `0x12F0E0`(`0x4000`)、`0x12F1F2`(`0x4000`) | IPC 簇 `0x12EC68` |
| bit21 | `0x200000` | `0x1268C6`(`0x200000`) | 任务 `0x126454` 族（idx3） |
| bit23 | `0x800000` | `0x1201E2`(`0x800000`) | 任务 `0x1200AC` 族（idx1） |
| bit25 | `0x02000000` | `0x12F738`(`0x02000000`) | IPC 簇 `0x12F6F6` |
| bit29 | `0x20000000` | `0x19633A`(`0x20000000`) | starter 邻接小助手（T19 侧） |
| bit31 | `0x80000000` | `0x1203A8`(`0x80000000`)；T7 自 kick `0x17522A/0x175338/0x1753A2/0x1753F8/0x17544C/0x1754C4/0x175870` | 任务 `0x1200AC` + T7 自身 |

### 4.2 bit5（`0x20`）写者 —— 0x1756FE 轮询判据

| PC | 掩码 | 条件 | 归属 |
|---|---|---|---|
| `0x1680A6` | `0x30`（bit4+bit5） | 入口状态检查后 `set_flg(12,0x30)` | 命令 `0x100C` 处理器 `0x167EC0` |

> 全镜像立即数扫描中，**仅此一处**含 bit5。`0x1680B2`/`0x1680C8` 只置 bit4。

### 4.3 触发链候选（静态，未闭环）

- 命令分发表 `0x1CA028`（16B/项）：`0x100C0000 → 0x167EC0`；调度器 `0x16BDA8`
  经 `0x16BD86` 查表、`0x16BE1C` `call [handler]`。
- `0x1646A8`（表内 `0x10020000 → 0x1646A8`）在 `0x1646AA/B0` 把记录写入队列
  `0x9F58D088`，供调度器 `0x16BDA8`  drain。
- **INFO**：谁向 `0x1002` 命令流投递、`0x167EC0` 内部 `r4==2` / `[r9] bit7` 前置
  由哪条外设或事件满足，静态未闭合；R4 七轮 trace 中 `0x167EC0` 族命中 0。
- **INFO**：以下站点 flag id / 掩码来自寄存器（回溯未取到立即数），本轮**未排除**
  运行时写 flag12：`0x15AEDA`、`0x15AF12`、`0x15AFA0`、`0x15AFF2`、`0x15B00A`、
  `0x15B068`、`0x15B0DE`、`0x15B128`、`0x15B186`、`0x15B1CC`、`0x15B1EC`、`0x15B214`、
  `0x15D316`、`0x1A73E4`、`0x1A7414`、`0x1A751E`、`0x1A754E`。需动态反查寄存器取值。
- **INFO**：上述立即数写者均不落在已识别 ISR handler 区间（向量表 `0xEFC00` 对照）；
  触发源更可能是任务/命令队列，而非直接中断。

---

## 5. T5 对照（入口 `0x12DFAE`，TCB `0x680001EC`）

T5 体内 svc 等待对象（静态扫描）：

| PC | svc | flag/sem | 掩码 | mode |
|---|---|---|---|---|
| `0x12E07E` | `clr_flg` | flag3 | `0xFD` | — |
| `0x12E09E` | `twai_flg` | flag3 | `0x02` | OR(2) |
| `0x12E0D6` | `clr_flg` | flag3 | `0xFE` | — |
| `0x12E0EC` | `set_flg` | flag3 | `0x01` | — |
| `0x12E122` | `wai_flg` | flag3 | `0x01` | OR(2) |
| `0x12E134` | `clr_flg` | flag3 | `0xF7` | — |
| `0x12E150` | `wai_flg` | flag3 | `0x09` | OR(2) |
| `0x12E196` | `clr_flg` | flag3 | `0x89` | — |
| `0x12E1D2` | `twai_flg` | flag3 | `0x74` | OR(2) |
| `0x12E24A` | `wai_sem` | sem17 | — | — |
| `0x12E266` | `sig_sem` | sem17 | — | — |
| `0x12E34A` | `clr_flg` | flag3 | `0x8F` | — |
| `0x12E3F6` | `twai_flg` | flag3 | `0x74` | OR(2) |
| `0x12E4C6` | `wai_flg` | flag3 | `0x02` | OR(2) |

**结论**：T5 只等 flag3 与 sem17，不等 flag12；不存在「同一上游事件同时唤醒 T5 与 T7」
的静态证据。T5 是否被上游事件唤醒属于另一条链（R4 已列 `0x12E1EC/0x12E326/0x12ECE2/
0x12F6BA/0x12E412/0x12F740/0x12F76C` 站点，七轮命中均 0）。

---

## 6. 动态实测状态

### 6.1 R4 基线（转引，idle / 按 OK `keys=0x02` 两轮）

| 采样项 | idle | press |
|---|---|---|
| T7 TCB+8 | `0x00100004`（WAITING） | `0x00100004` |
| T5 TCB+8 | `0x00100004` | `0x00100004` |
| flag12 位图 `0x68000970` | `0x00000001` | `0x00000001` |
| T19 / T22 TCB+8 | `0x10` / `0x10` | `0x10` / `0x10` |
| D09B / A0284 / D08F | `0x00` / `0x00` / `0x00` | `0x00` / `0x00` / `0x00` |
| ready / cur | `0x0` / `0x6800060C` | `0x0` / `0x6800060C` |

R4 站点命中：T5/T7 入口各 1 次；链上 `0x175714`、`0x1961E0`、`0x1961E8`、`0x19636A`、
`0x1963AE`、`0x1963EC`、`0x196222` 及 T22 八调用者 / launcher 全部 0。

### 6.2 R5 动态实跑（Windows WSL，`build-fr/qemu-system-fr`，idle / press 两轮）

- 结果：**12 PASS 0 FAIL**（8 条 ROM 静态 + 4 条动态：idle/press 下 T19、T22 TCB+8 均
  `0x00000010`，未被拉起）；`artifacts/r5_t7_flag12/r5_probe_dynamic.out`。
- 站点命中表（idle、press 相同）：`T7 入口 0x175192`、`tslp 0x1751EA`、`twai12 0x175270`、
  `pol12_bit4 0x17566E`、`0x1756D8`、`pol12_bit5 0x1756FE`、`0x175714`、`0x1961E0`、`0x1961E8`、
  `0x19636A`、`0x1963AE`、`0x1963EC`、`0x196222` **全部命中 0**（T7 在 2~3s 窗口内根本未执行到这些点）。
- 末态（idle、press 相同）：`flag12 位图 0x68000970 = 0x00000000`；`D09B/A0284/D08F/A106B/S05E/S05A/D451/D452/D453`
  全 `0x00`；TCB T7/T5/T19/T22 `state=0x00000010`（DORMANT/未就绪）。
- watch（`0x68000970` 一字节）：每轮仅 2 条写，均为**同值 `00→00`**（内核初始化清零，
  pc=`0x0407F4` / `0x040936`），无任何 bit4/bit5 置位写——即 `set_flg(12,0x30)`（`0x1680A6`）未命中。
- 与 R4 基线差异：R4 转引的 T7/T5 TCB `0x00100004` 及位图 `0x00000001` 在本轮 `probe_r5_t7_flag12.py`
  的场景下未复现（可能 R4 用的 run 配置/时刻不同，如等待时间/ADC/UART 场景）；静态链路结论不变，
  「谁置 bit4/bit5」仍需先让 T7 入口 `0x175192` 自然跑到。
- 复现：
  ```bash
  # Windows WSL，仓库根目录
  QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
    python3 qemu-fr/tools/probe_r5_t7_flag12.py
  # 或 D300_QEMU=... ；--keep 保留临时目录
  ```

---

## 7. 未闭环与下一步

1. **具体唤醒位未定**：`0xA2A05E1C` 13 个等待位中，当前自然启动到底哪位被置（或全 0、
   仅 bit0 残留）需动态采样位图逐位核对；静态写者表已给出每位候选站点。
2. **bit4/bit5 上游事件**：命令 `0x100C` 处理器 `0x167EC0` 的投递者（队列 `0x9F58D088`
   ← `0x1646A8` ← `0x1002` 流）与前置条件 `r4==2`、`[r9] bit7` 来源未闭合；
   下一步在调度器 `0x16BDA8` 与队列写点加 watch，trace 命令 ID。
3. **`0x196222` 侧支路**：`0x196222 → 0x198E18 → 0x1971AE` 是否汇入 `0x1961E0`
   静态未见直接调用；需动态 trace 确认该支路落点。
4. **寄存器模式站点**（§4.3 清单）：动态反查其 flag id/掩码寄存器取值，确认是否写 flag12。
5. **T5 链独立**：不要把 T5 等待信号并入 T7 链；T5 唤醒条件走 flag3/sem17，另案跟踪。
6. 动态补跑后需回填：位图逐位值、各等待位写者命中计数、`0x1961E0` 前后 A106B/S05E 实测，
   并复核 §2 分支方向与 R4 记录是否一致。

---

## 8. 文件清单与审计

| 文件 | 说明 |
|---|---|
| `qemu-fr/tools/probe_r5_t7_flag12.py` | R5 探针：ROM 静态检查 + 动态采样骨架；无 QEMU 时退出码 2；finally 终止/kill 子进程并确认无残留；不对 flag/RAM 强写伪造唤醒 |
| `results/analysis/artifacts/r5_t7_flag12/static_r5_t7.py` | T7/T5 反汇编与 svc 站点扫描脚本 |
| `results/analysis/artifacts/r5_t7_flag12/static_r5_bits.py` | 等待位 → 写者归类、ISR 向量对照脚本 |
| `results/analysis/artifacts/r5_t7_flag12/static_r5_t7.out` | T7/T5 反汇编与站点扫描输出 |
| `results/analysis/artifacts/r5_t7_flag12/static_r5_bits.out` | 位组归类与 ISR 对照输出 |
| `results/analysis/artifacts/r5_t7_flag12/r5_probe_static.out` | 本轮探针静态运行记录（PASS=8，退出码 2，无二进制时） |
| `results/analysis/artifacts/r5_t7_flag12/r5_probe_dynamic.out` | Windows WSL 既有 `build-fr/qemu-system-fr` 动态实跑输出（PASS=12 FAIL=0） |

审计：`python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` —— **PASS**
（110 个探针文件未发现恒真/自证断言；58 条 WARN 均历史既有；R5 文件无 FAIL、无新增 W1）。全量 `gate_all.sh` 结果见仓库 README「Round 5」。
