# R36-B —— 槽 0x3F040 派发例程入口 / vec 号 / 触发源只读取证

- 轮次：Round 36-B（单问）
- 日期：2026-12-25
- 固件：`data/A3000111.bin`（A 段基址 0x80000，大端，只读）；夹具 `data/B3000112.bin`（B 段基址 0x40000，只读）
- 探针：`qemu-fr/tools/probe_r36_dispatch_entry.py`（只读取证；未改既有 C/H、未重建 QEMU、未做 git 写操作）
- 工件：`results/analysis/artifacts/r36_dispatch_entry/r36_dispatch_entry.json`
- QEMU 动态运行：**0 例**（未重跑 QEMU；动态证据全部回放 R31/R34/R35 保留工件）
- 计数：**PASS=15，FAIL=0，INFO=7，STATIC=2**；`py_compile` 通过；`audit_assertions.py qemu-fr/tools` → 193 个探针文件 **0 FAIL**，WARN 75 条与 R35 基线一致，本探针 **0 新增 WARN**；探针退出码 0。

## 1. 结论（先行）

1. **例程入口：vec 0x19 的 ISR stub，入口 `0x080B78`（A 段）**。
   - 向量表：A 段 TBR `0x000FFC00`，倒序槽 `TBR + (255 - 0x19) * 4 = 0x000FFF98`，表项 `0x080B78`。
   - B 段 vec 0x19 表项为 `0x042A5E`，与 A 段入口无关（仅对照）。
2. **触发条件**：该 stub 是「回调槽派发桩」——读回调槽 `0x3F040`，判零，非空调 `@R0`（`0x080B94`），空槽走共享尾 `0x081336`；`0x080BA4` `reti` 收尾。上游事件对应位图 `0x41A56` **bit8** 通道（软件语义位，在回调内判定）。
3. **模型侧触发源**：当前 QEMU 模型里唯一 raise vec 0x19 的器件是 RLT50 最小模型（直接页 `0x0050..0x0057`，默认关，`D300_A_RLT50_VEC` 默认 `0x19`、lvl `0x10`）；**硅级物理外设身份在 R23/R25/R27 已标注未闭环，本轮不臆断**。
4. **工件命中记录**：R31 `repro_base`（RLT50 诊断替身开）vec 0x19 受理 **1139** 次；`natural_long`（RLT50 关）受理 **0** 次；其余 helper/snap 例受理数见 §5。R34/R35 工件无 vec 0x19 受理计数器，也未记录 `0x080B78` 入口现场。

## 2. 取证方法与边界

- 静态：A/B 固件只读反汇编，解码器复用 `emu/fr_emu.py` 的 `InsnTable`（口径同 R31/R34/R35）；向量槽按 FR 倒序 `TBR + (255 - vec) * 4` 读取（`emu/fr_irq.py` 口径：A 段 TBR `0xFFC00`、B 段 TBR `0xEFC00`）。
- 可达性：全镜像扫 u32BE 绝对指针（排除向量表区）+ 相对 call/branch 目标解析，确认 `0x080B78` 仅由向量表槽可达。
- 动态：回放 `r31_task8_tail.json`（repro_base trace 39,995,520 步，`truncated=False`）、`r31_aux_state.json`、`r34_task8_ad430.json`、`r35_slot3f040.json`。
- 边界：工件来自 RLT50 替身 / TICK2 vec / 手工 UART3 三帧 / poke 直改 RAM / D300_WATCH 影子区等诊断激励，不等同自然协议帧、真机时序或自然启动；探针未刷写机身固件。

## 3. 静态反汇编：stub 体（A 段 `0x080B78..0x080BA4`）

| PC | 指令 | 作用 |
|---|---|---|
| 0x080B78 | `stm0` | ISR 序言，保存低寄存器 |
| 0x080B7A | `stm1` | 保存高寄存器 |
| 0x080B7C | `st [R7],R4` | 保存 R4 |
| 0x080B7E | `st [R7],R5` | 保存 R5 |
| 0x080B80 | `st [R7],R1` | 保存 R1 |
| 0x080B82 | `ldi:20 R4=0x3F040` | 载入回调槽地址 |
| 0x080B86 | `ldi:20 R0=87` | 掩码准备（读槽前） |
| 0x080B8A | `bandl #B R0` | 位掩码 |
| 0x080B8C | `ld R0,[R4]` | 读槽值到 R0 |
| 0x080B8E | `cmp R0,0` | 判零 |
| 0x080B90 | `beq +3` | 空槽跳过调用 |
| 0x080B92 | `ld R0,[R4]` | 非空后再次重载 R0,[R4] |
| 0x080B94 | `call @R0` | 寄存器间接派发（槽值） |
| 0x080B96 | `bra +1` | 空槽路径 |
| 0x080B98 | `call:d 0x081336` | 共享尾（空槽/兜底） |
| 0x080B9A..0x080B9E | `ld R1/R5/R4,[R7,8]` | 恢复寄存器 |
| 0x080BA0 | `ldm1` | 恢复高寄存器 |
| 0x080BA2 | `ldm0` | 恢复低寄存器 |
| 0x080BA4 | `reti` | 中断返回 |

邻接同构 stub 对照（槽地址步长 4）：

| vec | 入口 | 回调槽 |
|---|---|---|
| 0x18 | 0x080B4A | 0x3F03C |
| **0x19** | **0x080B78** | **0x3F040** |
| 0x1A | 0x080BA6 | 0x3F044 |

## 4. 向量表扫描结果

### 4.1 A 段（TBR 0x000FFC00）

| vec | 槽地址 | ISR 入口 |
|---|---|---|
| 0x18 | 0x000FFF9C | 0x080B4A |
| **0x19** | **0x000FFF98** | **0x080B78** |
| 0x1A | 0x000FFF94 | 0x080BA6 |

### 4.2 可达性扫描

- u32BE 绝对指针：A 段仅向量表槽 `0x000FFF98` 一处存 `0x080B78`；A 段表区外、B 段全表 **0** 命中。
- 相对 call/branch：A/B 两段无任何 `call / call:d / bra / beq / bne` 直接跳入 `0x080B78`；入口唯一来自向量表。

## 5. 工件回放：vec 0x19 受理记录

### 5.1 R31 `r31_task8_tail`（`log.accepts` 按例）

| 例 | RLT50 替身 | vec 0x19 受理 | 备注 |
|---|---|---|---|
| repro_base | 开 | 1139 | 诊断激励三帧配方 |
| entry8_snap | 开 | 1146 | |
| gate1_snap | 开 | 1151 | |
| gate2_snap | 开 | 1149 | |
| pathb_snap | 开 | 689 | |
| slp2_snap | 开 | 1029 | |
| helper_a6 | 开 | 210 | |
| helper_b0 | 开 | 975 | |
| helper_c8 | 开 | 1015 | |
| **natural_long** | **关** | **0** | 自然基线例，无 0x19 受理 |
| aa_5b | 开 | 298 | |

- `r31_aux_state.json`：仅含 `vec27_accepts` 字段，**0 例** vec 0x19 受理记录（cases=4）。
- `r34_task8_ad430.json`：注册链记录回调槽 `0x3F040` / 目标 `0x0AD430`；无 vec 0x19 受理计数器，无 `0x080B78` 入口现场。
- `r35_slot3f040.json`：派发候选 `0x080B94`、槽 `0x3F040`；无 `0x080B78` 入口命中记录。
- 四份工件 JSON 内 `0x080B78` 字符串 **0** 命中：工件未挂该入口/返回断点，动态入口 PC 与栈上返回地址无直接记录。

## 6. 触发源判定与遗留

- **已闭环**：入口/vec/槽位静态钉死——vec 0x19 ISR stub 入口 `0x080B78`，A 段向量表槽 `0x000FFF98`，回调槽 `0x3F040`；stub 与邻桩同构（读槽判零 → 非空调 @R0 → 空槽共享尾）。
- **未闭环**：
  1. 硅级物理外设身份（哪台定时器/事件源 raise vec 0x19，对应位图 `0x41A56` bit8）未定位；当前模型侧仅 RLT50 替身 raise，默认关。
  2. 工件未挂 `0x080B78`/`0x080B94` 入口与返回断点：进入回调时栈上返回地址、槽值 R0 现场无直接记录；若要证实「第二遍 step 27,340,602 进入 `0x0AD430` 经本 stub 调起」，需放开步数窗口在入口/返回断点补抓（受 15M 步/例上限限制，本轮未跑新 QEMU）。

## 7. 复现与清理

- 复现：`cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r36_dispatch_entry.py`；末行输出 PASS/FAIL/INFO/STATIC 计数与 JSON 路径，退出码 0。
- 临时目录 `/home/poohfch/d300work/r36_dispatch_entry` 已由探针收尾 `shutil.rmtree` 删除；本轮 `/tmp` 临时脚本、探针 `.pyc` 已清；`qemu-fr/tools` 无 `_r36_*` 临时文件。
- 保留：夹具 `data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件；未触碰上述文件；无残留 `qemu-system-fr` 进程；未做 git add/commit/push；未改 KNOWN_ISSUES.md / README / 既有报告。
