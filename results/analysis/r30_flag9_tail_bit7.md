# R30-C flag9 链尾部 3 次递减身份 / 0x3F407 bit7 上游 / 助手与 handler 语义取证

- 日期：2026-12-25
- 探针：`qemu-fr/tools/probe_r30_flag9_tail_bit7.py`
- 工件：`results/analysis/artifacts/r30_flag9_tail_bit7/r30_flag9_tail_bit7.json`
- 探针计数：**10 PASS / 0 FAIL / 17 INFO / 9 STATIC**（5 例：`natural_xfer` 自然基线、`diag_full_long` 全激励长窗口、`diag_no_rlt50`、`diag_no_tick2`、`diag_no_both`；各例 trace 均 `truncated=False`）
- 固件：`data/A3000111.bin`，基址 `0x80000`，TBR `0xFFC00`，大端；对照 `data/B3000112.bin`（未改动）
- 审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 0 FAIL，新探针未新增 WARN（存量 75 条 WARN 不变）

> **边界声明**：本轮只读取证——未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` 的 C/H，未跑重建，未做任何 git 写操作，未改 KNOWN_ISSUES / README / 既有报告。动态仅用 trace PC 命中计数 + logw 入口只读采样，未对 A 侧内核 RAM 挂字节 watch、未写 RAM 伪造事件/IRQ。诊断激励例（RLT50 vec `0x19`、TICK2 vec `0x13`、手工 UART3 帧 `01 00 FE`）的结论来自 QEMU 仿真，**不等同真实 D300 硬件时序、自然启动路径或真机行为**。本轮未挂 gdb 软件断点：软断点会迫使单步并屏蔽中断，扭曲定时器时序（R30 首跑已实测该副作用）。

## 1. 结论速览

### 1.1 已闭环（确证）

1. **长例尾部多出的 3 次递减（第 6–8 次）不是替身 RLT50 vec19 / TICK2 vec13 经任务/状态间接抬升门控所致**：双替身皆去的 `diag_no_both`（`accepts19=0 / accepts13=0`）在 38.41M 步窗口内仍跑到 `cb_dec_b=8`、计数 `0x417F8` 归零、`0x08231A` 置位 1 次，与全激励长例一致；三次对照（去 RLT50 / 去 TICK2 / 双去）的递减步序与全激励长例保持同一节奏（相邻间隔约 1.36–1.45M 步）。
2. **递减由 vec `0x2B` 定时器 ISR 自然累积，窗口长度是主因**：自然基线 22.30M 步仅受理 1745 次 vec2B、递减 5 次（8→3）；三个对照例 38.0–38.4M 步受理 3184–3223 次 vec2B、递减 8 次（8→0）。递减时刻按约 1.37M 步等周期出现，第 6–8 次落在 23.7–27.0M 步区间，自然基线窗口（截至 22.13M 步）尚未走到。
3. **`0x3F407` bit7 置位 6 处 / 清位 6 处（R29 普查复现）**：
   - 置位：`0x0AD7FC`、`0x0AEC2E`、`0x0AECD6`、`0x0AEDA2`、`0x0AF45C`、`0x0B7FE2`
   - 清位：`0x0AD816`、`0x0AE124`、`0x0AEE5E`、`0x0AF030`、`0x0AF2EC`、`0x0AF72C`
4. **`0x458FF` 是 bit7 事件链的倒计时字节**：重武装值 `0xFA=250`，由 `0x0AD7BE`（`0x0AD7F6`）、表函数 `0x0AEBC4`（`0x0AEC28`）、`0x0AEC84`（`0x0AECCE`）、`0x0AED1E`（`0x0AED9C`）以及第四重武装者 `0x0AF436`（`0x0AF456`）写入；handler `0x0AF6C8` 每次事件读-减 1-回写，归零时经 `int 0x40` 置 flag10。
5. **handler `0x0AF6C8` 的三种 flag10 掩码条件已静态映射**（`R4=0xA=flag10`，`R12=0xD0`，`R7=2`，`R5=掩码`）：
   - **`0x800`**：`0x458FF` 减到 0、`0x44C91` bit5=0、`0x458D9` bit1=0；
   - **`1`**：同上但 `0x458D9` bit1=1；
   - **`0x200`**：`0x44C91` bit5=1（两个助手 `0x0B03E4`/`0x0B05E2` 被跳过）；
   - 三条路径汇合后尾部 `0x0AF72C bandh u4=7` 清自身 bit7。
6. **ROM 指针表 `0x0E6CC0–0x0E6CEC`（12 项 u32 大端）已读出**：`0x0E6CC8=0x0AEBC4`、`0x0E6CCC=0x0AEC84`、`0x0E6CE0=0x0AED1E` 为三个重武装/置位函数；表基址在 `0x0AEB66` 载入 R13（属函数 `0x0AE4B8`）；另一间接调用点 `0x0ADEAC` 载入 `0x0AF436`。

### 1.2 未闭环（候选 / 缺口）

1. **`0x0AD7BE` 的进入路径未定位**：无直接 `call`、无 ROM 数据指针，属分派表/向量间接进入；分派表与索引来源本轮未找到。
2. **表函数经 `0x0E6CC8` 表被谁、按什么索引调用**：分派循环与索引字段未闭环。
3. **助手查表基址来源**：`0x0B03E4`/`0x0B05E2` 的 R9 表基址由调用方上下文传入，handler 体内未 `ldi` 该基址；指向哪张数据表本轮未解析。
4. **bit7 事件类型（显示 / 采集 / 对焦 / 定时）未能判定**：静态只见 `0x458xx/0x44Cxx` 状态块、flag10 掩码 `0x800/1/0x200/0x4400/0x3300` 与清位助手触达向量槽 `0x3F050`；证据不足以区分具体外设，**结论标不确定性**。
5. **未跑"纯 base 环境长窗口"对照**：`diag_no_both` 环境仍保留 UART3 使能（无帧受理，`accepts24=0`）；相对 `natural_xfer` 多出的 UART3 驱动是否间接贡献递减，本轮未单独隔离。

### 1.3 对 R29 遗留问题的回答

- R29 §1.2-①（第 6–8 次递减身份）：**排除替身间接抬升**，归为 vec2B 定时器自然累积（窗口长度效应）；残留 UART3 驱动间接贡献见 §1.2-5。
- R29 §1.2-②（bit7 上游）：重武装函数、指针表、handler 三掩码条件本轮已拆解；事件类型与分派入口仍缺口。

## 2. 动态取证

### 2.1 用例与终态

| 用例 | 步数 | 截断 | cb_dec_b | 计数 `0x417F8` | `0x3F40D` | `0x3F407` | flag9 | 受理 19/13/2B |
|---|---|---|---|---|---|---|---|---|
| `natural_xfer` | 22,295,910 | 否 | 5 | 3 | 04 | 80 | `0x00040704` | 0 / 0 / 1745 |
| `diag_full_long` | 39,996,548 | 否 | 8 | 0 | 00 | 80 | `0x00048704` | 28 / 6 / 7536 |
| `diag_no_rlt50` | 38,001,454 | 否 | 8 | 0 | 00 | 80 | `0x00048704` | 0 / 2 / 3184 |
| `diag_no_tick2` | 38,404,000 | 否 | 8 | 0 | 00 | 80 | `0x00048704` | 312 / 0 / 3206 |
| `diag_no_both` | 38,408,323 | 否 | 8 | 0 | 00 | 80 | `0x00048704` | 0 / 0 / 3223 |

`diag_full_long` 停于 `0x08231A`（`set_flg(9,0x8000)`）；其余按墙钟窗口结束。logw 在 `0x0822CE` 入口采样 `0x3F40D`：各例首次递减现场 `0x04`（bit2=1，门控通过），后续值未变被采样去重；终态 `0x3F40D=00`（归零 ack 后清位）。

### 2.2 各次递减步号（trace PC 命中，按序）

| # | natural_xfer | diag_full_long | diag_no_rlt50 | diag_no_tick2 | diag_no_both |
|---|---|---|---|---|---|
| 1 | 16,617,767 | 17,536,862 | 16,963,292 | 17,361,485 | 17,280,963 |
| 2 | 17,997,918 | 18,880,996 | 18,321,326 | 18,820,800 | 18,701,758 |
| 3 | 19,380,035 | 20,262,048 | 19,647,682 | 20,203,707 | 20,117,281 |
| 4 | 20,764,535 | 21,643,165 | 20,980,580 | 21,541,161 | 21,519,605 |
| 5 | 22,127,831 | 23,032,036 | 22,303,710 | 22,865,219 | 22,927,918 |
| 6 | — | 24,405,021 | 23,688,563 | 24,173,808 | 24,245,424 |
| 7 | — | 25,775,037 | 25,081,168 | 25,522,063 | 25,561,851 |
| 8 | — | 27,149,664 | 26,469,651 | 26,885,822 | 26,960,248 |

判读：`diag_no_both` 完全无 vec19/vec13 受理，第 6–8 次仍在 24.25M / 25.56M / 26.96M 步出现，节奏与全激励长例（24.41M / 25.78M / 27.15M）一致。递减次数与 vec2B 受理量同向（1745→5 次；约 3200→8 次），无证据表明替身 handler 直接或间接改写链 B 门控 `0x3F40D`（R29 已静态证实两个替身函数体不引用 `0x3F402..0x3F40D`）。

### 2.3 窗口与截断口径

- 所有用例 `total_steps < TRACE_LIMIT=40,000,000`，`truncated=False`，零命中结论不受截断影响。
- 对照例 `--ctl-extra-secs=4.0`（窗口约 6.6s）覆盖 38.0–38.4M 步，已覆盖全激励长例尾部 23–27M 步区间；自然基线窗口约 3.6s / 22.3M 步。

## 3. 静态闭环：0x3F407 bit7 上游

### 3.1 函数 `0x0AD7BE`（成对 set `0x0AD7FC` / clear `0x0AD816`）

- 载入状态字：`0x44C90`(R8)、`0x458E2`(R9)、`0x44C94`(R10)、`0x3F77A`(R11)；测试 `0x44C90+2` 高位、`0x458D9` 高位；`call:d 0x0ADE10`。
- 重武装：`0x0AD7F0 ldi8=0xFA` → `0x0AD7F2 ldi 0x458FF` → `0x0AD7F6 stb`（倒计时字节写 250）。
- 置位：`0x0AD7F8 ldi 0x3F407` → `0x0AD7FC borh u4=8`（bit7 置位）。
- 事件投递（`int 0x40`，`R4=0xA=flag10`）：
  - `0x0AD80E`：`R5=0x200`，`R12=0xD2`；
  - 另一分支 `0x0AD82A`：`R5=0x4000`，`R12=0xD2`；
  - `0x0AD83A`：`R12=0xD1`，`R5=0xFFFF0330`，`R4=0xA`。
- 清位：`0x0AD812 ldi 0x3F407` → `0x0AD816 bandh u4=7`（bit7 清位）。
- 后半为 `0x458D9/0x458E2/0x44C90/0x44C94/0x3F77A/0x458F1` 状态机，并读写 `0xF5266/7`、`0xF53BB`、`0x4549E/A0/A1/A3`、`0x3F2BE/0x3F2C2`、`0x44CF6/0x44CF0/0x44D12/0x44D14/0x44CDE/0x44CD2`、`0x45904`、`0x458F9/FA`、`0x4549E` 等槽位。
- **调用者**：直接 0、间接 0、ROM 指针 0（进入路径未闭环，见 §1.2-1）。

### 3.2 指针表三个函数 `0x0AEBC4 / 0x0AEC84 / 0x0AED1E`

三者共用同一模板（以 `0x0AEBC4` 为准）：

1. 起始 `int 0x40`：`R12=0xD1`，`R4=0xA`，`R5=0xFFFF0330`；编辑 `0x458F4/0x458F1/0x458F2`、`0x44C90`、`0x45928`、`0x44CDE`、`0x44CE0`、`0x458F9/FA`。
2. 重武装：`0x458FF=0xFA`（`0x0AEC26/28`）；置位 `0x3F407` bit7（`0x0AEC2E borh u4=8`）。
3. `0x458F1` 清 0；`call 0x0AE08A`（清位助手）。
4. 主投递 `int 0x40`：`R12=0xD2`，`R4=0xA`，`R5=0x800`；条件分支再投 `R5=0x4400`；条件 `call 0xB5F2C`。
5. 表项归属：`0x0E6CC8→0x0AEBC4`、`0x0E6CCC→0x0AEC84`、`0x0E6CE0→0x0AED1E`；三者均无直接 `call`，仅经该 ROM 表被间接调用。

### 3.3 清位助手 `0x0AE08A` 与第四重武装者 `0x0AF436`

- `0x0AE08A`：载入 `0x3F050`（向量/槽 RAM，同类 `0x3F028/0x3F040`），`call 0xAF476`、`call:d 0xAF5E2`，编辑 `0x44C90/0x44CDE`；被 `0x0AEBBE`、`0x0AEC3C`、`0x0AECE4`、`0x0AEDB6` 四处间接调用。
- `0x0AF436`：编辑 `0x44C90+2`，写 `0x458FF=0xFA`，`0x0AF45C` 置 `0x3F407` bit7；间接调用者 `0x0ADEAC(ldi@0x0ADEA8)`、`0x0AEB6A(ldi@0x0AEB66)`。
- 第六置位站点所属函数 `0x0B7F6C`：载入 `0x4173B/0x458F0/0x44C90`，`call 0xAEE80`；同样无直接调用者/指针。

### 3.4 ROM 指针表全表（`0x0E6CC0` 起，u32 大端）

| 地址 | 取值 | 归属 |
|---|---|---|
| `0x0E6CC0` | `0x00041A65` | 非函数指针（RAM 数据） |
| `0x0E6CC4` | `0x00041A65` | 非函数指针（RAM 数据） |
| `0x0E6CC8` | `0x000AEBC4` | 重武装/置位函数 |
| `0x0E6CCC` | `0x000AEC84` | 重武装/置位函数 |
| `0x0E6CD0` | `0x000B57F8` | 表项（未拆解） |
| `0x0E6CD4` | `0x000B5F2C` | 表项（被表函数条件调用） |
| `0x0E6CD8` | `0x000B6B4C` | 表项（未拆解） |
| `0x0E6CDC` | `0x000B6D66` | 表项（未拆解） |
| `0x0E6CE0` | `0x000AED1E` | 重武装/置位函数 |
| `0x0E6CE4` | `0x000AF922` | 表项（未拆解） |
| `0x0E6CE8` | `0x000B0314` | 表项（未拆解） |
| `0x0E6CEC` | `0x000B109C` | 表项（未拆解） |

## 4. 助手与 handler 语义

### 4.1 助手 `0x0B03E4`（调用者 `0x0AF674 / 0x0AF6E8 / 0x0AF7C0`）

- 入参：R9=表基址、R8=通道索引字节、R4=上下文；`ldub [R8]` 取通道号，`lduh [R9 + 偏移]` 取有符号半字对，`extsh` 符号扩展后做线性插值/累加，`sth` 回写 `[R9]`。
- 系数：通道偏移字节常量 `0x1C/0x38/0x2A/0x62/0x46/0x54/0x70/0x7E/0x9A/0x8C/0xA8/0xB6/0xC4/0xD2/0xEE`；乘法系数 `0xB`、`0x15`，`asr 5` 归一化；表项按半字（`lsl 1`）索引。
- 表基址由调用方上下文传入，函数体内无 `ldi` 数据表地址（缺口 §1.2-3）。

### 4.2 助手 `0x0B05E2`（调用者 `0x0AF6EA`）

- 入参：R9=表基址、R4=通道号；有符号半字插值并 `sth` 回写。
- 边界分支：`R4≥6` → `jmp 0xB03D6`；`R4≥0x134` / `R4≥0x140` → `jmp 0xB063A`；偏移常量 `0xFC/0x10A/0x126/0x118`，系数 `0xB/0x15`，`asr 5`。

### 4.3 handler `0x0AF6C8`

| 阶段 | 站点 | 语义 |
|---|---|---|
| 递减 | `0x0AF6CA..0x0AF6D8` | R4=`0x458FF`；`ldub`→减 1→`stb` 回写 |
| 非零早退 | `0x0AF6DC cmp 0` / `0x0AF6DE bne→0x0AF72E` | 减后非零直接返回，不投 flag10 |
| 助手 | `0x0AF6E8 call 0x0B03E4`；`0x0AF6EA call:d 0x0B05E2` | 条件：`0x44C91` bit5=0 |
| 状态清位 | `0x0AF6F0 bandh u4=7`（`0x44C92` bit7）；`0x0AF6F6 bandl u4=14`（`0x458F0`） | 助手返回后清状态位 |
| 投递 A | `0x0AF700..0x0AF70A` | `R4=0xA`，`R5=0x800`，`R12=0xD0`；条件：`0x458D9` bit1=0 |
| 投递 B | `0x0AF70E..0x0AF714` | `R4=0xA`，`R5=1`，`R12=0xD0`；条件：`0x458D9` bit1=1（`0x0AF6FE bne:d`） |
| 投递 C | `0x0AF718..0x0AF726` | `R4=1`，`R5=0x200`，`R12=0xD0`；条件：`0x44C91` bit5=1（助手跳过） |
| ack | `0x0AF728..0x0AF72C` | `bandh u4=7` 清 `0x3F407` bit7 |

- 函数体不引用 `0x3F40D`，不碰链 B 计数 `0x417F8/0x417F4`（与 R29 一致，bit7 链与链 B 为两条独立链，仅共享 vec2B 调度节拍）。
- `0x458FF` 初值/来源：倒计时字节，重武装 `0xFA=250`（见 §1.1-4）；handler 内无其他初值写入。

## 5. 复现命令与清理

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
# 运行探针（默认结束 rmtree 自身 WORK 目录；--keep 保留）
D300_QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
  PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r30_flag9_tail_bit7.py
# 审计
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
# 语法检查
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r30_flag9_tail_bit7.py
```

- 临时工作目录：`/home/poohfch/d300work/r30_flag9_tail_bit7`（探针结束自动删除；`--keep` / `D300_R30_KEEP=1` 保留）。
- 保留未动：`data/B3000112.bin`、`ctx_*.raw`、`gate_*.log`、`r29_*` 等既有工件；本轮未新增 ctx/gate 文件。
- QEMU 进程：探针 `finally` 段 `terminate + wait(5s)` 回收；结束前需确认无 `qemu-system-fr` 残留。

## 6. 工件索引

- 探针：`qemu-fr/tools/probe_r30_flag9_tail_bit7.py`
- JSON：`results/analysis/artifacts/r30_flag9_tail_bit7/r30_flag9_tail_bit7.json`（含 `static.writers`、`static.funcs` 全量反汇编行、`static.rom_table`、`static.helpers`、5 例 `cases` 计数/受理/递减步号/logw 行）
