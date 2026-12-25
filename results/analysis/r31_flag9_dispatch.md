# R31-C（tag=flag9_dispatch）0x0AD7BE 分派入口 / 0x0E6CC8 表索引来源 / 0x3F407 bit7 上游归属取证

- 日期：2026-12-25
- 探针：`qemu-fr/tools/probe_r31_flag9_dispatch.py`
- 工件：`results/analysis/artifacts/r31_flag9_dispatch/r31_flag9_dispatch.json`
- 探针计数：**5 PASS / 0 FAIL / 12 INFO / 8 STATIC**（3 例：`natural_xfer` 自然基线、`diag_full_long` 全激励长窗口、`diag_no_both` 去 RLT50/TICK2 对照；各例 trace 均 `truncated=False`）
- 固件：`data/A3000111.bin`，基址 `0x80000`，TBR `0xFFC00`，大端；对照 `data/B3000112.bin`（未改动）
- 审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 177 个探针文件未发现恒真断言，0 FAIL；存量 75 条 WARN 不变，本轮探针未新增 WARN

> **边界声明**：本轮只读取证——未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` 的 C/H，未跑重建，未做任何 git 写操作（未 add/commit/push），未改 KNOWN_ISSUES / README / 既有报告。动态仅用 trace PC 命中计数 + gdb 终态只读读 RAM，未挂 gdb 软断点、未写 RAM 伪造事件/IRQ。诊断激励例（RLT50 vec `0x19`、TICK2 vec `0x13`、手工 UART3 帧 `01 00 FE`）的结论来自 QEMU 仿真，**不等同真实 D300 硬件时序、自然启动路径或真机行为**。

## 1. 结论速览

### 1.1 已闭环（确证）

1. **`0x0AD7BE` 所属函数真实入口为 `0x0AD7C0`**：`0x0AD7BE` 的 `ld` 是调用方延迟槽指令，函数 prologue 为 `0x0AD7C0 stm1 / 0x0AD7C2 st / 0x0AD7C4 enter`。函数体门控：先测 `[0x44C90+2]` bit7（`0x0AD7DA btsth u4=1`，`bne` 跳过置位），再测 `[0x458D9]` bit7/6/5（`0x0AD7E2 btsth u4=14`，`bne` 跳过）；通过后 `call:d 0x0ADE10`，重武装 `0x458FF=0xFA`，`0x0AD7FC borh u4=8` 置 `0x3F407` bit7，`int 0xD2` 投递，尾部 `0x0AD816 bandh u4=7` 清自身 bit7。
2. **进入路径（动态实证）**：该函数经状态分派器 `0x0AD752` 的 `call:d 0x0AD7C0`（`0x0AD788`）进入。trace 实测三例顺序一致：`0x0AD752` → `0x0AD788 call:d 0x0AD7C0` → prologue → `0x0AD7FC` 置位。`0x0AD752` 本身在 A/B 固件内均无直接 `call`、无 `ldi` 载入、无 ROM u32 指针——根入口经 RAM 注册槽进入，静态未闭环（见 §1.2-1）。
3. **事件码分派器 `0x0AEBAA` 索引计算已还原**：`ldub R0=[0x3F4CA]` → `sub 0x20` → `lsl 2` → 加表基址 `0x0E6CC8` → `ld R0=[R0]` → `call R0`。**索引变量为 RAM 字节 `0x3F4CA`**，表项索引 = `0x3F4CA − 0x20`；表 `0x0E6CC8..0x0E6D0C` 共 **18 项 u32**（事件码 `0x20..0x31`），`0x0E6CC0/0x0E6CC4=0x00041A65` 为 RAM 数据非指针。
4. **索引变量 `0x3F4CA` 在 A、B 固件内均无直接写/RMW 站点**：A 固件 7 处引用（`0x08A5C0/0x08A89E/0x08AFE4/0x08B03E/0x08B0AC/0x08B1A0/0x0AEBAA`）全部为 `ldi:20` 取址后读；A/B 固件均无指向 `0x3F4CA` 的 u32 指针。写者静态未定位（见 §1.2-2）。
5. **状态分派器 `0x0AD752` 分支映射**：从 RAM `0x458D9` 取状态字节右移掩码 `0x1F` 得分支号，公共前缀先 `call:d 0x0AD7C0`（站点函数族），再比较：`0/1 → 0x0ADE7E`、`2 → 0x0B7F6C`、`3 → 0x0AEBAA`（事件码分派器）。
6. **`0x0AF436`（第四重武装/置位函数）两条间接调用链**：`0x0ADEAC`（R12 载入 `0x0AF436`@`0x0ADEA8`，位于 `0x0ADE7E` 内）；`0x0AEB6A`（R12 载入 `0x0AF436`@`0x0AEB66`，位于 `0x0AE4B8` 内，`0x0AE4B8` 直接调用者 `0x0AE076`）。
7. **`0x3F407` bit7 置位 6 处 / 清位 6 处（R29/R30 普查复现）**：
   - 置位：`0x0AD7FC`(`0x0AD7BE`)、`0x0AEC2E`(`0x0AEBC4`)、`0x0AECD6`(`0x0AEC84`)、`0x0AEDA2`(`0x0AED1E`)、`0x0AF45C`(`0x0AF436`)、`0x0B7FE2`(`0x0B7F6C`)
   - 清位：`0x0AD816`(`0x0AD7BE`)、`0x0AE124`(`0x0AE08A`)、`0x0AEE5E`(`0x0AEE00`)、`0x0AF030`(`0x0AEFF6`)、`0x0AF2EC`(`0x0AF2A2`)、`0x0AF72C`(`0x0AF6C8`)
8. **自然主源为 `0x0AD7FC`（站点函数 `0x0AD7BE`）**：三例各仅命中 1 次，是一次性状态/引导事件；handler `0x0AF6C8` 的重复重入随 vec `0x2B` 定时器节拍累积（见 §2.2）。
9. **与 `0x458FF` 倒计时 / flag10 的关系（一句话）**：`0x458FF` 是本链倒计时字节，handler `0x0AF6C8` 每次事件读-减 1-回写，归零时经 `int 0xD0` 置 **flag10**（掩码 `0x800/1/0x200`，非 flag9）并清自身 bit7；该链与链 B（`0x3F40D` bit2 → flag9 `0x8000`）相互独立，仅共享 vec `0x2B` 调度节拍，handler 体不引用 `0x3F40D`。

### 1.2 未闭环（候选 / 缺口）

1. **站点函数根入口未闭环**：`0x0AD752/0x0AD7BE/0x0B7F6C` 在 A、B 固件内均无直接 `call`、无 `ldi` 载入、无 ROM u32 指针，属分派表/向量/RAM 回调槽间接进入；本轮未解析该槽位的注册点。
2. **事件码字节 `0x3F4CA` 写者未闭环**：A 固件内 7 处引用全为读，无直接 store/RMW；未见固件内常量指针。其值可能由中断处理/描述符搬运间接写入，本轮未定位。
3. **bit7 事件类型（显示 / 采集 / 对焦 / 定时）未能判定**：静态只见 `0x44C90/0x458D9/0x458E2` 等 RAM 状态字门控与固件 `int 0xD2` 投递，证据不足以区分具体外设；候选为 vec `0x2B` 节拍驱动的内务/定时标志，**结论标不确定性**。
4. **四个置位站点在已跑路径上从未触发**：`0x0AEC2E/0x0AECD6/0x0AEDA2/0x0B7FE2` 三例零命中，其触发条件对应的模型事件本轮未被激励到。
5. **静态解码对齐噪声**：个别清位指令在 trace 中落在静态地址 +2（如 handler 尾部实测 `0x0AF72E`，静态 `0x0AF72C`）；动态锚点按静态 PC 记录，相邻 PC 偏差已在 JSON 计数中标注，不影响站点函数归属判断。

### 1.3 对 R30 遗留问题的回答

- R30 §1.2-①（`0x0AD7BE` 进入路径）：**经状态分派器 `0x0AD752` 的 `call:d 0x0AD7C0` 进入**（trace 实证）；`0x0AD752` 之上的根入口仍为 RAM 槽（§1.2-1）。
- R30 §1.2-②（表索引来源）：**索引变量 `0x3F4CA`，分派器 `0x0AEBAA` 计算 `code−0x20`×4 查表**；写者未闭环（§1.2-2）。
- R30 §1.2-④（bit7 外设类型）：仍无法归到具体外设，边界与候选见 §1.2-3。

## 2. 动态取证

### 2.1 用例与终态

| 用例 | 步数 | 截断 | handler `0x0AF6C8` | `0x458FF` | `0x3F407` | 受理 2B/19/13/24 | 备注 |
|---|---|---|---|---|---|---|---|
| `natural_xfer` | 22,008,620 | 否 | 148 | `0x66`=102 | `80` | 1744 / 0 / 0 / 0 | 自然基线，墙钟结束 |
| `diag_full_long` | 39,996,548 | 否 | 535 | `0xBA`=186 | `80` | 4428 / 21 / 3 / 3 | 全激励，停于 handler PC |
| `diag_no_both` | 38,424,024 | 否 | 517 | `0xE9`=233 | `80` | 3194 / 0 / 0 / 0 | 去 RLT50+TICK2，墙钟结束 |

三例 `event_code 0x3F4CA=0x00`；`0x3F407` bit7 终态 `0x80`（置位态）。`diag_no_both` 完全无 vec19/vec13/vec24 受理，handler 仍达 517 次，递减节奏与全激励长例同向。（handler 命中次数为入口计数，与 `0x458FF` 递减次数非 1:1，早退/门控分支未每次递减。）

### 2.2 站点 / 链函数命中计数（trace PC，含首次步号）

| 锚点 | 归属 | natural_xfer | diag_full_long | diag_no_both |
|---|---|---|---|---|
| `0x0AD752` | 状态分派器 | 1 @15,543,419 | 1 @16,955,595 | 1 @16,376,960 |
| `0x0AD7FC` | 置位（`0x0AD7BE`） | 1 @15,551,789 | 1 @16,962,880 | 1 @16,384,512 |
| `0x0AD816` | 清位（`0x0AD7BE`） | 0 | 1 @27,704,331 | 1 @26,968,891 |
| `0x0AF436` | 第四重武装函数 | 0 | 2 | 2 |
| `0x0AF45C` | 置位（`0x0AF436`） | 0 | 2 @27,705,036 | 2 @26,969,596 |
| `0x0ADE7E` | 间接调用 `0x0AF436` 路径 | 0 | 1 @27,704,968 | 1 @26,969,528 |
| `0x0AE4B8` | 间接调用 `0x0AF436` 路径 | 0 | 1 @38,481,478 | 1 @37,669,553 |
| `0x0AF72C` | handler 尾部清位 | 0 | 2 @27,704,213 | 2 @26,968,773 |
| `handler 0x0AF6C8` | 倒计时 handler | 148 @15,565,085 | 535 @16,971,236 | 517 @16,397,308 |
| `0x0AEC2E/0x0AECD6/0x0AEDA2/0x0B7FE2` | 其余 4 置位站点 | 0 | 0 | 0 |

判读：
- **`0x0AD7FC` 三例各 1 次**，且都紧跟 `0x0AD752` 之后，是一次性状态分派事件，不是周期性定时器/UART 帧事件。
- **handler 命中数与 vec `0x2B` 受理量同向**（1744→148；4428→535；3194→517），与 vec19/13/24 无对应；`diag_no_both` 去掉 RLT50/TICK2 后 `0x0AF45C` 仍命中 2 次，说明该站点不依赖 vec19/vec13，属背景 vec2B 节拍相关路径。
- `0x0AF436` 在两个诊断例均经两条路径各入一次（`0x0ADE7E` 与 `0x0AE4B8`）；自然基线未进入。
- 0x0AD7BE 族在诊断例中第二次重入（`0x0AD816` 清位），对应站点函数在另一状态分支清回 bit7。

### 2.3 窗口与截断口径

- 所有用例 `total_steps < TRACE_LIMIT=40,000,000`，`truncated=False`，零命中结论不受截断影响。
- 自然基线窗口约 3.6s / 22.01M 步；全激励长例 40.00M 步；对照例 38.42M 步。
- 诊断激励（RLT50 vec19、TICK2 vec13、手工 UART3 帧 vec24）仅在 `diag_full_long` 出现；`diag_no_both` 已剥离 vec19/13/24，不冒充自然/真机路径。

## 3. 静态闭环：分派入口 / 表索引 / 站点门控

### 3.1 状态分派器 `0x0AD752`（站点函数族公共前缀）

- 读 RAM `0x458D9`，右移 + 掩码 `0x1F` 得分支号；`0x0AD788 call:d 0x0AD7C0` 先调用站点函数族公共前缀，再比较分支号：
  - `0 / 1` → `0x0AD7A0 call 0x0ADE7E`
  - `2` → `0x0AD7A4 ldi 0xB7F6E` / `0x0AD7A8 call R12`（`0x0B7F6C` 族）
  - `3` → `0x0AD7AC ldi` / `0x0AD7B0 call R12`（事件码分派器 `0x0AEBAA`）
- 调用者：直接 0、间接 0、ROM 指针 0（根入口未闭环，§1.2-1）。

### 3.2 站点函数 `0x0AD7BE`（set `0x0AD7FC` / clear `0x0AD816`）

- 载入状态字：`0x44C90`(R8)、`0x458E2`(R9)、`0x44C94`(R10)、`0x3F77A`(R11)。
- 门控：`[0x44C90+2]` bit7 与 `[0x458D9]` bit7/6/5 均通过才置位（`bne` 任一支命中即跳过）。
- 重武装：`0x0AD7F0 ldi8=0xFA` → `0x0AD7F2 ldi 0x458FF` → `0x0AD7F6 stb`（倒计时字节写 250）。
- 置位：`0x0AD7F8 ldi 0x3F407` → `0x0AD7FC borh u4=8`。
- 投递：`int 0xD2`（`R4=0xA=flag10`，`R12=0xD2`，`R5=0x200`）；另一分支 `R5=0x4000`；尾部 `0x0AD816 bandh u4=7` 清 bit7。

### 3.3 事件码分派器 `0x0AEBAA`（表 `0x0E6CC8`）

| 步骤 | 站点 | 语义 |
|---|---|---|
| 取事件码 | `0x0AEBAA ldi 0x3F4CA` / `0x0AEBB0 ldub R0=[R12]` | 读索引变量 `0x3F4CA` |
| 偏移 | `0x0AEBB2 ldi8=0x20` / `0x0AEBB4 sub` | `code − 0x20` |
| 寻址 | `0x0AEBB6 ldi 0xE6CC8` / `0x0AEBBA lsl 2` / `0x0AEBBC ld R0=[R0]` | ×4 查表取函数指针 |
| 调用 | `0x0AEBBE call R0` | 间接分派 |

- 调用者：间接 `0x0AD7B0(ldi@0x0AD7AC)`（状态分派器分支 3）；直接 0、ROM 指针 0。
- 索引变量 `0x3F4CA`：A 固件 7 处引用全为读，无 store/RMW；写者未闭环（§1.2-2）。

### 3.4 指针表全表（`0x0E6CC0` 起，u32 大端，事件码 `0x20..0x31`）

| 地址 | 取值 | code | 归属 |
|---|---|---|---|
| `0x0E6CC0` | `0x00041A65` | — | RAM 数据（非指针） |
| `0x0E6CC4` | `0x00041A65` | — | RAM 数据（非指针） |
| `0x0E6CC8` | `0x000AEBC4` | `0x20` | 重武装/置位函数 |
| `0x0E6CCC` | `0x000AEC84` | `0x21` | 重武装/置位函数 |
| `0x0E6CD0` | `0x000B57F8` | `0x22` | 表项（未拆解） |
| `0x0E6CD4` | `0x000B5F2C` | `0x23` | 表项（被表函数条件调用） |
| `0x0E6CD8` | `0x000B6B4C` | `0x24` | 表项（未拆解） |
| `0x0E6CDC` | `0x000B6D66` | `0x25` | 表项（未拆解） |
| `0x0E6CE0` | `0x000AED1E` | `0x26` | 重武装/置位函数 |
| `0x0E6CE4` | `0x000AF922` | `0x27` | 表项（未拆解） |
| `0x0E6CE8` | `0x000B0314` | `0x28` | 表项（未拆解） |
| `0x0E6CEC` | `0x000B109C` | `0x29` | 表项（未拆解） |
| `0x0E6CF0` | `0x000B130E` | `0x2A` | 表项（未拆解） |
| `0x0E6CF4` | `0x000B148A` | `0x2B` | 表项（未拆解） |
| `0x0E6CF8` | `0x000B169C` | `0x2C` | 表项（未拆解） |
| `0x0E6CFC` | `0x000B146C` | `0x2D` | 表项（未拆解） |
| `0x0E6D00` | `0x000B2EC4` | `0x2E` | 表项（未拆解） |
| `0x0E6D04` | `0x000B3740` | `0x2F` | 表项（未拆解） |
| `0x0E6D08` | `0x000B3850` | `0x30` | 表项（未拆解） |
| `0x0E6D0C` | `0x000B3900` | `0x31` | 表项（未拆解） |

### 3.5 其余站点函数与重武装值

- `0x0AEBC4 / 0x0AEC84 / 0x0AED1E`：表项 `0x20/0x21/0x26` 函数，进入前置无 RAM 位测试（仅分派进入），重武装 `0x458FF=0xFA` 后置 bit7。
- `0x0AF436`：编辑 `[0x44C90+2]`，写 `0x458FF=0xFA`，`0x0AF45C` 置 bit7；间接调用者 `0x0ADEAC(ldi@0x0ADEA8)`、`0x0AEB6A(ldi@0x0AEB66)`。
- `0x0B7F6C`：第六置位站点函数，载入 `0x4173B/0x458F0/0x44C90`，重武装 `0x458FF=0x19=25`（注意：**非 `0xFA`**，其余 5 处为 `0xFA=250`）；无直接调用者/指针。
- handler `0x0AF6C8`：`0x458FF` 读-减-回写，非零早退；归零后经 `int 0xD0` 置 flag10，三掩码条件 `0x800`（`0x458D9` bit1=0、`0x44C91` bit5=0）/ `1`（`0x458D9` bit1=1）/ `0x200`（`0x44C91` bit5=1，助手跳过）；尾部清自身 bit7。函数体不引用 `0x3F40D`，与链 B 独立。

## 4. 复现命令与清理

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
# 运行探针（默认结束 rmtree 自身 WORK 目录；--keep 保留）
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r31_flag9_dispatch.py
# 审计
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
# 语法检查
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r31_flag9_dispatch.py
```

- 临时工作目录：`/home/poohfch/d300work/r31_flag9_dispatch`（探针结束自动删除；`--keep` / `D300_R31_KEEP=1` 保留）；探查脚本 scratch 置于 `/home/poohfch/d300work/r31_scratch`，收尾一并删除。
- 保留未动：`data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等既有夹具与工件；本轮未新增 ctx/gate 文件，未改仓库其它文件。
- QEMU 进程：探针 `finally` 段 `terminate + wait(5s)` 回收；结束前确认无 `qemu-system-fr` 残留。

## 5. 工件索引

- 探针：`qemu-fr/tools/probe_r31_flag9_dispatch.py`
- JSON：`results/analysis/artifacts/r31_flag9_dispatch/r31_flag9_dispatch.json`（含 `static.gate_7_writers` 全量写者/门控、`static.funcs` 全量反汇编行、`static.table_map`、`static.event_code_refs`、3 例 `cases` 计数/首次步号/受理向量/终态 RAM）
