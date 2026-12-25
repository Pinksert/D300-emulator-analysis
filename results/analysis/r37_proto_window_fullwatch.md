# R37-C — proto 覆盖窗 0x41848..0x4184F 全 8 字节动态写核查与异常记录溯源

- 轮次：Round 37-C（窄单问，承接 R36-C 遗留；含 1 例受控实跑补完）
- 日期：2026-12-25
- 探针：`qemu-fr/tools/probe_r37_proto_window_fullwatch.py`
- 工件：`results/analysis/artifacts/r37_proto_window_fullwatch/r37_proto_window_fullwatch.json`
- QEMU 动态运行：**1 例**（复用 R31 repro_base 配方，watch 锚点 `0x41848`、len=8）；
  trace_limit=15,000,000，`truncated=False`，`stopped_by=duration`，UART3 三帧全部发出。

## 1. 结论（先行）

1. **回放工件（R31 `repro_base`）未覆盖 41848/49/4E/4F，保留记录 0 条**；R31 watch
   锚点 `0x4184A`、len=4，只覆盖 `0x4184A..0x4184D`。
2. **实跑全窗 watch（1 例）下，41848/49/4E/4F 均有写记录，共 17 笔**；逐字节结论：

| 字节 | 记录 n | 真实变值写（old≠new） | 写站点 PC（watch_pc） | 终值 |
|---|---|---|---|---|
| `0x41848` | 4 | **无**（全部同值 `00→00`） | `0x00080518`（boot 32 位同值）、`0x0ACFF4`（sth 高字节恒 00） | `00` |
| `0x41849` | 4 | `00→02` @ `0x0ACFF4` | `0x00080518`、`0x0ACFF4`（sth 低字节） | `02` |
| `0x4184E` | 5 | `00→02` @ `0x0ACE44` | `0x00080518`、`0x0ACE44`（stb） | `02` |
| `0x4184F` | 4 | `00→06` @ `0x0ACF2A` | `0x00080518`、`0x0ACF2A`（stb，基址运行期计算） | `06` |

- `0x41848` 本身不被独立字节写改写；它是 `0x0ACFF4` 那条 `sth 0x41848 ←2` 的高
  字节，u16=0x0002，高字节恒为 `00`。
- `0x4184F` 的写站点 `0x0ACF2A` 在 R36-C 静态普查中属「基址运行期计算、静态不可
  回收」类别（静态未回收出站点），本轮由动态 watch 首次命中。
3. **R36-C 的 4 条「step 超限、insn_pc=None」记录不是混入别用例序列，也不是探针拼接
   bug**；是同一次 `repro_base` 运行尾部的真实写记录，`insn_pc=None` 系 trace.tr 受
   `trace_limit` 门控停止输出、映射表缺条目所致（详见 §6）。

## 2. 背景与锚点

- R31 `repro_base` 配方：`probe_r31_task8_tail.py`，`trace_limit=40_000_000`、
  `duration=5.0s`；工件 `r31_task8_tail.json` 中
  `cases.repro_base.trace.total_steps=39,995,520`、`truncated=False`。
- R31 watch 配置：`addrs=[0x41A56, 0x4184A, 0x41A5B, 0x41A5E, 0x41A60, 0x3F8C6]`，
  `len=4`；proto 侧仅锚点 `0x4184A`、长度 4。
- R36-C 静态结论（本轮复算一致）：A 段基址可回收写站点 5 个，B 段 0 个；静态无 proto
  计数重装为 1 的站点。

## 3. 方法

- **静态**：`data/A3000111.bin`（A 段基址 `0x80000`）、`data/B3000112.bin`（B 段基址
  `0x40000`）只读反汇编，解码器复用 `emu/fr_emu.py` 的 `InsnTable`（口径同 R31/R32/
  R34/R36）；存储指令集合与基址回溯口径同 R36-C；按写宽（`stb` 1 字节 / `sth` 16 位 /
  `st` 32 位）拆到具体字节。
- **回放**：`r31_task8_tail.json` 的 `cases.repro_base.watch_writes`，逐字节统计。
- **实跑（1 例）**：复用 R31 `full` 诊断激励（ADC/TICK/调度/UART1/D592/AF + UART3/
  XFER524/XFER534/RLT50/TICK2、TIMER2 vec=0x13、2400ms），三帧 UART3
  `[01 00 FE] [02 00 00] [03 00 00]`，poke `0x0ACC84:0x41A56:!800`；watch
  锚点 `0x41848`、`len=8`；`trace-insn=15,000,000`；兜底 duration=3.0s；stop_pcs
  取 R31 主流程锚点。QEMU 二进制 `/home/poohfch/qemu/build-fr/qemu-system-fr`，
  不重建、不改 C/H。
- 边界：`repro_base` 为 RLT50 替身、TICK2 vec、手工 UART3 三帧、poke 直改 RAM、
  D300_WATCH 影子区的诊断激励，不等同自然启动、真机时序或真机行为；未刷写机身固件。

## 4. 静态站点按字节归类（A 段 5 个可回收 / B 段 0 个）

| 字节 | 静态可回收站点 | 指令 | 目标 | 源操作数 |
|---|---|---|---|---|
| `0x41848` | `0x0ACFF4` | `sth` | `0x41848` u16 | r0 = 2（`ldi:8@0x0ACFF2`） |
| `0x41849` | `0x0ACFF4`（u16 低字节） | `sth` | `0x41848` | r0 = 2 |
| `0x4184A` | `0x0ACE5E` | `sth` | `0x4184A` u16 | r0 = 0（proto 清零站点） |
| `0x4184B` | `0x0ACE5E`（u16 低字节） | `sth` | `0x4184A` | r0 = 0 |
| `0x4184C` | `0x0ACE56`、`0x0AD004` | `sth` | `0x4184C` u16 | 0x0ACE56 r0=1；0x0AD004 源为前序计算 |
| `0x4184D` | `0x0ACE56`、`0x0AD004`（u16 低字节） | `sth` | `0x4184C` | 同上 |
| `0x4184E` | `0x0ACE44` | `stb` | `0x4184E` | r0，立即数静态未知 |
| `0x4184F` | **静态可回收：无**；动态命中 `0x0ACF2A`（`stb r10,r0`，r10 基址运行期计算，静态不可回收） | — | — | — |

- B 段：可回收命中窗口站点 0 个；窗口地址装载 n=0；字面量 n=0。
- 静态不可回收类别（计算/传递寄存器基址，纯静态无法排除）：A 段 17,769 个、
  B 段 260,492 个（样本前 50 条入工件，计数在 `unresolved_total`）。

## 5. R31 `repro_base` 回放：逐字节现有记录

| 字节 | 回放记录 n | 命中站点 watch_pc |
|---|---|---|
| `0x41848` | 0 | —（未挂 watch） |
| `0x41849` | 0 | —（未挂 watch） |
| `0x4184A` | 14 | `0x00080518`、`0x000ACE5E`、`0x000AD360` |
| `0x4184B` | 14 | `0x00080518`、`0x000ACE5E`、`0x000AD360` |
| `0x4184C` | 10 | `0x000ACE56`、`0x000AD004`、`0x000AD36C` |
| `0x4184D` | 10 | `0x000ACE56`、`0x000AD004`、`0x000AD36C` |
| `0x4184E` | 0 | —（未挂 watch） |
| `0x4184F` | 0 | —（未挂 watch） |

## 6. 受控实跑：4 字节写证据（1 例，全窗 watch）

实跑参数：`trace_limit=15,000,000`，`total_trace_steps=14,998,768`，`truncated=False`，
`stopped_by=duration`，UART1 发出 7 次、UART3 三帧全部发出。watch 窗口 `0x41848..0x4184F`，
共记录 69 笔（8 字节合计）；其中落在此前未覆盖 4 字节的 17 笔如下。

### 6.1 逐条记录（按字节）

**0x41848**（4 笔，全同值）

| step | old→new | watch_pc | insn_pc | 说明 |
|---|---|---|---|---|
| 22,612 | `00→00` | `0x00080518` | `0x080516` | boot 早期 32 位写，同值 |
| 56,266,410 | `00→00` | `0x0ACFF4` | None | sth `0x41848←2` 高字节，同值 |
| 153,295,649 | `00→00` | `0x0ACFF4` | None | 同上 |
| 287,340,998 | `00→00` | `0x0ACFF4` | None | 同上 |

**0x41849**（4 笔，1 笔变值）

| step | old→new | watch_pc | insn_pc | 说明 |
|---|---|---|---|---|
| 22,612 | `00→00` | `0x00080518` | `0x080516` | boot 32 位同值 |
| 56,266,410 | `00→02` | `0x0ACFF4` | None | sth 低字节，置 `02` |
| 153,295,649 | `02→02` | `0x0ACFF4` | None | 同值保持 |
| 287,340,998 | `02→02` | `0x0ACFF4` | None | 同值保持 |

**0x4184E**（5 笔，1 笔变值）

| step | old→new | watch_pc | insn_pc | 说明 |
|---|---|---|---|---|
| 22,617 | `00→00` | `0x00080518` | `0x080516` | boot 32 位同值 |
| 18,477,048 | `00→00` | `0x0ACE44` | None | stb 同值初始化 |
| 153,290,172 | `00→02` | `0x0ACE44` | None | stb 置 `02` |
| 287,339,790 | `02→02` | `0x0ACE44` | None | 同值保持 |
| 416,024,396 | `02→02` | `0x0ACE44` | None | 同值保持 |

**0x4184F**（4 笔，1 笔变值）

| step | old→new | watch_pc | insn_pc | 说明 |
|---|---|---|---|---|
| 22,617 | `00→00` | `0x00080518` | `0x080516` | boot 32 位同值 |
| 56,266,343 | `00→00` | `0x0ACF2A` | None | stb 同值初始化 |
| 153,295,156 | `00→06` | `0x0ACF2A` | None | stb 置 `06` |
| 287,340,705 | `06→06` | `0x0ACF2A` | None | 同值保持 |

### 6.2 观察口径

- `insn_pc` 为 None：实跑 `trace_limit=15,000,000`，trace.tr 在 `insn_count` 超限后
  停止输出；超界步骤在 `step_pc` 映射表中无条目。watch_pc 来自 watch MMIO 回调瞬间的
  CPU PC（TB 起点），不依赖 trace.tr，可直接用于定位写函数。boot 早期 step 22,612/
  22,617 在限内，insn_pc 已解析为 `0x080516`。
- 变值写仅发生在各 helper 序列首次落盘时；后续遍次均为同值保持，与 R31 proto 侧
  `0x4184B` 逐 RX 字节 +1 的增量路径不同。
- 实跑步数最大到 416M 量级（watch 记录口径），覆盖多遍空闲/诊断循环；本报告只摘录
  4 个目标字节的记录，全量 69 笔在工件 `live_run.writes`。

## 7. 异常记录溯源（R36-C 4 条记录）

### 7.1 实测事实（来自 R31 工件与源码）

- `repro_base` 共 157 条 watch 记录；`insn_pc=None` 的记录 **14 条**，
  `step>trace_limit=40,000,000` 的记录 **14 条**，两个集合完全重合；不存在
  「step ≤ 40M 却 `insn_pc=None`」的记录。
- 14 条尾部记录集中在 `step 172,522,456 .. 172,523,169`，地址集中在
  `0x41A56/57/5B/5C/5E/63` 与 `0x4184A..0x4184D`，watch_pc 为
  `0x000ACC22/ACB20/ACB22/ACC4C/ACC4E/ACC50/ACC56/ACC5C/ACC64/ACDE0/ACE56/ACE5E`，
  与三帧边界内的 helper/闸门序列是同一批站点。
- R36-C 单列的 4 条命名记录在 R31 工件中逐条对上（无缺失）：

| step | 地址 | old→new | watch_pc |
|---|---|---|---|
| 172,523,166 | `0x4184C` | `00→00`（同值） | `0x0ACE56` |
| 172,523,166 | `0x4184D` | `0a→01`（变值） | `0x0ACE56` |
| 172,523,169 | `0x4184A` | `00→00`（同值） | `0x0ACE5E` |
| 172,523,169 | `0x4184B` | `03→00`（变值） | `0x0ACE5E` |

### 7.2 根因链（源码锚点）

1. `fr_trace`（`qemu-fr/target/fr/helper.c:742`）：`if (env->trace_limit == 0 ||
   env->insn_count > env->trace_limit) return;` —— 超限后不再向 trace.tr 写 `step pc`；
   R31 探针 `parse_trace` 只从 trace.tr 建 `step_pc` 映射，超界步骤查不到 PC。
2. watch 写路径（`qemu-fr/hw/fr/d300_watch.c:113`）：每条写记录 `step=insn_count`，
   不受 `trace_limit` 门控；QEMU 运行到 duration 定时器停止，`insn_count` 可继续增长。
3. watch 日志在 `d300_watch.c:190` 以 `fopen(log_path, "w")` 打开，每次启动截断；
   R31 各用例使用互不相同的 watch 日志，不存在跨用例文件拼接。
4. **推断（未单独实证）**：尾部这批记录对应三帧诊断结束后、空闲窗内同一 helper/闸门
   序列的再次触发；具体是空闲轮询还是超时重跑，本轮未挂 reglog，不能定性。

### 7.3 处置与修正

- R36-C 工件 `dynamic.anomalies` 中「疑似混入其他用例序列」的定性更正为：**同运行尾部
  记录，映射缺失**；比较分母由 `total_steps`（trace.tr 行数）改为 `trace_limit`（步数
  门控）。R36-C 工件与探针按约束未改动；本报告与 R37 工件给出更正口径。
- 三帧边界内（pass 1/2/3，step ≤ 39.6M）的 proto 结论不受这批尾部记录影响。

## 8. 遗留

1. `0x0ACF2A`（写 `0x4184F=06`）基址为运行期计算，静态不可回收；其 r10 指针来源、
   `06` 字段语义未闭环，需 reglog/断点跟踪。
2. 实跑 `insn_pc` 仅 boot 早期两笔可解析；超界步骤的写函数定位依赖 watch_pc，未与
   trace.tr 交叉核对。
3. 实跑为诊断激励（RLT50/TICK2/手工帧/poke/影子区），不等同自然启动与真机时序；
   `0x41848/49/4E/4F` 在自然启动路径下的取值未观测。
4. 静态不可回收类别（A 17,769 / B 260,492 存储站点）纯静态无法排除对窗口的写入。

## 9. 计数与产物

- 断言：**PASS=6，FAIL=0**；INFO=105；STATIC=3。
- `PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile` 通过；探针真实运行退出 0；
  `audit_assertions.py qemu-fr/tools` 0 FAIL，本探针无新增 WARN。
- 工件 50.8 KB（≤1MB）；`static.A/B.unresolved` 仅保留前 50 条样本，总数在
  `unresolved_total`。

### 交付路径（WSL 绝对路径）

- `/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r37_proto_window_fullwatch.py`
- `/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r37_proto_window_fullwatch.md`
- `/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r37_proto_window_fullwatch/r37_proto_window_fullwatch.json`

## 10. 清理情况

- 探针临时工作目录 `/home/poohfch/d300work/r37_proto_window_fullwatch` 已由探针
  `shutil.rmtree` 自删；编译产生的 `.pyc` 已从 `qemu-fr/tools/__pycache__/` 移除。
- 未触碰 `/home/poohfch/d300work` 下的 `B3000112.bin`、`ctx_*.raw`、`gate_*.log`
  及其他既有工件/其他轮次探针；未改动任何 C/H，未重建 QEMU，未做 git add/commit/push。
