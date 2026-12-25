# R36-C — proto 计数 0x4184A/B 静态写站点只读取证

- 轮次：Round 36-C（单问）
- 日期：2026-12-25
- 探针：`qemu-fr/tools/probe_r36_proto4184a.py`
- 工件：`results/analysis/artifacts/r36_proto4184a/r36_proto4184a.json`
- QEMU 动态运行：**0 例**（未重跑 QEMU；动态证据全部回放 R31 保留工件）

## 1. 结论（先行）

1. **静态不存在把 proto 计数重装为 1 的站点**：A/B 两段固件中，寻址 proto u16
   `0x4184A`（高字节）/`0x4184B`（低字节）、或写宽覆盖它们的 16/32 位写，
   没有任何站点把低字节写 `0x01`、或把整字写 `0x0001` / `0x0100`。
2. **R31 `repro_base` 三帧（39,995,520 步，未截断）期间该类站点未被命中**：
   `0x4184B` 出现 `01` 只来自增量站点 `0x0AD360`（逐 RX 字节 +1）；
   `0x4184A` 高字节全程 `00`，无任何非零重装；proto u16 无 `0x0001/0x0100` 整字重装。
3. proto 计数在诊断激励下的生命周期只有两类固件写：
   - 清零：`0x0ACE5E`（helper `0x0ACE4A`，sth `0x4184A` ← 0）；
   - 增量：`0x0AD360`（sth `[r8]` ← r0，r0 = 旧 u16 +1；动态基址 `0x4184A`）。
   另在 boot 早期（pass=0，step 22,612）有一次 `0x080518` 32 位写，同值 `00→00`，
   未改变计数。

## 2. 取证方法与边界

- 静态：`data/A3000111.bin`（A 段基址 `0x80000`）、`data/B3000112.bin`（B 段基址
  `0x40000`）只读反汇编，解码器复用 `emu/fr_emu.py` 的 `InsnTable`（口径同 R31/R32/R34）。
  存储指令集合：`stb / sth / st`（写）、`bandl/bandh/borl/borh/beorl/beorh`（RMW）、
  `btstl/btsth`（测试置位）。基址回收：向前回溯 12 条内的 `ldi:32/ldi:20/ldi:8` 立即数
  装载；`mov` 及寄存器传递、`lduh/ldub/ld` 载入的内存数据一律记为静态不可回收
  （后者是数据不是指针，不做两级指针回收，避免把数据值误判为地址）。
- 动态：回放 `results/analysis/artifacts/r31_task8_tail/r31_task8_tail.json`
  的 `cases.repro_base.watch_writes`；三帧边界取 `trace.steps.entry8 / gate2`。
- 边界：`repro_base` 为 RLT50 替身、TICK2 vec、手工 UART3 三帧、poke 直改 RAM、
  D300_WATCH 影子区的诊断激励，不等同自然启动、真机时序或真机行为；未刷写机身固件。

## 3. 静态写站点清单（0x41848..0x4184F 覆盖窗）

### 3.1 A 段 —— 基址可静态回收站点（5 个）

| 站点 PC | 指令 | 目标地址 | 基址来源 | 源操作数 / 立即数 | 与 proto 的关系 |
|---|---|---|---|---|---|
| `0x0ACE44` | `stb` | `0x4184E` | `ldi:20@0x0ACE40` | r0（立即数静态未知） | 窗内兄弟字节，非 proto |
| `0x0ACE56` | `sth` | `0x4184C` | `ldi:20@0x0ACE50` | r0 = 1（`ldi:8@0x0ACE54`） | 兄弟 u16（4184C/D），非 proto |
| `0x0ACE5E` | `sth` | `0x4184A` | `ldi:20@0x0ACE58` | r0 = 0（`ldi:8@0x0ACE5C`） | **proto u16 清零站点** |
| `0x0ACFF4` | `sth` | `0x41848` | `ldi:20@0x0ACFEE` | r0 = 2（`ldi:8@0x0ACFF2`） | 窗内兄弟 u16（41848/9），非 proto |
| `0x0AD004` | `sth` | `0x4184C` | `ldi:20@0x0ACFFC` | r0（前序 `add`，静态值未知） | 兄弟 u16（4184C/D），非 proto |

- 直接寻址 `0x4184A/0x4184B` 的静态站点：**仅 `0x0ACE5E`**。
- 写宽覆盖 proto 的 16/32 位站点：**仅 `0x0ACE5E`**（`sth @0x4184A` 覆盖 H/L）。
- 字面量池扫描：A/B 两段均无 `0x41848..0x4184F` 的 16/32 位地址字（n=0）。

### 3.2 B 段 —— 基址可静态回收站点（0 个）

B 段未回收出任何命中 `0x41848..0x4184F` 的写站点；窗地址装载 n=0，字面量 n=0。

### 3.3 静态不可回收类别（缺口，不写成结论）

- A 段存储站点中基址为计算/传递寄存器、回溯窗口内无立即数装载者：17,769 个；
  B 段：260,492 个。该类别无法在纯静态下排除对 proto 窗的写入，需动态证据补齐。
- A 段另有 3 处把 `0x4184A` 装入寄存器后紧接 `lduh` 读取（读者，非写者）：
  `0x0AD03A`→`0x0AD040`、`0x0AD264`→`0x0AD268`、`0x0AD29C`→`0x0AD2A0`；
  其中 `0x0AD2B0 stb [r0]←r4` 的 `r0` 是从 `0x4184A` 读出的数据值，不是 proto 指针，
  不计 proto 写站点。

### 3.4 动态命中、但静态基址不可回收的站点（3 个，来自 R31 工件）

| 站点 PC | 指令 | 动态目标 | 说明 |
|---|---|---|---|
| `0x080518` | `st`（32 位） | `0x4184A/B` | boot 早期 pass=0，step 22,612，同值 `00→00`，基址 `r4` 运行期计算 |
| `0x0AD360` | `sth` | `0x4184A/B` | **proto 增量站点**；`r0 = 旧 u16 +1`，基址 `r8` 运行期装载 |
| `0x0AD36C` | `sth` | `0x4184C/D` | 兄弟 u16，非 proto；基址 `r9` 运行期装载 |

## 4. R31 `repro_base` 动态回放

- trace：`total_steps=39,995,520`，`truncated=False`。
- watch 配置：`addrs=[0x41A56, 0x4184A, 0x41A5B, 0x41A5E, 0x41A60, 0x3F8C6]`，`len=4`，
  即 proto 侧仅覆盖 `0x4184A..0x4184D`；**`0x41848/0x41849/0x4184E/0x4184F` 未挂 watch**，
  静态命中这些字节的站点（`0x0ACE44`、`0x0ACFF4`）在本工件中无动态证据。

### 4.1 proto u16 写序列（按站点）

| 站点 | 地址 | 三遍序列（old→new） | 备注 |
|---|---|---|---|
| `0x0ACE5E` | `0x4184A` | 三遍均 `00→00`（同值） | 高字节不被改写 |
| `0x0ACE5E` | `0x4184B` | 一遍 `00→00`；二遍 `03→00`；三遍 `03→00` | 清零 |
| `0x0AD360` | `0x4184A` | 三遍均 `00→00`（同值） | 增量不碰高字节 |
| `0x0AD360` | `0x4184B` | 每遍 `00→01→02→03`（三遍共 9 笔） | 逐 RX 字节 +1 |
| `0x080518` | `0x4184A/B` | step 22,612 `00→00`（同值） | pass=0 boot 早期 |

### 4.2 重装为 1 判定

- 低字节 `0x4184B` 写 `01` 的站点：除增量站点 `0x0AD360` 外 **0 例**。
- proto u16 整字 `0x0001 / 0x0100` 重装：**0 例**。
- 高字节 `0x4184A` 非零写：**0 例**（14 笔记录 old/new 全 `00`）。

## 5. 缺口与异常

- **覆盖缺口**：`0x41848/49/4E/4F` 未挂 watch；该字节上的静态站点无动态证据。
- **不可回收缺口**：计算/传递寄存器基址的存储站点无法纯静态排除，B 段尤其如此。
- **工件异常**：`watch_writes` 中有 4 笔记录 `step=172,523,166/172,523,169`，
  大于 `total_steps=39,995,520`，且 `insn_pc=None`，疑似混入其他用例序列，已在 JSON
  `dynamic.anomalies` 单列；三帧边界内的结论不受影响。

## 6. 计数与产物

- 断言：**PASS=5，FAIL=0**；INFO=68；STATIC=4。
- `PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r36_proto4184a.py` 通过；
  探针真实运行退出 0；`audit_assertions.py qemu-fr/tools` **0 FAIL**，本探针 **0 新增 WARN**。

### 交付路径（WSL 绝对路径）

- `/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r36_proto4184a.py`
- `/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r36_proto4184a.md`
- `/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r36_proto4184a/r36_proto4184a.json`

- 工件精简说明（收尾）：`static.A/B.unresolved` 全量列表（17,769 + 260,492 条，原始 JSON 约 37MB）在收尾时改为仅保留前 50 条样本，总计数移入 `unresolved_total` 字段；探针重跑 0 例 QEMU，`PASS=5 / FAIL=0 / INFO=68 / STATIC=4` 与结论不变，JSON 约 37KB。

## 7. 清理情况

- 探针临时工作目录 `/home/poohfch/d300work/r36_proto4184a` 已由探针 `shutil.rmtree` 自删。
- 未触碰 `/home/poohfch/d300work` 下的 `B3000112.bin`、`ctx_*.raw`、`gate_*.log`；
  未在 `qemu-fr/tools` 遗留 `_r36_*` 临时文件；未改动任何 C/H，未重建 QEMU，未做 git 写操作。
