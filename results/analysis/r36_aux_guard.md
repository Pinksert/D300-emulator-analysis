# Round 36-A（aux_guard）：0x1A1B98 守卫读寄存器侧闭环

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 `0x40000`，版本串 `Ver.1.12 `，只读复核）
- 探针：`qemu-fr/tools/probe_r36_aux_guard.py`
- 工件：`results/analysis/artifacts/r36_aux_guard/r36_aux_guard.json`
- 口径：**单变量诊断激励（poke-on-pc `84A0:0001` @ reader PC `0x1A3656`）**，不是自然启动、不是真机结果。静态 ROM 只读；动态 1 例 poke 取证（本轮第二次重跑为静态标注/范围断言同步，QEMU 实例仍为同一配方）；自然对照例只读复用 R31 `r31_nat`。未改 C/H、未重建 QEMU、未下载、未做 git 写操作。

## 结论

**PASS=8，FAIL=0，INFO=8，STATIC=3；本地 QEMU 运行 1 例配方，poke 例 10,509,314 步，`truncated=False`（< 15,000,000 步上限，未截断）；另只读复用 R31 自然例 `r31_nat`（10,703,985 步，未截断）作无 poke 对照。**

### 1. 寄存器槽位错位根因：探针解析 off-by-one，不是 QEMU 输出顺序

对照 QEMU 源码 `target/fr/helper.c` 的 `fr_reglog`，reglog 行字段顺序为：

```
FR: REG pc=<g1> ps=<g2> r0=<g3> r1=<g4> ... r15=<g18>
```

R35 的 `parse_reglog` 用 `rK <- group(2+K)`，把 `ps`（group2）当成了 `r0`，此后每个 GPR 整体左移一格，真实 `r15`（group18）从未被读取。这是**探针侧解析错位**；QEMU 按 `env->r[0..15]` 顺序输出本身正确。

R36 修正为：`ps <- g2`，`rK <- g(3+K)`。修正后 reader 现场真实寄存器（poke 例，reglog 命中 1 次）：

| 寄存器 | 值 | 说明 |
|---|---|---|
| `ps` | `0x1F0034` | 状态字 |
| `r0` | `0x1` | reader 目的寄存器（被 `ldub` 写入） |
| `r1` | `0x1` | |
| `r2` | `0x9F5A36DC` | 栈/堆指针类 |
| `r3` | `0x200` (512) | |
| `r4` | `0x0` | prologue 末 `mov r4,r9` 后 |
| `r5` | `0x1` | |
| `r6` | `0x9F5A36DE` | |
| `r7` | `0x0` | |
| `r8` | `0x0` | |
| `r9` | `0x0` | |
| `r10` | `0x8400` (33792) | 索引/基址寄存器 |
| `r11` | `0x9F5905BC` | |
| `r12` | `0x8400` | |
| `r13` | `0x24` (36) | r13 寻址形式的基址 |
| `r14` | `0x9F817688` | 帧指针 |
| `r15` | `0x9F817688` | 栈指针 |

### 2. 有效地址与当时字节值（寄存器侧闭环）

- 静态译码：`0x1A1B98 ldub r0,[r10]`，opc `0x02A0`，`bs=0x200`，`rj=10`、`ri=0`。按 fr_emu 的 ldst 分组，`bs=0x0000/0x100/0x200` 属 **r13 寻址族**：有效地址 = `r13 + rj`（rj=10），即 **`r13 + r10`**。
- 代入现场值：`r13=0x24`，`r10=0x8400` → **有效地址 `0x00008424`**（落在 `0x8400..0x84BF` 表内，范围断言通过）。
- **该地址 reader 时刻字节 = `0x01`**（dumpmem 转储 blob 偏移 `0x24`）；启动后末态同一地址 = `0x01`（gdbstub 内存回读）。

交叉验证：`0x1A1B9A cmp r0,#1`、`0x1A1B9C bne:d rel9=6 -> 0x1A1BAC`。poke 例下游 `0x1A3898` 命中 **0**（未达），与守卫 `r0==1` fall-through、跳过 `0x1A3898` 一致；`0x8424=1` 与该行为吻合。

### 3. 候选 `0x84A1` 对照（poke 激励副作用判定）

| 地址 | poke 例 reader 时刻 | poke 例末态 | R31 自然例 `r31_nat` |
|---|---|---|---|
| `0x84A0` | 0 | 0 | 0 |
| `0x84A1` | **1** | **1** | **0** |
| `0x84A2` | 1 | 1 | 1 |
| `0x84A3` | 0 | 0 | 0 |
| `0x84A4` | 0 | 0 | 0 |
| `0x84AC` | 0 | 0 | 0 |
| `0x84B4` | 0 | 0 | 0 |
| `0x84BC` | 0 | 0 | 0 |

- `0x84A1` 是 poke `84A0:0001`（16 位大端 OR 低字节）唯一直接翻写的字节：poke 例=1、自然例=0，**属 poke 激励副作用**；它不是 reader `0x1A1B98` 实际读取的守卫字节（实际读 `0x8424`）。
- **`0x84B4` / `0x84BC` 核对**：R35 报告正文对照表曾记 poke 例这两字节=1，但 R35 JSON `reader_table_hex` 与本轮 reader 时刻转储、末态回读、R31 自然例四者一致均为 **0/0**。R35 正文该处为记录笔误，JSON 转储 00/00 正确；`0x84B4/0x84BC` 既不是 poke 激励置位，也不在自然例中被置 1。

### 4. 遗留

1. **自然例 `0x8424` 字节值未采样**：R31 `r31_nat` 兄弟字节清单不含 `0x8424`，本轮未跑第二例自然取证；自然例该守卫字节是否为 0（与未达/达 `0x1A3898` 对照）待补一次自然例采样。
2. **`0x8424` 的固件置 1 写者 PC 与条件**：本轮未开被动 watch（watch MMIO 覆盖低描述/标志 SDRAM 会回读零影子并提前中止 guest，同 R31/R35 记录）；写者站点仍需不污染低 RAM 的写记录器复核。
3. `r3=0x200` 与表行选择（MDL/`orig_r4*0x50`）的对应关系，本轮寄存器侧只闭环了 `r10/r13`，行索引推导沿用 R34/R35 静态口径，未在本轮复核。

## 复现与校验

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r36_aux_guard.py
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r36_aux_guard.py
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

- `py_compile`：通过。
- 断言审计：0 FAIL；75 条既有 WARN 维持，本轮探针无新增 WARN。

## 产物

- 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r36_aux_guard.py`
- 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r36_aux_guard.md`
- 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r36_aux_guard/r36_aux_guard.json`
