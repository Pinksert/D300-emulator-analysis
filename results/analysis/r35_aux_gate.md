# Round 35-A（aux_gate）：dispatcher 守卫 `0x1A1B98` 守卫字节取证

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 `0x40000`，版本串 `Ver.1.12 `，只读复核）
- 探针：`qemu-fr/tools/probe_r35_aux_gate.py`
- 工件：`results/analysis/artifacts/r35_aux_gate/r35_aux_gate.json`
- 口径：**单变量诊断激励（poke-on-pc `84A0:0001` @ reader PC `0x1A3656`，强制 `[0x84A1]=1`），不是自然启动、不是真机结果**。静态 ROM 只读；动态 1 例 poke 取证；自然对照例只读复用 R31 `r31_nat`。未改 C/H、未重建 QEMU、未下载、未做 git 写操作。

## 结论

**PASS=5，FAIL=0，INFO=8，STATIC=3；本地 QEMU 运行 1 例（poke 例，10,635,038 步，`truncated=False`，< 15,000,000 步上限，未截断）；另只读复用 R31 自然例 `r31_nat`（10,703,985 步，未截断）作无 poke 对照。**

### 1. 守卫链静态译码（B 段 ROM 只读）

| PC | 译码 | 字段 |
|---|---|---|
| `0x1A1B98` | `ldub r0,[r10]`（opc `0x02A0`，R34 静态口径） | 读守卫字节 |
| `0x1A1B9A` | `cmp r0,#1` | 与立即数 1 比较 |
| `0x1A1B9C` | `bne:d`，rel9=6 → 目标 `0x1A1BAC` | `r0==1` 不跳（fall-through）；`r0!=1` 跳 `0x1A1BAC` |

帧入口 `0x1A1B08`/`0x1A1B0C`。prologue：`0x1A1B14 ldi:32 r10=0x8400` → `0x1A1B1A mov r4,MDL` → `0x1A1B1C add r10,r4` → `0x1A1B1E mov r4,r9`，即表指针按 `r4(MDL)=orig_r4*0x50` 成行（R34 记录口径）。

帧内两条存数（静态）：
- `0x1A1B36 stb r0,[r8]`，`r8=0x84A2`（仅当 `r4==0` 时写，值 `[0x84A2]|r4`）；
- `0x1A1B44 st r0,[r10]`（`r0=0`，清零路径）。

帧内 7 个 `r12` 间接调用目标（静态）：`0x1A36DA`、`0x1A378E`、`0x1A363A`、`0x1A37CA`、`0x1A381E`、`0x1A3898`、`0x1A3916`。守卫 `0x1A1B98` 决定 fall-through 调 `0x1A381E`，还是跳过到 `0x1A1BAA` 调 `0x1A3898`。

全 ROM 静态扫描：`0x8400..0x84BF` 表行共 **272** 个立即数载入点、**104** 个存数站点（见 JSON `static.table_loaders / table_stores`）。

### 2. 守卫字节绝对地址与取值（动态）

**口径保留（重要）**：本项目 reglog 寄存器槽位存在已知错位（R31/R33/R34 已记录：`r0` 槽与 `ps` 同值，上下文基址不能从单例快照干净读出）。本轮 reglog 钉在 reader `0x1A1B98`，采样到的寄存器为：

| 槽 | 值 |
|---|---|
| `r13` | `0x8400` |
| `r10` | `0x00` |
| `r4` | `512 (0x200)` |
| `r9` | `0x00` |
| `r8` | `0x00` |

按 `0x1A1B98` 指针口径 `r10 = 0x8400 + MDL`，reglog 名义解析地址为 **`0x8400`**；reader 时刻该字节 **`0x60`**，末态 **`0x60`**（desc 字 `0x60000000` 高字节）。该值与 `cmp #1` 不符，且受 reglog 槽位错位影响，**不能作为干净的守卫字节结论**。

poke 例 reader 时刻 `0x8400..0x84BF` 整表已转储（JSON `cases[0].reader_table_hex`）。对照自然例 `r31_nat` 兄弟字节：

| 地址 | 自然例 `r31_nat` | poke 例 reader 时刻 |
|---|---|---|
| `0x844F` | 1 | 1 |
| `0x84A0` | 0 | 0 |
| `0x84A1` | **0** | **1** |
| `0x84A2` | 1 | 1 |
| `0x84A3` | 0 | 0 |
| `0x84A4` | 0 | 0 |
| `0x84AC` | 0 | 0 |
| `0x84B4` | 0 | 1 |
| `0x84BC` | 0 | 1 |

poke 激励（`84A0:0001`，16 位大端 OR 低字节）唯一翻写的就是 `0x84A1`；两例之间唯一由该激励置 1、且自然例保持 0 的表字节即 **`0x84A1`**。链站点命中对照：

| 链站点 | 自然 `r31_nat` | poke 例 |
|---|---|---|
| `0x1A1B08` | 1 | 1 |
| `0x1A378E` | 1 | 1 |
| `0x1A363A` | 1 | 1 |
| `0x1A37CA` | 1 | 1 |
| `0x1A1C16` | 1 | 1 |
| `0x1A1DEE` | 1 | 1 |
| `0x1A3898` | **1** | **0** |
| `0x1A1E80` | 1 | 1 |
| `0x1A3916` | 1 | 1 |

poke 例 `0x1A3898` 未达，与 R34-A 一致：守卫 `r0==1` 时 fall-through、跳过 `0x1A3898`；自然例 `r0!=1` 走 `0x1A1BAC` 到达 `0x1A3898`。行为与守卫字节 `0x84A1`（poke=1、自然=0）一致。

### 3. 写者 / 置 1 条件

- **静态站点**：帧内直接写表的只有 `0x1A1B36 stb r0,[r8=0x84A2]` 与 `0x1A1B44 st r0,[r10]`（清零路径）；`0x84A1` 位于 `0x84A0` 起的 16 位字，全 ROM 另有 104 个表行存数站点可写（JSON `static.table_stores`）。
- **动态证据**：本轮未开 d300.watch（watch MMIO 会覆盖低描述/标志 SDRAM，回读零影子，guest ~200k 步提前中止，同 R31 watchb；守卫字节就在该低 RAM 内，被动挂 watch 会污染被测状态）。继承 R31 `r31_watchb` 记录：`0x84A0..0x84A3` 仅由 `PC 0x000403AE` 同值清零写、`0x84A4..0x84A7` 由 `PC 0x00040408` 同值清零写，diff_write_count=0。**自然例 `0x84A1` 全程保持 0，未见固件把它置 1 的写；poke 例的 1 来自 poke-on-pc 激励本身，不是固件写者。**
- **置 1 条件（推断，未闭环）**：静态看 `0x84A2` 由帧内 `0x1A1B36` 在 `r4==0` 路径回写；`0x84A1` 的置 1 条件与其同字邻字节、上游 `0x1A36DA/0x1A378E/0x1A363A/0x1A37CA`  helper 的器件就绪状态相关。本轮只读约束下，置 1 写者 PC 未被动态钉死。

### 4. 遗留

1. **reglog 寄存器槽位错位**：reader 时刻 `r10/r13/r4` 未能从快照干净读出，守卫字节有效地址尚未由 CPU 寄存器侧闭环；当前 `0x84A1` 是由 poke 激励 + reader 时刻表转储 + 链站点行为反推的候选地址，需 gdb 寄存器读（reader 断点）或不覆盖 SDRAM 的写记录器复核。
2. **`0x84A1` 固件置 1 写者 PC 与条件**：静态站点已列全，动态写者未捕获；自然例该字节恒 0，疑似阻塞点仍在器件就绪状态/下游派发（沿 R34 遗留）。
3. `0x84B4`/`0x84BC`/`0x84B0` 在 poke 例 reader 时刻为 1、自然例未纳入兄弟采样，归属待补采样。

## 复现与校验

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r35_aux_gate.py
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r35_aux_gate.py
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

- `py_compile`：通过。
- 断言审计：0 FAIL；75 条既有 WARN 维持，本轮探针无新增 WARN。

## 产物

- 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r35_aux_gate.py`
- 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r35_aux_gate.md`
- 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r35_aux_gate/r35_aux_gate.json`
