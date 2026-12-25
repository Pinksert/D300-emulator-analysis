# Round 34-A（aux_downstream）：R33-C poke 条件下下游站点可达性与首个未过门取证

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 `0x40000`，版本串 `Ver.1.12 `，只读复核）
- 探针：`qemu-fr/tools/probe_r34_aux_downstream.py`
- 工件：`results/analysis/artifacts/r34_aux_downstream/r34_aux_downstream.json`
- 口径：**单变量诊断激励（poke-on-pc `84A0:0001` @ reader PC `0x1A3656`，强制 `[0x84A1]=1`），不是自然启动、不是真机结果**。静态 ROM 只读；动态复用 R31 自然配方，对照例只读复用 R31 自然例 `r31_nat`。未改 C/H、未重建 QEMU、未做 git 写操作。

## 结论

**PASS=8，FAIL=0，INFO=14，STATIC=2；本地 QEMU 运行 1 例（poke 例，11,029,506 步，`truncated=False`，< 15,000,000 步上限，未截断）；另只读复用 R31 自然例作无 poke 对照。**

1. **poke 例链站点 + 分支 PC 命中与首达步号**（对照自然序 `0x1A1B08→0x1A378E→0x1A363A→0x1A37CA→0x1A1C16→0x1A1DEE→0x1A3898→0x1A1E80→0x1A3916`）：

   | PC | 标签 | 命中 | 首达 step |
   |---|---|---|---|
   | `0x1A1B08` | 链站点（dispatcher 入口） | 1 | 984,400 |
   | `0x1A378E` | 链站点 | 1 | 984,442 |
   | `0x1A363A` | 链站点（cmp 读者上一站点） | 1 | 1,633,783 |
   | `0x1A3660` | bne:d（`[0x84A1]` 分支） | 1 | 1,633,796 |
   | `0x1A3662` | 相等路径首条 | 1 | 1,633,797 |
   | `0x1A366E` | 无条件 bra | 1 | 1,633,803 |
   | `0x1A3670` | else 块首条 | 1 | 1,633,804 |
   | `0x1A37CA` | 链站点 | 1 | 1,633,809 |
   | `0x1A1C16` | 链站点（服务循环 helper） | 1 | 1,633,842 |
   | `0x1A1DEE` | 链站点 | 1 | 1,635,259 |
   | `0x1A3898` | **链站点（desc 写函数入口）** | **0** | **null（未达）** |
   | `0x1A1E80` | 链站点 | 1 | 1,635,641 |
   | `0x1A3916` | 终站 | 1 | 1,648,095 |
   | `0x1A36DA` | helper（调用返回点） | 3 | 254,180 |

   相等路径 `0x1A3662/666/668` 各命中一次；`0x1A3670` 同样记录一次（R33 已注：静态译码 `0x1A366E` 为无条件 `bra`，仅凭 PC 轨迹不能排除共享尾续/二次经过，该点沿 R33 遗留保留）。

2. **相对自然例，poke 唯一跳过的链站点是 `0x1A3898`；终站 `0x1A3916` 仍到达。** R31 自然例（10,703,985 步，未截断）9 个站点全部到达；poke 例仅 `chain_1A3898` 缺失，`chain_1A3916` 命中（1,648,095）。即 **poke 没有把终端到达深度降低**，但绕开了 `0x1A3898` 这一 desc 写函数入口。

3. **aux 仍未武装/GO，相等分支没有打通 aux 链路。** 三个 aux 端口写分类（poke 例）：

   | 端口 | arm | go | zero | other |
   |---|---|---|---|---|
   | aux1 `0x400F0000` | 0 | 0 | 2 | 0 |
   | aux2 `0x401F0000` | 0 | 0 | 2 | 0 |
   | aux3 `0x400B0000` | 0 | 0 | 1 | 0 |

   `vec27_accepts=0`；三个 desc/缓冲窗口非零计数均为 0；器件状态字节 `0x60000100=0x2C(44)`、`0x61000100=0x80(128)`，与自然例一致（模型只读）。末态兄弟字节：`[0x84A0]=0, [0x84A1]=1, [0x84A2]=1, [0x84A3]=0`，邻近字节未被该 16 位写改动。

## 第一个"门未过"分支

探针按"cmp + 紧随条件分支"静态枚举 15 个候选门，再以后继 PC 是否落在本次全量 reached-PC 集合内判定是否被跳过。

### A. 探针自动扫描首报门（后继未达）

- 比较指令 PC：`0x1A1D10`（`cmp r0,#1`）
- 分支 PC：`0x1A1D12`（`beq`，期望 `r0==1` 走相等）
- 字段：`[r4]`（cmp 前 `ldub r0,[r4]` @ `0x1A1D0E`）
- 期望立即数 u4：1
- reglog 快照：`r0=2,031,668`、`r4=512(0x200)`

**口径保留**：该门位于 `0x1A1C16` 服务循环 helper 内部，其后继 `0x1A1D14` 是一条无条件 `bra` 共享尾续；按后继未达判定更接近循环控制分支，而非 aux-arm 阻断门。另 reglog 寄存器槽位存在已知错位（R31/R33 已记录：`r0` 槽与 `ps` 同值），该字节当时值不能从本快照干净读出。

### B. 调控实际缺失站点 `0x1A3898` 的 dispatcher 门（静态译码）

`0x1A3898` 的唯一直接加载点在 dispatcher `0x1A1B08` 内：

- `0x1A1BAA ldi:32 r12=0x1A3898` → `0x1A1BB0 call r12`（目标 `0x1A3898`）；
- 其前同组另一写目标 `0x1A389E`：`0x1A1BA0 ldi:32 r12=0x1A389E` → `0x1A1BA6 call r12`。

两组调用由同一门守卫：

- 比较指令 PC：`0x1A1B9A`（`cmp r0,#1`）
- 字段：`[r10]`（`ldub r0,[r10]` @ `0x1A1B98`；`r10` 在 `0x1A1B14` 置 `0x8400`、`0x1A1B1C add r10,r4,r10`，即 `r10 = r4 + 0x8400`）
- 分支 PC：`0x1A1B9C`（`bne:d`，rel9=6 → 目标 `0x1A1BAC`）
- 期望：`r0==1` 不跳，落入 fall-through 执行两个写目标调用；`r0!=1` 则跳 `0x1A1BAC`，绕开 `0x1A389E`/`0x1A3898`。

poke 例 `0x1A3898` 未达，与该门未通过（`r0!=1`、bne 已跳）一致。**遗留观测**：本次 reglog 仅钉在 `0x1A1DD8`，`0x1A1B98` 读取的字节当时值未被捕获，`r4`（上下文基址）也未从本单例稳定读出；该字段实际值与 `0x1A3898` 调用者栈帧归属需后续循环/栈帧分析闭环，本轮不下伪结论。

## 与自然例对照（只读复用 R31 `r31_nat`）

| 项 | R31 自然（无 poke） | R34 poke 例 |
|---|---|---|
| 步数 | 10,703,985 | 11,029,506 |
| 截断 | 否 | 否（< 15,000,000） |
| `[0x84A1]` 末态 | 0 | 1 |
| 到达链站点 | 9/9 | 8/9（缺 `0x1A3898`） |
| 终站 `0x1A3916` | 到达 | 到达 |
| aux arm / go | 0 / 0 | 0 / 0 |
| desc 窗口非零 | 0 | 0 |
| 器件状态 `0x60000100/0x61000100` | `0x2C/0x80` | `0x2C/0x80` |

## 静态判读

- 读者：`0x1A3656 ldi:32 #0x84A1,r12` → `0x1A365C ldub r0,[r12]` → `0x1A365E cmp r0,#1` → `0x1A3660 bne:d`。
- 相等路径 `0x1A3662/666/668` 选择 desc+0xC/+0x10 并回写 `desc+0x24`；else 路径 `0x1A3670` 起选择 desc+0x8/+0x10、写 `desc+0x24=0`（沿 R33）。
- `0x1A3898` 为 desc 写函数入口，经 dispatcher `0x1A1B08` 的 `r12` 寄存器间接调用，无 rel12 直接 xref。

## 遗留

1. `0x1A1B98` 守卫字节当时值与 `r4` 上下文基址未在本单例捕获；`0x1A3898` 调用者栈帧/守卫 cmp 的精确归属待后续闭环。
2. reglog 寄存器解码错位（R31/R33 已记录），`0x1A1D10` 与 `0x1A1DD8` 两站字段当时字节均不能从快照干净读出。
3. `0x1A3670` 与相等块先后关系（共享尾续还是 else 二次进入）沿 R33 遗留，未由 PC 轨迹完全钉死。
4. 即使强制 `[0x84A1]=1` 进入相等 desc 分支，aux 器件仍未就绪：`desc+0x100` 状态字节在 CF/dual60 模型内只读，自然固件无法翻转为服务所需新值；aux desc 缓冲窗口全零，arm/GO 写位仍 0。阻塞点仍在器件就绪状态/下游派发，不在 `0x84A1` 这一旁证字节。

## 复现与校验

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
python3 -m py_compile qemu-fr/tools/probe_r34_aux_downstream.py
python3 -u qemu-fr/tools/probe_r34_aux_downstream.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

- `py_compile`：通过。
- 断言审计：0 FAIL；187 个探针未发现恒真断言；WARN 维持既有 75 条，本轮新增探针无新增 WARN。

## 产物

- 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r34_aux_downstream.py`
- 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r34_aux_downstream.md`
- 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r34_aux_downstream/r34_aux_downstream.json`
