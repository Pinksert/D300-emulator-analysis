# Round 38-C（aux_row_layout）：`0x8400` 表行结构、行选择规则与 `0x8423/24/25/26` 字段布局

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 `0x40000`，版本串 `Ver.1.12 `，只读复核）；A 段 `data/A3000111.bin`（基址 `0x80000`）只读静态普查
- 探针：`qemu-fr/tools/probe_r38_aux_row_layout.py`
- 工件：`results/analysis/artifacts/r38_aux_row_layout/r38_aux_row_layout.json`
- 口径：**纯静态（本地 QEMU 0 例）**；动态观测值全部继承 R37 自然例 `r37_nat` 与 R31 自然例 `r31_nat` 工件，未本轮动态采样。未改 C/H、未重建 QEMU、未下载、未做 git 写操作。

## 结论速览

**PASS=11，FAIL=0，INFO=1，STATIC=7；本地 QEMU 运行 0 例。**

1. **行选择公式（STATIC，指令级可追溯）**：行基址 = `0x8400 + orig_r4*0x50`。行号取自派发帧入口的 `r9`（`orig_r4`），**不是 `r3`**；行 stride = `0x50`；行内偏移由 `r13` 携带，有效地址 = `r13 + r10`（r13 寻址族，bs=`0x200`）。
2. **`r3=0x200` 在本帧不参与行选择**：对派发帧 `0x1A1B08..0x1A1BEA` 全量扫描，无任何指令引用 `r3`（S8 扫描为空）。`0x200=512`，若当作行号 ×0x50 = `0x6400`，落在 `0x8400..0x84BF` 表外，静态不支持“行号来自 r3”。`r3` 的语义（疑似服务通道/块选择号，经 `int 0x40` helper 传递）本轮未闭环，列为遗留。
3. **行内字段表（值继承 R37 自然例）**：`0x8423=0x98`（reader/post）、`0x8424=0x00`（守卫字节，reader/post）、`0x8425=0x00 reader / 0x30 post`、`0x8426=0x00 reader / 0x20 post`。字段语义（标志/计数/状态位）未解析。
4. **`0x8423/24/25/26` 静态写者**：直接立即数基址、写宽覆盖这四字节的站点 **A=0、B=0**；`0x8400` 行写者族邻近站点 B=10（下表），不可回收存储站点 A=17,854 / B=260,337（不能纯静态排除）。

## 1. 行选择公式：指令级静态证据

派发帧入口 `0x1A1B08`，序言与读者站点逐条译码（B 段 ROM，`InsnTable`）：

| PC | 译码 | 作用 |
|---|---|---|
| `0x1A1B0E` | `mov r4,r9`（rj=4, ri=9） | 保存入口 `r9`（`orig_r4`） |
| `0x1A1B10` | `ldi:8 r0,#0x50`（i8=0x50） | 行 stride = 80 |
| `0x1A1B12` | `mul r0,r9`（rj=0, ri=9） | `MDH:MDL = r0*r9 = 0x50*r9`（MUL 写 MDH/MDL，见 `emu/fr_emu.py` `mul` 分支） |
| `0x1A1B14` | `ldi:32 r10,#0x8400`（i32=0x8400, ri=10） | 表基址 |
| `0x1A1B1A` | `mov r4,MDL`（rs1=5, ri=4） | `r4 = MDL = 0x50*r9` |
| `0x1A1B1C` | `add r10,r4`（rj=4, ri=10） | `r10 = 0x8400 + MDL = 0x8400 + orig_r4*0x50` |
| `0x1A1B1E` | `mov r4,r9` | 恢复 `r4 = r9` |
| `0x1A1B96` | `ldi:8 r13,#0x24`（i8=0x24, ri=13） | 行内偏移 = `0x24` |
| `0x1A1B98` | `ldub r0,[r10]`（rj=10, ri=0） | 有效地址 = `r13 + r10 = 0x24 + 行基址` |

现场代入（R36-A/R37-A 自然例寄存器）：`orig_r4=r9=0` → `MDL=0` → `r10=0x8400` → `EA=0x8400+0x24=0x8424`，与寄存器侧译码一致。

### 1.1 旁证读者：同一行公式在 ROM 内第二次出现

`0x1A452E` 旁证读者（独立副本）：

| PC | 译码 | 作用 |
|---|---|---|
| `0x1A451E` | `ldi:8 r0,#0x50` | stride 0x50 |
| `0x1A4520` | `mul r0,r8`（rj=0, ri=8） | `MDL = 0x50*r8`（行号取调用者 r8，对应主帧 r9） |
| `0x1A4522` | `mov r0,MDL`（rs1=5, ri=0） | `r0 = MDL` |
| `0x1A4524` | `ldi:32 r12,#0x8400`（ri=12） | 表基址 |
| `0x1A452A` | `add r0,r12`（rj=12, ri=0） | `r0 = 0x8400 + MDL` |
| `0x1A452C` | `ldi:8 r13,#0x46`（i8=0x46, ri=13） | 行内偏移 `0x46` |
| `0x1A452E` | `ldub r0,[r0]`（rj=0, ri=0） | 有效地址 = `r13 + r0` |

派发帧两个间接调用入口：`0x14F066`、`0x1A4546`（`ldi:32 r12=#0x1A1B08` 后 `call:d`）。

### 1.2 stride 交叉验证（R31 自然例，继承）

- ch0 desc `0x8400=0x60000000`，ch1 desc `0x8450=0x61000000`；相邻行差 `0x50`，与 `mul` 立即数 `0x50` 一致。

## 2. 行内字段表（`0x8423..0x8426`）

观测值继承 R37 自然例 `r37_nat`（reader 时刻 / 启动后末态 gdbstub 回读），非本轮动态采样：

| 行内偏移 | 地址 | reader 时刻 | 末态 | 静态读者 | 直接写者站点 |
|---|---|---|---|---|---|
| `0x23` | `0x8423` | `0x98` (152) | `0x98` (152) | 行族读者（见 §3），定点读者未静态回收 | 0 |
| `0x24` | `0x8424` | `0x00` | `0x00` | `0x1A1B98 ldub r0,[r10]`（r13=0x24） | 0 |
| `0x25` | `0x8425` | `0x00` | `0x30` (48) | 行族读者（见 §3），定点读者未静态回收 | 0 |
| `0x26` | `0x8426` | `0x00` | `0x20` (32) | 行族读者（见 §3），定点读者未静态回收 | 0 |

- 行首描述字（R31）：`0x8400=0x60000000`。`0x8423/25/26` 与该描述字的半字/字归属、位段含义本轮未解析。
- `0x8424` 为 R35/R36/R37 守卫字节：`0x1A1B98` 读后 `0x1A1B9A cmp r0,#1`、`0x1A1B9C bne:d -> 0x1A1BAC`。

## 3. 静态读者 / 写者普查

普查口径同 R36-C/R37：存储指令集 `stb/sth/st` + RMW（`bandl/bandh/borl/borh/beorl/beorh`）+ 位测试（`btstl/btsth`）；基址回收仅认回溯 12 条内的 `ldi:32/ldi:20/ldi:8`，`mov`/寄存器传递/内存载入记为不可回收。写宽覆盖：`stb` 1 字节、`sth` 2 字节、`st` 4 字节。

| 段 | 直接立即数基址、覆盖 `0x8423..26` 的站点 | 不可回收存储站点 | `0x8400` 行族邻近存储 | 行基址可回收读者 | 表内立即数载入点 |
|---|---|---|---|---|---|
| A（基址 `0x80000`） | 0 | 17,854 | 0 | 0 | 1 |
| B（基址 `0x40000`） | 0 | 260,337 | 10 | 110 | 272 |

### 3.1 B 段 `0x8400` 行写者族邻近站点（near_base，回溯 12 条内同址寄存器载入 `0x8400`）

| PC | 指令 | 地址寄存器 | 源寄存器 | 所属函数 |
|---|---|---|---|---|
| `0x04080A` | `stb` | r1 | r0 | — |
| `0x040820` | `stb` | r1 | r0 | — |
| `0x1A23C2` | `stb` | r10 | r0 | `0x1A23A0` |
| `0x1A2436` | `stb` | r6 | r0 | `0x1A2412` |
| `0x1A2DA8` | `sth` | r8 | r0 | `0x1A2D86` |
| `0x1A2F24` | `stb` | r8 | r0 | `0x1A2F0C` |
| `0x1A3028` | `stb` | r8 | r0 | `0x1A3004` |
| `0x1A31C4` | `stb` | r9 | r0 | `0x1A31A4` |
| `0x1A35CE` | `st` | r5 | r7 | `0x1A359A` |
| `0x1A3C8E` | `stb` | r4 | r0 | `0x1A3C68` |

> 口径保留：以上 10 条是同属一行记录写者族的邻近样本，**不等价于 `0x8424` 的定点写者**；它们的运行期基址由 `mul/add` 合成，回溯窗口内不可回收。不可回收类别（A 17,854 / B 260,337）不能纯静态排除对 `0x8423..26` 的写入。

### 3.2 读者侧

- 定点读者（记录在案）：`0x1A1B98 ldub r0,[r10]` → `0x8424`；旁证读者 `0x1A452E ldub r0,[r0]` → 行基址 + `0x46`。
- 启发式回收：B 段 110 条负载指令基址可回收至 `0x8400..0x84BF`；其行内偏移由 `r13`/调度形式携带，本轮未逐条静态回收（含 `0x1A1B2E`、`0x1A1BCC` 等帧内读者）。

## 4. 遗留（未闭环，不编造）

1. **`r3=0x200` 的语义**：本帧未引用 `r3`；其是否为服务通道/块选择号、由哪个 `int 0x40` helper 消费，待栈帧/调用链分析闭环。
2. **`0x8423/25/26` 定点读者与写者**：除记录在案的 `0x8424` 读者外，行族读者的行内偏移本轮未逐条回收；四字节的定点写者静态不可回收类别未排除。
3. **字段语义**：`0x8423=0x98`、`0x8425=0x30`、`0x8426=0x20` 的标志/计数/状态位归属未解析；`0x8425/26` 在 reader 时刻为 0、末态才非零，其填充写者路径未定位（同 R37 遗留 2）。
4. **透明 SDRAM 写监视受限**（沿 R31/R35/R37）：低 RAM 挂写 watch 会把早期读 diverted 到全零影子区、guest 提前停滞；`0x8424` 定点置 1 写者 PC/条件本轮未动态复核。

## 5. 复现与校验

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r38_aux_row_layout.py
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r38_aux_row_layout.py
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

- `py_compile`：通过；探针退出码 0；汇总 `PASS=11 FAIL=0 INFO=1 STATIC=7`，本地 QEMU 0 例。
- 断言审计：199 个探针文件 **0 FAIL**；WARN 维持既有 75 条，本探针无新增 WARN。

## 6. 产物（WSL 绝对路径）

- 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r38_aux_row_layout.py`
- 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r38_aux_row_layout.md`
- 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r38_aux_row_layout/r38_aux_row_layout.json`（92,708 字节，<1MB）

## 7. 清理情况

- 本轮纯静态，未启动 QEMU、未创建探针临时工作目录；`/tmp/r38_dis.py`、`/tmp/r38_r3.py`、`/tmp/r38_cen.py` 为本次分析临时脚本，结束后已删除。
- `B3000112.bin` 夹具、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件保留未动；未删除或改动其他轮次文件；无残留 `qemu-system-fr` 进程。
