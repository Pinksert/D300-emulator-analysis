# Round 37-A（aux_guard_writer）：0x8424 自然值采样与写者静态普查

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 `0x40000`，版本串 `Ver.1.12 `，探针 P0 只读复核）
- 探针：`qemu-fr/tools/probe_r37_aux_guard_writer.py`
- 工件：`results/analysis/artifacts/r37_aux_guard_writer/r37_aux_guard_writer.json`
- 口径：**1 例无 poke 自然启动**（无写者激励）；静态 A/B 段只读反汇编。未改 C/H、未重建 QEMU、未下载、未做 git 写操作；R31 `r31_nat` 工件只读复用为无 poke 对照。

## 结论（先行）

1. **自然启动例下守卫字节 `0x8424` 的自然值 = `0x00`**：reader 时刻 dumpmem 窗 `0x8400` blob 偏移 `0x24` = `0x00`；启动后末态 gdbstub 回读 `0x8424` = `0x00`。自然例 trace `10,826,069` 步，`truncated=False`（< 15,000,000 步上限），boot tick=800。
2. **`0x8424` 的固件写者站点静态普查：直接立即数基址、写宽覆盖该字节的站点 = 0（A/B 两段均 0）**。表内记录按行 stride `0x50` 存放，写这类记录的存储站点基址为 `0x8400 + 行索引×0x50`，运行期在 `mul/add` 后得到；回溯窗口内静态不可回收，故**具体置 1 写者的 PC / 指令 / 写入条件本轮未闭环**，列为遗留。
3. 与 R36-A poke 例对照：poke 例 reader 时刻 `0x8424=0x01`、末态 `0x01`；自然例 `0x00`。poke 例是单变量诊断激励，不代表自然启动或真机时序。

## 1. 自然例动态采样（1 例 QEMU，无 poke）

reader 现场（reglog 命中 1 次，固定解析器 `ps<-g2, rK<-g(3+K)`）：

| 项 | 值 | 说明 |
|---|---|---|
| reader PC | `0x1A1B98` `ldub r0,[r10]` | bs=`0x200`，r13 寻址族，有效地址 = `r13 + r10` |
| `ps` | `0x1F0034` | 状态字 |
| `r13` | `0x24` (36) | 基址 |
| `r10` | `0x8400` (33792) | 索引/基址寄存器 |
| `guard_addr` | `0x00008424` | `r13 + r10`，与 R36-A 寄存器侧译码一致 |
| `r3` | `0x200` (512) | |
| `r4` | `0x0` | |

字节采样（`0x8420..0x8427`，reader 时刻 / 末态）：

| 地址 | reader 时刻 | 末态回读 |
|---|---|---|
| `0x8420` | 0 | 0 |
| `0x8421` | 0 | 0 |
| `0x8422` | 0 | 0 |
| `0x8423` | `0x98` (152) | `0x98` (152) |
| **`0x8424`** | **`0x00`** | **`0x00`** |
| `0x8425` | 0 | `0x30` (48) |
| `0x8426` | 0 | `0x20` (32) |
| `0x8427` | 0 | 0 |

链路站点可达性（自然例，trace 命中计数）：`gate_1A1B08` 1、`chain_1A378E` 1、`chain_1A363A` 1、`chain_1A37CA` 1、`chain_1A1C16` 1、`chain_1A1DEE` 1、`chain_1A1E80` 1、`chain_1A3898` 1、`chain_1A3916` 1。该可达性是下游访问序，不作为守卫字节取值的证据。

## 2. 静态写者普查（A/B 段只读反汇编）

口径同 R36-C proto 普查：存储指令集合 `stb/sth/st` + RMW（`bandl/bandh/borl/borh/beorl/beorh`）+ 位测试（`btstl/btsth`）；基址回收仅认回溯 12 条内的 `ldi:32/ldi:20/ldi:8`，`mov`/寄存器传递/内存载入一律记为不可回收。写宽覆盖判定：`stb` 命中 `0x8424`；`sth` 命中 `0x8423/0x8424`；`st` 命中 `0x8420..0x8427`。

| 段 | 直接立即数基址写站点 | 不可回收存储站点 | `0x8400` 行基址装载 | 字面量命中 |
|---|---|---|---|---|
| A（基址 `0x80000`） | 0 | 17,854 | 1 | 7 |
| B（基址 `0x40000`） | 0 | 260,337 | 121 | 979 |

- **直接寻址 `0x8424` 的站点：0**；写宽覆盖它的 16/32 位站点：0。
- **字面量池**：未发现 32 位指针字 `0x8424`；16 位扫描命中项多为数据表字节偏移，非指针（明细见 JSON `static.census.*.literals`）。
- **行记录写者族**：R31 工件记录 ch0 描述字 `0x8400=0x60000000`、ch1 `0x8450=0x61000000`，行 stride `0x50`；`0x8424 = 行 0 + 0x24`。这类记录的写入由 `ldi:32 #0x8400` → `mul 行索引` → `add` 合成基址后经寄存器间接存储；回溯窗口 12 条内直接命中 `0x8400` 同址寄存器的 near_base 站点 B 段 10 条（JSON `static.census.B.near_base`，总计数 `near_base_total`），它们是同属一行记录写者族的邻近样本，**不等价于 `0x8424` 的定点写者**。
- reader 簇静态译码（`0x1A1B14..0x1A1B1E`）：`0x1A1B14 ldi:32 r10=0x8400`；`0x1A1B1A mov r4,MDL(rs1=5)`；`0x1A1B1C add r10,r4`；`0x1A1B1E mov r4,r9`；`0x1A1B98 ldub`；`0x1A1B9A cmp r0,#1`；`0x1A1B9C bne:d rel9=6 -> 0x1A1BAC`。

## 3. 边界与验证条件

- 本轮未开被动内存写 watch：R31/R35 已记录，在低 SDRAM（`0x8400` 区）挂写 watch 会把早期读 diverted 到全零影子区，guest 在到 gate 前停滞（watchb 200,736 步，gate/body 0 命中）。故 `0x8424` 的定点写者无法在不污染低 RAM 的前提下用既有 watch 模型动态复核。
- 静态不可回收类别（A 17,854 / B 260,337）不能纯静态排除对 `0x8424` 的写入；其中是否含置 1 站点，需后续不污染低 RAM 的写记录手段（固件侧断点、可重放工件前后比对）补齐。

## 4. 遗留

1. **`0x8424` 置 1 的写者 PC / 指令 / 写入条件**：未闭环。静态无直接站点；寄存器间接、运行期合成基址的存储站点静态不可回收。需在不污染低 SDRAM 的前提下复核。
2. 兄弟字段 `0x8423`（reader/post 均 `0x98`）、`0x8425`（post `0x30`）、`0x8426`（post `0x20`）的字段含义本轮未解析。
3. `r3=0x200` 与行选择（MDL / `orig_r4*0x50`）的对应关系本轮未复核，沿用 R34/R35 静态口径。

## 5. 复现与校验

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r37_aux_guard_writer.py
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r37_aux_guard_writer.py
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

- `py_compile`：通过。
- 断言审计：0 FAIL；既有 75 条 WARN 维持，本探针无新增 WARN。
- 探针退出码 0；汇总 `PASS=5 FAIL=0 INFO=8 STATIC=5`，本地 QEMU 1 例。

## 6. 产物（WSL 绝对路径）

- 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r37_aux_guard_writer.py`
- 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r37_aux_guard_writer.md`
- 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r37_aux_guard_writer/r37_aux_guard_writer.json`

## 7. 清理情况

- 探针临时工作目录 `/home/poohfch/d300work/r37_aux_guard_writer` 由探针 `shutil.rmtree` 自删；本轮 stdout 日志 `/home/poohfch/d300work/r37_probe_stdout.log` 已手动清理。
- `B3000112.bin` 夹具、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件保留未动；未删除或改动其他轮次文件。
