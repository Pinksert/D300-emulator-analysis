# Round 39-C（aux_fields_rw）：`0x8423 / 0x8425 / 0x8426` 三字节读写闭环与填充写者定位

- 日期：2026-12-26
- 固件：`data/B3000112.bin`（B 段基址 `0x40000`，版本串 `Ver.1.12 `，探针 P0 只读复核）；A 段 `data/A3000111.bin`（基址 `0x80000`）只读静态普查
- 探针：`qemu-fr/tools/probe_r39_aux_fields_rw.py`
- 工件：`results/analysis/artifacts/r39_aux_fields_rw/r39_aux_fields_rw.json`（84,708 字节，<1MB）
- 口径：**纯静态（本地 QEMU 0 例）**；动态观测值全部继承 R37 自然例 `r37_nat` 工件，未本轮动态采样。未改 C/H、未重建 QEMU、未下载、未做 git 写操作。

## 结论速览

**PASS=11，FAIL=0，INFO=1，STATIC=5；本地 QEMU 运行 0 例。**

1. **行公式沿用 R38-C（静态可证）**：行基址 `0x8400 + orig_r4*0x50`；行内偏移由 `r13` 携带，有效地址 `r13 + rj`（r13 寻址族，load `bs=0x0000/0x0100/0x0200`，store `bs=0x1000/0x1100/0x1200`，对照 `emu/fr_emu.py` 取数/存数分支）。
2. **三字节读写静态普查**：
   - 纯 `@Rj` 直接立即数基址写站点覆盖 `0x8423/25/26`：**A=0，B=0**（S4 实测）。
   - 可回收行基址读者 B=110（沿用 R38）；按 `r13` 立即数在回溯 12 条内命中 `0x23/0x25/0x26` 的读者 **A=0，B=0**——三字节的定点读者静态未回收。
   - 不可回收存储站点 A=7,168 / B=33,524（本探针口径，含 `stb/sth/st`），不能纯静态排除其他写入路径。
3. **填充写者已静态回收（条件填充块 `0x1A3C6A..1A3CA2`，ret:d `0x1A3C68`）**：
   - `0x1A3C8E` `stb r0,[r4]`：`r13=0x25`（`1A3C8A ldi:8 r13,#0x25`），`r0=0x30`（`1A3C8C ldi:8 r0,#0x30`）→ 写 `row+0x25 = 0x30`。
   - `0x1A3C96` `stb r0,[r4]`（`1A3C94 bra:d` 延迟槽）：`r13=0x26`（`1A3C92 ldi:8 r13,#0x26`），`r0=0x20`（`1A3C90 ldi:8 r0,#0x20`）→ 写 `row+0x26 = 0x20`。
   - 数值与 R37 自然例末态 `0x8425=0x30`、`0x8426=0x20` 一致；块内受两条守卫比较控制（见 §4）。**执行时序未在自然例工件上复核**，属「静态匹配 + 数值吻合」，不等同于动态闭环。
4. **位段含义：未证（undetermined）**。未发现 `cmp/band/bor/beor/btst` 对 `0x98/0x30/0x20` 做子位段掩码或位测试；`0x30=00110000`、`0x20=00100000` 共享 bit4、`0x98=10011000` 置 bit7/4/3，仅为二进制层面观察，不作为字段含义断言。

## 1. 三字节读写闭环表

观测值继承 R37 自然例（reader 时刻 / 启动后末态 gdbstub 回读），非本轮动态采样：

| 行内偏移 | 地址 | reader 时刻 | 末态 | 定点读者（静态回收） | 纯 `@Rj` 直接写者 | 回收的填充写者 |
|---|---|---|---|---|---|---|
| `0x23` | `0x8423` | `0x98` (152) | `0x98` (152) | 未回收 | 0 | 无（值未变，写者不在本块） |
| `0x25` | `0x8425` | `0x00` | `0x30` (48) | 未回收 | 0 | `0x1A3C8E` stb，值 `0x30` |
| `0x26` | `0x8426` | `0x00` | `0x20` (32) | 未回收 | 0 | `0x1A3C96` stb，值 `0x20`（延迟槽） |

已知记录在案的读者（R38-C）：`0x1A1B98 ldub r0,[r10]` 读 `0x8424`（`r13=0x24`）；旁证读者 `0x1A452E ldub r0,[r0]` 读 `row+0x46`。二者均不覆盖上表三字节。

## 2. 寻址族与静态普查口径

- **r13 族**：EA = `r13 + rj`；`r13` 在回溯 12 条内由 `ldi:8/20/32` 置立即数，记 `r13_how`；`mov`/寄存器传递记不可回收。
- **纯 `@Rj` 族**：EA = `rj`；基址回溯 12 条内 `ldi:32/20/8` 才回收。
- **r14 disp 族**：EA = `r14 + disp*width`；本普查记录 disp 字段，未在目标偏移命中。
- 写宽：`stb` 1 字节、`sth` 2 字节、`st` 4 字节；RMW（`bandl/bandh/borl/borh/beorl/beorh`）与位测试（`btstl/btsth`）一并计入不可回收类别。
- 段规模：A 段指令 233,072 条（基址 `0x080000`）；B 段指令 3,543,642 条（基址 `0x040000`）。

## 3. 静态读者

- B 段可回收至 `0x8400..0x84BF` 行基址的负载指令 110 条（R38-C 口径，JSON `static.census.B.row_loads`）；其行内偏移由 `r13`/调度形式携带，本轮按回溯窗口内 `r13` 立即数逐条比对，命中 `0x23/0x25/0x26` 的为 0。
- 三字节定点读者是否存在于不可回收类别（寄存器传递/内存载入基址），本轮静态未闭环。

## 4. 填充写者块 `0x1A3C6A..1A3CA2`（静态回收）

块内行基址合成（与 R38-C 主帧同一公式）：

| PC | 译码 | 作用 |
|---|---|---|
| `0x1A3C6C` | `ldi:8 r0,#0x50` | 行 stride = 80 |
| `0x1A3C6E` | `mul r0,r4` | `MDL = 0x50*r4_old` |
| `0x1A3C70` | `mov r0,MDL`（rs1=5） | `r0 = MDL` |
| `0x1A3C72` | `ldi:32 r4,#0x8400` | 表基址 |
| `0x1A3C78` | `add r4,r0` | `r4 = 0x8400 + 0x50*r4_old` |

守卫条件（先读后判，命中才进入填充）：

| PC | 译码 | 守卫 |
|---|---|---|
| `0x1A3C7A` | `ldi:8 r13,#0x41`；`0x1A3C7C ldub r0,[r4]` | 读 `row+0x41` |
| `0x1A3C7E` | `cmp r0,#0`；`0x1A3C80 bne:d` | 非 0 跳过填充 |
| `0x1A3C82` | `ldi:8 r13,#0x28`；`0x1A3C84 lduh r0,[r4]` | 读 `row+0x28`（16 位） |
| `0x1A3C86` | `cmp r0,#1`；`0x1A3C88 bne:d` | 非 1 跳过填充 |

填充写入：

| PC | 译码 | 写入 |
|---|---|---|
| `0x1A3C8A` `ldi:8 r13,#0x25`；`0x1A3C8C ldi:8 r0,#0x30`；`0x1A3C8E stb r0,[r4]` | r13 族存数（`bs=0x1200`） | `row+0x25 = 0x30` |
| `0x1A3C90` `ldi:8 r0,#0x20`；`0x1A3C92 ldi:8 r13,#0x26`；`0x1A3C94 bra:d`；`0x1A3C96 stb r0,[r4]` | r13 族存数（`bs=0x1200`），`0x1A3C96` 为分支延迟槽 | `row+0x26 = 0x20` |

块内后续还有 `0x1A3C98 stb r0=0xC5`、`0x1A3C9C ldi:8 r0,#0xC4` 等其他偏移写入，不属于本轮三字节。

**证据强度标注**：以上为静态译码 + 立即数回溯；末态数值与 R37 自然例吻合，但块的实际进入条件、行号取值与执行时刻未在既有自然例 trace 上复核（低 RAM 写 watch 会污染影子区，沿 R31/R35/R37 遗留）。R38-C 记录的 B 段 10 条行族邻近存储站点（`0x04080A/0x040820/0x1A23C2/0x1A2436/0x1A2DA8/0x1A2F24/0x1A3028/0x1A31C4/0x1A35CE/0x1A3C8E`）仍作为其他潜在写者族保留在工件 `filler_writer_candidates`，其中 `0x1A3C8E` 即本块 `0x25` 写者。

## 5. 位段含义（未证）

- 扫描 B 段全部译码指令：立即数 `0x98` 出现 122 次、`0x30` 出现 1,010 次、`0x20` 出现 1,173 次（多为通用立即数，工件 `immediate_constant_hits` 截前 50）；RMW/位测试站点合计 40,024 条。
- 未在目标字段邻近指令中定位到把 `0x98/0x30/0x20` 分解为子位段的 `band/bor/beor` 掩码或 `btst` 位测试。**结论：位段归属（状态位/计数/标志位）未闭环**；二进制观察：`0x30 & 0x20 = 0x20`（共享 bit4），`0x98` 置 bit7/4/3，不构成字段语义断言。

## 6. 遗留（未闭环，不编造）

1. **三字节定点读者**：`0x8423/25/26` 的负载站点未在可回收类别内回收；不可回收基址（寄存器传递/内存载入）类别未排除读者。
2. **`0x8423=0x98` 的写者**：reader 与末态均为 `0x98`，值未变；其首次写入（或初始化）路径未定位，不在本回收块。
3. **填充块执行时序**：守卫条件 `row+0x41==0`、`row+0x28==1` 的自然触发路径、块入口调用点与行号取值，需在不污染低 SDRAM 的前提下动态复核（本任务 0 例 QEMU）。
4. **其他写入路径**：不可回收存储站点 A=7,168 / B=33,524 不能纯静态排除对三字节的写入。
5. **位段语义**：见 §5。

## 7. 复现与校验

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r39_aux_fields_rw.py
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r39_aux_fields_rw.py
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

- `py_compile`：通过；探针退出码 0；汇总 `PASS=11 FAIL=0 INFO=1 STATIC=5`，本地 QEMU 0 例。
- 断言审计：本探针 `probe_r39_aux_fields_rw.py` 无新增 FAIL/WARN；工具目录内既有的 `probe_r39_vec19_source.py` 7 条 V1 FAIL 属另一轮次探针，非本轮产物，未改动。

## 8. 产物（WSL 绝对路径）

- 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r39_aux_fields_rw.py`
- 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r39_aux_fields_rw.md`
- 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r39_aux_fields_rw/r39_aux_fields_rw.json`

## 9. 清理情况

- 本轮纯静态，未启动 QEMU、未创建探针工作目录；`/tmp/r39_inspect.py`、`/tmp/r39_dec.py`、`/tmp/r39_dec2.py`、`/tmp/r39_fn.py`、`/tmp/r39_json.py` 为分析临时脚本，结束后已删除。
- `B3000112.bin` 夹具、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件保留未动；未删除或改动其他轮次文件；无残留 `qemu-system-fr` 进程。
