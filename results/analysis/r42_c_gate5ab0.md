# R42-C：gate5AB0（0x9F595AB0）bit0 上游置位者静态追查

- 固件：`data/B3000112.bin`（B 段基址 `0x40000`，大端；文件偏移 = VA − `0x40000`，大小 7,340,032 字节）。
- 口径：**纯静态 + 既有工件回放，0 例新 QEMU**。未启动 `qemu-system-fr`、未调用任何会运行 QEMU 的脚本/探针；不改 C/H、不重建、不下载、不刷真机、不做 git 写操作；共享文档由 Organizer 统一更新。
- 探针：`qemu-fr/tools/probe_r42_c_gate5ab0.py`；工件：`results/analysis/artifacts/r42_c_gate5ab0/r42_c_gate5ab0.json`。
- 计数：**PASS=25，FAIL=0，INFO=7，STATIC=6，local_qemu_runs=0**。

> 交付路径（WSL 绝对路径）：
> - 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r42_c_gate5ab0.py`
> - 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r42_c_gate5ab0.md`
> - 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r42_c_gate5ab0/r42_c_gate5ab0.json`

---

## 1. 结论先行

**单问：0x9F595AB0 bit0（掩码 `0x01`）的上游静态置位者——已静态闭环到任务 2 启动初始化；另发现 1 个表引用候选（含条件清位分支）。**

1. **任务 2 入口 `0x1200AC` 直线初始化直接调用 2 个 bit0 置位站点**（B 任务表 `0x54C00`，stride `0x1C`，k=1/tid2 记录的 entry 字段在 `0x54C2C = 0x1200AC`；入口到 `0x12013A` 无分支/返回，只有 call）：
   - **`0x1204AC borl #1,r10`**：`0x120484 ldi:32 r10=0x9F595AAC` → `0x1204AA add #4,r10` → `0x1204AC borl #1,r10`（置 AB0 bit0）；函数入口 `0x120472`，唯一直接调用者 `0x12013A call rel12`；条件 `0x1204A0 ldi r0=0x50000104` → `0x1204A6 btstl #2 @r0`（掩码 `0x02`=bit1），bit1=1 时 `0x1204A8 bne` 跳到 `0x1204F0` 跳过置位；bit1=0 落入置位。
   - **`0x14E6E2 borl #1,r0`**：函数 `0x14E622`；`0x14E650 ldi:32 r11=0x9F595AAC` → `0x14E6CC mov r0=r11` → `0x14E6CE/0x14E6E0 add #4,r0` → `0x14E6E2 borl #1,r0`；任务 2 在 `0x1200DA ldi:32 r12=0x14E622` → `0x1200E0 call r12` 直接调用；条件 `0x14E6C6 ldub r0,[r8]`（r8=`0x9F58F4A4`）≠0，否则 `0x14E6CA beq` 跳到 `0x14E6F2` 跳过；同一块内 `0x14E6DC` 另置 AB0 bit3（`(old&0x87)|0x08`）、`0x14E6F0` 置 AAC bit2。
2. **第三站点（表引用候选，入口未闭）**：`0x21ABC4 borl #1,r6`（函数 `0x21AB66`，`0x21AB6C ldi:32 r6=0x9F595AAC` → `0x21ABC2 add #4,r6`）；同函数 `0x21AB9A bandl #0xFE` 是**条件清 bit0** 分支。函数入口只被 ROM 中 u32 字面量 `0x272250`/`0x27225C` 引用，无 rel12 直接调用者，像表分发 handler；其分发入口与触发条件静态未闭。
3. **其余直接 AB0 写面**（`0x178BE8`、`0x21A228` 兜底分支）以掩码 `0x87` 保留 bit0，只回填 bit3/语言编号位；立即数可解析写面中 bit0 置位数量为 0（此前结论仍然成立，但不再是全貌）。
4. **自然值口径更正**：既有观察 `0x9F595AB0 = 0x09`（`results/analysis/language_blocks.md` §二）按 `0x09=0b1001` 实为 **bit0=1、bit3=1**，与任务 2 置位链一致；上一轮背景中“bit0=0”是读值笔误。故门控 `0x1706C4` 的 bit0 实际为 1（“门是开的”）；`0x1706D2` 未在自然 trace 命中是 `0x170672` 设置未进入的问题，不是 bit0 为 0 的问题。
5. **R31-B 线索核对**：`0x1204AC` 线索正确（函数入口应为 `0x120472`，`stm1/st/enter` 后 `enter` 在 `0x120476`）；R31-B 记作“未归因、基址来自缓冲指针”的 `0x14E6E2`，本轮证实其基址同样是 `0x9F595AAC +4`，是任务 2 直接调用的第二置位站；另 R31-B 未列的 `0x21AB66` 表引用 handler 也含 `0x21AB9A` 清位与 `0x21ABC4` 置位。

---

## 2. 门控链静态复核

### 2.1 0x1706C4 门控 → EE68 条件置位

| PC | 指令 | 语义 |
|---|---|---|
| `0x1706BE` | `ldi:32 r0=0x9F595AB0` | 装载门控字节地址 |
| `0x1706C4` | `btstl #1,r0` | 测 `[0x9F595AB0] & 0x01`（bit0），只置标志 |
| `0x1706C6` | `bne:d` | 非零跳转到 `0x1706CC`；延迟槽 `0x1706C8 ldi r4=1` |
| `0x1706CA` | `ldi r4=0` | 落空分支（bit0=0）：r4=0 |
| `0x1706D2` | `stb r8,r4` | `[0x9F59EE68] ← r4`（EE68 条件置 1） |

前置：`0x170674 ldi:32 r8=0x9F59EE68`（EE68 闸门字节，探针 A4 PASS）。
即：**EE68=1 的前提是 AB0 bit0 已为 1**；该链只**读** AB0，不写 AB0。自然 `AB0=0x09` 时 bit0=1 → `bne` 取延迟槽 r4=1 → 若执行到 `0x1706D2`，EE68 会写 1。

> 口径更正：既有 R22 报告把 `0x1706C4` 这道门记作 “AB0 bit1”。本轮静态复核：`0x1706C4` 为 `btstl #1`，掩码字段 `u4=1 = 0x01`，即 **bit0**。

### 2.2 helper 0x21A228 不是通用字节 RMW（探针 B 组）

静态复核 `0x21A228`：

- `0x21A228 ldi:32 r4=0x9F595AAC`（兄弟字节 AAC，非 AB0）；
- 读 AAC 取语言编号；`id ≥ 15` 走兜底分支：`0x21A240 r1=[r0]`（r0=AAC+4=AB0）、`0x21A246 and r1,0x87`、`0x21A24A or r1,0x08`、`0x21A24C stb r0,r1`；
- `<15` 分支不写 AB0。

**语义**：`AB0 = (old & 0x87) | 0x08`。掩码 `0x87` 保留 bit0/bit1/bit2/bit7，OR `0x08` 只置 bit3，**不置 bit0**。探针 B1–B4 全 PASS。

`0x21A228` 静态调用者 4 处：`0x178BE0`（`0x178BE6 call:d r12`）、`0x21A5FC`（rel12）、`0x21D730`（`0x21D736 call r12`）、`0x242E9A`（`0x242E9C call r12`）。

### 2.3 0x178BE8 语言设置写入口（探针 C 组）

位于消息 handler `0x178B92` 内：

- `0x178BCA ldi:32 r0=0x9F595AB0`；`0x178BD0 r1=old`；
- `0x178BD6 and r1,0x87`；`0x178BDE or r1,r8`（r8 = 语言编号 << 3）；
- `0x178BE0 call:d 0x21A228`（前走包装）；`0x178BE8 stb r0,r1`。

**语义**：`AB0 = (old & 0x87) | (语言编号 << 3)`。bit0/bit1/bit2 由 `0x87` 保留，**不置 bit0**。探针 C1–C3 全 PASS。

---

## 3. AB0 全静态写面普查

### 3.1 直接引用 0x9F595AB0 的 12 个站点（探针 D4）

| PC | 操作 | 掩码/宽度 | 对 bit0 | 分类 |
|---|---|---|---|---|
| `0x1387F2` | `btstl #1`（另 `btsth`） | 0x01 测试 | 否（只读） | 读测 |
| `0x161316` | `ldub` | — | 否（只读） | 读比较 |
| `0x1706BE` | `btstl #1`（EE68 门控） | 0x01 测试 | 否（只读） | 读测 |
| `0x178002` | `borh #8` / `bandh #7` | 0x80 / 0x7F | 否（位 7 / 高半字节） | 位写 |
| `0x178BCA` | RMW → `0x178BE8 stb` | `0x87` 保 bit0 | 否 | 字节 RMW 写 |
| `0x18983A` | `ldub` 比较 | — | 否（只读） | 读比较 |
| `0x1A024E` | `btstl #4`；`borh #8` / `bandh #7` | 0x04 / 0x80 / 0x7F | 否（bit2 读测、bit7 位写） | 读测 + 位写 |
| `0x1FDB08` | `ldub` | — | 否（只读） | 读 |
| `0x217010` | `btstl #1` | 0x01 测试 | 否（只读） | 读测 |
| `0x21A806` | `borl #4` / `bandl #11` | 0x04 / 0xBF | 否（bit2 位写） | 位写 |
| `0x21CD5C` | `ldub` | — | 否（只读） | 读 |
| `0x246BC8` | `ldub` | — | 否（只读） | 读 |

位写掩码口径（与 `emu/fr_emu.py` 一致）：`borl/beorl` 掩码=u4；`bandl`=u4|0xF0；`borh/beorh`=u4<<4；`bandh`=(u4<<4)|0x0F。

### 3.2 位写/字节 RMW 对 bit0 的影响

| 站点 | 指令 | 掩码 | 对 bit0 |
|---|---|---|---|
| `0x178010` | `borh #8` | 0x80 | OR 位 7，不触 bit0 |
| `0x178014` | `bandh #7` | 0x7F | AND 保留低半字节，不触 bit0 |
| `0x1A025A` | `borh #8` | 0x80 | 同上 |
| `0x1A025E` | `bandh #7` | 0x7F | 同上 |
| `0x21A814` | `borl #4` | 0x04 | OR bit2，不触 bit0 |
| `0x21A818` | `bandl #11` | 0xBF | AND 清 bit2，保留 bit0 |
| `0x178BE8` | 字节 RMW | `0x87` | 保留 bit0 |
| `0x21A24C` | 字节 RMW | `0x87` | 保留 bit0 |

探针 D3：立即数可解析直接写面中，OR/位操作把 bit0 置 1 的数量 = 0。

### 3.3 跨宽度存储（halfword/word）覆盖排查

- 普查区间 `0x9F595A80..0x9F595BFF`，共 643 个立即数装载站点、1425 条窗口内写操作记录。
- 可解析基址 + 宽度（1/2/4）与 AB0 区间 `[0x9F595AB0, 0x9F595AB1)` 相交的 halfword/word 存储：**0**（探针 D3b）。
- `dmov` 直接寻址（dir8/dir9/dir10，最大 4092 偏移）远小于 SDRAM 地址，已排除。

### 3.4 计算基址（AAC+4）bit0 写面普查（探针 S 组，关键新增）

按 `ldi:32 rX=0x9F595AAC` → 别名 `mov` → `add #4` → `borl/bandl #bit0` 全镜像扫描，得到 **3 个 bit0 置位站点 + 1 个条件清位站点**：

| 站点 PC | 指令 | 所属函数 | 调用来源 | 条件 | 入口闭环状态 |
|---|---|---|---|---|---|
| `0x1204AC` | `borl #1,r10` | `0x120472`（`stm1/st/enter`） | `0x12013A call rel12`（任务 2 `0x1200AC` 直线序列） | `0x1204A0 ldi r0=0x50000104`→`0x1204A6 btstl #2 @r0`（bit1=0 落入；bit1=1 → `0x1204F0` 跳过） | **闭环到任务 2 入口** |
| `0x14E6E2` | `borl #1,r0` | `0x14E622`（`stm1`） | `0x1200DA ldi r12=0x14E622`→`0x1200E0 call r12`（任务 2 直线序列） | `0x14E6C6 ldub r0,[r8]`（r8=`0x9F58F4A4`）≠0；`0x14E6CA beq 0x14E6F2` 跳过 | **闭环到任务 2 入口** |
| `0x21ABC4` | `borl #1,r6` | `0x21AB66`（叶函数，`ret:d@0x21ABCC`） | 无 rel12 caller；u32 字面量引用 `0x272250`、`0x27225C` | `0x21AB96`/`0x21ABC0` 对比 `0x9F5BE1F0` 的分支 | **候选：表分发 handler，入口未闭** |
| `0x21AB9A` | `bandl #0xFE,r6` | `0x21AB66` | 同上 | `0x21AB94 cmp` 相等分支（`bne` 跳过） | 同上；**条件清 bit0** |

任务 2 上游证据：

- B 任务表基址 `0x54BFC` 头 `0x001C001C`；记录区 `0x54C00`，stride `0x1C`。k=1（tid2）记录在 `0x54C1C`：TCB `0x68000168`，w3=`0xC0000000`，entry 字段位于 `+0x10 = 0x54C2C`，值 `0x1200AC`。
- `0x1200AC stm1 / 0x1200AE st / 0x1200B0 enter`；`0x1200AC..0x12013A` 只有 call（`0x1200D0..0x120138` 一系列 `call r12`，含 `0x1200E0` 调用 `0x14E622`，`0x12013A call rel12=0x120472`），无分支/返回/jmp（探针 S6 PASS）。
- `0x1200E0` 对应 `0x1200DA ldi:32 r12=0x14E622`（探针 S7 PASS）；`0x12013A` 是 `0x120472` 的唯一 rel12 caller（探针 S5 PASS）。
- 因此静态上只要任务 2 进入并顺序执行初始化，两站必被调用；`0x14E6E2` 还受 `u8[0x9F58F4A4]≠0` 条件门控，`0x1204AC` 受 `[0x50000104]` bit1 门控。自然值 `0x09`（bit0=1）与任务 2 置位链一致。
- 另：`0x21AB66` 函数内 `0x21AB98 add #4,r6`→`0x21AB9A bandl #0xFE` 为清 bit0 分支，`0x21ABC2 add #4,r6`→`0x21ABC4 borl #1` 为置位分支；`0x21AB6C` 为 `ldi:32 r6=0x9F595AAC`。该函数无 prologue/无 rel12 caller，仅作为表项（`0x272250`/`0x27225C`）被引用，需动态/事件表进一步确认入口。

---

## 4. 状态机与分派表可达性

### 4.1 分派表 `0x1CA6C0`（探针 E 组）

`(code-word, handler)` 对共 22 项，本轮相关两项：

| code | handler | 说明 |
|---|---|---|
| `0xFC810000` | `0x178B92` | 语言设置消息 handler（含 `0x178BE8` AB0 RMW 写回） |
| `0xFD800000` | `0x17827A` | 状态机入口（`0x17827E enter` 位于其体内） |

- 探针 E3：表基址 `0x1CA6C0` 在 ROM 内**无 32 位字面量引用**；dispatcher 入口静态不可见。
- `0x17827A` 体内装载 `r10=0x9F595AAC`、`r11=0x9F596EC6`、`r12=0x9F59EED4`，未静态解析到 AAC/AB0 写。

### 4.2 目标 PC 的 ROM 引用面（探针 F 组 / JSON `references`）

| 目标 PC | ROM 内 32 位字面量引用 | 备注 |
|---|---|---|
| `0x17827E` | 无 | 位于 `0x17827A` handler 体内 |
| `0x17827A` | `0x1CA6D4` | 分派表项 |
| `0x178B92` | `0x1CA6DC` | 分派表项 |
| `0x178B8A` | `0x1782D0`、`0x1782F0` | `0x17827A` 体内条件跳转目标 |
| `0x178BE8` | 无独立字面量 | handler 体内 stb |
| `0x17066E` | `0x175484`、`0x175490` | 序列 `ldi r12,0x17066E` + `call:d`，调用站 `0x175488` / `0x175494` |
| `0x170672` | 无 | 静态调用者为 0（沿用 R22） |
| `0x21A228` | `0x178BE2`、`0x21D732`、`0x242E9C` | 加 rel12 调用站 `0x21A5FC`，共 4 处 |

- 线性 rel12 扫描受 ROM 数据/表块解码失步影响，只作旁证；寄存器调用以 `ldi:32 + call` 序列为准。
- `0x170672 / 0x170882` 静态无调用者，属运行期回调/消息表派发对象（沿用 R22）。

---

## 5. 既有工件回放（探针 G 组）

- 回放范围：`results/analysis/artifacts/**/*.json`、`~/d300work/ctx_*.json`、`gate_*.log`、`ctx_*.log`（本地仓库口径）。
- 命中既有 JSON **13 份**：`language_blocks`、`language_switch`、`r20_key_flag12/static_r20`、`r22_key_flag12`、`r26_dev700_dispatch`、`r27_dev700_upstream`、`r28_dev700_state3`、`r29_dev700_state3_dyn`、`r30_dev700_gate_writers`、`r31_dev700_entry`、`r33_dev700_walker`、`r34_dev700_walker_dyn`、`r35_walker_table`。
- `~/d300work` 的 `ctx_*.json/log`、`gate_*.log` 命中 **0**（无 RAM 快照或本轮 trace 日志）。

### 5.1 观测到的自然值（旧观察，非本轮动态快照）

| 地址 | 值 | 来源 | 备注 |
|---|---|---|---|
| `0x9F595AB0` | `0x09` | `results/analysis/language_blocks.md` §二（step 1.4M RAM 旧观察） | `0x09=0b1001`：**bit0=1、bit3=1**。与任务 2 的 `0x1204AC`/`0x14E6E2` 置位链一致；此前“bit0=0”系读值口径笔误。门控 `0x1706C4` 实际应走 `bne`→r4=1（EE68 门开）。 |
| `0x9F595EE68` | — | 本轮无动态观测 | EE68 写点 `0x1706D2` 未在自然 trace 命中，问题在 `0x170672` 设置未进入，不在 bit0。 |

- 既有 JSON 未记录任何对 AB0 的写 PC、写值或 watch 命中。

---

## 6. 未闭环面（OPEN）与候选

### 6.1 静态剩余问题

1. 任务 2 (`0x1200AC`) 运行期是否确实执行到 `0x1200E0`/`0x12013A`（有 `0x1200AC` entry=1 的旧自然证据，但两站 PC 未直接计数）；`[0x50000104]` bit1 与 `u8[0x9F58F4A4]` 运行期取值未知。
2. `0x21AB66` 表引用 handler（`0x21ABC4` 置位 / `0x21AB9A` 清 bit0）的分发入口、表结构 (`0x272250`/`0x27225C`) 与触发条件未闭合。
3. 除上述计算基址外，R13/R14/R15 相对位移写、寄存器间接结构写、块拷贝/memset/模板初始化、RAM 回调槽/消息表回填等不可解析写面仍为候选。
4. 分派表 `0x1CA6C0` dispatcher 入口未定位；`0x170672/0x170882` 静态调用者为 0（沿用 R22）。

### 6.2 对任务问题的影响

- “gate5AB0 bit0 上游置位者”不再 OPEN：静态已闭环到 B 任务表 k=1（tid2）`0x1200AC` 的直线初始化，两个直接置位站 `0x1204AC` 与 `0x14E6E2`；第三站 `0x21ABC4` 作为表引用候选记录。
- 自然 `0x09` 的 bit0=1 说明该门在旧样本中是开的；后续若继续追 `0x1706D2` 为何未命中，应转向 `0x170672/0x170882` 的派发/进入条件，而非继续找 bit0 置位者。

---

## 7. 遗留：建议下一轮动态 watch（本轮不执行）

由 Organizer 串行在可用 QEMU 环境挂只读 watch/trace，记录：

- 任务 2 上游：`0x1200AC` 进入次数、`0x1200E0`/`0x12013A` 调用命中、`0x1204AC`/`0x14E6E2` 命中与写值；
- 条件读值：`[0x50000104]` 字节、`u8[0x9F58F4A4]` 字节；
- 候选 handler：`0x21AB66` 进入次数与 `0x21AB9A`/`0x21ABC4` 分支命中，若需追其入口则查 `0x272250`/`0x27225C` 引用表（可能为任务/事件分发表）；
- 原直接写面：`0x1706C4`(读)、`0x178BE8`、`0x21A228`、`0x178010/14`、`0x1A025A/5E`、`0x21A814/18`、EE68 (`0x9F59EE68`)、AAC (`0x9F595AAC`)、分派表 `0x1CA6C0` 命中次数。
- 拿到写 PC 后回 ROM 反查所属函数、调用者与进入事件；本轮不启动 QEMU、不产生 trace/快照。

---

## 8. 复现命令与清理

```bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r42_c_gate5ab0.py
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r42_c_gate5ab0.py
```

- 退出码：0=PASS，1=FAIL，2=环境/用法错误；本轮退出 0。
- 计数：`PASS=25 FAIL=0 INFO=7 STAT=6 local_qemu_runs=0`（含 S1–S8 计算基址链检查）。
- 本轮临时文件：`/tmp/r42_c_*`（已删），`qemu-fr/tools/__pycache__/probe_r42_c_gate5ab0*.pyc`（已清）。
- `~/d300work` 保留既有 `B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件；本轮未在该目录新增 trace/探针工作目录。
- 未修改：`KNOWN_ISSUES.md`、`README.md`、`README*`、`docs/*`、`gate_all.sh`、既有探针；未动 `qemu-fr/hw/fr`；未碰 `probe_r42_a*` / `probe_r42_b*`。