# R26-B：0x40070000（vec 0x37/0x38）→ ISR → tid8 派发链下一段取证

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 0x40000，TBR 0xEFC00，大端，只读）
- 探针：`qemu-fr/tools/probe_r26_dev700_dispatch.py`（**42 PASS / 0 FAIL / 311 INFO / 5 STATIC**）
- 模型改动：**无**（本轮不改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` C/H，不重建，不 git）
- 工件：`results/analysis/artifacts/r26_dev700_dispatch/r26_dev700_dispatch.json`

## 1. 结论速览

1. **tid8 任务描述表复核**：表头 `0x54BFC` = `0x001C001C`（count=28，stride=0x1C）；tid8 为 k=7 行（记录 `0x54CC4`），TCB `0x68000270`、入口 `0x170A64`、栈块 `0x9F807AA4`。`0x170672`/`0x170882` **不是**任务入口。
2. **helper `0x4049E` 流程复核（R26 更正 R24 口径）**：`0x404A2 btstl #2`（掩码 0x02=bit1），`0x404A4 bne → 0x404AA` 早退；未命中时顺序 `0x404A6 ldi r13=27 → 0x404AA ret`。写块 `0x404AC`（`sth 0x40070012=0xC0` / `sth 0x4007000E=0x2083` / `stb 0x482=0x23`）在 ROM 内**无相对 call/bra/jmp 指向、无 32 位函数指针**，属独立入口，本入口静态不可达；R24「bit1=0 落写块」的推断本轮未获解码支持。
3. **派发者仍未定位**：`0x170672`/`0x170882` ROM 内无相对调用者、无 u32 指针；运行期 RAM 只读扫描（`0x68000000..0x68000600`、`0x9F580000..0x9F5A2000`）对 `{0x170672, 0x170882, 0x170A64, 0x1263E0}` **0 命中**。`0x1263E0` 为 int 0x40 内核服务包装，23 个引用站点。
4. **gate5AB0 上游**：`0x9F595AB0` 共 12 个 `ldi:32` 访问站点；唯一 GP 可解析 RMW 写者 `0x178BE8`（stb），位于大状态机 `0x17827E` 内（该函数自身亦无相对调用者）；r8 在 `0x178B96` 从 `0x9F59EED4` 装字，`0x178BE6` call:d 目标 `0x21A228`。门控站点 `0x1706C4 btstl #1`（掩码 0x01=**bit0**；R25 散文记 bit1 口径偏松，以解码为准）。
5. **自然启动复现 R25**：off/on 两组 trace 均 `14,997,492` 步（<15M，`truncated=false`）；helper 自然命中 1 次，`0x170672` 派发 0、`sta_tsk(8)@0x170866` 0、tid8 入口 `0x170A64` 0、GP 循环 0、EE68=0、TCB `0x68000270` state=0x10 dormant；ICR vec37/vec38=0x18；状态块 `0x65000000/0x65000184` 读回全 0。
6. **反事实 A（0x4F 极性，诊断激励）**：自然快照 `0x4F=0x1A`，bit1 **已为 1**；`poke-set 4F:0200` OR 幂等（本拍改 0 组），回读仍 0x1A，写块三站点全 0。清位对照 `4F:!0200` 触发成功（改 1 组，step 384889），但结束快照恢复为 0x1A，写块仍未进入；未挂 RAM watch，恢复路径不可观测（边界 §4）。
7. **反事实 B（gate5AB0 门控位，诊断激励）**：poke-on-pc 挂在门控 ldi `0x1706BE` 之后、`btstl 0x1706C4` 之前；`0x1706BE/0x1706C4` 所在 setup 函数不可达，日志无 `FR: poke` 行，gate 回读保持 0x09，`0x1706D2` 写站点 0、EE68=0。写性对照（自然命中 PC `0x4049E` 清 gate bit0）改 1 组且结束快照持久化为 0x08 → 证明 B 用例 poke 未生效是 **PC 不可达**，不是地址不可写或 poke 通道失效。

## 2. 静态取证（B3000112.bin，只读反汇编）

### 2.1 tid8 任务表与入口

- 表头 `0x54BFC`：`0x001C001C`（count=28，stride=0x1C）。
- k=7 记录 `0x54CC4`：w0=`0x68000270`（TCB），w4=`0x170A64`（入口），栈块 `0x9F807AA4`。
- `0x170672`（启动/初始化例程）与 `0x170882`（清理例程）均不在任务描述表入口列。

### 2.2 helper `0x4049E` 门控与写块

```
0x4049E  ldi:20  #0x4F, r12
0x404A2  btstl   #0x2, r12        ; 直页 0x4F，掩码 0x02=bit1
0x404A4  bne     cc=3, *4         ; bit1=1 → 0x404AA（早退）
0x404A6  ldi:8   #0x1B, r13
0x404A8  dmovh   #78
0x404AA  ret
0x404AC  ldi:8   #0x0, r13        ; ← 写块（独立入口）
0x404B0  ldi:32  #0x40070012, r0
0x404B6  ldi:8   #0xC0, r1
0x404B8  sth     r1, [r0]         ; +0x12=0xC0
0x404BA  ldi:32  #0x4007000E, r0
0x404C0  ldi:20  #0x2083, r1
0x404C4  sth     r1, [r0]         ; +0x0E=0x2083
0x404C6  ldi:8   #0x23, r0
0x404C8  ldi:20  #0x482, r12
0x404CC  stb     r0, [r12]        ; 直页 0x482=0x23
```

- 静态扫描：写块 `0x404AC` 无 ROM 相对 call/bra/jmp 目标、无 ROM 32 位指针；自然启动与所有注入用例写块三站点（`0x404B8/0x404C4/0x404CC`）命中均为 0。
- 自然启动 helper 命中点 step 384889（reglog 见 §3.2）。

### 2.3 `0x170672` / `0x170882` 派发者普查

| 普查口径 | 结果 |
|---|---|
| ROM 相对 call → `0x170672/0x170882/0x170866/0x1708F6` | 0 |
| ROM u32 函数指针 → `0x170672/0x170882` | 0 |
| 运行期 RAM 只读指针扫描（两段区间） | 0 |
| `0x1263E0`（int 0x40 包装）引用站点 | 23 |

- RAM 扫描区间：`0x68000000..0x68000600`（TCB/任务区）、`0x9F580000..0x9F5A2000`（内核对象区）；目标值集 `{0x170672, 0x170882, 0x170A64, 0x1263E0}`。
- 未排除：表项为 base+offset、16 位半字偏移或描述符间接引用（§4 边界）。

### 2.4 gate5AB0 访问站点与 RMW 写者

- 访问站点（`ldi:32` 装载 `0x9F595AB0`）：`0x1387F2 / 0x161316 / 0x1706BE / 0x178002 / 0x178BCA / 0x18983A / 0x1A024E / 0x1FDB08 / 0x217010 / 0x21A806 / 0x21CD5C / 0x246BC8`（n=12）。
- 唯一 GP 可解析 RMW 写者 `0x178BE8`（stb），位于状态机 `0x17827E`；该函数无相对调用者。r8 由 `0x178B96` 从 `0x9F59EED4` 装字；`0x178BE6` call:d → `0x21A228`。
- 门控片段：

```
0x1706BE  ldi:32  #0x9F595AB0, r0
0x1706C4  btstl   #0x1, r0        ; 掩码 0x01=bit0
0x1706C6  bne:d   cc=3, *4        ; → 0x1706CC（跳过写 EE68）
0x1706C8  ldi:8   #0x1, r4
0x1706CA  ldi:8   #0x0, r4
0x1706D2  stb     r8, r4          ; EE68 写站点（[r8]<-r4）
```

- 口径更正：`btstl` 立即数是掩码不是位号（fr_emu.py:556）；`#1`=0x01=bit0。R25 散文「bit1=0 挡住」与解码不符，已在本轮按掩码口径记录。

### 2.5 状态块 `0x65000000` / `0x65000184`

- `0x65000000` 装载站点 n=29；`0x65000184` 唯一装载站点 `0x172ECA`（vec37 ISR 内）。
- 模型未映射该状态块；所有用例快照读回全 0，ISR 状态字分流条件不可观测。

### 2.6 直页 `0x4F` 写者扩大普查

- 位操作 / 立即数寄存器间接写 `0x4F`：**0** 命中。
- `dmovb` 写 `0x4F`（base 判方向，fr_emu.py:775-790；数据来自 r13/[r13]，非立即数）：`0x332846 / 0x524354 / 0x525A84 / 0x52BA06 / 0x53CA8E`（n=5）。
- store 寻址形式普查：244,342 条；GP 相对 / 索引 / 后增量形式静态不可解析，未计入上表。

## 3. 动态实证（gdbstub 只读快照；诊断注入 / poke 仅记 INFO）

### 3.1 用例与方法

- QEMU `/home/poohfch/qemu/build-fr/qemu-system-fr`；`tick-every=10000`，`trace-insn=15,000,000`。
- 用例：`off`（无 `D300_B_DEV700`）、`on`（`D300_B_DEV700=1`）、`cfA_set`（poke `4F:0200`）、`cfA_clr`（poke `4F:!0200`）、`inj37_ctrl`（inject vec 0x37，at=2,000,000，level 0x18）、`cfB37`（inject 0x37 + poke gate）、`cfB_writectrl`（poke gate 清 bit0，无 inject）、`cfB38`（inject 0x38 + poke gate）。
- 未挂内核 RAM 字节 watchpoint；poke 写入均经既有 `-global fr-cpu.poke-*` 诊断钩子。
- 注意：translate.c 把 poke/reglog/dumpmem helper 放在匹配指令本体之后，poke 写内存发生在该 PC 指令执行完之后；reglog/dumpmem 快照同为指令执行后口径。

### 3.2 off / on 自然基线

| 指标 | off | on |
|---|---|---|
| trace 步数 / 截断 | 14,997,492 / false | 14,997,492 / false |
| ISR 0x172E9E / 0x172F2A | 0 / 0 | 0 / 0 |
| helper `0x4049E` | 1 | 1 |
| 启动 `0x170672` / sta_tsk8 `0x170866` | 0 / 0 | 0 / 0 |
| 清理 `0x170882` | 1 | 1 |
| tid8 入口 `0x170A64` / GP 循环 A/B | 0 / 0 / 0 | 0 / 0 / 0 |
| EE68 / EE64 / A106B | 0 / 0 / 0 | 0 / 0 / 0 |
| gate5AB0 / 0x4F / 0x482 | 0x09 / 0x1A / 0x03 | 0x09 / 0x1A / 0x03 |
| 影子 +0x12 / +0x0E | 0x00 / 0x00 | 0x08 / 0x00 |
| TCB `0x68000270` state | 0x10 dormant | 0x10 dormant |
| ICR vec37 / vec38 | 0x18 / 0x18 | 0x18 / 0x18 |

- reglog（`on`，post-instruction，step 384889）：`r12=0x0000004F`，`r9=0x9F59EE68`（EE68 块），`r10=0x9F595AAC`，`r11=0x9F5A31E8`，`r8=0x000000FF`，`r4=0x00000015`，`ps=0x001F0030`。
- 口径备注：`0x170882` 自然命中 1 次（前一 PC `0x17087E`，step 1584358），属启动期顺序路径；R25 记 0 为计数口径差异，本轮未把它算作 ISR 后清理。

### 3.3 反事实 A：helper `0x4F` 门控极性（诊断激励）

| 指标 | cfA_set（OR `0200`） | cfA_clr（`!0200`） |
|---|---|---|
| poke 触发 / 改了几组 | 1 行 / 0（幂等） | 1 行 / 1 |
| 结束快照 `0x4F` | 0x1A（bit1 已为 1） | 0x1A（poke 后被后续路径恢复） |
| 写块 `0x404B8/0x404C4/0x404CC` | 0 / 0 / 0 | 0 / 0 / 0 |
| 影子 +0x12 / +0x0E / 0x482 | 与 on 一致 | 与 on 一致 |

- 自然 `0x4F=0x1A`：bit1（0x02）=1，helper 走早退；OR 置位不改变任何位。
- 清位对照在 step 384889 成功改 1 组，但结束快照回到 0x1A；写块三站点仍全 0。恢复写者在无 watch 条件下不可定位（§4）。

### 3.4 反事实 B：gate5AB0 门控位 + inject vec（诊断激励）

| 指标 | inj37_ctrl | cfB37 | cfB38 | cfB_writectrl |
|---|---|---|---|---|
| inject vec | 0x37 | 0x37 | 0x38 | — |
| ISR 0x172E9E / 0x172F2A | 1 / 0 | 1 / 0 | 0 / 1 | 0 / 0 |
| helper `0x4049E` | 2 | 2 | 2 | 1 |
| poke 触发行 | 无 | 无 | 无 | 1 行（改 1 组） |
| gate5AB0 结束快照 | 0x09 | 0x09 | 0x09 | 0x08（清 bit0 持久化） |
| 启动 `0x170672` | 0 | 0 | 0 | 0 |
| EE68 写站点 `0x1706D2` | 0 | 0 | 0 | 0 |
| EE68 | 0 | 0 | 0 | 0 |

- cfB37/cfB38：poke-on-pc=`0x1706BE`（门控 ldi），`0x1706BE/0x1706C4` 所在 setup 不可达，helper 未触发；gate 未被改写，`0x1706D2` 未命中，EE68 仍 0。
- cfB_writectrl：在自然命中 PC `0x4049E` 清 gate bit0，改 1 组且结束快照持久化为 0x08，证明该内核对象块可经 poke 通道写入；B 用例未生效的根因是派发断点未变（setup 不可达），而非地址不可写。
- 上述注入 / poke 结果仅为诊断激励观测，不等同真实 D300 硬件行为或自然启动。

## 4. 边界（本轮未闭环）

- **运行期派发表未定位**：`0x170672/0x170882` 可能经 base+offset、16 位半字偏移或描述符间接表派发；本轮 RAM 扫描区间与目标值集有限，未覆盖表项编码形式。
- **gate 上游字段语义**：`0x9F59EED4`（r8 来源块）字段含义、`0x17827E` 状态机的进入条件未闭环；`0x178BE8` 调用上下文未静态展开。
- **`0x4F=0x1A` 来源**：清位后被后续自然路径恢复，恢复写者未定位；未挂 RAM watch，无法区分镜像写、运行期基址间接 store 或设备别名回读。
- **写块 `0x404AC` 入口路径**：ROM 内无静态引用，进入条件不明；自然启动与注入用例均未执行。
- **状态块未映射**：`0x65000000/0x65000184` 模型缺最小替身，ISR 状态字分流（上报 `0x172D12` / 状态==3 分支）不可观测。
- 动态零命中结论以 trace 未截断（14,997,492 < 15,000,000）为前提；注入 / poke 组不作真机链路证明。

## 5. 遗留与下一步（建议，本轮未改模型）

1. **扩大派发表扫描**：在更广 RAM 区间按 16 位偏移 / base+offset 编码形式搜 `0x170672/0x170882`，确认 tid8 启动例程的回调登记路径。
2. **gate RMW 调用上下文**：追 `0x17827E` 的进入条件与 `0x9F59EED4` 字段布局，定位 gate bit 置位条件。
3. **状态块最小替身**：评审后在模型补 `0x65000000/0x65000184` 映射，使 ISR 状态字可读、上报分支可观测。
4. **`0x4F` 写者**：随派发表定位一并排查运行期基址间接 store；如需可观测性再申请默认关诊断旋钮（本轮未加 C/H）。

## 6. 验证

- 探针：`PYTHONDONTWRITEBYTECODE=1 D300_QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr python3 -u qemu-fr/tools/probe_r26_dev700_dispatch.py` → **PASS=42 FAIL=0 INFO=311 STATIC=5**。
- 恒真断言自检：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → **0 FAIL**；新探针无新增 WARN（既有 75 条 W1 宽捕获提示不阻断）。
- 静态与动态证据分列：§2 为固件反汇编结论，§3 为 QEMU 快照 / 诊断观测；注入组未被表述为自然启动或真机行为。
- 临时目录 `/home/poohfch/d300work/r26_dev700_dispatch/` 下 `r26_disp_*` 大 trace/raw 已清理；`B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等夹具保留在 `d300work` 根目录。
