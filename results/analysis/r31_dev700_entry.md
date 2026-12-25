# R31-B（tag=dev700_entry）：B 段入口普查、gate5AB0 bit0 上游置位者与诊断反事实边界

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 0x40000，TBR 0xEFC00，大端，只读，7,340,032 字节）；对照 `data/A3000111.bin`（基址 0x80000）
- 探针：`qemu-fr/tools/probe_r31_dev700_entry.py`（可重复运行；默认结束清理自己的 work 目录，`--keep` 保留，`--no-long` 跳过长窗）
- 工件：`results/analysis/artifacts/r31_dev700_entry/r31_dev700_entry.json`
- 本轮不改任何 C/H、不重建、不下载、不做 git 写操作；gdbstub 全程只读快照，诊断 poke 仅基线一例并显式标注。

## 口径边界

- 静态 ROM 反汇编可证 → `check`；观测 / 零命中 → `info`；静态证据 → `STATIC`；动态不可用记 PENDING，不计 FAIL。
- 静态恢复口径：立即数基址装载（ldi:32/ldi:20，回溯窗口 12 条）± 位移、RMW 位操作与字节掩码；基址为计算/传递寄存器、回溯窗口内无 ldi 装载的站点单列"未回收/未归因"，不强行归因到 AB0。
- 位操作掩码语义对照 `qemu-fr/target/fr/insns-impl.c:726-801`：`bandl` 掩码=u4|0xF0，`bandh`=(u4<<4)|0x0F，`borl/beorl`=u4，`borh/beorh`=(u4<<4)&0xFF；`btstl/btsth` 为只读位测试（`fr_bit_test`，无 store），不计写者。
- 动态为 QEMU 只读快照，不等同自然启动真机；零命中结论均以 trace steps < limit（基线 15,000,000、长窗 40,000,000）未截断为前提。
- 反汇编模块：`emu/fr_emu.py`；svc 名表：`qemu-fr/tools/svc_table.py` + `data/realos-systemcalls.properties`。

## 结论速览

| # | 结论 | 证据类型 |
|---|------|---------|
| 1 | `0x17827E` 不是独立入口：它是 `0x17827A` 函数序言（`stm1 #0xF0` → `st Rs2,[r15-]`）之后的 `enter #7` 续点；ROM 内相对 call、间接 call、B/A u32、任务表、TBR、8B 描述符表全部 0 命中。 | STATIC 普查 |
| 2 | 真正序言起点 `0x17827A` 与 `0x178B92` 各只在 8B 描述符表 `0x1CA6B0`（stride 8）出现一次；其余进入路径（运行期回调槽 / RAM 函数指针 / 未展开间接调用）静态未定位。 | STATIC 普查 |
| 3 | gate5AB0（`0x9F595AB0`）共恢复 7 个写站点、4 个 btst 只读测试点；**绝对（ldi 直接恢复）bit0（掩码 0x01）置位站点 n=0**；唯一 bit0 置位点是计算基址手工解码 `0x1204AC`（r10=0x9F595AAC +4 → AB0，`borl #1`，func 0x120476）。 | STATIC 反汇编 |
| 4 | `0x21A228` 复核为 AB0 字节 RMW，回写目标是 **AB0（不是邻字节 AB4）**；其掩码 0x87|0x08 保留 bit0、置 bit3，自身不置位 bit0。 | STATIC 反汇编 |
| 5 | `0x1706C4` `btstl #1` 为只读测试 AB0 bit0，**不写 AB0**；`0x1706D2` 把 bit0 旧值镜像到 EE68。更正 R30 把 btstl 当作"测试并置 1"的口径。 | STATIC 反汇编 |
| 6 | 另一相对站点 `0x14E6E2`（`borl #1`，func 0x14E620）基址来自 ldub/ld 缓冲指针链，静态不可归因到 AB0，单列为 relative_unresolved，不计入 AB0 写者。 | STATIC 普查 |
| 7 | 自然基线 14,997,492 步、长窗 39,993,673 步，均未截断；12 个观测 PC 两例全部 0 命中；AB0=0x09，tid8 TCB state=0x10 dormant，6500 状态块全 0。 | 动态只读快照 |
| 8 | 诊断 poke（仅基线一例）：M 包 resp OK，old=0x09 → new=0x09（bit0 已为 1，poke 为 no-op）；非自然启动、非真机观测，不充反事实结论。 | 动态诊断（标注） |

## 1. 入口普查（三目标）

### 1.1 普查命中矩阵

| 目标 | 相对 call | 间接 call（ldi 恢复） | B 段 u32 | A 段 u32 | 任务表 | TBR | 8B 描述符表 | 低 16 位 u16（仅计数） |
|------|----------|----------------------|----------|----------|--------|-----|------------|----------------------|
| 0x17827E（T1 续点） | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| 0x17827A（T1 序言起点） | 0 | 0 | 1（0x1CA6D4） | 0 | 0 | 0 | 1（0x1CA6D0，key 0xFD800000） | 8 |
| 0x178B92（T2 手工序言入口） | 0 | 0 | 1（0x1CA6DC） | 0 | 0 | 0 | 1（0x1CA6D8，key 0xFC810000） | 9 |

- 任务表：表头 `0x54BFC`，count=28，stride 0x1C；记录 `0x54C00`，entry 字 +0x10、栈顶 +0x14；三目标 0 命中。
- TBR 槽：`TBR+(255-vec)*4`；三目标 0 命中。
- 低 16 位 u16 候选静态不可解码，仅计数，不作为入口证据。

### 1.2 序言/续点反汇编

**T1 `0x17827A`（序言起点），`0x17827E` 为续点：**

| PC | 指令 | 说明 |
|----|------|------|
| 0x17827A | stm1 #0xF0 | 帧保存序言 |
| 0x17827C | st Rs2,[r15-] | 压栈 |
| 0x17827E | enter #7 | 栈帧建立；`0x17827E` 即此条入口，非函数起点 |

**T2 `0x178B92`（手工序言入口）：**

| PC | 指令 | 说明 |
|----|------|------|
| 0x178B90 | ret | 属上一函数返回 |
| 0x178B92 | st R8,[r15-] | T2 序言起 |
| 0x178B94 | st Rs2,[r15-] | 压栈 |

**兄弟函数 A `0x175A82`（gate 等待叶子）：** `0x175A80 ret` → `0x175A82 st Rs2,[r15-]` → `0x175A84 enter #1`；T2 体内 `0x178BA4` 间接 call 目标即此地址。
**兄弟函数 B 续点 `0x175AE2`：** `0x175AE0 stm1 #0xC0` → `0x175AE2 st Rs2,[r15-]` → `0x175AE4 enter #1`；ROM 内 direct/indirect 调用者 0、u32 指针 0，非入口。

### 1.3 8B 描述符表（基址 `0x1CA6B0`，stride 8，14 条）

| 表项 | key | 指针 |
|------|-----|------|
| 0x1CA6B0 | 0xFC590000 | 0x178156 |
| 0x1CA6B8 | 0xFC5A0000 | 0x1781C8 |
| 0x1CA6C0 | 0xFC5B0000 | 0x17821A |
| 0x1CA6C8 | 0xFC5C0000 | 0x17824E |
| 0x1CA6D0 | 0xFD800000 | 0x17827A |
| 0x1CA6D8 | 0xFC810000 | 0x178B92 |
| 0x1CA6E0 | 0xFC820000 | 0x178C00 |
| 0x1CA6E8 | 0xFC910000 | 0x178C3E |
| 0x1CA6F0 | 0xFE910000 | 0x178C96 |
| 0x1CA6F8 | 0xFE930000 | 0x178D18 |
| 0x1CA700 | 0xFC930000 | 0x178DA2 |
| 0x1CA708 | 0xFC940000 | 0x178E2E |
| 0x1CA710 | 0xFC960000 | 0x178EA8 |
| 0x1CA718 | 0xFC970000 | 0x178F02 |

描述符表基址 `0x1CA6B0` 在 ROM 内不作为立即数出现；派发基址来源静态未定位（边界）。

## 2. gate5AB0（`0x9F595AB0`）bit0 上游置位者普查

### 2.1 写站点（7 处）

| PC | 操作 | 地址 | 侧 | 掩码 | 位 | 基址装载 | 函数（entry func_of） |
|----|------|------|----|------|----|---------|----------------------|
| 0x178010 | borh | 0x9F595AB0 | set | 0x80 | bit7 | ldi:32@0x178002 | 0x177FB0 |
| 0x178014 | bandh | 0x9F595AB0 | clear | 0x7F | — | ldi:32@0x178002 | 0x177FB0 |
| 0x178BE8 | stb | 0x9F595AB0 | store | 0x00 | — | ldi:32@0x178BCA | 0x178B90 |
| 0x21A814 | borl | 0x9F595AB0 | set | 0x04 | bit2 | ldi:32@0x21A806 | 0x21A7C8 |
| 0x21A818 | bandl | 0x9F595AB0 | clear | 0xFB | — | ldi:32@0x21A806 | 0x21A7C8 |
| 0x21A24C | stb | 0x9F595AB0 | store | 0x08 | bit3 | 手工解码（r0=r4+4） | 0x21A228 |
| 0x1204AC | borl | 0x9F595AB0 | set | 0x01 | **bit0** | 手工解码（r10=0x9F595AAC+4） | 0x120476 |

- 绝对（ldi 直接恢复）bit0 置位站点：**0**。
- 计算基址 bit0 置位站点：**1**，即 `0x1204AC`：`0x120484 ldi:32 r10=0x9F595AAC` → `0x1204AA add r10,r10,4` → AB0；`0x1204AC borl #1` 置 bit0（0x01）。
- 0x21A24C（func 0x21A228）RMW 回写 AB0：保留 bits0-2（0x87）、置 bit3（0x08）、清 bits4-7；前置 [AAC] 高半字节 <15 跳过写。

### 2.2 btst 只读测试点（4 处，不写 AB0）

| PC | 操作 | 地址 | 掩码 | 函数 |
|----|------|------|------|------|
| 0x1387F8 | btstl | 0x9F595AB0 | 0x01 | 0x138638 |
| 0x1706C4 | btstl | 0x9F595AB0 | 0x01 | 0x170672 |
| 0x1A0254 | btstl | 0x9F595AB0 | 0x04 | 0x1A0090 |
| 0x217016 | btstl | 0x9F595AB0 | 0x01 | 0x216CF2 |

### 2.3 未归因 / 未回收站点

- `0x14E6E2` borl #1（func 0x14E620）：r0 来自 ldub/ld 缓冲指针链（r4/r5 计算），回溯窗口内无固定基址；静态不可归因到 AB0，不计入 AB0 写者（relative_unresolved）。
- 未回收窗口 0x170000..0x174000 n=582；固件全量 n=275,872（基址为计算/传递寄存器，回溯窗口内无 ldi:32/20）。邻字节（AE AF B1 B2 B3 B4）引用 n=32。
- 未在固件正文见到对 AB0 的块拷贝（dmov）或外设 DMA 目标；运行期 RAM 槽 / 外设 DMA 写者在静态口径下不可排除。

### 2.4 助手语义复核

**`0x21A228`（gate5AB0 字节 RMW）**：
1. `ldi r4=0x9F595AAC`；
2. `ldub r0,[r4]` 读 AAC 高半字节，<15 跳过写；
3. `add r0=r0+4` → 0x9F595AB0；`ldub r1,[AB0]`；`and r1,0x87` 保留 bits0-2；
4. `or r1,0x08` 置 bit3；`stb [AB0],r1` 回写 AB0（清 bits4-7）；后调 `0x19C3A4`，lduh 返回。
- **回写目标是 AB0（不是邻字节 AB4）**；掩码 0x87|0x08，保留 bit0、不置位 bit0。
- 调用者：direct 1（`0x21A5FC`，func 0x21A26A）；indirect 3（`0x178BE6` func 0x178B90、`0x21D736` func 0x21D55C、`0x242EA0` func 0x242DA6）。

**`0x242B96`（int 0x40 svc 包装）**：三段 int #0x40，任务引用/终结包装；direct 0，indirect 18。

**`0x175A82`（兄弟 A，gate 等待叶子）**：direct 1（`0x175AEE` func 0x175AE4），indirect 44。
**`0x175AE2`（兄弟 B 续点，非入口）**：direct 0，indirect 0。
**`0x1706BE..0x1706D2`（bit0 采样 + EE68 镜像，只读 AB0）**：

| PC | 指令 | 语义 |
|----|------|------|
| 0x1706BE | ldi r0=0x9F595AB0 | gate 字节基址 |
| 0x1706C4 | btstl #1, r0 | test mask 0x01，只读 bit0，**不写 AB0** |
| 0x1706C6 | bne:d | 旧 bit0=1 → r4=1，否则 r4=0 |
| 0x1706CC | ldi r0=0x9F59EE68 | EE68 基址 |
| 0x1706D2 | stb [EE68]←r4 | EE68 = bit0 旧值镜像 |

## 3. 动态观测（QEMU 自然启动，只读快照）

配置：D300_CF=1、D300_DISPATCH=1、D300_EXPEED_PORTS=1、D300_SER50_IRQ=1、D300_DUAL60_DEV=1、D300_DUAL60_STATUS=0x8C、D300_KEY=1、D300_B_DEV700=1、D300_B_DEV700_LOG=1、D300_B_STAT6500=1；自然启动，无 inject/watch。

| 观测项 | 基线（baseline_natural） | 长窗（long_natural） |
|--------|------------------------|----------------------|
| trace 步数 | 14,997,492 | 39,993,673 |
| 是否截断（limit 15M / 40M） | 否（<15,000,000） | 否（<40,000,000） |
| AB0（0x9F595AB0） | 0x09 | 0x09 |
| 邻字节 AAE/AF/B1/B2/B3/B4 | 全 0 | — |
| 源块 D0/D4/D8/E64/E68/E6C | 全 0 | — |
| 0x65000000 状态块（前 16 字节） | 全 0 | 全 0 |
| tid8 TCB state | 0x10 dormant | 0x10 dormant |

PC 命中（两例均 n=0）：

| 观测点 | 基线 | 长窗 |
|--------|------|------|
| T1 0x17827E | 0 | 0 |
| T1R 0x17827A | 0 | 0 |
| T2 0x178B92 | 0 | 0 |
| ISR 共享 BEA 0x172BEA | 0 | 0 |
| ISR DAA 0x172DAA | 0 | 0 |
| ISR D12 0x172D12 | 0 | 0 |
| helper 0x21A228 | 0 | 0 |
| svc 包装 0x242B96 | 0 | 0 |
| brother A 0x175A82 | 0 | 0 |
| bit0 镜像 0x1706D2 | 0 | 0 |
| AB0 写者 0x178010 | 0 | 0 |
| AB0 写者 0x21A814 | 0 | 0 |

### 3.1 诊断反事实（poke，仅基线一例）

- 动作：M 包写 AB0 = old | 0x01；resp=OK。
- 结果：old=0x09 → new=0x09；bit0 已为 1，poke 为 no-op。
- 标注：诊断激励，非自然启动、非真机观测；不据此推断 bit0 置位路径被触发。长窗例未做 poke。

## 4. 相对前几轮的更正

1. **btstl 语义**：R30 记 `0x1706C4 btstl #1` "测试并置位 bit0"；本轮对照 `insns-impl.c` 校准为只读位测试（`fr_bit_test`，无 store），不写 AB0；写者清单不含任何 btst 点。
2. **0x21A228 回写目标**：上一轮草稿曾误记回写 AB4；复核为回写 AB0（r0=r4+4），掩码保留 bit0、置 bit3。
3. **bit0 置位点补录**：补录计算基址站点 `0x1204AC`（func 0x120476），为当前唯一恢复到的 bit0 置位点；`0x14E6E2` 因基址不可归因剔除出 AB0 写者。
4. **0x17827E 定性**：确认为 `0x17827A` 序言后的 `enter #7` 续点，普查应以序言起点 0x17827A 为入口目标。

## 5. 遗留 / 未闭环清单

- 0x17827A、0x178B92 的上游进入点：运行期回调槽 / RAM 函数指针 / 未展开间接调用，静态未回收；描述符表派发基址来源未定位。
- AB0 bit0 由哪个任务/事件/外设置 1：静态恢复到的 `0x1204AC` 计算基址站点在自然基线/长窗均 0 命中；EE68 镜像路径（0x1706D2）亦 0 命中，EE68=0 属复位默认值，不是当前 AB0 镜像。
- bit 编号口径待决：快照 AB0=0x09（二进制 1001，bit0=1、bit3=1），与 R28/R30 台账"bit0=0"存在差异；需结合 `0x1706C4 btstl #1`（mask 0x01）与 EE68 镜像位再复核。
- 未回收间接调用 / 运行期回调槽未逐一展开；0x14E6E2 计算基址缓冲区 RMW 是否落 AB0 无法静态判定。
- T2 其它门控字段未逐项 poke；582（窗口）/275,872（全量）未回收站点多数为帧槽/栈槽写入，与 AB0 无关。
- 0x4F 恢复写者与 0x482 写来源（沿用 R26–R30，本轮未触及）。

## 6. 复现命令与清理

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
# 静态普查 + 基线 15M + 长窗 40M 自然快照（默认结束清理 work 目录；--keep 保留；--no-long 跳过长窗）
D300_QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
  PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r31_dev700_entry.py
# 断言审计（应 0 FAIL；既有 WARN 为前轮遗留，不阻断）
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools | tail -3
# 语法检查
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r31_dev700_entry.py
```

- 临时工作目录：`/home/poohfch/d300work/r31_dev700_entry`（探针默认 rmtree；`--keep` 可保留）。
- 保留不动：`data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 及 R30 及之前工件。
- 结束后确认无 qemu-system-fr 残留进程；未改动固件、未重建 QEMU、未做 git 写操作。

断言：PASS=5，FAIL=0，INFO=30，STATIC=14。
