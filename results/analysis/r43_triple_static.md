# Round 43：三问纯静态普查 + 既有工件回放（R43-A 表 0x0E3E30 / R43-B 0x50000104·0x9F58F4A4 / R43-C 0x0ACAFE trap 站点）

- 轮次：Round 43（2026-12-26）
- 探针：`qemu-fr/tools/probe_r43_triple_static.py` —— **18 PASS / 0 FAIL / 3 INFO / 3 STATIC**
- 工件：`results/analysis/artifacts/r43_triple_static/r43_triple_static.json`
- 口径：纯静态 + 既有工件回放，**0 例新 QEMU**（`local_qemu_runs=0`）；未改 C/H、未重建；只读 `data/A3000111.bin`（基址 `0x80000`）与 `data/B3000112.bin`（基址 `0x40000`），解码器为 `emu/fr_emu.py` 的 `InsnTable`（cgen 表，不运行 QEMU）

## R43-A：A 段第二描述符表 `0x0E3E30` 全 12 项解码 + 字面量引用普查

12 项（12B/项：`+0 u16 tag` / `+2 u16 flags` / `+4 u32 ptr` / `+8 u32 extra`）解码结果：

| # | VA | tag | ASCII | flags | ptr | extra |
|---|---|---|---|---|---|---|
| 0 | 0x0E3E30 | 0x4D41 | MA | 0x0003 | 0x08AE2C | 0x00000000 |
| 1 | 0x0E3E3C | 0x4D42 | MB | 0x0004 | 0x08AE2C | 0x00010000 |
| 2 | 0x0E3E48 | 0x4D43 | MC | 0x8003 | 0x08AE2C | 0x00020000 |
| 3 | 0x0E3E54 | 0x4D44 | MD | 0x8004 | 0x08AE2C | 0x00030000 |
| 4 | 0x0E3E60 | 0x4D49 | MI | 0x0001 | 0x08AE2C | 0x00050000 |
| 5 | 0x0E3E6C | 0x4D4F | MO | 0x0039 | 0x08AE2C | 0x000D0000 |
| 6 | 0x0E3E78 | 0x5353 | SS | 0x0000 | 0x08B036 | 0x00000000 |
| 7 | 0x0E3E84 | 0x5151 | QQ | 0x0000 | 0x08B028 | 0x00000000 |
| 8 | 0x0E3E90 | 0x5551 | UQ | 0x0001 | 0x08B03E | 0x00000000 |
| 9 | 0x0E3E9C | 0x5553 | US | 0x0000 | 0x08B08A | 0x00000000 |
| 10 | 0x0E3EA8 | 0x5555 | UU | 0x0001 | 0x08B0A0 | 0x00000000 |
| 11 | 0x0E3EB4 | 0x7161 | qa | 0x0001 | 0x08B100 | 0x00000000 |

字面量引用普查（A 镜像 4 字节大端匹配）：

- 表基址 `0x0E3E30`：**n=0**；`0x08AEB0` / `0x08AEB4` / `0x08AE78`：**均 n=0**。
- `0x08AE2C`：n=6，6 处全部落在表 `0x0E3E30` 前 6 项的 ptr 字段（`0xE3E34/40/4C/58/64/70`），**不是代码引用**。

结论：R42-A 所述第二段表 MA..MO 共用 `0x08AE2C` 的静态解码得到确证（共 12 项，另 6 项 SS/QQ/UQ/US/UU/qa 指向 `0x08B036..0x08B100`）。但表基址、`0x08AE78` 调用链、`0x08AEB4` 入口在本镜像的 4 字节字面量中均无直接引用，reader 只能经基址+偏移或间接寻址；**表 reader 与 `0x08AEB4` 独立入口仍未定位（OPEN）**。

## R43-B：B 段 `0x9F58F4A4` 与 `0x50000104` 字面量引用逐点反汇编

**`0x9F58F4A4`**：全 B 镜像仅 **1 处**字面量引用——指令 `0x14E624 ldi:32 #0x9F58F4A4`（i32 字段位于 `0x14E626`），该指令落在函数入口 `0x14E622 stm1` 内；与 R42-C 记录的读取站 `0x14E6C6 ldub u8[0x9F58F4A4]` 同函数。R42-C 工件文本确含 `9f58f4a4` 与 `14e6c6`（回放 check 通过）。结论：`0x9F58F4A4` 的代码引用面在该镜像中只有这一个函数（间接/结构体基址访问仍未排除）。

**`0x50000104`**：全 B 镜像共 **5 处**字面量引用，均为 `ldi:32 #0x50000104`（立即数在指令 VA+2）：

| 指令 VA | 立即数字段 | 后续指令（解码） | 性质 |
|---|---|---|---|
| 0x40248 | 0x4024A | `0x4024E ldi:8 #0x7F` → `0x40250 stb` | 早期 boot **写 0x7F 候选**（`stb` 操作数目标寄存器语义未确认） |
| 0x1204A0 | 0x1204A2 | `0x1204A6 btstl u4=2` | R42-C 门控条件（按 R42-C 口径 btstl #N 测 bit N-1 → **bit1**，bit1=1 跳过 `0x1204AC borl #1` 门控置位站） |
| 0x1751F8 | 0x1751FA | `0x1751FE btstl u4=2` | 条件读（bit1）；后随 `0x175200 beq +4` 与 `0x175202 ldi:32 #0x120F24` 回调装载 |
| 0x17AB9C | 0x17AB9E | `0x17ABA2 btsth u4=4` | 条件读（btsth u4=4 → bit4）；`0x17ABA4 beq` → `0x17ABA6 ldi:8 #0x01` |
| 0x17AC28 | 0x17AC2A | `0x17AC2E btsth u4=4` | 条件读（bit4）；`0x17AC30 bne:d` → `0x17AC32 ldi:8 #0x80` |

结论：`0x50000104` 的条件读实际有 4 处（`0x1204A6`、`0x1751FE` 均测 btstl u4=2；`0x17ABA2`、`0x17AC2E` 均测 btsth u4=4），另有 1 处早期 `stb 0x7F` 写入候选。若该 `stb` 确写 `0x50000104`，则 boot 会把 bit0..6 全置 1，与 `0x1204A6` 的 bit1 跳过条件存在潜在冲突，但 `stb` 的基址寄存器/操作数方向未确认，**运行期该字节的位值、真正写者与 `0x1204AC` 门控是否执行仍未闭环（OPEN）**。

## R43-C：A 段 `0x0ACAFE` 回调前段 trap 站点 + R41-C 工件回放

`0x0ACAFE..0x0ACB2E` 线性反汇编 24 条（与 R41-C `fn_acafe/pcs_hit` 24 PC 完全对齐），含两处 RealOS trap `int #0x40`：

- `0x0ACB0E ldi:8 #0xEC → r12`（`0x0ACB12 ldi:8 #8 → r5`）→ `0x0ACB16 int #0x40`：svc `0xEC`（=−20）、r5=8 路径；
- `0x0ACB24 ldi:8 #8 → r4`、`0x0ACB26 ldi:8 #0 → r5`、`0x0ACB28 ldi:8 #0xE9 → r12` → `0x0ACB2C int #0x40`：svc `0xE9`（=−23）= `sys_sta_tsk(8, 0)`（与既有报告 `0xACC00` 同 svc 口径）。

R41-C 受控 watch 工件 `r41_slot3f040_watch.json` 回放：`dynamic.body_hit.fn_acafe.pcs_hit` 共 24 PC，**包含 `0x0ACB16` 与 `0x0ACB2C` 两 trap 站**。结论：受控例中 Task8 创建 trap（`0x0ACB2C`）确实执行过，但该次运行未检查 Task 8 TCB；自然启动中 Task8 TCB 仍全 0 的原因（内核返回码、参数保持、任务准入/重复创建拒绝或 trap 语义）**仍未闭环（OPEN）**。

## 边界与遗留

- 本轮三路均为静态/工件回放，**未新增 QEMU 动态证据**；所有“候选/未闭环”保持 OPEN，不升级为已证实结论。
- 遗留：A 段表 `0x0E3E30` reader 与 `0x08AEB4` 入口；B 段 `0x50000104` 运行期位值与写者（含 `0x40250 stb` 目标语义）；`0x9F58F4A4` 运行期自然字节值；`0x0ACAFE` 两 trap 站运行期寄存器值（r4/r5/r12）与 Task8 TCB 关系。