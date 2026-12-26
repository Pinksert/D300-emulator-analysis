# Round 44-B/C：A 段表族 `0x0E3C5C` 连续 51 项 + `0x08AE2C` 调用点；A 侧 int #0x40 svc 0xE9/0xEC 完整实现（同构 B 0x414C8/0x417EC）

- 轮次：Round 44（2026-12-26）
- 探针：`qemu-fr/tools/probe_r44_bc_static.py` —— **24 PASS / 0 FAIL / 1 INFO / 4 STATIC**
- 工件：`results/analysis/artifacts/r44_bc_static/r44_bc_static.json`
- 口径：纯静态，**0 例新 QEMU**；未改 C/H、未重建；只读 `data/A3000111.bin`（基址 `0x80000`，全镜像线性译码 219,364 条有效指令）、`data/B3000112.bin`（基址 `0x40000`）与 `data/realos-systemcalls.properties`。

## R44-B：`0x0E3E30` 不是独立表，是 `0x0E3C5C` 起 51 项表的第 39 项

12B/项（`+0 u16 tag / +2 u16 flags / +4 u32 ptr / +8 u32 extra`），`0x0E3C5C` 起连续 51 项（idx0 @ `0x0E3C5C` .. idx50 @ `0x0E3EB4`，结束于 `0x0E3EC0`）：

| idx | tag | ptr | idx | tag | ptr | idx | tag | ptr |
|---|---|---|---|---|---|---|---|---|
| 0 | AR | 0x089E6E | 17 | G] | 0x08A6A0 | 34 | G\x97 | 0x08AD18 |
| 1 | AS | 0x089EAC | 18 | G_ | 0x08A7A4 | 35 | G\x99 | 0x08AD74 |
| 2 | AT | 0x089EAC | 19 | Ga | 0x08A7A4 | 36 | G\x9B | 0x08ADA2 |
| 3 | AU | 0x089F0A | 20 | Gc | 0x08A7A4 | 37 | G\x9D | 0x08ADD0 |
| 4 | AW | 0x089F82 | 21 | Ge | 0x08A7A4 | 38 | G\xA3 | 0x08B1B8 |
| 5 | AY | 0x089FF2 | 22 | Gg | 0x08A7A4 | **39** | **MA** | **0x08AE2C** |
| 6 | Aa | 0x08A06E | 23 | Gm | 0x08A8E2 | **40** | **MB** | **0x08AE2C** |
| 7 | Ac | 0x08B154 | 24 | Go | 0x08A8E2 | **41** | **MC** | **0x08AE2C** |
| 8 | Ae | 0x08B188 | 25 | Gq | 0x08AA62 | **42** | **MD** | **0x08AE2C** |
| 9 | CQ | 0x08A0FE | 26 | Gs | 0x08A8E2 | **43** | **MI** | **0x08AE2C** |
| 10 | CY | 0x08A5C0 | 27 | Gu | 0x08A8E2 | **44** | **MO** | **0x08AE2C** |
| 11 | ES | 0x08A5CC | 28 | Gw | 0x08AC18 | **45** | **SS** | **0x08B036** |
| 12 | GA | 0x08A7A4 | 29 | G\x81 | 0x08A7A4 | **46** | **QQ** | **0x08B028** |
| 13 | GC | 0x08A806 | 30 | G\x83 | 0x08ACB2 | **47** | **UQ** | **0x08B03E** |
| 14 | GE | 0x08A838 | 31 | G\x89 | 0x08A7A4 | **48** | **US** | **0x08B08A** |
| 15 | GG | 0x08A89C | 32 | G\x93 | 0x08A7A4 | **49** | **UU** | **0x08B0A0** |
| 16 | G[ | 0x08A6A0 | 33 | G\x95 | 0x08A7A4 | **50** | **qa** | **0x08B100** |

- `0x0E3E30 == 0x0E3C5C + 39*12`；idx39..44（MA/MB/MC/MD/MI/MO，按 R43-A 的 flags/extra 解码）ptr 全 `0x08AE2C`；idx45..50（SS/QQ/UQ/US/UU/qa）ptr 与 R43-A 独立解码完全一致。
- 字面量普查（全 A 镜像 `ldi:20`/`ldi:32`）：表内任一地址 0 命中于表基址 `0x0E3C5C` 之外——`0x0E3E30` n=0；`0x0E3C5C` n=2（`0x0898B6 ldi:20 r12`、`0x089AD8 ldi:20 r10`）；`0x08AE2C` n=5（`0x088170`、`0x088512`、`0x0896A6`、`0x08992E`、`0x089944`，下一条均为 `call`/`call:d @r12`）；`0x08AE78`/`0x08AEB0`/`0x08AEB4` 均 n=0；`0x0E3EE4` 仅 1 处 `0x08A65A ldi:20 r13`（位于 51 项表结束 `0x0E3EC0` 之后）。
- 两个 reader（R43-A 所述"reader 未见"静态闭合）：
  - **reader1 `0x0898AA`**：`ldi:20 #0x3FE66 → ldub u8[0x3FE66] → ldi:8 #12 → mul → ldi:20 #0x0E3C5C → add → lduh → ld → call`，即按 `u8[0x3FE66]×12` 单条查表；`0x0E3C5C + 39×12 = 0x0E3E30` 正落 MA 项。
  - **reader2 `0x089AD2`**：`ldi:20 #0x0E3C5C → 索引×12 + 基址 → lduh @r10+idx*12 → 与 tag 比较 → bne` 扫描 `idx=0..255`（`0x089AE0 ldi:8 #255`），本段无显式越界检查（51 项表，索引 255 会越出表尾）。
- 结论：R43-A 的第二段表 `0x0E3E30` 不是独立表，而是同一 51 项描述符表的一段；R44-B 的"reader 未见"由两个 `ldi:20 0x0E3C5C` 基址读者解释。仍未闭环：`0x08AE2C` 的 5 个调用点中哪一个服务命令 `0x20` 并写 `0x3F5CD=06`、`0x08AE2C` 体内 `0x08AEB4` 的实际路径。

## R44-C：A 侧 `int #0x40` 的 svc 0xE9/0xEC 是完整实现，不是空桩

- 向量：A TBR `0xFFC00`，`int #0x40` 倒序槽 `0xFFC00+(255−0x40)*4 = 0xFFEFC` 读 u32BE = **`0x0FE3C0`**。
- 入口 `0x0FE3C0`：`lsl r12,#1` → `ldi:32 r13=0x0FE3B8`（svc 偏移表基址，16 位有符号偏移）→ `lduh [base + r12]` → `extsh` → `add base+offset` → `call @r12`。
- svc 表（16 位有符号偏移，目标 = `0x0FE3B8 + sext16(entry)`）：

| svc | 表项 VA | raw | 目标 | `realos-systemcalls.properties` |
|---|---|---|---|---|
| 0xE9 (−23) | 0x0FE38A | 0x0680 | **0x0FEA38** | `sys_sta_tsk(R4 tsk_id, R5 tsk_param, R12 err_code)` |
| 0xEC (−20) | 0x0FE390 | 0x0870 | **0x0FEC28** | `sys_ref_tsk(R4 ptr_to_pk_rtsk, R5 tsk_id, R12 err_code)` |
| 0xE8 (−24) | 0x0FE388 | 0x0850 | **0x0FEC08** | `sys_get_tid(R12 err_code, R13 tsk_id)` |
| 0xF9 (−7) | 0x0FE3AA | 0x0000 | 0x0FE3B8（默认桩） | `sys_unl_cpu`（对照项） |

- 默认桩 `0x0FE3B8`、`0x0FE3BC` 均为 `ret:d`；0xE9/0xEC/0xE8 目标均非默认桩，0x0FEA38 起始为 `st`（完整实现入口）。
- 同构：`0x0FEA38` 与 B `0x414C8` 前 27 条助记符与归一化操作数全同（仅 `rel9` 分支位移不同）；常量映射 A `0x0FE00C`↔B `0x54BFC`、A `0x45980`↔B `0x68000000`、A `0x459F1`↔B `0x68000131`（第二常量相对首常量偏移 A=0x71、B=0x131，两版结构体间距不同）。`0x0FEC28` 与 B `0x417EC` 同构（B 在 idx19 多 1 条 `nop`，去掉后 29 条助记符/归一化操作数全同）。
- 调用侧对照：`0x0ACB16 int #0x40` 前 `0x0ACB0E ldi:8 #0xEC` + `0x0ACB14 extsb`（r12=0xFFFFFFEC → sys_ref_tsk）；`0x0ACB2C int #0x40` 前 `0x0ACB24 ldi:8 #8 r4`、`0x0ACB26 ldi:8 #0 r5`、`0x0ACB28 ldi:8 #0xE9` + `0x0ACB2A extsb`（r12=0xFFFFFFE9 → sys_sta_tsk(8,0)）。

**口径说明**：本轮只静态证明 A 侧 svc 0xE9/0xEC 入口是完整实现，不能推出"Task8 已创建"。自然启动 TCB8 仍为 0x10 的原因仍是 `0x0ACB28`/`0x0ACC12` 未自然到达（R22/R23/R41-C 已记录）；R41-C 受控 trap 命中后 TCB8 是否变化仍未动态实测（遗留）。

## 边界与遗留

- 0 例新 QEMU、未改 C/H、未重建。
- 遗留：R44-B 5 个 `0x08AE2C` 调用点中服务命令 `0x20` 的实际站点与写 `06` 触发、`0x3F048` 清槽/vec `0x1B` 事件源；R44-C 受控 trap 命中后 Task8 TCB/内核返回码实测、A 侧 `0x0ACC12` 路径（已提及的第二个 sta_tsk 调用点）与自然触发条件；前轮遗留继续挂账（0x3F5CD=06 写者、`0x8423=0x98` 写者、`0x21AB66` 表入口、A↔B 真实 IPC、Task1/Task6/flag9、aux DMA 等）。