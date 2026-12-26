# Round 47：`0x120F44`/D442/D453 口径复核、A106B=2 写者定位（`0x1644CA`）、A10EE 写者分支与 `0x14E602` 口径更正

- 日期：2026-12-26
- 探针：`qemu-fr/tools/probe_r47_reconcile_static.py`（**242 PASS / 0 FAIL / 3 INFO / 2 STATIC**；0 例新 QEMU）
- 工件：`results/analysis/artifacts/r47_reconcile_static/r47_reconcile_static.json`
- 口径：纯静态镜像译码（`data/B3000112.bin`、base `0x40000`）+ 既有 R46/R45/R41 工件与报告文本核对；未改 C/H、未重建。

本轮回应 Round 46 遗留的 4 个“未定位/未解释”项，逐项回查既有证据与重新做静态数据流，修正了两处口径：`0x14E602` 不是校验算法而是 flash 记录区编程包装；D442 bit5 写者并非未知，2026-12-22 已有自然链动态实证。

## R47-A：`0x120F44` 语义冻结、D442 bit5 写者复核、D453 bit6 未决

### `0x120F44` 返回逻辑（全镜像 11 处字面量引用）

`0x120F44..0x120F82` 指令序列：

1. `0x120F44 ldi:32 #0x9F5A31F8,r12; 0x120F4A lduh r12,r0; 0x120F4C cmp #0,r0`：非 0 → `0x120F50 bra:d 0x120F82`，延迟槽 `0x120F52 ldi:8 #1,r4`（返回 1）；为 0 → `0x120F4E beq 0x120F54`。
2. `0x120F54 ldi:32 #0x9F5A31F4,r12; lduh; cmp #0`：非 0 → `bra:d 0x120F82`（r4=1）；为 0 → `beq 0x120F64`。
3. `0x120F64 ldi:32 #0x9F5A31EC,r12; lduh; cmp #0`：非 0 → `bra:d 0x120F82`（r4=1）；为 0 → `beq 0x120F74`。
4. `0x120F74 ldi:32 #0x50000107,r0; 0x120F7A btsth #4,r0`（测 bit6，掩码 `0x40`）：bit6=1 → `0x120F7C bne:d 0x120F82`，延迟槽 `0x120F7E ldi:8 #1,r4`（返回 1）；bit6=0 → `0x120F80 ldi:8 #0,r4` 返回 0。

**结论**：仅当 `u16[0x9F5A31F8]==0`、`u16[0x9F5A31F4]==0`、`u16[0x9F5A31EC]==0` 且 `u8[0x50000107]` bit6==0 时返回 0，其余返回 1。字面量引用 11 处，含 gate A `0x17A71E` 与 gate B `0x17A7B2`；与 `results/analysis/d442_bit5_dynamic_hunt.md` §3.1 既有结论一致。

### `0x9F58D442` bit5 写者（70 处字面量引用）

静态 r8/r9 数据流：

| 函数 | 基址装载 | bit5 置位 | bit5 清位 | 备注 |
|---|---|---|---|---|
| `0x15C904` | `0x15C90A ldi:32 #0x9F58D442,r8` | `0x15CA04 borh #2,r8` | `0x15CA08 bandh #0xD,r8` | 前 `0x15C9FC ldi:8 #0x31,r0; add r9,r0`（r9=`0x9F5905C4`→`0x9F5905F5`）后 `btsth#2`；随后 `0x15CA0A borh #4,r8` 置 bit6 |
| `0x15CB52` | `0x15CB58 ldi:32 #0x9F58D442,r9` | — | `0x15CBAE bandh #0xD,r9` | `0x15CBB0 borh #4,r9` 置 bit6；写 `u8[0x84A2]=1` |
| `0x15CD20`/`0x15CD0C` 尾段（r9 继承自 `0x15CB52`） | r9=`D442` | `0x15CD3A borh #2,r9`（`[0x843E]&1 != 0`） | `0x15CD44 bandh #0xD,r9`（`[0x843E]&1 == 0`） | `0x15CD2C ldi:32 #0x843E,r12; 0x15CD32 ldub; 0x15CD34 ldi:8 #1,r13; and; 0x15CD38 beq -> 0x15CD44` |
| `0x15CE00` 尾段 | r9=`D442` | `0x15CE38 borh #2,r9`（`[0x843E]&1 != 0`） | `0x15CE3C bandh #0xD,r9`（`[0x843E]&1 == 0`） | 同受 `u8[0x843E]` bit0 门控；自然 CF 配置未走该分支 |

**既有动态闭环**：2026-12-22 `qemu-fr/tools/probe_d442_event22_chain.py`（28/28 PASS）已实证：CF CIS tuple `22 02 02 04 FF 00`（`D300_CF_CIS22=1`）→ `0x14F066 → … → 0x1A1CD8` 写 `u8[0x843E]=1` → `0x15CD2C` 读 1 → `0x15CD3A borh #2,r9` 写 `D442` bit5（`0x42→0x62`），随后终值 `0xE0`；`results/analysis/d442_event22_chain.md` 与 `docs/cf-fw-update-chain.md` §6.5 均记录。

**R46 口径更正**：Round 46 把 D442 bit5 写者列为“未定位”属于未交叉引用 `dispobj_writers.md`/`d442_event22_chain.md`/`probe_d442_event22_chain.py`；本轮已复核并更正，D442 bit5 的自然置位链在 2026-12-22 已闭环。

### `0x9F58D453`：直接字面量写者只动 bit0，bit6 仍开放

- 字面量引用 53 处；gate A `0x17A72E ldi:32 #0x9F58D453,r0; 0x17A734 btsth #4,r0` 与按键门 `0x13817A ldi:32 #0x9F58D453,r0; 0x138180 btsth #4,r0` 均只读测 bit6。
- 跟踪每条 `ldi:32 #0x9F58D453` 后的目标寄存器（遇覆盖即止），真正的直接字面量写者只有 `0x18C87E` 函数内两处，且只操作 **bit0**：
  - `0x18C884 ldub r8,r1; 0x18C886 ldi:8 #1,r13; 0x18C88A beq`；`[r8]&1 != 0` → `0x18C88C borh #1,r0`（置 bit0），否则 `0x18C890 bandh #0xE,r0`（清 bit0）。
- 其余邻接位操作均被寄存器重装打断（如 `0x12CEF8` 读 D453 后写 `0x9F58C744`，`0x137BA0`/`0x14D9AC`/`0x16B3D0` 把 r0 改为 `0x9F58C630`/`0x9F59EF3C` 后再 `borh`）。
- **未决**：未能定位任何直接 `borh #4`/`bandh #0xB,rX`（bit6 置/清）站点；自然基线 `D453=0x00`；间接/结构指针写者仍未闭环，保留 OPEN。

## R47-B：A106B=2 写者定位（`0x1644CA`）与 A10EE 写者分支

### 新发现：`0x164468` 经 `+0x36B` 可写 A106B=2 或 1

`0x164468` 函数（全镜像唯一相对 call 来自 `0x16436E`，位于命令分发 `0x1642BC..0x164318` 的 `cmd&0xFF00==0x1000` 分支：`0x164310 call 0x16BDA8` → `0x164318 bra 0x16436E` → `0x16436E call 0x164468`）：

1. `0x16446A ldi:32 #0x9F5B4A98,r9`；`0x164470 ldi:32 #0x9F59EE68,r8`；`0x164478 ldi:8 #0xCC,r13`；`0x16447A ld r8,r0` 读 `u32[GP+0xCC]`；`0x16447C ldi:32 #0x9F5A0D00,r10`。
2. `0x164482 cmp #0,r0; 0x164484 bne -> 0x1644E2`：`u32[GP+0xCC] != 0` 直接返回，不写 A106B。
3. `0x164486 ldi:8 #0x62,r13; 0x164488 lduh r8,r4` 读 `u16[GP+0x62]`；`0x16448A ldi:20 #0x1002,r0; cmp; 0x164490 bne -> 0x1644E0`：非命令 `0x1002` 跳过。
4. `0x164492..9E` 调 `sys_clr_flg(0x0E, 0xDFFFFFFF)`（`int #0x40`，svc `0xD1`）。
5. `0x1644A0 lduh r9,r0` 读 `u16[0x9F5B4A98]`；`0x1644A2 ldi:20 #0x90F0,r1; cmp r1,r0; 0x1644A8 bne -> 0x1644B6`：
   - 相等（`u16[0x9F5B4A98]==0x90F0`）：`0x1644AA ldi:32 #0x199426,r12; 0x1644B0 call r12; 0x1644B2 bra:d 0x1644C6`，延迟槽 `0x1644B4 ldi:8 #2,r0` → **写 2**。
   - 不等：`0x1644B6..C2 sys_clr_flg(0x0E, 0x08000000)` 后 `0x1644C4 ldi:8 #1,r0` → **写 1**。
6. 写点：`0x1644C6 ldi:20 #0x36B,r13; 0x1644CA stb r10,r0`（`r10=0x9F5A0D00`）→ 写 `u8[0x9F5A106B]`。
7. 写后：`0x1644CC..D2` 对 `u8[0x9F595AB2]` `bandh #0xE`（清 bit4）；`0x1644D4..D8` 置 `u32[GP+0xCC]=1`；`0x1644DC bra:d 0x1644E2`，延迟槽 `0x1644DE sth r9,r0` 把 `u16[0x9F5B4A98]` 清 0。

**证据分级**：`0x1644CA` 为全镜像 `0x9F5A0D00+0x36B` 的唯一 store（57 处 D00 字面量窗口普查：去重 21 处 `ldi:20 #0x36B` 访问，仅 `0x1644CA` 紧跟 `stb`）、也是唯一能写 **2** 的静态写者。前置 `u16[0x9F5B4A98]==0x90F0` 的来源未定位：`0x9F5B4A98` 全镜像仅 2 处直接字面量引用，`0x16446A`（本函数读/清）与 `0x16C2A0`（函数 `0x16C28E`，`0x16C2A6 sth r12,r0` 清 0）；自身无直接字面量写 `0x90F0` 站点。`0x90F0` 立即数全镜像 3 处：`0x1644A2` 与另一 `0x1002` 处理函数 `0x17D06C`（`0x17D070 ldi #0x9F59EE68,r8; 0x17D076 ldi:8 #0x62; 0x17D078 lduh; 0x17D080 call 0x16BD86` 后 `0x17D09E lduh r4,r0` 两度与 `0x90F0` 比较：`0x17D0A0`/`0x17D0A4`、`0x17D0C8`），提示 `0x90F0` 是 `0x1002` 命令负载/协议魔数，但 `0x17D0A0` 的 `r4` 与 `0x9F5B4A98` 的绑定关系未在 ROM 内静态闭合。

**A106B 直接字面量写者复核（纠正极性）**：

| 写站点 | 值 | 精确条件 |
|---|---|---|
| `0x1644CA`（本函数 `0x164468`） | 2 或 1 | 先过 `u32[GP+0xCC]==0`、`u16[GP+0x62]==0x1002`；`u16[0x9F5B4A98]==0x90F0`→2，否则→1 |
| `0x170818`（`0x1707xx`） | 0 | `0x170806 ldub [r8]; cmp #1; 0x17080A bne -> 0x170830`（`[r8]!=1` 走写 1 支）；`[r8]==1` 时 `0x17080C cmp #0,r10; 0x17080E beq -> 0x17081A`，仅 `r10!=0` 才落 `0x170810..0x170818` 写 0（此前摘要极性写反） |
| `0x170838`（`0x1707xx`） | 1 | `0x17080A bne -> 0x170830` 时 `0x170830 ldi #1,r0; 0x170832 ldi #0x9F5A106B,r12; 0x170838 stb`；即 `[r8]!=1` |
| `0x198038`（`0x198004`） | 0 | 顺序 call `0x19A27A/0x19A2E8/0x19ACF2/0x19AE58/0x19B2CE`（`0x198024 call:d` 延迟槽 `0x198026 ldi #2,r4`）后 `0x198030..0x198038` 写 0；随后置 `u8[0x9F5A3110]=1`、`sys_clr_flg(0x0E,0x40000000)`、`sys_sta_tsk(0x14,0)` |

另 R22-B 动态见 `0x170A52` DP 相对清零（非静态 `ldi:32` 形态），自然 idle 下 A106B 恒 0。新写者 `0x1644CA` 解释了 gate A（`A106B != 2`）/gate B（`A106B == 2`）之间“2”的静态来源；`A106B==2` 消费点见 `0x19BFAC ldi:20 #0x36B,r13; 0x19BFB2 ldub r8,r0; 0x19BFB4 cmp #2,r0; bne`，等于 2 时 `call 0x19B818`，若 r4==6 或 `A10EE==0` 则 `0x19BFCE call:d 0x199806`（`dispobj_writers.md` #35 已记该读点）。

### `u8[0x9F5A10EE]`（D00+0x3EE）写者分支补齐

- `0x9F5A10EE` 全镜像 7 处字面量引用，全部是 `ldi:32 #0x9F5A10EE,r12; ldub r12,r0; cmp #0,r0; branch` 只读（`0x217032/0x247C3C/0x24837C/0x24861C/0x248BF2/0x24950E/0x249BF8`）。
- `0x9F5A0D00` 字面量 57 处；40 条指令窗口内 `ldi:20 #0x3EE` 去重 14 处，紧跟真实 store 仅 2 处：
  - `0x17D010` 写 **1**：路径在函数 `0x17CE54`（`dispobj_writers.md` #13）内 `0x17CFF6 ldi:32 #0x9F5A0D00,r8; 0x17CFFC ldi:32 #0x17BAEE,r12; 0x17D002 call:d r12`，延迟槽 `0x17D004 ldi:8 #0,r4`（入参 r4=0）；`0x17D006 cmp #0,r4; 0x17D008 bne -> 0x17D032`（返回非 0 跳过）；返回 0 时 `0x17D00A ldi #1,r0; 0x17D00C ldi:20 #0x3EE,r13; 0x17D010 stb r8,r0` 写 1，`0x17D012..0x17D018` 写 `+0x3EF=0`，`0x17D01A..0x17D020` 置 `u8[0x9F58DEBF]` bit2（`borl #4`），`0x17D022..0x17D028` 调 `0x16F1B4(0x2001,0)`。
  - `0x17BAEE` 语义：`0x17BAF2 ldi:32 #0x9F59EEC4,r12; 0x17BAF8 ld` 读 `u32[0x9F59EEC4]`；`0x17BAFA add #0xC,r4`（入参 0 → 0xC）；`0x17BAFC cmp r4,r0; 0x17BAFE beq -> 0x17BB14`；相等返回 r4=0（`0x17BB14 ldi #0,r4`），不等调用 `0x16F1C0(0x2006,0)` 后返回 r4=1（`0x17BB12` 延迟槽 `ldi #1,r4`）。故 `0x17D010` 写 1 的精确条件为 **`u32[0x9F59EEC4]==0xC`**。
  - `0x199042` 写 **0**：函数 `0x19900E`：`0x199010 r8=0x9F5A0D00`；`0x199016 ldi:20 #0x3F0,r13; 0x19901C ldub` 读 `u8[D00+0x3F0]`；`0x199020 bne -> 0x19905C`（非 0 跳过）；`0x199022 ldi:20 #0x369,r13; 0x199026 ldub` 读 `u8[D00+0x369]`；`0x19902A beq -> 0x19902E`，非 0 先 `0x19902C call 0x199062`；`0x19902E..3A sys_clr_flg(0x0E,0xEFFFFFFF)`；`0x19903C ldi #0,r0; 0x19903E ldi #0x3EE; 0x199042 stb` 写 0，`0x199048` 写 `+0x3EF=0`；`0x19904A ldi #1,r0; 0x19904C ldi #0x369; 0x199050 call:d 0x199272`，延迟槽 `0x199052 stb r8,r0` 写 `+0x369=1`；`0x199054 call 0x15410A`。
- 其余 `+0x3EE` 窗口访问为 `ldub` 读（`0x17A7A8`/`0x17B6A0`/`0x1994DE`/`0x199574`/`0x19BFC2`/`0x2467B8`/`0x246C8A`/`0x24A532` 等）。`dispobj_writers.md` #13/#18 已记录两个写者，本轮补齐分支条件。

**R22/R23 口径更正**：`results/analysis/r23_a106b.md` 等旧报告“A106B=2 写者未定位”由本轮 `0x1644CA` 静态结果更正；但 `u16[0x9F5B4A98]==0x90F0` 的来源与 `0x1644CA` 路径的运行期命中未实证，不写成自然启动已发生。

## R47-C：`0x14E602` 口径更正（flash 记录区编程包装，不是校验算法）

三条 ROM 薄包装反汇编（全镜像字面量引用：`0x14E5F0` 9 处、`0x14E602` 17 处、`0x14E614` 1 处；SDRAM 目标字面量各 1 处）：

| ROM 包装 | 精确体 | SDRAM 目标 |
|---|---|---|
| `0x14E5F0` | `st dr1; enter #4; ldi:32 #0x9F58BF8A,r12; call r12; leave; ld dr1; ret` | `0x9F58BF8A`（记录区擦除，源 ROM `0x2814E6`） |
| `0x14E602` | `st dr1; enter #4; ldi:32 #0x9F58C012,r12; call r12; leave; ld dr1; ret` | `0x9F58C012`（记录区编程，源 ROM `0x28156E`） |
| `0x14E614` | `st dr1; ldi:32 #0x9F58BCF2,r12; call r12; ld dr1; ret` | `0x9F58BCF2`（主升级例程） |

既有文档/模型/探针口径一致：

- `docs/cf-fw-update-chain.md`：`0x1203CC` 记录区擦写经 `0x14E5F0`/`0x14E602` 包装调 SDRAM `0x9F58BF8A`/`0x9F58C012`，记录区 `0x740000..0x770000` 4×64KB 擦除 + 记录块 A/B 各 24100B + `aa55` 索引表；`0x14E614` 调 `0x9F58BCF2` 主升级。
- `qemu-fr/hw/fr/d300_flash.c:25-26` 与 `qemu-fr/tools/probe_fw_update_ac50.py`（`WRITERS = (0x14E5F0, 0x14E602)`，无替身 **27/27 PASS**）同口径。
- `results/analysis/fw_update_ac50_context.md` 明确 `0x14E5F0 → SDRAM 0x9F58BF8A`（源 ROM `0x2814E6`，擦区间）、`0x14E602 → SDRAM 0x9F58C012`（源 ROM `0x28156E`，program-range）。

R46-A 中 `0x14EA5C`/`0x14EB7C` 两处提交前的 `call 0x14E602`（`0x14EA34`/`0x14EB54 ldi:32 #0x14E602,r12`），随后 `0x14EA3E`/`0x14EB5E cmp #0,r4`、`0x14EA40 beq -> 0x14EA82`/`0x14EB60 beq -> 0x14EBA2` 判的是 **flash 记录区编程操作的返回码**，不是校验和。**更正**：R46 报告及 `KNOWN_ISSUES.md` 中“`0x14E602` 校验算法”改为“flash 记录区编程包装（调 SDRAM `0x9F58C012`）”；SDRAM 内部实现与返回码细义不在 ROM 镜像内，未静态展开，不伪造。

## 证据分级

| 项 | 级别 | 依据 |
|---|---|---|
| `0x120F44` 四条件返回逻辑 | 静态确认 | 30 条指令逐条译码 + 11 字面量 + gate A/B 引用 |
| D442 bit5 自然置位链 | 既有动态闭环 + 本轮静态复核 | `probe_d442_event22_chain.py` 28/28；`0x15CD3A` 与 `0x42→0x62` 步数对齐 |
| D453 bit0 直接写者 | 静态确认 | `0x18C88C borh#1` / `0x18C890 bandh#0xE`；53 字面量跟踪 |
| D453 bit6 写者 | 未定位（OPEN） | 无直接 `borh#4`/`bandh#0xB`；间接/结构指针未排除 |
| A106B=2 写者 `0x1644CA` | 静态确认 | 完整路径 + 唯一指令 + 57 D00 窗口普查；自然可达性受 `0x9F5B4A98` 上游限制 |
| A10EE 写者 `0x17D010`/`0x199042` | 静态确认 | 分支条件 + `0x17BAEE` 语义 + 7 只读引用 |
| `0x14E602` 为编程包装 | 静态 + 既有动态/文档一致 | 三条 wrapper 译码 + `probe_fw_update_ac50.py` 27/27 + 文档/模型 |

## 边界与遗留

- 本轮未改 C/H、未重建；新增 `probe_r47_reconcile_static.py`（242 PASS / 0 FAIL / 3 INFO / 2 STATIC）；`audit_assertions.py qemu-fr/tools`：218 个探针 0 FAIL / 75 条既有 WARN；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71 全绿（0 SKIP，0 失败，GATE_EXIT=0，`gate_r47.log`）**。
- R47-A 遗留：`0x9F58D453` bit6 直接/间接写者仍未定位（自然值 0x00）；D442 bit5 `0x15CA04`/`0x15CE38` 分支自然命中未观测（自然配置走 `0x15CD3A`）。
- R47-B 遗留：`u16[0x9F5B4A98]==0x90F0` 的上游来源/间接写者未定位；`0x1644CA` 路径未做新 QEMU 动态实跑；`0x17D06C` 与 `0x17CE54`/`0x19900E` 的派发入口未闭环；`0x1644CA` 写 2 的运行期自然命中仍待动态验证。
- R47-C 遗留：SDRAM `0x9F58C012`（源 ROM `0x28156E`）内部实现与返回码细节；`0x14E834` 序号运行期数值/跨 bank 切换仍未动态观测；6 个 `[OPEN]` 整项与前轮挂账继续保留。