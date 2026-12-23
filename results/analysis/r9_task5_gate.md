# Round 9：Task5 正常完成门——`0x3FF98` bit0 → `0x3FF99` bit7 → `set_flg(3)`

日期：2026-12-23 ｜ 探针：`qemu-fr/tools/probe_r9_task5_gate.py`（**11 PASS / 0 FAIL**，纯静态）+ `r9_watch.log`（`D300_WATCH=0x3FF98,0x3FF99`，UART1 RX IRQ 注入动态写记录）

## 结论（先说重点）

1. **`set_flg(3)` 的门是 `0x3FF99` bit7**：Task5 在 `0xA6308` 把 `0x3FF99` 载入 `r9`，`0xA638C btsth u4=8`（掩码 `8<<4=0x80`）测 bit7；为 0 时 `beq → 0xA63B4`（跳过 `set_flg(3)`，调用等待 helper 回环），为 1 时才走 `0xA6390..0xA63AC set_flg(3, 0x2000)` → `0xA63B2 ext_tsk`。
2. **置 `0x3FF99` bit7 的唯一站点是 `0xA64E2 borh u4=8`**（`r0=0x3FF99` 由 `0xA64DE` 载入，位于等待 helper `0xA64BC` 唤醒返回之后），但前面有 `0x3FF98` bit0 硬门：
   - `0xA64C0` 载入 `0x3FF98` 到 `r9`；唤醒返回后 `0xA64C8 btstl u4=1`（掩码 `0x01`）测 bit0；
   - bit0=0 时 `beq 0xA64D2`，再次 `btstl #1` 后仍为 0 → `0xA64DC blt 0xA64E4`（直接 return），**不会执行 `0xA64E2 borh #8`**；
   - bit0=1 时才会走 `call 0xA64EA`、计数比较，并（满足分支条件时）由 `0xA64E2` 置 `0x3FF99` bit7。
3. **当前运行态 `0x3FF98=0xAA`（bit0=0）**，所以 `0x3FF99` bit7 永远不会被置位，`0xA638C` 门恒为 0，`set_flg(3)` 分支在现有事件路径下结构性不可达——这解释了 R8「`wup_tsk(5)` 已命中、Task5 被唤醒，但 `set_flg(3)` 仍不出现且 Task5 回到等待」。
4. **动态写观察（`r9_watch.log`）与静态完全吻合**：
   - `0x3FF98`：`step=1536107207` `pc=0x000A694A` `old=00 → new=AA`（唯一实写者，落点指令 `0xA694A stb`，地址由 `0xA6946` 载入 `r12`）；
   - `0x3FF99`：`step=1536107870` `pc=0x000A6700` `old=00 → new=20`（`0xA6700 borh u4=2`，掩码 `0x20` 置 bit5，663 步后紧随回调完成路径）；
   - 全程 **没有** `pc=0x000A64E2` 的写记录（bit7 未置位）。
5. **`0x3FF99` 其余写者**：`0xA6700 borh#2` → bit5（与观测 `0x20` 一致）；`0xA6978 borh#4` → bit6（mask `0x40`）；`0x3FF98` 的读点 `0xA6452 btstl u4=12` 测 mask `0x0C`（bits2/3）。`0x3FF98` 的 `0xAA` 各 bit 中 bit0 是完成闸门位，其余位（1/3/5/7）语义仍未定，需追 `0xA6938` 内 `0xAA` 的构造来源与 bit0 正常置位条件。

## 关键站点（静态反汇编 + 掩码规则）

FR30 位操作立即数为掩码（见 `emu/fr_emu.py`）：`btstl u4` → mask `u4`；`btsth/borh u4` → mask `(u4<<4)&0xFF`。

| 站点 | 指令 | 语义 | 作用 |
|---|---|---|---|
| `0xA6308` | `ldi:20 i=0x3FF99, ri=9` | `r9=0x3FF99` | 门对象 |
| `0xA638C` | `btsth u4=8, ri=9` | mask `0x80` (bit7) | `set_flg(3)` 门 |
| `0xA63A0` | `set_flg(2,0x4000)` | — | 门通过分支 |
| `0xA63AC` | `set_flg(3, r5=[0x3FE56]=0x2000)` | — | 目标 `set_flg(3)` |
| `0xA63B2` | `ext_tsk` | — | 门通过后退出任务 |
| `0xA64C0` | `ldi:20 i=0x3FF98, ri=9` | `r9=0x3FF98` | 状态对象 |
| `0xA64C8` | `btstl u4=1, ri=9` | mask `0x01` (bit0) | 完成位测试 |
| `0xA64DE/0xA64E2` | `ldi r0=0x3FF99; borh u4=8, ri=0` | mask `0x80` (bit7) | 置 `0x3FF99` bit7 |
| `0xA6946/0xA694A` | `ldi r12=0x3FF98; stb` | — | 唯一实写 `0x3FF98`（动态得到 `0xAA`） |
| `0xA6452` | `btstl u4=12` | mask `0x0C` | `0x3FF98` bits2/3 |
| `0xA6700` | `borh u4=2` | mask `0x20` (bit5) | 置 `0x3FF99` bit5（观测 `0x20`） |
| `0xA6978` | `borh u4=4` | mask `0x40` (bit6) | 置 `0x3FF99` bit6 |

## 仍未解 / 下一步

- `0x3FF98` bit0 的正常置位源：静态立即数写者只有 `0xA694A`，动态该点在 UART1 回调路径下写入 `0xAA`（bit0=0）；需确认 `0xAA` 是事件/结果编码，以及哪条路径能给出 bit0=1 的状态码（可能涉及 `0xA6938` 的入参或另一条完成分支/计算指针写）。
- `0x3FF99` bit7 的另一可能入口：确认 `0xA64EA` 内计数比较（`< 7` / 计数门）之外是否还有无需 bit0 的置位路径。
- Task6 `set_flg(4)` 八站点调用者/同表回调槽：本轮已确认相邻槽 `0x3F07C=0x0A93AE` 即含 `0xA93FA set_flg(4,0x400)` 的函数入口；其余站点（`0xA9474/0xA953E/0xA9612/0xA9636/0xA9652/0xA9444/0xA93A6`）的槽位注册与触发源留待 R10 继续。

## 产物

- `qemu-fr/tools/probe_r9_task5_gate.py`（11 PASS）
- `results/analysis/artifacts/r9_gate/r9_task5_gate.json`
- `results/analysis/artifacts/r9_gate/r9_watch.log`（动态写记录）