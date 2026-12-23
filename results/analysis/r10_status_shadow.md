> **R11 更正**：`0x86` 实为 UART1 MMIO 寄存器（基址 0x80 的 +6/+7 RDR），不是共享 RAM；`0x3FF98` 是 UART1 接收字节。R10 的「共享/异步状态字」机制判断撤回，详见 `r11_uart86_rx_byte.md`。

# Round 10：`0x3FF98` 状态影子 `0x86` 与「连续 7 次 bit0=1」门

日期：2026-12-23 ｜ 探针：`probe_r10_handler_bp.py`（**7 PASS**，Z0 断点）、`probe_r10_watch_src.py`（**PASS**，`D300_WATCH=0x86`）

## 核心结论

1. **`0x3FF98` 不是 `0xA6938` 计算出来的位域，而是直接页 `0x86` 低字节的还原（影子）**。
   - `0xA6938 dmovh dir9=67`：`r13 = *(uint16_t*)0x86`（`67*2=0x86`）；
   - `0xA693A mov rj=13,ri=0` → `r0=r13`；`0xA693C ldi r12=0x3FE64`；`0xA6940 sth r0→0x3FE64`；
   - `0xA6942 dmovh @0x86→r13`；`0xA6944 mov r13→r0`；`0xA6946 ldi r12=0x3FF98`；`0xA694A stb r0→[0x3FF98]`。
   - 断点实测：进入 `0xA6938` 时 `0x86=0x00AA`；到 `0xA694A` 时 `r0==r13`（一次采样 `0xAA`，另一次采样 `0x11` 且此时 `0x86=0x0022`），写入值完全来自 `0x86` 返回字。

2. **`0x86` 在 A 侧 UART1 路径中没有任何 CPU-A 写**：
   - `D300_WATCH=0x86 len=2` 从 boot 到 UART1 RX IRQ 注入结束：`W` 记录 **0 条**（`r10_watch_0x86.log`）；
   - 但 GDB 停点之间读到 `0x86` 由 `0xAA → 0x22 → 0x33` 变化，且 `0x3FF98@0xA64C8` 一次为 `0xAA`（bit0=0），另一次为 `0x11`（bit0=1）。
   - 结论：`0x86` 是**共享/异步状态字**（候选为 B-CPU/双机共享 RAM 或设备侧更新），不是 A 侧 UART1 ISR 或 handler 写入；具体写者与更新条件尚未定位，是本轮留下的最大线索。

3. **门条件修正：bit0=1 必须连续 7 轮才置 `0x3FF99` bit7**（R9 只写到「bit0=1」不够精确）：
   - `0xA64C8 btstl u4=1`（bit0）为 1 → `0xA64CC call 0xA64EA` → `0xA64CE add r8,1` → `extuh`；
   - `0xA64D2` 再次测 bit0；若为 1 → `0xA64D6 cmp r8,7`、`0xA64D8 blt rel9=246`（9 位有符号 -10 → 目标 `0xA64C8`）**回环继续轮询**；
   - 仅当 `r8 >= 7` 才不跳转，顺序落到 `0xA64DA/DC`（r8<7 则 return）并由 `0xA64E2 borh u4=8` 置 `0x3FF99` bit7。
   - 实测那次 `0x3FF98=0x11`（bit0=1）时 r8 仅 1，仍回环/失败，`0xA64E2` 未命中，终态 flag3=0、flag4=0、T5/T1/T6 仍 WAITING。

4. **`0x3FF98 ↔ 0x86` 是保存/还原对**：函数 `0xA6530` 在 `0xA658C ldi r13=1` → `0xA658E` 把 1 写到 `0x86`，随后 `0xA6590 ldub [r6=0x3FF98]`、`0xA6592 mov r0→r13`、`0xA6594` 把 `*(u8*)0x3FF98` 存回 `0x86`。也就是说 Task5 在等待前把状态存到 `0x86`，handler 醒来再还原到 `0x3FF98`；`0x86` 其余静态写者均在 Task5/状态机段：`0xA68C0/0xA68C6/0xA68CC/0xA68E6/0xA699C/0xA69EA/0xA6A06/0x0F875C`（另 `0xFFFAE` 为 byte 写入）。

## Task6 `set_flg(4)` 站点与回调表/槽位

| 站点 | 所在函数 | 调用/注册证据 | 槽位 |
|---|---|---|---|
| `0xA93A6` (bit8) | `0xA92E8` | `0xA7F7A` 载入函数地址，`0xA7F82` 存入 | `0x3F0E4` |
| `0xA9636` (bit9) | `0xA9616` | `0xA80E8` 载入、`0xA80F0` 存入；`0xA92E8` 内 `0xA9318→0xA9320` 自切换到 `0xA9616` | `0x3F0E4` |
| `0xA9652` (bit9) | `0xA963A` | `0xA8108` 载入，`0xA810C` 经 r11 存槽（槽地址动态） | 候选邻近状态槽 |
| `0xA9612` (bit9) | `0xA95F2` | 引用站点 `0xA8F72` | 待定 |
| `0xA93FA` (bit10) | `0xA93AE` | `0xA8218` 载入、`0xA8220` 存入 | `0x3F07C`（R7 已确认） |
| `0xA9444` (bit10) | `0xA9402` | 位于 `0xA93AE` 跳转后续段；同函数引 `0xA9560`@`0xA9446` | 待定 |
| `0xA9474`/`0xA953E` (bit7) | `0xA944C` | 无直接 `ldi` 指针引用，可能经跳转/表间接进入 | 待定 |
| 辅助 `0xA9560` | `0xA9560` | `0xA8222` 载入、`0xA8226` 存入 `0x3F020` | `0x3F020` |

`0x3F0E4` 是 `A92E8`↔`A9616` 共享的状态机回调槽；`0x3F07C` 为 `A93AE`。这解释了 R7 trace 看不到 `set_flg(4)`：这些回调只在状态机/其它事件触发时才运行，UART1 RX IRQ 路径只调用 `0x3F074`（Task5 槽）。

## 下一步

- 追 `0x86` 的异步写者（优先查 B-CPU/共享 RAM 侧与 `D300_WATCH` 是否只挂 A-CPU；以及 `0x86` 在停点变化的真实来源）。
- 追 bit0 连续 7 轮为 1 的自然事件条件（与 `0xA64EA` 的语义联读）。
- 继续映射 `0xA963A`/`0xA95F2`/`0xA944C` 的槽位与触发者，串起 `0x3F0E4`/`0x3F07C` 状态机到 Task6 `wai_flg(4,0x780)`。
- A vec 槽、T7 flag12→T19/T22、aux DMA 回填、SER50 边界维持 R5~R9 口径，未改模型。

## 产物

- `qemu-fr/tools/probe_r10_handler_bp.py`（7 PASS）
- `qemu-fr/tools/probe_r10_watch_src.py`（PASS）
- `results/analysis/artifacts/r10_bp/{r10_handler_bp.json,r10_watch_0x86.log,r10_watch_0x86.json}`