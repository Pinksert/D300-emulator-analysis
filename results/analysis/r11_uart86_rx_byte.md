# Round 11：`0x86` 是 UART1 寄存器（+6/+7）而非共享 RAM；`0x3FF98` = 收到的 UART1 字节

日期：2026-12-23 ｜ 探针：`probe_r11_uart86_writers.py`（**3 PASS**，断点）、`probe_r11_odd_state.py`（**3 PASS**，全 0x55 流）、`probe_r11_odd_rx.py`（日志辅助）

## 对 R10 结论的更正（关键）

R10 说「`0x86` 是共享/异步状态字、A 侧 0 写」**机制判断错误**，本轮已实证更正：

1. **`0x86` 是 UART1 MMIO 寄存器，不是 RAM**：`d300-a` 的 UART1 基址 `0x80`、长度 16（`nikon_d300.c` `d300_a_uart_add(0x00080, 16, 7, ...)`），其中 `+6 = 0x86` 是 `regs[6]`，`+7 = 0x87` 是 `dr_off=7` 的 RDR/TDR。
2. **`dmovh @0x86` 是 16 位大端读两个 UART 寄存器**：高字节 `regs[6]`、低字节 `regs[7]`。读 `regs[7]`（RDR）时模型从 `rx_buf` 弹出一个接收字节写入 `regs[7]`（`nikon_d300.c` `d300_a_uart_read` `a == u->dr_off` 分支），所以 `r13` 的低字节 = **下一个 UART1 收到的字节**。
3. **R10 观察到的 `AA/11/22/33` 就是注入的 9 字节序列 `55 AA 00 11 22 33 44 55 66` 中的字节**（取决于弹出位置），不是异步状态字；而且 GDB `read(0x86,2)` 本身也会经 RDR 弹出下一字节，所以停点间读值从 `AA→22→33` 变化其实是「每次读都消耗一个 RX 字节」。
4. **`D300_WATCH=0x86` 0 写的原因**：UART1 以 priority 2 的 overlap MemoryRegion 覆盖 0x80..0x8F，`d300_add_watch` 默认 priority 0 被遮住，所以看不到写；并非没有写者。断点实证固件确实写 `0x86`：
   - `0xA6804` 写 `r13=5`（16 位写 `0x0005` → `regs[6]=0, regs[7]=5`），下一停点 `0x86` 半字读回 `0x0005`；
   - `0xA680A` 写 `r13=0`；`probe_r11_uart86_writers.py` 断言 W1/W2/W3 全过。
   - 全镜像 `dmovh op1=1 @0x86` 写者为 `0xA658E/0xA6594/0xA661C/0xA662A/0xA6632/0xA664A/0xA6666/0xA6704/0xA6718/0xA6720/0xA6730/0xA6746/0xA67B0/0xA6804/0xA680A/0xA6868/0xA69EA/0xA6A06/0x0F875C`。
5. 因此 **`0x3FF98` 是 UART1 接收字节的快照**：`0xA6938` 读 `0x86` 半字拿到 `0x00AA`（`0x86=0, 0x87=AA`），把低字节 `0xAA` 写到 `0x3FF98` 与 `0x3FE64`（`0xA6940 sth`）；`0x3FF98=0x11` 对应收到 0x11。R10「`0xA6938` 还原 AA/11 的差异」即当时 RDR 队首字节不同，并非事件状态差异。

## 全 0x55 奇数流验证

- 向 UART1 注入 24×`0x55`（或慢速 16×`0x55`）后采样：
  - `0x3FF98=0x55`、`0x3FE64=0x0055`（bit0=1）；
  - 但 `0x3FF99=0x0000`、`flag3=0`、T5/T1/T6 仍 WAITING，`set_flg(3)` 仍未达。
- 原因：门 `0xA64C8 btstl#1` 为 1 时 `call 0xA64EA`（诊断/日志函数，不读 UART）并 `r8++`；`0xA64D6 cmp r8,7; blt rel9=246` 按 `sx(rel9,8)` 取 -10，目标 `0xA64C6`（再次 `call 0xA67C2` 等待 helper）——即 **需要同一次 `0xA64BC` 调用内 7 次唤醒且每次门现场 bit0=1**，r8 累积到 7 才落到 `0xA64E2 borh#8` 置 `0x3FF99` bit7。
- 当前 UART1 注入只产生 **1 次 RX IRQ**（日志仅一条 `raise RX IRQ vec=0x23 ...`；慢注入也一样，因为模型 `!rx_pending_irq` 需要固件清 `regs[0x0f] bit0` 或 FCR 后才重武装），无法凑满 7 次唤醒循环。下一步需要找能重复唤醒 Task5 7 次的自然事件（或固件清除 RX IRQ pending 的寄存器序列使 UART 重武装），同时保持 `0x3FF98` bit0=1。

## 其余开放项

- Task6 `set_flg(4)` 槽位映射维持 R10 结果（`0x3F0E4` 状态机共享槽 `A92E8↔A9616`、`0x3F07C=A93AE`、`0x3F020=A9560` 等），本轮未发现新的触发源。
- A 侧 vec 回调槽、T7 flag12→T19/T22、辅助 DMA 回填、SER50 边界维持 R5~R10 口径，未改模型。

## 产物

- `qemu-fr/tools/probe_r11_uart86_writers.py`（3 PASS）
- `qemu-fr/tools/probe_r11_odd_state.py`（3 PASS）
- `qemu-fr/tools/probe_r11_odd_rx.py`（辅助日志）
- `results/analysis/artifacts/r11_uart86/{r11_uart86_writers.json,r11_odd_state.json,r11_odd_rx.log}`