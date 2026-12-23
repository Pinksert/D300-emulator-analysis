# R12：Task5 七轮状态机闭环——UART1 重武装、`0xA64EA`/vec `0x1E` 第二等待与 `set_flg(3)` 链

日期：2026-12-23
范围：A 段 `A3000111.bin` + 本地 WSL 既有 QEMU `/home/poohfch/qemu/build-fr/qemu-system-fr`（未重编译）。
探针：

- `qemu-fr/tools/probe_r12_uart_rearm.py`：**11 PASS / 0 FAIL**（静态指令/向量/槽位断言）
- `qemu-fr/tools/probe_r12_cycle7.py`：**18 PASS / 0 FAIL**（受控替身 7 轮闭环 + 链式唤醒）
- `qemu-fr/tools/probe_r12_rx_stall.py`：**6 PASS / 0 FAIL**（反证：仅慢速 UART 字节流会卡在第二等待）

产物：`results/analysis/artifacts/r12_rx7/r12_cycle7.json`、`results/analysis/artifacts/r12_rx7/r12_rx_stall.json`。

---

## 1. 结论摘要

1. **UART1 RX 使能的清除在 RX ISR 内，重武装在 Task5 侧**：`0xA6938` 末尾 `0xA6958 dmovb @0x8f` 写 `0`，关闭 UART1 RX 使能并把模型 `rx_pending_irq` 清零；下一次重武装要等 Task5 执行 `0xA67C2`：`0xA67C6` 写 `0x8f=0x0c`（bit2 FCR reset 清 FIFO 与 pending，bit0=0），`0xA67E8` 设阈值 `0x8c=2`，`0xA67EE/0xA67F0` 对 `0x8f` 做 `borl #1/#2` 重新使能。**所以单靠串口持续灌字节不可能产生第二次 RX IRQ**（R11 的「需重复注入」方向只对了一半：必须等 Task5 回到 `0xA67C2` 才行）。
2. **`bit0=1` 分支不是直接 `r8++` 回环**：`0xA64C8` 判 `0x3FF98` bit0=1 后 `0xA64CC` 调用 `0xA64EA`；`0xA64EA` 在 `0xA652A` 执行 `svc 0xDA slp_tsk` 睡第二次。**必须再有 vec `0x1E` 事件**：A 向量表 `vec 0x1E -> 0x080C52`，ISR 以 `btstl #1 @0x595` 门控、清 `0x595` bit0、`call` 回调槽 `0x3F054`（`0xA64EA` 写入 `0xA6A1A`），`0xA6A1A` 调 `svc 0xD9` 唤醒 Task5；Task5 回到 `0xA64CE` 才 `r8++`，再回 `0xA64C6` 调 `0xA67C2` 重武装并睡 `0xA6810`。
3. **因此每轮 = UART1 RX 奇数对 + vec `0x1E` 设备完成事件**。`r8` 从 0 到 7 需 7 对 UART1 RX + 7 次 vec `0x1E`：7 轮后 `0xA64E2 borh #8 @0x3FF99` 置 bit7；本次走 Task5 调用者 `0xA638A` 返回 `0xA638C` 门（`btsth #8 @0x3FF99`），经 `0xA63C0/0xA63E2` 执行 `set_flg(3,0x2000)`，`flag3` 位模式 `0x2000`；T5/T1/T6 均脱离 WAITING（T5=0、T1=0、T6=0x10，flag4 被消费为 0）。
4. **模型边界（诚实口径）**：QEMU A 侧未实现 `0x592/0x595` 设备，也无自然 vec `0x1E` 源（现有 A 侧仅 vec `0x2B/0x3F/0x23/0x24` 等）。`probe_r12_cycle7` 用 `D300_A_TICK2` 提供 vec `0x1E` 周期向量，并在 `0xA652A` 停点由 GDB 置 `0x595` bit0 模拟设备事件，属**受控替身**；UART1 RX 侧是真实模型 7 次 IRQ。`probe_r12_rx_stall` 证明无 vec `0x1E` 时纯 UART 流只 1 次 IRQ、状态全卡住。

---

## 2. 静态证据（`probe_r12_uart_rearm.py` 11 PASS）

| # | 地址/指令 | 含义 |
| --- | --- | --- |
| S1 | `0xA6954 ldi:8 #0`；`0xA6958 dmovb dir8=0x8f op1=1` | `0xA6938` 末尾写 UART1 `0x8f=0`：清 RX 使能（`rx_pending_irq` 清 0） |
| S2 | `0xA67C4 ldi:8 #0x0c`；`0xA67C6 dmovb dir8=0x8f` | `0xA67C2` 入口写 `0x8f=0x0c`：bit2 FCR reset 清 FIFO 与 pending，bit0=0 |
| S3 | `0xA67E6 ldi:8 #2`；`0xA67E8 dmovb dir8=0x8c` | 接收阈值 reg `0x8c=2` |
| S4 | `0xA67EA ldi:20 0x8f`；`0xA67EE borl u4=1`；`0xA67F0 borl u4=2` | 重新使能 RX / RX IRQ（`0x8f` bit0=1、bit1=1） |
| S5 | `0xA64FC ldi 0xA6A1A`；`0xA6500 ldi 0x3F054`；`0xA6504 st` | `0xA64EA` 写回调槽 `0x3F054=0xA6A1A` |
| S6 | `0xA6514 ldi 0x595`；`0xA6518 borh #1`；`0xA651A ldi 0x592`；`0xA6524 sth` | 置 `0x595` bit4；`0x592 |= 3`（启动/使能设备） |
| S7 | `0xA6526 ldi #0xda`；`0xA652A int #0x40` | `0xA64EA` 末尾 `svc 0xDA slp_tsk`（等 vec `0x1E`） |
| S8 | A 向量表 `0xFFC00+(255-0x1E)*4 -> 0x00080C52` | vec `0x1E` ISR 入口 `0x080C52` |
| S9 | `0x080C5C ldi 0x3F054`；`0x080C64 btstl #1 @0x595`；`0x080C6C bandl #0x0e`；`0x080C76 call` | vec `0x1E` ISR 读槽、`0x595` bit0 门控、清 bit0 后 call 槽 |
| S10 | `0xA6A26 ldi #5`；`0xA6A2C int`（`0xD9`） | 回调 `0xA6A1A` 调 `wup_tsk(5)` |
| S11 | `0xA64D8 blt rel9=0xF6`；`0xA64E2 borh u4=8` | `r8<7` 回 `0xA64C6` 再等；`r8>=7` 置 `0x3FF99` bit7 |

---

## 3. 动态闭环（`probe_r12_cycle7.py` 18 PASS）

环境：`D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2 D300_A_DISPATCH=1 D300_A_UART1=1 D300_A_UART1_IRQ=1`，加受控替身 `D300_A_TICK2=1 D300_TIMER2_VEC=0x1E D300_TIMER2_MS=1 D300_TIMER2_LVL=0x10`。GDB 断点驱动：在 `0xA6810`（等 UART RX 的 `slp_tsk`）发送下一对 `55 57`；在 `0xA652A`（等 vec `0x1E` 的 `slp_tsk`）置 `0x595 |= 1`。

| 检查 | 结果 |
| --- | --- |
| 7 次 `0xA6810` 睡眠 + 7 对 UART1 RX 注入 | `6810=7, pair_sent=7`，日志 `raise RX IRQ vec=0x23` **7 次** |
| 7 次 `0xA652A` 第二等待 | `652a=7`；每次停点 `0x3FF98=0x57`（bit0=1） |
| 7 次 `0xA64CE` r8++ | `64ce=7` |
| `0xA64E2` 置 bit7 | `64e2=1`，终值 `0x3FF99=0x80` |
| `set_flg(3)` 站点 | 走 `0xA63E2`（第二次门副本），其后 `0xA63E4` 停点；`flag3=0x00002000` |
| UART1 `0x8f` 重武装写入 | `0x0c`(FCR reset) ≥7 次、`0x0f` ≥7 次（D10）；`0x0f` 由 `borl #1/#2` 形成 |
| 链式状态 | T5 `00000000`、T1 `00000000`、T6 `00000010` 均非 WAITING；flag4=0（被 Task6 等待消费） |
| vec `0x1E` 受理 | 30+ 次（1ms 周期替身） |

事件序列（JSON 节选）：`0xA6810` → `0xA6812` → `0xA652A`(poke `0x595`) → `0xA64CE` ×7 → `0xA64E2`(b98=5700,b99=00) → `0xA63E2`(b98=5780,b99=80) → `0xA63E4`。

---

## 4. 反证：只灌 UART 流会卡在第二等待（`probe_r12_rx_stall.py` 6 PASS）

慢速 12 对 `55 57`、无 `D300_A_TICK2`/vec `0x1E`：

- `raise_count=1`（仅第一对）；`0x3FF98=0x57`（bit0=1）、`0x3FF99=0x00`、`flag3=0`、`flag4=0`；
- T5 `00010004`、T1 `00100004`、T6 `00100004` 全部 WAITING；
- `0x8f` 日志仅 boot 的 `0x0c/0x0d/0x0f` 与 handler 的 `0x00`，此后无重武装写入；
- 静态 S7 证明 Task5 当时睡在 `0xA652A`（`0xA64EA` 末尾 `slp_tsk`），非 `0xA6810`。

这解释了 R11 的困惑：不是「`rx_pending_irq` 偶尔没清」，而是 **RX ISR 关了 `0x8f` 后，Task5 自己进入了第二个等待，没人回到 `0xA67C2` 重武装**。

---

## 5. 模型缺口与下一步

1. **自然源缺口**：A 侧没有 `0x592/0x595` 器件模型，也没有能周期/事件驱动 vec `0x1E` 的自然外设；`0x595` bit0 当前在 RAM 中恒 0（`0xA64EA` 清 bit0/bit4 后只置 bit4）。需要给 `0x592` 器件建模：写 `0x592 |= 3` 后，在完成条件（或周期）置 `0x595` bit0 并请求 vec `0x1E`，ISR 的 `btstl #1 @0x595` 才自然通过。
2. **受控替身已排除固件侧逻辑疑问**：7 轮计数、bit7 置位、`set_flg(3)`、Task5/Task1/Task6 唤醒链全部可跑通；一旦器件模型补上，现有固件即可自然闭环。
3. **其它开放项**：Task6 `set_flg(4)` 槽位触发源（`0x3F0E4/0x3F07C/0x3F020` 等）、A 侧 vec 回调槽注册、T7 flag12→T19/T22、辅助 DMA 回填、SER50 边界本轮未新增，维持 R5~R11 口径；本轮未改 QEMU 模型/闸门脚本。