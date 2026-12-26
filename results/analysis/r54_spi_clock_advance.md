# Round 54：SPI 桥接主动时钟与 `cmd 0x03+` 断点动态定位

> 真实双机 QEMU（WSL Debian `~/qemu/build-fr/qemu-system-fr`，含 `D300_A_UART3_TX_ANY_RX`）下的无侵入动态取证；给 `d300_ab_bridge.py` 的 `SpiDuplexBridge` 增加可选观测/驱动能力，把 R53 遗留的「`cmd 0x03+` 应答链」从"待取证"推进到"断点明确定位"。新增 `probe_r54_spi_clock.py`（12 PASS / 0 FAIL）。

## 1. 问题与取证方法

R53 已闭环 `--spi-duplex`（`cmd02_windows=2`，MISO `01 00×9 FE`），但 `cmd 0x03+` 应答链仍未捕获。本轮先用桥接 socket 层导出完整 MOSI/MISO 字节流（100% 覆盖双机通信、无侵入），再尝试 `D300_WATCH` 观测 B 侧队列与主动时钟补拍。

## 2. 三项动态结论

### 2.1 被动模式：A 侧发完 2 次 `cmd 0x02` 后停拍

延长运行窗到 14s / 30s，A 侧 MOSI 恒为：

```
02 06 01 11 00 00 00 00 E5 00 00 00 | 02 06 01 11 00 00 00 00 E5 00 00 00 | 00 00 00
```

即 **2 次完整的 11 时钟 `cmd 0x02` 帧**（`cmd02_windows=[0, 12]`），此后 A 不再发 UART3 TX 时钟。B 侧日志显示其仍在持续通过 CTR5C 发字节（`#161 val=0x00`、`#163 val=0x01`、`c7c=0x97`、`st` 回到 `0x00`），A 侧 `vec=0x2B` 定时器正常跑到 `#8082`。**断点在 A 侧协议状态（发完 `cmd 0x02` 后等待新的命令推进条件），而非桥接未供时钟。**

### 2.2 `D300_WATCH` 不能用于 `--spi-duplex` 时序敏感场景

`D300_WATCH=0x9F58DA82`（B 侧获胜命令字节）实测把 B 拖到 `phase=c01 b_count=1 cmd02_windows=[]`，仅 1 次 `00→00` 写。原因：`d300_watch.c` 以覆盖 SDRAM 的 MMIO region 实现字节级监视，正常 RAM 访问退化为 MMIO 回调，显著拖慢 B 侧并破坏两机 socket 时序。因此后续取证改用桥接层字节流记录，并把 `D300_WATCH*` 保留为默认关闭的可选注入能力（供非时序敏感场景使用）。

### 2.3 主动补拍：打破停拍，但 A 仍重发 `cmd 0x02`

核实 C 实现 `d300_a_uart_rx_poll()`：`tx_any_rx || rx == 0x00` 且 `tx_ack_pending` 且 `regs[0x02] & 0x10` 时，任意 RX 字节都会重新武装 A 的 TX 定时器。据此给 `SpiDuplexBridge` 增加 `spi_clock_ms` 主动补拍：在**首个 11 时钟 `cmd 0x02` 窗口完成后**，桥接按节拍主动送当前 MISO latch 给 A。

| 模式 | b_count | cmd02_windows | xfers | auto_clocks | A 侧 MOSI（首个 11 时钟后） |
| --- | --- | --- | --- | --- | --- |
| 被动（默认） | 65 | `[0, 12]` | 27 | 0 | 第 2 次完整 `cmd 0x02` 帧后停拍 |
| 主动补拍 `30ms` | 39 | `[0]` | 16 | 176 | `2, 2, 2, 2`（持续以 `0x02` 重发） |

主动补拍成功借 `TX_ANY_RX` 打破 A 停拍（`auto_clocks=176`、A 持续吐出 MOSI），但 MOSI 首字节始终为 `0x02`、**全程无 `0x03`**。由此确定：`cmd 0x03+` 的触发不在 SPI 线本身，需另行定位 A 侧命令推进条件或 B 侧主动发起路径；主动补拍作为默认关闭的可选驱动能力保留，不改变 `--spi-duplex` 默认行为。

## 3. 桥接增强（均默认关闭，零回归）

`qemu-fr/tools/d300_ab_bridge.py` 的 `SpiDuplexBridge.__init__` 新增三个可选参数：

- `watch_a` / `watch_b`：分别向 A/B 进程注入 `D300_WATCH*` 观测点（可各自指定独立 `D300_WATCH_LOG`）；
- `spi_clock_ms`：首个 `cmd 0x02` 窗口后主动补拍节拍（毫秒），默认 `None` = 仅被动响应。

`run()` 返回值新增 `auto_clocks`、`watch_a_log`、`watch_b_log` 字段。默认 `--spi-duplex` 路径与 `gate_all.sh` STUB 维度零改动。

## 4. 验证

- `probe_r54_spi_clock.py` **12 PASS / 0 FAIL**（真实 QEMU 双机：被动 + 主动补拍两例；无 QEMU 时动态用例自动 SKIP 仅跑静态）
- `--spi-duplex` 默认路径回归：`b_count=56 xfers=25 cmd02_windows=2 last_cmd02_miso=01 00×9 FE` → PASS，与 R53 一致
- `--spi-selftest` **12/12 PASS**；`py_compile` OK
- `audit_assertions.py qemu-fr/tools` **223 探针 0 FAIL / 75 既有 WARN**（新增探针无 WARN）；`audit_boundaries.py` `device_vars=180` / `undocumented_device=31` 不变
- `gate_all.sh` **71/71 全绿**（`gate_r54.log`）

## 5. 仍遗留

- A 侧 `cmd 0x02` 通过后的命令推进条件（为何持续重发 `0x02` 而不发 `0x03`）：需对 A 侧命令调度链与 B 侧 `0x12E6F8` 队列的后续入队（尤其 `r4=7` 的 `cmd 0x07`）做交叉动态取证；
- `cmd 0x07` 的 `r4=7` 入队来源（R52 静态不可唯一归属）。
