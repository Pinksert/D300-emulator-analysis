# Round 50：全双工 1 字节 SPI 移位寄存器对齐与双固件 `cmd 0x02` 自然通过

- 日期：2026-12-26
- 探针：`qemu-fr/tools/probe_r50_spi_duplex.py`（**43 PASS / 0 FAIL / 3 INFO**；3 例双机 QEMU）
- 工件：`results/analysis/artifacts/r50_spi_duplex/r50_spi_duplex.json`
- 代码改动：`qemu-fr/hw/fr/nikon_d300.c`（新增默认关闭开关 `D300_A_UART3_TX_ANY_RX=1`；已增量重编 `/home/poohfch/qemu/build-fr/qemu-system-fr`，零警告）
- 口径：`data/A3000111.bin`（基址 `0x80000`）与 `data/B3000111.bin`（基址 `0x40000`）

本轮彻底闭合 Round 48 与 Round 49 遗留的三项核心问题：为何 B 返回 `00×9 FE`（`~c7c = ~0x01 = 0xFE`）而不是 `0xFF`、为何 A 的长度门期望 11 字节而 B 只发出 10 字节、为何 B 的 `[0x9F58DA84]` 在主循环里反复发出 `0x01`。

## 1. 根因结论：1 字节全双工 SPI 移位寄存器

A↔B 串行总线并非异步“收一字节、回一字节”UART，而是 **1 字节全双工 SPI 移位寄存器**（B 侧 `dmovb #97` / `0x61` 预装 MISO 字节，等待 A 的下一时钟移出）：

| 时钟 | A→B（MOSI） | B→A（MISO，预装字节） | B 状态迁移 | A 侧关键状态 |
|---|---|---|---|---|
| 0 | `0x02` | `0x01`（`[0x9F58DA84]` 预装） | `st=1→0→2`，`DA83=0x02`，`c7c=[DA84]=0x01` | `cnt=0→1`，`[0x41A63]=0x01` |
| 1..8 | `06 01 11 00 00 00 00 E5` | `00×8` | `st=2→3→4`，`0x12F84E` 校验通过，预装 `[DA81]=0x00` | `cnt=1→9`，`[0x41A63]=0x01` |
| 9 | `0x00` | `0x00`（`[DA81]` = 响应长度 0） | `st=5→7`，预装 `~c7c = ~0x01 = 0xFE` | `cnt=9 == [0x41844]`，`[0x41848]` 保持 `0x0002` |
| 10 | `0x00` | `0xFE`（`~0x01`） | `st=7` (`0x12F952`) 清 `st=0`，`set_flg(3, 0x10)` | `cnt=10 == 9+2-1`，`[0x41A63]=0x01+0xFE=0xFF`，`0x0AD316` **通过** |

要点：

1. **校验恒等式闭环**：`0x12E2F4` 将 `c7c = [0x9F58DA84]` 设为 `cmd_b`（`0x01`；独立实验下若预装 `cmd 0x07` 则为 `0x07`、`~0x07=0xF8`）并非旧帧残留或固件缺陷，而是匹配 A 在 Clock 0 已收到的碰撞字节：`cmd_b + (~cmd_b & 0xFF) == 0xFF`。
2. **长度门差 1 字节闭环**：Round 49 的“B 只发 10 字节、A 等 11 字节”源自透明桥接把 B 的预装 MISO 字节提前了一个时钟发给 A；按 1 字节移位寄存器对齐后，`[DA81]=0x00` 正好落在 A 的 `count=9`、`~c7c=0xFE` 正好落在 `count=10`。
3. **B 队列重发机制**：`0x12E6F8` 入队时若项已设 `0x80` 则置 `0x40` 重发标记；`0x12E674` 完成当前获胜命令（`[DA82]`）出队时若见 `0x40` 则重新入队并 `set_flg(3, 0x08)`。`cmd 0x02` 碰撞时 B 获胜执行 `0x02`，原有 `0x01` 未被消费，所以在 `cmd 0x02` 结束后 B 会继续发出 `0x01`。
4. **QEMU 最小模型补强**：原 `D300_A_UART3_TX_IRQ=1` 在收到 `rx != 0x00` 时会清 `tx_ack_pending` 并取消 `tx_timer`，导致 Clock 0 碰撞（`A->0x02, B->0x01`）后 A 中断发包。本轮在 `qemu-fr/hw/fr/nikon_d300.c` 新增**默认关闭**开关 `D300_A_UART3_TX_ANY_RX=1`，仅在显式开启时允许任意 RX 字节在 `SCR:TIE (0x02 bit4)` 有效期间续排 `vec 0x13` 单次 2ms 定时器；未开启时完全保持 Round 49 行为。

## 2. 动态取证（3 例双机 QEMU）

| 用例 | 配置 | 11 时钟 `cmd02` MISO | `0x0AD316` 寄存器 | `0x0AD322` | 通过后 `0x02` 重试 | B `st=7` 发 `FE` |
|---|---|---|---|---|---|---|
| `spi_duplex_ff` | 1B SPI 锁存 + `TX_ANY_RX=1` + 初始 cmd01 后 `FF` | `01 00×9 fe`（第 1 次） | `r0=0xFF r1=0x0A r4=0xFE r11=0x41848 r12=0x41844` | **0** | **0** | 1 |
| `spi_duplex_pure` | 1B SPI 锁存 + `TX_ANY_RX=1`，**无任何合成字节** | `01 00×9 fe`（第 2 次） | `r0=0xFF r1=0x0A r4=0xFE r11=0x41848 r12=0x41844` | 1（首次撞 `st=0x0d`） | **0** | 1 |
| `neg_no_any_rx` | 负对照：`TX_ANY_RX=0`（默认） | 未完成（`c02_idx=None`） | **0 命中** | — | — | — |

说明：
- **`spi_duplex_ff`** 与 **`spi_duplex_pure`** 均未做任何 GDB poke、未篡改 `FE→00` 或 `FE→FF`；`spi_duplex_pure` 为 100% 纯双固件运行（零合成字节），第 1 次 `cmd 0x02` 因 B 仍停在 `st=0x0d` 而失败重试，第 2 次即自然命中 `0x0AD316 r0=0xFF` 并零重试通过。
- **负对照 `neg_no_any_rx`** 证实没有 `D300_A_UART3_TX_ANY_RX=1` 时，默认 `D300_A_UART3_TX_IRQ=1` 仍会在 Clock 0 收到 `0x01` 后中止后续发送，证明新开关是必要且默认隔离的。

## 3. 边界与下一步

1. 当前全双工 1 字节移位寄存器对齐位于测试桥接脚本内；`d300_ab_bridge.py` 与 `d300_ctr5c.c` 默认行为未改，后续若要把双机桥接升级为持续交互 `cmd 0x03+`，可将 SPI 移位寄存器模式作为 `--spi-duplex` 选项合入 `d300_ab_bridge.py` 并解决 `cmd 0x02` 后 B 继续发起 `cmd 0x01` 时 A 的时钟驱动（`mode=2` 期间由 A 或桥接持续发 `0x00` 移出 `03 31 31 31 68 00 00` 并回 `0xFF`）。
2. `0x12E6F8` 的全部调用方为何在 `cmd 0x01` 结束后仍保留/重发 `0x01`（以及 `0x07` 在独立 `d300-b` 下的入队条件）仍待专题拆解。
3. 验证：`probe_r50_spi_duplex.py` **43 PASS / 0 FAIL / 3 INFO**（退出 0）；`audit_assertions.py qemu-fr/tools` **221 个探针 0 FAIL / 75 既有 WARN**（无新增 WARN）；干净环境 `gate_all.sh` **71/71 全绿（0 SKIP，0 失败）**（`gate_r50.log`）。
