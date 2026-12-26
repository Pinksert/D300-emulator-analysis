# Round 53：WSL Debian 真实 QEMU 动态闭环 `--spi-duplex` 并修复桥接时序

> 真实双机 QEMU 动态验证（WSL Debian `qemu-system-fr` 8.2.0，含 `D300_A_UART3_TX_ANY_RX`）；修复 `d300_ab_bridge.py` 中 `SpiDuplexBridge` 两处与 R50 已验证时序不一致的 bug。闭环 Round 51 / Round 52 遗留的「`--spi-duplex` 真实双机动态验证」。

## 1. 环境更正（纠正 R51/R52 的错误结论）

前几轮反复记录「本机无 `qemu-system-fr` 二进制与 C 编译链（WSL 仅 python3）」，**该结论有误，根因是只检查了 WSL Ubuntu 发行版而漏查 Debian**：

| 项 | 实际情况（WSL Debian，用户 `poohfch`） |
| --- | --- |
| 编译工具链 | `gcc 14`、`make 4.4.1`、`ninja 1.12.1`、`pkg-config 1.8.1`、`glib-2.0/gthread-2.0 2.84.4`、`pixman-1 0.44.0`、`zlib 1.3.1`、`Python 3.13.5` |
| QEMU 二进制 | `/home/poohfch/qemu/build-fr/qemu-system-fr`（QEMU 8.2.0，2026-12-26 21:50 构建，34,081,032 B），`strings` 确认含 `D300_A_UART3_TX_ANY_RX` 与 `D300_CTR5C_BYTE_MODE` |
| 源码一致性 | `/home/poohfch/qemu/hw/fr/nikon_d300.c` 与仓库 `qemu-fr/hw/fr/nikon_d300.c` **逐字节一致** |
| 其余构建 | `~/qemu-w1..w6/build-fr/qemu-system-fr` 共 7 套；`~/d300repo` 软链指向本仓库 |

R50 探针 `find_qemu()` 默认路径正是 `~/qemu/build-fr/qemu-system-fr`，`d300_ab_bridge.py` 的 `QEMU` 默认值亦同，故本地可直接跑真实双机动态验证。

## 2. 真实 QEMU 复跑 R50 探针（基线确认）

```
cd ~/d300repo && python3 qemu-fr/tools/probe_r50_spi_duplex.py
→ R50 SUMMARY: 43 PASS / 0 FAIL / 3 INFO
```

`spi_duplex_ff`、`spi_duplex_pure`（零合成字节）均捕获 11 时钟 `cmd 0x02` 窗口、MISO `01 00×9 FE` 命中 A 侧 `0x0AD316 r0=0xFF`、通过后零 `0x02` 重试、B 进 `st=0x07`；`neg_no_any_rx` 负对照 0 命中。证明本地 QEMU 二进制与固件、开关完全可用。

## 3. 暴露并修复 `SpiDuplexBridge` 的两处真实 bug

R51 把 1B 全双工 SPI 移位寄存器合入 `d300_ab_bridge.py` 的 `--spi-duplex`，但当时仅靠纯 Python 自测（`--spi-selftest` 12/12）与 `proxy_selftest` 通过，未经真实双机运行。本次实跑暴露两处 bug（初跑 `xfers=1 cmd02_windows=0`，二次 `xfers=0`）：

| # | 位置 | 问题 | 修复（对齐 R50 `run_spi_case` 已验证逻辑） |
| --- | --- | --- | --- |
| 1 | `serve_u3()` | 切入 `spi` 阶段后未把每次时钟传输记录进 `sr.xfers`，且在非 spi 阶段多余调用 `sr.clock()`，导致 `find_cmd02_windows()` 恒为 0 | 在 `phase == "spi"` 分支先读旧 `miso_latch`、等 B 预装后读取 `next_miso` 并 `sr.xfers.append({"mosi","miso","next"})`，再回 `miso` 给 A；删除非 spi 阶段的 `sr.clock()` |
| 2 | `serve_ctr()` | `on_b_byte()` 在第 8 字节就地切 `phase="spi"`，使该字节未走「转发给 A」分支，A 收不到触发、不发 `cmd 0x02` 时钟（`xfers=0`） | 先按**切换前的** `was_spi` 决定：非 spi 阶段把第 8 字节照常转发给 A（该字节正是 A 发起 `cmd 0x02` 的触发），送达后才置 `miso_latch=0x00; phase="spi"`；spi 阶段则以 `byte & 0xFF` 锁存 `miso_latch` 并 `b_tx_ev.set()` |

两处均为桥接逻辑修复，`SpiDuplexShiftRegister` 纯逻辑状态机与 `--spi-selftest` 不变，默认 `--smoke-secs` 路径（gate STUB 维度）零改动。

## 4. 修复后真实双机验证

```
python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex                              # 默认 FWB=B3000112.bin
env FWB=~/d300repo/data/B3000111.bin python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex
```

两者一致：

```
A/B SPI-DUPLEX: alive=True phase=spi b_count=56 xfers=25 cmd02_windows=2 last_cmd02_miso=['0x1','0x0'×9,'0xfe']
PASS [SPI-DUPLEX]：1B 全双工 SPI 移位寄存器桥接完成 cmd 0x02 并持续供时钟
```

`b_count=56 / xfers=25 / cmd02_windows=2 / last_cmd02_miso=01 00×9 FE` 与 R50 `spi_duplex_pure` 完全一致；切入 `spi` 后由 A 持续供时钟、不再退回透明代理，为 `cmd 0x03+` 提供时钟通路。

## 5. 回归验证

- `--spi-selftest` **12/12 PASS**；`py_compile` OK
- `audit_assertions.py qemu-fr/tools` **222 探针 0 FAIL / 75 既有 WARN**（无新增）
- `audit_boundaries.py` `device_vars=180` / `undocumented_device=31` 口径不变
- `gate_all.sh` **71/71 全绿**（`gate_r53.log`，0 SKIP，0 FAIL）

## 6. 仍遗留

- `cmd 0x03+` 的真实固件应答链尚未捕获（`--spi-duplex` 已打通持续时钟通路，下一轮可在真实 QEMU 上延长运行时窗并加 `D300_WATCH` 观测点取证）；
- `cmd 0x07` 的 `r4=7` 入队来源动态取证（R52 静态不可唯一归属）。
