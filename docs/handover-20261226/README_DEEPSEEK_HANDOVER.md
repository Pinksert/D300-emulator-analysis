# Nikon D300 QEMU Dual-Firmware IPC Handover Bundle (2026-12-26)

本压缩包汇总了 Nikon D300 双固件（`A3000111.bin` ↔ `B3000111.bin`）QEMU 仿真环境的最新代码、编译产物、分析脚本与截至第 29 节的完整交接文档，可直接交给其他电脑上的 DeepSeek 或开发者继续推进。

## 目录结构

- `d300_known_issues_handover.md` — 完整逆向与联调交接记录（第 1–29 节）
- `D300-emulator-analysis/` — 主仓库工作副本（含 `data/` 固件、`emu/fr_dis.py` FR 反汇编器、文档与测试脚本；已剔除 `.git`）
- `qemu-fr-src/hw/fr/` — 最新修改的 QEMU 8.2 FR 外设源码（重点改动：`nikon_d300.c`、`d300_ctr5c.c`）
- `qemu-fr-src/target/fr/` — QEMU 8.2 FR CPU TCG 目标源码
- `bin/qemu-system-fr` — Linux x86_64 最新增量编译产物（已包含全部默认关闭开关）
- `scripts/dual_live_ipc_test.py` — 可直接复现的双机 `cmd 0x01 → cmd 0x02` 实时联调脚本（相对路径，无硬编码容器路径）
- `scripts/standalone_b_c02_repro.py` — 5 秒纯独立 `d300-b` 复现脚本（复现 `cmd 0x01 → 0xFF → TX #24 (0x01) → cmd 0x02 → TX #44 (0xFE)`）

## 本轮已验证的关键进展（默认关闭开关）

1. **`hw/fr/nikon_d300.c`**：新增 `D300_A_UART3_TX_IRQ=1`（默认 `D300_A_UART3_TX_VEC=0x13`、`D300_A_UART3_TX_LVL=1`）。采用 `tx_ack_pending` 在 `DR(0x07)` 写非零字节后，仅在收到 `B->A: 0x00` ACK 且 `SCR:TIE (0x02 bit4)` 有效时挂载单次 `2ms` 定时器触发 `vec 0x13`。
   - 效果：零刷屏、零重复 `cmd 0x01`；`0x0AD212 hits=9`（精确发出 `06 01 11 00 00 00 00 e5 00`），`0x080A54` 由 `10,949` 降至 `12`。
2. **`hw/fr/d300_ctr5c.c`**：纯诊断增强，在 `IPC TX byte` 日志中附带打印 `st=[0x9F58DA86]`、`sub=[0x9F58DA85]`、`idx=[0x9F58DA7F]`、`cmd=[0x9F58DA80]`、`c7c=[0x9F58DA7C]`。
3. **当前已闭环的因果链**：
   - `cmd 0x01`（B→A）：`B->A: 01` → `A->B: 00` → `B->A: 03 31 31 31 68 00 00`，A-CPU 单次完整命中 `0x0AD354 → 0x0AD030 → 0x0AD112 → 0x082572 → 0x0825D4 (flag9=0x4000) → 0x0815C8`，`0x0AD35A = 0`。
   - `cmd 0x02`（A→B）：`A->B: 02 06 01 11 00 00 00 00 e5 00`，B-CPU `0x0EF84E` 校验通过（`0xFF == 0xFF`），但在 `0x0EF8C2` 返回 **`0xFE`**（`~c7c = ~0x01`），导致 A-CPU `0x0AD31A (cmp #0xFF, r0)` 失败并每 `2.5s` 重试。
   - **已钉死 `c7c = 0x01` 来源**：B 在 `0x0EFB10`（`set_flg(3, 0x10)`）结束 `cmd 0x01` 后，经 `sub=0x01` 再次进入 **`0x0EE16E..0x0EE1BE`** 主动发出 `TX #24 (0x01)` 并写 `c7c = 0x01`；随后转入 `0x0EE370 (st=0x02)` 接收 `cmd 0x02` 时未清零 `c7c`。

## 快速运行

```bash
# 1) 双机实时联调（需要 libslirp.so.0 在系统库路径或 LD_LIBRARY_PATH 中）
python3 scripts/dual_live_ipc_test.py

# 2) 5 秒独立 B 侧复现
python3 scripts/standalone_b_c02_repro.py
```

如果在其他电脑上重新编译 QEMU 8.2：将 `qemu-fr-src/hw/fr` 与 `qemu-fr-src/target/fr` 覆盖进 QEMU 8.2 源码树，按常规 `fr-softmmu` 目标编译即可。

## 建议给下一位 DeepSeek 的第一步

直接追踪 `B3000111.bin` 中 **`0x0EE16E`** 的调用者（为什么 `0x0EFB10` 调用 `set_flg(3, 0x10)` 后 B 仍再次主动起发 `cmd 0x01` / `TX #24 (0x01)`），即可彻底跨过 `cmd 0x02` 推进到 `cmd 0x03+`。
