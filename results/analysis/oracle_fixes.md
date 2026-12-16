# §9 量具修复 + 实时操作命中点稳定性（2026-12-16）

依据：`qemu-fr/docs/code-review-handover.md` §9（Oracle 侧审查）、§9.7 修复优先级。
提交：`ba36aa1`。验收：`bash qemu-fr/tools/gate_all.sh` → **30 行全绿**（3m31s）。

## 1. 指令语义（§9.1 A1 / A4，Oracle + QEMU 同步）

| 项 | Oracle（`emu/fr_emu.py`） | QEMU（`qemu-fr/target/fr/insns-impl.c`） |
|---|---|---|
| **A1** `andh/orh/eorh/andb/orb/eorb` | `502-520`：按 CGEN `fr30.cpu:659-671` 设 Z/N（h: Z=低16位为0、N=bit15；b: Z=低8位为0、N=bit7），V/C 不动 | `1144-1176`：`fr_logic_rmw` 经 `fr_op_zn` 设 Z/N（结果左移到 bit31 复用 32 位判 N/Z），V/C 保留 |
| **A4** `st Ri,@-R15` | `721-737`：先保存 Ri，再 `r15-=4`，再写内存（Ri==R15 存减 4 前值） | `430-442`：`tcg_gen_mov_i32(val, cpu_r[ri])` 后减 4，再 `qemu_st MO_TEUL` |

- 新定向测试 `qemu-fr/tools/oracle_sem_test.py`（判据独立按 CGEN）：**修复前 31 项 FAIL → 110/110 PASS**；
  末尾 A5 信息探针记录现状。已入 `gate_all.sh`。
- 回归：`insn_diff.sh` 2624/2624、`branch_diff.py` 320/320、`ctrl4_diff.py` 48/48、`parity_run.sh` 35/35；
  `emu/fr_selftest.py` 全过；黄金快照未改。
- **A2（div1 Z）、A3（mulh/muluh Z）、A5（xchb 高 24 位）未改语义**：需 FR 手册/真机裁定，保持现状并记录。

## 2. Oracle 机器/设备层（§9.4/§9.5 F1–F14）

新定向测试 `qemu-fr/tools/oracle_infra_test.py`：**修复前 28/68 → 68/68 PASS**（已入 `gate_all.sh`）。

- F1 串口 IRQ：`machine.py` 补 `serial.irq = icu.raise_line`；timer 保持无接线。
- F2 framebuffer RAM：`extra_ram` 补 `(0x9F370000, 0x001E0000, "ram-vram")`（与 nodes/sdram 无重叠）。
- F3 dual60 快照名冲突：实例唯一名 `dual600`/`dual601`。
- F4 `reset()` 清 `blocked/exited/task_boot`；F14 `reset()` 清审计计数与 RAM 并重放 pokes。
- F5 去 ctrl40/ctrl50 重复 append；F6 `bus._insert` 补双向重叠检查。
- F7 timer/serial 多字节按大端逐字节读写。
- F8/F9/F10 `frbox_selftest.py`：恒真断言、字面量自比较、缺 Pillow SKIP 保护。
- F11/F13 注释与实现一致；F15 未改（语义冲突，留后续）。
- `emu/frbox_selftest.py`：**5838/5838 通过，跳过 3 条（可选依赖缺失），退出码 0**
  （修复前缺 Pillow 直接中止、无汇总）。恢复 `results/frbox/` 137 个历史断言输入文件（`343a870` 清理后自检 v83+ 依赖缺失）。
- `probe_vec1b.sh` 适配 F1：Oracle D 由 `push_rx` 自身拉 IRQ，不再手工二次注入 → 四方裁定 4/4 PASS。

## 3. 实时操作通道命中点最终修正

- QEMU `fr-cpu.live-cmd-rp-lo/hi`（默认 0/0 关闭）：在 `live-cmd-pc` 命中点用运行期 `cpu_rp`（call 返回地址）
  做 `[lo,hi)` 过滤后调用 `fr_live_cmd`。
- `--op` 配置：`live-cmd-pc=0x138CA0`、`rp-lo=0x138D4C`、`rp-hi=0x139130`（共享出队入口仅限 UI 等待包装器调用点）。
  修正无过滤时约 1/8 偶发吞 OK 事件；避免 `0x139082` 换屏后不生效。
- 实测：`live_op_selftest.py` 连续 6/6 PASS；`folder_select (0x9F5B7030)` 连发事件 3/3 生效；`qemu_left=0`。

文档：`qemu-fr/docs/code-review-handover.md` §9.8、`qemu-fr/docs/realos-dispatch.md` §128、
`results/analysis/live_operation.md` §7、`results/analysis/interactive_ops_design.md` §8、根 `README.md`。


---

**后续（2026-12-16 中午）**：A2/A3/A5 已由 Fujitsu 手册裁定并修复（见 `manual_and_hw_fixes.md`），
`oracle_sem_test.py` 现 200/200；§4.7 poke+watch 与 §2.9 设备层亦已处理，`gate_all.sh` 31 行全绿。
