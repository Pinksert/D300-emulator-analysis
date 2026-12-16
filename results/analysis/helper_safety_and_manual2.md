# 手册续查（MULU N / ENTER）+ 探针 TLB 安全 + F15 + 协处理器差分（2026-12-16 午后）

依据：`qemu-fr/docs/code-review-handover.md` §2.9 后续、§4.7、§9.2 B1、§9.5 F15、§9.6，
以及 Fujitsu 手册 **CM71-00101-5E**（archive.org `manualsbase-id-412454`）与 **MB91F109 Hardware Manual**。

## 1. 手册续查与修复

| 项 | 手册（原文/示例） | 旧实现 | 处理 |
|---|---|---|---|
| **MULU N**（§7.34） | `N` = **MDL bit31**；`Z=(MDL==0)`、`V=(MDH!=0)`、`C` 不变（MUL §7.33 核实一致） | Oracle `fr_emu.py` 与 QEMU `helper.c` 都取 `MDH bit31` | 两侧改 `MDL bit31`；`oracle_sem_test.py` 加 A6（9 组×6 字段） |
| **ENTER**（§7.133 p254-255） | `R14→(R15-4)；R15-4→R14；R15-extu(u8*4)→R15`；示例 `ENTER #0CH`(0x0F03, raw u8=3)：R15 `7FFFFFF8→7FFFFFEC`、R14=`7FFFFFF4` | 旧 Oracle/QEMU 先 `R15-=4` 再减 `raw*4`，**多减 4**（`§9.2 B1 的旧判断被推翻`；CGEN `f-u10` 带 `sll 2` 语义本正确） | 两侧按公式修；`oracle_sem_test.py` 加 A7（手册示例 + enter #0/#4 + LEAVE §7.134 p257） |
| **INTE**（§7.92 p190 / §4.5.2 p46） | 无操作数(0x9F30)：压 PS、PC+2、SSP-=8、ILM=4、S=0、**I 不变**，跳 `TBR+0x3D8`（向量 #9） | 两侧均停机（调试断点约定） | **2026-12-16 下午已按手册两侧改为真陷阱并纳入 16 组差分**，见 `inte_manual_trap.md` / handover §9.12；覆盖总账 168/168 |
| **COPOP/COPLD/COPST/COPSV**（§7.116-7.119 / §4.5.4） | 无对应协处理器时 coprocessor-not-found trap → `TBR+0x3E0`（向量 #7）；COPST/COPSV 陷阱前写未定义值到 Ri | 两侧 NOP stub | 固件 0 实例；**保留 NOP 并记录偏离**；由 `cop_diff.py` 做两侧 NOP 差分 |
| **DIV1 Z** | "Set according to remainder of division results, not according to quotient" | §9.9 已改为条件提交后 MDH==0 | 维持（p133 打印示例疑手册笔误） |

回归：
- `oracle_sem_test.py` **267/267 PASS**（A1–A7 全部手册判据定向，含 A6 9 组、A7 手册示例与 LEAVE）。
- ENTER 影响：A/B 终点快照与 13 检查点 35 字段**均无变化**（栈平衡）；
  仅 `qemu-fr/tests/golden/irq/d300-b.v3f.l1e.d100.json` 的 `r[15]` +4（中断处理中栈帧），
  已用新 Oracle 经 `irq_baseline.py` 重新生成；`parity_irq.sh` **12/12 PASS**。
- `emu/fr_selftest.py` 全过；`emu/frbox_selftest.py` 全量 **5838/5838 通过，跳过 3 条（缺 Pillow），失败 0**。
- `insn_diff.sh` 2624/2624、`div_semantics_test.py` 12006/0。

## 2. helper 无 `_ra` TLB 访问清零（§4.7 同族）

- `qemu-fr/target/fr/helper.c`：
  - `fr_logw` / `fr_dumpmem` / `fr_splog` 的 `cpu_ldub_data` → `address_space_ldub(&address_space_memory,...)`（逐字节大端拼/打印）。
  - `inject_set` / `inject_set2` 的 `cpu_lduw_data/cpu_stw_data` → 复用 `fr_poke_ld16()/fr_poke_st16()`。
- `qemu-fr/target/fr/fr_ops.h`：EIT / reti 的栈与向量表 `cpu_stl_data/cpu_ldl_data` →
  `address_space_stl_be/ldl_be`（未对齐按大端拆字节）。
- 效果：任何地址被 `D300_WATCH` 覆盖成 MMIO 时，上述 helper 不再触发
  `cpu_io_recompile(cpu, 0)` → `pc=(nil)` abort。
- 测试：`qemu-fr/tools/hw_edge_test.py` 17→**23 项 ALL PASS**，新增 6 项：
  logw / dumpmem / splog / inject-set / inject-set2 / EIT-reti 与 `D300_WATCH` 同址，
  断言 rc=0、无 fatal、日志与 watch 字节写内容正确；结束 `pgrep qemu-system-fr=0`。

## 3. Oracle F15：手动挂接模块的复位

- `emu/frbox/mailbox.py`：`Mailbox.reset()` 清 `sent/history/loaded`（保留 `mbx/buf/sample/size`）。
- `emu/frbox/callback.py`：`Slot.reset()` 清 `fired`、`Callbacks.reset()` 清 `ticks` 并逐槽 reset
  （保留槽地址/派发器/配置）。
- `emu/frbox/isr2b.py`：`Irq2B.reset()` 清 `count/answers/history`（保留向量/挂接配置）。
- `emu/frbox/machine.py`：`Machine.reset()` 带 `is not None` 保护调用 `msg/cb/isr2b.reset()`，
  不加入 `devices`（保持 snapshot/遍历语义）。
- 测试：`qemu-fr/tools/oracle_infra_test.py` 68→**108/108 PASS**；`frbox_selftest.py` 相关子集 128/128；
  全量运行 **5838/5838**（SKIP 3）；`emu/fr_selftest.py` 全过。

## 4. 覆盖总账 167/168（99.4%）

- 新增 `qemu-fr/tools/cop_diff.py`：按 `emu/fr30.cpu:1585-1599` cop-stub 布局手工编码 4 字节指令
  `9FC0/9FD0/9FE0/9FF0 << 16 | u4c<<16 | ccc<<8 | CRj<<4 | CRi`，每条 8 组共 32 组；
  `TABLE.decode` 回读校验；QEMU（`D300_BOOT_STUB=1` + `dump-at`）与 Oracle 各执行一条，
  比较 34 字段并**独立断言两侧均为 NOP**（寄存器/PS/内存/步数不变）→ **32/32 PASS**。
- 接入 `coverage_ledger.py`（解析 `--cases 1`）与 `qemu-fr/tools/gate_all.sh`
  （新增行"协处理器差分"）→ 覆盖 **167/168（99.4%）**，仅剩 `inte`。
- 说明：`cop*` 真机语义为无协处理器陷阱（见 §1），**2026-12-16 下午已两侧改为真陷阱**（见 `cop_trap.md` / handover §9.13）；
  未改 QEMU/Oracle 语义以避免影响黄金/既有工具（固件中 0 实例）。

## 5. 验收

- `bash qemu-fr/tools/gate_all.sh`：**32 行全绿**（4m09s），含 `hw 设备边界定向`（23 项）、
  `协处理器差分`（32/32）、`逻辑/ZN 语义定向`（267/267）、`Oracle 机器层定向`（108/108）、
  `覆盖总账`（167/168）、`中断注入`（12/12）。
- QEMU 已重建（`rebuild.sh`，`-Werror` 通过）；无残留 QEMU 进程。
- 文档：`qemu-fr/docs/code-review-handover.md` §9.2 修订注 + §9.11、`qemu-fr/docs/insn-coverage.md` §5.3、
  `qemu-fr/docs/realos-dispatch.md` §130、根 `README.md` 工具表。
