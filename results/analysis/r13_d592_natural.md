# R13：A 侧 `0x592/0x595` 事件器件 + 自然 vec `0x1E` 闭环（`D300_A_D592=1`）

日期：2026-12-23
范围：A 段 `A3000111.bin` + 本地 WSL 既有 QEMU `/home/poohfch/qemu/build-fr/qemu-system-fr`（本轮增量编译 `hw/fr/nikon_d300.c`）。
探针：`qemu-fr/tools/probe_r13_d592_natural.py`：**8 PASS / 0 FAIL**
产物：`results/analysis/artifacts/r13_d592/r13_d592_natural.json`

---

## 1. 模型改动（默认关，不影响既有基线）

`hw/fr/nikon_d300.c` 在 `d300_a_init` 中新增 `D300_A_D592=1` 才启用的 A 侧小器件：

- MemoryRegion `d300-a.d592` 映射 `0x590..0x59F`（16B，priority 3，覆盖在 `d300-a.mmio` RAM 上；UART1 在 `0x80..0x8F` 不受影响），大端 1/2 字节访问。
- 写路径：`0x592` 对应半字低字节 `regs[3]`（固件 `sth @0x592 |= 3`），`0x595` 是控制/状态字节（固件 `borh #1 @0x595` 置 bit4，`bandl #0xe` 清 bit0）。
- 触发条件：`(regs[3] & 3) == 3 && (regs[5] & 0x10)` 时启动 0.2ms 虚拟定时器；到期置 `regs[5] |= 1`（`0x595` bit0）并 `fr_request_irq(env, 0x1E, 0x10)`；写路径在 `(regs[5]&1)==0` 时 `fr_cancel_irq(env, 0x1E)`。
- 对应固件：`0xA64EA` 写 `0x592|=3`、置 `0x595` bit4 后 `0xA652A slp_tsk`；vec `0x1E` ISR `0x080C52` 以 `btstl #1 @0x595` 门控、清 bit0 后 `call 0x3F054=0xA6A1A`→`wup_tsk(5)`。

## 2. 自然闭环实测（无断点、无 GDB 内存改写、无 D300_A_TICK2）

环境：`D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2 D300_A_DISPATCH=1 D300_A_UART1=1 D300_A_UART1_IRQ=1 D300_A_UART1_SOCK=... D300_A_D592=1`；socket 在 1.2s 后每 0.20s 送一对 `55 57`，共 7 对。

| 检查 | 实测 |
| --- | --- |
| D1 真实 UART1 RX IRQ | 7 次（`raise RX IRQ vec=0x23`） |
| D2 器件自然 vec `0x1E` | 7 次事件 + 7 次 `受理中断 vec=0x1E` |
| D3 `0x3FF99` bit7 | `0x80` |
| D4 flag3 | `0x00002000`（`0xA63E2 set_flg(3,0x2000)` 已执行） |
| D5 Task1 | state `0x00000000`（脱离 flag3 等待，已消费 `0x2000`） |
| D8 Task6（边界） | 仍 WAITING `0x00100004`、wait `0x780`、`flag4=0`：本题事件只打通 Task5→flag3→Task1；Task6 的 flag4 触发源仍未由本链产生 |
| D6 UART1 `0x8f` 重武装 | `0x0c`(FCR reset) 8 次、`0x0f` 7 次；7 轮全部自然重武装 |
| D7 `0x3FF98` | `0x57`（bit0=1） |
| Task5 终态 | `0x00400004`（set_flg(3)+ext_tsk 后又回到主循环等待，属 Task5 任务循环） |

事件计数与 R12 受控替身一致：**7 对 UART1 字节 → 7 次 RX IRQ → 7 次 `0xA652A` 第二等待 → 7 次自然 vec `0x1E` → r8=7 → 置 bit7 → set_flg(3,0x2000) → Task1 唤醒**；本轮不再需要 GDB 写 `0x595` 或 `D300_A_TICK2` 替身。

## 3. 闸门与回归

- R12 全量闸门第一次（干净）：68/71；3 个失败（`probe_flash_longbusy` LB2、`probe_fw_update_ac50` S5.1、`live_op_selftest`）单独复跑分别 **13/13 PASS、27/27 PASS、live-op PASS**；第二次干净全量 **71 维中 71 通过、0 SKIP、0 失败**（`gate_r12_retry.log`）。
- R13 模型改动默认关闭 `D300_A_D592`，既有开关路径不变；本轮结束前干净环境重跑 `env -u QEMU bash tools/gate_all.sh`：**71 维中 71 通过、0 SKIP、0 失败**（`~/d300work/gate_r13.log`），审计 123 探针/75 WARN PASS。

## 4. 下一步

1. Task6 `wai_flg(4,0x780)` 的 `set_flg(4)` 触发源（R10 站点 `0x3F0E4/0x3F07C/0x3F020` 等）仍未打通；本轮自然链只到 Task5→flag3→Task1。
2. 其余开放项（A 侧 vec 回调槽注册、T7 flag12→T19/T22、辅助 DMA 回填、SER50 边界）维持 R5~R12 口径。