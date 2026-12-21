# D300 FR 模拟器复位完整性审计报告

- 审计时间：2026-12-22
- 审计范围：`qemu-fr/hw/fr/*.c`（`nikon_d300.c`、`d300_cf.c`、`d300_ser50.c`、`d300_expeed.c`、`d300_expeed_trace.c`/iolog 即 `d300_iolog.c`、`d300_lcd.c`、`d300_disp.c`、`d300_done.c`、`d300_dev5c.c`、`d300_dual60.c`、`d300_ctr5c.c`、`d300_watch.c`、`d300_evt.c`、`d300_ui.c`、`d300_cam.h`、`d300_fwpeer.c`、`d300_flash.c`、`nikon_d300.c` 内 `D300Clk` / 冷复位）、`target/fr/cpu.c`、`target/fr/helper.c`、`target/fr/cpu.h`。
- 操作纪律：**只读审计**。未修改源码、未重新编译、未 `git commit/push`、未杀任何进程。
- 进程检查：`pgrep -a qemu-system-fr` 无输出，当前没有运行中的 QEMU 进程。
- 参考的 QEMU 8.2 复位实现（本机 WSL 源码）：`/home/poohfch/qemu/hw/core/reset.c:74-87`、`/home/poohfch/qemu/system/runstate.c:483-505`、`/home/poohfch/qemu/hw/core/machine.c:1543-1558`、`/home/poohfch/qemu/hw/core/cpu-common.c:112-140`。

---

## 1. 结论速览（最值得先落地）

1. **高风险：`d300_cf_reset` 不清挂起的异步定时器与写错误/故障注入状态。**
   `D300_CF_ASYNC=1` 时 `cmd_irq_timer`/`dma_irq_timer` 已 `timer_mod` 到未来；复位时没有 `timer_del()`，复位后回调仍会触发，改写 `ata_status`/`regs[CF_R_IRQ_CLR]`、`fr_request_irq(0x3C/0x3D)` 并 `d300_ser50_post_event()`。同时 `last_dma_err`、`write_cmd_count`、`xfer_lba`、`buf[512]` 也不在复位清理范围内。升级流程中 CF 处于活跃使用状态，冷复位重启后这些残留会污染新固件的 CF 任务文件/中断。建议优先改 `d300_cf_reset()`（见 §5 P1）。
2. **中风险：CPU/注入侧存在多处复位漏项。**
   `fr_cpu_reset_hold()`（`target/fr/cpu.c:54-109`）已清 `irq_*`、`setflg_fired`、`inject_next/budget`、`tick_*`、`evt_*`、`evt2_*`、`live_cmd_budget`，但没有清 `inject_armed`、`call_count`、`call_seq_idx`、`poke_count`。`helper.c` 中的函数内 `static` 运行态（`fr_evtat` 的 `ev_done[8]`、`fr_evt2` 的轮转 `idx`、`fr_raise_irq` 的交替向量 `seq`、`fr_logw` 初值、`fr_dumpmem` 的 `done`、`fr_live_cmd` 的命令缓存/轮询态）也不会随 CPU 复位归零。默认（不开注入探针/call/poke/evtat/evt2/live-cmd）不受影响，但带这些调试开关的 reset 测试会出现假阴性或重启后行为偏移。建议放在 P2（见 §5）。
3. **中低风险：`d300_expeed_reset` 漏清 `bus_other`；`d300_fwpeer` 没有复位回调。**
   `d300_expeed.c:543-600` 清了 `lat[]`/`b_other` 等运行态，但没清 `s->bus_other`（`D300_EXPEED_BUS_OTHER=1` 时 `+0x0A` 读回会带出复位前的旧位）。`d300_fwpeer.c:30-68` 的全局 `peer_timer` 持续运行、`peer_sets` 统计不清，复位后对端状态继续沿用；默认关闭，影响低，但冷复位语义上 A 侧对端应同步复位。

默认基线判断：以上三处修复在**默认配置**（不设 `D300_CF`/`D300_EXPEED`/`D300_FW_PEER`、不加注入/`call`/`poke`/`evtat`/`evt2` 属性）下均不会改变首轮启动指令流，35/35 基线不受影响；仅在相应功能开启且发生 reset 时改变行为（这正是修复目标）。

---

## 2. 复位 notes 与执行顺序

### 2.1 QEMU 8.2 复位调用链（源码事实）

- `qemu_system_reset(reason)`：`cpu_synchronize_all_states()` → 若 `mc->reset` 存在则调用它，否则 `qemu_devices_reset(reason)`（`system/runstate.c:483-505`）。
- 本项目的 `DEFINE_MACHINE` 没有设置 `mc->reset`，走 `qemu_devices_reset()`。
- `qemu_devices_reset()` 只按 FIFO 顺序遍历 `qemu_register_reset()` 注册的 legacy handler（`hw/core/reset.c:74-87`）。
- `machine_run_board_init()` 在 `mc->init`（即 `d300_b_init`）**返回之后**才追加 `qemu_register_reset(resettable_cold_reset_fn, sysbus_get_default())`（`hw/core/machine.c:1543-1558`）。因此 **sysbus 设备（`d300-expeed` / `d300-lcd` / `d300-iolog`）的 `DeviceClass->reset` 排在所有板级 legacy reset 之后执行**。
- 同一函数末尾执行一次 `qemu_system_reset(SHUTDOWN_CAUSE_NONE)`（`machine.c:1557` 附近），所以**进程启动时所有复位回调会各跑一次**（这也是 `d300_cf_reset`/`d300_ui_reset` 等“首启初始化”行为成立的原因；`d300_ui_reset` 用 `realized_reset_skipped` 特意跳过这一次以保留 `-global` 初值）。

### 2.2 `d300_b_init`（`nikon_d300.c:528-769`）legacy reset 注册顺序

按 `qemu_register_reset()` 实际注册先后（先注册先执行）：

| 序号 | 注册位置 / 回调 | 说明 |
|---:|---|---|
| 0 | `resettable_cold_reset_fn(sysbus)`（machine.c，**实际最后执行**） | 复位 `d300-expeed`、`d300-lcd`、`d300-iolog` 的 `DeviceClass->reset` |
| 1 | `flash_reset`（`d300_flash.c:317-335`，`d300_b_init:536`） | 仅 `D300_FLASH=1`；清 flash 命令状态，`shadow -> ram` 恢复 |
| 2 | `d300_ser50_reset`（`d300_ser50.c:582-616`，`d300_b_init:579`） | |
| 3 | `d300_cf_reset`（ch0/ch1，`d300_cf.c:896-940`，`d300_b_init:610`）；或 `d300_dual60_reset`；或 `d300_evt_reset` | 由环境变量分支决定 |
| 4 | `d300_clk_reset`（`nikon_d300.c:325-334`，`d300_b_init:647`） | |
| 5 | `d300_ui_reset_cb` → `d300_ui_reset`（`d300_ui.c:1622-1649`，`d300_ui.c:1687`） | 首次启动 reset 被 `realized_reset_skipped` 跳过 |
| 6 | `fr_cpu_machine_reset_cb` → `cpu_reset()` → `fr_cpu_reset_hold()`（`cpu.c:120-125`，`cpu.c:54-109`） | 读 `env->tbr + 0x3FC` 复位向量 |
| 7 | `d300_disp_reset`（`d300_b_init:699`）/ `d300_done_reset`（`d300_b_init:707`） | 条件启用 |
| 8 | `d300_dev5c_reset`（`d300_b_init:762`） | 条件启用 |
| 9 | `d300_cold_reset`（`nikon_d300.c:169-182`，`d300_b_init:766-768`） | 仅 `D300_COLD_RESET=1` |
| 10 | sysbus 设备 reset：`expeed_reset` / `lcd_reset` / `iolog_reset` | 实际排在 9 之后 |

> 注：`nikon_d300.c` 中 `d300_a_init`（516-526）只建 ROM/RAM/`d300_clk`/CPU，**没有** `D300_COLD_RESET` 分支；对 `d300-a` 做 `system_reset` 不会清 A 段 RAM。本报告重点为 `d300-b`，此项列为低风险缺口。

### 2.3 冷复位顺序是否影响重启

- **不影响 CPU 取复位向量**：`fr_cpu_machine_reset_cb`（序号 6）在 `d300_cold_reset`（序号 9）之前运行；而 `TBR+0x3FC` 位于 ROM/`d300_flash` RAM（`D300B_TBR=0xEFC00`，在 0x40000–0x740000 固件区），既不在 `d300_map_ram` 冷清清单内，又已由先行的 `flash_reset`（序号 1）把 shadow 恢复到 RAM，所以升级后新镜像的复位向量在 CPU 复位时已经可见。`D300_BOOT_STUB` 的 `TBR=0x7F0000` 位于 `d300_map_erased_flash` 的只读 RAM 区，同样不受冷清影响。
- **CPU 复位本身不依赖 RAM**：`fr_cpu_reset_hold()` 只写 `env` 并从 `tbr+0x3FC` 读向量；不读写 RAM。
- **冷清与设备 reset 的先后只有两个可见影响**：
  1. `d300_ui_reset`（序号 5）在 `d300_cold_reset`（序号 9）之前运行，且内部调用 `d300_ui_gfx_update()`；在 `vram` 模式下它会读到尚未清掉的旧帧缓冲并短暂渲染一帧旧画面。下一轮 gfx_update 因 `fb_prev` 与清空后的缓冲不同而重绘，最终自愈；属于瞬态，不破坏内存。
  2. 序号 7/8/10 的设备复位都在冷清之后运行，但它们都不读客户机 RAM，只改各自内部状态，因此无害。未来若新增“reset 时读客户机 RAM”的设备，需要把 `d300_cold_reset` 提前到这些设备 reset 之前。
- **`D300_COLD_RESET` 实际清 RAM 范围**：仅 `d300_map_ram()` 往 `d300_cold_ptr[]` 登记的块（`nikon_d300.c:184-208`，上限 `D300_COLD_RAM_MAX=32`）。`d300-b` 常规 7 块：`d300-b.mmio`(4KB)、`d300-b.ram`(0x3F000)、`d300-b.kern`(0x20000)、`d300-b.ustk`(0x40000)、`d300-b.nodes`(0x30000)、`d300-b.vram`(0x1E0000)、`d300-b.sdram`(0x280000)；加 `D300_FW_STAGE=1` 时再多 1 块 `d300-b.fwstage`(8MB)，所以日志 N 为 **7 或 8**（与注释“8 块 RAM”在升级场景下一致）。
- **不覆盖区域**（均属有意或需注意的旁路）：
  - `d300_flash.c` 的 7MB flash RAM 与 `shadow`、`D300_FLASH_IMG` mmap：由 `flash_reset` 单独处理，**保留 shadow/镜像**（升级持久化所必需，正确）；
  - `d300-b.flash` 1MB 擦除态 ROM（`d300_map_erased_flash`，`memory_region_init_rom`）：保持全 0xFF/ boot stub，不清；
  - `D300_DUAL60_RAM=1` 分支的 4KB `d300-b.dual60`：用 `memory_region_init_ram()` 直接创建（`nikon_d300.c:627`），**没有走 `d300_map_ram()`，不在冷清清单，也没有 reset 回调**；若同时开 `D300_COLD_RESET` 会保留旧内容（低概率，因与 `D300_CF`/`D300_DUAL60_DEV` 互斥）；
  - `d300_watch` 的 `shadow`（独立堆数组，由 `d300_watch_reset` 清零，但不代表底层 RAM 的保留语义；仅调试工具）；
  - 各设备内建寄存器/缓冲区（由各自 reset 回调清理，不属 RAM 区）；
  - `D300_CF_IMG` 磁盘镜像（设计上卡内容持久化，不清）。
- `D300_COLD_RESET` 的注册位置偏后：当前不破坏重启，但建议未来若 UI 或新设备依赖“复位时 RAM 已清”的假设，把 `d300_cold_reset` 的注册挪到 `d300_b_init` 更早处（例如所有 `d300_map_ram` 完成之后、`d300_ui_create` 之前），或至少在文档中固定这一顺序约束。

---

## 3. 逐设备审计

评级含义：**高**＝复位后会产生错误 IRQ/事件/可见任务文件污染，影响升级后冷重启；**中**＝有状态残留，可能在特定功能/调试配置下影响重启；**低**＝已清理彻底或仅保留配置/统计；**无**＝无可变状态。

| 设备 / 文件 | 现有 reset 回调 | 复位清理的状态字段 | 复位后保留的状态 | 风险 | 影响升级后冷重启 | 建议 |
|---|---|---|---|---:|---|---|
| **CF/IDE + DMAC** `d300_cf.c` | `qemu_register_reset(d300_cf_reset, s)`（`:1029`，ch0/ch1 各一个；`D300_CF=1` 才建） | `regs[0x4000]`、`dmac_regs[0x20]`、`tick_count=0`、`ata_err=0`、`ata_feat=0`、`ata_seccnt=1`、`ata_lba0=1`、`ata_lba1/2=0`、`ata_devhead=0xE0`、`ata_devctl=0`、`ata_status=DRDY\|DSC`（present 时）、`active_cmd=0`、`xfer_secs_left=0`、`buf_pos=0`、`reads/writes/cmd_count/read_sectors/write_sectors=0`；重铺 CIS（`present` 时）；`tick_timer` 重新 `timer_mod`（`tick_on` 时）；`D300_CF_CD_IRQ` 时重新置 `regs[CF_R_IRQ_CLR]\|=0x08` 并计划 `cmd_irq_timer` | **挂起的 `cmd_irq_timer`（CD/异步命令）与 `dma_irq_timer` 没有 `timer_del`**，复位后仍会触发 `cf_cmd_irq_cb`/`cf_dma_irq_cb`；`last_dma_err`、`write_cmd_count`（`D300_CF_ERR_ON_WRITE` 计数）、`xfer_lba`、`buf[512]` 未清；配置 `present/rw/verbose/slot_status/fd/total_sectors/async_irq/irq_delay_ns/tick_on/tick_vec/tick_lvl/tick_ns/tick_max/tick_kick/tick_inject_vec/tick_inject_at/err_on_write` 保留；定时器对象本身保留 | **高** | **是**（升级流程 `D300_CF=1`，可能 `D300_CF_ASYNC`/`CD_IRQ`/`ERR_ON_WRITE`/`D300_TIMER_TICK` 活跃）；旧 timer 回调在新固件启动期间注入 ser50 事件/IRQ（0x3C/0x3D 或 tick vec），并修改刚复位的 ATA 状态/DMAC 寄存器；`last_dma_err` 可让 `+0x117` 写误触发 `cf_schedule_dma_irq`；`write_cmd_count` 会让 `D300_CF_ERR_ON_WRITE` 注入点错位 | **P1**：`d300_cf_reset` 开头 `timer_del(cmd_irq_timer)`、`timer_del(dma_irq_timer)`；清 `last_dma_err=false`、`write_cmd_count=0`、`xfer_lba=0`、`memset(buf,0,sizeof buf)`；保留现有 CD 重新装载逻辑（见 §5 代码） |
| **SER50** `d300_ser50.c` | `qemu_register_reset(d300_ser50_reset, s)`（`:703`；在 `d300_b_init:579` 注册） | `regs[0x400]`、`clk[]`、`cs[]`、`start_pending[]`、`armed[]`、`shift[]`、`nbits[]`、`clocks[]`、`start_bits[]`、`cs_edges[]`、`frames[]`、`last_frame[]`、`rxne[]`、`txe[]=1`、`status_cfg/cmd/rdy=0`、`reply_pos/rx_shift/rx_bit/replies=0`、`evt_latch=0`、`irq_count=0`、`evt_reads=0`；`irq_on && env` 时 `fr_cancel_irq(env, irq_vec)` | 配置/只读参数保留：`handshake`、`fw_dev`、`rdy7`、`sts104`、`sts100`、`sts107`、`reply[]/n_reply/reply_on`、`evt_writable`、`evt_pin_on/step/val`、`irq_on/vec/level`、`env`。文件内 `static` 仅缓存 env 开关和日志计数（`ser50_trace_enabled`/`txn_by_val` 配置缓存、调试 `n`/`n107` 计数不清） | **低** | 基本无；复位清理较完整。注意 `irq_on=0` 时不会 `fr_cancel_irq`，但该模式下从未 `fr_request_irq`，无残留 | 无需必改。可选：把两个 `static int n/n107` 调试计数归零（仅日志），非必须 |
| **EXPEED** `d300_expeed.c` | SysBus `DeviceClass->reset = expeed_reset`（`:543-609`），由 sysbus 复位树在 legacy handler 之后调用 | `cs/clk/dout/din/collect/shift/nbits/have_payload/cmd_reg/frame_pc`、`tx[]/tx_len/tx_pos`、`b_en/b_clk/b_dout/b_din/b_other/b_shift/b_nbits/b_frame/b_reply_pos`、`lat[16]`、所有统计（`cmd_count/read_cmds/write_cmds/bits_in/bits_out/b_frames/b_bits/b_rx_samples`）归零；`dirty` 时打印 `FR-EXPEED: reset` | 配置保留：`log_all`、`port_log`、`ports_on`、`bus_other_on`、`replay_file`、`replay[][]`、`replay_has[]`、`b_reply/b_reply_valid`。**漏清可变字段 `bus_other`**（`D300_EXPEED_BUS_OTHER=1` 时由 `+0x0A` 写入保留，`nil` 复位后仍在；`:156`、`:561-593`） | **中** | 是（`D300_EXPEED=1` 且 `D300_EXPEED_BUS_OTHER=1` 的升级环境）：复位后 `expeed_read(EXP_BUS_OFF)` 仍返回旧 `bus_other` 位 | **P3 一行修复**：`expeed_reset()` 增加 `s->bus_other = 0;`（放在 `s->b_other = 0;` 附近） |
| **IOLOG** `d300_iolog.c`（即 `D300_EXPEED_TRACE`） | SysBus `DeviceClass->reset = iolog_reset`（`:150-173`） | `shadow_dma`、`shadow_disp`、`n_write=0`、`n_read=0`；`dirty` 时打印 `FR-IOLOG: reset` | 配置 `log_reads` 保留；`g_lcd` 无关。`qemu_register_reset` 无，依赖 sysbus 复位树 | **低** | 否（清理彻底；但注意 `hw_edge_test.t_reset` 仅靠 `dirty` 日志行判定，见 §4） | 无需改 |
| **LCD** `d300_lcd.c`（`D300_LCD`） | SysBus `DeviceClass->reset = lcd_reset`（`:240-264`） | `regs_disp`、`regs_dma`、`n_write=0`、`last_w/last_h=0`；`dirty` 时打印 `FR-LCD: reset` | 配置 `log_all`、全局 `g_lcd` 指针保留（单实例静态指针，正确保留） | **低** | 否；几何缓存会重建 | 无需改 |
| **DISP** `d300_disp.c`（`D300_DISPATCH`） | `qemu_register_reset(d300_disp_reset, s)`（`d300_b_init:699`） | `latch=0`、`bmp[4]=0`、`req_count=0`、`prio_lookups=0`；`env` 存在时 `fr_cancel_irq(env, 0x3F)` | `env` 指针（配置）保留 | **低** | 否；复位清理完整 | 无需改 |
| **DONE** `d300_done.c`（`D300_DONE`） | `qemu_register_reset(d300_done_reset, s)`（`d300_b_init:707`） | `pending=true`（上电/复位均有一笔完成）、`ack_count=0`、`read_count=0` | `oneshot`（env 配置）保留；`env` 无 | **低** | 否 | 无需改 |
| **DEV5C** `d300_dev5c.c`（`D300_DEV5C`） | `qemu_register_reset(d300_dev5c_reset, s)`（`d300_b_init:762`） | `ram[0x1000]` 清零、`armed=true`、`doorbell_count=0`、`stat_reads=0`；`env` 存在时 `fr_cancel_irq(env, 0x33)` | 配置：`cmd/stat0/stat/vec/level/oneshot/env` 保留（正确） | **低** | 否 | 无需改 |
| **DUAL60** `d300_dual60.c`（`D300_DUAL60_DEV`） | 每通道 `qemu_register_reset(d300_dual60_reset, s)`（`d300_dual60.c:129`） | `regs[0x4000]=0`、`reads/writes/ctrl_writes/status_reads=0` | `ch/status`（配置）保留；无 IRQ/env 状态 | **低** | 否（`DEV` 路径）；但 **`D300_DUAL60_RAM=1` 的裸 4KB RAM 无 reset，也不在冷清清单**（`nikon_d300.c:624-629`），若同时开 `D300_COLD_RESET` 会保留旧 RAM 内容 → 单独场景 **中** | 建议把 `D300_DUAL60_RAM` 的内存块改为 `d300_map_ram()` 登记（或加 reset 清零），并保留现有互斥逻辑 |
| **CTR5C** `d300_ctr5c.c`（`0x5C003000`） | 无（`d300_add_ctr5c` 仅建 MemoryRegion，`:95-102`） | 无可变状态；读值完全由 `d300_ctr5c_now()` 取 `cpu_env()->insn_count`（CPU 复位会清零 `insn_count`） | 无状态字段（`D300Ctr5CState` 只有 `MemoryRegion`） | **无** | 否；复位后计数随 `insn_count` 自然归零，等价于重新开始 | 无需改；若未来加状态需补 reset |
| **WATCH** `d300_watch.c`（`D300_WATCH` 调试） | `qemu_register_reset(d300_watch_reset, s)`（`d300_watch.c:166`） | `shadow[0..len-1]` 清零、`n_write=0`、`n_read=0`、`n_write_same=0` | `base/len/fp/own_fp/log_reads` 保留（配置/日志句柄，合理）；`shadow` 语义上应反映被监视 RAM，但普通复位（非冷复位）底层 RAM 保留而 shadow 被清 0，调试读数会不一致 | **低**（仅调试工具） | 不影响常规启动；若用于复位后验证被监视 RAM 值，会得到假 0（诊断陷阱） | 可选：普通复位时不无条件清 shadow（或仅在 `D300_COLD_RESET`/外部显式要求时清）；或至少在文档标注该限制 |
| **EVT** `d300_evt.c`（`D300_EVT`） | `qemu_register_reset(d300_evt_reset, s)`（`d300_evt.c:150`） | `reg[4]` 清零、`pending=true`、`ack_count=0`、`seen_count=0` | `oneshot`（env 配置）保留 | **低** | 否 | 无需改 |
| **UI + CAM** `d300_ui.c` / `d300_cam.h` | `qemu_register_reset(d300_ui_reset_cb, dev)`（`d300_ui.c:1687`）+ 同函数挂在 `dc->reset`（`:1656`）；无总线 DeviceState，靠 legacy handler 触发 | 首次调用（启动 reset）只置 `realized_reset_skipped=true` 并 return（保留 `-global` 初值）；之后调用清 `sel=0`、`scroll=0`、`popup=false`、`help=false`、`cam_hud=false`，`d300_ui_init_menu()` 重置 `cur_menu/tab`，`d300_cam_reset(&s->cam)` 重置全部相机/镜头运行字段（含 `shutter_count=0`、`lens_idx=0`、`focal_mm=35`、`focus_idx=4`、`last_event="READY..."`），清 `fb` 与 `fb_prev`，`fb_dirty=true`，随后 `d300_ui_gfx_update()` 重读描述符/解析/渲染 | 配置属性保留：`menu`、`dump_file`、`desc_base/count`、`pool_base/end`、`vram`、`fb_addr/fb_w/fb_h`、`init_lens/mode/focal/iso/shutter/aperture/vr`；`items[]/n_items/nonempty/text_bytes` 不单独清，但 `gfx_update()` 会重读重算；`kbd/con/g_ui` 指针保留；`realized_reset_skipped=true` 永久保留 | **低** | 复位行为正确（`test_d300_cam_qmp.py` 已覆盖画面恢复）；仅需注意：① `vram` 模式下 `d300_ui_reset` 在 `d300_cold_reset` 之前读一次旧帧缓冲，短暂旧帧；② `items` 未单独清零但会由 `gfx_update` 重建，非回归 | 无需必改。可选：将 `d300_cold_reset` 提前到 UI reset 之前，避免 vram 瞬态旧帧；或在 `d300_ui_reset` 的 `gfx_update` 前不留旧 `fb_prev`（当前已清 `fb_prev`，可接受） |
| **FWPEER** `d300_fwpeer.c`（`D300_FW_PEER`） | **无** `qemu_register_reset` / resettable | 无复位清理 | 全局 `peer_timer` 持续按 0.1ms 虚拟时间轮询；`peer_log`、`peer_sets` 不归零；对端“已应答/状态”隐含在 RAM `0x9F58D44B`（冷复位清 RAM，普通复位保留，见 `D300_COLD_RESET`）。关闭 `D300_FW_PEER` 时完全不建 | **低-中**（默认关） | 开启时：普通复位后旧 RAM 的 `0x9F58D44E/0x9F58D44B` 与新 timer 组合可能继续沿用；冷复位会清 RAM 故条件不成立；timer 持续存在不退出；`peer_sets` 统计跨复位累加（非功能） | 可选低风险：给 `fwpeer` 增加 reset 回调，清 `peer_sets` 并在 `peer_timer` 存在时 `timer_del` + 重新 `timer_mod(now+PEER_POLL_NS)`（保持轮询相位从复位时刻重新开始）；若希望冷复位等价断电，可清 `0x9F58D44B` 相关临时字节（但注意它属于 SDRAM，冷复位已清，避免重复/覆盖固件初始数据） |
| **FLASH** `d300_flash.c`（`D300_FLASH`） | `qemu_register_reset(flash_reset, s)`（`d300_flash.c:332`；在 `d300_b_init:536`，**早于 CPU reset**） | `state=FS_IDLE`、`unlock_kind=0`、`id_mode=false`，并把 `shadow` 完整 `memcpy` 回 `ram`（保证编程/擦除后的镜像在复位后可见） | `base/size/ram/shadow/map/map_fd/log`（配置/持久化存储）保留；统计 `cmd_count/prog_count/erase_count/ignore_log` 不清（仅日志）；`fr_flash_store_cb` 全局函数指针保留（必须） | **低** | 否；反而正确支撑“升级写入 → `system_reset` 后从新 flash 镜像启动”：`flash_reset` 在 CPU reset 前恢复 RAM | 无需改；保持 `flash_reset` 注册在 CPU reset 之前，且不要把 flash RAM 加入 `d300_cold_ptr` |
| **CLK** `nikon_d300.c:238-346` | `qemu_register_reset(d300_clk_reset, s)`（`:345`，`d300_b_init:647`） | `reg[0x10]`、`last_tick=0`、`count=0`、`armed=false`、`locks=0` 全部清零 | 无配置/运行态保留（`insn_count` 归零由 CPU reset 完成；`last_tick` 使用 `env->insn_count/256`，复位时 CPU `insn_count=0` 与 `last_tick=0` 一致） | **低** | 否 | 无需改；注意注册顺序在 CPU reset 前，若未来把 `last_tick` 改成依赖当前 `insn_count` 的绝对值需保持同步 |
| **冷复位 RAM 区域** `nikon_d300.c:164-208, 766-768` | `qemu_register_reset(d300_cold_reset, NULL)`（`:767`，仅 `D300_COLD_RESET=1`） | 遍历 `d300_cold_ptr[]`，`memset(ptr,0,len)`；清 `d300-b` 7（或 `D300_FW_STAGE` 时 8）块由 `d300_map_ram()` 登记的 RAM；`D300_COLD_RESET_LOG` 时打日志 | 未登记区域保留：7MB flash RAM/shadow（`flash_reset` 单独维护）、`d300-b.flash` 1MB ROM、`D300_DUAL60_RAM` 4KB、watch shadow、各设备寄存器/内部数组、CF 磁盘镜像 | **低**（对已登记 8 块正确；遗漏项见上） | 升级后冷重启依赖它清 SDRAM/节点/栈/VRAM/fwstage 等；已验证路径正常。若 `D300_DUAL60_RAM` 参与重启则漏清 | 可把 `D300_DUAL60_RAM` 分支改用 `d300_map_ram()`；建议把 `d300_cold_reset` 注册提前到 UI/设备 reset 之前以消除 vram 瞬态旧帧（可选） |

---

## 4. `target/fr` CPU 与注入/helper 状态审计

### 4.1 `fr_cpu_reset_hold()` 已覆盖字段（`target/fr/cpu.c:54-109`）

- `memset(env, 0, offsetof(FRCPUState, end_reset_fields))`：清 `r[16]`、`pc`、`ps`、`rp`、`mdh`、`mdl`、`usp`、`pending_pc`、`pending_valid`、`insn_count`。
- 显式恢复/清理：`ps=0x001F0000`、`r[15]=ssp`、`irq_fired=0`、`irq_pending=0`、`irq_vec=0`、`irq_level=0`、`irq_pend[256]`/`irq_lvl[256]` 清零、`setflg_fired=0`、`inject_next/budget`、`tick_budget/tick_count`、`evt_budget/evt_count`、`evt2_budget/evt2_count`、`live_cmd_budget` 重置。
- `cpu_reset()` 经 `device_cold_reset` 还会触发 `cpu_common_reset_hold()`（`qemu/hw/core/cpu-common.c:119-140`）：清 `CPUState->interrupt_request=0`、`halted`、`exception_index=-1`、`cflags_next_tb=-1` 等，所以复位后 `CPU_INTERRUPT_HARD` 不会残留；`tbr/ssp` 等配置在 `end_reset_fields` 之后，保留正确。
- 复位向量：`address_space_ldl_be(&address_space_memory, env->tbr + 0x3FC, ...)` 成功则写 `env->pc`；寄存器/栈复位不受 RAM 冷清影响（见 §2.3）。

### 4.2 复位遗漏的运行态（`target/fr/cpu.c` + `target/fr/helper.c`）

| 位置 | 字段 / 静态状态 | 当前行为 | 风险 | 建议 |
|---|---|---|---|---:|---|
| `cpu.h`（`end_reset_fields` 之后） | `env->inject_armed` | 只由 `HELPER(fr_arm_irq)`（`helper.c:736-743`）置 1，复位不清；有 `inject_arm_pc` 时复位后门槛直接被绕过 | **中**（仅注入探针配置） | `fr_cpu_reset_hold()` 清 `env->inject_armed = 0;` |
| `cpu.h`（`end_reset_fields` 之后） | `env->call_count`、`env->call_seq_idx` | `fr_call`/`fr_call_seq` 使用；复位不清，`call-on-pc` 在 `call_count >= call_max` 后即使重启也不再触发；`call_seq` 从中间继续 | **中**（仅 call 探针） | 清 `env->call_count = 0; env->call_seq_idx = 0;` |
| `cpu.h`（`end_reset_fields` 之后） | `env->poke_count` | `fr_poke` 用它对比 `poke_max`（`helper.c:1069-1072`）；复位不清，达到 `poke_max`（默认 32）后重启不再 poke | **中**（仅 poke 探针） | 清 `env->poke_count = 0;` |
| `helper.c:809-884` `HELPER(fr_evtat)` | 函数内 `static bool parsed; static uint32_t n_ev; static uint64_t ev_step[8]; static uint32_t ev_id[8], ev_bits[8]; static bool ev_done[8];` | 配置解析后 `ev_done[i]` 在首次投递时置 true，**复位不清**；重启后同一 step 事件不会再投；`parsed` 还阻止重新解析（配置本身不变无碍） | **中**（仅 `evtat-set` 调试） | 新增 `fr_helpers_reset()`：保留 `parsed/n_ev/ev_step/ev_id/ev_bits`，仅 `memset(ev_done, 0, sizeof(ev_done))`；从 `fr_cpu_reset_hold()` 调用 |
| `helper.c:1920-1945` `HELPER(fr_evt2)` | 函数内 `static uint8_t vecs[16]; static int n_vecs, idx;` | `idx` 轮转位置跨复位保留；重启后 `evt2-vecs` 从旧相位继续而非从 0 开始（`n_vecs/vecs` 是 env 配置解析缓存） | 低-中（仅 evt2-vecs 调试） | 同上 `fr_helpers_reset()` 清 `idx=0`（保留 `vecs/n_vecs`） |
| `helper.c:2035-2154` `HELPER(fr_raise_irq)` | 函数内 `static uint32_t seq;`（`:2085`） | 用于 `inject_vec_alt` 奇偶切换；复位后奇偶相位残留 | 低-中（仅 `inject-vec-alt`） | 同上清 `seq=0` |
| `helper.c:888-...` `fr_logw`；`helper.c:920-952` `fr_dumpmem` | 函数内 `static uint32_t last_addr,last_val;`；`static int done;` | 仅去重日志 / 一次性转储标记；复位后可能漏打或不再转储 | 低（诊断） | 如需复位后重新工作，在 `fr_helpers_reset()` 清零 |
| `helper.c:1003-1106` `fr_poke` | `static bool parsed; static uint32_t n_set; static uint32_t set_addr[8], set_mask[8]; static bool set_clr[8];` | `parsed/n_set/set_*` 是 env 配置解析缓存（保留合理）；`poke_count` 在 env 中需清（见上） | 低 | 只需清 `env->poke_count` |
| `helper.c:1410-...` `fr_live_cmd` | `static char last[FR_LIVE_CMD_MAX+1]; static gsize last_len; static gint64 last_poll_us,last_err_us; static bool poll_inited;` | 复位后如果前端命令文件内容未变，`last_len/last` 相同 → 不会重新执行当前文件内容；`poll_inited/last_poll_us` 使节流跨复位 | 低-中（交互面板/实机操作测试） | 在 `fr_helpers_reset()` 里按需清 `last_len=0; poll_inited=false;`（让复位后首轮重新读取命令文件；若希望保持“已执行命令不重放”，可只清节流状态，需产品语义确认） |
| `helper.c:57-178` `fr_dump` | 函数内 `static FILE *fp; static bool ...`（按 code 搜索） | 转储文件句柄/首次标记跨复位保留；只影响 `dump-file` 诊断输出 | 低 | 无需改；报告记录即可 |
| `helper.c:1872-1953` 日志计数 / `helper.c:1514+` `reglog` 等 | 函数内 `static int n` 等 | 仅控制日志前 N 条打印，不影响执行 | 低 | 可不清 |
| `helper.c:1985-2033` `fr_request_irq` / `fr_cancel_irq` | 无静态运行态；用 `env->irq_pend[256]/irq_lvl[256]` | 已由 CPU reset 清零 | — | 无需改 |

> 说明：`helper.c` 中的 `static` 位于函数内部，不能在 `cpu.c` 直接访问；最稳妥的最小改法是把上表中的运行态（`ev_done`、`evt2.idx`、`alt_vec.seq`、`logw/cache`、`dumpmem.done`、`live_cmd` 缓存）提到文件作用域或封装成 `void fr_helpers_reset(void)`，在 `fr_cpu_reset_hold()` 尾部调用。若只做 3 项优先级改动，P2 可先落 `cpu.c` 的 4 个 env 字段，再把 `fr_helpers_reset()` 作为同一 PR 的第二小步；所有相关属性默认关闭，对默认 35/35 基线零影响。

---

## 5. 现有 reset 测试与空白

| 测试文件 / 用例 | 当前覆盖 | 空白 / 弱点 |
|---|---|---|
| `qemu-fr/tools/hw_edge_test.py:t_reset`（269-333，`4a-4d`） | 启动时打开 `D300_LCD`/`D300_EXPEED`/`D300_EXPEED_TRACE` 等，向 monitor 发 `system_reset`，只断言 `-d unimp` 日志里出现 `FR-LCD: reset`、`FR-EXPEED: reset`、`FR-IOLOG: reset` 字符串（且 `D300_EXPEED_TRACE` 配置下 expeed reset 同样出现） | ① 只查日志行，不检查任何设备字段/表面/寄存器影子是否清干净；② `d300_lcd/iolog/expeed` 的 reset 日志都带 `dirty` 条件，若 reset 发生在首次写入前/某些分支会漏打导致**假阴性**；③ 未覆盖 `d300_cf`/`d300_ser50`/`d300_disp`/`d300_done`/`d300_dev5c`/`d300_dual60`/`d300_evt`/`d300_clk`/`d300_ui`/`d300_watch`/`d300_fwpeer` 的复位；④ 未测试 `D300_COLD_RESET`、未断言复位后固件重新执行到某 PC、未验证连续两次 reset |
| `qemu-fr/tools/test_d300_cam_qmp.py`（86-107） | QMP 启动 `-global d300-ui.cam=on`；通过 `send-key` 改镜头/快门/HUD/Tab，`screendump` 计算 MD5；最后 QMP `system_reset`，断言复位后画面 hash `h4 == h2`（干净视图） | 只看最终 UI 像素，未直接检查 `D300CamState`（`shutter_count`、`lens_idx`、`focal_mm`、`mode` 等）复位值；未开 `D300_COLD_RESET`；未验证复位后再次按键/二次复位；未覆盖固件/设备侧状态 |
| `qemu-fr/tools/probe_fw_update_full.py`（197-306，尤其 `6b` 292-306） | 在 CF+FAT32+升级全流程后，`D300_COLD_RESET=1` 下发 HMP `system_reset`，断言日志含 `D300: 冷复位清零` 且 5s 内 PC 离开 `HALT_PC`/0/`0xFFFFFFFF` | ① 只观察 PC 离开，不检查新固件是否真正进入稳定运行/完成某个里程碑，也不检查第二次 `system_reset`；② 未检查 CF pending timer/IRQ、SER50 `evt_latch`/`irq_count`、EXPEED `bus_other`、CPU 注入状态等脏状态；③ 未覆盖 `D300_CF_ASYNC`/`D300_CF_CD_IRQ`/`D300_CF_ERR_ON_WRITE`、UI/cam、D300_WATCH、D300_FW_PEER 的复位语义；④ 用例名/输出写“冷复位（清 RAM + flash shadow）”，但**实际设计是 flash shadow 保留**（见 `d300_flash.c:300-315` 与 `nikon_d300.c:160-162`），文案与实现不一致，容易误读验收口径 |
| `qemu-fr/tools/probe_reset_cpu.py`（105-218，A/B 组） | A 组（默认）：验证 `-S` 初始 PC=0x40000、`system_reset` 后 PC 回 0x40000、RAM 哨兵 `0xA5A5C0DE` 保留、无冷复位日志；B 组（`D300_COLD_RESET=1`）：验证冷复位日志 N 块、哨兵被清 0、`cont` 后再次离开 0x40000 | 仅覆盖 CPU PC 与 RAM 哨兵，不覆盖任何外设复位字段；未检验复位后固件跑到稳定状态；未覆盖升级场景与多次复位 |
| 其他 | `probe_fw_update.py`/`inject.py` 主要测升级注入，不验证 reset 后设备状态；`results/analysis/*.md` 中对 reset 的记录多为“monitor reset 触发某设备日志”的单项验收 | 缺少统一的 reset 单元测试/回归矩阵：按设备检查复位前后字段快照、IRQ pending 清空、timer 无遗留触发、两次 reset 幂等、冷/暖 reset 对比 |

### 测试空白清单（建议后续补）

1. **逐设备字段级复位断言**：对 `d300_cf`、`d300_ser50`、`d300_disp`、`d300_done`、`d300_dev5c`、`d300_dual60`、`d300_evt`、`d300_clk`、`d300_ui`、`d300_flash` 在 reset 前后抓状态（可通过日志/新增只读观测或 gdb 读内存/寄存器）；至少覆盖 `active_cmd/buf/xfer_lba/last_dma_err/write_cmd_count`、`evt_latch`（ser50）、`bus_other`、`cam.shutter_count`、`done.pending`、`dev5c.armed/ram`、`disp.latch/bmp`。
2. **定时器/IRQ 残留场景**：`D300_CF_ASYNC=1` + `D300_TIMER_TICK=1` + `D300_CF_CD_IRQ=1`，在 PIO/DMA 命令或 CD 延迟窗口内发 `system_reset`，确认复位后无 `FR-TICK`/DMA/IRQ 残留到新启动段。
3. **升级后冷复位 6b 增强**：除 PC 离开 `HALT_PC` 外，断言新固件继续跑到指定空闲/服务循环、日志不含旧 boot 的重复擦写、镜像内容保持；连续做两次 `system_reset` 验证幂等；同时统计 CF/SER50/EXPEED 复位后异常。
4. **CPU 注入状态复位**：分别启用 `inject-arm-pc`、`call-max`、`poke-max`、`evtat-set`、`evt2-vecs`、`inject-vec-alt`、`live-cmd-file`，执行 `system_reset` 后验证门槛重新武装/调用计数归零/事件可重新投递/向量轮转从 0 开始。
5. **默认基线回归**：在默认配置（无所有 D300_* 开关/无注入）下 `system_reset` 前后 35/35 快照仍一致；以及 `D300_COLD_RESET=1` 下确认 `D300_FLASH` shadow 保留、`D300_DUAL60_RAM` 行为符合预期。
6. **修正测试文案**：`probe_fw_update_full.py:303` 的“清 RAM + flash shadow”改为“清 RAM（flash shadow 保留）”，与实现和 `6b` 语义一致。

---

## 6. 优先落地的低风险改动建议（未写入源码，供主智能体实现）

> 以下改动都仅在对应设备/调试功能开启时生效；默认 `d300-b` 启动路径和 35/35 基线不变。改动后建议跑 `probe_fw_update_full.py`、`probe_reset_cpu.py`、`hw_edge_test.py`、`test_d300_cam_qmp.py` 验证。

### P1（高优先）：`d300_cf_reset()` 清 pending 定时器与残留状态

文件：`qemu-fr/hw/fr/d300_cf.c`，函数 `d300_cf_reset()`（`:896-940`）。
在函数开头（`memset(regs...)` 之前或之后均可，但要在 `if (s->present)` 里 `D300_CF_CD_IRQ` 重新 `timer_mod(cmd_irq_timer)` 之前）插入：

```c
static void d300_cf_reset(void *opaque)
{
    D300CFState *s = opaque;

    /* 复位后旧异步命令/CD/DMA 定时器不得再向新固件注入事件或 IRQ */
    if (s->cmd_irq_timer) {
        timer_del(s->cmd_irq_timer);
    }
    if (s->dma_irq_timer) {
        timer_del(s->dma_irq_timer);
    }

    memset(s->regs, 0, sizeof(s->regs));
    memset(s->dmac_regs, 0, sizeof(s->dmac_regs));
    s->tick_count = 0;
    /* 清除跨复位残留的传输/故障注入状态 */
    s->last_dma_err = false;
    s->write_cmd_count = 0;
    s->xfer_lba = 0;
    memset(s->buf, 0, sizeof(s->buf));
    /* ... 原有 tick_timer 重武装与 present/CD IRQ/PIO 字段复位保持不动 ... */
```

说明：
- 原有 `if (s->tick_on && s->tick_timer) timer_mod(...)` 保留（重新武装节拍是设计行为）；原有 `if (s->present)` 内 `D300_CF_CD_IRQ` 分支保留，它在 `timer_del` 后重新 `timer_mod(cmd_irq_timer)`，正好是一次干净的重启 CD 检测。
- 若希望更严格，可在 `d300_cf_reset()` 末尾（仅在 `g_cf_ser50 && g_cf_ser50->env` 时）对 CF 相关向量做 `fr_cancel_irq(env, 0x3C + ch)` / `fr_cancel_irq(env, 0x3D)` / `fr_cancel_irq(env, s->tick_vec)`；由于当前 legacy reset 顺序中 `d300_cf_reset` 先于 `fr_cpu_machine_reset_cb`，CPU reset 本就会清空 `irq_pend`，所以这项不是必需，但可防止未来顺序变化。注意不要无条件取消 0x3F（可能属于 `d300_disp`）。
- 影响评估：`D300_CF=1` 时才能走到此 reset；默认无 CF 设备，不影响 35/35。

### P2（中优先）：`fr_cpu_reset_hold()` 补清注入运行态 + helper 静态注入态

**第一步（最小且独立，低风险）**：`qemu-fr/target/fr/cpu.c` 的 `fr_cpu_reset_hold()`（`:85-96` 附近）在 `env->setflg_fired = 0;` 之后加入：

```c
    /* 注入/调用/poke 运行时门槛与计数：复位后必须重新武装 */
    env->inject_armed = 0;
    env->call_count = 0;
    env->call_seq_idx = 0;
    env->poke_count = 0;
```

**第二步（建议同 PR 或紧随其后）**：`qemu-fr/target/fr/helper.c` 中把函数内跨复位残留的 `static` 运行态统一放进文件作用域复位函数，例如：

```c
/* helper.c 文件作用域（示意）：配置解析缓存保留，只清运行态 */
static bool fr_evtat_parsed;
static uint32_t fr_evtat_n;
static uint64_t fr_evtat_step[8];
static uint32_t fr_evtat_id[8], fr_evtat_bits[8];
static bool fr_evtat_done[8];

static uint8_t fr_evt2_vecs[16];
static int fr_evt2_nvecs, fr_evt2_idx;

static uint32_t fr_irq_alt_seq;
static uint32_t fr_logw_last_addr, fr_logw_last_val;
static int fr_dumpmem_done;

void fr_helpers_reset(void)
{
    memset(fr_evtat_done, 0, sizeof(fr_evtat_done));
    fr_evt2_idx = 0;
    fr_irq_alt_seq = 0;
    fr_logw_last_addr = 0;
    fr_logw_last_val = 0;
    fr_dumpmem_done = 0;
}
```

并在 `fr_cpu_reset_hold()` 中调用 `fr_helpers_reset();`（在 `target/fr/helper.h` 或 `cpu.c` 顶部加声明 `void fr_helpers_reset(void);`）。`fr_evtat_parsed/step/id/bits` 与 `fr_evt2_vecs/nvecs` 属配置解析结果，保留不重解析；`fr_evtat_done` 必须清，否则复位后同一 `evtat-set` 步事件不再触发。`fr_live_cmd` 的 `last/last_len/poll_inited` 是否清零需产品语义确认：若希望复位后重新应用当前 `live-cmd-file` 内容，应在 `fr_helpers_reset()` 清 `last_len=0; poll_inited=false;`；若希望保持已执行命令不重放，则不清。
- 影响评估：所有上述字段仅在对应诊断属性开启时有意义；默认属性为 0/空，`fr_helpers_reset()` 只做若干清零，对默认启动与 35/35 快照无行为变化。

### P3（低风险小改）：`expeed_reset()` 清 `bus_other`

文件：`qemu-fr/hw/fr/d300_expeed.c`，`expeed_reset()`（`:543-600`），在 `s->b_other = 0;` 附近增加一行：

```c
    s->b_en = false;
    s->b_clk = false;
    s->b_dout = false;
    s->b_din = false;
    s->b_other = 0;
    s->bus_other = 0;      /* 补齐 D300_EXPEED_BUS_OTHER 的 +0x0A 锁存 */
```

可选同时为 `d300_fwpeer.c` 增加 reset（优先级低于 P3）：

```c
static void fw_peer_reset(void *opaque)
{
    (void)opaque;
    peer_sets = 0;
    if (peer_timer != NULL) {
        timer_del(peer_timer);
        timer_mod(peer_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + PEER_POLL_NS);
    }
}
/* d300_fw_peer_start() 末尾或 peer_timer 创建后：
 * qemu_register_reset(fw_peer_reset, NULL); */
```

（若担心 cold reset 语义，`peer_sets` 仅统计；timer 重武装可让复位后轮询相位从零开始，不改变 RAM 协议。）

---

## 7. 逐条回答你的核对点

1. **逐设备 reset 回调与清理/保留清单**：见 §3 总表；所有设备的 `qemu_register_reset`/resettable 注册、清理字段、保留字段、风险与是否影响升级后冷重启均已逐行列明。
2. **CPU 复位顺序与 `D300_COLD_RESET` 的关系**：
   - 注册顺序与执行顺序已在 §2.2 列出；`fr_cpu_machine_reset_cb` 在 legacy FIFO 第 6 位，`d300_cold_reset` 第 9 位，sysbus 设备 reset 最后。
   - `D300_COLD_RESET` 清 `d300_map_ram` 登记的 7/8 块 RAM，不清 flash/ROM、不覆盖 `D300_DUAL60_RAM`、不覆盖设备内部数组/镜像。
   - 顺序对重启**无功能破坏**：`flash_reset` 先于 CPU reset 恢复新镜像到 flash RAM，CPU reset 从 ROM/flash 读向量，冷清在 CPU reset 之后也不影响已建立的 `env`；唯一可见副作用是 `d300_ui_reset` 在冷清前读取一次旧帧缓冲（vram 模式瞬态旧帧，随后自愈）。
3. **已有 reset 测试与空白**：见 §4（含 `hw_edge_test.py:t_reset`、`test_d300_cam_qmp.py`、`probe_fw_update_full.py:6b`、`probe_reset_cpu.py` 的覆盖范围与具体空白，以及测试文案“flash shadow”不一致）。
4. **报告输出**：本文件即要求报告；未改动其他源码文件，未编译/提交/杀进程。
