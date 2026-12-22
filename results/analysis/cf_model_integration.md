# CF/IDE 控制器模型（`d300_cf`）合入记录

日期：2026-12-20

## 来源

用户提供的补丁包 `D300_qemu_cf_model(1).zip`，含：

- `hw/fr/d300_cf.c` / `hw/fr/d300_cf.h`（新增）
- `hw/fr/meson.build`（加入 `d300_cf.c`）
- `hw/fr/nikon_d300.c`（`D300_CF` 分支，优先于 `D300_DUAL60_DEV`）
- `README_d300_cf.md`（原始说明）

补丁声称的寄存器地址来自 `B3000112.bin @ 0x001A4632..0x001A4716` 与
`0x1A359C..0x1A425C`；该固件不在本仓库中，本仓库用 `B3000111.bin` 做了模型级断言。

## v4 更新（2026-12-20 23:32，`D300_github_sync_v2_bundle.zip`）

- **`d300_cf.c`**（保留本仓库单卡槽注释与 include 顺序）：
  - 新增 `D300_CF_ASYNC=1`（`D300_CF_DELAY_US` 默认 50us）虚拟定时器延迟投递 CF/DMA IRQ。
  - 只读模式（`RW=0`）写命令改为立即 `ERR|ABRT`（状态 `0x51`）、`+0x103 |= 0x04|0x01`、
    清 DMAC 启动位；成功写 `last_dma_err=false` 并置 `+0x103 |= 0x04`。
  - 新增 `D300_CF_ERR_ON_WRITE=n`：第 n 次写命令注入 `ERR|ABRT` 且不落盘。
  - DMAC 完成：`+0x02` u16 置 `0x2000`（bit13 TC OK，`0x1A4790` 轮询）；最大传输 16 MiB；
    `0x0213` 写方向 `DMAC +0x08` = SDRAM 源、`+0x0C` = FIFO；写后保持 DRQ 直到 `+0x117`；
    `+0x117` 触发 DMA 完成回调（成功 bit5 `0x20`/状态 `0x50`，失败 bit0 `0x01`/`ERR` +
    SER50 事件 + `fr_request_irq(0x3C+ch, 0x08)`）。
  - **本仓库修正**：每条新 ATA 命令入口清 `last_dma_err`——否则写保护/写注入失败后紧跟的
    DMA 读在 `+0x117` 会被误判为错误（`+0x103` 得 `0x05` 而非 `0x20` 完成位）。
- **`target/fr`**（`cpu.h`/`cpu.c`/`helper.c`）：新增 `call2-target`、`call2-after-step`、
  `call-seq`（多步串行调用 `target:r4:r5:r6:r7;...`，`r0` 复用上次返回值）；保留
  `call-after-step` 与 live-cmd `ZERO`（包内 `helper.c` 仍为旧分支，未整体覆盖）；
  `check_phase1.py` 增 `call-seq` 静态检查。
- `probe_cf.py` 扩到 **52 项全 PASS**（只读写拒绝/错误位、DMAC `+0x02=0x2000`、
  `ERR_ON_WRITE` 注入与恢复、`+0x117` 完成位、DMAC 写 `+0x08/+0x0C` 布局）。

## v3 更新（2026-12-20 11:29，补丁包再次更新）

- **`d300_cf.c`**：
  - DMAC 读完成后 ATA 状态改为 `0x58`（DRDY|DSC|DRQ，`B3000112 @0x1A4320` 轮询）。
  - 新增 `+0x117` 写非 0：`+0x103 |= 0x20`（bit5 DMA OK）、ATA 状态 `0x50`、
    `d300_ser50_post_event(ch)`、并 `fr_request_irq(env, 0x3C + ch, 0x08)`（槽 0 `vec 0x3C`）。
- **`target/fr`**：新增 `call-after-step` 属性（`cpu.h`/`cpu.c`/`helper.c`）——
  `call-on-pc` 仅在 `insn_count >= call_after_step` 后触发（默认 0 = 不限制）。
- **注意**：zip 里的 `target/fr/helper.c` 基于旧分支，会删掉本轮之前新增的
  `ZERO addr len` live-cmd 命令；本轮**只选择性合入** `call_after_step`，保留 `ZERO`
  （`check_phase1.py` 增加 `call-after-step` 与 `ZERO` 静态检查防回退）。
- 保留单卡槽口径注释与 `d300_cf.c` 原有 include 顺序。
- `probe_cf.py` 更新到 v3，新增 DMAC 读状态 `0x58` 与 `+0x117` 三项断言：**43 项全 PASS**。

## v2 更新（2026-12-20 11:20，补丁包再次更新）

- `d300_cf.c/.h` 更新：
  - ATA taskfile 改为 **Memory 模式 `+0x2000..+0x2007` / `+0x200E`**，并兼容
    I/O 模式别名 `+0x0200..+0x0207` / `+0x020E`（`cf_norm_ata_off`）；旧 `+0x20..` 不再使用。
  - `+0x100` 卡状态默认 `0x8C → 0x2C`。
  - `+0x103` 改为真正的 **W1C** IRQ 状态：命令完成置 `0x04`（bit2 命令/DMA 完成）、
    bit3 `0x08`=CD 变化；`+0x10A` bit0 使能后调用 `d300_ser50_post_event(ch)` →
    锁存 `0x6B000034` bit0 并请求 `vec 0x2C`。
  - 修复 CIS 模板长度字节 `0x15 → 0x16`。
- `d300_ser50.c/.h` 新增导出包装 `d300_ser50_post_event(s, ch)`；`nikon_d300.c`
  在 `D300_CF=1` 分支 `d300_add_cf(...)` 后调用 `d300_cf_set_ser50(ser50)`。
- 保留本仓库的单卡槽口径注释（D300 只有一个物理 CF 槽，第二窗口无卡恒 0x80）。
- `probe_cf.py` 更新到新地址/状态/IRQ，新增 I/O 别名、W1C、`+0x10A`→SER50 事件断言：
  **37 项全 PASS**。

## 合入内容

- `qemu-fr/hw/fr/d300_cf.c` / `d300_cf.h`：CF/IDE 控制器模型
  - **单一 CF 卡槽**（D300 实际只有一个 CompactFlash 槽）：`0x60000000` 为物理卡槽
    窗口（`0x4000` B，可挂镜像），`0x61000000` 为控制器第二通道窗口（无卡，恒 `0x80`）；
    `+0x100` 状态字节（卡槽默认 `0x2C`）、`+0x103` CF IRQ 状态（W1C）、`+0x104` DMA 触发、
    `+0x109` 槽复位；`+0x1000` 起 Attribute Memory 放最小 CF CIS。
  - ATA taskfile Memory 模式 `+0x2000..+0x2007` / `+0x200E`（I/O 模式别名 `+0x0200..`）：
    IDENTIFY `0xEC`、READ SECTORS `0x20/0x21`、
    WRITE SECTORS `0x30/0x31`、`0xEF/0x91/0xE7/0xE0/0xE1`，未知命令 `ERR|ABRT`，
    `AltStatus` bit2 上升沿软复位；支持多扇区递增。
  - FR30 片上 DMAC `0x0DC0`（槽 0）/ `0x0DE0`（槽 1），每通道 `0x20` B：
    `+0x00` 模式（`0x0123` 读 / `0x0213` 写）、`+0x04` 控制兼启动（bit15 使能，
    完成后自动清零）、`+0x08` 外设端口、`+0x0C` SDRAM 地址、`+0x18` 字节数；
    同时保留旧 `+0x404/+0x408` 回退路径。
  - 环境变量：`D300_CF=1`、`D300_CF_IMG`、`D300_CF_RW=1`（默认只读保护）、
    `D300_CF_STATUS`（默认 `0x2C`）、`D300_CF_LOG=1`；`+0x10A` bit0 使能 CF IRQ → SER50 `vec 0x2C`。
- `qemu-fr/hw/fr/meson.build`：加入 `d300_cf.c`。
- `qemu-fr/hw/fr/nikon_d300.c`：`D300_CF` 分支（`D300_CF` 优先于 `D300_DUAL60_DEV`）。
- 合入时未改动模型逻辑（仅按原包落盘）；编译 `-Wall -Werror` 零警告。
- `qemu-fr/tools/check_phase1.py`：reset 回调静态检查覆盖 `d300_cf.c`。
- `qemu-fr/tools/gate_all.sh`：新增 `CF/IDE 控制器断言`，总维度 35 → 36。

## 新增断言 `qemu-fr/tools/probe_cf.py`

QEMU gdbstub 默认 `M` 写走 `address_space_write_rom`，对非 RAM 区域（MMIO）会静默
跳过。探针先发 `Qqemu.PhyMemMode:1` 打开 gdbstub 物理内存模式，再用 `M`/`m` 直接
读写器件端口。共 52 项断言（v4 起）：

1. CF 卡槽 `+0x100 = 0x2C`、无卡第二通道 `+0x100 = 0x80`
2. IDENTIFY：状态 `0x58`、签名 `0x848A`、型号 `NIKON D300 QEMU CF`、读完状态 `0x50`
3. PIO READ：单扇区 / 多扇区逐字节等于镜像
4. 只读保护：`D300_CF_RW=0` 时 WRITE SECTORS 不修改镜像
5. 未知命令 `0x99 → ERR(0x41)+ABRT(0x04)`，`AltStatus` 软复位恢复 `0x50`
6. 无卡第二通道命令 → `ERR(0x01)+ABRT(0x04)`
7. `D300_CF_RW=1`：PIO 写落盘
8. DMAC `0x0DC0` 读：`+0x04` 由 `0x81A5` 自动清零为 `0x01A5`，SDRAM 内容与两扇区一致
9. DMAC `0x0DC0` 写：镜像扇区被改写，`+0x04` 由 `0xD0AD` 清为 `0x50AD`
10. 默认环境不设 `D300_CF` 时 `0x60000100` 读回 0，日志无 `FR-CF` 行（反向对照）

结果：**52/52 PASS**（v4 起；含 I/O 别名、W1C、+0x10A→SER50 事件、写错误注入、DMAC TC OK 与 +0x117 DMA 完成）。

> 修正：D300 真机只有单一 CF 卡槽，0x61000000 仅为控制器第二通道窗口且无卡；
> 模型仅对 0x60000000 加载 `D300_CF_IMG`，第二通道恒为空槽。

## 验收

- `ninja` 增量编译通过（`d300_cf.c.o`，`-Werror`）
- `python3 tools/check_phase1.py`：通过（51 个文件齐全）
- `bash tools/parity_run.sh`：35/35 逐位一致（`D300_CF` 默认关闭不影响黄金路径）
- `python3 tools/probe_cf.py`：52 项 PASS
- `bash tools/gate_all.sh`：37 行结果见 `results/analysis/artifacts/gate_cf.log`
