# 外设环境变量与调试属性（默认全关，保证 35/35 黄金路径不变）

> 从根目录 [`README.md`](../../README.md)「自然启动与外设开关」移出的完整参考表。审计脚本 `tools/audit_boundaries.py` 的文档语料包含本目录，变量清点口径不变。

## Flash 模型与固件升级

| 变量 | 作用 |
| --- | --- |
| `D300_FLASH=1` / `D300_FLASH_IMG=<path>` / `D300_FLASH_BOOT=1` / `D300_FLASH_LOG=1` | 8MB 整颗芯片 SST39VF 风格可写 flash 命令模型（低 7MB 固件区 `0x40000..0x740000` + 上 1MB 记录区 `0x740000..0x840000`，同一命令状态机，上电均 0xFF；ID/4KB 扇区与块擦除/整片擦除/半字与字节编程/状态读 0x70/**CFI 查询 0x98**/复位 0xF0）/8MB 持久化镜像（旧 7MB 镜像自动迁移补 0xFF）/不传 `-bios` 直接从 8MB 镜像冷启动/摘要日志（复位清命令态并复原 shadow） |
| `D300_FLASH_TIMING=1` / `D300_FLASH_ERASE_US=N` / `D300_FLASH_PROG_US=N` / `D300_FLASH_DQ6=1` / `D300_FLASH_PROTECT=<start>:<size>\|1` / `D300_FLASH_STATS=1` | 可选忙时序（默认关；0 为同步）、忙时 DQ6 翻转（需读后钩子，base 连续读 `0x00/0x40`）、写保护区间（相对 base 偏移或 `1` 保护首尾 4KB 扇区）、复位累计统计；日志 `busy done polls=N` / `WARNING store while busy` |
| `D300_FLASH_DQ2=1` / `D300_FLASH_DQ3=1` / `D300_FLASH_DQ3_US=N` / `D300_FLASH_BAD_BLOCKS=<start:size[,...]>` | 默认关（需 `D300_FLASH_TIMING=1`）：擦除忙时 DQ2 翻转（编程不翻）、扇区擦除 DQ3 计时位（默认 50us 窗口 0→1）、坏块/失效区间（擦/写失败锁存 DQ5 且不改 shadow/镜像，最多 16 段） |
| `D300_FLASH_SECTOR_ERASE_US` / `D300_FLASH_BLOCK_ERASE_US` / `D300_FLASH_CHIP_ERASE_US` / `D300_FLASH_TIMING_PROFILE=datasheet` / `D300_FLASH_BLOCK64K=1` | 分项擦除时长（覆盖 `ERASE_US`）、数据手册典型值 profile（4K/64K=18ms、整片=40ms、字编程=7us，参考 SST39VF6401B 手册，默认关）、`0x50` 按 64KB 对齐块擦除（默认仍为 4KB 扩展） |
| `D300_FLASH_PROFILE=spansion_gl064a`（或 `spansion`/`s29gl064a`）/ `D300_FLASH_TIMING_PROFILE=spansion` | 默认关（不设=SST 风格模型逐字节不变）：Spansion S29GL064A90BFIR3（实板丝印 `GL64A90BFIR3`，R3 top boot）器件 profile——读 ID `0001/227E/2210/2201`（32 位 `0x0001227E`）、Spansion CFI 表、x16 字地址解锁 `555h/2AAh`（A11+ 忽略，低 11 位掩码 `0x7FF`，SST `0xAAAA/0x5554` 别名等价）、`0x30` 扇区擦除（127×64KB + 顶部 8×8KB boot）、`0x10` 整片擦除、`0x98` 单周期 CFI（仅 `0xF0` 退出），SST 扩展 `0xB0/0x50/0x60/0x70` 忽略；时序 profile 0.5s/0.5s/64s/60us（器件 profile + `D300_FLASH_TIMING=1` 未显式指定时自动选用，`datasheet`/`*_US` 仍覆盖；CFI 偏移沿用“偏移=CFI 地址”简化约定） |
| `D300_FLASH_ERASE_FAIL_AT=<n>` / `D300_FLASH_PROG_FAIL_AT=<n>` / `D300_FLASH_POWEROFF_AT_ERASE=<n>` | 故障注入（默认关）：第 n 次扇区擦除/编程静默失败（不改 shadow/镜像；**锁存 DQ5=1，状态读/base 读回 `0xA0`**，`0x50`/`0xF0`/新命令/复位清错）；第 n 次擦除前 `msync` 后 `_exit(42)` 模拟掉电 |
| `D300_FW_STAGE=1` | 0x80000000 映射 8MiB 暂存 RAM（升级流程整包读入 B3000112.BIN） |
| `D300_FW_PEER=1` / `D300_FW_DEV=1` | 升级握手对端替身（D44E bit7→D44B bit7；0x50000104 bit6 跟随 0x7000000A bit4） |

## 显示、DMA 与完成事件

| 变量 | 作用 |
| --- | --- |
| `D300_LCD=1` / `D300_LCD_LOG=1` | `0x40040000` / `0x40020000` 显示控制器寄存器模型与写日志（`d300_ui` 页脚显示 `fw 640x480`） |
| `D300_DISP_DONE_IRQ=1` / `D300_DISP_DONE_LOG=1` / `D300_DISP_DONE_VEC`/`_LVL` / `D300_DISP_DMA_VEC`/`_LVL` | 默认关：显示完成块 `0x40060000` + DMA 完成块 `0x40020000`，经 `fr_request_irq` 真实投递 vec `0x25`（默认级 `0x17`，ISR `0x042AD2` → `set_flg(4,0x20000000)`）与 vec `0x27`（默认级 `0x17`，ISR `0x042C9E` → `set_flg(4,0x80000)`）；与 `D300_LCD`/`D300_EXPEED_TRACE` 互斥 |
| `D300_DISP_DONE_DELAY_US=<n>` / `D300_DISP_DMA_DELAY_US=<n>` | 默认 0（写命令即完成）：显示块/DMA 主块完成延迟（虚拟时钟 us；`QEMU_CLOCK_VIRTUAL` 定时器，忙中重写命令合并 pending 并重装，写 0 停机取消 pending，复位取消定时器）。`D300_DISP_DONE_IRQ=1` 时同时建模三块共享 vec `0x27` 的辅助 DMA 块：`0x400F0000` +0x0A bit0x8000→flag4 0x100000、`0x401F0000` +0x0A bit0x8000→flag4 0x200000、`0x400B0000` +0x06 bit0x80→flag6 0x20000（写 +0x00 非 0 触发，状态支持读回与 W1C） |
| `D300_AUX_DESC_RAM=1` | 默认关：§1.3 辅助 DMA 描述符缓冲取证观测窗口，映射 `0x9E6C4000+0x24000`、`0x91F56000+0x10000`、`0x977E8000+0x20000`（覆盖 `0x9E6C4900..+0x22100` 及 `0x91F56B00/0x977E8900/0x97801B00`；非已确认硬件 SDRAM 边界） |
| `D300_B_STAT6500=1` | B 侧 `0x65000000` 状态块只读取证观测窗口（默认关不建窗口）：映射纯 RAM `0x65000000+0x190`（覆盖 ISR `0x172ECA` 最高常量偏移 `0x184` 与最大 disp `0xFF`），无器件语义/中断，仅用于观测 ISR 对状态块的读写 |
| `D300_DISPATCH=1` / `D300_A_DISPATCH=1` | 调度器替身（`0x044` 请求 + `0x3F4/0x3FC` 优先级编码器）；B 侧 / A 侧各自默认关，A 侧由 `d300_a_init` 在 `d300_create_cpu()` 后接入 |
| `D300_EVT=1` / `D300_DONE=1` | 事件应答 / 完成应答 |

## CF 卡、DMAC 与卡检

| 变量 | 作用 |
| --- | --- |
| `D300_CF=1` | CF/IDE 控制器模型：单一 CF 卡槽窗口 `0x60000000`（`0x61000000` 为控制器第二通道，D300 无卡恒 `0x80`）+ FR30 片上 DMAC `0x0DC0`/`0x0DE0`（优先于 `D300_DUAL60_*`） |
| `D300_CF_IMG=<path>` / `D300_CF_RW=1` | 挂载原始 CF 卡镜像；`RW=1` 允许 `WRITE SECTORS`/DMAC 写落盘（默认只读保护） |
| `D300_CF_STATUS=<hex>` / `D300_CF_LOG=1` | 覆盖 `+0x100` 卡状态字节（默认 `0x2C`）；打印 ATA 命令与关键寄存器访问 |
| `D300_CF_ASYNC=1` / `D300_CF_DELAY_US=<n>` | CF IRQ 改为虚拟时钟延迟投递（`D300_CF_DELAY_US` 默认 `50`）；默认同步投递 |
| `D300_CF_ERR_ON_WRITE=<n>` | （`RW=1` 时）第 `n` 次写命令注入 `ERR\|ABRT`，`+0x103` bit0 置错误，镜像不改 |
| `D300_CF_ERR_ON_READ=<n>` | 第 `n` 次读命令（0x20/0x21/0xC8）注入 `ERR\|ABRT`（状态 0x51）、清 DMAC、置 `+0x103` 错误位；下次读恢复；复位清 `read_cmd_count` |
| `D300_CF_CIS22=1` | 默认关：CF 属性内存 `0x60001072` 起提供合法 `CISTPL_FUNCE` tuple `22 02 02 04 FF 00`，模拟带该 tuple 的 CF 卡（真机 D300 卡是否含该 tuple 未做硬件确认） |
| `D300_DUAL60_DEV=1` / `D300_DUAL60_STATUS` | `0x60000000` 双通道器件模型与状态字节（推荐 `0x8C`）；或用 `D300_DUAL60_RAM=1` 仅映射 4KB RAM |
| `D300_SER50_IRQ=1` | `vec 0x2C` 通道完成中断（默认级别 `0x08`，需小于 ILM） |

## 串口与 EXPEED

| 变量 | 作用 |
| --- | --- |
| `D300_EXPEED=1` / `D300_EXPEED_LOG=1` | `0x70000000` 位串行 GPIO（通道 A/B）与逐命令日志 |
| `D300_EXPEED_TRACE=1` | `0x40020000` / `0x40040000` 只记录取证窗口 |
| `D300_EXPEED_PORTS=1` | 端口锁存读回（**会改变 A/B 位串行结果**，勿用于基线抓包） |
| `D300_EXPEED_BUS_OTHER=1` | 0x7000000A 除 CLK/DATA 外位也锁存（升级收尾握手用，默认关） |
| `D300_A_UART=1` / `D300_A_UART_SOCK=<path>` / `D300_A_UART1=1` / `D300_A_UART1_SOCK=<path>` / `D300_A_UART1_IRQ=1` | A 段 UART0（`0x60..67`，DR `+7`）与 UART1（`0x80..8F`，TDR/RDR `+6/+7`）寄存器模型；可选 AF_UNIX 对端收发，UART1 可选 FIFO RX 阈值 IRQ（vec `0x23` lvl 1，默认关） |
| `D300_A_UART3=1` / `D300_A_UART3_SOCK=<path>` / `D300_A_UART3_IRQ=1` | A 段 UART3（`0x90..97`）：SSR.TDRE 常 1、BGR `0x0031`、可选 FIFO RX 4 字节逐字节 IRQ（vec `0x24` lvl 1，默认关） |
| `D300_SER50_BAUD=1` / `D300_SER50_BAUD_HZ=<n>` / `D300_SER50_STALL_BITS=<n>` | 默认关：SER50 模型级位时序层（模型 bit 周期、停滞看门狗），记录 busy/empty 边沿、`tx_bits_sent`/`rx_samples`、虚拟时钟帧时间戳；仍非自主逐位波形（见 `results/analysis/ser50_baud_timing.md`） |
| `D300_SER50_STS104_IRQ=1` / `_EDGE_BIT=0x10\|0x20` / `_EDGE_MS=<ms>` / `_LVL=0x08` | 默认关：`0x50000104` bit4/bit5 边沿 → vec `0x1E`/`0x1F`（一次性虚拟时钟 STUB 翻转、上升沿 `fr_request_irq`、下降沿撤销、reset 清电平并撤销两向量）；**STUB 刺激不是自然事件**，flag6 上游未通（见 `results/analysis/r4_ser50_edge.md`） |

## 按键、复位与其它模型

| 变量 | 作用 |
| --- | --- |
| `D300_KEY=1` / `D300_KEY_LOG=1` | 默认关：物理按键输入线模型，覆盖 `0x70000008..09` 7 根低有效输入线与 `0x7000000C` bits7:6；控制口 `0x70000020`（+0 keys/+1 mode2/+2 期望 DEE1/+3 锁存，+4..+7 回读）供测试台驱动引脚，固件自然 `0x137BE2→0x138A2C` 生成 `DEE1`/事件字（键码表 ROM `0x26F56C` 逐位映射详见 `results/analysis/key_matrix_full.md`） |
| `D300_COLD_RESET=1` / `D300_COLD_RESET_LOG=1` | 系统复位时清登记 RAM 区（d300-b 7/8 块；d300-a 2 块 mmio/ram），模拟掉电丢失、flash shadow 保留；配合 FR CPU legacy reset 回调可同进程冷复位重启；A 段 TICK/UART 定时器随复位取消并重武装 |
| `D300_A_ADC=1` / `D300_A_CLZ=1` / `D300_A_AF=1` / `D300_A_D592=1` | A 段外设模型：`0x00174` ADC（写 bit1 启动→读回 bit6 完成）、`0x003F4` 值 + `0x003FC` `clz`（0→32）、`0x000AF` AF（写 bit1→bit7 完成）、`0x590..0x59F` D592 小器件（固件写 `0x592|=3` 且置 `0x595` bit4 后 0.2ms 置 `0x595` bit0 并请求 vec `0x1E`；默认关） |
| `D300_A_XFER524=1` / `D300_A_XFER534=1` | 默认关：A 段同构握手模式近似器件，1 字节映射 `0x000524` / `0x000534`，写 bit1(`0x02`) 后读回完成位 bit6(`0x40`)；沿用 `0xAF/0x174` 轮询模式与 frbox `dev_xfer` 近似，不发中断，非硅级外设身份确认（见 `results/analysis/r18_task1_xfer.md`） |
| `D300_A_TICK=1` / `D300_TIMER_VEC` / `D300_TIMER_LVL` / `D300_TIMER_MS` / `D300_TIMER_MAX` | A 段周期中断替身（默认 vec `0x18` / lvl `0x12` / 5ms；`MAX=0` 不限次数） |
| `D300_A_RLT50=1` / `D300_A_RLT50_VEC` / `D300_A_RLT50_LVL` / `D300_A_RLT50_DELAY_US` / `D300_A_RLT50_LOG=1` | 默认关：A 侧 `0x0050..0x0057` 16 位重载定时器最小替身（TMRLR `0x50..0x51`、TMCSR `0x56..0x57`，默认 vec `0x19` / lvl `0x10`；写 TRG bit0=1 且 CNTE=1 单次武装、TRG 自清，`delay=(TMRLR+1)*1000ns`；`_DELAY_US` 固定微秒覆盖、`_LOG=1` 逐访问日志；仅诊断激励，见 [`r24_rlt50.md`](../../results/analysis/r24_rlt50.md)） |
| `D300_WATCH=0xADDR`（配 `_LEN`/`_LOG`/`_READ`，支持逗号分隔多地址共享日志并记录 `pc=`） | 字节级读写监视器（记录新旧值/回调 PC） |
| `D300_BOOT_STUB=1` | 跳过 512KB Bootloader 区的启动桩替身 |
| `D300_CLK_DEBUG` / `D300_CTR5C_IRQ_LVL` / `D300_DEV5C_CMD` / `D300_DEV5C_STAT0` / `D300_DEV5C_STAT` / `D300_DEV5C_LEVEL` / `D300_EXPEED_B_REPLY` / `D300_EXPEED_TRACE_R` | 观测/夹具调参入口：调试与轨迹日志开关、CTR5C/DEV5C/EXPEED-B 默认值覆盖（`audit_boundaries.py` 清点；均不改基线） |

