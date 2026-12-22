# D300 flash 模型：DQ2/DQ3、坏块与数据手册擦写时序

本分支（`agent-flash`）只在 `qemu-fr/hw/fr/d300_flash.c`、`qemu-fr/hw/fr/d300_flash.h`、
`qemu-fr/tools/probe_flash_model.py` 增加默认关闭的新开关，默认路径逐字节行为不变。

## 1. 实现要点

- **DQ2 Toggle Bit II**（`D300_FLASH_DQ2=1`，需 `D300_FLASH_TIMING=1`）
  - 擦除（4KB 扇区 / 64KB 块 / 整片）busy 期间，`base..base+3` 状态读使 DQ2 在连续读间
    翻转（`0x00/0x04` 交替），DQ7 仍为 0。
  - 编程 busy 期间不翻转（DQ2 位恒 0），与 DQ6 区分。
  - 与 DQ6 同时开启时两位独立翻转：擦除 `0x00/0x44`，编程只翻 DQ6 `0x00/0x40`。
- **DQ6 Toggle Bit I**（既有 `D300_FLASH_DQ6=1`）：编程与擦除 busy 均翻转，语义保持。
- **DQ3 Sector Erase Timer**（`D300_FLASH_DQ3=1`，需 `D300_FLASH_TIMING=1`）
  - 4KB 扇区擦除（0x30）busy 后计时窗内 DQ3=0（默认 50us，`D300_FLASH_DQ3_US` 可调），
    窗口结束/超时后 DQ3=1（`0x08`，DQ7=0）。
  - 64KB 块擦除与整片擦除期间 DQ3=1（数据手册 Sector Erase Timer 仅适用于扇区擦除命令）；
    编程 busy 期间 DQ3=0。
  - 只作用于状态窗口 `base..base+3`；忙时操作区仍读 0，兼容既有 DQ7 Data# Polling 轮询。
- **坏块/失效区间**（`D300_FLASH_BAD_BLOCKS=<start:size[,start:size...]>`）
  - 偏移相对 flash base，支持十进制/`0x`，最多 16 段，越界裁剪，无效/0 长项忽略。
  - 与坏区相交的扇区/块擦除、整片擦除（任一坏区即整体失败）或编程（字/字节）失败：
    锁存 DQ5=1（状态/base 读 `0xA0`），不修改 shadow/mmap，编程失败还会把 RAM 恢复为
    旧值，读回保持原内容；好区间行为不变，统计计数沿用既有累计字段。
- **擦写物理时序**
  - 既有 `D300_FLASH_TIMING`/`ERASE_US`/`PROG_US` 语义保持。
  - 新增 `D300_FLASH_SECTOR_ERASE_US` / `BLOCK_ERASE_US` / `CHIP_ERASE_US` 分别覆盖
    4KB / 64KB / 整片擦除忙时长，优先级高于 `ERASE_US`。
  - `D300_FLASH_TIMING_PROFILE=datasheet`：隐含开启 TIMING，采用典型值
    4KB 扇区擦除 18ms、64KB 块擦除 18ms、整片擦除 40ms、字编程 7us（`*_US` 可再覆盖）。
  - `D300_FLASH_BLOCK64K=1`：0x50 块擦除按 64KB 对齐块执行并打 `擦除块` 日志；
    默认关闭保持既有 4KB 扩展语义（旧探针零回归）。
  - 新时长/明细生效时日志增加 `FR-FLASH: busy start op=... dur_us=... off=... len=...`
    与 `FR-FLASH: 忙时序明细 profile=... 4K扇区=...us 64K块=...us 整片=...us 字编程=...us DQ3超时=...us`；
    既有 `busy done ... polls=N`、`擦除扇区 0x...（第 N 次）` 等日志格式不变。
  - 所有忙时长与 DQ3 计时均基于 `QEMU_CLOCK_VIRTUAL` 定时器/虚拟时钟。

## 2. 数据手册依据

器件：Microchip/SST SST39VF6401B/6402B，数据手册 DS20005008B/C
（2006 S71288-02-000；CFI 表值已在模型既有注释中引用）。

- **DQ 语义**：DQ7 = Data# Polling；DQ6 = Toggle Bit I（Program/Erase 连续读翻转，
  用于判断操作是否在进行）；DQ2 = Toggle Bit II（仅 Erase 忙时连续读翻转，Program
  不翻转，用于区分擦除/编程或擦除挂起）；DQ3 = Sector Erase Timer（0x30 扇区擦除
  命令后约 50us 超时窗内为 0，期间可继续发扇区擦除命令，超时置 1 表示内部擦除开始；
  整片擦除无此计时器）。
- **典型时序**：4KB Sector-Erase 18 ms typical；64KB Block-Erase 18 ms typical；
  Chip-Erase 40 ms typical；Word-Program 7 us typical。
- **来源**：本环境直连 Microchip PDF 返回 HTTP 403，通过多个 datasheet 镜像/检索结果
  交叉核对得到上述数值与 DQ 定义，例如：
  - https://www.icver.com/ic_433628.html （SST39VF6401 特性参数：18ms/18ms/40ms/7us）
  - http://cn.alldatasheet.com/html-pdf/191661/SST/SST39VF3201-70-4C-B3K/68/1/SST39VF3201-70-4C-B3K.html
    （SST39VF1601/3201/6401 系列手册时序页）
  - https://www.icpdf.com/baike/2249.html
  - https://ww1.microchip.com/downloads/en/DeviceDoc/25072C.pdf （SuperFlash 选型/参数）
- 说明：`D300_FLASH_DQ5=0x20` 与清状态 0x50 仍为既有模型扩展（SST39VF6401B 手册无
  DQ5/Clear Status Register 命令），本次未改变其语义。

## 3. 探针与回归实测（专用构建 `/home/poohfch/qemu-w1/build-fr/qemu-system-fr`）

- 重建：`rebuild.sh` 成功（ninja 编译 `hw_fr_d300_flash.c` + 链接 `qemu-system-fr`）。
- `probe_flash_model.py`：**76 项 PASS**（原 54 项全部保留通过 + 新增 22 项：
  K1-K6 DQ2/DQ2+DQ6、L1-L3 DQ3、M1-M7 坏块与统计、N1-N6 datasheet profile/分项时长/
  BLOCK64K 边界/负对照）。
- `probe_fw_update_full.py`：**12 项 PASS**。
- `probe_fw_update_faults.py`：**5/5 PASS**。
- `probe_fw_update_negative.py`：**80/80 PASS**（61.2s）。

## 4. 边界与未覆盖项

- 新的 DQ2/DQ3 位只在 busy 窗口的 `base..base+3` 状态窗口返回；被操作地址仍按既有
  `TIMING` 语义读 0（供 DQ7 轮询），不会在操作区返回 toggle/计时位。
- DQ2/DQ3 必须配合 `D300_FLASH_TIMING=1` 才出现 busy 窗口；只设 DQ2/DQ3 不设 TIMING
  时为同步擦写，无 busy 日志/翻转位（探针 N6 负对照）。
- DQ3 只对 0x30 扇区擦除有 0→1 计时过程；块/整片擦除直接返回 1，编程返回 0，
  为该手册计时器适用范围下的模型约定。
- `D300_FLASH_TIMING_PROFILE=datasheet` 使用典型值（typical），未建模最大擦写时间、
  扇区擦除超时窗内连续追加多个 0x30 的批量擦除队列（当前一条 0x30 启动一次擦除）。
- 坏块是静态环境变量表（最多 16 段），不随镜像持久化，不支持运行时检测/动态坏块管理；
  整片擦除只要存在任一坏区即整体失败，不模拟部分擦除。
- 默认关闭新开关时沿用既有 0x50=4KB 扩展、忙读 base/操作区返回 0、同步完成语义，
  `D300_FLASH_DQ6` 日志与状态行为未改。
