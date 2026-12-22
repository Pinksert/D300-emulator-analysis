# Nikon D300 (`B3000112.bin`) CF 文件 I/O 与固件升级检测链

> 静态反汇编范围：`B3000112.bin`（基址 `0x00040000`）。

## 1. 上层文件 I/O API（已由调用约定确认）

| 地址 | 推断语义 | 参数（FR 调用约定 `r4..r7`） |
|---|---|---|
| `0x0014F994` | 卷挂载 | `(const char *drive, int flag)`（仅 2 处调用：`0x0015D1A4`、`0x0015D6E6`，均传 `"A:"`） |
| `0x0014F542` | `fs_open` | `(const char *path, int mode, int flags)` → 返回 `fd`（`< 0` 失败） |
| `0x0014F56E` | `fs_close` | `(int fd)` |
| `0x0014F59A` | `fs_read` | `(int fd, void *buf, uint32_t len, uint32_t *nread)` → 返回 `0` 成功 |
| `0x0014F67E` | `fs_seek` | `(int fd, int32_t offset, int whence, uint32_t *newpos)` → 返回 `0` 成功 |

## 2. 固件升级扫描入口与分发

- **入口函数：`0x0017A60E`**（唯一绝对引用：`0x0021C1F6`，不在自然启动路径上执行）。
- `0x0017A60E` 先清 `*(u32*)0x9F59F8B8 = 0`，调 `0x0017A71A`（`0x17A61C + 2 + 252`）预检，随后清除 `flg 10` bit `0x10000000` 并依次匹配根目录文件：
  1. **`B300????.BIN`**（`0x001CAD74`）：`0x0017A632` → `0x0017BA58` → **`0x0017B52E`**。
  2. **`A300????.BIN`**（`0x001CAD64`）：`0x0017A65A` → `0x0017BA58` → **`0x0017B59E`**。
- 固件内字符串核验：`D3AL` 在 `B3000112.bin` 中为 `0` 命中；根目录前缀串 `0x001CAD28` / `0x001CAD24` 均为 `"A:\\"`。

## 3. `B300????.BIN` 校验与头读取（`0x0017B52E` → `0x0017B71A`）

1. **`0x0017B53A..0x0017B546`**：严格校验文件大小 `*(u32*)(r4 + 0x14) == 0x00700000`（`7,340,032 B`）。
2. **`0x0017B54C..0x0017B57A`**：将 `"A:\\"` 与文件名拼到 `0x9F59F90A`，调 `fs_open(path, 0, 0)`。
3. **`0x0017B71A`**（`0x0017B584` 真实跳转目标）：
   - `fs_seek(fd, 0x000AFBF4, 0, &pos)`（对应内存地址 `0x000EFBF4`）。
   - `fs_read(fd, &ptr, 4, &nread)`，要求 `nread == 4`。
   - `fs_seek(fd, ptr - 0x00040000, 0, &pos)`，读取 `0x20`（32）字节到 `0x9F59F8EA`。
   - 逐字节比较 `0x9F59F8EA` 与本机 `*(char**)0x000EFBF4`：
     - `0x000EFBF4` = `0x001C2C38` → **`"D300FirmwareSignature"`**。
   - 若签名匹配，再 `fs_seek(fd, 0x000AFBF0, 0, &pos)` 读出 `ptr2` 并跳到 `ptr2 - 0x00040000`，读取 `9` 字节版本串到 `0x9F59F8EA`：
     - `0x000EFBF0` = `0x001C2C50` → **`"Ver.1.12  D300 2013/04/11 for ma"`**（前 9 字节 `"Ver.1.12 "`）。
4. **`0x0017B58A`**：调 `fs_close(fd)`。

## 4. `A300????.BIN` 校验入口（`0x0017B59E`）

- 严格校验文件大小 `*(u32*)(r4 + 0x14) == 0x00080002`（`524,290 B`）。
- 同样拼 `"A:\\"` 到 `0x9F59F90A`，`fs_open` 后调用 `0x0017B85E`，最后 `fs_close`。

## 5. 客户机内活体注入实测（`probe_fw_update_inject.py`）

不改动 QEMU 二进制与固件镜像，在 `d300-b` 自然启动 800 tick 挂载 `A:`（`fs=3`）后，经 `gdbstub` 将 26 字节 FR 跳板写入 SDRAM `0x9F7F0000`、劫持 `tid=1`（`0x6800013C`, `pri=14`）真实调用 `0x0017B52E(0x9F7F0100)`，9 项断言全 PASS（含 `B3000111.bin` 启动校验 `B3000112.BIN` 的跨版本用例）：

| 用例 | `ret` | `0x9F59F8B8` | `0x9F59F90A` (path) | `0x9F59F8EA` (buf) | 新增 ATA READ |
|---|---|---|---|---|---|
| `good` (`0x700000`, 合法签名) | `1` | `1` | `A:\B3000112.BIN` | `Ver.1.12 areSignature` | `5789, 7478, 5789, 7478`（4 条） |
| `bad_sig` (篡改 1 字节签名) | `0` | 未改写（哨兵 `0x5A5A5A5A`） | `A:\B3000112.BIN` | `E300FirmwareSignature` | `5789, 7478`（2 条后拒验） |
| `bad_size` (`0x6FFFFF`) | `0` | 未改写（哨兵 `0x5A5A5A5A`） | `""` | `""` | 0 条（未调用 `fs_open`） |
| `cross(1.11->1.12)` (`B3000111.bin` 宿主) | `1` | `1` | `A:\B3000112.BIN` | `Ver.1.12 areSignature`（非本机 `Ver.1.11 `） | `5789, 7478, 5789, 7478`（4 条） |

说明：本测试通过 `gdbstub` 劫持 `tid=1` 直接调用 `0x0017B52E`（跳过菜单入口 `0x0021C1F6 -> 0x0017A60E`）；`5789` 与 `7478` 分别是 `B3000112.BIN`（起始簇 `5` = LBA `4384`）内 `0x000AFBF4`（`+1405`）与 `0x00182C38`（`+3094`）对应的真实 FAT32 物理扇区。

### 证据边界与自查修正
- `0x0017B52E -> 0x0017B71A` **仅校验**：文件大小 + `"D300FirmwareSignature"` 签名串 + 9 字节版本串，**不**做 7 MB 全文件 CRC 或正文读取。
- 失败路径（`bad_sig` / `bad_size`）**不**写 `0x9F59F8B8`（探针改用哨兵 `0x5A5A5A5A` 实测，区别于“显式写 0”）。
- `probe_fw_update_inject.py` 在返回后令 `tid=1` 停在 `0x9F7F0000` 自旋，**不**覆盖菜单入口 `0x0021C1F6 -> 0x0017A60E` 或后续升级 UI。
- `probe_fw_update.py` B 组只是 Python 镜像自检，**不**作为客户机执行证据；真实执行证据以 `probe_fw_update_inject.py` 为准。


## 6. 2026-12-21 QEMU 全流程实测（扫描→读包→CRC→握手→擦写→收尾→重启）

新增 `qemu-fr/tools/probe_fw_update_full.py`（12 项断言全 PASS），在 d300-b 客户机内真实跑通
B 段固件升级数据通路，并补齐默认关闭的 QEMU 模型：

### 6.1 前置检查精确条件（`0x0017A71A`，反汇编复核）

`0x0017A71A` 返回 1 当且仅当以下 6 项全成立（`btsth #u4` 是“半字节左移 4 位”掩码）：

1. `0x00120F44()==0`：`u16[0x9F5A31F8/F4/EC]==0` 且 `u8[0x50000107] bit6==0`；
2. `u8[0x9F58D453] & 0x40 == 0`（`btsth #4`，bit6；旧文档 §7 写 bit4 有误）；
3. `u8[0x84A2] != 0`；
4. `sys_pol_flg(0xFFFFFF96, flg=7, pattern=2, mode=2)` 返回 0；
5. **`u8[0x9F58D442] & 0x20 != 0`**（`btsth #2`，bit5；旧文档 §7 写“==0”/0x20 有误）；
6. `u8[0x9F5A106B] != 2`。

自然启动 800 tick 挂载 FAT32 后实测：1/2/3/4/6 均满足，**唯一失败项是 `9F58D442=0xC0` 的
bit5=0**。仅把该字节 OR 0x20 后 `0x0017A60E` 返回 1、`0x9F59F8B8` 变 1、`0x9F59F90A="A:////B3000112.BIN"`
并读出 60 条新 ATA 命令。

### 6.2 状态 1 与 `0x0017AE82` 握手

`0x17A60E` 命中后，状态 1 依次执行：`0x17AE04(0x700000)` 将 7MB 读入 `0x80000000`
（需要 `D300_FW_STAGE=1` 的 8MiB RAM 窗口）→ `0x125A42(0x700000,0x80000000)` CRC16/XMODEM
（返回 0 通过）→ **`0x17AE82` 握手**：

- 清 `0x9F58D44B..4E`、置 `0x9F58D44E` bit7、调用 `0x12E6F8(0xD)`、`clr_flg(3,~0x4000)`；
- 循环 `twai_flg(3,0x4000,mode=2,500 tick)` 后检查 `u8[0x9F58D44B]` bit7：**只写 D44B bit7
  不足以成功**——任务阻塞在 `twai_flg` 时超时返回 0；需要 D44B bit7 **并且** flg3 bit
  `0x4000` 把它提前唤醒（真机由 A↔B IPC 表 0x1BC100 → 回调 `0x12EE6A` 的 `set_flg(3,0x4000)` 完成）。

测试替身：`D300_FW_PEER=1` 在 0.1ms 虚拟定时器中看到 `D44E bit7=1 && D44B bit7=0` 时写
`D44B=0x80`；`-global fr-cpu.setflg-on-pc=0x17AEC4 -global fr-cpu.setflg-id=3
-global fr-cpu.setflg-bits=0x4000` 用既有注入器在该消费点投 `set_flg(3,0x4000)`。
`0x17AE82` 实测返回 1。

### 6.3 SDRAM 升级例程 `0x9F58BCF2`（源 ROM `0x28124E`）与 Flash 模型

`0x14E614` 跳到 SDRAM `0x9F58BCF2` 执行（原 ROM 区擦写后不再执行 ROM 代码）：

1. 开头 `int #0x40 r12=0xFFFFFFF8`（`sys_loc_cpu`）把保存的 PS ILM 置 `0x10` 锁 CPU；
   因此升级擦写期间测试节拍须为 **`D300_TIMER_LVL=0x12`**（`0x12≥0x10` 被 ILM 挡住），
   且 `D300_TIMER_MAX=800` 到点停投。若仍用旧默认 lvl=0x08，擦除 `0xE0000..0xEFFFF`
   （包含 `TBR=0xEFC00` 向量表）后定时器中断会让 CPU 取向量 `0xFFFFFFFF` 跑飞（实测）。
2. Flash ID：`AA@0x4AAAA, 55@0x45554, 90@0x4AAAA` 后读 `0x40000` 要求高 16 位 `0x00BF`。
3. 依次擦除 `0xE0000+0x10000`、`0x40000+0xA0000`、`0x120000+0x620000` 三个区间
   （4KB 扇区，命令 `AA 55 80 AA 55 30@sector`）；`0xF0000..0x11FFFF` 为保留间隙不擦。
4. 半字编程命令 `AA@0x4AAAA,55@0x45554,A0@0x4AAAA,data@addr`；每个字都做状态轮询。
   本次修改版源文件共写入约 216 万次半字编程。
5. 收尾握手（`0x28143C..0x28147C`）：清 `0x7000000A` bit4 → 等 `0x50000104` bit6=1
   → 置 `0x7000000A` bit4 → 等 `0x50000104` bit6=0；随后经 `0x7000000D` 位串行发出
   17 位通道 B 帧；最终进入 `0x2814E4` 的 `bra *-2` **终端自旋（SDRAM `0x9F58BF88`）**，
   永不返回（所以探针断言 PC 而非函数返回值）。

新增默认关闭模型：
- `qemu-fr/hw/fr/d300_flash.c/.h`：整颗 8MB（`0x40000..0x840000`，低 7MB 固件区
  `0x40000..0x740000` + 上 1MB 记录区 `0x740000..0x840000`）SST39VF 风格命令模型，
  `target/fr` 的 `fr_do_st` 写后钩子只在 `D300_FLASH=1` 时发射；`D300_FLASH_IMG=<path>` 用
  mmap(MAP_SHARED) 做 8MB 持久化镜像（存在则作为初始内容加载，旧版 7MB 镜像自动迁移为 8MB，
  上 1MB 补 0xFF；写后即时落盘）；`D300_FLASH_LOG=1` 打摘要。默认同步命令模型在
  升级例程所需（读 ID 0x90 / 4KB 扇区擦除 0x80+0x30 / 半字编程 0xA0 / 复位 0xF0）之外新增：
  4KB 块擦除 0x50、整片擦除 0x60/0x10、字节编程 0xB0、状态读 0x70（DQ7 忙/就绪）；未解密写
  忽略并计数（不会再把数据留在 RAM）。2026-12-22 补齐 **CFI 查询 0x98**（`AA/55/98` 进入，按
  Microchip/SST DS20005008B Table 7/8/9 返回 `QRY`、2^23=8MiB 器件尺寸、2048×4KB 扇区 +
  128×64KB 块两种擦除区；`0xF0`/`0x90`/`0x70` 退出，未解锁 `0x98` 忽略计数；CFI 按器件
  8MiB 报告，模型窗口同为 8MiB）与 **DQ5 Erase/Program Error 锁存**（失败注入时 `0x70` 状态读
  和失败后 base 读回 `DQ7=1/DQ6=0/DQ5=1 = 0xA0`；`0x50`/`0xF0`/新命令/`system_reset` 清错；
  SST39VF6401B 手册本身无 DQ5/Clear-Status，属按 JEDEC/AMD 风格的模型扩展，已文档化）。默认关闭的可选开关：
  `D300_FLASH_TIMING=1`（虚拟时钟忙窗口，`D300_FLASH_ERASE_US` 默认 1000 / `D300_FLASH_PROG_US`
  默认 10，0 为同步；busy 期间操作区/base 读回 0，结束从 shadow 恢复）、
  `D300_FLASH_DQ6=1`（配合忙时序：经 `target/fr` 读后钩子 `fr_flash_load_cb` 使忙时 base 读
  DQ7=0、DQ6 连续读 `0x00/0x40` 翻转；busy 结束日志 `busy done ... polls=N`，忙时写告警
  `WARNING store while busy`）、`D300_FLASH_PROTECT=<start>:<size>` 或 `=1`（首尾 4KB 写保护，
  末扇区为芯片末 `0x83F000`）、`D300_FLASH_STATS=1`（复位统计行）。2026-12-22 多智能体轮再补默认关
  开关（详见 §6.9）：`D300_FLASH_DQ2=1`（擦除忙时 DQ2 翻转，配合 `D300_FLASH_DQ6` 得 `0x00/0x44`）、
  `D300_FLASH_DQ3=1` + `D300_FLASH_DQ3_US`（扇区擦除计时位，默认 50us）、
  `D300_FLASH_BAD_BLOCKS=<start:size[,...]>`（擦写失败锁存 DQ5、不改 shadow/镜像）、
  `D300_FLASH_SECTOR_ERASE_US`/`D300_FLASH_BLOCK_ERASE_US`/`D300_FLASH_CHIP_ERASE_US` 分项时长、
  `D300_FLASH_TIMING_PROFILE=datasheet`（SST39VF6401B DS20005008B 典型值：4K/64K 18ms、整片 40ms、
  字编程 7us）、`D300_FLASH_BLOCK64K=1`（`0x50` 擦 64KB 对齐块）。新探针 `probe_flash_model.py`
  **76/76 PASS**（原 28 项 + CFI 10 项 + DQ5 10 项 + 上 1MB 记录区 5 项 + 旧 7MB 镜像迁移 1 项 +
  DQ2/DQ6 6 项 + DQ3 3 项 + 坏块 7 项 + datasheet profile/分项时长/BLOCK64K 6 项）；
  `probe_fw_update_full.py` 12/12 回归；`probe_fw_update_faults.py` 5/5、首项实测 `max_polls=154`。
- `qemu-fr/hw/fr/d300_fwpeer.c/.h`：`D300_FW_PEER=1` 握手对端定时器替身。
- `d300_ser50.c`：`D300_FW_DEV=1` 时 `0x50000104` bit6 跟随 `0x7000000A` bit4（默认关，
  且 `sts104==0` 仍落回原 `R_CFG` 分支，不改变既有闸门）。
- `d300_expeed.c`：`D300_EXPEED_BUS_OTHER=1` 时才把 `+0x0A` 除 CLK/DATA 外位锁存（默认关）。
- `nikon_d300.c`：`D300_FW_STAGE=1` 映射 `0x80000000` 8MiB RAM。

### 6.4 结果与持久化重启

`probe_fw_update_full.py` 把源固件 `B3000112.bin` 的版本串 `Ver.1.12 ` 改为 `Ver.1.13 `
并重算 CRC16/XMODEM（`0xA4A1 -> 0xD3A6`），装在 CF 镜像根目录进行升级：

- `0x17A60E=1`、`0x17AE04=1`、`0x125A42=0`、`0x17AE82=1`；
- PC 到达 `0x9F58BF88` 终端自旋，`D300_FLASH_IMG` 8MB 新镜像低 7MB 与修改版源**逐字节相同**
  （含 `Ver.1.13 `）、上 1MB 记录区全 `0xFF`；
- 日志含 `FR-FLASH: 擦除扇区`、`FR-FLASH: 编程`、`FR-FWPEER: 应答 0x9F58D44B=0x80`、`FR-EXPEED-B: 帧 0`；
- 用新镜像（低 7MB）作为 `-bios` 重启：`0x1C2C50` 读到 `Ver.1.13  D300 ...`，CPU 正常离开复位桩运行；
- **无 `-bios` 冷启动**（`D300_FLASH_BOOT=1` + `D300_FLASH_IMG=<落盘 8MB 镜像>`）：不传 `-bios`，
  flash 模型在 CPU 复位读向量前把现有 8MB 镜像装进 `0x40000`，复位 PC 等于镜像
  `0xEFFFC` 处向量 `0x40000`，`0x1C2C50` 读回 `Ver.1.13`，随后运行到 `0x407dc`；
  日志无“未指定 -bios”警告且含 `FR-FLASH: 模型启用`。
- **同进程冷复位**（`D300_COLD_RESET=1` + monitor `system_reset`）：清 8 块 RAM
  （模拟掉电丢失，flash shadow 保留），CPU 复位重读 `0xEFFFC` 向量 `0x40000`，重新跑新
  `Ver.1.13` 固件并离开升级自旋到 `0x407dc`；同时修复 FR CPU 未接入 legacy
  `system_reset` 回调的问题（QEMU 只复位 sysbus 设备树，CPU 挂在 machine 下，此前
  `system_reset` 后 PC/寄存器仍是旧值）。
- **helper 内部 static 运行态复位**：`target/fr/helper.c` 新增 `fr_helpers_reset()` 由
  `fr_cpu_reset_hold()` 调用，清 `evtat` 已投递标记、`evt2` 轮转相位、`inject_vec_alt` 交替相位、
  `logw` 去重缓存、`dumpmem` 一次性标记与 `live_cmd` 节流状态（保留配置解析缓存与已执行内容去重）。
- flash 模型注册复位处理：清命令状态（state/id_mode）并从 shadow 复原客户机可见 RAM
  （mmap 镜像不变）；默认关闭时不影响既有路径。

`gate_all.sh` 已扩至 **51 维全绿**：在「固件升级全流程」「复位 CPU/冷复位」「设备复位清理」
「UI266 菜单入口」「Flash 模型命令/时序」之后，新增「A-CPU 复位生命周期」27/27、
「D442 事件22自然链」28/28、「固件升级负路径」80/80、「物理按键输入线」84/84、
「整体0x17AC50任务上下文」27/27、「0x17AC50自然入口(vec25)」33/33（8MB 模型下无 ROM 替身，
另有 A-CPU UART 7/7、升级故障/掉电 5/5、A/B 双 CPU 桥接 PASS）；`probe_reset_cpu.py` 16/16、
`probe_reset_devices.py` 26/26、`probe_ui266_entry.py` 102/102、`probe_flash_model.py` 76/76；
原 `probe_fw_update.py`（8/8）与 `probe_fw_update_inject.py`（9/9）回归通过。

### 6.5 明确边界（未声称的部分）

- **未走完整菜单 UI 入口**：探针仍从 gdbstub 注入 tid=1 跳板，未执行 `0x0021C1F6` 菜单包装、
  未在真实 UI 任务上下文里调用 `0x17AC50` 状态机；`0x17A71A` 的 `9F58D442` bit5 也由探针
  直接 OR 0x20，未定位自然 UI 路径中谁把它置 1。
- **`0x17AC50` 整体执行（2026-12-22 已解决，见 §6.7/§6.8）**：旧笔记称 `0x1203CC` 是 UI/PTP 侧、
  会造成多个升级流交错，属误判。实测 `0x1203CC` 是升级前的记录区 flash 落盘路径，交错根因
  是 QEMU 未建模上 1MB 记录区 flash。`probe_fw_update_ac50.py` 已在真实 UI 任务 7 上下文
  整体跑通 `0x17AC50`，且在 8MB flash 模型下**无需任何 ROM 替身**；全流程探针仍保留拆分调用版本。
- **对端不是真 A-CPU/EXPEED 模型**：`D300_FW_PEER`、`setflg-on-pc(0x17AEC4)`、
  `D300_FW_DEV`、`D300_EXPEED_BUS_OTHER` 只是握手位的可观测替身，不实现 A3000111 固件、
  0x12EE6A 其余副作用（`0x9F58D87B` 等）或真实位串行从机协议。
- **Flash 模型仍不是完整芯片**：默认同步完成；忙时序（`D300_FLASH_TIMING=1`）基于虚拟时钟，
  可选 `D300_FLASH_DQ6=1` 经读后钩子实现 DQ7/DQ6 toggle；CFI 0x98 与 DQ5 Erase/Program Error
  已按手册/模型扩展实现（**DQ5 非 SST39VF6401B 原生位**，属 JEDEC/AMD 风格扩展）；2026-12-22
  再补默认关 DQ2/DQ3/坏块/分项时长/datasheet 典型值时序/`0x50` 64KB 块选项，但仍是虚拟时钟近似
  （非真实模拟阵列/单元物理时延，非真机硅验证）。整颗 8MB（含上 1MB 记录区 `0x740000..0x840000`）
  已共享同一命令状态机，无替身整体跑 `0x17AC50` 已成立（§6.8）。
  持久化重启有两路验证：把新镜像作为 `-bios` 启动，或 `D300_FLASH_BOOT=1` 不传 `-bios` 由
  flash 模型在 CPU 复位前装入镜像；两者都仍由 `fr_cpu_reset_hold` 读向量表直接进入固件，
  不等同于真机断电后由 Boot ROM 从外部 Flash 重新装载。
- **冷复位是"清 RAM + CPU 复位 + flash shadow 保留"的板级模型**：未开 `D300_COLD_RESET=1`
  时系统复位不会清 RAM（升级后 SDRAM 脏）；开启后同进程 `system_reset` 可复现重新启动，
  但仍不是真机 Mask Boot ROM 的完整上电序列（ROM 仍由 `fr_cpu_reset_hold` 直接读
  flash 向量表进入固件）。
- **旧记录区 flash 缺口（2026-12-22 已关闭，见 §6.8）**：此前不启用记录区上界替身时，
  `0x1203CC` 的 `0x14E5F0/0x14E602` 记录区擦/写把 `AA 55 80 AA 55` 写进主 flash 模型，
  而 `0x30@0x740000` 落在只读 0xFF 区被忽略，模型停在 `FS_ERASE_READY` 后失步
  （`忽略非命令写` 8 条、PC 停 `0x9F58C2D6/0x9F58C2E8`、镜像保持原版）。当时结论是
  **单一升级流**内部缺口，不是两个并发升级任务；扩展到整颗 8MB 后该缺口消失，
  历史记录见 `results/analysis/fw_update_ac50_context.md`。
- **UI266 菜单入口回归（2026-12-22）**：`probe_ui266_entry.py` **102/102 PASS** 验证
  `0x1FB206→0x21C1D8→0x17A60E→0x17A71A` 稳定命中、`0x9F58DEBB` bit5 置位、`D442` bit5=0；
  忠实 E-UI266b 配置下 cond1 先返回 0，隔离轮（cond1..4 通过）到达 `0x17A76E` 证明 D442 bit5=0
  单独阻断 cond5，且未进入 `0x17B52E`、零升级 ATA；新增 step `0x21C224` 渲染断言（FB0 非零
  25,818 像素 / 白像素 2,391）与**自然 800 tick + 屏幕 266 同配置复测**：`D442=0xC0`、
  `D453=0`、`84A2=1`、`9F5A106B=0`、`31EC/31F4/31F8=0`，`0x17A76E` 命中（cond1..4 过）、
  `0x17A772` 走失败分支、`0x17A776` 未命中（cond6 未求值），**cond5 为唯一实际失败项**。
- **D442 bit5 自然来源复核（2026-12-22）**：`0x1266EA`/`0x12D52C` 的 `borh #2` 实际目标分别是
  `0x9F69CF48`/`0x9F58C61C`，不是 `0x9F58D442`；菜单回调入口实为 `0x21C1D8`（屏幕方法表 idx266
  `+4` 钩子，由外壳 `0x1FB206` 调用），它置的是 `0x9F58DEBB` bit5 并调 `0x17A60E`。进一步追查
  发现 `D442` bit5 直接置位点为 `0x15CA04`/`0x15CE38`/`0x15CD3A`、清除点为 `0x15CA08`/`0x15CE3C`/
  `0x15CD44`/`0x15CBAE`；自然基线在 `0x15CE2A..34` 读 `u8[0x843E]&1=0` 走 `0x15CE3C` 清位，
  唯一静态写者 `0x1A1CD8` 由 CIS `CISTPL_FUNCE` tuple `0x22` 触发（`0x9F5A36DC` 是 tuple 暂存区
  而非事件队列；实测条件 `data0==2 && (data1 & 4)!=0`，旧报告 `&4==0` 读反），`0x15CA04` 入口链亦在
  `u8[0x9F5905F5] bit3=0` 提前失败；36 组配置/15M 步/71 状态菜单遍历均无自然 bit5 置位。
  反事实注入 `0x843E=1` 可使 `0x15CE38` 把 `0x40→0x60`。
- **D442 bit5 自然链路已实证（2026-12-22）**：`probe_d442_event22_chain.py` **28/28 PASS**。
  仅通过 gdbstub 向 CF Attribute Memory (`0x60001072` 偶地址) 注入外部卡 CIS tuple
  `22 02 02 04 FF 00`（模拟带 `CISTPL_FUNCE` 的 CF 卡），随后全由固件自然执行：
  `0x14F066→0x1A1B08→0x1A1C16→0x1A1CC0→0x1A1DD4→0x1A1CD8` 写 `u8[0x843E]=1` →
  自然卡检 `0x15CD2C/0x15CD3A` `borh #2` 置 `D442 bit5`（`0x42→0x62→0xE0`）→
  屏幕 266 预检 `0x17A71A=1`（`0x17A776` cond6 命中、失败分支 `0x17A772` 0 命中）。
  无 tuple 负对照 `0x843E=0/D442 bit5=0/0x17A61E r4=0`。2026-12-22 起 CIS 数据由模型开关
  `D300_CF_CIS22=1` 在 `cf_build_cis()` 中自然提供（默认关时 CIS 逐字节不变），不再用 gdbstub
  写内存；按 CompactFlash/SanDisk 手册与 `csx_Parse_CISTPL_FUNCE(9F)` 核对 `0x22=CISTPL_FUNCE`
  语法，厂商典型 `22 03 02 0C 0F` 亦满足固件 `data0==2 && (data1&4)!=0` 判定。
  **真机 D300 所用 CF 卡是否含该 tuple 仍未做硬件确认**；注入边界仅"模拟带该 tuple 的 CF 卡"+
  屏幕上下文跳板；详见 `results/analysis/d442_event22_chain.md`。


### 6.6 升级负路径与安全边界（2026-12-22）

新增 `qemu-fr/tools/probe_fw_update_negative.py`（**80/80 PASS**，报告
`results/analysis/fw_update_negative_paths.md`）：每例自建独立 4GiB 稀疏 FAT32 镜像与 8MB flash，
全程真实固件扫描/状态机，验证所有失败路径均 **零擦除/零编程/镜像逐字节 diff=0**：

- 缺 `B300????.BIN`、仅小写 `b3000112.bin`、目录大小 `0x6FFFFF`、签名首字节错误、预检失败
  （不 OR `D442 bit5`）：`0x17A60E=0/0x17A71A=0`、无 ATA 升级读或仅头读、PC 停在跳板自旋；
- **仅存在 `B3000111.BIN` 会被通配接受**（`0x17A60E=1`、state=1；未跑状态机故 flash 不变）——
  存在降级/异版本写入面；
- **版本串无语义校验**：`Ver.9.99 ` 重算 CRC 后通过扫描（CRC 只保完整性）；
- CRC 损坏（改版本串不重算）：`0x17AE04=1`、`0x125A42=0x879d != 0`，状态机在 `0x17ACEC`
  前跳 `0x17ADEC` 退出，未进 `0x17AE82/0x14E614`，无擦写；
- 正向对照 OR `D442 bit5`：`0x17A60E=1/0x17AE04=1/0x125A42=0`，只到 CRC 后无擦写。
- 已知边界：CRC 失败后 `0x9F59F8B8` 仍为 1（错误恢复需注意）；真实 FAT NTRes 小写标志路径未建模。


### 6.7 物理按键输入线、`0x17AC50` 整体运行与其余缺口（2026-12-22）

- **按键输入线模型（默认关）**：`d300_key.c/.h` 覆盖 `0x70000008..09` 的 7 根低有效输入线与
  `0x7000000C` bits7:6 两位开关，控制口 `0x70000020` 给测试台驱动引脚；固件自己的
  `0x137BE2`（`(~port & 0x83F0)>>2` → `u8[0x9F58DEE1]`）和 `0x138A2C`（事件打包 →
  `u32[0x9F58DEA4]`）消费，`D300_WATCH` 证明写入来自固件。`probe_key_matrix.py` **23/23 PASS**：
  默认关负对照 `DEE1=0xFE/DEA4=0xFE000000`（伪全按键），开启后 `keys=0x02` → `port=0xd7ef`、
  公式/`DEE1`/控制口期望三者 `0x04`、`DEA4=0x04000000`，空闲 `DEE1=0`，另验 `0x01→0x02`/
  `0x40→0x80`。边界：这不是完整键盘行列矩阵/逐键命名，也未从物理按键导航到菜单屏
  （UI 绘制还缺 `vec 0x25 → set_flg(4,0x20000000)`）。详见 `results/analysis/key_scan_matrix.md`。
  **（2026-12-22 后续见 §6.9：完整输入线/键码表矩阵 84/84 与 `vec 0x25` 自然入口 33/33 已补上。）**
- **真实任务上下文整体 `0x17AC50`**：`probe_fw_update_ac50.py` **27/27 PASS**（8MB 模型下无 ROM
  替身），报告 `results/analysis/fw_update_ac50_context.md`。静态纠正：`0x17AC50` 的两个调用者是
  UI 动作回调 `0x21CB2C`（屏 267）与 `0x248D66`（屏 261），无专属任务/TCB；`0x1203CC` 是记录区
  flash 落盘 (`0x14E8F2/0x14FFB0 → 0x14E5F0/0x14E602 → SDRAM 0x9F58BF8A/0x9F58C012`)，不是
  UI/PTP 路径，也不会重入 `0x17AC50`。探针在真实 UI 任务 7（TCB `0x68000244`、真实栈
  `SP=0x9F805A78`）先让屏 266 `+4` 钩子自然扫描置 `state=1`，再整体执行 `0x17AC50`；实测
  `0x1203CC`/`0x14E614` 命中 (`r15=0x9f805ab4`)、PC 停 `0x9F58BF88`、终态 TCB 仍为任务 7、
  8MB flash 镜像低 7MB 逐字节等于修改版源 (`Ver.1.13 `，CRC `0xd3a6`)。
- **原仍未覆盖**：上 1MB 记录区同芯片 flash 模型（已于 §6.8 关闭）、`vec 0x25` 显示
  完成事件、真实 CF 卡 CIS 硬件确认、完整按键矩阵与逐键命名、DQ2/DQ3/坏块与真实擦写时延
  （除真机 CF CIS 确认与未证实物理键名外，均于 §6.9 补齐/关闭）。

### 6.8 上 1MB 记录区并入同芯片模型（2026-12-22，缺口关闭）

- **模型**：`d300_flash` 从 7MB（`0x40000..0x740000`）扩为整颗 8MB（`0x40000..0x840000`），
  上 1MB 记录区与低 7MB 共用同一命令状态机（读 ID/CFI、扇区/块/整片擦除、半字/字节编程、
  状态读、写保护、忙时序、故障注入、统计）；`D300_FLASH_PROTECT=1` 的末扇区相应为芯片末
  `0x83F000`；`D300_FLASH_IMG` 为 8MB，**旧版 7MB 镜像自动迁移**为 8MB（上 1MB 补 0xFF，
  日志 `FR-FLASH: 旧 7MB 镜像已迁移为 8MB`）；`D300_FLASH_BOOT=1` 从 8MB 镜像直接启动。
- **记录区落盘布局（实测）**：镜像偏移 `0x700000`/`0x710000` 为记录块 A/B（各 `0x5E44` 字节、
  24100 个非 0xFF 字节，末尾 `aa550001`/`aa550002`，两块仅末尾 1 字节不同）；偏移
  `0x720000`/`0x730000`（flash `0x760000`/`0x770000`）为 24 字节 `aa55` 索引表
  （`MK_A`/`MK_B`）。整段属于 `0x17AC50` 主升级之前的记录区擦写
  （`0x14E5F0/0x14E602` → SDRAM `0x9F58BF8A/0x9F58C012`），主升级后仍保留。
- **探针**：`probe_fw_update_ac50.py` 去掉全部 ROM 替身补丁与基线模式，**27/27 PASS**：
  成功轮断言包装函数 `0x14E5F0/0x14E602` 机器码与原版逐字节一致、命中 `0x17AC50` 1 次、
  PC 停 `0x9F58BF88`、任务 7 TCB/SP 不变、镜像 8MB 低 7MB 等于修改版源且上 1MB 非 0xFF 字节
  >40000、记录区 A/B 与索引表内容、存储点 PC 序列与 flash 命令序列（前 24 条存储头、16 条
  擦除日志、编程日志与 `0x13447A` 处 65536 计数）；另覆盖 `0x1203CC`/`0x14E614`/`0x14E5F0`
  命中及 **`D300_FLASH_BOOT=1` 冷启动**读回 `Ver.1.13`、记录区与索引表。`probe_flash_model.py`
  增至 **54/54**（新增上 1MB 记录区 5 项 + 旧 7MB 镜像迁移 1 项）；`probe_fw_update_full.py`
  12/12（8MB 镜像低 7MB 等于修改版源、上 1MB 全 0xFF）；`probe_fw_update_faults.py` 5/5
  （8MB 镜像断言）。当时 `gate_all.sh` 为 50 维（§6.9 后 51 维，`probe_flash_model.py` 76/76）。
- **关闭后仍剩的边界**：`vec 0x25` 显示完成事件（`0x21CB2C`/`0x248D66` → `0x17AC50` 自然
  入口）、真实 CF 卡 CIS 硬件确认、完整按键矩阵、DQ2/DQ3/坏块与真实擦写物理时延
  （2026-12-22 多智能体轮后续见 §6.9）。

### 6.9 多智能体轮：DQ2/DQ3/坏块、完整按键矩阵、vec 0x25/0x27 自然入口（2026-12-22）

- **Flash 模型（`flash_dq2_dq3_badblock.md`，`probe_flash_model.py` 76/76）**：
  - `D300_FLASH_DQ2=1`（需 `D300_FLASH_TIMING=1`）：擦除忙时 base/状态读 DQ2 翻转 `0x00/0x04`，
    编程忙 DQ2=0；与 `D300_FLASH_DQ6=1` 同开时擦除 `0x00/0x44`、编程仅 DQ6 翻 `0x00/0x40`。
  - `D300_FLASH_DQ3=1` + `D300_FLASH_DQ3_US`（默认 50us）：4KB 扇区擦除（`0x30`）计时窗内 DQ3=0
    窗后 1，块/整片擦除 DQ3=1，编程 DQ3=0；仅 base..base+3 状态窗可见。
  - `D300_FLASH_BAD_BLOCKS=<start:size[,start:size...]>`（相对 base，最多 16 段）：与坏块相交的
    擦除/编程失败并锁存 DQ5（`0xA0`），shadow/镜像不变；整片擦除遇任一坏块整体失败。
  - 分项时长 `D300_FLASH_SECTOR_ERASE_US`/`BLOCK`/`CHIP` 覆盖 `ERASE_US`；
    `D300_FLASH_TIMING_PROFILE=datasheet` 取 Microchip/SST SST39VF6401B/6402B DS20005008B/C
    典型值（4K=18ms、64K=18ms、整片=40ms、字编程=7us；默认关）；`D300_FLASH_BLOCK64K=1` 让
    `0x50` 擦 64KB 对齐块（默认仍为 4KB 扩展）。固件只经 SST 解锁序列核对高 16 位厂商 ID `0x00BF`，
    真实芯片型号未确认，故资料选择与扩展均记为模型假设（DQ5/`0x50` 仍非 SST 原生）。
  - 回归：`probe_fw_update_full.py` 12/12、`probe_fw_update_faults.py` 5/5、
    `probe_fw_update_negative.py` 80/80 保持通过。
- **完整按键矩阵（`key_matrix_full.md`，`probe_key_matrix.py` 84/84，约 66s）**：
  - 键码表 `0x9F5AF810` 来源闭合到 ROM `0x26F56C`（boot `0x403C2` 复制 ROM `0x26F534..0x28117C`
    长度 `0x11C48` → RAM `0x9F5AF7D8..0x9F5C1420`，+0x38 即表）。
  - 7 根低有效输入线（port `0x70000008` bits 15,9,8,7,6,5,4，掩码 `0x83F0`）→ `0x137BE2`
    `DEE1=(keys<<1)&0xFE`；`0x138A2C` 打包 `DEA4` 字节 `[DEE1, T', FP2, state[8]&0xE0]`，默认事件
    字 `DEE1<<24`；单帧比较 `DEE0/DEE1`，镜像 `D44A`。mode2 `0x7000000C` bits7:6 三采样去抖
    （ROM `0x1C0244` 表 `{0,2,1,3}` → `0x9F58D452` bits1:0），不影响 `DEA4`。
  - 模型控制口 `0x70000020` 增加 `+4..+7` 回读（默认关行为不变）；探针新增逐线/多键
    （如 `0x15→0x2A→0x2A000000`、`0x7F→0xFE→0xFE000000`）/mode2/表与状态回读共 61 项。
  - 只有 `keys` bit1（`0x02`→`DEE1 0x04`→事件 `0x04000000`）有 OK/确认/动作证据；其余键名与
    mode2 物理含义明确标“未定”，未做物理到菜单屏的按键导航断言。
- **vec 0x25/0x27 完成事件自然入口（`ac50_vec25_natural_entry.md`，`probe_ac50_vec25.py` 33/33）**：
  - 默认关 `D300_DISP_DONE_IRQ=1`：`d300_lcd.c` 建 0x40060000 显示/OSD/EDMA 块（+0x80 命令
    `0x4600/0x4700/0x4780` 引发完成，u16 状态 +0x32 bits 0x20/0x08/0x04，ISR W1C；+0x180 命令
    `0x4000/0x4004` → 状态 0x04）与 0x40020000 DMA 块（0x40021000 内配置/状态，0x40021FFE
    bit 0x8000）；经 `fr_request_irq` 真实投递 vec `0x25`（TBR 反向槽 `0xEFF68` → ISR `0x042AD2`
    `set_flg(4,0x20000000)`）与 vec `0x27`（槽 `0xEFF60` → ISR `0x042C9E` `set_flg(4,0x80000)`）；
    默认级 `0x17`，可用 `D300_DISP_DONE_VEC/_LVL`、`D300_DISP_DMA_VEC/_LVL` 覆盖，与
    `D300_LCD`/`D300_EXPEED_TRACE` 互斥（同占 0x40020000 则报错退出）。
  - 实测：16 次显示 kick → 16 次 vec25 受理与 W1C 应答；12 次 DMA kick → 12 次 vec27 受理与应答；
    UI 回调 `0x21CB2C`（屏 267）→ `0x1333AC`/`0x161802`/`0x146710` 全链自然跑完并 `call 0x17AC50`，
    停 `0x9F58BF88`；8MB 镜像低 7MB 为修改版并记录区/索引表落盘，ROM 未改、任务 7 TCB/SP 保持；
    默认关对照仍阻塞在 `wai_flg(4,0x20000000)` 且无 vec25/27。
  - 边界：完成时序为零延迟模型假设；屏幕 261（`0x248D66`）路径未单独跑；其余 DMA 通道未建模；
    FR 未建模 ICR，设备按向量号+等级显式投递。
- **闸门与回归**：`gate_all.sh` 新增第 51 维「0x17AC50自然入口(vec25)」；合并后主构建复核
  `probe_ac50_vec25.py` 33/33、`probe_fw_update_ac50.py` 27/27、`probe_ui266_entry.py` PASS、
  `probe_key_matrix.py` 84/84、`probe_cf.py` 52/52、`probe_flash_model.py` 76/76、
  `probe_fw_update_full.py` 12/12、`probe_fw_update_faults.py` 5/5、
  `probe_fw_update_negative.py` 80/80；全量 51 维复核见 §6.4/README。
- **剩余边界**：真实 D300 CF 卡 CIS 硬件确认（本地无法做）、未证实物理键名/mode2 语义与按键到
  菜单屏的物理导航、屏幕 261 路径、其余 DMA 通道、显示完成零延迟假设、真实硅芯片型号确认。

### 6.10 显示/DMA 完成延迟、vec 0x27 辅助 DMA 通道、屏 261 路径与 Spansion profile（2026-12-22）

关闭 §6.9“剩余边界”中的四项：屏幕 261 路径、其余 DMA 通道、零延迟假设、硅芯片型号（按外部丝印对齐）。

- **屏 261 回调 `0x248D66` 自然入口（`vec25_delay_aux_screen261.md`，`probe_ac50_screen261.py` 29/29）**：
  - 屏 261 上下文 `C=0x9F5BDA50`（row0 指针 `0x9F5BDA70`）；任务 7 真实栈进入回调 `0x248D66`
    → `0x248E20→0x1616F0` 绘制、`0x14CD16/0x14CD54→0x146710` DMA → `0x248E06 ldi #0x17AC50;
    `0x248E0C call r12` → `0x17AC50` → `0x1203CC` 记录区落盘 → `0x14E614` 主升级 → 停 `0x9F58BF88`。
  - 实测：16 次显示 kick → 16 次 vec25 受理/回 16 次 W1C 应答；12 次 DMA kick → 12 次 vec27 受理/12 次应答；
    `0x042AD2`/`0x042C9E`/`0x248D66`/`0x248E0C`/`0x1203CC`/`0x14E614` 全部命中；8MB 镜像低 7MB=修改版、
    记录区 24100B×2（`aa550001`/`aa550002`）+索引表落盘、ROM 未改；默认关对照任务 7 阻塞在
    `wai_flg(4,0x20000000)`、无 vec25/27、flash 原版。
- **完成延迟（默认 0 = 原零延迟）**：`D300_DISP_DONE_DELAY_US` / `D300_DISP_DMA_DELAY_US`（`QEMU_CLOCK_VIRTUAL`
  定时器，到期才置 status 并 `fr_request_irq`）；忙中重写命令合并 pending 并重装，写 0 停机取消 pending，
  `d300_dispdone_reset` 先 `timer_del` 两定时器再清状态。`probe_vec25_delay_dma.py` **56/56**：
  500us/100us 双延迟整链仍自然到 `0x9F58BF88`；500us 等待链证明固件先真实进入 `wai_flg`（`0x13341E`）
  再被延迟 ISR 唤醒，且每条显示命令都在上一条完成后才发出；0us 回归零延迟日志、计数同构；
  100ms 设备级验证忙中重装（pending `0x20→0x24` 合并一次到期）、写 0 取消（无完成/无 vec25）、
  `system_reset` 取消定时器并清状态。
- **vec 0x27 其余 DMA 通道块**：ISR `0x042C9E` 除 `0x40021FFE` bit0x8000（flag4 0x80000）外还检查
  `0x400F000A` bit0x8000→flag4 0x100000、`0x401F000A` bit0x8000→flag4 0x200000、
  **`0x400B0006` bit0x0080**→flag6 0x20000（旧笔记 `0x400B000A` 按反汇编 `0x042D28` 纠正）。
  模型三块 0x100 窗口：`+0x00` 写非 0 触发完成→置状态位并经 vec 0x27 请求，状态读回+W1C，
  仅主通道与三块全部清零才 `fr_cancel_irq(vec27)`。E 段逐通道设备级触发→真实 vec27 ISR→flag 位新增
  →W1C 归零互不干扰（总受理 4、ISR 命中 4；flag4 `0x380000`、flag6 `0x20000`）；默认关对照零变化。
- **Spansion S29GL064A90BFIR3 profile（`spansion_flash_alignment.md`，`probe_flash_model.py` 76→98/98）**：
  - 外部丝印 `GL64A90BFIR3`（R3 top boot，64Mb x8/x16，S29GL-A_00 Rev A Amd 11）；默认 `D300_FLASH_PROFILE`
    不设时 SST 模型逐字节不变（O21/O22 负对照）。
  - `D300_FLASH_PROFILE=spansion_gl064a`：读 ID `0001/227E/2210/2201`（32 位 `0x0001227E`；固件
    `0x28117C` 的 `0x00BF0000` 判断为假，应转 `0x40AAA/0x40554` 通用分支——静态推断未跑固件升级实测）；
    Spansion CFI 表；解锁地址 `555h/2AAh` 按 A11+ Don't care 取低 11 位掩码 `0x7FF`
    （`0xAAAA/0x5554` 与 `0xAAA/0x554` 均等价，O3/O12）；`0x98@word55` 单周期 CFI、仅 `0xF0` 退出、
    autoselect 中可再进 CFI、三周期 `AA 55 98` 拒绝；`0x30` 按地址对齐 64KB 扇区（`<0x7F0000`）或
    8KB boot 扇区（`0x7F0000..0x800000`）；`0x10` 整片擦全 8MB；SST 扩展 `0xB0/0x50/0x60/0x70` 忽略。
  - `D300_FLASH_TIMING_PROFILE=spansion`：扇区/块 0.5s、整片 64s、字编程 60us；器件 profile+TIMING
    未显式指定时自动选用，`datasheet`/`*_US` 逐项覆盖（O17–O20）。
  - 边界：CFI 偏移沿用“偏移=CFI 地址”；WP#/ACC/Unlock Bypass/Write Buffer/Suspend/RY-BY#/硬件 RESET#
    未建模；芯片型号来自外部丝印，本地无实板复核；未在 Spansion profile 下重跑固件升级全流程。
- **闸门与回归**：`gate_all.sh` 新增第 52 维「屏261回调自然入口」、第 53 维「显示/DMA延迟+辅助通道」
  （53 维）；合并主构建复核 `probe_flash_model.py` 98/98、`probe_ac50_screen261.py` 29/29、
  `probe_vec25_delay_dma.py` 56/56、`probe_ac50_vec25.py` 33/33，全量 53 维见 README。
- **剩余边界**：真实 D300 CF 卡 CIS 硬件确认（本地无法做）、未证实物理键名/mode2 语义与按键到菜单屏的
  物理导航、规范器件 profile 下固件升级实跑、显示/DMA 延迟仅时间近似、辅助 DMA 通道语义简化（未追到写者）。

### 6.11 Spansion profile 固件升级全流程实跑（2026-12-22）

- 之前 §6.10 只做了器件层模型与静态判断；本轮真跑：`probe_fw_update_full.py --flash-profile spansion_gl064a` 15 项 PASS、`probe_fw_update_ac50.py --flash-profile spansion_gl064a` 28/28 PASS（详见 `results/analysis/spansion_fw_update_run.md`）。
- 固件读 ID 得 `0x0001227E` → `0x9F58F344=0`（判假）→ 擦除/编程走 `0x40AAA/0x40554` 通用解锁分支（store 来源 PC `0x9F58C196`、`0x9F58C27C/296`）；`d300_flash.c/.h` 无需改动。
- 流程：记录区 `0x740000..0x770000` 4×64KB 擦除 + 记录块 A/B 各 24100B + `aa55` 索引表；主升级 109×64KB；8MB 镜像低 7MB 逐字节=修改版源（Ver.1.13，CRC 0xd3a6）；ROM 包装 `0x14E5F0/0x14E602` 未改写。
- 默认 SST 回归不变：`probe_fw_update_full.py` PASS、`probe_fw_update_ac50.py` 27/27、`probe_flash_model.py` 98/98、`probe_fw_update.py` 8/8。
- 边界：Spansion 下未跑 `D300_FLASH_TIMING=1` 整流程；faults/negative 仍按 SST 语义未参数化。

### 6.12 Spansion 故障/掉电/负路径补全（2026-12-22）

- `probe_fw_update_faults.py` / `probe_fw_update_negative.py` 增 `--flash-profile`（默认 sst 不传 `D300_FLASH_PROFILE`，输出/断言逐项不变）；SST 与 Spansion 实测：faults 5/5、5/5，negative 80/80、80/80（详见 `results/analysis/spansion_fw_update_faults.md`）。
- Spansion 实测：掉电 exit 42，4 个已落盘 64KB 扇区全 0xFF；擦除/写失败镜像 diff=0（擦失败 PC 落升级库区间，实测仍达 `0x9F58BF88`）；DQ6 忙时序 max_polls 406/363/359、0 忙时写告警；CF 读错 #3 见 `R +0x2007 sz=1 -> 0x51` 且 fs=3。
- 断言收紧：SST 擦除失败要求达 `HALT_PC 0x9F58BF88` 且镜像 diff=0；CF 读错要求状态 0x51 且卷表维持 FAT32（fs=3）。
- 边界：失败上报/回滚路径未建模；datasheet 0.5s/60us 量级端到端长忙窗口未跑；底部 8KB 引导扇区掉电未命中；`probe_flash_model.py` 未按 Spansion 重跑（沿用 O17/O20 断言）。
