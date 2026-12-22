# Spansion S29GL064A90BFIR3 器件 profile 对齐（`D300_FLASH_PROFILE`，默认关）

日期：2026-12-22　分支：`agent-spansion`（工作树 `wt-spansion`）
固件：`data/B3000111.bin`（7MB 原版，`probe_flash_model.py` 使用）
QEMU：`/home/poohfch/qemu-w1/build-fr/qemu-system-fr`（本次重建）

改动范围：
- `qemu-fr/hw/fr/d300_flash.c` / `d300_flash.h`：新增默认关闭的器件 profile
  `D300_FLASH_PROFILE=spansion_gl064a` 与时序 profile `D300_FLASH_TIMING_PROFILE=spansion`；
- `qemu-fr/tools/probe_flash_model.py`：新增 O 段 22 项断言（76 → **98** 项）；
- 本报告。未动其它外设，未删除既有断言。

---

## 1. 结论摘要

1. **器件依据（外部提供，本地无法硬件复核）**：实板 flash 丝印 `GL64A90BFIR3`，
   对应 **Spansion S29GL064A90BFIR3**（型号后缀 R3：64Mb、x8/x16、3.0–3.6V、90 ns、
   Top Boot、48-ball fine-pitch BGA、Pb-Free、Industrial），数据手册
   *S29GL-A_00 Rev A Amendment 11*（2007-09-10）Table 7.12 / 8.1–8.4 / 10.2 / 17。
2. **与既有 SST 模型差异**：JEDEC 读 ID 为 `0001h`（厂商）/ `227Eh`（Cycle1）/ `2210h`（Cycle2）/
   `2201h`（Cycle3, R3 top boot），32 位读 base=`0x0001227E`；而固件 `0x28117C`（SDRAM `0x9F58BC20`）
   的 ID 判断是 `(read & 0xFFFF0000) == 0x00BF0000`（SST 厂商 ID `0x00BF`），Spansion 下为**假**，
   固件应转入通用（`0x40AAA`/`0x40554`）解锁 + DQ5 轮询分支（静态推断，本轮未跑固件升级实测）。
3. **实现**：默认 `D300_FLASH_PROFILE` 不设 → 与既有 SST39VF6401B 风格模型逐字节一致
   （O21/O22 负对照仍为 `0x00BF234A` / 旧 CFI 表 / 单周期 `0x98@0xAA` 被忽略）。
   设 `spansion_gl064a`（或 `spansion`/`s29gl064a`）时切换：ID、CFI 表、命令集（x16 字地址
   解锁 `555h/2AAh`，A11+ 忽略 → 低 11 位掩码 `0x7FF`，SST 字节地址 `0xAAAA/0x5554` 与
   AMD 字节地址 `0xAAA/0x554` 均等价命中）、扇区布局（127×64KB + 顶部 8×8KB boot 扇区）、
   `0x30` 扇区擦除、`0x10` 整片擦除、`0x98` 单周期 CFI、`0x90` 读 ID、`0xF0` 复位，
   SST 扩展（`0xB0` 字节编程 / `0x70` 状态读 / `0x50` / `0x60` / 三周期 `AA 55 98`）按未知命令忽略。
4. **实测**：`probe_flash_model.py` **98/98 PASS**（原 76 项 + O1–O22 共 22 项）。

---

## 2. 手册关键值（实现口径）

| 项 | 值 | 来源 |
|---|---|---|
| 读 ID（`X00/X01/X0E/X0F`） | `0001h` / `227Eh` / `2210h` / `2201h` | Table 7.12（R3 = top boot） |
| 解锁/命令地址（x16 字地址） | `555h` / `2AAh`（A11+ 为 Don't care，仅 A10..A0 参与） | Table 10.2 Note 4 |
| 命令 | `AA 55 90` 读 ID；`AA 55 98@word55` CFI；`AA 55 80 AA 55 30@SA` 扇区擦；`AA 55 80 AA 55 10` 整片擦；`AA 55 A0 PA PD` 字编程；`F0` 复位 | Table 10.2 |
| 扇区布局（R3 top boot） | 低 7MB：127×64KB；顶部 `0x7F0000..0x800000`：8×8KB | Table 8.3 region 编码 |
| CFI | `QRY` @0x10；Primary cmd set `0002h`；ext table `0040h`；VCC `27h/36h`；size `17h`（2^23=8MiB）；interface `0002h`（x8/x16）；多字写 `2^5=32B`；2 region（`8×8KB` + `127×64KB`）；厂商扩展表 `"PRI" 31 33 08 02 01 01 04 00 00 01 B5 C5 03 01` | Table 8.1–8.4 |
| 典型时序 | 扇区/块擦 0.5 s、整片擦 64 s、单字编程 60 us | Table 16.5 / 17 |
| 退出规则 | CFI 仅 `0xF0` 退出；autoselect 中可再发 `0x98@word55` 进 CFI | Table 10.2 Note 18 |

实现沿用本模型既有简化约定：**偏移 = CFI 地址**（真实 x16 读 CFI 的 CPU 字节偏移是 CFI x16
地址的 2 倍），属已记录边界（固件升级流程不读 CFI）。

---

## 3. 模型实现要点（`d300_flash.c`）

- **profile 解析**：`D300_FLASH_PROFILE=sst`（默认）/ `spansion_gl064a` / `spansion` / `s29gl064a` /
  `s29gl064a90bfir3`；未识别值回退 SST 并（`D300_FLASH_LOG=1` 时）打日志。
- **ID**：`0x90` 进入后 base 起 32 位读 = `0x0001227E`；`+0x1C` 起 64 位读高/低半字 `2210h/2201h`；
  `F0` 退出后由 shadow 复原被覆盖字节（O1/O2）。
- **解锁别名**：`is_spn` 时 `(off>>1)&0x7FF == 0x555 / 0x2AA`（O3/O12：SST 字节地址 `0xAAAA`→字
  `0x5555`→低 11 位 `0x555`；`0x5554`→字 `0x2AAA`→低 11 位 `0x2AA`）。
  实现初版把掩码写成低 12 位 `0xFFF`，O3/O12 两项别名断言失败；按 Table 10.2 Note 4
  “A11~A19 = Don't care”改为 `0x7FF` 后 98/98。
- **CFI**：`0x98@word55`（字节偏移 `0xAA`）单周期进入；autoselect 中亦可；仅 `0xF0` 退出
  （`0x90`/`0x70` 写成忽略且不退出）；三周期 `AA 55 98` 在 Spansion 下不是有效命令（计忽略）。
- **扇区擦除**：`0x30@addr` 按包含地址的扇区对齐：`off < 0x7F0000` 时 64KB 对齐（log
  `擦除扇区 0x%08x len=0x10000（Spansion…）`），`0x7F0000..0x800000` 时 8KB 对齐（len=0x2000）；
  不受 `D300_FLASH_BLOCK64K` 影响。
- **编程**：`0xA0` 后数据周期为半字（沿用既有 `flash_program` NOR 1→0 语义）；`0xB0` 字节编程
  在 Spansion 下忽略。`0x10` 整片擦全 8MB；`0x60`/`0x50`/`0x70` 被忽略（O13/O15/O16）。
- **时序 profile**：`D300_FLASH_TIMING_PROFILE=spansion`（扇区/块 0.5 s、整片 64 s、编程 60 us）；
  器件 profile 为 `spansion_gl064a` 且 `D300_FLASH_TIMING=1` 而未显式设 `TIMING_PROFILE` 时自动选用；
  显式 `datasheet` 或 `*_US` 环境变量仍逐项覆盖（O17–O20）。

## 4. 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `D300_FLASH_PROFILE=spansion_gl064a` | 关（SST） | 切到 Spansion S29GL064A90BFIR3 的 ID/CFI/命令/扇区布局 |
| `D300_FLASH_TIMING_PROFILE=spansion` | 关 | Spansion 时序典型值（0.5 s / 0.5 s / 64 s / 60 us），隐含开 TIMING |

其余 `D300_FLASH_*`（DQ2/DQ3/DQ5/坏块/BLOCK64K/PROTECT/IMG/BOOT…）语义不变。

---

## 5. 探针与实测（`probe_flash_model.py` 98/98 PASS）

O 段场景（均在客户机内用真实 FR 访存指令驱动模型）：

| 断言 | 实测要点 |
|---|---|
| O1/O2 | 读 ID `0x0001227E`、四字 `0001/227E/2210/2201`、`+0x1C` 64 位读 `0x22102201`；`F0` 复原 |
| O3/O12 | SST 别名 `0x4AAAA/0x45554` 解锁读 ID 与 64KB 扇区擦除均生效 |
| O4–O7 | 单周期 `0x98@0xAA` CFI 表全字段（QRY/0002h/0040h/0007 070A 00/02000500/02070020/007E0000/厂商扩展）；CFI 内 `0x90/0x70` 不退出，`F0` 恢复；autoselect 中可再进 CFI |
| O8 | 三周期 `AA 55 98` 被拒绝并计忽略 ≥3 次 |
| O9–O11 | 64KB 扇区擦除（`0x10000..0x1FFFF`）邻区保留；字编程/NOR 1→0/末字 `0xABCD`；`0x7F0000` 8KB 扇区只擦 8KB；`0xB0`/`0x50` 扩展被拒 |
| O13–O16 | `0x60` 整片擦被拒；8MB 镜像逐字节与预期一致；真实 `0x10` 整片擦后 8MB 全 `0xFF` |
| O17–O20 | `TIMING_PROFILE=spansion` 明细 0.5s/0.5s/64s/60us 与 busy start 500000us；器件 profile+TIMING 自动选用；显式 `datasheet` 覆盖（18000/7us）；`SECTOR_ERASE_US=15000` 覆盖并轮询完成（polls=1,541,753） |
| O21/O22 | 默认关负对照：ID 仍 `0x00BF234A`、旧 CFI 表（`0x28=01,0x2D=FF`）、单周期 `0x98@0xAA` 被忽略且数据不变 |

原 A–N 段 76 项全部保持 PASS（同步/忙时序/CFI/DQ5/上 1MB 记录区/7MB→8MB 迁移/DQ2/DQ3/坏块/datasheet profile）。

---

## 6. 遗留边界

1. **芯片型号来自外部丝印信息**，本地无实板可复核（与 `flash_dq2_dq3_badblock.md` 的
   “真实硅芯片型号未确认”相比，本 profile 是按用户提供丝印做的对齐模型，不代表已硬件验证）。
2. **未在 Spansion profile 下重跑固件升级全流程**：固件 `0x28117C` 判断 `0x00BF` 失败后的通用
   解锁/擦写分支（`0x40AAA`/`0x40554`）为静态推断，本轮只做器件级探针（O 段）。
3. **CFI 偏移约定**沿用“偏移=CFI 地址”的简化；真实 x16 字节偏移为 2 倍。
4. **未建模**：WP#/ACC 引脚、Secured Silicon Sector、Unlock Bypass、Write Buffer、Erase/Program
   Suspend、RY/BY#、硬件 RESET#、最大擦写时间、逐扇区寿命差异；`0x50`/`0x70`/DQ5 仍属既有模型扩展。
5. 时序为标准档（90 ns 读访问的时序本身不建模，仅擦写忙窗口）。