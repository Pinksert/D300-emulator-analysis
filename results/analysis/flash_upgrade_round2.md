# Flash / 升级链路剩余验证边界 · Round 2（KNOWN_ISSUES §一.5，P2）

- 分支：`agent/p5`（基于 main@`89e59dc`）
- 工作树：`D:\Documents\Workbuddy\D300模拟器\wt-p5`（WSL `/mnt/d/Documents/Workbuddy/D300模拟器/wt-p5`）
- 私有构建树：`/home/poohfch/qemu-w5/build-fr/qemu-system-fr`
- 运行时间：2026-12-22
- 本轮探针/模型改动：
  - `qemu-fr/tools/probe_fw_failure_rollback.py`（新增：失败路径无记录落盘 / 无回滚断言，6 项）
  - `qemu-fr/tools/probe_flash_longbusy.py`（新增：datasheet 量级长忙时序虚拟时钟验证，13 项）
  - `qemu-fr/hw/fr/d300_flash.c`（仅在 `flash_busy_done` 增加虚拟时钟耗时日志字段 `virt_us`，未改命令模型语义）
- 复现日志：`results/round2_logs/`（`*.log` 为探针原始输出；`updater_disasm.log` / `cis22_disasm.log` 为静态反汇编；`run_baseline.sh` / `disasm_updater.sh` 为复现脚本）

## 0. 摘要结论

| 遗留边界（上一轮） | 本轮结论 | 证据分级 |
| --- | --- | --- |
| 失败上报 / 回滚路径未建模 | 静态反汇编 + 动态注入确认：固件升级例程失败后只做有限重试，经 `r4` 非零返回调用方中止扇区循环；**不向上 1MB flash 记录区写错误记录/坏块表，也没有旧固件整份回拷逻辑**；例程内 `svc -8/-7` 是 `sys_loc_cpu` / `sys_unl_cpu`（CPU 临界区锁/解锁），不是错误码上报。模型侧补了对应故障注入与断言（6/6 PASS）。 | PARITY（模型侧）+ STUB（真机行为未建模） |
| datasheet 量级长忙时序（秒级）未端到端实跑 | 扇区擦除 0.5s、字编程 60us 两个窗口在 `QEMU_CLOCK_VIRTUAL` 上按虚拟时钟到期并端到端落盘；busy done 记录的虚拟耗时与配置窗口一致，墙钟不随虚拟忙时长线性放大。64s 整片擦除在现有 1.6s tick 预算内不可能到期，作为负证据记录；端到端长整片擦除仍未验证。 | PARITY（0.5s/60us）+ STUB（64s 边界） |
| 真实 D300 CF 卡 CIS tuple 0x22 硬件未确认 | 复核固件解析路径：类型 0x22 分支 `0x1A1CC0 → 0x1A1DD4`，判定 `data0==2 && (data1&4)!=0`；夹具 `D300_CF_CIS22` 默认 OFF，tuple 字节 `{22,02,02,04}` 仅为模型可配置替身，**不代表真机所用 CF 卡必含该 tuple**。回归 `probe_d442_event22_chain.py` 28/28 PASS。 | STUB（替身边界）+ PARITY（模型链） |

**本轮未闭环（如实保留，见第 6 节）**：真机 CF 卡 0x22 tuple 硬件确认；真机失败后错误记录区/坏块表/UI 上报与回滚逻辑；64s 级整片擦除端到端验证；Spansion 故障回归在 TIMING=1 忙窗口下的非确定性。

## 1. 基线复现（私有树实测）

### 1.1 复现命令

```bash
# 同步源码到私有构建树并编译
python3 "/mnt/d/Documents/Workbuddy/D300模拟器/wt-p5/qemu-fr/tools/install_into_qemu.py" /home/poohfch/qemu-w5 \
  && ninja -C /home/poohfch/qemu-w5/build-fr qemu-system-fr

# 探针（工作目录 wt-p5/qemu-fr）
cd "/mnt/d/Documents/Workbuddy/D300模拟器/wt-p5/qemu-fr"
QEMU=/home/poohfch/qemu-w5/build-fr/qemu-system-fr \
D300_QEMU=/home/poohfch/qemu-w5/build-fr/qemu-system-fr \
python3 -u tools/probe_fw_update_full.py
```

### 1.2 实测结果

| 探针 | profile | 结果 | 关键实测（日志） |
| --- | --- | --- | --- |
| `probe_fw_update_full.py` | SST（默认） | **12/12 PASS** | 镜像低 7MB 逐字节等于修改版源、上 1MB 全 0xFF（sha=e23e268e2869）；版本串 Ver.1.13；冷启动 PC=0x407dc；无 -bios 冷启动复位向量取自 flash 镜像（`full_sst.log`） |
| `probe_fw_update_full.py --flash-profile spansion_gl064a` | Spansion | **15/15 PASS** | 6s1 固件 ID 读回 0001/227E/2210/2201 走通用分支；6s2 解锁/擦除序列 0x4AAAA/0x45554/0x40AAA/0x40554；6s3 64KB 扇区擦除 16 条、无忙时写；镜像一致（`full_spn.log`） |
| `probe_fw_update_faults.py` | SST（默认） | **5/5 PASS** | case1 TIMING=1+DQ6 轮询完成 pc=0x9f58bf88、polls=68；case2 擦除中断电 exit(42)；case3 单字写失败 diff=2；case4 首扇区擦除失败 diff=0；case5 CF 读错误 #3 返回 0x51 不崩溃（`faults_sst.log`） |
| `probe_fw_update_faults.py --flash-profile spansion_gl064a` | Spansion | **两轮 2/5、3/5（非确定性，见 1.3）** | `faults_spn.log` / `faults_spn_r2.log` |
| `probe_fw_update_negative.py` | SST（默认） | **80/80 PASS** | 用时 62.5s（`negative_sst.log`） |
| `probe_flash_model.py` | SST（默认） | **98/98 PASS** | N1 datasheet profile 18ms 擦除 / 7us 字编程正确落盘；O18 Spansion profile 自动取值；O21 默认关 ID 仍 0x00BF234A、旧 CFI 表 0x28=01/0x2D=FF（`flash_model.log`） |

### 1.3 Spansion 故障回归非确定性（如实记录，未弱化）

两轮独立运行（同一私有构建树、同一镜像）：

| 轮次 | case1 TIMING=1+DQ6 全流程 | case2 掉电 | case3 单字写失败 | case4 首扇区擦除失败 | case5 CF 读错误 |
| --- | --- | --- | --- | --- | --- |
| r1 | FAIL pc=0x9f58c27c polls=451 | PASS exit=42 | FAIL diff=86010 | FAIL diff=137074 | PASS err51 |
| r2 | FAIL pc=0x9f58c27c polls=519 | PASS exit=42 | PASS diff=2 | FAIL diff=96266 | PASS err51 |

**归因（与既有 `spansion_fw_update_faults.md` 第 6 节一致，本轮补两轮采样）**：

- 命令模型本身未回归：`probe_flash_model.py` 98/98、同步 Spansion full 15/15 通过；
- 失败集中在 TIMING=1 忙窗口与固件轮询节拍的配合：模型 `err_latched`（DQ5 失败锁存）在新命令开始前保持，2ms tick × 800 的虚拟预算粒度下，忙窗口推进与固件轮询/重试循环的采样位置存在边界；case3/4 终态在“到达终端自旋”与“停在失败/重试轮询循环”之间波动，镜像 diff 在 2 / 86010 / 96266 / 137074 间不等；
- 这是既有未解决边界，本轮未把非零忙窗口全流程固化为新断言，也未删除既有断言。

**第三轮复现与受控实验（private 树 /home/poohfch/qemu-w5，仍未根治）**：

- `probe_fw_update_faults.py`（SST 默认）5/5 PASS；Spansion 三跑结果不稳定：run1 5/5（case1 polls=5619、pc=0x9f58bf88）；run2 case4 FAIL（pc=0x9f58c27c、diff=86006）；run3 case1 FAIL（pc=0x9f58c27c、polls=620）。另两次受控单跑 case1：polls=387/diff=1032、polls=208/diff=2262，两者 `忽略非命令写=0`、`WARNING store while busy=0`。
- 卡点固件位置：升级库 ROM 0x2817D8 / 0x2817F2（字编程解锁序列与 DQ7# 轮询）。gdb 停止态快照：r4=目标 flash 地址、r5=待写半字、`busy_flag 0x9F58F344=0`、flash base 读回 `FFFFFFFF`。
- 受控对照：把 `PROG_US` 置 60 或改用 datasheet 18ms 擦除 / 7us 字编程后，例程可走到终端自旋 0x9f58bf88，但镜像 diff≈4.26M（升级未写完即退到自旋）；case1 原配置擦除忙窗口 `ERASE_US=1us`、字编程 `PROG_US=0`（模型不起编程忙窗）。
- 结论：非确定性仍集中在模型忙窗口推进与固件 DQ7# 轮询节拍的配合边界；模型命令状态机、解锁/擦除/落盘路径与既有断言未改。本轮未在模型侧收敛出确定性最小修复，该路径**不计为通过**，留待后续打磨。

## 2. 失败上报 / 回滚路径

### 2.1 静态证据（B 固件 `data/B3000112.bin`，ROM 0x28117C..0x281C00，SDRAM 0x9F58BC20+）

反汇编日志：`results/round2_logs/updater_disasm.log`（生成脚本 `disasm_updater.sh`，用仓库自带 `emu/fr_dis.py`）。

**擦除例程 `0x2816C8`**
- 序列：`0x40AAA←AA / 0x40554←55 / 0x40AAA←80 / 0x40AAA←AA / 0x40554←55`，扇区命令 `0x30` 写目标扇区地址；
- 状态轮询助手 `0x281832`：DQ7 翻转检查；读 `0x9F58F344` 忙位轮询；DQ5 位（0x20）失败检测；
- 失败重试循环 `0x28173C..0x281786`：按 `r9` 扇区计数逐扇区重试；持续失败后经 `r4` 非零返回；
- 清状态例程 `0x281868`：写 `F0` 复位/清除状态。

**编程例程 `0x2817A6`**
- 两条 A0 编程序列：`0x2817D8`（第一遍）与 `0x2817FE`（第二遍），各调 `0x281832` 轮询；失败经 `r4` 返回；
- 例程入口/出口的 `svc -8`（0xF8）/`svc -7`（0xF9）见下。

**调用方**
- 擦除扇区循环 `0x281546`：例程返回 `r4!=0` 即中止扇区循环；
- 编程循环 `0x28158E`：同理失败中止。

**svc -8 / -7 语义（不是错误码上报）**

`data/realos-systemcalls.properties` 实测映射：

| 服务号 | 十六进制 | 名称 | 含义 |
| --- | --- | --- | --- |
| -8 | `0xFFFFFFF8` | `sys_loc_cpu` | Lock CPU（CPU 临界区上锁） |
| -7 | `0xFFFFFFF9` | `sys_unl_cpu` | Unlock CPU（CPU 临界区解锁） |

例程内 `int #0x40` 前后的 `loc_cpu/unl_cpu` 是临界区保护，**不携带错误码、不是向固件/UI 上报错误**。

**静态结论**
- 失败路径上没有向上 1MB flash 记录区（`0x700000..0x800000`）写错误记录或坏块表的写序列；
- 没有把旧固件整份回拷的拷贝循环；失败后例程/调用方中止扇区循环，停在升级库区间；
- 错误结果经 `r4` 寄存器返回调用方，上层（EXPEED-B peer 应答 / UI 提示）如何展示错误，模型未建模。

### 2.2 动态证据（新增探针 `probe_fw_failure_rollback.py`）

复用 `probe_fw_update_faults.run_fw_case` 注入擦/写失败，对上述不变量做运行时断言：

- **R1**：`D300_FLASH_PROG_FAIL_AT=100`（单字编程失败）
- **R2**：`D300_FLASH_ERASE_FAIL_AT=1`（首扇区擦除失败）

实测（`rollback.log`）：

| 断言 | R1 实测 | R2 实测 |
| --- | --- | --- |
| 失败注入日志存在 | log_hits=1 | log_hits=1 |
| 上 1MB 记录区全 0xFF（失败路径未写错误记录/坏块表） | record_nonff=0 | record_nonff=0 |
| 镜像非旧固件整份回拷（无回滚拷贝，`d_orig>0`） | d_mod=2，d_orig=5 | d_mod=0，d_orig=3 |

**结果：6/6 PASS。**

### 2.3 边界（不臆造回滚模型）

- 本探针断言的是**当前模型**在注入失败后不写记录区、不回拷；真机失败后是否写错误记录区/坏块表、是否重试到成功、是否有固件回滚，模型未建模，结论不外推到真机。
- 静态反汇编未见回拷逻辑；未在真机固件上做二次确认，故“固件无回滚”仅基于本镜像（B3000112）反汇编 + 模型侧动态证据。
- 失败后固件异常路径（畸形 CIS 等）见 `d442_event22_chain.md`：`data0!=2` 时 `0x1A1DD4` 会把调用者 `r5` 低字节写进 `0x843E`（正常卡不应触发）。

## 3. 长忙时序（datasheet 量级 busy 窗口）

### 3.1 模型改动（`d300_flash.c`）

`flash_busy_done` 在忙窗口结束时，用 `QEMU_CLOCK_VIRTUAL` 与 `busy_start_ns` 求差值，写入日志字段 `virt_us`（`busy_start_ns` 字段已存在）。改动仅新增观测日志，**命令模型语义、命令序列、落盘行为均未改**：

```c
virt_elapsed = (uint64_t)qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) - s->busy_start_ns;
...
"FR-FLASH: busy done off=0x%x len=0x%x polls=%" PRIu64 " virt_us=%" PRIu64 "\n",
```

busy 定时器本就注册在 `QEMU_CLOCK_VIRTUAL`（`timer_new_ns(QEMU_CLOCK_VIRTUAL, ...)`），忙窗口到期由虚拟时钟推进，不依赖真实 sleep。

### 3.2 新增探针 `probe_flash_longbusy.py`（13 项 PASS）

实测（`longbusy.log`）：

| 用例 | 配置 | 实测 | 断言 |
| --- | --- | --- | --- |
| LB1 扇区擦除 0.5s | `SECTOR_ERASE_US=500000`、`PROG_US=60`，Spansion profile | marker=0xdeadbeef；start_us=500000；busy done polls=51138695、**virt_us=500562**（≈500000）；轮询到 0xFF、完成后 base 恢复固件首字节 0x9f；持久化镜像扇区 0x10000..0x20000 全 0xFF；墙钟 wall=1.501s（<2.0s 预算） | 跳板未死锁；虚拟窗口到期；落盘正确；墙钟未线性放大 |
| LB2 字编程 60us | `SECTOR_ERASE_US=50000`、`PROG_US=60` | marker=0xdeadbeef；busy done polls=5817、**virt_us=89**（微秒级窗口 0..200us）；目标字节=0xAA；持久化镜像半字=0xAA55 | 编程窗口微秒级到期；落盘正确 |
| LB3 整片擦除 64s 边界 | `CHIP_ERASE_US=64000000` | start_us=64000000；**无 busy done（done=None）**；marker=0x0（客户机轮询未退出） | 1.6s 虚拟 tick 预算（2ms×800）内 64s 窗口不可能到期；长整片擦除未端到端完成（负证据） |

**结果：13/13 PASS。**

### 3.3 时序依据与简化说明

- 虚拟时钟：busy 定时器挂在 `QEMU_CLOCK_VIRTUAL`，`virt_us` 是虚拟时钟差值；LB1/LB2 真实墙钟由探针固定 `time.sleep(wait)` 主导，不随虚拟忙时长线性放大。
- 模型简化（如实记录）：模型 shadow 在命令接收时即被清 0xFF，忙窗口只门控 RAM 可见性；因此 LB3 不以“镜像非 FF”作为完成判据，改用“无 busy done + 轮询未退出”作为长窗口未到期的负证据。
- 未验证项：64s 级整片擦除端到端未跑；私有 QEMU 8.2.0 二进制带 `-icount` 选项，但 FR 机器/定时器未对 icount 做过验证。替代方案：icount 自由跑虚拟时钟，或在探针内单独缩减窗口验证到期路径；本轮未实施。

## 4. CF CIS tuple 0x22 夹具边界

### 4.1 固件解析路径（静态，`cis22_disasm.log`）

`0x1A1C16`（CIS tuple 遍历）→ `0x1A1D28`（取/复制一条 tuple 到紧凑暂存区）→ 类型分发：

- `0x21`（CISTPL_FUNCID）：`0x1A1CA8` 读 data0 存局部；
- `0x1A`（CISTPL_CONFIG）：`0x1A1CB0 → 0x1A1D78` 解析几何位；
- **`0x22`（CISTPL_FUNCE）：`0x1A1CC0 → 0x1A1DD4` 处理器**，结果经 `0x1A1CD8` 写 `u8[entry+0x3E]`（ch0 即 `0x843E`）。

`0x1A1DD4` 判定（反汇编见 `cis22_disasm.log` 0x1A1DD4..0x1A1DEA；极性以既有动态正负对照为准）：

- `scratch[2]==2 && (scratch[3]&4)!=0` → 返回 1；
- `scratch[2]==2 && (scratch[3]&4)==0` → 返回 0；
- `data0!=2`：跳 `ret`，返回调用者 `r5` 低字节（畸形 CIS 异常路径，见 `d442_event22_chain.md`）。

处理器未校验 tuple 长度，未对 data1 除 bit2（mask 0x04）以外的位做其它假设。

### 4.2 模型夹具边界（`d300_cf.c` `cf_build_cis`）

- `D300_CF_CIS22` **默认 OFF**（未设/`""`/`"0"`）；开启时在 CIS 尾部 `0x60001072` 起偶地址提供 tuple `22 02 02 04 FF 00`（`CISTPL_FUNCE 0x22`，len=2，data `{0x02,0x04}`，后补新 `CISTPL_END`），替换原 END 字节；
- 该夹具是“带 CISTPL_FUNCE(0x22) 的 CF 卡”的**模型可配置替身**，**不代表已验证真机 D300 所用 CF 卡含该 tuple**；真机侧未做硬件确认。

### 4.3 回归实测

`probe_d442_event22_chain.py` 复跑 **28/28 PASS**（`d442_event22.log`）：

- 正例 `D300_CF_CIS22=1`：tuple 0x22 → `0x843E=1` → 自然卡检 `0x15CD2C/0x15CD3A` 置 D442 bit5=1（0x42→0x62）；
- 负例默认关：CIS 尾部=0xFF（无 0x22）、D442=0xC0、`0x843E=0`、预检 `r4=0`。

## 5. 证据分级

| 分级 | 定义 | 本轮条目 |
| --- | --- | --- |
| SPEC | 器件手册/数据手册规格直接规定 | Spansion S29GL064A 典型扇区擦除 0.5s、字编程 60us、整片擦除典型值（profile 取值依据） |
| PARITY | 模型行为与固件/真机路径对齐的动态实测 | LB1/LB2 忙窗口虚拟到期落盘；R1/R2 失败注入后记录区全 FF、无回拷；d442 正/负对照 28/28；基线 full 12/12、full_spn 15/15、faults_sst 5/5、negative 80/80、flash_model 98/98 |
| BASELINE | 既有基线回归复现 | 第 1 节全部基线探针 |
| STUB | 模型替身/简化边界，未在真机确认 | `D300_CF_CIS22` 夹具；模型失败路径不写记录区/不回拷的模型侧断言；LB3 64s 边界；shadow 命令接收即清 0xFF 的简化 |
| INFO | 静态反汇编/参考信息 | 第 2.1、4.1 节地址与例程行为；`realos-systemcalls.properties` svc 映射 |

## 6. 未闭环边界（如实保留）

1. **真机 CF 卡 0x22 tuple 未硬件确认**：`D300_CF_CIS22=1` 仅模型替身；真机所用 CF 卡是否含 CISTPL_FUNCE(0x22) 未做硬件读取。
2. **真机失败后错误处理未建模**：真机失败后是否写错误记录区/坏块表、是否向上层上报错误码、是否回滚旧固件，模型未建模；当前“不写记录区、不回拷”仅模型侧断言。
3. **64s 级整片擦除未端到端验证**：现有 1.6s tick 预算内长窗口不可能到期；icount/虚拟时钟自由跑未在 FR 机器验证。
4. **Spansion 故障回归非确定性未根治**：TIMING=1 忙窗口全流程下 case1/3/4 在终态自旋与失败/重试循环间波动；同步模型与命令模型回归绿，但忙窗口节拍配合边界未打磨。
5. **失败错误码上层呈现未建模**：固件经 `r4` 返回中止，EXPEED-B peer 应答/UI 提示路径未在模型/探针中覆盖。

## 7. 复现命令汇总

```bash
# 编译
python3 "/mnt/d/Documents/Workbuddy/D300模拟器/wt-p5/qemu-fr/tools/install_into_qemu.py" /home/poohfch/qemu-w5 \
  && ninja -C /home/poohfch/qemu-w5/build-fr qemu-system-fr

# 基线（在 wt-p5/qemu-fr 下；QEMU 与 D300_QEMU 均指向同一二进制）
export QEMU=/home/poohfch/qemu-w5/build-fr/qemu-system-fr
export D300_QEMU=$QEMU
python3 -u tools/probe_fw_update_full.py
python3 -u tools/probe_fw_update_faults.py
python3 -u tools/probe_fw_update_negative.py
python3 -u tools/probe_flash_model.py

# 本轮新增
python3 -u tools/probe_fw_failure_rollback.py
python3 -u tools/probe_flash_longbusy.py
python3 -u tools/probe_d442_event22_chain.py

# 断言恒真审计
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

审计结果：**90 个探针 .py 文件未发现恒真断言**（`check(..., True)` / `or True` / `assert True`）。
