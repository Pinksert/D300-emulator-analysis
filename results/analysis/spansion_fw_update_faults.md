# Spansion S29GL064A 固件升级探针：时序 / 故障注入 / 负路径补全报告

- 分支：`agent-r2-3`（基于 main@26c0662）
- 工作树：`D:\Documents\Workbuddy\D300模拟器\wt-r2-3`
- WSL 构建树：`/home/poohfch/qemu-w3`（`build-fr/qemu-system-fr`，未重命名/未删除）
- 运行时间：2026-12-22
- 探针：`qemu-fr/tools/probe_fw_update{,_full,_ac50,_faults,_negative}.py`

## 1. 本轮改动

只改探针侧参数化，未改 flash 模型默认行为（d300_flash.c 零改动）。

| 文件 | 改动 |
| --- | --- |
| `qemu-fr/tools/probe_fw_update_faults.py` | 新增 `--flash-profile`（解析走 `probe_fw_update.parse_flash_profile`，兼容 `D300_FLASH_PROFILE` 环境变量）；env 注入 `D300_FLASH_PROFILE=flash_profile_env(profile)`；Spansion 分支按 64KB 扇区与升级库 PC 区间核对期望；结果记录 `pc_hist` 供稳定性分析。 |
| `qemu-fr/tools/probe_fw_update_negative.py` | 新增 `--flash-profile` argparse 项；`run_injected` env 注入 `D300_FLASH_PROFILE`；`ACTIVE_PROFILE` 全局在 main 覆盖；80 项负路径断言本身与 profile 无关。 |
| `qemu-fr/tools/probe_fw_update.py` | 无改动（`parse_flash_profile` / `flash_profile_env` 上一轮已就绪，本轮直接复用）。 |

默认行为（`sst`）：`flash_profile_env("sst")` 返回 `None`，`base_env` 丢弃 `None` 键，即完全不传 `D300_FLASH_PROFILE`；命令行输出、断言项数、字节级期望与改动前逐字一致（回归见第 2 节）。

## 2. SST 默认回归（基线，未改模型）

| 探针 | 结果 | 备注 |
| --- | --- | --- |
| `probe_fw_update_full.py` | **12 项 PASS** | 自然挂载 / 升级例程 / 镜像逐字节 / 重启 / 无-bios 冷启动 |
| `probe_fw_update_ac50.py` | **27/27 PASS** | phase2 实测 3.00s，终态自旋 0x9F58BF88 |
| `probe_fw_update_faults.py` | **5/5 PASS** | busy 轮询 polls=17；掉电 exit42；写失败 diff=2；擦失败；CF 读错误注入不崩溃 |
| `probe_fw_update_negative.py` | **80/80 PASS** | 用时 61.1s |
| `probe_flash_model.py` | **98/98 PASS** | 命令模型全量回归 |

## 3. Spansion profile 实跑结果

命令前缀：`QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr python3 -u qemu-fr/tools/<probe>.py --flash-profile spansion_gl064a`

| 探针 | 结果 | 关键观测 |
| --- | --- | --- |
| `probe_fw_update_full.py` | **15/15 PASS** | 含 6s1–6s3：ID 检查读回 0001/227E/2210/2201 走通用分支；0x4AAAA/0x45554→0x40AAA/0x40554 序列；64KB 扇区 16 条擦除日志，无忽略/忙时写；冷复位后离开自旋 0x407dc；无-bios 冷启动从持久化镜像装载 Ver.1.13。 |
| `probe_fw_update_ac50.py` | **28/28 PASS** | phase2 实测 25.53s（同步模型；64KB 擦除布局下耗时高于 SST 3.00s，但在探针等待预算内）；终态 0x9F58BF88。 |
| `probe_fw_update_faults.py` | **5/5 PASS** | 逐项见 3.1。 |
| `probe_fw_update_negative.py` | **80/80 PASS** | 用时 61.0s（另一次运行 61.8s）；失败命令/坏 CRC/坏长度/坏签名/坏版本/前置校验失败等 80 项在 Spansion 下均未触发擦写、镜像零改动、停在升级库/跳板区间。 |

### 3.1 faults 五项（Spansion 语义核对）

1. **忙时序轮询（TIMING=1 + DQ6）** — PASS。
   - 环境：`D300_FLASH_TIMING=1 D300_FLASH_DQ6=1 D300_FLASH_ERASE_US=1 D300_FLASH_PROG_US=0`。
   - 全流程升级完成，新镜像低 7MB 逐字节等于修改版源、上 1MB 全 0xFF；`busy done` 轮询计数 max_polls=406（另两次独立运行 363 / 359，随调度抖动），忙时写冲突告警 0。
   - 实测墙钟约 27.8s（含自然启动 800 tick、擦写、收尾；探针 `timeout_s=90`）。

2. **擦除中途掉电（POWEROFF_AT_ERASE=5）** — PASS。
   - 进程 `exit(42)`，日志含“模拟掉电”。
   - 已落盘的 4 个 64KB 扇区（绝对地址 0xE0000 / 0x40000 / 0x50000 / 0x60000）在持久化镜像中全部 0xFF，nonff 计数均为 0；掉电当次扇区在模型 `memset` 之前退出、保留原内容。
   - **探针侧修正**：持久化镜像按相对基址 `0x40000` 的偏移存储（模型 `off = addr - base`）。核对时必须把日志里的绝对地址减去 `0x40000` 再索引镜像；直接按绝对地址取会误判首扇区未擦除（SST 旧探针的 `0xA0000:0xA1000` 切片正是该偏移下的 4KB 扇区，注释里的 0xE0000 是绝对地址）。

3. **单字写失败（PROG_FAIL_AT=100）** — PASS（断言按 Spansion 语义放宽，依据见第 4 节）。
   - 日志含“注入编程失败”；镜像相对修改版源 diff=2B（失败半字及其关联字节保留旧值）。
   - 终态 PC 不强制等于 SST 自旋 0x9F58BF88：本两次 Spansion 运行到达 0x9F58BF88；独立诊断采样曾观测到停在升级库失败/重试轮询区间 `0x9F58C0B4 / 0x9F58C27C / 0x9F58C462`（映射 ROM 0x281610 / 0x2817D8 / 0x2819BE：擦除范围比较循环、编程解锁序列、失败分支循环）。断言只要求 PC 落在升级库区间 `[0x9F58BC20, 0x9F58C500]` 内。

4. **首扇区擦除失败（ERASE_FAIL_AT=1）** — PASS。
   - 日志含“注入擦除失败”；PC 在升级库区间内；镜像 diff=0（未产生落盘改动）。终态 PC 与 SST 不同（SST 到 0x9F58BF88；Spansion 可能停在失败/重试轮询），同 3.3 的放宽口径。

5. **CF 读错误注入（CF_ERR_ON_READ=3）** — PASS。
   - 进程未崩溃（`rc=None`），日志含 `INJECT ERR on read #3`，挂载结果 fs=3。该项与 flash profile 无关，Spansion 下行为与 SST 一致。

## 4. Spansion 语义差异与断言调整依据

| 维度 | SST39VF | Spansion S29GL064A | 探针处理 |
| --- | --- | --- | --- |
| 擦除粒度 | 4KB 扇区 | 64KB 扇区（0x10000；底部引导扇区另计） | 掉电/失败注入按 64KB 扇区核对 FF；日志正则取 Spansion 分支的 `len=0x10000`。 |
| 镜像地址映射 | 相对基址 0x40000 偏移 | 同左 | Spansion 分支显式 `img_off = abs_addr - 0x40000`；SST 分支保留原切片不改。 |
| 忙/状态轮询 | 仅查 DQ7（0x9F58F344=1） | 通用分支：DQ7 不匹配时再查 DQ5（0x9F58F344=0） | 失败注入后终态路径不同；不硬套 SST 自旋地址，改按升级库区间校验 PC 合理性。 |
| 失败终态确定性 | 例程走到终端自旋 0x9F58BF88 | 可能到达自旋，也可能停在失败/重试轮询循环（采样非确定） | 区间断言兼容两种终态；非确定性在第 6 节列为未解决边界。 |
| CF 读错误注入 | 不崩溃 | 同左 | 中性用例，不改断言。 |

## 5. 时序覆盖范围与边界（未假装跑过全流程的部分）

### 5.1 已在全流程跑过的时序

- **同步模型（默认，无 TIMING）**：Spansion full 15/15、ac50 28/28 跑通；擦/写立即完成，固件 DQ7/DQ6 轮询在模型忙窗口内推进。
- **TIMING=1 忙窗口全流程（分项覆盖口径）**：3.1 第 1 项以 `ERASE_US=1 / PROG_US=0` 跑完整升级链路（擦除忙窗口 1µs、编程无忙窗口），镜像逐字节一致、轮询计数 >0。这是本轮唯一在全流程上开启忙时序的用例。

### 5.2 未在全流程跑的 datasheet 规模时序

Spansion 数据手册量级（模型 `spansion` timing profile 默认值）：扇区擦除约 0.5s、字编程约 60µs、整片擦除约 64s。本次成功全流程实测规模：**16 个 64KB 扇区擦除、约 49 个半字编程**（Spansion full 日志计数）。按 datasheet 量级粗估：

- 擦除：16 × 0.5s ≈ **8s** 虚拟时间；
- 编程：49 × 60µs ≈ **0.003s** 虚拟时间；
- 本次探针在同步模型下跑通；开启长忙窗口后，2ms tick 粒度下 busy 推进与固件轮询节拍的配合未在端到端验证，未把 datasheet 规模全流程纳入断言。

单条擦/写指令的时序语义由 `probe_flash_model.py` O17（扇区/整片擦除 busy 与状态位）、O20（字编程 busy 与状态位）覆盖。

### 5.3 探索性非零忙窗口（未纳入断言）

独立诊断曾以 `ERASE_US=200 / PROG_US=10` 跑全流程：4.8s 内退出，镜像仅 2 个非 FF 字节、仅 11 次编程、4 次 `store while busy` 告警，升级未完成。说明在 2ms tick 粒度下，非零忙窗口与固件轮询节拍的配合存在边界；该现象未固化为断言，留待后续模型时序打磨。

## 6. 未解决边界

1. **失败注入后终态 PC 非确定**：Spansion 通用 DQ5 分支下，固件可能到达终端自旋，也可能停在失败/重试轮询循环；模型 `err_latched` 在新命令开始前保持。真实固件的失败上报/回滚路径未建模，本轮只观测模型侧行为。
2. **datasheet 规模全流程时序未跑**：0.5s/60µs/64s 量级的全流程擦写耗时与轮询节拍配合未在端到端验证（见 5.2）。
3. **引导扇区（底部 8KB）故障注入未单独覆盖**：掉电/失败注入落点落在常规 64KB 扇区；引导扇区粒度的擦除/失败路径未在本轮用例中命中。
4. 本轮未重跑 Spansion 下的 `probe_flash_model.py`（98 项为 SST 回归结果）；其 O17/O20 的 Spansion 时序断言沿用既有实现。

## 7. 复现命令

```bash
cd '/mnt/d/Documents/Workbuddy/D300模拟器/wt-r2-3'
export QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr

# SST 默认（不传 profile，行为基线）
python3 -u qemu-fr/tools/probe_fw_update_full.py
python3 -u qemu-fr/tools/probe_fw_update_ac50.py
python3 -u qemu-fr/tools/probe_fw_update_faults.py
python3 -u qemu-fr/tools/probe_fw_update_negative.py
python3 -u qemu-fr/tools/probe_flash_model.py

# Spansion
python3 -u qemu-fr/tools/probe_fw_update_full.py      --flash-profile spansion_gl064a
python3 -u qemu-fr/tools/probe_fw_update_ac50.py      --flash-profile spansion_gl064a
python3 -u qemu-fr/tools/probe_fw_update_faults.py  --flash-profile spansion_gl064a
python3 -u qemu-fr/tools/probe_fw_update_negative.py  --flash-profile spansion_gl064a
```

探针工作目录镜像/日志在 `~/d300work/natfat32`；本轮回归日志在 `~/d300work/regression/`（`sst_*` / `spn_*`）。
