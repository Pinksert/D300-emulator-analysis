# Round 32-A：Task8 第二帧未被消费的精确阻塞 —— 首遍/第二遍分岔点比对

- 日期：2026-12-25（CST）
- 固件：`data/A3000111.bin`（A 段基址 0x80000，TBR 0xFFC00，大端，只读）；夹具 `data/B3000112.bin`（B 段基址 0x40000，只读）
- 探针：`qemu-fr/tools/probe_r32_task8_frame2.py`（只读取证；未改既有 C/H、未重建 QEMU、未做 git 写操作）
- 工件：`results/analysis/artifacts/r32_task8_frame2/r32_task8_frame2.json`
- 计数：**PASS=21，FAIL=0，INFO=11，STATIC=1**
- 审计：`py_compile` 通过；`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 181 个探针文件 **0 FAIL**，WARN 75 条与 R31 基线一致，R32 新增 **0 WARN**；探针退出码 0。

## 0. 边界声明

本轮 **0 例 QEMU 动态运行**：R31 repro_base 第二遍 gate2 现场在 step 27.34M，超出本轮 15M 步/例上限，重跑只会截断；动态序列全部来自 R31 保留工件 `r31_task8_tail.json` 的 repro_base 单跑回放（三帧配方：UART3 `01 00 FE / 02 00 00 / 03 00 00`，帧间隔 1.4s，poke `0x41A56:!800` 钩 0x0ACC84，D300_WATCH 影子区）。R31 动态结论本身来自 QEMU 仿真诊断激励（RLT50 替身、TICK2 vec 0x13、手工帧、poke 直改 RAM），不等同自然启动、真机时序或真机行为；探针未刷写任何机身固件。

## 1. 结论速览

**首帧成功消费 vs 第二帧不消费的第一个分岔判定：gate2 `0x0ACC8C`（`btstl #8 R8`，R8=0x41A56，测 bit3）。**

| 遍次 | gate2 step | 0x41A56 现场值 | bit3 | bne 结果 | 分支去向 |
|---|---|---|---|---|---|
| 第一遍（帧 01 00 FE） | 15,240,695 | **0x24** | 0 | 不命中 | `0x0ACC90 call 0x0AD030` 校验段（成功消费） |
| 第二遍（帧 02 00 00） | 27,341,271 | **0x2C** | 1 | 命中 | `0x0ACD58` path_b（不消费） |
| 第三遍（帧 03 00 00） | 39,614,614 | 0x2C | 1 | 命中 | 0x0ACD58 path_b（不消费） |

- gate1 `0x0ACC72`（同测 0x41A56 bit3）两遍现场同为 **0x20**、bit3=0，bne 都不命中，先跑失败块清理再到 0x0ACC84；**gate1 不是分岔点**。
- 直接来源站点：
  - **置位者**：`0x0AD442`（Task8 RX 处理函数 0x0AD430，`borl #0xC`），20→2C，置 bit2/bit3。
  - **常规清低 nibble 站点**：`0x0ACC50`（`bandl #0xF0`），只在 Task8 入口、gate1 之前跑一遍；gate1→gate2 区间不再运行。
  - **首遍 bit3 被清**：诊断 poke `0x0ACC84`（2C→24，poke_max=1，非固件写）；第二/三遍该 poke 已消耗，gate1→gate2 区间**无固件清 bit3 站点、bit3 未再被清**。
- proto 计数 `0x4184A/0x4184B`：高字节 `0x4184A` 全程 00、无任何非零重装；低字节 `0x4184B` 由 `0x0ACE5E`（helper 0x0ACE4A）清零、`0x0AD360` 逐 RX 字节 +1。校验段 proto 早退判定 `0x0AD040 lduh [0x4184A]` / `0x0AD048 ble` 在 gate2 成功分支之后，proto 计数不是 gate2 分岔原因。

## 2. 0x41A56 写事件序列（三遍并列）

站点 PC 取自 watch 记录的指令 PC；`same=True` 为同值写（bandl/bandh 掩码读改写）。

| # | 第一遍 step | PC / 旧→新 | 第二遍 step | PC / 旧→新 | 第三遍 step | PC / 旧→新 | 站点说明 |
|---|---|---|---|---|---|---|---|
| 1 | 14,893,025 | 0x0ACC22：00→80 | 27,207,091 | 0x0ACC22：04→84 | 39,475,529 | 0x0ACC22：0C→8C | 状态重写链起点 |
| 2 | 14,906,602 | 0x0ACB20：80→A0 | 27,207,284 | 0x0ACB20：84→A4 | 39,483,599 | 0x0ACB20：8C→AC | 状态重写 |
| 3 | 14,906,603 | 0x0ACB22：A0→20 | 27,207,285 | 0x0ACB22：A4→24 | 39,483,600 | 0x0ACB22：AC→2C | 状态重写 |
| 4 | 14,906,820 | 0x0ACC50：20→20（同值） | 27,207,502 | 0x0ACC50：24→20 | 39,483,817 | 0x0ACC50：2C→20 | **bandl #0xF0 清低 nibble（入口 gate1 前一次）** |
| 5 | gate1 15,107,153 | 现场 **0x20** bit3=0 | gate1 27,208,398 | 现场 **0x20** bit3=0 | gate1 39,484,451 | 现场 **0x20** bit3=0 | gate1 `0x0ACC72` bne 均不命中 |
| 6 | 15,240,339 | 0x0AD442：20→2C | 27,340,602 | 0x0AD442：20→2C | 39,614,258 | 0x0AD442：20→2C | **borl #0xC 置 bit2/3（置位者）** |
| 7 | 15,240,681 | 0x0ACC84：2C→24 | —（无写） | — | —（无写） | — | **诊断 poke 清 bit3；poke_max=1 已在首遍消耗** |
| 8 | gate2 15,240,695 | 现场 **0x24** bit3=0 | gate2 27,341,271 | 现场 **0x2C** bit3=1 | gate2 39,614,614 | 现场 **0x2C** bit3=1 | **gate2 `0x0ACC8C`：首遍落校验段，二/三遍走 path_b** |
| 9 | 15,241,796 | 0x0ACDB2：24→04 | 27,341,401 | 0x0ACDB2：2C→0C | 39,614,744 | 0x0ACDB2：2C→0C | 失败块/path_b 收尾重写（gate2 之后） |

## 3. proto 计数 0x4184A/0x4184B 序列（三遍并列）

| 事件 | 第一遍 step / 旧→新 | 第二遍 step / 旧→新 | 第三遍 step / 旧→新 | 站点说明 |
|---|---|---|---|---|
| 清零 helper | 14,907,113：0x4184B 00→00（同值） | 27,207,839：0x4184B **03→00** | 39,483,892：0x4184B **03→00** | `0x0ACE5E`（helper 0x0ACE4A）；首遍启动前本就为 0，二/三遍清上一遍残差 |
| RX 增量 1 | 15,106,507：00→01 | 27,207,933：00→01 | 39,484,018：00→01 | `0x0AD360` 逐 RX 字节 +1 |
| RX 增量 2 | 15,106,726：01→02 | 27,208,155：01→02 | 39,484,211：01→02 | `0x0AD360` |
| RX 增量 3 | 15,106,913：02→03 | 27,208,451：02→03 | 39,484,519：02→03 | `0x0AD360` |
| 高字节 0x4184A | 全部写 old/new=00（14 笔，无非零） | 同左 | 同左 | **无高字节重装源** |

锚点命中计数（R31 repro_base 回放）：entry8=3、gate1=3、gate2=3、slp2=3、path_b=2、v_ad030=1、disp=1、cmd1=1；校验段/派发器/cmd1 仅第一遍命中，与第二、三遍不消费一致。

## 4. 静态解码（STATIC，A 段）

| PC | 指令 | 说明 |
|---|---|---|
| 0x0ACC36 | `ldi:20 R8=0x41A56` | gate1/gate2 位测试对象 |
| 0x0ACC50 | `bandl #0 R8` | bandl 掩码 = 0xF0，清 0x41A56 低 nibble |
| 0x0ACC72 | `btstl #8 R8` | gate1，测 0x41A56 bit3；0x0ACC74 bne→0x0ACC84 |
| 0x0ACC8C | `btstl #8 R8` | gate2，测 0x41A56 bit3；0x0ACC8E bne→0x0ACD58（path_b） |
| 0x0ACC90 | `call 0x0AD030` | 校验段（成功消费入口） |
| 0x0AD040 | `lduh R0,[R6=0x4184A]` | proto u16 计数；0x0AD048 ble→0x0AD0A6（proto 为 0 早退） |

## 5. 遗留与还差哪条观测

1. **固件侧 gate1→gate2 区间是否本应清 bit3**：poke 钩在 0x0ACC84（`ldi:20 R12=0xAD5EA`；紧随 0x0ACC88 `call:d R12`）。helper 0xAD5EA 在固件条件下是否负责清 bit3、第二遍为何没走到该清位条件，本轮无观测；**还差**：断点挂 0x0ACC88 / 0x0AD5EA 入口与返回点，抓 R4/R8 实参和 0x41A56 返回值。
2. **0x0AD442 置位条件**：三遍都在 20→2C 置 bit2/3，置位时序与 RX 帧内容（`01 00 FE` / `02 00 00` / `03 00 00`）的逐字节对应关系尚未对照；需在 t8_rx 0x0AD408 逐字节窗口抓帧缓冲与置位先后。
3. **proto 高字节重装源**：当前样本全程 00；更长自然窗或其它诊断激励下是否出现非零重装，需复核。
4. 本轮 0 例动态运行：以上 step/old→new 均来自 R31 工件回放，未在本轮独立复跑；如需固件侧清位链路，需放开步数窗口再取证。

## 6. 复现与清理

- 复现：`cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r32_task8_frame2.py`；末行输出 PASS/FAIL/INFO/STATIC 计数与 JSON 路径，退出码 0。
- 临时目录 `/home/poohfch/d300work/r32_task8_frame2` 已由探针收尾 `shutil.rmtree` 删除；本轮 `/tmp` 审计日志已清。
- 保留：夹具 `data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件；未触碰上述文件；无残留 `qemu-system-fr` 进程；未做 git add/commit/push；未改 KNOWN_ISSUES.md / README / 既有报告。
