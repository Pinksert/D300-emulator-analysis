# SER50 位串行口波特率位时序模型（KNOWN_ISSUES §一.4，P2）

日期：2026-12-22。分支 `agent/p4`，基于 `main@89e59dc`。
本轮只改隔离工作树 `wt-p4` 内文件；`d300_ctr5c.c / d300_lcd.c / d300_key.c /
d300_flash.c / nikon_d300.c` 只读未动；`KNOWN_ISSUES.md / README.md /
qemu-fr/tools/gate_all.sh` 未改。

---

## 1. 背景与本轮目标

KNOWN_ISSUES §一.4 现状：串口（SER50/UART）已有 `d300_ser50.c` 寄存器/位边沿/事件
与应答桩，A-CPU UART0/1/3 有 7/7 回归（`probe_acpu_uarts.py`，UART3 4 字节逐字节
vec `0x24` IRQ）；但**没有按波特率自主推进的逐位波形模型**，实时波形保真仍是开放项。

本轮在可改范围内（`d300_ser50.c/.h`）补一层**模型级**位时序：虚拟时钟时间戳、
busy/empty 边沿、按位推进计数、RX 采样点记录、停滞/超时看门狗，并新增独立探针
`probe_ser50_baud_timing.py` 做可失败断言。

## 2. 现状核实（自己读仓库确认）

- `qemu-fr/hw/fr/d300_ser50.c/.h`：0x50000000 三通道位串行口（EXPEED 方向）。
  帧口径来自固件反汇编：CS 后第一个 CLK 上升沿是起始位，之后 16 个上升沿
  MSB-first 拼成 16 位字（17 拍，见 commit `499814e`）。设备→CPU 应答位搭同一根
  上升沿走；握手位 TXE/RXNE 默认恒 0（`handshake` 可选）。
- `qemu-fr/tools/probe_acpu_uarts.py`：A-CPU UART0/1/3 回归，7 条断言。
- `probe_ser50_hw2.sh / hw2b.sh / reply.sh`：应答位不被客户机写覆盖的 A/B 对照
  （0xFFFF vs 0x0000），依据是固件 `0x12545C / 0x1254C0 / 0x1254EE` 那段收发例程。
- `BUILD.md` mode 11 记录：mode 11 = IRQ1B **电平触发**（状态字节非零就一直挂着
  中断），实测会在 `0x12FA06` 自旋死循环（见 `docs/archive/known-issues-history.md`
  第 6 条）；与本轮位时序模型无直接代码耦合，仅作为历史边界记录保留。
- 既有基线复现（改动前私有树 `/home/poohfch/qemu-w4/build-fr`）：
  - `probe_acpu_uarts.py` **7/7 PASS**；
  - `d300_ab_bridge.py --smoke-secs 1.2` **rc=0**，`PASS [CODEC/SKELETON]`。

## 3. 本轮改动

### 3.1 新增环境开关（默认全关，基线逐位不变）

| 开关 | 默认 | 含义 |
| --- | --- | --- |
| `D300_SER50_BAUD=1` | 关 | 打开位时序层；关闭时下面字段不进读回/中断 |
| `D300_SER50_BAUD_HZ=<hz>` | 115200 | 模型 bit 周期 = 1e9 / hz（**模型旋钮，STUB/SPEC**） |
| `D300_SER50_STALL_BITS=<n>` | 20 | 多少个 bit 周期无沿即记停滞/超时看门狗事件 |

### 3.2 状态机与计数（每通道）

- `tx_busy / tx_empty`：设备→CPU 应答字移位进行中 / 已发完边沿；
  `tx_busy_edges / tx_empty_edges` 边沿计数。
- `tx_bits_sent`：当前帧已移出的应答位；`rx_samples`：上升沿上采样到的应答位次数。
- `frame_start_ns / frame_end_ns / frame_edges / last_edge_ns /
  last_edge_period_ns`：QEMU `QEMU_CLOCK_VIRTUAL` 时间戳与沿计数。
- `stall_errors / stall_latched`：停滞/超时看门狗计数与锁存位。
- 复位路径（`d300_ser50_reset`）清零全部新字段并撤看门狗定时器。

### 3.3 读回可见位（仅 `D300_SER50_BAUD=1` 时驱动）

`+05` 状态字节（`SER_STATUS=0xC0` 之外的空闲位）：
- bit2 = TX busy（移位进行中）；
- bit4 = 停滞/超时锁存。

### 3.4 日志行（探针解析对象）

- `FR-SER50-T chX BUSY start_ns=… bits=0`：帧武装、busy 置位；
- `FR-SER50-T chX EMPTY start_ns=… end_ns=… dur_ns=… bits=… edges=…`：
  应答字整字移完、busy→empty 边沿；
- `FR-SER50-T chX STALL errors=… bits=…`：看门狗在仍 busy 的通道上记一次停滞。

### 3.5 对外接口（`d300_ser50.h`）

新增只读 getter：`d300_ser50_timing_tx_busy /
d300_ser50_timing_tx_empty_edges / d300_ser50_timing_stall_errors /
d300_ser50_timing_rx_samples`，口径与既有 `d300_ser50_frames/replies` 一致。

## 4. 探针与实测结果

探针：`qemu-fr/tools/probe_ser50_baud_timing.py`（d300-b 自然启动轨迹，
`dump-at-step=1,000,000`，四档场景：115200/FFFF、115200/0000、9600/FFFF、
19200/FFFF）。

运行命令（私有树 QEMU）：

```bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/wt-p4/qemu-fr
QEMU=/home/poohfch/qemu-w4/build-fr/qemu-system-fr \
python3 -u tools/probe_ser50_baud_timing.py
```

实测输出（2026-12-22）：

```
[PASS] busy_ge_1: busy=3
[PASS] empty_bits_within_word: empties=2 bad_bits=[]
[PASS] empty_ordered_after_busy: empties=2
[PASS] frame_span_monotonic: bad_span=[]
[PASS] reply_ffff_reply1_gt0: reply1=492 reply0=1
[PASS] reply_zero_reply1_eq0: reply1=0 reply0=493
[PASS] model_bit_period_halves: tbit_low=104167ns tbit_high=52083ns ratio=2.000
[PASS] stall_edge_on_busy: stalls=12 busy=12
Summary: 8/8 PASS
```

断言口径：

- **A. 真实事务武装**：BUSY ≥ 1（依赖真实固件边沿，非恒真）。
- **B. EMPTY 计数不越界**：每帧移出应答位 ∈ [1,16]（整字宽），不超发。
- **C. 边沿顺序**：每帧 EMPTY 必有同通道先到的 BUSY。
- **D. 时间戳单调**：每帧 `end_ns ≥ start_ns`。
- **E. 应答位奇偶对照**：`REPLY=0xFFFF` 时 ser 字节 bit1=1 沿 > 0；
  `REPLY=0x0000` 时 bit1=1 沿 == 0。与 hw2/hw2b 同一口径，验证模型真的把
  应答位摆上输入线，不是日志自证。
- **F. 模型位周期与波特率成反比**：9600/19200 两档 `t_bit` 比值 = 2.000。
  这是 env → t_bit 解析路径的算术对照；**帧时长本身由客户机 CLK 节拍决定，
  不代表硅级位周期**。
- **G. 停滞边沿只落在 busy 通道**：`stalls ≤ busy`；停滞计数如实上报。

静态审计：`python3 tools/audit_assertions.py tools` → **PASS**，89 个探针文件
未发现恒真断言（`check(..., True)` / `or True` / `assert True`）。

## 5. 回归证据（改动后复跑，确认不回退）

| 回归 | 命令 | 结果 |
| --- | --- | --- |
| A-CPU UART0/1/3 | `QEMU=… python3 -u tools/probe_acpu_uarts.py` | **7/7 PASS**（UART3 4 字节 vec `0x24` 逐字节再入） |
| A/B 桥接 codec smoke | `python3 -u tools/d300_ab_bridge.py --smoke-secs 1.2` | **rc=0**，`PASS [CODEC/SKELETON]`，双 CPU alive、代理自检、0x0ACFA0 编解码/负对照通过 |

## 6. 分类标注（SPEC / STUB / PARITY / BASELINE / INFO）

- **SPEC（规格口径，来自固件反汇编）**：17 拍帧（1 起始 + 16 数据）、MSB-first、
  应答位在 CLK 上升沿摆到 `+05 bit1`、RX 采样同一根上升沿。
- **STUB（模型近似，不是真机事实）**：
  - `D300_SER50_BAUD_HZ` 推导的 bit 周期：固件镜像里没有可对照的波特率/分频
    寄存器，真机位周期由其内部时钟决定；
  - 停滞/超时看门狗：按模型 bit 周期判定，客户机 CLK 稀疏时会**误报**（本轮
    12 次 STALL 均对应仍 busy 的通道，未在 idle 通道误挂）；
  - TX/RX 移位仍沿客户机 CLK 上升沿走，**未做脱离客户机时钟的自主逐位波形**。
- **PARITY（与既有 oracle/基线对齐）**：默认关时读回/中断路径与改动前逐位一致；
  应答位奇偶对照与 hw2/hw2b 一致。
- **BASELINE**：位时序层默认关，不进读回/中断路径，既有基线探针按构造不受影响；
  本轮复跑的既有回归见 §5（`probe_acpu_uarts.py` 7/7、codec smoke rc=0），
  未在本工作树整跑 `gate_all.sh`（由 Organizer 统一整合）。
- **INFO（观测记录，不计 PASS）**：部分帧在 `dump-at-step` 前未收满 16 位，
  对应 EMPTY `bits=14` 这类部分帧计数；属边界截断，不是越界。

## 7. 未闭环边界（本轮未动，如实列出）

### 7.1 SER50 自身剩余边界

- **自主逐位波形未做**：设备→CPU / CPU→设备的位推进仍由客户机 CLK 节拍驱动，
  模型没有按自身位周期自主推进起始位/数据位/停止位的波形引擎；帧时长不随
  波特率成比例（实测两档波特率帧时长比 ≈ 1.0，不满足波形保真）。
- **停止位口径未建模**：现有 oracle/固件口径只有起始位 + 16 数据位，模型未额外
  加停止位；不要把本报告的帧口径当成真机帧格式。
- **看门狗误报**：稀疏客户机边沿下 STALL 会在未真正出错时记事件；当前只做
  计数/锁存，未实现错误状态寄存器级语义。
- **部分帧计数**：截断帧的 `bits_sent` 可能 < 16，跨帧状态沿用既有共享字段，
  未做帧间隔离。

### 7.2 其他外设时序项（本轮只读，未改代码）

- **显示/DMA 完成延迟**：`D300_DISP_DONE_DELAY_US / D300_DISP_DMA_DELAY_US`
  是虚拟时钟定时器近似；忙中重装、写 0 取消、reset 取消已验证，不等于真实总线时序。
- **CTR5C 节拍**：1ms 轮询 + 200us 字节间隔是模型节拍，不是波特率级时序。
- **EXPEED**：`0x70000000` 段与位串行/端口影子有模型和 `expeed_7000.md` 取证；
  真实 EXPEED 芯片内部状态机/像素管线未做硅级建模，B↔EXPEED 硬件对话仍是替身/近似。
- **Flash 型号**：固件只核对高 16 位厂商 ID `0x00BF`，真实硅型号未确认；
  Spansion profile 为可配置器件假设（默认关）。
- **A-CPU UART 位时序**：UART0/1/3 模型在 `nikon_d300.c`（本轮只读未动）；
  BGR 分频当前只记录日志、未参与移位/完成时序，TX 逐位波形与 RX 采样点对齐
  仍是开放项。

## 8. 证据诚实声明

- 本模型的 bit 周期、busy/empty 边沿、停滞事件均为**模型级近似**；报告与探针
  没有声称硅级波形、电气特性（电平/建立保持时间/上升下降沿）或真机波特率。
- 负结果已如实记录：自主逐位波形、帧时长波特率比例、停止位语义、A-CPU UART
  位时序均未闭环；未删除既有断言，未弱化既有闸门。
