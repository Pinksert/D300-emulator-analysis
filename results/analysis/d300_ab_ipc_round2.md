# D300 A↔B IPC 第二轮溯源（KNOWN_ISSUES §一.1，P1）

- 工作树：`wt-p1`（分支 `agent/p1`，基于 main `89e59dc`）
- 私有 QEMU：`/home/poohfch/qemu-w1/build-fr/qemu-system-fr`
- 轮次目标：复现 `--byte-mode` rc=2 现状；补 B 侧逐字节 TX 端到端断言；追 A 侧协议任务 `0x0ACC32` 的唤醒条件；能通则走真实固件路径打通至少一帧，不能通则如实标注边界。
- 证据分级：`SPEC`（寄存器/外设规格事实）、`PARITY`（与真机固件行为对照结论）、`BASELINE`（既有基线复现）、`STUB`（桩/模型自检路径）、`INFO`（静态推断，未动态闭环）。

## 1. 复现命令与基线结果

### 1.1 源码同步与构建（私有树）

```bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/wt-p1/qemu-fr
python3 tools/install_into_qemu.py /home/poohfch/qemu-w1
ninja -C /home/poohfch/qemu-w1/build-fr qemu-system-fr
```

### 1.2 bridge `--byte-mode` 现状复现（BASELINE）

```bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/wt-p1/qemu-fr
QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \
D300_QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \
python3 -u tools/d300_ab_bridge.py --byte-mode --smoke-secs 1.2
```

实测摘要（本轮重跑）：

- A-CPU 空闲循环 `PC=0xfe510`（RealOS idle `bra *-2`，见 §3.2）；A 侧周期中断（vec `0x3f`）正常返回。
- B-CPU 入口 `PC=0x407dc`；B 侧 vec `0x1B` 未命中。
- 1.2s 窗口内无真实 A→B 固件转发字节；bridge 诚实返回 `rc=2 INCOMPLETE [NO_REAL_AB_TRAFFIC]`。
- 结论：**现状与上轮审计 §7 一致，rc=2 口径保持不变。**

### 1.3 既有 CTR5C 探针回归（BASELINE）

```bash
QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \
python3 -u tools/probe_ctr5c_ipc.py
```

结果：`PASS=17 FAIL=0`（含本轮新增用例 16、17，见 §2）。断言审计：`python3 tools/audit_assertions.py` → `PASS：88 个探针文件未发现恒真断言`。

## 2. B 侧逐字节 TX 端到端断言（本轮新增）

### 2.1 缺口

上轮 `probe_ctr5c_ipc.py` 已覆盖 CTR5C 帧口/逐字节 RX（用例 1–15），逐字节 TX 只在原生 ISR 路径上看到校验和 `0xFF` 回写，**缺少一条"guest 写 EVT `0x61` → kick `+0x00=0x000B` → CTR5C socket 实际发出该字节"的完整链路断言**；不能只测 RX/读回，也不能把模型自检当自然流量。

### 2.2 新增夹具与链路

文件：`qemu-fr/tools/probe_ctr5c_ipc.py`

- `build_tx_byte_stub(tx_byte)`：复位入口 `0x40000` 的最小 FR80 桩，顺序执行：
  1. `ldi:32 #0x61, r12`；`ldi:8 #tx_byte, r0`；`stb r12, r0`（写 EVT `0x61`，锁存 `tx_byte`）；
  2. `ldi:32 #0x5C003000, r12`；`ldi:8 #0x0B, r0`；`sth r12, r0`（kick `0x000B`，CTR5C 发送 1 字节）；
  3. `bra *-2` 自旋。
- `run_tx_byte_case(qemu, fwb, tx_byte)`：起 d300-b（`D300_EVT=1`、`D300_CTR5C_SOCK`、`D300_CTR5C_BYTE_MODE=1`、IRQ vec 0），RSP 写桩后跑 0.35s；**断言对象是 socket 对端收到的原始字节**，不读回 `evt/tx_byte` 内部锁存。

新增断言：

| # | 断言 | 分级 | 结果 |
|---|------|------|------|
| 16 | guest 写 EVT `0x61=0x5A` + kick `0x000B` → socket 收到 `0x5A`，日志 `IPC TX byte #1 val=0x5a sent=1` | STUB（桩驱动，链路为真实设备模型路径） | PASS |
| 17 | 负对照：换 guest 写值 `0xA5`，socket 收到 `0xA5`（排除模型固定值），日志 `val=0xa5 sent=1` | STUB | PASS |

### 2.3 实现要点（SPEC/PARITY）

- EVT 写路径：`d300_evt.c` `d300_evt_write()`，offset 1、size 1 时把 `reg[1]` 锁存进 `tx_byte`。
- CTR5C TX 路径：`d300_ctr5c.c` `d300_ctr5c_write()`，向 `0x5C003000+0x00` 写 `0x000B` 时取 `tx_byte` 经 `ctr5c_send()` 发出 1 字节；`byte_mode` 下走裸字节流。
- 编码修正：`ldi:8` 字段为 `i8:8 ri:4`（`w16=0xC000|(i8<<4)|ri`），桩内立即数高低半字节按此拼回；反汇编复核为 `ldi:8 #0x5A, r0` / `ldi:8 #0xA5, r0`。

### 2.4 边界

- 用例 16/17 由桩驱动，属于 STUB 路径；**B 侧固件主动 TX 的自然流量本轮仍未观察到**（与上轮一致：B vec `0x1B` 在 bridge 自然启动下未命中）。
- 该链路证明的是"设备模型 TX 通路可用"，不构成 A↔B 固件会话打通。

## 3. A 侧协议任务 `0x0ACC32` 溯源

方法：QMP 通道导出运行时 RAM `0x1000..0x7FFFF` 与 ROM `0x80000..0xFFFFF` 镜像（`tmp_round2/a_dump/`，临时目录，不入库）；用 `emu/fr_dis.py` / `fr_emu.py` 译码器离线反汇编与反查。

### 3.1 入口与任务描述符（INFO/PARITY）

- `0x0ACC32` 序言为 `stm1 {r12,r13,r14,r15}`，是函数入口（不是中间指令）。
- 全 ROM 反查 `0x0ACC32`：**唯一引用**是 ROM `0xFE0E4` 处的指针字 `0x0ACC32`；同表项 `0xFE0E8=0x4699C`（任务数据/TCB 块）。
- 任务表布局（`0xFE000` 起，每项 16B，静态推断）：入口 PC + 数据块指针 + 0 + 0；邻近表项入口如 `0xA62FE`、`0xA6A30`、`0xA9A4E`、`0xAD74E`、`0xBFAE6`、`0xDB386`。
- 运行时快照（本轮导出）：TCB `0x4699C` 16B **全零**；对照已初始化的 TCB（`0x45AD8/0xB04/0xB30/0xB5C/0xB88/0xBB4`，字2=`0x10`，字3=`0x40000/30000/60000/10000`），`0x4699C` 对应的任务**尚未被 RealOS 创建/启动**。

### 3.2 任务体与等待/唤醒对象（INFO）

`0x0ACC32` 任务体反汇编要点：

- 序言清零：`0x41A5B`（RX 状态）、`0x41A5E`、`0x41A60`、`0x41A63`（校验和）、`0x41A56`（错误标志）。
- 调初始化辅助：`0xAD5EA`、`0xAD58E`、`0xAD726`、`0xAD5EA`。
- `0xACC96`：`ldi:8 #0xE5 r12; extsb; int #0x40` → `sys_chg_pri(tsk=8, prio=1)`（`r4=8, r5=1`）。
- 轮询 `r9` 的 bit4/bit8，处理 TX 位图 `0x3F8C6`；后续分支按命令表 `0xE6908` 匹配。

唤醒对象：**RealOS 任务号 8**。

- RX ISR `0x0AD28E`（vec `0x3F078` 运行时 = `0x000AD28E`）在帧完成/异常路径：
  - `0xAD394..0xAD39A`：`r4=8; r12=0xD9; int #0x40` → `sys_wup_tsk(8)`；
  - `0xAD3FC..0xAD402`：另一异常路径同样 `sys_wup_tsk(8)`。
- 即固件设计的唤醒链：UART3 RX 字节 → ISR 状态机收满一帧 → `wup_tsk(8)` → 调度器跑协议任务 `0x0ACC32` 解析。

### 3.3 RX 上下文槽位写入点反查（INFO）

用 `fr_emu.py` 译码器全 ROM 扫描 `ldi:20`/`ldi:32` 引用，候选写入/读取点：

| 槽位 | 含义 | ROM 引用点（hex） |
|------|------|--------------------|
| `0x41A5B` | RX 状态 0/1/2 | `0xACC48`（任务序言清 0）、`0xACEAC`、`0xAD068`、ISR `0xAD236/2AC/2BC/2C6` |
| `0x41844` | 期望长度 A | `0xACF88`、`0xACFF6`、ISR `0xAD240/2DC/2F8/304` |
| `0x41848` | 期望长度 B | `0xACFEE`、ISR `0xAD26A/2B4` |
| `0x4184C` | 期望长度 C | `0xACE50`、`0xACFFC`、ISR `0xAD294` |
| `0x4184A` | RX 索引 | `0xACE58`、`0xAD03A`、ISR `0xAD264/29C` |
| `0x41952` | RX 缓冲 | `0x88712`、`0x89A28`、`0xACE86`、ISR `0xAD2A8` |
| `0x41A63` | 校验和 | `0xACC60`（任务序言清 0）、ISR `0xAD298` |
| `0x41A56` | 错误标志 | `0xACB04/ACBDE/ACC36/ACE94/ACEBE/AD31E/AD356/AD374/AD3F6/AD40C/AD43A/AD4D0/AD662` 等 |

要点：**期望长度 `0x41844/48/4C` 与 RX 状态 `0x41A5B` 的非零初值由协议任务/其组帧函数设置**（`0xACE50/ACF88/ACFEE/ACFF6/ACFFC`），ISR 只在既有上下文上推进状态机。

### 3.4 运行时观测与阻塞推断（BASELINE/INFO）

本轮自然启动快照（1.5s 后 QMP 读出）：

- vec `0x3F078 = 0x000AD28E`；`0x41A5B=0x00`；`0x41844/48/4C=0x0000`；`0x4184A=0x0000`；`0x41A63=0x00`；TCB `0x4699C` 全零；CPU `PC=0xfe510` idle。

结合 §3.1–3.3，阻塞链推断：

1. 协议任务 8 的 TCB 未初始化 → 任务 `0x0ACC32` 从未被调度。
2. 因此 RX 上下文（长度/状态）保持固件上电初值 0；上轮注入的 16 组候选帧只能走退化的 state-0 校验和累加路径（缓冲 `0x41952` 存字节、索引 `0x4184A`、校验和 `0x41A63=0xFF` 正确），但帧完成条件（长度匹配）不满足，ISR 不触发 `sys_wup_tsk(8)`。
3. 任务体内部的解析/TX 分支（`0xACE00..0xAD030` 组帧、命令表 `0xE6908` 匹配）本轮均未进入。

### 3.5 上游启动链（未闭环）

- 前置函数 `0xACC00`：`r4=8, r5=0; r12=0xE9; int #0x40` → `sys_sta_tsk(8, 0)`，即负责把任务 8 启动起来的调用点。
- 全 ROM 反查 `0xACC00`：**无直接 `ldi:20`/指针字引用**，推断它经任务表/中断表间接注册（与 `0xACC32` 同一张 `0xFE000` 表体系）。
- **未闭环**：尚未定位 `0xACC00` 的上游调度者，也未判定它在本仿真中被什么条件阻塞（依赖哪个外设就绪/哪个先行任务完成）。这是下一轮要先补的点。

## 4. 本轮改动与实测清单

### 4.1 改动文件

- `qemu-fr/tools/probe_ctr5c_ipc.py`：新增 `build_tx_byte_stub()`、`run_tx_byte_case()` 与断言 16、17（B 侧逐字节 TX 端到端）。
- `results/analysis/d300_ab_ipc_round2.md`：本报告。

未改动：`KNOWN_ISSUES.md`、`README.md`、`qemu-fr/tools/gate_all.sh`；未 `git push`。

### 4.2 断言/结果汇总

| 维度 | 命令 | 结果 | 分级 |
|------|------|------|------|
| bridge byte-mode 基线 | `d300_ab_bridge.py --byte-mode` | `rc=2 INCOMPLETE [NO_REAL_AB_TRAFFIC]` | BASELINE |
| CTR5C 探针回归 | `probe_ctr5c_ipc.py` | `PASS=17 FAIL=0` | BASELINE + STUB |
| B TX 字节端到端（新） | 用例 16 | socket 收到 `0x5A`，`sent=1` | STUB |
| B TX 负对照（新） | 用例 17 | socket 收到 `0xA5`，`sent=1` | STUB |
| 恒真断言审计 | `audit_assertions.py` | `PASS：88 个探针文件` | SPEC |

### 4.3 证据缺口（未闭环边界）

1. **A→B 真实固件帧未打通**：bridge 仍 rc=2；B 侧固件主动 TX、A 侧协议任务解析均未在自然启动下观察到。
2. **任务 8 上游阻塞点未定位**：`0xACC00` 的调度者与其等待条件未查清；本轮仅静态定位到 `sys_sta_tsk(8,0)` 调用点。
3. **未重跑上轮 §7 的 16 组候选帧注入**：该部分观测（缓冲/索引/校验和正确、状态机不推进）继承自 `d300_ab_ipc_static_audit.md` §7，本轮只复现了 bridge rc=2 基线与 B TX 链路。
4. RealOS 任务表/TCB 布局为静态推断（INFO），尚缺真机或运行时结构对照。

## 5. 下一轮建议

1. 先补 RealOS 调度跟踪：在 `sys_sta_tsk`/任务就绪队列处加 reglog/断点，导出运行时任务表 `0xFE000` 对应 TCB 状态，确认任务 8 是否被创建、阻塞在哪个对象（flag/sem/sleep）。
2. 追 `0xACC00` 的注册路径：反查 `0xFE000` 表被谁遍历（`0xFE5A4/0xFE5DE` 一带的初始化代码），对齐每个表项入口与 TCB，找出先于任务 8 被阻塞的上游任务。
3. 上游接通后再验 A→B 一帧真实字节：A 固件命令经 UART3 → B vec `0x1B` 解析 → B TX 回写；届时再把 bridge `--byte-mode` 的观测从"无真实流量"升级为"端到端帧数/字节数"断言。
