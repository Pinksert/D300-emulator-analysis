# Nikon D300 固件模拟器 · QEMU `fr-softmmu`

> **唯一运行时为 QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）**，支持 Nikon D300 A/B 两段大端序固件（`-M d300-a` / `-M d300-b`）。早期纯 Python 实现 `emu/frbox` 仅保留为**只读 Oracle**，用于生成黄金快照与校验基准。

| 维度 | 现状（2026-12-22） |
| --- | --- |
| 指令与语义 | 168/168 编码覆盖；A/B 黄金快照 **35/35 逐位一致**；校验点 13/13 |
| 固件升级链路 | 无 ROM 替身整链跑通（`0x17AC50` → 记录区落盘 → 主升级 → 改写镜像），故障/掉电/负路径/时序 profile 均有回归 |
| 屏显与操作 | 180 个真实固件上下文 640×480 8bpp 屏幕；Web 控制台 + live-cmd 菜单映射（71 状态 / 768 绑定）；[屏幕画廊](results/analysis/ui_gallery.html) |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **70 维中 70 通过，0 SKIP，0 失败**（按 SPEC/PARITY/BASELINE/STUB 分层计数）+ 1 维显式 `KNOWN-FLAKY`（Spansion 故障回归已知非确定，不计通过） |

## 目录

1. [项目定位](#项目定位)
2. [最新进展（2026-12-22）](#最新进展2026-12-22)
3. [快速开始](#快速开始)
4. [机器模型与目录结构](#机器模型与目录结构)
5. [移植阶段与实测状态](#移植阶段与实测状态)
6. [自然启动与外设开关](#自然启动与外设开关)
7. [工具清单（`qemu-fr/tools/`）](#工具清单qemu-frtools)
8. [关键逆向结论](#关键逆向结论)
9. [文档索引](#文档索引)
10. [合规与延伸阅读](#合规与延伸阅读)

**文档入口**：[`qemu-fr/docs/`](qemu-fr/docs/README.md)（工程交接与逆向专题）· [`results/analysis/`](results/analysis/README.md)（专题报告）· [屏幕画廊](results/analysis/ui_gallery.html) · [`docs/`](docs/README.md)（阶段与升级链归档）· [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)

## 项目定位

| 项 | 内容 |
| --- | --- |
| 目标架构 | Fujitsu FR30/FR60，**大端序**，16 / 32 / 48 位变长指令 |
| 运行时 | QEMU 8.2.x + `--target-list=fr-softmmu`（产物 `qemu-system-fr`） |
| 机器模型 | `d300-a`（IO 协处理器，512KB+2）、`d300-b`（主控，7MB 固件；`D300_FLASH=1` 时整颗 8MB flash 可写模型） |
| 解码与语义 | `tools/gen_decodetree.py` 将 GNU binutils `fr30.cpu` 自动转为 16/32/48 三棵 decodetree；逐条对齐 Oracle `fr_emu` |
| 工程边界 | **`qemu-fr/` 是产品，`emu/` 是量具，`tests/golden/` 是刻度**（不改 QEMU 核心代码，通过脚本幂等注入） |

三条硬性约定（2026-12-06 起生效）：

1. **QEMU 是唯一运行时**：必须由 `qemu-system-fr` 跑到同一 PC 且 **35 个字段逐位一致**才算通过。
2. **黄金数据由 Oracle 产出**：`emu/frbox` 只生成 `qemu-fr/tests/golden/*.json`，不参与对外功能。
3. **不侵入 QEMU 核心**：全部改动集中在 `qemu-fr/target/fr/`、`qemu-fr/hw/fr/`、`qemu-fr/configs/`。

> **证据边界（避免把“一致”当“正确”）**：Oracle 与 QEMU 并非在所有细节上独立——历史上若干次把两侧一起修到同一手册口径（如 5 处指令语义），个别设备细节也以 Oracle 对齐 QEMU（`PrioEncoder` 的复位值/逐字节实时编码、`dev_serial` 的 SSR 复位 0x00；见 `qemu-fr/docs/device-acceptance.md` §5.5 与 `disp_regs_diff.py` 的 `*` 标记）。这些点的 `35/35` 或差分全绿只能说明“两侧一致”（共模契约），不能当独立规格证据；独立证据以手册定向测试（`oracle_sem_test.py` 等）与带反向对照的器件 gate 为准。黄金快照是回归刻度，不是规格证明；`D300_TIMER_TICK`、`D300_TICK_INJECT`、`evtat-set` 等是仿真测试桩。R2 新探针同样过恒真审计：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计列为观测 INFO、`probe_key_nav2.py` R2 收紧为 `pattern==0x00000001`；`gate_all.sh` 现按 `SPEC/PARITY/BASELINE/STUB` 分层计数并纳入 `audit_assertions.py`。

## 最新进展（2026-12-23）

### Round 17（2026-12-24 上午）

- **更正 R16 Task1 调度误判 + 定位 AF/0x524 两个阻塞点（R17-A）**（[`r17_task1_resume.md`](results/analysis/r17_task1_resume.md)，`probe_r17_task1_resume.py` **24 PASS / 0 FAIL / 32 INFO**，`af_off`/`af_on` 两组只读对照，trace 上限 40M、实跑约 2,173/2,253 万步均未截断）：R16 的 `10M trace` 在返回点前截断，其 `0x081492/0x08149A/0x081516/0x0AD144` 全 0 为伪影；长 trace 下两组均命中并证明 Task1 经 `set_flg(3,0x2000)` 唤醒、入优先级 3 就绪队列（哨兵 `0x459A0/0x459A4` 均指 `0x459FC`，TCB `+0/+4` 回指 `0x459A0`）、调度器 `0xFE830..0xFE844` 选中并返回 `0x081492`。新阻塞 #1：`af_off` 时 Task1 在 `0x0DCD2C/30/32` 轮询 `[0xAF]` bit7（约 152 万次无出口）；开启既有默认关器件 `D300_A_AF=1` 后越过，执行到 `0x081534`。新阻塞 #2：`af_on` 进入 `0x0CE0D6` 后 `0x0CE132 BORL #2,@0x524` 置 bit1、`0x0CE134/136` 轮询 `[0x524]` bit6（约 202 万次、出口 0、`[0x524]=0x02`）；`0x524` 为低 4K 普通 RAM，无器件模型，需查手册/外部完成源，证据不足不造 `D300_A_*` 器件。边界：两组 Task8 TCB `0x4699C` 全 0、`0x0ACB28/0x0ACC12/0x0ACC32` 0 命中。未改 QEMU 模型/未重建。审计：`audit_assertions.py qemu-fr/tools` **131 个探针 0 FAIL / 75 条既有 WARN**；干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` **71 维中 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，`gate_r17.log`）。

### Round 4 多路并行推进（2026-12-23 下午）

- **Task 1 调度链纠正与阻塞点**（[`r4_a_task1_chain.md`](results/analysis/r4_a_task1_chain.md)）：宽窗口 trace 纠正 Round 3 的“11 条指令后回调度器”截断口径——Task 1 实际进入初始化函数 `0x081400` 运行约 2 千步后，在 `sys_wai_flg(flag 3, 掩码 0x2000, mode 2)`（调用点 `0x08148C`）阻塞；TCB 状态字写者内核 PC=`0xFEFE0`，TCB `0x0459FC` 字段（`0x459A0`→`0x45C58` 保存区指针、状态字、等待掩码 0x2000 等）逐字对齐；3.0s/4M 步长观测不再二次进入，下游 `0x082334`/`sta_tsk(1,1)`/Task 8 `0x0ACC32` 仍全 0；根因是模型没有任何事件置位 flag 3 的 `0x2000`（`probe_r4_a_task1_chain.py` 17 PASS + 90 INFO）。
- **A 协议任务 8 创建/唤醒链**（[`r4_a_task8.md`](results/analysis/r4_a_task8.md)）：5 场景（含 `D300_A_DISPATCH`/`D300_A_TICK2`/UART3 IRQ 对照）下 9 个链上 PC（`0x0ACAFE/0x0ACBDA/0x0ACB28/0x0ACC12/0x0AD1F2/0x0AD4CC/0x0AD4F2/0x0AD28E/0x0ACC32`）命中全 0，`0x41A57`/`0x41A5F`/位图 10B/Task 8 TCB 全 0；静态定位 `0x0ACBDA`→表 `0x3F028/2C` 经 vec `0x13/0x14`、`0x0ACAFE`→表 `0x3F040/44` 经 vec `0x19/0x1A`，`0x0AD28E`→表 `0x3F078` 经 vec `0x24`；**模型缺口**：现有 A 侧模型只驱动 vec `0x2B/0x3F/0x23/0x24`，无旋钮请求 vec `0x13/0x14/0x19/0x1A`，端口 `0x41/0x43`、`0x56/0x57` 未映射；回调表要等 Task 8/初始化链运行后才填充，`D300_A_TICK2=1` 单独使用会复现坏槽跑飞（`probe_r4_a_task8.py` 20 PASS + 90 INFO）。
- **T19/T22 阻塞链上游**（[`r4_t19_chain.md`](results/analysis/r4_t19_chain.md)）：分发器 `0x12E200/0x12E26C` 不是 ISR 入口，而是 T5 任务 `0x12DFAE`→`0x12DFD0`→`0x12E1EC` 的调用；RX 回填由表项 `0x1BC40C`→`0x12F6BA`（D083 写者 `0x12F77A`）从 D87C 环取帧，D09B bit7 无固件直写；T19 等的是 **flag 16**（不是 sem 0x13），唯一启动链 `T7 0x175192→0x175714→0x1961E0→starter 0x19636A→sta_tsk(19)@0x1963AE→0x1963EC`，T7 前置被 `pol_flg(12,bit5,OR)`/flag12 等待阻塞；两轮实测 T5/T7 各进 1 次后 WAITING，T19/T22 仍 `0x10`（`probe_r4_t19_chain.py` 10 PASS + 130 INFO）。
- **SER50 0x50000104 bit4/bit5 边沿中断模型**（[`r4_ser50_edge.md`](results/analysis/r4_ser50_edge.md)）：`d300_ser50.c/.h` 新增默认关闭的 `D300_SER50_STS104_IRQ=1`（配 `D300_SER50_STS104_EDGE_BIT=0x10/0x20`、`D300_SER50_STS104_EDGE_MS=<ms>`、`D300_SER50_STS104_LVL=0x08`）：一次性虚拟时钟 STUB 翻转 bit4/bit5 → 上升沿请求 vec `0x1E/0x1F`、下降沿撤销，reset 清电平/挂起/计数并撤销两向量；实测 bit4 → vec 0x1E 受理 1 次、ISR `0x12D710` 命中；bit5 → vec 0x1F 受理 1 次、ISR `0x12D7E6` 命中、`0x9F58C61C=0x04`（bit2）；复位后无残留 IRQ，默认关基线不变（`probe_r4_ser50_edge.py` 15 PASS + 22 INFO）。**边界**：`0x1E` 路径 `C61C` bit3 未稳定复现（INFO），C61C bit5/7/C747/C610 仍未由器件写出，不声称 flag6 置位；STUB 不是自然事件。
- **全量闸门**：Round 4 合入后复跑 `gate_all.sh` **71 维 71 通过、0 SKIP、0 失败、0 KNOWN-FLAKY**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；本机含 `ctx_*.raw` 夹具，`多上下文真实屏幕` 实测通过）；`audit_assertions.py` PASS（105 个探针文件无恒真断言，58 条既有 WARN 不阻断）。

### Round 16（2026-12-24 早间）

- **Task1 唤醒后未入队根因收敛（R16-A）**（[`r16_task1_sched.md`](results/analysis/r16_task1_sched.md)，`probe_r16_task1_sched.py` **18 PASS**）：复测链成立（7×vec 0x23 + 7×vec 0x1E → `0x3FF99=0x80` → flag3 `0x2000` → Task1 脱离 WAITING），但 `0x081492/0x08149A/0x081516/0x0AD144/0x0ACB28/0x0ACC12/0x0ACC32` 仍 0 命中；`0x44=1` 请求 13/17 次、vec 0x3F 受理 36 次、调度器入口 11/15 次均被驱动。trace 显示 set_flg 未遍历等待者匹配/入队分支 `0xFED5A..0xFEDAE`，`0xFEFB0` 唤醒段 0 次；Task1 链指针仍为初始槽 `0x459A0`，6 个就绪队列哨兵均自指；候选为 TCB state=0 被调度器视为非就绪/入队分支未走（待内部快照）。
- **返回点门控链与低端端口区普查（R16-B）**（[`r16_task1_gates.md`](results/analysis/r16_task1_gates.md)，`probe_r16_task1_gates.py` 静态 37 + 动态 11 断言）：逐条核实 `0x08148C..0x08151C` 门控链（`0x3F0EB` bit4/5/6、`0x40009` bit7、辅助表 `0x0817A0/0x0817FC`）及 `0x40000..0x4005F` 引用；自然链下返回点下游 0 命中，块内直接读取字节终态全 0，位语义/设备归属未闭环不命名器件。
- **Task6 两回调槽写者普查（R16-C）**（[`r16_flag4_src.md`](results/analysis/r16_flag4_src.md)，`probe_r16_flag4_src.py` **48 PASS**）：槽 `0x3F07C`(vec 0x25/`0xA93AE`) 仅 2 写者（`0xA8220`/`0xA82C2`）；槽 `0x3F020`(vec 0x11/`0xA9560`) 6 写者；两回调无 A 段直接 call；`[0x560]` bit3 无低字节置位写者；自然链下 vec 0x25/0x11 受理 0、Task6 仍 WAITING(flag4=0)。
- **验证**：未改 QEMU 模型/未重建；`audit_assertions.py qemu-fr/tools` PASS（130 个探针 0 FAIL、75 WARN）；干净全量 gate **71/71 PASS**（`~/d300work/gate_r16.log`）。

### 夜间自动推进总结（2026-12-24 00:00–09:00）

- **轮次与提交**：Round 3 `e5cfd6d` → R4 `bb326f7` → R5 `8b4b807` → R6 `7f19ae3` → R7 `7656ca4` → R8 `93c958e` → R9 `afbb302` → R10 `0a0a792` → R11 `d4608cf` → R12 `8e42f13` → R13 `451cba8` → R14 `dc688ca` → R15 `79f2c4a` → Round 16 `41e24e1`；全部推送 GitHub `main`。
- **最终闸门**：干净环境 `gate_all.sh` **71 维 71 通过、0 SKIP、0 失败**；`audit_assertions.py` 130 个探针 0 FAIL、75 条既有 WARN。
- **已解决/推进**：Task5 7 轮闭环与 D592 自然 vec 0x1E→set_flg(3)→Task1 唤醒链打通（R12/R13）；Task6 flag4 站点/槽/向量映射与两槽写者普查（R14–R16）；R15-C 更正门控为 `[0x560]` bit3；R16 将 Task1 唤醒后未续跑收敛到内核 set_flg 入队分支未遍历/TCB state=0 候选。
- **遗留**：Task1 唤醒后入队分支匹配条件与调度器内部选队列路径；TCB state=0 语义与 `0x45980` 字段重校；vec 0x11/0x25 真实外设与 `[0x560]` bit3 置位主体；`0x40000..0x4005F` 位语义/归属；§1.2 物理按键 flag12→T19/T22、§1.3 辅助 DMA、SER50 边沿等仍开放（以 KNOWN_ISSUES 为准）。

### Round 15（2026-12-24 凌晨）

- **Task1 被 flag3(0x2000) 唤醒后未续跑（§1.1 动态实证）**（[`r15_task1_ipc.md`](results/analysis/r15_task1_ipc.md)，`probe_r15_task1_ipc.py` **18 PASS**）：R13 自然链复测成立（7 对 UART1 字节 → 7 次真实 RX IRQ/vec 0x23 + 7 次 `D300_A_D592` 事件/vec 0x1E → `0x3FF99=0x80` → `flag3=0x2000` → Task1 脱离 WAITING），但延长 4s（约 6.4s 虚拟时间）后 `0x081492/0x08149A`、`0x081516`、`0x0AD144`、Task8 站点 `0x0ACB28/0x0ACC12`、Task8 入口 `0x0ACC32` 全部 **0 命中**；Task8 TCB `0x4699C`、协议块 `0x41844..0x4184F`、RX 状态块 `0x41A56..0x41A64`、A→B 位图 `0x3F8C6..0x3F8CF` 仍全 0，无 A 侧 UART3 日志。逐指令 trace 显示 `0x08148C`（`wai_flg` svc 0x40）→ `0xFE3C0` 内核保存/调度链 → idle `0xFE510`：**Task1 唤醒后上下文未再被调度到返回点**（TCB state=0、wait_ref=0x2000）。方法口径：GDB `Z0` 断点在固件映射段会扰动 guest（重复命中、IRQ 全 0），本轮改用 `-global fr-cpu.trace-insn` 逐指令 trace 做 PC 命中统计，GDB 仅 cont + 只读快照。
- **Task6 flag4 静态链补全（R15-A）**（[`r15_flag4_chain.md`](results/analysis/r15_flag4_chain.md)，`probe_r15_flag4_chain.py` **37 PASS**）：四 bit 的 `set_flg(4,*)` 站点/槽/向量映射——vec `0x11`→`0x0809F0`→槽 `0x3F020`（`0xA9560`，体内无 int、自注销状态迁移回调）；vec `0x23/0x24/0x25/0x26/0x28`→`0x080D8A/0x080DB2/0x080DDA/0x080E02/0x080E2A`→槽 `0x3F074/0x3F078/0x3F07C/0x3F080/0x3F084(88)`；`0x3F0E4` 共享槽 `0xA92E8→0xA9616` 自切换；`0x80`=`A9474/A953E`、`0x100`=`A93A6`、`0x200`=`A9612/A9636/A9652`(+任务路径 `A8158`)、`0x400`=`A93FA/A9444`。`0x45658` 立即数引用仅 3 处（`A6F22` 清零 / `A93BC` / `A989A`），无立即数位操作置位者。
- **A 侧 vec 0x25 事件源边界 + R14 门控归属更正（R15-C）**（[`r15_a_vec25.md`](results/analysis/r15_a_vec25.md)，`probe_r15_a_vec25.py` **10 PASS**）：`0xA93EA btstl #8` 的地址寄存器是 `r5=0x560`（低 4K MMIO），门控位是 `[0x560]` bit3（**更正 R14 记的 `0x45658` bit3**）；`0x45658` 是 RAM 状态字节（`r7` 载入，该副本未参与门控）。`0x560` 块固件只配置/清低 nibble/置 bit7，无 mask `0x08` 写者；全 A 段无 B 侧风格高地址 MMIO（`0x4002xxxx/0x4006xxxx/0x500xxxxx...` 0 命中）→ vec 0x25 不是 A 侧显示/DMA 完成中断；槽 0 默认路径 `0x081336` 仅 `ret`。证据不足：不造伪事件/伪寄存器、不加器件模型。
- **模型同步**：把 Round 13 已写入 WSL 构建树但漏提交的 `qemu-fr/hw/fr/nikon_d300.c`（`D300_A_D592` 器件）补提交，repo 与 `/home/poohfch/qemu/hw/fr/` 一致；本轮未新增模型改动、未重建二进制。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（127 个探针文件，75 条既有 WARN 不阻断）；干净 `env -u QEMU bash tools/gate_all.sh` **71 维 71 通过、0 SKIP、0 失败**（`~/d300work/gate_r15.log`）。

### Round 14（2026-12-23 夜）

- **Task6 `flag4=0x780` 置位站点与 vec 0x25 槽 `0x3F07C` 静态定位**（[`r14_flag4_sites.md`](results/analysis/r14_flag4_sites.md)，`probe_r14_flag4_sites.py` **10 PASS**）：A 侧 `vec 0x25 → 0x080DDA` 读取回调槽 `0x3F07C`；该槽注册为 `0xA93AE`（`0xA8218..0xA8220`），函数在 `0x45658` bit3 成立时执行 `set_flg(4,0x400)`（`0xA93FA`，svc 0xD0；**R15-C 复核更正：门控实为低 4K MMIO `[0x560]` bit3，非 `0x45658`**），开头还会清槽 `0x3F0E4`。同块初始化写槽 `0x3F020=0xA9560`；`0x3F0E4` 状态机由 `0xA92E8` 自切换到 `0xA9616`（含 `0x100` 分支）。Task6 在 `0xA7FC6` 执行 `wai_flg`（AND 掩码 `0x780=0x080|0x100|0x200|0x400`），单站 `0x400` 不足；R13 自然链只置 `flag3`，`flag4=0`，Task6 仍 WAITING。
- **边界**：本轮未改 QEMU 模型，仅静态解码断言；A 侧 vec 0x25 自然事件源与 `0x45658` bit3 置位条件待 Round 15。
- **审计**：`audit_assertions.py qemu-fr/tools` **PASS**（124 个探针文件，75 条 WARN 不阻断）。

### Round 13（2026-12-23 夜）

- **A 侧 `0x592/0x595` 事件器件 + 自然 vec `0x1E` 闭环**（[`r13_d592_natural.md`](results/analysis/r13_d592_natural.md)，`probe_r13_d592_natural.py` **8 PASS**）：`hw/fr/nikon_d300.c` 新增默认关 `D300_A_D592=1` 小器件（`0x590..0x59F` priority 3），固件写 `0x592|=3` 且置 `0x595` bit4 后 0.2ms 置 `0x595` bit0 并请求 vec `0x1E`（lvl 0x10），清 bit0 撤销。无断点/无 GDB 改写/无 `D300_A_TICK2`，仅 0.2s 间隔送 7 对 UART1 字节：7 次真实 RX IRQ、7 次 vec `0x1E` 受理、7 次重武装（`0x8f=0x0c` 8 次、`0x0f` 7 次）、`0x3FF99=0x80`、`0xA63E2 set_flg(3,0x2000)`、`flag3=0x2000`、Task1 脱离等待（state 0）；Task5 随后回主循环等待（`0x00400004`）。边界：Task6 仍 WAITING flag4 `0x780`（flag4 触发源未由本链产生）。
- 其余开放项（Task6 `set_flg(4)` 槽位、A vec 槽、T7 flag12、辅助 DMA、SER50）维持 R5~R12 口径。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（123 个探针文件，75 条 WARN 不阻断）；干净全量 `env -u QEMU bash tools/gate_all.sh` **71 维中 71 通过、0 SKIP、0 失败**（`gate_r13.log`；`D300_A_D592` 默认关，既有基线不变）。

### Round 12（2026-12-23 晚）

- **Task5 七轮状态机闭环：UART1 重武装在 Task5 侧 + `0xA64EA`/vec `0x1E` 第二等待**（[`r12_uart_cycle7.md`](results/analysis/r12_uart_cycle7.md)，`probe_r12_uart_rearm.py` **11 PASS**、`probe_r12_cycle7.py` **18 PASS**、`probe_r12_rx_stall.py` **6 PASS**）：RX ISR `0xA6938` 在 `0xA6958` 写 `0x8f=0` 关 RX 使能/清 `rx_pending_irq`；Task5 的 `0xA67C2` 在 `0xA67C6` 写 `0x8f=0x0c`（FCR reset 清 FIFO/pending）、`0xA67E8` 设阈值 2、`0xA67EE/F0 borl #1/#2` 重武装。`0x3FF98` bit0=1 时 `0xA64CC` 调 `0xA64EA`，它在 `0xA652A slp_tsk` 等 vec `0x1E`（ISR `0x080C52` 以 `0x595` bit0 门控槽 `0x3F054=0xA6A1A`→`wup_tsk(5)`），返回后才 `0xA64CE r8++` 并回 `0xA64C6`。受控替身（`D300_A_TICK2` vec `0x1E` + GDB 置 `0x595` bit0）跑通 7 轮：7 次真实 RX IRQ、`0x3FF99=0x80`、`0xA63E2 set_flg(3,0x2000)`、`flag3=0x2000`、T5/T1/T6 均脱离 WAITING。**边界**：模型缺 `0x592/0x595` 设备与自然 vec `0x1E` 源；纯 UART 流反证仅 1 次 IRQ 卡 `0xA652A`。
- 其它开放项（Task6 `set_flg(4)` 槽位、A vec 槽、T7 flag12、辅助 DMA、SER50）维持 R5~R11 口径；未改 QEMU 模型/闸门脚本。
- **审计**：`audit_assertions.py qemu-fr/tools` **PASS**（122 个探针文件，74 条既有/新增 WARN 不阻断）。
- **闸门**：首次干净全量 68/71（`probe_flash_longbusy` LB2、`probe_fw_update_ac50` S5.1、`live_op_selftest` 各失败 1 次，单独复跑分别 13/13、27/27、live-op PASS）；第二次干净全量 **71 维中 71 通过、0 SKIP、0 失败**（`gate_r12_retry.log`）。

### Round 11（2026-12-23 晚）

- **更正 R10：`0x86` 是 UART1 MMIO 寄存器（+6/+7），不是共享 RAM；`0x3FF98` = UART1 接收字节**（[`r11_uart86_rx_byte.md`](results/analysis/r11_uart86_rx_byte.md)，`probe_r11_uart86_writers.py` **3 PASS** + `probe_r11_odd_state.py` **3 PASS**）：`dmovh @0x86` 读 `regs[6]` 与 RDR `regs[7]`，读 RDR 弹出 rx_buf 下一字节；R10 的 `AA/11/22` 即注入序列字节，GDB 读 0x86 自身也弹出字节。`D300_WATCH=0x86` 0 写是 UART MemoryRegion(priority 2) 遮挡 watch(0)；断点实证 `0xA6804` 写 5（半字 0x0005）、`0xA680A` 写 0。
- 全 `0x55` 流下 `0x3FF98=0x55`、`0x3FE64=0x0055`（bit0=1），但 `0x3FF99=0`、flag3=0：`0xA64D8 blt rel9=246` 按 `sx(..,8)=-10` 跳回 `0xA64C6`（再次等待），需同一 `0xA64BC` 调用内 7 次唤醒且每次 bit0=1 才置 bit7；单次 UART 注入只发 1 次 RX IRQ（`rx_pending_irq` 未重武装），故不足 7 轮。
- Task6 `set_flg(4)` 槽位（`0x3F0E4` 共享槽 `A92E8↔A9616`、`0x3F07C=A93AE`、`0x3F020=A9560`）与其他开放项维持 R5~R10 口径；未改模型/闸门脚本。

### Round 10（2026-12-23 晚）

- **`0x3FF98` 是直接页 `0x86` 的状态影子；`0xA6938` 只做还原**（[`r10_status_shadow.md`](results/analysis/r10_status_shadow.md)，`probe_r10_handler_bp.py` **7 PASS** + `probe_r10_watch_src.py` **PASS**）：handler `dmovh @0x86→r13`，两次 `mov→r0` 后 `0xA694A stb` 把低字节写入 `0x3FF98`；断点见入口 `0x86=0x00AA`，写入源 `r0==r13`，门现场 `0x3FF98` 可为 `0xAA`(bit0=0) 或 `0x11`(bit0=1)。`D300_WATCH=0x86` 在 A 侧 boot+UART1 **0 写**，但停点间值变化（AA→22→33）→ `0x86` 由异步/另一 CPU(B) 共享状态更新，写者待追。
- **门条件修正**：`0xA64C8` bit0=1 时 `call 0xA64EA`、`r8++`，`0xA64D6 cmp r8,7; blt → 0xA64C8` 回环；只有 **bit0 连续 7 次为 1（r8>=7）** 才落到 `0xA64E2 borh#8` 置 `0x3FF99` bit7。本次 bit0=1 时 r8=1 仍不够，flags=0/T5 WAITING。
- **`0x3FF98↔0x86` 保存/还原对**：`0xA6530` 在 `0xA658E` 写 1 到 `0x86`，`0xA6590/94` 把 `*(u8*)0x3FF98` 存回 `0x86`；`0x86` 其余写者全在 Task5/状态机（`0xA68C0/6/CC/E6/0xA699C/0xA69EA/0xA6A06/0x0F875C`）。
- **Task6 `set_flg(4)` 站点槽位**：`0xA93A6`→`0xA92E8`@`0x3F0E4`（`0xA7F82`）；`0xA9636`→`0xA9616`@`0x3F0E4`（`0xA80F0`，`0xA9320` 自切换）；`0xA9652`→`0xA963A`（`0xA8108`+r11）；`0xA9612`→`0xA95F2`（`0xA8F72`）；`0xA93FA`→`0xA93AE`@`0x3F07C`（`0xA8220`）；`0xA9474/0xA953E`→`0xA944C`；`0xA9444`→`0xA9402`；`0xA9560`→`0x3F020`（`0xA8222`）。
- 其它开放项（A vec 槽、T7、辅助 DMA、SER50）维持 R5~R9 口径；未改 QEMU 模型/闸门脚本。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（116 个探针文件，63 条既有 WARN）；`env -u QEMU bash tools/gate_all.sh` 本轮 **69/71**（并行负载下 `整体0x17AC50任务上下文` S5.1 与 `Spansion升级故障/掉电注入` test1 各偶发 1 次失败）；单独复跑 `probe_fw_update_ac50.py` **27/27 PASS**、`probe_fw_update_faults.py --flash-profile spansion_gl064a` **5/5 PASS**，未见模型回归。

### Round 9（2026-12-23 晚）

- **定位 Task5 正常完成门 `0x3FF98` bit0 → `0x3FF99` bit7 → `set_flg(3)`**（[`r9_task5_gate.md`](results/analysis/r9_task5_gate.md)，`probe_r9_task5_gate.py` **11 PASS**）：`0xA638C btsth u4=8` 测 `0x3FF99` bit7，为 0 跳过 `set_flg(3)`；置 bit7 唯一点 `0xA64E2 borh u4=8`，但需 `0xA64C8 btstl u4=1` 测 `0x3FF98` bit0=1。`D300_WATCH` 实证 `0x3FF98` 由 `0xA694A` 写 `00→AA`、`0x3FF99` 由 `0xA6700 borh#2` 写 `00→20`，无 `0xA64E2` 写；bit0=0 使 `set_flg(3)` 分支不可达。
- 已确认 `0x3F07C=0x0A93AE` 即含 `0xA93FA set_flg(4,0x400)` 的回调函数入口；Task6 其余 `set_flg(4)` 站点调用者/槽位留待下一轮。
- 其它开放项（A vec 槽、T7、辅助 DMA、SER50）维持 R5~R8 口径；未改 QEMU 模型/闸门脚本。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（114 个探针文件，60 条既有 WARN）；`env -u QEMU bash tools/gate_all.sh` **71 维中 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，日志 `~/d300work/gate_r9.log`）。

### Round 8（2026-12-23 晚）

- **断点实证 vec 0x23→wup_tsk(5) 链，修正 R7 槽值假设**（[`r8_wup_bp.md`](results/analysis/r8_wup_bp.md)，`probe_r8_wup_bp.py` **9 PASS + 2 INFO**）：Z0 断点依次命中 `0x080D8A`→`0x0A6960`；ISR 停点时槽 `0x3F074=0x000A6938`（非 R7 的 `0x000A687A`，后者为唤醒后重注册值）；`0x0A6938` 路径无条件执行到 `wup_tsk(5)@0xA6960`，R7「槽指 0xA687A 且被 0xA6892 btstl 挡住」不适用已撤回。
- Task5 被唤醒后返回 `0x0A6812→0x0A64C8`，该处 `btstl` 检查 `0x3FF98` bit0（终值 `0xAA`，bit0=0；`0x3FF99=0x20`，R7 候选 bit7 未出现），随后回环/重注册并再次等待；`set_flg(3)` 两站点未命中、`0x45C60=0`；T5/T1/T6 仍 WAITING（T1 0x2000、T6 0x780）、flag4=0、PC `0xFE510`。下一步追 `0x3FF98=0xAA` 各 bit 语义/写入者与 `0xA64C8` 正常完成分支。
- 其它开放项（A vec 槽、T7、辅助 DMA、SER50）维持 R5~R7 口径；未改 QEMU 模型/闸门脚本。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（113 个探针文件无恒真断言，60 条既有/宽捕获 WARN 不阻断）；`env -u QEMU bash tools/gate_all.sh` **71 维中 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，日志 `~/d300work/gate_r8.log`）。

### Round 7（2026-12-23 晚）

- **Task6 `wai_flg(4,0x780)` 与 `wup_tsk(5)` 回调槽定位**（[`r7_task6_callback.md`](results/analysis/r7_task6_callback.md)，`probe_r7_task6_callback.py` **9 PASS + 1 INFO**）：Task6 等待点 `0x0A7FC6 wai_flg(flag4,mask 0x780,mode2)`，flag4 模式 0；覆盖 0x780 的 `set_flg(4)` 站点 `0xA9474/0xA953E`(bit7)、`0xA93A6`(bit8)、`0xA9612/0xA9636/0xA9652`(bit9)、`0xA93FA/0xA9444`(bit10) trace 全 0。`wup_tsk(5)` 六站点位于共享回调处理函数 `0xA687A/0xA6964`，函数指针注册到槽 `0x3F074`（Task5 路径写 `0xA687A`；相邻 `0x3F07C=0x0A93AE`）；vec 0x23 ISR `0x080D8A` 读槽调用。UART1 RX IRQ 实跑注入 9 字节 → vec 0x23 受理进 `0x080D8A`，但 T5/T6/T1 仍 WAITING、flag3/flag4=0、槽仍 `0xA687A`（`0xA687A` 的 `btstl` 事件位未满足，候选 `0x3FF99` bit7，待断点确认）。
- **其它开放项**：A vec 0x13/14/19/1A 空槽、T7 flag12→T19/T22、辅助 DMA 观测回填、SER50 边界维持 R5/R6 实证口径。未改 QEMU 模型。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（112 个探针文件无恒真断言，58 条既有 WARN）；`gate_all.sh` 71 维基线未变（本轮未改模型/闸门脚本，沿用 R6 `env -u QEMU` 全绿 71/71 记录）。

### Round 6（2026-12-23 晚）

- **闸门 QEMU 环境依赖修复**：`qemu-fr/tools/gate_all.sh` 入口自动解析 `QEMU`（显式 `$QEMU` → 仓库/源码树 `build-fr/qemu-system-fr` → PATH）并 `export`；`probe_ctr5c_ipc.py` 新增同口径 `_resolve_qemu()` 回退。`env -u QEMU python3 tools/probe_ctr5c_ipc.py` 实跑 **17 PASS 0 FAIL**，不再因缺 `QEMU=qemu-system-fr` 在 PATH 报 FileNotFoundError。
- **Task5 处理链卡点定性**（[`r6_task5_slp.md`](results/analysis/r6_task5_slp.md)，`probe_r6_task5_wait.py` **10 PASS + 2 INFO**）：Task5 在 `0x0A6810` 执行 `svc 0xDA slp_tsk` 睡眠（推翻 R5「路径超 4M 步」猜测）；TCB `0x45AAC` 状态 `0x00010004`，栈保存 PC `0x0A6812`、返回 `0x0A64C8`；A 镜像 `wup_tsk(5)` 仅 6 站点 `0x0A68AC/0x0A690E/0x0A6960/0x0A698E/0x0A69D0/0x0A6A2C` 且 trace 命中全 0；Task6（入口 `0x0A6A30`，TCB `0x45AD8`）运行 1 次后阻塞于 `wai_flg` 掩码 `0x780`；Task1 仍等 flag3 `0x2000`、`0x45C60=0`、终态 idle `0xFE510`。未改 QEMU 源码。
- **其它开放项**：A 侧 vec 0x13/14/19/1A 空槽（注册依赖 Task8/Task1 准入）、T7 flag12→T19/T22、辅助 DMA 观测回填（P3）、SER50 `EDGE_MS` 竞态边界均维持 R5 实证口径，R6 无新伪结论。
- **闸门/审计**：`env -u QEMU bash tools/gate_all.sh` 实跑 **71 维中 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，日志 `~/d300work/gate_r6.log`，含 `B-CPU IPC帧口/逐字节RX` 正常通过）；`audit_assertions.py qemu-fr/tools` **PASS**（111 个探针文件无恒真断言，58 条既有 WARN）。

### Round 5 多路并行推进（2026-12-23 晚）

> 动态验证统一在本地 Windows 的 WSL 用既有构建 `/home/poohfch/qemu/build-fr/qemu-system-fr` 实跑，**未重新下载或从零编译 QEMU**；QEMU 模型代码未改（仍为 Round 4 构建）。
- **A 侧 flag3 门控下移**（[`r5_a_flag3.md`](results/analysis/r5_a_flag3.md)，`probe_r5_a_flag3.py` **18 PASS + INFO**）：静态定位 flag3 对象 `0x45C58`、位模式字 `0x45C60`、`set_flg(3,…)` 全镜像仅 `0x0A63AC/0x0A63E2`（Task 5 循环体，写运行时半字 `[0x3FE56]`）。动态 3.0s/约 4.0M 步（`D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2 D300_A_DISPATCH=1`）：Task1 入口 `0x08133A` 命中 1 → 投递点 `0x08179C snd_msg(1)` 命中 1 → `wai_flg(3,0x2000)` 阻塞；Task5 入口 `0x0A62FE` 命中 1 → `rcv_msg` `0x0A6324` 阻塞后收到消息唤醒 → 缓冲 `0x3FE56=0x2000` → 越过 `0x0A6358 wai_flg(2,0x4000)` 进入处理链 `0x0A64BC→0x0A67C2`（svc 0xD8）。**新卡点**：该处理链 3s 内未返回，`set_flg(3)` 命中 0、`0x45C60` 终态 0、Task1 TCB 仍 WAITING（链内是否再等其它 flag/sem/外设留待下一轮）。
- **A 侧 vec 0x13/0x14/0x19/0x1A 映射与实跑**（[`r5_a_vec13.md`](results/analysis/r5_a_vec13.md)，`probe_r5_a_vec13.py` **29 PASS + 54 INFO**）：静态全链 ROM 槽→跳板（`0x080A54/0x080A86/0x080B78/0x080BA6`）→回调槽 `0x3F028/2C/40/44`→助手 `0x0AD58E/0x0AD67C`→端口 `0x41/0x43/0x56/0x57`→回调 `0x0ACBDA/0x0ACAFE`，ICR `0x443/0x444/0x449/0x44A`；模型 `D300_TIMER_VEC` 无白名单但端口未映射。动态（`D300_A_TICK=1` + `D300_TIMER_VEC=0x13/0x14/0x19/0x1A`，1.5s）：四向量均受理约 1290~1306 次、跳板命中 219~225 次、均落默认桩 `0x081336` 同次数，回调/槽全 0，终态回 idle；`neg_off`/`nat_2b` 目标 0。`0x14` 在 QEMU 侧亦受理（与 frbox 模型 ICR `0x1F` 屏蔽口径不同，待核对）。
- **T7 flag12→T19/T22 追源**（[`r5_t7_flag12.md`](results/analysis/r5_t7_flag12.md)，`probe_r5_t7_flag12.py` **12 PASS + 62 INFO**）：静态 `twai_flg(12,0xA2A05E1C,OR=2)` @`0x175270`，flag12 对象 `0x68000968`/位图 `0x68000970`；bit5 唯一立即数写者 `0x1680A6 set_flg(12,0x30)`（命令 `0x100C` 处理器 `0x167EC0`）；T5 不等 flag12；唤醒链 `flag12→T7→0x1756FE→0x175714→0x1961E0→starter 0x19636A→sta_tsk(19)@0x1963AE→0x1963EC`，T22 launcher `0x242B8A` 8 调用者。动态 idle/按 OK：T19/T22 TCB+8 均 `0x10`，T7 入口及全站点命中 0、位图 0、watch 仅内核初始化同值写；R4 转引的 TCB `0x00100004`/位图 1 本场景未复现（已记录差异）。
- **SER50 C61C bit3 校准（结论翻转）**（[`r5_ser50_bit3.md`](results/analysis/r5_ser50_bit3.md)，`probe_r5_ser50_bit3.py` **9 PASS + 15 INFO**）：核对 R4 归档 `artifacts/r4_ser50_edge/results.json` 本为 C=`0x08`、D=`0x04`，R4 正文「bit3 未置位」系笔误；在既有 `build-fr` 复跑 `probe_r4_ser50_edge.py` 仍 15 PASS。`EDGE_MS=151`（避开 `D300_TIMER_MS=2` tick 整点）下 C：vec 0x1E×1、ISR `0x12D710`、`STS104=0x5F`、`C61C=0x08`；D：vec 0x1F×1、ISR `0x12D7E6`、`STS104=0x6F`、`C61C=0x04`；A 负对照不受理。`EDGE_MS=150` 会出现 tick 同级抢占导致的偶发假阴性。保留边界：STUB 刺激、`C61C` bit5/7/C747/C610 未由器件写出、不声称 flag6 已置位或任务已唤醒。**模型未改**。
- **辅助 DMA 静态修链**（[`r5_aux_dma.md`](results/analysis/r5_aux_dma.md)，`probe_r5_aux_dma.py` **12 PASS + 16 INFO**）：纠正 R3 口径——`0x1A5436` 实际读 `0x401C0000+0x78`（vec 0x29 ISR）而非 `0x40180000`；`0x40180000..+0x1000` 无引用未映射；`d300_lcd.c` 与 vec 0x27 ISR 位/flag 对齐；aux3 上层链静态仍不可达。动态 5 场景在 Windows WSL 已拉起会话，但观测回填位尚未接线（如实标注，不计入动态证据；报告记 INFO，探针自身 12 PASS 为静态/自洽项）。
- **全量闸门与审计**：`audit_assertions.py qemu-fr/tools` **PASS**（110 个探针文件无恒真断言，58 条既有 WARN）。`gate_all.sh`（`gate_r5.log`）**71 维中 70 通过、1 失败、0 SKIP**：唯一失败为 `B-CPU IPC帧口/逐字节RX`（`probe_ctr5c_ipc.py` 默认 `QEMU=qemu-system-fr`，本次后台启动未导出 `QEMU` 而报 `FileNotFoundError`）；按正确环境 `QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr` 单独复跑该探针 **17 PASS 0 FAIL**，属环境变量问题非回归。`gate_all.sh` 71 维口径不含 5 个 R5 新探针（其动态结果见各报告）。
- **文档**：`KNOWN_ISSUES.md` §一.1/§一.2/§一.3/§一.6 与 §四已追加 Round 5 结论与校准，报告索引升至 **105 篇**。

### Round 3 多路并行推进（2026-12-23 上午）

- **A 侧调度请求建模**（[`r3_a_dispatch.md`](results/analysis/r3_a_dispatch.md)）：`d300_a_init` 新增默认关闭的 `D300_A_DISPATCH=1`（0x44 请求 + 0x3F4/0x3FC 优先级编码器，与 B 侧共用 `d300_disp.c`）；自然运行下 vec 0x3F 受理 0→7 次、Task 1 入口 `0x08133A` 首次命中（R4 宽窗口已纠正：并非 11 条指令即返回，而是运行约 2 千步后在 `wai_flg(flag3,0x2000)` 阻塞，见 Round 4），但 `0x082334`/`sta_tsk`/Task 8 `0x0ACC32` 仍 0 命中、Task 1 TCB 仍 WAITING、无跑飞；诊断注入 `0x3F40C=0x02 + 0x045A04=0x10` 只到目标槽位，不冒充自然启动（`probe_r3_a_dispatch.py` 13 PASS + 46 INFO）。
- **A 任务 1 入口静态闭环**（[`r3_a_task1_entry.md`](results/analysis/r3_a_task1_entry.md)）：`0x083B78` 唯一静态入口为 `0x083ABE` rel12 `call`（函数 `0x083A72`），可达链 `0x08133A → 0x0813E8 → 0x083A72 → 0x083ABE → 0x083B78`；`0x3F40C` bit1 静态确认 4 处写者（含新补 `0x0819E2` 待动态复核）；`0x3F8C6..0x3F8CF` 79 处引用分类为 42 RMW 写 / 27 读测 / 10 其他、14 个函数簇，首位写者的外部触发源仍未闭环。
- **B 侧 flag6 生产端**（[`r3_b_flag6.md`](results/analysis/r3_b_flag6.md)）：7 个等待任务全阻塞在 flag6；`vec 0x1E/0x1F/0x27` 受理为 0；`0x9F58C61C` bit5/bit7 在 ROM 内无写点（外部应答通道未建模）；`d300_ser50.c` 只走默认 `irq_vec 0x2C`、无 `0x50000104` bit4/5 边沿检测与 vec 0x1E/0x1F 请求出口（`probe_r3_b_flag6.py` 3 PASS + 15 INFO）。
- **按键 T19/T22 门控**（[`r3_key_gate.md`](results/analysis/r3_key_gate.md)）：校准 `0x137EB0` 极性为 `bne`（A0284 bit7=1 才进 launcher）；T22 8 处调用者条件逐一拆出且全部未走到；T19 的 `0x120322` 后是 `wai_sem/sig_sem(0x13)` 对而非启动站点，tid 0x13 的直接 `sta_tsk/wup_tsk` 未定位；cmd 0x31 到达 B 也只能翻 D09B/置 flag3 bit22、翻不动 A0284（`probe_r3_key_gate.py` 6 PASS + 67 INFO）。
- **B 侧 dormant 启动站点清单**（[`r3_dormant_sites.md`](results/analysis/r3_dormant_sites.md)）：11 个 dormant 仍全 0x10；补全 T8/T18/T19/T22/T23/T24/T25 的字面量 `sta_tsk` 站点；T12–T15 由表驱动启动器 `0x130B2C`（ROM 表 `0x1BD070=[12,13]`、`0x1BD068=[14,15]`）批量拉起；T24 入队链 `0x198670→0x1987F6→0x198892→0x19894E→0x198B88` 卡在首层门控（`probe_r3_dormant_sites.py` 4 PASS + 49 INFO）。
- **全量闸门**：Round 3 合入后复跑 `gate_all.sh` **71 维 71 通过、0 SKIP、0 失败、0 KNOWN-FLAKY**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；本机含 `ctx_*.raw` 夹具，`多上下文真实屏幕` 实测通过）；`audit_assertions.py` PASS（101 个探针文件无恒真断言，58 条既有 WARN 不阻断）。

### Round 2 多路并行推进（2026-12-22 晚）

- **A↔B IPC**（[`d300_ab_ipc_round2.md`](results/analysis/d300_ab_ipc_round2.md)）：CTR5C 逐字节 TX 端到端断言补齐（`probe_ctr5c_ipc.py` 17/17，含 0x5A/0xA5 正负对照）；A 协议任务 `0x0ACC32` 定位为 ROM 任务 8（TCB `0x4699C`，RX ISR 帧完成 `sys_wup_tsk(8)`），运行时未被创建，上游 `0xACC00` 的 `sys_sta_tsk(8,0)` 调度者未定位；`bridge --byte-mode` 仍诚实 rc=2。
- **按键导航 R3**（[`key_physical_nav_r3.md`](results/analysis/key_physical_nav_r3.md)）：阻塞收敛到状态机 A 入口 `ref_tsk` 闸（T19/T22 TCB+8=0x10 dormant）；`d300_watch` 支持多地址+PC；四门控字节无非零写，T19 启动器被 `0x9F58D09B & 0x80` 闸挡（`probe_key_nav3.py` 5 PASS + 19 INFO）。
- **辅助 DMA R2**（[`aux_dma_round2.md`](results/analysis/aux_dma_round2.md)）：aux3 链静态不可达、aux1/2 经任务 2/4 函数级可达，自然路径/事件配方 A/B 仍 0 命中；`probe_aux_dma_round2.py` 5 PASS + 21 INFO。
- **SER50 位时序**（[`ser50_baud_timing.md`](results/analysis/ser50_baud_timing.md)）：默认关的模型级位时序层（busy/empty 边沿、按位计数、虚拟时钟帧时间戳、停滞看门狗），`probe_ser50_baud_timing.py` 8/8 PASS；仍非脱离客户机 CLK 的自主逐位波形。
- **Flash/升级 R2**（[`flash_upgrade_round2.md`](results/analysis/flash_upgrade_round2.md)）：失败路径无记录落盘/无回拷 6/6、长忙虚拟时钟 13/13、CIS tuple 0x22 边界复核。
- **RealOS 29 任务**（[`natural_boot_tasks_round2.md`](results/analysis/natural_boot_tasks_round2.md)）：11 个 dormant 任务逐项溯源；`probe_natural_boot_tasks.py` 9 PASS/0 FAIL。
- **边界审计**（[`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)）：`audit_assertions.py` 增强 + 负/正对照自测；`audit_boundaries.py` 清点 106 个 `D300_*` 设备变量（8 个未文档化设备夹具）；`gate_all.sh` 扩到 **70 维 + 1 KNOWN-FLAKY**。

### 固件升级与 Flash 模型

- **整颗 8MB flash 模型**：`d300_flash`（`D300_FLASH=1`）覆盖 `0x40000..0x840000`（低 7MB 固件区 + 上 1MB 记录区共享同一命令状态机）；`D300_FLASH_IMG` 8MB 持久化（旧 7MB 镜像自动迁移补 `0xFF`）；`D300_FLASH_BOOT=1` 不传 `-bios` 直接从 8MB 镜像冷启动。
- **无替身整体跑通固件升级**（`probe_fw_update_ac50.py` **27/27 PASS**）：在真实 UI 任务 7 上下文整体执行 `0x17AC50`（不修改任何 ROM 代码）；`0x1203CC` 记录区落盘（`0x740000/0x750000` 记录块 + `0x760000/0x770000` `aa55` 索引表）→ `0x14E614` 主升级，停在 `0x9F58BF88`，8MB 镜像低 7MB 逐字节等于修改版源（`Ver.1.13`，CRC `0xd3a6`）。详见 [`fw_update_ac50_context.md`](results/analysis/fw_update_ac50_context.md)。
- **Spansion S29GL064A90BFIR3 器件 profile（默认关）**（`probe_flash_model.py` **98/98 PASS**，含 O1–O22）：`D300_FLASH_PROFILE=spansion_gl064a` 对齐实板丝印 `GL64A90BFIR3`（R3 top boot）——读 ID `0001/227E/2210/2201`（32 位 `0x0001227E`，固件 `0x00BF0000` 判断为假）、Spansion CFI 表、x16 字地址解锁 `555h/2AAh`（A11+ Don't care，低 11 位掩码 `0x7FF`；SST 字节地址 `0xAAAA/0x5554` 别名等价）、`0x30` 扇区擦除（127×64KB + 顶部 8×8KB boot 扇区按地址对齐）、`0x10` 整片擦除、`0x98` 单周期 CFI / 仅 `0xF0` 退出，SST 扩展（`0xB0/0x50/0x60/0x70`）忽略；`D300_FLASH_TIMING_PROFILE=spansion`（0.5s/0.5s/64s/60us，器件 profile + TIMING 自动选用，显式 `datasheet`/`*_US` 仍覆盖）。详见 [`spansion_flash_alignment.md`](results/analysis/spansion_flash_alignment.md)。
- **Spansion profile 固件升级实跑**（`probe_fw_update_full.py --flash-profile spansion_gl064a` **15 项 PASS**；`probe_fw_update_ac50.py --flash-profile spansion_gl064a` **28/28 PASS**）：不设 `--flash-profile` 时输出与原 SST 路径逐字不变；既有 flash 模型无需改动——固件读 ID 得 `0x0001227E` 判假后转 `0x40AAA/0x40554` 通用解锁分支（store 来源 PC `0x9F58C196`、`0x9F58C27C/296`），记录区按 4×64KB 擦除、主升级 109×64KB，8MB 镜像低 7MB 逐字节等于修改版源、记录块 A/B 各 24100B、ROM 包装未改写。详见 [`spansion_fw_update_run.md`](results/analysis/spansion_fw_update_run.md)。
- **Spansion 故障/掉电与负路径补全**（`probe_fw_update_faults.py --flash-profile spansion_gl064a` **5/5 PASS**、`probe_fw_update_negative.py --flash-profile spansion_gl064a` **80/80 PASS**；SST 默认回归 5/5、80/80 不变）：擦除失败/写失败/掉电/DQ6 忙时序/CF 读错误注入均按 profile 核对（Spansion 64KB 扇区、升级库 PC 区间、掉电已落盘扇区全 0xFF）；SST 默认断言收紧为擦除失败达 `HALT_PC` 且镜像 diff=0、CF 错须见 `R +0x2007 -> 0x51` 且 `fs=3`。边界：失败上报/回滚路径未建模、datasheet 量级长忙时序端到端未跑。详见 [`spansion_fw_update_faults.md`](results/analysis/spansion_fw_update_faults.md)。
- **升级链路回归**：全流程 12/12、故障/掉电 5/5、负路径 80/80、Flash 模型 98/98（含 DQ2/DQ3、坏块、datasheet 时序 profile、Spansion profile）；D442 事件 22 自然链 28/28（`D300_CF_CIS22=1`）、物理按键输入线与键码表矩阵 84/84、A-CPU 复位 27/27、UART 7/7。相关报告：[`flash_dq2_dq3_badblock.md`](results/analysis/flash_dq2_dq3_badblock.md)、[`fw_update_negative_paths.md`](results/analysis/fw_update_negative_paths.md)、[`d442_event22_chain.md`](results/analysis/d442_event22_chain.md)。

### 显示、DMA 与升级自然入口

- **vec 0x25/0x27 完成事件自然入口**（`probe_ac50_vec25.py` **33/33 PASS**）：默认关 `D300_DISP_DONE_IRQ=1` 在 `d300_lcd` 建模显示块 `0x40060000` 与 DMA 块 `0x40020000`，真实投递 vec `0x25`（ISR `0x042AD2`）与 vec `0x27`（ISR `0x042C9E`）；UI 动作回调 `0x21CB2C` 自然跑完整条绘制/DMA 链并 call `0x17AC50`，升级停 `0x9F58BF88`，8MB 镜像与记录区落盘。详见 [`ac50_vec25_natural_entry.md`](results/analysis/ac50_vec25_natural_entry.md)。
- **辅助 DMA 通道写者/读者追踪**（`probe_aux_dma_writers.py` **13 PASS + 2 条观测 INFO**；D 段为真实 `+0x06/+0x02` 序列断言）：vec 0x27 ISR `0x042C9E` 的读者/W1C 语义与模型一致；启动复位 `0x120CD4` 两轮零写已留痕；定位 aux3 `0x400B0000` 真实配置函数 `0x150DCE`（调用者 `0x158FE6`/`0x15B720`）与 `0x150F66`（`0x141F38←0x142E8C`），序列 `+0x06=0x8080` → `+0x02=0x4020/0x40A0` → `wai_flg(6,0x20000,2)` → 完成后 `+0x02=0x20`；v8 已将 `+0x06/+0x02` 真实序列映射为完成触发（保留 `+0x00` 旧探针回退）；自然启动/升级流程仍未触达（0 命中、三块状态位均 0）。详见 [`aux_dma_writers.md`](results/analysis/aux_dma_writers.md)。
- **辅助 DMA 语义补全**（`probe_aux_dma_semantics.py` **9 项断言 + 10 条观测 INFO**）：补追 aux1/aux2 经通用通道助手 `0x132986`/`0x132B4A`（基址表 `0x1BC804`）的间接配置链与 aux3 描述符映射（`0x9E6C4900` → `+0x08/+0x0A/+0x10/...`）；确证完成位 aux3 `+0x06` bit `0x0080`、aux1/2 `+0x0A` bit `0x8000`，武装位/命令字位级含义仍属推断；v8 后模型把已确证的 `+0x06` 武装 + `+0x02` GO 写序列映射为零延迟完成触发（保留 `+0x00` 回退）；自然启动含 CF 挂载下 aux3 5 个 PC、aux1/2 5 个 PC reglog 命中仍全 0、描述符 RAM 非零字 0 条。详见 [`aux_dma_semantics.md`](results/analysis/aux_dma_semantics.md)。
- **屏幕 261 路径 + 完成延迟 + 辅助 DMA 通道（默认关）**：`D300_DISP_DONE_DELAY_US` / `D300_DISP_DMA_DELAY_US` 为虚拟时钟延迟（默认 0 = 原零延迟；忙中重装、写 0 停机取消、复位取消定时器）；`d300_lcd` 增三块共享 vec `0x27` 的辅助 DMA 块（`0x400F0000` +0x0A bit0x8000→flag4 0x100000、`0x401F0000` +0x0A bit0x8000→flag4 0x200000、`0x400B0000` +0x06 bit0x80→flag6 0x20000，地址按 ISR `0x042C9E` 反汇编纠正）。
  - `probe_ac50_screen261.py` **29/29 PASS**：屏 261 回调 `0x248D66` 自然 call `0x17AC50`，停 `0x9F58BF88`。
  - `probe_vec25_delay_dma.py` **56/56 PASS**：500us/100us 延迟整链、`wai_flg` 先阻塞后唤醒顺序、四通道 vec27 各自应答、100ms 忙中重装/停机取消/reset。
  - 详见 [`vec25_delay_aux_screen261.md`](results/analysis/vec25_delay_aux_screen261.md)。

### A/B 双 CPU IPC 与命令表静态审计

- **B-CPU CTR5C IPC 帧口/逐字节 RX/TX**（`probe_ctr5c_ipc.py` **17/17 PASS**）：`D300_CTR5C_SOCK` 可选 Unix Socket；整帧模式默认 RX 写 `0x9F58D87C`、默认不挂 IRQ；`D300_CTR5C_BYTE_MODE=1`（建议 `D300_EVT=1`）逐字节 RX FIFO 喂 `d300_evt_set_rx_byte()`，默认 vec `0x1B`（`0xEFF90 -> 0x12FDB4`），1ms 虚拟定时器轮询、ISR 写 `+0x00=0` 清 in-flight 后 200us 喂下一字节；EVT 新增独立 RX/TX 锁存（`d300_evt_is_registered`/`set_rx_byte`/`get_tx_byte`）。探针含整帧 TX/RX、负对照、向量表、原生 `0x12FDB4` 状态机 3 例、byte-mode RX→EVT `0x60/0x61` 3 例、逐字节 TX 端到端两例（guest 写 EVT `0x61=0x5A/0xA5` + kick `+0x00=0x000B` → socket 实收对应字节，正负对照）；真实 A↔B 固件流量仍未打通（`d300_ab_bridge.py --byte-mode` 返回 rc=2 `INCOMPLETE [NO_REAL_AB_TRAFFIC]`，不算通过）。详见 [`ctr5c_ipc_byte_mode.md`](results/analysis/ctr5c_ipc_byte_mode.md)、[`d300_ab_ipc_round2.md`](results/analysis/d300_ab_ipc_round2.md)。
- **A↔B IPC 静态审计**（[`d300_ab_ipc_static_audit.md`](results/analysis/d300_ab_ipc_static_audit.md)、[`d300_ab_ipc_round2.md`](results/analysis/d300_ab_ipc_round2.md)）：A-CPU UART3 RX 状态机 `0x0AD28E..0x0AD460` 与组帧/校验 `(0xFF-sum(body))&0xFF`（`0x0ACFA0`）静态定位；B 表 `0x1BC020` 70 项（`0x00..0x45`，16B/项，止于 `0x1BC480`）与 A 表 `0x0E6908` 80 项（`0x00..0x4F`，12B/项，`0x46..0x4F` 空占位）；方向 B→A 24、A→B 41、空/特殊 5 项；完全匹配 **59/70（84.3%）**，差异/特殊 11 项（`0x0a/0x11/0x1f/0x20/0x22/0x23/0x28/0x3a/0x41/0x42/0x44`）。Round 2 追到 A 协议任务 `0x0ACC32` 为 ROM 任务（表指针 `0xFE0E4`、TCB `0x4699C`），RX ISR 帧完成调 `sys_wup_tsk(8)`；运行时 TCB 全零、任务 8 未被创建（上游 `sys_sta_tsk(8,0)` 在 `0xACC00`，调度者未定位），bridge 仍诚实 rc=2。详见 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.1。

### 按键与外设

- **物理按键菜单导航链路取证**（`probe_key_nav.py` **18 PASS / 0 FAIL + 15 条观测 INFO**，23 轮自然启动会话）：物理输入线 → 任务 17 主循环 `0x137B12` → `0x138A2C` 打包 → `DEE1/DEA4` 已逐键复算一致（打包 29 次、变化回调 `0x12E6F8` 4 次）；但事件环状态机 `0x137ED4`/`0x1382BE`、入队 `0x138C72`、出队 `0x138CA0`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽全 0、`C=0`、FB0 全零 md5 不变——**尚未观察到界面变化**，阻塞点与后续见报告 [`key_physical_nav.md`](results/analysis/key_physical_nav.md)。
- **按键导航阻塞溯源**（`probe_key_nav2.py` **15/15 PASS**）：`sem14` 并非对象缺失——boot 循环 `0x408F4` 已建好对象（`self=0x68000708`、空等待队列、count=0），内核 sem 入口 `0x41978` 8 轮命中 0 次（固件未发退出 sem 调用，旧 -17 是局部暂存值）；任务 7 `TCB+0x14=0xA2A05E1C` 是 flag12 等待掩码（waiptn）而非栈数据；事件状态机前门控字节 `C61C/D4DC/9F595AAE` 只读无直接写站点，置位者未定位；按 OK 仍无环推进/界面变化。详见 [`key_physical_nav_r2.md`](results/analysis/key_physical_nav_r2.md)。
- **按键导航 R3 门控溯源**（`probe_key_nav3.py` **5 PASS + 19 INFO**）：状态机 A 入口两道 `ref_tsk` 闸 `0x13852A`(T19)/`0x13850C`(T22)，运行时 T19/T22 的 `TCB+8=0x00000010`（dormant，对照等待态 `0x00100004`）挡住状态机 A；`d300_watch` 新增多地址监视与 `pc=` 回调，实测四个门控字节 `C61C/D4DC/5AAE/705A` 启动与按键期间无非零写（仅 boot 清零 `0x40384` 与 C61C 清零站点 `0x127174`）；T19 启动器被 `0x9F58D09B & 0x80` 闸挡，上游置位者未定位。详见 [`key_physical_nav_r3.md`](results/analysis/key_physical_nav_r3.md)。
- **完整按键矩阵**：`0x9F5AF810` 键码表来源闭合到 ROM `0x26F56C`（boot `0x403C2` 复制）；7 根输入线 + 2 位 mode2 与事件字逐位映射，去抖/采样时序已还原；未证实键名明确标“未定”。详见 [`key_matrix_full.md`](results/analysis/key_matrix_full.md)。

### 断言诚实性审计（2026-12-22）

- **「射箭画靶子」审计**（报告 [`test_tautology_audit.md`](results/analysis/test_tautology_audit.md)）：`probe_key_nav.py` 原「33 PASS」里 15 条与 `probe_aux_dma_writers.py` 原「9 PASS」里 2 条是 `check(..., True)` 恒真记录，已改为不计入 PASS 的 `INFO` 观测（重跑 18 PASS + 15 INFO / 7 PASS + 2 INFO，v8 后 aux writers 为 13 PASS + 2 INFO）。aux DMA 的 `+0x00` 触发为模型自定入口，D/E 段只算模型自洽 sanity，非固件自然触发验证；Oracle↔QEMU 35/35、UI golden 像素计数、`D300_FW_PEER/D300_FW_DEV/D300_DEV5C`、`D300_CF_CIS22`、`D300_DUAL60_STATUS` 等共模契约/回归基线/替身刺激均已在报告与 README 证据边界中限定。新增 `qemu-fr/tools/audit_assertions.py` 静态防线，对改前两探针能报出全部 6 处恒真断言，并已接入 `gate_all.sh`；R2 新探针初版含 2 处恒真 `check(..., True)`（`probe_aux_dma_semantics.py` B.1 循环 10 次、`probe_key_nav2.py` R2），被审计拦下后已改为 10 条 `INFO` 观测与 `pattern==0x00000001` 硬断言。

### 全量验收

- `qemu-fr/tools/gate_all.sh`：**70 维中 70 通过，0 SKIP，0 失败** + 1 维显式 `KNOWN-FLAKY`（Spansion 故障回归已知非确定，不计通过；含恒真断言审计/自测/夹具边界清点、R2/R3 新探针、负路径、SER50 位时序与 B-CPU CTR5C IPC 帧口/逐字节 RX/TX）。
- 完整记录见 [`docs/cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) §6.8–§6.10、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/code-review-handover.md) §9.38/§9.39。

## 快速开始

### 1. 构建（WSL2 / Linux，建议在 ext4 文件系统上编译）

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # ~/qemu 缺失时浅克隆 v8.2.0，注入目标并 ninja -Werror 构建
bash tools/wsl_smoke.sh           # A 段烟雾测试
```

> 从 Windows Git Bash 调用 `wsl.exe` 时，需先执行 `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1`。编译踩坑记录与等价手动步骤见 [qemu-fr/README.md](qemu-fr/README.md)。

### 2. 启动可操作 Web 界面

**Windows 一键启动**：双击根目录 [start-d300.bat](start-d300.bat)（自动在 WSL 后台启动 `d300-b` VNC + live-cmd 会话，并在浏览器打开 `http://127.0.0.1:8765/`）：

```bat
start-d300.bat          :: 显示号 1 -> VNC 5901 / Web 8765
start-d300.bat 2        :: 显示号 2 -> VNC 5902 / Web 8766
start-d300.bat stop     :: 停止由本脚本启动的会话（/tmp/d300_ui_N.pid）
```

**手动启动（双终端）**：

```bash
# 终端 1（WSL）：真实固件 + VNC + live-cmd 操作通道
bash qemu-fr/tools/run-ui.sh --op --n 1

# 终端 2（Windows 或 WSL；浏览器模式不依赖 Pillow）
python qemu-fr/tools/d300_view.py --op --port 5901
# 浏览器打开 http://127.0.0.1:8765/
```

- **固件真实菜单画面操作（对照说明书 PDF p.24–28）**：`playlist` 按 `MENU` → **相机菜单根屏** `0x9F5BF230`（5 行：再生メニュー / 撮影メニュー / カスタムメニュー / セットアップメニュー / 画像編集メニュー，默认高亮「撮影メニュー」）→ `↑/↓` 选菜单、`OK`/`▶` 进入：再生メニュー（9 项，`menu0..menu8`，自动两页翻页）、撮影メニュー（`shoot0..7`）、カスタムメニュー（`custom0..7`）、セットアップメニュー（`setup0..6` 前 7 行；`PAGEDOWN` 翻到 `setupver` 第 20 行ファームウェアバージョン → `OK` 进入 `firmware` 屏幕 266）、画像編集メニュー（`retouch0..6`）；`BACK`/`◀`/`MENU` 退出回 `playlist`。映射规则位于 `qemu-fr/tools/op_keymap.json`（71 状态 / 768 绑定），通过 `fr-cpu.live-cmd-file` 在 `0x138CA0`（仅 UI 等待包装器 RP 范围）原子注入；检查记录见 [`results/analysis/menu_pdf_check.md`](results/analysis/menu_pdf_check.md)。
  - **机制说明（避免误解）**：按键由 `SCREEN` 伪命令（`ZERO` 清帧缓冲 + 写上下文 `C`/光标行/重绘标志）切换固件真实菜单上下文并触发固件重绘，**不是**向固件注入物理按键事件；画面是固件绘制函数生成的像素，不是重建图。
- **相机与镜头模拟 HUD**：点工具栏 **「相机 HUD」**、按 `Tab` 或访问 `?hud=1`，即可在实时画面（含 `--op` 帧缓冲镜像模式）上叠加 30 键相机/镜头模拟面板（曝光三要素、EV100、白平衡、AF、闪光、Live View、4 款镜头预设、焦距/景深与快门计数）。HUD 走 `/ui` 原始 QEMU 按键通道，不写入 `live-cmd`，关闭后固件画面逐像素不变。
- **菜单布局修正**：播放菜单 `C=0x9F5B6C30` 自带布局 `0x9F5BFDD8`（x=35 紧凑 8 行）+ 可见行 9 项会导致重叠，`op_keymap.json` 每次重绘前改为富菜单布局 `0x9F5BFDF0`（可见行 8，分页记录表 `0x9F5B6C50` / `0x9F5B6C60`）；撮影メニュー `0x9F5BFA50` / セットアップメニュー `0x9F5BF3C0` 固件原始可见行 19/21 也会叠字，重绘前分别置可见行 8/7。

### 3. 运行验收

```bash
cd qemu-fr
bash tools/parity_run.sh            # A/B 黄金快照 35/35 逐位比对
bash tools/parity_checkpoints.sh    # 沿途 13 个检查点回归
bash tools/parity_mnem.sh           # 指令分布验收（A 45/45, B 55/55）
bash tools/parity_audit.sh          # 未映射读 / 未实现指令审计
bash tools/gate_all.sh              # 70 维全量验收 + 1 KNOWN-FLAKY；任一行 rc!=0 或输出 FAIL 时最后退出非 0（多上下文夹具缺失时显式 SKIP）
```

## 机器模型与目录结构

| 项目 | `d300-a` | `d300-b` |
| --- | --- | --- |
| 角色 | IO 协处理器 | 主控 |
| 固件 | `A3000111.bin`（524,290 字节） | `B3000111.bin`（7MB；仓库另含 1.12B 修改版 `B3000112.bin`） |
| ROM | `0x00080000` 起 512KB+2 | `0x00040000` 起 7MB（`D300_FLASH=1` 时同芯片 8MB 可写模型，含上 1MB 记录区 `0x740000..0x840000`） |
| RAM | `0x00001000–0x0007FFFF` | `0x00001000–0x0003FFFF` |
| 额外窗口 | — | `0x68000000` 内核对象区、`0x9F800000` 任务栈区、`0x9F580000` 2.5MB SDRAM |
| TBR / SSP | `0x000FFC00` / `0x0007F000` | `0x000EFC00` / `0x0003F000` |
| 复位入口 | `0x000FC000` | `0x00040000` |
| 黄金基准 | 43,445 步 @ `0x000FE50C` | 191,519 步 @ `0x000407D8` |

```text
D300-emulator-analysis/
├── qemu-fr/                 # 核心：QEMU fr-softmmu 目标（唯一运行时）
│   ├── target/fr/           # CPU / TCG 翻译 / helper / 自动生成 decodetree
│   ├── hw/fr/               # nikon_d300.c 与外设模型（ui/cam/lcd/expeed/ser50/dual60/disp 等）
│   ├── configs/             # targets 与 devices 配置
│   ├── tools/               # 构建、差分、探针、UI 与 Web 控制台脚本
│   ├── tests/golden/        # Oracle 产出的黄金快照（d300-a / d300-b）
│   └── docs/                # 工程与逆向专题文档（索引见 qemu-fr/docs/README.md）
├── emu/                     # 历史原型 / 只读 Oracle（fr30.cpu, fr_emu.py, frbox/）
├── data/                    # 固件镜像与资料（data/README.md 说明；1.12B 修改版 B3000112.bin 见 release d300-112b-v3）
├── docs/                    # 阶段文档与升级链归档（索引见 docs/README.md）
├── results/                 # 分析报告、屏幕画廊与探测产物（索引见 results/README.md）
│   ├── analysis/            # 专题报告 *.md + ui_gallery.html + screens/（PNG）+ artifacts/（JSON/日志）
│   ├── frbox/               # 历史 frbox 原始输出（存档）
│   └── ptp_* / alive_report.*  # 真机 PTP 探测与 RealOS 活跃统计原始数据
├── start-d300.bat           # Windows 一键启动脚本
├── KNOWN_ISSUES.md          # 已知问题清单
└── BUILD.md                 # 早期 Python 线构建存档
```

## 移植阶段与实测状态

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| **1 骨架** | `fr-softmmu` 目标、寄存器模型、三棵 decodetree、`-M d300-a/b` 映射、`-Werror` 编译 | **已完成**（Debian 13 / gcc 14.2.0 / QEMU 8.2.0 零警告） |
| **2 语义** | 延迟槽、CCR、换栈、EIT 及全部 168 条编码 | **已完成**：A 段 43,445 步、B 段 191,519 步 **35/35 逐位一致**；检查点 **13/13**；指令分布 A **45/45**、B **55/55**；逐条 PC 序列零差异；覆盖总账 **168/168（100.0%）** |
| **3 外设** | ROM 只读、中断注入、调度器、串口、dual60、CF/IDE 控制器 + FR30 片上 DMAC、EXPEED 位串行、LCD 寄存器、Flash 模型 | **进行中**：主要链路均有定向回归（明细见下）；`gate_all.sh` **70 维全绿（0 SKIP）+ 1 KNOWN-FLAKY** |
| **4 屏显** | `d300-ui` 菜单重建与帮助表 + `vram` 真帧缓冲镜像 + Web 控制台 + 相机 HUD | **已完成**：6/6 菜单文本与 Oracle 0 差异；79 条固件帮助链接；调用 `0x1FB206` 已渲染并验证 **180 个真实上下文** 640×480 8bpp 屏幕；live-cmd 端到端菜单操作与相机 HUD 回归全绿 |

**阶段 3 外设实测明细**

| 类别 | 断言 / 指标 |
| --- | --- |
| 基础 | 中断注入 **12/12**；未映射读 **0**（A/B）；未实现指令 **0**；自然启动组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；`gate_all.sh` **70 维全绿（0 SKIP）+ 1 KNOWN-FLAKY** |
| CF / 存储 | CF/IDE 控制器与 DMAC **52 项**；自然启动挂载 FAT32 CF 卷 **64 项**；固件升级全流程 **12 项**；升级故障/掉电 **5 项**；升级负路径 **80 项**；Flash 模型命令/时序 **98 项** |
| 升级 / 显示链路 | 整体 `0x17AC50` 任务上下文 **27 项**（8MB 模型下无 ROM 替身）；Spansion 升级全流程 **15 项**、Spansion 下 `0x17AC50` **28 项**；vec 0x25/0x27 自然入口 **33 项**；屏 261 回调 `0x248D66` 自然入口 **29 项**；显示/DMA 完成延迟 + 辅助 DMA 通道 **56 项**；辅助 DMA 写者取证 **13 项断言 + 2 条观测 INFO**；辅助 DMA 语义补全 **9 项断言 + 10 条观测**；B-CPU IPC/EVT **15 项**；Spansion 故障/掉电 **5 项**、Spansion 负路径 **80 项**；D442 事件 22 自然链 **28 项** |
| 按键 / 复位 / 串口 | 物理按键输入线 + 完整按键矩阵 **84 项**；物理按键菜单导航链路取证 **18 项断言 + 15 条观测**；按键导航阻塞溯源 **15 项**；A-CPU 复位 **27 项**；A-CPU UART **7 项** |

性能参考：关闭 `-d` / `trace-insn` 时，B 段约 **4M 步/秒**（此前文档中的“3–4M 步上限”仅源于日志写盘开销）。

## 自然启动与外设开关

### 推荐自然启动组合（`d300-b`，18/29 任务）

```bash
D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
~/qemu/build-fr/qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.tick-every=10000
```

在 10M 步内可通过 `qemu-fr/tools/probe_natural_boot_18.sh` 验证：`FR-SER50` ch0 接收 `0x2000` 并读回事件字节 `0x6B000034→0x01`、`FR-DUAL60` 双通道初始化且 `+0x100→0x8C`、`FR-DISP` 调度 ≥1100 次（实测 1,133 次）、内核 RAM 中 18 个任务活跃。

### 常用调试属性（不改 QEMU 核心）

```bash
-global fr-cpu.dump-at=0x000fe50c        # 到达指定 PC 时导出 35 字段快照并退出
-global fr-cpu.dump-at-step=20000        # 按已执行指令数停机
-global fr-cpu.trace-insn=2000           # 输出逐指令 "step pc" 轨迹
-global fr-cpu.trace-file=/tmp/trace.txt
-global fr-cpu.call-after-step=200000   # call-on-pc 仅在已执行步数 ≥ N 后才触发
-global fr-cpu.call2-target=0x001A4000 # 第一次 call-on-pc 后第二次调用目标
-global fr-cpu.call2-after-step=250000 # 第二次调用需已执行步数 ≥ N
-global fr-cpu.call-seq="0x1A4000:0:0:0:0;0x1A5000:r0:0:0:0"  # 多步串行调用（; 分隔，r0/r4 复用）
```

### 外设环境变量（默认全关，保证 35/35 黄金路径不变）

#### Flash 模型与固件升级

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

#### 显示、DMA 与完成事件

| 变量 | 作用 |
| --- | --- |
| `D300_LCD=1` / `D300_LCD_LOG=1` | `0x40040000` / `0x40020000` 显示控制器寄存器模型与写日志（`d300_ui` 页脚显示 `fw 640x480`） |
| `D300_DISP_DONE_IRQ=1` / `D300_DISP_DONE_LOG=1` / `D300_DISP_DONE_VEC`/`_LVL` / `D300_DISP_DMA_VEC`/`_LVL` | 默认关：显示完成块 `0x40060000` + DMA 完成块 `0x40020000`，经 `fr_request_irq` 真实投递 vec `0x25`（默认级 `0x17`，ISR `0x042AD2` → `set_flg(4,0x20000000)`）与 vec `0x27`（默认级 `0x17`，ISR `0x042C9E` → `set_flg(4,0x80000)`）；与 `D300_LCD`/`D300_EXPEED_TRACE` 互斥 |
| `D300_DISP_DONE_DELAY_US=<n>` / `D300_DISP_DMA_DELAY_US=<n>` | 默认 0（写命令即完成）：显示块/DMA 主块完成延迟（虚拟时钟 us；`QEMU_CLOCK_VIRTUAL` 定时器，忙中重写命令合并 pending 并重装，写 0 停机取消 pending，复位取消定时器）。`D300_DISP_DONE_IRQ=1` 时同时建模三块共享 vec `0x27` 的辅助 DMA 块：`0x400F0000` +0x0A bit0x8000→flag4 0x100000、`0x401F0000` +0x0A bit0x8000→flag4 0x200000、`0x400B0000` +0x06 bit0x80→flag6 0x20000（写 +0x00 非 0 触发，状态支持读回与 W1C） |
| `D300_AUX_DESC_RAM=1` | 默认关：§1.3 辅助 DMA 描述符缓冲取证观测窗口，映射 `0x9E6C4000+0x24000`、`0x91F56000+0x10000`、`0x977E8000+0x20000`（覆盖 `0x9E6C4900..+0x22100` 及 `0x91F56B00/0x977E8900/0x97801B00`；非已确认硬件 SDRAM 边界） |
| `D300_DISPATCH=1` / `D300_A_DISPATCH=1` | 调度器替身（`0x044` 请求 + `0x3F4/0x3FC` 优先级编码器）；B 侧 / A 侧各自默认关，A 侧由 `d300_a_init` 在 `d300_create_cpu()` 后接入 |
| `D300_EVT=1` / `D300_DONE=1` | 事件应答 / 完成应答 |

#### CF 卡、DMAC 与卡检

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

#### 串口与 EXPEED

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

#### 按键、复位与其它模型

| 变量 | 作用 |
| --- | --- |
| `D300_KEY=1` / `D300_KEY_LOG=1` | 默认关：物理按键输入线模型，覆盖 `0x70000008..09` 7 根低有效输入线与 `0x7000000C` bits7:6；控制口 `0x70000020`（+0 keys/+1 mode2/+2 期望 DEE1/+3 锁存，+4..+7 回读）供测试台驱动引脚，固件自然 `0x137BE2→0x138A2C` 生成 `DEE1`/事件字（键码表 ROM `0x26F56C` 逐位映射详见 `results/analysis/key_matrix_full.md`） |
| `D300_COLD_RESET=1` / `D300_COLD_RESET_LOG=1` | 系统复位时清登记 RAM 区（d300-b 7/8 块；d300-a 2 块 mmio/ram），模拟掉电丢失、flash shadow 保留；配合 FR CPU legacy reset 回调可同进程冷复位重启；A 段 TICK/UART 定时器随复位取消并重武装 |
| `D300_A_ADC=1` / `D300_A_CLZ=1` / `D300_A_AF=1` | A 段外设模型：`0x00174` ADC（写 bit1 启动→读回 bit6 完成）、`0x003F4` 值 + `0x003FC` `clz`（0→32）、`0x000AF` AF（写 bit1→bit7 完成） |
| `D300_A_TICK=1` / `D300_TIMER_VEC` / `D300_TIMER_LVL` / `D300_TIMER_MS` / `D300_TIMER_MAX` | A 段周期中断替身（默认 vec `0x18` / lvl `0x12` / 5ms；`MAX=0` 不限次数） |
| `D300_WATCH=0xADDR`（配 `_LEN`/`_LOG`/`_READ`，支持逗号分隔多地址共享日志并记录 `pc=`） | 字节级读写监视器（记录新旧值/回调 PC） |
| `D300_BOOT_STUB=1` | 跳过 512KB Bootloader 区的启动桩替身 |
| `D300_CLK_DEBUG` / `D300_CTR5C_IRQ_LVL` / `D300_DEV5C_CMD` / `D300_DEV5C_STAT0` / `D300_DEV5C_STAT` / `D300_DEV5C_LEVEL` / `D300_EXPEED_B_REPLY` / `D300_EXPEED_TRACE_R` | 观测/夹具调参入口：调试与轨迹日志开关、CTR5C/DEV5C/EXPEED-B 默认值覆盖（`audit_boundaries.py` 清点；均不改基线） |

## 工具清单（`qemu-fr/tools/`）

### 构建与基础验收

| 工具 | 作用 |
| --- | --- |
| `gen_decodetree.py` | `fr30.cpu` → `insns{16,32,48}.decode`（含三重校验） |
| `install_into_qemu.py` | 幂等注入 QEMU 源码树并注册 `QEMU_ARCH_FR` |
| `wsl_build.sh` / `rebuild.sh` / `wsl_smoke.sh` / `wsl_probe.sh` | 一键构建、增量重编、烟雾测试与环境体检 |
| `check_phase1.py` | 无需 QEMU 源码树的静态自检 |
| `parity_baseline.py` / `parity_run.sh` / `parity_diff.py` | Oracle 黄金快照生成与 35 字段逐位比对 |
| `parity_checkpoints.py` / `parity_checkpoints.sh` | 13 个检查点回归闸门 |
| `parity_mnem.sh` / `mnem_parity.py` / `mnem_hist.py` | 指令分布直方图验收与统计 |
| `parity_seq.py` / `parity_pcs.py` / `parity_steps.py` / `parity_stepcmp.sh` | 逐条 PC 序列对齐与二分定位 |
| `parity_boot.sh` / `parity_audit.sh` / `parity_irq.sh` / `irq_baseline.py` | 启动桩、未映射审计与 12 项中断注入回归 |
| `gate_all.sh` | 70 维全量验收总入口（+1 `run_known_flaky` 已知非确定维度，不计通过；`TIER=SPEC/PARITY/BASELINE/STUB` 分层，`GATE_STRICT=1` 把 SKIP 判失败） |

### 语义差分与覆盖总账

| 工具 | 作用 |
| --- | --- |
| `coverage_ledger.py` | 汇总黄金执行与差分测试覆盖（当前 **168/168**） |
| `insn_diff.py` / `insn_diff.sh` / `insn_diff_negctl.sh` | 单指令差分（覆盖 **82/111** 条固件未执行指令，82 条 × 32 组 = **2,624 组**逐字段一致）与反向对照 |
| `branch_diff.py` / `ctrl4_diff.py` / `cop_diff.py` | 条件分支（**320/320 组**，21/21 条）、控制流四条（`jmpd/callr/callrd/inte`，64/64 组）、协处理器四条（32/32 组）差分 |
| `div_semantics_test.py` / `oracle_sem_test.py` / `oracle_infra_test.py` | 除法宿主测试（12,006 组）、手册语义定向（341/341）、Oracle 机器/设备层定向（108/108） |
| `audit_assertions.py` / `audit_assertions_selftest.py` / `audit_boundaries.py` | 探针断言静态审计：AST 扫描恒真/伪证据条件（`check(..., True)` / `or True` / 自比较 / `assertTrue(True)` 等）并给宽捕获 WARN，当前 96 个 `.py` 工具 PASS；负对照自测 13 坏/7 好样例；边界清点工具交叉核对 106 个 `D300_*` 设备变量与文档（8 个未文档化设备夹具 exit 0 观察模式，`--strict` 判失败） |
| `hw_edge_test.py` / `disp_regs_diff.py` | hw 设备边界与探针安全（23 项）、`d300_disp` 寄存器微差分（13/13） |

### 屏显与 Web 控制台

| 工具 | 作用 |
| --- | --- |
| `run-ui.sh` / `ui_session.sh` / `launcher_selftest.py` | 窗口/VNC 启动、`--vram` 与 `--op` 模式、WSL 会话管理与启动器自检（23/23） |
| `d300_view.py` / `d300_console.html` / `op_keymap.json` | Web 控制台（RFB 3.8 + live-cmd + 30 键相机 HUD + 状态化菜单映射：71 状态 / 768 绑定，MENU→相机菜单根屏，Setup 第 20 行版本 → 屏幕 266） |
| `parity_ui.sh` / `parity_ui.py` / `ui_shots.sh` | 6/6 菜单文本与 Oracle 对齐、5 状态像素闸门 |
| `gen_help.py` / `gen_font.py` | 生成 `d300_help.h`（79 条帮助链接）与 `font7x12.h` |
| `probe_ui_fb.sh` / `probe_vram_window.sh` / `probe_vram_vnc.sh` | 帧缓冲 `0x9F3E2B20` 绘制、窗口镜像与 VNC 端到端断言 |
| `probe_ui_ctx.sh` / `probe_ui_fb_src.sh` / `ui_gallery_pages.py` / `ui_contact_sheet.py` | 180 上下文真实屏幕回归、FB1/FB2 放大显示、三语 HTML 画廊与总览图（产物在 `results/analysis/screens/` 与 `artifacts/`） |
| `live_op_selftest.py` / `live_ui_selftest.py` / `test_d300_cam_qmp.py` | 实时菜单操作、Web 控制台 + 相机 HUD、QMP 复位回归 |
| `op_sim.py` / `op_selftest.sh` / `lang_blocks.py` / `probe_lang.sh` | 离线操作模拟、15 套界面语言表盘点与切换探针 |

### 外设、固件升级与按键探针

| 工具 | 作用 |
| --- | --- |
| `probe_cf.py` | `d300_cf` 单卡槽 CF/IDE 控制器 + 片上 DMAC 断言（gdbstub 52 项：IDENTIFY/PIO 读写/只读写拒绝/软复位/IRQ W1C 与 SER50 事件/写错误注入/DMAC 读写与 TC OK/`+0x117` DMA 完成/默认关闭对照） |
| `probe_natural_fat32.py` | 自然启动 800 tick 挂载 FAT32 CF 镜像断言（64 项：最小必需开关、4GB 只读/可写/`0x20` 负对照、64GB 大容量、原版 B3000111 padding/`free16` 缺陷对照、已初始化卡幂等挂载（日志+镜像逐字节）、关 DISPATCH/SER50 失败对照与 `0x84A2` 非挂载判据反例） |
| `probe_fw_update_full.py` | 固件升级全流程活体回归（12 项，另 `--flash-profile spansion_gl064a` 增 6s1–6s3 共 15 项：扫描/7MB 读包/CRC16/握手/ID+擦除+编程/收尾 EXPEED-B 帧/8MB 新镜像低 7MB 逐字节等于修改版源且上 1MB 全 0xFF/冷复位清 RAM 重启/新镜像 `-bios` 重启/无 `-bios` flash 镜像冷启动；含 D300_FLASH、D300_FLASH_BOOT、D300_COLD_RESET、D300_FW_PEER、D300_FW_DEV、D300_FW_STAGE） |
| `probe_flash_model.py` | Flash 模型命令/时序回归（**98 项**：原 54 项（CFI `0x98` 查询表/DQ5 失败锁存/上 1MB 记录区/旧 7MB 镜像迁移）+ DQ2/DQ6 翻转组合 6 项 + DQ3 扇区擦除计时 3 项 + 坏块擦写失败 7 项 + datasheet 时序 profile/分项时长/BLOCK64K 6 项 + **Spansion S29GL064A profile 22 项**（ID/CFI/别名解锁/扇区与 boot 扇区边界/整片擦/时序 profile/默认关负对照）；故障注入开关见环境表） |
| `probe_fw_update_negative.py` | 固件升级负路径/安全边界回归（**80 项**：缺文件/小写名/仅 B3000111、CRC 错 `0x125A42=0x879d`、大小/签名/版本异常、预检失败+正向对照；全用例 flash 零擦写 diff=0；支持 `--flash-profile spansion_gl064a`，Spansion 80/80 PASS） |
| `probe_fw_update_faults.py` | 升级故障/掉电回归（5 项：忙时序完整升级、擦除中断电 exit 42 且扇区已擦 0xFF、单字写失败 diff=2B、首扇区擦除失败须镜像 diff=0、CF 读错误 #3 返回 0x51 且未崩溃 fs=3；支持 `--flash-profile spansion_gl064a`，Spansion 5/5 PASS） |
| `probe_fw_update_ac50.py` | 真实 UI 任务 7 上下文整体执行 `0x17AC50`（**27 项**；另 `--flash-profile spansion_gl064a` 按 profile 切换期望并增 S1.16 共 **28 项**：无任何 ROM 替身，8MB flash 模型自然覆盖上 1MB 记录区；`0x17AC50`/`0x1203CC`/`0x14E614`/`0x14E5F0` 命中、终态 TCB7/真实栈、低 7MB 等于修改版源、记录区 `0x740000`/`0x750000` 各 24100B 与 `0x760000`/`0x770000` aa55 表落盘、擦除/编程日志序列、S1 镜像 `D300_FLASH_BOOT=1` 冷启动持久化复查） |
| `probe_ac50_vec25.py` | vec 0x25/0x27 完成事件自然入口（**33 项**：`D300_DISP_DONE_IRQ=1` 显示 16 次/DMA 12 次 kick→受理→W1C 应答全计数；ISR `0x042AD2`/`0x042C9E`、`0x1333AC`/`0x161802`/`0x21CB2C`/`0x1203CC`/`0x14E614`/`0x17AC50`/`0x146710` 命中；停 `0x9F58BF88`，8MB 镜像与记录区落盘；默认关对照仍阻塞 `wai_flg(4,0x20000000)` 且无 vec 0x25/0x27） |
| `probe_ac50_screen261.py` | 屏 261 回调 `0x248D66` 自然入口（**29 项**：屏上下文 `C=0x9F5BDA50`、任务 7 真实栈进入回调；16 次显示/12 次 DMA kick 全应答；`0x042AD2`/`0x042C9E`/`0x248D66`/`0x248E0C`/`0x1203CC`/`0x14E614` 命中；call `0x17AC50`→停 `0x9F58BF88`、8MB 镜像与记录区落盘；默认关对照阻塞 `wai_flg(4,0x20000000)`） |
| `probe_vec25_delay_dma.py` | 显示/DMA 完成延迟 + 辅助 DMA 通道（**56 项**：500us/100us 双延迟整链与 `wai_flg` 先阻塞后唤醒顺序、0us 零延迟回归无延迟日志；三块辅助 DMA `0x400F0000`/`0x401F0000`/`0x400B0000`+主通道经真实 vec27 ISR 各自的 flag 位与 W1C 应答；100ms 忙中重装合并/写 0 停机取消/`system_reset` 取消定时器；默认关对照零变化） |
| `probe_d442_event22_chain.py` | D442 bit5 自然置位链（**28 项**：`D300_CF_CIS22=1` 由 CF 模型 CIS 提供 tuple 0x22（默认关负对照 + 坏 payload 对照）→ `0x1A1B08→0x1A1C16→0x1A1CD8` 写 `0x843E=1` → 自然卡检 `0x15CD3A` 置 D442 bit5 `0x42→0x62` → 屏幕 266 预检 `0x17A71A=1` cond5 通过） |
| `probe_key_nav.py` | 物理按键事件 → UI 任务/菜单回调链路取证（**18 PASS / 0 FAIL + 15 条观测 INFO**，23 轮自然启动会话：打包点 `0x138A2C`/`DEE1`/`DEA4` 逐键一致；事件环入队/出队/等待/分派/屏幕外壳命中数与界面状态采样；默认关负对照） |
| `probe_key_nav2.py` | 按键导航阻塞溯源（**15 项**：sem14 对象已建无等待者、内核 sem 入口 0 命中、任务 7 TCB 字段重标定 waiptn=`0xA2A05E1C`、门控字节状态与写站点、按 OK 仍环未推进/界面无变化） |
| `probe_key_matrix.py` | 物理按键输入线与完整按键矩阵回归（**84 项**：原 23 项默认关负对照/固件 `0x137BE2→0x138A2C`/`D300_WATCH` 证明固件写入 + 61 项逐线位/mode2 组合/多键/键码表 ROM `0x26F56C` 逐项对照/消抖与采样时序/控制口回读） |
| `probe_aux_dma_writers.py` | 三块辅助 DMA 块写者/读者取证（**13 项断言 + 2 条观测 INFO**：自然启动零写者 `0x120CD4` 留痕、aux3 配置函数 `0x150DCE`/`0x150F66` reglog 命中、D 段真实 `+0x06` 武装+`+0x02` GO 与 aux1/2 `+0x02` 触发→状态位→vec27/flag→W1C 全序列；`+0x00` 仅保留兼容回退） |
| `probe_aux_dma_semantics.py` | 辅助 DMA 语义补全（**9 项断言 + 10 条观测 INFO**：aux1/2 通用助手 `0x132986`/`0x132B4A` 间接配置链与基址表 `0x1BC804`、aux3 描述符映射与寄存器序列、确证/推断位级语义分列、自然启动含 CF 挂载 reglog 命中全 0、C.1 真实序列置位 + C.2–C.4 `+0x00` 回退触发→flag→W1C 一致性） |
| `probe_ui266_entry.py` | 屏幕 266（Firmware-Version）菜单入口链回归（102 项：`0x1FB206→0x21C1D8→0x17A60E→0x17A71A`、`DEBB` bit5 置位、`D442` bit5=0 预检阻断/零升级 ATA、CB0 非零像素 25,818 渲染断言、自然 800 tick 忠实配置 cond1..4 通过且 cond5 唯一失败） |
| `probe_acpu_reset.py` | A-CPU 复位生命周期回归（**27 项**：TICK/UART1/UART3 定时器跨 `system_reset` 取消并重武装、寄存器/ FIFO 清理、复位后重新触发 IRQ；`D300_COLD_RESET=1` 清 d300-a 2 块 RAM 哨兵） |
| `probe_acpu_uarts.py` | A-CPU UART0/UART1/UART3 回归（7 项：UART0 无杂散 TX、UART1 `05 00`→`00 00` + vec `0x23` IRQ、UART3 初始 TDRE/BGR/SCR/ISR `0x000AD28E` + 4 字节逐字节 vec `0x24` IRQ） |
| `probe_reset_cpu.py` | CPU 复位/冷复位独立回归（16 项：默认复位 PC 回 `0x40000` + RAM 哨兵保留；`D300_COLD_RESET=1` 日志清 N 块 RAM + 哨兵清零 + 重新执行） |
| `probe_reset_devices.py` | 设备复位清理回归（26 项：EXPEED `bus_other`/端口影子清、CPU `call_count`/`call_seq_idx` 清、CF cmd/DMA 异步定时器不跨复位与 taskfile 复位） |
| `d300_ab_bridge.py` | 双 CPU（d300-a + d300-b）双进程启动与 AF_UNIX 帧总线桥接骨架（`--uart-a`/`--uart3-a` 挂 UART 到总线；默认 smoke 验证 `0x0ACFA0` 帧编解码/坏校验负对照；`--byte-mode` 无真实流量时返回 rc=2 `INCOMPLETE [NO_REAL_AB_TRAFFIC]`） |
| `probe_ctr5c_ipc.py` | B-CPU CTR5C IPC 帧口/逐字节 RX 回归（**15 项**：socket 整帧 TX/RX、负对照、日志、B3000111 向量表 vec 0x1B/0x20/0x2D、原生 `0x12FDB4` 状态机 3 例、byte-mode RX `0x5a`→EVT `0x60/0x61` 读回 3 例） |
| `probe_r3_a_dispatch.py` | A 侧 0x44 请求调度 Round 3 探针（**13 PASS + 46 INFO**：`D300_A_DISPATCH` 开/关 mtree、vec 0x3F/FR-DISP 计数、Task 1 `0x08133A` 首命中、TCB/curr_tcb/跑飞判定、诊断注入对照） |
| `probe_r3_key_gate.py` | 按键 T19/T22 门控 Round 3 探针（**6 PASS + 67 INFO**：idle/按 OK 两轮 D09B/A0284/TCB 采样、8 处 T22 调用者与 T19 闸门命中） |
| `probe_r3_b_flag6.py` | B 侧 flag6 等待位/门控 Round 3 探针（**3 PASS + 15 INFO**：7 任务 waiptn 快照、vec 0x1E/0x1F/0x27 受理计数、C61C 位状态） |
| `probe_r3_dormant_sites.py` | 11 个 dormant 任务启动站点 Round 3 探针（**4 PASS + 49 INFO**：TCB 状态、候选 sta_tsk/入队站点命中统计） |
| `analyze_r3_a_entry.py` | A 任务 1 入口/位图静态扫描工具（`refs`/`callers`/`bitmap`/`table`/`disasm`，复用 `emu/fr_emu.py` 解码） |
| `probe_r4_a_task1_chain.py` | A 侧 Task 1 调度链 Round 4 探针（**17 PASS + 90 INFO**：关/开 dispatch 与 3.0s 长观测、入口 ±120 步窗口、`wai_flg` 阻塞点、TCB 字段/状态写者） |
| `probe_r4_a_task8.py` | A 侧任务 8 创建链 Round 4 探针（**20 PASS + 90 INFO**：5 场景 9 个链上 PC 命中、位图/TCB、vec 受理、跑飞判定、负对照） |
| `probe_r4_t19_chain.py` | T19/T22 阻塞链 Round 4 探针（**10 PASS + 130 INFO**：idle/按 OK 两轮 25 站点命中、T5/T7 状态字、门控字节快照） |
| `probe_r4_ser50_edge.py` | SER50 0x104 bit4/5 边沿中断 Round 4 探针（**15 PASS + 22 INFO**：开/关/无刺激/bit4/bit5/复位五案例 vec 受理、ISR 入口、C61C/读回、残留判定） |
| `probe_r5_a_flag3.py` | A 侧 flag3 门控 Round 5 探针（**18 PASS + INFO**：flag3 对象/位模式字/set_flg 站点、Task1→Task5 信箱链命中、缓冲 `0x3FE56=0x2000`、TCB/终态；Windows WSL 既有 `build-fr` 实跑） |
| `probe_r5_a_vec13.py` | A 侧 vec 0x13/0x14/0x19/0x1A Round 5 探针（**29 PASS + 54 INFO**：6 场景 负对照/自然 vec0x2B/四向量注入，受理、跳板、默认桩、回调/槽、终态） |
| `probe_r5_aux_dma.py` | 辅助 DMA Round 5 探针（**12 PASS + 16 INFO**：静态链/调用者、`0x401C0000+0x78` 纠正、5 自然配方会话已启动但观测未接线） |
| `probe_r5_ser50_bit3.py` | SER50 C61C bit3 校准 Round 5 探针（**9 PASS + 15 INFO**：`EDGE_MS=151` 下 A 负对照、C=0x08/ISR `0x12D710`/STS104 0x5F、D=0x04/ISR `0x12D7E6`/0x6F） |
| `probe_r11_uart86_writers.py` | R11 断点探针（**3 PASS**：`0xA6804` 写 5、`0xA680A` 写 0、读回 0x0005，证明 0x86 是 UART1 +6/+7） |
| `probe_r11_odd_state.py` | R11 全 0x55 流探针（**3 PASS**：`0x3FF98=0x55`、`0x3FE64=0x0055`、flag3/bit7 未置） |
| `probe_r11_odd_rx.py` | R11 奇数流注入辅助（24×0x55 日志） |
| `probe_r12_uart_rearm.py` | R12 静态断言（**11 PASS**：`0x8f=0` 关使能、`0x8f=0x0c` 清 FIFO/pending、阈值 2、borl #1/#2 重武装、槽 `0x3F054=0xA6A1A`、vec `0x1E` ISR 0x080C52、`wup_tsk(5)`） |
| `probe_r12_cycle7.py` | R12 受控替身七轮闭环（**18 PASS**：7 次真实 RX IRQ、7 次 `0xA652A`、7 次 r8++、置 bit7、命中 `0xA63E2 set_flg(3)`、flag3=0x2000、T5/T1/T6 脱离 WAITING） |
| `probe_r12_rx_stall.py` | R12 反证：仅慢速 UART 流无 vec `0x1E` 时 12 对字节只 1 次 RX IRQ、T5/T1/T6 WAITING、bit7/flag3=0（**6 PASS**） |
| `probe_r13_d592_natural.py` | R13 自然闭环（**8 PASS**）：`D300_A_D592=1` 器件 7 次 vec `0x1E` + 7 次真实 UART1 RX IRQ → `0x3FF99=0x80`、`flag3=0x2000`、Task1 state 0；Task6 仍 WAITING 0x780 |
| `probe_r10_handler_bp.py` | R10 断点探针（**7 PASS**：`0xA6938` 读 `0x86`→`0xA694A` 写 `0x3FF98`，`r0==r13`；门 `0xA64C8` 现场采样；不进 `0xA64E2`） |
| `probe_r10_watch_src.py` | R10 `D300_WATCH=0x86` 探针（PASS：A 侧 boot+UART1 对 `0x86` 0 写；`0x86` 为共享/异步状态） |
| `probe_r9_task5_gate.py` | R9 Task5 门静态探针（**11 PASS**：`0xA638C btsth#8`、`0xA64E2 borh#8`、`0xA64C8 btstl#1`、`0xA694A stb`、`0xA6700 borh#2`、`0xA6978 borh#4`、`0xA6452 btstl#12`） |
| `probe_r8_wup_bp.py` | R8 断点探针（**9 PASS + 2 INFO**：Z0 断点 `0x080D8A`→`0x0A6960`、ISR 时槽 `0x3F074=0x000A6938`、唤醒后 `set_flg(3)` 未达、T5/T1/T6 WAITING、flag3/4=0、终态 idle） |
| `probe_r7_task6_callback.py` | R7 Task6/wup 回调槽探针（**9 PASS + 1 INFO**：Task6 `wai_flg(4,0x780)`/flag4 队列、槽 `0x3F074` 指向 wup 处理函数、UART1 RX IRQ vec 0x23 受理进 `0x080D8A` 后 T5/T6/T1 仍 WAITING、flag3/4=0、终态 idle） |
| `probe_r6_task5_wait.py` | R6 Task5 处理链卡点探针（**10 PASS + 2 INFO**：`0xA6810 slp_tsk` 命中、栈保存 PC `0x0A6812`、`wup_tsk(5)` 六站点 0 命中、T5/T6 TCB 状态与 Task6 等待掩码 `0x780`、终态 idle） |
| `probe_r5_t7_flag12.py` | T7 flag12 Round 5 探针（**12 PASS + 62 INFO**：静态等待位/置位站点、idle/按 OK 下 T19/T22 TCB、站点命中、位图/watch） |

<details>
<summary><b>展开全部外设与逆向探针脚本</b></summary>

| 工具 | 作用 |
| --- | --- |
| `probe_natural_boot_18.sh` | 自然启动 18/29 任务与 SER50/DUAL60 断言 |
| `probe_dual60.sh` / `probe_dual60_dev_natural.sh` / `probe_84a2_natural.sh` | `d300_dual60` 与 `0x84A2` 自然链路验证 |
| `probe_dev5c.sh` / `probe_disp.sh` / `probe_done.sh` / `probe_lcd.sh` | 外设模型开/关对照断言 |
| `probe_expeed.sh` / `probe_vec1b.sh` / `probe_ser50_reply.sh` / `probe_ser50_hw2*.sh` | EXPEED GPIO、vec `0x1B` 四方裁定与 SER50 应答对照 |
| `probe_unlock_natural3.sh` / `probe_unlock_long.sh` / `probe_unlock_repeat.sh` | vec `0x2C` 唤醒对照与长跑 |
| `probe_record_chain.sh` / `probe_record_writer.sh` | 记录链门控与写者 A/B 对照 |
| `probe_call_ui.sh` / `probe_call_ui_fb.sh` / `probe_key_evt.sh` | 伪调用 UI 绘制入口与按键事件注入探针 |
| `probe_a3_branch.py` / `a3_negctl.sh` / `a3_accept.sh` / `find_taken_branch.py` | 被取条件分支上的中断返回（A3）验证 |
| `probe_ps_at_pc.sh` / `probe_idle_ps.sh` / `probe_read_pcs.sh` / `probe_4004.sh` | PS 采样、批量 PC 计数（含阳性对照）、`0x4004` 依赖测试 |
| `probe_bit_reg.sh` / `probe_bit27_reg.sh` / `probe_bit27_reg2.sh` | `wai_flg` 与 bit27 分派寄存器探针 |
| `capture_disp_init.sh` / `scan_mem_writes.sh` / `scan_unmapped.sh` / `replay_sdram.py` | 显示控制器初始化抓包、帧缓冲扫描与 SDRAM 回放 |
| `fb_color_analysis.py` / `sweep_ctx.py` / `sweep_vectors.sh` / `tasks_dump.py` | 8bpp 色彩分析、候选上下文扫描、向量表实测与任务表导出 |
| `device_sensitivity.py` / `trace_stats.py` / `trace_window.py` / `hot_pcs.py` / `count_log.py` / `dbg_wait500.sh` / `try_exp26.sh` / `k23.sh` | 敏感性矩阵、轨迹聚合、热点分析与复现基线 |

</details>

## 关键逆向结论

### 显示子系统与帧缓冲（`0x40040000` / `0x9F3E2B20`）

- **早期启动阶段不画帧**：在 10M 步自然启动内（不调用 UI 绘制函数），CPU 不会往 SDRAM 或 `0x9F3E2B20` 写入 640×480 帧缓冲；`0x40020000`（DMA）仅被写入 4 个 0。
- **调用 UI 入口即可渲染真实像素**：经 `0x1FB206` 配合真实上下文 `C`（如 `0x9F5BDD30`、`0x9F5B6ED0` 及扫出的 **180 个上下文**）调用 12M 步后，固件会将真实的 640×480 8bpp 菜单画面写入 **`0x9F3E2B20`**，`d300-ui` 的 `vram` 模式可直接镜像显示并支持实时操作。
- **显示控制器初始化**：`0x14C07E` 向 `0x40040000` 写入 270 笔 / 266 个地址（`+0x14/+0x16` = 640×480、`+0x24/+0x26` = 640×320、`+0x8C4/+0x8C6` = 720×480、`+0x11C/+0x11E` = 480×640 竖构图）。`d300_lcd.c` 在 `D300_LCD=1` 时记录并回读这些寄存器，页脚显示 `fw 640x480`。
- **位串行通路**：`0x70000000`（EXPEED 通道 A/B）与 `0x50000000` 均为命令通道；`reg 0x26` 试过 7 种应答行为完全一致，属心跳查询。
- **避坑**：`reglog` 需配合 `-d unimp -D` 才输出；`d300_watch` 已修复 `valid.max_access_size=4`（此前 2/4 字节访问会被静默丢弃）。

### CF/IDE 控制器与 FR30 片上 DMAC（`0x60000000` / `0x61000000` + `0x0DC0` / `0x0DE0`）

- **单一 CF 卡槽**：D300 实际只有 **一个** CompactFlash 卡槽（Type I/II），对应 `0x60000000`（`0x4000` B，可挂 `D300_CF_IMG`）；`0x61000000` 是同一控制器的第二 MMIO 窗口，D300 未接线、无第二卡槽，模型恒报空槽（`+0x100` 读回 `0x80`，不接受镜像）。槽位控制/状态兼容 `dual60`：`+0x100` 卡状态默认 `0x2C`，`+0x103` CF IRQ 状态（**W1C**：bit2 `0x04`=命令/DMA 完成、bit3 `0x08`=CD 变化）、`+0x104` DMA 触发、`+0x109` 槽复位、`+0x10A` bit0 CF IRQ 使能（→ `d300_ser50_post_event(ch)` → `vec 0x2C`，事件字节 `0x6B000034`）。
- **ATA taskfile**：Memory 模式 `+0x2000..+0x2007`（DATA/ERR/SECCNT/LBA0-2/DEVHEAD/CMD-STAT）与 `+0x200E`（AltStatus/DevCtl），I/O 模式别名 `+0x0200..+0x0207` / `+0x020E`；支持 `0xEC` IDENTIFY、`0x20/0x21` READ SECTORS、`0x30/0x31` WRITE SECTORS、`0xEF/0x91/0xE7/0xE0/0xE1` 等命令；未知命令返回 `ERR|ABRT`，`AltStatus` bit2 上升沿软复位。只读模式（`D300_CF_RW=0`）写命令直接返回 `ERR|ABRT`（状态 `0x51`），并置 `+0x103` bit0 错误位；每条新 ATA 命令清除上一笔 DMA 错误锁存。
- **写错误注入**：`D300_CF_ERR_ON_WRITE=n`（配 `D300_CF_RW=1`）令第 `n` 次写命令返回 `ERR|ABRT`、`+0x103` bit0 置位且不落盘，后续写恢复正常。
- **FR30 片上 DMAC**：`0x0DC0`（卡槽）/ `0x0DE0`（无卡第二通道），每通道 `0x20` B：`+0x00` 方向/模式（`0x0123` 读 / `0x0213` 写）、`+0x04` 控制兼启动（bit15 使能，完成后自动清零：`0x81A5→0x01A5` / `0xD0AD→0x50AD`）、`+0x08` 外设端口、`+0x0C` SDRAM 地址、`+0x18` 字节数；DMA 完成后 `+0x02` u16 置 `0x2000`（bit13 TC OK，固件 `0x1A4790` 轮询）；`0x0123` 读时 `+0x08` 外设端口 / `+0x0C` SDRAM 目标，`0x0213` 写时 `+0x08` 为 SDRAM 源 / `+0x0C` 外设 FIFO；读/写完成 ATA 状态均为 `0x58`（固件 `0x1A4320` 轮询），写 `+0x117` 非 0（或仍有 DRQ/上次 DMA 出错）→ 成功置 `+0x103` bit5 `0x20`（DMA OK）、状态回 `0x50`，失败置 bit0 `0x01` + `ERR`；同时 SER50 事件 + FR30 DMAC TC IRQ `vec 0x3C`/`0x3D`（level `0x08`）。`D300_CF_ASYNC=1` 时上述 IRQ 经虚拟定时器延迟 `D300_CF_DELAY_US` 投递。
- **安全默认**：`D300_CF` 默认关闭（不影响 35/35 黄金路径）；`D300_CF_IMG` 默认只读，需 `D300_CF_RW=1` 才允许写盘；`D300_CF_ASYNC`/`D300_CF_ERR_ON_WRITE` 默认关闭。

### 真机 PTP 探测（Bootloader 边界）

在真实 D300（V1.10）上的全量探测见 [results/ptp_probe_report.md](results/ptp_probe_report.md)：

- 设备使用 PTP 1.0（PIMA 15740:2000）编号，自报 **44 条命令 / 13 个事件 / 21 个属性**（与构造函数 `0x16BC7E` 遍历 `0x1CA028`/`0x1C9F78`/`0x1C9F50` 的结果逐条同序一致）。
- 静态表 `0x1CADB0`（`0x90E8–0x90F8`，16 条）不在能力表内，真机传输层直接 stall；全空间未发现读内存命令，因此 `0x00000000–0x0003FFFF` Bootloader 无法通过 USB-PTP 读取。
- 详情及权限门 `0x9F59EE68` 追踪见 [qemu-fr/docs/gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md)。

## 文档索引

| 位置 | 放什么 | 从哪里开始看 |
| --- | --- | --- |
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | 工程交接与逆向专题：显示控制器、EXPEED 链路、指令覆盖、设备验收、RealOS 调度长文 | [`code-review-handover.md`](qemu-fr/docs/code-review-handover.md) §9 逐轮交接 · [`realos-dispatch.md`](qemu-fr/docs/realos-dispatch.md) |
| [`docs/`](docs/README.md) | 阶段文档与升级链归档：CF 文件 I/O 与升级检测链、自然启动到 CF 卡检、`B3000112` diff 审计、早期 frbox 长文 | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) |
| [`results/analysis/`](results/analysis/README.md) | **120 篇专题报告**（`*.md`，主索引见其 README）+ **屏幕画廊** [`ui_gallery.html`](results/analysis/ui_gallery.html)（180 张真实固件屏，三语）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志） | [`results/analysis/README.md`](results/analysis/README.md) 主题索引 |
| [`results/`](results/README.md) | 顶层真机 PTP 探测（[`ptp_probe_report.md`](results/ptp_probe_report.md)）、RealOS 活跃统计、历史 `frbox/` 存档 | [`results/README.md`](results/README.md) |
| 根目录 | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) 已知问题 · [`BUILD.md`](BUILD.md) 早期 Python 线构建存档 · [`data/README.md`](data/README.md) 固件说明 · [`emu/NOTICE.md`](emu/NOTICE.md) 许可证 | — |

> 报告里提到截图/JSON 时使用新路径：`results/analysis/screens/<名字>.png`、`results/analysis/artifacts/<名字>.json`（生成脚本 `ui_gallery_pages.py` / `ui_contact_sheet.py` / `live_op_selftest.py` / `live_ui_selftest.py` / `launcher_selftest.py` / `lang_blocks.py` 的默认输出位置已同步）。

## 合规与延伸阅读

- `data/B3000112.bin` 为 **D300 1.12B 修改版固件**（64GB FAT32 修复 v3，SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`），发布与下载见 **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**；文件说明见 [data/README.md](data/README.md)。
- `data/A3000111.bin`、`data/B3000111.bin` 为尼康公司固件镜像（当前仓库历史中已包含，提交 8cdb101），仅用于兼容性分析；如需对外分发请先移除；`emu/fr30.cpu` 与 `emu/fr30-opc.c` 来自 GNU binutils（GPLv3，见 [emu/NOTICE.md](emu/NOTICE.md)）。`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 延伸文档：[qemu-fr/README.md](qemu-fr/README.md)（阶段 1/2 工程细节）· [qemu-fr/docs/README.md](qemu-fr/docs/README.md)（工程专题索引）· [qemu-fr/docs/display-controller.md](qemu-fr/docs/display-controller.md)（显示控制器档案）· [qemu-fr/docs/gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [results/README.md](results/README.md) · [results/analysis/ui_gallery.html](results/analysis/ui_gallery.html)（屏幕画廊）· [results/ptp_probe_report.md](results/ptp_probe_report.md) · [docs/README.md](docs/README.md) · [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [`BUILD.md`](BUILD.md)（历史存档）。