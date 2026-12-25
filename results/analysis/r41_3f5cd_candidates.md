# R41-A — 0x3F5CD=0x06 的 5 个非立即数候选写者：函数/调用者/相交性与既有 trace 回放

- 轮次：Round 41-A（窄单问，承接 R40-A §3 遗留）
- 日期：2026-12-26
- 探针：`qemu-fr/tools/probe_r41_3f5cd_candidates.py`
- 工件：`results/analysis/artifacts/r41_3f5cd_candidates/r41_3f5cd_candidates.json`
- 计数：**18 PASS / 0 FAIL / 18 INFO / 13 STATIC**（真实运行退出 0；`py_compile` 通过）
- QEMU 动态运行：**0 例**（纯静态反汇编 + 既有工件/快照回放；R40 已用 1 例 15M 步窗口复跑，未见 `0x3F5CD` 变值写，本轮无新的动态依据，不再长运行）
- 基线：固件 A `data/A3000111.bin`（基址 0x80000）、固件 B `data/B3000112.bin`（基址 0x40000）
- 边界：只读静态反汇编与既有工件回放；诊断激励（RLT50/TICK2/手工 UART3/poke/影子区）下的观测不等同自然启动、真机时序或真机行为；**未刷写机身固件**，不改 C/H、不重建、不下载、不做 git 写操作。

## 1. 结论先行（按证据分级）

### 1.1 静态可证
1. R40-A 缩小的 5 个非立即数候选在 A 段译码流中全部存在，且全部为 `stb` 直写 `0x3F5CD`（探针 PASS×10）。按源寄存器生产者与帧形态再分三类：
   - **载荷缓冲直取长度（loaded，源 `0x3F4C8`）**：`0x089E8E`、`0x089F50`、`0x08AEEC` —— 例程内引用载荷源缓冲 `0x3F4C8`，由 `ldub` 取字节写入长度字段 `0x3F5CD`。
   - **读改写（read-modify-write）**：`0x089CFE` —— 例程内先 `ldub` 读回 `0x3F5CD`（`0x089CF6`），`add2` 后写回 `0x3F5CD`。
   - **算术合成（computed）**：`0x08859E` —— 源 `r0` 由 `sub`/`add2` 在 `0x3F7C8` 族字节上合成，不直接来自载荷缓冲。
2. **与 TX 读者链无静态相交**：候选函数入口集合 `{0x0884FE, 0x089CF2, 0x089E6E, 0x089F0A, 0x08AEB4}` 与 TX 读者链函数入口集合 `{0x0ACDC0, 0x0ACE4E, 0xACEF6, 0xACFA0}` 无同名交集；两侧之间相对 `call` 直接相交为 **0**（探针 PASS×2）。两侧只通过共享低 RAM 字段 `0x3F5CD`（长度）/`0x3F4C8`（载荷缓冲）间接相连：RX/处理侧写字段 → TX 组帧侧读字段。
3. **既有工件/快照回放：动态命中 0**。保留工件不含逐步指令 trace（R31 `keep_trace=False`）；`ctx_*.raw` 为 RAM 快照、`ctx_*.json` 为单步 pc/寄存器快照；watch 事件仅含 `watch_pc/insn_pc`。在全部工件 JSON 的 `watch_pc/insn_pc` 与 ctx 快照 `pc/stop_pc` 中，5 个站点及所在函数入口 **n=0 命中**；其余 19 条为 r29/r30/r31/r40 静态普查引用，不是执行事件。
4. TX 读者链锚点复核（R37 回放）：`0x4184F` 共 4 笔写，变值写仅 1 笔 `00→06 @step 153,295,156`，`watch_pc=0x000ACF2A`；`06` 由 `0x0ACF26 ldub r0,[r4]`（r4=`0x3F5CD`）读出后拷入 TX 描述符（探针 PASS×3）。

### 1.2 推断（未实证，标注）
- 三个 loaded 站点形态与 **RX/帧解析侧把载荷字节提取为长度字段** 的路径一致；其中 `0x089F50` 还在 `0x3FC90` 构建描述符并两次发 SWI `int 0x40`，`0x08AEB4` 读 `0x3F114` 后调子过程 `0x8CF1A`。但**静态不能证明哪一个专门/仅服务 cmd 0x20**，也不能排除它们服务其它变长命令。
- `0x089CFE`（读改写）与 `0x08859E`（算术合成）与载荷长度提取路径的相关性弱于 loaded 三站点。

### 1.3 遗留（未闭环，不编造）
1. 三个 loaded 站点中哪一个在 cmd 0x20（或其它变长命令）下实际把 `0x3F5CD` 置成 06：静态不可判定，既有 trace 未命中。
2. `0x89CF2`/`0x89E6E`/`0x89F0A`/`0x8AEB4` 经哪张调度表/向量/回调槽间接进入：`0x89CF2` 被载入回调槽 `0x3F048`（`0x0883B4`、`0x0897A4`）；`0x89E6E`、`0x89F0A` 出现在 ROM 描述符表 `0x0E3C60/0x0E3C84`；`0x8AEB4` 的入口引用未回收。
3. `0x08859E` 算术合成差值的原始来源字段（`0x3F7C8` 族）语义未还原。
4. 寄存器间接、基址不可回收的写站点仍未覆盖，本候选清单为**下界**（R40 实跑 boot 早期同值写 `0x080518` 即属此类，不在本清单）。

## 2. 五个候选站点逐条静态还原（A 段，`stb` → 0x3F5CD）

| 站点 PC | 源 | 生产者 | 所在帧（入口..收尾） | 帧内低 RAM 槽 | 形态判定 |
|---|---|---|---|---|---|
| 0x08859E | r0 | computed：`add2@0x08859C`，前序 `sub@0x08859A` | 0x0884FE..0x0885A4（stm1/ret） | 0x3F4C8, 0x3F5CD, 0x3F5D5, 0x3F7C6, 0x3F7C8, 0x3F7C9 | 算术合成（弱旁证） |
| 0x089CFE | r0 | computed：`add2@0x089CFC`，先自读 0x3F5CD@0x089CF6 | 0x089CF2..0x089D3A | 0x3F10C, 0x3F5CD | 读改写（弱旁证） |
| 0x089E8E | r0 | loaded：`ldub [r6]@0x089E88`，r6=0x3F4C8 | 0x089E6E..0x089EAA | 0x3F4C8, 0x3F5CD | 载荷直取长度（旁证） |
| 0x089F50 | r0 | loaded：`ldub [r4]@0x089F4A`，r4=0x3F4C8 | 0x089F0A..0x089F7E（enter/leave） | 0x3F4C8, 0x3F5CD, 0x3FC90 | 载荷直取长度（旁证） |
| 0x08AEEC | r9 | loaded：`ldub [r5]@0x08AEE6`，r5=0x3F4C8 | 0x08AEB4..0x08AF38（enter/leave） | 0x3F114, 0x3F4C8, 0x3F5CD | 载荷直取长度（旁证） |

### 2.1 触发条件与帧上下文（静态线索，非执行断言）
- **0x08859E**：帧前序为 `btstl` 位测试链（r0xb bit1/2/4），各分支 `call:d` 后置 `i8=6/7/8/9` 命令码；写点前 `0x088592 ldub[0x3F7C8]→r0`、`0x088594 ldub[r9]→r1`，`0x088596 ldi:20 r12=0x3F5CD`，`sub` + `add2` 后写回。属 0x882EC 调用族下的状态/命令处理块，非 boot 初始化。
- **0x089CFE**：`0x089CF2 ldi:20 r4=0x3F5CD` → `0x089CF6 ldub r0,[r4]` → `0x089CF8 ldi:20 r5=0x3F10C` → `add2` → `0x089CFE stb r0,[r4]`；随后 `0x089D00 ldub r0,[r4]` 并与 0/1 比较分支。回调槽注册见 §3.2。
- **0x089E8E**：`0x089E6E ldi:20 r6=0x3F4C8`，序次 `ldub[r6]` 字节拼装 `r5`（`lsl2/lsl/or`），`0x089E88 ldub r0,[r6]` → `0x089E8A ldi:20 r7=0x3F5CD` → `0x089E8E stb r0,[r7]`；后接 `0x3F5CD` 读回与比较循环。
- **0x089F50**：`enter@0x089F0A`，`r6=0x3FC90`（描述符）、`r4=0x3F4C8`；把载荷字节拼装成 `sth` 描述符字段，`0x089F4A ldub r0,[r4]` → `0x089F4C ldi:20 r12=0x3F5CD` → `0x089F50 stb r0,[r12]`；其后两次 `int 0x40`（SWI）。
- **0x08AEEC**：`enter@0x08AEB4`，`r5=0x3F4C8`、`r10=0x3F114`；`cmp r4,1` 分支门控，解析循环内 `0x08AEE6 ldub r9,[r5]` → `0x08AEE8 ldi:20 r12=0x3F5CD` → `0x08AEEC stb r9,[r12]`；其后 `call:d 0x8CF1A`。

## 3. 调用者 / 调度链回收（A 段，B 段 0 命中）

### 3.1 直接相对 call 回收
| 候选入口 | 直接 call 站点（rel12） | 所在调用帧 |
|---|---|---|
| 0x0884FE | 0x08830A、0x08835A | 0x0882EC..0x088360 |
| 0x089CF2 | 无 | — |
| 0x089E6E | 无 | — |
| 0x089F0A | 无 | — |
| 0x08AEB4 | 无 | — |

### 3.2 入口地址载入（ldi:20/32）与 ROM 32 位指针
| 候选入口 | ldi 载入入口站点 | ROM 指针 A | ROM 指针 B |
|---|---|---|---|
| 0x0884FE | 无 | 无 | 无 |
| 0x089CF2 | 0x0883B4、0x0897A4 | 无 | 无 |
| 0x089E6E | 无 | 0x0E3C60 | 无 |
| 0x089F0A | 无 | 0x0E3C84 | 无 |
| 0x08AEB4 | 无 | 无 | 无 |

- `0x0883B4`/`0x0897A4`：`ldi:20 r0=0x89CF2` 后 `ldi:20 r12=0x3F048`、`st r0,[r12]`，即把 `0x89CF2` 注册进回调槽 `0x3F048`；运行期经该槽间接派发（与 R36 `0x3F040` 回调槽同型，具体槽读取点本轮未回收）。
- `0x0E3C60`、`0x0E3C84` 位于 ROM 描述符表 `0x0E3C5C..0x0E3C88` 族（控制字 `0x415xxxxx` + 处理程序指针对）；`0x89E6E`、`0x89F0A` 为表内处理程序项。
- `0x08AEB4` 既无直接 call、也无入口载入或 ROM 指针，入口回收为**不可判定**（可能经寄存器传递/另一张表进入）。

### 3.3 与 TX 读者链相交性
TX 读者链站点帧归属：

| 读者站点 | 所在帧 | 帧内槽 |
|---|---|---|
| 0x0ACE44（写 0x4184E 命令号） | 0xACDC0..0xACE46 | 0x3F8C6 |
| 0x0ACE7C（读 0x4184E） | 0xACE4E..0xACEA4 | — |
| 0x0ACF22 / 0x0ACF26 / 0x0ACF2A（读 0x3F5CD → 写 0x4184F=06） | 0xACEF6..0xACF98 | 0x3F4C8, 0x3F5CD |
| 0x0ACFB0（读 0x4184E） | 0xACFA0..0xACFC0 | 0x3F4C8, 0x3F5CD |

- 候选帧与读者帧**无同名入口**；候选帧内部相对 call 目标无一落入读者帧入口，读者帧内部相对 call 目标无一落入候选帧入口（`cross_direct_calls=[]`）。
- 静态结论：两侧不在同一调用帧、也不经直接 call 相连；耦合点是共享 RAM 字段 `0x3F5CD`/`0x3F4C8`。读者帧入口 `0xACEF2` 侧 R38 已记直接 call=0、ROM 指针=0，同样走间接调度。

## 4. 既有 trace / 工件回放（A3）

- **工件扫描范围**：`results/analysis/artifacts/**/*.json`（递归）、`/home/poohfch/d300work/ctx_*.json`（`pc/stop_pc` 整数快照）、`gate_*.log`/`ctx_*.log`（文本旁证）。
- **动态命中**（`watch_pc`/`insn_pc`/快照 `pc` 等于站点或函数入口）：5 站点 + 5 入口 **n=0**。
- **静态提及 n=19**：来自 r29_flag9_upstream、r30_flag9_tail_bit7、r30_task8_nextgate、r31_task8_tail、r40_3f5cd_writer 的静态普查字段（`addr/fn/func/pc`），均非执行事件。
- **可回放性限制**：保留工件无逐步指令 trace；ctx `.raw` 为 RAM 镜像、`.json` 为单步快照；watch 记录无读事件。因此本轮**无法**给出某站点的命中 step、寄存器或触发时序。
- R40 受控实跑（1 例，14,998,761 步，`truncated=False`，watch `0x3F5CD` len=1）仅 1 笔 boot 早期同值写（step 11577，`0x00080518`，00→00），变值写 n=0；该 boot 站点不在本 5 候选清单内。

## 5. 对三问的回答

1. **5 个候选各自所属例程与触发条件**：见 §2.1。三个 loaded 站点在帧内直接引用载荷缓冲 `0x3F4C8`，属 RX/帧解析形态；`0x089CFE` 为读改写；`0x08859E` 为算术合成。均非 boot/早期初始化；具体命令分支门控条件静态不可判定。
2. **能否连到 cmd 0x20 变长帧处理路径**：静态上**没有**与 TX 组帧读者链（`0x0ACE44/0x0ACF26/0x0ACF2A`）的同函数或直接 call 相交；仅有共享字段 `0x3F5CD`/`0x3F4C8` 的间接耦合。三个 loaded 站点的形态与“RX 侧从载荷缓冲取长度”相容，但**不构成 cmd 0x20 专属证据**；RMW 与算术合成站点旁证更弱。
3. **既有自然运行 trace 是否命中**：既有工件/快照中动态命中 **0**；无保留逐步 trace 可进一步回放，相关命中计数/step/寄存器记为**不可用**（不编造）。

## 6. 计数与产物

- 探针：`PASS=18 FAIL=0 INFO=18 STATIC=13`；`py_compile` 通过；真实运行退出码 0。
- QEMU 例数：**0**；仿真步数：0；trace_limit：N/A；truncated：N/A。
- 工件规模：≤1MB（候选/读者/提及清单截断前 50 条 + total）。

### 交付路径（WSL 绝对路径）
- 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r41_3f5cd_candidates.py`
- 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r41_3f5cd_candidates.md`
- 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r41_3f5cd_candidates/r41_3f5cd_candidates.json`

## 7. 复核工件引用
- R40-A：`results/analysis/r40_3f5cd_writer.md`、`artifacts/r40_3f5cd_writer/r40_3f5cd_writer.json`（15 处可回收写者、5 个非立即数候选）
- R39-B：`results/analysis/r39_byte06_src.md`、`artifacts/r39_byte06_src/r39_byte06_src.json`
- R38-B：`results/analysis/r38_proto_byte06.md`、`artifacts/r38_proto_byte06/r38_proto_byte06.json`
- R37-C：`artifacts/r37_proto_window_fullwatch/r37_proto_window_fullwatch.json`（0x4184F=06 回放）
- R27 §2.7、A↔B IPC 静态审计 §1.2.4（cmd 0x20 变长特例：`len=u8[0x3F5CD]`、`src=0x3F4C8`）

## 8. 清理情况
- 本轮 `/tmp` 临时探索脚本（`/tmp/explore*.py`、`/tmp/insp41.py`、`/tmp/probe_r41.py`、`/tmp/r41_run.log`）已删除；本轮探针 `probe_r41_3f5cd_candidates` 对应的 `.pyc` 已从 `qemu-fr/tools/__pycache__/` 清除。
- 未创建 `/home/poohfch/d300work/r41_*` 工作目录；保留 `B3000112.bin`、`ctx_*.raw`、`gate_*.log` 及其余轮次既有工件。
- 同目录下其它 R41 探针（`probe_r41_1a221e_trigger.py`、`probe_r41_slot3f040_watch.py`）及全部 `_scratch_r41_*.py` 为并行子任务产物（时间戳晚于/跨越本轮，仍在产出），本轮未删除、未改动，避免破坏在途工作。
