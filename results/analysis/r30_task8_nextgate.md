# Round 30-B：Task8 链 nextgate —— 0x3F8D0 bit1 置位者 / 多帧阻塞 / 位图位语义 / 0x0A156C 槽注册

- 日期：2026-12-25（CST）
- 固件：`data/A3000111.bin`（A 段基址 0x80000，TBR 0xFFC00，大端，只读）
- 探针：`qemu-fr/tools/probe_r30_task8_nextgate.py`（自包含，复用 R27/R29 的 Gdb/base_env/free_port/Hmp 框架与 trace/reglog/dumpmem/poke 写法）
- 证据 JSON：`results/analysis/artifacts/r30_task8_nextgate/r30_task8_nextgate.json`
- 计数：**PASS=21，FAIL=0，INFO=38，STATIC=3**
- 断言审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 174 个探针文件 **0 FAIL**，WARN 75 条（与 R29 基线一致，本轮新增文件无新增 WARN）；`py_compile` 通过。
- 本轮边界：只新增探针、本报告与 JSON 工件；未改任何既有 C/H 文件、未重建 QEMU、未做 git 写操作、未改 KNOWN_ISSUES/README/既有报告。

## 0. 边界声明（务必先读）

所有动态结论均来自 QEMU 诊断激励 / 内存反事实：RLT50 替身、TICK2 向量 0x13（2400ms）、手工注入 UART3 帧、poke 直改 RAM 位图（0x41A56:!800，锚点 0x0ACC84）、D300_WATCH 影子区。**不等同自然启动、不等同真机行为**；探针未刷写任何机身固件。动态用例 trace 均 `truncated=False`（steps 39.99M 级，未达 40M 上限），零命中结论不受 trace 截断影响。

静态口径：`ldub/lduh/ld` 地址=R[rj]、目的=R[ri]；RMW 掩码 `borl/bandl` 取低 4 位、`borh/bandh` 取高 4 位；位号为掩码置位位。寄存器相对索引/宽度未能完全坐实处标注「静态推断」，不作定论。

## 1. 结论速览

1. **0x3F8D0 bit1(0x02) 置位者实证定位**：动态 watch 抓到唯一一次非初始化写 `old=00 → new=02`，写指令位于通用置位位辅助簇 **0x0AD0B0**（`orb` 序列 0x0AD0C6 lsl / 0x0AD0C8 extub / 0x0AD0CA orb），由校验段尾部 **0x0AD0A6 `call:d 0x0AD0B0`** 调用；该辅助簇在 ROM 内唯一直接调用者即 0x0AD0A6。静态扩大普查仍未发现对 0x3F8D0 的直接 `bor/borl/borh` 置位站点——bit1 由「位号参数化的通用置位 helper」经寄存器间接 `orb` 写入，R29 的直接 RMW 普查未覆盖这一形态。helper 入口位号寄存器（R4）的来源与置位条件为静态推断，未闭环。
2. **多帧仅消费一次**：pregate_repro 受理 3 帧（u3_isr=6、wup8=6、t8_rx=10），但校验段 0x0AD030、派发器 0x0AD112、cmd1 0x082572 各仅 1 次；Task8 任务体入口 0x0ACC32 命中 2 次、gate1 0x0ACC72 2 次、gate2 0x0ACC8C 2 次、二次休眠 0x0AD028 2 次，path_b 0x0ACD58 1 次。第一遍走 fwd_call→校验→派发→cmd1 失败块；第二遍走 path_b→二次休眠；其余唤醒停留在 ISR/wup 层，未再进入任务体。终态 proto u16=0x0000、状态 0x41A5B=0x00、命令号 0x41A5E=0x00、长度 0x41A62=0x03、位图 `2020`。精确阻塞条件（计数未重装 vs 位图 bit3 未再清）本轮仍未闭环。
3. **位图 0x41A56/57 站点静态复核 + 动态命中**：9 个已知站点的助记符/掩码/归属函数已解码复核；本轮三个用例下 bit1 两个置位站点（0x0ACEA2/0x0ACEDA）与 0x41A56 bit5 置位站点 0x0ACC0A、0x41A57 bit5 清位站点 0x0AD566、0x41A57 bit6 置位站点 0x0AD076 均 0 命中。各位物理事件源与语义仍证据不足，不下定论。
4. **0x0A156C 不是运行期回调槽**：ROM 内 u32 表项指向 0x0A15xx/0x0A16xx = 0 条；终态 A 侧 RAM（0x1000..0x7FFFF）u32 函数指针指向该区间 = 0 条。静态复核到 0x0A156C 经**内联 r12 分派表**进入：0x09898C `ldi:20 r12=0xA156C` → 0x098990 `call r12`（归属函数 0x098924，直接调用者 0x0988E2）。0x0988DE 分派簇自身在 ROM 内也无直接调用者，属更上层间接入口，未闭环。

## 2. 任务 1：0x3F8D0 bit1 置位者

### 2.1 静态写形态普查（STATIC，全 A 段固件解码）

| 普查形态 | 结果 |
|---|---|
| 立即数直址指向 0x3F8D0 的站点 | 7 处（全为读测/清位/收尾，无置位）：0x0A1758 读测 btstl#2、0x0A1794 bandl#13 清 bit1/bit3、0x0A179E btsth#2 测 bit5、0x0A1946 bandh#13 清位、0x0A1A36 btsth#8 测 bit7、0x0A1B22 bandh#7 清 bit0..6、0x0AD0B0 读测收尾 |
| 0x3F000..0x3FFFF 基址相对装载后 store/RMW | 2496 条寄存器相对写者（噪声级，逐条归属见 JSON `gate_3f8d0.rel_writers`）；其中无静态可归约到 0x3F8D0 的 `bor/borl/borh` 置位 |
| dmov/dmovb/dmovh 邻近 0x3F8xx | 0 处 |
| ROM 原始 u32 指针 = 0x3F8D0 | 0 条；u16 命中 48 条均为 `ldi:20` 指令编码字节（0x00F8D0 段内立即数），非指针 |
| 直接 RMW 置位 bit1（bor/borl/borh） | **未发现**（与 R29 结论一致） |

7 个直址站点明细见 JSON `static.gate_3f8d0.direct_sites`。

### 2.2 动态 watch 取证（实证，pregate_watch 用例）

`D300_WATCH=0x3F8D0`（len 4，影子区）挂表，三帧 `01 00 FE / 02 00 00 / 03 00 00` + poke 清 bit3。watch 共记录 5 笔写：

| step | 地址 | old→new | 写指令 PC（trace 映射） | TB 起点 PC | 判定 |
|---|---|---|---|---|---|
| 12542 | 0x3F8D0..D3 | 00→00（同值） | 0x080516 | 0x080518 | 启动 RAM 批量清零循环（0x080506..0x08051E，清 0x3F000..0x4582C），非置位 |
| 19522894 | 0x3F8D0 | **00→02** | **0x0AD0C8** | 0x0AD0CA | 唯一 bit1 置位写 |

- 写指令序列在 helper 0x0AD0B0 内：0x0AD0B0 R5=0x3F8D0 → 0x0AD0B4 cmp R4,0（为 0 早退）→ 0x0AD0B8..BC 字节地址 = 基址 + (R4>>3) → 0x0AD0C0 R4&=7 位号 → 0x0AD0C4..C8 掩码 1<<R4 → 0x0AD0CA `orb` 并入该字节。本次 R4 解析到位号 1（写入 0x02）。
- helper 0x0AD0B0 的 ROM 直接调用者仅 0x0AD0A6（校验段尾部，0x0AD0A4 `ldub R6,[R7]` 取帧长度后调用）；清位兄弟簇 0x0AD0CE 直接调用者仅 0x0ACCA8。
- **等价性对照**：watch 开/关两例关键计数逐项一致（u3_isr 6/6、wup8 6/6、v_ad030 1/1、disp 1/1、cmd1 1/1、entry8 2/2、gate1 2/2），终态 gate `02000000`、位图 `2020` 一致；影子区未破坏启动与业务链。

### 2.3 未闭环

- helper 入口位号寄存器 R4 的来源（校验段内哪一字段/比较结果决定置 bit1）为寄存器相对静态推断，本轮未在入口时点独立快照；0x3F8D0 bit1 与镜像拷贝触发条件的确切对应关系仍受上游影响。
- aa_5b 成功例镜像簇命中 2 次、终态 gate `00000000`（拷贝后由 0x0A1794 bandl#13 清 bit1/bit3），与 R29 一致；该例未挂 watch，bit1 置位→清除的完整时序未逐笔记录。

## 3. 任务 2：多帧仅消费一次的阻塞定位

### 3.1 入口/闸门命中计数（实证，trace 统计）

| 锚点 | 地址 | pregate_repro | pregate_watch | aa_5b |
|---|---|---|---|---|
| Task8 入口 | 0x0ACC32 | 2 | 2 | 2 |
| gate1 | 0x0ACC72 | 2 | 2 | 1 |
| pregate | 0x0ACC84 | 2 | 2 | 1 |
| gate2 | 0x0ACC8C | 2 | 2 | 1 |
| fwd_call | 0x0ACC90 | 1 | 1 | 1 |
| path_b | 0x0ACD58 | 1 | 1 | 0 |
| 校验段 | 0x0AD030 | 1 | 1 | 1 |
| 派发调用点 | 0x0ACC9C | 1 | 1 | 1 |
| 派发器 | 0x0AD112 | 1 | 1 | 1 |
| cmd1 handler | 0x082572 | 1 | 1 | 1 |
| 二次休眠 slp2 | 0x0AD028 | 2 | 2 | 1 |
| can_wup | 0x0AD010 | 2 | 2 | 1 |
| wup8 | 0x0AD394 | 6 | 6 | 5 |
| t8_rx | 0x0AD408 | 10 | 10 | 7 |
| u3_isr | 0x0AD28E | 6 | 6 | 5 |
| 成功 flg2000 | 0x0825BA | 0 | 0 | 1 |
| 失败块 fail_be/flg4000 | 0x0825BE/0x0825D4 | 1/1 | 1/1 | 0/0 |

### 3.2 终态快照（实证，Gdb 回读）

| 字段 | 地址 | pregate_repro / watch | aa_5b |
|---|---|---|---|
| proto 计数（u16） | 0x4184A | 0x0000（字节块 `00000001`） | 0x0000（`00000001`） |
| 状态字节 | 0x41A5B | 0x00 | 0x00 |
| 命令号 | 0x41A5E | 0x00 | 0x00 |
| 帧长度 | 0x41A62 | 0x03 | 0x03 |
| 位图 | 0x41A56/57 | `2020` | `2020` |
| RX 缓冲 | 0x41952 | `030000…`（末帧 03 00 00） | `0100aaaaaa…` |
| 帧头 | 0x41A66 | `fe0000` | `aaaaaa` |
| 镜像 | 0x3F8FB | `000000` | `aaaaaa` |
| gate | 0x3F8D0 | `02000000` | `00000000` |
| TCB8 状态字 | 0x45B30 | 0x00010004 | 0x00010004 |

校验段首命中现场转储（0x0AD030 锚点，pregate_repro）：帧区 `24 20 00 00 00 02 00 01 01 00 00 00 00 FF 00 00 00 00 00`，即入口时点位图 0x41A56=0x24、0x41A57=0x20、状态 0x41A5B=02、命令号 0x41A5E=01。gate1 现场寄存器：R8=0x41A56、R10=0x41A5E、R12=0x41A5C（三次采样一致）。

### 3.3 阻塞判断（候选，未闭环）

- 链路形态：第一遍唤醒放行后走完校验→派发→cmd1（pregate 走失败块 flg4000=1；aa_5b 走成功块 flg2000=1、镜像回填）；第二遍唤醒未过 fwd_call，经 path_b → 二次休眠包装回 slp2。wup8/t8_rx/u3_isr 计数高于入口命中数，说明后续帧停留在 ISR/唤醒层，任务体未再次进入校验段。
- 最窄候选：① proto 计数块 0x4184A 在第一遍消费后未重装为新帧初值（终态 u16=0x0000，校验段 J1 计数 ≤0 早退）；② 位图 0x41A56 bit3 在两闸门之间被 helper 0x0ACEAC 重新置位，第二遍被 gate2 导向 path_b。本轮未在第二遍唤醒入口抓到 proto/状态/位图独立快照，二者未能区分。
- 边界：启动窗口存在调度抖动（aa_5b gate1=1 而 entry8=2）；计数/宽度/极性部分为寄存器相对推断。

## 4. 任务 3：位图 0x41A56/57 位语义站点

### 4.1 静态复核站点表（STATIC）

| 位 | 站点 PC | 助记符/掩码 | 归属函数（近似起点） | 动态命中 pre / watch / aa | 证据级别 |
|---|---|---|---|---|---|
| 0x41A56 bit1 置位 A | 0x0ACEA2 | borl #0xA（bit1,3） | 0x0ACE4A | 0 / 0 / 0 | 站点实证；语义未定 |
| 0x41A56 bit1 置位 B | 0x0ACEDA | borl #0xA（bit1,3） | helper 0x0ACEAC | 0 / 0 / 0 | 站点实证；语义未定 |
| 0x41A56 bit0..3 清位 | 0x0ACC50 | bandl #0xF0（清 bit0..3） | 0x0ACC30 | 2 / 2 / 2 | 站点实证 |
| 0x41A56 bit2 置位 | 0x0AD442 | borl #0xC（bit2,3） | 0x0AD430 | 2 / 2 / 1 | 站点实证；语义未定 |
| 0x41A56 bit5 置位 A | 0x0ACB20 | borh #0x20（bit5） | 0x0ACAFE | 2 / 2 / 2 | 站点实证；语义未定 |
| 0x41A56 bit5 置位 B | 0x0ACC0A | borh #0x20（bit5） | 0x0ACBD8 | 0 / 0 / 0 | 站点实证；语义未定 |
| 0x41A57 bit5 置位 | 0x0AD204 | borh #0x20（bit5） | 0x0AD144 | 1 / 1 / 1 | 站点实证；语义未定 |
| 0x41A57 bit5 清位 | 0x0AD566 | bandh #0xDF（保 bit0..4,6,7，清 bit5） | 0x0AD550 | 0 / 0 / 0 | 站点实证；语义未定 |
| 0x41A57 bit6 置位 | 0x0AD076 | borh #0x40（bit6） | 0x0AD030（校验段 J3/J4 路径） | 0 / 0 / 0 | 站点实证；语义未定 |

### 4.2 观测说明

- 终态位图均为 `2020`：0x41A56=0x20（bit5 置位）、0x41A57=0x20（bit5 置位）；本轮动态命中的置位站点为 0x0ACB20（bit5 A）、0x0AD442（bit2/3）、0x0AD204（41A57 bit5），清位站点 0x0ACC50。
- R28 候选语义（帧接收/处理中/待重试/发送忙）本轮无新证据支撑，继续标「未定」；QEMU 模型侧无可自然置位这些位的已建模器件，观测到的位变化经 ISR/helper 路径或 poke 诊断手段产生。

## 5. 任务 4：0x0A156C 运行期槽注册普查

### 5.1 静态（STATIC）

- 0x0A156C 在 ROM 内**无直接 `call/call:d` 调用者**（复核 R29 结论）；0x0A1758 镜像簇唯一直接调用者仍为 0x0A157C。
- ROM 大端 u32 表项指向 0x0A1500..0x0A16FF：**0 条**；u16 区间命中 8445 条，均为指令编码/数据半字噪声，不作指针候选。
- 全 ROM 立即数装载间接调用普查（`call rN`，目标由前 1..3 条 ldi 装入 ROM 区间）共 2942 条；其中指向 **0x0A156C** 的仅 1 条：

| call PC | 装载 PC | 目标 | 归属函数 |
|---|---|---|---|
| 0x098990 `call r12` | 0x09898C `ldi:20 r12=0xA156C` | 0x0A156C | 0x098924 |

- 分派链上下文：0x098924 由 0x0988E2 直接调用；0x0988DE 簇（含 0x0988E2 调用与一串 r12 间接调用：0x09ABEE/0x09ABFE/0x09B1CC/0x09BBE6/…）自身在 ROM 内无直接调用者，属更上层间接消息/状态分派入口。
- 0x0A156C 簇内序列：0x0A156E R0=0x3F8EB、0x0A1574/78 写 0/1；0x0A157C `call:d 0x0A1758`（镜像簇）；其后一串直接调用（0x0A1798/0x0A1A32/0x0A1B26/…）与 r12 间接调用（目标 0xA1DB4/0xA1DDC/0xA1E0A/…）；0x0A15C0 测 0x3F0EA bit1，命中则 0x0A15C8 call 0x0A15CE。

### 5.2 动态 RAM 指针扫描（实证，终态只读）

三例均扫描 A 侧 RAM 0x1000..0x7FFFF：

| 用例 | u32 指向 0x0A15xx/0x0A16FF | u16 数据噪声 | handler 表 0x3F15C 非空槽 |
|---|---|---|---|
| pregate_repro | 0 | 8 | 19 |
| pregate_watch | 0 | 5 | 19 |
| aa_5b | 0 | 9 | 20 |

**结论**：0x0A156C 未登记到运行期函数指针表/事件环；它由 ROM 内联 r12 分派表静态解析调用。上层分派簇 0x0988DE 的触发入口（哪个任务/ISR/事件走到该分派）未闭环。

## 6. 更正与仍未闭环清单

### 6.1 相对前轮的更正

- **R29「静态未发现 0x3F8D0 bit1 置位站点」补全**：置位者不是直接 RMW，而是通用置位 helper 0x0AD0B0 的参数化 `orb` 写入（实证：watch 00→02 @0x0AD0C8）；直接 RMW 普查为空的结论本身不变。
- **R29「0x0A156C 运行时间接槽注册，上游静态未闭环」部分闭环**：目标经 0x09898C→0x098990 内联 r12 分派进入；RAM/ROM 中均无独立函数指针表项，「槽注册」形态实为内联分派表，而非运行期回填回调槽。

### 6.2 仍未闭环

1. helper 0x0AD0B0 入口位号寄存器 R4 的来源、置 bit1 的判定条件（寄存器相对推断，未抓入口独立快照）。
2. 第二/三帧未消费的精确阻塞：proto 计数未重装 vs 0x41A56 bit3 未再清，二者未区分；需在第二遍 gate1/gate2 入口抓 proto/状态/位图现场。
3. 位图 bit1/bit2/bit5/bit6 物理事件源与候选语义未定；0x0ACC0A、0x0AD566、0x0AD076 本轮 0 命中，触发条件未观测。
4. 上层分派簇 0x0988DE 的触发入口（任务/ISR/事件类型）；0x0A156C 内部 r12 间接调用目标（0xA1DB4 等）归属未展开。
5. aa_5b 成功路径 bit1 置位→0x0A1794 清除的完整逐笔时序（该例未挂 watch）。
6. TCB8 状态字 0x10/0x00010004 的 RealOS 权威语义未确认。

## 7. 复现与清理

```bash
# 复跑探针（work dir 默认 /home/poohfch/d300work/r30_task8_nextgate；--keep 保留 trace）
D300_QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
  PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r30_task8_nextgate.py

# 断言审计（期望 0 FAIL，探针无新增 WARN）
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

本轮临时 work 目录（`/home/poohfch/d300work/r30_task8_nextgate`，含 scratch 子目录与 watch/trace）在探针收尾时删除；运行日志 `r30_task8_nextgate_run.log` 由本轮收尾清理。保留 `~/d300work/B3000112.bin`、`ctx_*.raw`、`gate_*.log`、既有 r29_* 等 gate 必需文件。交付物仅：本报告、JSON 工件、探针脚本。
