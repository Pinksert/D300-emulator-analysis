# Round 31-A：Task8 链收尾取证 —— helper 位号 R4 来源 / 第二遍阻塞分支 / 0x0988DE 簇入口 / 位图事件源

- 日期：2026-12-25（CST）
- 固件：`data/A3000111.bin`（A 段基址 0x80000，TBR 0xFFC00，大端，只读）；夹具 `data/B3000112.bin`（B 段基址 0x40000，只读）
- 探针：`qemu-fr/tools/probe_r31_task8_tail.py`（自包含，复用 R27/R29/R30 的 Gdb/base_env/free_port/Hmp 框架与 trace/reglog/dumpmem/poke/watch 写法；未改既有 C/H）
- 证据 JSON：`results/analysis/artifacts/r31_task8_tail/r31_task8_tail.json`（907,571 字节）
- 计数：**PASS=9，FAIL=0，INFO=1379，STATIC=4**
- 断言审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 178 个探针文件 **0 FAIL**，WARN 75 条（与 R30 基线一致，本轮新增文件无新增 WARN）；`py_compile` 通过。
- 本轮边界：只新增探针、本报告与 JSON 工件；未改任何既有 C/H 文件、未重建 QEMU、未下载 QEMU 源码、未做 git 写操作、未改 KNOWN_ISSUES/README/既有报告。

## 0. 边界声明（务必先读）

所有动态结论均来自 QEMU 诊断激励 / 内存反事实：RLT50 替身、TICK2 向量 0x13、手工注入 UART3 帧（三帧 `01 00 FE / 02 00 00 / 03 00 00`，对照帧 `01 00 AA AA AA`）、poke 直改 RAM 位图（`0x41A56:!800`，锚点 0x0ACC84）、D300_WATCH 影子区。**不等同自然启动、不等同真机行为**；探针未刷写任何机身固件。动态用例 trace 均 `truncated=False`（steps 39.99M 级，未达 40M 上限），零命中结论不受 trace 截断影响。

静态口径：`ldub/lduh/ld` 地址=R[rj]、目的=R[ri]；RMW 掩码 `borl/bandl` 取低 4 位、`borh/bandh` 取高 4 位；位号为掩码置位位。寄存器相对索引/宽度未能完全坐实处标注「静态推断」，不作定论。

## 1. 结论速览

1. **Q1 helper 0x0AD0B0 入口位号 R4**：两次 reglog 实证入口 R4=**1**（位号 bit1），R5=0x3F8D0，R6=0xFF，R7=0x41A62，R8=0x41A5E。静态载入链为校验段 0x0AD09C `ld R4,[R5]`（R5=命令表 0xE6908 + cmd*12 项）；cmd1 表项 w0=0x00031E01，低 3 位=1。**未闭环**：0x0AD09C 与 0x0AD0A6 之间夹 0x0AD0A2 `call 0x0AD700`，该子过程 0x0AD712 把 R4 当指针使用（`mov R4,R0; add R4,#1`），可能 clobber R4；本轮未在 0x0AD0A6 入口抓 R4 独立快照，R4=1 是表项原样载入还是经 0x0AD700 归一化所得，证据不足。
2. **Q2 第二遍阻塞钉死**：三帧配方 repro_base 命中 entry8/gate1/gate2/slp2 各 3 次、fwd_call/校验段/派发器/cmd1 各 1 次、path_b 2 次。第二遍 gate1（step 27,208,398，repro_base）现场 `0x41A56=0x20`（bit3=0）→ 落空转失败块；第二遍 gate2（step 27,341,271）现场 `0x41A56=0x2C`（bit3=1）→ bne 命中走 path_b `0x0ACD58`。proto u16 `0x4184A` 终态 0x0000：高字节全程 00→00 未被改写，低字节 `0x4184B` 仅由 0x0AD360 逐 RX 字节 +1、由 0x0ACE5E（helper 0x0ACE4A）清零，未见其他重装源。`0x41A56` bit3 在两闸门间由 0x0AD442（Task8 RX 处理函数 0x0AD430，`borl #0xC` 置 bit2/3）置位（20→2c）；0x0ACC50 `bandl #0xF0` 清低 nibble。「proto 未重装 vs bit3 未再清」两候选仍未在更细粒度区分（R30 遗留）。
3. **Q3 0x0988DE 簇入口**：静态完整枚举后，直接 call 调用者仅 0x098924←0x0988E2、0x0A1758←0x0A157C；0x0988DE/0x0988E2/0x098990/0x0A156C/0x0A157C/0x0A176A 直接调用者为空；ROM u32/u16 指针指向锚点=0；立即数入槽 1 条（0x09898C `ldi:20 r12=0xA156C` → 0x098990 `call r12`）；间接调用到锚点 1 条；B 段 16B 表 0x1C4000、8B 表 0x1C1240 均 0 命中；向量槽 0 命中。动态：11 个用例中 0x0988DE 本体 PC 命中 **0**；0x0988E2/0x098924/0x098990/0x0A156C/0x0A157C/0x0A1758 各 1 次（natural_long 首次 step 14,308,951，早于首个 Task8 入口；自然长窗内 Task8 锚点全 0），aa_5b 各 2 次、0x0A176A 1 次。该簇为启动早期自治路径，与 Task8 链无关；0x0988DE 的上层入口不在已枚举面内。
4. **Q4 位图 0x3F8C6..0x3F8CF 事件源**：九字节中仅 `0x3F8C6` bit2 被改写：置位 @0x09DB90 `borl #4`（通用置位 helper 0x09DB70..98），清零 @0x0ACFE6 `andb`（通用清位 helper 0x0ACFC2..0x0ACFE8）；`0x3F8C7..CF` 在全部 11 个用例零非零改写。natural_long 全零写；aa_5b 仅一笔 0x3F8C6 同值/清零写 @0x0ACFE6。静态普查 bmp 立即数站点 79 个、proto 相关站点 17 个；动态命中仅上述置/清一对。0x09DB90/0x0ACFC2 各自上层调用者未展开。

## 2. 任务 1：0x0AD0B0 入口位号 R4 来源

### 2.1 静态解码（STATIC，A 段校验段 0x0AD030）

| PC | 指令/动作 | 说明 |
|---|---|---|
| 0x0AD032 | R8=0x41A5E | 命令号字段 |
| 0x0AD036 | R5=0xE6908 | 命令表基址 |
| 0x0AD03A | R6=0x4184A | proto 计数 u16 |
| 0x0AD040 | `lduh R0,[R6]`；`cmp #0`；`ble` → 0x0AD0A6 | proto 计数为 0 时早退 |
| 0x0AD04A | `ldub R0,[R8]`；R1=12；`mul` | 命令号 × 12 得表项偏移 |
| 0x0AD058 | 表项字节为 0 → 早退 | 命令未注册 |
| 0x0AD09C | **`ld R4,[R5]`** | R4=表项 +0 字 w0（R5=表项地址） |
| 0x0AD09E | R5=0x41954 | RX 缓冲区 |
| 0x0AD0A2 | `call:d 0x0AD700` | 子过程；0x0AD712 `mov R4,R0; add R4,#1`，R4 在此被当指针用，存在 clobber 风险 |
| 0x0AD0A4 | `ldub R6,[R7=0x41A62]` | 帧长度 |
| 0x0AD0A6 | **`call:d 0x0AD0B0`** | 进通用置位 helper |
| 0x0AD0B0 | R5=0x3F8D0；`cmp R4,#0` beq 早退；R0=R4>>3 字节偏移；R4&=7；R5=1<<R4；`extub`；`orb [R0]` | 位号参数化置位 |
| 0x0AD0CE | 清位兄弟簇，基址 0x3F8DA，`andb/eor` | 对应 R30 记录 |

命令表 cmd1（0xE6908+12）静态值：w0=0x00031E01，w1=0x0003F8FB，w2=0x00041A66。

### 2.2 动态实参（实证，reglog 挂 0x0AD0B0 / 0x0AD0C8）

| 用例 | 锚点 PC | R4 | R5 | R6 | R7 | R8 | 备注 |
|---|---|---|---|---|---|---|---|
| helper_b0 | 0x0AD0B0 | **0x00000001** | 0x0003F8D0 | 0x000000FF | 0x00041A62 | 0x00041A5E | 入口快照 |
| helper_c8 | 0x0AD0C8 | **0x00000001** | 0x00000002（掩码字节偏移/位掩码中间值） | 0x000000FF | 0x00041A62 | 0x00041A5E | orb 前快照 |
| helper_a6 | 0x0AD0A6 | — | — | — | — | — | 该例 Task8 锚点全 0，helper_call 未命中，未抓到 0x0AD0A6 现场 |

- 两次实证 R4=1，与 cmd1 w0=0x00031E01 低 3 位=1 一致；R5=0x3F8D0 与 helper 静态基址一致。
- helper_b0 终态：proto u16=0x0003、状态 0x41A5B=0x01、长度 0x41A62=0x03、位图 `0c20`、gate `02000000`、镜像 `000000`。

### 2.3 未闭环

- 0x0AD700 返回后 R4 是否被改写、R4 最终值取自表项低 3 位还是子过程归一化，本轮无 0x0AD0A6 入口快照，未闭环。
- helper_a6 用例（帧 `01 00 FE`）未进入校验段，0x0AD0A6 现场缺失；需要另一组能稳定触发失败块的帧再抓 R4 载入点。

## 3. 任务 2：第二遍阻塞钉死

### 3.1 锚点命中计数（实证，trace 统计）

| 锚点 | 地址 | repro_base | entry8_snap | gate1_snap | gate2_snap | pathb_snap | slp2_snap | helper_a6 | natural_long | aa_5b |
|---|---|---|---|---|---|---|---|---|---|---|
| Task8 入口 | 0x0ACC32 | 3 | 2 | 2 | 3 | 3 | 3 | 0 | 0 | 2 |
| gate1 | 0x0ACC72 | 3 | 2 | 2 | 3 | 2 | 3 | 0 | 0 | 1 |
| gate2 | 0x0ACC8C | 3 | 2 | 2 | 3 | 2 | 3 | 0 | 0 | 1 |
| fwd_call | 0x0ACC90 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 1 |
| path_b | 0x0ACD58 | 2 | 1 | 1 | 2 | 1 | 2 | 0 | 0 | 0 |
| 校验段 | 0x0AD030 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 1 |
| 派发器 | 0x0AD112 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 1 |
| cmd1 | 0x082572 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 1 |
| 二次休眠 | 0x0AD028 | 3 | 2 | 2 | 3 | 2 | 3 | 0 | 0 | 1 |
| u3_isr | 0x0AD28E | 9 | 6 | 6 | 9 | 9 | 9 | 9 | 0 | 5 |
| wup8 | 0x0AD394 | 9 | 6 | 6 | 9 | 9 | 9 | 9 | 0 | 5 |
| t8_rx | 0x0AD408 | 15 | 10 | 10 | 15 | 13 | 15 | 9 | 0 | 7 |

11 个用例 trace 步数（truncated=False）：repro_base 39,995,520；entry8_snap 39,995,636；gate1_snap 39,995,636；gate2_snap 39,995,522；pathb_snap 39,995,522；slp2_snap 39,995,406；helper_a6 39,996,089；helper_b0 39,995,636；helper_c8 39,995,636；natural_long 39,994,498；aa_5b 39,996,091。

### 3.2 第二遍现场快照（实证，dumpmem 锚点）

| 用例 | 锚点 | 命中次序 | 0x41A56 | 0x41A57 | 0x41A5B | 0x41A5C | 0x41A5D | 0x41A5E | 0x41A61 | 0x41A62 | 0x41A63 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| gate1_snap | 0x0ACC72 | 第 2 次（step 28,431,008） | **0x20** | 0x20 | 0x00 | 0x02 | 0x02 | 0x00 | 0x00 | 0x03 | 0x02 |
| gate2_snap | 0x0ACC8C | 第 2 次（step 28,233,280） | **0x2C** | 0x20 | 0x01 | 0x02 | 0x02 | 0x02 | 0x06 | 0x03 | 0x02 |
| pathb_snap | 0x0ACD58 | 第 1 次（path_b 命中） | 0x2C | 0x20 | 0x01 | 0x02 | 0x02 | 0x02 | 0x06 | 0x03 | 0x05 |
| entry8_snap | 0x0ACC32 | 第 1 次 | 0x24 | 0x20 | 0x02 | 0x00 | 0x01 | 0x01 | 0x00 | 0x03 | 0xFF |
| slp2_snap | 0x0AD028 | 第 1 次 | 0x20 | 0x30 | 0x02 | 0x00 | 0x01 | 0x01 | 0x00 | 0x00 | 0xFF |

字段布局（0x41A56 起 19 字节）：41A56 帧状态字节、41A57 第二状态字节、41A5B 状态、41A5C/5D/5E 子字段、41A60/61 长度相关、41A62 长度、41A63 校验/计数、41A66 起镜像拷贝源。

### 3.3 分支判定与失败条件

- **gate1 0x0ACC72 `btstl #8 R8`**（R8=0x41A56）：第二遍现场 0x20=0b100000，bit3=0 → bne 不命中 → 落空，转失败块（0x0ACEAC 现场路径），未进 gate2 成功分支。
- **gate2 0x0ACC8C `btstl #8 R8`**：第二遍现场 0x2C=0b101100，bit3=1 → bne 命中 → 0x0ACD58 path_b（pathb_snap 实证 path_b=1）。
- 第二遍 gate1 现场 0x41A56 的上一笔写：step 28,429,834，0x0ACC50 `bandl #0xF0`，old 24 → new 20（清低 nibble）；该写之前为 0x0ACB22 a4→24、0x0ACB20 84→a4、0x0ACC22 04→84。
- 第二遍 gate2 现场 0x41A56 的上一笔写：step 28,232,924，0x0AD442 `borl #0xC`，old 20 → new 2c（置 bit2/3）；该写之前为 0x0AD416 `bandh #0x14` 清 0x41A57 位。

### 3.4 proto 计数 `0x4184A` 与 bit3 置清

| 字段 | 写站点 | 动作 | 观测 |
|---|---|---|---|
| 0x4184A 高字节 | 全用例 | — | 所有写 old/new 均 00，未见非零重装 |
| 0x4184B 低字节 | 0x0AD360 | 逐 RX 字节 +1 | 12 笔（repro_base），00→01→02→03 |
| 0x4184B 低字节 | 0x0ACE5E（helper 0x0ACE4A） | `sth [0x4184A]=0` 清零 | 03→00；0x0ACE56 写 0x4184D |
| 0x41A56 bit2/3 置位 | 0x0AD442（函数 0x0AD430） | `borl #0xC` | 20→2c；两闸门间置位者 |
| 0x41A56 低 nibble 清零 | 0x0ACC50 | `bandl #0xF0` | 24→20 / 2c→20 |
| 0x41A56 bit3 相关失败块 | 0x0ACDB2 / 0x0ACC22 / 0x0ACB20 / 0x0ACB22 | 状态重写 | 2c→0c、0c→8c、8c→ac、ac→2c |

- 终态（repro_base）：proto u16=0x0000、状态 0x41A5B=0x00、命令号 0x41A5E=0x00、长度 0x41A62=0x03、位图 `2020`、gate `02000000`、镜像 `000000`、rxbuf `030000…`。
- 未闭环：proto 计数在失败块/二次休眠前是否另有更高字节重装源；bit3 在第三遍为何又被 0x0AD442 置起而 gate1 仍落空，需要逐帧 RX 时序对照。

## 4. 任务 3：0x0988DE 分派簇入口枚举

### 4.1 静态调用者普查（STATIC，A 段 + B 段）

| 枚举面 | 0x0988DE | 0x0988E2 | 0x098924 | 0x098990 | 0x0A156C | 0x0A157C | 0x0A1758 | 0x0A176A |
|---|---|---|---|---|---|---|---|---|
| 直接 call/call:d 调用者 | 0 | 0 | **1**（0x0988E2） | 0 | 0 | 0 | **1**（0x0A157C） | 0 |
| ROM u32 指针指向 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ROM u16 半字指向 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 立即数 ldi 入槽 | 0 | 0 | 0 | 0 | **1**（0x09898C `ldi:20 r12=0xA156C` → 0x098990 `call r12`） | 0 | 0 | 0 |
| 间接 call rN 到锚点 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| B 段 16B 表 0x1C4000 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| B 段 8B 表 0x1C1240 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 向量槽（TBR 0xFFC00 + vec*4） | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

- 内联分派链（R30 已确立，本轮复核一致）：0x0988DE `ld R8,[SP]`；0x0988E0 `st`；0x0988E2 `call 0x098924`；0x098924 内 0x09898C `ldi:20 r12=0xA156C` → 0x098990 `call r12`；0x0A156C 后接 0x0A157C 回填簇；0x0A157C 调 0x0A1758；0x0A1758 受 0x3F8D0 bit1 门控，把 0x41A66..68 单向拷到 0x3F8FB/FC/FD。
- 0x0988DE 与 0x0988E2 相距 2 字节；动态未见到 0x0988DE 本体 PC，实际执行入口可能在 0x0988E0/E2（静态待解码确认）。

### 4.2 动态命中（实证，自然长窗 + 诊断例）

| 用例 | c_0988DE | c_0988E2 | c_098924 | c_098990 | c_0A156C | c_0A157C | c_0A1758 | c_0A176A | 簇首次 step | 首个 entry8 step |
|---|---|---|---|---|---|---|---|---|---|---|
| repro_base | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 13,985,498 | 14,906,811 |
| entry8_snap | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 15,108,876 | 16,329,977 |
| gate1_snap | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 14,852,901 | 16,163,297 |
| gate2_snap | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 14,554,519 | 15,876,896 |
| pathb_snap | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 14,805,195 | 16,037,109 |
| slp2_snap | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 13,480,893 | 14,649,122 |
| helper_a6 | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 16,167,204 | — |
| helper_b0 | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 14,928,738 | 16,082,808 |
| helper_c8 | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 14,469,912 | 15,529,453 |
| natural_long | 0 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 14,308,951 | 未命中（全 Task8 锚点 0） |
| aa_5b | 0 | 2 | 2 | 2 | 2 | 2 | 2 | 1 | 14,945,919 | 16,163,253 |

- 簇 firing 均在启动早期（13.5–16.2M step），早于同用例首个 Task8 入口；natural_long 无任何 Task8 帧时簇仍 firing 1 次，证明其不由 UART3 业务帧触发。
- 0x0A176A 仅 aa_5b 命中 1 次（step 20,069,526），与成功帧路径相关。

### 4.3 已排除面与下一候选

- **已排除**：直接 call  census、ROM u32/u16 表扫描、`ldi:20/ldi:32` 立即数入槽、`call rN` 间接分派、B 段 0x1C4000（16B）/0x1C1240（8B）表、TBR 向量槽；启动 RAM 批量区 u32 指针扫描（JSON `ram_ptr_a15`）0 命中。
- **下一候选**：其余未普查的 B 段指针表（0x1Cxxxx/0x1Dxxxx 区间）、初始化/异常返回路径（非 call 进入，如栈帧恢复、异常入口）、以及 0x0988DE 前 2 字节是否属于前一函数尾部而非独立入口。

## 5. 任务 4：位图 0x3F8C6..0x3F8CF 事件源

### 5.1 静态站点普查（STATIC）

| 普查形态 | 数量 | 说明 |
|---|---|---|
| 立即数直址/相对指向 0x3F8C6..CF 的 bmp 站点 | 79 | 含读测/置位/清零/收尾 |
| proto 相关（0x4184A/41A56 区间）站点 | 17 | 与 Task8 状态联动 |
| 置位站点（本轮动态命中） | 0x09DB90 `borl #4` [R0=0x3F8C6] | 通用置位 helper 0x09DB70..98 |
| 清零站点（本轮动态命中） | 0x0ACFE6 `andb` [R5=0x3F8C6] | 通用清位 helper 0x0ACFC2..0x0ACFE8 |

### 5.2 动态 watch（实证，11 用例覆盖 9 字节影子区）

| 地址 | 置位站点 | 清零站点 | 动态观测 |
|---|---|---|---|
| 0x3F8C6 | 0x09DB90 `borl #4`（bit2） | 0x0ACFE6 `andb` | repro_base 2 笔：04→00（step 27,208,920，0x0ACFE6）；置位笔在更早启动/业务路径；helper_b0 同站点 2 笔；natural_long 零写；aa_5b 仅一笔 0x0ACFE6 |
| 0x3F8C7 | — | — | 全部用例零非零改写 |
| 0x3F8C8 | — | — | 全部用例零非零改写 |
| 0x3F8C9 | — | — | 全部用例零非零改写 |
| 0x3F8CA | — | — | 全部用例零非零改写 |
| 0x3F8CB | — | — | 全部用例零非零改写 |
| 0x3F8CC | — | — | 全部用例零非零改写 |
| 0x3F8CD | — | — | 全部用例零非零改写 |
| 0x3F8CE | — | — | 全部用例零非零改写 |
| 0x3F8CF | — | — | 全部用例零非零改写 |

- 终态 bmp 九字节：诊断例与 natural_long 均 `000000000000000000`；aa_5b 同。
- 未闭环：0x09DB70 置位 helper 与 0x0ACFC2 清位 helper 的上层调用者、bit2 对应物理事件/业务路径；0x3F8C7..CF 在本配方（三帧 + AA 对照 + 自然长窗）下从未被自然改写，不代表真机/更长时间窗内保持不变。

## 6. 断言清单

### 6.1 check()（可失败比较，9 条，全过）

| # | 断言 | 结果 |
|---|---|---|
| 1 | static: 0x0AD0B0 入口 R5=0x3F8D0（门控字基址） | PASS |
| 2 | static: 0x0AD0A6 call:d 目标=0x0AD0B0 | PASS |
| 3 | static: 0x0AD09C ld R4,[R5]（实参 R4 载入命令表项 +0） | PASS |
| 4 | static: 0x0AD03A R6=0x4184A（proto 计数） | PASS |
| 5 | static: 0x0AD032 R8=0x41A5E（命令号） | PASS |
| 6 | static: gate1 0x0ACC72 btstl #8 R8 | PASS |
| 7 | static: gate2 0x0ACC8C btstl #8 R8 | PASS |
| 8 | repro_base: trace 未截断（steps=39,995,520） | PASS |
| 9 | repro_base: poke 在 0x0ACC84 触发并改写位图 | PASS |

### 6.2 info()（观测计数/快照/零命中，1379 条）

覆盖：11 用例锚点计数、reglog 实参、dumpmem 快照、watch 写笔（old→new/pc/step）、簇首步、终态字段、静态普查表项。详见 JSON `cases.*.trace.counts / first / watch_writes / log.reglog / log.dump_all / mem` 与 `static.*`。

### 6.3 STATIC（4 项）

helper 位号载入链、gate1/gate2 位测试、命令表项值、bmp/proto 站点普查；静态解码均标注 STATIC，不作运行期定论。

## 7. 遗留与下一阶段

1. **Q1 R4 归一化**：补 0x0AD0A6 入口 reglog 与 0x0AD700 返回点 R4 快照，确认 R4 取自表项 w0 低 3 位还是子过程改写；扩大命令表其他 cmd 条目对照。
2. **Q2 阻塞候选区分**：在 RX 逐字节时序上对照 proto 0x4184A 重装点与 0x41A56 bit3 置清点；第三遍 gate1 落空的位来源需逐笔对照 0x0ACDB2/0x0ACC22 序列。
3. **Q3 簇入口**：展开其余 B 段指针表与异常/栈帧返回路径；确认 0x0988DE 是否为前一函数尾部指令；跟踪 aa_5b 中 0x0A176A 触发条件。
4. **Q4 位图上层**：回溯 0x09DB70 / 0x0ACFC2 两 helper 的调用者表；0x3F8C7..CF 的事件源需更长自然窗或其它诊断激励再测。

## 8. 复现与清理

- 复现：`cd <repo> && python3 qemu-fr/tools/probe_r31_task8_tail.py`；末行输出 PASS/FAIL/INFO/STATIC 计数与 JSON 路径；退出码 0。
- 本轮临时目录 `/home/poohfch/d300work/r31_task8_tail` 已由探针收尾 `shutil.rmtree` 删除；本轮临时分析脚本（`/home/poohfch/inspect_r31*.py`、`summarize_r31.py`、`r31_watch.txt`、`seq_r31.py`、`cluster_r31.py`）已在报告落盘后清理。
- 保留：夹具 `data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件；无残留 `qemu-system-fr` 进程；未做 git add/commit/push。
