# R25：A 侧 Task8 唤醒后派发链定位——为何 0x0AD112 派发器与 0x082572 cmd1 handler 仍 0 命中

- 日期：2026-12-24
- 固件：`data/A3000111.bin`（A 段基址 `0x80000`，TBR `0xFFC00`，只读）
- 仓库：`Pinksert/D300-emulator-analysis`（Round 25；基线 R24 `results/analysis/r24_rlt50.md` §4 full 组与 §6 第一条、R23-A `r23_a_task8_trigger.md`、R22-A `r22_task8_create.md`、R21 `r21_task1_40100.md`、R20 `r20_task1_flag9.md`）
- 探针：`qemu-fr/tools/probe_r25_task8_dispatch.py`（**21 PASS / 0 FAIL / 19 INFO**）
- 本轮改动：**不改 QEMU C/H、不重建、不新增 meson、不 git 操作、不改 KNOWN_ISSUES/README/docs/results README**；仅只读观测 + 诊断激励对照。
- 工件：`results/analysis/artifacts/r25_task8_dispatch/r25_task8_dispatch.json`

## 1. 结论速览

1. **Task8 确已被 UART3 唤醒并返回到 `0x0ACC72`**：三组用例 `entry8=1、ret8=1、slp_fn=1、slp_int=1、u3_isr=3、wup8=3`；R24 full 组记录的“返回 `0x0ACC72`”本轮复核成立（R24 §4 full：`u3_isr=3、wup8=3、ret8=1`）。
2. **阻塞点是返回后的两道 `btstl` 闸门，判据为 `[0x41A56]` bit3**：`0x0ACC72` 与 `0x0ACC8C` 均 `btstl #8, r8`（r8=`0x41A56`）。终态快照 `0x41A56=0x0C`（`0000 1100`，bit3=1），两道 `bne` 均 taken，第二道跳到 path_b `0x0ACD58`（`path_b=1`）。向前校验段 `0x0AD030` 从未进入（`v_ad030=0`），`sys_chg_pri(8,1)`（`0x0ACC9A`）0 命中，派发器 `0x0AD112` 与 cmd1 handler `0x082572` 0 命中。
3. **派发器前置条件静态闭环**：`0x0AD112` 全 ROM 唯一直接调用者是 `0x0ACC9C`；命令号取 `[0x41A5E]` ×12 → 命令表 `0xE6908`（12B/项），项内 b3 为 handler 索引 ×4 → handler 表 `0x3F15C`。cmd1 条目（idx 1）：`b1=0x03、b3=0x01、b8=0x00041A66`，handler = `0x082572`。
4. **帧头 `0x41A66/67/68` 全 ROM 无直接存储站点**（写者为空），读者仅 `0x082586`（handler 内三字节 `==0xAA` 判据）与 `0x0A1760/6C/78`（读出转存 `0x3F8FB/FC/FD`）；命令号字节 `0x41A5E` 写者仅入口清零 `0x0ACC4E` 与状态重置 helper `0x0ACEAC` 内 `0x0ACED8`。
5. **诊断对照未推进链路**：补发第二轮 UART3 帧（`02 00 00`）后 vec 0x24 受理仍 3 次、`wup8` 仍 3、帧区与协议块逐字节不变；延长运行 6s 终态一致。第二轮帧未被 ISR/Task8 消费，链路没有任何后续推进。
6. **边界**：全部动态结论来自 QEMU 诊断激励（RLT50 替身 / TICK2 vec 0x13 / 手工 UART1/UART3 帧），不等同真实 D300 硬件时序或自然启动；TCB8 状态字 `0x10` 的语义在本仓无 RealOS 权威状态码表，按对照推断标注为未闭环。

## 2. 静态复核

### 2.1 Task8 返回路径与等待/门控点

入口 `0x0ACC32` 反汇编要点：

```
0x0ACC32  stm1              ; 保存现场
0x0ACC3E  ldi:20 #0x41A5E, r10
0x0ACC42  ldi:20 #0x41A5C, r11
0x0ACC48  ldi:20 #0x41A5B, r12
0x0ACC4C  stb  r0, [r12]    ; 清 0x41A5B
0x0ACC4E  stb  r0, [r10]    ; 清 0x41A5E（命令号）
...
```

- 首次休眠包装 `0x0ACE4A`：`sys_can_wup(8)`（svc `0xD8`，站点 `0x0ACE6C`）→ 调 `0x0AD64E` → `sys_slp_tsk`（svc `0xDA`，int `0x0ACE84`）。被 `sys_wup_tsk(8)`（svc `0xD9`，站点 `0x0AD396`，RX ISR `0x0AD28E` 路径内）唤醒后，包装返回到 `0x0ACC72`。
- 返回后两道闸门（反汇编复核）：

```
0x0ACC72  btstl #8, r8      ; 判 [0x41A56] bit3
0x0ACC74  bne    *7          ; -> 0x0ACC84（bit3=1 跳过向前 helper）
0x0ACC76  call   ...         ; 被跳过的向前 helper
0x0ACC78  ldi:20 #0xAD646, r12
0x0ACC7C  call:d r12
0x0ACC7E  ldi:8  #1, r4
0x0ACC80  call   ...
0x0ACC82  call   ...
0x0ACC84  ldi:20 #0xAD5EA, r12
0x0ACC88  call:d r12         ; 重注册器 0xAD5EA
0x0ACC8A  ldi:8  #2, r4
0x0ACC8C  btstl #8, r8       ; 第二道闸门，仍判 [0x41A56] bit3
0x0ACC8E  bne    *100        ; -> 0x0ACD58（path_b）
0x0ACC90  call   0x0AD030    ; 向前校验段（本轮 0 命中）
0x0ACC92  ldi:8  #8, r4
0x0ACC94  ldi:8  #1, r5
0x0ACC96  ldi:8  0xE5, r12
0x0ACC9A  int   #0x40        ; sys_chg_pri(8,1)
0x0ACC9C  call   0x0AD112    ; 派发器唯一直接调用点
```

- 二次休眠包装 `0x0ACFEA`：`sys_can_wup(8)`（svc `0xD8`，站点 `0x0AD008`）→ 注册 `0xAD58E` → `sys_slp_tsk`（svc `0xDA`，int `0x0AD028`）。
- 状态重置 helper `0x0ACEAC`：写 `0x41A5B/5E/5C`，对 `0x41A56` 做 `borl #0xA`（置 bit1、bit3）；`0x0AD726` 判断 `[0x41A5E] ∈ {0x1A,0x1B}`；`0x0ACEF2` 按命令号查命令表校验；path_b `0x0ACD58` 走 `0x0AD4CC/0x0AD0F4/0x0AD700` 帧处理后回到 `0xAD726/0xACEF2/0xACFEA` 循环。

### 2.2 派发器 `0x0AD112` 前置条件

```
0x0AD112  ldi:20 #0x41A5E, r12
0x0AD116  st    ...
0x0AD118  ldub  [r12], r0    ; 命令号字节
0x0AD11A  ldi:8  #12, r1
0x0AD11C  mul   r1, r0       ; ×12
0x0AD11E  ldi:20 #0xE6908, r4
0x0AD124  add   r0, r4
0x0AD126  ldi:8  #3, r13
0x0AD128  ldub  [r4], r13     ; 项内 b3 = handler 索引
0x0AD12A  ldi:20 #0x3F15C, r5
0x0AD12E  lsl   #2, r13       ; 索引 ×4
```

- 调用点要求：Task8 上下文（`sys_chg_pri(8,1)` 之后）、`[0x41A56]` bit3=0（通过两道闸门）、`0x0AD030` 校验段返回。
- 命令表条目抽样（`0xE6908`，12B/项）：

| idx | hex | b1 | b3 | b8 | 指向 |
|---|---|---|---|---|---|
| 1（cmd1） | `00 03 1e 01 00 03 f8 fb 00 04 1a 66` | 0x03 | 0x01 | `0x00041A66` | handler 表 idx1 = `0x082572` |

### 2.3 `[0x41A5E]` 与 `0x41A66..68` 写者/读者普查

| 地址 | 写者 | 读者/判据 |
|---|---|---|
| `0x41A5E` 命令号 | `0x0ACC4E`（入口清零）；`0x0ACED8`（helper `0xACEAC`） | Task8 簇：`0x0AD72A`、`0x0AD032`、`0x0ACF04`、`0x0AD112`；另一簇：`0x0A4574/80/9E/AA/B6`（比较 `0x2E/2F/30`） |
| `0x41A66` 帧头 | **无** | `0x082586`（handler 三字节 `==0xAA`）；`0x0A1760`（转存 `0x3F8FB`） |
| `0x41A67` 帧头 | **无** | `0x082586`；`0x0A176C`（转存 `0x3F8FC`） |
| `0x41A68` 帧头 | **无** | `0x082586`；`0x0A1778`（转存 `0x3F8FD`） |

### 2.4 Task8 簇 syscall 普查（区间 `0x0ACAFE..0x0AD558`）

| 服务号 | 名称 | 站点 |
|---|---|---|
| `0xD8` | `sys_can_wup` | `0x0ACE6C`、`0x0AD008` |
| `0xDA` | `sys_slp_tsk` | `0x0ACE80`、`0x0AD024` |
| `0xD9` | `sys_wup_tsk` | `0x0AD396`、`0x0AD3FC`、`0x0AD4BE` |
| `0xE5` | `sys_chg_pri` | `0x0ACC96` |
| `0xE9` | `sys_sta_tsk` | `0x0ACB28`、`0x0ACC12` |
| `0xEC` | `sys_ref_tsk` | `0x0ACB0E`、`0x0ACB90`、`0x0AD456` |
| `0xEB` | `sys_ext_tsk` | `0x0ACDB4` |

## 3. 动态实证（探针 21 PASS / 0 FAIL / 19 INFO）

### 3.1 用例与 trace 完整性

| 用例 | 激励 | trace 步数 | 截断 | 停止条件 |
|---|---|---|---|---|
| `full` | R24 full 基线；vec 0x13 受理后 0.15s 喂 `01 00 FE` | 35,996,346 | 否（上限 36M） | PC 命中 `0x08231A`（Task1 set_flg） |
| `second_frame` | 基线 + 首帧后 0.4s 补 `02 00 00` | 39,996,091 | 否（上限 40M） | PC 命中 `0x08231A`（监测 `0x0AD112/0x082572`） |
| `long` | 基线，单帧，延长运行 6.0s | 35,319,938 | 否（上限 40M） | 时长到期 |

三组 trace 均在解析前校验 `total_steps < trace_limit`，未截断；步数与截断标记写入 JSON `cases.<tag>.trace`。

### 3.2 关键 PC 命中（三组一致）

| 标签 | 地址 | 命中 | 语义 |
|---|---|---|---|
| `entry8` | `0x0ACC32` | 1 | Task8 入口 |
| `ret8` | `0x0ACC72` | 1 | 唤醒后返回点（第一道闸门 PC） |
| `gate2` | `0x0ACC8C` | 1 | 第二道闸门 |
| `h_aceac` | `0x0ACEAC` | 1 | 状态重置 helper |
| `h_ad726` | `0x0AD726` | 2 | 命令号 ∈{0x1A,0x1B} 判断 |
| `h_acef2` | `0x0ACEF2` | 1 | 命令表校验 |
| `h_acfea` | `0x0ACFEA` | 1 | 二次休眠包装 |
| `slp2_int` | `0x0AD028` | 1 | 第二次 `sys_slp_tsk` |
| `path_b` | `0x0ACD58` | 1 | bit3=1 分支 |
| `p_ad4cc` | `0x0AD4CC` | 2 | path_b 帧处理 |
| `p_ad0f4` | `0x0AD0F4` | 1 | path_b 帧处理 |
| `p_ad700` | `0x0AD700` | 0 | path_b 帧处理（未到） |
| `v_ad030` | `0x0AD030` | **0** | 向前校验段（未进入） |
| `chgpri_int` | `0x0ACC9A` | **0** | `sys_chg_pri(8,1)`（未到） |
| `disp` | `0x0AD112` | **0** | 派发器 |
| `cmd1` | `0x082572` | **0** | cmd1 handler |
| `slp_fn` | `0x0ACE4A` | 1 | 首次休眠包装 |
| `slp_int` | `0x0ACE84` | 1 | 首次 `sys_slp_tsk` |
| `t8_rx` | `0x0AD408` | 5 | RX 路径 |
| `t8_tmr` | `0x0AD56C` | 5 | 定时器路径 |
| `u3_isr` | `0x0AD28E` | 3 | UART3 RX ISR |
| `wup8` | `0x0AD394` | 3 | `sys_wup_tsk(8)` |
| `t1_setflg` | `0x08231A` | 1 | Task1 `set_flg(9,0x8000)` |
| `t1_ret_a/b` | `0x0815C8/0x0815E0` | 1/1 | Task1 返回点 |
| `t1_wai` | `0x081622` | 1 | Task1 等待点 |

### 3.3 闸门寄存器快照（reglog `0x0ACC8C`）

```
pc=0x0ACC8C  ps=0x001F0030  r8=0x00041A56  r10=0x00041A5E  r12=0x000AD5EA
```

- r8 指向位图 `0x41A56`，与 `btstl #8, r8` 判据一致；r10 指向命令号 `0x41A5E`；r12 为重注册器 `0xAD5EA`。
- 终态 `0x41A56=0x0C`（bit3=1）→ 第二道 `bne` 走 `path_b`，与 `path_b=1`、`v_ad030=0` 吻合。

### 3.4 内存快照（三组逐字节一致）

| 区域 | 地址 | 快照（hex） |
|---|---|---|
| 帧/位图区 | `0x41A56..0x41A68` | `0c 00 00 00 00 02 00 01 01 00 01 00 00 ff 01 00 00 00 00` |
| 协议块 | `0x41844..0x4184E` | `00 03 00 00 00 02 00 03 00 04 00` |
| flag9 对象 | `0x45CB8` | 值 `0x00048704`（bit15=0x8000 已置位，与 R24 一致） |
| TCB8 | `0x45B30` | state=`0x00000010`，SP=`0x0004697C`，栈块 32/64 非零 |
| TCB1 | `0x459FC` | state=`0x00100004`，wait mask=`0x00040002` |

- 帧区要点：`0x41A56=0x0C`（bit3=1）、`0x41A5B=0x02`（RX 状态字节）、`0x41A5E=0x01`（命令号 = cmd1 索引）、`0x41A63=0xFF`、`0x41A66/67/68=00`。
- 即使派发器被进入，cmd1 handler `0x082572` 要求帧头三字节 `==0xAA`；当前 `0x41A66..68=00`，第二道判据同样不满足。

### 3.5 诊断对照结果

- **第二轮帧（`02 00 00`）**：`u3` 发送计数=2；vec 0x24 受理仍为 3（`accepts.24=3`），`u3_isr=3、wup8=3`，未产生新唤醒；帧区/协议块/flag9/TCB 终态与 `full` 完全相同。
- **延长运行（`long`，6.0s）**：终态 TCB8 `0x10`/SP=`0x4697C`、栈 32/64 非零；`disp=0、cmd1=0、h_acfea=1、h_aceac=1、gate2=1`，链路未随时间推进。
- 受理向量分布（`full`）：`0x2B=6500、0x3F=65、0x23=7、0x1E=7、0x19=257、0x13=5、0x24=3`；`second_frame` 与 `long` 同量级，无额外 0x24 受理。

### 3.6 实际执行路径（本轮观测还原）

```
entry8 0x0ACC32
  → 0x0ACE4A can_wup(8) → slp_tsk（0x0ACE84）
  ← UART3 ISR 0x0AD28E → wup_tsk(8) 0x0AD394
  → 0x0ACC72（ret8）：bit3=1，bne 跳过 0x0ACC76 段
  → 0x0ACC84 重注册 0xAD5EA → 0x0ACC8C 闸门：bit3=1，bne → path_b 0x0ACD58
  → 0x0AD4CC(2) / 0x0AD0F4(1) 帧处理
  → 0x0AD726(2) → 0x0ACEF2(1) → helper 0xACEAC(1) → 0x0ACFEA 二次休眠
  → slp_tsk 0x0AD028 → 终态 TCB8 state=0x10
（未到达：0x0AD030 校验段 → 0x0ACC9A chg_pri → 0x0ACC9C → 0x0AD112 → 0x082572）
```

## 4. 边界与未闭环项

1. **诊断激励边界**：`D300_A_RLT50=1` 为重载定时器替身模型；`D300_A_TICK2=1 / vec 0x13 / 2400ms` 与手工 UART1 七对 `55 57`、UART3 帧均为注入激励，替代未建模外设事件。本轮证明的是“既定激励下固件与模型的交互路径”，不证明真实 D300 自然启动时序、外设身份或硅片周期。
2. **TCB8 状态字 `0x10` 语义未闭环**：本仓无 RealOS 状态码权威表；`0x10` 按 R22-A/R23-A 对照推断为“休眠/未拉起态”，本轮仅确认 SP/栈块非零、与二次休眠包装 `0xACFEA` 已进入一致，未对状态码本身做硬断言。
3. **第二轮帧未被消费的原因未闭环**：`0x41A5B=0x02` 是否为 RX 忙/未就绪状态、UART3 RX 环形缓冲归属与推进条件，静态证据不足；本轮只观测到受理次数与帧区未变。
4. **`0x41A56` bit3 清位者未定位**：静态上该 bit 在 helper `0xACEAC` 被 `borl #0xA` 置位；清位站点位于未到达的向前路径，本轮未抓到写者。
5. **帧头 `0x41A66..68` 填充者未定位**：ROM 内无直接 `stb` 写站点；候选为 `0x0A1760` 簇从 `0x3F8FB/FC/FD` 转存，该簇触发条件本轮未观测。
6. **观测局限**：reglog 仅挂在 `0x0ACC8C`（gate2）；第一道闸门 `0x0ACC72` 的寄存器快照未单独采集；`0x0AD700`、`0x0AD030` 段内细节因 0 命中而无运行时数据。

## 5. 遗留与下一步（仅建议，不落地 C 改动）

> 以下地址/位/语义/建议开关名均为本轮静态+观测推断，供后续轮次验证；本轮未修改任何 C/H、未新增模型旋钮。

1. **闸门 bit3 追踪与强制放行对照**：
   - 目标：确认 `0x41A56` bit3 的写者/清位者，并在放行后定位 `0x0AD030` 校验段的下一道失败判据。
   - 建议观测：`fr-cpu.dumpmem-on-pc=0x0ACD58` 与 `0x0AD4CC`，转储 `0x41A56..0x41A68`；必要时在 HMP 只读对照后，经诊断旋钮（建议名 `D300_A_FORCE_T8_GATE`）在 `0x0ACC72` 恢复点把 `0x41A56` bit3 清 0，观察是否进入 `0x0AD030`、失败在哪条比较。
   - 验证方法：`v_ad030` 命中 ≥1；trace 不截断；记录进入 `0x0AD030` 后的 PC 序列与比较对象。
2. **帧头填充链**：
   - 目标：定位 `0x41A66..68` 的实际填充者（候选 `0x0A1760` 簇 ← `0x3F8FB/FC/FD`）。
   - 建议观测：对 `0x3F8FB/FC/FD` 加 dumpmem 快照与 `0x0A1760/6C/78` 命中计数；追溯 `0x3F8FB` 簇的写者与触发任务/ISR。
   - 验证方法：`0x41A66..68` 出现非零且 `0x082586` 三字节比较分支可区分；未填充前不宣称 handler 可派发。
3. **UART3 RX 状态机**：
   - 目标：解释第二轮帧为何未被消费（`0x41A5B=0x02` 语义、RX 环缓冲归属）。
   - 建议观测：挂 `0x0AD28E` ISR 入口 reglog 与 `0x41A5B` 写者追踪；对照首帧 `01 00 FE` 与二帧 `02 00 00` 进入 ISR 后的差异路径。
   - 验证方法：二帧后 `0x41A5B` 推进、`wup8` 或帧区发生可观测变化；区分“ISR 未受理”与“受理后未入队”。
4. **派发器可达性复核**：在 bit3 放行与帧头填充两条链任一闭环后，复核 `0x0ACC9A sys_chg_pri`、`0x0ACC9C call`、`0x0AD112` 入口、`0x3F15C` handler 表索引映射是否与静态一致；cmd1 handler `0x082572` 的 `0xAA` 帧头判据需单独验证。
5. **状态码表**：后续若取得 RealOS TCB 状态码权威表（或 oracle `emu/frbox/` 内对照），回填 `0x10`/`0x00100004` 语义并替换本轮推断标注。

## 6. 验证

- 探针：`PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r25_task8_dispatch.py` → **21 PASS / 0 FAIL / 19 INFO**；产物 `results/analysis/artifacts/r25_task8_dispatch/r25_task8_dispatch.json`。
- 断言审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 全部探针文件未发现恒真断言；75 条 WARN 为既有基线，本轮新探针未新增 WARN、0 FAIL。
- trace 完整性：三组用例步数 35,996,346 / 39,996,091 / 35,319,938，均低于上限 36M/40M/40M，`truncated=False`；步数与截断标记见 JSON `cases.<tag>.trace.total_steps / truncated`。
- 静态复核来源：`emu/fr_emu.InsnTable` 线性解码 `data/A3000111.bin`；命令表/handler 表抽样与 RPC 普查结果写入 JSON `static` 段。
- 清理：探针正常退出后删除临时 trace/log/进程目录（`/home/poohfch/d300work/r25_task8_dispatch/`）；保留 `B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等 gate 必需夹具。
