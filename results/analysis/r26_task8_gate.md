# R26-A Task8 闸门链取证（gate2 清位反事实 · 时序修正）

- 日期：2026-12-25
- 探针：`qemu-fr/tools/probe_r26_task8_gate.py`
- 工件：`results/analysis/artifacts/r26_task8_gate/r26_task8_gate.json`
- 探针计数：**33 PASS / 0 FAIL / 26 INFO**（三例：`baseline` 负对照、`poke_gate2_post` post-instruction 负对照、`poke_pregate` 放行反事实；三组 trace 均 `truncated=False`）
- 固件：`data/A3000111.bin`，基址 `0x80000`，TBR `0xFFC00`
- 审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 0 FAIL，未为本探针新增 WARN（存量 75 条 WARN 不变）

> 边界声明：本轮所有动态结论均来自 QEMU 仿真的**诊断激励 / 内存反事实**（RLT50 替身模型、TICK2 vec `0x13`/2400ms、手工 UART1 七对 `55 57`、UART3 帧 `01 00 FE`、poke 直改 RAM 位图），不等同真实 D300 硬件时序、自然启动路径或真机行为。本轮未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` C/H，未重建，未做 git 操作。

## 1. 背景与本轮目标

R25-A（`results/analysis/r25_task8_dispatch.md`）报告：Task8 经 UART3 ISR 唤醒返回 `0x0ACC72`，两道 `btstl #8, r8`（r8=`0x41A56`）判 bit3(`0x08`)，终态 `0x41A56=0x0C`，第二道 `bne` 跳 path_b `0x0ACD58`；向前校验段 `0x0AD030`、`sys_chg_pri(8,1)`（`0x0ACC9A`）、派发器 `0x0AD112`、cmd1 handler `0x082572` 全部 0 命中。

本轮复核 `translate.c` 的 `fr_tr_translate_insn` 后定位到一个时序问题：诊断 helper（`dumpmem-on-pc / pslog-on-pc / splog-on-pc / reglog-on-pc / poke-on-pc`）的 `gen_helper_*` 是在 `decode_insnN()` 生成指令本体**之后**才 append 的；运行期先执行指令本体，再按 append 顺序跑 helper。因此挂在 gate2 `0x0ACC8C` 的 poke 清位发生在该次 `btstl` 判定**之后**，`btstl` 仍读到 bit3=1 → `bne` taken；`reglog/dumpmem` 读到的也是指令执行后的寄存器/PS 与内存快照。

本轮目标：把反事实清位点挂到 gate2 **前一条普通指令**上，使清位发生在 `btstl` 之前；保留挂 gate2 的 poke 组作为 post-instruction 负对照；观测放行后是否进入 `0x0ACC90 / 0x0AD030 / 0x0ACC9A / 0x0ACC9C / 0x0AD112 / 0x082572`，并记录放行后的第一道新阻塞。

## 2. 静态普查

### 2.1 `0x41A56/57` 写 / RMW / 位操作站点

- `0x41A56` bit3 置位者（`borl` 类，mask 含 `0x08`）：
  `0x0ACEA2`、`0x0ACEDA`、`0x0AD322`、`0x0AD35A`、`0x0AD3FA`、`0x0AD442`、`0x0AD4E6`、`0x0AD66E`。
- `0x41A56` bit3 清位者（`bandl/bandh`/字节写）：
  `0x0ACB22`、`0x0ACC0C`、`0x0ACC50`（入口 `bandl u4=0` 清低 nibble）、`0x0AD344`(byte-write)、`0x0AD416`、`0x0AD468`、`0x0AD4DA`。
- 位操作站点在 FR 编码里是 `@Ri` 间接（寄存器内容即地址），RMW/位测试用 `ri`，直接读写用 `rj`；普查已按此区分。
- 全镜像未发现 `0x41A56/57` 的宽写（`sth/st`）跨字节覆盖站点，除上述字节/位 RMW 外无其他直接写者。

### 2.2 helper `0x0ACEAC` 复核

- `0x0ACEAC` 入口：r4=`0x41A5B`、r5=`0x41A5C`、r6=`0x41A5E`、r2=`0x41A56`；`0x0ACEDA` 对 r7=`0x41A56` 执行 `borl #0xA`（置 bit1、bit3），与 R25 记录一致。
- `0x0ACEA2` 同源 `borl #0xA`（前置出口分支）。
- 两道闸门之间的向前调用链：`0x0ACC76 call 0x0ACEAC` → `0x0ACC80 call 0x0ACEF2` → `0x0ACC82 call 0x0ACFEA` → `0x0ACC88 call:d 0x0AD5EA`（重注册器），随后回到 gate2 `0x0ACC8C`。

### 2.3 校验段 `0x0AD030`（103 条指令）

- 寄存器基线：r8=`0x41A5E`（命令号），r5=`0xE6908`（12B/项命令表），r6=`0x4184A`（proto 半字计数）。
- 关键比较/分支：
  - `0x0AD040 lduh [r6]` → `0x0AD046 cmp` → `0x0AD048 ble 0x0AD0A6`（proto 计数 `<=0` 早退）；
  - `0x0AD04A ldub [r8]`（命令号）×12 索引命令表，`0x0AD058 ldub` 首字节、`0x0AD05C ble`（`<=0` 早退）；
  - `0x0AD060 lduh`、`0x0AD062 ldub`、`0x0AD066 blt`、`0x0AD06C ldub [0x41A5B]`、`0x0AD070 bne 0x0AD078`；
  - `0x0AD076 borh #4, [0x41A57]`；`0x0AD084/0x0AD08A ldub` → `0x0AD08E beq`；
  - `0x0AD0A2 call:d 0x0AD700`；`0x0AD0AC ret:d` 返回，返回时 r4=`[0x41A5E]`。
- 段内位域抽取 helper：`0x0AD0AE`、`0x0AD0CE`、`0x0AD0F4`。
- 失败行为：任一 proto 计数/命令号/状态字节比较不满足即走 `0x0AD0A6 → 0x0AD0B0` 早退分支，不进入派发器。

### 2.4 派发器、命令表、handler 表

- 派发器 `0x0AD112` 唯一直接调用者：`0x0ACC9C`（静态复核 PASS）。
- 命令表 idx1（`0xE6908 + 12`）：`00 03 1E 01 00 03 F8 FB 00 04 1A 66`；b3=`0x01`，b8=`0x00041A66`（指向帧头 `0x41A66`）。
- handler 表基址 `0x3F15C`，原始 ROM 字：`0xE00180D0 0x8B60A4F6 0x8886F203 0xA4D09080`。ROM 内未搜到 `0x082572/0x082586` 的 4 字节或 3 字节指针，**索引映射未闭环**；探针只记录原始字，不把 `0x082572` 当作 ROM 事实断言。

### 2.5 帧头 `0x41A66/67/68` 与 `0x3F8FB/FC/FD` 镜像链

- `0x41A66/67/68` 全 ROM 无直接 `stb/sth/st` 存储站点（静态 PASS）；读者仅 `0x082586`（cmd1 handler `0x082572` 内三字节 `==0xAA` 判据簇）与 `0x0A1760/6C/78`。
- `0x3F8FB/FC/FD` 写者：`0x0A176A`、`0x0A1776`、`0x0A1782`，方向为 `0x41A66..68 → 0x3F8FB/FC/FD`；`0x3F8FB` 不回填帧头。`0x0A1758` 簇唯一直接调用者 `0x0A157C call:d`，触发条件是 `0x3F8D0` bit1（`btstl u4=2`）。

## 3. 动态反事实

### 3.1 基线复现（负对照，无 poke）

- 环境：`D300_A_RLT50=1` + `D300_A_TICK2=1`（vec `0x13`，2400ms）+ UART1 七对 `55 57` + UART3 帧 `01 00 FE`；其余 base 开关同 R25。
- 命中：`u3_isr=3`、`wup8=3`、`gate1=1`、`fwd_helper=1`、`h_aceac=1`、`rereg=3`、`gate2=1`、`path_b=1`；`fwd_call=0`、`v_ad030=0`、`chgpri_int=0`、`disp_call=0`、`disp=0`、`cmd1=0`。
- 现场快照：gate1 `0x41A56=0x20`（bit3 已 0，gate1 `bne` 未 taken）；gate2 reglog `ps=0x001F0030 r8=0x00041A56 r10=0x00041A5E r12=0x000AD5EA`；终态帧 `0C 00 00 00 00 02 00 01 01 00 01 00 00 FF 01 00 00 00 00`，`0x41A56=0x0C`（bit3=1），命令号 `0x41A5E=0x01`，帧头 `0x41A66..68=000000`，镜像 `0x3F8FB=000000`。
- TCB：TCB8 state `0x10`、SP `0x4697C`、栈块 32/64 非零；TCB1 state `0x100004`、wait mask `0x40002`；flag9=`0x48704`。
- 与 R25 口径差异：实测 gate1 现场 bit3=0、gate1 未挡；bit3 是在两道闸门之间的 `0xACEAC` helper 里被重新置位，真正挡在向前路径前的是 gate2。

### 3.2 post-instruction 负对照：poke 挂 gate2 `0x0ACC8C`

- 钩子挂 `0x0ACC8C`（gate2），`poke-set=0x41A56:!800`（偶地址 16 位大端字，高字节即 `0x41A56`，清 bit3 掩码 `0x0800`），`poke-max=1`。
- 时序定性：helper 在指令本体之后 append，运行期先跑 `btstl` 再跑 poke；清位发生在 `btstl` 判定之后。
- 结果：poke 钩子在 gate2 触发 `changed=1`，终态 `0x41A56=0x04`（bit3=0，PASS 证明 poke 写到了 CPU 可见 RAM）；gate2 现场 dumpmem 先于 poke，`0x41A56=0x2C`（bit3 仍置位）。
- 向前路径仍 0 命中：`fwd_call=0`、`v_ad030=0`、`chgpri_int=0`、`disp_call=0`、`disp=0`、`cmd1=0`；`path_b=1`，与基线相同。该组作为“post-instruction 清位不放行”的负对照保留。

### 3.3 放行反事实：清位点锚定 `0x0ACC84`

- 反汇编顺序（fr_emu InsnTable 核验）：`0x0ACC84 ldi:20 r12,0xAD5EA`（size4）→ `0x0ACC88 call:d r12`（size2，延迟调用）→ `0x0ACC8A ldi:8 #2,r4`（size2，**延迟槽**）→ `0x0ACC8C btstl #8,r8` → `0x0ACC8E bne 0x0ACD58` → `0x0ACC90 call 0x0AD030`。
- 锚点实测矩阵（`poke-set=0x41A56:!800`，dumpmem/reglog 挂 gate2）：
  - `0x0ACC8A`（call:d 延迟槽）：poke 未命中，`groups=0/changed=0/pc=null`；gate2 现场 bit3 仍 1，`path_b=1`，向前路径 0 命中。延迟槽上的 poke 钩子本轮未触发，不能用作清位锚点。
  - `0x0ACC80`、`0x0ACC7C`：poke 触发但 `changed=0`——该点时 bit3 本就为 0，其后 `0xACEAC` helper 又把 bit3 置回，gate2 仍挡住，向前 0 命中。清得过早会被重置位。
  - `0x0ACC84`：poke 触发 `changed=1`；gate2 现场 dumpmem `0x41A56=0x24`（bit3=0），`bne` 未 taken，`path_b=0`。
- 放行后链路逐条命中（probe 可失败真断言 PASS）：

  | 观测点 | PC | 命中 |
  |---|---|---|
  | 向前 call（校验段入口） | `0x0ACC90` / `0x0AD030` | `fwd_call=1`、`v_ad030=1` |
  | `sys_chg_pri(8,1)` | `0x0ACC9A` | `chgpri_int=1` |
  | 派发器调用点 | `0x0ACC9C` | `disp_call=1` |
  | 派发器 | `0x0AD112` | `disp=1` |
  | cmd1 读者簇 | `0x082572` | `cmd1=1` |

- 现场快照（放行例）：进入 `0x082572` 时帧 `24 20 00 00 00 02 00 01 01 00 00 00 03 FF 00 00 FE 00 00`；命令号 `0x41A5E=0x01`，帧头 `0x41A66..68=FE 00 00`，镜像 `0x3F8FB=000000`；终态命令号被清为 `0x00`。TCB8 state `0x00010004`、SP `0x46974`，`slp_fn=2`、`t8_tmr=350`，handler 校验未过后任务回到睡眠/定时器轮询，未见 UART 应答。

### 3.4 放行后的第一道新阻塞（观测，非恒真断言）

- 已进入 `0x082572` 读者簇：该函数 `0x082586` 把 r9 指向 `0x41A66`，随后三条 `ldub [r9]` 依次与 `0xAA` 比较，`bne` 任一不等即跳出（fail 路径 `0x0825BC/BE`）；三字节全等于 `0xAA` 才继续 `0x0825AC borl r8` / `0x0825AE borh r10`。
- 实测放行例帧头 `0x41A66..68=FE 00 00`（非 `AA AA AA`），镜像 `0x3F8FB=000000`：handler 的帧头/命令校验未通过，任务未下发动作即返回睡眠/定时器轮询。
- 边界提示：handler 表 `0x3F15C` 的索引→handler 映射本轮仍未闭环；`0x082572` 是按帧头 `0xAA` 读者簇入口推断的函数，探针不把它当作 ROM 事实断言。`0xFE` 这一帧头字节在全 ROM 无直接存储站点，其写入路径（RMW/其他段）尚未定位。

## 4. 静态遗留与下一步

1. **handler 表索引映射未闭环**：`0x3F15C` 原始字已记录，但 ROM 内缺 `0x082572` 指针；需在派发器入口用 reglog/转储确认索引→handler 跳转，闭环 `0x082572` 的归属。
2. **帧头 `0x41A66..68` 的写入路径**：静态无直接 `st` 站点，放行例却见到 `0xFE 00 00`；需追 RMW/其他段是否经 `0x4184A` proto 或 `0x3F8FB` 镜像回填，以及 `0xAA` 模式由哪条自然路径填进帧头。
3. **`0x41A56` 位图位语义**：bit1/bit2/bit5 的写者与含义尚未逐位闭环；`0x41A57` 的 `borh #4`（`0x0AD076`）作用位需放行后继续观测。
4. **TCB8 状态字 `0x10 / 0x00010004` 权威码表**：未与内核状态字定义对齐。
5. 后续在模型侧继续观测：`0x0AD030` 段内各比较分支返回值、命令号 `0x41A5E`、帧头/镜像填充、handler 表解析、`0x082572` 的 `0xAA` 判据失败路径。

## 5. 复现命令与产物

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r26_task8_gate.py
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

- 探针：`D:\Documents\Workbuddy\D300模拟器\D300-emulator-analysis\qemu-fr\tools\probe_r26_task8_gate.py`
- 报告：`D:\Documents\Workbuddy\D300模拟器\D300-emulator-analysis\results\analysis\r26_task8_gate.md`
- JSON 工件：`D:\Documents\Workbuddy\D300模拟器\D300-emulator-analysis\results\analysis\artifacts\r26_task8_gate\r26_task8_gate.json`
