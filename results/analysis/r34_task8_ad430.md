# Round 34-B：0x0AD430/0x0AD442（0x41A56 20→2c 置 bit3）调用者、门控与 gate1→gate2 写站点普查（只读取证）

- 日期：2026-12-25（CST）
- 固件：`data/A3000111.bin`（A 段基址 0x80000，TBR 0xFFC00，大端，只读）；夹具 `data/B3000112.bin`（B 段基址 0x40000，只读）
- 探针：`qemu-fr/tools/probe_r34_task8_ad430.py`（只读取证；未改既有 C/H、未重建 QEMU、未做 git 写操作）
- 工件：`results/analysis/artifacts/r34_task8_ad430/r34_task8_ad430.json`
- 计数：**PASS=20，FAIL=0，INFO=5，STATIC=2**
- 审计：`py_compile` 通过；`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 186 个探针文件 **0 FAIL**，WARN 75 条与 R31/R32/R33 基线一致，R34 新增 **0 WARN**；探针退出码 0。

## 0. 边界声明

本轮 **0 例 QEMU 动态运行**：R31 repro_base 第二遍 gate2 现场在 step 27.34M，超出 15M 步/例上限，重跑只会截断；动态序列全部来自 R31 保留工件 `r31_task8_tail.json`（repro_base 三帧配方：UART3 `01 00 FE / 02 00 00 / 03 00 00`，帧间隔 1.4s，poke `0x41A56:!800` 钩 0x0ACC84，D300_WATCH 影子区；trace 39,995,520 步，`truncated=False`）。R31 动态结论来自 QEMU 仿真诊断激励（RLT50 替身、TICK2 vec 0x13、手工帧、poke 直改 RAM），不等同自然启动、真机时序或真机行为；探针未刷写任何机身固件。

## 1. 结论速览

1. **第二遍触发 0x0AD442 的站点**：`0x0AD442`（函数 `0x0AD430`，`borl #0xC R8`，R8=0x41A56），step **27,340,602**，现场 **20→2c**，bit2/bit3 置起。
2. **首遍并非没走到**：同一站点 step **15,240,339** 同样 **20→2c**；bit3 随后被诊断 poke `0x0ACC84`（step 15,240,681，**2c→24**）清掉。第二/三遍 poke_max=1 已在首遍消耗，bit3 不再被清、保留到 gate2。
3. **gate1→gate2 区间内除 0x0AD442 外无其他固件写 0x41A56**：第二遍、第三遍区间内只有 0x0AD442 一笔；首遍区间另有一笔 poke（非固件写）。
4. **0x0AD430 没有相对 call 直连、没有固件表项 u32 指针**；唯一把 0xAD430 载入寄存器的是 `0x0AD424 ldi:20 R4=0xAD430`（在逐 RX 字节入口 `0x0AD408` 的 R4≠2 分支内），随后 `0x0AD428 call 0xAD67C` 注册 helper；helper `0xAD67C` 在 R5≠0、R4≠0 时把 R4 指针写入槽 **0x3F040**。**读槽 0x3F040 后间接调用 0xAD430 的站点，静态面与工件均未定位到（见第 6 节遗留）**。
5. **函数体门控**：`0x0AD442 borl #0xC` 之前没有任何 cmp/分支门控——进入 `0x0AD430` 即无条件置位；真正的门控条件是"是否被调用"。

## 2. 静态解码：函数 0x0AD430 体（A 段，0xAD430 → 0xAD4CA ret）

| PC | 指令 | 作用 |
|---|---|---|
| 0x0AD430 | `stm1` / 0x0AD432 `st` / 0x0AD434 `enter #4` | 入口保存帧 |
| 0x0AD436 | `ldi:20 R9=0x41A64` | 字段指针 |
| 0x0AD43A | `ldi:20 R8=0x41A56` | 帧状态字节载入 R8 |
| 0x0AD43E | `ldi:20 R10=0x41A60` | 字段指针 |
| **0x0AD442** | **`borl #0xC R8`** | **置 0x41A56 bit2/bit3（20→2c）；入口无条件** |
| 0x0AD444 | `R4=2`；0x0AD446 `call:d 0xAE408` | 调用 helper（R4=2，R5=0） |
| 0x0AD44A | `R6=0xAD5EA`；0x0AD44E `R4=2`；0x0AD450 `call:d 0xAD58E` | 第二 helper |
| 0x0AD464 | `cmp R0,16`；0x0AD466 `bne 0xAD4BC` | 16 号分支门控 |
| 0x0AD468 | `bandh #0xB R8` | 清 0x41A56 高 nibble（不动 bit3） |
| 0x0AD46A | `call:d 0xAD56C`；0x0AD470 `call:d 0xAD4CC` | 收尾 helper |
| 0x0AD474…0xAD4B8 | `lduh/orh` 字段拼装、`stb` 拷贝 R9/R10 字段 | 状态字段搬运 |
| 0x0AD4C4 | `leave`；0x0AD4C6 `ld`；0x0AD4C8 `ldm1`；0x0AD4CA `ret` | 返回 |

- 函数体内能置 bit3 的低 nibble 或站点**只有 0x0AD442**；`bandh #0xB` 属高 nibble 清理，不触 bit3。
- 函数体内其余寄存器指针：R9=0x41A64、R10=0x41A60。

## 3. 静态：0x0AD430 调用站点普查

| 枚举面 | 命中 | 说明 |
|---|---|---|
| A/B 段相对 `call`/`call:d` 直连 0x0AD430 | **0** | 全段解码扫描，rel12 目标无一等 0x0AD430 |
| `ldi:20/ldi:32` 载入 0x0AD430 | **1**：`0x0AD424 R4` | 位于 0x0AD408 R4≠2 分支内 |
| 固件表项 u32BE `0x000AD430`（A/B 原始字节） | **0** | 大端四字节扫描无命中 |

注册链（静态解码）：

| PC | 指令 | 说明 |
|---|---|---|
| 0x0AD408 | `st/enter`；0x0AD40C `ldi R6=0x41A56` | 逐 RX 字节入口（R31 锚点 t8_rx） |
| 0x0AD410 | `cmp R4,2`；0x0AD412 `bne:d → 0x0AD422` | R4 分支 |
| 0x0AD414 支（R4==2） | `R6+=1`；`bandh #0xE R6`；`R4=0xAD5EA`；0x0AD41C `call:d 0xAD67C` | 注册 helper 0xAD5EA |
| 0x0AD422 支（R4≠2） | `borh #1 R6`；0x0AD424 `R4=0xAD430`；0x0AD428 `call 0xAD67C` | 注册 helper 0xAD430 |
| 0x0AD67C | `R6=0x3F040`；0x0AD694 `cmp R5,0`；0x0AD698 `cmp R4,0`；0x0AD69C `st [R6],R4` | R5≠0 且 R4≠0 时，R4 指针写入槽 0x3F040；R5=1/2/3/4 另走定时掩码分支 |

> 注：0x0AD408 R4 由调用者/上层状态决定；0xAD67C 的 R5 选择号在当前静态面内未追到实参。读槽 0x3F040 后 `call:d @R?` 的派发站点未在本静态面内定位。

## 4. 静态：0x41A56 写站点与 bit3 能力普查

低 nibble 或掩码含 bit3（0x08）、可置 bit3 的站点（R 基址在载入处指向 0x41A56）：

| PC | 指令 | 掩码 | 说明 | repro_base 是否触发 |
|---|---|---|---|---|
| 0x0AD322 | `borl #9 R10` | 0x9（bit0+bit3） | 0xAD31E 段 | 未触发 |
| 0x0AD35A | `borl #9 R10` | 0x9（bit0+bit3） | 0xAD356 段 | 未触发 |
| 0x0AD3FA | `borl #8 R0` | 0x8（bit3） | 0xAD3F6 段 | 未触发 |
| **0x0AD442** | **`borl #0xC R8`** | **0xC（bit2+bit3）** | **目标函数 0xAD430** | **三遍各 1 笔** |
| 0x0AD66E | `borl #8 R4` | 0x8（bit3） | 0xAD662 段，`btstl R0` 条件分支内 | 未触发 |

其余 0x41A56 引用站点为 high-nibble `borh/bandh`（只动 bit7–bit4）、`bandl` 清低 nibble、`ldub/lduh/btstl/btsth` 读取或位测试；不具备置 bit3 的能力。repro_base 工件中实际出现的 0x41A56 写 PC：`0x0ACC22 borh`、`0x0ACB20 borh`、`0x0ACB22 bandh`、`0x0ACC50 bandl #0xF0`、`0x0AD442 borl`、`0x0ACDB2 bandh`、诊断 poke `0x0ACC84`（非固件）。

## 5. R31 工件回放：gate1→gate2 区间 0x41A56 写事件

锚点步号：gate1 `[15,107,153 / 27,208,398 / 39,484,451]`；gate2 `[15,240,695 / 27,341,271 / 39,614,614]`；t8_rx 锚点 15 个（每遍 5 次）。

| 遍次 | gate1 step | 区间内写事件（step / watch_pc / old→new） | gate2 现场 |
|---|---|---|---|
| 第一遍（01 00 FE） | 15,107,153 | 15,240,339 `0x0AD442` 20→2c；15,240,681 `0x0ACC84`（poke）2c→24 | 0x24（bit3=0，落校验段） |
| 第二遍（02 00 00） | 27,208,398 | 27,340,602 `0x0AD442` 20→2c；无 poke | 0x2C（bit3=1，走 path_b） |
| 第三遍（03 00 00） | 39,484,451 | 39,614,258 `0x0AD442` 20→2c；无 poke | 0x2C（bit3=1，走 path_b） |

- 0x0AD442 共 3 笔（每遍一笔），步号邻近各遍第 5 个 t8_rx 锚点（rx[4]=15,240,344、rx[9]=27,340,607、rx[14]=39,614,263）。
- 第二遍区间内除 0x0AD442 外无其他固件写 0x41A56；首遍区间内另一笔为诊断 poke，非固件写。

## 6. 结论与遗留

- **谁在第二遍触发 0x0AD442**：固件侧执行流进入函数 `0x0AD430`，由其入口无条件 `borl #0xC` 置位；触发点 step 27,340,602，20→2c。动态调用者 PC（返回地址/进入 0xAD430 的 call 站点）工件未记录：R31 未挂 0x0AD430 入口/返回断点，watch 只存指令 PC。
- **首遍为何 gate2 落 0**：同一 0x0AD442 已走到并置位（15,240,339，20→2c），bit3 被诊断 poke 0x0ACC84（15,240,681，2c→24）清掉；不是固件没走到、也不是固件清位链路。
- **还差哪条观测才能钉死调用者**：需要放开步数窗口（或在 ≤15M 短跑内）于 `0x0AD430` 入口、返回点及 `0x0ACC88` 类间接调用点挂断点，抓调用返回地址、R4/R5/R8 实参与 0x3F040 槽内容，确认是 0xAD408 R4≠2 分支注册的 0xAD430 由哪个派发站点经槽 0x3F040 间接调入。
- 0xAD31E/0xAD356/0xAD3F6/0xAD662 四处静态可置 bit3 的站点在 repro_base 未触发；其触发条件与帧内容对应关系本轮未展开。

## 7. 复现与清理

- 复现：`cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r34_task8_ad430.py`；末行输出 PASS/FAIL/INFO/STATIC 计数与 JSON 路径，退出码 0。
- 临时目录 `/home/poohfch/d300work/r34_task8_ad430` 已由探针收尾 `shutil.rmtree` 删除；本轮 `/tmp` 审计日志、`__pycache__` 中的探针 `.pyc` 已清。
- 保留：夹具 `data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件；未触碰上述文件；无残留 `qemu-system-fr` 进程；未做 git add/commit/push；未改 KNOWN_ISSUES.md / README / 既有报告。
