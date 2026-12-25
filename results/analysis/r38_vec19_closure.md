# R38-A —— vec 0x19 stub 派发链到回调 0x0AD430 的动态闭合取证

- 轮次：Round 38-A（窄单问，承接 R36-B 静态 / R37-B 自然窗口边界）
- 日期：2026-12-25
- 固件：`data/A3000111.bin`（A 段基址 0x80000，大端，只读）；夹具 `data/B3000112.bin`（B 段基址 0x40000，只读）
- 探针：`qemu-fr/tools/probe_r38_vec19_closure.py`（只读取证 + 诊断激励；未改既有 C/H、未重建 QEMU、未做 git 写操作）
- 工件：`results/analysis/artifacts/r38_vec19_closure/r38_vec19_closure.json`（20K，≤1MB）
- QEMU 动态运行：1 例（记录例）；total_steps=14,999,981，truncated=False，停止原因 step_cap（trace 上限）
- 计数：PASS=6，FAIL=0，INFO=10，STATIC=0；py_compile 通过；`audit_assertions.py qemu-fr/tools` → 199 个探针文件 0 FAIL，75 条 WARN 与基线一致，本探针 0 新增 WARN；探针退出码 0。

## 1. 结论（先行）

1. **注入 vec 0x19 确实进入 stub 0x080B78**：一次性注入在 step 1,500,000 落地，stub 入口首步 1,500,002；vec 0x19 受理 1 次（注入）+ 后续 RLT50 替身自然到期 317 次，合计 318。
2. **反事实槽位被 CPU 读到**：注入当拍经 CPU 地址空间把槽 0x3F040 预置为 0x000AD430；stub 在 0x080B8C `ld R0,[R4]`（step 1,500,010）读到的槽值 dumpmem 为 `00 0A D4 30`（=0x0AD430）。
3. **非空派发成立**：0x080B94 `call @R0` 首条 reglog R0=0x000AD430、R4=0x0003F040；call 目标 = **0x0AD430**，回调入口 0x0AD430 首步 1,500,015。
4. **回调体内走到位图写入并完整返回**：
   - 0x0AD442 `borl #0xC R8`（R8=0x41A56，位图 0x41A56）命中 1 次（首步 1,500,021）；
   - 0x0AD468 `bandh R8`、0x0AD4B2 `stb`、0x0AD4BA `stb` 各命中 1 次；
   - 回调经 0x0AD4CA `ret` 返回（首步 1,500,256），回到 stub 0x080B96（step 1,500,257），stub 恢复寄存器后在 0x080BA4 `reti`（首步 1,500,263）。
5. **闭环路径（本例首条派发）**：
   `inject vec 0x19 → 0x080B78 → 0x080B82(R4=0x3F040) → 0x080B8C(读槽=0x0AD430) → 0x080B94 call @R0=0x0AD430 → 0x0AD430 回调体(含 0x0AD442 位图写) → 0x0AD4CA ret → 0x080B96 → 0x080BA4 reti`。

### 1.1 边界（务必随结论一并理解）

- **诊断激励**：vec 0x19 由模型 `inject-at-step / inject-vec / inject-force=1` 一次性注入，force 绕过 PS I/ILM 门槛；不等同硅级外设自然时序、自然启动或真机触发。
- **内存反事实**：槽 0x3F040=0x0AD430 是本轮注入当拍经 CPU 侧半字 OR 预置的，不是固件经注册站 0x0AD69C 自然注册的结果；不充自然注册证明。
- 后续重复进入（314 次 stub）大多由 RLT50 替身到期触发，reglog 记录的 call 目标依次为 0x0AD430、0x0AD4F4、0x000ACAFE；**回调 0x0AD430 本体在本例只进入 1 次**（首条反事实派发），其余派发落到别的槽值。停住时刻槽值 0x000ACAFE 反映的是后续状态，不是预置值。
- 未刷写机身固件；探针未触碰夹具 B3000112.bin、ctx_*.raw、gate_*.log。

## 2. 取证方法与边界

- 动态：1 例 QEMU（repro_base 类环境：ADC/TICK/DISPATCH、UART1/UART3、XFER524/534、RLT50、TICK2、TIMER2 vec 0x13）；三帧手工 UART3 激励沿用 R31/R37。
- 观测挂点：逐指令 trace（上限 15,000,000）；reglog-on-pc=0x080B94（call 站点，上限 32 条）；dumpmem-on-pc=0x080B8C（读槽点，截 0x3F040 四字节）；停住后 gdb 读槽、HMP `info registers` 取最终 PC/SSP 并采样栈帧。
- 激励/预置（CPU 侧，不走 gdb 暂停态写）：
  - `inject-at-step=1,500,000`、`inject-vec=0x19`、`inject-level=0x10`、`inject-force=1`；
  - `inject-set-addr=0x3F040 / inject-set-mask=0x000A`、`inject-set2-addr=0x3F042 / inject-set2-mask=0xD430`：注入当拍把两个大端半字 OR 成 0x0AD430（槽在注入前自然为 0，OR 即赋值）。
- 静态：A/B 固件只读反汇编（fr_emu InsnTable，口径同 R31–R37）；向量槽按 FR 倒序 TBR + (255 - vec) * 4。
- 回放：R34 注册链（目标 0x0AD430、槽 0x3F040、写入站 0x0AD69C、清槽站 0x0AD6EA/0x0AD6FE）；R35 派发候选 0x080B94 / 槽 0x3F040；R37 自然窗口（15M 内 vec 0x19 受理 0）。

### 2.1 探针迭代中排除的手段（留档，不作结论）

- 早期版本用 gdbstub `M` 包在暂停态把 0x0AD430 写入槽 0x3F040：gdb 回读为 0x0AD430，但 stub 在 0x080B8C 的 CPU/dumpmem 读取仍为全 0，非空派发未成立。即 gdb 写落到的 backing 与 CPU/dumpmem 读取路径在本模型不可见。最终改用模型既有的 CPU 侧 `inject-set/inject-set2` 半字 OR 通路（`fr_poke_st16` 走 address_space_memory），槽值被 stub 的 `ld` 读到。

## 3. 静态证据（PASS 项，复跑 R36/R37 基线）

| 检查 | 实测 | 结果 |
|---|---|---|
| A 段 vec 0x19 表项 = stub 入口 0x080B78（槽 0x000FFF98） | entry=0x080B78 slot=0x000FFF98 | PASS |
| 0x080B82 ldi:20 R4=0x3F040 | i20=258112(0x3F040) ri=4 | PASS |
| 0x080B8C ld R0,[R4]；0x080B94 call @R0 | rj=4 ri=0；call ri=0 | PASS |
| 0x080BA4 reti | reti | PASS |
| 回调 0x0AD430 入口 stm1；0x0AD442 borl #0xC R8；0x0AD4CA ret | 430=stm1；442=borl ri=8 u4=12；CA=ret | PASS |
| 除向量表槽外无指向 0x080B78 的 u32BE 绝对指针 | A_table=[0xfff98] A_out=[] B=[] | PASS |

## 4. 动态证据（记录例实测）

### 4.1 首条派发时序（step，按 trace 首步）

| 锚点 | PC | 首步 | 命中计数 | 现场 |
|---|---|---|---|---|
| stub 入口 | 0x080B78 | 1,500,002 | 314 | ISR 序言 |
| ldi R4=槽 | 0x080B82 | 1,500,007 | 314 | R4=0x3F040 |
| 读槽 ld R0,[R4] | 0x080B8C | 1,500,010 | 314 | dumpmem 槽字节 `00 0A D4 30` |
| call @R0 | 0x080B94 | 1,500,014 | 314 | reglog R0=0x000AD430，R4=0x0003F040，R5=0 |
| 回调入口 | 0x0AD430 | 1,500,015 | 1 | stm1 |
| 位图写 borl #0xC R8 | 0x0AD442 | 1,500,021 | 1 | R8=0x41A56，mask 12 |
| 注册/helper | 0x0AD67C | 1,500,035 | 316 | 回调体内调用 / 后续派发共用 |
| bandh R8 | 0x0AD468 | 1,500,159 | 1 | 回调体条件分支后 |
| stb1 | 0x0AD4B2 | 1,500,248 | 1 | 回调体写字节 |
| stb2 | 0x0AD4BA | 1,500,252 | 1 | 回调体写字节 |
| 回调 ret | 0x0AD4CA | 1,500,256 | 1 | 弹回 stub |
| stub 空槽/返回分支 | 0x080B96 | 1,500,257 | 314 | ret 落点后继续 |
| stub reti | 0x080BA4 | 1,500,263 | 314 | 中断返回 |

### 4.2 受理 / 替身 / 停住状态

| 项 | 值 | 来源 |
|---|---|---|
| total_steps / truncated | 14,999,981 / False | dynamic.trace |
| vec 受理 | 2B=1644，3F=9，19=318，13=1 | dynamic.log.accepts |
| RLT50 | arms=317，fires=317，underflow=0 | dynamic.log |
| inject | vec=0x19 lvl=0x10 force=1，落地 step=1,500,000 | dynamic.inject |
| call 站点后续 R0 | 0x0AD430 → 0x0AD4F4 → 0x000ACAFE（重复 0x000ACAFE） | dynamic.reglog_call |
| 停住 PC / SSP | 0x0FE510 / 0x04616C | dynamic.final |
| 停住时刻槽值 | 0x000ACAFE（后续状态，非预置值） | dynamic.slot_final |
| 栈上 A 段返回地址候选 | []（停住时刻栈帧为任意态，未逐条采样） | dynamic.stack_ret_candidates |

### 4.3 回调体内命中 PC 序列（0x0AD430 → 0x0AD4CA）

`0x0AD430, 432, 434, 436, 43A, 43E, 442, 444, 446, 448, 44A, 44E, 450, 452, 454, 456, 458, 45A, 45C, 45E, 460, 462, 464, 466, 468, 46A, 46C, 46E, 470, 472, 474, 478, 47A, 47E, 480, 482, 484, 486, 488, 48A, 48C, 48E, 490, 492, 494, 496, 498, 49A, 49C, 49E, 4A0, 4A2, 4A4, 4A6, 4A8, 4AA, 4AC, 4AE, 4B0, 4B2, 4B4, 4B6, 4B8, 4BA, 4C4, 4C6, 4C8, 4CA`（JSON `dynamic.trace.callback_pcs_hit`）。序列在 0x0AD4BC..0x0AD4C2 区间未命中（回调内条件分支未走该路径）。

## 5. 事实与推断区分

- 实测事实：注入 vec 0x19 进入 stub；首条派发读槽=0x0AD430、call 目标=0x0AD430；回调 0x0AD430 进入 1 次，执行 0x0AD442 位图写、bandh、两处 stb，经 0x0AD4CA ret 返回；stub 0x080BA4 reti 命中。
- 推断（基于 R34/R35 回放，非本例逐指令证明）：正常自然流程下，槽 0x3F040 由注册站 0x0AD69C 在 task8 链后段写入 0x0AD430；本例是用 CPU 侧半字 OR 提前把槽位置成该值，跳过了自然注册时机。
- 未取得：回调返回后 REALOS 调度衔接；栈上逐次返回地址（仅停住时刻采样）；0x0AD430 的完整业务语义。

## 6. 遗留项

1. 硅级物理外设身份（哪台定时器/事件源自然 raise vec 0x19，位图 0x41A56 bit8）未闭环；模型侧仅 RLT50 替身 + inject 激励。
2. 探针软停阈值未在闭环后及时截断：首条闭环在 step 1,500,263 已完成，但运行一直到 trace 上限 14,999,981（仍 truncated=False、≤15M）；early-stop 判定待下一轮收紧。
3. 后续重复派发落到 0x0AD4F4 / 0x0ACAFE 等其他槽值，其注册/改写来源未在本轮逐条追踪。
4. 栈上逐次返回地址未指令级记录；停住帧为任意态。

## 7. 复现与清理

- 复现：`cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r38_vec19_closure.py`；末行输出 PASS/FAIL/INFO/STATIC 计数与 JSON 路径，退出码 0。
- 临时目录 `/home/poohfch/d300work/r38_vec19_closure` 由探针收尾 `shutil.rmtree` 删除；`/tmp/r38_run.log` 为本轮运行日志，已在收尾时清理；探针 `.pyc` / `__pycache__` 已清。
- 保留：夹具 `data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 及既有 r31–r37 工件目录；未触碰上述文件；无残留 `qemu-system-fr` 进程；未做 git add/commit/push；未改 KNOWN_ISSUES.md / README / 既有报告。
