# Round 45-A：受控 trap 命中后 Task8 TCB / 内核返回码实测

- 日期：2026-12-26
- 探针：`qemu-fr/tools/probe_r45_a_task8_tcb.py`（11 PASS / 0 FAIL / 10 INFO / 1 STATIC）
- 工件：`results/analysis/artifacts/r45_a_task8_tcb/r45_a_task8_tcb.json`
- 口径：1 例 A 侧受控配方 QEMU（`d300-a`，`A3000111.bin` 原样；`inject-vec 0x19 @ step 1,500,000` + 槽 `0x3F040` 预置 `0x0AD430` + `D300_WATCH=0x3F040` len=4 复刻 R41-C 配方）；未改 C/H、未重建 QEMU。

## 单问

R44-C 已静态证明 A 侧 `int #0x40` 的 svc `0xE9 -> 0x0FEA38`（sys_sta_tsk）是完整实现；R43-C 也已证明受控例中 `0x0ACB2C` trap 确实命中，但没有检查 Task8 TCB（`0x45B30`）与返回点 `0x0ACB2E` 的 `r12`。本轮补这一刀：受控 trap 返回后内核返回码是什么、TCB8 是否离开 `0x10`、Task8 入口 `0x0ACC32` 是否真的开始执行。

## 静态定位（镜像字节译码）

- `0x0ACB20 borh #2,r8` / `0x0ACB22 bandh #3,r8` → `0x0ACB24 ldi:8 #8,r4` / `0x0ACB26 ldi:8 #0,r5` / `0x0ACB28 ldi:8 #0xE9,r12` / `0x0ACB2A extsb r12` / `0x0ACB2C int #0x40` / `0x0ACB2E bra`。
- A 任务描述表头 `0xFE00C=0x000C001C`（12 项 × 0x1C）；Task8 记录 `0xFE0D4`：`w0=0x45B30`（TCB）、`w1=0x00080004`（tid 8, pri 4）、`w4=0x0ACC32`（入口）、`w5=0x4699C`（栈块）。
- vec 0x40 槽 `0xFFEFC=0x0FE3C0`；svc 表基址 `0x0FE3B8`，svc 0xE9 项 `0x0FE38A=0x0680` → `0x0FE3B8+0x0680=0x0FEA38`（首条 `st`，非 ret 空桩）。

## 动态结果（1 例，trace 上限 16,000,000 步）

- 激励与向量：inject 在 step 1,500,000 触发（`vec=0x19 lvl=0x10 force=1`）；vec 受理计数 `{0x2B:1902, 0x3F:9, 0x19:317, 0x13:1}`。
- 关键时序（trace step）：`stub_entry 0x080B78` @1,500,002；`cb_0ad430` @1,500,015；`sys_ref_tsk` 首次 @1,500,099（全窗口 2 次）；`W1_slot_write 0x0AD69C` 首次 @1,500,196（316 次）；`fn_acafe_entry` 首次 @1,866,151（315 次）；`bit7_btsth 0x0ACB08` 首次 @1,866,155（315 次）；**bit7 成立 `bit7_path 0x0ACB0C` @15,061,548（1 次）**；`ref_tsk_trap 0x0ACB16` @15,061,553（1 次）；`ldi_svcE9 0x0ACB28` @15,061,644（1 次）；**`sta_tsk_trap 0x0ACB2C` @15,061,646（1 次）**；`after_sta_trap 0x0ACB2E` @15,061,756（1 次）；**`task8_entry 0x0ACC32` @15,061,848（1 次，距返回点 +92 步）**。
- sys_sta_tsk 入口 `0x0FEA38` 全窗口命中 2 次（首次 @749,917 为 boot 期其它任务创建；第二次即本 trap）；`vec40_dispatch 0x0FE3C0` 30 次。
- `0x0ACB2C` 前一次性 dumpmem（step 15,061,646，`0x45B30` +0x2C）：
  `00045B30 00045B30 00000010 00040000 00000000 FFFFFFFF 00000000 FFFFFFFF 00000000 000FE0D4 FFFFFFFF`
  → 休眠态 `w2=0x00000010`，`w0/w1` 自指 `0x45B30`，`w9=0x000FE0D4`。
- `0x0ACB2E` reglog（step 15,061,756，1 条）：`ps=0x00100004`，`r0=0x00000010`，`r1=0x00000010`，`r4=0x00000008`，`r5=0x00000000`，**`r12=0x00000000`**，`r13=0x00000000`。
- log 检出 `0x0ACB2E` 后立即 gdb 中断读 TCB8（0x2C）：`000459A0 000459A0 00010004 00040000 FFFF0000 FFFFFFFF 00046974 FFFFFFFF FFDA0000 000FE0D4 FFFFFFFF`；resume 1.5 s 后再读同值。栈块 `0x4699C` 前 0x40 字节非全 0；`0x41A56` 2 字节=`2000`；中断时 PC=`0x0FE510`、SSP=`0x04616C`（两次采样相同）。
- trace 终点 15,999,951 步（触及 16,000,000 上限，truncated=True）；trap 后 trace 窗口 938,305 步。

## 结论

1. **`sys_sta_tsk(8, 0)` 返回成功**：`0x0ACB2E` 的 `r12=0x00000000`（properties 定义 `R12 [OUT err_code]`），`r4=8`、`r5=0` 保持调用参数；`0x0FEA38` 实现入口确被进入。
2. **TCB8 确实离开休眠态**：trap 前 `w2=0x00000010`、`w0/w1=0x45B30`；中断采样与 1.5 s 后采样均为 `w2=0x00010004`、`w0/w1=0x459A0`（与既有报告记录的就绪队列哨兵 `0x459A0` 一致）、`w6=0x46974`、`w8=0xFFDA0000`，栈块非全 0。低 16 位 `0x0004` 的具体状态枚举未在本轮静态确认，只记录字面值。
3. **Task8 实际开始执行**：trace 在返回点后 +92 步命中入口 `0x0ACC32` 恰好 1 次；中断时 PC 已回到 `0x0FE510`，说明 Task8 入队后已被调度并切出（不是只改了 TCB 没运行）。
4. **对 R43-C/R44-C 遗留问题的回答**：受控 trap 命中后 Task8 创建成功且入口执行；此前自然启动 TCB8=0x10 的原因就是 `0x0ACB28` 在自然启动从未到达——本受控例里 `0x41A56` bit7 直到 step 15,061,548 才由回调路径置起（`bit7_path` 1 次），随后立即走 `0x0ACB16 ref_tsk → 0x0ACB2C sta_tsk`。`0x0ACC32` 自然到达条件（`0x41A56` bit7 的自然写者）仍未闭环。

## 边界

- `inject-vec 0x19`（force=1）与槽 `0x3F040` 预置 `0x0AD430` 属诊断激励/内存反事实，不等同硅级外设自然时序、自然启动或真机行为；未刷写机身固件。
- 探针在 log 检出 `0x0ACB2E` 后立即中断采样，但“即时”采样与 trap 点之间仍隔着进程调度/轮询延迟；精确的 trap 前/后状态由 dumpmem（step 15,061,646）与 trace 锚点（15,061,646 → 15,061,756 → 15,061,848）给出。
- trace 到达 16,000,000 步上限被截断；trap 后窗口 938,305 步仅证明该窗口内 Task8 入口执行 1 次，不证明后续永不再次执行。
- reglog 仅挂 `0x0ACB2E` 单 PC；本次 1 条，与 trace `after_sta_trap=1` 一致。