# R37-B —— vec 0x19 ISR stub（0x080B78）动态闭合取证

- 轮次：Round 37-B（窄单问，承接 R36-B 遗留）
- 日期：2026-12-25
- 固件：data/A3000111.bin（A 段基址 0x80000，大端，只读）；夹具 data/B3000112.bin（B 段基址 0x40000，只读）
- 探针：qemu-fr/tools/probe_r37_vec19_stub.py（只读取证；未改既有 C/H、未重建 QEMU、未做 git 写操作）
- 工件：results/analysis/artifacts/r37_vec19_stub/r37_vec19_stub.json
- QEMU 动态运行：1 例；total_steps=14,999,941，truncated=False，停止原因 step_cap（软上限 14,500,000，trace 上限 15,000,000）
- 计数：PASS=6，FAIL=0，INFO=9，STATIC=0；py_compile 通过；audit_assertions.py qemu-fr/tools → 196 个探针文件 0 FAIL，75 条 WARN 与基线一致，本探针 0 新增 WARN；探针退出码 0。

## 1. 结论（先行）

1. 本 15M 步窗口内，stub 入口 0x080B78 未被进入（实测计数 0）。
   - trace 对 7 个 stub 锚点（0x080B78 / 0x080B82 / 0x080B8C / 0x080B94 / 0x080B96 / 0x080B98 / 0x080BA4）全部 0 命中。
   - vec 0x19 受理 0 次；RLT50 替身 arms=0 / fires=0 / underflow=0：固件在本窗口内未对 RLT50 直页 0x0050..0x0057 武装，核心没有收到 vec 0x19 请求。
2. 槽 0x3F040 停住时内容 = 0x00000000（实测 gdb 内存读取）。
   - 看门狗记录 4 次写槽，全部在 step 9802、PC 0x080516（引导早期零化，old/new 均 00）；注册回调的写入站 0x0AD69C（R34/R35 回放）未在本窗口到达。
3. 0x080B94 call @R0 未走到：无 reglog 采样（目标 R0 未取得）。非空派发路径在本例未动态触发；0x080BA4 reti 命中 0 次。
4. 边界（实测锚点 + 回放推断，非本例直接观测）：R31 repro_base 首遍 task8 链 step 锚点 entry8 14,906,811 → gate1 15,107,153 → gate2/disp 15,240,695 / 15,240,981；R34 记录槽写入首遍 15,240,339、第二遍 27,340,602。本例停在 14,999,941，刚过 entry8、未到 gate1；RLT50 武装/到期与回调 0x0AD430 的非空派发落在 15M/例上限之外，需第二遍窗口补抓。

## 2. 取证方法与边界

- 动态：1 例 QEMU，配方沿用 R31 repro_base（RLT50 替身开、UART1/UART3、XFER524/534、TICK2、TIMER2 vec 0x13、poke 门控 0x0ACC84 位图 0x41A56:!800）；三帧手工 UART3 激励 [0x01,0x00,0xFE] / [0x02,0x00,0x00] / [0x03,0x00,0x00]。
- 观测挂点：fr-cpu.trace-insn=15,000,000 逐指令 trace；reglog-on-pc=0x080B94（call 站点，上限 32 条）；watch 槽 0x3F040（4 字节）；停住后 gdb 读槽 0x3F040、HMP info registers 取最终 PC/SSP 并采样栈帧。
- 静态：A/B 固件只读反汇编（fr_emu InsnTable，口径同 R31/R34/R35/R36）；向量槽按 FR 倒序 TBR + (255 - vec) * 4；全镜像 u32BE 绝对指针 + 邻桩槽位核对。
- 回放：R34 r34_task8_ad430.json、R35 r35_slot3f040.json 注册链/派发候选；R31 r31_task8_tail.json 步骤锚点与受理计数。
- 边界：诊断激励（RLT50 替身 / 手工 UART3 帧 / poke 直改位图）不等同自然协议帧、真机时序或自然启动；未刷写机身固件；探针未触碰夹具 B3000112.bin、ctx_*.raw、gate_*.log。

## 3. 静态证据（PASS 项）

| 检查 | 实测 | 结果 |
|---|---|---|
| A 段 vec 0x19 表项 = stub 入口 0x080B78（槽 0x000FFF98） | entry=0x080B78 slot=0x000FFF98 | PASS |
| 0x080B82 ldi:20 R4=0x3F040 | i20=258112(0x3F040) ri=4 | PASS |
| 0x080B8C / 0x080B92 均 ld R0,[R4]；0x080B94 call @R0 | rj=4 ri=0；call ri=0 | PASS |
| 0x080BA4 reti；邻桩 0x080B4A / 0x080BA6 存在 | 三址均解码成功 | PASS |
| 邻桩槽 0x3F03C(vec0x18) / 0x3F044(vec0x1A) 步长 4 | 18=0x3f03c 1A=0x3f044 | PASS |
| 除向量表槽外无指向 0x080B78 的 u32BE 绝对指针 | A_table=[0xfff98] A_out=[] B=[] | PASS |

## 4. 动态证据（本例实测）

| 项 | 值 | 来源 |
|---|---|---|
| 例数 / 停止原因 | 1 / step_cap | meta.qemu_runs、dynamic.stopped_by |
| total_steps / truncated | 14,999,941 / False | dynamic.trace |
| stub 锚点命中计数 | entry=0 ldi_r4=0 ld_r0=0 call=0 bra_null=0 shared_tail_call=0 reti=0 | dynamic.trace.counts |
| vec 受理 | 2B=1707, 3F=7, 13=1；19=0 | dynamic.log.accepts |
| RLT50 | arms=0 fires=0 underflow=0 | dynamic.log |
| 槽 0x3F040 停住值 | 0x00000000（bytes 00000000） | dynamic.slot_final |
| 写槽次数 / 首步 | 4 次，均 step 9802，insn_pc 0x080516（引导早期零化） | dynamic.watch_slot_writes |
| 0x080B94 reglog | 空（非空调 @R0 未走到） | dynamic.reglog_call |
| 最终 PC / SSP | 0x0FE510 / 0x04616C；栈上 A 段返回地址候选 [] | dynamic.final、stack_ret_candidates |

### 4.1 回放锚点（R31/R34/R35，非本例直接观测）

- R31 repro_base 全量 trace 39,995,520 步（truncated=False），vec 0x19 受理 1139；本例 14.999M 窗口内 0 次。
- R31 首遍步骤锚点：entry8 14,906,811、gate1 15,107,153、gate2 15,240,695、disp 15,240,981；第二遍 entry8 27,207,493。
- R34 注册链：目标 0x0AD430，槽 0x3F040，写入站 0x0AD69C（st [R6=0x3F040],R4，R5≠0,R4≠0）；清槽站 0x0AD6EA / 0x0AD6FE。
- R35 派发候选：0x080B94 call @R0，槽 0x3F040。

## 5. 事实与推断区分

- 实测事实：本例 trace 内 7 个 stub 锚点 0 命中；vec 0x19 受理 0；RLT50 未武装/未到期；槽 0x3F040 停住为 0；4 次写槽均为引导早期零化；注册站 0x0AD69C 未到达。
- 推断（基于回放锚点，未在本例闭环）：RLT50 武装与回调 0x0AD430 的非空派发发生在 task8 链穿越约 14.9–15.24M 之后；0x0AD430 槽位在第二遍 27,340,602 步才保留（R34）。15M/例上限使该段窗口未覆盖。
- 未取得：0x080B94 的 R0（call 目标）、回调内执行现场、stub 逐条返回路径与栈上返回地址。

## 6. 遗留项

1. 硅级物理外设身份（哪台定时器/事件源 raise vec 0x19）未闭环；模型侧仅 RLT50 替身，默认关。
2. 非空派发 0x080B94 → 0x0AD430 需第二遍窗口（>15.24M 步，槽保留于 27.34M）在入口/调用/返回断点补抓；受 15M/例上限限制，本轮未跑第二例。
3. 栈上逐次返回地址未逐条采样（reglog 仅挂单 PC，停住时刻栈帧为任意态）。
4. 缩配建议（下一轮）：若需在 15M 内触达非空派发，可在入口 0x080B78 挂 reglog、0x080B94 挂 dumpmem 读槽 0x3F040，并以 poke 直接预置槽位 0x3F040=0x0AD430 做内存反事实验证（仍属诊断激励，不等同自然时序）。

## 7. 复现与清理

- 复现：cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r37_vec19_stub.py；末行输出 PASS/FAIL/INFO/STATIC 计数与 JSON 路径，退出码 0。
- 临时目录 /home/poohfch/d300work/r37_vec19_stub 已由探针收尾 shutil.rmtree 删除；/tmp 无 r37 临时脚本；探针 .pyc 缓存已清。
- 保留：夹具 data/B3000112.bin、ctx_*.raw、gate_*.log、run_gate_r37.sh 及既有 r37 工件目录；未触碰上述文件；无残留 qemu-system-fr 进程；未做 git add/commit/push；未改 KNOWN_ISSUES.md / README / 既有报告。
