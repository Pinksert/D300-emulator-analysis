# Round 34-C：候选 walker 两段 `0x17926C..0x1792EB` / `0x178FD2..0x17905B` 自然启动动态复核

> 2026-12-25。单问只读取证，本机仓库 HEAD `1282b63`。未改 C/H、未重建 QEMU、未做 git 写操作。
> 复用 R31-B `baseline_natural` 配方（`probe_r31_dev700_entry.py`），本轮总计 **1 例**，
> trace 上限 15,000,000 步；未截断。

## 1. 问题与口径

承接 R33-B（`r33_dev700_walker.md`）：R33 静态解码出两段候选表遍历器，但 R31 基线只监控了
等待器 `0x175A82` 与目标 handler `0x17827A`/`0x178B92`（均 0 命中），两段 walker 自身 PC
未被监控，故 R33 不能记 0 命中。本轮把两段窗口内的指令 PC 全部纳入 trace 解析，回答：

- 段 #1 `0x17926C..0x1792EB`（表首 `0x1CA570` 侧，步长 8，候选间接分派 `0x1792DC call r0`）：
  监控 `0x179270`、`0x179274`、`0x1792A8`、`0x1792DA`、`0x1792DC`、`0x1792C8`。
- 段 #2 `0x178FD2..0x17905B`（表尾 `0x1CA778` 侧，步长 0xC）：监控 `0x178FD6`、`0x178FE4`、
  `0x178FEA`、`0x178FF0`、`0x179006`。
- 复核站点：等待器 `0x175A82`、目标 handler `0x17827A`、`0x178B92`。

口径：

- trace 行格式（`helper.c HELPER(fr_trace)`）：`insn_count pc env->pc seq`，第 2 列为本次执行 PC；
  命中次数与首达 step 均从 trace 解析，不做反推。
- 零命中结论以 `trace_steps < trace_limit`（未截断）为前提；观测走 INFO/STATIC，不充 PASS 断言。
- `0x1792DC call r0` 命中瞬间的 r0 / 表项槽位：trace 不含寄存器；gdbstub 寄存器视图（g 包）
  本轮实测，能读到什么记什么。

## 2. 动态命中（baseline_natural，1 例）

| 站点 | PC | 命中 n | 首达 step |
|---|---|---|---|
| 段 #1 `0x179270` | `0x179270` | 0 | None |
| 段 #1 `0x179274` call r12 | `0x179274` | 0 | None |
| 段 #1 `0x1792A8` ldi r4=0x1CA570 | `0x1792A8` | 0 | None |
| 段 #1 `0x1792DA` ld r0 | `0x1792DA` | 0 | None |
| 段 #1 `0x1792DC` **call r0** | `0x1792DC` | 0 | None |
| 段 #1 `0x1792C8` add r4,#8 | `0x1792C8` | 0 | None |
| 段 #2 `0x178FD6` ldi r4=0x9F59EE68 | `0x178FD6` | 0 | None |
| 段 #2 `0x178FE4` ldi r8=0x1CA778 | `0x178FE4` | 0 | None |
| 段 #2 `0x178FEA` ldi r12=0x175A82 | `0x178FEA` | 0 | None |
| 段 #2 `0x178FF0` call r12 | `0x178FF0` | 0 | None |
| 段 #2 `0x179006` add r8,#0xC | `0x179006` | 0 | None |
| 等待器兄弟 `0x175A82` | `0x175A82` | 0 | None |
| 目标 handler `0x17827A` | `0x17827A` | 0 | None |
| 目标 handler `0x178B92` | `0x178B92` | 0 | None |

- 例步数：**14,997,492**，`truncated=false`（limit 15,000,000，未截断）。
- 两段监控点合计命中：段 #1 n=0，段 #2 n=0。
- 与 R31-B 基线一致：等待器 `0x175A82` 与两个目标 handler 在同一配方自然启动下仍 0 命中。

## 3. `0x1792DC call r0` 分派点 r0 / 表项可读性实测

- gdbstub Z0 软件断点下发回复：`OK`（stub 接受断点登记）。
- g 包读通用寄存器：回复为空串，`regs_available=false`；FR 目标未在 gdbstub 注册寄存器视图，
  **r0 本轮不可读**。
- 因 `0x1792DC` 自身 0 命中，断点未被触发；即便寄存器视图可用，也没有单点快照时刻可取 r0。
- 表项参照来自 ROM 静态快照（见 §4），未依赖运行期内存读。

## 4. 静态表参照（ROM 快照，64 有效项 + 1 零哨兵）

- 表窗口 `0x1CA570..0x1CA768`，8 字节/项（key u32 @+0，handler u32 @+4）；`0x1CA770` 为
  key/handler 全 0 哨兵。完整 65 槽位见工件 JSON `static_table`。
- 观察：表项 `0x1CA768`（key `0xFCFF0000`）的 handler 槽 = **`0x17926C`**，即段 #1 序言起点
  本身被登记在这张表里；但段 #1 体内全部 PC 在自然启动中 0 命中，说明该 handler 槽对应的
  key `0xFCFF0000` 状态在自然启动里未被匹配/派发。
- R33 记录的目标 handler 对应槽位：`0x1CA6D0` key `0xFD800000` → `0x17827A`；
  `0x1CA6D8` key `0xFC810000` → `0x178B92`；两者本轮同样 0 命中。

## 5. 结论（INFO / STATIC）

- **两段候选 walker 在 baseline_natural 自然启动（14,997,492 步，未截断）中均未执行**：
  段 #1 `0x17926C..0x1792EB`、段 #2 `0x178FD2..0x17905B` 监控点全部 0 命中、首达 step 均为 None。
- 段 #1 候选间接分派点 `0x1792DC call r0` **未被执行**；本轮没有经它分派任何 handler 的运行期证据，
  r0/表项槽位因 gdbstub 无 FR 寄存器视图且断点未触发而未能快照。
- 边界：本轮只覆盖 1 例 ≤15,000,000 步自然启动；0 命中不等于两段代码在所有激励（按键、卡插入、
  中断、第二帧）下都不可达。静态上 `0x17926C` 是表内 `0xFCFF0000` 槽的 handler，自然启动未匹配该 key。

### 遗留

1. 段 #1 入口 `0x17926C` 的上游调用者/派发条件：静态回溯谁把 `0x17926C` 填入 `0x1CA768`、
   运行期由哪张表/哪个事件扫描该 key（对照 R33 §2.1 未闭环的 key 比较译码）。
2. 段 #2 步长 0xC 遍历对象（链表节点 vs 邻表）及其入口调用者，仍按 R33 遗留 #3 挂账。
3. 若后续要读 `0x1792DC` 命中瞬间 r0，需先在 FR 目标侧补 gdbstub 寄存器读路径，或用
   `dump-at-step` 机制在已知步点落 JSON 快照；本轮不具备条件。
4. 第二帧 / 中断 / 按键激励下两段是否可达，本轮未跑（单例自然启动口径）。

## 6. 边界与工件

- 动态为 QEMU 只读快照，不等同真机自然启动；零命中以 trace 未截断为前提；trace 行不含寄存器；
  静态表项来自 ROM 反汇编快照。
- 探针：`qemu-fr/tools/probe_r34_dev700_walker_dyn.py`
- 工件 JSON：`results/analysis/artifacts/r34_dev700_walker_dyn/r34_dev700_walker_dyn.json`
- 审计：`python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 0 FAIL；本轮新探针无新增 WARN。
- 本轮未改 `KNOWN_ISSUES.md` / `README.md`，未删 `B3000112.bin` / `ctx_*` / `gate_*`。
