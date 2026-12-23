# R3：A-CPU 接入默认关闭的 0x44 请求调度模型（D300_A_DISPATCH=1）实测

固件 `data/A3000111.bin`（A 段，基址 0x1000），QEMU 源 `/home/poohfch/qemu`，
构建目录 `/home/poohfch/qemu/build-fr`，二进制 `qemu-system-fr`。工作树
`D:\Documents\Workbuddy\D300模拟器\D300-emulator-analysis`，WSL Debian。

## 结论（先给四条）

1. **A 侧 `d300_a_init` 已新增默认关闭的 `D300_A_DISPATCH=1` 分支**，在
   `d300_create_cpu()` 之后调用 `d300_add_disp(machine, &cpu->env)`，与 B 侧
   `D300_DISPATCH=1` 共用同一套 `d300_disp.c`（0x44 写非 0 → 挂 vec 0x3F；
   写 0 → 撤销；0x3F4 写就绪位图、0x3FC 读回前导零编码器）。默认不建，既有
   回归行为逐位不变。复位安全由 disp 自带的 `qemu_register_reset` 回调保证
   （清 latch/bmp + `fr_cancel_irq(vec 0x3F)`，不挂定时器），未并入
   `d300_a_reset`，无悬挂 IRQ/定时器；**`d300_disp.c/h` 本轮未改**。

2. **自然运行（开 dispatch）：0x3F 调度链被真实拉起，但 Task1 未真正进入活动态，
   Task8 完全未进。** vec 0x3F 受理 7 次（基线 0 次）；Task1 入口 `0x08133A`
   在早期启动阶段被进入一次（11 条指令），随后回到 vec 0x2B 调度器；`curr_tcb`
   仍为 idle `0x45C0C`，Task1 TCB 状态 `0x100004`（WAITING），相邻块
   `0x045A28` 仍 `0x10`（DORMANT）。触发点 `0x082334`、sta_tsk 站点
   `0x082380/0x0823B4`、Task8 入口 `0x0ACC32` 命中全为 0。

3. **未复现此前 `D300_A_TICK2` 直接周期发 0x3F 的跑飞。** 三场景轨迹中落入
   RAM 数据区 `0x1000..0x7FFFF` 的 PC 行数均为 0；dispatch 场景 trace 无
   `0x459A0`（坏槽）、无 `0xfe8ec`（弹出坏栈帧的 reti 点）。终态三场景一致：
   PC=`0xFE510` SSP=`0x4616C` PS=`0x1F0030`。

4. **诊断注入（0x3F40C=0x02、0x045A04=0x10）只改到目标槽位，未冒充自然启动。**
   注入读回一致；注入后 tskstat 被内核自身改回 `0x100004`，`0x3F8CC=0x04`
   出现，但 Task1 触发点/sta_tsk/Task8 仍全 0，依旧无跑飞。注入场景 vec 0x3F
   受理 20 次、FR-DISP 行 69 条（28 请求 / 20 撤销 / 20 优先级查询）。

---

## 1. 改动 / 新增文件

| 文件 | 类型 | 说明 |
|------|------|------|
| `qemu-fr/hw/fr/nikon_d300.c` | 修改（唯一源码改动） | `d300_a_init` 内 `d300_create_cpu()` 之后新增 `D300_A_DISPATCH=1` 分支；仅当 env 开启且 cpu 非空时建 disp 设备 |
| `qemu-fr/tools/probe_r3_a_dispatch.py` | 新增探针 | 三场景（基线 / 自然开 dispatch / 诊断注入）观测 PC 命中、RAM 块、TCB、curr_tcb、终态 PC/SSP/PS、跑飞判定；可确定事实用 `check()` 硬断言，未闭环项只 INFO |
| `results/analysis/artifacts/r3_a_dispatch/` | 新增证据 | `r3_a_dispatch.json`；三场景 `trace.tr` / `qemu.log`；`off_mtree` / `on_mtree` |

未修改：`KNOWN_ISSUES.md`、`README.md`、`gate_all.sh`、`d300_disp.c/h` 及任何
他人文件；未做 git commit/push/checkout/reset/stash。

### 1.1 源码改动要点（`nikon_d300.c` `d300_a_init`）

```c
d300_setup_watch();
cpu = d300_create_cpu(machine, D300A_TBR, D300A_SSP);
/*
 * 0x44（请求调度）+ 0x3F4/0x3FC（优先级编码器），与 d300_b_init 的
 * D300_DISPATCH=1 共用同一套 d300_disp.c：写 0x44 非 0 → 锁存并请求
 * vec 0x3F；写 0 → 撤销；0x3F4 写就绪位图、0x3FC 读回前导零个数。
 * 默认不建：建了会改客户机读 0x3FC 的结果，既有回归必须保持不动。
 * 复位安全：disp 设备自带 qemu_register_reset 回调（清 latch/bmp +
 * fr_cancel_irq(vec 0x3F)），不挂定时器；热/冷复位不留悬挂 IRQ。
 */
if (d300_env_on("D300_A_DISPATCH") && cpu != NULL) {
    d300_add_disp(machine, &cpu->env);
}
```

## 2. 构建与映射验证

### 2.1 同步与重编（WSL Debian）

```bash
cd '/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis'
python3 qemu-fr/tools/install_into_qemu.py /home/poohfch/qemu
ninja -C /home/poohfch/qemu/build-fr qemu-system-fr
```

结果：`ninja` rc=0，`qemu-system-fr` 重编成功。

### 2.2 `info mtree` 窗口映射（证据：`artifacts/r3_a_dispatch/off_mtree.mtree`、`on_mtree.mtree`）

探针实际 QEMU 命令形态：

```
/home/poohfch/qemu/build-fr/qemu-system-fr -M d300-a -bios data/A3000111.bin \
  -display none -S -gdb tcp:127.0.0.1:<port> \
  -monitor unix:<sock>,server=on,wait=off -serial none \
  -D <qemu.log> -d unimp \
  -global fr-cpu.trace-insn=2000000 -global fr-cpu.trace-file=<trace.tr>
```

环境变量（基线三场景共用，开 dispatch 时追加 `D300_A_DISPATCH=1`）：

```
D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2
```

| 场景 | `d300.disp.req` @0x44 | `d300.disp.prio` @0x3F4 |
|------|----------------------|--------------------------|
| 关（默认） | 无（0 命中） | 无（0 命中） |
| 开 `D300_A_DISPATCH=1` | `0000000000000044-0000000000000044 (prio 0, i/o): d300.disp.req` | `00000000000003f4-00000000000003ff (prio 0, i/o): d300.disp.prio` |

> 重叠说明：A 侧另有默认关闭的 `D300_A_CLZ` 设备（`D300AClz`，0x3F4，
> overlap prio 2），同样实现 clz32 编码器。当 CLZ=1 时它以优先级 2 遮蔽 disp
> 的 prio 窗口（prio 0），两者编码语义等价；bridge 回归即此组合。disp 自身的
> `bmp` 锁存与 `prio_lookups` 计数在 CLZ=1 时不会被遍历到（见 §6 INFO）。

## 3. 实测对比（三场景，各自然运行 1.5s）

探针入口：`python3 -u qemu-fr/tools/probe_r3_a_dispatch.py --secs 1.5`。
轨迹行数受 `trace-insn=2,000,000` 上限截断；TB = 轨迹内唯一 PC 数。

### 3.1 汇总表

| 观测项 | A 自然基线（dispatch 关） | B 自然开 dispatch | C 诊断注入（dispatch 开 + 注入） |
|--------|--------------------------|-------------------|-----------------------------------|
| 注入 | 无 | 无 | 0.6s 后 gdbstub 写 `0x3F40C=0x02`、`0x045A04=0x10` |
| steps（指令轨迹行） | 1,999,753 | 1,999,874 | 1,999,753 |
| TB（唯一 PC） | 2,678 | 3,861（+1,183） | 3,867（+1,189） |
| vec 0x3F 受理次数 | 0 | 7 | 20 |
| FR-DISP 日志行 | 0 | 24（9 请求 / 7 撤销 / 7 优先级查询） | 69（28 请求 / 20 撤销 / 20 优先级查询） |
| `0x08133A` Task1 入口 | 0 | **1** | **1** |
| `0x082334` Task1 触发 | 0 | 0 | 0 |
| `0x082380` sta_tsk 站点 | 0 | 0 | 0 |
| `0x0823B4` sta_tsk 站点 | 0 | 0 | 0 |
| `0x0ACC32` Task8 入口 | 0 | 0 | 0 |
| RAM `0x41844..4184F`（proto_len） | 全 0 | 全 0 | 全 0 |
| RAM `0x41A56..41A64`（proto_state） | 全 0 | 全 0 | 全 0 |
| RAM `0x3F8C6..3F8CF`（cmd 位图） | 全 0 | 全 0 | `00 00 00 00 00 00 04 00 00 00`（`0x3F8CC=0x04`） |
| TCB `0x0459FC`（Task1，8 字） | `459A0 459A0 00000000 00040000 00000000 FFFFFFFF 000462EC FFFFFFFF` | `45C58 45C58 00100004 00040002 00000000 00002000 000462B8 FFFFFFFF` | `45CB8 45CB8 00100004 00040002 00000000 00000060 000462A8 FFFFFFFF` |
| 相邻块 `0x045A28`（6 字） | `45A28 45A28 00000010 00040000 00000000 FFFFFFFF` | 同左（未变） | 同左（未变） |
| TCB `0x4699C`（Task8） | 全 0 | 全 0 | 全 0 |
| `curr_tcb 0x045980` | `0x00045C0C` | `0x00045C0C` | `0x00045C0C` |
| 终态 PC / SSP / PS | `FE510 / 4616C / 1F0030` | 同左 | 同左 |
| 跑飞判定（PC 落入 RAM 数据区） | 否（0 行） | 否（0 行） | 否（0 行） |

### 3.2 自然运行（场景 A → B）证据

- **0x44 请求被真实建模**：场景 B 日志出现 9 次 `请求调度 #n（写 0x44=1）`、
  7 次 `撤销调度请求`；优先级查询返回前导零：位图 `0x50800000→1`、
  `0x10800000→3`、`0x00800000→8`（与 `clz32` 一致）。场景 A 同类日志 0 条。
- **vec 0x3F 受理并进入 RealOS 调度链**：场景 B 日志
  `FR: 受理中断 vec=0x3F lvl=30 ret=0x000fe510 -> 0x000fe776（steps=44336）`，
  另有 `ret=0x000a6326 -> 0x000fe776`、`ret=0x0008179e -> 0x000fe776` 等
  共 7 次；场景 A 为 0。
- **Task1 单次进入**：场景 B trace 步 44623 `0xfe8d0 → 0x08133A`，步
  44624–44637 执行 `0x08133A..0x08134E` 共 11 条指令，随后回到 vec 0x2B
  分发器 `0x080588`。场景 C 同一次早期进入在步 44921–44931（注入发生在
  0.6s ≈ 步 80 万之后，故这次进入与注入无关）。
- **未成为活动任务**：`curr_tcb` 仍 `0x45C0C`（idle 栈）；Task1 TCB
  `+8 = 0x100004`（WAITING），相邻块 `0x045A28` 的状态字仍 `0x10`
  （DORMANT）；`0x082334/0x082380/0x0823B4` 命中 0。
- **未跑飞**：三场景 RAM 数据区 PC 行数均为 0；场景 B trace 无 `0x459A0`、
  无 `0xfe8ec`。此前 `D300_A_TICK2` 直接周期发 0x3F 导致 `0xFE776` 从 SSP
  弹到 `0x0459A0` 跑飞的现象，在 0x44 请求调度模型下未复现。

### 3.3 诊断注入（场景 C）证据

- 注入为 gdbstub 停态写：`0x3F40C` 写 `0x02`（bit1）、`0x045A04` 写 `0x10`；
  写后读回一致（探针断言 PASS：`0x3F40C=0x02`、`0x045A04=0x00000010`）。
- 注入后 `0x045A04`（tskstat）被内核自身改回 `0x100004`；`0x3F8CC=0x04`
  出现在 cmd 位图；Task1 触发点、sta_tsk 站点、Task8 入口仍全 0；终态与
  自然场景一致，无跑飞。
- 口径：注入只写指定槽位，未回写任务状态/栈帧冒充自然启动；本场景所有结论
  标注为诊断注入，不与自然运行混算。

## 4. 回归结果（未跑 `gate_all.sh`）

| 回归探针 | 结果 | 退出码 |
|----------|------|--------|
| `qemu-fr/tools/audit_assertions.py qemu-fr/tools` | 101 个探针文件未发现恒真断言；58 条 WARN（既有，不阻断） | 0 |
| `qemu-fr/tools/probe_acpu_reset.py` | A 段复位语义 27/27 PASS（A-1…A-20、B-1…B-7） | 0 |
| `qemu-fr/tools/probe_acpu_uarts.py` | 7/7 PASS（uart0 无伪发、uart1 `0500`/vec 0x23、uart3 BGR/寄存器/ISR/vec 0x24 重武装） | 0 |
| `qemu-fr/tools/probe_key_nav3.py` | PASS=5 FAIL=0（PARITY/BASELINE/EVIDENCE 5 项） | 0 |
| `qemu-fr/tools/d300_ab_bridge.py --byte-mode --smoke-secs 1.2` | `INCOMPLETE [NO_REAL_AB_TRAFFIC]`：字节转发 0、B 端 vec 0x1B RX 命中 0（诚实未冒充 PASS） | **2** |

既有基线回归按构造不受影响：`D300_A_DISPATCH` 默认关，disp 设备不建，不进
读回/中断路径。

## 5. 探针断言清单（`probe_r3_a_dispatch.py`）

硬断言（可确定事实，非恒真）：

1. 每场景 `steps > 0`（QEMU 实际执行了指令）。
2. 终态 PC 非 0 / 非 `0xFFFFFFFF`。
3. 关 dispatch：mtree 无 `d300.disp.req/prio` 窗口。
4. 开 dispatch：mtree 含 `d300.disp.req @0x44` 与 `d300.disp.prio @0x3F4`。
5. 注入场景：`0x3F40C` 读回 `0x02`、`0x045A04` 读回 `0x10`（写/读一致性）。

INFO（未闭环观测，不计 PASS）：PC 命中表、RAM 块快照、TCB 字、curr_tcb、
TB/步数、终态 SSP/PS、跑飞判定。

## 6. 分类标注（SPEC / PARITY / BASELINE / STUB / INFO）

- **SPEC（规格口径，来自既有 B 侧建模与 docs §49）**：0x44 写非 0 锁存并请求
  vec 0x3F、写 0 撤销；0x3F4 写就绪位图、0x3FC 读回前导零个数。
- **PARITY（与既有 oracle/基线对齐）**：默认关时 mtree 无 disp 窗口、回归全绿；
  disp prio 编码器与 A 侧 `D300AClz` 同为 clz32，CLZ=1 时按重叠优先级遮蔽，
  读回语义等价。
- **BASELINE**：dispatch 层默认关，不进读回/中断路径；本轮复跑的既有回归见
  §4；未整跑 `gate_all.sh`（由 Organizer 统一整合）。
- **STUB（模型近似，不是真机事实）**：disp 只建模"请求挂向量 + 位图优先级
  编码"，未建模 RealOS 任务就绪队列/调度队列本身；0x3F handler `0xfe776`
  的上下文切换仍依赖固件 TCB 与栈帧，模型不补栈帧内容。
- **INFO（观测记录，不计 PASS）**：
  - TB 增量 +1,183 / +1,189 主要来自早期 0x3F 调度链路径（`0xfe776..0xfe8d0`）。
  - `0x3F8CC=0x04` 的写者 PC 未追到（trace 只记 PC 不记数据地址写）。
  - Task1 单次进入的具体触发源（boot 期 `sys_sta_tsk` 还是 vec 0x3F 恢复上下文）
    未闭环。
  - baseline TCB `0x0459FC` 前两字为 `0x459A0`（坏槽地址），dispatch 后变为
    `0x45C58 / 0x45CB8` 栈指针；这一变化的语义需对照真机 TCB 布局确认。

## 7. 未闭环边界与下一步

1. **Task1 进入一次后即回 idle**：需对照真机/RealOS 调度链，核对 `0xfe776`
   恢复上下文时取到的 TCB 指针与栈帧是否正确（baseline 坏槽 `0x459A0` 与
   dispatch 后栈指针 `0x45C58/0x45CB8` 的关系未证实）。
2. **sta_tsk(1,1) 调用链未通**：`0x082334/0x082380/0x0823B4` 全程 0 命中，
   准入条件未满足，与 KNOWN_ISSUES §一.1 记录一致；需追 `0x0459FC+8` 等待位
   之外的门控（flag/事件位/队列对象）。
3. **Task8 未创建/未就绪**：TCB `0x4699C` 全 0、`0x0ACC32` 未进入；协议任务
   创建与就绪链路未通。
4. **注入态被内核覆盖**：`0x045A04=0x10` 写后被改回 `0x100004`，需定位内核
   状态迁移写点，确认 tskstat 各位语义。
5. **两套 clz32 实现未合并**：CLZ 设备与 disp prio 窗口目前靠重叠优先级共存，
   未合并为同一编码器；后续可评估是否在 disp 窗口内复用同一 clz 实现。
6. **观测窗口限制**：本轮每场景 1.5s、轨迹上限 200 万步；更长运行下 Task1/Task8
   是否会被调度，需延长观测再下结论。

## 附：证据文件路径

- 探针：`qemu-fr/tools/probe_r3_a_dispatch.py`
- 汇总 JSON：`results/analysis/artifacts/r3_a_dispatch/r3_a_dispatch.json`
- 场景轨迹/日志：`results/analysis/artifacts/r3_a_dispatch/<natural_baseline|natural_dispatch|diag_inject>/{trace.tr,qemu.log}`
- 映射证据：`results/analysis/artifacts/r3_a_dispatch/off_mtree.mtree` / `on_mtree.mtree`
