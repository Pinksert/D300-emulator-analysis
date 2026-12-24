# R19-B：T7 flag12 等待掩码上游置位来源 + GP 记录块 / 队列投递者静态归属与动态复查

> 日期：2026-12-24　范围：`KNOWN_ISSUES.md` §1.2（物理按键→菜单导航链）上游。
> 上游输入：`results/analysis/r18_key_flag12.md`（R18-C）、`results/analysis/r5_t7_flag12.md`、
> `results/analysis/cmd_0100c.md`、`qemu-fr/tools/probe_r18_key_flag12.py`、
> `qemu-fr/tools/probe_natural_boot_tasks.py`、`data/realos-systemcalls.properties`。
> 探针：`qemu-fr/tools/probe_r19_key_flag12_src.py`；数据：
> `results/analysis/artifacts/r19_key_flag12_src/r19_key_flag12_src.json`。

## 一、结论先行

1. **T7 在长窗口两轮（idle / 按 OK）内仍阻塞在 flag12，未被唤醒。**
   flag12 位图 `0x68000970` 基线与末态均为 `0x00000001`（仅 bit0），两轮增量为 0；
   T7 TCB `0x68000244` 状态 `0x100004` WAITING、等待模式 `2`（OR）、等待位模 `0xA2A05E1C`、
   对象反指针 `0x68000968`，与 R18 自然基线一致。T19/T22 仍 dormant（`0x10`）。
2. **24 个静态 `set_flg(flag12, 掩码交集)` 站点在两轮 trace 中全部 0 命中**；
   其中 17 个为外部上游立即数站点（R5 §4.1 位表复核一致），7 个为 T7 任务自身的自踢站点；
   另有 1 个 reg-mode 站点 `0x1680B2`（`set_flg(12,0x10)`，R5 反汇编核定）一并纳入 trace 表、同样 0 命中；
   命令调度器 `0x16BDA8`、命令表 `0x10020000→0x1646A8` / `0x100C0000→0x167EC0` 处理器、
   GP 记录块字段、队列锚点引用站点同样 0 命中。
3. **没有任何 flag12 置位站点落在中断处理程序体（ISR body，以 `reti` 为界）内。**
   对 112 向量表逐个体边界扫描：固件 ISR 体内发出的 `set_flg` 针对 flag 17/5/3/4/6，
   未发现 ISR 直接 `set_flg(12, …)`。比 0x100C handler 更早/更易达的 ISR 直连置位路径，
   静态层面不存在。
4. **GP 记录块 `0x9F59EE68` 命令码（+0x62，`0x9F59EECA`）的 4 个直接地址引用均为读侧**；
   命令码写入沿用 `cmd_0100c.md` 已核定路径：收帧拷贝例程 `0x16F020` 把帧头拷入 GP+0x5C 块，
   帧头 +6（u16）即命令码 `+0x62`；该链路由 SER50 / EXPEED 收帧事件驱动。
   队列锚点 `0x9F58D088` 全表 **0 处直接 `ldi:32`**（经指针间接到达）；`0x9F58D078`
   72 处引用，启发式判定其中 2 处为写（`0x16503E`、`0x174BE4`，均在任务函数内，非 ISR）。
5. **上游事件依赖未建模的 B 侧中断/事件，证据在 accepted-vec 上。** 两轮受理中断仅
   `0x18`（3971/3260）、`0x3F`（1860/1550）、`0x2C`（1）；`0x2B`（B 段显示/队列 ISR
   `0x042E1C`）、`0x37`（`0x172E9E`）、`0x38`（`0x172F2A`）**两轮均 0 受理**。
   GP 块与队列字段除早期零初始化写入外，长窗口内无新写；命令码 `0x0000`、分发锁存
   `0x00000000`、指针 `+0x9C=0x00000000`、校验 `+0xA4=0x00000000`。
6. **按 OK（`KEY_MASK 0x70000020=0x02`）不改变任何 flag 位图、TCB、GP 字段或其他 flag 对象**；
   按键直连链未被模型触发，结论与 R18 一致，本长窗口未出现新站点命中或新位图变化。

## 二、环境与口径

- 固件：`data/B3000112.bin`（基址 `0x40000`，7,340,032 B）；机器 `d300-b`；QEMU 复用
  既有构建产物 `/home/poohfch/qemu/build-fr/qemu-system-fr`（34,046,448 B），未重编译。
- 自然启动环境（沿用 R18 推荐组合）：
  `D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1`
  `D300_DUAL60_STATUS=0x8C D300_KEY=1`，`-global fr-cpu.tick-every=10000`；
  **未使用** `D300_CF` / `D300_TIMER_TICK` / `D300_TIMER_MS` / `D300_TIMER_VEC`。
- 两轮：`idle`（keys=0x00）、`press`（boot 后 gdbstub `M` 写 `0x70000020=0x02`，OK 线）。
- 窗口：目标 30,000,000 步 / 25 s 墙钟先到；trace-insn 上限 40,000,000，探针校验
  `steps < limit` 未截断（PASS）。flag12 位图属内核 RAM 段，不挂 `D300_WATCH`（R18 实证
  挂 watch 会截断早期内核写、导致 boot 卡死），该词只走 gdb 只读快照；除 KEY_MASK 外不写 RAM。
- 系统调用口径（`realos-systemcalls.properties`）：`set_flg/clr_flg` flag 号在 R4、位模式在 R5；
  `wai_flg/pol_flg/twai_flg` flag 号在 R5、位模式在 R6、模式在 R7；`ref_flg` flag 号在 R5。

## 三、静态站点表（ROM 全表扫描，112）

掩码 `0xA2A05E1C` 位集：`{2,3,4,9,10,11,12,14,21,23,25,29,31}`（R18 复核一致）。

### 3.1 外部上游 `set_flg(12, …)` 站点（17 个立即数 + 1 个 reg-mode 核定站点）

| PC | 置位位 | 位模式 | 归属函数 | 调用者（静态 xref，前 8） | 落 ISR 体 |
|---|---|---|---|---|---|
| 0x171AEC | b2 | 0x00000004 | 0x1718D8 | 0x171794 | 否 |
| 0x12F774 | b3 | 0x00000008 | 0x12F75C | 0x1305BE / 0x1305D2 / 0x13067E / 0x130718 | 否 |
| 0x1680A6 | b4+b5 | 0x00000030 | 0x164468（0x100C handler 内） | 0x16436E | 否 |
| 0x1680B2 | b4 | 0x00000010 | 0x164468（0x100C handler 内） | 0x16436E | 否（注 1） |
| 0x1680C8 | b4 | 0x00000010 | 0x164468（0x100C handler 内） | 0x16436E | 否 |
| 0x12F0E0 | b14 | 0x00004000 | 0x12F0C8 | 0x12FEDE | 否 |
| 0x12F1F2 | b14 | 0x00004000 | 0x12F0C8 | 0x12FEDE | 否 |
| 0x12F2F6 | b10 | 0x00000400 | 0x12F200 | 0x1301E8 / 0x1301F6 | 否 |
| 0x12F642 | b11 | 0x00000800 | 0x12F566 | 0x13054E / 0x13055C | 否 |
| 0x1302E8 | b12 | 0x00001000 | 0x1300F2 | 0x12FECE | 否 |
| 0x1354A2 | b12 | 0x00001000 | 0x1352DE | 0x120120 | 否 |
| 0x1268C6 | b21 | 0x00200000 | 0x126608 | 0x12568E / 0x12571E | 否 |
| 0x1201E2 | b23 | 0x00800000 | 0x12008E | 0x12717C | 否 |
| 0x12F738 | b25 | 0x02000000 | 0x12F566 | 0x13054E / 0x13055C | 否 |
| 0x17CF62 | b9 | 0x00000200 | 0x17BC10 | 0x17ADEA | 否 |
| 0x199392 | b9 | 0x00000200 | 0x199312 | 0x199076 | 否 |
| 0x1203A8 | b31 | 0x80000000 | 0x12008E | 0x12717C | 否 |
| 0x19633A | b29 | 0x20000000 | 0x196316 | 0x137E8C | 否 |

注 1：`0x1680B2` 的 R4（flag 号）在静态 lookback 恢复中落入 reg-mode（r4 由前序分支保留、
未在窗口内重载）；其 `set_flg(12,0x10)` 身份由 `r5_t7_flag12.md` §4.1 与反汇编
（0x16809E ldi R4=12 → 分支 0x1680AC 保留 R4）核定，探针 trace 表保留该站点。

### 3.2 T7 任务自踢站点（7 个，任务函数 0x175186 / 0x17584C，非上游生产者）

| PC | 位 | 位模式 | 归属函数 | 调用者 | 说明 |
|---|---|---|---|---|---|
| 0x17522A / 0x175338 / 0x1753A2 / 0x1753F8 / 0x17544C / 0x1754C4 | b31 | 0x80000000 | 0x175186（T7） | 0x12014A | T7 自身等待/出队流程内自踢 |
| 0x175870 | b31 | 0x80000000 | 0x17584C | 0x042A42 | 同任务链尾段 |

### 3.3 其余 flag12 操作站点（计数口径，INFO 级）

- `clr_flg(12, …)` 与掩码交集：**65** 处（清位/释放位模式，非唤醒来源；多数落在
  `0x164468` 命令处理器簇与 T7 任务自身）。
- `wai/pol/twai/ref_flg` 对 flag12：除 0x175270（T7 阻塞点）外，其余为各任务等 flag12 的
  等待/轮询站点。
- flag 号 / 位模式以寄存器传入、静态无法定值的 reg-mode 站点：**175** 处
  （含 0x1680B2 一类），不并入立即数结论。

### 3.4 GP 记录块 / 队列锚点直接地址引用归属

| 目标 | 地址 | 直接引用数 | 读 / 写 / 未定（启发式，注 2） | 关键站点 |
|---|---|---|---|---|
| GP+0x62（命令码 u16） | 0x9F59EECA | 4 | 读 4 / 写 0 / 未定 0 | 0x16F560@0x16F516、0x16F8D2@0x16F87E、0x16FA80@0x16F87E、0x1792B0@0x1792AE |
| GP+0x64（分发锁存 u32） | 0x9F59EECC | 3 | 读 0 / 写 0 / 未定 3 | 0x16F574@0x16F516、0x16F8DE@0x16F87E、0x16FA8C@0x16FA88 |
| GP+0x9C（指针 u32） | 0x9F59EF04 | 17 | 读 7 / 写 9 / 未定 1 | 0x1732D2 簇、0x17D0F6–0x17D246 簇、0x19270A@0x1926F8 |
| GP+0xA4（校验 u32） | 0x9F59EF0C | 1 | 读 1 | 0x19C7BA@0x19C780 |
| QUEUE_A | 0x9F58D088 | **0** | — | 无直接 `ldi:32`，经指针间接到达 |
| QUEUE_B | 0x9F58D078 | 72 | 读 51 / 写 2 / 未定 19 | 写启发式：0x16503E@0x164468、0x174BE4@0x174A82；命令处理器簇 0x164468 多址 |

注 2：读/写分类由“`ldi:32` 之后紧邻指令前缀”启发式判定（`ld` 前缀=读，`st` 前缀=写）；
字段语义与写入时序以 `cmd_0100c.md` 核定的帧拷贝路径为准。GP+0x62 的命令码写入不经过
上表 4 个直接引用点（它们是 dispatcher/校验侧读），而是收帧拷贝例程按帧头偏移落块。

### 3.5 中断向量对照（112 向量表，TBR=0xEFC00）

| vec | handler 入口 | 静态行为 | 动态受理（idle / press） |
|---|---|---|---|
| 0x2B | 0x042E1C | B 段显示/队列 ISR（docs/03-frbox V60/V61），`stm0` 现场保存后进入派发 | 0 / 0 |
| 0x37 | 0x172E9E | 现场保存后访问 GP+0x48（0x9F59EEB0）块，`r12=0x20` | 0 / 0 |
| 0x38 | 0x172F2A | 现场保存后访问 GP+0x48 块，`r12=0x20` | 0 / 0 |
| 0x18 | 0x04046E | 已建模周期中断 | 3971 / 3260 |
| 0x3F | 0x040D32 | 已建模 | 1860 / 1550 |
| 0x2C | 0x042E72 | 已建模 | 1 / 1 |

## 四、动态对照表（自然启动，长窗口）

| 指标 | idle | press（OK 线 0x02） |
|---|---|---|
| trace 步数 | 39,983,437 | 32,870,847 |
| trace 截断（≥40,000,000） | 否（PASS） | 否（PASS） |
| 命中站点 | T5 入口 1、T7 入口 1、`twai12_block 0x175270` 2 | 同 idle |
| 其余 50 个 trace 站点 | 0 命中 | 0 命中 |
| flag12 位图（基线→末态） | 0x00000001 → 0x00000001，增量无 | 0x00000001 → 0x00000001，增量无 |
| T5 TCB | state 0x100004，waiptn 0x74 | 同 idle |
| T7 TCB | state 0x100004，wfmode 2，waiptn 0xA2A05E1C，backptr 0x68000968 | 同 idle |
| T19 / T22 | state 0x10 dormant | 同 idle |
| GP 命令码 / 锁存 / 指针 / 校验 | 0x0000 / 0x0 / 0x0 / 0x0 | 同 idle |
| watch 非零写 | D078 `00→a0` @step 257294 pc=0x1204D0（初始化） | 同 idle |
| 其他 flag 对象（fid 1–17）位图 | 两轮快照一致（fid 18–20 表项非对象，读回 None） | 同 idle |
| 受理 vec | 0x18/0x3F/0x2C | 0x18/0x3F/0x2C |
| 自然基线外设 | disp 3856、SER50 字 0x2000、事件 0x6B000034→0x01、DUAL60 0x8C | disp 3220，其余同 idle |

trace 表覆盖：R18 保留站点（任务入口、T7 链、T22 闸门/8 调用者、命令调度链、0x100C
handler）、本报告 3.1/3.2 全部静态置位候选站点、3.4 GP/队列直接引用站点。

## 五、边界与未闭环

- **不能报**：真机上游事件不存在 / 某条置位路径在真机上也不走 / 相机已跑起来 / T7 可被现有
  环境唤醒。0 命中只代表在本自然启动模型与窗口内未到达。
- 静态寄存器恢复为 lookback 启发式：遇 `call/bra/jmp/int/reti/ret` 等截断；reg-mode 站点
  （175 处）不并入立即数结论。`0x1680B2` 身份靠反汇编与 R5 报告交叉核定。
- 读/写分类为紧邻指令前缀启发式；GP+0x9C 的 9 处“写”与 QUEUE_B 的 2 处“写”未逐条
  反汇编确认存储偏移与写入值，留待后续帧拷贝/入队例程专项。
- 未跑 CF / EEPROM 可选环境对照（按任务要求作为可影响项保留，未纳入本轮）；如需对照须另起
  探针并如实标注。
- idle 轮 39.98M 步贴近 40M trace 上限（未截断，但余量约 0.2%）；更长窗口需抬高
  `trace-insn` 上限或分段采样。
- vec 0x37/0x38 访问 GP+0x48 块的具体器件语义、与 GP+0x62 命令块的因果链，本轮未闭环；
  其 handler 在自然启动模型中 0 受理，是命令块未被填充的直接观测背景。
- 未修改 `nikon_d300.c` 等任何 QEMU C 源码；未改 `KNOWN_ISSUES.md` / `README.md` / docs /
  既有探针与报告；未执行 git add/commit/push。

## 六、复现

```bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_r19_key_flag12_src.py --keep
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

- 探针：`qemu-fr/tools/probe_r19_key_flag12_src.py`
- 数据：`results/analysis/artifacts/r19_key_flag12_src/r19_key_flag12_src.json`
- 本轮审计：139 个探针文件无恒真断言；新增探针 0 FAIL、0 新增 WARN（既有 75 条 WARN 为历史
  待复核项，不阻断）。
