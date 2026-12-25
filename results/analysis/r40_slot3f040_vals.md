# R40-C —— 槽 0x3F040 后续取值 0x0AD4F4 / 0x0ACAFE 的写入者与身份静态普查

- 轮次：Round 40-C（窄单问，承接 R38-A / R39-A 遗留；R35-B 已钉死槽位写读者与派发站）
- 日期：2026-12-26
- 固件：`data/A3000111.bin`（A 段基址 0x80000，大端，只读）；夹具 `data/B3000112.bin`（B 段基址 0x40000，只读）
- 探针：`qemu-fr/tools/probe_r40_slot3f040_vals.py`（只读取证；未改既有 C/H、未重建 QEMU、未下载、未做 git 写操作）
- 工件：`results/analysis/artifacts/r40_slot3f040_vals/r40_slot3f040_vals.json`（15.7KB，≤1MB）
- QEMU 动态运行：**0 例**（静态普查 + 既有工件回放）
- 计数：**PASS=13，FAIL=0，INFO=12，STATIC=6**；`py_compile` 通过；探针真实运行退出码 0；
  `audit_assertions.py qemu-fr/tools` → 207 个探针文件 0 FAIL，75 条 WARN 与基线一致，本探针 0 新增 WARN。

## 1. 结论（先行）

1. **写槽站点没有第四处**：R35-B 三处静态写者复跑一致——`0x0AD69C st [R6],R4`（注册回调指针，R6=0x3F040）、`0x0AD6EA st [R6],R0`（清槽）、`0x0AD6FE st [R12],R0`（清槽）。槽 0x3F040 的立即数载入站点全段仅 3 处：`0x080B82 ldi:20 R4=0x3F040`（读路径）、`0xAD67C ldi:20 R6=0x3F040`（注册/清槽 helper）、`0xAD6F8 ldi:20 R12=0x3F040`（另一清槽入口）；B 段 0 处。
2. **0x0AD4F4 与 0x0ACAFE 都是 A 段合法函数头，不是垃圾值或越界数据**；二者经同一个注册 helper `0xAD67C`、由 `0x0AD69C` 把 R4 回调指针写入槽 0x3F040：
   - **0x0AD4F4**：静态传入点 `0xAD4EC call 0xAD67C`（前方 `0xAD4E8 ldi:20 R4=0xAD4F4`），归属兄弟派发函数 `0xAD4CC` 的 R4≠2 分支；
   - **0x0ACAFE**：静态传入点 `0xAD20A call:d 0xAD67C`（init 尾部，前方 `0xAD206 ldi:20 R4=0xACAFE`）、`0xAD53E call:d 0xAD67C`、`0xAD548 call:d 0xAD67C`（前方 ldi:20 R4=0xACAFE）。
3. **身份归属**：`0xAD430 / 0xAD4F4 / 0xACAFE / 0xACBDA` 同属 0xACxxx–0xADxxx 集群，围绕位图 0x41A56 与定时器 0x0050 的中断/ RX 状态机模块；`0x0ACB28` 位于 `0x0ACAFE` 函数体内（位图高 nibble 处理分支段）；`0xAD74C` 为裸 `ret` 空回调桩。
4. **R38 观测序列回放一致**：`0x080B94` 站点 reglog R0 共 32 条 = `0x0AD430`×1（注入预置，反事实）、`0x0AD4F4`×1、`0x0ACAFE`×30；每条 R4=0x0003F040、R5=0x00000000；R38 未挂槽写 watch（watch 写事件总数 0），故两次 stub 间隔内具体由哪个 helper 调用点实际改写槽值，静态面与既有工件均未逐笔记录。

### 1.1 边界（随结论一并理解）

- 本轮 0 例 QEMU 新跑；R38 动态证据来自 RLT50 替身 + inject 强制注入（force=1）+ 槽位反事实半字 OR 预置，不等同真机时序、自然启动或真机行为；探针未刷写机身固件。
- 静态面无法界定：经 RAM 内保存的函数指针表间接写槽、帧指针/基址加相对偏移（disp10/disp8）落到槽位的写者；helper 的 R5（subtype 选择号）取调用点前方最近一条 ldi，属静态最近值，不代表实跑实时值。
- `0xAD4F4`、`0xACAFE` 进入后是否被 stub 完整执行、返回地址落位，R38 跟踪计数未单列命中（`cb_entry=1` 仅 `0xAD430`），属未取得动态观测。

## 2. 取证方法与边界

- 静态：A/B 固件只读反汇编，解码器复用 `emu/fr_emu.py` 的 `InsnTable`（口径同 R31–R39）；相对 call 目标按 `PC+2+sx(rel12,11)*2` 解析（fr_emu.py:845 口径）。
- 普查：槽地址立即数载入站点 → 前方 48 条指令窗口归类写者/读者/间接派发（R35 同口径复跑）；全段枚举相对 call 进入 `0xAD67C`/`0xAD6EE` 的调用点，前方 12 条指令回扫 R4/R5/R6 最近 ldi；各目标函数头取前 4 条指令做序言识别；原始 u32BE 绝对指针扫描（A/B）。
- 工件回放：`r38_vec19_closure.json`（1 例受控 QEMU，trace 14,999,981 步，truncated=False，停于 step_cap）、`r31_task8_tail.json`（静态 xref 函数归属）、`r39_vec19_source.json`（u32BE 基线）。
- 观测/计数走 INFO/STATIC；可失败比较走 `check()`；无恒真断言；未跑 QEMU、未写 C/H、未 git。

## 3. 静态证据

### 3.1 槽 0x3F040 写者/读者/派发站（R35-B 复跑，PASS）

| 角色 | PC | 指令 | 地址寄存器 | 源寄存器 | 说明 |
|---|---|---|---|---|---|
| 注册回调指针 | 0x0AD69C | `st [R6],R4` | R6=0x3F040 | R4 | 0xAD694 `cmp R5,0`、0xAD698 `cmp R4,0`：R5≠0 且 R4≠0 才写 |
| 清槽 | 0x0AD6EA | `st [R6],R0` | R6=0x3F040 | R0=0 | helper 0xAD67C fall-through；0xAD6EC `ret` |
| 清槽 | 0x0AD6FE | `st [R12],R0` | R12=0x3F040 | R0=0 | 另一入口 0xAD6EE fall-through；0xAD6FC `ret:d` |
| 读槽 | 0x080B8C | `ld R0,[R4]` | R4=0x3F040 | — | 0x080B8E `cmp R0,0` 判零 |
| 重复读槽 | 0x080B92 | `ld R0,[R4]` | R4=0x3F040 | — | 非空后重载 |
| 间接派发 | 0x080B94 | `call @R0` | R0=槽值 | — | 全 A/B 段唯一以槽读出值为调用寄存器的间接调用点 |

立即数 0x3F040 载入站点：`0x080B82` R4、`0xAD67C` R6、`0xAD6F8` R12；B 段 0 处。窗口普查写槽站点与上表三处逐条一致，**无第四处 immediate 写者**。

### 3.2 helper 0xAD67C / 0xAD6EE 全部调用点（A 段，8 处；B 段 0）

| 调用 PC | 指令 | helper | R4（静态最近 ldi） | R5 | R6 | R4 载入 PC |
|---|---|---|---|---|---|---|
| 0x0AD20A | call:d | 0xAD67C | 0x0ACAFE | 1 | 0x0ACBDA | 0xAD206 |
| 0x0AD41C | call:d | 0xAD67C | 0xAD74C | — | 0x41A56 | 0xAD418 |
| 0x0AD428 | call | 0xAD67C | 0xAD430 | 0 | 0x41A56 | 0xAD424 |
| 0x0AD4E0 | call:d | 0xAD67C | 0xAD74C | — | 0x41A56 | 0xAD4DC |
| 0x0AD4EC | call | 0xAD67C | **0x0AD4F4** | 0 | 0x41A56 | 0xAD4E8 |
| 0x0AD53E | call:d | 0xAD67C | **0xACAFE** | — | — | 0xAD53A |
| 0x0AD548 | call:d | 0xAD67C | **0xACAFE** | 1 | — | 0xAD544 |
| 0xAD560 | call | 0xAD6EE | 3（i8，R4=subtype 实参） | 0 | 0xAD74C | 0xAD55E |

> R5 为调用点前方最近一条 ldi:8，静态最近值可能滞后；实时 R5 需动态断点补证。R4 集合：{0xAD430, 0xAD4F4, 0xACAFE, 0xAD74C, 3}。

### 3.3 目标函数身份（头探针，前 4 条指令）

| 目标 | 在 A 段 | 序言指令序列 | R8 立即数 | 身份判定 |
|---|---|---|---|---|
| 0x0AD430 | 是 | stm1, st, enter, ldi:20 | — | 已知回调（R34）：0xAD43A R8=0x41A56；0xAD442 `borl #0xC R8`；0xAD4CA `ret` |
| 0x0AD4F4 | 是 | st, ldi:8, call:d, ldi:8 | — | 兄弟通道回调：0xAD4F6 R4=2；0xAD4FC R6=0xACBDA；体内字段指针 0x3F8C6；与 0xAD430 同属 0xADxxx 派发族 |
| 0x0ACAFE | 是 | st, st, enter, ldi:20 | 0x41A56 | 位图 0x41A56 状态回调：0xACB08 `btsth` bit8 分支；0xACB20 `borh #2` / 0xACB22 `bandh #3` 动高 nibble；体内调用 0xAD67C / 0xAD56C / 0xAD408 |
| 0xAD74C | 是 | ret, st, st, enter | — | 裸 `ret` 空回调桩；0xAD74E 起为下一函数序言 |
| 0xACBDA | 是 | st, st, ldi:20, ldi:20 | 0x41A56 | 同族回调入口；位于函数 0xACBD8 序言第二段（0xACBD8 `ld [R7],R8`），被 0xAD4F4/0xAD1F2 以 R6 引用 |

原始字节普查：A/B 段 u32BE 绝对指针 `0x000AD430 / 0x000AD4F4 / 0x000ACAFE / 0x000AD74C / 0x000ACBDA` **均 0 命中**——回调指针不经 ROM 表项，只经 `ldi:20` 立即数入寄存器。ldi:20 载入站点计数：0xAD430 1 处、0xAD4F4 1 处、0xACAFE 9 处、0xAD74C 10 处、0xACBDA 4 处。其中 0xACAFE 的 9 处里仅 3 处（0xAD206 / 0xAD53A / 0xAD544）接 helper 0xAD67C，其余 6 处为函数体内引用。

### 3.4 与既有模型注释的一致性

- `hw/fr/nikon_d300.c:376` 注释记录「init 尾部注册回调 0x0ACBDA（vec 0x13）与 0x0ACAFE（vec 0x19），0x0ACAFE 命中 0x41A56 bit7=0 分支后经 0xAD67C subtype=2 重新武装」。本轮静态解码与其一致：0xAD206 R4=0xACAFE → 0xAD67C；0xACAFE 序言 R8=0x41A56。
- R39 基线：A 段 u32BE `0x000AD430` 表项计数 = 0，本轮复核一致（PASS）。

## 4. 工件回放

### 4.1 R38-A 记录例（诊断激励 / 内存反事实）

| 项 | 值 | 来源 |
|---|---|---|
| trace 总步数 / truncated | 14,999,981 / False | dynamic.trace |
| call 站点 0x080B94 R0 计数 | 0x000AD430×1，0x000AD4F4×1，0x000ACAFE×30（合计 32） | conclusion.call_targets / dynamic.reglog_call |
| reglog R4 / R5 集合 | R4=0x0003F040（全部）；R5=0x00000000（全部） | dynamic.reglog_call |
| 停住时刻槽值 | 0x000ACAFE | dynamic.slot_final |
| 槽位写 watch 事件 | 0（watch_slot_total=0，watch_slot_writes=[]） | dynamic |
| 首条 0xAD430 预置 | inject-set/inject-set2 半字 OR，CPU 侧 address_space store（反事实） | dynamic.slot_preset |
| vec 0x19 受理 / RLT50 | 受理 318；arms=317 / fires=317 / underflow=0 | dynamic.log |

### 4.2 R31 静态 xref 归属回放

目标函数作为归属函数（`fn`）出现次数：0x0AD430=1、0x0AD4F4=1、0x0ACAFE=7、0xAD74C=0、0xACBDA=0。与 3.3 的集群归属一致：0xACAFE 体内引用 0xAD67C / 0xAD56C / 0xAD408 等 helper 站点最多。

## 5. 事实与推断区分

- **静态可证**：三处写槽站点、三处立即数载入点、读槽/派发站；8 处 helper 调用点及其 R4/R6 静态最近值；五个目标的指令流序言；u32BE 表项 0 命中；ldi:20 载入站点分布；R38 工件序列计数与 R4/R5 现场。
- **工件回放可证**：R38 观测到的三个 R0 值、槽位 watch 为空、trace 未截断；R31 函数归属计数。
- **推断（未闭环，不作结论）**：0xAD4F4 入槽对应 0xAD4EC 分支、0xACAFE 入槽对应 0xAD20A/0xAD53E/0xAD548 分支——静态链可对上 R4 实参，但 R38 两次 stub 间隔内是哪一个调用点实际执行写入，缺槽位 watch 动态记录；R5 subtype 实时值未取得。
- **未取得**：0xAD4F4 / 0xACAFE 进入后的函数体执行、返回地址与完整业务语义；RAM 内指针表 / 帧相对寻址的间接写面。

## 6. 遗留项

1. 槽 0x3F040 挂写 watch（或在 0xAD69C / 0xAD6EA / 0xAD6FE 挂断点），逐笔记录写入 PC、R4、R5 与槽值，把 R38 的 0xAD4F4 / 0xACAFE 取值钉到具体调用点。
2. 0xAD4F4、0xACAFE 回调的完整业务语义、上层 R4/R5 实参来源未闭环（承接 R39 遗留）。
3. RAM 内函数指针表、帧相对寻址是否间接改写槽位，静态面不可界定。
4. 硅级物理事件源到 vec 0x19 的直接映射仍未闭环（R39 遗留，需真机手册或外设时序证据）。

## 7. 复现与清理

- 复现：`cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r40_slot3f040_vals.py`；末行输出 PASS/FAIL/INFO/STATIC 计数与 JSON 路径，退出码 0。
- 探针临时目录 `/home/poohfch/d300work/r40_slot3f040_vals` 由探针收尾 `shutil.rmtree` 删除；探针 `.pyc` / `__pycache__` 已清（`PYTHONDONTWRITEBYTECODE=1`）。
- 保留：夹具 `data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 及既有 r31–r39 工件目录；未触碰上述文件；无残留 `qemu-system-fr` 进程；未做 git add/commit/push；未改 KNOWN_ISSUES.md / README / 既有报告。
