# Round 33-A：Task8 helper 0x0AD5EA 是否被调用、是否清 0x41A56 bit3（只读取证）

- 日期：2026-12-25（CST）
- 固件：`data/A3000111.bin`（A 段基址 0x80000，TBR 0xFFC00，大端，只读）；夹具 `data/B3000112.bin`（只读）
- 探针：`qemu-fr/tools/probe_r33_task8_ad5ea.py`（只读取证；未改既有 C/H、未重建 QEMU、未做 git 写操作）
- 工件：`results/analysis/artifacts/r33_task8_ad5ea/r33_task8_ad5ea.json`
- 计数：**PASS=14，FAIL=0，INFO=6，STATIC=1**
- 审计：`py_compile` 通过；`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 184 个探针文件 **0 FAIL**，WARN 75 条与 R31/R32 基线一致，R33 新增 **0 WARN**；探针退出码 0。

## 0. 边界声明

本轮 **0 例 QEMU 动态运行**：R31 repro_base 第二遍 gate2 现场在 step 27.34M，超出本轮 15M 步/例上限，重跑只会截断；动态序列全部来自 R31 保留工件 `r31_task8_tail.json`（repro_base 三帧配方 + `gate2_snap`/`pathb_snap` 寄存器转储）回放。R31 动态结论来自 QEMU 仿真诊断激励（RLT50 替身、TICK2 vec 0x13、手工 UART3 三帧、poke 直改 RAM、D300_WATCH 影子区），不等同自然启动、真机时序或真机行为；探针未刷写任何机身固件。

## 1. 单问与结论速览

**站点链（静态解码，A 段）**：

| PC | 指令 | 说明 |
|---|---|---|
| 0x0ACC84 | `ldi:20 R12=0xAD5EA` | 载入 helper 入口地址（i20=710122=0xAD5EA） |
| 0x0ACC88 | `call:d R12` | 寄存器间接调用 helper 0xAD5EA |
| 0x0ACC8A | `ldi:8 R4=2` | 返回后设 R4=2 |
| 0x0ACC8C | `btstl #8 R8` | gate2，测 0x41A56 bit3；0x0ACC8E bne→0x0ACD58 path_b |

**helper 0x0AD5EA 函数体（0x0AD5EA → 0x0AD64C ret，共 27 条指令）**：

| PC | 指令 | 作用 |
|---|---|---|
| 0x0AD5EA | `ldi:20 R5=0x3F078` | 唯一指针槽（R5=258168=0x3F078） |
| 0x0AD5EE | `cmp R4,1` | 比较入参 R4 与 1 |
| 0x0AD5F0 | `bne → 0x0AD63A` | R4≠1 走另一支 |
| 0x0AD5F2 | `ldi:20 R0=0xAD28E`；`st [R5],R0` | R4==1：向 *R5(0x3F078) 写 0xAD28E |
| 0x0AD5F8..0x0AD636 | 对 R0 的 band/bor 位掩码 + `ldub/stb [R0],R1` | R0 掩码槽取值 0x90..0x93；局部位操作 |
| 0x0AD63A | `ldi:20 R0=0`；`st [R5],R0`；`ret` | R4≠1：向 *R5(0x3F078) 写 0，返回 |

- **helper 全程引用的立即数地址集合 = {0x3F078, 0x90, 0x91, 0x92, 0x93, 0xAD28E, 0xFFFFFF1F}，不含 0x41A56**；三条存储指令目标为 `[R5=0x3F078]` 与 `[R0=0x90..0x93]` 掩码槽，没有任何对 0x41A56 的加载、band/bor 清位或写入。
- **判定：helper 0x0AD5EA 不引用、不清 0x41A56 bit3，不负责帧状态字段。** 即便被调用，也不会清 bit3。

## 2. 工件回放：首遍 / 第二遍是否命中 0x0ACC88 / 0xAD5EA

- R31 挂点计数 labels 中**没有** 0x0ACC88 调用站点，也**没有** 0xAD5EA 入口/返回；`watch_writes` 中两 PC 的 insn_pc / watch_pc 命中数均为 **0**。
- 因此工件**不含**该 helper 的入口/返回步号、入参 R4/R8 实参、返回值快照；无法从工件直接判定第二遍 helper 是否走到 ret。
- 间接旁证（`gate2_snap` 三遍 gate2 入口 PC=0x0ACC8C 寄存器转储）：三遍 R5=0x3F078、R12=0xAD5EA、R8=0x41A56、R4=2。R5=0x3F078 是 helper 首条指令载入的指针槽，R12=0xAD5EA 未被覆盖；这是 helper 状态残留的间接迹象，**不等于**直接调用/返回观测。

| 遍次 | gate2 step | 0x41A56 现场值 | bit3 | gate2 去向 |
|---|---|---|---|---|
| 第一遍（01 00 FE） | 15,240,695 | 0x24（poke 0x0ACC84：2c→24） | 0 | bne 不命中 → 0x0ACC90 校验段（成功消费） |
| 第二遍（02 00 00） | 27,341,271 | 0x2C（0x0AD442：20→2c） | 1 | bne 命中 → 0x0ACD58 path_b（不消费） |

## 3. 结论：bit3 未清是哪一种

- **不是**「helper 被调但它负责清 bit3、却没清」：静态解码证明 helper 0xAD5EA 不触碰 0x41A56，职责是维护 *0x3F078 槽（按 R4 写 0xAD28E 或 0）与局部掩码，bit3 不在其职责内。
- **是否第二遍「门控跳过 helper」本身，工件无直接快照，不能下结论**：R31 未挂 0x0ACC88/0xAD5EA，无入口/返回步号；R5=0x3F078、R12=0xAD5EA 残留仅为间接旁证。要坐实跳过与否，需放开步数窗口，在 0x0ACC88 调用点与 0xAD5EA 入口/返回挂断点，抓 R4/R8 实参、返回值与 0x41A56 前后值。
- 与 R32 锚点一致：固件侧 gate1→gate2 区间本就没有清 0x41A56 bit3 的站点；首遍 bit3 被清是诊断 poke（0x0ACC84，2c→24，poke_max=1），非固件写。

## 4. 遗留

1. helper 调用/返回直接观测缺口：需 ≤15M 步窗口内挂 0x0ACC88、0xAD5EA 入口与 ret 断点，记录 R4/R8、返回寄存器与 0x41A56 前后值，区分「helper 未被调用」与「helper 被调、R4 分支走 0xAD63A」。
2. helper 写槽 0x3F078（R5）的语义与消费方尚未对照；0xAD28E / 0 的含义未解析。
3. 0x90..0x93 掩码槽（R0）的实际映射与位含义未在本轮展开。

## 5. 复现与清理

- 复现：`cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r33_task8_ad5ea.py`；末行输出 PASS/FAIL/INFO/STATIC 计数与 JSON 路径，退出码 0。
- 临时目录 `/home/poohfch/d300work/r33_task8_ad5ea` 已由探针收尾 `shutil.rmtree` 删除；本轮分析用临时脚本一并清理。
- 保留：夹具 `data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等 gate 必需文件；未触碰上述文件；无残留 `qemu-system-fr` 进程；未做 git add/commit/push；未改 KNOWN_ISSUES.md / README / 既有报告。
