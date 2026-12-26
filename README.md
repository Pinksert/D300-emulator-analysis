# Nikon D300 固件模拟器 · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-当前文档-red?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-README-blue?style=for-the-badge" alt="English"></a>
</p>

> **唯一运行时为 QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）**，支持 Nikon D300 A/B 两段大端序固件（`-M d300-a` / `-M d300-b`）。早期纯 Python 实现 `emu/frbox` 仅保留为**只读 Oracle**，用于生成黄金快照与校验基准。

| 维度 | 现状（2026-12-25） |
| --- | --- |
| 指令与语义 | 168/168 编码覆盖；A/B 黄金快照 **35/35 逐位一致**；检查点 **13/13**；逐条 PC 序列零差异 |
| 固件升级链路 | 无 ROM 替身整链跑通（`0x17AC50` → 记录区落盘 → 主升级 → 改写镜像），故障/掉电/负路径/时序 profile 均有回归 |
| 屏显与操作 | 180 个真实固件上下文 640×480 8bpp 屏幕；Web 控制台 + live-cmd 菜单映射（71 状态 / 768 绑定）；[屏幕画廊](results/analysis/ui_gallery.html) |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维中 71 通过，0 SKIP，0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`）；`audit_assertions.py` 审计 **211 个工具 0 FAIL / 75 条既有 WARN** |

## 目录

1. [项目定位](#项目定位)
2. [当前状态与近期进展](#当前状态与近期进展)
3. [快速开始](#快速开始)
4. [机器模型与目录结构](#机器模型与目录结构)
5. [移植阶段与实测状态](#移植阶段与实测状态)
6. [自然启动与外设开关](#自然启动与外设开关)
7. [工具清单（`qemu-fr/tools/`）](#工具清单qemu-frtools)
8. [关键逆向结论](#关键逆向结论)
9. [文档索引](#文档索引)
10. [合规与延伸阅读](#合规与延伸阅读)

**文档入口**：[`qemu-fr/docs/`](qemu-fr/docs/README.md)（工程交接与逆向专题）· [`results/analysis/`](results/analysis/README.md)（专题报告）· [屏幕画廊](results/analysis/ui_gallery.html) · [`docs/`](docs/README.md)（阶段归档）· [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)（未决问题）· [`docs/progress-log.md`](docs/progress-log.md)（Round 2–31 进展日志）

## 项目定位

| 项 | 内容 |
| --- | --- |
| 目标架构 | Fujitsu FR30/FR60，**大端序**，16 / 32 / 48 位变长指令 |
| 运行时 | QEMU 8.2.x + `--target-list=fr-softmmu`（产物 `qemu-system-fr`） |
| 机器模型 | `d300-a`（IO 协处理器，512KB+2）、`d300-b`（主控，7MB 固件；`D300_FLASH=1` 时整颗 8MB flash 可写模型） |
| 解码与语义 | `tools/gen_decodetree.py` 将 GNU binutils `fr30.cpu` 自动转为 16/32/48 三棵 decodetree；逐条对齐 Oracle `fr_emu` |
| 工程边界 | **`qemu-fr/` 是产品，`emu/` 是量具，`tests/golden/` 是刻度**（不改 QEMU 核心代码，通过脚本幂等注入） |

三条硬性约定（2026-12-06 起生效）：

1. **QEMU 是唯一运行时**：必须由 `qemu-system-fr` 跑到同一 PC 且 **35 个字段逐位一致**才算通过。
2. **黄金数据由 Oracle 产出**：`emu/frbox` 只生成 `qemu-fr/tests/golden/*.json`，不参与对外功能。
3. **不侵入 QEMU 核心**：全部改动集中在 `qemu-fr/target/fr/`、`qemu-fr/hw/fr/`、`qemu-fr/configs/`。

> **证据边界（避免把“一致”当“正确”）**：Oracle 与 QEMU 并非在所有细节上独立——历史上若干次把两侧一起修到同一手册口径（如 5 处指令语义），个别设备细节也以 Oracle 对齐 QEMU（`PrioEncoder` 的复位值/逐字节实时编码、`dev_serial` 的 SSR 复位 0x00；见 `qemu-fr/docs/device-acceptance.md` §5.5 与 `disp_regs_diff.py` 的 `*` 标记）。这些点的 `35/35` 或差分全绿只能说明“两侧一致”（共模契约），不能当独立规格证据；独立证据以手册定向测试（`oracle_sem_test.py` 等）与带反向对照的器件 gate 为准。黄金快照是回归刻度，不是规格证明；`D300_TIMER_TICK`、`D300_TICK_INJECT`、`evtat-set` 等是仿真测试桩。所有新探针通过恒真审计（`audit_assertions.py`）：观测记录列为 INFO，硬断言须有独立判据；`gate_all.sh` 按 `SPEC/PARITY/BASELINE/STUB` 分层计数。

## 当前状态与近期进展

**最新提交**：Round 27（2026-12-25）——三路只读取证 + 1 处默认关观测窗口：R27-A 确认派发器 `0x0AD112` 索引公式（`[0x41A5E]`×12→`0xE6908`→项内 b3×4→`0x3F15C`，cmd1=`0x082572`）与帧头 `0x41A66..68=FE 00 00` 来源（`0x0AD030` 内 `0x0AD700` 自 RX 缓冲 `0x41952` 逐字节拷入），失败/成功路径分别 `set_flg(9,0x4000)`/`set_flg(9,0x2000)`（更正 R26 `0x0825BC` 为成功路径 bra）；R27-C 闭合 flag9 `0x8000` 计数回调链（`0x417F8=8` 递减归零经槽 `0x0822F2`→`0x08231A set_flg(9,0x8000)`），长窗口复现归零并唤醒 Task1；R27-B 扩大派发者普查仍未定位、`watch 0x4F` 等价性对照通过并定位恢复写者 `0x404A8/0x4047A`，`0x65000000` 状态块观测窗口落地为默认关 `D300_B_STAT6500`（`0x190`B；开窗比较状态字实为 `0x9F59EF70`，状态==2 上报 `0x172D12` 可达但下游仍未派发，状态==3 未复现）。

| 轮次 | 主题 | 主要结果 | 入口 |
| --- | --- | --- | --- |
| **R27** | A 侧 Task8 派发索引公式与帧头来源 / flag9 `0x8000` 计数回调链 / B 侧 DEV700 上游与 `D300_B_STAT6500` 观测窗口 | R27-A（42 PASS/0 FAIL/55 INFO，10 例 36.0–40.0M 步未截断）：派发器 `0x0AD112` 索引公式确认（命令号 `[0x41A5E]`×12 查 `0xE6908`，项内 b3×4 查 handler 表 `0x3F15C`，运行时由 `0x0AD144` 装填，cmd1 槽 `0x082572`）；`0x41A66..68=FE 00 00` 来源为校验段 `0x0AD030` 的 `0x0AD0A2 call:d 0x0AD700` 以 `stb@0x0AD716` 自 RX 缓冲 `0x41952` 逐字节拷入（FE 来自 UART3 帧 `01 00 FE`）；`0x082572` 三字节 `0xAA` 比较失败走 `0x0825BE`→`0x0825C4` 清槽+`0x0825D4 set_flg(9,0x4000)`，成功走 `0x0825BA set_flg(9,0x2000)`（更正 R26 `0x0825BC` 为成功路径 bra）；自然放行例走失败 `flg4000=1`，`cf_aa` 诊断反事实下成功路径命中 `flg2000=1`（仅诊断）。R27-C（13 PASS/0 FAIL/24 INFO，五例 22.7–40.0M 步未截断）：flag9 `0x8000` 计数回调链静态闭环（init `0x081514→0x081858` 写 `0x417F8=8`/槽 `0x417F4=0x0822F2`/门控 `0x3F40D` bit2；唯一递减 `0x0822D8`；归零经槽→`0x08231A set_flg(9,0x8000)`），长窗口 `diag_full_long`（~40M 步）复现归零、flag9=`0x00048704`、Task1 `ret_e000=1`；短窗截断造成的“未置位”归因为观测窗口敏感性；`diag_pregate` 计数=7 排除第二写者。R27-B（45 PASS/0 FAIL/510 INFO+16 STATIC，off/on/watch 14,997,492 步未截断）：派发者扩大普查仍未定位（排除 u32 直指针/相对分支/成组表 handler；半字/base+offset 与 1,187 未回收间接调用留边界）；`watch 0x4F` 等价性对照通过（不扰动基线），自然 `0x4F` 仅 `00→1B@0x40460`、`1B→1A@0x4047A`，poke 清位后恢复写者 `0x404A8/0x4047A`（不在写块 `0x404AC`）；`0x65000000` 状态块观测窗口落地为默认关 `D300_B_STAT6500`（size `0x190`）；开窗比较状态字实为锚块 `0x9F59EF70`，poke `0x9F59EF72:0002`+注入 vec37 命中 `0x172D12` 与 `0x172ECA`，但下游 `0x170672/0x170866/0x170A64` 仍 0、TCB 仍 dormant；置 3 未触发 `0x172BEA`（比较读宽/门控未闭环） | [`r27_task8_cmd1.md`](results/analysis/r27_task8_cmd1.md)、[`r27_flag9_8000.md`](results/analysis/r27_flag9_8000.md)、[`r27_dev700_upstream.md`](results/analysis/r27_dev700_upstream.md) |
| **R26** | A 侧 gate2 反事实放行 / B 侧 DEV700 派发链更正 / 辅助 DMA 跨机型同构 | R26-A（33 PASS/0 FAIL/26 INFO，三例未截断）：发现 `translate.c` 诊断 helper 为指令执行后语义（`0x0ACC8C` 负对照、延迟槽 `0x0ACC8A` 不触发）；gate1 现场 `0x41A56=0x20`（bit3=0）未阻挡、bit3 由 `0xACEAC borl #0xA` 重设、真正阻挡在 gate2；锚点 `0x0ACC84` 清 bit3 后 `path_b=0`，`0x0ACC90/0x0AD030/0x0ACC9A/0x0ACC9C/0x0AD112/0x082572` 全 1，放行帧 `24 20 … FE 00 00`、`0x41A5E=0x01`、`0x3F8FB=000000`、无 UART 应答，新阻塞为 cmd1 `0xAA` 帧头校验与 `0xFE` 写入者未定位。R26-B（42 PASS/0 FAIL/311 INFO+5 STATIC）：helper `0x4049E` 自然 `0x4F=0x1A` bit1=1 早退、写块 `0x404AC` 独立入口无静态引用（更正 R24）；`0x1706C4 btstl #1`=bit0，唯一 RMW 写者 `0x178BE8`（状态机 `0x17827E`）；派发者仍 0 命中；反事实 A 清 bit1 后被恢复 `0x1A`，反事实 B 因 `0x1706BE` 不可达未生效（写性对照持久化 `0x08`）。R26-C（33 PASS/0 FAIL/22 INFO，纯静态）：五 B 模块六项目标（基址表邻接/16B 分派表四锚点/维度表/640×480/ISR 等价簇/aux3 配置站点间距 `0x198`）全部确证同构，A 段负对照 0 命中，外设身份仍不定性 | [`r26_task8_gate.md`](results/analysis/r26_task8_gate.md)、[`r26_dev700_dispatch.md`](results/analysis/r26_dev700_dispatch.md)、[`r26_aux_cross.md`](results/analysis/r26_aux_cross.md) |
| **R25** | A 侧 Task8 返回后派发阻塞 / B 侧 DEV700 注入链断点 / 跨机型外设对照 | R25-A（21 PASS/0 FAIL/19 INFO，full 36.0M / second_frame 40.0M / long 35.3M 步均未截断）：`entry8=1/ret8=1/u3_isr=3/wup8=3`，返回 `0x0ACC72` 后两道闸门判 `[0x41A56]` bit3=1（终态 `0x0C`，reglog `r8=0x41A56 r10=0x41A5E r12=0xAD5EA`）→ path_b `0x0ACD58` → 二次休眠包装 `0x0ACFEA`→`slp_tsk 0x0AD028`；`0x0AD030/0x0ACC9A/0x0AD112/0x082572` 全 0；派发器仅 `0x0ACC9C` 调用、命令表 `0xE6908`→`0x3F15C`、cmd1 帧头 `0x41A66..68` 无写者、命令号 `0x41A5E` 写者仅 `0x0ACC4E/0x0ACED8`；补发第二帧/延长 6s 不推进。R25-B（31 PASS/0 FAIL/122 INFO+1 STATIC，idle 14,997,492 步未截断）：helper `0x404A2 btstl #2 [0x4F]` bit1=1 早退；直接写者/9 轮询站点归位；自然基线全 0；注入 vec 0x37/0x38 后 ISR `0x172E9E/0x172F2A` 各 1、helper 2、ISR 链 `0x172E42/0x172E70` 各 1，但 `0x170672`/`sta_tsk(8)@0x170866`/tid8 `0x170A64`/GP 循环全 0、TCB `0x68000270` 仍 `0x10`、EE68=0、gate5AB0=0x09（bit1=0）；断点在 ISR 后、tid8 派发前。R25-C（23 PASS/0 FAIL/14 INFO，纯静态）：5 个 B 模块 helper 三件套+`0x4F` bit1 门控+初始化表同构（D3X 4 处初值不同）；4 个干净 A 模块 RLT50 四常量与 `0x56/0x57`、`0x41/0x43` 簇共现；`0x560/0x562/0x563` 站点 11/18/8 一致；D700 A 段解码未对齐仅候选 | [`r25_task8_dispatch.md`](results/analysis/r25_task8_dispatch.md)、[`r25_dev700_chain.md`](results/analysis/r25_dev700_chain.md)、[`r25_cross_model.md`](results/analysis/r25_cross_model.md) |
| **R24** | A 侧 RLT50（`0x0050..0x0057`）默认关模型 / Task8 诊断拉起与 UART3 唤醒链 | 新增 `D300_A_RLT50`（TMRLR `0x0050..0x0051`、TMCSR `0x0056..0x0057`，默认 vec 0x19 / lvl 0x10，`delay=(TMRLR+1)*1000ns`，TRG bit0 自清；旋钮 `VEC/LVL/DELAY_US/LOG`）。默认关 0 行 RLT50 日志、Task8 TCB `0x10`/栈全 0、`0x50..0x57=186900000000000b`；仅开 RLT50 周期 157 arm/156 fire、vec 0x19 受理 156、CB_A 156 命中、`TMCSR` 末态 `0x0A`；叠加 TICK2（vec 0x13，2400ms）在 `0x0ACE84` 只读观测 `0x45980=0x45B30`、TCB+8 `0x10→0`、SP 字段 `0→0x4699C`、终态栈 29/64 非零；UART3 喂 `01 00 FE` 后 `u3_isr=3/wup8=3/acc72=1`、flag9 值 `0x00048704`（bit15=0x8000 置位）、`0x08231A/0x0815C8/0x0815E0/0x081622` 各 1 命中，`0x0AD112/0x082572` 仍 0；所有动态结论均为诊断激励边界。静态：注册器直接 call 9/7 处（另 ldi 5/6），init 尾部三 call 与四重装常量复核；B 侧 `0x0404A2 btstl #2` + `0x0404A4 bne→0x0404AA` 极性更正（bit1=1 早退跳过 `+0x12=0xC0` 写块） | [`r24_rlt50.md`](results/analysis/r24_rlt50.md) |
| **R23** | B 侧 `0x40070000` 默认关模型 / A 侧 Task8 触发通道 / A106B=2 写者 | R23-B：静态复核 vec 0x37/0x38（`0x172E9E/0x172F2A`）、helper `0x4049E`、19 项初始化表、29 个 `0x4007xxxx` 站点、`+0x12` bit7/bit15 忙位；`nikon_d300.c` 新增 `d300_add_dev700`：仅 `D300_B_DEV700=1` 挂 `0x40070000/0x100` 半字影子窗口，忙位上升沿挂定时器、到期清位并 `fr_request_irq(vec 0x37/0x38, lvl 0x18)`，旋钮 `VEC/LVL/DELAY/LOG`；默认关 idle 14,997,492 步与 R22-B 逐位一致，默认开初始化表回读吻合但 `0x4F` bit1=0 无忙位触发（ISR→tid8 未闭环）。R23-A：vec 0x13/0x14/0x19/0x1A 在 oracle/QEMU 均无 raise 者（`dev_bits.py` 为合成桩），`0x41A56` 为 16 位字（idle `0x41A56=0x00/0x41A57=0x20`，门控 bit6/7=0），端口 `0x41/0x43/0x56/0x57` RMW 仅还原到掩码层，不出器件模型。R23-C：A106B 写者仅 0/1/0（含动态 `0x170A52` 清零），无值 2；两门控 `0x168092`/`0x1961F6` 与枚举语义（0 空闲/1 过渡/2 就绪）解码，194,580 条间接 store 不可定位；idle 与 cf_populated_rw 两组均未截断、全 0 命中 | [`r23_dev700.md`](results/analysis/r23_dev700.md)、[`r23_a_task8_trigger.md`](results/analysis/r23_a_task8_trigger.md)、[`r23_a106b.md`](results/analysis/r23_a106b.md) |
| **R22** | A 侧 Task8 创建链 / T7 tid8 激活链与 `0x40070000` 缺口 / Task6 低 4K 外设复核 | A 侧任务描述表 `0xFE010`（表头 `0xFE00C`=`0x000C001C`，12 应用任务 + idle，7 字/项），Task8 记录 `0xFE0D4`（tid 8、入口 `0x0ACC32`、**真实 TCB `0x45B30`**、栈块 `0x4699C`——更正既往把栈块当 TCB）；TCB 已 boot 初始化但保持 `0x10` 休眠，栈块全 0；两创建回调 `0x0ACAFE`（vec 0x19/0x1A 槽 `0x3F040/0x3F044`）/`0x0ACBDA`（vec 0x13/0x14 槽 `0x3F028/0x3F02C`）门控 `0x41A56` bit7/bit6，启动期槽已预填，动态 0 命中；`0x41/0x43/0x56/0x57` 无模型映射。B 侧 tid8 唯一 `sta_tsk(8,0)`@`0x170866`（`0x170672`）、`ter_tsk(8)`@`0x1708F6`（`0x170882`），无 `wup/rsm_tsk(8)`；EE68 唯一条件置 1 站点 `0x1706D2`（门控 `0x9F595AB0` bit1）；A106B 仅 0/1 直接写者且 idle watch 只同值 0（另见 `0x170A52` 清零），值 2 仍未定位；vec 0x37/0x38 ISR `0x172E9E/0x172F2A` + helper `0x4049E` 写 `0x40070012/0E`，模型无对应设备；idle 快照 tid8 `0x10`、EE68/A106B/锚块=0、`0x170882`/`0x4049E` 各 1 命中。Task6：oracle 无低 4K 控制器件（`dev_ctrl40.py` 是 `0x40000000` 高位窗口）、模型无 vec 0x11/0x12/0x25/0x26 请求源、66/66 站点一致，动态全 0，证据不足不落地 | [`r22_task8_create.md`](results/analysis/r22_task8_create.md)、[`r22_key_flag12.md`](results/analysis/r22_key_flag12.md)、[`r22_flag4_560.md`](results/analysis/r22_flag4_560.md) |
| **R21** | Task1 `0x40100` 位源 / Task6 簇与高块副本 / T7 收帧源 / aux 描述符表 | `0x08159A` 等待实为 `0x40000|0x100`（更正 R20 `0x10000` 误标）：`0x40000`←`0x08298E`、`0x100`←`0x082774`（均在等待前置位，等待后自清 `0x100`、`0x082AE2` 再置）；`0x41A66` 全镜像零写、动态 `00 00 00`；`0x570..0x57F` 属 vec 0x26 独立簇，`0xF37CA/0xF87D6/0xFB7CA/0xF8678` 是 A 镜像内高块清槽副本（更正“另一核”），低 4K 候选字节无模型 IO 覆盖；GP 循环由 tid8 入口 `0x170A64` 拉起（TCB `0x68000270`），vec 0x37/0x38 ISR/`0x65000000` 引用形态与 `A106B` 仅 0/1 直接写者复核；aux `0x1C4000` 表 `0x1C4360..0x1C4C80` 146 条×16B、`0x1BCE48` 维度字 `(宽<<16)|高`（160×120 等） | [`r21_task1_40100.md`](results/analysis/r21_task1_40100.md)、[`r21_flag4_560.md`](results/analysis/r21_flag4_560.md)、[`r21_key_flag12.md`](results/analysis/r21_key_flag12.md)、[`r21_aux_desc3.md`](results/analysis/r21_aux_desc3.md) |
| **R20** | Task1 处理器表/派发器 / `[0x560]` 簇 / GP 命令帧收帧链 / aux DMA 写者归属 | `0x3F15C` 25 项 handler 表由 `0x0AD144` 实际填表（20 非空）；唯一派发器 `0x0AD112` 仅被 Task8 入口 `0x0ACC32`→`0x0ACC9C` 调用，`0x0825BA/0x0825D4` 在表 idx1 handler `0x82572` 内、`0x08231A` 在 `0x417F4` 计数回调 `0x822F2`（计数 8→3），Task8 TCB 仍全 0；`[0x560]` 簇 5 函数读写表还原、bit3 仍无固件置位者，vec 0x11/0x25 为通用槽位派发、缺口 `0x80/0x100/0x200` 全在 `0x3F0E4` 状态机 RAM 门控内，STUB 诊断打到已填槽但缺口仍 0；GP 收帧链 `0x1641C4→0x16F2F2→0x16F020→0x16BDA8→表 0x1CA028`（18 项，`0x100C→0x167EC0`）闭合，模型无 GP 命令帧入口（CTR5C 属另一 IPC 簇），断点 vec 0x37/0x38 与 `A106B=0x00`（期望 2）；aux3 调用者 `0x158FE4` 登记于回调表 `0x1C46C4`（tag `0x980007`），`0x04` 位=帧槽 bit24，三缓冲窗口/watch/vec27 仍 0 | [`r20_task1_flag9.md`](results/analysis/r20_task1_flag9.md)、[`r20_flag4_560.md`](results/analysis/r20_flag4_560.md)、[`r20_key_flag12.md`](results/analysis/r20_key_flag12.md)、[`r20_aux_desc2.md`](results/analysis/r20_aux_desc2.md) |
| **R19** | Task1 flag9 新等待 / T7 flag12 位源 / `[0x560]` 源 / aux DMA 描述符 | `0x0CAA9C` 非循环、`0x0CA83A` 两段循环有界；Task1 进入 `wai_flg(9,0xE000,2)`@`0x0815C6`（哨兵 `0x45CB8`=flag9，返回点 0 命中），三位写者 `0x08231A/0x0825BA/0x0825D4` 全 0 命中、Task8 TCB 仍全 0；B 侧 24 个 `set_flg(12)` 站点/ISR 内无 flag12 置位，长窗口 39.98M/32.87M 步仍全 0、T7 仍 WAITING；`[0x560]` bit3 固件/模型均无写者、模型无 vec 0x11/0x25 请求源；aux DMA 命令字 `0x4000`=GO、`0x8000`=武装，描述符角色未归位、三场景仍 0 命中 | [`r19_task1_after534.md`](results/analysis/r19_task1_after534.md)、[`r19_key_flag12_src.md`](results/analysis/r19_key_flag12_src.md)、[`r19_flag4_560.md`](results/analysis/r19_flag4_560.md)、[`r19_aux_desc.md`](results/analysis/r19_aux_desc.md) |
| **R18** | `0x524/0x534` 握手放行 / Task6 flag4 复核 / 按键自然基线与辅助 DMA | 新增默认关 `D300_A_XFER524`/`D300_A_XFER534`（写 bit1→bit6，模式近似非硅级确认）：base 卡 `0x0CE136`，开 XFER524 越过 0x524 后卡 `0x534`，全开放行后 Task1 进入 `0x0CA8F2/0x0CAABC` 循环（终态 `0x0CAA9C`），Task8 TCB 仍全 0；R18-B 三组 40M trace 证实 vec 0x11/0x25 仍 0 命中、Task6 仍 WAITING；按键自然启动修正后 T7 已进入 `0x175270` 等待（flag12 位图 `0x1`、bit5 未置位），T19/T22 dormant；辅助 DMA 自然触发仍 0 命中 | [`r18_task1_xfer.md`](results/analysis/r18_task1_xfer.md)、[`r18_flag4_source.md`](results/analysis/r18_flag4_source.md)、[`r18_key_flag12.md`](results/analysis/r18_key_flag12.md)、[`r18_aux_dma.md`](results/analysis/r18_aux_dma.md) |
| **R17** | Task1 唤醒后续跑更正 + AF/`0x524` 阻塞定位 | 40M trace 证明 Task1 经 `set_flg(3,0x2000)` 唤醒、入优先级 3 就绪队列并被调度返回 `0x081492`（更正 R16 的 10M trace 截断误判）；新阻塞 `0x0DCD2C/30/32` 轮询 `[0xAF]` bit7（`D300_A_AF=1` 可越过），随后 `0x0CE134/136` 轮询 `[0x524]` bit6（无器件模型）；Task8 TCB 仍全 0 | [`r17_task1_resume.md`](results/analysis/r17_task1_resume.md) |
| **R16** | Task1 返回点门控 / Task6 两回调槽写者 | `0x08148C..0x08151C` 门控链、`0x40000..0x4005F` 引用普查；槽 `0x3F07C`(vec 0x25) 仅 2 写者、`0x3F020`(vec 0x11) 6 写者；`[0x560]` bit3 无低字节置位写者（动态结论已被 R17 更正） | [`r16_task1_gates.md`](results/analysis/r16_task1_gates.md)、[`r16_flag4_src.md`](results/analysis/r16_flag4_src.md) |
| **R15** | Task1 IPC 边界 / Task6 flag4 静态链 / A vec 0x25 | 自然链下 flag3=0x2000 后 Task1 未续跑（R17 更正）；flag4 四 bit 站点/槽/向量映射；vec 0x25 门控实为低 4K `[0x560]` bit3（更正 R14）；补提交 `D300_A_D592` 源码 | [`r15_task1_ipc.md`](results/analysis/r15_task1_ipc.md)、[`r15_flag4_chain.md`](results/analysis/r15_flag4_chain.md)、[`r15_a_vec25.md`](results/analysis/r15_a_vec25.md) |
| **R13–R14** | D592 自然 vec 0x1E 闭环；Task6 flag4 静态定位 | `D300_A_D592=1` 7 次真实 RX IRQ + 7 次 vec 0x1E → `0x3FF99=0x80` → flag3=0x2000；Task6 等待 `wai_flg(4,0x780)`，A vec 0x25 槽 `0x3F07C=0xA93AE` | [`r13_d592_natural.md`](results/analysis/r13_d592_natural.md)、[`r14_flag4_sites.md`](results/analysis/r14_flag4_sites.md) |
| **R3–R12** | Task1/Task5/Task6 链路与 UART/D592 前序定位 | flag3 对象/位图、Task5 七轮状态机、UART1 `0x86`/`0x3FF98` 影子、`0xA64EA`/vec 0x1E 第二等待等 | [`docs/progress-log.md`](docs/progress-log.md) |

未决问题与下一轮候选以 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) 为准；当前重点是：A 侧 Task8 已建表（真实 TCB `0x45B30`）但保持休眠，创建回调 `0x0ACAFE`/`0x0ACBDA` 需由能 raise vec `0x13/0x14/0x19/0x1A` 的 A 侧外设通道触发（`0x41/0x43/0x56/0x57`、`0x41A56` bit6/7；R23-A 证实现有 oracle/QEMU 无 raise 者、端口位语义无旁证；R24 已落默认关替身 `D300_A_RLT50`，仅在诊断激励下打通 Task8 拉起与 UART3 `sys_wup_tsk(8)`→flag9 `0x8000` 链路，仍非自然启动；R25-A 进一步定位诊断唤醒返回 `0x0ACC72` 后被 `0x41A56` bit3 闸门导向 path_b `0x0ACD58` 二次休眠，向前校验/派发器 `0x0AD112`/cmd1 handler `0x082572` 0 命中，bit3 清位者与帧头 `0x41A66..68` 填充者仍未闭环（R26-A 更正：真正阻挡在 gate2 `0x0ACC8C`，bit3 由 `0xACEAC` 重设；以 `poke-on-pc=0x0ACC84` 清 bit3 反事实放行后 `0x0ACC90→0x0AD030→0x0ACC9A→0x0ACC9C→0x0AD112→0x082572` 全命中，放行后新阻塞在 cmd1 的三字节 `0xAA` 帧头校验（帧头 `FE 00 00`），`0xFE` 写入者与 handler 表 `0x3F15C` 索引映射仍未闭环；诊断 helper 为指令执行后语义，poke 锚点须挂前一条普通指令）；R25-C 证 RLT50 常量表/端口簇在 D3/D3X/D300S 同构但外设名称不定性，R26-C 进一步确证五个 B 模块辅助 DMA 六项结构（通道基址表邻接序列、16B 分派表四锚点、维度表打包字、640×480 分辨率对、ISR 等价簇、aux3 两配置站点间距 `0x198`）同构、A 段负对照 0 命中，外设身份仍不定性）；B 侧 tid8 唯一启动点 `0x170866`（`0x170672`），`0x40070000` 设备（vec 0x37/0x38）已落默认关替身 `D300_B_DEV700`（`D300_B_DEV700=1` 开启；R25-B 注入 vec 0x37/0x38 后 ISR→helper 可推进但 `0x170672` 派发表未定位、`0x4F` bit1 无静态写者 → tid8 仍 dormant（R26-B 更正：自然 `0x4F=0x1A` bit1 已为 1、helper 走早退；写块 `0x404AC` 为独立入口、静态无引用；`0x1706C4 btstl #1` 实为 bit0；派发者与 `0x4F` 恢复写者仍未定位）；R25-C 确证该寄存器面 5 个 B 模块同构（R26-C 确证辅助 DMA 五 B 模块六项目标同构）），`A106B=2` 写路径仍未定位；Task6 `[0x560]` 簇/低 4K 端口仍缺外设身份证据（R25-C 四个 A 模块站点计数一致仅候选级旁证；证据不足不落模型）。

## 快速开始

### 1. 构建（WSL2 / Linux，建议在 ext4 文件系统上编译）

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # ~/qemu 缺失时浅克隆 v8.2.0，注入目标并 ninja -Werror 构建
bash tools/wsl_smoke.sh           # A 段烟雾测试
```

> 从 Windows Git Bash 调用 `wsl.exe` 时，需先执行 `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1`。编译踩坑记录与等价手动步骤见 [qemu-fr/README.md](qemu-fr/README.md)。

### 2. 启动可操作 Web 界面

**Windows 一键启动**：双击根目录 [start-d300.bat](start-d300.bat)（自动在 WSL 后台启动 `d300-b` VNC + live-cmd 会话，并在浏览器打开 `http://127.0.0.1:8765/`）：

```bat
start-d300.bat          :: 显示号 1 -> VNC 5901 / Web 8765
start-d300.bat 2        :: 显示号 2 -> VNC 5902 / Web 8766
start-d300.bat stop     :: 停止由本脚本启动的会话（/tmp/d300_ui_N.pid）
```

**手动启动（双终端）**：

```bash
# 终端 1（WSL）：真实固件 + VNC + live-cmd 操作通道
bash qemu-fr/tools/run-ui.sh --op --n 1

# 终端 2（Windows 或 WSL；浏览器模式不依赖 Pillow）
python qemu-fr/tools/d300_view.py --op --port 5901
# 浏览器打开 http://127.0.0.1:8765/
```

- **固件真实菜单画面操作（对照说明书 PDF p.24–28）**：`playlist` 按 `MENU` → **相机菜单根屏** `0x9F5BF230`（5 行：再生メニュー / 撮影メニュー / カスタムメニュー / セットアップメニュー / 画像編集メニュー，默认高亮「撮影メニュー」）→ `↑/↓` 选菜单、`OK`/`▶` 进入：再生メニュー（9 项，`menu0..menu8`，自动两页翻页）、撮影メニュー（`shoot0..7`）、カスタムメニュー（`custom0..7`）、セットアップメニュー（`setup0..6` 前 7 行；`PAGEDOWN` 翻到 `setupver` 第 20 行ファームウェアバージョン → `OK` 进入 `firmware` 屏幕 266）、画像編集メニュー（`retouch0..6`）；`BACK`/`◀`/`MENU` 退出回 `playlist`。映射规则位于 `qemu-fr/tools/op_keymap.json`（71 状态 / 768 绑定），通过 `fr-cpu.live-cmd-file` 在 `0x138CA0`（仅 UI 等待包装器 RP 范围）原子注入；检查记录见 [`results/analysis/menu_pdf_check.md`](results/analysis/menu_pdf_check.md)。
  - **机制说明（避免误解）**：按键由 `SCREEN` 伪命令（`ZERO` 清帧缓冲 + 写上下文 `C`/光标行/重绘标志）切换固件真实菜单上下文并触发固件重绘，**不是**向固件注入物理按键事件；画面是固件绘制函数生成的像素，不是重建图。
- **相机与镜头模拟 HUD**：点工具栏 **「相机 HUD」**、按 `Tab` 或访问 `?hud=1`，即可在实时画面（含 `--op` 帧缓冲镜像模式）上叠加 30 键相机/镜头模拟面板（曝光三要素、EV100、白平衡、AF、闪光、Live View、4 款镜头预设、焦距/景深与快门计数）。HUD 走 `/ui` 原始 QEMU 按键通道，不写入 `live-cmd`，关闭后固件画面逐像素不变。
- **菜单布局修正**：播放菜单 `C=0x9F5B6C30` 自带布局 `0x9F5BFDD8`（x=35 紧凑 8 行）+ 可见行 9 项会导致重叠，`op_keymap.json` 每次重绘前改为富菜单布局 `0x9F5BFDF0`（可见行 8，分页记录表 `0x9F5B6C50` / `0x9F5B6C60`）；撮影メニュー `0x9F5BFA50` / セットアップメニュー `0x9F5BF3C0` 固件原始可见行 19/21 也会叠字，重绘前分别置可见行 8/7。

### 3. 运行验收

```bash
cd qemu-fr
bash tools/parity_run.sh            # A/B 黄金快照 35/35 逐位比对
bash tools/parity_checkpoints.sh    # 沿途 13 个检查点回归
bash tools/parity_mnem.sh           # 指令分布验收（A 45/45, B 55/55）
bash tools/parity_audit.sh          # 未映射读 / 未实现指令审计
bash tools/gate_all.sh              # 71 维全量验收；任一行 rc!=0 或输出 FAIL 时最后退出非 0
python3 tools/audit_assertions.py tools  # 探针恒真断言静态审计
```

## 机器模型与目录结构

| 项目 | `d300-a` | `d300-b` |
| --- | --- | --- |
| 角色 | IO 协处理器 | 主控 |
| 固件 | `A3000111.bin`（524,290 字节） | `B3000111.bin`（7MB；仓库另含 1.12B 修改版 `B3000112.bin`） |
| ROM | `0x00080000` 起 512KB+2 | `0x00040000` 起 7MB（`D300_FLASH=1` 时同芯片 8MB 可写模型，含上 1MB 记录区 `0x740000..0x840000`） |
| RAM | `0x00001000–0x0007FFFF` | `0x00001000–0x0003FFFF` |
| 额外窗口 | — | `0x68000000` 内核对象区、`0x9F800000` 任务栈区、`0x9F580000` 2.5MB SDRAM |
| TBR / SSP | `0x000FFC00` / `0x0007F000` | `0x000EFC00` / `0x0003F000` |
| 复位入口 | `0x000FC000` | `0x00040000` |
| 黄金基准 | 43,445 步 @ `0x000FE50C` | 191,519 步 @ `0x000407D8` |

```text
D300-emulator-analysis/
├── qemu-fr/                 # 核心：QEMU fr-softmmu 目标（唯一运行时）
│   ├── target/fr/           # CPU / TCG 翻译 / helper / 自动生成 decodetree
│   ├── hw/fr/               # nikon_d300.c 与外设模型（ui/cam/lcd/expeed/ser50/dual60/disp 等）
│   ├── configs/             # targets 与 devices 配置
│   ├── tools/               # 构建、差分、探针、UI 与 Web 控制台脚本
│   ├── tests/golden/        # Oracle 产出的黄金快照（d300-a / d300-b）
│   └── docs/                # 工程与逆向专题文档（索引见 qemu-fr/docs/README.md）
├── emu/                     # 历史原型 / 只读 Oracle（fr30.cpu, fr_emu.py, frbox/）
├── data/                    # 固件镜像与资料（data/README.md 说明；1.12B 修改版 B3000112.bin 见 release d300-112b-v3；firmware-archive/ 收藏 D300 v1.02–v1.11 全版本固件）
├── docs/                    # 阶段文档、升级链归档与进展日志（docs/progress-log.md）
├── results/                 # 分析报告、屏幕画廊与探测产物
│   ├── analysis/            # 168 篇专题报告 *.md + ui_gallery.html + screens/（243 张 PNG）+ artifacts/
│   ├── ptp/                 # 真机 PTP 探测报告与原始响应/扫描数据
│   ├── realos/              # RealOS 活跃任务统计（alive_report.md/.log）
│   ├── legacy/              # 早期 EXPEED 突发抓包（历史对照）
│   ├── frbox/               # 历史 frbox 原始输出（存档）
│   └── round2_logs/         # Round 2 Flash/升级探针原始日志
├── start-d300.bat           # Windows 一键启动脚本
├── KNOWN_ISSUES.md          # 已知问题清单
└── BUILD.md                 # 当前构建入口 + 早期 Python 线历史说明
```

## 移植阶段与实测状态

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| **1 骨架** | `fr-softmmu` 目标、寄存器模型、三棵 decodetree、`-M d300-a/b` 映射、`-Werror` 编译 | **已完成**（Debian 13 / gcc 14.2.0 / QEMU 8.2.0 零警告） |
| **2 语义** | 延迟槽、CCR、换栈、EIT 及全部 168 条编码 | **已完成**：A 段 43,445 步、B 段 191,519 步 **35/35 逐位一致**；检查点 **13/13**；指令分布 A **45/45**、B **55/55**；逐条 PC 序列零差异；覆盖总账 **168/168（100.0%）** |
| **3 外设** | ROM 只读、中断注入、调度器、串口、dual60、CF/IDE 控制器 + FR30 片上 DMAC、EXPEED 位串行、LCD 寄存器、Flash 模型 | **进行中**：主要链路均有定向回归（明细见下）；`gate_all.sh` **71 维全绿（0 SKIP / 0 失败）** |
| **4 屏显** | `d300-ui` 菜单重建与帮助表 + `vram` 真帧缓冲镜像 + Web 控制台 + 相机 HUD | **已完成**：6/6 菜单文本与 Oracle 0 差异；79 条固件帮助链接；调用 `0x1FB206` 已渲染并验证 **180 个真实上下文** 640×480 8bpp 屏幕；live-cmd 端到端菜单操作与相机 HUD 回归全绿 |

**阶段 3 外设实测明细**

| 类别 | 断言 / 指标 |
| --- | --- |
| 基础 | 中断注入 **12/12**；未映射读 **0**（A/B）；未实现指令 **0**；自然启动组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；`gate_all.sh` **71 维全绿（0 SKIP / 0 失败）** |
| CF / 存储 | CF/IDE 控制器与 DMAC **52 项**；自然启动挂载 FAT32 CF 卷 **64 项**；固件升级全流程 **12 项**；升级故障/掉电 **5 项**；升级负路径 **80 项**；Flash 模型命令/时序 **98 项** |
| 升级 / 显示链路 | 整体 `0x17AC50` 任务上下文 **27 项**（8MB 模型下无 ROM 替身）；Spansion 升级全流程 **15 项**、Spansion 下 `0x17AC50` **28 项**；vec 0x25/0x27 自然入口 **33 项**；屏 261 回调 `0x248D66` 自然入口 **29 项**；显示/DMA 完成延迟 + 辅助 DMA 通道 **56 项**；辅助 DMA 写者取证 **13 项断言 + 2 条观测 INFO**；辅助 DMA 语义补全 **9 项断言 + 10 条观测**；B-CPU IPC/EVT **17 项**；Spansion 故障/掉电 **5 项**、Spansion 负路径 **80 项**；D442 事件 22 自然链 **28 项** |
| 按键 / 复位 / 串口 | 物理按键输入线 + 完整按键矩阵 **84 项**；物理按键菜单导航链路取证 **18 项断言 + 15 条观测**；按键导航阻塞溯源 **15 项**；A-CPU 复位 **27 项**；A-CPU UART **7 项** |

性能参考：关闭 `-d` / `trace-insn` 时，B 段约 **4M 步/秒**（此前文档中的“3–4M 步上限”仅源于日志写盘开销）。

## 自然启动与外设开关

### 推荐自然启动组合（`d300-b`，18/29 任务）

```bash
D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
~/qemu/build-fr/qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.tick-every=10000
```

在 10M 步内可通过 `qemu-fr/tools/probe_natural_boot_18.sh` 验证：`FR-SER50` ch0 接收 `0x2000` 并读回事件字节 `0x6B000034→0x01`、`FR-DUAL60` 双通道初始化且 `+0x100→0x8C`、`FR-DISP` 调度 ≥1100 次（实测 1,133 次）、内核 RAM 中 18 个任务活跃。

### 常用调试属性（不改 QEMU 核心）

```bash
-global fr-cpu.dump-at=0x000fe50c        # 到达指定 PC 时导出 35 字段快照并退出
-global fr-cpu.dump-at-step=20000        # 按已执行指令数停机
-global fr-cpu.trace-insn=2000           # 输出逐指令 "step pc" 轨迹
-global fr-cpu.trace-file=/tmp/trace.txt
-global fr-cpu.call-after-step=200000   # call-on-pc 仅在已执行步数 ≥ N 后才触发
-global fr-cpu.call2-target=0x001A4000 # 第一次 call-on-pc 后第二次调用目标
-global fr-cpu.call2-after-step=250000 # 第二次调用需已执行步数 ≥ N
-global fr-cpu.call-seq="0x1A4000:0:0:0:0;0x1A5000:r0:0:0:0"  # 多步串行调用（; 分隔，r0/r4 复用）
```

### 外设环境变量（默认全关，保证 35/35 黄金路径不变）

#### Flash 模型与固件升级

| 变量 | 作用 |
| --- | --- |
| `D300_FLASH=1` / `D300_FLASH_IMG=<path>` / `D300_FLASH_BOOT=1` / `D300_FLASH_LOG=1` | 8MB 整颗芯片 SST39VF 风格可写 flash 命令模型（低 7MB 固件区 `0x40000..0x740000` + 上 1MB 记录区 `0x740000..0x840000`，同一命令状态机，上电均 0xFF；ID/4KB 扇区与块擦除/整片擦除/半字与字节编程/状态读 0x70/**CFI 查询 0x98**/复位 0xF0）/8MB 持久化镜像（旧 7MB 镜像自动迁移补 0xFF）/不传 `-bios` 直接从 8MB 镜像冷启动/摘要日志（复位清命令态并复原 shadow） |
| `D300_FLASH_TIMING=1` / `D300_FLASH_ERASE_US=N` / `D300_FLASH_PROG_US=N` / `D300_FLASH_DQ6=1` / `D300_FLASH_PROTECT=<start>:<size>\|1` / `D300_FLASH_STATS=1` | 可选忙时序（默认关；0 为同步）、忙时 DQ6 翻转（需读后钩子，base 连续读 `0x00/0x40`）、写保护区间（相对 base 偏移或 `1` 保护首尾 4KB 扇区）、复位累计统计；日志 `busy done polls=N` / `WARNING store while busy` |
| `D300_FLASH_DQ2=1` / `D300_FLASH_DQ3=1` / `D300_FLASH_DQ3_US=N` / `D300_FLASH_BAD_BLOCKS=<start:size[,...]>` | 默认关（需 `D300_FLASH_TIMING=1`）：擦除忙时 DQ2 翻转（编程不翻）、扇区擦除 DQ3 计时位（默认 50us 窗口 0→1）、坏块/失效区间（擦/写失败锁存 DQ5 且不改 shadow/镜像，最多 16 段） |
| `D300_FLASH_SECTOR_ERASE_US` / `D300_FLASH_BLOCK_ERASE_US` / `D300_FLASH_CHIP_ERASE_US` / `D300_FLASH_TIMING_PROFILE=datasheet` / `D300_FLASH_BLOCK64K=1` | 分项擦除时长（覆盖 `ERASE_US`）、数据手册典型值 profile（4K/64K=18ms、整片=40ms、字编程=7us，参考 SST39VF6401B 手册，默认关）、`0x50` 按 64KB 对齐块擦除（默认仍为 4KB 扩展） |
| `D300_FLASH_PROFILE=spansion_gl064a`（或 `spansion`/`s29gl064a`）/ `D300_FLASH_TIMING_PROFILE=spansion` | 默认关（不设=SST 风格模型逐字节不变）：Spansion S29GL064A90BFIR3（实板丝印 `GL64A90BFIR3`，R3 top boot）器件 profile——读 ID `0001/227E/2210/2201`（32 位 `0x0001227E`）、Spansion CFI 表、x16 字地址解锁 `555h/2AAh`（A11+ 忽略，低 11 位掩码 `0x7FF`，SST `0xAAAA/0x5554` 别名等价）、`0x30` 扇区擦除（127×64KB + 顶部 8×8KB boot）、`0x10` 整片擦除、`0x98` 单周期 CFI（仅 `0xF0` 退出），SST 扩展 `0xB0/0x50/0x60/0x70` 忽略；时序 profile 0.5s/0.5s/64s/60us（器件 profile + `D300_FLASH_TIMING=1` 未显式指定时自动选用，`datasheet`/`*_US` 仍覆盖；CFI 偏移沿用“偏移=CFI 地址”简化约定） |
| `D300_FLASH_ERASE_FAIL_AT=<n>` / `D300_FLASH_PROG_FAIL_AT=<n>` / `D300_FLASH_POWEROFF_AT_ERASE=<n>` | 故障注入（默认关）：第 n 次扇区擦除/编程静默失败（不改 shadow/镜像；**锁存 DQ5=1，状态读/base 读回 `0xA0`**，`0x50`/`0xF0`/新命令/复位清错）；第 n 次擦除前 `msync` 后 `_exit(42)` 模拟掉电 |
| `D300_FW_STAGE=1` | 0x80000000 映射 8MiB 暂存 RAM（升级流程整包读入 B3000112.BIN） |
| `D300_FW_PEER=1` / `D300_FW_DEV=1` | 升级握手对端替身（D44E bit7→D44B bit7；0x50000104 bit6 跟随 0x7000000A bit4） |

#### 显示、DMA 与完成事件

| 变量 | 作用 |
| --- | --- |
| `D300_LCD=1` / `D300_LCD_LOG=1` | `0x40040000` / `0x40020000` 显示控制器寄存器模型与写日志（`d300_ui` 页脚显示 `fw 640x480`） |
| `D300_DISP_DONE_IRQ=1` / `D300_DISP_DONE_LOG=1` / `D300_DISP_DONE_VEC`/`_LVL` / `D300_DISP_DMA_VEC`/`_LVL` | 默认关：显示完成块 `0x40060000` + DMA 完成块 `0x40020000`，经 `fr_request_irq` 真实投递 vec `0x25`（默认级 `0x17`，ISR `0x042AD2` → `set_flg(4,0x20000000)`）与 vec `0x27`（默认级 `0x17`，ISR `0x042C9E` → `set_flg(4,0x80000)`）；与 `D300_LCD`/`D300_EXPEED_TRACE` 互斥 |
| `D300_DISP_DONE_DELAY_US=<n>` / `D300_DISP_DMA_DELAY_US=<n>` | 默认 0（写命令即完成）：显示块/DMA 主块完成延迟（虚拟时钟 us；`QEMU_CLOCK_VIRTUAL` 定时器，忙中重写命令合并 pending 并重装，写 0 停机取消 pending，复位取消定时器）。`D300_DISP_DONE_IRQ=1` 时同时建模三块共享 vec `0x27` 的辅助 DMA 块：`0x400F0000` +0x0A bit0x8000→flag4 0x100000、`0x401F0000` +0x0A bit0x8000→flag4 0x200000、`0x400B0000` +0x06 bit0x80→flag6 0x20000（写 +0x00 非 0 触发，状态支持读回与 W1C） |
| `D300_AUX_DESC_RAM=1` | 默认关：§1.3 辅助 DMA 描述符缓冲取证观测窗口，映射 `0x9E6C4000+0x24000`、`0x91F56000+0x10000`、`0x977E8000+0x20000`（覆盖 `0x9E6C4900..+0x22100` 及 `0x91F56B00/0x977E8900/0x97801B00`；非已确认硬件 SDRAM 边界） |
| `D300_B_STAT6500=1` | B 侧 `0x65000000` 状态块只读取证观测窗口（默认关不建窗口）：映射纯 RAM `0x65000000+0x190`（覆盖 ISR `0x172ECA` 最高常量偏移 `0x184` 与最大 disp `0xFF`），无器件语义/中断，仅用于观测 ISR 对状态块的读写 |
| `D300_DISPATCH=1` / `D300_A_DISPATCH=1` | 调度器替身（`0x044` 请求 + `0x3F4/0x3FC` 优先级编码器）；B 侧 / A 侧各自默认关，A 侧由 `d300_a_init` 在 `d300_create_cpu()` 后接入 |
| `D300_EVT=1` / `D300_DONE=1` | 事件应答 / 完成应答 |

#### CF 卡、DMAC 与卡检

| 变量 | 作用 |
| --- | --- |
| `D300_CF=1` | CF/IDE 控制器模型：单一 CF 卡槽窗口 `0x60000000`（`0x61000000` 为控制器第二通道，D300 无卡恒 `0x80`）+ FR30 片上 DMAC `0x0DC0`/`0x0DE0`（优先于 `D300_DUAL60_*`） |
| `D300_CF_IMG=<path>` / `D300_CF_RW=1` | 挂载原始 CF 卡镜像；`RW=1` 允许 `WRITE SECTORS`/DMAC 写落盘（默认只读保护） |
| `D300_CF_STATUS=<hex>` / `D300_CF_LOG=1` | 覆盖 `+0x100` 卡状态字节（默认 `0x2C`）；打印 ATA 命令与关键寄存器访问 |
| `D300_CF_ASYNC=1` / `D300_CF_DELAY_US=<n>` | CF IRQ 改为虚拟时钟延迟投递（`D300_CF_DELAY_US` 默认 `50`）；默认同步投递 |
| `D300_CF_ERR_ON_WRITE=<n>` | （`RW=1` 时）第 `n` 次写命令注入 `ERR\|ABRT`，`+0x103` bit0 置错误，镜像不改 |
| `D300_CF_ERR_ON_READ=<n>` | 第 `n` 次读命令（0x20/0x21/0xC8）注入 `ERR\|ABRT`（状态 0x51）、清 DMAC、置 `+0x103` 错误位；下次读恢复；复位清 `read_cmd_count` |
| `D300_CF_CIS22=1` | 默认关：CF 属性内存 `0x60001072` 起提供合法 `CISTPL_FUNCE` tuple `22 02 02 04 FF 00`，模拟带该 tuple 的 CF 卡（真机 D300 卡是否含该 tuple 未做硬件确认） |
| `D300_DUAL60_DEV=1` / `D300_DUAL60_STATUS` | `0x60000000` 双通道器件模型与状态字节（推荐 `0x8C`）；或用 `D300_DUAL60_RAM=1` 仅映射 4KB RAM |
| `D300_SER50_IRQ=1` | `vec 0x2C` 通道完成中断（默认级别 `0x08`，需小于 ILM） |

#### 串口与 EXPEED

| 变量 | 作用 |
| --- | --- |
| `D300_EXPEED=1` / `D300_EXPEED_LOG=1` | `0x70000000` 位串行 GPIO（通道 A/B）与逐命令日志 |
| `D300_EXPEED_TRACE=1` | `0x40020000` / `0x40040000` 只记录取证窗口 |
| `D300_EXPEED_PORTS=1` | 端口锁存读回（**会改变 A/B 位串行结果**，勿用于基线抓包） |
| `D300_EXPEED_BUS_OTHER=1` | 0x7000000A 除 CLK/DATA 外位也锁存（升级收尾握手用，默认关） |
| `D300_A_UART=1` / `D300_A_UART_SOCK=<path>` / `D300_A_UART1=1` / `D300_A_UART1_SOCK=<path>` / `D300_A_UART1_IRQ=1` | A 段 UART0（`0x60..67`，DR `+7`）与 UART1（`0x80..8F`，TDR/RDR `+6/+7`）寄存器模型；可选 AF_UNIX 对端收发，UART1 可选 FIFO RX 阈值 IRQ（vec `0x23` lvl 1，默认关） |
| `D300_A_UART3=1` / `D300_A_UART3_SOCK=<path>` / `D300_A_UART3_IRQ=1` | A 段 UART3（`0x90..97`）：SSR.TDRE 常 1、BGR `0x0031`、可选 FIFO RX 4 字节逐字节 IRQ（vec `0x24` lvl 1，默认关） |
| `D300_SER50_BAUD=1` / `D300_SER50_BAUD_HZ=<n>` / `D300_SER50_STALL_BITS=<n>` | 默认关：SER50 模型级位时序层（模型 bit 周期、停滞看门狗），记录 busy/empty 边沿、`tx_bits_sent`/`rx_samples`、虚拟时钟帧时间戳；仍非自主逐位波形（见 `results/analysis/ser50_baud_timing.md`） |
| `D300_SER50_STS104_IRQ=1` / `_EDGE_BIT=0x10\|0x20` / `_EDGE_MS=<ms>` / `_LVL=0x08` | 默认关：`0x50000104` bit4/bit5 边沿 → vec `0x1E`/`0x1F`（一次性虚拟时钟 STUB 翻转、上升沿 `fr_request_irq`、下降沿撤销、reset 清电平并撤销两向量）；**STUB 刺激不是自然事件**，flag6 上游未通（见 `results/analysis/r4_ser50_edge.md`） |

#### 按键、复位与其它模型

| 变量 | 作用 |
| --- | --- |
| `D300_KEY=1` / `D300_KEY_LOG=1` | 默认关：物理按键输入线模型，覆盖 `0x70000008..09` 7 根低有效输入线与 `0x7000000C` bits7:6；控制口 `0x70000020`（+0 keys/+1 mode2/+2 期望 DEE1/+3 锁存，+4..+7 回读）供测试台驱动引脚，固件自然 `0x137BE2→0x138A2C` 生成 `DEE1`/事件字（键码表 ROM `0x26F56C` 逐位映射详见 `results/analysis/key_matrix_full.md`） |
| `D300_COLD_RESET=1` / `D300_COLD_RESET_LOG=1` | 系统复位时清登记 RAM 区（d300-b 7/8 块；d300-a 2 块 mmio/ram），模拟掉电丢失、flash shadow 保留；配合 FR CPU legacy reset 回调可同进程冷复位重启；A 段 TICK/UART 定时器随复位取消并重武装 |
| `D300_A_ADC=1` / `D300_A_CLZ=1` / `D300_A_AF=1` / `D300_A_D592=1` | A 段外设模型：`0x00174` ADC（写 bit1 启动→读回 bit6 完成）、`0x003F4` 值 + `0x003FC` `clz`（0→32）、`0x000AF` AF（写 bit1→bit7 完成）、`0x590..0x59F` D592 小器件（固件写 `0x592|=3` 且置 `0x595` bit4 后 0.2ms 置 `0x595` bit0 并请求 vec `0x1E`；默认关） |
| `D300_A_XFER524=1` / `D300_A_XFER534=1` | 默认关：A 段同构握手模式近似器件，1 字节映射 `0x000524` / `0x000534`，写 bit1(`0x02`) 后读回完成位 bit6(`0x40`)；沿用 `0xAF/0x174` 轮询模式与 frbox `dev_xfer` 近似，不发中断，非硅级外设身份确认（见 `results/analysis/r18_task1_xfer.md`） |
| `D300_A_TICK=1` / `D300_TIMER_VEC` / `D300_TIMER_LVL` / `D300_TIMER_MS` / `D300_TIMER_MAX` | A 段周期中断替身（默认 vec `0x18` / lvl `0x12` / 5ms；`MAX=0` 不限次数） |
| `D300_A_RLT50=1` / `D300_A_RLT50_VEC` / `D300_A_RLT50_LVL` / `D300_A_RLT50_DELAY_US` / `D300_A_RLT50_LOG=1` | 默认关：A 侧 `0x0050..0x0057` 16 位重载定时器最小替身（TMRLR `0x50..0x51`、TMCSR `0x56..0x57`，默认 vec `0x19` / lvl `0x10`；写 TRG bit0=1 且 CNTE=1 单次武装、TRG 自清，`delay=(TMRLR+1)*1000ns`；`_DELAY_US` 固定微秒覆盖、`_LOG=1` 逐访问日志；仅诊断激励，见 [`r24_rlt50.md`](results/analysis/r24_rlt50.md)） |
| `D300_WATCH=0xADDR`（配 `_LEN`/`_LOG`/`_READ`，支持逗号分隔多地址共享日志并记录 `pc=`） | 字节级读写监视器（记录新旧值/回调 PC） |
| `D300_BOOT_STUB=1` | 跳过 512KB Bootloader 区的启动桩替身 |
| `D300_CLK_DEBUG` / `D300_CTR5C_IRQ_LVL` / `D300_DEV5C_CMD` / `D300_DEV5C_STAT0` / `D300_DEV5C_STAT` / `D300_DEV5C_LEVEL` / `D300_EXPEED_B_REPLY` / `D300_EXPEED_TRACE_R` | 观测/夹具调参入口：调试与轨迹日志开关、CTR5C/DEV5C/EXPEED-B 默认值覆盖（`audit_boundaries.py` 清点；均不改基线） |

## 工具清单（`qemu-fr/tools/`）

### 构建与基础验收

| 工具 | 作用 |
| --- | --- |
| `gen_decodetree.py` | `fr30.cpu` → `insns{16,32,48}.decode`（含三重校验） |
| `install_into_qemu.py` | 幂等注入 QEMU 源码树并注册 `QEMU_ARCH_FR` |
| `wsl_build.sh` / `rebuild.sh` / `wsl_smoke.sh` / `wsl_probe.sh` | 一键构建、增量重编、烟雾测试与环境体检 |
| `check_phase1.py` | 无需 QEMU 源码树的静态自检 |
| `parity_baseline.py` / `parity_run.sh` / `parity_diff.py` | Oracle 黄金快照生成与 35 字段逐位比对 |
| `parity_checkpoints.py` / `parity_checkpoints.sh` | 13 个检查点回归闸门 |
| `parity_mnem.sh` / `mnem_parity.py` / `mnem_hist.py` | 指令分布直方图验收与统计 |
| `parity_seq.py` / `parity_pcs.py` / `parity_steps.py` / `parity_stepcmp.sh` | 逐条 PC 序列对齐与二分定位 |
| `parity_boot.sh` / `parity_audit.sh` / `parity_irq.sh` / `irq_baseline.py` | 启动桩、未映射审计与 12 项中断注入回归 |
| `gate_all.sh` | 71 维全量验收总入口（`TIER=SPEC/PARITY/BASELINE/STUB` 分层，`GATE_STRICT=1` 把 SKIP 判失败） |

### 语义差分与覆盖总账

| 工具 | 作用 |
| --- | --- |
| `coverage_ledger.py` | 汇总黄金执行与差分测试覆盖（当前 **168/168**） |
| `insn_diff.py` / `insn_diff.sh` / `insn_diff_negctl.sh` | 单指令差分（覆盖 **82/111** 条固件未执行指令，82 条 × 32 组 = **2,624 组**逐字段一致）与反向对照 |
| `branch_diff.py` / `ctrl4_diff.py` / `cop_diff.py` | 条件分支（**320/320 组**，21/21 条）、控制流四条（`jmpd/callr/callrd/inte`，64/64 组）、协处理器四条（32/32 组）差分 |
| `div_semantics_test.py` / `oracle_sem_test.py` / `oracle_infra_test.py` | 除法宿主测试（12,006 组）、手册语义定向（341/341）、Oracle 机器/设备层定向（108/108） |
| `audit_assertions.py` / `audit_assertions_selftest.py` / `audit_boundaries.py` | AST 静态扫描恒真/伪证据条件并给宽捕获 WARN（当前 `qemu-fr/tools` **178 个 `.py` 工具 PASS，75 条既有 WARN**）；负对照自测 13 坏/7 好样例；`audit_boundaries.py` 清点 `D300_*` 设备变量并与文档交叉核对（当前 `device_vars=147`、`undocumented_device=10`，观察模式，`--strict` 判失败） |
| `hw_edge_test.py` / `disp_regs_diff.py` | hw 设备边界与探针安全（23 项）、`d300_disp` 寄存器微差分（13/13） |

### 屏显与 Web 控制台

| 工具 | 作用 |
| --- | --- |
| `run-ui.sh` / `ui_session.sh` / `launcher_selftest.py` | 窗口/VNC 启动、`--vram` 与 `--op` 模式、WSL 会话管理与启动器自检（23/23） |
| `d300_view.py` / `d300_console.html` / `op_keymap.json` | Web 控制台（RFB 3.8 + live-cmd + 30 键相机 HUD + 状态化菜单映射：71 状态 / 768 绑定，MENU→相机菜单根屏，Setup 第 20 行版本 → 屏幕 266） |
| `parity_ui.sh` / `parity_ui.py` / `ui_shots.sh` | 6/6 菜单文本与 Oracle 对齐、5 状态像素闸门 |
| `gen_help.py` / `gen_font.py` | 生成 `d300_help.h`（79 条帮助链接）与 `font7x12.h` |
| `probe_ui_fb.sh` / `probe_vram_window.sh` / `probe_vram_vnc.sh` | 帧缓冲 `0x9F3E2B20` 绘制、窗口镜像与 VNC 端到端断言 |
| `probe_ui_ctx.sh` / `probe_ui_fb_src.sh` / `ui_gallery_pages.py` / `ui_contact_sheet.py` | 180 上下文真实屏幕回归、FB1/FB2 放大显示、三语 HTML 画廊与总览图（产物在 `results/analysis/screens/` 与 `artifacts/`） |
| `live_op_selftest.py` / `live_ui_selftest.py` / `test_d300_cam_qmp.py` | 实时菜单操作、Web 控制台 + 相机 HUD、QMP 复位回归 |
| `op_sim.py` / `op_selftest.sh` / `lang_blocks.py` / `probe_lang.sh` | 离线操作模拟、15 套界面语言表盘点与切换探针 |

### 外设、固件升级与按键探针

| 工具 | 作用 |
| --- | --- |
| `probe_cf.py` | `d300_cf` 单卡槽 CF/IDE 控制器 + 片上 DMAC 断言（gdbstub 52 项：IDENTIFY/PIO 读写/只读写拒绝/软复位/IRQ W1C 与 SER50 事件/写错误注入/DMAC 读写与 TC OK/`+0x117` DMA 完成/默认关闭对照） |
| `probe_natural_fat32.py` | 自然启动 800 tick 挂载 FAT32 CF 镜像断言（64 项：最小必需开关、4GB 只读/可写/`0x20` 负对照、64GB 大容量、原版 B3000111 padding/`free16` 缺陷对照、已初始化卡幂等挂载、关 DISPATCH/SER50 失败对照与 `0x84A2` 非挂载判据反例） |
| `probe_fw_update_full.py` | 固件升级全流程活体回归（12 项；`--flash-profile spansion_gl064a` 增 6s1–6s3 共 15 项；含 D300_FLASH、D300_FLASH_BOOT、D300_COLD_RESET、D300_FW_PEER、D300_FW_DEV、D300_FW_STAGE） |
| `probe_flash_model.py` | Flash 模型命令/时序回归（**98 项**：CFI 查询表/DQ5 失败锁存/上 1MB 记录区/旧 7MB 镜像迁移 + DQ2/DQ6/DQ3/坏块/datasheet 时序/Spansion profile 22 项） |
| `probe_fw_update_negative.py` / `probe_fw_update_faults.py` | 固件升级负路径 **80 项** / 故障与掉电 **5 项**；均支持 `--flash-profile spansion_gl064a` |
| `probe_fw_update_ac50.py` | 真实 UI 任务 7 上下文整体执行 `0x17AC50`（**27 项**；Spansion profile 下 **28 项**）；记录区落盘、低 7MB 等于修改版源、`D300_FLASH_BOOT=1` 冷启动复查 |
| `probe_ac50_vec25.py` / `probe_ac50_screen261.py` | vec 0x25/0x27 完成事件自然入口 **33 项**；屏 261 回调 `0x248D66` 自然入口 **29 项** |
| `probe_vec25_delay_dma.py` | 显示/DMA 完成延迟 + 辅助 DMA 通道 **56 项**（延迟整链、忙中重装/停机取消/reset、四通道 vec27 各自应答） |
| `probe_d442_event22_chain.py` | D442 bit5 自然置位链 **28 项**（`D300_CF_CIS22=1` → 卡检写 `0x843E=1` → D442 bit5 `0x42→0x62` → 屏幕 266 预检 cond5 通过） |
| `probe_key_matrix.py` / `probe_key_nav.py` / `probe_key_nav2.py` | 物理按键输入线 + 完整按键矩阵 **84 项**；菜单导航链路 **18 项 + 15 INFO**；阻塞溯源 **15 项** |
| `probe_aux_dma_writers.py` / `probe_aux_dma_semantics.py` | 辅助 DMA 写者/读者取证 **13 项 + 2 INFO**；语义补全 **9 项 + 10 INFO** |
| `probe_ui266_entry.py` / `probe_acpu_reset.py` / `probe_acpu_uarts.py` / `probe_reset_cpu.py` / `probe_reset_devices.py` | 屏幕 266 入口 **102 项**；A-CPU 复位 **27 项**、UART **7 项**；CPU 复位 **16 项**；设备复位清理 **26 项** |
| `d300_ab_bridge.py` / `probe_ctr5c_ipc.py` | 双 CPU AF_UNIX 帧桥骨架（`--byte-mode` 无真实流量返回 rc=2）；B-CPU CTR5C IPC 帧口/逐字节 RX/TX **17 项** |
| `probe_r13_d592_natural.py` / `probe_r14_flag4_sites.py` | R13 D592 自然 vec 0x1E 闭环 **8 PASS**；R14 Task6 flag4 站点/槽静态定位 **10 PASS** |
| `probe_r15_task1_ipc.py` / `probe_r15_flag4_chain.py` / `probe_r15_a_vec25.py` | R15 Task1 post-flag3 边界 **18 PASS**；flag4 静态链 **37 PASS**；A vec 0x25 与 `[0x560]` bit3 归属 **10 PASS** |
| `probe_r16_task1_sched.py` / `probe_r16_task1_gates.py` / `probe_r16_flag4_src.py` | R16 Task1 调度快照 **18 PASS**（结论已被 R17 更正）；返回点门控链（静态 37 + 动态 11）；flag4 两槽写者普查 **48 PASS** |
| `probe_r17_task1_resume.py` | R17 40M trace 长窗口对照组（`af_off`/`af_on`）：**24 PASS / 0 FAIL / 32 INFO**；证据与报告见 [`r17_task1_resume.md`](results/analysis/r17_task1_resume.md) |
| `probe_r18_task1_xfer.py` | R18 三组对照（base/xfer524/xfer_both）：**22 PASS / 0 FAIL / 82 INFO**；`D300_A_XFER524/534` 放行后 Task1 进入 `0x0CA8F2/0x0CAABC` 循环，Task8 TCB 仍全 0；见 [`r18_task1_xfer.md`](results/analysis/r18_task1_xfer.md) |
| `probe_r18_flag4_source.py` | R18 Task6 flag4/vec 0x11/0x25 三组复核（base×2 + xfer_on）：**44 PASS / 0 FAIL / 38 INFO**，40M trace 均未截断、零命中不变；见 [`r18_flag4_source.md`](results/analysis/r18_flag4_source.md) |
| `probe_r18_key_flag12.py` | R18 按键链自然启动基线（idle/press）：**23 PASS / 0 FAIL / 120 INFO**，T7 进入 `0x175270` 等待、flag12 位图 `0x1`、T19/T22 dormant；见 [`r18_key_flag12.md`](results/analysis/r18_key_flag12.md) |
| `probe_r18_aux_dma.py` | R18 辅助 DMA 三场景再查：**8 PASS / 0 FAIL / 21 INFO**，自然触发仍 0 命中；见 [`r18_aux_dma.md`](results/analysis/r18_aux_dma.md) |
| `probe_r19_task1_after534.py` | R19 Task1 0x534 后三组对照（base/xfer524/xfer_both，上限 80M）：**21 PASS / 0 FAIL / 119 INFO**；定位新等待 `wai_flg(9,0xE000,2)`@`0x0815C6` 与 `0xE000` 三位写者，Task8 TCB 仍全 0；见 [`r19_task1_after534.md`](results/analysis/r19_task1_after534.md) |
| `probe_r19_key_flag12_src.py` | R19 按键链静态全表 + 长窗口（idle/press）：**22 PASS / 0 FAIL / 178 INFO**；24 个 `set_flg(12)` 站点/ISR 内无 flag12 置位、两轮 0 命中，flag12 保持 `0x1`；见 [`r19_key_flag12_src.md`](results/analysis/r19_key_flag12_src.md) |
| `probe_r19_flag4_560.py` | R19 Task6 `[0x560]`/vec 0x11/0x25 六组对照：**71 PASS / 0 FAIL / 58 INFO**；`[0x560]` bit3 无固件/模型写者、低 4K 无 IO overlay、模型无 vec 0x11/0x25 请求源；见 [`r19_flag4_560.md`](results/analysis/r19_flag4_560.md) |
| `probe_r19_aux_desc.py` | R19 辅助 DMA 描述符/命令字静态解码 + 三场景观测：**6 PASS / 0 FAIL / 13 INFO**；字段偏移/来源类别成表、`0x4000`=GO/`0x8000`=武装，语义角色未归位，自然触发仍 0 命中；见 [`r19_aux_desc.md`](results/analysis/r19_aux_desc.md) |
| `probe_r20_task1_flag9.py` | R20 A 侧 `0x3F15C` 处理器表/派发器闭环（base/xfer_both，上限 80M）：**23 PASS / 0 FAIL / 89 INFO**；表由 `0x0AD144` 填 20 项、唯一派发器 `0x0AD112` 仅 Task8 入口调用、`0x0825xx` 写者归属，Task8 TCB 仍全 0；见 [`r20_task1_flag9.md`](results/analysis/r20_task1_flag9.md) |
| `probe_r20_flag4_560.py` | R20 Task6 `[0x560]` 簇静态语义 + 四组对照（base/xfer_on + 2 组 STUB 诊断）：**60 PASS / 0 FAIL / 36 INFO**；0x560 簇写者/vec 0x11/0x25 槽位派发复核、bit3 无固件置位者、缺口位无绕过路径；见 [`r20_flag4_560.md`](results/analysis/r20_flag4_560.md) |
| `probe_r20_key_flag12.py` | R20 B 侧 GP 命令帧收帧链静态解码 + 四轮（idle/press/stub_frame/stub_byte）：**42 PASS / 0 FAIL / 260 INFO**；收帧链与命令表核定、既有模型无 GP 命令帧入口、断点 vec 0x37/0x38/信号量/`A106B`；见 [`r20_key_flag12.md`](results/analysis/r20_key_flag12.md) |
| `probe_r20_aux_desc2.py` | R20 辅助 DMA 描述符写者/门控/归属复核 + 三场景：**8 PASS / 0 FAIL / 23 INFO**；aux3 调用者 `0x158FE4` 属回调表 `0x1C46C4`、`0x04` 位=帧槽 bit24、缓冲/watch/vec27 仍 0；见 [`r20_aux_desc2.md`](results/analysis/r20_aux_desc2.md) |
| `probe_r22_task8_create.py` | R22-A A 侧 Task8 创建链（base/xfer_both）：**22 PASS / 0 FAIL / 8 INFO**；任务描述表 `0xFE010`、记录 `0xFE0D4`、真实 TCB `0x45B30`（`0x4699C` 为栈块）、回调槽预填与 `0x41A56` bit6/7 门控；见 [`r22_task8_create.md`](results/analysis/r22_task8_create.md) |
| `probe_r22_key_flag12.py` | R22-B T7 tid8 激活链/EE68/A106B=2/vec 0x37-0x38（静态 + WSL idle 只读）：**23 PASS / 0 FAIL / 23 INFO + 2 STATIC**；唯一 `sta_tsk(8)`@`0x170866`、EE68 条件写 `0x1706D2`（门控 `0x9F595AB0` bit1）、idle 快照 tid8 `0x10` + 全 0、`0x40070000` 设备缺口；见 [`r22_key_flag12.md`](results/analysis/r22_key_flag12.md) |
| `probe_r22_flag4_560.py` | R22-C Task6 低 4K 端口/`0x560` 簇外设身份复核（base/xfer_on）：**27 PASS / 0 FAIL / 18 INFO**；oracle 无低 4K 器件、模型无 vec 0x11/0x12/0x25/0x26 请求源、66/66 站点一致、证据不足不落模型；见 [`r22_flag4_560.md`](results/analysis/r22_flag4_560.md) |
| `probe_r23_dev700.py` | R23-B B 侧 `0x40070000` 设备（vec 0x37/0x38）默认关最小模型：**20 PASS / 0 FAIL / 48 INFO + 1 STATIC**；静态 29 站点 + 19 项初始化表，默认关与 R22-B 逐位一致，`D300_B_DEV700=1` 窗口/回读吻合但 idle `0x4F` bit1=0 无忙位触发；见 [`r23_dev700.md`](results/analysis/r23_dev700.md) |
| `probe_r23_a_task8_trigger.py` | R23-A A 侧 Task8 触发通道与低 4K 端口：**36 PASS / 0 FAIL / 11 INFO**；vec 0x13/0x14/0x19/0x1A 无 raise 者、`0x41A56` 16 位字（idle `0x00/0x20`）、端口 RMW 掩码与 0x57 比较常量、base/xfer_both 19.998M 步；见 [`r23_a_task8_trigger.md`](results/analysis/r23_a_task8_trigger.md) |
| `probe_r23_a106b.py` | R23-C A106B=2 写者全景 taint：**12 PASS / 0 FAIL / 33 INFO + 6 STATIC**；写者仅 0/1/0（含 `0x170A52` 清零），双门控 `0x168092`/`0x1961F6` 与枚举语义解码，idle 与 cf_populated_rw 均未截断、值 2 未出现；见 [`r23_a106b.md`](results/analysis/r23_a106b.md) |
| `probe_r24_rlt50.py` | R24 A 侧 `0x0050..0x0057` RLT50 默认关模型验证：**71 PASS / 0 FAIL / 22 INFO**；默认关 RLT50 日志 0 行、Task8 仍 `0x10`；仅开 RLT50 周期 157 arm/156 fire/vec 0x19 受理 156、`TMCSR` TRG 自清 `0x0A`；RLT50+TICK2 在 `0x0ACE84` 观测 `0x45980=0x45B30`、TCB+8 `0x10→0`、SP `0x4699C`、终态栈 29/64 非零；UART3 帧后 `wup8=3/ret8=1`、flag9 `0x00048704`、`0x08231A/0x0815C8/0x0815E0/0x081622` 各 1 命中；见 [`r24_rlt50.md`](results/analysis/r24_rlt50.md) |
| `probe_r25_task8_dispatch.py` | R25-A A 侧 Task8 唤醒返回 `0x0ACC72` 后派发阻塞：**21 PASS / 0 FAIL / 19 INFO**；两道 `btstl #8` 判 `[0x41A56]` bit3=1 → path_b `0x0ACD58` → 二次休眠，`0x0AD030/0x0AD112/0x082572` 全 0；命令表 `0xE6908`/handler 表 `0x3F15C` 与帧头 `0x41A66..68` 无写者；三组 trace 35.3–40.0M 步未截断；见 [`r25_task8_dispatch.md`](results/analysis/r25_task8_dispatch.md) |
| `probe_r25_dev700_chain.py` | R25-B B 侧 `0x40070000`（vec 0x37/0x38）中断→ISR→tid8 链阻塞：**31 PASS / 0 FAIL / 122 INFO + 1 STATIC**；helper `0x404A2 btstl #2 [0x4F]` bit1=1 早退、直接写者与 9 轮询站点归位；自然基线 14,997,492 步全 0；诊断注入 vec 0x37/0x38 后 ISR/helper/ISR 链命中但 `0x170672`/tid8/GP 循环全 0、TCB 仍 `0x10`、EE68=0、`0x4F` bit1=0；见 [`r25_dev700_chain.md`](results/analysis/r25_dev700_chain.md) |
| `probe_r25_cross_model.py` | R25-C 跨机型外设静态对照：**23 PASS / 0 FAIL / 14 INFO**；5 个 B 模块 `0x40070000` helper/初始化表同构确证（D3X 4 处初值差异）；4 个 A 模块 RLT50 常量 `0x04E1/0x1869/0x61A7/0xC34F` 同构；`0x560` 簇站点 11/18/8 候选级旁证；D700 A 解码未对齐；见 [`r25_cross_model.md`](results/analysis/r25_cross_model.md) |
| `probe_r26_task8_gate.py` | R26-A A 侧 gate2 反事实放行：**33 PASS / 0 FAIL / 26 INFO**；诊断 helper 为指令执行后语义（`0x0ACC8C` 负对照、`0x0ACC8A` 延迟槽不触发、`0x0ACC80/7C` 清早被重置），锚 `0x0ACC84` 清 `0x41A56` bit3 后 `0x0ACC90→0x0AD030→0x0ACC9A→0x0ACC9C→0x0AD112→0x082572` 全命中；放行帧头 `FE 00 00` → 新阻塞 `0xAA` 校验；见 [`r26_task8_gate.md`](results/analysis/r26_task8_gate.md) |
| `probe_r26_dev700_dispatch.py` | R26-B B 侧 DEV700 派发链更正：**42 PASS / 0 FAIL / 311 INFO + 5 STATIC**；helper `0x4049E` 自然 `0x4F=0x1A` bit1=1 早退、写块 `0x404AC` 独立入口（更正 R24）；`0x1706C4 btstl #1`=bit0、唯一 RMW 写者 `0x178BE8`（`0x17827E`）；派发者/`0x4F` 恢复写者未定位；见 [`r26_dev700_dispatch.md`](results/analysis/r26_dev700_dispatch.md) |
| `probe_r26_aux_cross.py` | R26-C 辅助 DMA 跨机型静态对照：**33 PASS / 0 FAIL / 22 INFO**；D300/D3/D3X/D300S/D700 五 B 模块六项目标（基址表邻接、16B 分派表四锚点、维度表打包字、640×480、ISR 等价簇、aux3 配置站点间距 `0x198`）全部确证同构；A 段对三 aux 基址 0 命中；外设身份仍不定性；见 [`r26_aux_cross.md`](results/analysis/r26_aux_cross.md) |
| `probe_r27_task8_cmd1.py` | R27-A A 侧 Task8 cmd1 派发索引与帧头来源：**42 PASS / 0 FAIL / 55 INFO**；派发公式 `[0x41A5E]`×12→`0xE6908`→b3×4→`0x3F15C`（cmd1=`0x082572`），`0x41A66..68=FE 00 00` 由 `0x0AD700` 自 RX 缓冲 `0x41952` 逐字节拷入，失败 `0x0825BE→0x0825C4 set_flg(9,0x4000)`/成功 `0x0825BA set_flg(9,0x2000)`（更正 R26 `0x0825BC`）；10 例 36.0–40.0M 步未截断；见 [`r27_task8_cmd1.md`](results/analysis/r27_task8_cmd1.md) |
| `probe_r27_flag9_8000.py` | R27-C flag9 `0x8000` 计数回调链：**13 PASS / 0 FAIL / 24 INFO**；计数 `0x417F8=8` 唯一递减 `0x0822D8`，归零经槽 `0x0822F2`→`0x08231A set_flg(9,0x8000)`；长窗口复现归零、flag9=`0x00048704`、Task1 `ret_e000=1`；五例 22.7–40.0M 步未截断；见 [`r27_flag9_8000.md`](results/analysis/r27_flag9_8000.md) |
| `probe_r27_dev700_upstream.py` | R27-B B 侧 DEV700 上游与 `D300_B_STAT6500` 观测：**45 PASS / 0 FAIL / 510 INFO + 16 STATIC**；派发者普查仍未定位、`watch 0x4F` 等价性对照通过、恢复写者 `0x404A8/0x4047A`；开窗比较状态字 `0x9F59EF70`、poke+inject 命中 `0x172D12/0x172ECA` 但下游未派发、==3 未触发；见 [`r27_dev700_upstream.md`](results/analysis/r27_dev700_upstream.md) |

> 早期逐轮探针（`probe_r3_*`–`probe_r12_*`、`probe_ctr5c_ipc.py` 以外的历史外设/按键/辅助脚本）保留在 `qemu-fr/tools/`，其用途、断言数与结果见 [`docs/progress-log.md`](docs/progress-log.md) 与各专题报告。

## 关键逆向结论

### 显示子系统与帧缓冲（`0x40040000` / `0x9F3E2B20`）

- **早期启动阶段不画帧**：在 10M 步自然启动内（不调用 UI 绘制函数），CPU 不会往 SDRAM 或 `0x9F3E2B20` 写入 640×480 帧缓冲；`0x40020000`（DMA）仅被写入 4 个 0。
- **调用 UI 入口即可渲染真实像素**：经 `0x1FB206` 配合真实上下文 `C`（如 `0x9F5BDD30`、`0x9F5B6ED0` 及扫出的 **180 个上下文**）调用 12M 步后，固件会将真实的 640×480 8bpp 菜单画面写入 **`0x9F3E2B20`**，`d300-ui` 的 `vram` 模式可直接镜像显示并支持实时操作。
- **显示控制器初始化**：`0x14C07E` 向 `0x40040000` 写入 270 笔 / 266 个地址（`+0x14/+0x16` = 640×480、`+0x24/+0x26` = 640×320、`+0x8C4/+0x8C6` = 720×480、`+0x11C/+0x11E` = 480×640 竖构图）。`d300_lcd.c` 在 `D300_LCD=1` 时记录并回读这些寄存器，页脚显示 `fw 640x480`。
- **位串行通路**：`0x70000000`（EXPEED 通道 A/B）与 `0x50000000` 均为命令通道；`reg 0x26` 试过 7 种应答行为完全一致，属心跳查询。
- **避坑**：`reglog` 需配合 `-d unimp -D` 才输出；`d300_watch` 已修复 `valid.max_access_size=4`（此前 2/4 字节访问会被静默丢弃）。

### CF/IDE 控制器与 FR30 片上 DMAC（`0x60000000` / `0x61000000` + `0x0DC0` / `0x0DE0`）

- **单一 CF 卡槽**：D300 实际只有 **一个** CompactFlash 卡槽（Type I/II），对应 `0x60000000`（`0x4000` B，可挂 `D300_CF_IMG`）；`0x61000000` 是同一控制器的第二 MMIO 窗口，D300 未接线、无第二卡槽，模型恒报空槽（`+0x100` 读回 `0x80`，不接受镜像）。槽位控制/状态兼容 `dual60`：`+0x100` 卡状态默认 `0x2C`，`+0x103` CF IRQ 状态（**W1C**：bit2 `0x04`=命令/DMA 完成、bit3 `0x08`=CD 变化）、`+0x104` DMA 触发、`+0x109` 槽复位、`+0x10A` bit0 CF IRQ 使能（→ `d300_ser50_post_event(ch)` → `vec 0x2C`，事件字节 `0x6B000034`）。
- **ATA taskfile**：Memory 模式 `+0x2000..+0x2007`（DATA/ERR/SECCNT/LBA0-2/DEVHEAD/CMD-STAT）与 `+0x200E`（AltStatus/DevCtl），I/O 模式别名 `+0x0200..+0x0207` / `+0x020E`；支持 `0xEC` IDENTIFY、`0x20/0x21` READ SECTORS、`0x30/0x31` WRITE SECTORS、`0xEF/0x91/0xE7/0xE0/0xE1` 等命令；未知命令返回 `ERR|ABRT`，`AltStatus` bit2 上升沿软复位。只读模式（`D300_CF_RW=0`）写命令直接返回 `ERR|ABRT`（状态 `0x51`），并置 `+0x103` bit0 错误位；每条新 ATA 命令清除上一笔 DMA 错误锁存。
- **写错误注入**：`D300_CF_ERR_ON_WRITE=n`（配 `D300_CF_RW=1`）令第 `n` 次写命令返回 `ERR|ABRT`、`+0x103` bit0 置位且不落盘，后续写恢复正常。
- **FR30 片上 DMAC**：`0x0DC0`（卡槽）/ `0x0DE0`（无卡第二通道），每通道 `0x20` B：`+0x00` 方向/模式（`0x0123` 读 / `0x0213` 写）、`+0x04` 控制兼启动（bit15 使能，完成后自动清零：`0x81A5→0x01A5` / `0xD0AD→0x50AD`）、`+0x08` 外设端口、`+0x0C` SDRAM 地址、`+0x18` 字节数；DMA 完成后 `+0x02` u16 置 `0x2000`（bit13 TC OK，固件 `0x1A4790` 轮询）；`0x0123` 读时 `+0x08` 外设端口 / `+0x0C` SDRAM 目标，`0x0213` 写时 `+0x08` 为 SDRAM 源 / `+0x0C` 外设 FIFO；读/写完成 ATA 状态均为 `0x58`（固件 `0x1A4320` 轮询），写 `+0x117` 非 0（或仍有 DRQ/上次 DMA 出错）→ 成功置 `+0x103` bit5 `0x20`（DMA OK）、状态回 `0x50`，失败置 bit0 `0x01` + `ERR`；同时 SER50 事件 + FR30 DMAC TC IRQ `vec 0x3C`/`0x3D`（level `0x08`）。`D300_CF_ASYNC=1` 时上述 IRQ 经虚拟定时器延迟 `D300_CF_DELAY_US` 投递。
- **安全默认**：`D300_CF` 默认关闭（不影响 35/35 黄金路径）；`D300_CF_IMG` 默认只读，需 `D300_CF_RW=1` 才允许写盘；`D300_CF_ASYNC`/`D300_CF_ERR_ON_WRITE` 默认关闭。

### 真机 PTP 探测（Bootloader 边界）

在真实 D300（V1.10）上的全量探测见 [results/ptp/ptp_probe_report.md](results/ptp/ptp_probe_report.md)：

- 设备使用 PTP 1.0（PIMA 15740:2000）编号，自报 **44 条命令 / 13 个事件 / 21 个属性**（与构造函数 `0x16BC7E` 遍历 `0x1CA028`/`0x1C9F78`/`0x1C9F50` 的结果逐条同序一致）。
- 静态表 `0x1CADB0`（`0x90E8–0x90F8`，16 条）不在能力表内，真机传输层直接 stall；全空间未发现读内存命令，因此 `0x00000000–0x0003FFFF` Bootloader 无法通过 USB-PTP 读取。
- 详情及权限门 `0x9F59EE68` 追踪见 [qemu-fr/docs/gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md)。

## 文档索引

| 位置 | 放什么 | 从哪里开始看 |
| --- | --- | --- |
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | 工程交接与逆向专题：显示控制器、EXPEED 链路、指令覆盖、设备验收、RealOS 调度长文 | [`code-review-handover.md`](qemu-fr/docs/code-review-handover.md) §9 逐轮交接 · [`realos-dispatch.md`](qemu-fr/docs/realos-dispatch.md) |
| [`docs/`](docs/README.md) | 阶段文档与升级链归档：CF 文件 I/O 与升级检测链、自然启动到 CF 卡检、`B3000112` diff 审计、早期 frbox 长文、[`progress-log.md`](docs/progress-log.md)（Round 2–31 进展日志） | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) |
| [`results/analysis/`](results/analysis/README.md) | **168 篇专题报告**（`*.md`，主索引见其 README）+ **屏幕画廊** [`ui_gallery.html`](results/analysis/ui_gallery.html)（180 张真实固件屏，三语）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志） | [`results/analysis/README.md`](results/analysis/README.md) 主题索引 |
| [`results/`](results/README.md) | 真机 PTP 探测（[`ptp/`](results/ptp/ptp_probe_report.md)）、RealOS 活跃统计（[`realos/`](results/realos/alive_report.md)）、历史 `frbox/` 存档与早期 `legacy/` 数据 | [`results/README.md`](results/README.md) |
| 根目录 | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) 已知问题 · [`BUILD.md`](BUILD.md) 当前构建入口 + 早期历史说明 · [`data/README.md`](data/README.md) 固件说明 · [`emu/NOTICE.md`](emu/NOTICE.md) 许可证 | — |

> 报告里提到截图/JSON 时使用新路径：`results/analysis/screens/<名字>.png`、`results/analysis/artifacts/<名字>.json`（生成脚本 `ui_gallery_pages.py` / `ui_contact_sheet.py` / `live_op_selftest.py` / `live_ui_selftest.py` / `launcher_selftest.py` / `lang_blocks.py` 的默认输出位置已同步）。

## 合规与延伸阅读

- `data/B3000112.bin` 为 **D300 1.12B 修改版固件**（64GB FAT32 修复 v3，SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`），发布与下载见 **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**；文件说明见 [data/README.md](data/README.md)。
- `data/A3000111.bin`、`data/B3000111.bin` 为尼康公司固件镜像（当前仓库历史中已包含，提交 8cdb101），仅用于兼容性分析；如需对外分发请先移除；`emu/fr30.cpu` 与 `emu/fr30-opc.c` 来自 GNU binutils（GPLv3，见 [emu/NOTICE.md](emu/NOTICE.md)）。`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 延伸文档：[qemu-fr/README.md](qemu-fr/README.md)（阶段 1/2 工程细节）· [qemu-fr/docs/README.md](qemu-fr/docs/README.md)（工程专题索引）· [qemu-fr/docs/display-controller.md](qemu-fr/docs/display-controller.md)（显示控制器档案）· [qemu-fr/docs/gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [results/README.md](results/README.md) · [results/analysis/ui_gallery.html](results/analysis/ui_gallery.html)（屏幕画廊）· [results/ptp/ptp_probe_report.md](results/ptp/ptp_probe_report.md) · [docs/README.md](docs/README.md) · [docs/progress-log.md](docs/progress-log.md) · [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [`BUILD.md`](BUILD.md)（构建入口与历史说明）。

## Round 28（2026-12-25）

三路只读取证（未改 C/H、未重建）：新增 `probe_r28_task8_cmd1aa.py`（44 PASS/0 FAIL/19 INFO）、`probe_r28_flag9_upstream.py`（10 PASS/0 FAIL/20 INFO/5 STATIC）、`probe_r28_dev700_state3.py`（静态-only 18 PASS/0 FAIL/9 STATIC；动态 4 例未跑）；报告 `results/analysis/r28_*.md`（专题报告 157 篇含 README）；`audit_assertions.py` 166 工具 0 FAIL / 75 WARN；干净环境 `gate_all.sh` 71/71（`gate_r28.log`）。结论与边界见 `KNOWN_ISSUES.md` Round 28 补充记录。

## Round 29（2026-12-25）

四路只读取证（未改 C/H、未重建）：新增 `probe_r29_dev700_state3_dyn.py`（38 PASS/0 FAIL/171 INFO/8 STATIC）、`probe_r29_task8_cmd1validate.py`（26 PASS/0 FAIL/30 INFO）、`probe_r29_flag9_upstream.py`（13 PASS/0 FAIL/20 INFO/9 STATIC）、`probe_r29_aux_gate.py`（13 PASS/0 FAIL/24 INFO）；报告 `results/analysis/r29_*.md`（专题报告 160 篇，另含 README）；`audit_assertions.py` 170 工具 0 FAIL / 75 WARN；干净环境 `gate_all.sh` 71/71（`gate_r29.log`）。要点：dev700 ==3 字段修正 `EF78/EFA4` 后 `0x172BEA/0x172DAA` 可达但 tid8 仍未派发；Task8 校验段五判断 + 手工 UART3 `01 00 AA AA AA` 经真实拷贝/校验/handler 走通成功路径（诊断激励）；`0x3F40D` bit2 写者闭环、`0x3F407` bit7 为独立链；辅助 DMA 断点定位 `0x1A1B08` 对象状态门控与 `0x1C4000` 表 253 条。结论与边界见 `KNOWN_ISSUES.md` Round 29 补充记录。

## Round 30（2026-12-25）

四路只读取证（未改 C/H、未重建）：新增 `probe_r30_dev700_gate_writers.py`（5 PASS/0 FAIL/14 INFO/15 STATIC）、`probe_r30_task8_nextgate.py`（21 PASS/0 FAIL/38 INFO/3 STATIC）、`probe_r30_flag9_tail_bit7.py`（10 PASS/0 FAIL/17 INFO/9 STATIC）、`probe_r30_aux_obj_release.py`（22 PASS/0 FAIL/0 INFO/5 STATIC）；报告 `results/analysis/r30_*.md`（专题报告 164 篇，另含 README）；`audit_assertions.py` 174 工具 0 FAIL / 75 WARN；干净环境 `gate_all.sh` 71/71（`gate_r30.log`）。要点：`0x3F8D0` bit1 置位者定位到通用置位 helper `0x0AD0B0`（`0x0AD0C8 orb`，调用者 `0x0AD0A6`），多帧阻塞收窄到两遍任务体（第二遍 path_b 二次休眠），`0x0A156C` 实为内联 `r12` 分派 `0x09898C→0x098990`；flag9 长例尾部 3 次递减排除替身、归 vec `0x2B` 长窗自然累积，`0x458FF` 倒计时与 `0x3F407` bit7 6 置/6 清站点及指针表 `0x0E6CC8/CCC/CE0` 归属解析；dev700 锚块字段无直接写者、`0x6500` 状态块 13 写/26 读（更正：BEA 叶子 2 写）；aux 门控订正为 `desc+0x100` bits3..2 OR `[0x84A2]`，自然门控分支已走过、反事实置 3 不打通武装链，门后首阻塞 `0x1A3D68` bits7:6==27。结论与边界见 `KNOWN_ISSUES.md` Round 30 补充记录。

## Round 31（2026-12-25）

四路只读取证（未改 C/H、未重建）：新增 `probe_r31_task8_tail.py`（9 PASS/0 FAIL/1379 INFO/4 STATIC）、`probe_r31_dev700_entry.py`（5 PASS/0 FAIL/30 INFO/14 STATIC）、`probe_r31_flag9_dispatch.py`（5 PASS/0 FAIL/12 INFO/8 STATIC）、`probe_r31_aux_state.py`（22 PASS/0 FAIL/3 INFO/6 STATIC）；报告 `results/analysis/r31_*.md`（专题报告 168 篇，另含 README）；`audit_assertions.py` 178 工具 0 FAIL / 75 WARN；干净环境 `gate_all.sh` 70/71（VNC 维因系统占用端口 5948 失败，`VDISPLAY2=49` 单维复跑通过，等效 71/71；`gate_r31.log`）。要点：Task8 第二遍 gate1 `0x41A56=0x20` 落空、gate2 `0x2C`（bit3=1）走 path_b，helper `0x0AD0B0` 位号实参 `R4=1` 来源未闭环，`0x0988DE` 簇属启动早期自治路径，位图仅 `0x3F8C6` bit2 改写；`0x0AD7BE` 实为 `0x0AD7C0`（经 `0x0AD752 call:d`），事件码表实为 18 项（更正 12 项）、索引 `0x3F4CA−0x20`，`0x3F407` bit7 自然主源仅 `0x0AD7FC` 一次；`0x17827E` 是 `0x17827A` 后 `enter #7` 续点、gate5AB0 自然 `0x09`（bit0=1，更正台账）、`0x21A228` 回写 AB0 并置 bit3；aux 订正 R30：`0x1A3D68` 取 bit5 且 27 为栈帧位移，`desc+0x100` 为只读器件状态、`[0x84A1]` 无 ROM 写者。结论与边界见 `KNOWN_ISSUES.md` Round 31 补充记录。

## Round 32（2026-12-25）

轻量只读轮（未改 C/H、未重建）：首轮宽任务因预算中止后重启为三支窄化单问，落地 3 探针 / 3 报告 / 3 工件（`probe_r32_task8_frame2.py` 21 PASS / 0 FAIL、`probe_r32_flag9_eventmap.py` 9 STATIC、`probe_r32_aux_84a1.py` 6 PASS / 0 FAIL），外加协调者静态补充 `results/analysis/r32_static_tables.md`。要点：Task8 第二帧首分岔钉死 PC `0x0ACC8C`（gate2 bit3：首遍 `0x41A56=0x24`→`0x0ACC90 call 0x0AD030` 校验消费，第二遍 `0x2C`→`0x0ACD58` path_b）；置位 `0x0AD442`、`0x0ACC50 bandl #0xF0` 只在 gate1 前清、首遍 bit3 靠诊断 poke `0x0ACC84` 清、第二/三遍区间无固件清位站点；proto `0x4184A` 高字节无重装。18 项 handler 静态结构映射、全表无编目 MMIO / vec ISR 引用，`0x3F407` bit7 判为内部事件/状态标志（不定名外设）。`[0x84A1]` 无直接立即数 ROM 写者（唯一引用读者 `0x1A3656`），自然末态 0，清零来自 `D300_COLD_RESET` memset + `PC=0x403AE`。`audit_assertions.py` 181 个探针 0 FAIL / 75 条既有 WARN；干净环境 `gate_all.sh` **71/71**（`gate_r32.log`，`env -u QEMU VDISPLAY=47 VDISPLAY2=49`）。结论与边界见 `KNOWN_ISSUES.md` Round 32 补充记录。

## Round 33（2026-12-25）

三路窄化单问（未改 C/H、未重建）：新增 `probe_r33_task8_ad5ea.py`（14 PASS / 0 FAIL / 6 INFO / 1 STATIC，0 例新 QEMU）、`probe_r33_dev700_walker.py`（10 PASS / 0 FAIL / 4 INFO / 4 STATIC，0 例新跑）、`probe_r33_aux_84a1_cf.py`（7 PASS / 0 FAIL / 8 INFO / 2 STATIC，1 例 poke 反事实 10,417,495 步未截断）；报告 `results/analysis/r33_*.md`（专题报告 174 篇，另含 README）；`audit_assertions.py` 184 探针 0 FAIL / 75 既有 WARN；干净环境 `gate_all.sh` 71/71（`gate_r33.log`）。要点：Task8 helper `0x0AD5EA` 体不含 `0x41A56`（不负责清 bit3），第二遍 bit3 未清＝gate1→gate2 区间无固件清位站点；dev700 walker 候选段 #1 步长 8、`0x1792DC call r0` 为候选分派点（未闭环，`proven_walker=false`），段 #2 步长 0xC 属邻表；aux `[0x84A1]=1` poke 走 `==1` 分支但 aux 仍未武装/GO（阻塞在器件就绪状态/下游派发）。结论与边界见 `KNOWN_ISSUES.md` Round 33 补充记录。

## Round 34（2026-12-25）

三路窄化单问（未改 C/H、未重建）：新增 `probe_r34_aux_downstream.py`（8 PASS / 0 FAIL / 14 INFO / 2 STATIC，1 例 poke 反事实 11,029,506 步未截断）、`probe_r34_task8_ad430.py`（20 PASS / 0 FAIL / 5 INFO / 2 STATIC，0 例新 QEMU 回放 R31 repro_base）、`probe_r34_dev700_walker_dyn.py`（2 PASS / 0 FAIL / 16 INFO / 3 STATIC，1 例自然启动 14,997,492 步未截断）；报告 `results/analysis/r34_*.md`（专题报告 177 篇，另含 README）；`audit_assertions.py` 187 探针 0 FAIL / 75 既有 WARN；干净环境 `gate_all.sh` 71/71（`gate_r34.log`）。要点：aux poke 例唯一未达链站点 `0x1A3898`（desc 写函数入口），调控门 `0x1A1B9A cmp r0,#1` / `0x1A1B9C bne:d`（字段 `[r10]`，`r10=r4+0x8400`），aux 仍 arm=0/go=0、器件状态 0x2C/0x80 不变；`0x0AD442`（func `0x0AD430` 入口无条件 `borl #0xC`）三遍各 1 笔（首遍被 poke `0x0ACC84` 清、第二遍 27,340,602 保留），gate1→gate2 无其他固件写 `0x41A56`，`0x0AD430` 经 `0x0AD424 ldi R4` → `0x0AD67C` 注册入槽 `0x3F040`（间接派发站点未定位）；两段 dev700 walker 自然启动 0 命中（`0x1CA768` key `0xFCFF0000` handler `0x17926C`）。结论与边界见 `KNOWN_ISSUES.md` Round 34 补充记录。

## Round 35（2026-12-25）

三路窄化单问（未改 C/H、未重建）：新增 `probe_r35_aux_gate.py`（5 PASS / 0 FAIL / 8 INFO / 3 STATIC，1 例 poke 反事实 10,635,038 步未截断）、`probe_r35_slot3f040.py`（10 PASS / 0 FAIL / 4 INFO / 1 STATIC，0 例新 QEMU 回放 R31 repro_base）、`probe_r35_walker_table.py`（14 PASS / 0 FAIL / 2 INFO / 6 STATIC，纯静态 + 工件回放）；报告 `results/analysis/r35_*.md`（专题报告 180 篇，另含 README）；`audit_assertions.py` 190 探针 0 FAIL / 75 既有 WARN；干净环境 `gate_all.sh` 71/71（`gate_r35.log`）。要点：aux 守卫链 `0x1A1B98 ldub r0,[r10]` / `0x1A1B9A cmp r0,#1` / `0x1A1B9C bne:d`，poke 激励唯一翻写 `0x84A1`（自然 0→poke 1），poke 例 `0x1A3898`=0 而自然例 9/9 全达；槽 `0x3F040` 写者 3 处（`0x0AD69C` 注册、`0x0AD6EA`/`0x0AD6FE` 清槽）、读者 `0x080B8C/0x080B92`、读槽后间接派发唯一候选 `0x080B94 call @R0`（动态未钉死）；表 `0x1CA570..0x1CA770` 为 B 镜像内联只读常量（无运行期 guest 填充者），表基址 `ldi:32` 仅 `0x1792A8`/`0x178FE4` 两个读取遍历者，`0x17926C` 除表槽 `0x1CA76C` 外无其他引用。结论与边界见 `KNOWN_ISSUES.md` Round 35 补充记录。

## Round 36（2026-12-25）

三路窄化单问（未改 C/H、未重建）：新增 `probe_r36_aux_guard.py`（8 PASS / 0 FAIL / 8 INFO / 3 STATIC，1 例 poke 反事实 10,509,314 步未截断）、`probe_r36_dispatch_entry.py`（15 PASS / 0 FAIL / 7 INFO / 2 STATIC，0 例新 QEMU 回放 R31 repro_base）、`probe_r36_proto4184a.py`（5 PASS / 0 FAIL / 68 INFO / 4 STATIC，0 例新 QEMU 回放 R31 工件）；报告 `results/analysis/r36_*.md`（专题报告 183 篇，另含 README）；`audit_assertions.py` 193 探针 0 FAIL / 75 既有 WARN；干净环境 `gate_all.sh` 71/71（`gate_r36.log`）。要点：**更正 R35-A**——reglog 解析 off-by-one（`ps` 被当 r0），修正后守卫 `0x1A1B98` 有效地址 = `r13+r10` = `0x8424`、字节 `0x01`（`0x84A1` 只是 poke 激励副作用）；槽 `0x3F040` 派发例程 = vec 0x19 ISR stub 入口 `0x080B78`（A 段 TBR 倒序槽 `0x000FFF98`、`0x080B94 call @R0`），repro_base vec 0x19 受理 1139 / natural_long 0；proto `0x4184A` 覆盖窗静态无重装为 1 的站点（仅 `0x0ACE5E` 清零、`0x0AD360` 增量），repro_base 高字节全程 00。结论与边界见 `KNOWN_ISSUES.md` Round 36 补充记录。

## Round 37（2026-12-25）

三路窄化单问（未改 C/H、未重建）：新增 `probe_r37_aux_guard_writer.py`（5 PASS / 0 FAIL / 8 INFO / 5 STATIC，1 例自然启动只读采样 10,826,069 步未截断）、`probe_r37_vec19_stub.py`（6 PASS / 0 FAIL / 9 INFO / 0 STATIC，1 例 repro_base 配方 14,999,941 步未截断）、`probe_r37_proto_window_fullwatch.py`（6 PASS / 0 FAIL / 105 INFO / 3 STATIC，R31 工件回放 + 1 例全窗 watch 14,998,768 步未截断）；报告 `results/analysis/r37_*.md`（专题报告 186 篇，另含 README）；`audit_assertions.py` 196 探针 0 FAIL / 75 既有 WARN；干净环境 `gate_all.sh` 71/71（`gate_r37.log`）。要点：自然启动例守卫字节 `0x8424` = `0x00`（R36-A poke 例 `0x01` 属激励口径），直接立即数基址写站点 A/B 均 0，定点置 1 写者未定位；15M 步内 vec 0x19 stub `0x080B78` 与 `0x080B94 call @R0` 未进入（vec 0x19 受理 0、RLT50 arms/fires=0、槽 `0x3F040`=0，停在首遍 gate1 15,107,153 之前）；更正 R36-C 异常记录定性为同一次运行尾部真实写（`trace_limit=40,000,000` 门控，非拼接 bug），全窗 watch 实跑首次命中 `0x41849`←`0x0ACFF4`=02、`0x4184E`←`0x0ACE44`=02、`0x4184F`←`0x0ACF2A`=06。结论与边界见 `KNOWN_ISSUES.md` Round 37 补充记录。

## Round 38（2026-12-26）

三路窄化单问（未改 C/H、未重建）：新增 `probe_r38_vec19_closure.py`（6 PASS / 0 FAIL / 10 INFO / 0 STATIC，1 例受控运行 14,999,981 步未截断，`inject-vec 0x19` @step 1,500,000 + 槽 `0x3F040` 预置 0x0AD430 诊断反事实）、`probe_r38_proto_byte06.py`（12 PASS / 0 FAIL / 14 INFO / 8 STATIC，纯静态 + R37-C 工件回放，0 例新 QEMU）、`probe_r38_aux_row_layout.py`（11 PASS / 0 FAIL / 1 INFO / 7 STATIC，纯静态，0 例新 QEMU）；报告 `results/analysis/r38_*.md`（专题报告 189 篇，另含 README）；`audit_assertions.py` 199 探针 0 FAIL / 75 既有 WARN；干净环境 `gate_all.sh` 71/71（`gate_r38.log`）。要点：动态闭合派发链 `0x080B78`→读槽 `0x3F040=0x0AD430`→`0x080B94 call @R0`→`0x0AD430`→`0x0AD442 borl #0xC R8`（位图 `0x41A56` bit8）→`0x0AD4CA ret`→`0x080BA4 reti`（注入/预置属诊断激励边界）；`0x0ACF2A` r10 由 `0x0ACEF8 ldi r10=0x4184E`+`0x0ACF28 ldi r13=1` 得 EA=`0x4184F`，写入 `06` 来自 `0x0ACF26 ldub r0,[r4]`（r4=`0x3F5CD`）运行期加载；aux 行基址=`0x8400+orig_r4*0x50`、行号取自入口 r9（非 r3），`0x8424` 等 4 字节直接写站点 A/B 均 0。结论与边界见 `KNOWN_ISSUES.md` Round 38 补充记录。

## Round 39（2026-12-26）

三路窄化单问（未改 C/H、未重建、0 例新 QEMU，纯源码只读 + 固件静态 + 既有工件回放）：新增 `probe_r39_vec19_source.py`（7 PASS / 0 FAIL / 20 INFO / 6 STATIC）、`probe_r39_byte06_src.py`（11 PASS / 0 FAIL / 15 INFO / 10 STATIC）、`probe_r39_aux_fields_rw.py`（11 PASS / 0 FAIL / 1 INFO / 5 STATIC）；报告 `results/analysis/r39_*.md`（专题报告 192 篇，另含 README）；`audit_assertions.py` 202 探针 0 FAIL / 75 既有 WARN；干净环境 `gate_all.sh` 71/71（`gate_r39.log`）。要点：`hw/fr` 18 个 `fr_request_irq` 调用点中唯一默认 raise vec 0x19 的是 RLT50 最小替身（`nikon_d300.c` 回调 line 441、默认 vec 0x19 lvl 0x10、`D300_A_RLT50` 默认关），其余 17 个全部指向别的 vec、字面量 0x19 直传 0 处，硅级外设身份不能闭环；`0x3F5CD` 属低 RAM 运行期结构，`06` = cmd 0x20 变长帧载荷长度字节，`0x4184F` 为 TX 描述符长度字段；aux 行填充写者块 `0x1A3C6A..0x1A3CA2` 静态回收——`0x1A3C8E` 写 `row+0x25=0x30`、`0x1A3C96` 写 `row+0x26=0x20`（未动态闭环）。结论与边界见 `KNOWN_ISSUES.md` Round 39 补充记录。

## Round 40（2026-12-26）

三路窄化单问（未改 C/H、未重建）：新增 `probe_r40_3f5cd_writer.py`（9 PASS / 0 FAIL / 35 INFO / 8 STATIC，1 例受控实跑 14,998,761 步未截断、duration 3s 停，watch `0x3F5CD`）、`probe_r40_8423_writer.py`（9 PASS / 0 FAIL / 2 INFO / 6 STATIC，纯静态，0 例新 QEMU）、`probe_r40_slot3f040_vals.py`（13 PASS / 0 FAIL / 12 INFO / 6 STATIC，纯静态 + 回放，0 例新 QEMU）；报告 `results/analysis/r40_*.md`（专题报告 195 篇，另含 README）；`audit_assertions.py` 205 探针 0 FAIL / 75 既有 WARN；干净环境 `gate_all.sh` 71/71（`gate_r40.log`）。要点：`0x3F5CD` 可回收写者 15（10 处写立即数 1/2/3，5 处非立即数候选），实跑窗口无变值写，`06` 写者仍未闭环；`0x8423=0x98` 可回收定点写者 A=0/B=0，填充块唯一静态回收调用点 `0x1A221E call:d @r12`（loader `0x1A2218 ldi:32 r12=0x1A3C6C`，条件 `r10≠0` 跳过），自然进入无直接证据；槽 `0x3F040` 无第四处写者，`0x0AD4F4`/`0x0ACAFE` 均经 `0xAD67C` 注册入槽，R38 回放 R0=`0xAD430`×1、`0xAD4F4`×1、`0xACAFE`×30。结论与边界见 `KNOWN_ISSUES.md` Round 40 补充记录。

## Round 41（2026-12-26）

三路窄化单问（未改 C/H、未重建；R41-A 0 例新 QEMU，R41-B/C 各 1 例 QEMU）：新增 `probe_r41_3f5cd_candidates.py`（18 PASS / 0 FAIL / 18 INFO / 13 STATIC，纯静态 + 既有工件回放）、`probe_r41_1a221e_trigger.py`（7 PASS / 0 FAIL / 9 INFO / 4 STATIC，1 例自然启动 11,042,134 步未截断）、`probe_r41_slot3f040_watch.py`（6 PASS / 0 FAIL / 13 INFO / 2 STATIC，1 例受控 watch 14,999,919 步未截断）；报告 `results/analysis/r41_*.md`（专题报告 198 篇，另含 README）；`audit_assertions.py` 208 探针 0 FAIL / 75 既有 WARN；干净环境 `gate_all.sh` 71/71（`gate_r41.log`）。要点：`0x3F5CD=06` 的 5 个非立即数候选全为 `stb`（3 loaded 直取 `0x3F4C8`、1 read-modify-write、1 computed），与 TX 读者链无静态/直接 call 相交，既有工件动态命中 0，`06` 写者仍未闭环；**填充块自然触发动态闭环**——自然启动 1 例中帧 `0x1A1E80` 进入 1 次，`0x1A2214` 处 r10=0 顺序落入 `0x1A221E call:d @r12`→`0x1A3C6C`，守卫/`0x1A3C8E`/`0x1A3C96` 各命中 1 次，boot 后 `0x8423=0x98/0x8425=0x30/0x8426=0x20`；**槽 `0x3F040` 逐笔 watch 动态归因**——W1 `0x0AD69C` 317 次、W2 `0x0AD6EA` 2 次、W3 `0x0AD6FE` 0 次，写槽序列 `0xAD430`（预置）→清槽→`0xAD4F4`→清槽→`0xACAFE` 反复注册，终值 `0xACAFE`，`0xAD4F4` entry=1、`0xACAFE` entry=316，第四处候选仅 boot 早期同值零化 `0x080516`（old=new=0）。结论与边界见 `KNOWN_ISSUES.md` Round 41 补充记录。

## Round 42（2026-12-26）

三路窄化单问（未改 C/H、未重建；三路均 0 例新 QEMU，纯静态 + 既有工件回放）：新增 `probe_r42_a_ipc.py`（29 PASS / 0 FAIL / 2 INFO / 9 STATIC）、`probe_r42_b_1a2d82.py`（8 PASS / 0 FAIL / 6 INFO / 3 STATIC）、`probe_r42_c_gate5ab0.py`（25 PASS / 0 FAIL / 7 INFO / 6 STATIC），详见 [`results/analysis/r42_a_ipc.md`](results/analysis/r42_a_ipc.md)、[`r42_b_1a2d82.md`](results/analysis/r42_b_1a2d82.md)、[`r42_c_gate5ab0.md`](results/analysis/r42_c_gate5ab0.md)。R42-A 解码描述符表 `0x0E3C5C`（AR→`0x089E6E`、AU→`0x089F0A`）与槽 `0x3F048`/vec `0x1B` 跳板 `0x080BD4`→`0x089CF2`，确认 `0x08AEB0←0x08AE78←0x08AE2C`；调度入口静态闭环，三候选实际写 `06` 的触发仍 OPEN。R42-B 静态闭环 `0x1A2D82`（行基址 `0x8400+ch*0x50`，只读 `entry+0x3E`/读写 `entry+0x28`，返回 r4==0 放行填充块）；B 段跨宽度 store 普查无覆盖 `0x8423` 的写者。R42-C 静态闭环 gate5AB0 bit0 置位到任务 2 入口 `0x1200AC` 直调 `0x1204AC`/`0x14E6E2` 两站（另候选 `0x21ABC4`/清位 `0x21AB9A`），更正 `0x1706C4` 测 bit0。验证：`audit_assertions.py` **211 个探针 0 FAIL / 75 既有 WARN**；干净环境 `gate_all.sh` **70/71**（唯一失败 PARITY `Flash长忙虚拟时序` LB2 虚拟耗时窗抖动，单独干净重跑 `probe_flash_longbusy.py` **13/13 PASS**（`done=(6164,92)`），`gate_r42.log` 如实记录，下一轮复跑）。

## Round 43（2026-12-26）

三路窄化单问（未改 C/H、未重建；纯静态 + 既有工件回放，0 例新 QEMU）：新增 `probe_r43_triple_static.py`（18 PASS / 0 FAIL / 3 INFO / 3 STATIC），报告 [`results/analysis/r43_triple_static.md`](results/analysis/r43_triple_static.md)。R43-A 解码 A 段第二表 `0x0E3E30` 12 项（MA..MO 共用 `0x08AE2C`，SS/QQ/UQ/US/UU/qa→`0x08B036..0x08B100`），A 镜像对表基址/`0x08AEB0`/`0x08AEB4`/`0x08AE78` 字面量引用均 0（`0x08AE2C` 6 处全为表 ptr 字段），表 reader 与 `0x08AEB4` 入口仍 OPEN。R43-B `0x9F58F4A4` 全 B 段仅 1 处字面量引用 `0x14E624`（同函数 `0x14E622`）；`0x50000104` 5 处字面量：`0x40248`+`stb 0x7F` 早期写候选、`0x1204A6`/`0x1751FE btstl u4=2`（bit1）、`0x17ABA2`/`0x17AC2E btsth u4=4`（bit4）。R43-C `0x0ACAFE..0x0ACB2E` 24 条含两 `int #0x40`：`0x0ACB16`（r12=0xEC,r5=8）与 `0x0ACB2C`（r4=8,r5=0,r12=0xE9=sys_sta_tsk(8,0)），R41-C 受控工件 24 PC 含两 trap 站命中。验证：`audit_assertions.py` **212 个探针 0 FAIL / 75 既有 WARN**；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71 全绿（0 SKIP，0 失败）**（`gate_r43.log`，GATE_EXIT=0）。

## Round 44（2026-12-26）

三路窄化单问（未改 C/H、未重建；R44-A 1 例 B 自然启动，R44-B/C 纯静态 0 例新 QEMU）：新增 `probe_r44_a_bdyn.py`（7 PASS / 0 FAIL / 5 INFO / 2 STATIC，1 例自然启动 10,855,765 步未截断 tick=800）、`probe_r44_bc_static.py`（24 PASS / 0 FAIL / 1 INFO / 4 STATIC），报告 [`results/analysis/r44_a_bdyn.md`](results/analysis/r44_a_bdyn.md)、[`r44_bc_static.md`](results/analysis/r44_bc_static.md)。R44-A：`0x40250 stb` 命中 1 次（step 166，r0=0x50000104、r1=0x7F，末态读回 0x7F，`gpio 0x7000000A=0x0A`）；`0x1204A6 btstl u4=2` 命中 1 次（bit1=1）→ `0x1204AC` 命中 0（跳过）；`0x14E6E2 borl #1` 命中 1 次（`u8[0x9F58F4A4]=1`）；`0x9F58F4A4` watch 两笔写：`0x40384` 同值零初始化、`0x14E6B4` 00→01（函数 `0x14E622` 内 `ldi:8 #1` 后 `stb`）；`0x1751FE` 命中 1，`0x17ABA2/0x17AC2E` 命中 0。R44-B：`0x0E3E30` 是 `0x0E3C5C` 起连续 51 项描述符表的第 39 项（`0x0E3E30=0x0E3C5C+39×12`；MA..MO→`0x08AE2C`、SS..qa→`0x08B036..0x08B100`），两个 reader `0x0898AA`/`0x089AD2` 都以 `ldi:20 0x0E3C5C` 为基址，`0x08AE2C` 的 5 个调用点均紧跟 `call/call:d @r12`。R44-C：A 侧 vec 0x40 槽 `0xFFEFC`→`0x0FE3C0`，svc 表基址 `0x0FE3B8`，0xE9→`0x0FEA38`（sys_sta_tsk）、0xEC→`0x0FEC28`（sys_ref_tsk）、0xE8→`0x0FEC08`（sys_get_tid），默认桩 `0x0FE3B8/0x0FE3BC=ret:d`；`0x0FEA38`/`0x0FEC28` 与 B `0x414C8`/`0x417EC` 指令级同构（常量映射 A `0x45980/0x459F1` ↔ B `0x68000000/0x68000131`）。结论与边界见 `KNOWN_ISSUES.md` Round 44 补充记录。

## Round 45（2026-12-26）

三路窄化单问（未改 C/H、未重建；R45-A 1 例 A 侧受控配方 QEMU，R45-B/C 纯静态 0 例新 QEMU）：新增 `probe_r45_a_task8_tcb.py`（11 PASS / 0 FAIL / 10 INFO / 1 STATIC）、`probe_r45_bc_static.py`（18 PASS / 0 FAIL / 4 STATIC），报告 [`results/analysis/r45_a_task8_tcb.md`](results/analysis/r45_a_task8_tcb.md)、[`r45_bc_static.md`](results/analysis/r45_bc_static.md)。R45-A：受控 `inject-vec 0x19` @1,500,000 + 槽 `0x3F040` 预置下，`0x0ACB0C` bit7 唯一一次 @15,061,548 → `ref_tsk_trap 0x0ACB16` → `ldi_svcE9` → `sta_tsk_trap 0x0ACB2C` → `0x0ACB2E` reglog `r12=0`（sys_sta_tsk(8,0) 成功）→ `task8_entry 0x0ACC32` @15,061,848（+92 步）；TCB8 从 trap 前 `w2=0x10` 变 `0x00010004`、`w0/w1=0x459A0`（队列哨兵），栈块非 0，PC 已回 `0x0FE510`；trace 16M 步上限截断（止 15,999,951）。R45-B：`btsth #4`=bit6（更正 R43-B），`0x17AC10`/`0x17AB8E` 四相握手（清/置 GPIO `0x7000000A` bit4、等 `0x50000104` bit6），`0x17AB8E` 尾 `dly(10)` 死循环不返回；两函数仅被 `0x17AC50` UI 回调 state2/3/4 调用，自然 B 启动 10,855,765 步回放两站 0 命中。R45-C：`0x14E622` 按 16 位序号差与 0x8000 选主/备 bank（`0x9F58F3C0`/`0x9F58F430`），28 项表 `0x1C2AA0` 复制/置 flag，再按 flag 做默认门控位/模板/清零；`0x14E6C6` 实读 `0x9F58F4A5`（flag[1]，更正 R44-A 标签）；唯一调用者任务 2 `0x1200E0`。验证：`audit_assertions.py` **216 个探针 0 FAIL / 75 既有 WARN**；干净环境 `gate_all.sh`（`env -u QEMU VDISPLAY=5947 VDISPLAY2=5948`）**71/71 全绿（0 SKIP，0 失败）**（`gate_r45.log`，GATE_EXIT=0）。结论与边界见 `KNOWN_ISSUES.md` Round 45 补充记录。

## Round 46（2026-12-26）

三路窄化单问（未改 C/H、未重建；纯静态 + 既有工件回放，0 例新 QEMU）：新增 `probe_r46_triple_static.py`（254 PASS / 0 FAIL / 4 INFO），报告 [`results/analysis/r46_triple_static.md`](results/analysis/r46_triple_static.md)。R46-A：`0x14E834` 按 arg=0/1 装载两 bank，`0xAA55` 头第二字序号经 `0x14E88E sth` 写 `u16[0x9F58F4A0+2*arg]` 并置 `u8[0x9F58F4DC+arg]=1`；`0x9F58F4A0` 字面量 7 处、`0x9F58F4A2` 仅 `0x14E648`；序号 `sth` 写站点共 3 处（`0x14E88E`/`0x14EA5C`/`0x14EB7C`），后两者为 old+1 更新且需 `0x14E602` 返回非 0。R46-B：`0x0AD4F4` 按 `0x3F8C6` 五字+`0x41A5F` 选 r5=1/2 注册 `0xACAFE`；`0xACAFE` bit7 路径 ref_tsk(8)==0x10 → sta_tsk(8,0)，bit7=0 路径走 `0xAD56C`/`0xAD408`/`borh #4`；R41-C 回放 fn_0xAD4F4 entry=1/pcs=29、fn_0x0ACAFE entry=316/pcs=24，R45-A 回放 bit7_path@15,061,548 → task8_entry@15,061,848。R46-C：gate A `0x17A71A` 六条件（含 `0x9F5A106B != 2`）与 gate B `0x17A78C` 五条件（含 `0x9F5A106B == 2`、`0x9F5A0D00+0x3EE=0x9F5A10EE==0`）互补；gate A 供 state1/2/3、gate B 供 state4；状态字 `u32[0x9F59F8B8]` 9 处字面量/6 处写站点（0 两次 + state1..4 setter `0x17B852`/`0x17B8AC`/`0x17B964`/`0x17BA4C`）。验证：`audit_assertions.py` **217 个探针 0 FAIL / 75 既有 WARN**；干净环境 `gate_all.sh` **71/71 全绿（0 SKIP，0 失败）**（`gate_r46.log`，GATE_EXIT=0）。结论与边界见 `KNOWN_ISSUES.md` Round 46 补充记录。

## Round 47（2026-12-26）

三路窄化复核 + R46 口径更正（未改 C/H、未重建；纯静态 + 既有报告核对，0 例新 QEMU）：新增 `probe_r47_reconcile_static.py`（**242 PASS / 0 FAIL / 3 INFO / 2 STATIC**），报告 [`results/analysis/r47_reconcile_static.md`](results/analysis/r47_reconcile_static.md)。R47-A：`0x120F44` 返回 0 当且仅当 `u16[0x9F5A31F8/31F4/31EC]` 全 0 且 `u8[0x50000107]` bit6=0（字面量 11 处）；D442 bit5 写者复核（置位 `0x15CA04`/`0x15CD3A`/`0x15CE38`，清位 `0x15CA08`/`0x15CBAE`/`0x15CD44`/`0x15CE3C`；既有 `probe_d442_event22_chain.py` 28/28 自然链 `0x843E→0x15CD3A` 已闭环，R46 口径更正）；D453 53 处字面量直接写者仅 `0x18C88C borh#1`/`0x18C890 bandh#0xE` 操作 bit0，bit6 直接写者仍未定位。R47-B：定位 A106B=2 写者 `0x1644CA`（`r10=0x9F5A0D00`+`r13=0x36B`，函数 `0x164468`：`[GP+0xCC]==0`、`[GP+0x62]==0x1002`、`u16[0x9F5B4A98]==0x90F0`→r0=2，否则 1；`0x9F5B4A98` 仅 `0x16446A`/`0x16C2A0` 两直接引用，`0x90F0` 另见 `0x17D06C` 另一 `0x1002` 处理函数）；复核 `0x170818`（0，`[r8]==1 && r10!=0`）/`0x170838`（1，`[r8]!=1`）/`0x198038`（0）；A10EE 写者 `0x17D010=1`（`0x17BAEE` 返回 0 即 `u32[0x9F59EEC4]==0xC`）与 `0x199042=0`（`u8[D00+0x3F0]==0` 后）分支补齐，7 处字面量引用均只读。R47-C：`0x14E602` 不是校验算法，而是调用 SDRAM `0x9F58C012` 的 flash 记录区编程包装（源 ROM `0x28156E`；兄弟 `0x14E5F0`→`0x9F58BF8A` 擦除），`0x14EA40`/`0x14EB60` 的 `beq` 判的是其返回码；R46 报告已同步更正。验证：`audit_assertions.py` **218 个探针 0 FAIL / 75 既有 WARN**；干净环境 `gate_all.sh` **71/71 全绿（0 SKIP，0 失败）**（`gate_r47.log`，GATE_EXIT=0）。结论与边界见 `KNOWN_ISSUES.md` Round 47 补充记录。

## Round 48（2026-12-26）

单路深度取证（未改 C/H、未重建；2 例 B 侧 QEMU）：新增 `probe_r48_b_ipc_poll.py`（**59 PASS / 0 FAIL / 2 INFO / 4 STATIC**），报告 [`results/analysis/r48_b_ipc_poll.md`](results/analysis/r48_b_ipc_poll.md)（专题报告 211 篇，另含 README）。要点：统一 DeepSeek 交接包地址口径——`0x0EE162 + 0x40000 = 0x12E162` 是函数入口（`enter #8`），`0x0EE16E + 0x40000 = 0x12E16E` 落在 `0x12E16C ldi:32 #0x9F58DA85,r12` 的立即数字段内、不是指令/call 边界；全镜像直接 call 扫描确认调用 `0x12E162` 的唯一站点是主循环 `0x12DFBE call:d 0x12E162`（延迟槽 `0x12DFC0 stb`），无 i32 字面量指针。静态 + 2 例 `d300-b` 动态闭环：`0x12F77A`（st=1）将 cmd02 首字节 `0x02` 写入 `0x9F58DA83`，`0x12E1EC` 将 `DA84→c7c`、`DA83→sum`；watch 实测 `st=0x14` 置位 `0x12E546` / 清 0 `0x12FDA6` → `DA84` 于 `0x12E140` 写 `0x01` → `DA83 00→02 @0x12F780` → `c7c 97→01 @0x12E2F4` → `sum 00→02 @0x12E2FE` → `sum 1A→FF @0x12F848`，最终 `~c7c=0xFE`；reglog `0x12DFBE` 两命中分别位于初始 TX 01 前与 FF 后 `00`/poll `01` 之间（r0=0x13/r8=0x62，steps 192,365→697,079,426）。对照例 FF 后回 `0x00` 时 B 续发 cmd01 完整载荷 `03 31 31 31 68 00 00`，证明 `st=1` 的 `0x01` 是续帧 poll 而非清 c7c 指令。验证：`audit_assertions.py` **219 探针 0 FAIL / 75 既有 WARN**；干净环境 `gate_all.sh` **71/71 全绿（0 SKIP，0 失败）**（`gate_r48.log`，GATE_EXIT=0）。结论与边界见 `KNOWN_ISSUES.md` Round 48 补充记录。

## Round 49（2026-12-26）

A 侧 cmd02 应答接收链/长度门/校验门动态复核（未改 C/H、未重建；4 例双机 QEMU）：新增 `probe_r49_a_ipc_ack_gate.py`（**51 PASS / 0 FAIL / 4 INFO / 1 STATIC**），报告 [`results/analysis/r49_a_ipc_ack_gate.md`](results/analysis/r49_a_ipc_ack_gate.md)（专题报告 212 篇，另含 README）。要点：A 侧 `0x0ACFF4` 初始化 `[0x41848]=2`，RX ISR `0x0AD2E4..F6` 在 `count==len` 时把末字节同时累加到 `[0x4184C]` 与 `[0x41848]`；长度门 `0x0AD304..314` 要求 `count==len+[0x41848]-1`，校验门 `0x0AD316..324` 要求累加和 `==0xFF`，否则 `0x0AD322` 置 `0x41A56 |=0x09`；RLT50 回调 `0x0AD442` 置 `0x41A56 |=0x0C`。动态：natural 双机 B 回 `00×9 FE` 时 `[0x41848] 0x0002→0x0100`（目标 264 vs 计数 10），`0x0AD316/322` 0 命中，FE 后约 2.5s 由 RLT50 触发 `0x02` 重试，纠正 handover §23/26“到 `0x0AD31A` 比较失败”；subst_ff `2→0x0101`（目标 265）仍 0 命中；11 字节合成帧 `synth_fe`（FE→00+FE）在 count=10 命中 `0x0AD316 r0=0xFE`→`0x0AD322 0x41A56 0x20→0x29` 并重试，`synth_ff`（FE→00+FF）命中 `r0=0xFF` 通过并进入 cmd01 载荷 `03 31 31 31 68 00 00`。补 255/256 个 0x00 的反事实因 `0x41952+count` 在 count≥0x104 写 `0x41A56`/`0x41A5B` 越界污染已废弃。验证：`audit_assertions.py` **220 探针 0 FAIL / 75 既有 WARN**；干净环境 `gate_all.sh` 71/71 全绿（gate_r49.log，GATE_EXIT=0）。结论与边界见 `KNOWN_ISSUES.md` Round 49 补充记录。

## Round 50（2026-12-26）

全双工 1 字节 SPI 移位寄存器对齐与双固件 `cmd 0x02` 自然通过（`qemu-fr/hw/fr/nikon_d300.c` 新增默认关闭开关 `D300_A_UART3_TX_ANY_RX=1`，已增量重编；3 例双机 QEMU）：新增 `probe_r50_spi_duplex.py`（**43 PASS / 0 FAIL / 3 INFO**），报告 [`results/analysis/r50_spi_duplex.md`](results/analysis/r50_spi_duplex.md)（专题报告 213 篇，另含 README）。要点：彻底闭合 R48/R49 三项遗留——A↔B 为 **1 字节全双工 SPI 移位寄存器**（Clock 0 `A->02 / B->01` 碰撞字节进 A `[0x41A63]` 与 B `c7c=[DA84]`，Clock 9 `A->00 / B->[DA81]=00` 保持 `[0x41848]=2`，Clock 10 `A->00 / B->~01=FE` → `0x01+0xFE=0xFF`），`cmd_b + (~cmd_b & 0xFF) == 0xFF` 为协议设计而非固件缺陷；B `0x12E6F8`/`0x12E674` 以 `0x80`/`0x40` 标记维护重发队列。动态：`spi_duplex_ff`（首次）与 `spi_duplex_pure`（**零合成字节**，首次撞 `st=0x0d` 后第 2 次）均命中 `0x0AD316 r0=0xFF r1=0x0A r4=0xFE r11=0x41848 r12=0x41844`，通过后零 `0x02` 重试，B 进入 `st=0x07`；负对照 `neg_no_any_rx` 证实未开 `D300_A_UART3_TX_ANY_RX=1` 时 `0x0AD316` 0 命中。验证：`audit_assertions.py` **221 探针 0 FAIL / 75 既有 WARN**；干净环境 `gate_all.sh` **71/71 全绿（0 SKIP，0 失败）**（`gate_r50.log`）。结论与边界见 `KNOWN_ISSUES.md` Round 50 补充记录。

