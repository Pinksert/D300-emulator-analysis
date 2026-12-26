# 工具清单（`qemu-fr/tools/`）

> 从根目录 [`README.md`](../../README.md)「工具清单」移出的完整参考表；总验收入口见 [`gate_all.sh`](../tools/gate_all.sh)。

## 构建与基础验收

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

## 语义差分与覆盖总账

| 工具 | 作用 |
| --- | --- |
| `coverage_ledger.py` | 汇总黄金执行与差分测试覆盖（当前 **168/168**） |
| `insn_diff.py` / `insn_diff.sh` / `insn_diff_negctl.sh` | 单指令差分（覆盖 **82/111** 条固件未执行指令，82 条 × 32 组 = **2,624 组**逐字段一致）与反向对照 |
| `branch_diff.py` / `ctrl4_diff.py` / `cop_diff.py` | 条件分支（**320/320 组**，21/21 条）、控制流四条（`jmpd/callr/callrd/inte`，64/64 组）、协处理器四条（32/32 组）差分 |
| `div_semantics_test.py` / `oracle_sem_test.py` / `oracle_infra_test.py` | 除法宿主测试（12,006 组）、手册语义定向（341/341）、Oracle 机器/设备层定向（108/108） |
| `audit_assertions.py` / `audit_assertions_selftest.py` / `audit_boundaries.py` | AST 静态扫描恒真/伪证据条件并给宽捕获 WARN（当前 `qemu-fr/tools` **221 个 `.py` 探针 PASS，75 条既有 WARN**）；负对照自测 13 坏/7 好样例；`audit_boundaries.py` 清点 `D300_*` 设备变量并与文档交叉核对（当前 `device_vars=180`、`undocumented_device=31`，观察模式，`--strict` 判失败） |
| `hw_edge_test.py` / `disp_regs_diff.py` | hw 设备边界与探针安全（23 项）、`d300_disp` 寄存器微差分（13/13） |

## 屏显与 Web 控制台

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

## 外设、固件升级与按键探针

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
| `probe_r17_task1_resume.py` | R17 40M trace 长窗口对照组（`af_off`/`af_on`）：**24 PASS / 0 FAIL / 32 INFO**；证据与报告见 [`r17_task1_resume.md`](../../results/analysis/r17_task1_resume.md) |
| `probe_r18_task1_xfer.py` | R18 三组对照（base/xfer524/xfer_both）：**22 PASS / 0 FAIL / 82 INFO**；`D300_A_XFER524/534` 放行后 Task1 进入 `0x0CA8F2/0x0CAABC` 循环，Task8 TCB 仍全 0；见 [`r18_task1_xfer.md`](../../results/analysis/r18_task1_xfer.md) |
| `probe_r18_flag4_source.py` | R18 Task6 flag4/vec 0x11/0x25 三组复核（base×2 + xfer_on）：**44 PASS / 0 FAIL / 38 INFO**，40M trace 均未截断、零命中不变；见 [`r18_flag4_source.md`](../../results/analysis/r18_flag4_source.md) |
| `probe_r18_key_flag12.py` | R18 按键链自然启动基线（idle/press）：**23 PASS / 0 FAIL / 120 INFO**，T7 进入 `0x175270` 等待、flag12 位图 `0x1`、T19/T22 dormant；见 [`r18_key_flag12.md`](../../results/analysis/r18_key_flag12.md) |
| `probe_r18_aux_dma.py` | R18 辅助 DMA 三场景再查：**8 PASS / 0 FAIL / 21 INFO**，自然触发仍 0 命中；见 [`r18_aux_dma.md`](../../results/analysis/r18_aux_dma.md) |
| `probe_r19_task1_after534.py` | R19 Task1 0x534 后三组对照（base/xfer524/xfer_both，上限 80M）：**21 PASS / 0 FAIL / 119 INFO**；定位新等待 `wai_flg(9,0xE000,2)`@`0x0815C6` 与 `0xE000` 三位写者，Task8 TCB 仍全 0；见 [`r19_task1_after534.md`](../../results/analysis/r19_task1_after534.md) |
| `probe_r19_key_flag12_src.py` | R19 按键链静态全表 + 长窗口（idle/press）：**22 PASS / 0 FAIL / 178 INFO**；24 个 `set_flg(12)` 站点/ISR 内无 flag12 置位、两轮 0 命中，flag12 保持 `0x1`；见 [`r19_key_flag12_src.md`](../../results/analysis/r19_key_flag12_src.md) |
| `probe_r19_flag4_560.py` | R19 Task6 `[0x560]`/vec 0x11/0x25 六组对照：**71 PASS / 0 FAIL / 58 INFO**；`[0x560]` bit3 无固件/模型写者、低 4K 无 IO overlay、模型无 vec 0x11/0x25 请求源；见 [`r19_flag4_560.md`](../../results/analysis/r19_flag4_560.md) |
| `probe_r19_aux_desc.py` | R19 辅助 DMA 描述符/命令字静态解码 + 三场景观测：**6 PASS / 0 FAIL / 13 INFO**；字段偏移/来源类别成表、`0x4000`=GO/`0x8000`=武装，语义角色未归位，自然触发仍 0 命中；见 [`r19_aux_desc.md`](../../results/analysis/r19_aux_desc.md) |
| `probe_r20_task1_flag9.py` | R20 A 侧 `0x3F15C` 处理器表/派发器闭环（base/xfer_both，上限 80M）：**23 PASS / 0 FAIL / 89 INFO**；表由 `0x0AD144` 填 20 项、唯一派发器 `0x0AD112` 仅 Task8 入口调用、`0x0825xx` 写者归属，Task8 TCB 仍全 0；见 [`r20_task1_flag9.md`](../../results/analysis/r20_task1_flag9.md) |
| `probe_r20_flag4_560.py` | R20 Task6 `[0x560]` 簇静态语义 + 四组对照（base/xfer_on + 2 组 STUB 诊断）：**60 PASS / 0 FAIL / 36 INFO**；0x560 簇写者/vec 0x11/0x25 槽位派发复核、bit3 无固件置位者、缺口位无绕过路径；见 [`r20_flag4_560.md`](../../results/analysis/r20_flag4_560.md) |
| `probe_r20_key_flag12.py` | R20 B 侧 GP 命令帧收帧链静态解码 + 四轮（idle/press/stub_frame/stub_byte）：**42 PASS / 0 FAIL / 260 INFO**；收帧链与命令表核定、既有模型无 GP 命令帧入口、断点 vec 0x37/0x38/信号量/`A106B`；见 [`r20_key_flag12.md`](../../results/analysis/r20_key_flag12.md) |
| `probe_r20_aux_desc2.py` | R20 辅助 DMA 描述符写者/门控/归属复核 + 三场景：**8 PASS / 0 FAIL / 23 INFO**；aux3 调用者 `0x158FE4` 属回调表 `0x1C46C4`、`0x04` 位=帧槽 bit24、缓冲/watch/vec27 仍 0；见 [`r20_aux_desc2.md`](../../results/analysis/r20_aux_desc2.md) |
| `probe_r22_task8_create.py` | R22-A A 侧 Task8 创建链（base/xfer_both）：**22 PASS / 0 FAIL / 8 INFO**；任务描述表 `0xFE010`、记录 `0xFE0D4`、真实 TCB `0x45B30`（`0x4699C` 为栈块）、回调槽预填与 `0x41A56` bit6/7 门控；见 [`r22_task8_create.md`](../../results/analysis/r22_task8_create.md) |
| `probe_r22_key_flag12.py` | R22-B T7 tid8 激活链/EE68/A106B=2/vec 0x37-0x38（静态 + WSL idle 只读）：**23 PASS / 0 FAIL / 23 INFO + 2 STATIC**；唯一 `sta_tsk(8)`@`0x170866`、EE68 条件写 `0x1706D2`（门控 `0x9F595AB0` bit1）、idle 快照 tid8 `0x10` + 全 0、`0x40070000` 设备缺口；见 [`r22_key_flag12.md`](../../results/analysis/r22_key_flag12.md) |
| `probe_r22_flag4_560.py` | R22-C Task6 低 4K 端口/`0x560` 簇外设身份复核（base/xfer_on）：**27 PASS / 0 FAIL / 18 INFO**；oracle 无低 4K 器件、模型无 vec 0x11/0x12/0x25/0x26 请求源、66/66 站点一致、证据不足不落模型；见 [`r22_flag4_560.md`](../../results/analysis/r22_flag4_560.md) |
| `probe_r23_dev700.py` | R23-B B 侧 `0x40070000` 设备（vec 0x37/0x38）默认关最小模型：**20 PASS / 0 FAIL / 48 INFO + 1 STATIC**；静态 29 站点 + 19 项初始化表，默认关与 R22-B 逐位一致，`D300_B_DEV700=1` 窗口/回读吻合但 idle `0x4F` bit1=0 无忙位触发；见 [`r23_dev700.md`](../../results/analysis/r23_dev700.md) |
| `probe_r23_a_task8_trigger.py` | R23-A A 侧 Task8 触发通道与低 4K 端口：**36 PASS / 0 FAIL / 11 INFO**；vec 0x13/0x14/0x19/0x1A 无 raise 者、`0x41A56` 16 位字（idle `0x00/0x20`）、端口 RMW 掩码与 0x57 比较常量、base/xfer_both 19.998M 步；见 [`r23_a_task8_trigger.md`](../../results/analysis/r23_a_task8_trigger.md) |
| `probe_r23_a106b.py` | R23-C A106B=2 写者全景 taint：**12 PASS / 0 FAIL / 33 INFO + 6 STATIC**；写者仅 0/1/0（含 `0x170A52` 清零），双门控 `0x168092`/`0x1961F6` 与枚举语义解码，idle 与 cf_populated_rw 均未截断、值 2 未出现；见 [`r23_a106b.md`](../../results/analysis/r23_a106b.md) |
| `probe_r24_rlt50.py` | R24 A 侧 `0x0050..0x0057` RLT50 默认关模型验证：**71 PASS / 0 FAIL / 22 INFO**；默认关 RLT50 日志 0 行、Task8 仍 `0x10`；仅开 RLT50 周期 157 arm/156 fire/vec 0x19 受理 156、`TMCSR` TRG 自清 `0x0A`；RLT50+TICK2 在 `0x0ACE84` 观测 `0x45980=0x45B30`、TCB+8 `0x10→0`、SP `0x4699C`、终态栈 29/64 非零；UART3 帧后 `wup8=3/ret8=1`、flag9 `0x00048704`、`0x08231A/0x0815C8/0x0815E0/0x081622` 各 1 命中；见 [`r24_rlt50.md`](../../results/analysis/r24_rlt50.md) |
| `probe_r25_task8_dispatch.py` | R25-A A 侧 Task8 唤醒返回 `0x0ACC72` 后派发阻塞：**21 PASS / 0 FAIL / 19 INFO**；两道 `btstl #8` 判 `[0x41A56]` bit3=1 → path_b `0x0ACD58` → 二次休眠，`0x0AD030/0x0AD112/0x082572` 全 0；命令表 `0xE6908`/handler 表 `0x3F15C` 与帧头 `0x41A66..68` 无写者；三组 trace 35.3–40.0M 步未截断；见 [`r25_task8_dispatch.md`](../../results/analysis/r25_task8_dispatch.md) |
| `probe_r25_dev700_chain.py` | R25-B B 侧 `0x40070000`（vec 0x37/0x38）中断→ISR→tid8 链阻塞：**31 PASS / 0 FAIL / 122 INFO + 1 STATIC**；helper `0x404A2 btstl #2 [0x4F]` bit1=1 早退、直接写者与 9 轮询站点归位；自然基线 14,997,492 步全 0；诊断注入 vec 0x37/0x38 后 ISR/helper/ISR 链命中但 `0x170672`/tid8/GP 循环全 0、TCB 仍 `0x10`、EE68=0、`0x4F` bit1=0；见 [`r25_dev700_chain.md`](../../results/analysis/r25_dev700_chain.md) |
| `probe_r25_cross_model.py` | R25-C 跨机型外设静态对照：**23 PASS / 0 FAIL / 14 INFO**；5 个 B 模块 `0x40070000` helper/初始化表同构确证（D3X 4 处初值差异）；4 个 A 模块 RLT50 常量 `0x04E1/0x1869/0x61A7/0xC34F` 同构；`0x560` 簇站点 11/18/8 候选级旁证；D700 A 解码未对齐；见 [`r25_cross_model.md`](../../results/analysis/r25_cross_model.md) |
| `probe_r26_task8_gate.py` | R26-A A 侧 gate2 反事实放行：**33 PASS / 0 FAIL / 26 INFO**；诊断 helper 为指令执行后语义（`0x0ACC8C` 负对照、`0x0ACC8A` 延迟槽不触发、`0x0ACC80/7C` 清早被重置），锚 `0x0ACC84` 清 `0x41A56` bit3 后 `0x0ACC90→0x0AD030→0x0ACC9A→0x0ACC9C→0x0AD112→0x082572` 全命中；放行帧头 `FE 00 00` → 新阻塞 `0xAA` 校验；见 [`r26_task8_gate.md`](../../results/analysis/r26_task8_gate.md) |
| `probe_r26_dev700_dispatch.py` | R26-B B 侧 DEV700 派发链更正：**42 PASS / 0 FAIL / 311 INFO + 5 STATIC**；helper `0x4049E` 自然 `0x4F=0x1A` bit1=1 早退、写块 `0x404AC` 独立入口（更正 R24）；`0x1706C4 btstl #1`=bit0、唯一 RMW 写者 `0x178BE8`（`0x17827E`）；派发者/`0x4F` 恢复写者未定位；见 [`r26_dev700_dispatch.md`](../../results/analysis/r26_dev700_dispatch.md) |
| `probe_r26_aux_cross.py` | R26-C 辅助 DMA 跨机型静态对照：**33 PASS / 0 FAIL / 22 INFO**；D300/D3/D3X/D300S/D700 五 B 模块六项目标（基址表邻接、16B 分派表四锚点、维度表打包字、640×480、ISR 等价簇、aux3 配置站点间距 `0x198`）全部确证同构；A 段对三 aux 基址 0 命中；外设身份仍不定性；见 [`r26_aux_cross.md`](../../results/analysis/r26_aux_cross.md) |
| `probe_r27_task8_cmd1.py` | R27-A A 侧 Task8 cmd1 派发索引与帧头来源：**42 PASS / 0 FAIL / 55 INFO**；派发公式 `[0x41A5E]`×12→`0xE6908`→b3×4→`0x3F15C`（cmd1=`0x082572`），`0x41A66..68=FE 00 00` 由 `0x0AD700` 自 RX 缓冲 `0x41952` 逐字节拷入，失败 `0x0825BE→0x0825C4 set_flg(9,0x4000)`/成功 `0x0825BA set_flg(9,0x2000)`（更正 R26 `0x0825BC`）；10 例 36.0–40.0M 步未截断；见 [`r27_task8_cmd1.md`](../../results/analysis/r27_task8_cmd1.md) |
| `probe_r27_flag9_8000.py` | R27-C flag9 `0x8000` 计数回调链：**13 PASS / 0 FAIL / 24 INFO**；计数 `0x417F8=8` 唯一递减 `0x0822D8`，归零经槽 `0x0822F2`→`0x08231A set_flg(9,0x8000)`；长窗口复现归零、flag9=`0x00048704`、Task1 `ret_e000=1`；五例 22.7–40.0M 步未截断；见 [`r27_flag9_8000.md`](../../results/analysis/r27_flag9_8000.md) |
| `probe_r27_dev700_upstream.py` | R27-B B 侧 DEV700 上游与 `D300_B_STAT6500` 观测：**45 PASS / 0 FAIL / 510 INFO + 16 STATIC**；派发者普查仍未定位、`watch 0x4F` 等价性对照通过、恢复写者 `0x404A8/0x4047A`；开窗比较状态字 `0x9F59EF70`、poke+inject 命中 `0x172D12/0x172ECA` 但下游未派发、==3 未触发；见 [`r27_dev700_upstream.md`](../../results/analysis/r27_dev700_upstream.md) |

> 早期逐轮探针（`probe_r3_*`–`probe_r12_*`、`probe_ctr5c_ipc.py` 以外的历史外设/按键/辅助脚本）保留在 `qemu-fr/tools/`，其用途、断言数与结果见 [`docs/progress-log.md`](../../docs/progress-log.md) 与各专题报告。

