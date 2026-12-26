# results/analysis —— 专题报告、屏幕截图与机器产物

本目录集中存放 D300 模拟器各轮开发/逆向的**专题报告**、**真实固件屏幕截图**和**自检/机器可读产物**。

## 目录结构

| 路径 | 内容 | 当前数量（2026-12-25） |
| --- | --- | --- |
| `*.md` | 专题报告：逆向结论、模型合入记录、探针与实测报告 | 209 篇（含本 README；专题报告 208 篇） |
| `ui_gallery.html` | 三语（中 / 英 / 日）单文件 HTML 画廊，内嵌 180 条屏幕索引与 metadata；图片以相对路径 `screens/...` 引用，浏览器离线直接打开 | 1 |
| `screens/` | 640×480 8bpp 灰度 PNG：每张固件屏幕 `ui_ctx_<name>_fb0.png`，以及拼图总览 `ui_gallery_contact_sheet.png`、分页总览 `ui_gallery_page_01..09.png` | 243 张 |
| `artifacts/` | 机器可读产物：屏幕清单、自检 JSON、语言表 JSON、初始化日志、gate 日志等（另含 `r3_*`–`r46_*` 子目录） | 72 个目录 |

> 报告正文里提到图片/JSON 时，相对本目录的路径为 `screens/<名字>.png`、`artifacts/<名字>.json`；从仓库根写全路径即 `results/analysis/screens/...`、`results/analysis/artifacts/...`。

## 怎么找

- **看真实固件界面**：打开 [`ui_gallery.html`](ui_gallery.html)（支持按 name/ctx 搜索、来源筛选、三语切换）；总览拼图见 [`screens/ui_gallery_contact_sheet.png`](screens/ui_gallery_contact_sheet.png)。
- **看屏幕对应的上下文**：[`artifacts/ui_gallery_manifest.json`](artifacts/ui_gallery_manifest.json) 记录 180 条 `name / ctx / fb0_nonzero / source`；[`artifacts/ui_gallery_pages.json`](artifacts/ui_gallery_pages.json) 记录每页分页总览的索引区间。
- **找某条结论**：按主题查下表，或直接在本目录 `grep` 关键词。

## 主题索引（全部 208 篇报告）

### 固件升级、Flash 模型与 D442 门控

| 报告 | 内容 |
| --- | --- |
| [`fw_update_ac50_context.md`](fw_update_ac50_context.md) | 真实 UI 任务 7 上下文整体执行 `0x17AC50`：调用链、记录区 Flash 与实测 |
| [`fw_update_negative_paths.md`](fw_update_negative_paths.md) | 升级负路径 / 失败边界实测（大小、签名、版本、CRC、预检） |
| [`spansion_flash_alignment.md`](spansion_flash_alignment.md) | Spansion S29GL064A90BFIR3 器件 profile（`D300_FLASH_PROFILE`，默认关） |
| [spansion_fw_update_run.md](spansion_fw_update_run.md) | Spansion profile 下固件升级全流程实跑（probe_fw_update_full.py 15 项、probe_fw_update_ac50.py 28/28） |
| [spansion_fw_update_faults.md](spansion_fw_update_faults.md) | Spansion 故障/掉电/CF 读错与升级负路径补全（faults 5/5、negative 80/80，SST 回归不变） |
| [flash_upgrade_round2.md](flash_upgrade_round2.md) | Flash/升级 Round 2：失败路径无记录/无回拷 6/6、长忙虚拟时钟 13/13、CIS tuple 0x22 边界复核 |
| [`flash_dq2_dq3_badblock.md`](flash_dq2_dq3_badblock.md) | Flash 模型 DQ2/DQ3、坏块与数据手册擦写时序 |
| [`ac50_vec25_natural_entry.md`](ac50_vec25_natural_entry.md) | vec 0x25 显示完成事件让 UI 回调 `0x21CB2C` 自然进入 `0x17AC50` |
| [`vec25_delay_aux_screen261.md`](vec25_delay_aux_screen261.md) | 显示/DMA 完成延迟、vec 0x27 辅助 DMA 通道与屏 261 回调 `0x248D66` 自然入口 |
| [`d442_event22_chain.md`](d442_event22_chain.md) | D442 bit5 自然置位链：CF CIS `CISTPL_FUNCE`(0x22) → `0x843E` → 卡检 `0x15CD3A` |
| [`d442_bit5_dynamic_hunt.md`](d442_bit5_dynamic_hunt.md) | `0x9F58D442` bit5 动态 / 静态追查 |
| [`d442_bit5_entry_analysis.md`](d442_bit5_entry_analysis.md) | `0x9F58D442` bit5 置位链与菜单入口复核 |

### 显示、UI 控制台与屏幕出图

| 报告 | 内容 |
| --- | --- |
| [`ui_framebuffer.md`](ui_framebuffer.md) | 固件把 UI 画进帧缓冲 `0x9F3E2B20`：`call-on-pc` 走到绘制完成并 dump 真实对话框 |
| [`ui_events.md`](ui_events.md) | UI 事件从哪来、往哪投 |
| [`ui_bridge.md`](ui_bridge.md) | UI 事件如何派发到 `0x24A4E6` |
| [`fb_color_mapping.md`](fb_color_mapping.md) | 帧缓冲 8bpp 值的色彩 / 映射调查 |
| [`dispobj_writers.md`](dispobj_writers.md) | 显示对象 `0x9F5A0D00` 的 57 处引用逐点读写判定（纯静态） |
| [aux_dma_writers.md](aux_dma_writers.md) | 三块辅助 DMA 块（0x400F0000/0x401F0000/0x400B0000）写者/读者追踪：aux3 配置函数 0x150DCE/0x150F66、aux1/2 边界 |
| [aux_dma_semantics.md](aux_dma_semantics.md) | 辅助 DMA 语义补全：aux1/2 间接配置链、aux3 描述符映射、位级语义确证/推断分列（v8 已补 `+0x06/+0x02` 真实序列触发），9 项 + 10 条观测 |
| [aux_dma_round2.md](aux_dma_round2.md) | 辅助 DMA Round 2：静态可达性（aux3 不可达/aux1/2 经 T2/T4）、事件配方 A/B 自然触发仍 0 命中，5 PASS + 21 INFO |
| [ctr5c_ipc_byte_mode.md](ctr5c_ipc_byte_mode.md) | B-CPU CTR5C IPC Socket 帧口/逐字节 RX、EVT 字节锁存、aux DMA 真实序列触发与 v8 改进合入（15 项 + 回归 13/9/56/7） |
| [`screen_table_other_steps.md`](screen_table_other_steps.md) | 屏幕方法表全量解析与其他 step 出图探索（tblD） |
| [`partial_recovery.md`](partial_recovery.md) | 局部 / 重叠 / 空面板屏幕的恢复试验（fixB） |
| [`scan_alt_template.md`](scan_alt_template.md) | 替代上下文模板扫描报告（altA） |
| [`interactive_ops_design.md`](interactive_ops_design.md) | 交互式操作前端 + QEMU 运行时控制通道（live-cmd）设计 |
| [`operation_sim.md`](operation_sim.md) | 真实固件屏幕上的「操作模拟」最小闭环（`op_sim`） |
| [`live_operation.md`](live_operation.md) | 实时操作模拟（live-cmd + 固件事件注入）结果 |
| [`web_console_ui.md`](web_console_ui.md) | 可操作 Web 控制台（`d300_view.py` + `d300_console.html`） |
| [`oneclick_bat.md`](oneclick_bat.md) | Windows 一键启动脚本 `start-d300.bat` |
| [`menu_cleanup.md`](menu_cleanup.md) | 播放菜单画面错乱根因与修复 |
| [`menu_pdf_check.md`](menu_pdf_check.md) | MENU 按钮检查（对照 D300 使用说明书 PDF）与修正 |
| [`all_buttons_working.md`](all_buttons_working.md) | 全按键可用改造：控制台 41 状态 / 431 绑定 |
| [`gemini_integration.md`](gemini_integration.md) | Gemini 分析补丁合入报告 |
| [`language_blocks.md`](language_blocks.md) | 固件 15 套界面语言资源盘点（静态） |
| [`language_switch.md`](language_switch.md) | 语言切换动态探针（`probe_lang.sh`）结果 |

### 按键与输入线

| 报告 | 内容 |
| --- | --- |
| [`key_matrix_full.md`](key_matrix_full.md) | 完整按键矩阵、键码表 ROM `0x26F56C` 与事件字逐键映射 |
| [`key_scan_matrix.md`](key_scan_matrix.md) | 物理按键输入线逆向与 `D300_KEY` 模型 |
| [`key_event_injection.md`](key_event_injection.md) | 按键 / 事件注入动态实测 |
| [key_physical_nav.md](key_physical_nav.md) | 物理按键事件 → UI 任务/菜单回调链路取证（打包点闭合、事件环未推进，界面无变化） |
| [key_physical_nav_r2.md](key_physical_nav_r2.md) | 按键导航阻塞溯源（sem14 已建无等待者、TCB 字段重标定 waiptn、门控字节置位者未定位，15/15 PASS） |
| [key_physical_nav_r3.md](key_physical_nav_r3.md) | 按键导航 R3：T19/T22 dormant 闸门、`d300_watch` 多地址+PC 监听四门控字节无非零写、T19 启动器被 `0x9F58D09B & 0x80` 闸挡（5 PASS + 19 INFO） |
| [r3_key_gate.md](r3_key_gate.md) | 按键 T19/T22 门控 R3：`0x137EB0` 极性校准（bne，A0284 bit7=1 进 launcher）、T22 8 处调用者条件、`0x1961E8` 唯一 A0284 bit7 置位、cmd 0x31 反事实（6 PASS + 67 INFO） |
| [r4_t19_chain.md](r4_t19_chain.md) | T19/T22 阻塞链 R4：分发器 = T5 任务体 `0x12E1EC`（非 ISR）、RX 组装 `0x12F6BA`、T19 等 flag16 且唯一启动链 `T7→0x1961E0→starter 0x19636A`、T7 被 flag12 阻塞（10 PASS + 130 INFO） |
| [boundary_audit_round2.md](boundary_audit_round2.md) | 边界审计 Round 2：audit_assertions 增强 + 负/正对照自测、1850 站点/106 设备变量清点（8 个未文档化夹具）、§1.7/§1.8 核对 |
| [test_tautology_audit.md](test_tautology_audit.md) | 「射箭画靶子」审计：两探针 17 条恒真记录改 INFO；aux DMA `+0x00` 模型自证限定；共模契约/回归 golden/替身刺激清单与判定口径 |

### RealOS 调度、任务、标志位与记录链

| 报告 | 内容 |
| --- | --- |
| [`task7_dispatch.md`](task7_dispatch.md) | 任务 7 派发器 `0x17525A` 拆解 |
| [`task21_boot.md`](task21_boot.md) | 谁让任务 21（`0x15C89A`）启动：`0x15C880` 的激活链 |
| [`task21_path.md`](task21_path.md) | 任务 21 那一轮走没走 `0x1A36DA`（逐条路径实证） |
| [`task21_starve.md`](task21_starve.md) | 任务 21 为什么只跑一次、`0x15CBB2` 为什么从不执行 |
| [`task24_gate.md`](task24_gate.md) | 任务 24 上台门 `0x19AEBE` → `0x124F4E` |
| [`loop_again.md`](loop_again.md) | 任务 21：tick 退出后能否回循环头再调 `0x1A3706` |
| [`record_chain.md`](record_chain.md) | 任务 24 上台链路：`0x198B88` 入链的最短路径 |
| [`record_fillers.md`](record_fillers.md) | 记录数组 `0x9F5A1364` 填充逻辑：字段布局 / `+0x11` 写点 / 可达性 |
| [`record_writer.md`](record_writer.md) | 记录链硬门 `u8[0x9F5A310B]` 的自然写者与 flag 14 前置 |
| [`rec_728.md`](rec_728.md) | `0x198728` 内部的门：把记录链推过 `0x19878C` |
| [`rec_h3h4.md`](rec_h3h4.md) | `0x1987F6` 的 H3/H4：poke 之后为什么仍不成立 |
| [`rec_layer3.md`](rec_layer3.md) | 记录链第三层门：`0x1987F6` 判据表 + `0x19894E` 必要条件集 |
| [`rec_occupancy.md`](rec_occupancy.md) | 记录槽位占用标志 `rec+0x02` bit7 的写者追查 |
| [`natural_chain.md`](natural_chain.md) | 就绪位 `0x8C` → tick 自然置 `u8[0x84A2]=1` → bit27 进入子系统并返回 |
| [`natural_wake.md`](natural_wake.md) | vec 0x2C 自然事件 → `set_flg(7,bit31)` → 任务 21 第二圈 |
| [`wait_bits.md`](wait_bits.md) | 任务 21 `wai_flg(7,0x88880018, wfmode=2)` 等待位分派全表 |
| [`wai_flg_abi.md`](wai_flg_abi.md) | `wai_flg` 参数 ABI：r7 是 wfmode，不是 timeout |
| [`isr_runtime.md`](isr_runtime.md) | 中断向量运行期覆盖审计 |
| [`isr_wake.md`](isr_wake.md) | `set_flg` 唤醒链 + 注入点 `0x4068A` 为什么不安全 |
| [`unlock_idle.md`](unlock_idle.md) | 固件能不能走出空闲 / 等待环 |
| [`tick_timeout.md`](tick_timeout.md) | `0x1A3D68` 轮询超时计数 `u32[0x68000114]` 由谁写 |
| [`tick_14ee.md`](tick_14ee.md) | `0x14EE3A` 按名字查表再调函数指针的落点 |
| [`busy_flag_clear.md`](busy_flag_clear.md) | 通道忙字节 `u8[0x844F + 0x50*ch]` 置位 / 清零路径全表 |
| [`busy_clear_timing.md`](busy_clear_timing.md) | 清 `+0x4F` 忙字节的触发点、调用链与实测 |
| [`cmd_0100c.md`](cmd_0100c.md) | 命令 `0x100C`：消息结构 / 入参（收敛版） |
| [`gate3_source.md`](gate3_source.md) | 门 3 的输入 `u32[FP+1012]` 是谁、谁写、为什么恒 0 |
| [`flag7_setter.md`](flag7_setter.md) | flag 7 的 setter 全表 |
| [`x1f_root.md`](x1f_root.md) | `0x1E0000–0x1FFFFF` 子树的「总开关」：125 个区外 call 站点向上溯源 |
| [`dev1f_region.md`](dev1f_region.md) | `0x1F0000–0x1FFFFF` 区：中断 / 回调侧入口调查 |
| [`natural_boot_tasks_round2.md`](natural_boot_tasks_round2.md) | RealOS 自然启动 29 任务逐项取证：18 alive / 11 dormant 溯源、flag6 与显示队列两条模型缺口 |
| [r3_dormant_sites.md](r3_dormant_sites.md) | dormant 任务启动站点 R3：T8/T18/T19/T22/T23/T24/T25 字面量 `sta_tsk` 站点、T12–T15 表驱动 `0x130B2C`、T24 入队链卡首层门控（4 PASS + 49 INFO） |
| [r3_b_flag6.md](r3_b_flag6.md) | flag6 生产端 R3：7 任务等待位快照、vec 0x1E/0x1F/0x27 0 受理、`0x9F58C61C` bit5/7 ROM 无写点、ser50 无 vec 0x1E/0x1F 请求出口（3 PASS + 15 INFO） |
| [r4_a_task1_chain.md](r4_a_task1_chain.md) | A 侧 Task 1 真正阻塞点 R4：纠正 R3 截断口径（运行约 2 千步后 `wai_flg(flag3,0x2000)`@`0x08148C`）、TCB 写者 `0xFEFE0`、TCB 字段对齐、3.0s 不再进入（17 PASS + 90 INFO） |

### 外设模型（CF / SER50 / dual60 / EXPEED）

| 报告 | 内容 |
| --- | --- |
| [`cf_model_integration.md`](cf_model_integration.md) | CF/IDE 控制器模型（`d300_cf`）合入记录 |
| [`ser_irq.md`](ser_irq.md) | SER50 通道中断出口（vec 0x2C）：映射算式、ISR 判据与最小改动 |
| [`evt6b.md`](evt6b.md) | `0x6B000034` 该由谁写：vec 0x2C 事件字节的来源与模型做法 |
| [`dual60_auto.md`](dual60_auto.md) | dual60 器件通道「自动完成」：语义选择、最小改动与可达性 |
| [`expeed_7000.md`](expeed_7000.md) | `0x70000000` 段逆向：访问面、搬运循环、初始化序列 |
| [`ser50_baud_timing.md`](ser50_baud_timing.md) | SER50 默认关的模型级位时序层：busy/empty 边沿、按位计数、虚拟时钟帧时间戳、停滞看门狗（8/8 PASS） |
| [r4_ser50_edge.md](r4_ser50_edge.md) | SER50 `0x50000104` bit4/5 边沿 → vec 0x1E/0x1F 默认关模型（STUB 一次性定时刺激）：vec 受理、ISR 命中、复位无残留；**R5 校准：C61C C=0x08、D=0x04 已锁存，正文「bit3 未稳定复现」为笔误（见 r5_ser50_bit3.md）**（15 PASS + 22 INFO） |
| [r5_a_flag3.md](r5_a_flag3.md) | A 侧 flag3 门控 R5（静态对象 `0x45C58`/`set_flg(3)` 仅 Task5 `0x0A63AC/0x0A63E2`；动态 3.0s：Task1→`snd_msg(1)`@`0x08179C`→Task5 `rcv_msg` 收消息→`0x3FE56=0x2000`→进入 `0x0A64BC→0x0A67C2` 处理链，3s 未回到 set_flg；18 PASS + INFO） |
| [r5_a_vec13.md](r5_a_vec13.md) | A 侧 vec 0x13/0x14/0x19/0x1A 映射与实跑 R5（ROM 槽→跳板→回调槽/端口→回调；6 场景四向量均受理并落默认桩 `0x081336`，回调全 0，终态 idle；29 PASS + 54 INFO） |
| [r5_aux_dma.md](r5_aux_dma.md) | 辅助 DMA 静态修链 R5（纠正 `0x1A5436` 读 `0x401C0000+0x78`；`0x40180000` 无引用；`d300_lcd.c` 与 vec 0x27 ISR 对齐；aux3 上层静态不可达；5 配方会话已启动但观测未接线；12 PASS + 16 INFO） |
| [r5_ser50_bit3.md](r5_ser50_bit3.md) | SER50 C61C bit3 校准 R5：撤回 R4「bit3 未置位」笔误（归档本为 C=0x08/D=0x04），`EDGE_MS=151` 避 tick 整点后 9 PASS + 15 INFO；发现 EDGE_MS=150 tick 竞态，模型未改 |
| [r14_flag4_sites.md](r14_flag4_sites.md) | R14：Task6 flag4 置位站点与 vec 0x25 槽 0x3F07C→0xA93AE 静态定位（10 PASS）；R15-C 更正门控为 `[0x560]` bit3 |
| [r17_task1_resume.md](r17_task1_resume.md) | R17-A：更正 R16 `10M trace` 截断误判（长 trace 下两组均命中 `0x081492..0x0AD144`）；`0x459A0/0x459A4` 为优先级 3 就绪队列哨兵；定位 `0x0DCD2C` 轮询 `0xAF` bit7（`D300_A_AF=1` 越过）与 `0x0CE134` 轮询 `0x524` bit6；24 PASS |
| [r18_task1_xfer.md](r18_task1_xfer.md) | R18-A：新增默认关 `D300_A_XFER524/534` 同构握手近似器件（写 bit1→bit6）；base 复现 `0x0CE136` 轮询，开 XFER524 越过 0x524 后卡 `0x534`，全开会越过并进入 `0x0CA8F2/0x0CAABC` 循环（终态 `0x0CAA9C`）；Task8 TCB 仍全 0；22 PASS |
| [r18_flag4_source.md](r18_flag4_source.md) | R18-B：Task6 flag4/vec 0x11/0x25 三组 40M trace 复核（base×2 + xfer_on）：零命中排除了 10M 截断/AF 阻塞伪影，Task1 推进到 `0x0CAA9C` 后 vec 0x11/0x25 仍 0 受理、Task6 仍 WAITING、`[0x560]=0x80`；44 PASS |
| [r18_key_flag12.md](r18_key_flag12.md) | R18-C：按键链自然启动修正后重跑（idle/press）：T7 进入 `0x175270` 等待（waiptn `0xA2A05E1C`），flag12 位图 `0x1`、bit5 未置位，T19/T22 dormant，`0x1756FE` 及命令链 0 命中；记录内核 RAM 词挂 watch 导致 boot 卡死的根因；23 PASS |
| [r18_aux_dma.md](r18_aux_dma.md) | R18-D：辅助 DMA 静态可达性维持（aux3 不可达、aux1/2 经 T2/T4 函数级可达）、A 固件零引用；三场景自然链均无武装/GO 写、描述符 RAM 非零 0、vec 0x27 0；命令字位级语义仅部分推断；8 PASS |
| [r19_task1_after534.md](r19_task1_after534.md) | R19-A：`0x0CAA9C` 非循环/等待点（`0x0CAA7C` 内分支）、`0x0CA83A` 两段循环有界；Task1 进入 `wai_flg(9,0xE000,2)`@`0x0815C6`（哨兵 `0x45CB8`=flag9，返回点 0 命中），三位写者 `0x08231A/0x0825BA/0x0825D4` 全 0 命中、Task8 TCB 仍全 0；三组 80M 上限 trace 未截断；21 PASS |
| [r19_key_flag12_src.md](r19_key_flag12_src.md) | R19-B：B 侧 24 个 `set_flg(12,*)` 站点/ISR 体内无 flag12 置位；GP+0x62 引用全为读侧、队列锚点投递者归属；长窗口 idle 39.98M/press 32.87M 步仍全 0 命中，flag12 位图 `0x1`、T7 WAITING、T19/T22 dormant、vec 0x2B/0x37/0x38 0 受理；22 PASS |
| [r19_flag4_560.md](r19_flag4_560.md) | R19-C：`[0x560]` bit3 固件/模型均无置位者，低 4K 为普通 RAM、`0x550..0x57F` 无 IO overlay，模型无 vec 0x11/0x25 请求源；flag4 还缺 `0x100/0x80/0x200`；A 侧 TBR=`0xFFC00` 校正；6 组 trace 未截断、71 PASS |
| [r19_aux_desc.md](r19_aux_desc.md) | R19-D：aux3 `0x150DCE/0x150F66` 与 aux1/2 `0x132986/0x132B4A` 字段偏移/来源表、命令字位表（`0x4000`=GO、`0x8000`=武装在状态槽；`0x20/0x80/0x04` 未证、`0x40` 无证据）；语义角色未归位、三场景仍 0 命中；6 PASS |
| [r20_task1_flag9.md](r20_task1_flag9.md) | R20-A：`0x3F15C` 25×4B handler 表由 `0x0AD144` 实际填表（20 非空、5 空槽），唯一派发器 `0x0AD112` 仅由 Task8 入口 `0x0ACC32`→`0x0ACC9C` 调用；`0x0825BA/0x0825D4` 在表 idx1 handler `0x82572` 内、`0x08231A` 在 `0x417F4` 计数回调 `0x822F2`（计数 8→3）；`0x41A66` 无直接写者；Task8 TCB 仍全 0；23 PASS |
| [r20_flag4_560.md](r20_flag4_560.md) | R20-B：`0x560` 簇 5 函数（init `0xA81A6/0xA8270`、回调 `0xA92E8/0xA93AE/0xA9560`）读写序列还原、bit3 仍无固件置位者；vec 0x11/0x25 为通用槽位派发（空槽落 `0x081336`）、`0x80/0x100/0x200` 全在 `0x3F0E4` 状态机 RAM 门控内；STUB 诊断打到已填槽但缺口三位仍 0；60 PASS |
| [r20_key_flag12.md](r20_key_flag12.md) | R20-C：GP 收帧链静态闭合 `0x1641C4→0x16F2F2→0x16F020→0x1642BC→0x16BDA8→表 0x1CA028`（18 项，`0x100C→0x167EC0`/`0x1002→0x1646A8`）；既有模型无 GP 命令帧入口（CTR5C 属另一 IPC 簇，stub 对照 0 命中）；断点 vec 0x37/0x38/信号量 `0x9F59EFB0` 与 `A106B=0x00`（期望 2）；42 PASS |
| [r20_aux_desc2.md](r20_aux_desc2.md) | R20-D：aux3 调用者入口 `0x158FE4` 登记在回调描述符表 `0x1C46C4`（tag `0x980007`，不在 `0x1CA080` 命令表），`0x15B720` 无指针引用；`0x04` 位=帧槽 bit24（`0x132AF4`→`0x4004/0x4000`）；三缓冲窗口/watch/vec27 仍 0、自然组门控 `0x1A1B08→0x1A0E80` 断；子系统未钉死；8 PASS |
| [r21_task1_40100.md](r21_task1_40100.md) | R21-A：更正 `0x08159A` 等待掩码为 `0x40000`+`0x100`（非 `0x10000`+`0x100`）；`0x40000`←`0x08298E`、`0x100`←`0x082774`（等待前置位、等待后自清 `0x100`、`0x082AE2` 再置）；`0x41A66` 零写者（仅 4 读、动态 `00 00 00`）；12 PASS + 10 INFO |
| [r21_flag4_560.md](r21_flag4_560.md) | R21-B：`0x570..0x57F`（67 处引用）属 vec 0x26 独立簇（`0x45580..0x455F0`、`0x859A0` 槽 `0x3F080`），与 flag4 无交互；更正“高 ROM 另一核”——`0xF37CA/0xF87D6/0xFB7CA/0xF8678` 均为 A 镜像内高块清槽副本；低 4K 候选字节仍无 IO 覆盖；70 PASS + 42 INFO |
| [r21_key_flag12.md](r21_key_flag12.md) | R21-C：GP 循环归属 tid8 任务入口 `0x170A64`（任务表 `0x54C00` k=7，TCB `0x68000270`）；vec 0x37/0x38 ISR 与 `0x65000000` 32 处引用形态；`A106B` 仅 0/1 直接写者（写 2 路径未定位）；idle 33.91M 步未截断、tid8 dormant、`0x37/0x38=0`；14 PASS + 21 INFO + 4 STATIC |
| [r21_aux_desc3.md](r21_aux_desc3.md) | R21-D：`0x1C4000` 分派表 `0x1C4360..0x1C4C80` 共 146 条×16B（`+0x04` handler/`+0x08` tag/`+0x0C` argc；tag 整 32 位逐字节相等比较）；`0x1BCE48` 维度字 `(宽<<16)|高`（160×120 等小尺寸 + 576×288 尾项）；`0x13075C` 字段映射与 `0x042C9E` 完成/调度位；aux3 归属仍 INFO；15 PASS + 24 INFO |
| [r22_task8_create.md](r22_task8_create.md) | R22-A：A 侧任务描述表 `0xFE010`（表头 `0xFE00C`=`0x000C001C`，12 应用任务 + idle，7 字/项）；Task8 记录 `0xFE0D4`：tid 8、入口 `0x0ACC32`、**真实 TCB `0x45B30`**（更正：`0x4699C` 为栈块，TCB 已 boot 初始化且保持 `0x10` 休眠）；创建回调 `0x0ACAFE`（vec 0x19/0x1A 槽）/`0x0ACBDA`（vec 0x13/0x14 槽）门控 `0x41A56` bit7/bit6，启动期槽预填、动态全 0；`0x41/0x43/0x56/0x57` 无模型映射；22 PASS + 8 INFO |
| [r22_key_flag12.md](r22_key_flag12.md) | R22-B：tid8 任务表 k=7（TCB `0x68000270`、入口 `0x170A64`），ROM 唯一 `sta_tsk(8,0)`@`0x170866`（`0x170672` 内）、无 `wup/rsm_tsk(8)`、`ter_tsk(8)`@`0x1708F6`（`0x170882`）；EE68 唯一条件置 1 `0x1706D2`（门控 `0x9F595AB0` bit1）；A106B 仅 0/1 直接写者且 idle watch 只同值 0（另见 `0x170A52`），值 2 未定位；vec 0x37/0x38 ISR `0x172E9E/0x172F2A` + helper `0x4049E` 写 `0x40070012/0E`，`0x40070000` 为最小模型缺口；WSL idle 14.99M 步未截断，tid8 `0x10`、EE68/A106B/锚块=0、`0x170882`/`0x4049E` 各 1 命中；23 PASS + 23 INFO + 2 STATIC |
| [r22_flag4_560.md](r22_flag4_560.md) | R22-C：Task6 低 4K 端口/`0x560` 簇外设身份复核——oracle 无低 4K 控制器件（`dev_ctrl40.py` 是 `0x40000000` 高位窗口，与端口 `0x40` 同名巧合；DirectPage 仅 timer/serial），模型 MMIO 无对应覆盖且字面量 IRQ 仅 `0x1E/0x23/0x24/0x3C`，不请求 vec `0x11/0x12/0x25/0x26`；静态 66/66 站点一致；B 固件 0x5xx 引用全 0；动态 vec/回调 0 命中、`[0x560]=0x80`、`0x45C70=0`；证据不足不落默认关器件；27 PASS + 18 INFO |
| [r25_task8_dispatch.md](r25_task8_dispatch.md) | R25-A：A 侧 Task8 经 UART3 唤醒返回 `0x0ACC72` 后两道 `btstl #8` 判 `[0x41A56]` bit3=1（终态 `0x41A56=0x0C`）→ path_b `0x0ACD58` → 二次休眠包装 `0x0ACFEA`/`slp_tsk 0x0AD028`；`0x0AD030/0x0ACC9A/0x0AD112/0x082572` 全 0；派发器唯一调用者 `0x0ACC9C`、命令表 `0xE6908`→handler 表 `0x3F15C`（cmd1→`0x082572`），帧头 `0x41A66..68` 全 ROM 无写者，命令号 `0x41A5E` 写者仅 `0x0ACC4E/0x0ACED8`；补发第二帧/延长 6s 不推进；三组 trace 35.3–40.0M 步未截断；21 PASS + 19 INFO |
| [r25_dev700_chain.md](r25_dev700_chain.md) | R25-B：B 侧 `0x40070000`（vec 0x37/0x38）链阻塞——helper `0x4049E` 极性复核（`0x404A2 btstl #2 [0x4F]` bit1=1 早退）、直接写者（`0x401DC/0x404B8/0x40246/0x404C4/0x400EE/0x404CC`）与 9 个轮询站点归函数入口；`0x4F` bit1 无静态写者（idle `0x4F=0x1A`）；`0x170672`/`0x170882` 无 ROM 相对调用者；自然 idle 14,997,492 步全 0；诊断注入 vec 0x37/0x38 后 ISR `0x172E9E/0x172F2A` 各 1、helper 2、ISR 链 `0x172E42/0x172E70` 各 1，但 `0x170672`/`sta_tsk(8)@0x170866`/tid8 `0x170A64`/GP 循环全 0、TCB `0x68000270` 仍 `0x10`、EE68=0、`gate5AB0=0x09`（bit1=0）；31 PASS + 122 INFO + 1 STATIC |
| [r25_cross_model.md](r25_cross_model.md) | R25-C：跨机型静态对照（D300/D3/D3X/D300S/D700）——目标 2 **确证**：5 个 B 模块 `0x40070000` helper 三件套（`btstl #2 [0x4F]`→`+0x12=0xC0`/`+0x0E=0x2083`/`0x482=0x23`）与启动初始化表逐站点同构（D3X 仅 `+0x0A/+0x14/+0x1A/+0x20` 四处不同）；目标 1：4 个干净 A 模块 `ldi:20` 同载 `0x04E1/0x1869/0x61A7/0xC34F`，`0x56/0x57` 与 `0x41/0x43` RMW 簇共现（常量表+端口簇确证，函数级等价候选）；目标 3：4 个 A 模块 `0x560/0x562/0x563` 站点数 11/18/8 一致、`0x41/0x43/0xB1/0xBE` 与 `0x570/0x572` 共现（候选级）；D700 A 解码未对齐；设备名称/类别不定性；23 PASS + 14 INFO |
| [r26_task8_gate.md](r26_task8_gate.md) | R26-A：A 侧 gate2 时序修正与反事实放行——诊断 helper 为指令执行后语义（`0x0ACC8C` 负对照、`0x0ACC8A` 延迟槽不触发、`0x0ACC80/7C` 清早被重置），gate1 现场 `0x41A56=0x20`（bit3=0，R25 误判为阻挡）、bit3 由 `0xACEAC borl #0xA` 重设、真正阻挡在 gate2 `0x0ACC8C`；锚点 `0x0ACC84` 清 bit3 后 `path_b=0`，`0x0ACC90/0x0AD030/0x0ACC9A/0x0ACC9C/0x0AD112/0x082572` 全命中；放行帧 `24 20 … FE 00 00`，新阻塞在 cmd1 三字节 `0xAA` 帧头校验；33 PASS / 0 FAIL / 26 INFO |
| [r26_dev700_dispatch.md](r26_dev700_dispatch.md) | R26-B：B 侧 `0x40070000` 链更正与派发/门控复核——helper `0x4049E` 自然 `0x4F=0x1A` bit1=1 早退，写块 `0x404AC` 为独立入口（更正 R24 极性推断）；`0x1706C4 btstl #1` 掩码 `0x01`=bit0，唯一 RMW 写者 `0x178BE8` 在状态机 `0x17827E` 内；tid8 表 k=7、派发者仍 0 命中；反事实 A 清 bit1 被恢复 `0x1A`、反事实 B 因 `0x1706BE` 不可达未生效（写性对照 `0x08`）；42 PASS / 0 FAIL / 311 INFO + 5 STATIC |
| [r26_aux_cross.md](r26_aux_cross.md) | R26-C：辅助 DMA 跨机型静态对照（D300/D3/D3X/D300S/D700）——五 B 模块六项目标（通道基址表邻接序列+第三项 RAM 描述符、16B 分派表四锚点 tag/argc/handler、维度表打包字、640×480 分辨率对、ISR 等价簇、aux3 两配置站点间距 `0x198`）全部确证同构；A 段对三 aux 基址 0 命中；前邻标志/传感器半幅/描述符指针为机型差异，外设身份仍 INFO；33 PASS / 0 FAIL / 22 INFO |
| [r27_task8_cmd1.md](r27_task8_cmd1.md) | R27-A：A 侧 Task8 cmd1 派发索引与帧头来源——`0x0AD112` 索引公式 `[0x41A5E]`×12→`0xE6908`→b3×4→`0x3F15C`（cmd1=`0x082572`）；`0x41A66..68=FE 00 00` 由 `0x0AD0A2 call:d 0x0AD700` 的 `stb@0x0AD716` 自 RX 缓冲 `0x41952` 逐字节拷入；失败 `0x0825BE→0x0825C4 set_flg(9,0x4000)`/成功 `0x0825BA set_flg(9,0x2000)`（更正 R26 `0x0825BC` 为成功路径 bra）；`cf_aa` 诊断反事实命中成功路径；10 例 36.0–40.0M 步未截断；42 PASS / 0 FAIL / 55 INFO |
| [r27_flag9_8000.md](r27_flag9_8000.md) | R27-C：flag9 `0x8000` 计数回调链——init `0x081514→0x081858` 写 `0x417F8=8`/槽 `0x417F4=0x0822F2`/门控 `0x3F40D` bit2；唯一递减 `0x0822D8`；归零经槽→`0x08231A set_flg(9,0x8000)`；长窗口 `diag_full_long` 复现归零、flag9=`0x00048704`、Task1 `ret_e000=1`；短窗截断归因观测窗口敏感性；`diag_pregate` 计数=7 排除第二写者；13 PASS / 0 FAIL / 24 INFO |
| [r27_dev700_upstream.md](r27_dev700_upstream.md) | R27-B：B 侧 DEV700 上游与 `D300_B_STAT6500` 观测——派发者扩大普查仍未定位；`watch 0x4F` 等价性对照通过，自然 `0x4F` 仅 `00→1B@0x40460`、`1B→1A@0x4047A`，poke 清位后恢复写者 `0x404A8/0x4047A`（不在写块 `0x404AC`）；状态块 `0x65000000` 观测窗口落地默认关 `D300_B_STAT6500`（`0x190`B）；开窗比较状态字实为锚块 `0x9F59EF70`，poke+inject 命中 `0x172D12/0x172ECA` 但下游 `0x170672/0x170866/0x170A64` 仍 0、TCB dormant，==3 未触发 `0x172BEA`；45 PASS / 0 FAIL / 510 INFO + 16 STATIC |
| [r24_rlt50.md](r24_rlt50.md) | R24：A 侧 `0x0050..0x0057` 重载定时器 `D300_A_RLT50` 默认关最小模型——静态注册器调用点/四重装常量/init 尾部三 call 复核、B 侧 `0x04049E` 门控极性更正；默认关 0 行 RLT50 日志且 Task8 保持 `0x10`；仅开 RLT50 周期 157 arm/156 fire/vec 0x19 受理 156、TRG 自清 `0x0A`；叠加 TICK2 在 `0x0ACE84` 只读观测 `0x45980=0x45B30`、TCB+8 `0x10→0`、SP `0x4699C`、终态栈 29/64 非零；UART3 帧后 `wup8=3/ret8=1`、flag9 `0x00048704`、`0x08231A/0x0815C8/0x0815E0/0x081622` 各 1 命中；动态均为诊断激励边界；71 PASS + 22 INFO |
| [r23_dev700.md](r23_dev700.md) | R23-B：B 侧 `0x40070000` 设备（vec 0x37/0x38）默认关最小模型——静态复核向量表/helper `0x4049E`/19 项初始化表/29 站点/`+0x12` bit7(0x80)·bit15(0x8000) 忙位/ICR `0x467/0x468=0x18`；`nikon_d300.c` 新增 `d300_add_dev700`（仅 `D300_B_DEV700=1` 挂 0x40070000/0x100 半字影子窗口，忙位上升沿挂定时器、到期清位并 `fr_request_irq` vec 0x37/0x38 lvl 0x18，旋钮 `VEC/LVL/DELAY/LOG`）；默认关 idle 14,997,492 步与 R22-B 逐位一致；默认开初始化回读吻合但 `0x4F` bit1=0 无忙位触发，ISR→tid8 未闭环；增量重编通过；20 PASS + 48 INFO + 1 STATIC |
| [r23_a_task8_trigger.md](r23_a_task8_trigger.md) | R23-A：A 侧 Task8 触发通道与低 4K 端口身份——oracle 真实器件只绑 0x18/0x23/0x2B（`dev_bits.py` 为合成桩不是器件证据），QEMU A 侧无 vec 0x13/0x14/0x19/0x1A raise 者；`0x41A56` 为 16 位字（idle `0x41A56=0x00/0x41A57=0x20`，CB_B bit6/CB_A bit7 均 0）；`0x0AD58E` RMW `0x41/0x43`、`0x0AD67C` RMW `0x56/0x57`（末态 0x57=0x0B，比较常量 0x04E1/0x1869/0x61A7/0xC34F）；base/xfer_both 19.998M 步未截断、槽位/TCB/受理 0 命中；证据不足不出器件模型；36 PASS + 11 INFO |
| [r23_a106b.md](r23_a106b.md) | R23-C：A106B=2 写者全景 taint——静态可解析写者仅 `0x170818←0`/`0x170838←1`/`0x198038←0`（加动态 `0x170A52` 清零），无 word/halfword 宽写覆盖 `0x6B`，同页其它写者偏移不可达；双门控 `0x168092`（`0x167EC0`，`set_flg(12,0x30)`）/`0x1961F6`（T7 链，置位 `0x9F58DEBE` 位 8）；33 消费者 32 判 ==2/1 判 ==1，枚举 0 空闲/1 过渡/2 就绪；idle 与 cf_populated_rw 均未截断、值 2 未出现、间接 store 194,580 条不可定位；12 PASS + 33 INFO + 6 STATIC |
| [r16_task1_sched.md](r16_task1_sched.md) | R16-A：Task1 唤醒后未续跑根因收敛——7×vec0x23+7×vec0x1E→flag3 0x2000，但 0x081492 等全 0；set_flg 未走等待者入队分支 0xFED5A..0xFEDAE，链表仍 0x459A0；18 PASS |
| [r16_task1_gates.md](r16_task1_gates.md) | R16-B：wai_flg 返回点 0x08148C..0x08151C 门控链核实 + A 侧 0x40000..0x4005F 引用普查；静态 37 + 动态 11 断言 |
| [r16_flag4_src.md](r16_flag4_src.md) | R16-C：槽 0x3F07C(2 写者)/0x3F020(6 写者) 全镜像普查，两回调无直接 call；[0x560] bit3 无固件置位写者；自然链 vec0x25/0x11 0 受理；48 PASS |
| [r15_task1_ipc.md](r15_task1_ipc.md) | R15-B：R13 自然链复测 + 延长 4s 观测——Task1 唤醒后未续跑（0x081492/0x081516/0x0AD144/0x0ACB28/0x0ACC12/0x0ACC32 全 0）；Task8 TCB/协议块/位图全 0；trace 显示 wai_flg→内核→idle；18 PASS |
| [r15_flag4_chain.md](r15_flag4_chain.md) | R15-A：Task6 flag4 静态链补全——四 bit set_flg 站点/槽/向量映射（vec 0x11→0x3F020→0xA9560 无 int 自注销；0x3F0E4 状态机 0xA92E8→0xA9616；0x80/0x100/0x200/0x400 站点）；37 PASS |
| [r15_a_vec25.md](r15_a_vec25.md) | R15-C：A 侧 vec 0x25 事件源边界——门控复核为 `[0x560]` bit3（非 0x45658），默认路径 0x081336 仅 ret，A 段无高地址 MMIO；证据不足不加器件模型（10 PASS） |
| [r13_d592_natural.md](r13_d592_natural.md) | R13：A 侧 `0x592/0x595` 器件（`D300_A_D592=1` 默认关）自然 vec 0x1E 闭环：7 对 UART1 字节→7 次真实 RX IRQ + 7 次器件事件→`0x3FF99=0x80`、`set_flg(3,0x2000)`、Task1 唤醒（8 PASS）；边界：Task6 仍 WAITING flag4 `0x780` |
| [r12_uart_cycle7.md](r12_uart_cycle7.md) | R12 七轮闭环：UART1 RX ISR 写 0x8f=0 关使能；Task5 `0xA67C2` 写 0x8f=0x0c 清 FIFO/清 pending、阈值 2、borl #1/#2 重武装；bit0=1 需 `0xA64EA`→`0xA652A` 等 vec 0x1E（ISR `0x080C52` 以 0x595 bit0 门控槽 0x3F054→`0xA6A1A` wup_tsk(5)）才 r8++；受控替身 7 轮打通 `set_flg(3)` 与 T5/T1/T6 链（11+18+6 PASS；边界：模型缺 0x592/0x595 设备） |
| [r11_uart86_rx_byte.md](r11_uart86_rx_byte.md) | R11 更正：`0x86` 是 UART1 MMIO 寄存器(+6/+7)，`0x3FF98`=UART1 接收字节；全 0x55 流 bit0=1 仍不足 7 轮唤醒（3 PASS + 3 PASS） |
| [r10_status_shadow.md](r10_status_shadow.md) | R10：`0x3FF98` = 直接页 `0x86` 低字节影子（handler `0xA6938` 还原）；`0x86` A 侧 0 写但异步变化；bit0 需连续 7 次为 1 才置 `0x3FF99` bit7（7 PASS + watch PASS）；Task6 `set_flg(4)` 函数/槽位映射 |
| [r9_task5_gate.md](r9_task5_gate.md) | R9 Task5 完成门：`0x3FF99` bit7（`0xA638C btsth#8`）→`set_flg(3)`；置位点 `0xA64E2 borh#8` 需 `0x3FF98` bit0=1（`0xA64C8 btstl#1`）；watch 实证 `0x3FF98=AA@0xA694A`、`0x3FF99=20@0xA6700`（11 PASS） |
| [r8_wup_bp.md](r8_wup_bp.md) | R8 断点实证 vec 0x23 ISR→回调槽 `0x3F074=0xA6938`→`wup_tsk(5)@0xA6960`；Task5 唤醒后经 `0xA64C8` 检查 `0x3FF98` bit0 回环，`set_flg(3)` 仍未达（9 PASS + 2 INFO；修正 R7 槽值假设） |
| [r7_task6_callback.md](r7_task6_callback.md) | R7 Task6 等待上游 + `wup_tsk(5)` 回调槽 `0x3F074`（vec 0x23 ISR `0x080D8A` 调用；UART1 RX IRQ 实跑受理后 T5/T6/T1 仍 WAITING，flag3/4=0；9 PASS + 1 INFO） |
| [r6_task5_slp.md](r6_task5_slp.md) | R6 Task5 处理链卡点定性：`0x0A6810 svc 0xDA slp_tsk` 睡眠（非路径超 4M 步），栈保存 PC `0x0A6812`、返回 `0x0A64C8`；`wup_tsk(5)` 六站点 trace 0 命中；Task6 `wai_flg(0x780)` 也 WAITING；含 gate QEMU 路径修复（10 PASS + 2 INFO） |
| [r5_t7_flag12.md](r5_t7_flag12.md) | T7 flag12→T19/T22 R5：静态 `twai_flg(12,0xA2A05E1C)`@`0x175270`、bit5 写者 `0x1680A6`、唤醒链至 `sta_tsk(19)`；动态 idle/按 OK 下 T19/T22 TCB+8=0x10、T7 站点全 0、位图 0（12 PASS + 62 INFO） |

### A/B 双 CPU IPC 与命令表

| 报告 | 内容 |
| --- | --- |
| [`ctr5c_ipc_byte_mode.md`](ctr5c_ipc_byte_mode.md) | B-CPU CTR5C IPC Socket 帧口/逐字节 RX、EVT 字节锁存、aux DMA 真实序列触发与 v8 改进合入（15 项 + 回归） |
| [`d300_ab_ipc_static_audit.md`](d300_ab_ipc_static_audit.md) | A↔B IPC 静态反汇编与命令表核对：A UART3 RX 状态机、A 80 项 vs B 70 项命令表、59/70 一致与 11 项差异边界 |
| [`d300_ab_ipc_round2.md`](d300_ab_ipc_round2.md) | A↔B IPC Round 2：A 协议任务 `0x0ACC32`/任务 8 TCB 未初始化、RX ISR `wup_tsk(8)` 唤醒链、逐字节 TX 端到端补齐 |
| [r3_a_dispatch.md](r3_a_dispatch.md) | A-CPU 0x44 请求调度建模：`D300_A_DISPATCH=1`、vec 0x3F 受理 7 次、Task 1 `0x08133A` 首命中、Task 8 未进、无跑飞（13 PASS + 46 INFO） |
| [r3_a_task1_entry.md](r3_a_task1_entry.md) | A 任务 1 入口静态：`0x083B78` 唯一入口 `0x083ABE` rel12 call、`0x3F40C` bit1 4 写者、`0x3F8C6` 位图 79 引用分类（纯静态 INFO） |
| [r4_a_task8.md](r4_a_task8.md) | A 协议任务 8 链 R4：5 场景链上 9 PC 全 0、回调表 `0x3F028/0x3F040` 经 vec `0x13/0x14/0x19/0x1A`、模型无这些 vec 旋钮、`D300_A_TICK2` 单独跑飞（20 PASS + 90 INFO） |

### 指令语义、差分与工具量具

| 报告 | 内容 |
| --- | --- |
| [`insn_diff.md`](insn_diff.md) | 单指令差分测试（QEMU vs Oracle） |
| [`branch_diff.md`](branch_diff.md) | 条件分支差分测试 |
| [`ctrl4_diff.md`](ctrl4_diff.md) | 控制流四条（jmpd / callr / callrd / inte）差分测试 |
| [`cop_trap.md`](cop_trap.md) | cop* 未找到协处理器陷阱实现与 Oracle A9 |
| [`inte_manual_trap.md`](inte_manual_trap.md) | INTE 真陷阱实现（手册 §7.92）与覆盖总账 168/168 |
| [`manual_and_hw_fixes.md`](manual_and_hw_fixes.md) | 手册裁定（A2/A3/A5/向量公式）+ 设备层核实 + poke/watch 修复 |
| [`helper_safety_and_manual2.md`](helper_safety_and_manual2.md) | 手册续查（MULU N / ENTER）+ 探针 TLB 安全 + F15 + 协处理器差分 |
| [`disp_regs_diff.md`](disp_regs_diff.md) | `d300_disp` 寄存器微差分与 Oracle PrioEncoder 修复 |
| [`oracle_fixes.md`](oracle_fixes.md) | 量具修复 + 实时操作命中点稳定性 |
| [`device_reset_audit.md`](device_reset_audit.md) | 复位完整性审计报告（CPU / 设备 / 定时器） |

## artifacts/ 文件说明

| 文件 | 生成者 / 用途 |
| --- | --- |
| `ui_gallery_manifest.json` | `qemu-fr/tools/probe_ui_ctx.sh`：180 条固件屏幕条目（`name / ctx / fb0_nonzero / source`） |
| `ui_gallery_pages.json` | `qemu-fr/tools/ui_gallery_pages.py`：9 页分页总览的索引区间与条目 |
| `language_blocks.json` | `qemu-fr/tools/lang_blocks.py`：15 套语言表静态盘点 |
| `language_switch.json` | `qemu-fr/tools/probe_lang.sh`：语言切换动态矩阵 |
| `key_event_injection.json` | 按键 / 事件注入实测记录 |
| `operation_sim.json`、`op_*_result.json` | `qemu-fr/tools/op_sim.py`：各上下文操作模拟结果 |
| `live_op_selftest.json` | `qemu-fr/tools/live_op_selftest.py`：实时操作事件端到端自检 |
| `live_ui_selftest.json` | `qemu-fr/tools/live_ui_selftest.py`：Web 控制台 + 相机 HUD 自检 |
| `launcher_selftest.json` | `qemu-fr/tools/launcher_selftest.py`：`start-d300.bat` 一键启动自检 |
| `gate_cf.log` | `qemu-fr/tools/gate_all.sh` 37 维时期的一次全量日志（历史存档） |
| `other_steps.json`、`partial_recovered.json`、`scan_alt_template.json` | 屏幕方法表其他 step / 局部恢复 / 替代模板扫描的中间数据 |
| `expeed_7000_initlog.txt` | EXPEED 端口初始化抓包日志 |
| `boundary_audit_round2.json` | `qemu-fr/tools/audit_boundaries.py`：环境变量/桩入口清点与文档交叉核对明细（18,830 行） |
| `r3_a_dispatch/` | `qemu-fr/tools/probe_r3_a_dispatch.py`：`r3_a_dispatch.json` + 三场景 `qemu.log` + 开/关 mtree（大体积 `trace.tr` 已剔除，可由探针重生成） |
| `r3_a_bitmap_dump.txt`、`r3_a_b78_refs.txt` | `qemu-fr/tools/analyze_r3_a_entry.py`：A 段 `0x3F8C6` 位图 79 处引用明细、`0x083B78` 引用扫描转储 |
| `r4_a_task1_chain/` | `qemu-fr/tools/probe_r4_a_task1_chain.py`：`r4_a_task1_chain.json` + 三场景 `watch.log`/`qemu.log` + `disp_on_long/block_sequence.txt` |
| `r4_a_task8/` | `qemu-fr/tools/probe_r4_a_task8.py`：`r4_a_task8.json` + 五场景 `qemu.log`（大体积 `trace.tr` 未入库，可由探针重生成） |
| `r4_t19_chain/` | `qemu-fr/tools/probe_r4_t19_chain.py`：`probe_r4_t19_chain.out` + 静态扫描/反汇编/分类转储与复跑脚本 |
| `r4_ser50_edge/` | `qemu-fr/tools/probe_r4_ser50_edge.py`：`results.json` + 五案例 `.log`/`.log.err` |
| `r5_a_flag3/` | `qemu-fr/tools/probe_r5_a_flag3.py`：`r5_a_flag3.json` + 实跑日志 |
| `r5_a_vec13/` | `qemu-fr/tools/probe_r5_a_vec13.py`：`r5_a_vec13.json` + 静态辅助转储 + 6 场景 `qemu.log`（大体积 `trace.tr` 未入库，可由探针重生成） |
| `r5_aux_dma/` | `qemu-fr/tools/probe_r5_aux_dma.py`：`r5_aux_dma.json`/`.log` + `raw_4018_pool.json` |
| `r17_task1_resume/` | `qemu-fr/tools/probe_r17_task1_resume.py`：`r17_task1_resume.json`（`af_off`/`af_on` 两组 trace 统计/窗口/寄存器快照；大体积 `trace.tr` 已剔除，可由探针重生成） |
| `r18_task1_xfer/` | `qemu-fr/tools/probe_r18_task1_xfer.py`：`r18_task1_xfer.json`（base/xfer524/xfer_both 三组 trace 统计/窗口/寄存器快照） |
| `r18_flag4_source/` | `qemu-fr/tools/probe_r18_flag4_source.py`：`r18_flag4_source.json`（base×2 + xfer_on 三组） |
| `r18_key_flag12/` | `qemu-fr/tools/probe_r18_key_flag12.py`：`r18_key_flag12.json`（自然启动 idle/press 两组） |
| `r18_aux_dma/` | `qemu-fr/tools/probe_r18_aux_dma.py`：`r18_aux_dma.json`（A 侧两轮 + B 侧自然启动） |
| `r19_task1_after534/` | `qemu-fr/tools/probe_r19_task1_after534.py`：`r19_task1_after534.json`（base/xfer524/xfer_both 三组，上限 80M） |
| `r19_key_flag12_src/` | `qemu-fr/tools/probe_r19_key_flag12_src.py`：`r19_key_flag12_src.json`（静态站点 + 自然启动 idle/press 长窗口） |
| `r19_flag4_560/` | `qemu-fr/tools/probe_r19_flag4_560.py`：`r19_flag4_560.json`（六组 A 侧对照 + `0x550..0x57F` watch） |
| `r19_aux_desc/` | `qemu-fr/tools/probe_r19_aux_desc.py`：`r19_aux_desc.json`（字段解码 + 三场景观测） |
| `r20_task1_flag9/` | `qemu-fr/tools/probe_r20_task1_flag9.py`：`r20_task1_flag9.json`（base/xfer_both 两组 + `0x3F15C` 表/槽/缓冲快照，上限 80M） |
| `r20_flag4_560/` | `qemu-fr/tools/probe_r20_flag4_560.py`：`r20_flag4_560.json`（静态普查 + base/xfer_on + diag_vec25/diag_vec11 四组） |
| `r20_key_flag12/` | `qemu-fr/tools/probe_r20_key_flag12.py`：`r20_key_flag12.json`、`run.log`、`static_r20.{py,json}`（静态解码 + idle/press/stub_frame/stub_byte 四轮） |
| `r20_aux_desc2/` | `qemu-fr/tools/probe_r20_aux_desc2.py`：`r20_aux_desc2.json`（描述符缓冲窗口/watch + 三场景观测） |
| `r21_task1_40100/` | `qemu-fr/tools/probe_r21_task1_40100.py`：`r21_task1_40100.json`（base/xfer_both 两组 `0x40100` 位源与 `0x41A66` 快照，上限 80M） |
| `r21_flag4_560/` | `qemu-fr/tools/probe_r21_flag4_560.py`：`r21_flag4_560.json`（静态普查 + base/xfer_on/diag_vec25/diag_vec11 四组） |
| `r21_key_flag12/` | `qemu-fr/tools/probe_r21_key_flag12.py`：`r21_key_flag12.json`、`run.log`（静态解码 + idle 自然基线只读） |
| `r21_aux_desc3/` | `qemu-fr/tools/probe_r21_aux_desc3.py`：`r21_aux_desc3.json`（146 条分派表 + 10 条维度解码 + 三场景只读） |
| `r22_task8_create/` | `qemu-fr/tools/probe_r22_task8_create.py`：`r22_task8_create.json`（A 侧任务描述表/Task8 记录/回调槽 `/ 0x41A56` 位 + base/xfer_both 只读动态） |
| `r22_key_flag12/` | `qemu-fr/tools/probe_r22_key_flag12.py`：`r22_key_flag12.json`（静态反汇编 + WSL idle 只读快照/PC 计数/watch） |
| `r22_flag4_560/` | `qemu-fr/tools/probe_r22_flag4_560.py`：`r22_flag4_560.json`（oracle/模型普查 + 66 站点复核 + base/xfer_on 只读动态） |
| `r25_task8_dispatch/` | `qemu-fr/tools/probe_r25_task8_dispatch.py`：`r25_task8_dispatch.json`（静态派发器/命令表 + full/second_frame/long 三组 QEMU 诊断动态） |
| `r25_dev700_chain/` | `qemu-fr/tools/probe_r25_dev700_chain.py`：`r25_dev700_chain.json`（静态 helper/写者/轮询站点 + off/on idle 与 vec 0x37/0x38 注入只读动态） |
| `r25_cross_model/` | `qemu-fr/tools/probe_r25_cross_model.py`：`r25_cross_model.json`（D300/D3/D3X/D300S/D700 跨机型 10 段静态普查） |
| `r26_task8_gate/` | `qemu-fr/tools/probe_r26_task8_gate.py`：`r26_task8_gate.json`（静态 `0x41A56` 位写者/`0x0AD030` 校验 + baseline/poke_gate2_post/poke_pregate 三组 QEMU 诊断动态） |
| `r26_dev700_dispatch/` | `qemu-fr/tools/probe_r26_dev700_dispatch.py`：`r26_dev700_dispatch.json`（静态 helper/门控/派发扫描 + off/on/cfA/cfB 八组 QEMU 诊断动态） |
| `r26_aux_cross/` | `qemu-fr/tools/probe_r26_aux_cross.py`：`r26_aux_cross.json`（D300/D3/D3X/D300S/D700 五 B + 五 A 段跨机型静态普查） |
| `r27_task8_cmd1/` | `qemu-fr/tools/probe_r27_task8_cmd1.py`：`r27_task8_cmd1.json`（静态派发/帧头/比较 + 10 组 QEMU 诊断动态） |
| `r27_flag9_8000/` | `qemu-fr/tools/probe_r27_flag9_8000.py`：`r27_flag9_8000.json`（静态计数链 + 五组 QEMU 诊断动态） |
| `r27_dev700_upstream/` | `qemu-fr/tools/probe_r27_dev700_upstream.py`：`r27_dev700_upstream.json`（静态派发者/门控普查 + off/on/watch/cf/STAT6500 只读动态） |
| `r24_rlt50/` | `qemu-fr/tools/probe_r24_rlt50.py`：`r24_rlt50.json`（静态注册器/常量 + off/rlt_only/knob/task8/full 五组 QEMU 诊断动态） |
| `r23_dev700/` | `qemu-fr/tools/probe_r23_dev700.py`：`r23_dev700.json`（静态 29 站点 + 默认关/默认开 idle 只读动态与回读对照） |
| `r23_a_task8_trigger/` | `qemu-fr/tools/probe_r23_a_task8_trigger.py`：`r23_a_task8_trigger.json`（外设身份普查 + 端口 RMW 解码 + base/xfer_both 只读动态） |
| `r23_a106b/` | `qemu-fr/tools/probe_r23_a106b.py`：`r23_a106b.json`（全景 taint 扫描 + 门控/枚举解码 + idle/cf_populated_rw 只读 watch） |
| `r13_d592/` | `probe_r13_d592_natural.py`：`r13_d592_natural.json` |
| `r12_rx7/` | `probe_r12_cycle7.py`：`r12_cycle7.json`；`probe_r12_rx_stall.py`：`r12_rx_stall.json`；`probe_r12_uart_rearm.py` 为静态断言无产物 |
| `r11_uart86/` | `probe_r11_uart86_writers.py`：`r11_uart86_writers.json`；`probe_r11_odd_state.py`：`r11_odd_state.json`；`probe_r11_odd_rx.py`：`r11_odd_rx.log` |
| `r10_bp/` | `probe_r10_handler_bp.py`：`r10_handler_bp.json`；`probe_r10_watch_src.py`：`r10_watch_0x86.{log,json}` |
| `r9_gate/` | `qemu-fr/tools/probe_r9_task5_gate.py`：`r9_task5_gate.json` + `D300_WATCH` 写记录 `r9_watch.log` |
| `r8_wup_bp/` | `qemu-fr/tools/probe_r8_wup_bp.py`：`r8_wup_bp.json` + 实跑日志 |
| `r7_task6_callback/` | `qemu-fr/tools/probe_r7_task6_callback.py`：`r7_task6_callback.json` + 实跑日志 |
| `r6_task5_wait/` | `qemu-fr/tools/probe_r6_task5_wait.py`：`r6_task5_wait.json` + 实跑日志 |
| `r5_ser50_bit3/` | `qemu-fr/tools/probe_r5_ser50_bit3.py`：`results.json`、`README.md`、ISR 反汇编与 A/C/D 三案例 `.log` |
| `r5_t7_flag12/` | `qemu-fr/tools/probe_r5_t7_flag12.py`：`r5_probe_static.out`/`r5_probe_dynamic.out` + `static_r5_bits.py/.out`、`static_r5_t7.py/.out` |

## 重新生成屏幕图与画廊

```bash
bash qemu-fr/tools/probe_ui_ctx.sh        # 产出各屏幕 raw（WSL 下 ~/d300work）
python3 qemu-fr/tools/ui_contact_sheet.py # -> results/analysis/screens/ui_gallery_contact_sheet.png
python3 qemu-fr/tools/ui_gallery_pages.py # -> screens/ui_gallery_page_*.png + artifacts/ui_gallery_pages.json + ui_gallery.html
```

相关的工程与逆向专题文档见 [`../../qemu-fr/docs/`](../../qemu-fr/docs/)，阶段/升级链归档见 [`../../docs/`](../../docs/)。
## Round 28 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r28_task8_cmd1aa.md](r28_task8_cmd1aa.md) | 44 PASS / 0 FAIL / 19 INFO | cmd1 handler `0x082572` 仅比较帧头三字节 == `0xAA`（成功 0x2000 / 失败清槽+0x4000）；`0xAA AA AA` 自然来源未闭环 |
| [r28_flag9_upstream.md](r28_flag9_upstream.md) | 10 PASS / 0 FAIL / 20 INFO / 5 STATIC | timer ISR `0x080588` 位域 cascade；链 B 入口 `0x0808A0`（`0x3F40D` bit2）；长窗口归零唤醒回调 |
| [r28_dev700_state3.md](r28_dev700_state3.md) | 18 PASS / 0 FAIL / 9 STATIC（静态-only） | 外层状态字 32-bit 比较；==3 未命中根因内层计数/字节字段未预置；动态 4 例未跑 |

## Round 29 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r29_dev700_state3_dyn.md](r29_dev700_state3_dyn.md) | 38 PASS / 0 FAIL / 171 INFO / 8 STATIC | 字段修正 `EF78/EFA4`；反事实 `0x172BEA/0x172DAA` 可达；tid8 派发者仍未定位（7 例 trace 未截断） |
| [r29_task8_cmd1validate.md](r29_task8_cmd1validate.md) | 26 PASS / 0 FAIL / 30 INFO | 校验段五判断 + 拷贝簇 `0x0AD700`；UART3 注入 `01 00 AA AA AA` 走通成功路径（诊断激励）；`0x3F8D0` bit1 置位者未定位 |
| [r29_flag9_upstream.md](r29_flag9_upstream.md) | 13 PASS / 0 FAIL / 20 INFO / 9 STATIC | `0x3F40D` bit2 置位唯一 `0x08186C`、清位 `0x081870/0x0822E4`；替身不驱动链 B；`0x3F407` bit7 为独立链；更正 R28 `0x081BF0` 为 bit3 |
| [r29_aux_gate.md](r29_aux_gate.md) | 13 PASS / 0 FAIL / 24 INFO | 断点 `0x1A1B08` 对象状态门控（top2 !=3）；`0x1C4000` 表 253 条与双 walker；tag 触发源与对象表写者未定位 |

## Round 30 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r30_dev700_gate_writers.md](r30_dev700_gate_writers.md) | 5 PASS / 0 FAIL / 14 INFO / 15 STATIC | 锚块 EF70/78/94/98 无直接写者、EF74 仅 ISR RMW、EFA4 唯一写站点 `0x171640`；gate 状态机入口未定位，`0x21A228` 为 gate5AB0 RMW；`0x6500` 状态块 13 写/26 读（补记 BEA 叶子 2 写）；自然基线全 0 |
| [r30_task8_nextgate.md](r30_task8_nextgate.md) | 21 PASS / 0 FAIL / 38 INFO / 3 STATIC | `0x3F8D0` bit1 置位者 = helper `0x0AD0B0`（`0x0AD0C8 orb`，调用者 `0x0AD0A6`）；三帧多帧阻塞收窄到两遍任务体（第二遍 path_b 二次休眠）；`0x0A156C` 经内联 `r12` 分派 `0x09898C→0x098990` |
| [r30_flag9_tail_bit7.md](r30_flag9_tail_bit7.md) | 10 PASS / 0 FAIL / 17 INFO / 9 STATIC | 长例尾部 3 次递减排除替身、归 vec `0x2B` 长窗自然累积；`0x458FF` 倒计时字节（重武装 250）与 handler 三掩码条件；`0x3F407` bit7 6 置/6 清站点、指针表 `0x0E6CC8/CCC/CE0` 归属 |
| [r30_aux_obj_release.md](r30_aux_obj_release.md) | 22 PASS / 0 FAIL / 0 INFO / 5 STATIC | 订正门控对象为 `desc+0x100` bits3..2 OR `[0x84A2]`；自然门控分支已走过，反事实置 3 不打通武装链；门后首阻塞 `0x1A3D68` bits7:6==27；walker B 无静态外部调用者 |

## Round 31 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r31_task8_tail.md](r31_task8_tail.md) | 9 PASS / 0 FAIL / 1379 INFO / 4 STATIC | 三帧第二遍 gate1 `0x41A56=0x20` 落空、gate2 `0x2C`(bit3=1)→path_b `0x0ACD58`，bit3 由 `0x0AD442` 置位；helper `0x0AD0B0` 位号实参 `R4=1`（来源未闭环）；`0x0988DE` 簇为启动早期自治路径；位图仅 `0x3F8C6` bit2 改写 |
| [r31_dev700_entry.md](r31_dev700_entry.md) | 5 PASS / 0 FAIL / 30 INFO / 14 STATIC | `0x17827E` 为 `0x17827A` 后 `enter #7` 续点；两函数仅在描述符表 `0x1CA6B0`；gate5AB0 自然 `0x09`（bit0=1）、`0x21A228` 回写 AB0 并置 bit3、`0x1706C4` 只读测试（更正 R30）；绝对 bit0 置位点 0 |
| [r31_flag9_dispatch.md](r31_flag9_dispatch.md) | 5 PASS / 0 FAIL / 12 INFO / 8 STATIC | `0x0AD7BE` 实为入口 `0x0AD7C0`，经 `0x0AD752 call:d` 进入；事件码表 `0x0E6CC8..` 实为 18 项（更正 12 项）、索引 `0x3F4CA−0x20`；`0x3F407` bit7 自然主源仅 `0x0AD7FC` 一次 |
| [r31_aux_state.md](r31_aux_state.md) | 22 PASS / 0 FAIL / 3 INFO / 6 STATIC | 订正 R30：`0x1A3D68` 提取 bit5（非 bits7:6），27 为 `R14` 栈帧位移（非常量）；`desc+0x100` 为 CF/第二通道只读状态（模型无翻转旋钮）；`[0x84A1]` 无 ROM 写者；watch 不穿透 SDRAM 边界 |

## Round 32 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r32_task8_frame2.md](r32_task8_frame2.md) | 21 PASS / 0 FAIL / 11 INFO / 1 STATIC | Task8 第二帧首分岔钉死 PC `0x0ACC8C`（gate2 bit3）：首遍 `0x41A56=0x24`→`0x0AD030` 校验消费，第二遍 `0x2C`→path_b；置位 `0x0AD442`、`0x0ACC50` 只在 gate1 前清、首遍靠 poke `0x0ACC84` 清；proto `0x4184A` 高字节无重装 |
| [r32_flag9_eventmap.md](r32_flag9_eventmap.md) | 0 PASS / 0 FAIL / 9 STATIC / 2 INFO | 纯静态：18 项 handler 结构映射；均只操作 RAM 状态块/固件内嵌表，无编目 MMIO、无 vec ISR 引用；`0x3F407` bit7 判为内部事件/状态标志（不定名外设） |
| [r32_aux_84a1.md](r32_aux_84a1.md) | 6 PASS / 0 FAIL / 2 INFO / 3 STATIC | `[0x84A1]` 无直接立即数 ROM 写者（唯一引用读者 `0x1A3656`），自然末态 0；清零 `D300_COLD_RESET` memset + `PC=0x403AE`；`[0x84A1]==1` 走 `desc+0xC/+0x10` 分支 |
| [r32_static_tables.md](r32_static_tables.md) | 纯静态（无探针、无动态） | A 侧事件码表 `0x0E6CC8` 18 项 handler 全列；B 侧 (key, handler) 表 `0x1CA570..0x1CA768` 64 项（`0x1CA6D0: 0xFD800000→0x17827A`、`0x1CA6D8: 0xFC810000→0x178B92`）；表边界立即数 4 处；候选 walker 段 `0x179270`/`0x178FD8`（调用 `0x175A82`，未闭环） |

## Round 33 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r33_task8_ad5ea.md](r33_task8_ad5ea.md) | 14 PASS / 0 FAIL / 6 INFO / 1 STATIC | `0x0ACC84 ldi R12=0xAD5EA`→`0x0ACC88 call:d R12`；helper `0x0AD5EA` 立即数集不含 `0x41A56`（不负责清 bit3）；R31 工件未监控该两 PC（命中 0）；第二遍 bit3 未清＝gate1→gate2 区间无固件清位站点 |
| [r33_dev700_walker.md](r33_dev700_walker.md) | 10 PASS / 0 FAIL / 4 INFO / 4 STATIC | 段 #1 `0x17926C..0x1792EB` 步长 8（表首 `0x1CA570`）、`0x1792DC call r0` 候选分派点（key/handler 槽未闭环）；段 #2 `0x178FD2..0x17905B` 步长 0xC（邻表）；`proven_walker=false`；两段 PC 未被 R31 监控 |
| [r33_aux_84a1_cf.md](r33_aux_84a1_cf.md) | 7 PASS / 0 FAIL / 8 INFO / 2 STATIC | poke `84A0:0001` @ `0x1A3656`（10,417,495 步未截断）：走 `==1` 分支（`0x1A3662/666/668` 各 1）；aux 仍未武装/GO，器件状态 0x2C/0x80 不变 |

## Round 34 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r34_aux_downstream.md](r34_aux_downstream.md) | 8 PASS / 0 FAIL / 14 INFO / 2 STATIC | poke `84A0:0001` @ `0x1A3656`（11,029,506 步未截断）：链站点唯一未达 `0x1A3898`（desc 写函数入口），调控门 `0x1A1B9A cmp r0,#1` / `0x1A1B9C bne:d`（字段 `[r10]`，`r10=r4+0x8400`）；aux 仍 arm=0/go=0、器件状态 0x2C/0x80 不变 |
| [r34_task8_ad430.md](r34_task8_ad430.md) | 20 PASS / 0 FAIL / 5 INFO / 2 STATIC | 回放 R31 repro_base：`0x0AD442`（func `0x0AD430` 入口无条件 `borl #0xC`）三遍各 1 笔，首遍 15,240,339 被 poke `0x0ACC84` 清、第二遍 27,340,602 保留；gate1→gate2 无其他固件写 `0x41A56`；`0x0AD430` 经 `0x0AD67C` 注册入槽 `0x3F040`，间接派发站点未定位 |
| [r34_dev700_walker_dyn.md](r34_dev700_walker_dyn.md) | 2 PASS / 0 FAIL / 16 INFO / 3 STATIC | 自然启动 14,997,492 步未截断：两段候选 walker（段 #1 `0x17926C..0x1792EB`、段 #2 `0x178FD2..0x17905B`）监控点全 0 命中；表项 `0x1CA768`（key `0xFCFF0000`）handler 槽 `0x17926C`；gdbstub 无 FR 寄存器视图，r0 不可读 |

## Round 35 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r35_aux_gate.md](r35_aux_gate.md) | 5 PASS / 0 FAIL / 8 INFO / 3 STATIC | poke `84A0:0001` @ `0x1A3656`（10,635,038 步未截断）：守卫 `0x1A1B98 ldub r0,[r10]`/`0x1A1B9A cmp r0,#1`/`0x1A1B9C bne:d`；poke 唯一翻写 `0x84A1`（自然 0→poke 1），poke 例 `0x1A3898`=0、自然例 9/9 全达；reglog 槽位错位致绝对地址为候选反推 |
| [r35_slot3f040.md](r35_slot3f040.md) | 10 PASS / 0 FAIL / 4 INFO / 1 STATIC | 回放 R31 工件：槽 `0x3F040` 写者 3 处（`0x0AD69C` 注册、`0x0AD6EA`/`0x0AD6FE` 清槽）、读者 `0x080B8C/0x080B92`、读槽后间接派发唯一候选 `0x080B94 call @R0`；R31 watch 不含该槽，动态未钉死 |
| [r35_walker_table.md](r35_walker_table.md) | 14 PASS / 0 FAIL / 2 INFO / 6 STATIC | 表 `0x1CA570..0x1CA770` 为 B 镜像内联只读常量（无运行期 guest 填充者）；表基址 `ldi:32` 仅 `0x1792A8`/`0x178FE4` 两个读取遍历者；`0x17926C` 除表槽 `0x1CA76C` 外无其他引用 |

## Round 36 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r36_aux_guard.md](r36_aux_guard.md) | 8 PASS / 0 FAIL / 8 INFO / 3 STATIC | **更正 R35-A**：reglog 解析 off-by-one（`ps` 当 r0）修正后 reader `0x1A1B98` 有效地址 = `r13+r10` = `0x8424`、字节 `0x01`（10,509,314 步 poke 例未截断）；`0x84A1` 只是 poke 激励副作用；`0x84B4/0x84BC` 均 00 |
| [r36_dispatch_entry.md](r36_dispatch_entry.md) | 15 PASS / 0 FAIL / 7 INFO / 2 STATIC | 槽 `0x3F040` 派发例程 = vec 0x19 ISR stub 入口 `0x080B78`（A 段 TBR 倒序槽 `0x000FFF98`），`0x080B94 call @R0`；repro_base vec 0x19 受理 1139、natural_long 0；硅级触发源未闭环 |
| [r36_proto4184a.md](r36_proto4184a.md) | 5 PASS / 0 FAIL / 68 INFO / 4 STATIC | 覆盖窗 `0x41848..0x4184F` 静态无可重装为 1 的站点（A 5 站点：`0x0ACE5E` 清零等）；repro_base 高字节全程 00，`0x4184B` 写 01 仅来自 `0x0AD360` 增量 |

## Round 37 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r37_aux_guard_writer.md](r37_aux_guard_writer.md) | 5 PASS / 0 FAIL / 8 INFO / 5 STATIC | 自然启动 1 例（10,826,069 步未截断）：守卫 `0x8424` 自然值 `0x00`（reader 时刻与末态一致；R36-A poke 例 `0x01` 属激励）；直接寻址写站点 A=0/B=0，置 1 写者属静态不可回收类（A 17,854 / B 260,337），遗留 |
| [r37_vec19_stub.md](r37_vec19_stub.md) | 6 PASS / 0 FAIL / 9 INFO / 0 STATIC | 1 例 repro_base 配方（14,999,941 步未截断）：stub `0x080B78`/`0x080B94 call @R0` 命中 0，vec 0x19 受理 0，RLT50 arms/fires=0，槽 `0x3F040`=0；停于首遍 gate1（15,107,153）之前 |
| [r37_proto_window_fullwatch.md](r37_proto_window_fullwatch.md) | 6 PASS / 0 FAIL / 105 INFO / 3 STATIC | 更正 R36-C 异常记录根因（同一次运行尾部真实写；`trace_limit=40,000,000` 门控）；R31 回放澄清 4 字节约为未覆盖；全窗 watch 实跑（14,998,768 步未截断）命中 `0x41849`←`0x0ACFF4`=02、`0x4184E`←`0x0ACE44`=02、`0x4184F`←`0x0ACF2A`=06 |

## Round 38 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r38_vec19_closure.md](r38_vec19_closure.md) | 6 PASS / 0 FAIL / 10 INFO / 0 STATIC | 1 例受控运行（14,999,981 步未截断；`inject-vec 0x19` @1,500,000 + 槽 `0x3F040` 预置 0x0AD430 诊断反事实）：`0x080B78` 进入 314 次，读槽=`0x0AD430`，`0x080B94 call @R0`→`0x0AD430`，`0x0AD442 borl #0xC R8`（`0x41A56` bit8）1 次，`0x0AD4CA ret`→`0x080B96`→`0x080BA4 reti` |
| [r38_proto_byte06.md](r38_proto_byte06.md) | 12 PASS / 0 FAIL / 14 INFO / 8 STATIC | 纯静态+回放（0 例新 QEMU）：`0x0ACF2A stb r0,@(r13,r10)`，r10=`0x4184E`@`0x0ACEF8`、r13=1@`0x0ACF28` → EA=`0x4184F`；写入 `06` 来自 `0x0ACF26 ldub r0,[r4]`（r4=`0x3F5CD`）运行期加载，语义未定 |
| [r38_aux_row_layout.md](r38_aux_row_layout.md) | 11 PASS / 0 FAIL / 1 INFO / 7 STATIC | 纯静态（0 例新 QEMU）：aux 行基址=`0x8400+orig_r4*0x50`（`1A1B10/12/14/1A/1C`），行号取自入口 r9 非 r3；`0x8423/24/25/26` 直接写站点 A=0/B=0，行族邻近站点 B=10 |

## Round 39 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r39_vec19_source.md](r39_vec19_source.md) | 7 PASS / 0 FAIL / 20 INFO / 6 STATIC | 0 例 QEMU：`hw/fr` 18 个 `fr_request_irq` 调用点，唯一默认 raise vec 0x19 的是 RLT50 替身（`nikon_d300.c` line 441/583/1611–1612，默认关）；其余 17 个指向别的 vec，字面量 0x19 直传 0 处；硅级外设身份不能闭环 |
| [r39_byte06_src.md](r39_byte06_src.md) | 11 PASS / 0 FAIL / 15 INFO / 10 STATIC | 0 例 QEMU：`0x3F5CD` 属低 RAM 带 `[0x3F000,0x3F9FF)` 运行期结构；`06` = cmd 0x20 变长帧载荷长度字节；`0x4184F` = TX 描述符长度字段 |
| [r39_aux_fields_rw.md](r39_aux_fields_rw.md) | 11 PASS / 0 FAIL / 1 INFO / 5 STATIC | 0 例 QEMU：填充写者块 `0x1A3C6A..0x1A3CA2`——`0x1A3C8E` 写 `row+0x25=0x30`、`0x1A3C96` 写 `row+0x26=0x20`（守卫 `row+0x41==0`/`row+0x28==1`，静态未动态闭环）；三字节定点读者、`0x8423=0x98` 写者、位段语义未回收 |

## Round 40 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r40_3f5cd_writer.md](r40_3f5cd_writer.md) | 9 PASS / 0 FAIL / 35 INFO / 8 STATIC | 1 例实跑（14,998,761 步未截断、duration 3s 停）+ 静态：`0x3F5CD` 可回收写者 15（10 处写 1/2/3，5 处非立即数候选 `0x08859E`/`0x089CFE`/`0x089E8E`/`0x089F50`/`0x08AEEC`），实跑无变值写；`06` 写者未闭环 |
| [r40_8423_writer.md](r40_8423_writer.md) | 9 PASS / 0 FAIL / 2 INFO / 6 STATIC | 纯静态（0 例新 QEMU）：`0x8423=0x98` 可回收定点写者 A=0/B=0；填充块唯一静态回收调用点 `0x1A221E call:d @r12`（loader `0x1A2218 ldi:32 r12=0x1A3C6C`，条件 `r10≠0` 跳过）；自然进入无直接证据 |
| [r40_slot3f040_vals.md](r40_slot3f040_vals.md) | 13 PASS / 0 FAIL / 12 INFO / 6 STATIC | 纯静态+回放（0 例新 QEMU）：槽 `0x3F040` 无第四处写者；`0x0AD4F4` 经 `0xAD4EC`、`0x0ACAFE` 经 `0xAD20A`/`0xAD53E`/`0xAD548` 经 `0xAD67C` 入槽；R38 回放 R0=`0xAD430`×1、`0xAD4F4`×1、`0xACAFE`×30 |

## Round 41 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r41_3f5cd_candidates.md](r41_3f5cd_candidates.md) | 18 PASS / 0 FAIL / 18 INFO / 13 STATIC | 纯静态+回放（0 例新 QEMU）：`0x3F5CD=06` 五个非立即数候选全为 `stb`（3 loaded 直取 `0x3F4C8`、1 RMW `0x089CFE`、1 computed `0x08859E`），与 TX 读者链无静态/直接 call 相交，既有工件动态命中 0；`06` 写者未闭环 |
| [r41_1a221e_trigger.md](r41_1a221e_trigger.md) | 7 PASS / 0 FAIL / 9 INFO / 4 STATIC | 1 例自然启动（11,042,134 步未截断）：帧 `0x1A1E80` 进入 1 次，`0x1A2214` 处 r10=0 → `0x1A221E call:d @r12`→`0x1A3C6C`，守卫/`0x1A3C8E`/`0x1A3C96` 各 1 次，boot 后 `0x8423=0x98/0x8425=0x30/0x8426=0x20`；填充块自然触发动态闭环 |
| [r41_slot3f040_watch.md](r41_slot3f040_watch.md) | 6 PASS / 0 FAIL / 13 INFO / 2 STATIC | 1 例受控 watch（14,999,919 步未截断，诊断激励/反事实预置）：W1 317 / W2 2 / W3 0 次；写槽 `0xAD430`(预置)→清→`0xAD4F4`→清→`0xACAFE` 反复注册，终值 `0xACAFE`；`0xAD4F4` entry=1、`0xACAFE` entry=316；第四候选仅 boot 同值零化 `0x080516` |

## Round 42 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r42_a_ipc.md](r42_a_ipc.md) | 29 PASS / 0 FAIL / 2 INFO / 9 STATIC | 纯静态+回放（0 例新 QEMU）：描述符表 `0x0E3C5C`（AR→`0x089E6E`、AU→`0x089F0A`）与槽 `0x3F048` 注册/vec `0x1B` 跳板 `0x080BD4`→`0x089CF2` 闭环，`0x08AEEC`∈`0x08AEB0`←`0x08AE78`←`0x08AE2C`；触发 cmd 0x20 写 `06` 仍 OPEN |
| [r42_b_1a2d82.md](r42_b_1a2d82.md) | 8 PASS / 0 FAIL / 6 INFO / 3 STATIC | 纯静态+回放（0 例新 QEMU）：`0x1A2D82` 48 条指令闭环（行基址 `0x8400+ch*0x50`、只读 `+0x3E`/读写 `+0x28`、r4==0 放行填充块）；B 段跨宽度 store 无覆盖 `0x8423` 的写者，`0x8423=0x98` 写者仍 OPEN |
| [r42_c_gate5ab0.md](r42_c_gate5ab0.md) | 25 PASS / 0 FAIL / 7 INFO / 6 STATIC | 纯静态+回放（0 例新 QEMU）：gate5AB0 bit0 置位静态闭环到任务 2 `0x1200AC` 直调 `0x1204AC`/`0x14E6E2`（另候选 `0x21ABC4`/清位 `0x21AB9A`）；`0x1706C4` 测 bit0，自然值 `0x09` 一致；运行期读值/命中待动态补证 |

## Round 43 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r43_triple_static.md](r43_triple_static.md) | 18 PASS / 0 FAIL / 3 INFO / 3 STATIC | 纯静态+回放（0 例新 QEMU）：A 段表 `0x0E3E30` 12 项解码（MA..MO 共用 `0x08AE2C`），表基址/`0x08AEB4` 无字面量引用；B 段 `0x9F58F4A4` 仅 1 处字面量引用 `0x14E624`，`0x50000104` 5 处字面量（`stb 0x7F` 候选 + 4 处条件读）；`0x0ACAFE` 24 条含两 `int #0x40`（`0x0ACB2C`=sys_sta_tsk(8,0)），R41-C 工件 24 PC 含两 trap 站命中 |

## Round 44 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r44_a_bdyn.md](r44_a_bdyn.md) | 7 PASS / 0 FAIL / 5 INFO / 2 STATIC | 1 例 B 自然启动（10,855,765 步未截断）：`0x40250 stb 0x50000104=0x7F` 命中（step 166，reglog+末读 `0x7F`），`0x1204A6` bit1=1 跳过 `0x1204AC`，`0x14E6E2` 因 `0x9F58F4A4=1` 执行；`0x9F58F4A4` 写者 `0x14E6B4`（00→01）+早期同值零化 `0x40384`；`0x17ABA2/0x17AC2E` 命中 0 |
| [r44_bc_static.md](r44_bc_static.md) | 24 PASS / 0 FAIL / 1 INFO / 4 STATIC | 纯静态（0 例新 QEMU）：`0x0E3E30`=`0x0E3C5C` 起 51 项描述符表第 39 项（MA..MO→`0x08AE2C`、SS..qa→`0x08B036..0x08B100`），reader `0x0898AA`/`0x089AD2` 以 `ldi:20 0x0E3C5C` 为基址，`0x08AE2C` 5 调用点均 `call @r12`；A 侧 int #0x40 svc 0xE9→`0x0FEA38`、0xEC→`0x0FEC28`，默认桩 `0x0FE3B8=ret:d`，与 B `0x414C8`/`0x417EC` 同构（不是空桩） |

## Round 45 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r45_a_task8_tcb.md](r45_a_task8_tcb.md) | 11 PASS / 0 FAIL / 10 INFO / 1 STATIC | 1 例 A 侧受控配方 QEMU（`inject-vec 0x19`+槽预置，16M 步截断）：bit7→ref_tsk→sys_sta_tsk(8,0) 返回点 `r12=0` 成功，TCB8 `0x10`→`0x00010004`、`task8_entry 0x0ACC32` +92 步命中 1 次 |
| [r45_bc_static.md](r45_bc_static.md) | 18 PASS / 0 FAIL / 4 STATIC | 纯静态+回放（0 例新 QEMU）：`btsth #4`=bit6 更正；`0x17AB8E`/`0x17AC10` 四相握手且仅 UI 回调 `0x17AC50` state2/3/4 调用，自然启动不触发；`0x14E622` 28 项双 bank 指针表恢复 + flag 缺省初始化，`0x14E6C6` 实读 `0x9F58F4A5`（更正 R44-A 标签） |

## Round 46 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r46_triple_static.md](r46_triple_static.md) | 254 PASS / 0 FAIL / 4 INFO | 纯静态+既有工件回放（0 例新 QEMU）：`0x14E834` 记录头序号写 `u16[0x9F58F4A0+2*arg]`（3 个 sth 写站点）；`0x0AD4F4`/`0x0ACAFE` 函数体与 R41-C/R45-A 回放闭环；gate A `0x17A71A` 六条件与 gate B `0x17A78C` 五条件互补（`0x9F5A0D00+0x3EE=0x9F5A10EE`），状态字 `0x9F59F8B8` 6 处写站点 |

## Round 47 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r47_reconcile_static.md](r47_reconcile_static.md) | 242 PASS / 0 FAIL / 3 INFO / 2 STATIC | 纯静态+既有报告核对（0 例新 QEMU）：`0x120F44` 四条件返回逻辑冻结；D442 bit5 写者复核并纠正 R46（既有 `probe_d442_event22_chain.py` 28/28 自然链 `0x843E→0x15CD3A` 已闭环）；D453 直接字面量写者仅 `0x18C88C`/`0x18C890` 动 bit0，bit6 仍 OPEN；**定位 A106B=2 写者 `0x1644CA`**（`u16[0x9F5B4A98]==0x90F0`→2，否则 1）并补齐 A10EE `0x17D010=1`/`0x199042=0` 分支；`0x14E602` 更正为 flash 记录区编程包装（SDRAM `0x9F58C012`），不是校验算法 |

## Round 48 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r48_b_ipc_poll.md](r48_b_ipc_poll.md) | 59 PASS / 0 FAIL / 2 INFO / 4 STATIC | 静态+2 例 B 侧 QEMU（`d300-b` byte-mode）：交接地址口径 `0x0EE162+0x40000=0x12E162`（入口）/`0x12E16E` 是 `ldi:32 #0x9F58DA85` 立即数起点；全镜像唯一直接 caller `0x12DFBE call:d 0x12E162`；`st=1 0x12F77A→DA83=0x02`，`0x12E1EC c7c←DA84/sum←DA83`；reglog 2 次 + watch 证实 `st=0x14` (`0x12E546`/`0x12FDA6`)→`DA84=0x01 @0x12E140`→`c7c 97→01 @0x12E2F4`→`sum 00→02 @0x12E2FE`→`sum 1A→FF @0x12F848`→最终 `0xFE`；FF 后回 `00` 续发 cmd01 载荷证明 `0x01` 是续帧 poll |

## Round 49 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r49_a_ipc_ack_gate.md](r49_a_ipc_ack_gate.md) | 51 PASS / 0 FAIL / 4 INFO / 1 STATIC | 4 例双机 QEMU（`d300-a`+`d300-b`）：A 侧 `[0x41848]` 初值 2、`0x0AD2E4..F6` 末字节同时累加 `0x4184C/0x41848`、长度门 `count==len+[0x41848]-1`、校验门 `sum==0xFF` 否则 `0x0AD322 |=0x09`；natural `00×9 FE` 使 `reg48 2→0x100`（目标 264 vs count10）跳过校验门、由 RLT50 `0x0AD442 |=0x0C` 触发 `0x02` 重试；subst_ff `2→0x101` 仍 0 命中；11 字节合成 `synth_fe` 命中 `r0=FE`→`0x20→0x29` 重试、`synth_ff` 命中 `r0=FF` 通过并收 cmd01 载荷；补字节反事实因 `0x41952+count` 越界写 `0x41A56`/`0x41A5B` 废弃 |

## Round 50 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r50_spi_duplex.md](r50_spi_duplex.md) | 43 PASS / 0 FAIL / 3 INFO | 3 例双机 QEMU（`nikon_d300.c` 新增默认关 `D300_A_UART3_TX_ANY_RX=1`）：闭环 A↔B 为 1 字节全双工 SPI 移位寄存器（Clock 0 `A->02/B->01`、Clock 9 `A->00/B->[DA81]=00`、Clock 10 `A->00/B->~01=FE` → `0x01+0xFE=0xFF`）；`spi_duplex_ff` 首次、`spi_duplex_pure`（零合成字节）第 2 次自然命中 `0x0AD316 r0=0xFF` 且通过后零 `0x02` 重试；负对照 `neg_no_any_rx` `0x0AD316` 0 命中 |

## Round 51–55 新增（2026-12-26 / 12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| （R51 无新报告，桥接合入 `d300_ab_bridge.py`：`SpiDuplexShiftRegister` + `SpiDuplexBridge`、`--spi-duplex`/`--spi-selftest` 12/12 PASS，见 `docs/progress-log.md`） | — | — |
| [r52_ipc_queue.md](r52_ipc_queue.md) | 24 PASS / 0 FAIL | 纯静态（0 例新 QEMU）：闭环 R50/R51 遗留 —— `0x12E6F8` 是全局通用入队原语（317 直接 call 边 / 170 调用方函数），项 = `0x9F58D508+r4*12`、+9 flags `0x80` 在队/`0x40` 重发；`0x12E674` 仅 1 调用边 `0x12DFFE`（属 `0x12DFA2`），按 `[DA82]` 出队、带 `0x40` 重入队否则 `0x9F58D858` 回调；状态机解释 `cmd 0x02` 后 0x01 重发；`cmd 0x07` 缓冲 `0x9F58D475`/函数 `0x12E8E2`，`r4=7` 运行期计算故归属需动态取证 |
| [r53_spi_duplex_live.md](r53_spi_duplex_live.md) | R50 探针 43 PASS / --spi-duplex PASS / gate 71/71 | 真实双机 QEMU（WSL Debian `~/qemu/build-fr/qemu-system-fr`，含 `D300_A_UART3_TX_ANY_RX`）：纠正「本机无 QEMU/编译链」误判（漏查 Debian）；修复 `SpiDuplexBridge` 两处时序 bug（`serve_u3` spi 阶段未记录 `sr.xfers`、`serve_ctr` 第 8 字节就地切 phase 未转发给 A）；修复后 `--spi-duplex` 两种 B 固件均 `b_count=56 xfers=25 cmd02_windows=2`、MISO `01 00×9 FE`，与 R50 一致，闭环 R51/R52 动态遗留 |
| [r54_spi_clock_advance.md](r54_spi_clock_advance.md) | 12 PASS / 0 FAIL | 真实双机 QEMU 无侵入字节流取证：`cmd 0x03+` 断点定位在 A 侧——被动模式延长到 30s 仍只发 2 次完整 `cmd 0x02` 帧（MOSI `02 06 01 11 00 00 00 00 E5 00 00`×2）后停拍，B 侧持续发字节但无 A 时钟；`D300_WATCH` 覆盖 SDRAM 破坏双机时序（B 停 c01）不可用于本场景；新增默认关 `watch_a/watch_b`、`spi_clock_ms`，主动补拍借 `TX_ANY_RX` 打破停拍（`auto_clocks=176`）但 A 仍以 `0x02` 重发、无 `0x03`，确认触发不在 SPI 线本身 |
| [r55_a_cmd_schedule.md](r55_a_cmd_schedule.md) | 28 PASS / 0 FAIL | 静态闭环 A 侧命令号状态机 `0x41A5C` / `0x41A5D` / `0x41A5E` / 命令表 `0x0E6908` / TX DMA `0x0AD658`；改用 QEMU `reglog-on-pc=0x0ACF0C` 无侵入采样（替代破坏时序的 `D300_WATCH`）在真实双机观测组帧 `[0x41A5E]`：被动 `[1,2,2,1]`、主动补拍 `[1,2,2,2,2,2,2,2]` 稳定卡在 2，与 MOSI 恒 `0x02`、无 `0x03` 对应；串起 R49 长度门/校验门重试因果，闭环 R54 遗留第 1 项（`cmd 0x02` 重发=应答未获长度门验收→RLT50 重试，非时钟供给问题） |

