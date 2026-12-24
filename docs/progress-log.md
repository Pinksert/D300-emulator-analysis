# 进展日志（Round 2–Round 20）

> 本文存档自 `README.md` 的“最新进展”一节，保留历轮实证细节与子系统专题摘要；当前状态与入口请见根目录 [`README.md`](../README.md)，未决问题以 [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md) 为准。

## 目录

1. [Round 20（2026-12-24）](#round-202026-12-24)
1. [Round 19（2026-12-24）](#round-192026-12-24)
1. [Round 18（2026-12-24）](#round-182026-12-24)
2. [Round 17（2026-12-24 上午）](#round-172026-12-24-上午)
3. [Round 16（2026-12-24 早间）](#round-162026-12-24-早间)
4. [夜间自动推进总结（2026-12-24 00:00–09:00）](#夜间自动推进总结2026-12-24-00000900)
5. [Round 15（2026-12-24 凌晨）](#round-152026-12-24-凌晨)
6. [Round 14（2026-12-23 夜）](#round-142026-12-23-夜)
7. [Round 13（2026-12-23 夜）](#round-132026-12-23-夜)
8. [Round 12（2026-12-23 晚）](#round-122026-12-23-晚)
9. [Round 11（2026-12-23 晚）](#round-112026-12-23-晚)
10. [Round 10（2026-12-23 晚）](#round-102026-12-23-晚)
11. [Round 9（2026-12-23 晚）](#round-92026-12-23-晚)
12. [Round 8（2026-12-23 晚）](#round-82026-12-23-晚)
13. [Round 7（2026-12-23 晚）](#round-72026-12-23-晚)
14. [Round 6（2026-12-23 晚）](#round-62026-12-23-晚)
15. [Round 5 多路并行推进（2026-12-23 晚）](#round-5-多路并行推进2026-12-23-晚)
16. [Round 4 多路并行推进（2026-12-23 下午）](#round-4-多路并行推进2026-12-23-下午)
17. [Round 3 多路并行推进（2026-12-23 上午）](#round-3-多路并行推进2026-12-23-上午)
18. [Round 2 多路并行推进（2026-12-22 晚）](#round-2-多路并行推进2026-12-22-晚)
19. [固件升级与 Flash 模型](#固件升级与-flash-模型)
20. [显示、DMA 与升级自然入口](#显示dma-与升级自然入口)
21. [A/B 双 CPU IPC 与命令表静态审计](#ab-双-cpu-ipc-与命令表静态审计)
22. [按键与外设](#按键与外设)
23. [断言诚实性审计（2026-12-22）](#断言诚实性审计2026-12-22)
24. [全量验收](#全量验收)

## Round 20（2026-12-24）

- **Task1 flag9 0xE000 / `0x3F15C` 处理器表与派发器闭环（R20-A）**（[`r20_task1_flag9.md`](../results/analysis/r20_task1_flag9.md)，`probe_r20_task1_flag9.py` **23 PASS / 0 FAIL / 89 INFO**，base 17.27M / xfer_both 22.09M 步、上限 80M 未截断）：`0x3F15C` 是 25×4B handler 指针表，Task1 init 经 `0x0AD144` 实际装填（20 个非空、idx 0/18/19/20/23 留空），xfer_both 终态快照与静态装填逐项一致；**唯一派发器 `0x0AD112`** 按命令号 `[0x41A5E]`×12 查命令表 `0xE6908`→handler 索引→表项 call，唯一调用者 `0x0ACC9C`（Task8 入口 `0x0ACC32` 内）。`0x0825BA(0x2000)/0x0825D4(0x4000)` 都在表 idx1 handler `0x82572` 内（`0x41A66/67/68==0xAA` 判据），`0x08231A(0x8000)` 在 `0x417F4` 计数回调 `0x822F2` 内（Task1 init `0x081514` 注册、计数 `0x417F8=8`，事件块 `0x0808A4` 递减到 3 未到 0）；`0x41A66` 无直接写者、帧区引用全在不可达 Task8 RX 簇。任务派发器/表 handler 全 0 命中、Task8 TCB 仍全 0；更早等待点 `0x400` 由 `0x082278` 置位（命中 1），`0x40100` 的 `0x10000/0x100` 瞬时来源未闭环。
- **Task6 `[0x560]` 簇语义与 vec 0x11/0x25 槽位派发复核（R20-B）**（[`r20_flag4_560.md`](../results/analysis/r20_flag4_560.md)，`probe_r20_flag4_560.py` **60 PASS / 0 FAIL / 36 INFO**，base/xfer_on + diag_vec25/diag_vec11 四组最高 20.68M/40M 未截断）：0x560 簇读写集中在 init `0xA81A6/0xA8270` 与回调 `0xA92E8/0xA93AE/0xA9560`，`[0x560]` bit3 仍无固件置位站点；vec 0x11/0x25 为通用槽位派发（槽 0x3F020/0x3F07C，空槽落默认桩 `0x081336`=ret），缺口位 `0x80/0x100/0x200` 站点全在 `0x3F0E4` 状态机 RAM 字节 `0x4561C..0x45627` 门控内、无绕过派发路径；模型无 vec 0x11/0x25 请求源。STUB 诊断（`D300_A_TICK2` 改投 0x25/0x11）打到派发器+已填槽回调（bit3=0 走回退；diag_vec25 的 `0x400` 为未初始化 RAM 比较产物、非自然完成），缺口三位仍全 0；候选低 4K 字节 `0x40/0x41/0x06/0xB0/0xB1/0xBE` 均无 IO 覆盖，无静态依据直接补 MMIO 设备模型。
- **T7 上游 GP 命令帧收帧链闭合（R20-C）**（[`r20_key_flag12.md`](../results/analysis/r20_key_flag12.md)，`probe_r20_key_flag12.py` **42 PASS / 0 FAIL / 260 INFO**，idle 39.83M / press 33.13M / stub_frame 34.20M / stub_byte 35.83M 均 <40M 未截断）：静态闭合 `0x1641C4→0x1641F2→0x16F2F2→0x16426A→0x16F020→0x1642BC(cmd&0xFF00==0x1000)→0x164316→0x16BDA8→表 0x1CA028`（8B/项 18 项），`0x100C→0x167EC0`、`0x1002→0x1646A8`，帧头+6 u16=命令码 `GP+0x62`。既有模型无入口能自然投递 GP 命令帧（SER50/EXPEED 只有 reply 位、FW_PEER 仅 0xD44B、CTR5C socket 属另一 IPC 簇且静态 xref 与 GP 无交叉调用）；stub_frame/stub_byte 对照实测 GP 链 12 站 0 命中、`GP+0x62=0x0000`。断点：①收帧触发源（vec 0x37/0x38 0 受理、信号量 `0x9F59EFB0` 未唤醒、`0x65000000` 状态块未映射读 0）；②`A106B=0x00`（期望 2；直接写者仅 `0x170818→0`、`0x170838→1`，间接写未定位）。T7 四轮恒 WAITING、T19/T22 dormant。
- **辅助 DMA 描述符写者/门控/归属复核（R20-D）**（[`r20_aux_desc2.md`](../results/analysis/r20_aux_desc2.md)，`probe_r20_aux_desc2.py` **8 PASS / 0 FAIL / 23 INFO**，三场景 9.29M/7.10M/5.72M 未截断）：aux3 调用者真正入口 `0x158FE4` 登记在 16B 回调描述符表 `0x1C46C4`（`{0x158FE4, tag 0x980007, argc=8, 0}`，同表 0x1C46A4/B4/D4；游走 `0x13EBE6/0x140932`），不在 `0x1CA080` 0x10xx 命令表；`0x15B720` 无指针引用、`0x142E8C` 仅 0x2003C2（未执行区）；`0x04` 位=帧槽 bit24（`0x132AF4` 掩码 `0x1000000`→`0x4004`/`0x4000`）、aux3 写 `+0x02` 后无回读；`0x1BC804=[0x400F0000,0x401F0000,0x9F3E2B20]`、缓冲 `0x91F56B00` 代码引用 5 站点；三缓冲窗口+邻近缓冲非零字全 0、`0x9E6C4900` len `0x22100` watch 0 条 W、vec 0x27 受理 0、T2/T4 各 1、自然组门控 `0x1A1B08→0x1A0E80` 断；aux3 子系统仍未钉死（保持 INFO）。
- **验证**：本轮未改 QEMU C 源码/未重建（沿用 R18 二进制 34,046,448 B）；新增 4 探针/4 报告/4 产物目录；`audit_assertions.py qemu-fr/tools` **PASS（143 个探针 0 FAIL / 75 条既有 WARN）**；干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` **71 维 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，`gate_r20.log`）。

## Round 19（2026-12-24）

- **Task1 越过 0x534 后的真正等待点（R19-A）**（[`r19_task1_after534.md`](../results/analysis/r19_task1_after534.md)，`probe_r19_task1_after534.py` **21 PASS / 0 FAIL / 119 INFO**，base/xfer524/xfer_both 三组 trace 20.39M/21.52M/22.43M、上限 80M 均未截断）：校正 `0x0CAA9C` 不是循环/等待点而是通用位域解码小函数 `0x0CAA7C` 内分支；`0x0CA83A`（更正 R18 入口 `0x0CA838` 为延迟槽）内 `0x0CA8F2`（30 字节清数组）与 `0x0CAABC`（4 元素扫描）均为有界 RAM 软件循环。**Task1 进入 `wai_flg(9,0xE000,2)`@`0x0815C6`**（返回点 `0x0815C8` 0 命中，TCB `0x459FC` state `0x00100004`、等待掩码 `0xE000`、哨兵 `0x45CB8`=flag9 对象，ROM 表 `0xFE204`）。`0xE000` 三位写者静态定位 `0x08231A set_flg(9,0x8000)`、`0x0825BA set_flg(9,0x2000)`（`0x41A66`=='0xAA' 成立支）、`0x0825D4 set_flg(9,0x4000)`（不成立支），三组命中全 0、帧缓冲 `0x41A66` 全 0、搬运站点 `0x0A1760` 0 命中；**Task8 创建链 `0x0ACB28/0x0ACC12/0x0ACC32` 仍全 0、TCB `0x4699C` 全 0**。未发现新的外设握手位，未改模型/未重建。
- **T7 flag12 位源全表 + 长窗口（R19-B）**（[`r19_key_flag12_src.md`](../results/analysis/r19_key_flag12_src.md)，`probe_r19_key_flag12_src.py` **22 PASS / 0 FAIL / 178 INFO**，idle 39.98M / press 32.87M 步均未截断）：24 个 `set_flg(12, 掩码交集)` 站点（17 外部立即数 + 7 T7 自踢 + 1 reg-mode `0x1680B2`）两轮全 0 命中；112 向量 ISR 体内无任何 `set_flg(12,*)`，不存在比 0x100C handler 更早的 ISR 直连置位路径；GP+0x62 命令码 4 处直接地址引用全为读侧（写入走 `0x16F020` 收帧拷贝帧头+6），QUEUE_A `0x9F58D088` 0 直接 `ldi:32`、QUEUE_B `0x9F58D078` 72 处引用（启发式 2 写）；受理 vec 仅 `0x18/0x3F/0x2C`，`0x2B/0x37/0x38` 0 受理；flag12 位图保持 `0x1`、T7 仍 WAITING、T19/T22 dormant，按 OK 状态不变。
- **Task6 `[0x560]` bit3 与 vec 0x11/0x25 请求源（R19-C）**（[`r19_flag4_560.md`](../results/analysis/r19_flag4_560.md)，`probe_r19_flag4_560.py` **71 PASS / 0 FAIL / 58 INFO**，6 组 trace 11.69M–24.50M 未截断）：`[0x560]` bit3(0x08) 固件/模型均无置位者（固件仅 bit7/bit1 RMW，watch 唯一写 `0xA822E` `00→80`）；模型低 4K `0x000..0xFFF` 为普通零初始化 RAM、`0x550..0x57F` 内 0 个 IO overlay（邻近仅默认关 `0x524/0x534`），`fr_request_irq` 字面量向量仅 `0x1E/0x23/0x24`，**无器件请求 vec 0x11/0x25**；flag4 除 `0x400` 外还缺 `0x100`（`0xA93A6`）与 `0x80/0x200`（`0x3F0E4` 状态机回调）。A 侧向量表基址校正为 `TBR=0xFFC00`（`0xEFC00` 为 B 侧）；6 组 `[0x560]=0x80`、vec 0x11/0x25 受理 0、Task6 仍 WAITING(`0x780`)、flag4 位模式字 0。
- **辅助 DMA 描述符/命令字静态解码（R19-D）**（[`r19_aux_desc.md`](../results/analysis/r19_aux_desc.md)，`probe_r19_aux_desc.py` **6 PASS / 0 FAIL / 13 INFO**）：aux3 `0x150DCE/0x150F66` 与 aux1/2 `0x132986/0x132B4A` 寄存器写入序列逐槽还原为偏移/位宽/来源表（描述符 `+0x04/+0x18/+0x1C/+0x1E`、缓冲指针 `+0x11000/+0x19800/+0x22000`），但源/目的/长度/计数语义角色未归位；命令字 `0x4000`=GO、`0x8000`=武装（在状态槽 +0x06/+0x0A）有静态+模型支持，`0x20/0x80/0x04` 未证、`0x40` 无取值证据；三场景仅启动零写、无武装/GO、描述符 RAM 非零 0、vec 0x27 受理 0（配方 A/B trace 7.51M/7.71M 未截断）。模型仍是写命令即完成零延迟 stub。
- **验证**：本轮未改 QEMU C 源码/未重建（沿用 R18 二进制 34,046,448 B）；新增 4 探针/4 报告/4 产物目录；`audit_assertions.py qemu-fr/tools` **PASS（139 个探针 0 FAIL / 75 条既有 WARN）**；干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` **71 维 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，`gate_r19.log`）。

## Round 18（2026-12-24）

- **A 侧 `0x524/0x534` 握手阻塞放行（R18-A）**（[`r18_task1_xfer.md`](../results/analysis/r18_task1_xfer.md)，`probe_r18_task1_xfer.py` **22 PASS / 0 FAIL / 82 INFO**，base/xfer524/xfer_both 三组只读对照，trace 21.2M/21.1M/25.6M 均未截断）：静态复核 `0x0CE0D6`（间接调用站点 `0x08157E`）与 `0x0CA838` 函数，两者分别对 `[0x524]`/`[0x534]` 执行 `BORL #2` 置 bit1 → `BTSTH #4` 测 bit6 自环，与 `0xAF`/`0x174` 同构；oracle `emu/frbox/dev_xfer.py` 已把 0x524/0x534 列为启动位 `0x02`→完成位 `0x40` 近似模型。在 `qemu-fr/hw/fr/nikon_d300.c` 新增**默认关**同构器件 `D300_A_XFER524=1`/`D300_A_XFER534=1`（1 字节映射 `0x000524`/`0x000534`，写 bit1→读回 bit6，不发中断；标注为模式近似非硅级身份确认），增量重建成功（新二进制 34,046,448 B）。结果：base 复现 `0x0CE136` 轮询 2,027,035 次；`xfer524` 越过 0x524（出口 1、`[0x524]=0x42`）后卡 `0x534` 轮询 2,077,926 次；`xfer_both` 越过 0x534（出口 5）进入 `0x0CA8F2`/`0x0CAABC` 两段软件循环，终态 PC `0x0CAA9C`。**Task8 创建链 `0x0ACB28/0x0ACC12/0x0ACC32` 三组均 0 命中，Task8 TCB `0x4699C` 前 8 字全 0。**
- **Task6 flag4/vec 0x11/0x25 三组复核（R18-B）**（[`r18_flag4_source.md`](../results/analysis/r18_flag4_source.md)，`probe_r18_flag4_source.py` **44 PASS / 0 FAIL / 38 INFO**）：R17 完整环境 + `D300_A_AF=1` 下 base 两组（19.60M/19.60M 步）与 xfer_on 组（+`D300_A_XFER524/534`，23.82M 步）均未截断；vec 0x25/0x11 受理 0、派发器/回调/`set_flg(4,0x400)` 站点 0 命中、Task6 TCB `0x45AD8` state `0x00100004`/wait `0x780`、flag4 位模式字 `0x45C70=0`、`[0x560]=0x80` 全部不变。**R16 的零命中已排除 10M 截断与 AF 阻塞两个伪影**；B 固件 vec 0x25=`0x042AD2` 为显示完成链，与 A 侧不同处理器无关。
- **物理按键链自然启动基线修正（R18-C）**（[`r18_key_flag12.md`](../results/analysis/r18_key_flag12.md)，`probe_r18_key_flag12.py` **23 PASS / 0 FAIL / 120 INFO**）：初版 `D300_CF`+`D300_TIMER_TICK` 组合在 ~191k 步 `reti PC=0` 卡死，单地址 bisect 定位为把内核 RAM 词 `0x68000970` 挂进 `D300_WATCH` 1 字节影子窗口截断早期内核写（已改 GDB 只读快照）。改用推荐自然启动组合（`D300_DISPATCH/EXPEED_PORTS/SER50_IRQ/DUAL60_DEV/DUAL60_STATUS=0x8C`、`D300_KEY=1`、`fr-cpu.tick-every=10000`）重跑 idle/press（12.80M/11.66M 步，未截断）：T7 入口 `0x175192` 命中 1 → `0x175270 twai_flg(12,0xA2A05E1C)` 等待 2 次，TCB `0x68000244` WAITING；T5 入口 `0x12DFAE` 1、WAITING；T19/T22 dormant。T7 窗口内未被唤醒：`0x1756FE`、`0x175714`、`0x1961E0`、starter、T22 八调用者、调度链/`0x167EC0`/`0x1680A6` 全 0 命中；flag12 位图 `0x68000970` 基线=末态 `0x1`（bit5 未置位）；按 OK 状态不变。静态复核 0x100C/0x1002 命令表项与 handler 前置条件，投递者未定位。
- **辅助 DMA 再查（R18-D）**（[`r18_aux_dma.md`](../results/analysis/r18_aux_dma.md)，`probe_r18_aux_dma.py` **8 PASS / 0 FAIL / 21 INFO**，三场景 trace 20.92M/27.14M/11.23M 未截断）：可达性维持 R2（aux3 5 PC 不可达；aux1/2 经 T2/T4 函数级可达）；A 固件对 aux/主 DMA 基址零引用且 `d300-a` 不建 dispdone/aux 设备；B 自然启动 T2/T4 入口各 1 次但下游未走，aux 块无武装/GO 写、描述符 RAM 非零 0、vec 0x27 0 受理、ISR 0 命中；命令字仅部分推断（`0x4000`=GO、`0x20`=保留、`0x80`=子路径，`0x40` 未证）。
- **验证**：本轮修改 `qemu-fr/hw/fr/nikon_d300.c`（仅新增默认关器件）+ 新增 4 探针/4 报告/4 产物目录；`audit_assertions.py qemu-fr/tools` **PASS（135 个探针 0 FAIL / 75 条既有 WARN）**；干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` **71 维 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，`gate_r18.log`）。

## Round 17（2026-12-24 上午）

- **更正 R16 Task1 调度误判 + 定位 AF/0x524 两个阻塞点（R17-A）**（[`r17_task1_resume.md`](../results/analysis/r17_task1_resume.md)，`probe_r17_task1_resume.py` **24 PASS / 0 FAIL / 32 INFO**，`af_off`/`af_on` 两组只读对照，trace 上限 40M、实跑约 2,173/2,253 万步均未截断）：R16 的 `10M trace` 在返回点前截断，其 `0x081492/0x08149A/0x081516/0x0AD144` 全 0 为伪影；长 trace 下两组均命中并证明 Task1 经 `set_flg(3,0x2000)` 唤醒、入优先级 3 就绪队列（哨兵 `0x459A0/0x459A4` 均指 `0x459FC`，TCB `+0/+4` 回指 `0x459A0`）、调度器 `0xFE830..0xFE844` 选中并返回 `0x081492`。新阻塞 #1：`af_off` 时 Task1 在 `0x0DCD2C/30/32` 轮询 `[0xAF]` bit7（约 152 万次无出口）；开启既有默认关器件 `D300_A_AF=1` 后越过，执行到 `0x081534`。新阻塞 #2：`af_on` 进入 `0x0CE0D6` 后 `0x0CE132 BORL #2,@0x524` 置 bit1、`0x0CE134/136` 轮询 `[0x524]` bit6（约 202 万次、出口 0、`[0x524]=0x02`）；`0x524` 为低 4K 普通 RAM，无器件模型，需查手册/外部完成源，证据不足不造 `D300_A_*` 器件。边界：两组 Task8 TCB `0x4699C` 全 0、`0x0ACB28/0x0ACC12/0x0ACC32` 0 命中。未改 QEMU 模型/未重建。审计：`audit_assertions.py qemu-fr/tools` **131 个探针 0 FAIL / 75 条既有 WARN**；干净环境 `env -u QEMU bash qemu-fr/tools/gate_all.sh` **71 维中 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，`gate_r17.log`）。

## Round 16（2026-12-24 早间）

- **Task1 唤醒后未入队根因收敛（R16-A）**（[`r16_task1_sched.md`](../results/analysis/r16_task1_sched.md)，`probe_r16_task1_sched.py` **18 PASS**）：复测链成立（7×vec 0x23 + 7×vec 0x1E → `0x3FF99=0x80` → flag3 `0x2000` → Task1 脱离 WAITING），但 `0x081492/0x08149A/0x081516/0x0AD144/0x0ACB28/0x0ACC12/0x0ACC32` 仍 0 命中；`0x44=1` 请求 13/17 次、vec 0x3F 受理 36 次、调度器入口 11/15 次均被驱动。trace 显示 set_flg 未遍历等待者匹配/入队分支 `0xFED5A..0xFEDAE`，`0xFEFB0` 唤醒段 0 次；Task1 链指针仍为初始槽 `0x459A0`，6 个就绪队列哨兵均自指；候选为 TCB state=0 被调度器视为非就绪/入队分支未走（待内部快照）。
- **返回点门控链与低端端口区普查（R16-B）**（[`r16_task1_gates.md`](../results/analysis/r16_task1_gates.md)，`probe_r16_task1_gates.py` 静态 37 + 动态 11 断言）：逐条核实 `0x08148C..0x08151C` 门控链（`0x3F0EB` bit4/5/6、`0x40009` bit7、辅助表 `0x0817A0/0x0817FC`）及 `0x40000..0x4005F` 引用；自然链下返回点下游 0 命中，块内直接读取字节终态全 0，位语义/设备归属未闭环不命名器件。
- **Task6 两回调槽写者普查（R16-C）**（[`r16_flag4_src.md`](../results/analysis/r16_flag4_src.md)，`probe_r16_flag4_src.py` **48 PASS**）：槽 `0x3F07C`(vec 0x25/`0xA93AE`) 仅 2 写者（`0xA8220`/`0xA82C2`）；槽 `0x3F020`(vec 0x11/`0xA9560`) 6 写者；两回调无 A 段直接 call；`[0x560]` bit3 无低字节置位写者；自然链下 vec 0x25/0x11 受理 0、Task6 仍 WAITING(flag4=0)。
- **验证**：未改 QEMU 模型/未重建；`audit_assertions.py qemu-fr/tools` PASS（130 个探针 0 FAIL、75 WARN）；干净全量 gate **71/71 PASS**（`~/d300work/gate_r16.log`）。

## 夜间自动推进总结（2026-12-24 00:00–09:00）

- **轮次与提交**：Round 3 `e5cfd6d` → R4 `bb326f7` → R5 `8b4b807` → R6 `7f19ae3` → R7 `7656ca4` → R8 `93c958e` → R9 `afbb302` → R10 `0a0a792` → R11 `d4608cf` → R12 `8e42f13` → R13 `451cba8` → R14 `dc688ca` → R15 `79f2c4a` → Round 16 `41e24e1`；全部推送 GitHub `main`。
- **最终闸门**：干净环境 `gate_all.sh` **71 维 71 通过、0 SKIP、0 失败**；`audit_assertions.py` 130 个探针 0 FAIL、75 条既有 WARN。
- **已解决/推进**：Task5 7 轮闭环与 D592 自然 vec 0x1E→set_flg(3)→Task1 唤醒链打通（R12/R13）；Task6 flag4 站点/槽/向量映射与两槽写者普查（R14–R16）；R15-C 更正门控为 `[0x560]` bit3；R16 将 Task1 唤醒后未续跑收敛到内核 set_flg 入队分支未遍历/TCB state=0 候选。
- **遗留**：Task1 唤醒后入队分支匹配条件与调度器内部选队列路径；TCB state=0 语义与 `0x45980` 字段重校；vec 0x11/0x25 真实外设与 `[0x560]` bit3 置位主体；`0x40000..0x4005F` 位语义/归属；§1.2 物理按键 flag12→T19/T22、§1.3 辅助 DMA、SER50 边沿等仍开放（以 KNOWN_ISSUES 为准）。

## Round 15（2026-12-24 凌晨）

- **Task1 被 flag3(0x2000) 唤醒后未续跑（§1.1 动态实证）**（[`r15_task1_ipc.md`](../results/analysis/r15_task1_ipc.md)，`probe_r15_task1_ipc.py` **18 PASS**）：R13 自然链复测成立（7 对 UART1 字节 → 7 次真实 RX IRQ/vec 0x23 + 7 次 `D300_A_D592` 事件/vec 0x1E → `0x3FF99=0x80` → `flag3=0x2000` → Task1 脱离 WAITING），但延长 4s（约 6.4s 虚拟时间）后 `0x081492/0x08149A`、`0x081516`、`0x0AD144`、Task8 站点 `0x0ACB28/0x0ACC12`、Task8 入口 `0x0ACC32` 全部 **0 命中**；Task8 TCB `0x4699C`、协议块 `0x41844..0x4184F`、RX 状态块 `0x41A56..0x41A64`、A→B 位图 `0x3F8C6..0x3F8CF` 仍全 0，无 A 侧 UART3 日志。逐指令 trace 显示 `0x08148C`（`wai_flg` svc 0x40）→ `0xFE3C0` 内核保存/调度链 → idle `0xFE510`：**Task1 唤醒后上下文未再被调度到返回点**（TCB state=0、wait_ref=0x2000）。方法口径：GDB `Z0` 断点在固件映射段会扰动 guest（重复命中、IRQ 全 0），本轮改用 `-global fr-cpu.trace-insn` 逐指令 trace 做 PC 命中统计，GDB 仅 cont + 只读快照。
- **Task6 flag4 静态链补全（R15-A）**（[`r15_flag4_chain.md`](../results/analysis/r15_flag4_chain.md)，`probe_r15_flag4_chain.py` **37 PASS**）：四 bit 的 `set_flg(4,*)` 站点/槽/向量映射——vec `0x11`→`0x0809F0`→槽 `0x3F020`（`0xA9560`，体内无 int、自注销状态迁移回调）；vec `0x23/0x24/0x25/0x26/0x28`→`0x080D8A/0x080DB2/0x080DDA/0x080E02/0x080E2A`→槽 `0x3F074/0x3F078/0x3F07C/0x3F080/0x3F084(88)`；`0x3F0E4` 共享槽 `0xA92E8→0xA9616` 自切换；`0x80`=`A9474/A953E`、`0x100`=`A93A6`、`0x200`=`A9612/A9636/A9652`(+任务路径 `A8158`)、`0x400`=`A93FA/A9444`。`0x45658` 立即数引用仅 3 处（`A6F22` 清零 / `A93BC` / `A989A`），无立即数位操作置位者。
- **A 侧 vec 0x25 事件源边界 + R14 门控归属更正（R15-C）**（[`r15_a_vec25.md`](../results/analysis/r15_a_vec25.md)，`probe_r15_a_vec25.py` **10 PASS**）：`0xA93EA btstl #8` 的地址寄存器是 `r5=0x560`（低 4K MMIO），门控位是 `[0x560]` bit3（**更正 R14 记的 `0x45658` bit3**）；`0x45658` 是 RAM 状态字节（`r7` 载入，该副本未参与门控）。`0x560` 块固件只配置/清低 nibble/置 bit7，无 mask `0x08` 写者；全 A 段无 B 侧风格高地址 MMIO（`0x4002xxxx/0x4006xxxx/0x500xxxxx...` 0 命中）→ vec 0x25 不是 A 侧显示/DMA 完成中断；槽 0 默认路径 `0x081336` 仅 `ret`。证据不足：不造伪事件/伪寄存器、不加器件模型。
- **模型同步**：把 Round 13 已写入 WSL 构建树但漏提交的 `qemu-fr/hw/fr/nikon_d300.c`（`D300_A_D592` 器件）补提交，repo 与 `/home/poohfch/qemu/hw/fr/` 一致；本轮未新增模型改动、未重建二进制。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（127 个探针文件，75 条既有 WARN 不阻断）；干净 `env -u QEMU bash tools/gate_all.sh` **71 维 71 通过、0 SKIP、0 失败**（`~/d300work/gate_r15.log`）。

## Round 14（2026-12-23 夜）

- **Task6 `flag4=0x780` 置位站点与 vec 0x25 槽 `0x3F07C` 静态定位**（[`r14_flag4_sites.md`](../results/analysis/r14_flag4_sites.md)，`probe_r14_flag4_sites.py` **10 PASS**）：A 侧 `vec 0x25 → 0x080DDA` 读取回调槽 `0x3F07C`；该槽注册为 `0xA93AE`（`0xA8218..0xA8220`），函数在 `0x45658` bit3 成立时执行 `set_flg(4,0x400)`（`0xA93FA`，svc 0xD0；**R15-C 复核更正：门控实为低 4K MMIO `[0x560]` bit3，非 `0x45658`**），开头还会清槽 `0x3F0E4`。同块初始化写槽 `0x3F020=0xA9560`；`0x3F0E4` 状态机由 `0xA92E8` 自切换到 `0xA9616`（含 `0x100` 分支）。Task6 在 `0xA7FC6` 执行 `wai_flg`（AND 掩码 `0x780=0x080|0x100|0x200|0x400`），单站 `0x400` 不足；R13 自然链只置 `flag3`，`flag4=0`，Task6 仍 WAITING。
- **边界**：本轮未改 QEMU 模型，仅静态解码断言；A 侧 vec 0x25 自然事件源与 `0x45658` bit3 置位条件待 Round 15。
- **审计**：`audit_assertions.py qemu-fr/tools` **PASS**（124 个探针文件，75 条 WARN 不阻断）。

## Round 13（2026-12-23 夜）

- **A 侧 `0x592/0x595` 事件器件 + 自然 vec `0x1E` 闭环**（[`r13_d592_natural.md`](../results/analysis/r13_d592_natural.md)，`probe_r13_d592_natural.py` **8 PASS**）：`hw/fr/nikon_d300.c` 新增默认关 `D300_A_D592=1` 小器件（`0x590..0x59F` priority 3），固件写 `0x592|=3` 且置 `0x595` bit4 后 0.2ms 置 `0x595` bit0 并请求 vec `0x1E`（lvl 0x10），清 bit0 撤销。无断点/无 GDB 改写/无 `D300_A_TICK2`，仅 0.2s 间隔送 7 对 UART1 字节：7 次真实 RX IRQ、7 次 vec `0x1E` 受理、7 次重武装（`0x8f=0x0c` 8 次、`0x0f` 7 次）、`0x3FF99=0x80`、`0xA63E2 set_flg(3,0x2000)`、`flag3=0x2000`、Task1 脱离等待（state 0）；Task5 随后回主循环等待（`0x00400004`）。边界：Task6 仍 WAITING flag4 `0x780`（flag4 触发源未由本链产生）。
- 其余开放项（Task6 `set_flg(4)` 槽位、A vec 槽、T7 flag12、辅助 DMA、SER50）维持 R5~R12 口径。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（123 个探针文件，75 条 WARN 不阻断）；干净全量 `env -u QEMU bash tools/gate_all.sh` **71 维中 71 通过、0 SKIP、0 失败**（`gate_r13.log`；`D300_A_D592` 默认关，既有基线不变）。

## Round 12（2026-12-23 晚）

- **Task5 七轮状态机闭环：UART1 重武装在 Task5 侧 + `0xA64EA`/vec `0x1E` 第二等待**（[`r12_uart_cycle7.md`](../results/analysis/r12_uart_cycle7.md)，`probe_r12_uart_rearm.py` **11 PASS**、`probe_r12_cycle7.py` **18 PASS**、`probe_r12_rx_stall.py` **6 PASS**）：RX ISR `0xA6938` 在 `0xA6958` 写 `0x8f=0` 关 RX 使能/清 `rx_pending_irq`；Task5 的 `0xA67C2` 在 `0xA67C6` 写 `0x8f=0x0c`（FCR reset 清 FIFO/pending）、`0xA67E8` 设阈值 2、`0xA67EE/F0 borl #1/#2` 重武装。`0x3FF98` bit0=1 时 `0xA64CC` 调 `0xA64EA`，它在 `0xA652A slp_tsk` 等 vec `0x1E`（ISR `0x080C52` 以 `0x595` bit0 门控槽 `0x3F054=0xA6A1A`→`wup_tsk(5)`），返回后才 `0xA64CE r8++` 并回 `0xA64C6`。受控替身（`D300_A_TICK2` vec `0x1E` + GDB 置 `0x595` bit0）跑通 7 轮：7 次真实 RX IRQ、`0x3FF99=0x80`、`0xA63E2 set_flg(3,0x2000)`、`flag3=0x2000`、T5/T1/T6 均脱离 WAITING。**边界**：模型缺 `0x592/0x595` 设备与自然 vec `0x1E` 源；纯 UART 流反证仅 1 次 IRQ 卡 `0xA652A`。
- 其它开放项（Task6 `set_flg(4)` 槽位、A vec 槽、T7 flag12、辅助 DMA、SER50）维持 R5~R11 口径；未改 QEMU 模型/闸门脚本。
- **审计**：`audit_assertions.py qemu-fr/tools` **PASS**（122 个探针文件，74 条既有/新增 WARN 不阻断）。
- **闸门**：首次干净全量 68/71（`probe_flash_longbusy` LB2、`probe_fw_update_ac50` S5.1、`live_op_selftest` 各失败 1 次，单独复跑分别 13/13、27/27、live-op PASS）；第二次干净全量 **71 维中 71 通过、0 SKIP、0 失败**（`gate_r12_retry.log`）。

## Round 11（2026-12-23 晚）

- **更正 R10：`0x86` 是 UART1 MMIO 寄存器（+6/+7），不是共享 RAM；`0x3FF98` = UART1 接收字节**（[`r11_uart86_rx_byte.md`](../results/analysis/r11_uart86_rx_byte.md)，`probe_r11_uart86_writers.py` **3 PASS** + `probe_r11_odd_state.py` **3 PASS**）：`dmovh @0x86` 读 `regs[6]` 与 RDR `regs[7]`，读 RDR 弹出 rx_buf 下一字节；R10 的 `AA/11/22` 即注入序列字节，GDB 读 0x86 自身也弹出字节。`D300_WATCH=0x86` 0 写是 UART MemoryRegion(priority 2) 遮挡 watch(0)；断点实证 `0xA6804` 写 5（半字 0x0005）、`0xA680A` 写 0。
- 全 `0x55` 流下 `0x3FF98=0x55`、`0x3FE64=0x0055`（bit0=1），但 `0x3FF99=0`、flag3=0：`0xA64D8 blt rel9=246` 按 `sx(..,8)=-10` 跳回 `0xA64C6`（再次等待），需同一 `0xA64BC` 调用内 7 次唤醒且每次 bit0=1 才置 bit7；单次 UART 注入只发 1 次 RX IRQ（`rx_pending_irq` 未重武装），故不足 7 轮。
- Task6 `set_flg(4)` 槽位（`0x3F0E4` 共享槽 `A92E8↔A9616`、`0x3F07C=A93AE`、`0x3F020=A9560`）与其他开放项维持 R5~R10 口径；未改模型/闸门脚本。

## Round 10（2026-12-23 晚）

- **`0x3FF98` 是直接页 `0x86` 的状态影子；`0xA6938` 只做还原**（[`r10_status_shadow.md`](../results/analysis/r10_status_shadow.md)，`probe_r10_handler_bp.py` **7 PASS** + `probe_r10_watch_src.py` **PASS**）：handler `dmovh @0x86→r13`，两次 `mov→r0` 后 `0xA694A stb` 把低字节写入 `0x3FF98`；断点见入口 `0x86=0x00AA`，写入源 `r0==r13`，门现场 `0x3FF98` 可为 `0xAA`(bit0=0) 或 `0x11`(bit0=1)。`D300_WATCH=0x86` 在 A 侧 boot+UART1 **0 写**，但停点间值变化（AA→22→33）→ `0x86` 由异步/另一 CPU(B) 共享状态更新，写者待追。
- **门条件修正**：`0xA64C8` bit0=1 时 `call 0xA64EA`、`r8++`，`0xA64D6 cmp r8,7; blt → 0xA64C8` 回环；只有 **bit0 连续 7 次为 1（r8>=7）** 才落到 `0xA64E2 borh#8` 置 `0x3FF99` bit7。本次 bit0=1 时 r8=1 仍不够，flags=0/T5 WAITING。
- **`0x3FF98↔0x86` 保存/还原对**：`0xA6530` 在 `0xA658E` 写 1 到 `0x86`，`0xA6590/94` 把 `*(u8*)0x3FF98` 存回 `0x86`；`0x86` 其余写者全在 Task5/状态机（`0xA68C0/6/CC/E6/0xA699C/0xA69EA/0xA6A06/0x0F875C`）。
- **Task6 `set_flg(4)` 站点槽位**：`0xA93A6`→`0xA92E8`@`0x3F0E4`（`0xA7F82`）；`0xA9636`→`0xA9616`@`0x3F0E4`（`0xA80F0`，`0xA9320` 自切换）；`0xA9652`→`0xA963A`（`0xA8108`+r11）；`0xA9612`→`0xA95F2`（`0xA8F72`）；`0xA93FA`→`0xA93AE`@`0x3F07C`（`0xA8220`）；`0xA9474/0xA953E`→`0xA944C`；`0xA9444`→`0xA9402`；`0xA9560`→`0x3F020`（`0xA8222`）。
- 其它开放项（A vec 槽、T7、辅助 DMA、SER50）维持 R5~R9 口径；未改 QEMU 模型/闸门脚本。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（116 个探针文件，63 条既有 WARN）；`env -u QEMU bash tools/gate_all.sh` 本轮 **69/71**（并行负载下 `整体0x17AC50任务上下文` S5.1 与 `Spansion升级故障/掉电注入` test1 各偶发 1 次失败）；单独复跑 `probe_fw_update_ac50.py` **27/27 PASS**、`probe_fw_update_faults.py --flash-profile spansion_gl064a` **5/5 PASS**，未见模型回归。

## Round 9（2026-12-23 晚）

- **定位 Task5 正常完成门 `0x3FF98` bit0 → `0x3FF99` bit7 → `set_flg(3)`**（[`r9_task5_gate.md`](../results/analysis/r9_task5_gate.md)，`probe_r9_task5_gate.py` **11 PASS**）：`0xA638C btsth u4=8` 测 `0x3FF99` bit7，为 0 跳过 `set_flg(3)`；置 bit7 唯一点 `0xA64E2 borh u4=8`，但需 `0xA64C8 btstl u4=1` 测 `0x3FF98` bit0=1。`D300_WATCH` 实证 `0x3FF98` 由 `0xA694A` 写 `00→AA`、`0x3FF99` 由 `0xA6700 borh#2` 写 `00→20`，无 `0xA64E2` 写；bit0=0 使 `set_flg(3)` 分支不可达。
- 已确认 `0x3F07C=0x0A93AE` 即含 `0xA93FA set_flg(4,0x400)` 的回调函数入口；Task6 其余 `set_flg(4)` 站点调用者/槽位留待下一轮。
- 其它开放项（A vec 槽、T7、辅助 DMA、SER50）维持 R5~R8 口径；未改 QEMU 模型/闸门脚本。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（114 个探针文件，60 条既有 WARN）；`env -u QEMU bash tools/gate_all.sh` **71 维中 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，日志 `~/d300work/gate_r9.log`）。

## Round 8（2026-12-23 晚）

- **断点实证 vec 0x23→wup_tsk(5) 链，修正 R7 槽值假设**（[`r8_wup_bp.md`](../results/analysis/r8_wup_bp.md)，`probe_r8_wup_bp.py` **9 PASS + 2 INFO**）：Z0 断点依次命中 `0x080D8A`→`0x0A6960`；ISR 停点时槽 `0x3F074=0x000A6938`（非 R7 的 `0x000A687A`，后者为唤醒后重注册值）；`0x0A6938` 路径无条件执行到 `wup_tsk(5)@0xA6960`，R7「槽指 0xA687A 且被 0xA6892 btstl 挡住」不适用已撤回。
- Task5 被唤醒后返回 `0x0A6812→0x0A64C8`，该处 `btstl` 检查 `0x3FF98` bit0（终值 `0xAA`，bit0=0；`0x3FF99=0x20`，R7 候选 bit7 未出现），随后回环/重注册并再次等待；`set_flg(3)` 两站点未命中、`0x45C60=0`；T5/T1/T6 仍 WAITING（T1 0x2000、T6 0x780）、flag4=0、PC `0xFE510`。下一步追 `0x3FF98=0xAA` 各 bit 语义/写入者与 `0xA64C8` 正常完成分支。
- 其它开放项（A vec 槽、T7、辅助 DMA、SER50）维持 R5~R7 口径；未改 QEMU 模型/闸门脚本。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（113 个探针文件无恒真断言，60 条既有/宽捕获 WARN 不阻断）；`env -u QEMU bash tools/gate_all.sh` **71 维中 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，日志 `~/d300work/gate_r8.log`）。

## Round 7（2026-12-23 晚）

- **Task6 `wai_flg(4,0x780)` 与 `wup_tsk(5)` 回调槽定位**（[`r7_task6_callback.md`](../results/analysis/r7_task6_callback.md)，`probe_r7_task6_callback.py` **9 PASS + 1 INFO**）：Task6 等待点 `0x0A7FC6 wai_flg(flag4,mask 0x780,mode2)`，flag4 模式 0；覆盖 0x780 的 `set_flg(4)` 站点 `0xA9474/0xA953E`(bit7)、`0xA93A6`(bit8)、`0xA9612/0xA9636/0xA9652`(bit9)、`0xA93FA/0xA9444`(bit10) trace 全 0。`wup_tsk(5)` 六站点位于共享回调处理函数 `0xA687A/0xA6964`，函数指针注册到槽 `0x3F074`（Task5 路径写 `0xA687A`；相邻 `0x3F07C=0x0A93AE`）；vec 0x23 ISR `0x080D8A` 读槽调用。UART1 RX IRQ 实跑注入 9 字节 → vec 0x23 受理进 `0x080D8A`，但 T5/T6/T1 仍 WAITING、flag3/flag4=0、槽仍 `0xA687A`（`0xA687A` 的 `btstl` 事件位未满足，候选 `0x3FF99` bit7，待断点确认）。
- **其它开放项**：A vec 0x13/14/19/1A 空槽、T7 flag12→T19/T22、辅助 DMA 观测回填、SER50 边界维持 R5/R6 实证口径。未改 QEMU 模型。
- **审计/闸门**：`audit_assertions.py qemu-fr/tools` **PASS**（112 个探针文件无恒真断言，58 条既有 WARN）；`gate_all.sh` 71 维基线未变（本轮未改模型/闸门脚本，沿用 R6 `env -u QEMU` 全绿 71/71 记录）。

## Round 6（2026-12-23 晚）

- **闸门 QEMU 环境依赖修复**：`qemu-fr/tools/gate_all.sh` 入口自动解析 `QEMU`（显式 `$QEMU` → 仓库/源码树 `build-fr/qemu-system-fr` → PATH）并 `export`；`probe_ctr5c_ipc.py` 新增同口径 `_resolve_qemu()` 回退。`env -u QEMU python3 tools/probe_ctr5c_ipc.py` 实跑 **17 PASS 0 FAIL**，不再因缺 `QEMU=qemu-system-fr` 在 PATH 报 FileNotFoundError。
- **Task5 处理链卡点定性**（[`r6_task5_slp.md`](../results/analysis/r6_task5_slp.md)，`probe_r6_task5_wait.py` **10 PASS + 2 INFO**）：Task5 在 `0x0A6810` 执行 `svc 0xDA slp_tsk` 睡眠（推翻 R5「路径超 4M 步」猜测）；TCB `0x45AAC` 状态 `0x00010004`，栈保存 PC `0x0A6812`、返回 `0x0A64C8`；A 镜像 `wup_tsk(5)` 仅 6 站点 `0x0A68AC/0x0A690E/0x0A6960/0x0A698E/0x0A69D0/0x0A6A2C` 且 trace 命中全 0；Task6（入口 `0x0A6A30`，TCB `0x45AD8`）运行 1 次后阻塞于 `wai_flg` 掩码 `0x780`；Task1 仍等 flag3 `0x2000`、`0x45C60=0`、终态 idle `0xFE510`。未改 QEMU 源码。
- **其它开放项**：A 侧 vec 0x13/14/19/1A 空槽（注册依赖 Task8/Task1 准入）、T7 flag12→T19/T22、辅助 DMA 观测回填（P3）、SER50 `EDGE_MS` 竞态边界均维持 R5 实证口径，R6 无新伪结论。
- **闸门/审计**：`env -u QEMU bash tools/gate_all.sh` 实跑 **71 维中 71 通过、0 SKIP、0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`，日志 `~/d300work/gate_r6.log`，含 `B-CPU IPC帧口/逐字节RX` 正常通过）；`audit_assertions.py qemu-fr/tools` **PASS**（111 个探针文件无恒真断言，58 条既有 WARN）。

## Round 5 多路并行推进（2026-12-23 晚）

> 动态验证统一在本地 Windows 的 WSL 用既有构建 `/home/poohfch/qemu/build-fr/qemu-system-fr` 实跑，**未重新下载或从零编译 QEMU**；QEMU 模型代码未改（仍为 Round 4 构建）。
- **A 侧 flag3 门控下移**（[`r5_a_flag3.md`](../results/analysis/r5_a_flag3.md)，`probe_r5_a_flag3.py` **18 PASS + INFO**）：静态定位 flag3 对象 `0x45C58`、位模式字 `0x45C60`、`set_flg(3,…)` 全镜像仅 `0x0A63AC/0x0A63E2`（Task 5 循环体，写运行时半字 `[0x3FE56]`）。动态 3.0s/约 4.0M 步（`D300_A_ADC=1 D300_A_TICK=1 D300_TIMER_VEC=0x2B D300_TIMER_MS=2 D300_A_DISPATCH=1`）：Task1 入口 `0x08133A` 命中 1 → 投递点 `0x08179C snd_msg(1)` 命中 1 → `wai_flg(3,0x2000)` 阻塞；Task5 入口 `0x0A62FE` 命中 1 → `rcv_msg` `0x0A6324` 阻塞后收到消息唤醒 → 缓冲 `0x3FE56=0x2000` → 越过 `0x0A6358 wai_flg(2,0x4000)` 进入处理链 `0x0A64BC→0x0A67C2`（svc 0xD8）。**新卡点**：该处理链 3s 内未返回，`set_flg(3)` 命中 0、`0x45C60` 终态 0、Task1 TCB 仍 WAITING（链内是否再等其它 flag/sem/外设留待下一轮）。
- **A 侧 vec 0x13/0x14/0x19/0x1A 映射与实跑**（[`r5_a_vec13.md`](../results/analysis/r5_a_vec13.md)，`probe_r5_a_vec13.py` **29 PASS + 54 INFO**）：静态全链 ROM 槽→跳板（`0x080A54/0x080A86/0x080B78/0x080BA6`）→回调槽 `0x3F028/2C/40/44`→助手 `0x0AD58E/0x0AD67C`→端口 `0x41/0x43/0x56/0x57`→回调 `0x0ACBDA/0x0ACAFE`，ICR `0x443/0x444/0x449/0x44A`；模型 `D300_TIMER_VEC` 无白名单但端口未映射。动态（`D300_A_TICK=1` + `D300_TIMER_VEC=0x13/0x14/0x19/0x1A`，1.5s）：四向量均受理约 1290~1306 次、跳板命中 219~225 次、均落默认桩 `0x081336` 同次数，回调/槽全 0，终态回 idle；`neg_off`/`nat_2b` 目标 0。`0x14` 在 QEMU 侧亦受理（与 frbox 模型 ICR `0x1F` 屏蔽口径不同，待核对）。
- **T7 flag12→T19/T22 追源**（[`r5_t7_flag12.md`](../results/analysis/r5_t7_flag12.md)，`probe_r5_t7_flag12.py` **12 PASS + 62 INFO**）：静态 `twai_flg(12,0xA2A05E1C,OR=2)` @`0x175270`，flag12 对象 `0x68000968`/位图 `0x68000970`；bit5 唯一立即数写者 `0x1680A6 set_flg(12,0x30)`（命令 `0x100C` 处理器 `0x167EC0`）；T5 不等 flag12；唤醒链 `flag12→T7→0x1756FE→0x175714→0x1961E0→starter 0x19636A→sta_tsk(19)@0x1963AE→0x1963EC`，T22 launcher `0x242B8A` 8 调用者。动态 idle/按 OK：T19/T22 TCB+8 均 `0x10`，T7 入口及全站点命中 0、位图 0、watch 仅内核初始化同值写；R4 转引的 TCB `0x00100004`/位图 1 本场景未复现（已记录差异）。
- **SER50 C61C bit3 校准（结论翻转）**（[`r5_ser50_bit3.md`](../results/analysis/r5_ser50_bit3.md)，`probe_r5_ser50_bit3.py` **9 PASS + 15 INFO**）：核对 R4 归档 `artifacts/r4_ser50_edge/results.json` 本为 C=`0x08`、D=`0x04`，R4 正文「bit3 未置位」系笔误；在既有 `build-fr` 复跑 `probe_r4_ser50_edge.py` 仍 15 PASS。`EDGE_MS=151`（避开 `D300_TIMER_MS=2` tick 整点）下 C：vec 0x1E×1、ISR `0x12D710`、`STS104=0x5F`、`C61C=0x08`；D：vec 0x1F×1、ISR `0x12D7E6`、`STS104=0x6F`、`C61C=0x04`；A 负对照不受理。`EDGE_MS=150` 会出现 tick 同级抢占导致的偶发假阴性。保留边界：STUB 刺激、`C61C` bit5/7/C747/C610 未由器件写出、不声称 flag6 已置位或任务已唤醒。**模型未改**。
- **辅助 DMA 静态修链**（[`r5_aux_dma.md`](../results/analysis/r5_aux_dma.md)，`probe_r5_aux_dma.py` **12 PASS + 16 INFO**）：纠正 R3 口径——`0x1A5436` 实际读 `0x401C0000+0x78`（vec 0x29 ISR）而非 `0x40180000`；`0x40180000..+0x1000` 无引用未映射；`d300_lcd.c` 与 vec 0x27 ISR 位/flag 对齐；aux3 上层链静态仍不可达。动态 5 场景在 Windows WSL 已拉起会话，但观测回填位尚未接线（如实标注，不计入动态证据；报告记 INFO，探针自身 12 PASS 为静态/自洽项）。
- **全量闸门与审计**：`audit_assertions.py qemu-fr/tools` **PASS**（110 个探针文件无恒真断言，58 条既有 WARN）。`gate_all.sh`（`gate_r5.log`）**71 维中 70 通过、1 失败、0 SKIP**：唯一失败为 `B-CPU IPC帧口/逐字节RX`（`probe_ctr5c_ipc.py` 默认 `QEMU=qemu-system-fr`，本次后台启动未导出 `QEMU` 而报 `FileNotFoundError`）；按正确环境 `QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr` 单独复跑该探针 **17 PASS 0 FAIL**，属环境变量问题非回归。`gate_all.sh` 71 维口径不含 5 个 R5 新探针（其动态结果见各报告）。
- **文档**：`KNOWN_ISSUES.md` §一.1/§一.2/§一.3/§一.6 与 §四已追加 Round 5 结论与校准，报告索引升至 **105 篇**。

## Round 4 多路并行推进（2026-12-23 下午）

- **Task 1 调度链纠正与阻塞点**（[`r4_a_task1_chain.md`](../results/analysis/r4_a_task1_chain.md)）：宽窗口 trace 纠正 Round 3 的“11 条指令后回调度器”截断口径——Task 1 实际进入初始化函数 `0x081400` 运行约 2 千步后，在 `sys_wai_flg(flag 3, 掩码 0x2000, mode 2)`（调用点 `0x08148C`）阻塞；TCB 状态字写者内核 PC=`0xFEFE0`，TCB `0x0459FC` 字段（`0x459A0`→`0x45C58` 保存区指针、状态字、等待掩码 0x2000 等）逐字对齐；3.0s/4M 步长观测不再二次进入，下游 `0x082334`/`sta_tsk(1,1)`/Task 8 `0x0ACC32` 仍全 0；根因是模型没有任何事件置位 flag 3 的 `0x2000`（`probe_r4_a_task1_chain.py` 17 PASS + 90 INFO）。
- **A 协议任务 8 创建/唤醒链**（[`r4_a_task8.md`](../results/analysis/r4_a_task8.md)）：5 场景（含 `D300_A_DISPATCH`/`D300_A_TICK2`/UART3 IRQ 对照）下 9 个链上 PC（`0x0ACAFE/0x0ACBDA/0x0ACB28/0x0ACC12/0x0AD1F2/0x0AD4CC/0x0AD4F2/0x0AD28E/0x0ACC32`）命中全 0，`0x41A57`/`0x41A5F`/位图 10B/Task 8 TCB 全 0；静态定位 `0x0ACBDA`→表 `0x3F028/2C` 经 vec `0x13/0x14`、`0x0ACAFE`→表 `0x3F040/44` 经 vec `0x19/0x1A`，`0x0AD28E`→表 `0x3F078` 经 vec `0x24`；**模型缺口**：现有 A 侧模型只驱动 vec `0x2B/0x3F/0x23/0x24`，无旋钮请求 vec `0x13/0x14/0x19/0x1A`，端口 `0x41/0x43`、`0x56/0x57` 未映射；回调表要等 Task 8/初始化链运行后才填充，`D300_A_TICK2=1` 单独使用会复现坏槽跑飞（`probe_r4_a_task8.py` 20 PASS + 90 INFO）。
- **T19/T22 阻塞链上游**（[`r4_t19_chain.md`](../results/analysis/r4_t19_chain.md)）：分发器 `0x12E200/0x12E26C` 不是 ISR 入口，而是 T5 任务 `0x12DFAE`→`0x12DFD0`→`0x12E1EC` 的调用；RX 回填由表项 `0x1BC40C`→`0x12F6BA`（D083 写者 `0x12F77A`）从 D87C 环取帧，D09B bit7 无固件直写；T19 等的是 **flag 16**（不是 sem 0x13），唯一启动链 `T7 0x175192→0x175714→0x1961E0→starter 0x19636A→sta_tsk(19)@0x1963AE→0x1963EC`，T7 前置被 `pol_flg(12,bit5,OR)`/flag12 等待阻塞；两轮实测 T5/T7 各进 1 次后 WAITING，T19/T22 仍 `0x10`（`probe_r4_t19_chain.py` 10 PASS + 130 INFO）。
- **SER50 0x50000104 bit4/bit5 边沿中断模型**（[`r4_ser50_edge.md`](../results/analysis/r4_ser50_edge.md)）：`d300_ser50.c/.h` 新增默认关闭的 `D300_SER50_STS104_IRQ=1`（配 `D300_SER50_STS104_EDGE_BIT=0x10/0x20`、`D300_SER50_STS104_EDGE_MS=<ms>`、`D300_SER50_STS104_LVL=0x08`）：一次性虚拟时钟 STUB 翻转 bit4/bit5 → 上升沿请求 vec `0x1E/0x1F`、下降沿撤销，reset 清电平/挂起/计数并撤销两向量；实测 bit4 → vec 0x1E 受理 1 次、ISR `0x12D710` 命中；bit5 → vec 0x1F 受理 1 次、ISR `0x12D7E6` 命中、`0x9F58C61C=0x04`（bit2）；复位后无残留 IRQ，默认关基线不变（`probe_r4_ser50_edge.py` 15 PASS + 22 INFO）。**边界**：`0x1E` 路径 `C61C` bit3 未稳定复现（INFO），C61C bit5/7/C747/C610 仍未由器件写出，不声称 flag6 置位；STUB 不是自然事件。
- **全量闸门**：Round 4 合入后复跑 `gate_all.sh` **71 维 71 通过、0 SKIP、0 失败、0 KNOWN-FLAKY**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；本机含 `ctx_*.raw` 夹具，`多上下文真实屏幕` 实测通过）；`audit_assertions.py` PASS（105 个探针文件无恒真断言，58 条既有 WARN 不阻断）。

## Round 3 多路并行推进（2026-12-23 上午）

- **A 侧调度请求建模**（[`r3_a_dispatch.md`](../results/analysis/r3_a_dispatch.md)）：`d300_a_init` 新增默认关闭的 `D300_A_DISPATCH=1`（0x44 请求 + 0x3F4/0x3FC 优先级编码器，与 B 侧共用 `d300_disp.c`）；自然运行下 vec 0x3F 受理 0→7 次、Task 1 入口 `0x08133A` 首次命中（R4 宽窗口已纠正：并非 11 条指令即返回，而是运行约 2 千步后在 `wai_flg(flag3,0x2000)` 阻塞，见 Round 4），但 `0x082334`/`sta_tsk`/Task 8 `0x0ACC32` 仍 0 命中、Task 1 TCB 仍 WAITING、无跑飞；诊断注入 `0x3F40C=0x02 + 0x045A04=0x10` 只到目标槽位，不冒充自然启动（`probe_r3_a_dispatch.py` 13 PASS + 46 INFO）。
- **A 任务 1 入口静态闭环**（[`r3_a_task1_entry.md`](../results/analysis/r3_a_task1_entry.md)）：`0x083B78` 唯一静态入口为 `0x083ABE` rel12 `call`（函数 `0x083A72`），可达链 `0x08133A → 0x0813E8 → 0x083A72 → 0x083ABE → 0x083B78`；`0x3F40C` bit1 静态确认 4 处写者（含新补 `0x0819E2` 待动态复核）；`0x3F8C6..0x3F8CF` 79 处引用分类为 42 RMW 写 / 27 读测 / 10 其他、14 个函数簇，首位写者的外部触发源仍未闭环。
- **B 侧 flag6 生产端**（[`r3_b_flag6.md`](../results/analysis/r3_b_flag6.md)）：7 个等待任务全阻塞在 flag6；`vec 0x1E/0x1F/0x27` 受理为 0；`0x9F58C61C` bit5/bit7 在 ROM 内无写点（外部应答通道未建模）；`d300_ser50.c` 只走默认 `irq_vec 0x2C`、无 `0x50000104` bit4/5 边沿检测与 vec 0x1E/0x1F 请求出口（`probe_r3_b_flag6.py` 3 PASS + 15 INFO）。
- **按键 T19/T22 门控**（[`r3_key_gate.md`](../results/analysis/r3_key_gate.md)）：校准 `0x137EB0` 极性为 `bne`（A0284 bit7=1 才进 launcher）；T22 8 处调用者条件逐一拆出且全部未走到；T19 的 `0x120322` 后是 `wai_sem/sig_sem(0x13)` 对而非启动站点，tid 0x13 的直接 `sta_tsk/wup_tsk` 未定位；cmd 0x31 到达 B 也只能翻 D09B/置 flag3 bit22、翻不动 A0284（`probe_r3_key_gate.py` 6 PASS + 67 INFO）。
- **B 侧 dormant 启动站点清单**（[`r3_dormant_sites.md`](../results/analysis/r3_dormant_sites.md)）：11 个 dormant 仍全 0x10；补全 T8/T18/T19/T22/T23/T24/T25 的字面量 `sta_tsk` 站点；T12–T15 由表驱动启动器 `0x130B2C`（ROM 表 `0x1BD070=[12,13]`、`0x1BD068=[14,15]`）批量拉起；T24 入队链 `0x198670→0x1987F6→0x198892→0x19894E→0x198B88` 卡在首层门控（`probe_r3_dormant_sites.py` 4 PASS + 49 INFO）。
- **全量闸门**：Round 3 合入后复跑 `gate_all.sh` **71 维 71 通过、0 SKIP、0 失败、0 KNOWN-FLAKY**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；本机含 `ctx_*.raw` 夹具，`多上下文真实屏幕` 实测通过）；`audit_assertions.py` PASS（101 个探针文件无恒真断言，58 条既有 WARN 不阻断）。

## Round 2 多路并行推进（2026-12-22 晚）

- **A↔B IPC**（[`d300_ab_ipc_round2.md`](../results/analysis/d300_ab_ipc_round2.md)）：CTR5C 逐字节 TX 端到端断言补齐（`probe_ctr5c_ipc.py` 17/17，含 0x5A/0xA5 正负对照）；A 协议任务 `0x0ACC32` 定位为 ROM 任务 8（TCB `0x4699C`，RX ISR 帧完成 `sys_wup_tsk(8)`），运行时未被创建，上游 `0xACC00` 的 `sys_sta_tsk(8,0)` 调度者未定位；`bridge --byte-mode` 仍诚实 rc=2。
- **按键导航 R3**（[`key_physical_nav_r3.md`](../results/analysis/key_physical_nav_r3.md)）：阻塞收敛到状态机 A 入口 `ref_tsk` 闸（T19/T22 TCB+8=0x10 dormant）；`d300_watch` 支持多地址+PC；四门控字节无非零写，T19 启动器被 `0x9F58D09B & 0x80` 闸挡（`probe_key_nav3.py` 5 PASS + 19 INFO）。
- **辅助 DMA R2**（[`aux_dma_round2.md`](../results/analysis/aux_dma_round2.md)）：aux3 链静态不可达、aux1/2 经任务 2/4 函数级可达，自然路径/事件配方 A/B 仍 0 命中；`probe_aux_dma_round2.py` 5 PASS + 21 INFO。
- **SER50 位时序**（[`ser50_baud_timing.md`](../results/analysis/ser50_baud_timing.md)）：默认关的模型级位时序层（busy/empty 边沿、按位计数、虚拟时钟帧时间戳、停滞看门狗），`probe_ser50_baud_timing.py` 8/8 PASS；仍非脱离客户机 CLK 的自主逐位波形。
- **Flash/升级 R2**（[`flash_upgrade_round2.md`](../results/analysis/flash_upgrade_round2.md)）：失败路径无记录落盘/无回拷 6/6、长忙虚拟时钟 13/13、CIS tuple 0x22 边界复核。
- **RealOS 29 任务**（[`natural_boot_tasks_round2.md`](../results/analysis/natural_boot_tasks_round2.md)）：11 个 dormant 任务逐项溯源；`probe_natural_boot_tasks.py` 9 PASS/0 FAIL。
- **边界审计**（[`boundary_audit_round2.md`](../results/analysis/boundary_audit_round2.md)）：`audit_assertions.py` 增强 + 负/正对照自测；`audit_boundaries.py` 清点 106 个 `D300_*` 设备变量（8 个未文档化设备夹具）；`gate_all.sh` 扩到 **70 维 + 1 KNOWN-FLAKY**。

## 固件升级与 Flash 模型

- **整颗 8MB flash 模型**：`d300_flash`（`D300_FLASH=1`）覆盖 `0x40000..0x840000`（低 7MB 固件区 + 上 1MB 记录区共享同一命令状态机）；`D300_FLASH_IMG` 8MB 持久化（旧 7MB 镜像自动迁移补 `0xFF`）；`D300_FLASH_BOOT=1` 不传 `-bios` 直接从 8MB 镜像冷启动。
- **无替身整体跑通固件升级**（`probe_fw_update_ac50.py` **27/27 PASS**）：在真实 UI 任务 7 上下文整体执行 `0x17AC50`（不修改任何 ROM 代码）；`0x1203CC` 记录区落盘（`0x740000/0x750000` 记录块 + `0x760000/0x770000` `aa55` 索引表）→ `0x14E614` 主升级，停在 `0x9F58BF88`，8MB 镜像低 7MB 逐字节等于修改版源（`Ver.1.13`，CRC `0xd3a6`）。详见 [`fw_update_ac50_context.md`](../results/analysis/fw_update_ac50_context.md)。
- **Spansion S29GL064A90BFIR3 器件 profile（默认关）**（`probe_flash_model.py` **98/98 PASS**，含 O1–O22）：`D300_FLASH_PROFILE=spansion_gl064a` 对齐实板丝印 `GL64A90BFIR3`（R3 top boot）——读 ID `0001/227E/2210/2201`（32 位 `0x0001227E`，固件 `0x00BF0000` 判断为假）、Spansion CFI 表、x16 字地址解锁 `555h/2AAh`（A11+ Don't care，低 11 位掩码 `0x7FF`；SST 字节地址 `0xAAAA/0x5554` 别名等价）、`0x30` 扇区擦除（127×64KB + 顶部 8×8KB boot 扇区按地址对齐）、`0x10` 整片擦除、`0x98` 单周期 CFI / 仅 `0xF0` 退出，SST 扩展（`0xB0/0x50/0x60/0x70`）忽略；`D300_FLASH_TIMING_PROFILE=spansion`（0.5s/0.5s/64s/60us，器件 profile + TIMING 自动选用，显式 `datasheet`/`*_US` 仍覆盖）。详见 [`spansion_flash_alignment.md`](../results/analysis/spansion_flash_alignment.md)。
- **Spansion profile 固件升级实跑**（`probe_fw_update_full.py --flash-profile spansion_gl064a` **15 项 PASS**；`probe_fw_update_ac50.py --flash-profile spansion_gl064a` **28/28 PASS**）：不设 `--flash-profile` 时输出与原 SST 路径逐字不变；既有 flash 模型无需改动——固件读 ID 得 `0x0001227E` 判假后转 `0x40AAA/0x40554` 通用解锁分支（store 来源 PC `0x9F58C196`、`0x9F58C27C/296`），记录区按 4×64KB 擦除、主升级 109×64KB，8MB 镜像低 7MB 逐字节等于修改版源、记录块 A/B 各 24100B、ROM 包装未改写。详见 [`spansion_fw_update_run.md`](../results/analysis/spansion_fw_update_run.md)。
- **Spansion 故障/掉电与负路径补全**（`probe_fw_update_faults.py --flash-profile spansion_gl064a` **5/5 PASS**、`probe_fw_update_negative.py --flash-profile spansion_gl064a` **80/80 PASS**；SST 默认回归 5/5、80/80 不变）：擦除失败/写失败/掉电/DQ6 忙时序/CF 读错误注入均按 profile 核对（Spansion 64KB 扇区、升级库 PC 区间、掉电已落盘扇区全 0xFF）；SST 默认断言收紧为擦除失败达 `HALT_PC` 且镜像 diff=0、CF 错须见 `R +0x2007 -> 0x51` 且 `fs=3`。边界：失败上报/回滚路径未建模、datasheet 量级长忙时序端到端未跑。详见 [`spansion_fw_update_faults.md`](../results/analysis/spansion_fw_update_faults.md)。
- **升级链路回归**：全流程 12/12、故障/掉电 5/5、负路径 80/80、Flash 模型 98/98（含 DQ2/DQ3、坏块、datasheet 时序 profile、Spansion profile）；D442 事件 22 自然链 28/28（`D300_CF_CIS22=1`）、物理按键输入线与键码表矩阵 84/84、A-CPU 复位 27/27、UART 7/7。相关报告：[`flash_dq2_dq3_badblock.md`](../results/analysis/flash_dq2_dq3_badblock.md)、[`fw_update_negative_paths.md`](../results/analysis/fw_update_negative_paths.md)、[`d442_event22_chain.md`](../results/analysis/d442_event22_chain.md)。

## 显示、DMA 与升级自然入口

- **vec 0x25/0x27 完成事件自然入口**（`probe_ac50_vec25.py` **33/33 PASS**）：默认关 `D300_DISP_DONE_IRQ=1` 在 `d300_lcd` 建模显示块 `0x40060000` 与 DMA 块 `0x40020000`，真实投递 vec `0x25`（ISR `0x042AD2`）与 vec `0x27`（ISR `0x042C9E`）；UI 动作回调 `0x21CB2C` 自然跑完整条绘制/DMA 链并 call `0x17AC50`，升级停 `0x9F58BF88`，8MB 镜像与记录区落盘。详见 [`ac50_vec25_natural_entry.md`](../results/analysis/ac50_vec25_natural_entry.md)。
- **辅助 DMA 通道写者/读者追踪**（`probe_aux_dma_writers.py` **13 PASS + 2 条观测 INFO**；D 段为真实 `+0x06/+0x02` 序列断言）：vec 0x27 ISR `0x042C9E` 的读者/W1C 语义与模型一致；启动复位 `0x120CD4` 两轮零写已留痕；定位 aux3 `0x400B0000` 真实配置函数 `0x150DCE`（调用者 `0x158FE6`/`0x15B720`）与 `0x150F66`（`0x141F38←0x142E8C`），序列 `+0x06=0x8080` → `+0x02=0x4020/0x40A0` → `wai_flg(6,0x20000,2)` → 完成后 `+0x02=0x20`；v8 已将 `+0x06/+0x02` 真实序列映射为完成触发（保留 `+0x00` 旧探针回退）；自然启动/升级流程仍未触达（0 命中、三块状态位均 0）。详见 [`aux_dma_writers.md`](../results/analysis/aux_dma_writers.md)。
- **辅助 DMA 语义补全**（`probe_aux_dma_semantics.py` **9 项断言 + 10 条观测 INFO**）：补追 aux1/aux2 经通用通道助手 `0x132986`/`0x132B4A`（基址表 `0x1BC804`）的间接配置链与 aux3 描述符映射（`0x9E6C4900` → `+0x08/+0x0A/+0x10/...`）；确证完成位 aux3 `+0x06` bit `0x0080`、aux1/2 `+0x0A` bit `0x8000`，武装位/命令字位级含义仍属推断；v8 后模型把已确证的 `+0x06` 武装 + `+0x02` GO 写序列映射为零延迟完成触发（保留 `+0x00` 回退）；自然启动含 CF 挂载下 aux3 5 个 PC、aux1/2 5 个 PC reglog 命中仍全 0、描述符 RAM 非零字 0 条。详见 [`aux_dma_semantics.md`](../results/analysis/aux_dma_semantics.md)。
- **屏幕 261 路径 + 完成延迟 + 辅助 DMA 通道（默认关）**：`D300_DISP_DONE_DELAY_US` / `D300_DISP_DMA_DELAY_US` 为虚拟时钟延迟（默认 0 = 原零延迟；忙中重装、写 0 停机取消、复位取消定时器）；`d300_lcd` 增三块共享 vec `0x27` 的辅助 DMA 块（`0x400F0000` +0x0A bit0x8000→flag4 0x100000、`0x401F0000` +0x0A bit0x8000→flag4 0x200000、`0x400B0000` +0x06 bit0x80→flag6 0x20000，地址按 ISR `0x042C9E` 反汇编纠正）。
  - `probe_ac50_screen261.py` **29/29 PASS**：屏 261 回调 `0x248D66` 自然 call `0x17AC50`，停 `0x9F58BF88`。
  - `probe_vec25_delay_dma.py` **56/56 PASS**：500us/100us 延迟整链、`wai_flg` 先阻塞后唤醒顺序、四通道 vec27 各自应答、100ms 忙中重装/停机取消/reset。
  - 详见 [`vec25_delay_aux_screen261.md`](../results/analysis/vec25_delay_aux_screen261.md)。

## A/B 双 CPU IPC 与命令表静态审计

- **B-CPU CTR5C IPC 帧口/逐字节 RX/TX**（`probe_ctr5c_ipc.py` **17/17 PASS**）：`D300_CTR5C_SOCK` 可选 Unix Socket；整帧模式默认 RX 写 `0x9F58D87C`、默认不挂 IRQ；`D300_CTR5C_BYTE_MODE=1`（建议 `D300_EVT=1`）逐字节 RX FIFO 喂 `d300_evt_set_rx_byte()`，默认 vec `0x1B`（`0xEFF90 -> 0x12FDB4`），1ms 虚拟定时器轮询、ISR 写 `+0x00=0` 清 in-flight 后 200us 喂下一字节；EVT 新增独立 RX/TX 锁存（`d300_evt_is_registered`/`set_rx_byte`/`get_tx_byte`）。探针含整帧 TX/RX、负对照、向量表、原生 `0x12FDB4` 状态机 3 例、byte-mode RX→EVT `0x60/0x61` 3 例、逐字节 TX 端到端两例（guest 写 EVT `0x61=0x5A/0xA5` + kick `+0x00=0x000B` → socket 实收对应字节，正负对照）；真实 A↔B 固件流量仍未打通（`d300_ab_bridge.py --byte-mode` 返回 rc=2 `INCOMPLETE [NO_REAL_AB_TRAFFIC]`，不算通过）。详见 [`ctr5c_ipc_byte_mode.md`](../results/analysis/ctr5c_ipc_byte_mode.md)、[`d300_ab_ipc_round2.md`](../results/analysis/d300_ab_ipc_round2.md)。
- **A↔B IPC 静态审计**（[`d300_ab_ipc_static_audit.md`](../results/analysis/d300_ab_ipc_static_audit.md)、[`d300_ab_ipc_round2.md`](../results/analysis/d300_ab_ipc_round2.md)）：A-CPU UART3 RX 状态机 `0x0AD28E..0x0AD460` 与组帧/校验 `(0xFF-sum(body))&0xFF`（`0x0ACFA0`）静态定位；B 表 `0x1BC020` 70 项（`0x00..0x45`，16B/项，止于 `0x1BC480`）与 A 表 `0x0E6908` 80 项（`0x00..0x4F`，12B/项，`0x46..0x4F` 空占位）；方向 B→A 24、A→B 41、空/特殊 5 项；完全匹配 **59/70（84.3%）**，差异/特殊 11 项（`0x0a/0x11/0x1f/0x20/0x22/0x23/0x28/0x3a/0x41/0x42/0x44`）。Round 2 追到 A 协议任务 `0x0ACC32` 为 ROM 任务（表指针 `0xFE0E4`、TCB `0x4699C`），RX ISR 帧完成调 `sys_wup_tsk(8)`；运行时 TCB 全零、任务 8 未被创建（上游 `sys_sta_tsk(8,0)` 在 `0xACC00`，调度者未定位），bridge 仍诚实 rc=2。详见 [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md) §1.1。

## 按键与外设

- **物理按键菜单导航链路取证**（`probe_key_nav.py` **18 PASS / 0 FAIL + 15 条观测 INFO**，23 轮自然启动会话）：物理输入线 → 任务 17 主循环 `0x137B12` → `0x138A2C` 打包 → `DEE1/DEA4` 已逐键复算一致（打包 29 次、变化回调 `0x12E6F8` 4 次）；但事件环状态机 `0x137ED4`/`0x1382BE`、入队 `0x138C72`、出队 `0x138CA0`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽全 0、`C=0`、FB0 全零 md5 不变——**尚未观察到界面变化**，阻塞点与后续见报告 [`key_physical_nav.md`](../results/analysis/key_physical_nav.md)。
- **按键导航阻塞溯源**（`probe_key_nav2.py` **15/15 PASS**）：`sem14` 并非对象缺失——boot 循环 `0x408F4` 已建好对象（`self=0x68000708`、空等待队列、count=0），内核 sem 入口 `0x41978` 8 轮命中 0 次（固件未发退出 sem 调用，旧 -17 是局部暂存值）；任务 7 `TCB+0x14=0xA2A05E1C` 是 flag12 等待掩码（waiptn）而非栈数据；事件状态机前门控字节 `C61C/D4DC/9F595AAE` 只读无直接写站点，置位者未定位；按 OK 仍无环推进/界面变化。详见 [`key_physical_nav_r2.md`](../results/analysis/key_physical_nav_r2.md)。
- **按键导航 R3 门控溯源**（`probe_key_nav3.py` **5 PASS + 19 INFO**）：状态机 A 入口两道 `ref_tsk` 闸 `0x13852A`(T19)/`0x13850C`(T22)，运行时 T19/T22 的 `TCB+8=0x00000010`（dormant，对照等待态 `0x00100004`）挡住状态机 A；`d300_watch` 新增多地址监视与 `pc=` 回调，实测四个门控字节 `C61C/D4DC/5AAE/705A` 启动与按键期间无非零写（仅 boot 清零 `0x40384` 与 C61C 清零站点 `0x127174`）；T19 启动器被 `0x9F58D09B & 0x80` 闸挡，上游置位者未定位。详见 [`key_physical_nav_r3.md`](../results/analysis/key_physical_nav_r3.md)。
- **完整按键矩阵**：`0x9F5AF810` 键码表来源闭合到 ROM `0x26F56C`（boot `0x403C2` 复制）；7 根输入线 + 2 位 mode2 与事件字逐位映射，去抖/采样时序已还原；未证实键名明确标“未定”。详见 [`key_matrix_full.md`](../results/analysis/key_matrix_full.md)。

## 断言诚实性审计（2026-12-22）

- **「射箭画靶子」审计**（报告 [`test_tautology_audit.md`](../results/analysis/test_tautology_audit.md)）：`probe_key_nav.py` 原「33 PASS」里 15 条与 `probe_aux_dma_writers.py` 原「9 PASS」里 2 条是 `check(..., True)` 恒真记录，已改为不计入 PASS 的 `INFO` 观测（重跑 18 PASS + 15 INFO / 7 PASS + 2 INFO，v8 后 aux writers 为 13 PASS + 2 INFO）。aux DMA 的 `+0x00` 触发为模型自定入口，D/E 段只算模型自洽 sanity，非固件自然触发验证；Oracle↔QEMU 35/35、UI golden 像素计数、`D300_FW_PEER/D300_FW_DEV/D300_DEV5C`、`D300_CF_CIS22`、`D300_DUAL60_STATUS` 等共模契约/回归基线/替身刺激均已在报告与 README 证据边界中限定。新增 `qemu-fr/tools/audit_assertions.py` 静态防线，对改前两探针能报出全部 6 处恒真断言，并已接入 `gate_all.sh`；R2 新探针初版含 2 处恒真 `check(..., True)`（`probe_aux_dma_semantics.py` B.1 循环 10 次、`probe_key_nav2.py` R2），被审计拦下后已改为 10 条 `INFO` 观测与 `pattern==0x00000001` 硬断言。

## 全量验收

- `qemu-fr/tools/gate_all.sh`：**70 维中 70 通过，0 SKIP，0 失败** + 1 维显式 `KNOWN-FLAKY`（Spansion 故障回归已知非确定，不计通过；含恒真断言审计/自测/夹具边界清点、R2/R3 新探针、负路径、SER50 位时序与 B-CPU CTR5C IPC 帧口/逐字节 RX/TX）。
- 完整记录见 [`docs/cf-fw-update-chain.md`](cf-fw-update-chain.md) §6.8–§6.10、[`qemu-fr/docs/code-review-handover.md`](../qemu-fr/docs/code-review-handover.md) §9.38/§9.39。
