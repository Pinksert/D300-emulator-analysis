# Round 28-A 只读取证：Task8 cmd1 handler 0x082572 全解码 / 0xAA AA AA 来源 / 帧区位图写者 / 第二帧未消费链路

- 日期：2026-12-25（CST）
- 探针：`qemu-fr/tools/probe_r28_task8_cmd1aa.py`（自包含，复用 R27 `probe_r27_task8_cmd1.py` 的 Gdb/base_env/free_port/Hmp 框架与 trace/锚点/reglog/poke/live-cmd-file 写法）
- 证据 JSON：`results/analysis/artifacts/r28_task8_cmd1aa/r28_task8_cmd1aa.json`
- 计数：**PASS=44，FAIL=0，INFO=19**（静态断言计入 PASS；探针未单独输出 STATIC 计数）
- 断言审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 166 个探针文件 **0 FAIL**，WARN 75 条（与 R27 基线一致，本轮新增文件未新增 WARN）
- 本轮边界：只读取证，未修改任何既有 C/H 文件、未重建 QEMU、未做 git 写操作、未改 KNOWN_ISSUES/README/既有报告；仅新建上述 3 个交付文件。

## 0. 边界声明（务必先读）

所有动态结论均来自 QEMU 诊断激励 / 内存反事实：RLT50 替身、TICK2 向量 0x13、手工注入 UART3 帧、poke 直改 RAM 位图、live-cmd-file W8 直写帧缓冲。**不等同自然启动、不等同真机行为**；探针未刷写任何机身固件。0xAA AA AA 的成功路径是经 live-cmd 直写帧缓冲得到的反事实，不代表协议自然成功帧已经观测到。

## 1. 静态取证：cmd1 handler 0x082572 全解码

范围 `0x082572..0x0825DA`（46 条指令），反汇编口径：A3000111.bin 基址 0x80000，TBR 0xFFC00。命令表项（索引 1）：`00 03 1e 01 00 03 f8 fb 00 04 1a 66`，b1=3（比较长度 3）、b3=1（handler 表索引）、p1=0x3F8FB（镜像/状态字）、p2=0x41A66（帧缓冲基址）。

| PC | 指令 | 操作 | 读/写/调用/分支 |
|---|---|---|---|
| 0x082572 | stm1 | 保存被调用者寄存器 | 写栈 |
| 0x082574 | ldi:20 r8=0x3F0EA | 命令状态字 A | 寄存器 |
| 0x082578 | ldi:20 r10=0x3F5D4 | 命令状态字 B | 寄存器 |
| 0x08257C | st r1,[r8] | 保存旧状态字 A | 写 0x3F0EA |
| 0x08257E | bandl #0xD r8 | 状态字 A 清 bit3（保留低 bit0,1,2） | 读改写 0x3F0EA |
| 0x082580 | ldi:8 r4=0 | 参数清零 | 寄存器 |
| 0x082582 | ldi:8 r5=0 | 参数清零 | 寄存器 |
| 0x082584 | ldi:8 r6=0 | 参数清零 | 寄存器 |
| 0x082586 | ldi:20 r9=0x41A66 | 帧缓冲基址 | 寄存器 |
| 0x08258A | ldi:20 r12=0x81858 | 注册/状态回调链目标 | 寄存器 |
| 0x08258E | call r12 | 调注册/状态回调链 0x81858 | **调用** |
| 0x082590 | ldub r0,[r9]（r13=0） | 读帧头第 0 字节 | 读 0x41A66 |
| 0x082592 | ldi:8 r1=0xAA | 比较常量 | 寄存器 |
| 0x082594 | cmp r0,r1 | 与 0xAA 比较 | 读 |
| 0x082596 | bne 0x0825BE | 不等 → 失败块 | **分支** |
| 0x082598 | ldi:8 r13=1 | 偏移 1 | 寄存器 |
| 0x08259A | ldub r0,[r9+r13] | 读帧头第 1 字节 | 读 0x41A67 |
| 0x08259C | ldi:8 r1=0xAA | 比较常量 | 寄存器 |
| 0x08259E | cmp r0,r1 | 与 0xAA 比较 | 读 |
| 0x0825A0 | bne 0x0825BE | 不等 → 失败块 | **分支** |
| 0x0825A2 | ldi:8 r13=2 | 偏移 2 | 寄存器 |
| 0x0825A4 | ldub r0,[r9+r13] | 读帧头第 2 字节 | 读 0x41A68 |
| 0x0825A6 | ldi:8 r1=0xAA | 比较常量 | 寄存器 |
| 0x0825A8 | cmp r0,r1 | 与 0xAA 比较 | 读 |
| 0x0825AA | bne 0x0825BE | 不等 → 失败块 | **分支** |
| **成功块** | | | |
| 0x0825AC | borl #8 r8 | 状态字 A 置 bit3 | 读改写 0x3F0EA |
| 0x0825AE | borh #8 r10 | 状态字 B 置 bit7（高半字节 #8→0x80） | 读改写 0x3F5D4 |
| 0x0825B0 | ldi:8 r4=9 | flag 号 9 | 寄存器 |
| 0x0825B2 | ldi:20 r5=0x2000 | 置位掩码 0x2000 | 寄存器 |
| 0x0825B6 | ldi:8 r12=0xD0 | SVC 号 set_flg | 寄存器 |
| 0x0825B8 | extsb r12 | 符号扩展 | 寄存器 |
| 0x0825BA | int 0x40 | **set_flg(9, 0x2000)** | **系统调用** |
| 0x0825BC | bra 0x0825D6 | 跳尾声 | **分支** |
| **失败块** | | | |
| 0x0825BE | ldi:8 r0=0 | 清值 | 寄存器 |
| 0x0825C0 | ldi:20 r12=0x3F160 | handler 表 idx1 槽（0x3F15C+4） | 寄存器 |
| 0x0825C4 | st r0,[r12] | **清 idx1 handler 槽** | 写 0x3F160 |
| 0x0825C6 | bandl #7 r8 | 状态字 A 清 bit3（保留低 bit0,1,2） | 读改写 0x3F0EA |
| 0x0825C8 | bandh #7 r10 | 状态字 B 清 bit7（保留高 bit0,1,2,3,4,5,6） | 读改写 0x3F5D4 |
| 0x0825CA | ldi:8 r4=9 | flag 号 9 | 寄存器 |
| 0x0825CC | ldi:20 r5=0x4000 | 置位掩码 0x4000 | 寄存器 |
| 0x0825D0 | ldi:8 r12=0xD0 | SVC 号 set_flg | 寄存器 |
| 0x0825D2 | extsb r12 | 符号扩展 | 寄存器 |
| 0x0825D4 | int 0x40 | **set_flg(9, 0x4000)** | **系统调用** |
| **尾声** | | | |
| 0x0825D6 | ld r1,[sp] | 恢复 | 读栈 |
| 0x0825D8 | ldm1 | 恢复被调用者寄存器 | 读栈 |
| 0x0825DA | ret | 返回派发器 | **返回** |

### 1.1 帧数据其余处理与预期应答

- handler 只比较 p2=0x41A66..68 三字节，**不读取帧缓冲其余字节**；p1=0x3F8FB 在本 handler 内未出现显式读写（仅命令表项登记，镜像由后续/其它路径维护）。
- handler **不直接组 TX 应答帧**：TX/ACK 组帧簇在 0x0ACEF2 一线，与本 handler 分离。成功/失败仅通过 flag9 掩码（0x2000 成功 / 0x4000 失败）与两个状态字（0x3F0EA、0x3F5D4）反馈，失败时额外清掉 idx1 handler 槽（0x3F160）。
- SVC 号口径（`data/realos-systemcalls.properties`）：0xD0=set_flg(R4 flag_id,R5 掩码)；同簇 0xD1=clr_flg、0xD2=wai_flg、0xD8=can_wup、0xD9=wup_tsk、0xDA=slp_tsk、0xDB=tslp_tsk、0xC9=sig_sem、0xCB=wai_sem。

## 2. 静态取证：0xAA AA AA 的自然来源普查

### 2.1 镜像内 0xAA 立即数站点（ldi:8 / ldi:20 / cmp 立即数）

全镜像仅 **9 处** `ldi:8 #0xAA`：

| PC | 站点归属 | 说明 |
|---|---|---|
| 0x082592 / 0x08259C / 0x0825A6 | 本 handler 三字节比较 | 比较常量本身，非写入 |
| 0x08A45E | 无关缓冲 0x176 | 不写 0x41952/0x41A66/0x3F8FB |
| 0x09789C | 无关缓冲 | 不写帧缓冲 |
| 0x0C6944 / 0x0C6AF2 / 0x0C6B24 / 0x0C6B88 | 无关缓冲 0x45745 / 0x4574F / 0x45748 | 不写帧缓冲 |

- 原始字节连续三 0xAA（0xAAAAAA）命中 = **空**。
- 未发现向 RX 缓冲 0x41952、帧头 0x41A66..68、镜像 0x3F8FB 的立即数直接存储站点。

### 2.2 帧头写入路径（已闭环部分）

- RX 缓冲写者：UART3 RX ISR 0x0AD28E（vec 0x24，簇 0x0AD28E/0x0AD408）内 0x0AD2B0 `stb` 写 0x41952[proto 索引]；校验段 0x0AD030 在 0x0AD0A2 `call:d 0x0AD700` 逐字节拷贝（memcpy：r6=计数、r5=src=0x41954、r4=dst=0x41A66；循环体 0x0AD716 `stb`）。
- 校验段早退条件（静态）：proto 计数 0x4184A ≤ 0、命令表条目 b1 长度=0、长度 < proto 计数、状态 0x41A5B ≠ 1 之一成立即不拷贝/不派发。
- 0x0AD726 helper：命令号 ∈ {0x1A, 0x1B} 才调 0x81302 走特殊分支，否则返回 r5=0x40。

### 2.3 结论与候选（INFO，证据强度弱）

**未在固件静态路径中观测到 0xAA AA AA 的自然填入路径**（静态结论）。协议上真实成功帧应长什么样，本轮不能定论。候选方向（均为 INFO，未闭环）：

1. 其它总线/主机回送的应答帧以 0xAA 作为帧首/三字节头，经 UART3 RX 路径进入 0x41952；本轮探针只在 UART3 手工注入，未覆盖其它总线入口。
2. 帧编解码簇 0x0ACFA0 及其调用簇对首字节做变换后回填；静态未见其写 0xAA 常量，需动态跟踪。
3. 镜像 0x3F8FB 由别的 handler 回填，与帧头 0x41A66 联动；本 handler 不直接写 p1。

## 3. 静态取证：帧区位图 0x41A56/57 的 bit1(0x02)/bit2(0x04)/bit5(0x20) 站点

口径：borl/btstl 掩码取低半字节；borh/btsth 掩码取高半字节（u4<<4）；bandl 保留位 = u4|0xF0，bandh 保留位 = (u4<<4)|0x0F。下表 RMW 站点为 ldi:20 目标寄存器后续 24 条指令窗口内的读改写/测试；间接/索引写不在静态可解析范围。

### 3.1 0x41A56（低字节）

| 位 | 置位站点 | 清位站点 | 测试站点 |
|---|---|---|---|
| bit1 (0x02) | 0x0ACEA2 borl #0xA（bits1,3）；0x0ACEDA borl #0xA（bits1,3，helper 0x0ACEAC） | 0x0ACC50 bandl #0xF（保留 0xF0，清低 bit0..3） | — |
| bit2 (0x04) | 0x0AD442 borl #0xC（bits2,3） | 0x0ACC50 bandl #0xF（清低 bit0..3） | — |
| bit5 (0x20) | 0x0ACB20 borh #0x2（bit5）；0x0ACC0A borh #0x2（bit5） | 静态普查未发现清位站点 | — |

补充：0x0ACB22 / 0x0ACC0C bandh #0x3F 清高 bit6,7；0x0AD416 bandh #0xE 清高 bit4（0x10），0x0AD422 borh #0x10 置 bit4；0x0AD468 bandh #0xB 清高 bit6；0x0AD4DA bandl #0x7 清低 bit3，0x0AD4E6/0x0AD3FA/0x0AD66E borl #8 置 bit3；0x0AD322/0x0AD35A borl #9 置 bit0,3；0x0AD672 borh #8 置 bit7；测试 0x0AD378 btstl #1(bit0)、0x0ACC72 btstl #8(bit3)、0x0ACB08 btsth #8(bit7)、0x0ACBFC btsth #6(bit6)。

### 3.2 0x41A57（高字节）

| 位 | 置位站点 | 清位站点 | 测试站点 |
|---|---|---|---|
| bit5 (0x20) | 0x0AD204 borh #0x2 | 0x0AD566 bandh #0xD（保留 0xDF，清 bit5） | — |

补充：0x0AD076 borh #4 置 bit6；0x0AD380 btsth #4 测试 bit6。

### 3.3 动态位图快照（诊断激励）

- baseline：bitmap=`0c00`（0x41A56=0x0C，0x41A57=0x00）。
- pregate_2f / cf_aa_2f（poke 挂 0x0ACC84 清 0x41A56 bit3 后放行）：bitmap=`2020`（0x41A56=0x20，0x41A57=0x20）。
- bit1/bit2/bit5 的物理置位事件源（哪个任务/ISR 在什么条件下执行上述站点）本轮未逐位闭环；poke 直改位图属诊断手段。

## 4. 静态/动态取证：第二帧未被消费

### 4.1 静态链路

- UART3 RX ISR：入口 0x0AD28E（vec 0x24，簇 0x0AD28E/0x0AD408）；0x0AD2B0 `stb` 写 RX 缓冲 0x41952[proto 索引]；ISR 尾 0x0AD394 r4=8、r12=0xD9 → **wup_tsk(8)**。
- Task8 体 0x0ACFEA：0x0AD010 r12=0xD8 → **can_wup**；两个 call:d 辅助；0x0AD028 r12=0xDA → **slp_tsk**（二次休眠点 0x0AD028，对应 R27 遗留④）。
- C 侧模型（`qemu-fr/hw/fr/nikon_d300.c`）：uart3 rx_buf[64] 环形队列；rx_pending_irq 置位后不再重复 raise，直到固件清条件；阈值取 regs[0x0c]（缺省 1）。

### 4.2 动态快照（三帧注入：01 00 FE / 02 00 00 / 03 00 00，帧间隔 1.4s；诊断激励）

| 用例 | steps | u3_isr | wup8 | slp2 | validator 0x0AD030 | dispatcher 0x0AD112 | cmd1 0x082572 | 成败 | 帧头 0x41A66..68 | 镜像 0x3F8FB | bitmap | TCB8 state/sp | flag9 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline（单帧 01 00 FE） | 35,996,460 | 3 | 3 | 1 | 0 | 0 | 0 | 路径 B 阻挡 | 000000 | 000000 | 0c00 | 0x00000010 / 0x4697C | 0x00048704 |
| pregate_2f（poke 清 bit3 放行） | 39,995,751 | 6 | 3 | 1 | 1 | 1 | 1 | 失败块 fail_be=1，flg4000=1，succ=0 | fe0000 | 000000 | 2020 | 0x00010004 / 0x46974 | 0x00044704 |
| cf_aa_2f（同 poke + live-cmd 直写 AA AA AA） | 39,995,751 | 6 | 6 | 2 | 1 | 1 | 1 | 成功 succ_a=1/succ_b=1/flg2000=1，fail_be=0，flg4000=0 | aaaaaa | aaaaaa | 2020 | 0x00010004 / 0x46974 | 0x00040704 |

说明：
- 三帧注入后 u3_isr=6（非 9），RX 缓冲终态只留末帧首字节（rxbuf=`03 00 00 …`，pregate 例偶见 `03 00 00 02 …`）；vec 0x24 受理 9 次。
- 校验段 / 派发器 / handler 在三个用例中均**只进入一次**；第二、第三帧被 ISR 接收到缓冲，但 Task8 业务体未再次消费。部分轮次第二次唤醒后回到 gate1 仍被路径 B 再次挡回（slp2/wup8 计数随调度时序在两轮之间有波动，JSON 记录当次实测）。
- 反事实 cf_aa_2f：live-cmd W8 直写 0x41A66/67/68=AA，走成功路径，set_flg(9,0x2000) 命中；该路径为内存反事实，不证明自然帧可成。

### 4.3 未闭环点

第二帧未被业务消费的精确阻塞条件（ISR 接收计数 vs 任务体受理条件之差、rx_pending_irq 是否被重复 raise、can_wup/slp_tsk 队列状态）本轮未逐位闭环；TCB8 状态字 0x10 的 RealOS 权威语义也未确认。

## 5. 关键结论（标注性质）

1. **（静态）** cmd1 handler 0x082572 仅比较帧头三字节 == 0xAA：成功置状态字 A bit3 / B bit7 并 set_flg(9,0x2000)；失败清 idx1 handler 槽 0x3F160、清状态字对应位并 set_flg(9,0x4000)；handler 不读帧其余字节、不组 TX 应答。
2. **（静态）** 固件内 0xAA 立即数共 9 处，3 处在本 handler 比较内，其余 6 处写无关缓冲；无 0xAAAAAA 原始三连字节，无向 0x41952/0x41A66/0x3F8FB 的立即数直写；0xAA AA AA 的自然填入路径**未闭环**。
3. **（静态）** 位图 bit1/bit2 主要置位点在 0x0ACEA2/0x0ACEDA（bit1）、0x0AD442（bit2），0x0ACC50 一并清低 bit0..3；bit5 在 0x41A56 由 0x0ACB20/0x0ACC0A 置位、未见静态清位者，在 0x41A57 由 0x0AD204 置位、0x0AD566 清位。
4. **（动态，诊断激励）** 放行后自然帧头 FE 00 00 走失败块（flg4000=1）；反事实直写 AA AA AA 才走成功块（flg2000=1）——与 R27 结论一致，不代表自然成功。
5. **（动态，反事实）** 多帧注入只被 Task8 业务体受理一次，第二/三帧停留在 RX 缓冲与 ISR 层；再次唤醒 Task8 的条件（清哪些 flag/位图位、rx_pending_irq 何时再 raise）未闭环。

## 6. 遗留问题（如实记录，不充结论）

1. 0xAA AA AA 的自然来源/回填路径未观测到；真实成功帧格式未确定。
2. 校验段 0x4184A（proto 计数）/ 0x41A5B（状态）/ 0x41A5E（命令号）条件语义未逐位闭环。
3. 位图 bit1/bit2/bit5 的物理置位事件源（任务/ISR/触发条件）未落实。
4. 第二帧未被业务消费的精确阻塞条件未闭环；TCB 状态字 0x10 语义未确认。
5. 0x3F8FB 镜像由哪条路径回填、与帧头如何联动，未闭环。

## 7. 复现命令

```bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
# 探针（3 例动态用例；默认结束自动清理临时目录）
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r28_task8_cmd1aa.py
# 保留 trace/临时快照：D300_R28_KEEP=1
D300_R28_KEEP=1 PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r28_task8_cmd1aa.py
# 断言审计
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

QEMU：`/home/poohfch/qemu/build-fr/qemu-system-fr`（环境变量 D300_QEMU / QEMU 可覆盖，未重编译）；固件 `data/A3000111.bin`（A 侧，基址 0x80000，TBR 0xFFC00）、`data/B3000112.bin`。

## 8. 清理说明

- 探针临时工作目录：`/home/poohfch/d300work/r28_task8_cmd1aa`，探针结束默认 `shutil.rmtree` 删除（`D300_R28_KEEP=1` 保留）；本轮结束已核对该目录不存在。
- 保留 d300work 根下 gate 必需夹具：B3000112.bin、ctx_*.raw、gate_*.log 未动；本轮未新增 /tmp 大目录，未产生 __pycache__/.pyc（运行带 PYTHONDONTWRITEBYTECODE=1）。
- 本轮未做 git 写操作，未修改既有文件。
