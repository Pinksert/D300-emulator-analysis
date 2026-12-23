# R4：T19(tid 0x13) / T22 阻塞链静态入口与运行期对照

- 日期：2026-12-23
- 固件：`data/B3000112.bin`（B 段基址 0x40000，大端；文件偏移 = VA − 0x40000），对照 `B3000111.bin`
- 只读快照二进制：`/home/poohfch/d300work/qemu-system-fr-r3`（与 e5cfd6d 状态一致）
- 探针：`qemu-fr/tools/probe_r4_t19_chain.py`（两轮：idle keys=0x00 / press keys=0x02，gdbstub 仅读观测，未强写 RAM/flag）
- 证据目录：`results/analysis/artifacts/r4_t19_chain/`
- 口径：静态推断与实测分开标注；0 命中只记 INFO，不等于站点无效或已确认；本轮未改任何 C/H 源码、未重建 QEMU、未改 KNOWN_ISSUES/README/gate_all.sh、未做 git 操作。

## 结论先行

1. **分发器入口已定位：任务表驱动，非向量/ISR 直接进入。** `0x12E200/0x12E26C` 是函数 `0x12E1EC` 内部指令；该函数唯一静态调用者 `0x12DFD0`，位于 **T5 任务入口 `0x12DFAE`**（任务表 `0x54C00`，TCB `0x680001EC`）。向量表 TBR=0xEFC00 的 48 个真实 handler 无一落入 `0x12E200..0x12E300` 或 `0x12ECE2`；不经 vec 0x1B / SER50 / CTR5C ISR 直接进入。
2. **RX 回填路径已串到表项。** D083 cmd 字节唯一直接写者 `0x12F77A`（在函数 `0x12F6BA` 内），经主 IPC 表项 `0x1BC40C`（buf `0x9F58CE64`、len 0x20、dir 0）间接调度；`0x12F6BA` 从 D87C（CTR5C RX 包缓冲）所在环取帧拼 D082/D083。
3. **D09B bit7 在固件内无直接置位站点。** handler `0x12ECE2` 只 `btsth` 测试 D09B bit7；bit7=1 时清 D08F、`set_flg(3, 0x400000)`。D09B 作为表项 buf 由通用 IPC/PTP 拷贝路径按帧载荷回填——自然启动无对端帧，D09B 保持 0（本轮 watch 无非零写）。
4. **T19 等待 flag 16（0x10），不等信号量 0x13；全镜像无 wup_tsk 站点。** T19 函数体 14 条 svc 全为 `wai_flg/clr_flg/set_flg`（对象 flag 16）。唯一启动路径：starter `0x19636A`（`clr_flg(16,0)` + `sta_tsk(19)`）← `0x1961E0` ← T7 循环 `0x175714`；`sta_tsk(19)` 字面量站点仅 `0x1963AE`。
5. **A0284 bit7 唯一置位 RMW 在 `0x1961E8`**（`borh #0x8`）；上游是 T7 任务 `0x175192`，前置 `pol_flg(12, bit5, OR)==0` 才调 `0x1961E0`。A0284 另有 8 个 `st` 全量存站点 + 1 个 `bandl` 清低 3 位站点，自然启动下均未写 bit7。
6. **运行期两轮实测：PASS=10，FAIL=0，INFO=130。** T5/T7 入口各命中 1 次后阻塞在等待；T19/T22 TCB+8 均为 `0x10`（dormant 保持）；D09B/A0284/D08F 末态全 0；D87C/BA20 缓冲全 0，无 RX 帧到达。

## 调用链图（静态，★=本轮 trace-insn 命中站点）

```
[CTR5C / SER50 收包]
        │  vec 0x1B → ISR 0x12FDB4（ack 硬件；按 D084 查表 0x1BC750 调 handler，
        │  或 set_flg(3, 0x20) 唤醒 T5）
        ▼
★ T5 任务入口 0x12DFAE  ──(0x12DFD0)──▶ 0x12E1EC 分发器
        │                                  │  索引主 IPC 表 0x1BC020[cmd]
        │                                  │  entry+8 dir：0 清 len 0；1 拷 entry->buf；2 特例
        │                                  ▼
        │                          handler 0x12ECE2（cmd 0x31，表槽 0x1BC33C）
        │                                  │  测 D09B bit7 → 清 D08F / set_flg(3,0x400000)
        │
        └──(0x12DFE0)──▶ 0x12E326（第二个 D083 读取者/ACK 组装）

RX 组装：0x12F6BA（表项 0x1BC40C；D083 写者 0x12F77A）← D87C/0x9F58D8FC RX 环

★ T7 任务入口 0x175192
        │  循环：pol_flg(12, bit5, OR)
        ├── 结果 !=0 ─▶ 0x196222 ─▶（0x198E18 结果!=0）─▶ 0x1961E0
        └── 结果 ==0 ─▶ 0x175714 间接调用 0x1961E0
                                   │  r4=A0284；st r8→A0284
                                   │  borh #0x8 置 bit7（唯一 bit7 RMW @0x1961E8）
                                   │  bandl #0xD 清 bit1
                                   │  A106B==2 → RMW S05E bit3；≠2 跳过
                                   │  call 0x242B86 / 0x242B7A；tslp_tsk(5)
                                   ▼
                          starter 0x19636A（0x1961EC 调用）
                                   │  clr_flg(16,0)；sta_tsk(19) @0x1963AE
                                   ▼
                          T19 入口 0x1963EC（TCB 0x68000454）
                                   │  循环 wai_flg/clr_flg/set_flg，对象 flag 16

T22 闸门 0x137EB0：btsth #0x8 A0284；bne=1 → 0x137EC2 call 0x242B7A；=0 → 跳 0x13802C
8 处 sta_tsk(22) 调用者：0x137EC4 / 0x138096 / 0x138114 / 0x13816A /
  0x13818E / 0x1381BE / 0x13826A / 0x19620E（所在大函数边界静态未拆出，见未闭环 3）
```

## 站点命中表（trace-insn 计数，两轮）

| 站点 | 地址 | idle | press | 类别 |
|---|---|---:|---:|---|
| T5 入口 | 0x12DFAE | 1 | 1 | 任务表驱动 |
| 分发器 | 0x12E1EC | 0 | 0 | T5 循环内调用 |
| 第二读取者 | 0x12E326 | 0 | 0 | T5 循环内调用 |
| cmd 0x31 handler | 0x12ECE2 | 0 | 0 | IPC 表槽 0x1BC33C |
| RX 组装器 | 0x12F6BA | 0 | 0 | IPC 表槽 0x1BC40C |
| D08C 拷贝路径 | 0x12E412 | 0 | 0 | handler 群 |
| handler | 0x12F740 | 0 | 0 | IPC 表槽 0x1BC3EC |
| handler | 0x12F76C | 0 | 0 | IPC 表槽 0x1BC44C |
| T7 入口 | 0x175192 | 1 | 1 | 任务表驱动 |
| 间接调用点 | 0x175714 | 0 | 0 | T7 循环 |
| A0284 RMW 函数 | 0x1961E0 | 0 | 0 | T7 间接调用 |
| borh A0284 bit7 | 0x1961E8 | 0 | 0 | 0x1961E0 内 |
| T19 starter | 0x19636A | 0 | 0 | 0x1961E0 内调用 |
| sta_tsk(19) | 0x1963AE | 0 | 0 | starter 内 |
| T19 入口 | 0x1963EC | 0 | 0 | 任务表 0x54E08 |
| 旁支函数 | 0x196222 | 0 | 0 | T7 poll 旁支 |
| T22 闸门 | 0x137EB0 | 0 | 0 | A0284 bit7 判定 |
| 调用者 | 0x137EC4 | 0 | 0 | T22 launcher 链 |
| 调用者 | 0x138096 | 0 | 0 | T22 launcher 链 |
| 调用者 | 0x138114 | 0 | 0 | T22 launcher 链 |
| 调用者 | 0x13816A | 0 | 0 | T22 launcher 链 |
| 调用者 | 0x13818E | 0 | 0 | T22 launcher 链 |
| 调用者 | 0x1381BE | 0 | 0 | T22 launcher 链 |
| 调用者 | 0x13826A | 0 | 0 | T22 launcher 链 |
| 调用者 | 0x19620E | 0 | 0 | T22 launcher 链 |
| launcher 封装 | 0x242B8A | 0 | 0 | sta_tsk(22) 封装 |

## 1. 分发器 `0x12E200 / 0x12E26C` 静态进入路径

**静态结论（可证伪）：**

- `0x12E200` 是 `0x12E1EC` 内的 `ldi:32 r7=0x9F58D8D8`；`0x12E26C` 是组包索引指令（D083 校验 <0x46 后按 `cmd*16` 取表项）。两者字面地址在全镜像无 rel12/rel9 分支、无 ldi:20/32、无 u32 指针字引用。
- 函数 `0x12E1EC` 唯一静态调用者：`0x12DFD0`（rel call），所在函数 `0x12DFAE` = **tid 5 任务入口**（任务表 `0x54C00`，TCB `0x680001EC`，栈 `0x680001EC` 段）。
- `0x12E326`（第二个 D083 读取者）由 `0x12DFE0` 在同一 T5 循环内调用；函数内 `clr_flg(3, 0x8F)`、读 D8D8/D09E/D083/D081/D07C/D084/D082/D085 组 ACK/响应块，svc `0xFFFFFF76`（r4=3, r5=116, r6=2, r7=100）。
- **向量表排除**：TBR=0xEFC00，槽位 `0xEFC00+(255−v)*4`；48 个非 stub handler 无一指向 `0x12E200..0x12E300` 或 `0x12ECE2`。复核关键向量（本轮固件实读）：vec 0x1B→`0x12FDB4`、0x1E→`0x12D710`、0x2B→`0x042E1C`、0x2C→`0x042E72`、0x37→`0x172E9E`、0x38→`0x172F2A`、0x3F→`0x040D32`。
- **ISR 角色**：vec 0x1B handler `0x12FDB4` 保存现场、ack/清硬件，按 D084 查表 `0x1BC750` 调 handler，或 `set_flg(3, 0x20)` 唤醒 T5；ISR 不直接跑分发器。
- **表间接调度**：主 IPC 表 `0x1BC020`（70 项 ×16B：+0 buf、+4 len、+8 dir、+0xC handler）。handler 槽 `0x12F6BA@0x1BC40C`、`0x12F740@0x1BC3EC`、`0x12F76C@0x1BC44C`、`0x12F53C@0x1BC32C`、`0x12F648@0x1BC3BC`、`0x12F668@0x1BC3DC` 均无直接 call 引用，由分发器按表项 `entry+0`/`entry+8` 间接进入。
- `0x12ECE2`（cmd 0x31 handler）唯一引用：u32 表槽 `0x1BC33C`（表项 buf `0x9F58D09B`、len 1、dir 1）。

**未定位项（INFO）：** 0x12F358 / 0x16F518 / 0x16FA3E 三个 BA20 通道函数无静态 call 引用，推测经 `0x175B28` mode 分发间接进入；分发模式判定点未在本轮拆出。

## 2. RX 回填路径与 D09B bit7 生产者

**锚点引用分类（静态，`static_r4.py` / `classify_a0284.py`）：**

| 锚点 | 地址 | 站点 | 操作 | 所属函数 |
|---|---|---|---|---|
| D083 | 0x9F58D083 | 0x12E20C | READ ldub | 0x12E1EC 分发器 |
| D083 | 0x9F58D083 | 0x12E364 | READ ldub | 0x12E326 第二读取者 |
| D083 | 0x9F58D083 | **0x12F77A** | **WRITE stb** | 0x12F6BA RX 组装器 |
| D87C | 0x9F58D87C | 0x12E312 | ldi:32 | 0x12E1EC |
| D87C | 0x9F58D87C | 0x12E424 | cmp | 0x12E412 拷贝路径 |
| D87C | 0x9F58D87C | 0x12FBE0 / 0x12FD10 | add 环项 | 0x12F6BA |
| BA20 | 0x9F56BA20 | 0x16F360 | add（写通道） | 0x16F358 |
| BA20 | 0x9F56BA20 | 0x16F492 | mov（读通道，~180 调用者） | 0x16F488 |
| BA20 | 0x9F56BA20 | 0x16F524 / 0x16F616 / 0x16F660 | st/add（写通道） | 0x16F518 |
| BA20 | 0x9F56BA20 | 0x16FA4C | ldi:32 | 0x16FA3E |
| D082 | 0x9F58DA82 | 0x12E1EE / 0x12E35A / 0x12E45E / 0x12E676 | ldi/cmp/READ/WRITE | 分发器群 |
| D97C | 0x9F58D97C | 0x12E206 | ldi:32 | 0x12E1EC |
| D08C | 0x9F58D08C | 0x12E46E | WRITE stb | 0x12E412 |
| D08D | 0x9F58D08D | 0x12E214 / 0x1790B2 | cmp / WRITE stb | 分发器 / PTP 镜像 |

**回填链路（静态）：**

1. CTR5C/SER50 收包 → D87C（0x9F58D87C）所在 RX 环（相邻项 0x9F58D8FC 等）。
2. `0x12F6BA` 从环取帧，拼 D082 命令副本 / D083 cmd 字节；`0x12F77A` 写 D083 后 `set_flg(16, 0x10)`。
3. T5 循环 `0x12DFAE` 调分发器 `0x12E1EC`，按 D083 索引主表 `0x1BC020[cmd]`，取 dir/buf/len 与 handler 执行。
4. cmd 0x31 → handler `0x12ECE2`：`btsth #0x8 D09B`；bit7=1 → D08F=0、`set_flg(3, 0x400000)`；bit7=0 直接 ret。

**D09B bit7 生产者结论：**

- 固件内 **无直接 stb/RMW 置位 D09B bit7 的站点**（r3_key_gate 静态分类本轮复核；D09B 8 处 ldi:32 站点均为测试/读/表项引用）。
- D09B 是主表项 `0x1BC330` 的 buf 指针，其字节由通用 IPC/PTP 拷贝路径按对端帧载荷回填；`0x12ECE2` 是消费者而非生产者。
- 自然启动实测：D09B=0x00，watch 无任何非零写；D87C/BA20 缓冲全 0。**对端帧来源在模拟器侧无驱动**，bit7 无法在本轮自然路径下被拉起（未闭环 5）。

## 3. T19（tid 0x13）激活路径

**静态证据：**

- 入口 `0x1963EC` 仅被任务表 u32 `0x54E08` 引用；TCB `0x68000454` 仅被 `0x54DF8` 引用；无其它表/结构指向 T19。
- T19 函数体 svc 全表（`t19_svc.py`，0x1963EC 到 ret）：

  | PC | svc | r4（flag id） |
  |---|---|---|
  | 0x196414 | wai_flg (0xD2) | 16 |
  | 0x196424 | clr_flg (0xD1) | 16 |
  | 0x19643E | clr_flg (0xD1) | 16 |
  | 0x196450 | wai_flg (0xD2) | 16 |
  | 0x196460 | clr_flg (0xD1) | 16 |
  | 0x19647A | clr_flg (0xD1) | 16 |
  | 0x1964A0 | wai_flg (0xD2) | 16 |
  | 0x1964BE | clr_flg (0xD1) | 16 |
  | 0x1964F6 | wai_flg (0xD2) | 16 |
  | 0x196508 | clr_flg (0xD1) | 16 |
  | 0x196516 | set_flg (0xD0) | 16 |
  | 0x19652E | set_flg (0xD0) | 16 |
  | 0x1965BC | clr_flg (0xD1) | 16 |
  | 0x1965CA | set_flg (0xD0) | 16 |

  **不含 wai_sem(0x13) / sig_sem(0x13) / sta_tsk / wup_tsk。** T19 等的是 flag 16（0x10），与 r3 记录的"0x120322 闸门后 wai_sem/sig_sem(0x13) 对"不是同一条链：后者在任务 2（入口 `0x1200AC`）内，sem id 19=0x13。
- Starter `0x19636A`：先 `call:d 0x12E1F8`，再 `clr_flg(16, 0)`（`0x1963A2`），再 `sta_tsk(19)`（`0x1963AE`，r4=19=0x13），`ret:d`。唯一调用者 `0x1961EC`（函数 `0x1961E0` 内）。
- 全镜像 svc 复核（`dis_r4.py svc`）：`sta_tsk`(0xE9) 中 r4=19 的仅 `0x1963AE`；**无任何 `wup_tsk`(0xD9) 站点**；`wai_sem`(0xCB)/`sig_sem`(0xC9) 站点的 r4 均为其它 sem id（1/5/17/19 等），无 r4=0x13 的任务唤醒调用。
- `0x1961E0` 调用者：rel call `0x196230`（函数 `0x196222`）；ldi:32 `0x175714`（T7 循环 `0x175192` 内间接调用）。`0x196222` 先调 `0x198E18`，结果≠0 再调 `0x1961E0`。
- `0x175192`（T7）唯一引用：任务表 `0x54CB8`（tid 7）；RealOS 从任务表启动。

**排除结论：** T19 不经 wup_tsk、不经事件/表驱动启动；静态唯一启动路径是 `T7 0x175192 → 0x175714 → 0x1961E0 → 0x19636A → sta_tsk(19) → 0x1963EC`。自然启动下该链在 T7 上游等待处阻塞（见未闭环 1）。

## 4. A0284 上游拆解（`0x1961E0` / `0x175714` 上下文）

**`0x1961E0` 函数体（静态，到 ret）：**

| PC | 指令 | 含义 |
|---|---|---|
| 0x1961E0 | ldi:32 r4=0x9F5A0284 | 门控字节地址 |
| 0x1961E6 | st rs2=1 | 存 r8 → A0284（调用者传入状态） |
| 0x1961E8 | borh #0x8, r4 | **置 A0284 bit7（唯一 bit7 置位 RMW）** |
| 0x1961EA | bandl #0xD, r4 | 清 A0284 bit1 |
| 0x1961EC | call rel12=190 | 调 starter `0x19636A` |
| 0x1961EE | ldi:32 r12=0x9F5A106B | 前置状态字 |
| 0x1961F4 | ldub r12,r0；cmp #2；bne 0x1961FA | A106B==2 才走分支 |
| 0x1961FA | ldi:32 r0=0x9F59705E；borl #0x8, r0 | S05E bit3 置位（仅 A106B==2） |
| 0x196204 | call r12=0x242B86 | 辅助调用 1 |
| 0x19620C | call:d r12=0x242B7A | 辅助调用 2 |
| 0x196214..0x19621A | tslp_tsk(5) | svc 0xDB，r4=5（延时 5 tick） |
| 0x19621E | ld rs2=1；ret | 返回 |

**调用者上下文：**

- `0x175714` 在 T7 任务入口 `0x175192` 主循环内；前置 `pol_flg(12, bit5, OR)`（`0x1756FE`，r5=12, r6=0x20, r7=2）：返回==0 → 间接调 `0x1961E0`；≠0 → 调 `0x196222`。
- T7 入口头：`clr_flg(12, 0xFFFFCFFF)`，之后多处状态字检查，`set_flg(12, 0x80000000)`；T7 自然启动即阻塞在 flag12 等待（TCB 状态 `0x00100004`，WAITING）。

**A0284 全部写站点（`classify_a0284.py`，63 处引用复核）：**

- `st` 全量存：`0x1961A0`、`0x1961E0`、`0x19665A`、`0x196718`、`0x196BE6`、`0x197AEE`、`0x2442D8`、`0x244340`（8 处）。
- RMW 清位：`0x24457E` `bandl mask=0x07`（清低 3 位）。
- RMW 置位：**仅 `0x1961E8` `borh #0x8`（bit7）**。
- 测试/读：`0x137EB0`、`0x16F1F2`、`0x16F2BE`、`0x1962AC`、`0x196342`、`0x19752E`、`0x197C62`、`0x242C6C`、`0x242C76`、`0x243F24`、`0x24410A`、`0x244574`、`0x245DD2`、`0x245EA0` 等。

**自然启动前置状态字实测（两轮末态）：**

| 字 | 地址 | idle | press |
|---|---|---:|---:|
| A0284 | 0x9F5A0284 | 0x00 | 0x00 |
| D09B | 0x9F58D09B | 0x00 | 0x00 |
| D08F | 0x9F58D08F | 0x00 | 0x00 |
| A106B | 0x9F5A106B | 0x00 | 0x00 |
| S05E | 0x9F59705E | 0x00 | 0x00 |
| S05A | 0x9F59705A | 0x00 | 0x00 |
| D451 | 0x9F58D451 | 0x00 | 0x00 |
| D452 | 0x9F58D452 | 0x00 | 0x00 |
| D453 | 0x9F58D453 | 0x00 | 0x00 |
| D078 | 0x9F58D078 | 0xA0 | 0xA0 |
| D098 | 0x9F58D098 | 0x00 | 0x00 |
| D083 | 0x9F58D083 | 0x00 | 0x00 |
| D082 | 0x9F58DA82 | 0x00 | 0x00 |
| D97C | 0x9F58D97C | 0x00 | 0x00 |
| D08D | 0x9F58D08D | 0x00 | 0x00 |
| D08C | 0x9F58D08C | 0x00 | 0x00 |
| D87C（16B） | 0x9F58D87C | 全 0 | 全 0 |
| BA20（12B） | 0x9F56BA20 | 全 0 | 全 0 |

## 5. 运行期探针结果

**轮次：** idle（自然启动，keys=0x00，pre 1.2s + post 2.4s）；press（按 OK，keys=0x02，同窗口）。trace-insn 上限 2,000,000/轮。

**TCB / 调度器末态：**

| 对象 | TCB | idle state | press state |
|---|---|---:|---:|
| T19 | 0x68000454 | 0x00000010 | 0x00000010 |
| T22 | 0x680004D8 | 0x00000010 | 0x00000010 |
| T7 | 0x68000244 | 0x00100004 | 0x00100004 |
| T5 | 0x680001EC | 0x00100004 | 0x00100004 |

- flag12 = 0x00000001；ready = 0x00000000；curr_tcb = 0x6800060C（idle 任务）。
- T19/T22 dormant 状态保持；T7/T5 进入一次后 WAITING，未再入下游站点。

**watch 写记录（两轮一致，节选）：**

- A0284：step 47354，pc=0x040384，old=00，new=00（零初始化，非 RMW 置位）。
- A106B：pc=0x198038、0x170A52，old=00，new=00（其它任务清零，非 0x1961E0 路径）。
- D078：pc=0x1204D0，old=00，new=A0（任务 2 本地状态，与 T19/T22 链无关）。
- 其余 watch 写均为 pc=0x040384 的零初始化，new=00。
- 无任何站点对 D09B / D08F / D083 / D082 / D08C / D08D / D97C 产生非零写。

**断言计数：PASS=10，FAIL=0，INFO=130。**

- PASS 项：两轮 T19/T22 TCB+8==0x10（4 条）；两轮 D09B/A0284/D08F 末态==0（6 条）。
- 其余站点命中、末态字节、缓冲内容、TCB 状态、watch 写者全部 INFO 观测，未计入 PASS。

**审计自查：** `python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → PASS：105 个探针文件未发现恒真断言；58 条 WARN（宽捕获 except 等，既有探针遗留，不阻断闸门）。本轮新探针无 FAIL/WARN。未跑全量 `gate_all.sh`。

## 未闭环与下一步

1. **T7 上游等待对象未拆。** T7 入口 `0x175192` 命中 1 次后阻塞在 flag12 等待；`0x175714` 间接调用未到。下一步：拆 T7 主循环等待对象（flag12 由哪个事件源置位），自然启动下该 flag 是否收到事件。
2. **T5 下游分发器未到。** T5 入口 `0x12DFAE` 命中 1 次，`0x12E1EC`/`0x12E326`/handler 群全 0。下一步：确认 T5 等待的信号量/标志来源，vec 0x1B ISR `0x12FDB4` 在自然启动下是否触发、是否置位 T5 等待的标志。
3. **8 处 T22 调用者所在大函数边界未拆。** 这些站点无直接 call 引用，属间接/表调度；其调度表或入口待定位。`0x137EB0` 闸门块前后的状态字（r8/r9、D451/D453、S05A、A106B）自然启动实测全 0，谓词输入已采样。
4. **D87C 写入者未定位。** CTR5C DMA/ISR 谁把 RX 帧写进 D87C 环，本轮未拆；D87C 自然启动全 0。
5. **D09B bit7 对端帧来源无驱动。** 模拟器侧未接 A 侧 IPC 帧；需注入对端帧或核对真实固件帧格式，才能在自然路径下验证 T19 闸门。
6. **`0x196222` / `0x198E18` 前置条件未拆。** T7 poll 旁支函数的输入谓词留待下一轮。
7. **向量表口径差异（INFO）：** 本轮实读 vec 0x1B→0x12FDB4、0x37→0x172E9E、0x38→0x172F2A，与 `r3_dormant_sites.md` 记录的 0x17905A / 0x126668 / 0x126688 不一致；建议下一轮以 B3000112.bin 原始字复核 r3 向量映射表。

## 证据清单（`results/analysis/artifacts/r4_t19_chain/`）

| 文件 | 内容 |
|---|---|
| `probe_r4_t19_chain.py` | 本轮运行探针（两轮 idle/press，25 站点 + 18 状态字 + 4 TCB + 2 缓冲） |
| `probe_r4_t19_chain.out` | 探针完整输出（PASS=10 FAIL=0 INFO=130，站点命中表、末态采样、watch 写者） |
| `static_r4.py` / `static_r4.out` | 全镜像静态扫描：分发器/handler 引用、向量表、RX 锚点分类、T19 TCB 引用、任务表、A0284 上游 |
| `dis_r4.py` | 指定区间反汇编 + svc 站点复核 + 批量引用扫描 |
| `refs_batch.py` | 单次解码全镜像、批量目标地址 rel/ldi/u32 引用统计 |
| `classify_a0284.py` / `a0284_classify.out` | A0284 63 处引用站点 READ/WRITE/RMW 分类 |
| `t19_svc.py` | T19 函数体 svc 全表（flag 16 等待，无 sem/sta/wup） |
| `memdump_r4.py` | ROM 表区 u32/u16 转储 |
| `svc_sites.out` | 全镜像 sta_tsk/wup_tsk/wai_sem/sig_sem/ref_tsk 站点与 r4 参数 |
| `run_audit.sh` / `run_probe.sh` / `run_refs.sh` / `run_svc.sh` | 审计与探针复跑脚本 |
