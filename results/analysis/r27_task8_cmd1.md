# R27-A Task8 派发链闭环：派发器索引公式 / 帧头来源 / cmd1 handler 反事实

- 日期：2026-12-25
- 探针：`qemu-fr/tools/probe_r27_task8_cmd1.py`
- 工件：`results/analysis/artifacts/r27_task8_cmd1/r27_task8_cmd1.json`
- 探针计数：**42 PASS / 0 FAIL / 55 INFO**（10 例：`baseline`、`pregate`、`cf_aa` 反事实，外加 7 个锚点 dump 用例；全部 trace `truncated=False`）
- 固件：`data/A3000111.bin`，基址 `0x80000`，TBR `0xFFC00`
- 审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → 0 FAIL，未为本探针新增 WARN（存量 75 条 WARN 不变）

> 边界声明：本轮所有动态结论均来自 QEMU 仿真的**诊断激励 / 内存反事实**（RLT50 替身模型、TICK2 vec `0x13`/2400ms、手工 UART1 七对 `55 57`、UART3 帧 `01 00 FE`、poke 直改 RAM 位图、live-cmd-file `W8` 直写帧缓冲），不等同真实 D300 硬件时序、自然启动路径或真机行为。本轮未改 `qemu-fr/hw/fr/*`、`qemu-fr/target/fr/*` C/H，未跑 `rebuild.sh`，未做 git 写操作，未改 KNOWN_ISSUES/README。

## 1. 背景与本轮目标

R26-A（`results/analysis/r26_task8_gate.md`）已用 `poke-on-pc=0x0ACC84 / poke-set=0x41A56:!800` 在第二道闸门之前清 bit3，放行后链路逐条命中：
`0x0ACC90 → 0x0AD030(校验段) → 0x0ACC9A(sys_chg_pri) → 0x0ACC9C → 0x0AD112(派发器) → 0x082572(cmd1 handler)`。

R26 留下五项未闭环：
1. 派发器 `0x0AD112` 由命令号 `[0x41A5E]` 到 handler 指针的查表索引公式；
2. `0x41A66..68=FE 00 00` 的写入来源；
3. `0x082572` 内三条 `0xAA` 比较的地址/偏移与成败分支；
4. 校验段 `0x0AD030` 与 `0x0AD700` 的作用；
5. `0x0ACFA0` 帧编解码的帧头格式。

本轮以 `fr_emu` InsnTable / `fr_dis` 逐条静态核对，动态用锚点 dumpmem、reglog 与 handler 表快照取证；`AA AA AA` 帧头反事实经 live-cmd-file `W8` 直写（poke 通道只能 OR/清 16b 字，赋不了任意字节）。

## 2. 静态取证（固件可证，PASS 断言）

### 2.1 派发器 `0x0AD112` 索引公式（与 R26 §2.4 的异同）

逐条反汇编（探针断言 `static: 派发器…` 系列）：

| PC | 指令 | 语义 |
|---|---|---|
| `0x0AD112` | `ldi:20 r12,0x41A5E` | 命令号字节地址 |
| `0x0AD118` | `ldub r0,[r12]` | 取命令号 `cmd` |
| `0x0AD11C` | `mul r1,r0` | `cmd × 12`（12B/项命令表） |
| `0x0AD11E` | `ldi:20 r4,0xE6908` | 命令表基址 |
| `0x0AD124` | `add r0,r4` | 命令表项基址 |
| `0x0AD128` | `ldub r13,[r4]` | **项内 b3 = handler 索引** |
| `0x0AD12A` | `ldi:20 r5,0x3F15C` | handler 表基址 |
| `0x0AD12E` | `lsl #2,r13` | 索引 ×4 |
| `0x0AD130` | `ld r0,[r5+r13]` | 取 handler 槽指针 |
| `0x0AD132` | `cmp #0,r0` / `beq` | 空槽（0）不跳转 |
| `0x0AD13E` | `call r0` | 跳 handler |
| `0x0AD142` | `ret` | 返回 |

- **索引公式（静态闭环）**：handler 索引 = 命令表项 `b3`，`idx×4` 寻址 `0x3F15C` 槽；槽为 0 则不 call。
- 派发器唯一直接调用者 = `0x0ACC9C`（断言 PASS）。
- 命令表项 b1（长度）、b8/p2（帧缓冲指针）不在派发器读取范围；b1 供校验段/组帧簇使用，p2 即载荷缓冲地址。
- **与 R26 §2.4 的异同**：R26 记为“handler 表 `0x3F15C` 索引映射未闭环、ROM 原始字不是指针”；R27 闭环——ROM 内 `0x3F15C` 区域确为原始数据，handler 指针是运行时由填表函数 `0x0AD144` 装填的（见 2.2），派发器读到的是装填后的槽值。

### 2.2 填表函数 `0x0AD144` 与 handler 表静态映射

- 填表函数入口 `0x0AD144`：`r4=0x3F15C`；逐条 `ldi:20 r0,<handler>` → `ldi:8 r13,<idx×4>` → `st r4,r0`；`0x0AD1F0` 起另有注册/位图初始化。
- 静态解码出的 21 个非空槽与 R20 `EXPECT_TABLE` **全部一致**（INFO，不符项为空）；空槽 idx = `(0, 18, 19, 20, 23)`。
- cmd1（idx1）槽 = `0x082572`（断言 PASS）。

### 2.3 命令表 cmd1（12B/项）

`0xE6908 + 12` 字节：`00 03 1E 01 00 03 F8 FB 00 04 1A 66`

- b1=`0x03`（载荷长度 3），b3=`0x01`（handler 索引），p1=`0x0003F8FB`（镜像三字节），p2=`0x00041A66`（载荷缓冲）。断言 PASS。

### 2.4 cmd1 handler `0x082572`（三条 `0xAA` 比较 / 成败分支）

逐条反汇编（探针断言 `static: handler…` 系列）：

- `0x082574` r8=`0x3F0EA`；`0x082578` r10=`0x3F5D4`；`0x08257E bandl #0xD,r8`；r4/r5/r6=0；`0x082586` **r9=`0x41A66`（帧缓冲基址）**；`0x08258A` r12=`0x81858`，`0x08258E call r12`（registrar/回调链）。
- 三字节比较：

| 比较点 | 地址 | 偏移 | 不等跳转 |
|---|---|---|---|
| `0x082590 ldub r0,[r9]` | `0x41A66` | +0 | `0x082596 bne 0x0825BE` |
| `0x082598 ldi:8 r13,1` → `0x08259A ldub r0,[r13+r9]` | `0x41A67` | +1 | `0x0825A0 bne 0x0825BE` |
| `0x0825A2 ldi:8 r13,2` → `0x0825A4 ldub r0,[r13+r9]` | `0x41A68` | +2 | `0x0825AA bne 0x0825BE` |

- 每字节先 `ldi:8 r1,0xAA` 再 `cmp r1,r0`；`r13` 提供 +1/+2 偏移，基址 `r9=0x41A66`，非递增后增量寻址。
- **成功路径**：`0x0825AC borl #8,r8` → `0x0825AE borh #8,r10` → `0x0825B0 r4=9` → `0x0825B2 r5=0x2000` → `0x0825BA int #0x40`（**set_flg(9,0x2000)**）→ `0x0825BC bra 0x0825D6`。
- **失败块入口 `0x0825BE`**：`0x0825C0 r12=0x3F160` → `0x0825C4 st r12,r0`（清掉 idx1 handler 槽）→ `0x0825C6 bandl #7,r8` / `0x0825C8 bandh #7,r10` → `0x0825CA r4=9` → `0x0825CC r5=0x4000` → `0x0825D4 int #0x40`（**set_flg(9,0x4000)**）→ `0x0825D6 ld dr1` / `0x0825D8 ldm1` / `0x0825DA ret`。
- **与 R26 §3.4 的异同**：R26 记失败路径“`0x0825BC/BE`”；R27 修正——失败块入口是 `0x0825BE`，`0x0825BC` 是成功路径尾部的 `bra`，不是失败块。
- 传参：r4=9（flag id）、r5=掩码（`0x2000` 成功 / `0x4000` 失败）由 handler 内 `ldi:8`/`ldi:20` 装配；r8/r10 为该命令的两个位图/状态字（`0x3F0EA`、`0x3F5D4`）。

### 2.5 校验段 `0x0AD030`（103 条指令）与 `0x0AD700`

- 入口寄存器基线：r8=`0x41A5E`（命令号），r5=`0xE6908`（命令表），r6=`0x4184A`（proto 半字计数），r7=`0x41A62`。
- 早退分支：`0x0AD040 lduh [r6]` → `0x0AD048 ble 0x0AD0A6`（proto 计数 ≤0 早退）；命令号/状态字节比较不满足均走 `0x0AD0A6` 早退，不进派发器。
- `0x0AD09C ld` 取命令表 p2（载荷缓冲）；`0x0AD09E ldi r5=0x41954`；`0x0AD0A2 call:d 0x0AD700`（断言 PASS）。
- `0x0AD700`：逐字节拷贝循环，循环体 `0x0AD716 stb r0,[r1]`（断言 PASS）；外层 r6=计数，源/目的指针由调用点装配。语义 = 把 RX 缓冲里的命令载荷拷到命令表 p2 帧缓冲。
- `0x0AD0AC ret:d` 返回；段内位域抽取 helper：`0x0AD0AE`、`0x0AD0CE`、`0x0AD0F4`。
- 旁证：`0x0AD726`（`0x0ACC7C call:d`）判命令号 ∈ {`0x1A`,`0x1B`}，是则 `call:d 0x81302` 特殊分支，否则返回 r5=`0x40`（INFO）。

### 2.6 帧头 `0x41A66..68` 静态普查（扩大口径）

- 直接立即数站点：`0x41A66/67/68` 全 ROM **无直接 `stb/sth/st`**（断言 PASS）；邻址宽写（`0x41A64/65/66` 的 `sth/st`）同样 0 命中。
- 块操作 / 寄存器间接写入计数（A 镜像）：`stm1=685`、`stm0=45`、`dmov=30`、`dmovh=185`、`dmovb=125`；`ldm1=682`、`ldm0=40`；普通寄存器间接 store 9756 处。这些目标基址由运行时寄存器持有，静态不可解析，已记入工件 `static.block_summary`，未据此断言覆盖。
- `0x3F8FB/FC/FD` 写者仍仅 `0x0A176A / 0x0A1776 / 0x0A1782`，方向 `0x41A66..68 → 0x3F8FB/FC/FD`，不回填帧头（复核 R26）。
- U3 ISR `0x0AD28E`：RX 字节写入 `0x41952[u16[0x4184A]]`，校验和累加至 `0x41A63`；ISR **不直接写 `0x41A66..68`**（`0x0AD2B0 stb` 断言 PASS）。

### 2.7 校验 helper `0x0ACFA0` 与帧头格式（INFO，部分语义未闭环）

- `0x0ACFA0`：r12=`0x41A61`，循环对 body 字节求和，`r6=0xFF` 减去累加和，`extub` 取低字节，即 `(0xFF − sum(body)) & 0xFF`（与 R20 审计一致）。
- 帧区快照对照（19B，`0x41A56` 起）：

| 偏移 | 地址 | 字段（RX/帧区） | 证据 |
|---|---|---|---|
| +0/+1 | `0x41A56/57` | 错误/状态位图 | 多例快照；bit 语义未逐位闭环（R26 遗留） |
| +5 | `0x41A5B` | RX 状态机状态字节（0/1/2） | IPC 静态审计 §1.1 |
| +8 | `0x41A5E` | 命令号 | 派发器/校验段读取 |
| +12 | `0x41A62` | 载荷长度 | 校验段/快照一致 = `03` |
| +13 | `0x41A63` | 校验和 `(0xFF−sum)&0xFF` | ISR 累加 / `0x0ACFA0` |
| +16..18 | `0x41A66..68` | 载荷缓冲（命令表 p2，长 b1=3） | cmd1 表项 p2 |

- `0x0ACEF2..0x0ACF9E` 为 TX 组帧簇；`cmd 0x20` 是变长特例（len=`u8[0x3F5CD]`，src=`0x3F4C8`）。

## 3. 动态取证（诊断激励下的 QEMU 观测）

### 3.1 基线负对照 `baseline`

- 环境同 R26 full 配方；无 poke。
- 计数：`u3_isr=3`、`wup8=3`、`gate1=1`、`path_b=1`；`v_ad030=0`、`disp=0`、`cmd1=0`、`succ_a=0`、`flg2000=0`、`fail_be=0`、`flg4000=0`。
- 终态帧头 `0x41A66..68=000000`，镜像 `0x3F8FB=000000`，flag9=`0x48704`；trace `truncated=False`（steps 35,996,575）。
- 断言：基线闸门仍挡住、派发器/handler 0 命中、帧头全 0（均 PASS）。

### 3.2 放行例 `pregate`（poke 清位，复现 R26）

- poke 挂 `0x0ACC84`，`poke-set=0x41A56:!800`，`changed=1`，pc=`0x0ACC84`。
- 命中：`fwd_call=1`、`v_ad030=1`、`chgpri_int=1`、`disp_call=1`、`disp=1`、`cmd1=1`；`path_b=0`。
- 成败站点：`succ_a=0`、`succ_b=0`、`flg2000=0`、**`fail_be=1`、`flg4000=1`**——自然放行路径走失败块（帧头 `FE 00 00 ≠ AA AA AA`）。
- 终态帧 `20 20 00 00 00 02 00 01 01 00 00 00 03 FF 00 00 FE 00 00`，命令号终态清 `0x00`，镜像 `000000`；flag9=`0x44704`；trace `truncated=False`（steps 39,996,092）。
- 派发器现场 reglog（`0x0AD112`）：`r12=0x41A5E`、`r9=0x3F5D4`、`r0=0x3F8D0`（派发前 scratch，handler 目标在 `0x0AD13E call r0` 解析；`cmd1=1` 命中证实跳转到 `0x082572`）。

### 3.3 帧头变化时点锚点矩阵（`0x41A66..68` 由 `000000` → `FE0000`）

dumpmem 挂各锚点 PC（指令执行后语义），帧缓冲偏移 16..18 三字节：

| 用例 | dump PC | 锚点 | `0x41A66..68` dump 快照 | 校验段/派发器/handler 计数 |
|---|---|---|---|---|
| `anchor_isr` | `0x0AD28E` | U3 ISR | `000000` | v=0 / disp=0 / cmd1=0 |
| `anchor_ret8` | `0x0ACC72` | 唤醒返回闸门1 | `000000` | v=0 / disp=0 / cmd1=0 |
| `anchor_pregate` | `0x0ACC84` | poke 锚点 | `000000` | v=1 / disp=1 / cmd1=1 |
| `anchor_fwd` | `0x0ACC90` | 向前 call | `000000` | v=1 / disp=1 / cmd1=1 |
| `anchor_valid` | `0x0AD030` | 校验段入口 | `000000` | v=1 / disp=1 / cmd1=1 |
| `anchor_disp` | `0x0AD112` | 派发器入口 | **`FE0000`** | v=1 / disp=1 / cmd1=1 |
| `anchor_cmd1` | `0x082572` | cmd1 handler 入口 | **`FE0000`** | v=1 / disp=1 / cmd1=1 |

- **结论**：`FE 00 00` 在校验段 `0x0AD030` 入口之后、派发器 `0x0AD112` 之前被写入；区间内唯一载荷拷贝通道是 `0x0AD0A2 call:d 0x0AD700` 逐字节循环（源 RX 缓冲 `0x41954`，目的命令表 p2=`0x41A66`，长 b1=3）。即第三字节 `FE` 来自 UART3 帧 `01 00 FE` 的 RX 载荷，经校验段 memcpy 落到帧缓冲；ISR 不直接写 `0x41A66..68`。
- 全部锚点用例 trace `truncated=False`。

### 3.4 帧头反事实 `cf_aa`（live-cmd `W8`，诊断反事实）

- poke 放行同 3.2；另经 `live-cmd-file`（`live-cmd-pc=0x082572`，`poll-ms=0`）在 handler 入口指令执行后、首条比较 `0x082590` 之前，`W8 41A66 AA / W8 41A67 AA / W8 41A68 AA`。
- live 消息（工件 `log.live_msgs`）：三条写均落在 `pc=0x00082572 steps=17,256,146`。
- 成败站点：`succ_a=1`、`succ_b=1`、`flg2000=1`；**`fail_be=0`、`flg4000=0`**。断言：成功路径 `0x0825AC` 命中、`set_flg(9,0x2000)` 站点命中（PASS，反事实激励下）；失败块未命中（INFO 记录）。
- 终态帧头 `aaaaaa`，镜像 `0x3F8FB=aaaaaa`（镜像拷贝链在成功路径后仍从帧缓冲复制）；flag9=`0x40704`；`t1_wai=2`。
- handler 表快照：`cf_aa` 非空 20 项，idx1 槽保留 `0x082572`（成功路径不清槽）；`pregate`/`baseline` 非空 19 项，idx1 槽被失败块 `0x0825C4` 清 0。这与 2.4 失败块清槽行为一致。
- 边界：`AA AA AA` 是 live-cmd 直写帧缓冲的反事实，**不等同自然完成**；自然路径下该 `0xAA` 模式由哪条链路填入帧缓冲仍未观测到。

### 3.5 handler 表运行时快照对照

- 工件 `cases.<tag>.mem.handler_table` 为 `0x3F15C` 起 25 个大端字；与 R20 `EXPECT_TABLE` 对照：放行例 idx1 槽在失败后被清 0（`pregate` 不符项 `{1: (0, 0x082572)}`），其余非空槽一致；反事实成功例 idx1 槽保留。该偏差来自运行时清槽，不是填表错误。

## 4. 边界与遗留

1. **`0xAA` 自然来源未闭环**：反事实证明三字节 `0xAA` 即成功判据，但自然启动/真机路径下由哪段代码把 `AA AA AA` 填入 `0x41A66..68` 未观测到；当前 `FE 00 00` 来自手工注入帧。
2. **校验段 `0x0AD030` 早退分支参数**：proto 计数 `0x4184A`、状态 `0x41A5B`、命令号 `0x41A5E` 各比较的精确语义与失败置位图位，尚未逐位闭环；`0x0AD700` 源/目的寄存器由调用点装配，静态未反推到具体 r 号。
3. **帧区 +0/+1 位图（`0x41A56/57`）位语义**：bit1/bit2/bit5 写者与含义未逐位闭环（R26 遗留项延续）。
4. **`0x40704` 不是地址**：工件 `flag9_40704` 读 `0x00000000`；`0x40704` 是 flag9 对象模式字的终态值（R21 口径），不是可寻址位图单元。
5. **模型侧限制**：RLT50/TICK2 为替身激励；UART1/UART3 帧为手工注入；handler 表装填依赖 Task1 init 在仿真窗口内完成。本报告所有动态结论不得外推到真机自然时序。
6. 未运行全量 `gate_all.sh`（主控统一运行）；未改动既有文档与历史 CRLF 噪声文件。

## 5. 复现命令与产物

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r27_task8_cmd1.py
PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
# 调试保留 trace：--keep（环境变量 D300_R27_KEEP=1）
```

- 探针：`D:\Documents\Workbuddy\D300模拟器\D300-emulator-analysis\qemu-fr\tools\probe_r27_task8_cmd1.py`
- 报告：`D:\Documents\Workbuddy\D300模拟器\D300-emulator-analysis\results\analysis\r27_task8_cmd1.md`
- JSON 工件：`D:\Documents\Workbuddy\D300模拟器\D300-emulator-analysis\results\analysis\artifacts\r27_task8_cmd1\r27_task8_cmd1.json`
- 临时工作目录：`/home/poohfch/d300work/r27_task8_cmd1`（探针默认结束后清理；未删除根下 `B3000112.bin`、`ctx_*.raw`、`gate_*.log`）
