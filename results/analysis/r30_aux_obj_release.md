# Round 30-D（tag=aux_obj_release）：0x1A1B08 对象状态门控定位、动态复核与最小反事实放行

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 0x40000，TBR 0xEFC00，大端，只读；版本串 `Ver.1.12 `，探针 P0 复核）
- 探针：`qemu-fr/tools/probe_r30_aux_obj_release.py`
- 工件：`results/analysis/artifacts/r30_aux_obj_release/r30_aux_obj_release.json`
- QEMU：`/home/poohfch/qemu/build-fr/qemu-system-fr`（未重建、未改 C/H）
- 参照：`results/analysis/r29_aux_gate.md`、`probe_r29_aux_gate.py`、`busy_flag_clear.md`、`busy_clear_timing.md`、`gate3_source.md`、`r26_aux_cross.md`

## 口径与边界

- 静态：仅反汇编/交叉引用，结论标 STATIC；动态：自然启动配方沿用 R29（D300_CF=1、SER50_IRQ=1、DISPATCH=1、TIMER_TICK=1/MS=2/LVL=0x12/MAX=800、FW_STAGE=1、FLASH/FW_PEER/EXPEED/COLD_RESET/DISP_DONE_IRQ/AUX_DESC_RAM=1，WATCH 0x9E6C4900 len 0x22100）。
- 反事实（cf）用例的 preset M 包直写、poke-on-pc 均为**诊断激励**，只用于验证门控语义与下游可达性，**不构成自然启动/真机证明**。
- 本轮不做 git 写操作，不改 KNOWN_ISSUES.md / README / results README / progress-log；未映射读回恒 0，未映射写被模型丢弃。

## 结论速览

1. **门控对象（STATIC，已逐指令复核）**：helper `0x1A36DA`（入参 r4=通道号）读表项 `u32[0x8400 + ch*0x50]` 得描述符指针 desc，再读器件状态字节 `u8[desc+0x100]`，提取 **bits3..2**（`lsl2 #0xC` / `lsr2 #0xE`）与 3 比较；门控 `0x1A1B08`（入口索引 r9，`mov r4,r9`）放行条件 = **helper(…) 非零 OR `u8[0x84A2]≠0`**（`or r4,r0; cmp #0; bne`），失败出口 `0x1A1B36`（r4=0xFFFFFCD1，清 [0x84A2]）。
2. **R29 记法订正**：R29 称“对象首字 top2 位 !=3”，实测状态字段不是表项首字，而是**描述符器件窗 `desc+0x100` 的 bits3..2**；表基址 0x8400、步长 0x50、索引 r9；`0x84A2` 是独立的旁证状态字节（OR 参与判定）。
3. **自然启动动态复核（nat，trace 11,177,415 步未截断）**：表项 desc0=0x60000000、desc1=0x61000000（固件初始化 `0x1A359C` 已填）；末态 `0x60000100=0x2C`（bits3..2=3）、`0x61000100=0x80`（bits3..2=2）、`[0x84A2]=1`、`[0x84A1]=0`；门控 `0x1A1B08` 命中 1 次、helper 命中 4 次；门后 `0x1A378E/0x1A363A/0x1A37CA/0x1A1C16/0x1A1DEE/0x1A3898/0x1A1E80/0x1A3916` 各进入 1 次 → 门控分支 `0x1A1B40` 在 nat 中已被走过；aux1/2/3 全程仅 0 值写（初始化清零），**武装 0x8000 / GO 0x4000 写 0 次，vec 0x27 受理 0 次，aux 描述符/缓冲窗 nonzero 计数全 0**。
4. **反事实放行（cf，诊断激励，trace 10,390,640 步未截断）**：启动前 M 包预置 desc 指针（回读一致：0x60000000 / 0x61000000），poke-on-pc=0x1A1B08 置 `60000100:0C00,61000100:0C00`（模型日志：`poke-set 2 组（本拍改了 1 组）pc=0x001a1b08 第 1 次`）。**cf 与 nat 的 PC 命中、aux 写分类、vec27、窗口快照逐项一致**：单凭把 desc+0x100 bits3..2 置 3 不能打通 aux 武装链；0x1A1B08 这条对象状态位不是当前配方下的唯一/绑定阻塞点。
5. **门后仍缺的判定（STATIC + 动态对照）**：
   - 服务 `0x1A3D68` 再次读 desc+0x100，提取 **bits7:6**（`lsl2 #0xA`/`lsr2 #0xF`）与常量 **27(0x1B)** 比较（`ldub #27,r0; cmp r0,r4`）；nat/cf 末态两通道 bits7:6 均为 0/2，不匹配。
   - `0x1A363A` 读 `[0x84A1]`，==1 走 desc+0xC/+0x10/+0x24 分支，否则走 desc+0x8/+0x10/+0x24 分支；nat/cf 末态 `[0x84A1]=0`，取 else 分支。
   - `0x1A378E` 经 `int #0x40`（r12=0xAB 符号扩展，r4=0xA / 0x1E）发起两次服务调用，再经 `0x1A3CC8`/`0x1A3D68` 做描述符字段回填；该服务返回/状态不满足前不会走到 aux 通道武装写。
6. **walker B / tag 边界（STATIC，降级结论）**：walker A `0x13E474` 静态 8 个 call 站点（4 个包裹函数 `0x13FE32/0x1411D8/0x141308/0x14147C`）；walker B `0x1408D2` **无静态外部调用者**（仅内部自递归 `0x140B08`），也无 raw u32 指针登记。tag `0x960007/0x970007/0x980007/0x990003` 是 0x1C4000 分派表记录（+0x00 flags/+0x04 handler/+0x08 tag/+0x0C argc；锚点 0x1C46A0/6B0/6C0/6D0 回归 PASS），调用点 tag 来自**事件/队列消息体字段**（entry+0x5C 字、entry+0x8D 字节移位 OR 进 r1，掩位 `and #0xFFFFFF0F`），ROM 内无常量生成站点；静态边到包裹函数二层上游为止，未能落到具体任务/事件环表项。

## 静态证据表

### 门控与 helper 解码（固件 0x1A36DA / 0x1A1B08）

| PC | 指令（反汇编） | 含义 |
|---|---|---|
| 0x1A36DA | `ldi:8 #0x50,r0; mul r0,r4; mov dr5,r0` | 索引 = ch*0x50 |
| 0x1A36E0 | `ldi:32 #0x8400,r13; ld r0,r5` | desc = u32[0x8400+ch*0x50] |
| 0x1A36E8 | `ldi:20 #0x100,r13; ldub r5,r0` | 状态字节 = u8[desc+0x100] |
| 0x1A36EE | `lsl2 #0xC; lsr2 #0xE; cmp #0x3` | bits3..2 == 3 则返回 1，否则 r4=0 |
| 0x1A1B0E | `mov r4,r9` | 入口通道号 r9 → 索引 |
| 0x1A1B14 | `ldi:32 #0x8400,r10` | 表基址 |
| 0x1A1B20 | `ldi:32 #0x84A2,r8` | 旁证字节地址 |
| 0x1A1B26 | `call r12`（r12=0x1A36DA） | 调 helper |
| 0x1A1B2E | `ldub r8,r0; or r4,r0; cmp #0; bne 0x1A1B40` | helper OR [0x84A2]，非零放行 |
| 0x1A1B36 | `stb r8,r0; ldi:32 #0xFFFFFCD1,r4` | 失败出口（r4=0xFFFFFCD1，清 [0x84A2]） |

### 表项/状态字段写者普查（STATIC，探针静态段 + R29 文档复核）

- 表基址 `0x8400` 全 ROM 普查：97 处 `ldi:32 #0x8400` 站点；探针窗口内检出 5 条表内/描述符字段写访问：
  - `0x4080A` stb（rj=1）；`0x1A2DA8` sth（rj=8）；`0x1A2F24` stb（rj=8）；`0x1A3028` stb（rj=8）；`0x1A31C4` stb（rj=9）。
- 描述符指针表项 `u32[0x8400+ch*0x50]`：仅表初始化 `0x1A359C` 写入（ch0=0x60000000，ch1=0x61000000，P3 复核）；其后 `0x1A3682/0x1A36AE` 只填 desc+0x02/+0x03/+0x04/+0x06 等字段。
- **desc+0x100 状态字节：固件侧未检出 store 站点**（helper 与门后服务均只读），判为器件状态只读寄存器；nat/cf 末态值来自模型器件窗（0x60000000=CF 控制器窗，0x61000000=dual60 窗）。
- 兄弟状态字节既有写者（沿用 busy_flag_clear / gate3_source 记录，本轮未重扫）：
  - 忙字节 +0x4F：`0x1A3760` 写 1、`0x1A376C` 写 0、`0x1A493A` 写 0、`0x15D52A` 写 0。
  - `0x84A2`：`0x15C868` 写 0、`0x15CBB2` 写 1（任务 21 `0x15CB52`）、`0x15CDCE` 写 0。
  - `0x84A1`：全 ROM 仅 `0x1A3656` 一处读引用，无 ROM 写者。
- helper `0x1A36DA` 静态调用者：`0x15C840`、`0x15CB52`（任务 21 / 0x84A2 写 1 方）、`0x15D4A0`、`0x1A0266`（被 R29 下游目标 `0x1A0E80` 回查调用）、`0x1A14F2`、`0x1A1B08`、`0x1A4902`。

### 分派表 / walker 回归

| 锚点 | handler | tag | argc | 回归 |
|---|---|---|---|---|
| 0x1C46A0 | 0x158E8A | 0x960007 | 4 | PASS |
| 0x1C46B0 | 0x158F1A | 0x970007 | 8 | PASS |
| 0x1C46C0 | 0x158FE4 | 0x980007 | 8 | PASS |
| 0x1C46D0 | 0x1590B8 | 0x990003 | 2 | PASS |

- 两条 walker 均在循环内 `ldi:32 #0x1C4000`（0x13EBE6 / 0x140932，P6 PASS）。
- walker A 外部 call 站点：0x140136、0x140164、0x140190、0x141242、0x14132C、0x141398、0x14145E、0x141488；二层上游静态可见：0x13EE6E、0x141AF4、0x142592、0x141DE0、0x142600、0x142450、0x13F778、0x14068E。
- walker B `0x1408D2`：无静态外部 call 站点。

## 动态证据表

### nat / cf 末态快照（两例一致）

| 项 | nat | cf（诊断激励） |
|---|---|---|
| trace 步数 | 11,177,415（未截断） | 10,390,640（未截断） |
| desc0 [0x8400] | 0x60000000 | 0x60000000（preset 回读一致） |
| desc1 [0x8450] | 0x61000000 | 0x61000000（preset 回读一致） |
| [0x844F] | 1 | 1 |
| [0x84A1] | 0 | 0 |
| [0x84A2] | 1 | 1 |
| 0x60000100 | 0x2C (44) | 0x2C (44) |
| 0x61000100 | 0x80 (128) | 0x80 (128) |
| vec 0x27 受理 | 0 | 0 |
| watch 记录 | 0 | 0 |
| aux 武装/GO 写 | 0 / 0 | 0 / 0 |
| aux 窗口 nonzero | 全 0 | 全 0 |

### 关键 PC 命中（nat = cf）

| 类别 | PC | 命中 |
|---|---|---|
| 门控链 | 0x14F034 / 0x1A1B08 / 0x1A36DA | 1 / 1 / 4 |
| 门后链 | 0x1A378E / 0x1A363A / 0x1A37CA / 0x1A1C16 / 0x1A1DEE / 0x1A3898 / 0x1A1E80 / 0x1A3916 | 各 1 |
| R29 下游目标 | 0x1A0E80 / 0x1466CC / 0x145710 | 0 / 0 / 0 |
| aux1/2 助手 | 0x13075C / 0x132986 / 0x132B4A / 0x130E16 / 0x131956 / 0x131C86 / 0x132364 / 0x14DDE6 | 全 0 |
| aux3 配置/handler | 0x150DCE / 0x150F66 / 0x158FE4 | 全 0 |
| walker | 0x13EBC2 / 0x1408E6 / 0x13EBE6 / 0x140932 | 全 0 |
| ISR 0x042C9E / T2 0x1200AC / T4 0x126454 | — | 0 / 1 / 1 |

- aux 通道写分类（nat=cf）：aux1 清零 2、aux2 清零 2、aux3 清零 1；无 arm/GO/other。
- 模型日志中 aux 通道仅在 step≈191k 初始化清零，末段 step≈10.38M 为状态只读（0x400F0000 +0x0a、0x401F0000 +0x0a、0x400B0000 +0x06 读回 0）。

## 反事实放行判定（诊断激励，非自然/真机证明）

- **门控语义已证（静态 + 动态旁证）**：0x1A1B08 的 OR 放行条件已逐指令解码；nat 中门后三个 callees 各进入 1 次，分支 0x1A1B40 已被走过。
- **链未走通**：cf 置位后下游命中与 nat 逐项相同，aux 武装/GO 与 vec27 仍为 0；aux 描述符/缓冲窗未被回填。
- **门后第一处新阻塞（按静态顺序）**：
  1. `0x1A363A`：`[0x84A1]==1` 判定（末态 0，走 else 分支）；
  2. 服务 `0x1A3D68`：desc+0x100 bits7:6 == 27(0x1B) 判定（末态 ch0=0、ch1=2，不匹配）；
  3. `0x1A378E` 的 `int #0x40`（r12=0xAB）服务返回/完成状态未满足，描述符回填停在 `0x1A3CC8`/`0x1A3D68` 阶段。
- 尚未排除：是否还需另一组对象/状态位（如 desc+0x107/+0x108、+0x150..+0x157 这组 0x1A37CA 回填字段，或 0x844F/0x84B4 等兄弟字节）配合；本轮探针未对这些位做反事实置位。

## 更正清单（相对 R29）

1. R29“对象状态 top2 位”订正：状态字段 = desc+0x100 **bits3..2**（不是表项首字）；表基址 0x8400、步长 0x50、索引 r9。
2. 门控判定为 OR 语义：helper(desc+0x100 bits3..2==3) **OR** [0x84A2]≠0；R29 只记了 helper 一侧。
3. nat 中门控分支实际已走到（0x1A378E 等门后 callees 各 1 次命中），阻塞点在门后服务/状态判定，不在 0x1A1B08 入口判定本身。

## 遗留 / 未闭环

1. desc+0x100 bits7:6==27 的器件语义与置位路径未定位（固件无写者，疑为外设/ISR 回填；0x1A3D68 服务循环 `0x1A3D8E..0x1A3DC4` 带 0x64 轮询上限，未见触发）。
2. `0x84A1` 的初始化/来源未定位（ROM 无写者，疑为 RAM 清零后由器件或另一任务填充）。
3. walker A 四包裹函数归属的任务/事件环/命令表项未落到静态边；walker B 无静态入口，触发路径待动态队列消息追踪。
4. 未对 desc+0x107/+0x108、+0x150..+0x157、0x844F/0x84B4 等兄弟字段做反事实置位；aux 武装链的完整前置条件尚未闭环。
5. 0x61000100 窗在 poke 时被模型跳过一组（“本拍改了 1 组”），ch1 状态位未在 cf 中实际改写。

## 复现命令

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
D300_QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r30_aux_obj_release.py
# 保留临时工件：追加 --keep
```

## 清理

- 探针默认结束 `rmtree` 自有 work 目录 `/home/poohfch/d300work/r30_aux_obj_release`；`--keep` 可保留。
- 既有夹具未触碰：`B3000112.bin`、`ctx_*.raw`、`gate_*.log`、`r29_*` 均只读。
