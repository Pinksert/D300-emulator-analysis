# Round 31-D（tag=aux_state）：desc+0x100 状态字段译码订正、`[0x84A1]` 来源排查与单变量反事实诊断

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 0x40000，TBR 0xEFC00，大端，只读；版本串 `Ver.1.12 `，探针 P0 复核）
- 探针：`qemu-fr/tools/probe_r31_aux_state.py`
- 工件：`results/analysis/artifacts/r31_aux_state/r31_aux_state.json`
- QEMU：`/home/poohfch/qemu/build-fr/qemu-system-fr`（**未重建、未改 C/H**；源码只读查看）
- 模板：`results/analysis/r30_aux_obj_release.md`、`qemu-fr/tools/probe_r30_aux_obj_release.py`

## 口径与边界

- 静态：仅反汇编/交叉引用与 QEMU C/H、oracle 只读查看，结论标 STATIC。
- 动态：自然启动配方沿用 R29/R30（D300_CF=1、SER50_IRQ=1、DISPATCH=1、TIMER_TICK=1/MS=2/LVL=0x12/MAX=800、FW_STAGE=1、FLASH/FW_PEER/EXPEED/COLD_RESET/DISP_DONE_IRQ/AUX_DESC_RAM=1）。
- 反事实（cf84a1 / cfdesc）与监视边界例（watchb）均为**诊断激励/模型边界**，只用于判定可达性，**不构成自然启动/真机证明**。
- 本轮不做 git add/commit/push，不改仓库其它文件，不改 C/H，不重建 QEMU。
- 断言口径：可失败比较走 `check()`；观测计数/快照/零命中走 `info()`；静态解码记 STATIC。退出码 0=PASS，1=FAIL，2=环境错误。

## 结论速览

1. **R30 对 `0x1A3D68` 的译码两处都错（STATIC，已逐条复核）**：
   - 字段宽度：`lsl2 #0xA`（移位 26）/ `lsr2 #0xF`（移位 31）作用在零扩展字节上，提取的是 **bit5（1 位字段）**，**不是** R30 记的 bits7:6。
   - 比较操作数：`0x1A3DA4` 是 `ldr14ub r0,[R14+disp8=27]`（栈帧局部字节载入），**27 是 R14 相对栈帧位移，不是立即数常量 0x1B(27)**；`0x1A3DA6 cmp r0,r4; bne`。
   - 数值核验：0x2C bit5=1，0x80 bit5=0；helper `0x1A36DA` 的 `lsl2#0xC(28)/lsr2#0xE(30)` 才是 bits3:2（0x2C→3，0x80→2）。
2. **门后 8 站点访问序（nat 自然例，按 first_hit_step）**：`0x1A1B08`(941443) → `0x1A378E`(941485) → `0x1A363A`(1541249) → `0x1A37CA`(1541275) → `0x1A1C16`(1541308) → `0x1A1DEE`(1542725) → `0x1A3898`(1542993) → `0x1A1E80`(1543107) → `0x1A3916`(1555560)。helper `0x1A36DA` 首命中 254232。
3. **`0x1A363A` 分支（nat）**：`[0x84A1]=0` → 走 else 分支（desc+0x8/+0x10/+0x24）；==1 路径（desc+0xC/+0x10/+0x24）自然例未进入。
4. **`desc+0x100` 模型来源（STATIC，只读 C/H）**：0x60000000=CF 控制器窗（`d300_cf.c` `CF_R_SLOT_STATUS=0x100`），0x61000000=第二通道（present=false，status=0x80）；该字节**只读**，读返回模型 `slot_status`（环境常量，ch0 默认 0x2C），guest 写 +0x100 在 cf_write 中 `break` 丢弃；模型内无状态机改写它。dual60 模型与 oracle 同口径只读。**自然固件 ROM 对 desc+0x100 无 store 站点；当前模型缺“器件就绪/状态翻转”旋钮，自然固件无法把它写成服务所需新值。**
5. **`[0x84A1]` 来源**：静态全 ROM 普查 52 处 `ldi:32 #0x84A0..0x84A3` 引用，**仅 `0x1A3656` 一处读 0x84A1，无 ROM 写者**；0x84A0/84A2/84A3 才有邻近写站点。动态监视边界例（watchb）在停滞前只抓到两批同值清零写（0x84A0..A3、0x84A4..A7），**无非零写触及 0x84A1**。
6. **反事实诊断（均未打通 aux，诊断激励非自然/真机）**：
   - `cf84a1`：启动前 preset `[0x84A1]=1` 回读一致，但被早期 RAM 清零覆写回 0，末态仍 0；`0x1A363A` 仍走 else，下游命中与 nat 逐项一致。
   - `cfdesc`：poke-on-pc `60000100:0C00,61000100:0C00`；两窗状态字节被模型只读丢弃，末态仍 0x2C/0x80；下游命中与 nat 逐项一致。
   - 三例 aux1/2/3 仅零值写（2/2/1），**武装 0x8000 / GO 0x4000 写 0 次，vec 0x27 受理 0 次，aux 描述符/缓冲窗 nonzero 全 0**。
7. **监视模型边界（本轮新记录）**：d300-watch 监视器读不回落到 SDRAM（shadow 全零），在活 RAM 0x84A0 上挂窗会把早期读 diverted 到全零 shadow，boot 在到 gate 前停滞（watchb 200,736 步，gate/body 0 命中）。故 0x84A0 区无法在可达自然例内做透明写监视；写记录只覆盖停滞前窗口。

## 静态证据表

### `0x1A3D68` 服务循环逐条译码（固件 0x1A3D9E..0x1A3DA8）

| PC | 指令 | 含义（订正后） |
|---|---|---|
| 0x1A3D9E | `ldub r4,[r11]` | 普通寄存器间接字节读（rj=11）；捕获例 r11=0x1F40（内部对象地址，非 0x60000000 器件窗） |
| 0x1A3DA0 | `lsl2 r4,#0xA` | 左移 u4+16=26 位 |
| 0x1A3DA2 | `lsr2 r4,#0xF` | 右移 u4+16=31 位；合成提取 **bit5**（1 位） |
| 0x1A3DA4 | `ldr14ub r0,[R14+27]` | 栈帧相对字节载入；**27=disp8 栈帧位移**，非立即数 27/0x1B |
| 0x1A3DA6 | `cmp r0,r4` | 比较 [r11] 的 bit5 与 [r14+27] 局部字节 |
| 0x1A3DA8 | `bne` | 不等跳转 |

- 移位量口径（`target/fr/insns-impl.c` `trans_lsl2/trans_lsr2`）：移位 = `u4 + 16`。
- 提取核验：`bit5(0x2C)=1`，`bit5(0x80)=0`；helper `0x1A36DA` bits3:2：`bits3:2(0x2C)=3`，`bits3:2(0x80)=2`。
- 待复核：0x1A3D9E 读取的 r11 在该循环是否等同某描述符基址，捕获例为 0x1F40，与 0x60000000 器件窗不符；R30“读 desc+0x100”的归属在本循环未能确认。

### `0x1A363A` 分支（固件 0x1A3656..0x1A3668）

| PC | 指令 | 含义 |
|---|---|---|
| 0x1A3656 | `ldi:32 #0x84A1,r12` | 载入旁证字节地址 |
| 0x1A365C | `ldub r0,[r12]` | 读 [0x84A1] |
| 0x1A365E | `cmp r0,#1` | 与 1 比较 |
| 0x1A3660 | `bne:d` | 不等走 else |
| 0x1A3662/666/668 | desc+0xC/+0x10 路径（==1） | 相等分支 |
| else | desc+0x8/+0x10/+0x24 路径 | nat `[0x84A1]=0` 走此路 |

### `0x1A378E` 服务调用 / `0x1A3CC8` 字段 RMW

| PC | 指令 | 含义 |
|---|---|---|
| 0x1A37A6 | `ldi:8 #171,r12; extsb` | r12=符号扩展 0xAB |
| 0x1A37A4 | `ldi:8 #10,r4` | r4=0xA |
| 0x1A37AA | `int 0x40` | 第一次服务调用（r12=0xAB, r4=0xA） |
| 0x1A37B2 | `ldi:8 #30,r4` | r4=0x1E |
| 0x1A37B6 | `ldi:8 #171,r12; extsb` | r12=0xAB |
| 0x1A37B8 | `int 0x40` | 第二次服务调用（r12=0xAB, r4=0x1E） |
| 0x1A3CDC | `bandh` RMW mask u4=0xB | 描述符字段半字清位 |
| 0x1A3CF2 | `borh` RMW mask u4=0x4 | 描述符字段半字置位；`ret` |

### `desc+0x100` 模型来源（STATIC 只读 C/H + oracle）

- `hw/fr/d300_cf.c`：`CF_R_SLOT_STATUS=0x100`；读返回 `s->slot_status`；写 `case CF_R_SLOT_STATUS: /* Read-only */ break` 丢弃。ch0 present=1、status=0x2C（`D300_CF_STATUS` 默认），ch1 present=false、status=0x80；`slot_status` 无模型状态机改写。
- `hw/fr/d300_dual60.c`：`DUAL60_R_STATUS=0x100` 只读，读返回 `s->status`（环境常量），写留痕忽略。
- `emu/frbox/dev_dual60.py`：`R_STATUS=0x100` 只读整字节由 env status 驱动；`set_status(byte/field)` 是唯一改写路径（反事实用）。
- ROM 静态：固件侧未检出对 desc+0x100 的 store 站点，判为器件状态只读寄存器。

### `[0x84A1]` 静态写者普查

- 52 处 `ldi:32` 立即数落在 0x84A0..0x84A3；其中 **0x84A1 仅 `0x1A3656`（读）**。
- 0x84A0 写站点：0x15C83E、0x15C8B8、0x1A2242、0x1A2504、0x1A26B0；0x84A2 写站点：0x15C868、0x15CBB2、0x15CDCE 等；0x84A3 写站点：0x1A2544、0x1A2596、0x1A2702、0x1A2754、0x1A31A8、0x1A4562。均为邻近字节/半字/字访问，不触及 0x84A1。

## 动态证据表

### 末态快照（nat / cf84a1 / cfdesc / watchb）

| 项 | r31_nat | r31_cf84a1（诊断） | r31_cfdesc（诊断） | r31_watchb（边界） |
|---|---|---|---|---|
| trace 步数 | 10,703,985 | 10,896,611 | 10,597,034 | 200,736 |
| 截断（<40M） | 否 | 否 | 否 | 否 |
| desc0 [0x8400] | 0x60000000 | 0x60000000 | 0x60000000 | 0x00000000 |
| desc1 [0x8450] | 0x61000000 | 0x61000000 | 0x61000000 | 0x00000000 |
| 0x60000100 | 0x2C (44) | 0x2C (44) | 0x2C (44) | 0x2C (44) |
| 0x61000100 | 0x80 (128) | 0x80 (128) | 0x80 (128) | 0x80 (128) |
| [0x84A0] | 0 | 0 | 0 | 0 |
| [0x84A1] | 0 | 0（preset 1 被清零覆写） | 0 | 0 |
| [0x84A2] | 1 | 1 | 1 | 0（停滞前未置位） |
| [0x84A3] | 0 | 0 | 0 | 0 |
| vec 0x27 受理 | 0 | 0 | 0 | 0 |
| aux 写（zero/arm/go/other） | 2/0/0/0 · 2/0/0/0 · 1/0/0/0 | 同 nat | 同 nat | 0/0/0/0 |
| 监视器记录 / diff | 0 / 0 | 0 / 0 | 0 / 0 | 8 / 0 |

### 关键 PC 命中（nat=cf84a1=cfdesc，first_hit_step 见 JSON）

| 类别 | PC | nat 命中 |
|---|---|---|
| helper | 0x1A36DA | 1（254232） |
| 门控 | 0x1A1B08 | 1（941443） |
| 门后链 | 0x1A378E | 1（941485） |
| 门后链 | 0x1A363A | 1（1541249） |
| 门后链 | 0x1A37CA | 1（1541275） |
| 门后链 | 0x1A1C16 | 1（1541308） |
| 门后链 | 0x1A1DEE | 1（1542725） |
| 门后链 | 0x1A3898 | 1（1542993） |
| 门后链 | 0x1A1E80 | 1（1543107） |
| 门后链 | 0x1A3916 | 1（1555560） |

### reglog 快照（nat，挂 0x1A3DA6）

- r11=0x00001F40，r14=0x00000100，r13=0x00008400；
- 跟进内存：`[r11]=0x00`、`[r11+0x100]=0x00`、`[r14+27]=0x00`；比较两侧均为 0，`bne` 未跳出。

### watchb 监视记录（停滞前，全同值清零）

| step | addr | size | old | new | pc |
|---|---|---|---|---|---|
| 108437 | 0x84A0 | 1 | 00 | 0 | 0x403AE |
| 108437 | 0x84A1 | 1 | 00 | 0 | 0x403AE |
| 108437 | 0x84A2 | 1 | 00 | 0 | 0x403AE |
| 108437 | 0x84A3 | 1 | 00 | 0 | 0x403AE |
| 172278 | 0x84A4 | 1 | 00 | 0 | 0x40408 |
| 172278 | 0x84A5 | 1 | 00 | 0 | 0x40408 |
| 172278 | 0x84A6 | 1 | 00 | 0 | 0x40408 |
| 172278 | 0x84A7 | 1 | 00 | 0 | 0x40408 |

## 断言与计数

- 汇总：**PASS=22，FAIL=0，INFO=3，STATIC=6**；退出码 0。
- 可失败比较（check）：固件版本串、S1 位域/移位/操作数、S2 分支载入、S3 int 0x40、S4 RMW mask、自然例会话就绪、cf84a1 回读、三例 trace 未截断。
- 观测/零命中（info）：cf84a1 末态 84A1 被覆写、cfdesc poke 应用、watchb 监视边界计数。
- 无恒真断言；反事实/边界均显式标注，未冒充自然或真机。

## 遗留 / 未闭环

1. 0x1A3D68 循环 r11（捕获 0x1F40）与描述符/器件窗的对应关系未钉死；`[r14+27]` 栈帧局部字节由何设置未定位。
2. `[0x84A1]` 在 ROM 内无写者；疑为 RAM 清零后由器件/另一任务填充，但当前模型与可达自然例未能观察到非零写入。
3. desc+0x100 的“器件就绪翻转”在模型内无旋钮；dual60/CF 窗均只读，自然固件无法改写。
4. 未对 desc+0x107/+0x108、+0x150..+0x157、0x844F/0x84B4 等兄弟字段做反事实置位；aux 武装链完整前置条件未闭环。
5. watch 模型读不穿透 SDRAM，活 RAM 区透明监视受限；如需精确观察 0x84A0..A3 全部写，需模型侧提供穿透式读回（本轮不改 C/H）。

## 复现命令

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r31_aux_state.py
# 保留临时工件：追加 --keep
```

## 清理

- 探针默认结束 `rmtree` 自有 work 目录 `/home/poohfch/d300work/r31_aux_state`；`--keep` 可保留。
- 既有夹具未触碰：`B3000112.bin`、`ctx_*.raw`、`gate_*.log` 等只读保留；本轮临时基线目录与 pycache 已清理，结束时无残留 qemu-system-fr 进程。
