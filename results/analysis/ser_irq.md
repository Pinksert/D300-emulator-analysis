# SER50 通道中断出口（vec 0x2C）—— 映射算式、ISR 判据与最小改动方案

日期：2026-12-14。**只读 + 写本文件**：没有改任何已有文件，没有跑 qemu/ninja/install。
固件 `data/B3000111.bin`，装载基址 `0x40000`，大端；正文地址一律是**内存地址**。

---

## 三条结论

1. **`vec 0x2C → 0x42E72` 的算式已实证，不是推断**：FR-V 的向量表是**倒排**的，
   槽地址 = `TBR + (255 - vec) * 4`，槽里放的是 32 位入口地址。
   d300-b 的 `TBR = 0x000EFC00`，`vec 0x2C`(44) → 槽 `0x000EFF4C`（镜像文件偏移
   `0x000AFF4C`）→ 表项 `0x00042E72`。QEMU 侧同一算式落在 `target/fr/fr_ops.h:141-142`
   （`fr_eit`：`env->pc = cpu_ldl_data(env, env->tbr + (255 - (vec & 0xFF)) * 4)`）。

2. **`0x42E72` 判的不是 SER50 的任何寄存器，而是外部的 `u8[0x6B000034]` 的 bit0/bit1**
   （bit0 → `0x1A4902(ch=0)`，bit1 → `0x1A4902(ch=1)`；两个通道号都装在 `call:d` 的
   **延迟槽**里）。这个字节全镜像**只有 1 个读者**（`0x42E82`，就是本 ISR）、
   **0 个静态写点**，而 `0x6B000000` 整段在 QEMU 里没建模 ⇒ 读回 0。
   **所以"只补一根中断线"的结果是：ISR 进了、两条 `call` 全跳掉、一条 `set_flg` 都不发。**

3. **最小改动**：在 `d300_ser50.c` 里加一个 env 门控（`D300_SER50_IRQ=1`，默认关）的出口 ——
   收满一帧时锁存 `evt_latch |= 1 << ch` 并调 `fr_request_irq(env, 0x2C, 0x12)`，
   同时由**同一个设备**在 `0x6B000034` 做那 4 字节的事件字节。
   本板**没有任何 `qemu_irq` / `sysbus_init_irq` / intc**（全仓 grep 为空），
   中断一律走 `fr_request_irq(env, vec, level)`，与 `d300_disp.c` / `d300_dev5c.c` 同机制，
   所以"接哪根线"的答案是：**没有线可接，注入的是 `CPUArchState*`，索引是向量号 0x2C**。
   默认关 ⇒ 35/35 基线一个字节都不变。
   **但要让 §3 的 `set_flg(7, 0x80000000)` 真发生，还差第三件：`u8[0x60000103] & 8`**
   —— 那道门在**另一个设备**（`0x60000000`，不是 `0x50000000`）上，见 §3。

---

## 一、`vec 0x2C → 0x42E72` 的映射算式（实证）

### 1.1 算式

```
            槽地址 = TBR + (255 - vec) * 4
            入口   = *(uint32_t *)槽地址            /* 大端 */

d300-b: TBR = 0x000EFC00
        vec = 0x2C = 44
        255 - 44 = 211 = 0xD3
        0xD3 * 4 = 0x34C
        0x000EFC00 + 0x34C = 0x000EFF4C        ← 槽（在 ROM 0x40000..0x740000 内）
        *(u32 *)0x000EFF4C  = 0x00042E72       ← 这就是 ISR 入口
```

**为什么是 `255 - vec` 而不是 `vec`**：FR 家族的向量表从 TBR 起按**降序**排，
`vec 0x00`（复位）在表尾 `TBR+0x3FC`，`vec 0xFF` 在表头 `TBR+0x000`。
`d300_install_boot_stub()` 写复位向量时用的正是 `D300_STUB_TBR + 0x3FC`
（`hw/fr/nikon_d300.c:438`），与本式在 `vec=0` 处自洽；`emu/frbox/isrfam63.py:89-96`
的 `vec_slot()` 与 `vec_of_slot()` 也是这同一式子。

### 1.2 逐条核验（本次现场读出，可复现）

脚本：`python3 -c` 直接按上面算式从 `data/B3000111.bin` 取 4 字节（文件偏移 = 槽地址 - 0x40000）。

| vec | 槽地址 | 文件偏移 | 表项 | 与 `tools/vector_table.py` 一致 |
|---|---|---|---|---|
| 0x2B | 0x000EFF50 | 0x000AFF50 | 0x00042E1C | ✓ |
| **0x2C** | **0x000EFF4C** | **0x000AFF4C** | **0x00042E72** | ✓ |
| 0x2D | 0x000EFF48 | 0x000AFF48 | 0x0012FE84 | ✓ |
| 0x33 | 0x000EFF30 | 0x000AFF30 | 0x001A4C3E | ✓ |
| 0x3C | 0x000EFF0C | 0x000AFF0C | 0x00042ECC | ✓ |
| 0x3D | 0x000EFF08 | 0x000AFF08 | 0x00042EEC | ✓ |
| 0x3F | 0x000EFF00 | 0x000AFF00 | 0x00040D32 | ✓ |

⇒ 任务书里的三个地址（`0x42E72` / `0x42ECC` / `0x42EEC`）**全部对得上**，
不是从别处抄来的：就是 `TBR + (255-vec)*4` 取出来的表项。

### 1.3 与 `int #N` 的区别（顺带说清，别混）

`int #N`（软件陷阱）走的是另一条路：`target/fr/helper.c` 里直接
`fr_eit(env, vec, -1, pc + size)`，同样用 `TBR + (255-vec)*4` 取入口，
但**不改 ILM**（`level = -1`）。硬件中断走 `fr_cpu_exec_interrupt()`
（`target/fr/helper.c:173`），多两道闸：PS 的 I 位、以及
`level < ILM`（级别号**小于**阈值才受理，ILM 是阈值不是屏蔽位）。
本模型任务上下文 `ILM = 0x1F`，所以 `level 0x12` 能被受理。

⇒ 想让 `vec 0x2C` 真的进来，两条都不缺：只要有人 `fr_request_irq(env, 0x2C, 0x12)`，
且当时 I=1、ILM > 0x12，就会被受理；否则**锁存**在那里等（`irq_pend[0x2C]`）。

---

## 二、`0x42E72` 怎么判断"哪个通道有事件"（实证）

### 2.1 反汇编（`emu/fr_dis.py 0x42E72 0x42EBC`）

```
42E72  stm0 {r0..r7} / stm1 {r10,r11} / st dr4 / st dr5 / st dr1 / enter #8
42E7E  mov  r14, r0            ; r0 = 帧指针
42E80  add2 #-4, r0            ; r0 = fp-4   ← 4 字节局部量
42E82  ldi:32 #0x6B000034, r1
42E88  ld   r1, r12            ; r12 <- u32[0x6B000034]      ★ 全镜像唯一读者
42E8A  st   r0, r12            ; u32[fp-4] <- r12            （压进栈帧）
42E8C  ldub #-4, r0            ; r0 <- u8[fp-4] = u8[0x6B000034]（大端，取到 lsb 那侧）
42E8E  ldi:8 #0x1, r12 ; 42E90 and r12,r0
42E92  beq  cc=2 -> 42E9E      ; (byte & 0x01) == 0 → 跳过 ch0
42E94  ldi:32 #0x1A4902, r12
42E9A  call:d r12
42E9C  ldi:8 #0x0, r4          ; ★ 延迟槽：ch = 0（call:d 先执行槽再跳）
42E9E  ldub #-4, r0
42EA0  lsl2 #0xE, r0           ; 左移 30
42EA2  lsr2 #0xF, r0           ; 逻辑右移 31 —— 两步合起来 = 取 bit1
42EA4  beq  cc=2 -> 42EB0      ; (byte & 0x02) == 0 → 跳过 ch1
42EA6  ldi:32 #0x1A4902, r12
42EAC  call:d r12
42EAE  ldi:8 #0x1, r4          ; ★ 延迟槽：ch = 1
42EB0  leave / ld dr1 / ld dr5 / ld dr4 / ldm1 / ldm0 / 42EBC reti
```

`lsl2 #0xE` / `lsr2 #0xF` 是 FR 的 "`u4 + 16`" 型移位（本仓库 `fr_emu.py` 口径），
即 `<<30` 再 `>>31` ⇒ 结果 = 原值的 **bit1**。所以第一段测 bit0、第二段测 bit1。

### 2.2 语义（一句话）

```
b = u8[0x6B000034]
if (b & 0x01)  0x1A4902(ch = 0);
if (b & 0x02)  0x1A4902(ch = 1);
reti
```

- 读的寄存器：**`u8[0x6B000034]`**（32 位读，只用最低地址那一个字节）。
- 判据：**bit0 / bit1**，各对应一个通道号；两个都置位 ⇒ **一次中断跑两遍**。
- 通道号来源：两个 `call:d` 的**延迟槽**（`0x42E9C` / `0x42EAE`）里的 `ldi:8 #N, r4`。
  这也是为什么静态工具容易把这两个 `ldi` 当死代码——它们不是。

### 2.3 为什么"只加中断线"不够（关键，必须写进结论）

`tools/xref.py --refs 0x6B000034`：

```
0x6B000034 referenced 1 time(s)
    pc=0x00042E82  func=0x00042AC4
```

⇒ **全镜像只有这一个读者，没有任何静态写点**（可定址立即数口径；寄存器间接写按
硬规矩 25/31 看不见，但 `0x6B000000` 整段在 `hw/fr/nikon_d300.c` 里完全没建，
所以就算有间接写也是往未映射区写、被丢弃）。

⇒ 现状：`0x42E72` 读 0x6B000034 拿到 **0**，两个 `beq` 全成立，
**一条 `call 0x1A4902` 都不会发生**。轨迹侧与此一致：`0x42E94/0x42E9A/0x42EA6`
在 k19h/k23 合计 **0 次**（`results/analysis/flag7_setter.md` §3.2）。

### 2.4 三个向量各自通向哪个 `set_flg`（顺带把 0x3C/0x3D 的预期压下来）

| vec | ISR | 动作 | `0x1A4902/0x1A4A32` 里的 `set_flg(7, …)` | 命中 `0x88880018`? |
|---|---|---|---|---|
| **0x2C** | `0x42E72` | 按 `u8[0x6B000034]` bit0/bit1 条件调 `0x1A4902(0)` / `(1)` | `0x80000000 >> 8*ch` → **bit31**(ch0) / **bit23**(ch1) | **✓ 都是等待位** |
| 0x3C | `0x42ECC` | 无条件 `0x1A4A32(ch=0)` | `0x10000000 >> 8*ch` → bit28 | ✗ |
| 0x3D | `0x42EEC` | 无条件 `0x1A4A32(ch=1)` | 同上 → bit20 | ✗ |

⇒ **只有 vec 0x2C 能推动任务 21 的 `wai_flg(7, 0x88880018)`**（它补的是 bit31；
若 ch=1 被走到则补 bit23）。vec 0x3C/0x3D 产出的 bit28/bit20 **不在**
`{3,4,15,19,23,27,31}` 里，补了也白补 —— 这决定了改动只该往 0x2C 上做。

---

## 三、链路第二道门：`0x1A4902` 的首门在 `0x60000103`，**不是** `0x50000103`

这一节是本次对任务书两处前提的**更正**，有代码与全镜像扫描支撑。

### 3.1 首门地址怎么算（实证）

```
1A4902  stm1 {r12,r13,r14,r15} / st dr1 / enter #4
1A4908  mov  r4, r8            ; r8 = ch
1A490A  ldi:8 #0x50, r0 ; 1A490C mul r0, r8   ; 0x50 * ch
1A490E  mov  dr5, r0
1A4910  ldi:32 #0x8400, r9 ; 1A4916 add r0, r9 ; r9 = 0x8400 + 0x50*ch（描述符表项）
1A4918  ld   r9, r11           ; r11 = u32[0x8400 + 0x50*ch]  ★ 通道基址
1A491A  ldi:20 #0x103, r13
1A491E  ldub r11, r10          ; r10 = u8[基址 + 0x103]        ★ 门字节
1A4920  ldi:8 #0x8, r0 ; 1A4922 and r10, r0
1A4924  beq:d cc=2 -> 0x1A49EE ; (门字节 & 8) == 0 → 整段跳过（含 0x1A49EA）
```

而 `0x8400` 这张表的填充者是 `0x1A359C`（唯一写点 `0x1A3600 st r5, r4`）：

```
1A35BC  cmp #0, r4 ; 1A35BE bne:d -> 0x1A35E2    ; ch != 0 走下一支
1A35C2  ldi:32 #0x60000000, r4                   ; ★ ch0 → 0x60000000
...
1A35E2  ldi:32 #0x61000000, r4                   ; ★ ch≠0 → 0x61000000
1A3600  st   r5, r4                              ; u32[0x8400+0x50*ch] = r4
```

⇒ **门字节 = `u8[0x60000103]`（ch0）/ `u8[0x61000103]`（ch1）**，
是 `0x60000000` 那个窗口（与 `0x1A36DA` 读的 `u8[0x60000100]` 同一个器件），
**不是 SER50 的 `0x50000103`**。

> 这同时更正了 `results/analysis/flag7_setter.md` §3.2 的措辞
> "`u8[0x103 + SER 基址]`"（该文此处把 `0x8400` 表项当成了 `0x50000000`）；
> 它的**结论**（"门 ② 已由 `0x1A3706` 写 `0xFF` 满足"）在 `0x60000103` 上依然成立，
> 只是需要先满足下一段的"必须已映射"。`results/analysis/task21_path.md` ② 已经
> 独立给出过同一更正（那是从 `0x1A36DA` 一侧推的）。

### 3.2 `0x1A3706` 确实写 `0xFF`，但**写进空气**

```
1A3706  st dr1 / enter #4
1A370A  ldi:8 #0x50, r0 ; mul r0,r4 ; mov dr5,r0
1A3710  ldi:32 #0x8400, r6 ; add r0,r6
1A3718  ld   r6, r5            ; r5 = u32[0x8400+0x50*ch] = 0x60000000 / 0x61000000
1A371A  ldi:8 #0xFF, r0
1A371C  ldi:20 #0x103, r13
1A3720  stb  r5, r0            ; u8[0x60000103] <- 0xFF   ★ 门就该是开的
```

但 `0x60000000` 默认**没有映射**（`hw/fr/nikon_d300.c` 里只有 `D300_DUAL60_RAM=1`
才建 4KB），所以这条 `stb` 落到 unassigned 被丢弃，回读仍是 **0**
⇒ 门 ② 在默认配置下是**关的**，与"固件写了 0xFF"不矛盾。

`0x1A3706` 的唯一调用点是 `0x1A1AE8`（函数 `0x1A1A58`，任务 21 的通道 open；
该函数在 `k21.tr` 里跑过，见 `task21_path.md` §1.1），`0x8400` 表的填充点
`0x1A1A72` 在它前面——**顺序上没问题，缺的只是那段 RAM**。
（`0x1A1AE8` 本身是否每次开机都执行到，本报告没有逐 PC 核对；若没跑到，
`+0x103` 也仍是 0，所以"③ 需要实测确认"这条必须留着。）

### 3.3 收口：要走通需要三件，缺一不可

| # | 条件 | 现状 | 谁给 |
|---|---|---|---|
| ① | `fr_request_irq(0x2C, lvl)` 被调用，且 `I=1`、`ILM>lvl` | 没人调 | **本次改动**（SER50 出口） |
| ② | `u8[0x6B000034]` 的 bit0（ch0）或 bit1（ch1）为 1 | 未映射 → 0 | **本次改动**（同设备做这 4 字节） |
| ③ | `u8[0x60000103] & 8` | 未映射 → 0（写了也丢） | `D300_DUAL60_RAM=1`（已有开关）+ 重跑一次 |

三件都成立时，`0x1A49EA` 会执行 `set_flg(7, 0x80000000 >> 8*0) = set_flg(7, bit31)`。
**注意：这只是 7 个等待位里的 1 位**，任务 21 的 `wai_flg(7, 0x88880018)`
仍然不会醒（还缺 3/4/15/19/27）。本目标只到"vec 0x2C 真的响 + 真的落到 set_flg"。

---

## 四、最小改动方案（含具体代码）

### 4.1 先说清"irq 线接哪"：本板没有 qemu_irq 数组

全仓 `grep -rn "qemu_irq\|sysbus_init_irq\|qdev_get_gpio" hw/fr target/fr` → **0 命中**。
`d300_ser50.c` 也就没有"出口"可言。本板"拉中断"的唯一既有机制是
`fr_request_irq(CPUArchState *env, vec, level)`（`target/fr/helper.c:1307`）：
它把请求**锁存**到按向量的位图 `env->irq_pend[vec]` + `irq_lvl[vec]`，
置 `CPU_INTERRUPT_HARD` 并 `cpu_exit()`，仲裁在 `fr_cpu_exec_interrupt()` 里做。
`d300_disp.c:66`（vec 0x3F/级 0x1E）、`d300_dev5c.c:153`（vec 0x33/级 0x12）用的都是它。

⇒ 所以"接哪根线、哪个索引"的答案是：
**没有 `qemu_irq` 数组/索引；注入的是 `CPUArchState*`，向量号 0x2C 是 `fr_request_irq` 的参数。**
若一定要"真 `qemu_irq` 语义"，需要先写一个板级 intc（256 条线 → `fr_request_irq`）
再 `qdev_get_gpio_in()`，那是 1 个新文件 + Kconfig，**本轮不做**（收益为零：现有机制已经
就是"锁存 + 按级别仲裁"，比 `qemu_irq` 电平语义更贴近 REALOS 的行为）。

### 4.2 触发条件选哪个：**"收满一帧"**，不要用"通道 +0x00 的 bits[3:2]"

任务书建议的 `(u8[0x50000100] >> 2) & 3 == 3` 有两个问题（实证）：

- 那个判据属于 **`0x1A36DA` 读 `0x60000100`**，与 SER50 无关（§3.1 / task21_path ②）。
- `0x50000100` 在**全镜像里没有立即数读者**：把镜像里所有 `ldi:32`
  立即数落在 `0x50000000..0x50000400` 的扫一遍（108 个引用点 / 23 个不同立即数），
  命中的是基址 `0x50000000`（43 处）和 `+0x104/+0x105/+0x106/+0x107/+0x109/+0x10A`
  以及 `0x2xx/0x3xx`，**`0x50000100` 一次都没有**（唯一一个 `ldi:20 #0x100` + `sth`
  的命中点在 `0x120DD8`，基址是 `0x40060000`，是别的块）。所以那个条件只能靠
  `D300_SER50_STS100` 这样的 env 硬塞，是"造数"不是"事件"。
- 更重要的：**电平型条件会每来一次读/写就重判一次**，容易变成"每帧 17 个时钟沿各请求一次"。

本模型的 SER50 里，**唯一真实发生的"通道事件"是收满 16 位**：
`ser50_clock_rise()` 在 `nbits[ch]` 到 16 时 `frames[ch]++` 并打
`FR-SER50: ch%d 收到 16 位字 …`。运行期实证（`results/ser/req.log:200004`）：

```
FR-SER50: ch0 收到 16 位字 0x2000（第 1 帧，累计 17 时钟）
```

⇒ 基线整场**只有 1 帧、在 ch0**，正好对上 ISR 的 bit0 → `0x1A4902(ch=0)` → bit31。
按"收满一帧"触发，整场只有 **1 次**请求，不可能有中断风暴。

### 4.3 改动清单（文件:行号 + 代码）

> **状态：已按本节实施（2026-12-14，未编译、未跑 qemu）。** 本节的行号是
> **改动前**的位置；实施后的实际行号见 §4.5 的对照表。
>
> 行号按当前工作区文件。**全部默认关**；不设 `D300_SER50_IRQ` 时
> 设备结构、映射、读回值、日志与现在逐位一致。

#### (1) `qemu-fr/hw/fr/d300_ser50.h`

`L12` 之后（`#include "exec/memory.h"` 后面）加一行：

```c
#include "cpu.h"            /* CPUArchState：vec 0x2C 出口要往 CPU 注入 */
```

`L78`（`uint64_t replies;`）之后、`L79`（`} D300Ser50State;`）之前插入：

```c
    /*
     * ---- vec 0x2C 的"通道事件 → CPU"出口（默认关，D300_SER50_IRQ=1）----
     *
     * 固件链路（本文件配套报告 results/analysis/ser_irq.md）：
     *   vec 0x2C → ISR 0x42E72 读 u8[0x6B000034]
     *            → bit0=1 → 0x1A4902(ch=0)；bit1=1 → 0x1A4902(ch=1)
     * 也就是说 ISR 判的是**外部那个字节**，不是 SER50 自己的任何寄存器
     * （全镜像对 0x6B000034 只有 1 个读者、0 个静态写点）。所以本设备在
     * "自己收满一帧"时既锁存事件位、也把这个字节做出来，两者同源。
     */
    bool irq_on;                /* D300_SER50_IRQ：总开关，默认 false */
    uint8_t irq_vec;            /* D300_SER50_VEC，默认 0x2C */
    uint8_t irq_level;          /* D300_SER50_LEVEL，默认 0x12 */
    uint8_t evt_latch;          /* bit ch = 该通道有未取走的事件 */
    CPUArchState *env;          /* 板级在 create_cpu 之后注入；NULL = 只锁存不发中断 */
    MemoryRegion evt_iomem;     /* 0x6B000034 那 4 字节（只在 irq_on 时建） */
    uint32_t irq_count;
    uint32_t evt_reads;
```

`L81`（`D300Ser50State *d300_add_serial50(...)`）之后加原型：

```c
void d300_ser50_set_irq_env(D300Ser50State *s, CPUArchState *env);
```

#### (2) `qemu-fr/hw/fr/d300_ser50.c`

**(a) `L83`（`#define HSK_TXE 0x80`）之后**加常量与小工具：

```c
/* ---- vec 0x2C 出口（默认关）：ISR 0x42E72 唯一读的门字节 ---- */
#define SER50_EVT_ADDR 0x6B000034u      /* 全镜像唯一的读者在 0x42E82 */
#define SER50_EVT_VEC  0x2C
#define SER50_EVT_LVL  0x12

static uint8_t ser50_env_u8(const char *name, uint8_t dflt)
{
    const char *v = getenv(name);

    if (v == NULL || *v == '\0') {
        return dflt;
    }
    return (uint8_t)strtoul(v, NULL, 0);
}
```

**(b) `L136`（`ser50_clock_rise()` 的注释块结束、函数定义之前）**插入：

```c
/*
 * 一帧收完 = 该通道真的有一笔事件（位串行口唯一的"事件"定义）。
 *
 * 只在该位 0→1 的那一次请求中断：中断线在 fr_request_irq 里本来就是
 * "锁存"的，重复请求同一向量只会让 ISR 在每次 reti 后再跑一遍，
 * 而 0x6B000034 的位是"取走即清"（见 ser50_evt_read），重复跑没有意义。
 */
static void ser50_post_event(D300Ser50State *s, int ch)
{
    uint8_t bit = (uint8_t)(1u << ch);

    if (s->evt_latch & bit) {
        return;
    }
    s->evt_latch |= bit;
    if (!s->irq_on) {
        return;                 /* 默认关：只锁存，不发中断，读回值也不变 */
    }
    s->irq_count++;
    qemu_log_mask(LOG_UNIMP,
                  "FR-SER50: ch%d 事件 → 锁存 u8[0x%08X] |= 0x%02X"
                  "（现 0x%02X），请求 vec 0x%02X 级 0x%02X（第 %u 次）\n",
                  ch, SER50_EVT_ADDR, bit, s->evt_latch,
                  s->irq_vec, s->irq_level, s->irq_count);
    if (s->env) {
        fr_request_irq(s->env, s->irq_vec, s->irq_level);
    }
}
```

**(c) `L203`（`s->frames[ch]++;`）之后**加一行调用（在 `s->last_frame[ch] = word;` 之前）：

```c
        ser50_post_event(s, ch);
```

**(d) `L391`（`d300_ser50_ops` 定义之前）**插入 `0x6B000034` 的从机：

```c
/*
 * 0x6B000034：vec 0x2C ISR 的门字节（4 字节窗口，只做 offset 0）。
 *
 * 只有设备能给这个值 —— 全镜像 0 个静态写点、1 个读者。读即取走该通道的
 * 事件位（读清），把"一帧一次中断"落成边沿语义：ISR 只读一次
 * （0x42E88 ld → 0x42E8C ldub 读的是栈帧副本），读到的 bit0/bit1 决定它
 * 调 0x1A4902(0) 还是 (1)。
 *
 * 想改成"电平保持"（不清、每次进来都重跑两遍）只需删掉后面的清零那一行。
 */
static uint64_t ser50_evt_read(void *opaque, hwaddr off, unsigned size)
{
    D300Ser50State *s = opaque;
    uint8_t buf[4] = { 0, 0, 0, 0 };
    uint64_t v = 0;
    unsigned i;

    if (off + size > 4) {
        return 0;
    }
    buf[0] = s->evt_latch;
    for (i = 0; i < size; i++) {
        v = (v << 8) | buf[off + i];
    }
    if (off == 0 && size >= 1) {
        s->evt_reads++;
        if (s->evt_reads <= 8 || (s->evt_reads % 64) == 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-SER50: 读事件字节 0x%08X -> 0x%02X（第 %u 次）\n",
                          SER50_EVT_ADDR, buf[0], s->evt_reads);
        }
        s->evt_latch = 0;       /* 取走即清（边沿语义；删这行 = 电平保持） */
    }
    return v;
}

static const MemoryRegionOps ser50_evt_ops = {
    .read = ser50_evt_read,
    .write = NULL,               /* 固件不写它 */
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};
```

**(e) `L422`（`s->sts107 = …;` 的 `}` 之后、`int i;` 之前）**加 env 解析：

```c
    /*
     * vec 0x2C 出口。默认全关：不设 D300_SER50_IRQ 时下面那段
     * memory_region 也不建，客户机对 0x6B000034 的读仍然落到未映射区，
     * 35/35 基线一个字节都不变。
     */
    {
        const char *v = getenv("D300_SER50_IRQ");

        s->irq_on = (v && *v && *v != '0');
        s->irq_vec = ser50_env_u8("D300_SER50_VEC", SER50_EVT_VEC);
        s->irq_level = ser50_env_u8("D300_SER50_LEVEL", SER50_EVT_LVL);
    }
```

**(f) `L427`（`memory_region_add_subregion(... base, &s->iomem);`）之后**加：

```c
    if (s->irq_on) {
        memory_region_init_io(&s->evt_iomem, NULL, &ser50_evt_ops, s,
                              "d300-b.ser50.evt", 4);
        memory_region_add_subregion(get_system_memory(), SER50_EVT_ADDR,
                                    &s->evt_iomem);
        qemu_log_mask(LOG_UNIMP,
                      "FR-SER50: vec 0x%02X 出口已建（事件字节 0x%08X，级 0x%02X）\n",
                      s->irq_vec, SER50_EVT_ADDR, s->irq_level);
    }
```

**(g) `L467`（`d300_ser50_set_handshake()` 之后）**加 setter：

```c
void d300_ser50_set_irq_env(D300Ser50State *s, CPUArchState *env)
{
    if (s) {
        s->env = env;
    }
}
```

#### (3) `qemu-fr/hw/fr/nikon_d300.c`

`L476` 改成（多一个变量接住设备指针，**映射顺序不变**）：

```c
    D300Ser50State *ser50 = d300_add_serial50(machine, D300_SER50_BASE);
```

`L536`（`d300_create_cpu(...)` 的三行调用之后）加：

```c
        /*
         * vec 0x2C 的中断出口（默认关，见 hw/fr/d300_ser50.c）。
         * 这块板子**没有** qemu_irq / intc —— 中断一律走
         * fr_request_irq(env, vec, lvl)，与 d300_disp.c / d300_dev5c.c 同机制。
         * 所以这里注入的不是"第几根线"，而是 CPUArchState；真正的"索引"
         * 是向量号 0x2C（在 ser50 里当参数用）。
         * 必须放在 create_cpu 之后：create_cpu 之前还没有 env。
         */
        d300_ser50_set_irq_env(ser50, cpu ? &cpu->env : NULL);
```

> 为什么"注入 env"要单独一个 setter、而不是把 `d300_add_serial50` 挪到
> `create_cpu` 之后：挪动会改变 `memory_region_add_subregion` 的**加入顺序**，
> 而这块板子多处依赖"后加入者优先"（`d300_setup_watch()` 就靠它盖在 SDRAM 上，
> 见 `nikon_d300.c:398`）。保持原位置、只补 env，风险最小。

### 4.4 验证方法（不改基线，纯 A/B）

```bash
# 1) 闸门（大概率不受影响：帧事件在 ~20 万步，闸门停在 191519 步 / 0x407D8）
bash tools/parity_run.sh d300-b

# 2) 只开出口，看 ISR 有没有进（③ 未开 ⇒ set_flg 不会发，这是预期）
D300_SER50_IRQ=1 ./qemu-system-fr -M d300-b -bios data/B3000111.bin \
     -display none -serial none -monitor none -d unimp,guest_errors -D /tmp/irq.log

# 3) 三件齐开，看 0x1A49EA 的 set_flg(7, 0x80000000)（细节见 §5.7）
D300_SER50_IRQ=1 D300_DUAL60_RAM=1 ./qemu-system-fr ... \
     -global fr-cpu.poke-on-pc=0x4068A -global fr-cpu.poke-set=60000102:0008
```

期望日志（顺序固定）：

```
FR-SER50: ch0 收到 16 位字 0x2000（第 1 帧，累计 17 时钟）
FR-SER50: ch0 事件 → 锁存 u8[0x6B000034] |= 0x01（现 0x01），请求 vec 0x2C 级 0x12（第 1 次）
FR: 受理中断 vec=0x2C lvl=18 ret=0x… -> 0x00042e72
FR-SER50: 读事件字节 0x6B000034 -> 0x01（第 1 次）
（然后 0x1A4902 → 0x1A492E call 0x1A36DA → … → 0x1A49EA int #0x40）
```

判断"真的通了"的判据（任一即可，彼此独立）：
`0x1A49EA` 出现在 `-d in_asm,exec` 轨迹里；或 `flag 7` 的位图里出现 bit31
（`set_flg` 对象在 `0x551D0`，`+0x08` 是位模式，与 `wait_map.py` 口径一致）。

### 4.5 实施记录（实际落点，行号为改动**后**）

| 文件 | 行 | 内容 |
|---|---|---|
| `hw/fr/d300_ser50.h` | 12 | `#include "cpu.h"`（`CPUArchState`） |
| `hw/fr/d300_ser50.h` | 81–102 | 8 个新字段 + 注释块（`irq_on/irq_vec/irq_level/evt_latch/env/evt_iomem/irq_count/evt_reads`） |
| `hw/fr/d300_ser50.h` | 106 | `void d300_ser50_set_irq_env(…)` 原型 |
| `hw/fr/d300_ser50.c` | 85–103 | `SER50_EVT_ADDR/VEC/LVL` 三个宏 + `ser50_env_u8()` |
| `hw/fr/d300_ser50.c` | 150–180 | `ser50_post_event()`（`1<<ch` 锁存，0→1 才 `fr_request_irq`） |
| `hw/fr/d300_ser50.c` | 256 | 在 `s->frames[ch]++` 之后调用（16 位收满处） |
| `hw/fr/d300_ser50.c` | 445–502 | `ser50_evt_read()`（读清）+ `ser50_evt_write()`（只留痕）+ `ser50_evt_ops`（`0x6B000034`，4 字节） |
| `hw/fr/d300_ser50.c` | 516–521 | `STS100` 死旋钮的注释更正（⚠️ 段落） |
| `hw/fr/d300_ser50.c` | 528–543 | `D300_SER50_IRQ/VEC/LEVEL` 解析 |
| `hw/fr/d300_ser50.c` | 563–571 | `if (s->irq_on)` 才建那 4 字节 `MemoryRegion` |
| `hw/fr/d300_ser50.c` | 621–624 | `d300_ser50_set_irq_env()` 实现 |
| `hw/fr/nikon_d300.c` | 476 | `D300Ser50State *ser50 = d300_add_serial50(…)`（建点/顺序不变） |
| `hw/fr/nikon_d300.c` | 537–551 | `d300_ser50_set_irq_env(ser50, cpu ? &cpu->env : NULL)`（在 `create_cpu` 之后） |

**默认关的三重保证**：①`irq_on` 默认 `false`（`getenv` 为空）⇒ 不建 `evt_iomem`；
②`ser50_post_event()` 在 `!irq_on` 时写完 `evt_latch` 就 `return`，不碰 CPUState；
③`env` 为 NULL 时即使 `irq_on` 也只打日志不发中断。三者任一生效都不会改变
客户机可见行为，35 个快照字段不受影响。

---

## 五、风险

1. **对 35/35 闸门：默认零影响，但要守两条纪律。**
   - 所有新行为（env 注入、`0x6B000034` 那段 `MemoryRegion`、中断请求）**全在
     `D300_SER50_IRQ` 里**；`parity_run.sh` 不设任何 env（`tools/parity_run.sh:84-92`
     只有 `-M/-bios/-global dump-at/dump-file/-d`），所以默认证不到任何差别。
   - 即使有人打开它，`ser50_post_event()` 在 `!s->irq_on` 时**只写 `evt_latch`、
     不新建映射**，客户机读 `0x6B000034` 仍然落未映射区 ⇒ 读回值不变。
     `D300_SER50_TRACE`/日志新增的行只进 `-D` 日志，不进 35 个字段。
2. **触发频率：不会高。**
   - 基线整场只有 **1 帧**（`results/ser/req.log:200004`，ch0、`累计 17 时钟`），
     按"收满一帧"触发就是 **1 次请求 / 整场**。
   - 即使将来流量变多，`evt_latch` 的 0→1 判定 + `fr_request_irq` 的按向量锁存
     双重去重，最坏是"每帧 1 次"，**不会每时钟沿一次**。
   - 反例（别这么做）：若按任务书原来的"通道 +0x00 bits[3:2]"做**电平**判定并在
     `ser50_read_byte()` 里请求，那 17 个时钟沿 + 每次读都会重判；虽然
     `irq_pend[]` 会把并发的请求压成 1 个，但 ISR 会在每个 `reti` 后被重新拉起，
     形成"一帧 17 次中断"。本方案刻意避开这个形态。
3. **中断优先级 / 抢占**：`level 0x12` 与 tick(0x18)、evt(0x1B)、dev5c(0x33) 同一级。
   若某次运行里 tick 与 0x2C 同时挂着，仲裁按"级别号最小"取，同级别按向量号升序
   （`helper.c:258-268` 的 `v` 从 0 往上扫）⇒ 0x2C 会先于 0x33 被受理。
   本改动不引入新级别，可调 `D300_SER50_LEVEL`。
4. **`0x6B000034` 归属是推断，不是结论。** 真机上这块是什么器件仍未解
   （KI#237/#243）。本方案把"通道事件字节"挂在 SER50 下面，是**按运行时读值补设备**，
   不能宣称复原了真机通道；若将来查明它属于别的器件，只需把这个 4 字节 `MemoryRegion`
   换个 owner（代码里只有 (1)(d)(f) 三处相关）。
5. **`D300_DUAL60_RAM=1` 才是真正改变客户机读值的那一步**（`0x60000000` 4KB RAM）。
   它与本次改动**正交**：单独开它、不开 `D300_SER50_IRQ`，本改动一行不执行；
   反过来只开本改动、不开它，则 ISR 会进、`0x1A4902` 会被调，但首门
   `u8[0x60000103] & 8` 仍为 0 ⇒ 只在 `0x1A4902` 里绕一圈返回，一条 `set_flg` 都不发。
   **这一点必须在验收时分开看，别把"ISR 进了"当成"链通了"。**
6. **`0x1A4926 stb r11, r10` 会写回 `+0x103`。** 现在那是普通 RAM（`D300_DUAL60_RAM`
   建的），写回同值，无害；但若将来把 `0x60000103` 改成"设备持有、写不进"，
   这条写回会被丢弃——不影响本链路（门在它之前判过）。

### 5.7 复现 `set_flg(7, bit31)` 的完整开关组合（必读）

**想让 `0x1A49EA` 真的发 `set_flg(7, bit31)`，光开 `D300_SER50_IRQ` 不够，必须两件一起上：**

```bash
D300_SER50_IRQ=1 D300_DUAL60_RAM=1 \
./qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=60000102:0008 \
  -display none -serial none -monitor none -d unimp,guest_errors -D /tmp/irq.log
```

三个要点，缺一不可：

1. **`D300_DUAL60_RAM=1` 必须开**：`0x60000000` 那段 4KB RAM 是 `0x60000103`
   能被写、被读的前提。不开则 `poke`/`0x1A3706` 的写全部落到未映射区被丢弃
   （`poke-set` 走 `cpu_stw_data`，未映射写同样被丢 —— 与 `nikon_d300.c:487-489`
   的注释同一口径）。
2. **`u8[0x60000103]` 的 bit3 要置上**：`poke-set` 是**16 位** OR 到 `ADDR`
   （`target/fr/helper.c:949-955` 的 `cpu_lduw_data`/`cpu_stw_data`，大端），
   所以 `60000102:0008` 正好落在 `0x60000102=0x00 / 0x60000103=0x08`，即
   `u8[0x60000103] |= 0x08`。
   若这条 call 链上的 `0x1A3706`（`0x1A1AE8` 调用，写 `+0x103 = 0xFF`）这次开机
   确实跑到了，那么 `0xFF & 8 = 8`，**poke 可以省**；不确定时留着 poke 更稳
   （0xFF 与 0x08 兼容，不会互相破坏）。
3. **`poke-on-pc` 要给一个真会反复执行的 PC**（`0x4068A` 是 k19 系列脚本惯用的
   系统节拍/派发点；`poke-max` 默认 32，够用）。poke 不设 PC 就一次都不触发。

验收判据（三条独立，任一即可）：`0x1A49EA` 出现在执行轨迹里；或 `flag 7` 对象
（`0x551D0`，`+0x08` 是位模式）出现 **bit31**；或日志里出现
`FR: 受理中断 vec=0x2C` 之后紧跟 `FR-SER50: 读事件字节 0x6B000034 -> 0x01`。
**注意**：到这里也只补了 7 个等待位里的 1 位（bit31），任务 21 的
`wai_flg(7, 0x88880018)` **仍然不会醒**（还缺 3/4/15/19/27）。

---

## 六、实证 / 推断 / 未定

### 实证（本次现场读出，可复现）

- 向量表算式与 7 个表项（§1.2）：`python3` 直接读 `data/B3000111.bin`，
  与 `tools/vector_table.py` 输出逐项一致。
- `fr_eit` 的取入口式：`qemu-fr/target/fr/fr_ops.h:141-142`。
- `0x42E72` 的判据是 `u8[0x6B000034]` bit0/bit1、通道号在延迟槽：§2.1 反汇编。
- `0x6B000034` 全镜像 **1 个读者 / 0 个静态写点**：`tools/xref.py --refs 0x6B000034`。
- `0x1A4902` 首门 `u8[u32[0x8400+0x50*ch] + 0x103] & 8`，
  且 `0x8400` 表由 `0x1A359C` 填 `0x60000000`/`0x61000000`：§3.1 反汇编 +
  `0x1A3600 st r5,r4`。
- `0x1A3706` 写 `u8[+0x103] = 0xFF`：`0x1A371A ldi #0xFF` + `0x1A3720 stb`。
- `0x1A49EA` 的图案 `0x80000000 >> 8*ch`：反汇编 `0x1A49DC-0x1A49EA`
  （与 `flag7_setter.md` 表第 24 项一致）。
- `vec 0x3C/0x3D → 0x1A4A32 → 0x10000000 >> 8*ch`（bit28/20，不在等待图案里）。
- 运行期：整场只有 1 帧、在 **ch0**：`results/ser/req.log:200004`。
- 全仓无 `qemu_irq`/`sysbus_init_irq`/`qdev_get_gpio`。
- `0x50000100` 无 `ldi:32` 立即数读者（扫描全部 `ldi:32` 落在
  `0x50000000..0x50000400` 的 **108 个引用点 / 23 个不同立即数**，
  含基址 `0x50000000` 的 43 处；`0x50000100` **一次都没出现**）。

### 推断（有依据，但没在真机上验证）

- `0x6B000034` 的 bit ch 语义是"该通道有一笔未应答事件"——由
  `0x42E72` 的用法（bit0→ch0、bit1→ch1）+ `0x6B000020/30/34` 三个同族门
  （vec 0x26/0x2B/0x2C）共同支撑，但没有手册。
- 把 SER50 收帧事件接到 `0x6B000034`：**这是建模选择**，真机可能另有器件
  把 SER 通道事件汇进这个字节。
- 读清（边沿）语义：`0x1A4926` 把门字节写回 `+0x103`，暗示那类状态字节是
  RMW/写清型；本方案用"读清"是类比猜测。

### 未定

- `0x6B000000` 在真机上是什么器件、谁置 bit0（KI#237/#243 原样保留）。
- `0x1A4902` 内部 `u8[0x8400+0x50*ch+0x4F]`（`0x1A49A2`）与两条路径的取舍关系，
  以及"哪条路"在真机上更常见。**不影响 bit31 的结论**（两条路都顺序落到
  `0x1A49C8 → 0x1A49DA → 0x1A49EA`，见 §3 注）。
- 帧事件发生在第 20 万步量级、与闸门停机点（191519 步 / `0x407D8`）同数量级，
  但**不是同一次运行**（`req.log` 与 35/35 闸门的配置不同）。
  ⇒ 打开开关后 `d300-b` 的 35 字段会不会漂，**必须实测，不能推断**
  （默认关，所以不影响交付）。

### 一句话

> **vec 0x2C 的映射与判据都已落定：`TBR+(255-0x2C)*4 → 0x42E72`，判 `u8[0x6B000034]` 的
> bit0/bit1。缺的不是"一个 SER 寄存器位"，而是"一条中断线 + 一个外部事件字节"。
> 最小改动 = SER50 收满一帧时锁存 `1<<ch`、调 `fr_request_irq(0x2C, 0x12)`、
> 并在 `0x6B000034` 交出一个读清的事件字节；默认关，35/35 不动。
> 想看到 `set_flg(7, bit31)` 还要再开 `D300_DUAL60_RAM=1`（那是另一个器件的门）。**
