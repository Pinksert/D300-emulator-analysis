# dual60 器件通道「自动完成」—— 完成语义的选择、最小改动代码、以及与任务 21 两个目标的可达性

日期：2026-12-14。**只读 + 只写本文件**：没有改任何已有文件，没有跑 qemu/ninja/install。
固件 `data/B3000111.bin`（装载基址 `0x40000`，大端），地址一律是**内存地址**。
反汇编用 `emu/fr_dis.py`，交叉引用用 `qemu-fr/tools/xref.py`，运行期数字全部引自
`results/analysis/{task21_path,ser_irq,busy_flag_clear,tick_timeout,flag7_setter}.md` 里已记的轨迹计数。

---

## 三条结论

**① 固件眼里的「完成」不是某个独立的完成位，而是「状态字节 +0x100 的 bits3..2 离开 3」。**
`0x1A4902`（vec 0x2C 的通道 ISR）的**門2**是 `0x1A36DA(ch)==0` 才去执行 `0x1A493A`
（清 `u8[0x8400+0x50*ch+0x4F]` 忙字节）；`0x15D504`/`0x15D52A` 那一支同样是「门 == 0」才清忙。
而「有事件」的門（`0x15CBB2` 的唯一前驱 `0x15CB82`）要求同一个字段 **== 3**。
⇒ **同一个字节的同一字段，既被当「就绪/有事件」（要 ==3），又被当「已完成」（要 ≠3）**，
静态值不可能同时满足两边 —— 这就是任务书说的僵局，本身是真的，不是建模缺项。

**② 「读 +0x100 就把 bits3..2 清 0」（按读序的先 3 后 0）一定失败：同一轮里第一个读它的不是那道门。**
任务 21 每轮 `0x15C8DC` 先调 `0x1A1A58`（通道 open），里面 `0x1A1AE8 → 0x1A3706` 在
`0x1A373E` 读 `+0x100`；之后 `0x15C8E6 → 0x15CB52 → 0x1A36DA` 才在 `0x1A36EC` 读第二遍。
**读序是「启动判据 → 事件门」**，不是反过来。读清会让启动判据拿到 3（在 `0x1A3760` 置
`u8[0x844F]=1`）、事件门拿到 0（`0x15CBB2` 0 次）——两个目标**同时**丢。k23 就是「两处都读到
`0x0C`」的那份轨迹（`0x1A3760`=1、`0x15CBB2`=1、`0x15CF98`/`0x15CFEC`=0）。

**③ 能同时达成两个目标的语义只有一个方向：把「就绪」和「引擎占用」拆成两位。**
`+0x100 = 0x8C`（bits3..2 = 3 = 就绪/有事件，**bit7 = 1 = 引擎还被上一笔占着**）。
于是 `0x1A3706` 的判据「`bits==3` **且** `bit7==0`」不成立 → 走 `0x1A3750 → 0x1A3762`，
`+0x101=0`、`u8[0x844F]=0`（不置忙）；`0x1A36DA` 只看 bits3..2 → 返回 `1<<0`，
`0x15CBB2` 照跑；`0x1A3D68` 的出口 A（`u8[+0x4F]==0`）**第一次轮询就成立** → 不卡 59,715 圈。
这条改法**不依赖中断、不依赖读次数、不依赖时序**，只把 `+0x100` 一个字节换成常量（默认关）。

---

## 一、完成语义：固件里是怎么表达的（逐条，全部可复核）

### 1.1 四个相关点

| 地址 | 干什么 | 判据 | 去向 |
|---|---|---|---|
| `0x1A3706`（`0x1A1AE8` 唯一调用点，通道 open） | 启动一笔传输 | `0x1A373E` 读 `+0x100`；`0x1A3744 cmp #3`；`0x1A374E btsth #0x8`（掩码 0x80 = **bit7**） | `==3 && bit7==0` → `+0x101=0x90`、`u8[desc+0x4F]=1`（`0x1A3760`）；否则 → `0x1A3762`：`+0x101=0`、`u8[desc+0x4F]=0`（`0x1A376C`） |
| `0x1A36DA`（8 个调用点） | 「本通道有没有可处理的就绪/事件」 | `0x1A36EC` 读 `+0x100`，取 bits3..2，`cmp #3` | `==3` → 返回 `1<<ch`；否则 0 |
| `0x1A4902`（vec 0x2C ISR 内） | 处理一笔通道事件 | 門1 `u8[desc+0x103]&8`；**門2 `0x1A36DA(ch)==0`** | 两門都过 → `0x1A493A` 清 `u8[desc+0x4F]`、`+0x101=0`、`+0x107=0`；門2 非 0 → `0x1A4986`（不清忙） |
| `0x15D432`（只在 `0x15CB52` 返回 0 时进） | 重试/放弃 | `0x15D504` 也是 `0x1A36DA` | 门==0 → `0x15D52A` 清 `u8[0x844F]`；门≠0 → 报 `0xBF` 重试 |

`lsl2/lsr2` 的位移是 `u4+16`（`emu/fr_emu.py:559-565`、`target/fr/insns-impl.c`），
`lsl2 #0xC; lsr2 #0xE` = `(b<<28)>>30` = bits3..2；`btsth #0x8` 的掩码是
`(0x8<<4)&0xFF = 0x80`（`target/fr/insns-impl.c:769-772` + `fr_bit_test` 用 `MO_UB` **单字节**读）
= `+0x100` 的 bit7。**这两条都已在本仓代码里对齐，不是推断。**

### 1.2 「完成」= 字段离开 3（不是「某个位被置起」）

- `0x1A493A` 那一条是**唯一**由器件事件侧清 `+0x4F` 的路径（另两条 `0x1A376C`/`0x15D52A`
  都在「通道不可用」分支上），而它的前置是 `0x1A36DA(ch)==0`。
- 反过来，`0x1A3760`（唯一置 `+0x4F=1` 的点）的前置是同一字段 `==3` 且 `bit7==0`。
⇒ 固件的写法就是：**「==3」= 有活要干/能开工，「≠3」= 干完了/没活**。没有第三个字节承担
「完成」语义（`busy_flag_clear.md` 已穷举 `+0x4F` 的 4 个写点、19 个读点）。

### 1.3 我选哪种（以及为什么不选另外两种）

| 候选语义 | 读序上要求 | 结果 |
|---|---|---|
| **A. 读清**：读 `+0x100` 后 bits3..2 自动清 0（「先 3 后 0」） | 第 1 读=3、第 2 读=0 | ✗ 第 1 读是 `0x1A3706`（启动）→ 置忙；第 2 读才是门 → 读到 0，`0x15CBB2` 0 次 |
| **B. 真·自动完成 + vec 0x2C**：两/三次读都报 3，器件随后完成（→0）并请求中断，靠 `0x1A493A` 在 tick 里清忙 | 读 #1..#3=3、ISR 那次读=0 | ✓ 但必须「中断真的在 0x1A3D68 自旋期间被受理」，还要 `0x6B000034` 的 bit0 与 `+0x103&8`，见 §4.3 |
| **C.（选它）就绪/占用分离**：`+0x100 = 0x8C`（bits3..2=3，bit7=1） | 任何读序、任何次数 | ✓ 启动被拒（忙字节保持 0）而事件门照开；无中断、无时序依赖 |

选 C 的理由不是「省事」，而是**固件自己的判据结构决定的**：`0x1A3706` 对 `+0x100` 有**两个**
条件（bits3..2==3 与 bit7==0），`0x1A36DA` 只用**一个**（bits3..2==3）。要让「门开」和「不置忙」
同时成立，唯一不借时序的办法就是让第二个条件为假 —— 即 bit7=1。B 也能成立，但它把正确性
押在中断受理与 ISR 抢占上（多一个设备耦合、多一个 env），而 C 只改一个字节的值。

> 语义上也不别扭：`bit7` 在固件里只被 `0x1A3750` 一处使用，含义就是「现在不让启动」。
> `0x8C` = 「本通道手里有一笔已完成/待取走的传输，引擎还没腾出来」——正是「自动完成」之后、
> 被服务之前的样子。`0x1A3D9E` 那个读 bits7..5 的出口（`==27`）是死码，不受影响。

---

## 二、同一轮里 `+0x100` 的读序（决定这个改动能不能成立）

任务 21 的 idle 轮（`0x15C880` 起，入口 `0x15C89A`）：

```
0x15C8DC  call 0x1A1A58(ch=0)     ; 通道 open → 0x1A1AD4 → 0x1A36AE → 0x1A3706（读 +0x100）
0x15C8E6  call 0x15CB52           ; 事件 tick  → 0x1A36DA（读 +0x100）→ 0x15CBB2 / 0x15CD20
0x15C8E8  cmp #0,r4 ; beq         ; 两分支最后都汇到 0x15CF98 → 0x15CFEC wai_flg(7)
```

| # | 读点 | 用途 | 需要值 | 读清（候选 A） | 本方案（C，0x8C） |
|---|---|---|---|---|---|
| 1 | `0x1A373E`（`0x1A3706`） | 启动判据（`==3` **且** bit7==0 才置忙） | **不能置忙** | 3 → 置忙 ✗ | `0x8C`：bits=3 但 bit7=1 → 清忙 ✓ |
| 2 | `0x1A36EC`（`0x1A36DA`，调用点 `0x15CB76`） | 事件门 → `0x15CBB2` | **3** | 0 → 门关 ✗ | 3 ✓ |
| 3 | `0x1A1B2C`（`0x1A1B08` 通道 close 的门） | 有事件才继续（与 `u8[0x84A2]` 取或） | 3（或任意，`0x84A2=1` 也走） | 0 | 3 ✓ |
| 4 | `0x1A3D9E`（`0x1A3D68` 自旋体） | 只取 **bits7..5**，与 27 比（死码） | 无关 | 无关 | `0x8C>>5 = 4` ≠ 27 ✓ |
| 5 | `0x1A4928`（`0x1A4902` 門2，仅当开 vec 0x2C） | 清忙 | 需 ≠3 | 0 ✓ | 3 → 走 `0x1A4986` 支（不清忙，但忙本来就是 0） |

**实证对齐**：k21（`+0x100` 读回 0）：门=0 → `0x15CBB2`=0，`0x1A3760`=0，`0x1A3D68` 不卡，
`0x15CFEC`=1。k23（`+0x100=0x0C`，`D300_DUAL60_RAM=1` + poke）：`0x1A3760`=1、`0x15CBB2`=1、
`0x1A3D68`/`0x1A3D4C`/`0x1A3D94` 各 59,715、`0x1A3D96`=0、`0x15CF98`/`0x15CFEC`=0。
⇒ 「两个读点在同一轮里都读到 0x0C」这件事**已经发生过**（k23），不是推测；读清会把它拆成 3/0。

---

## 三、最小改动（文件:行号 + 可直接粘的代码）

开关：**`D300_DUAL60_AUTO=1`**（默认关 = 与今天逐位一致）。
辅助：`D300_DUAL60_STS=0xNN` 覆盖 `+0x100` 的常量（默认 `0x8C`；给 `0x00` 就是今天的读回值，
给 `0x0C` 可以复现 k23 的死锁），用于 A/B。

### 3.1 新文件 `qemu-fr/hw/fr/d300_dual60.h`（全文）

```c
/*
 * 0x60000000 / 0x61000000 双通道控制器（A/B 口）—— 对外接口。
 *
 * 只由 D300_DUAL60_AUTO=1 挂上（默认不建，35/35 不受影响）。
 * 语义与取舍见 results/analysis/dual60_auto.md。
 */
#ifndef HW_FR_D300_DUAL60_H
#define HW_FR_D300_DUAL60_H

#include "hw/boards.h"
#include "exec/memory.h"

#define D300_DUAL60_BASE 0x60000000
#define D300_DUAL60_SIZE 0x1000

typedef struct D300Dual60State {
    MemoryRegion iomem;
    uint8_t regs[D300_DUAL60_SIZE];   /* +0x00..+0xFFF：写什么读什么（borh/bandh 的 RMW 要能读回） */
    uint8_t sts;                      /* +0x100 的器件状态字节（固件 0 个写点，只能由设备给） */
    uint32_t polls;                   /* +0x100 被读次数（观测口） */
    uint32_t start_cmds;              /* 收到 +0x101=0x90 的次数（本语义下应为 0） */
    uint32_t writes;                  /* 本窗口收到的写笔数（观测口） */
} D300Dual60State;

D300Dual60State *d300_add_dual60(MachineState *machine, hwaddr base);

#endif /* HW_FR_D300_DUAL60_H */
```

### 3.2 新文件 `qemu-fr/hw/fr/d300_dual60.c`（全文）

```c
/*
 * d300_dual60.c —— 0x60000000 双通道控制器的「自动完成」替身
 *
 * 背景（results/analysis/task21_path.md / busy_flag_clear.md）：
 *   0x8400 描述符表的 +0x00 由 0x1A359C 填成 0x60000000(ch0) / 0x61000000(ch1)；
 *   固件对「通道基址 + 0x100」这个状态字节**只读不写**（0 个静态写点），
 *   它的 bits3..2 同时被当作两件事：
 *     0x1A36DA：「==3 → 本通道有就绪/事件」（任务 21 的 0x15CBB2 只差这一个条件）
 *     0x1A4902 / 0x15D504：「==0 → 传输已完成」（去清 u8[desc+0x4F] 忙字节）
 *
 * 所以静态值没法同时满足两边（僵局是真的）。本模型选第三种表达：
 *   +0x100 = 0x8C = bits3..2=3（就绪/有事件） 且 bit7=1（引擎被上一笔占着）
 * 0x1A3706 的启动判据是「bits==3 且 bit7==0」，因此它会走 0x1A3762：
 *   +0x101 = 0、u8[0x8400+0x50*ch+0x4F] = 0（不置忙）
 * 而 0x1A36DA 只看 bits3..2 → 返回 1<<ch，0x15CBB2 照跑；0x1A3D68 的出口 A
 * （u8[+0x4F]==0）第一次轮询就成立，不再自旋 59,715 圈。
 *
 * 除了 +0x100，其余偏移都是普通寄存器（写什么读什么）——0x1A3706 的
 * +0x103/+0x104/+0x105/+0x106、0x1A376E 的 +0x115、0x1A3CC8 对 +0x102 的
 * 半字/字节访问都发生在这一段里。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "exec/memattrs.h"

#include "d300_dual60.h"

#define R_STS100   0x100
#define R_CMD101   0x101
#define CMD_START  0x90          /* 0x1A3758 写的启动命令 */
#define STS_DEFAULT 0x8C         /* bits3..2=3（就绪）| bit7=1（不让启动） */

static void dual60_env_sts(D300Dual60State *s)
{
    const char *v = getenv("D300_DUAL60_STS");

    s->sts = (v && *v) ? (uint8_t)strtoul(v, NULL, 0) : STS_DEFAULT;
}

static uint64_t d300_dual60_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dual60State *s = opaque;
    uint8_t buf[4];
    uint64_t v = 0;
    unsigned i;

    if (off + size > D300_DUAL60_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        buf[i] = s->regs[off + i];
    }
    /* +0x100 整字节归器件（固件从不写它）——多字节访问也只覆盖这一格 */
    if (off <= R_STS100 && off + size > R_STS100) {
        buf[R_STS100 - off] = s->sts;
        if (off == R_STS100 && size == 1) {
            s->polls++;
            if (s->polls <= 6) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-DUAL60: 读 +0x100 -> 0x%02X（第 %u 次）\n",
                              s->sts, s->polls);
            }
        }
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | buf[i];
    }
    return v;
}

static void d300_dual60_write(void *opaque, hwaddr off, uint64_t val,
                              unsigned size)
{
    D300Dual60State *s = opaque;
    unsigned i;

    if (off + size > D300_DUAL60_SIZE) {
        return;
    }
    s->writes++;
    for (i = 0; i < size; i++) {
        s->regs[off + i] = (val >> (8 * (size - 1 - i))) & 0xFF;
    }
    /*
     * 观测口：本语义下 0x1A3706 的 bit7 判据不成立，永远不会写 0x90，
     * 所以这个计数应当一直是 0；哪天变成非 0，说明 +0x100 的值被换了。
     */
    if (off <= R_CMD101 && off + size > R_CMD101 &&
        s->regs[R_CMD101] == CMD_START) {
        s->start_cmds++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-DUAL60: 收到启动命令 +0x101=0x90（第 %u 次）"
                      "——当前 +0x100=0x%02X\n", s->start_cmds, s->sts);
    }
}

static const MemoryRegionOps d300_dual60_ops = {
    .read = d300_dual60_read,
    .write = d300_dual60_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

D300Dual60State *d300_add_dual60(MachineState *machine, hwaddr base)
{
    D300Dual60State *s = g_new0(D300Dual60State, 1);

    dual60_env_sts(s);
    memory_region_init_io(&s->iomem, NULL, &d300_dual60_ops, s,
                          "d300-b.dual60", D300_DUAL60_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DUAL60: 0x%08" HWADDR_PRIx " +0x%X 已建模"
                  "（+0x100 恒 0x%02X：bits3..2=3 就绪，bit7=%d）\n",
                  base, D300_DUAL60_SIZE, s->sts, !!(s->sts & 0x80));
    return s;
}
```

### 3.3 `qemu-fr/hw/fr/meson.build`（第 5 行 `'d300_ser50.c',` 之后加一行）

```meson
    'd300_dual60.c',
```

### 3.4 `qemu-fr/hw/fr/nikon_d300.c`

**(a) 第 30 行 `#include "d300_ser50.h"` 之后**加：

```c
#include "d300_dual60.h"
```

**(b) 第 490–495 行**（现在是 `if (getenv("D300_DUAL60_RAM") != NULL) { … }` 整块）
替换成下面这段（**原有 RAM 分支逐字保留**，只是多一个 AUTO 分支）：

```c
    /*
     * D300_DUAL60_AUTO=1：建 d300_dual60 的 IO 区（+0x100 由器件驱动）。
     *
     * 为什么需要（results/analysis/dual60_auto.md）：
     *   0x1A36DA 的门只要 +0x100 的 bits3..2==3 就让 0x15CBB2 跑（置 u8[0x84A2]=1）；
     *   但同一轮里先跑的是 0x1A3706，它的启动判据是「bits3..2==3 且 bit7==0」，
     *   一旦成立就在 0x1A3760 置 u8[0x844F]=1，随后 0x1A3D68 会自旋 59,715 圈
     *   （k23 实证）。默认值 0x8C 让 bit7=1：启动被拒（忙字节保持 0），门照开。
     *   D300_DUAL60_STS=0xNN 可覆盖该常量做 A/B（0x00 = 今天的读回值，0x0C = 复现死锁）。
     *
     * 默认关：不设任何 env 时这段一个 region 都不建，与 oracle/35 快照逐位一致。
     */
    {
        const char *auto60 = getenv("D300_DUAL60_AUTO");
        bool use_auto = auto60 != NULL && *auto60 != '\0' && *auto60 != '0';

        if (use_auto) {
            if (getenv("D300_DUAL60_RAM") != NULL) {
                warn_report("D300: D300_DUAL60_AUTO 与 D300_DUAL60_RAM 同时设置，"
                            "AUTO 优先（+0x100 由器件驱动，poke 不再有意义）");
            }
            d300_add_dual60(machine, D300_DUAL60_BASE);
        } else if (getenv("D300_DUAL60_RAM") != NULL) {
            MemoryRegion *mr60 = g_new(MemoryRegion, 1);

            memory_region_init_ram(mr60, NULL, "d300-b.dual60", 0x1000,
                                   &error_fatal);
            memory_region_add_subregion(get_system_memory(), 0x60000000, mr60);
        }
    }
```

> 建点保持原位（`d300_add_serial50` 之后、`d300_add_clk` 之前），**不改变任何 MemoryRegion 的
> 加入顺序**：这块板子多处依赖「后加入者优先」（`d300_setup_watch` 就靠它盖 SDRAM，
> `nikon_d300.c:398`），挪建点是没必要引入的风险。0x60000000 与本板其它 region 无重叠。

### 3.5 对 35/35 闸门的影响

- `tools/parity_run.sh` **不设任何 env**（只有 `-M/-bios/-global dump-at/dump-file/-d`），
  不设 `D300_DUAL60_AUTO` ⇒ `d300_add_dual60()` 一次都不调用，`0x60000000` 与今天一样是
  未映射；`D300_DUAL60_RAM` 分支也逐字不变 ⇒ **35/35 与既有 `D300_DUAL60_RAM=1` 行为均不变**。
- 新代码只在 `-D unimp` 日志里多几行 `FR-DUAL60:`（而且只在开了 AUTO 时），不进任何快照字段。
- 与 `D300_DUAL60_RAM=1` 的**唯一**差异（同时开 AUTO 时）：那段从纯 RAM 变成 IO region。
  读回值等价（RAM 初值 0 / IO 未写的格子 0，多字节大端拼装口径一致），写同样保存；
  只是 `+0x100` 变成 `0x8C`。这正是要改的那一格。

---

## 四、风险

1. **多次读不会被「打断」，这是选常量的最大理由。** `0x1A36DA` 全镜像有 8 个调用点，任务 21
   一轮里至少 2 次（`0x15CB7C` 门、`0x15CD0C` 第二次），通道 close 里还有一次（`0x1A1B2C`），
   开 vec 0x2C 时 ISR 里还有一次（`0x1A4928`）。**常量对读次数免疫**；任何「读清/读 N 次后清」
   的方案都会被这些额外读者扰动（`0x1A3D9E` 在自旋里每圈都读 `+0x100`，读清方案在这里会被
   直接打穿）。
2. **不会让 `0x15CBB2` 跑不到。** `0x1A36DA` 只判 bits3..2；`0x15CB8C`/`0x15CBA2` 那两个旁路
   （`u8[0x9F5905FE]`、`u8[0x9F590603]`）只做附加动作，四种组合全汇到 `0x15CBB0/CBB2`
   （`task21_path.md` §二）。反而要注意反面：**门会一直是开的**，`0x15CBB2` 每轮都会跑；
   因为任务 21 在同一轮末尾就阻塞在 `0x15CFEC`，实际只跑 1 次。
3. **`+0x103 & 8` 这条 ISR 門1 会被 `0x1A3706` 写成 `0xFF`（`0x1A3720`，在 bit7 判据之前），
   我们的 region 把它存住了。** 若同时开 `D300_SER50_IRQ=1`（vec 0x2C），ISR 会在 `0x1A4928`
   读到 bits3..2==3 ⇒ 走 `0x1A4986` 支（不清忙、动 `0x84A4/0x84B4/0x84BC`、`int#0x40` 唤醒），
   等于多一路无关扰动。**两个 env 不要同时开**；本方案本身不需要中断。
4. **`bit7=1` 是建模选择，不是从固件反推的硬结论。** 固件里 bit7 只被 `0x1A3750` 一处使用
   （含义就是「现在不让启动」），本仓/oracle 侧都没有它的手册依据。它的合法性来自一个**推导**：
   要让「门开」与「不置忙」同时成立，`0x1A3706` 的两个条件必须一个真一个假 —— bits3..2 必须为
   3（门要它），所以只能让 bit7 为 1。如果真实器件是用「bits≠3」表达完成，那固件层面就是**真死锁**
   （§1 结论①），只有靠中断（§4.5 方案 B）或超时才解得开。
5. **永远不会有真正的传输启动**（`+0x101` 一直是 0）。当前配置下本来也没有传输（`+0x100` 读回 0，
   连门都不开），所以这不是回归；但任何依赖「通道真的发过数据」的下游（`0x14EEA6`/`0x15DC7C`
   的打印、UI 提交）仍然不会有新数据。
6. **`u8[0x84A2]` 会被写成 1 再清回 0（真脉冲，不是常 1）。** 同一轮里 `0x15CBB2` 置 1，
   走到 `0x15CD60`（读到 1、不走 beq）→ 一段额外工作 → `0x15CDCC/0x15CDD4` 清 0，同时
   `0x9F58DEE2=1`、`set_flg(3,0x200)`。这与 `task21_path.md` §五 描述的「1 的脉冲」一致；
   任务 17 门 3 要的是「变化」腿，本次改动正好把它兑现成一次 0→1→0。
7. **其它读 `+0x100` 的静态点没有穷举**（基址是运行期 `u32[0x8400+0x50*ch]`，`xref` 看不见）。
   已确认的三个读者（`0x1A36EC`/`0x1A373E`/`0x1A3D9E`）都只关心 bits3..2 / bits7..5；即便还有别的
   读者，它们拿到的也只是 `0x8C`，而 `0x8C` 的 bits0..1/4..5 全 0，与今天的 0 只差 bits2..3 和 bit7。
8. **ch1（0x61000000）没建**，与今天一致（`D300_DUAL60_RAM=1` 也只建 `0x60000000`）。若将来要
   ch1，只需再调一次 `d300_add_dual60(machine, 0x61000000)`；本报告的所有结论都在 ch0 上。
9. **`0x84A2` 一旦为 1，同一轮里必然多走一段「从未执行过」的代码**（`0x15CD60` 的 `!=0` 支：
   `0x15CD6C int#0x40`、`0x14EEA6(0x1C5780)`、`0x15DC7C(0xFFEFFFFF)`，到 `0x15CDCC` 才清 `0x84A2`）。
   k21/k23 的轨迹里 `0x15CD6C-0x15CD98` 的次数都是 0，所以**这段的阻塞性质没有实证**：
   `0x14EEA6` 内部有 `0x14EED6 call:d 0x14EEF6` 和一次表内 `call r0`，`0x15DC7C` 在
   `int #0x40` 下做标志位读改写 —— 若其中任一阻塞，任务 21 会停在**那里**而不是 `0x1A3D68`，
   也到不了 `0x15CFEC`。这是本方案唯一「必须跑一次才能定」的点（见 §5 注 3）。

### 4.5 如果一定要「bits3..2 真的从 3 变 0」（方案 B 的额外代价）

读序决定它只能是 **3,3,3,…,0**（前三次读都报 3，等 ISR 那次读才报 0），而且必须补三件：

1. 器件在「启动命令之后第 N 次读」把 `sts` 从 `0x0C` 置成 `0x00`，同时 `regs[0x103] |= 0x08`；
2. `0x6B000034` 的 bit0 要有人给 —— 现在只有 `d300_ser50.c` 在 `D300_SER50_IRQ=1` 时建这 4 字节，
   dual60 再建一个同地址 region 会与它**撞地址**（后加入者赢），只能二选一；
3. `fr_request_irq(env, 0x2C, 0x08)` 必须在 `0x1A3D68` 自旋期间被受理（`I=1`、`ILM>0x08`），
   且 `0x1A4926` 对 `+0x103` 的读改写要能落回本 region。

三条都成立时 `0x1A493A` 才会清忙，tick 才走出口 A。**这就是「先 3 后 0」在固件里唯一自洽的形态**
（3 给启动/门/close 三次轮询，0 给 ISR 的門2），它不是「读一次就清」。

---

## 五、结论：两个目标能不能同时达成

**能，而且是确定性的（不靠中断、不靠时序）。**

| 目标 | 判据 | 本方案（`D300_DUAL60_AUTO=1`，`+0x100=0x8C`） |
|---|---|---|
| ① `0x15CBB2` 跑过 1 次（`u8[0x84A2]` 被置 1） | `0x15CB82 bne` 成立 ⇔ `0x1A36DA(0)!=0` ⇔ bits3..2==3 | ✓ 读 #2 得 3（k23 已验证同一读点会返回 1） |
| ② 任务 21 不再卡 tick，走到 `0x15CFEC wai_flg(7)` | `0x1A3D4C` 第一次就返回 1 ⇔ `u8[0x8400+0x50*ch+0x4F]==0` | ✓ 读 #1 的 bit7=1 ⇒ `0x1A3762` ⇒ `0x1A376C` 清 0；`0x14EE3A → 0x1A378E → 0x1A3D68` 首圈即走出口 A（`0x1A3D96`）返回 1，`0x15CC1E` 能返回；`0x15C8EC → 0x15CE6E → 0x15CF98 → 0x15CFEC` 可达（路上多出的脉冲支路见注 3） |

两点必须写清：

- **「到 `0x15CFEC`」≠「flag 7 被满足」**。`wai_flg(7, 0x88880018)` 的等待位是
  `{3,4,15,19,23,27,31}`，目前只可能补到 bit31（vec 0x2C）与 bit4（`0x17085A`），
  还缺 3/15/19/27 —— 那是另一个议题（`flag7_setter.md` §五）。本次改动只负责把任务 21
  从「卡在 `0x1A3D68` 自旋、永远到不了等待点」变成「正常进入 `wai_flg(7)` 阻塞」。
- **`0x15CBB2` 是「至少 1 次」而不是「恰好 1 次」**：门一直是 3，所以每一轮 idle 都会置 1，
  但同一轮末尾就清 0（`0x15CDCC`）并阻塞在 `0x15CFEC`，因此实际命中 1 次；若将来 flag 7
  被满足、`wai_flg` 立即返回，计数会随轮数增加 —— 这是预期行为，不是回归。

> **注 3（必须跑一次才能定的一步）**：目标 ② 的「不再卡 `0x1A3D68`」是本改动能保证的（忙字节为 0，
  出口 A 首圈成立）；但「一路走到 `0x15CFEC`」还要穿过 `0x15CD60` 的 `0x84A2!=0` 支
> （`0x15CD6C-0x15CD98`）—— 那段在所有既有轨迹里都是 0 次（§4 风险 9）。若它不阻塞，落点就是
> `0x15CFEC`；若它阻塞，落点会前移到 `0x14EEA6`/`0x15DC7C`，但那已经**不在 tick 自旋里**，
> 且是固件自己的「有事件后处理」路径，届时再按落点决定是否要给 `0x9F5AFB30` 之类补值。
> 判定方法：`-d exec` 轨迹里看 `0x1A3D96`（出口 A）与 `0x1A3DBC`（超时）谁先出现、
> `0x15CFEC` 是否被命中。

**如果坚持要做成「bits3..2 先 3 后 0」的读清语义：做不到同时达成。** 卡点就一条：
同一轮里 `0x1A3706`（启动判据，`0x1A373E`）的读在 `0x15CB52` 的门（`0x1A36EC`）**之前**，
清 0 必然先打到启动判据上；这一顺序有 k23 的双计数（`0x1A3760`=1 且 `0x15CBB2`=1）作证。

---

## 六、实证 / 推断 / 未定

### 实证（静态可复核 / 已有轨迹数字）

- `0x1A3706` 的 `+0x100` 判据是 `bits3..2==3` **且** `bit7==0`：`0x1A373A-0x1A3750`
  （`btsth #0x8` 的掩码 = `(u4<<4)&0xFF`，`target/fr/insns-impl.c:769-772`）。
- `0x1A36DA` 只判 bits3..2：`0x1A36E8-0x1A36F4`。
- 置忙唯一写点 `0x1A3760`、清忙三点 `0x1A376C`/`0x1A493A`/`0x15D52A`（`busy_flag_clear.md` §1）。
- `0x1A4902` 的門2 是 `0x1A36DA==0` 才清忙：`0x1A4928-0x1A493A`。
- 同一轮顺序：`0x15C8DC`（open，含 `0x1A1AE8→0x1A3706`）在 `0x15C8E6`（`0x15CB52`）之前。
- k21：门=0 ⇒ `0x15CBB2`=0、`0x1A3760`=0、`0x15CFEC`=1。
  k23（`+0x100=0x0C`）：`0x1A3760`=1、`0x15CBB2`=1、`0x1A3D68` 59,715 圈、`0x15CF98`/`0x15CFEC`=0。
  ⇒ 「两个读点在同轮都读到 3」已被观察到。
- `0x1A3D68` 出口 A ⇔ `u8[desc+0x4F]==0`（`0x1A3D4C` 的延迟槽极性，`tick_timeout.md` §1.2）。
- `0x15CDCC/0x15CDD4` 把 `u8[0x84A2]` 清回 0（`0x15CD6A` 分支进来后）。
- `0x1A3CC8` 不是握手轮询：`0x1A3CE4-0x1A3CEA` 是 350 圈延时，`0x1A3CF2` 只对**寄存器**置 bit6
  ⇒ 把它改成 IO region 不会多出一个「等设备回位」的环。
- `hw/fr/meson.build` 是文件清单；`nikon_d300.c:490-495` 是现在唯一的 `0x60000000` 建区点。

### 推断（有依据，未逐条跑通）

- `0x15CC1E call 0x14EE3A` 里那个间接 `call r0` 落到 `0x1A378E → 0x1A3CC8 → 0x1A3D68`
  （k23：`0x1A3CC8`/`0x1A3D68` 各 1 次、`0x14EE9E` 0 次 ⇔ 阻塞在这个 callee 里）；
  本方案只要求「该 callee 能返回」，与它到底是哪条链无关。
- `0x8C` 的 bit7 语义（「引擎被上一笔占着」）是建模选择；固件只把它当「现在不让启动」。
- 若开 vec 0x2C，`0x1A4986` 支会带来 `0x84A4/0x84B4/0x84BC` 上的额外动作；是否影响下游未跑。

### 未定

- 真机上 `+0x100` 的 bits3..2 从 3 变 0 的**触发源**（谁应答、隔多久）——固件里看不出来
  （oracle `dev_dual60.py` 也把这条明确列为「不做」）。
- bit7 在真机上的真实含义（本仓无手册依据）。
- `+0x100` 的静态读者是否只有三处（运行期基址，`xref` 覆盖不到全部间接形态）。

---

## 七、复核命令（只读）

```bash
cd D300-emulator-analysis

# 1) 启动判据 / 事件门 / 清忙点
cd emu && python3 fr_dis.py 0x1A3706 0x1A378E
cd emu && python3 fr_dis.py 0x1A36DA 0x1A3706
cd emu && python3 fr_dis.py 0x1A4902 0x1A4946
cd emu && python3 fr_dis.py 0x1A3CC8 0x1A3D2A
cd emu && python3 fr_dis.py 0x15C8DC 0x15C902
cd emu && python3 fr_dis.py 0x15CB52 0x15CD20

# 2) btsth 的掩码语义（u4<<4 ≠ 位号）
cd .. && grep -n "trans_btsth" -A3 qemu-fr/target/fr/insns-impl.c

# 3) 现在唯一的 0x60000000 建区点
cd .. && sed -n 477,496p qemu-fr/hw/fr/nikon_d300.c

# 4) 闸门确实不设 env
cd .. && sed -n 80,95p tools/parity_run.sh
```

**一句话总结**：固件的「完成」判据（`0x1A36DA==0`）和「有事件」判据（`==3`）压在同一字段上，
按读序「先 3 后 0」的读清一定先打掉启动判据的 3；把 `+0x100` 做成 `0x8C`
（就绪 + 引擎占用）才能让 `0x15CBB2` 照跑而忙字节保持 0，tick 走出口 A，
任务 21 正常进 `wai_flg(7)`。默认关，35/35 不动。
