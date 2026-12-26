/*
 * Nikon D300 板级模型（阶段 1：只做内存映射与固件装载）
 *
 * 地址事实来自 emu/frbox/machine.py:1-20 的模型表和 959-990 行的机器参数：
 *
 *   d300-a  ROM 0x00080000 起 512KB+2   RAM 0x00001000–0x0007FFFF
 *           TBR 0x000FFC00   SSP 0x0007F000
 *   d300-b  ROM 0x00040000 起 7MB       RAM 0x00001000–0x0003FFFF
 *           TBR 0x000EFC00   SSP 0x0003F000
 *           + 0x68000000 64KB 内核对象区（TCB 链 + 当前任务用户栈）
 *           + 0x9F800000 256KB 任务用户栈区（28 条任务栈顶在其内）
 *
 * ROM 区自阶段 3 起是**只读**的（memory_region_init_rom）：固件对它写入
 * 会落到 unassigned（-d guest_errors 能看到）。装载仍走 address_space_write_rom()，
 * 那条路径与本文件以外的 rom_reset() 是同一实现——对 is_ram 的区域直接
 * memcpy 到 ram_ptr，所以能写进只读 ROM，也保证 CPU 复位读向量时内容已就位
 * （rom_add_file_fixed 要等 qemu_devices_reset()，会晚于 fr_cpu_realize）。
 */

#include "qemu/osdep.h"
#include <glib/gstdio.h>
#include "qemu/log.h"
#include "qemu/error-report.h"   /* warn_report() / error_report() */
#include "qapi/error.h"
#include "hw/boards.h"
#include "hw/loader.h"
#include "hw/qdev-properties.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "qemu/timer.h"

#include "d300_ui.h"
#include "d300_ser50.h"
#include "d300_ctr5c.h"
#include "d300_watch.h"
#include "d300_evt.h"
#include "d300_dev5c.h"
#include "d300_disp.h"
#include "d300_done.h"
#include "d300_expeed.h"
#include "d300_iolog.h"
#include "d300_env.h"
#include "d300_dual60.h"
#include "d300_cf.h"
#include "d300_lcd.h"
#include "d300_flash.h"
#include "d300_fwpeer.h"
#include "d300_key.h"

/* NEED_CPU_H 由构建系统给出（meson 的 -DNEED_CPU_H），
 * 这里包含的是 target/fr/cpu.h（-I target/fr）。 */
#include "cpu.h"

#define FR_MMIO_BASE   0x00000000
#define FR_MMIO_SIZE   0x00001000
#define FR_RAM_BASE    0x00001000

#define D300A_ROM_BASE 0x00080000
#define D300A_ROM_SIZE 0x80002
#define D300A_RAM_SIZE 0x0007F000
#define D300A_TBR      0x000FFC00
#define D300A_SSP      0x0007F000

#define D300B_ROM_BASE 0x00040000
#define D300B_ROM_SIZE 0x00700000
/*
 * 实际芯片为 8MB（SST39VF6401B，CFI 0x27=0x17）：低 7MB 是固件区
 * （0x40000..0x740000），上 1MB 是记录区（0x740000..0x840000，
 * 0x1203CC/0x14E8F2/0x14FFB0 的记录落盘目标）。D300_FLASH=1 时 flash 模型
 * 按整颗 8MB 建立（同一命令状态机，读写擦跨两区一致）；默认不建模型时
 * 保持 7MB 只读 ROM + 上 1MB 擦除态只读区（与 Oracle 口径一致）。
 */
#define D300B_FLASH_FULL_SIZE 0x00800000
#define D300B_RAM_SIZE 0x0003F000
#define D300B_TBR      0x000EFC00
#define D300B_SSP      0x0003F000

/* 界面数据（阶段 3）：描述符表 70 条 × 16B + 文案池，都在固件 ROM 里 */
#define D300B_DESC_BASE 0x001BC020
#define D300B_POOL_BASE 0x003A7FC0
#define D300B_POOL_END  0x003AD000

/*
 * 镜像只到 0x00740000（7MB）。再往上是**擦除态 flash**：任务的装配过程会扫
 * 0x740000 / 0x750000 两块半字表（0xAA55 = 记录头、0xFFFF = 终止符）。
 * frbox 按"全 0xFF、只读"建模（machine.py:1056 的 extra_rom），QEMU 早先没建，
 * 这里读回 0x00 —— 实测在注入中断后的第 99 条 ldub 上暴露：r12 期望 0xFF
 * 实得 0x00，下游 r1/ps.c/ps.n 全跟着错。
 * D300_FLASH=1 时 0x740000..0x840000 由 d300_flash 的 8MB 可写模型覆盖
 * （同一芯片命令集），不再另建只读擦除态区。
 */
#define D300B_FLASH_BASE 0x00740000
#define D300B_FLASH_SIZE 0x00100000

#define D300B_KERN_BASE 0x68000000
/*
 * 128KB，不是 64KB（docs §63）：任务 4 的入口 0x126454 会在 0x1A4F9A 把 ROM
 * 0x25F534 起的 64KB 表拷到 0x68010000，实测写到 0x6801DE84 —— 64KB 时后半段
 * 全落进未映射区被吞掉。oracle 侧同样按 0x20000 建（frbox machine.py:1041 的
 * V25 记录），这里对齐。
 */
#define D300B_KERN_SIZE 0x00020000
#define D300B_USTK_BASE 0x9F800000
#define D300B_USTK_SIZE 0x00040000

/*
 * 0x9F580000 起 2.5MB SDRAM。上界 0x9F800000 正好接上 ustk 区。
 * 固件的 PTP 会话上下文（0x9F59EE68 那个权限门就在里面）、事件队列、
 * 描述符池全在这一块。oracle 侧建的是同一块（machine.py:1029 的
 * extra_ram "ram-sdram"），QEMU 早先漏了：所有写入落 unassigned 被丢弃、
 * 读回恒 0，于是「谁把门置位」这个问题在 QEMU 里根本观察不到。
 */
/*
 * 链表节点区（docs §64）：固件在 0x19ACF2 循环建 1000 个 20 字节节点、三条链，
 * 实测从 0x9F553620 排到 0x9F5A0CDC —— 起点在 SDRAM 下界（0x9F580000）**之前**，
 * 192KB 全落在未映射区里，写入被吞、读回 0。oracle 侧同样按 0x30000 建
 * （frbox machine.py 的 extra_ram "ram-nodes"）。
 */
#define D300B_NODES_BASE 0x9F550000
#define D300B_NODES_SIZE 0x00030000

/*
 * 0x9F370000 起 1.875MB 显示/OSD 缓冲区区（framebuffer）。
 *
 * 早先没建（`0x9F58` 以下只铺到 nodes 0x9F550000），因为 boot/等待窗口从没碰过
 * 这一带。2026-12-15 用 call-on-pc 从空闲点直接调 0x1FB472（ui_events.md §3.2）
 * 跑进了绘制例程 0x1629E4：它把像素写进三个 0x280 步长的缓冲区 ——
 *   0x9F3E2B20（0x4B000 = 640×480） / 0x9F42DB20（0x12C00 = 320×240）
 *   / 0x9F440720，另外 0x1F 区还引用 0x9F372320 / 0x9F3BD320。
 * 同一次运行用 `-d guest_errors` 数出 **100,102 笔**未映射访问落在
 * 0x9F3E2B20..0x9F44805C（其中 write4 46,747 / read4 46,748 / write1 6,607）——
 * 全部被 unassigned 丢弃，等于「CPU 画出来的帧缓冲被模型吞了」。
 * 按这些常量取整到 64KB：0x9F370000 + 0x1E0000，上界正好接 nodes 区的 0x9F550000。
 */
#define D300B_VRAM_BASE 0x9F370000
#define D300B_VRAM_SIZE 0x001E0000

#define D300B_SDRAM_BASE 0x9F580000
#define D300B_SDRAM_SIZE 0x00280000

/*
 * ---- boot stub（替身，**不是**原始 bootloader 字节）----
 *
 * 背景：0x00000000–0x0003FFFF 这段 boot 区拿不到（PTP 探测结论见
 * results/ptp/ptp_probe_report.md），所以 QEMU 现在是"跳过 boot、直接把 PC
 * 设成固件入口"。这样能跑，但复位路径是假的：TBR 一开始就是固件自己的
 * 0xEFC00，等于假设 boot 已经做完了一切。
 *
 * 这个 stub 把那段假设**显式化**：复位向量指向一段 16 字节的桩，它只做
 * 两件事 —— 把 TBR 设成固件期望的 0xEFC00，然后跳到 0x40000。它不是
 * 逆向结果，是我们自己写的替身；价值在于
 *   ① 复位链变成 复位 → 向量 → 桩 → 固件，可被 trace 逐条看到；
 *   ② 将来真拿到 boot 区，把它放到同一位置即可替换，机器模型不用改；
 *   ③ 用 parity 证明"多走这一跳"对 35 字段快照零影响。
 *
 * 桩放在擦除态 flash 里 0x7F0000（TBR）处：那里固件不读，且远离它扫描的
 * 0x740000 / 0x750000 两块记录区。向量表占 0x7F0000–0x7F03FF，代码从
 * 0x7F0400 起。开法：D300_BOOT_STUB=1。
 */
#define D300_STUB_TBR    0x007F0000
#define D300_STUB_ENTRY  (D300_STUB_TBR + 0x400)
#define D300_STUB_FW     0x00040000

static const uint8_t d300_boot_stub[] = {
    0x9F, 0x80, 0x00, 0x0E, 0xFC, 0x00,   /* ldi:32 #0x000EFC00, r0  */
    0xB3, 0x00,                            /* mov    r0, TBR          */
    0x9F, 0x80, 0x00, 0x04, 0x00, 0x00,   /* ldi:32 #0x00040000, r0  */
    0x97, 0x00,                            /* jmp    @r0              */
};

/*
 * D300_COLD_RESET=1：把 d300-a / d300-b 的 RAM 区登记下来，复位时清零，
 * 模拟真机断电/上电后 SRAM/SDRAM 内容丢失。默认关闭（既有 parity 复位语义
 * 不变）；flash 模型的 7MB 在 d300_flash.c 里单独处理（保留 shadow，不在此
 * 清单）。d300-b 常规 7 块（mmio/ram/kern/ustk/nodes/vram/sdram），开
 * D300_FW_STAGE 再加 fwstage 共 8 块；d300-a 登记 mmio + ram 共 2 块。
 *
 * 清单是进程级静态数组，只适用于「一个 QEMU 进程只建一台机器」：A/B 双核
 * 桥接本来就是两个独立进程（d300_ab_bridge.py），不会在同一进程里混装。
 * d300-a 与 d300-b 各自在 init 末尾按同一开关注册同一个回调。
 */
#define D300_COLD_RAM_MAX 32
static uint8_t *d300_cold_ptr[D300_COLD_RAM_MAX];
static gsize d300_cold_len[D300_COLD_RAM_MAX];
static int d300_cold_n;

static void d300_cold_reset(void *opaque)
{
    int i;

    (void)opaque;
    for (i = 0; i < d300_cold_n; i++) {
        memset(d300_cold_ptr[i], 0, d300_cold_len[i]);
    }
    if (d300_env_on("D300_COLD_RESET_LOG")) {
        qemu_log_mask(LOG_UNIMP,
                      "D300: 冷复位清零 %d 块 RAM（flash shadow 保留）\n",
                      d300_cold_n);
    }
}

static void d300_map_ram(MachineState *machine, const char *name,
                         hwaddr base, hwaddr size)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);

    /*
     * 必须用 _nomigrate 变体：memory_region_init_ram() 末尾会做
     *   owner_dev = DEVICE(owner);  vmstate_register_ram(mr, owner_dev);
     * 它要求 owner 是 DeviceState（QEMU 源码注释原话："This will assert
     * if owner is neither NULL nor a DeviceState"）。MachineState 只是
     * Object，传进去就是启动时那条
     *   qdev-core.h:77:DEVICE: Object ... is not an instance of type device
     * 直接 abort。
     *
     * 这台机器不支持迁移，RAM 不需要 vmstate 命名，所以 owner 传 NULL、
     * 走 nomigrate。
     */
    memory_region_init_ram_nomigrate(mr, NULL, name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
    if (d300_env_on("D300_COLD_RESET") && d300_cold_n < D300_COLD_RAM_MAX) {
        d300_cold_ptr[d300_cold_n] = memory_region_get_ram_ptr(mr);
        d300_cold_len[d300_cold_n] = memory_region_size(mr);
        d300_cold_n++;
    }
}

/*
 * ---- 时钟/复位寄存器组（直接页 0x480–0x48F）----
 *
 * A 段启动时在 0x00080044 干了这套动作（见 frbox/dev_clk.py 的注释）：
 *   [0x482] = 0x08  ← 位3 = 启动 PLL
 *   [0x483] = 0xA5, 0x5A  ← 两键写保护
 *   [0x484] = 0x34 → 0x36
 *   然后 0x80078 起死等 [0x482] 的位7（btsth #8 + beq 自旋）。
 * 位7 只有硬件会置，所以不建模就永远停在这儿。
 *
 * 时序照 frbox 的 ClockReset：
 *   - 写 0x482 且位3=1 → armed，count = lock_ticks(8)，位7 可写忽略
 *   - machine 每 cycles_per_tick(256) 步给设备 tick 一次，count-- 到 0 时置位7
 *
 * QEMU 侧没有"每 N 步"的设备回调，所以用 insn_count（translate.c 每指令自增）
 * 反推 tick 次数，在读 0x482 时惰性结算——bit7 只能被读观察到，等价。
 *
 * 步数口径：translate.c 的 insn_count 在每条指令**执行完之后**才自增，
 * 与 frbox 的 step_count（c.step() 之后 ++、% 256 == 0 时 tick）完全同口径，
 * 所以直接
 *   ticks_now = insn_count / 256
 * 就够，不再需要任何偏移修正。
 */
#define D300_CLK_BASE  0x480
#define D300_CLK_SIZE  0x10
#define D300_CLK_TICKS 8
#define D300_CLK_CYC   256

typedef struct D300Clk {
    uint8_t reg[D300_CLK_SIZE];
    uint64_t last_tick;     /* 已结算到第几个 tick 边界 */
    int count;              /* 剩余 tick 数 */
    bool armed;
    unsigned locks;
} D300Clk;

static uint64_t d300_clk_read(void *opaque, hwaddr off, unsigned size)
{
    D300Clk *s = opaque;
    CPUState *cs;
    CPUArchState *env;
    uint64_t now;

    if (off >= D300_CLK_SIZE) {
        return 0;
    }

    if (off == 2 && s->armed) {                 /* 0x482 */
        cs = qemu_get_cpu(0);
        env = cs ? cpu_env(cs) : NULL;
        if (env) {
            now = env->insn_count / D300_CLK_CYC;
            while (s->last_tick < now && s->armed) {
                s->last_tick++;
                if (--s->count <= 0) {
                    s->armed = false;
                    s->reg[2] |= 0x80;          /* 位7 = PLL 就绪 */
                    s->locks++;
                }
            }
        }
    }
    return s->reg[off];
}

static uint64_t env_insn_count(void)
{
    CPUState *cs = qemu_get_cpu(0);
    CPUArchState *env = cs ? cpu_env(cs) : NULL;

    return env ? env->insn_count : 0;
}

static void d300_clk_write(void *opaque, hwaddr off, uint64_t val,
                           unsigned size)
{
    D300Clk *s = opaque;
    CPUState *cs;
    CPUArchState *env;

    if (off >= D300_CLK_SIZE) {
        return;
    }
    if (d300_env_on("D300_CLK_DEBUG")) {
        fprintf(stderr, "CLKDBG w off=%u val=%02x insn=%" PRIu64 "\n",
                (unsigned)off, (unsigned)(val & 0xFF), env_insn_count());
    }
    if (off == 3) {                             /* 0x483：两键写保护，只回读 */
        s->reg[3] = val & 0xFF;
        return;
    }
    if (off == 2) {                             /* 0x482 */
        s->reg[2] = val & 0x7F;                 /* 位7 只读，写忽略 */
        if (val & 0x08) {
            s->armed = true;
            s->count = D300_CLK_TICKS;
            cs = qemu_get_cpu(0);
            env = cs ? cpu_env(cs) : NULL;
            s->last_tick = env ? env->insn_count / D300_CLK_CYC : 0;
        }
        return;
    }
    s->reg[off] = val & 0xFF;
}

static const MemoryRegionOps d300_clk_ops = {
    .read = d300_clk_read,
    .write = d300_clk_write,
    .impl.min_access_size = 1,
    .impl.max_access_size = 1,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .endianness = DEVICE_BIG_ENDIAN,
};

static void d300_clk_reset(void *opaque)
{
    D300Clk *s = opaque;

    memset(s->reg, 0, sizeof(s->reg));
    s->last_tick = 0;
    s->count = 0;
    s->armed = false;
    s->locks = 0;
}

static void d300_add_clk(MachineState *machine)
{
    D300Clk *s = g_new0(D300Clk, 1);
    MemoryRegion *mr = g_new(MemoryRegion, 1);

    /* 直接页 0x480 这段在 RAM 之后加入，同容器内后加的优先 */
    memory_region_init_io(mr, NULL, &d300_clk_ops, s, "d300.clk",
                          D300_CLK_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_CLK_BASE, mr);
    qemu_register_reset(d300_clk_reset, s);
}

/*
 * ---- A 侧 0x0050..0x0057 16 位重载定时器最小模型（RLT50，vec 0x19，默认关） ----
 *
 * 静态证据（data/A3000111.bin，TBR 0xFFC00）：
 *   - 0x0AD67C（按 subtype 选重装值）在 0x0AD6B6/0x0AD6C0/0x0AD6CA/0x0AD6D4
 *     对 0x04E1/0x1869/0x61A7/0xC34F 执行 dmovh @0x0050；0x0050 即 TMRLR，
 *     四个常数 1:5:20:40（1,250/6,250/25,000/50,000 拍）。
 *   - 0x0AD684..0x0AD6E4 对 0x0056/0x0057（TMCSR）做 RMW：清 CNTE(0x02)、
 *     清 bit2，再依次 borl #8/#2/#1 → INTE(0x08)|CNTE(0x02)|TRG(0x01)=0x0B。
 *   - init 尾部 0x0AD1F8/0x0AD1FC/0x0AD20A 注册回调 0x0ACBDA（vec 0x13）与
 *     0x0ACAFE（vec 0x19）；0x0ACAFE 命中 0x41A56 bit7=0 分支后经 0x0AD67C
 *     subtype=2 按 0x1869 重新武装（6,250,000ns ≈ 6.25ms）。注册槽：
 *     0x0AD58E（vec 0x13）用 0x3F028，0x0AD67C（vec 0x19）用 0x3F040。
 *
 * 模型口径（替身，非真机周期精确建模）：
 *   - 0x0050..0x0057 8 字节窗口：TMRLR=0x0050..0x0051，TMCSR=0x0056..0x0057；
 *     大端影子字节供 RMW 回读。默认关（D300_A_RLT50 未开）时不建窗口，
 *     保持既有 mmio RAM 语义（逐位不变）。
 *   - 按 FR30 重载定时器手册：写 TRG(bit0)=1 且 CNTE(bit1)=1 时武装一次
 *     （单次到期，不自动重载）；TRG 写 1 后自清（regs[7] &= ~0x01），避免
 *     固件重装前 bandl #0xD 清 CNTE 后 TRG 仍为 1、borl #1 无法再触发。
 *     到期时若 INTE(0x08)=1 则请求 vec/lvl；CNTE 清 0 则取消。
 *   - 默认 cycle_ns=(TMRLR+1)*1000（1 拍 = 1µs；0x1869 → 6,250,000ns）；
 *     D300_A_RLT50_DELAY_US>0 时用固定微秒数覆盖（诊断加速用）。
 *   - D300_A_RLT50_VEC 默认 0x19，D300_A_RLT50_LVL 默认 0x10；
 *     D300_A_RLT50_LOG=1 记录每次读写；武装/触发事件始终记 LOG_UNIMP。
 */
#define D300_A_RLT50_BASE 0x0050
#define D300_A_RLT50_SIZE 8

typedef struct D300ARlt50 {
    MemoryRegion iomem;
    CPUArchState *env;
    uint8_t regs[D300_A_RLT50_SIZE];
    uint8_t vec;
    uint8_t level;
    int64_t forced_ns;        /* >0：固定周期覆盖（_DELAY_US） */
    QEMUTimer *timer;
    bool pending;
    bool log_all;
    uint32_t reads;
    uint32_t writes;
    uint32_t arms;
    uint32_t fires;
} D300ARlt50;

static uint16_t d300_a_rlt50_tmrlr(const D300ARlt50 *s)
{
    return (uint16_t)(((uint16_t)s->regs[0] << 8) | s->regs[1]);
}

static uint16_t d300_a_rlt50_tmcsr(const D300ARlt50 *s)
{
    return (uint16_t)(((uint16_t)s->regs[6] << 8) | s->regs[7]);
}

static void d300_a_rlt50_set_tmcsr(D300ARlt50 *s, uint16_t v)
{
    s->regs[6] = (uint8_t)(v >> 8);
    s->regs[7] = (uint8_t)(v & 0xFF);
}

static void d300_a_rlt50_timer_cb(void *opaque)
{
    D300ARlt50 *s = opaque;
    uint16_t cs;

    s->pending = false;
    cs = d300_a_rlt50_tmcsr(s);
    if (!(cs & 0x0002u)) {
        return;
    }
    s->fires++;
    if (cs & 0x0008u) {
        if (s->env) {
            fr_request_irq(s->env, s->vec, s->level);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: TMRLR=0x%04x fire #%u → vec=0x%02x lvl=0x%02x\n",
                      d300_a_rlt50_tmrlr(s), s->fires, s->vec, s->level);
    } else {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: TMRLR=0x%04x underflow #%u (INTE=0, no IRQ)\n",
                      d300_a_rlt50_tmrlr(s), s->fires);
    }
}

static uint64_t d300_a_rlt50_read(void *opaque, hwaddr off, unsigned size)
{
    D300ARlt50 *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off >= D300_A_RLT50_SIZE) {
        return 0;
    }
    if (off + size > D300_A_RLT50_SIZE) {
        size = (unsigned)(D300_A_RLT50_SIZE - off);
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs[off + i];
    }
    s->reads++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: rd 0x%04llx = 0x%0*llx (size=%u)\n",
                      (unsigned long long)(D300_A_RLT50_BASE + off),
                      (int)(size * 2), (unsigned long long)v, size);
    }
    return v;
}

static void d300_a_rlt50_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    D300ARlt50 *s = opaque;
    unsigned i;
    bool touched_tmrlr = false;
    bool touched_tmcsr = false;

    if (off >= D300_A_RLT50_SIZE) {
        return;
    }
    if (off + size > D300_A_RLT50_SIZE) {
        size = (unsigned)(D300_A_RLT50_SIZE - off);
    }
    for (i = 0; i < size; i++) {
        uint8_t b = (uint8_t)(val >> (8 * (size - 1 - i)));
        s->regs[off + i] = b;
        if (off + i <= 1) {
            touched_tmrlr = true;
        }
        if (off + i >= 6) {
            touched_tmcsr = true;
        }
    }
    s->writes++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: wr 0x%04llx size=%u → TMRLR=0x%04x "
                      "TMCSR=0x%04x\n",
                      (unsigned long long)(D300_A_RLT50_BASE + off), size,
                      d300_a_rlt50_tmrlr(s), d300_a_rlt50_tmcsr(s));
    }
    if (touched_tmrlr) {
        qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: TMRLR <- 0x%04x\n",
                      d300_a_rlt50_tmrlr(s));
    }
    if (touched_tmcsr) {
        uint16_t cs = d300_a_rlt50_tmcsr(s);

        if (cs & 0x0001u) {
            /* TRG 写 1 自清：保证每次重装都能重新武装 */
            cs &= (uint16_t)~0x0001u;
            d300_a_rlt50_set_tmcsr(s, cs);
            if (cs & 0x0002u) {
                int64_t ns = s->forced_ns > 0
                    ? s->forced_ns
                    : ((int64_t)d300_a_rlt50_tmrlr(s) + 1) * 1000LL;
                timer_mod(s->timer,
                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + ns);
                s->pending = true;
                s->arms++;
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-RLT50: arm %lldns → vec=0x%02x lvl=0x%02x "
                              "(#%u)\n",
                              (long long)ns, s->vec, s->level, s->arms);
            } else {
                if (s->pending) {
                    timer_del(s->timer);
                    s->pending = false;
                }
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-RLT50: TRG with CNTE=0 → stop\n");
            }
        } else if (!(cs & 0x0002u) && s->pending) {
            timer_del(s->timer);
            s->pending = false;
            qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: CNTE cleared → disarm\n");
        }
    }
}

static const MemoryRegionOps d300_a_rlt50_ops = {
    .read = d300_a_rlt50_read,
    .write = d300_a_rlt50_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static void d300_a_rlt50_reset(void *opaque)
{
    D300ARlt50 *s = opaque;

    if (s->timer) {
        timer_del(s->timer);
    }
    if (s->pending && s->env) {
        fr_cancel_irq(s->env, s->vec);
    }
    memset(s->regs, 0, sizeof(s->regs));
    s->pending = false;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-RLT50: reset (vec=0x%02x lvl=0x%02x)\n",
                  s->vec, s->level);
}

static void d300_add_a_rlt50(MachineState *machine, CPUArchState *env)
{
    D300ARlt50 *s = g_new0(D300ARlt50, 1);
    const char *vs = getenv("D300_A_RLT50_VEC");
    const char *ls = getenv("D300_A_RLT50_LVL");
    const char *ds = getenv("D300_A_RLT50_DELAY_US");

    (void)machine;
    s->env = env;
    s->vec = (vs && vs[0]) ? (uint8_t)strtoul(vs, NULL, 0) : 0x19u;
    s->level = (ls && ls[0]) ? (uint8_t)strtoul(ls, NULL, 0) : 0x10u;
    s->forced_ns = (ds && ds[0]) ? strtoll(ds, NULL, 0) * 1000LL : 0;
    if (s->forced_ns < 0) {
        s->forced_ns = 0;
    }
    s->log_all = d300_env_on("D300_A_RLT50_LOG");
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_rlt50_timer_cb, s);
    memory_region_init_io(&s->iomem, NULL, &d300_a_rlt50_ops, s,
                          "d300-a.rlt50", D300_A_RLT50_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(), D300_A_RLT50_BASE,
                                        &s->iomem, 2);
    qemu_register_reset(d300_a_rlt50_reset, s);
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-RLT50: 0x0050..0x0057 TMRLR/TMCSR 已建模 "
                  "(vec=0x%02x lvl=0x%02x delay=%lldns log=%d)\n",
                  s->vec, s->level, (long long)s->forced_ns, (int)s->log_all);
}

/*
 * ---- 0x40070000 B 侧外设（vec 0x37 / 0x38）最小替身（默认关） ----
 *
 * 静态证据（data/B3000112.bin，TBR 0xEFC00）：
 *   - 向量表：0xEFF20 → ISR 0x172E9E（vec 0x37），0xEFF1C → ISR 0x172F2A
 *     （vec 0x38）；两个 ISR 都调共享 helper 0x4049E，再按锚块 0x9F59EF50
 *     状态 2/3 迁移。
 *   - helper 0x4049E：前置门控直页 0x4F bit1；通过后写 +0x12=0xC0、
 *     +0x0E=0x2083、直页 0x482=0x23。
 *   - 启动期半字初始化表（0x40178..0x4023E）：+02=0x25A、+04=0x400、
 *     +06=0、+08=0、+0A=0x5052、+0C=0x80、+10=0x6A00、+12=0x0808、
 *     +14=0x1FFF、+16=0xFFFF、+18=0x8081、+1A=0x554F、+1C=0x7640、
 *     +1E=0x8888、+20=0x409、+22=0x8888、+24=0x9078、+0E=0x0083。
 *   - 驱动轮询（0x136030 / 0x1A506A / 0x1A52AA / 0x1A53BA / 0x1A540E /
 *     0x1A7368 / 0x1A747C）：RMW 置 +0x12 bit7（0x80）或 bit15（0x8000），
 *     随后轮询该位直到设备自动清 0。
 *
 * 模型口径（替身，非真机建模）：
 *   - 半字寄存器影子，写入值可读回（RMW 需要回读）；
 *   - +0x12 bit7 上升沿 → 第一路完成，到期清 bit7 并请求 vec 0x37；
 *     +0x12 bit15 上升沿 → 第二路完成，到期清 bit15 并请求 vec 0x38。
 *     两路 bit ↔ vec 的对应是静态近似（ISR 结构只证明两路并存，未逐位绑定）；
 *   - 忙位由设备在完成时自动清（W1C 还是自动清静态不可区分，记为近似）；
 *   - 完成延迟由 D300_B_DEV700_DELAY（微秒，默认 0=立即）装载虚拟时钟定时器；
 *   - 外设身份（传输/DMA/传感定时）静态不能定性，本模型不猜。
 *
 * 默认关：D300_B_DEV700 未开时不建这块窗口，0x40070000 保持既有
 * 未映射读 0 / 写被吞掉的行为，与既有基线逐位一致。
 */
#define D300_DEV700_BASE   0x40070000
#define D300_DEV700_SIZE   0x100
#define D300_DEV700_REG12  0x12
#define D300_DEV700_CH7    0x0080u   /* +0x12 bit7：第一路忙/启动位 */
#define D300_DEV700_CH15   0x8000u   /* +0x12 bit15：第二路忙/完成位 */

typedef struct D300Dev700State {
    MemoryRegion iomem;
    CPUArchState *env;
    uint8_t regs[D300_DEV700_SIZE];
    uint16_t pending;            /* 已武装、等待到期清除的忙位 */
    uint8_t vec37;
    uint8_t vec38;
    uint8_t level;
    int64_t delay_ns;
    QEMUTimer *timer;
    uint32_t reads;
    uint32_t writes;
    bool log_all;
} D300Dev700State;

static uint16_t dev700_reg16(const D300Dev700State *s, hwaddr off)
{
    return (uint16_t)((s->regs[off] << 8) | s->regs[off + 1]);
}

static void dev700_set_reg16(D300Dev700State *s, hwaddr off, uint16_t v)
{
    s->regs[off] = (uint8_t)(v >> 8);
    s->regs[off + 1] = (uint8_t)(v & 0xFF);
}

static void dev700_timer_cb(void *opaque)
{
    D300Dev700State *s = opaque;
    uint16_t bits = s->pending;
    uint16_t cur;

    if (!bits) {
        return;
    }
    s->pending = 0;
    /* 完成：清对应忙位（自动清；W1C/自动清静态不可区分，记为近似） */
    cur = dev700_reg16(s, D300_DEV700_REG12);
    cur &= (uint16_t)~bits;
    dev700_set_reg16(s, D300_DEV700_REG12, cur);

    if ((bits & D300_DEV700_CH7) && s->env) {
        fr_request_irq(s->env, s->vec37, s->level);
    }
    if ((bits & D300_DEV700_CH15) && s->env) {
        fr_request_irq(s->env, s->vec38, s->level);
    }
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DEV700: 完成 bits=0x%04X → vec37=0x%02X vec38=0x%02X "
                      "lvl=0x%02X\n", bits, s->vec37, s->vec38, s->level);
    }
}

static uint64_t dev700_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dev700State *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > D300_DEV700_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs[off + i];
    }
    s->reads++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DEV700: 读 off=0x%02X size=%u -> 0x%0*" PRIx64 "\n",
                      (unsigned)off, size, (int)(size * 2), v);
    }
    return v;
}

static void dev700_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Dev700State *s = opaque;
    uint16_t old16 = dev700_reg16(s, D300_DEV700_REG12);
    uint16_t new16, rising;
    unsigned i;

    if (off + size > D300_DEV700_SIZE) {
        return;
    }
    s->writes++;
    for (i = 0; i < size; i++) {
        s->regs[off + i] =
            (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
    }
    /* 只对 +0x12 半字的忙位上升沿武装完成定时器 */
    if (off <= D300_DEV700_REG12 && off + size > D300_DEV700_REG12) {
        new16 = dev700_reg16(s, D300_DEV700_REG12);
        rising = (uint16_t)((new16 & ~old16) &
                            (D300_DEV700_CH7 | D300_DEV700_CH15));
        if (rising) {
            s->pending |= rising;
            timer_mod(s->timer,
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->delay_ns);
            if (s->log_all) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-DEV700: 武装 bits=0x%04X（+0x12=0x%04X，"
                              "delay=%" PRId64 "ns）\n",
                              rising, new16, s->delay_ns);
            }
        }
    }
}

static const MemoryRegionOps d300_dev700_ops = {
    .read = dev700_read,
    .write = dev700_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void dev700_reset(void *opaque)
{
    D300Dev700State *s = opaque;

    timer_del(s->timer);
    memset(s->regs, 0, sizeof(s->regs));
    s->pending = 0;
    s->reads = 0;
    s->writes = 0;
}

static void d300_add_dev700(MachineState *machine, CPUArchState *env)
{
    D300Dev700State *s = g_new0(D300Dev700State, 1);
    const char *v;

    s->env = env;
    s->vec37 = 0x37;
    s->vec38 = 0x38;
    /* 级别取自固件 ICR 0x467/0x468（动态快照实测 0x18），可用 LVL 覆盖 */
    s->level = 0x18;
    v = getenv("D300_B_DEV700_VEC");
    if (v && *v) {
        s->vec37 = s->vec38 = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_DEV700_LVL");
    if (v && *v) {
        s->level = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_DEV700_DELAY");
    s->delay_ns = (v && *v) ? (int64_t)strtoull(v, NULL, 0) * 1000LL : 0;
    s->log_all = d300_env_on("D300_B_DEV700_LOG");
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, dev700_timer_cb, s);

    memory_region_init_io(&s->iomem, NULL, &d300_dev700_ops, s,
                          "d300-b.dev700", D300_DEV700_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_DEV700_BASE,
                                &s->iomem);
    qemu_register_reset(dev700_reset, s);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DEV700: 0x%08" HWADDR_PRIx " 最小替身已建模 "
                  "（vec37=0x%02X vec38=0x%02X lvl=0x%02X delay=%" PRId64 "us）\n",
                  (hwaddr)D300_DEV700_BASE, s->vec37, s->vec38, s->level,
                  (int64_t)(s->delay_ns / 1000LL));
}

/*
 * 只读 ROM 区。memory_region_init_rom() 建的是"只读 RAM"：
 *   - is_ram 为真 → address_space_write_rom() 可以 memcpy 进去（灌固件用）
 *   - 客户机写入 → 落到 unassigned，-d guest_errors 会报出来
 * 实测（frbox oracle）A/B 两段跑到验收断点都是 0 次写 ROM，所以这条边界
 * 不会改变现有 35/35 的结果；一旦固件真去写，会立刻在日志里暴露。
 */
static void d300_map_rom(MachineState *machine, const char *name,
                         hwaddr base, hwaddr size)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);

    memory_region_init_rom(mr, NULL, name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
}

/*
 * 擦除态 flash：只读区 + 全 0xFF 预填。
 * memory_region_init_rom() 建的是只读 RAM（is_ram 为真），所以
 * address_space_write_rom() 能在建立时把 0xFF 写进去，而客户机写仍然被拒。
 */
static void d300_map_erased_flash(MachineState *machine, const char *name,
                                  hwaddr base, hwaddr size)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    uint8_t *fill = g_malloc(size);

    memset(fill, 0xFF, size);
    memory_region_init_rom(mr, NULL, name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
    address_space_write_rom(&address_space_memory, base,
                            MEMTXATTRS_UNSPECIFIED, fill, size);
    g_free(fill);
}

static void d300_load_firmware(MachineState *machine, const char *default_fw,
                               hwaddr rom_base, hwaddr rom_size)
{
    bool explicit_fw = machine->firmware != NULL;
    const char *fw = machine->firmware;
    gchar *data = NULL;
    gsize len = 0;
    GError *err = NULL;
    MemTxResult res;

    if (fw == NULL) {
        fw = default_fw;
        if (fw == NULL || !g_file_test(fw, G_FILE_TEST_EXISTS)) {
            warn_report("D300: 未指定 -bios，也没有找到默认固件 %s；CPU 将执行全 0",
                        default_fw ? default_fw : "(null)");
            return;
        }
    }

    if (!g_file_get_contents(fw, &data, &len, &err)) {
        error_report("D300: 无法读取固件 %s：%s", fw, err->message);
        g_clear_error(&err);
        if (explicit_fw) {
            exit(1);
        }
        return;
    }
    if (len > rom_size) {
        warn_report("D300: 固件 %s 有 %" G_GSIZE_FORMAT " 字节，ROM 区只有 %"
                    PRIu64 "，截断装载", fw, len, (uint64_t)rom_size);
        len = rom_size;
    }

    /*
     * 直接写进内存，而不是 load_image_targphys()/rom_add_file_fixed()。
     *
     * 后者只是把一个 ROM blob 挂进队列，真正的字节要等 qemu_devices_reset()
     * 里的 rom_reset() 才落盘。而 CPU 在 fr_cpu_realize() 里就会 reset 一次并
     * 从 TBR+0xFFC 读复位向量 —— 那一刻内存里还是全 0，PC 于是被设成 0，
     * 整个启动链就跑飞了（in_asm 日志里第一条 TB 是 IN: 0x00000000）。
     *
     * 阶段 1 本来就把 ROM 区建成可写 RAM，直接写既符合当前模型，也让
     * "装固件 → 读向量 → 取指" 的顺序是确定的。阶段 3 换成真正的 ROM
     * 设备时，这里再改回 rom_add_file_fixed + 显式 rom_reset。
     */
    res = address_space_write_rom(&address_space_memory, rom_base,
                                  MEMTXATTRS_UNSPECIFIED, data, len);
    g_free(data);
    if (res != MEMTX_OK) {
        error_report("D300: 写入固件到 0x%08" HWADDR_PRIx " 失败（MemTxResult=%d）",
                     (hwaddr)rom_base, (int)res);
        if (explicit_fw) {
            exit(1);
        }
        return;
    }

    qemu_log_mask(LOG_UNIMP,
                  "D300: 固件 %s 已装载到 0x%08" HWADDR_PRIx "（%" G_GSIZE_FORMAT
                  " 字节，直接写入 RAM 区）\n",
                  fw, (hwaddr)rom_base, len);
}

static FRCPU *d300_create_cpu(MachineState *machine, uint32_t tbr, uint32_t ssp)
{
    FRCPU *cpu = FR_CPU(object_new(TYPE_FR_CPU));

    qdev_prop_set_uint32(DEVICE(cpu), "tbr", tbr);
    qdev_prop_set_uint32(DEVICE(cpu), "ssp", ssp);
    object_property_add_child(OBJECT(machine), "cpu", OBJECT(cpu));
    qdev_realize(DEVICE(cpu), NULL, &error_fatal);
    return cpu;
}

/*
 * 调试用写入监视（实现见 d300_watch.c）。
 *
 * 只在环境变量 D300_WATCH 给了地址时才建，所以默认运行路径完全不变：
 *
 *   D300_WATCH=0x9F59EE68 D300_WATCH_LOG=/tmp/gate.log \
 *     ./qemu-system-fr -M d300-b ...
 *
 * 必须在地图建完之后调用 —— 它靠"后加入者优先"盖在 SDRAM 之上。
 */
static void d300_setup_watch(void)
{
    const char *addr_s = getenv("D300_WATCH");
    const char *len_s = getenv("D300_WATCH_LEN");
    const char *log_s = getenv("D300_WATCH_LOG");
    const char *rd_s = getenv("D300_WATCH_READ");
    hwaddr len = 4;
    char *copy, *tok;

    if (addr_s == NULL || *addr_s == '\0') {
        return;
    }
    if (len_s != NULL && *len_s != '\0') {
        len = (hwaddr)strtoull(len_s, NULL, 0);
    }
    copy = g_strdup(addr_s);
    tok = strtok(copy, ",");
    while (tok != NULL) {
        hwaddr addr = (hwaddr)strtoull(tok, NULL, 0);
        d300_add_watch(addr, len, log_s,
                       rd_s != NULL && *rd_s != '\0' && *rd_s != '0');
        tok = strtok(NULL, ",");
    }
    g_free(copy);
}

/*
 * 把 boot stub 与它的复位向量写进擦除态 flash。
 *
 * 必须在 d300_create_cpu() **之前**调用：fr_cpu_realize() 里就会复位一次并从
 * TBR+0x3FC 读向量，晚一步 PC 就取到 0xFFFFFFFF。
 */
static void d300_install_boot_stub(void)
{
    uint8_t vec[4];
    uint32_t entry = D300_STUB_ENTRY;
    MemTxResult r1, r2;

    r1 = address_space_write_rom(&address_space_memory, D300_STUB_ENTRY,
                                 MEMTXATTRS_UNSPECIFIED,
                                 d300_boot_stub, sizeof(d300_boot_stub));
    vec[0] = entry >> 24;
    vec[1] = entry >> 16;
    vec[2] = entry >> 8;
    vec[3] = entry;
    r2 = address_space_write_rom(&address_space_memory, D300_STUB_TBR + 0x3FC,
                                 MEMTXATTRS_UNSPECIFIED, vec, sizeof(vec));
    if (r1 != MEMTX_OK || r2 != MEMTX_OK) {
        error_report("D300: boot stub 写入失败（%d/%d）", (int)r1, (int)r2);
        exit(1);
    }
    warn_report("D300: boot stub 已启用 —— TBR=0x%08X，桩在 0x%08X，"
                "跳到 0x%08X（替身，不是原始 bootloader）",
                D300_STUB_TBR, D300_STUB_ENTRY, D300_STUB_FW);
}

typedef struct D300ATick {
    CPUArchState *env;
    QEMUTimer *timer;
    unsigned vec;
    unsigned lvl;
    int64_t ns;
    int max;
    int count;
} D300ATick;

static void d300_a_tick_cb(void *opaque)
{
    D300ATick *t = opaque;
    if (t->max > 0 && t->count >= t->max) {
        return;
    }
    t->count++;
    qemu_log_mask(LOG_UNIMP, "FR-A-TICK: vec=0x%02X lvl=%u (#%d)\n",
                  t->vec, t->lvl, t->count);
    fr_request_irq(t->env, t->vec, t->lvl);
    if (t->max <= 0 || t->count < t->max) {
        timer_mod(t->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + t->ns);
    }
}

typedef struct D300AAdc {
    MemoryRegion iomem;
    uint8_t reg;
} D300AAdc;

static uint64_t d300_a_adc_read(void *opaque, hwaddr off, unsigned size)
{
    D300AAdc *a = opaque;
    (void)off;
    (void)size;
    return a->reg;
}

static void d300_a_adc_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    D300AAdc *a = opaque;
    (void)off;
    (void)size;
    a->reg = (uint8_t)val;
    if (a->reg & 0x02) {
        a->reg |= 0x40; /* 完成位 bit6 置 1（仅 D300_A_ADC=1 启用） */
    }
}

static const MemoryRegionOps d300_a_adc_ops = {
    .read = d300_a_adc_read,
    .write = d300_a_adc_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

typedef struct D300AClz {
    MemoryRegion iomem;
    uint32_t val;
} D300AClz;

static uint64_t d300_a_clz_read(void *opaque, hwaddr off, unsigned size)
{
    D300AClz *c = opaque;
    (void)size;
    if (off == 0) {
        return c->val;
    }
    if (off == 8) {
        return c->val ? (uint32_t)__builtin_clz(c->val) : 32u;
    }
    return 0;
}

static void d300_a_clz_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    D300AClz *c = opaque;
    (void)size;
    if (off == 0) {
        c->val = (uint32_t)val;
    }
}

static const MemoryRegionOps d300_a_clz_ops = {
    .read = d300_a_clz_read,
    .write = d300_a_clz_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

typedef struct D300AUart {
    MemoryRegion iomem;
    hwaddr base;
    hwaddr reg_size; /* 6 for UART0 (0x60..0x65), 16 for UART1 (0x80..0x8F) */
    uint8_t dr_off;  /* 3 for UART0 DR (+3), 7 for UART1 TDR/RDR (+6..+7 BE) */
    uint8_t regs[16]; /* +0:SSR, +1:ESCR, +2:SCR, +3:DR(UART0)/SMR(UART1), +4..5:BGR, +6..7:TDR/RDR(UART1), +C..F:FIFO */
    int sock_fd;     /* optional Unix domain socket (-1 when disabled) */
    /* Optional FIFO RX IRQ support (default-off via D300_A_UART1_IRQ=1) */
    CPUArchState *env;
    uint8_t rx_vec;
    uint8_t rx_lvl;
    QEMUTimer *rx_timer;
    uint8_t rx_buf[64];
    int rx_head;
    int rx_tail;
    int rx_pending_irq;
    int tx_since_fcr;
    int tdre_ready;  /* optional SSR.TDRE (0x02) ready bit (D300_A_UART3=1) */
    /* Optional TX IRQ support (default-off via D300_A_UART3_TX_IRQ=1) */
    uint8_t tx_vec;
    uint8_t tx_lvl;
    int tx_irq_en;
    int tx_any_rx;
    int tx_ack_pending;
    QEMUTimer *tx_timer;
} D300AUart;

static int d300_a_uart_rx_count(D300AUart *u)
{
    return (u->rx_tail - u->rx_head + (int)sizeof(u->rx_buf)) % (int)sizeof(u->rx_buf);
}

static void d300_a_uart_rx_poll(D300AUart *u)
{
    uint8_t rx;
    while (u->sock_fd >= 0 && d300_a_uart_rx_count(u) < (int)sizeof(u->rx_buf) - 1) {
        ssize_t n = recv(u->sock_fd, &rx, 1, MSG_DONTWAIT);
        if (n != 1) {
            break;
        }
        u->rx_buf[u->rx_tail] = rx;
        u->rx_tail = (u->rx_tail + 1) % (int)sizeof(u->rx_buf);
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: rx 0x%02x (fifo=%d)\n",
                      (unsigned long long)u->base, rx, d300_a_uart_rx_count(u));
        if (u->tx_timer && u->tx_irq_en && u->tx_ack_pending) {
            if ((u->tx_any_rx || rx == 0x00u) && (u->regs[0x02] & 0x10u)) {
                timer_mod(u->tx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 2000000LL);
            } else if (rx != 0x00u) {
                u->tx_ack_pending = 0;
                timer_del(u->tx_timer);
            }
        }
    }
}

static void d300_a_uart_rx_cb(void *opaque)
{
    D300AUart *u = opaque;
    d300_a_uart_rx_poll(u);
    if (u->env && u->reg_size >= 16 && (u->regs[0x0f] & 0x01u) && !u->rx_pending_irq) {
        int cnt = d300_a_uart_rx_count(u);
        int thresh = u->regs[0x0c] > 0 ? u->regs[0x0c] : 1;
        if (cnt >= thresh) {
            u->rx_pending_irq = 1;
            qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u (cnt=%d thresh=%d)\n",
                          (unsigned long long)u->base, u->rx_vec, u->rx_lvl, cnt, thresh);
            fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
        }
    } else if (u->env && u->reg_size < 16 && (u->regs[0x02] & 0x02u) && !u->rx_pending_irq) {
        int cnt = d300_a_uart_rx_count(u);
        if (cnt > 0) {
            u->rx_pending_irq = 1;
            u->regs[0] |= 0x04u; /* RDRF */
            qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u (cnt=%d)\n",
                          (unsigned long long)u->base, u->rx_vec, u->rx_lvl, cnt);
            fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
        }
    }
    if (u->rx_timer) {
        timer_mod(u->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 50000LL);
    }
}

static void d300_a_uart_tx_cb(void *opaque)
{
    D300AUart *u = opaque;
    if (u->env && u->tx_irq_en && u->tx_ack_pending && (u->regs[0x02] & 0x10u)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: raise TX IRQ vec=0x%02x lvl=%u (ack)\n",
                      (unsigned long long)u->base, u->tx_vec, u->tx_lvl);
        fr_request_irq(u->env, u->tx_vec, u->tx_lvl);
    }
}

static uint64_t d300_a_uart_read(void *opaque, hwaddr off, unsigned size)
{
    D300AUart *u = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size && (off + i) < u->reg_size; i++) {
        hwaddr a = off + i;
        if (a == 0 && u->tdre_ready) {
            uint8_t ssr = (uint8_t)(u->regs[0] | 0x02u); /* TDRE=1 */
            if (u->rx_timer && u->reg_size < 16) {
                d300_a_uart_rx_poll(u);
                if (d300_a_uart_rx_count(u) > 0) {
                    ssr |= 0x04u; /* RDRF */
                }
            }
            v = (v << 8) | ssr;
            continue;
        }
        if (u->rx_timer && u->reg_size >= 16 && a == 0x0c) {
            d300_a_uart_rx_poll(u);
            v = (v << 8) | (uint8_t)d300_a_uart_rx_count(u);
            continue;
        }
        if (a == u->dr_off && u->sock_fd >= 0) {
            if (u->rx_timer) {
                d300_a_uart_rx_poll(u);
                if (d300_a_uart_rx_count(u) > 0) {
                    u->regs[a] = u->rx_buf[u->rx_head];
                    u->rx_head = (u->rx_head + 1) % (int)sizeof(u->rx_buf);
                    if (u->reg_size < 16) {
                        u->rx_pending_irq = 0;
                        if (d300_a_uart_rx_count(u) == 0) {
                            u->regs[0] &= (uint8_t)~0x04u;
                        }
                    }
                }
            } else {
                uint8_t rx;
                ssize_t n = recv(u->sock_fd, &rx, 1, MSG_DONTWAIT);
                if (n == 1) {
                    u->regs[a] = rx;
                    qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: rx 0x%02x\n", (unsigned long long)u->base, rx);
                }
            }
        }
        v = (v << 8) | u->regs[a];
    }
    return v;
}

static void d300_a_uart_write(void *opaque, hwaddr off, uint64_t val,
                              unsigned size)
{
    D300AUart *u = opaque;
    unsigned i;
    for (i = 0; i < size && (off + i) < u->reg_size; i++) {
        hwaddr a = off + i;
        uint8_t b = (uint8_t)(val >> (8 * (size - 1 - i)));
        if (a == 0) {
            /* SSR: bit7 (REC=0x80) clears ORE|FRE|PE (0x38) */
            if (b & 0x80) {
                u->regs[0] = (uint8_t)((u->regs[0] & ~0x38u) | (b & 0x80u));
            } else {
                u->regs[0] = b;
            }
            if (u->tdre_ready) {
                u->regs[0] |= 0x02u;
            }
        } else {
            uint8_t prev = u->regs[a];
            u->regs[a] = b;
            (void)prev;
            if (a == 0x02 && u->tx_timer && u->tx_irq_en && (b & 0x10u) == 0) {
                u->tx_ack_pending = 0;
                timer_del(u->tx_timer);
            }
            if (a == 0x0f && (b & 0x01u) == 0) {
                u->rx_pending_irq = 0;
            }
            if (a == 0x0c) {
                u->tx_since_fcr = 0;
            }
            if (a == 0x0f && (b & 0x04u)) {
                u->rx_head = 0;
                u->rx_tail = 0;
                u->rx_pending_irq = 0;
                u->tx_since_fcr = 0;
            }
            if (a == u->dr_off) {
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: tx 0x%02x (pc=0x%08x)\n",
                              (unsigned long long)u->base, b, u->env ? u->env->pc : 0);
                if (u->sock_fd >= 0) {
                    ssize_t ignored = send(u->sock_fd, &b, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
                    (void)ignored;
                }
                if (u->rx_timer && u->reg_size >= 16) {
                    int thresh = u->regs[0x0c] > 0 ? u->regs[0x0c] : 1;
                    u->tx_since_fcr++;
                    if (u->tx_since_fcr >= thresh) {
                        u->rx_pending_irq = 0;
                        timer_mod(u->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 10000LL);
                    }
                } else if (u->rx_timer && u->reg_size < 16) {
                    u->rx_pending_irq = 0;
                    timer_mod(u->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 10000LL);
                }
                if (u->tx_timer && u->tx_irq_en && b != 0x00u) {
                    u->tx_ack_pending = 1;
                }
            }
        }
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: wr 0x%05llx = 0x%02x\n",
                      (unsigned long long)u->base, (unsigned long long)(u->base + a), u->regs[a]);
    }
    if (off <= 5 && (off + size) >= 6) {
        uint16_t bgr = (uint16_t)(((uint16_t)u->regs[4] << 8) | u->regs[5]);
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: BGR = 0x%04x (%u)\n", (unsigned long long)u->base, bgr, bgr);
    }
}

static const MemoryRegionOps d300_a_uart_ops = {
    .read = d300_a_uart_read,
    .write = d300_a_uart_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

/*
 * ---- A 段（-M d300-a）默认关闭外设的复位支持 ----
 *
 * 背景：D300_A_TICK / D300_A_UART1_IRQ / D300_A_UART3_IRQ 创建的 QEMUTimer
 * 不会随 monitor `system_reset` 自动取消。旧的 tick/rx 定时器若跨复位继续
 * 触发，会把旧 IRQ 投给刚从头执行的新固件，UART 也会把复位前的 FIFO /
 * rx_pending_irq / 寄存器状态带进新启动。
 *
 * 生命周期与多实例安全：
 *   - 定时器/设备结构体都由 g_new0 分配、由 MemoryRegion 长期持有，本文件
 *     从不释放它们；因此静态表里保存的指针在进程存活期间始终有效，复位
 *     回调不会拿到悬空指针。
 *   - 回调只在 d300_a_init 末尾注册一次（d300_a_reset_registered 防重复）；
 *     极端情况下重复 init 只会把新分配的对象追加进静态表，旧指针因从不
 *     free 仍然安全，旧回调也不会重复注册。
 *   - 静态表容量远大于实际对象数（最多 1 个 tick + 3 个 UART），溢出只告警。
 *
 * 复位语义（system_reset / qemu_devices_reset，默认开关关闭时对象不存在，
 * 对既有基线零影响；d300-b 完全不走这里）：
 *   TICK：timer_del 取消旧拍；count 归零（D300_TIMER_MAX 预算重新开始）；
 *         若有已锁存 tick IRQ 则 fr_cancel_irq；随后按原配置从复位时刻重新
 *         武装第一拍（+D300_TIMER_MS）。MAX=0 仍表示无限续拍。
 *   UART：timer_del 取消 rx_timer；若 rx_pending_irq 已请求过 IRQ 则先
 *         fr_cancel_irq；清空 rx_buf / rx_head / rx_tail / rx_pending_irq /
 *         tx_since_fcr；regs 恢复初始模型（全 0，UART3 的 TDRE=1 → SSR=0x02）；
 *         保留 base/reg_size/dr_off/sock_fd/env/rx_vec/rx_lvl/tdre_ready 等
 *         配置；若原配置带 rx_timer（*_IRQ=1）则按初始相位重新武装。
 *   冷复位：D300_COLD_RESET=1 时 d300_a_init 也注册 d300_cold_reset，清零
 *         通过 d300_map_ram 登记的 d300-a.mmio / d300-a.ram（0x1000..0x7FFFF）。
 */
#define D300_A_TICK_MAX 8
#define D300_A_UART_MAX 8
static D300ATick *d300_a_ticks[D300_A_TICK_MAX];
static int d300_a_tick_n;
static D300AUart *d300_a_uarts[D300_A_UART_MAX];
static int d300_a_uart_n;
static bool d300_a_reset_registered;

static D300AUart *d300_a_uart_add(hwaddr base, hwaddr reg_size, uint8_t dr_off,
                                  const char *name, const char *sock_env)
{
    D300AUart *u = g_new0(D300AUart, 1);
    const char *sp = sock_env ? getenv(sock_env) : NULL;
    u->base = base;
    u->reg_size = reg_size;
    u->dr_off = dr_off;
    u->sock_fd = -1;
    if (sp && sp[0]) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0) {
            struct sockaddr_un sun;
            memset(&sun, 0, sizeof(sun));
            sun.sun_family = AF_UNIX;
            strncpy(sun.sun_path, sp, sizeof(sun.sun_path) - 1);
            if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
                int fl = fcntl(fd, F_GETFL, 0);
                if (fl >= 0) {
                    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
                }
                u->sock_fd = fd;
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: connected %s\n",
                              (unsigned long long)base, sp);
            } else {
                close(fd);
            }
        }
    }
    memory_region_init_io(&u->iomem, NULL, &d300_a_uart_ops, u, name, reg_size);
    memory_region_add_subregion_overlap(get_system_memory(), base, &u->iomem, 2);
    if (d300_a_uart_n < D300_A_UART_MAX) {
        d300_a_uarts[d300_a_uart_n++] = u;
    } else {
        warn_report("D300: A 段 UART 数量超过复位登记上限 %d", D300_A_UART_MAX);
    }
    return u;
}

static void d300_a_tick_reset(D300ATick *t)
{
    if (t->timer) {
        timer_del(t->timer);
    }
    if (t->env) {
        fr_cancel_irq(t->env, t->vec);
    }
    t->count = 0;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-TICK: reset (vec=0x%02X lvl=%u max=%d count=0 next=%lldms)\n",
                  t->vec, t->lvl, t->max, (long long)(t->ns / 1000000LL));
    if (t->timer) {
        timer_mod(t->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + t->ns);
    }
}

static void d300_a_uart_reset(D300AUart *u)
{
    int pending = u->rx_pending_irq;

    if (u->rx_timer) {
        timer_del(u->rx_timer);
    }
    if (u->tx_timer) {
        timer_del(u->tx_timer);
    }
    if (pending && u->env) {
        fr_cancel_irq(u->env, u->rx_vec);
    }
    memset(u->regs, 0, sizeof(u->regs));
    memset(u->rx_buf, 0, sizeof(u->rx_buf));
    u->rx_head = 0;
    u->rx_tail = 0;
    u->rx_pending_irq = 0;
    u->tx_since_fcr = 0;
    if (u->tdre_ready) {
        u->regs[0] |= 0x02u; /* 初始模型：SSR.TDRE=1（仅 UART3） */
    }
    if (u->rx_timer) {
        timer_mod(u->rx_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500000LL);
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: reset (fifo flushed, pending=%d->0, "
                  "SSR=0x%02x, rearm=%s)\n",
                  (unsigned long long)u->base, pending, u->regs[0],
                  u->rx_timer ? "yes" : "no");
}

static void d300_a_reset(void *opaque)
{
    int i;

    (void)opaque;
    for (i = 0; i < d300_a_tick_n; i++) {
        d300_a_tick_reset(d300_a_ticks[i]);
    }
    for (i = 0; i < d300_a_uart_n; i++) {
        d300_a_uart_reset(d300_a_uarts[i]);
    }
}

typedef struct D300AAf {
    MemoryRegion iomem;
    uint8_t reg;
} D300AAf;

static uint64_t d300_a_af_read(void *opaque, hwaddr off, unsigned size)
{
    D300AAf *a = opaque;
    (void)off;
    (void)size;
    return a->reg;
}

static void d300_a_af_write(void *opaque, hwaddr off, uint64_t val,
                            unsigned size)
{
    D300AAf *a = opaque;
    (void)off;
    (void)size;
    a->reg = (uint8_t)val;
    if (a->reg & 0x02) {
        a->reg |= 0x80; /* 完成位 bit7 置 1（仅 D300_A_AF=1 启用） */
    }
}

static const MemoryRegionOps d300_a_af_ops = {
    .read = d300_a_af_read,
    .write = d300_a_af_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

/* ---- R18：A 侧 0x524 / 0x534「启动位→完成位」握手近似模型（默认关）----
 * 形态与既有 D300_A_AF(0xAF, bit1→bit7)、D300_A_ADC(0x174, bit1→bit6) 同构：
 * 固件 `BORL #2,@reg` 置命令位 bit1(0x02)，随后 `BTSTH #4,@reg` 轮询完成位
 * bit6(0x40)；模型在检测到 bit1 写 1 时立即置 bit6 完成位，不造伪中断/伪事件。
 *
 * ⚠️ 同构握手模式近似模型，默认关，非硅级身份确认：寄存器名、外设型号与真实
 *    完成条件（外部器件/DMA/中断）未逆向确认，仅依据「谁被轮询、哪一位被置起
 *    来启动」建模；对照 emu/frbox/dev_xfer.py（Oracle 同口径假设表）。
 */
typedef struct D300AXfer {
    MemoryRegion iomem;
    uint8_t reg;
    uint8_t done_mask;
} D300AXfer;

static uint64_t d300_a_xfer_read(void *opaque, hwaddr off, unsigned size)
{
    D300AXfer *a = opaque;
    (void)off;
    (void)size;
    return a->reg;
}

static void d300_a_xfer_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    D300AXfer *a = opaque;
    (void)off;
    (void)size;
    a->reg = (uint8_t)val;
    if (a->reg & 0x02) {
        a->reg |= a->done_mask; /* 命令位 bit1 已置：置完成位（近似，bit6=0x40） */
    }
}

static const MemoryRegionOps d300_a_xfer_ops = {
    .read = d300_a_xfer_read,
    .write = d300_a_xfer_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};


/* ---- R13：A 侧 0x590-0x59F 事件器件（默认关，D300_A_D592=1）----
 * 固件 0xA64EA 写 0x592|=3、置 0x595 bit4 后睡 0xA652A；本器件在 0.2ms
 * 后置 0x595 bit0 并请求 vec 0x1E（lvl 0x10），vec 0x1E ISR 0x080C52
 * btstl #1 @0x595 门控清 bit0 后 call 槽 0x3F054→wup_tsk(5)。
 */
typedef struct D300AD592 {
    MemoryRegion iomem;
    uint8_t regs[16];
    CPUArchState *env;
    QEMUTimer *timer;
    int pending;
} D300AD592;

static void d300_a_d592_timer_cb(void *opaque)
{
    D300AD592 *d = opaque;
    d->pending = 0;
    d->regs[5] |= 0x01u;
    if (d->env) {
        fr_request_irq(d->env, 0x1E, 0x10);
    }
    qemu_log_mask(LOG_UNIMP, "FR-A-D592: vec 0x1E raised regs[5]=0x%02x\n", d->regs[5]);
}

static void d300_a_d592_update(D300AD592 *d)
{
    bool trig = ((d->regs[3] & 0x03u) == 0x03u) && (d->regs[5] & 0x10u);
    if (trig && !d->pending) {
        d->pending = 1;
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200000LL);
    } else if (!trig) {
        if (d->pending) {
            timer_del(d->timer);
            d->pending = 0;
        }
        if (d->env && !(d->regs[5] & 0x01u)) {
            fr_cancel_irq(d->env, 0x1E);
        }
    }
}

static uint64_t d300_a_d592_read(void *opaque, hwaddr off, unsigned size)
{
    D300AD592 *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 16) ? d->regs[off + i] : 0);
    }
    return v;
}

static void d300_a_d592_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300AD592 *d = opaque;
    unsigned i;
    for (i = 0; i < size; i++) {
        if (off + i < 16) {
            d->regs[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
    d300_a_d592_update(d);
}

static const MemoryRegionOps d300_a_d592_ops = {
    .read = d300_a_d592_read,
    .write = d300_a_d592_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

static void d300_a_init(MachineState *machine)
{
    FRCPU *cpu;

    d300_map_ram(machine, "d300-a.mmio", FR_MMIO_BASE, FR_MMIO_SIZE);
    if (d300_env_on("D300_A_ADC")) {
        D300AAdc *a = g_new0(D300AAdc, 1);
        memory_region_init_io(&a->iomem, NULL, &d300_a_adc_ops, a,
                              "d300-a.adc174", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x00174,
                                            &a->iomem, 2);
    }
    if (d300_env_on("D300_A_CLZ")) {
        D300AClz *c = g_new0(D300AClz, 1);
        memory_region_init_io(&c->iomem, NULL, &d300_a_clz_ops, c,
                              "d300-a.clz3f4", 12);
        memory_region_add_subregion_overlap(get_system_memory(), 0x003f4,
                                            &c->iomem, 2);
    }
    D300AUart *uart1 = NULL;
    D300AUart *uart3 = NULL;
    if (d300_env_on("D300_A_UART")) {
        d300_a_uart_add(0x00060, 8, 7, "d300-a.uart60", "D300_A_UART_SOCK");
    }
    if (d300_env_on("D300_A_UART1")) {
        uart1 = d300_a_uart_add(0x00080, 16, 7, "d300-a.uart80", "D300_A_UART1_SOCK");
    }
    if (d300_env_on("D300_A_UART3")) {
        uart3 = d300_a_uart_add(0x00090, 8, 7, "d300-a.uart90", "D300_A_UART3_SOCK");
        uart3->tdre_ready = 1;
        uart3->regs[0] |= 0x02u; /* SSR.TDRE=1 */
    }
    if (d300_env_on("D300_A_AF")) {
        D300AAf *a = g_new0(D300AAf, 1);
        memory_region_init_io(&a->iomem, NULL, &d300_a_af_ops, a,
                              "d300-a.af00af", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x000af,
                                            &a->iomem, 2);
    }
    /* R18：0x000524 握手位（0x0CE132 BORL #2,@r8 / 0x0CE134 BTSTH #4,@r8）。
     * 默认关；仅探针/明确排查时以 D300_A_XFER524=1 开启。 */
    if (d300_env_on("D300_A_XFER524")) {
        D300AXfer *a = g_new0(D300AXfer, 1);
        a->done_mask = 0x40;
        memory_region_init_io(&a->iomem, NULL, &d300_a_xfer_ops, a,
                              "d300-a.xfer524", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x00524,
                                            &a->iomem, 2);
    }
    /* R18：0x000534 握手位（0x0CA89C BORL #2,@r9 / 0x0CA89E BTSTH #4,@r9）。
     * 默认关；仅在 0x524 放行后确认固件卡到 0x534 轮询时以 D300_A_XFER534=1 开启。 */
    if (d300_env_on("D300_A_XFER534")) {
        D300AXfer *a = g_new0(D300AXfer, 1);
        a->done_mask = 0x40;
        memory_region_init_io(&a->iomem, NULL, &d300_a_xfer_ops, a,
                              "d300-a.xfer534", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x00534,
                                            &a->iomem, 2);
    }
    d300_map_ram(machine, "d300-a.ram", FR_RAM_BASE, D300A_RAM_SIZE);
    d300_map_rom(machine, "d300-a.rom", D300A_ROM_BASE, D300A_ROM_SIZE);
    d300_add_clk(machine);
    d300_load_firmware(machine, "A3000111.bin",
                       D300A_ROM_BASE, D300A_ROM_SIZE);
    d300_setup_watch();
    cpu = d300_create_cpu(machine, D300A_TBR, D300A_SSP);
    if (d300_env_on("D300_A_D592")) {
        D300AD592 *d = g_new0(D300AD592, 1);
        d->env = cpu ? &cpu->env : NULL;
        d->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_d592_timer_cb, d);
        memory_region_init_io(&d->iomem, NULL, &d300_a_d592_ops, d,
                              "d300-a.d592", 16);
        memory_region_add_subregion_overlap(get_system_memory(), 0x590,
                                            &d->iomem, 3);
    }
    if (d300_env_on("D300_A_RLT50")) {
        d300_add_a_rlt50(machine, cpu ? &cpu->env : NULL);
    }
    /*
     * 0x44（请求调度）+ 0x3F4/0x3FC（优先级编码器），与 d300_b_init 的
     * D300_DISPATCH=1 共用同一套 d300_disp.c（docs §49）：写 0x44 非 0
     * → 锁存并请求 vec 0x3F；写 0 → 撤销；0x3F4 写就绪位图、0x3FC 读回
     * 前导零个数。默认不建：建了会改客户机读 0x3FC 的结果，既有回归必须
     * 保持不动。
     *   D300_A_DISPATCH=1 ./qemu-system-fr -M d300-a …
     *
     * 复位安全：disp 设备在 d300_add_disp 内部自带 qemu_register_reset
     * 回调（清 latch/bmp + fr_cancel_irq(vec 0x3F)），本身不挂定时器；
     * 热/冷复位都不会留下悬挂 IRQ 或残留请求，无需并入 d300_a_reset。
     */
    if (d300_env_on("D300_A_DISPATCH") && cpu != NULL) {
        d300_add_disp(machine, &cpu->env);
    }
    if (uart1 && d300_env_on("D300_A_UART1_IRQ")) {
        uart1->env = &cpu->env;
        uart1->rx_vec = 0x23u;
        uart1->rx_lvl = 1u;
        uart1->rx_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_uart_rx_cb, uart1);
        timer_mod(uart1->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500000LL);
    }
    if (uart3 && d300_env_on("D300_A_UART3_IRQ")) {
        uart3->env = &cpu->env;
        uart3->rx_vec = 0x24u;
        uart3->rx_lvl = 1u;
        uart3->rx_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_uart_rx_cb, uart3);
        timer_mod(uart3->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500000LL);
    }
    if (uart3 && d300_env_on("D300_A_UART3_TX_IRQ")) {
        const char *vs = getenv("D300_A_UART3_TX_VEC");
        const char *ls = getenv("D300_A_UART3_TX_LVL");
        uart3->env = &cpu->env;
        uart3->tx_vec = (vs && vs[0]) ? (uint8_t)strtoul(vs, NULL, 0) : 0x13u;
        uart3->tx_lvl = (ls && ls[0]) ? (uint8_t)strtoul(ls, NULL, 0) : 1u;
        uart3->tx_irq_en = 1;
        uart3->tx_any_rx = d300_env_on("D300_A_UART3_TX_ANY_RX");
        uart3->tx_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_uart_tx_cb, uart3);
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x00090]: TX IRQ enabled vec=0x%02x lvl=%u any_rx=%d\n",
                      uart3->tx_vec, uart3->tx_lvl, uart3->tx_any_rx);
    }
    if (d300_env_on("D300_A_TICK")) {
        D300ATick *t = g_new0(D300ATick, 1);
        const char *vs = getenv("D300_TIMER_VEC");
        const char *ls = getenv("D300_TIMER_LVL");
        const char *ms = getenv("D300_TIMER_MS");
        const char *mx = getenv("D300_TIMER_MAX");
        int64_t ms_v = (ms && ms[0]) ? strtoll(ms, NULL, 0) : 5;
        if (ms_v < 1) {
            ms_v = 1;
        }
        t->env = &cpu->env;
        t->vec = (vs && vs[0]) ? (unsigned)strtoul(vs, NULL, 0) : 0x18u;
        t->lvl = (ls && ls[0]) ? (unsigned)strtoul(ls, NULL, 0) : 0x12u;
        t->ns = ms_v * 1000000LL;
        t->max = (mx && mx[0]) ? (int)strtol(mx, NULL, 0) : 0;
        t->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_tick_cb, t);
        timer_mod(t->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + t->ns);
        if (d300_a_tick_n < D300_A_TICK_MAX) {
            d300_a_ticks[d300_a_tick_n++] = t;
        } else {
            warn_report("D300: A 段 TICK 数量超过复位登记上限 %d",
                        D300_A_TICK_MAX);
        }
    }
    if (d300_env_on("D300_A_TICK2")) {
        D300ATick *t = g_new0(D300ATick, 1);
        const char *vs = getenv("D300_TIMER2_VEC");
        const char *ls = getenv("D300_TIMER2_LVL");
        const char *ms = getenv("D300_TIMER2_MS");
        const char *mx = getenv("D300_TIMER2_MAX");
        int64_t ms_v = (ms && ms[0]) ? strtoll(ms, NULL, 0) : 10;
        if (ms_v < 1) {
            ms_v = 1;
        }
        t->env = &cpu->env;
        t->vec = (vs && vs[0]) ? (unsigned)strtoul(vs, NULL, 0) : 0x3fu;
        t->lvl = (ls && ls[0]) ? (unsigned)strtoul(ls, NULL, 0) : 0x12u;
        t->ns = ms_v * 1000000LL;
        t->max = (mx && mx[0]) ? (int)strtol(mx, NULL, 0) : 0;
        t->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_tick_cb, t);
        timer_mod(t->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + t->ns);
        if (d300_a_tick_n < D300_A_TICK_MAX) {
            d300_a_ticks[d300_a_tick_n++] = t;
        } else {
            warn_report("D300: A 段 TICK 数量超过复位登记上限 %d",
                        D300_A_TICK_MAX);
        }
    }
    if (!d300_a_reset_registered &&
        (d300_a_tick_n > 0 || d300_a_uart_n > 0)) {
        qemu_register_reset(d300_a_reset, NULL);
        d300_a_reset_registered = true;
    }
    if (d300_env_on("D300_COLD_RESET")) {
        qemu_register_reset(d300_cold_reset, NULL);
    }
}

static void d300_b_init(MachineState *machine)
{
    D300Flash *flash = NULL;
    bool flash_boot = false;

    d300_map_ram(machine, "d300-b.mmio", FR_MMIO_BASE, FR_MMIO_SIZE);
    d300_map_ram(machine, "d300-b.ram", FR_RAM_BASE, D300B_RAM_SIZE);
    if (d300_env_on("D300_FLASH")) {
        flash = d300_flash_create(machine, D300B_ROM_BASE,
                                  D300B_FLASH_FULL_SIZE);
        /*
         * D300_FLASH_BOOT=1：不传 -bios，直接从 D300_FLASH_IMG 现有 8MB 镜像
         * 装载固件启动（flash 模型在 CPU 复位读向量前把镜像放进 0x40000）。
         * 用于验证"升级落盘 → 冷启动从 flash 镜像启动"的持久化路径；
         * 默认关，仍按原 -bios/默认 B3000111.bin 路径装载。
         */
        if (d300_env_on("D300_FLASH_BOOT")) {
            const char *img = getenv("D300_FLASH_IMG");
            GStatBuf st;

            if (img == NULL || *img == '\0' ||
                g_stat(img, &st) != 0 ||
                st.st_size != (gint64)D300B_FLASH_FULL_SIZE) {
                error_report("D300_FLASH_BOOT=1 需要已存在且恰好 %u 字节的 "
                             "D300_FLASH_IMG（当前 %s）",
                             (unsigned)D300B_FLASH_FULL_SIZE,
                             img != NULL && *img != '\0' ? img : "(未设置)");
                exit(1);
            }
            if (machine->firmware != NULL) {
                warn_report("D300_FLASH_BOOT=1 忽略 -bios %s，改从 flash 镜像 %s 启动",
                            machine->firmware, img);
            }
            flash_boot = true;
        }
    } else {
        d300_map_rom(machine, "d300-b.rom", D300B_ROM_BASE, D300B_ROM_SIZE);
    }
    if (d300_env_on("D300_FW_STAGE")) {
        d300_map_ram(machine, "d300-b.fwstage", 0x80000000, 0x00800000);
    }
    d300_map_ram(machine, "d300-b.kern", D300B_KERN_BASE, D300B_KERN_SIZE);
    d300_map_ram(machine, "d300-b.ustk", D300B_USTK_BASE, D300B_USTK_SIZE);
    d300_map_ram(machine, "d300-b.nodes", D300B_NODES_BASE, D300B_NODES_SIZE);
    d300_map_ram(machine, "d300-b.vram", D300B_VRAM_BASE, D300B_VRAM_SIZE);
    d300_map_ram(machine, "d300-b.sdram", D300B_SDRAM_BASE, D300B_SDRAM_SIZE);
    /*
     * 默认关：§1.3 辅助 DMA 描述符缓冲观测窗口（取证用，非已确认硬件 SDRAM 边界）。
     * 覆盖 aux3 0x9E6C4900..+0x22100 与 aux1/2 0x91F56B00/0x977E8900/0x97801B00。
     */
    if (d300_env_on("D300_AUX_DESC_RAM")) {
        d300_map_ram(machine, "d300-b.auxdesc-3",  0x9E6C4000, 0x00024000);
        d300_map_ram(machine, "d300-b.auxdesc-1a", 0x91F56000, 0x00010000);
        d300_map_ram(machine, "d300-b.auxdesc-1b", 0x977E8000, 0x00020000);
    }
    /*
     * 默认关：§1.2 0x40070000 链状态块 0x65000000..0x6500018F 观测窗口（取证用，
     * 非已确认硬件外设）。B 固件 29 处引用该块（0x184 为唯一直接常量偏移，最大
     * disp 0xFF；见 results/analysis/r27_dev700_upstream.md §2.5/§5.1）；未映射时
     * 读回恒 0 且 poke 写被 unassigned 丢弃，vec 0x37/0x38 ISR 的状态字分流
     * （状态==2 → 0x172D12，状态==3 → 0x172BEA）不可观测。只建普通可写 RAM，
     * 不含任何器件语义/中断/自动写入；默认关时不建窗口、既有行为逐位一致。
     * 配合 `-global fr-cpu.poke-set=65000184:...` 可作状态字反事实观测（诊断激励）。
     */
    if (d300_env_on("D300_B_STAT6500")) {
        d300_map_ram(machine, "d300-b.stat6500", 0x65000000, 0x00000190);
    }
    /*
     * 0x50000000 三通道位串行口。QEMU 早先完全没有这块地址，固件的每一笔写
     * 都落到 unassigned（Invalid write ... rejected），读回恒 0；而 oracle
     * 侧有 dev_ctrl50，读回是"写入值 + 状态位"。补上之后两边口径一致，
     * 并且每收满 16 个时钟会打印一行 FR-SER50（实测整场只有 1 个字 0x2000）。
     */
    D300Ser50State *ser50 = d300_add_serial50(machine, D300_SER50_BASE);
    /*
     * 0x60000000：双通道位串行器件的 A 口（docs §87）。
     *
     * 任务 21 的 0x1A36DA(ch) 判据是 `u8[0x100 + u32[0x8400 + 0x50*ch]]`，而 0x8400
     * 那张描述符表由 0x1A359C 填的是 **0x60000000(A) / 0x61000000(B)** ——
     * 不是 SER50 的 0x50000000。这块地址早先完全没映射，读回恒 0，
     * 于是 0x1A36DA 永远返回 0，0x15CBB2（`u8[0x84A2]` 的唯一置 1 点、
     * 显示管理器门 3 的输入之一）永远不执行。
     *
     * 默认不建（保持与 oracle 逐位一致）；D300_DUAL60_RAM=1 建 4KB 可写 RAM，
     * 再配 `-global fr-cpu.poke-set=60000100:0C00` 把就绪位（u8[0x60000100] = 0x0C）置上。
     * 注意：**只 poke 不映射是无效的** —— poke 走 cpu_stw_data，未映射写会被丢弃。
     */
    if (d300_env_on("D300_CF")) {
        /*
         * CF/IDE 控制器模型（d300_cf.c）：
         *   D300_CF=1                 建单一 CF 卡槽窗口 0x60000000 +
         *                             控制器第二通道 0x61000000（D300 无卡，恒 0x80）+
         *                             0x0DC0/0x0DE0 两个 FR30 片上 DMAC 通道
         *   D300_CF_IMG=<path>        原始 CF 卡镜像（可选）
         *   D300_CF_RW=1              允许 WRITE SECTORS 落盘
         *   D300_CF_STATUS=0x2C       +0x100 卡状态字节（默认 0x2C）
         *   D300_CF_LOG=1             打印 ATA 命令与寄存器访问
         * 优先于 D300_DUAL60_DEV / D300_DUAL60_RAM；并接上 SER50 事件出口
         * （+0x10A bit0 CF IRQ 使能 → d300_ser50_post_event(ch) → vec 0x2C）。
         */
        const char *cf_img = getenv("D300_CF_IMG");
        const char *cf_st_env = getenv("D300_CF_STATUS");
        uint8_t cf_st = cf_st_env ? (uint8_t)strtoul(cf_st_env, NULL, 16) : 0x2C;
        bool cf_rw = d300_env_on("D300_CF_RW");
        d300_add_cf(machine, D300_CF_BASE_A, D300_CF_BASE_B, cf_img, cf_rw, cf_st);
        d300_cf_set_ser50(ser50);
    } else if (d300_env_on("D300_DUAL60_DEV")) {
        /*
         * 正式器件模型（与 oracle dev_dual60 同口径，docs §107）：
         *   D300_DUAL60_DEV=1        建 0x60000000 / 0x61000000 两个通道
         *   D300_DUAL60_STATUS=0x8C  +0x100 只读状态字节（bits[3:2]==3 就绪、
         *                            bit7=1 让 0x1A3706/tick 忙等放行；0x8C 才走通）
         */
        const char *sv = getenv("D300_DUAL60_STATUS");
        uint8_t status = sv ? (uint8_t)strtoul(sv, NULL, 16) : 0;

        d300_add_dual60(machine, D300_DUAL60_BASE_A, D300_DUAL60_BASE_B,
                        status);
    } else if (d300_env_on("D300_DUAL60_RAM")) {
        /* 走 d300_map_ram 以便 D300_COLD_RESET=1 时也登记/清零该 4KB RAM */
        d300_map_ram(machine, "d300-b.dual60", 0x60000000, 0x1000);
    }
    /*
     * 0x5C003000：开 inject-every 之后应用会忙等 0x5C003034 这个计数器。
     * 这里只给一个"随指令数递增"的替身，让等待循环有终点（语义见 .c 注释）。
     */
    d300_add_ctr5c(machine, D300_CTR5C_BASE);
    /*
     * 0x60/0x61/0x62 的"事件通道"替身（docs §47.5）。默认不建：
     * 它是"让 vec 0x1B 的 ISR 走有事件那条路"的实验开关，建了就会改变
     * 客户机读 0x60 的结果，可能影响既有 35/35 闸门，所以用环境变量门控。
     *
     *   D300_EVT=1 ... -global fr-cpu.inject-vec=0x1B
     */
    if (d300_env_on("D300_EVT")) {
        d300_add_evt(machine, D300_EVT_BASE);
    }
    if (flash == NULL) {
        d300_map_erased_flash(machine, "d300-b.flash",
                              D300B_FLASH_BASE, D300B_FLASH_SIZE);
    }
    d300_add_clk(machine);
    if (!flash_boot) {
        d300_load_firmware(machine, "B3000111.bin",
                           D300B_ROM_BASE, D300B_ROM_SIZE);
    }
    if (flash != NULL) {
        d300_flash_attach(flash, getenv("D300_FLASH_IMG"));
    }
    if (d300_env_on("D300_FW_PEER")) {
        d300_fw_peer_start();
    }
    /*
     * 屏显设备要在固件装载之后建：它 realize 时就读 ROM 里的描述符表与文案池。
     * A 段没有界面数据，不建。
     */
    d300_ui_create(machine, D300B_DESC_BASE, D300B_POOL_BASE, D300B_POOL_END);
    /*
     * boot stub 是 opt-in：D300_BOOT_STUB=1 才走"复位 → 桩 → 固件"这条链。
     * 默认仍然直接把 PC 设成固件入口 —— 既有行为（parity 基线）不变。
     * 必须在 create_cpu 之前装，否则复位读不到向量。
     */
    {
        const char *stub = getenv("D300_BOOT_STUB");
        bool use_stub = stub != NULL && *stub != '\0' && *stub != '0';

        if (use_stub) {
            d300_install_boot_stub();
        }
        d300_setup_watch();
        FRCPU *cpu = d300_create_cpu(machine,
                                     use_stub ? D300_STUB_TBR : D300B_TBR,
                                     D300B_SSP);
        /*
         * SER50 的 vec 0x2C 中断出口（默认关，见 hw/fr/d300_ser50.c 与
         * results/analysis/ser_irq.md）。
         *
         * 这块板子**没有** qemu_irq / 中断控制器 —— 全仓 hw/fr、target/fr 里
         * qemu_irq / sysbus_init_irq / qdev_get_gpio 一个都没有。中断一律走
         * fr_request_irq(env, vec, lvl)（target/fr/helper.c，按向量锁存 +
         * 按级别号仲裁），d300_disp.c / d300_dev5c.c 用的都是它。
         * 所以这里注入的不是"第几根线"，而是 CPUArchState；真正的"索引"
         * 是向量号（默认 0x2C）。
         *
         * 必须放在 d300_create_cpu 之后：那之前还没有 env。设备本身仍在
         * 上面原来的位置建，MemoryRegion 加入顺序不变。
         */
        d300_ser50_set_irq_env(ser50, cpu ? &cpu->env : NULL);
        /*
         * 0x44（请求调度）+ 0x3F4/0x3FC（优先级编码器），docs §49。
         * 默认不建：建了会改客户机读 0x3FC 的结果，35/35 闸门必须保持不动。
         *   D300_DISPATCH=1 ./qemu-system-fr -M d300-b …
         */
        if (d300_env_on("D300_DISPATCH") && cpu != NULL) {
            d300_add_disp(machine, &cpu->env);
        }
        /*
         * 0x401C0000 块的完成位（docs §53）：vec 0x29 的 ISR 读 `@(r13,r5)`，
         * 真实地址 0x401C0078，bit15 为真就 set_flg(6, 0x10000)。
         *   D300_DONE=1 … -global fr-cpu.evt2-every=20000
         */
        if (d300_env_on("D300_DONE")) {
            d300_add_done(machine, D300_DONE_BASE);
        }
        /*
         * 0x40070000 B 侧外设最小替身（vec 0x37/0x38），默认关。
         * 证据/口径见上方 d300_add_dev700 注释；不开时不建窗口，既有行为不变。
         */
        if (d300_env_on("D300_B_DEV700") && cpu != NULL) {
            d300_add_dev700(machine, &cpu->env);
        }
        /*
         * 0x70000000 端口组（docs §63 + results/analysis/expeed_7000.md）：
         * boot 的 8 条 sth（0x402F0–0x40350）把这 8 个 16 位端口写成方向/上拉
         * 配置，之后固件在引脚上软件位敲出三条链路：
         *   A：CS=+02.2 / CLK=+0a.1 / DATA=+0a.2，命令 reg|0x80，LSB 先
         *   B：EN=+0d.3 / CLK=+0d.4 / DATA=+0d.5，MSB 先（16 位字/8 位字节）
         *   第三条：+08.5 / +0c.7 / +0f.7
         * 不建时读 0x70000000 恒 0、写被 unassigned 吞掉。
         *   D300_EXPEED=1 …（再加 D300_EXPEED_LOG=1 逐命令/逐帧打）
         */
        {
            /* 注意 getenv 对空串也返回非 NULL —— 必须判首字符（A/B 脚本会传空值） */
            const char *xp = getenv("D300_EXPEED");

            if (xp != NULL && *xp != '\0' && *xp != '0') {
                d300_add_expeed(machine, D300_EXPEED_BASE);
            }
        }
        /*
         * 真实输入线的默认关模型（D300_KEY=1）：覆盖 0x70000008/0C 输入位，
         * 见 d300_key.h 与 results/analysis/key_scan_matrix.md。
         */
        if (d300_env_on("D300_KEY")) {
            d300_add_key(machine);
        }
        /*
         * 0x4002_0000（DMA）/ 0x4004_0000（显示控制器）—— 只记录、不生效。
         * 0x14C07E 的初始化（640×480、0x4B000 双帧偏移、0x146710 的 DMA 配置）
         * 在真实固件里就是写这两块；本机原先没映射，所以那段等于写进空气。
         * 建了之后能把序列抓出来，但**不代表像素已经被模拟**。
         *   D300_EXPEED_TRACE=1 …（再加 D300_EXPEED_TRACE_R=1 连读也记）
         *
         * iolog（D300_EXPEED_TRACE）与 d300_lcd（D300_LCD）占的是同一对地址
         * （0x40020000/0x40040000）且都是 overlap 优先级 1；QEMU 同优先级后建者
         * 插在前面（后者胜），所以同时开会变成 LCD 静默遮住 iolog。两者语义
         * 不同（读回上次写入值 vs 有状态寄存器模型），互斥并明确报错。
         */
        if (d300_env_on("D300_EXPEED_TRACE") && d300_env_on("D300_LCD")) {
            error_report("D300: D300_EXPEED_TRACE 与 D300_LCD 互斥：两者都占用 "
                         "0x40020000/0x40040000 且同为 overlap 优先级 1，"
                         "后建的 LCD 会遮住 iolog；请只开一个");
            exit(1);
        }
        d300_add_iolog(machine);
        /*
         * 显示控制器 / DMA 的**寄存器模型**（不是取证窗口）：有状态、可按字节读回，
         * 并从 +0x14/+0x16 解出固件编程的几何（docs/display-controller.md）。
         * 默认关；开了才有 d300_lcd_width()/height() 可用。
         *   D300_LCD=1       建寄存器窗口
         *   D300_LCD_LOG=1   每次写打日志
         */
        d300_add_lcd(machine);
        /*
         * 0x40060000 显示/OSD/EDMA 引擎块的**完成事件模型**（默认关）：
         * 命令 +0x80 写非 0 → 状态 +0x32 bit 0x20 → 经 fr_request_irq 请求
         * vec 0x25（ISR 0x042AD2 → set_flg(4,0x20000000)，唤醒
         * 0x13341E / 0x16187A 的 wai_flg(4,0x20000000,2)）；+0x180 命令 → bit 0x04；
         * +0x32 写回 = W1C 应答。语义/证据/模型假设见 results/analysis/
         * ac50_vec25_natural_entry.md 与 d300_lcd.c 文件尾注释。
         * DMA 块 0x40020000 与 D300_LCD / D300_EXPEED_TRACE 是同一地址、同为
         * overlap 优先级 1；三者同时开时后建者会遮住前者，语义不同，互斥并报错。
         *   D300_DISP_DONE_IRQ=1   建 0x40060000 与 DMA 块并投递 vec 0x25/0x27
         *   D300_DISP_DONE_LOG=1   每次写都打日志
         *   D300_DISP_DONE_VEC=0x25 覆盖显示向量号
         *   D300_DISP_DONE_LVL=0x17 覆盖显示级号（默认取固件 ICR 0x455 写出的 0x17）
         *   D300_DISP_DMA_VEC=0x27 覆盖 DMA 向量号
         *   D300_DISP_DMA_LVL=0x17 覆盖 DMA 级号（默认取固件 ICR 0x457 写出的 0x17）
         * 默认关：不建这两个窗口，0x40060000/0x40020000 行为与原先完全一致。
         */
        if (d300_env_on("D300_DISP_DONE_IRQ") &&
            (d300_env_on("D300_LCD") || d300_env_on("D300_EXPEED_TRACE"))) {
            error_report("D300: D300_DISP_DONE_IRQ 与 D300_LCD/D300_EXPEED_TRACE 互斥："
                         "三者都占用 0x40020000 且同为 overlap 优先级 1，"
                         "请只开一个（D300_DISP_DONE_IRQ 已含 DMA 完成模型）");
            exit(1);
        }
        if (d300_env_on("D300_DISP_DONE_IRQ") && cpu != NULL) {
            d300_add_dispdone(machine, &cpu->env);
        }
        /*
         * 0x5C002000 / 0x5C003000 器件窗口（docs §69.6/§70）：任务 17 在
         * 0x1A4B88 里 `wai_sem(34)` + `twai_flg(17,0x2)` 等一件硬件完成事件，
         * 而发这件事的 vec 0x33 ISR（0x1A4C3E）本身就在固件里；缺的只是
         * "有人打断它"。门铃 = 写 0x52 到 +0。
         *   D300_DEV5C=1 …
         */
        if (d300_env_on("D300_DEV5C") && cpu != NULL) {
            d300_add_dev5c(machine, D300_DEV5C_BASE, &cpu->env);
        }
    }
    if (d300_env_on("D300_COLD_RESET")) {
        qemu_register_reset(d300_cold_reset, NULL);
    }
}

static void d300_a_machine_init(MachineClass *mc)
{
    mc->desc = "Nikon D300 A segment (IO coprocessor, 512KB firmware)";
    mc->init = d300_a_init;
    mc->max_cpus = 1;
    mc->default_cpu_type = TYPE_FR_CPU;
}

static void d300_b_machine_init(MachineClass *mc)
{
    mc->desc = "Nikon D300 B segment (main controller, 7MB firmware)";
    mc->init = d300_b_init;
    mc->max_cpus = 1;
    mc->default_cpu_type = TYPE_FR_CPU;
}

DEFINE_MACHINE("d300-a", d300_a_machine_init)
DEFINE_MACHINE("d300-b", d300_b_machine_init)
