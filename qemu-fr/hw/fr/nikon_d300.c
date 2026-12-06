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
#include "qemu/log.h"
#include "qemu/error-report.h"   /* warn_report() / error_report() */
#include "qapi/error.h"
#include "hw/boards.h"
#include "hw/loader.h"
#include "hw/qdev-properties.h"
#include "exec/address-spaces.h"

#include "d300_ui.h"
#include "d300_ser50.h"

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
 */
#define D300B_FLASH_BASE 0x00740000
#define D300B_FLASH_SIZE 0x00100000

#define D300B_KERN_BASE 0x68000000
#define D300B_KERN_SIZE 0x00010000
#define D300B_USTK_BASE 0x9F800000
#define D300B_USTK_SIZE 0x00040000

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
    if (getenv("D300_CLK_DEBUG")) {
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

static void d300_add_clk(MachineState *machine)
{
    D300Clk *s = g_new0(D300Clk, 1);
    MemoryRegion *mr = g_new(MemoryRegion, 1);

    /* 直接页 0x480 这段在 RAM 之后加入，同容器内后加的优先 */
    memory_region_init_io(mr, NULL, &d300_clk_ops, s, "d300.clk",
                          D300_CLK_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_CLK_BASE, mr);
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

static void d300_a_init(MachineState *machine)
{
    d300_map_ram(machine, "d300-a.mmio", FR_MMIO_BASE, FR_MMIO_SIZE);
    d300_map_ram(machine, "d300-a.ram", FR_RAM_BASE, D300A_RAM_SIZE);
    d300_map_rom(machine, "d300-a.rom", D300A_ROM_BASE, D300A_ROM_SIZE);
    d300_add_clk(machine);
    d300_load_firmware(machine, "A3000111.bin",
                       D300A_ROM_BASE, D300A_ROM_SIZE);
    d300_create_cpu(machine, D300A_TBR, D300A_SSP);
}

static void d300_b_init(MachineState *machine)
{
    d300_map_ram(machine, "d300-b.mmio", FR_MMIO_BASE, FR_MMIO_SIZE);
    d300_map_ram(machine, "d300-b.ram", FR_RAM_BASE, D300B_RAM_SIZE);
    d300_map_rom(machine, "d300-b.rom", D300B_ROM_BASE, D300B_ROM_SIZE);
    d300_map_ram(machine, "d300-b.kern", D300B_KERN_BASE, D300B_KERN_SIZE);
    d300_map_ram(machine, "d300-b.ustk", D300B_USTK_BASE, D300B_USTK_SIZE);
    /*
     * 0x50000000 三通道位串行口。QEMU 早先完全没有这块地址，固件的每一笔写
     * 都落到 unassigned（Invalid write ... rejected），读回恒 0；而 oracle
     * 侧有 dev_ctrl50，读回是"写入值 + 状态位"。补上之后两边口径一致，
     * 并且每收满 16 个时钟会打印一行 FR-SER50（实测整场只有 1 个字 0x2000）。
     */
    d300_add_serial50(machine, D300_SER50_BASE);
    d300_map_erased_flash(machine, "d300-b.flash",
                          D300B_FLASH_BASE, D300B_FLASH_SIZE);
    d300_add_clk(machine);
    d300_load_firmware(machine, "B3000111.bin",
                       D300B_ROM_BASE, D300B_ROM_SIZE);
    /*
     * 屏显设备要在固件装载之后建：它 realize 时就读 ROM 里的描述符表与文案池。
     * A 段没有界面数据，不建。
     */
    d300_ui_create(machine, D300B_DESC_BASE, D300B_POOL_BASE, D300B_POOL_END);
    d300_create_cpu(machine, D300B_TBR, D300B_SSP);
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
