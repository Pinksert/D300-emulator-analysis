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
 * 阶段 1 刻意把 ROM 区建成可写 RAM：固件装载最直接，先把"取指→解码→
 * 翻译→执行"这条链路跑通。阶段 3 会换成 memory_region_init_rom +
 * rom_add_file_fixed，并接上直接页寄存器、ICU、定时器与串口。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"   /* warn_report() / error_report() */
#include "qapi/error.h"
#include "hw/boards.h"
#include "hw/loader.h"
#include "hw/qdev-properties.h"
#include "exec/address-spaces.h"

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
    d300_map_ram(machine, "d300-a.rom", D300A_ROM_BASE, D300A_ROM_SIZE);
    d300_load_firmware(machine, "A3000111.bin",
                       D300A_ROM_BASE, D300A_ROM_SIZE);
    d300_create_cpu(machine, D300A_TBR, D300A_SSP);
}

static void d300_b_init(MachineState *machine)
{
    d300_map_ram(machine, "d300-b.mmio", FR_MMIO_BASE, FR_MMIO_SIZE);
    d300_map_ram(machine, "d300-b.ram", FR_RAM_BASE, D300B_RAM_SIZE);
    d300_map_ram(machine, "d300-b.rom", D300B_ROM_BASE, D300B_ROM_SIZE);
    d300_map_ram(machine, "d300-b.kern", D300B_KERN_BASE, D300B_KERN_SIZE);
    d300_map_ram(machine, "d300-b.ustk", D300B_USTK_BASE, D300B_USTK_SIZE);
    d300_load_firmware(machine, "B3000111.bin",
                       D300B_ROM_BASE, D300B_ROM_SIZE);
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
