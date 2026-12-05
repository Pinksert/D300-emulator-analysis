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

    memory_region_init_ram(mr, OBJECT(machine), name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
}

static void d300_load_firmware(MachineState *machine, const char *default_fw,
                               hwaddr rom_base, hwaddr rom_size)
{
    bool explicit_fw = machine->firmware != NULL;
    const char *fw = machine->firmware;

    if (fw == NULL) {
        fw = default_fw;
        if (fw == NULL || !g_file_test(fw, G_FILE_TEST_EXISTS)) {
            warn_report("D300: 未指定 -bios，也没有找到默认固件 %s；CPU 将执行全 0",
                        default_fw ? default_fw : "(null)");
            return;
        }
    }
    if (load_image_targphys(fw, rom_base, rom_size) < 0) {
        error_report("D300: 无法装载固件 %s（需要 %" PRIu64 " 字节空间）",
                     fw, (uint64_t)rom_size);
        if (explicit_fw) {
            exit(1);
        }
    }
    qemu_log_mask(LOG_UNIMP, "D300: 固件 %s 已装载到 0x%08" HWADDR_PRIx "\n",
                  fw, (hwaddr)rom_base);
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
