/*
 * d300_evt.c —— 0x60/0x61/0x62 那三个"事件通道"寄存器的替身
 *
 * 为什么需要它（docs/realos-dispatch.md §47.5）：
 *
 *   向量 0x1B 的 ISR（0x12FDB4）第一节就是
 *       dmovb #96        ; 读 u8[0x60]
 *       and  #0xE0
 *       beq  → 另一条路  ; 没有事件
 *   有事件（bit5..7 任一位置起）才往下走
 *       set_flg(0x03, 0x20)      ← 任务 5 等的就是这个标志位
 *   没事件则读 u8[0x61] 当索引，去 0x1BC490 查表 `call r0` —— 我们的设备状态
 *   全是 0，表也是 0，于是 call 0 → 落到未处理向量的挂死循环 0x404E0。
 *
 * 所以"能不能让任务 5 醒"这件事，只差 u8[0x60] 的 bit5..7。这个设备就把这三个
 * 字节做出来，默认**不建**（要 D300_EVT=1 才建），保证既有 35/35 闸门不受影响。
 *
 * 语义（当前是**替身**，不是真设备）：
 *   0x60  读：bit5 常置（"通道 0 有事件"）；写：直接存
 *   0x61  读：当前通道号，恒 0；写：存
 *   0x62  读：应答寄存器的值；写：视为"应答"，只记日志，不清 0x60
 *
 * 为什么应答不清 0x60：真设备的清位时序还没读到（ISR 只是 `bandl #0xB` 清自己
 * 的 bit2），而我们做这个设备的目的是"让 ISR 走有事件那条路"而不是复刻时序。
 * 等真设备语义清楚了再改这里。
 *
 * 一个实测坑（§47.7 第 3 条）：这块地址**不能**用 fr-cpu.inject-set2-addr 从
 * helper 里写 —— 页 0 上那样写会 `cpu_io_recompile: could not find TB for pc=(nil)`
 * 直接 abort。所以必须是设备（客户机自己的 dmov 读写走正常 I/O 路径）。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"

#include "d300_evt.h"

#define EVT_SIZE 0x4
#define EVT_EVENT_BIT 0x20      /* 0x60 的 bit5：ISR 用 & 0xE0 判 */

typedef struct D300Evt {
    MemoryRegion iomem;
    uint8_t reg[EVT_SIZE];
    uint32_t irq_count;         /* 只用于日志：应答了几次 */
} D300Evt;

static uint64_t d300_evt_read(void *opaque, hwaddr off, unsigned size)
{
    D300Evt *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > EVT_SIZE) {
        return 0;
    }
    /* 大端：高地址在低字节位（与本 target 的 MO_TE 一致） */
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->reg[off + i];
    }
    return v;
}

static void d300_evt_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Evt *s = opaque;
    unsigned i;

    if (off + size > EVT_SIZE) {
        return;
    }
    for (i = 0; i < size; i++) {
        s->reg[off + size - 1 - i] = (val >> (8 * i)) & 0xFF;
    }
    if (off <= 2 && off + size > 2) {
        s->irq_count++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-EVT: 应答 #%u（写 0x62 = 0x%02x），0x60 保持 0x%02x\n",
                      s->irq_count, s->reg[2], s->reg[0]);
    }
}

static const MemoryRegionOps d300_evt_ops = {
    .read = d300_evt_read,
    .write = d300_evt_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

void d300_add_evt(MachineState *machine, hwaddr base)
{
    D300Evt *s = g_new0(D300Evt, 1);

    s->reg[0] = EVT_EVENT_BIT;      /* 常置的"通道 0 有事件" */
    s->reg[1] = 0x00;               /* 通道号 */
    s->reg[2] = 0x00;               /* 应答寄存器 */

    memory_region_init_io(&s->iomem, NULL, &d300_evt_ops, s, "d300.evt",
                          EVT_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-EVT: 0x%04" HWADDR_PRIx " +%u 已建模（0x60 恒 0x%02x）\n",
                  base, EVT_SIZE, s->reg[0]);
}
