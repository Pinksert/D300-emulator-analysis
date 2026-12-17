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
 * 语义（**替身**，不是真设备）：
 *   0x60  读：低 5 位是客户机可写状态；bit5..7 由设备持有 ——
 *            有挂起事件时读回 |0x20，没有则 0（ISR 用 `and #0xE0` 判）
 *   0x61  读：当前通道号，恒 0；写：存
 *   0x62  读：应答寄存器；写：视为"本次事件已应答"→ 重装事件（持续有事件流）
 *
 * §48.4 实测过：老版本把 0x60 当普通寄存器存，客户机一写 0x02 就把 bit5 抹掉，
 * 于是后续 0x1B 全走"没有事件"那条死路（11 次受理只有 3 次真跑到 set_flg）。
 * 现在 bit5..7 归设备所有（客户机写不进来），并且应答后立即重装 —— 对应真实
 * 硬件里"设备持续采样、事件位 latch 到被应答为止"的行为。
 *
 * 对照开关：D300_EVT_ONESHOT=1 恢复"老语义"（应答清事件、不重装），用来做 A/B。
 *
 * 一个实测坑（§47.7 第 3 条）：这块地址**不能**用 fr-cpu.inject-set2-addr 从
 * helper 里写 —— 页 0 上那样写会 `cpu_io_recompile: could not find TB for pc=(nil)`
 * 直接 abort。所以必须是设备（客户机自己的 dmov 读写走正常 I/O 路径）。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"

#include "d300_evt.h"
#include "d300_env.h"

#define EVT_SIZE 0x4
#define EVT_EVENT_BIT 0x20      /* 0x60 的 bit5：ISR 用 & 0xE0 判 */
#define EVT_ACK_REG   0x2       /* 0x62：ISR 用 `bandl #0xB` 清它的 bit2 */

typedef struct D300Evt {
    MemoryRegion iomem;
    uint8_t reg[EVT_SIZE];
    bool pending;               /* 事件位是否 latch 着 */
    bool oneshot;               /* true = 应答后不重装（A/B 对照） */
    uint32_t ack_count;         /* 应答次数 */
    uint32_t seen_count;        /* 客户机读到"有事件"的次数（= ISR 走对路） */
} D300Evt;

static uint64_t d300_evt_read(void *opaque, hwaddr off, unsigned size)
{
    D300Evt *s = opaque;
    uint8_t buf[EVT_SIZE];
    uint64_t v = 0;
    unsigned i;

    if (off + size > EVT_SIZE) {
        return 0;
    }

    /* 设备持有的位：0x60 的 bit5..7 由 pending 决定，不落 reg[0] */
    for (i = 0; i < EVT_SIZE; i++) {
        buf[i] = s->reg[i];
    }
    if (s->pending) {
        buf[0] |= EVT_EVENT_BIT;
    } else {
        buf[0] &= ~0xE0;
    }

    /* 数一下"客户机看到有事件"—— 这就是 ISR 走 set_flg 那条路的次数 */
    if (off == 0 && (buf[0] & 0xE0)) {
        s->seen_count++;
        if (s->seen_count <= 5 || (s->seen_count % 100) == 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-EVT: ISR 看到事件 #%u（0x60=0x%02x 0x61=0x%02x）\n",
                          s->seen_count, buf[0], s->reg[1]);
        }
    }

    /* 大端：高地址在低字节位（与本 target 的 MO_TE 一致） */
    for (i = 0; i < size; i++) {
        v = (v << 8) | buf[off + i];
    }
    return v;
}

static void d300_evt_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Evt *s = opaque;
    uint8_t old_event = s->pending ? EVT_EVENT_BIT : 0;
    unsigned i;

    if (off + size > EVT_SIZE) {
        return;
    }
    for (i = 0; i < size; i++) {
        s->reg[off + size - 1 - i] = (val >> (8 * i)) & 0xFF;
    }

    /* 0x60 的 bit5..7 归设备，客户机写不进来（老版本就是这里被 0x02 抹掉） */
    s->reg[0] &= ~0xE0;

    if (off <= EVT_ACK_REG && off + size > EVT_ACK_REG) {
        s->ack_count++;
        /* 应答 = 本次事件被消费；真设备会继续采样，所以立刻重装 */
        s->pending = s->oneshot ? false : true;
        qemu_log_mask(LOG_UNIMP,
                      "FR-EVT: 应答 #%u（写 0x62 = 0x%02x）事件 0x%02x -> 0x%02x"
                      "（0x61=0x%02x）\n",
                      s->ack_count, s->reg[EVT_ACK_REG], old_event,
                      s->pending ? EVT_EVENT_BIT : 0x00, s->reg[1]);
    }
}

static const MemoryRegionOps d300_evt_ops = {
    .read = d300_evt_read,
    .write = d300_evt_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void d300_evt_reset(void *opaque)
{
    D300Evt *s = opaque;

    memset(s->reg, 0, sizeof(s->reg));
    s->pending = true;
    s->ack_count = 0;
    s->seen_count = 0;
}

void d300_add_evt(MachineState *machine, hwaddr base)
{
    D300Evt *s = g_new0(D300Evt, 1);

    s->reg[0] = 0x00;               /* 低 5 位是客户机状态，事件位由 pending 给 */
    s->reg[1] = 0x00;               /* 通道号 */
    s->reg[2] = 0x00;               /* 应答寄存器 */
    s->pending = true;              /* 上电就"有一笔事件等着" */
    s->oneshot = d300_env_on("D300_EVT_ONESHOT");
    qemu_register_reset(d300_evt_reset, s);

    memory_region_init_io(&s->iomem, NULL, &d300_evt_ops, s, "d300.evt",
                          EVT_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-EVT: 0x%04" HWADDR_PRIx " +%u 已建模"
                  "（事件位 latch，应答后%s）\n",
                  base, EVT_SIZE, s->oneshot ? "清除" : "重装");
}
