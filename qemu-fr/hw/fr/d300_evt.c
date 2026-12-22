/*
 * d300_evt.c —— 0x60/0x61/0x62 那三个"事件通道"寄存器的替身
 *
 * 为什么需要它（docs/realos-dispatch.md §47.5）：
 *
 *   向量 0x1B 的 ISR（0x12FDB4）第一节就是
 *       dmovb #96        ; 读 u8[0x60]
 *       and  #0xE0
 *       beq  → 另一条路  ; 无错误，读取 0x61 接收字节并分发 0x1BC490[0x9F58DA86]
 *   有事件（bit5..7 任一位置起）才往下走
 *       set_flg(0x03, 0x20)      ← 错误/事件标志位
 *
 * 默认行为（不经 d300_evt_set_rx_byte）保持不变，保证既有闸门不受影响。
 * 当 d300_ctr5c.c 以逐字节 RX 模式喂入真实字节时，调用 d300_evt_set_rx_byte(b)：
 *   - 置 rx_mode=true、pending=false（清 0x60 的 bit5..7，使 ISR 走正常收字节分支）
 *   - 将 0x61 置为 b，供 ISR `dmovb #97` 读取并送入状态机 0x1BC490。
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
    bool rx_mode;               /* true = 当前由 d300_ctr5c 逐字节喂入 RX 数据 */
    uint32_t ack_count;         /* 应答次数 */
    uint32_t seen_count;        /* 客户机读到"有事件"的次数（= ISR 走对路） */
    uint8_t rx_byte;            /* 独立 RX 锁存（读 0x61 返回） */
    uint8_t tx_byte;            /* 独立 TX 锁存（写 0x61 存入） */
    uint32_t rx_read_count;     /* 逐字节 RX 读 0x61 次数 */
} D300Evt;

static D300Evt *g_evt_state;

bool d300_evt_is_registered(void)
{
    return g_evt_state != NULL;
}

void d300_evt_set_rx_byte(uint8_t byte)
{
    if (g_evt_state == NULL) {
        return;
    }
    g_evt_state->rx_mode = true;
    g_evt_state->pending = false;      /* 0x60 & 0xE0 == 0 -> 正常 RX 分支 */
    g_evt_state->rx_byte = byte;       /* 独立 RX 锁存，不被 TX 写 0x61 覆盖 */
}

uint8_t d300_evt_get_tx_byte(void)
{
    if (g_evt_state == NULL) {
        return 0;
    }
    return g_evt_state->tx_byte;       /* 独立 TX 锁存 */
}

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
    if (s->rx_mode) {
        buf[1] = s->rx_byte;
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
                          s->seen_count, buf[0], buf[1]);
        }
    }
    if (off == 1 && s->rx_mode) {
        s->rx_read_count++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-EVT: RX 读取 0x61 = 0x%02x (#%u)\n",
                      s->rx_byte, s->rx_read_count);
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
    if (off <= 1 && off + size > 1) {
        s->tx_byte = s->reg[1];        /* 客户机写 0x61 进独立 TX 锁存 */
    }

    if (off <= EVT_ACK_REG && off + size > EVT_ACK_REG) {
        s->ack_count++;
        /* 应答 = 本次事件被消费；真设备会继续采样，所以立刻重装（rx_mode 下除外） */
        if (!s->rx_mode) {
            s->pending = s->oneshot ? false : true;
        }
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
    s->rx_mode = false;
    s->ack_count = 0;
    s->seen_count = 0;
    s->rx_byte = 0;
    s->tx_byte = 0;
    s->rx_read_count = 0;
}

void d300_add_evt(MachineState *machine, hwaddr base)
{
    D300Evt *s = g_new0(D300Evt, 1);

    s->reg[0] = 0x00;               /* 低 5 位是客户机状态，事件位由 pending 给 */
    s->reg[1] = 0x00;               /* 通道号 / RX 字节 */
    s->reg[2] = 0x00;               /* 应答寄存器 */
    s->pending = true;              /* 上电就"有一笔事件等着" */
    s->oneshot = d300_env_on("D300_EVT_ONESHOT");
    s->rx_mode = false;
    g_evt_state = s;
    qemu_register_reset(d300_evt_reset, s);

    memory_region_init_io(&s->iomem, NULL, &d300_evt_ops, s, "d300.evt",
                          EVT_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-EVT: 0x%04" HWADDR_PRIx " +%u 已建模"
                  "（事件位 latch，应答后%s）\n",
                  base, EVT_SIZE, s->oneshot ? "清除" : "重装");
}
