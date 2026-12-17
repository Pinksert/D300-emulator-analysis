/*
 * D300 板级：0x5C003000 区块 —— 目前只实现一个被轮询的计数器。
 *
 * ## 为什么需要它
 *
 * 加上 `-global fr-cpu.inject-every=N` 之后应用第一次真正跑起来，但立刻卡在
 * 0x125A00 的循环里：
 *
 *   0x125A02  ldi:32 #0x5C003000, r6
 *   0x125A08  ldi:8  #0x34, r13
 *   0x125A0A  ld     r6, r5          ; 读一次
 *   0x125A0E  ld     r6, r0          ; 再读一次
 *   0x125A12  sub    r0, r12         ; 算两次的差
 *   0x125A16  cmp    r4, r0
 *   0x125A18  bc     *-14            ; 不够就继续读
 *
 * 这是典型的「读计数器 → 和超时值比 → 没到就再读」的忙等。而 0x5C000000
 * 整块没建模，读回恒 0 → 差值恒 0 → 永远等不到超时 → 死循环。
 * 实测 QEMU 日志里这一个地址被读了 1,084,284 次。
 *
 * ## 为什么用 insn_count 当计数值
 *
 * 我们不知道这块芯片真正的计时基准（分频、时钟源都没证据）。这里只做一个
 * **明确的替身**：返回 CPU 已退休指令数。它单调递增、随执行推进而增长，
 * 足以让任何「等到差值够大」的循环有终点。
 *
 * 这不是逆向出来的真实语义 —— 是让固件能往下走的替身，注释里写清楚。
 * 想换成别的步进，改 d300_ctr5c_now() 一处即可。
 */

#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/log.h"
#include "hw/boards.h"
#include "hw/qdev-properties.h"
#include "exec/memory.h"
#include "exec/address-spaces.h"
#include "qemu/cutils.h"

#include "d300_ctr5c.h"
#include "cpu.h"

#define CTR5C_SIZE   0x1000
#define R_COUNTER    0x34      /* 0x5C003034：被轮询的计数器 */

static uint32_t d300_ctr5c_now(void)
{
    CPUState *cs = qemu_get_cpu(0);

    /* 没有 CPU 就退化成 0，行为与未建模时一致（安全默认） */
    return cs ? (uint32_t)cpu_env(cs)->insn_count : 0;
}

static uint64_t d300_ctr5c_read(void *opaque, hwaddr off, unsigned size)
{
    uint64_t v = 0;
    uint32_t now = 0;
    bool have_now = false;
    unsigned i;

    for (i = 0; i < size; i++) {
        hwaddr o = off + i;
        uint8_t b = 0;

        if (o >= R_COUNTER && o < R_COUNTER + 4) {
            if (!have_now) {
                now = d300_ctr5c_now();
                have_now = true;
            }
            /* 大端：0x34 是最高字节 */
            b = (uint8_t)(now >> (8 * (3 - (o - R_COUNTER))));
        }
        v = (v << 8) | b;
    }
    return v;
}

static void d300_ctr5c_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    /* 只读区块：写入丢弃，但通过 -d guest_errors 能看到固件写过什么 */
    qemu_log_mask(LOG_GUEST_ERROR,
                  "D300-CTR5C: 写入 0x%03X = 0x%0*" PRIX64 "（丢弃）\n",
                  (unsigned)off, (int)(size * 2), val);
}

static const MemoryRegionOps d300_ctr5c_ops = {
    .read = d300_ctr5c_read,
    .write = d300_ctr5c_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

void d300_add_ctr5c(MachineState *machine, hwaddr base)
{
    D300Ctr5CState *s = g_new0(D300Ctr5CState, 1);

    memory_region_init_io(&s->iomem, NULL, &d300_ctr5c_ops, s,
                          "d300-b.ctr5c", CTR5C_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);
}
