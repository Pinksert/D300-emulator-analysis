/*
 * d300_done.c —— 0x401C0078 的"完成位"寄存器（docs/realos-dispatch.md §53）
 *
 * 为什么需要它（§51.6 的停机快照 + §53.1 的地址更正）：
 *
 *   停机时 flag 6 卡着 7 条任务（4 / 6 / 9 / 10 / 11 / 27 / 28），而 flag 6 的
 *   **唯一**来源是 vec 0x29。它的 ISR 只有 6 条指令（0x1A5432）：
 *
 *       0x1A5436  ldi:32 #0x401C0000, r5
 *       0x1A543C  ldi:8   #0x78, r13
 *       0x1A543E  lduh    @(r13, r5), r4     ; ← 实际地址 0x401C0078
 *       0x1A5440  sth     r4, @(r13, r5)     ; 写回（读-清 / 应答）
 *       0x1A5442  and     #0x8000, r4
 *       0x1A5448  beq     → reti             ; bit15 == 0 → 什么都不做
 *       0x1A544A  set_flg(6, 0x10000)
 *
 *   ⚠️ 反汇编文本 `lduh r5, r4` 里**看不到 r13**：这两条是 "位移基址 R13" 的
 *   形式（`base == 0x0100`），真实地址 = r13 + r5 = 0x401C0078。§52 第一版把
 *   设备建在 0x401C0000，所以读永远进不来 —— 地址算错了，不是设备系统的问题。
 *
 * 语义（**替身**，不是真设备）：
 *   +0x78 读（u16）：pending 时 bit15 = 1，否则 0（其余位恒 0 —— 固件只看 bit15）
 *   +0x00 写：视为应答（读状态 → 写 0 号寄存器确认），立刻重装（= 器件持续工作）
 *   注意这两条**不对称**：读走 `lduh @(r13,r5)`（base=0x0100，地址 r13+r5），
 *   写走 `sth r5, r4`（base=0x1100，地址就是 r5）—— 一个是 +0x78、一个是 +0。
 *   §52 第一版把两者当成同一个地址，才出现"写进来了、读没进来"的怪现象。
 *
 * 对照开关：D300_DONE_ONESHOT=1 → 应答后不重装，用来证明"是这一位在放行"。
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"

#include "d300_done.h"
#include "d300_env.h"

#define DONE_SIZE     0x100
#define DONE_REG_OFF  0x78      /* r13 = 0x78 的位移基址 */
#define DONE_DONE_BIT 0x8000    /* ISR 用 `and #0x8000` 判 */

typedef struct D300Done {
    MemoryRegion iomem;
    bool pending;
    bool oneshot;
    uint32_t ack_count;
    uint32_t read_count;
} D300Done;

static uint64_t d300_done_read(void *opaque, hwaddr off, unsigned size)
{
    D300Done *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > DONE_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        hwaddr a = off + i;
        uint8_t b = 0;

        if (a == DONE_REG_OFF) {
            b = (s->pending ? DONE_DONE_BIT : 0) >> 8;
        } else if (a == DONE_REG_OFF + 1) {
            b = (s->pending ? DONE_DONE_BIT : 0) & 0xFF;
        }
        v = (v << 8) | b;
    }

    if (off <= DONE_REG_OFF && off + size > DONE_REG_OFF) {
        s->read_count++;
        if (s->read_count <= 6) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DONE: 读完成位 #%u -> 0x%04" PRIx64
                          "（pending=%d）\n", s->read_count, v, s->pending);
        }
    }
    return v;
}

static void d300_done_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Done *s = opaque;
    bool old = s->pending;

    if (off + size > DONE_SIZE) {
        return;
    }
    if (off + size > 0 && off <= DONE_REG_OFF &&
        (off == 0 || off + size > DONE_REG_OFF)) {
        s->ack_count++;
        s->pending = s->oneshot ? false : true;
        qemu_log_mask(LOG_UNIMP,
                      "FR-DONE: 应答 #%u（写 0x%0*" PRIx64 "）完成位 %d -> %d\n",
                      s->ack_count, (int)(size * 2), val, old, s->pending);
    } else {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DONE: 其它写 off=0x%" HWADDR_PRIx " val=0x%" PRIx64
                      " size=%u\n", off, val, size);
    }
}

static const MemoryRegionOps d300_done_ops = {
    .read = d300_done_read,
    .write = d300_done_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void d300_done_reset(void *opaque)
{
    D300Done *s = opaque;

    s->pending = true;
    s->ack_count = 0;
    s->read_count = 0;
}

void d300_add_done(MachineState *machine, hwaddr base)
{
    D300Done *s = g_new0(D300Done, 1);

    s->pending = true;              /* 上电就"有一笔完成等着" */
    s->oneshot = d300_env_on("D300_DONE_ONESHOT");
    qemu_register_reset(d300_done_reset, s);

    memory_region_init_io(&s->iomem, NULL, &d300_done_ops, s, "d300.done",
                          DONE_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-DONE: 0x%08" HWADDR_PRIx " +%u 已建模"
                  "（完成位在 +0x%02X 的 bit15，应答后%s）\n",
                  base, DONE_SIZE, DONE_REG_OFF,
                  s->oneshot ? "清除" : "重装");
}
