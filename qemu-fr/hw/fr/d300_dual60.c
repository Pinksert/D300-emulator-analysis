/*
 * d300_dual60.c —— 0x60000000 / 0x61000000 双通道控制器（docs §87 / §107）
 *
 * 与 oracle（emu/frbox/dev_dual60.py）同口径的替身：
 *   - 每通道一块 0x4000 寄存器面；+0x02/+0x03/+0x04/+0x06 等固件写的字节原样
 *     回读（RMW 的 `borh #0x8` → `borl #0x2` 要能叠出 0x82）；
 *   - +0x100 是只读状态字节（固件从不写它），由 D300_DUAL60_STATUS 驱动：
 *       bits[3:2]==3（0x1A36DA 的就绪判据）
 *       bit7==1      （0x1A3706 的 btsth #0x8 判据）
 *     实测 0x8C 才让 tick 路径退出忙等；0x0C 会卡在 0x1A3D4C（§107）。
 *
 * 默认不建（环境变量未开时这块地址保持"未映射读回 0"，与既有 35/35 基线一致）。
 * 旧的 D300_DUAL60_RAM=1（4KB 裸 RAM）保留且与 DEV 互斥：DEV 优先。
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"

#include "d300_dual60.h"
#include "d300_env.h"

#define DUAL60_SIZE      0x4000
#define DUAL60_R_STATUS  0x100

typedef struct D300Dual60State {
    MemoryRegion iomem;
    int ch;
    uint8_t status;
    uint8_t regs[DUAL60_SIZE];
    uint32_t reads;
    uint32_t writes;
    uint32_t ctrl_writes;
    uint32_t status_reads;
} D300Dual60State;

static uint64_t d300_dual60_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dual60State *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > DUAL60_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        hwaddr a = off + i;
        uint8_t b = (a == DUAL60_R_STATUS) ? s->status : s->regs[a];

        v = (v << 8) | b;
    }
    s->reads++;
    if (off <= DUAL60_R_STATUS && off + size > DUAL60_R_STATUS) {
        s->status_reads++;
        if (s->status_reads <= 8 || (s->status_reads % 256) == 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DUAL60: ch%d 读状态 +0x100 -> 0x%02X（第 %u 次）\n",
                          s->ch, s->status, s->status_reads);
        }
    }
    return v;
}

static void d300_dual60_write(void *opaque, hwaddr off, uint64_t val,
                              unsigned size)
{
    D300Dual60State *s = opaque;
    unsigned i;

    if (off + size > DUAL60_SIZE) {
        return;
    }
    s->writes++;
    for (i = 0; i < size; i++) {
        hwaddr a = off + i;
        uint8_t b = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);

        if (a == DUAL60_R_STATUS) {
            /* 固件从不写状态字节（全镜像 0 个静态写点）；写了只留痕 */
            qemu_log_mask(LOG_GUEST_ERROR,
                          "FR-DUAL60: ch%d 写只读状态 +0x100=0x%02X（忽略）\n",
                          s->ch, b);
            continue;
        }
        s->regs[a] = b;
    }
    bool is_ctrl = (off + size > 0x100 && off <= 0x106);

    if (is_ctrl) {
        s->ctrl_writes++;
    }
    if (s->writes <= 12 || (is_ctrl && s->ctrl_writes <= 64)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DUAL60: ch%d 写 off=0x%03X val=0x%0*" PRIX64
                      " size=%u\n", s->ch, (unsigned)off,
                      (int)(size * 2), val, size);
    }
}

static const MemoryRegionOps d300_dual60_ops = {
    .read = d300_dual60_read,
    .write = d300_dual60_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void d300_dual60_reset(void *opaque)
{
    D300Dual60State *s = opaque;

    memset(s->regs, 0, sizeof(s->regs));
    s->reads = 0;
    s->writes = 0;
    s->ctrl_writes = 0;
    s->status_reads = 0;
}

static void d300_dual60_one(MachineState *machine, hwaddr base, int ch,
                            uint8_t status)
{
    D300Dual60State *s = g_new0(D300Dual60State, 1);
    char name[32];

    s->ch = ch;
    s->status = status;
    qemu_register_reset(d300_dual60_reset, s);
    snprintf(name, sizeof(name), "d300-b.dual60.%d", ch);
    memory_region_init_io(&s->iomem, NULL, &d300_dual60_ops, s, name,
                          DUAL60_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DUAL60: ch%d @0x%08" HWADDR_PRIx " 已建模（+0x100 状态=0x%02X）\n",
                  ch, base, status);
}

void d300_add_dual60(MachineState *machine, hwaddr base_a, hwaddr base_b,
                     uint8_t status)
{
    d300_dual60_one(machine, base_a, 0, status);
    if (base_b) {
        d300_dual60_one(machine, base_b, 1, status);
    }
}
