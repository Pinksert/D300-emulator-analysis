/*
 * d300_key.c —— 固件真实按键/开关输入线的最小输入模型（默认关）
 *
 * 详见 d300_key.h 与 results/analysis/key_scan_matrix.md。
 *
 * 默认 D300_KEY 未设置/空/"0"：不建任何 MemoryRegion，客户机看到的
 * 0x70000000 端口行为与此前完全一致（默认关负对照）。
 *
 * D300_KEY=1：
 *   - 0x70000008 高字节输入位 = bits7,1,0（word bit15/9/8）；
 *     低字节输入位 = bits7..4（word bit7..4）。空闲为高电平（1，未按下），
 *     模型把被按下的线拉低（0）。固件公式
 *     (~port & 0x83F0) 右移 2 后得到 0x9F58DEE1 = (keys << 1) & 0xFE。
 *   - 0x7000000C bits7:6 = mode2 & 3（空闲 0，与 boot 后读数 0 一致）。
 *   - 控制口 0x70000020：+0 KEY_MASK（写 keys bit0..6）、
 *     +1 MODE2（写 2 位）、+2 只读（计算出的 DEE1 期望值）、+3 只读（lat08[0]）、
 *     +4/+5 只读（客户机视角 0x70000008 高/低字节）、+6 只读（客户机视角
 *     0x7000000C 字节）、+7 只读（lat0c 低 6 位锁存）。
 *     该控制口是模型的外部引脚驱动/回读接口（测试台面板），固件代码不访问它。
 *
 * 固件侧后续链（不由模型代劳，由固件自行完成）：
 *   - 0x137C04 比较 0x9F58DEE1 与 0x9F58DEE0（上一帧键位图）；变化时更新
 *     DEE0 / 0x9F58D44A 并调用 0x12E6F8；无逐键多帧消抖。
 *   - 0x139138 对 0x7000000C bits7:6 采样 3 次（0x9F58DE9A 计数达 3）后按
 *     ROM 0x1C0244 表 {0,2,1,3} 写入 0x9F58D452 bits1:0。
 *   - 0x138A2C 用 u8[0x9F58DEA8]（任务 17 从 0x9F58D02C 复制的 12 字节状态）
 *     索引 0x9F5AF810 的 256 项半字表，叠加状态标志/计数器后打包到
 *     u32[0x9F58DEA4]：字节 [DEE1, 表值+标志, 标志+计数器, state[8]&0xE0]。
 *     详情见 results/analysis/key_matrix_full.md。
 *
 * 模型不直接改 RAM、不写 0x9F5A3118、不调用任何固件函数；按键只能经
 * 固件自己的 0x137BE2/0x139138 读取、0x138A2C 事件打包与屏幕消费链生效。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "hw/boards.h"
#include "exec/memory.h"
#include "exec/address-spaces.h"

#include "d300_key.h"
#include "d300_env.h"

static uint16_t d300_key_in08_word(D300KeyState *s)
{
    /* 空闲：7 根输入线全高（1） */
    uint16_t inp = 0x83F0;

    if (s->keys & 0x01) {
        inp &= (uint16_t)~0x8000u;    /* DEE1 bit1 */
    }
    if (s->keys & 0x02) {
        inp &= (uint16_t)~0x0010u;    /* DEE1 bit2（实测 OK/动作事件 0x04000000） */
    }
    if (s->keys & 0x04) {
        inp &= (uint16_t)~0x0020u;    /* DEE1 bit3（0x08000000） */
    }
    if (s->keys & 0x08) {
        inp &= (uint16_t)~0x0040u;    /* DEE1 bit4（0x10000000） */
    }
    if (s->keys & 0x10) {
        inp &= (uint16_t)~0x0080u;    /* DEE1 bit5（0x20000000） */
    }
    if (s->keys & 0x20) {
        inp &= (uint16_t)~0x0100u;    /* DEE1 bit6（0x40000000） */
    }
    if (s->keys & 0x40) {
        inp &= (uint16_t)~0x0200u;    /* DEE1 bit7（0x80000000） */
    }
    return inp;
}

static uint64_t d300_key_in08_read(void *opaque, hwaddr off, unsigned size)
{
    D300KeyState *s = opaque;
    uint16_t inp = d300_key_in08_word(s);
    uint8_t b;

    (void)size;
    off &= 1;
    if (off == 0) {
        /* 高字节：bits7,1,0 是输入线，其余位保留固件写入的锁存 */
        b = (uint8_t)((s->lat08[0] & ~0x83u) | ((inp >> 8) & 0x83u));
    } else {
        /* 低字节：bits7..4 是输入线 */
        b = (uint8_t)((s->lat08[1] & ~0xF0u) | (inp & 0xF0u));
    }
    if (s->log) {
        qemu_log_mask(LOG_UNIMP, "FR-KEY: R+08[%u] = 0x%02x keys=0x%02x\n",
                      (unsigned)off, (unsigned)b, (unsigned)s->keys);
    }
    return b;
}

static void d300_key_in08_write(void *opaque, hwaddr off, uint64_t val,
                                unsigned size)
{
    D300KeyState *s = opaque;

    (void)size;
    off &= 1;
    s->lat08[off] = (uint8_t)val;
    if (s->log) {
        qemu_log_mask(LOG_UNIMP, "FR-KEY: W+08[%u] = 0x%02x\n",
                      (unsigned)off, (unsigned)(val & 0xFF));
    }
}

static const MemoryRegionOps d300_key_in08_ops = {
    .read = d300_key_in08_read,
    .write = d300_key_in08_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static uint64_t d300_key_in0c_read(void *opaque, hwaddr off, unsigned size)
{
    D300KeyState *s = opaque;
    uint8_t b;

    (void)off;
    (void)size;
    b = (uint8_t)((s->lat0c & 0x3F) | ((s->mode2 & 3) << 6));
    if (s->log) {
        qemu_log_mask(LOG_UNIMP, "FR-KEY: R+0C = 0x%02x mode2=%u\n",
                      (unsigned)b, (unsigned)(s->mode2 & 3));
    }
    return b;
}

static void d300_key_in0c_write(void *opaque, hwaddr off, uint64_t val,
                                unsigned size)
{
    D300KeyState *s = opaque;

    (void)off;
    (void)size;
    s->lat0c = (uint8_t)val;
    if (s->log) {
        qemu_log_mask(LOG_UNIMP, "FR-KEY: W+0C = 0x%02x（低 6 位锁存）\n",
                      (unsigned)(val & 0x3F));
    }
}

static const MemoryRegionOps d300_key_in0c_ops = {
    .read = d300_key_in0c_read,
    .write = d300_key_in0c_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static uint64_t d300_key_ctl_read(void *opaque, hwaddr off, unsigned size)
{
    D300KeyState *s = opaque;
    uint16_t inp = d300_key_in08_word(s);
    uint8_t hi08 = (uint8_t)((s->lat08[0] & ~0x83u) | ((inp >> 8) & 0x83u));
    uint8_t lo08 = (uint8_t)((s->lat08[1] & ~0xF0u) | (inp & 0xF0u));
    uint8_t b0c = (uint8_t)((s->lat0c & 0x3F) | ((s->mode2 & 3) << 6));

    (void)size;
    switch (off & 0xF) {
    case 0:
        return s->keys & 0x7F;
    case 1:
        return s->mode2 & 0x03;
    case 2:
        return (uint8_t)(((s->keys & 0x7F) << 1) & 0xFE);
    case 3:
        return s->lat08[0];
    case 4:
        return hi08;
    case 5:
        return lo08;
    case 6:
        return b0c;
    case 7:
        return s->lat0c & 0x3F;
    default:
        return 0;
    }
}

static void d300_key_ctl_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    D300KeyState *s = opaque;

    (void)size;
    switch (off & 0xF) {
    case 0:
        s->keys = (uint8_t)(val & 0x7F);
        if (s->log) {
            qemu_log_mask(LOG_UNIMP, "FR-KEY: keys -> 0x%02x\n",
                          (unsigned)s->keys);
        }
        break;
    case 1:
        s->mode2 = (uint8_t)(val & 0x03);
        if (s->log) {
            qemu_log_mask(LOG_UNIMP, "FR-KEY: mode2 -> %u\n",
                          (unsigned)s->mode2);
        }
        break;
    default:
        break;
    }
}

static const MemoryRegionOps d300_key_ctl_ops = {
    .read = d300_key_ctl_read,
    .write = d300_key_ctl_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

void d300_add_key(MachineState *machine)
{
    D300KeyState *s = g_new0(D300KeyState, 1);

    s->log = d300_env_on("D300_KEY_LOG");
    /* 上电默认：0x70000008 保持固件 boot 写入前的 0 值；锁存由访问更新 */
    s->lat08[0] = 0;
    s->lat08[1] = 0;
    s->lat0c = 0;
    s->keys = 0;
    s->mode2 = 0;

    memory_region_init_io(&s->in08, NULL, &d300_key_in08_ops, s,
                          "d300-key.in08", 2);
    memory_region_init_io(&s->in0c, NULL, &d300_key_in0c_ops, s,
                          "d300-key.in0c", 1);
    memory_region_init_io(&s->ctl, NULL, &d300_key_ctl_ops, s,
                          "d300-key.ctl", 0x10);
    /* 覆盖 expeed（0x70000000..0x0F，优先级 1）上的输入字节 */
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_KEY_IN08_BASE, &s->in08, 2);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_KEY_IN0C_BASE, &s->in0c, 2);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_KEY_CTL_BASE, &s->ctl, 2);
    qemu_log_mask(LOG_UNIMP,
                  "FR-KEY: 输入线模型已建（D300_KEY=1，+08/+0C 覆盖，控制口 0x%x）\n",
                  (unsigned)D300_KEY_CTL_BASE);
    (void)machine;
}
