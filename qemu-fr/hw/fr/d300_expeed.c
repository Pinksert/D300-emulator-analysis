/*
 * d300_expeed.c —— 0x70000000 EXPEED 窗口：位串行从机（按 oracle 口径）
 *
 * 为什么需要它（docs/realos-dispatch.md §63）：
 *
 *   0x40310 那段初始化把 0x70000000 这一组逐个写成配置值，然后跟着一条
 *   0x23368/4 = 36058 圈的忙等。而本机**完全没有映射 0x70000000** —— 写被
 *   unassigned 吞掉、读恒 0，固件眼里就是"EXPEED 不存在"。
 *
 *   应用的位引擎（0x19EF00 发送 / 0x19EF3C 接收）只碰两个偏移：
 *       CS   = +0x02 bit2   1 = 选中（上升沿 = 新一帧）
 *       CLK  = +0x0A bit1   上升沿采/发一位
 *       DATA = +0x0A bit2   主机写 = 主机驱动，主机读 = 器件驱动
 *   命令字节 = 寄存器号 | 读标志 0x80，LSB 先行。
 *
 * 语义**照 oracle 的 dev_expeed.py 抄**（那是 35/35 闸门的参考实现）：
 *
 *   * DATA 是**粘滞**的：`val & 4` → 置 1；(val & 0x0A) == 0 → 清 0；
 *     只写 CLK 位（0x02）时 DATA 保持不变。这条是 V27 抓包核对出来的，
 *     用"每次写都覆盖"的写法解不出命令字。
 *   * 读命令（bit7=1）→ 立刻把 read_len(5) 字节的应答位入队，并切到数据相位；
 *     数据相位里每个 CLK 上升沿弹一位到 DATA。
 *   * 写命令（bit7=0）→ 下一个字节是载荷（实测只有 1 字节）。
 *   * 寄存器内容**没有实证**：默认全 0，所以应答字节也全是 0。
 *     read_len 只决定驱动多少位，不影响主机读到什么。
 *   * 其余偏移：读 0、写忽略（与 oracle 一致）。0x40310 的那些初始化写
 *     因此是"写进空气"—— 真机上它们配置的是 EXPEED 内部，从主机侧看不到回读。
 *
 * 不做：不猜像素/帧格式。这条路是**寄存器命令通道**（整场 2×10^6 步只走十几个
 * 字节），不是像素管线 —— 见 §63.3 的三条判据。
 *
 * 默认不建（会改变客户机读 0x70000000 的结果），D300_EXPEED=1 才建；
 * D300_EXPEED_LOG=1 逐命令打日志。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "hw/qdev-properties.h"
#include "hw/sysbus.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "exec/address-spaces.h"

#include "d300_expeed.h"

#define EXP_CS_OFF    0x02
#define EXP_BUS_OFF   0x0A
#define EXP_CS_BIT    0x04      /* +0x02 bit2 */
#define EXP_CLK_BIT   0x02      /* +0x0A bit1 */
#define EXP_DAT_BIT   0x04      /* +0x0A bit2 */
#define EXP_READ_FLAG 0x80
#define EXP_READ_LEN  5         /* 应答字节数（与 oracle 同值；无手册依据） */
#define EXP_TX_MAX    (8 * EXP_READ_LEN)
#define EXP_CMD_LOG   24        /* 前若干条命令逐条打，之后每 64 条一条 */

struct D300Expeed {
    SysBusDevice parent_obj;

    MemoryRegion iomem;

    /* 总线状态 */
    bool cs;
    bool clk;
    bool dout;                  /* 主机驱动的 DATA（粘滞） */
    bool din;                   /* 器件驱动的 DATA */

    /* 收：命令/载荷相位 */
    bool collect;
    uint8_t shift;
    unsigned nbits;
    bool have_payload;
    uint8_t cmd_reg;            /* 当前写命令的寄存器号 */

    /* 发：读命令的应答位 */
    uint8_t tx[EXP_TX_MAX];
    unsigned tx_len;
    unsigned tx_pos;

    /* 统计 */
    uint32_t cmd_count;
    uint32_t read_cmds;
    uint32_t write_cmds;
    uint32_t bits_in;
    uint32_t bits_out;
    bool log_all;

    /*
     * 应答表（expeed-replay 属性，可选）：把真机抓到的读应答回放进模型。
     * 文件是文本，每行 `寄存器号 字节0 字节1 …`（十六进制，最多 EXP_READ_LEN 个），
     * 例如：  6 A5 00 00 00 00
     * 没有对应行的寄存器仍然回 0（当前默认行为）。
     *
     * 用途见 docs §66.5：先用 tools/expeed_decode.py 解出真机命令/应答，
     * 再把应答写进这个文件 —— 就能验证"应答对了，系统会不会继续往下走"。
     */
    char *replay_file;
    uint8_t replay[128][EXP_READ_LEN];
    bool replay_has[128];
};

static uint64_t expeed_read(void *opaque, hwaddr off, unsigned size)
{
    D300Expeed *s = opaque;

    switch (off) {
    case EXP_BUS_OFF:
        return (uint64_t)((s->clk ? EXP_CLK_BIT : 0) |
                          (s->din ? EXP_DAT_BIT : 0));
    case EXP_CS_OFF:
        return s->cs ? EXP_CS_BIT : 0;
    default:
        return 0;
    }
}

static void expeed_begin_frame(D300Expeed *s)
{
    if (s->tx_pos < s->tx_len) {
        return;                 /* 应答还没发完：这个窗口是数据相位，继续发 */
    }
    s->shift = 0;
    s->nbits = 0;
    s->have_payload = false;
    s->collect = true;
}

static void expeed_finish_byte(D300Expeed *s, uint8_t b)
{
    s->shift = 0;
    s->nbits = 0;

    if (s->have_payload) {
        /* 写命令的载荷（实测只有 1 字节）；寄存器内容无实证，只记日志 */
        s->have_payload = false;
        s->collect = false;
        s->cmd_count++;
        s->write_cmds++;
        if (s->log_all || s->cmd_count <= EXP_CMD_LOG ||
            (s->cmd_count % 64) == 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-EXPEED: 写命令 reg=%u 载荷=0x%02X（第 %u 条）\n",
                          s->cmd_reg, b, s->cmd_count);
        }
        return;
    }

    if (b & EXP_READ_FLAG) {
        unsigned reg = b & 0x7F;
        unsigned i;

        s->read_cmds++;
        s->cmd_count++;
        /* 寄存器内容无实证 → 全 0；照 oracle 立即把应答位入队 */
        s->tx_len = 8 * EXP_READ_LEN;
        for (i = 0; i < s->tx_len; i++) {
            unsigned byte = i / 8;
            unsigned bit = i % 8;

            if (reg < 128 && s->replay_has[reg]) {
                s->tx[i] = (s->replay[reg][byte] >> bit) & 1;
            } else {
                s->tx[i] = 0;
            }
        }
        s->tx_pos = 0;
        s->collect = false;
        if (s->log_all || s->cmd_count <= EXP_CMD_LOG ||
            (s->cmd_count % 64) == 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-EXPEED: 读命令 reg=%u（第 %u 条，应答 %u 字节全 0）\n",
                          reg, s->cmd_count, EXP_READ_LEN);
        }
    } else {
        s->cmd_reg = b;
        s->have_payload = true;
        s->collect = true;
    }
}

static void expeed_on_clk_rise(D300Expeed *s)
{
    if (s->collect) {
        s->shift |= (uint8_t)((s->dout ? 1u : 0u) << s->nbits);
        s->bits_in++;
        if (++s->nbits == 8) {
            expeed_finish_byte(s, s->shift);
        }
        return;
    }
    /* 数据相位：把器件的数据位摆到总线上 */
    s->din = (s->tx_pos < s->tx_len) && (s->tx[s->tx_pos] != 0);
    s->tx_pos++;
    s->bits_out++;
}

static void expeed_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Expeed *s = opaque;

    switch (off) {
    case EXP_CS_OFF: {
        bool cs = (val & EXP_CS_BIT) != 0;

        if (cs && !s->cs) {
            expeed_begin_frame(s);
        }
        s->cs = cs;
        return;
    }
    case EXP_BUS_OFF: {
        bool clk = (val & EXP_CLK_BIT) != 0;

        /*
         * DATA 粘滞（dev_expeed.py 的 V27 结论）：置 1 看 bit2，(CLK|DATA) 全 0
         * 才清 0；只写 CLK 位时 DATA 保持不变。
         */
        if (val & EXP_DAT_BIT) {
            s->dout = true;
        } else if ((val & (EXP_CLK_BIT | EXP_DAT_BIT)) == 0) {
            s->dout = false;
        }
        if (clk && !s->clk) {
            expeed_on_clk_rise(s);
        }
        s->clk = clk;
        return;
    }
    default:
        return;                 /* 其余偏移：写忽略（与 oracle 一致） */
    }
}

static const MemoryRegionOps expeed_ops = {
    .read = expeed_read,
    .write = expeed_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void expeed_realize(DeviceState *dev, Error **errp)
{
    D300Expeed *s = D300_EXPEED(dev);
    const char *lg = getenv("D300_EXPEED_LOG");

    s->log_all = lg != NULL && *lg != '\0' && *lg != '0';

    if (s->replay_file != NULL && *s->replay_file != '\0') {
        FILE *f = fopen(s->replay_file, "r");
        char line[256];

        if (f == NULL) {
            error_report("d300-expeed: 打不开 replay 文件 %s", s->replay_file);
        } else {
            unsigned n = 0;

            while (fgets(line, sizeof(line), f) != NULL && n < 128) {
                unsigned reg, i;
                char *p2 = line;
                char *end;

                while (*p2 == ' ' || *p2 == '\t') {
                    p2++;
                }
                if (*p2 == '#' || *p2 == '\n' || *p2 == '\0') {
                    continue;
                }
                reg = (unsigned)strtoul(p2, &end, 16);
                if (end == p2 || reg >= 128) {
                    continue;
                }
                p2 = end;
                s->replay_has[reg] = true;
                for (i = 0; i < EXP_READ_LEN; i++) {
                    unsigned long b = strtoul(p2, &end, 16);

                    if (end == p2) {
                        break;
                    }
                    s->replay[reg][i] = (uint8_t)(b & 0xFF);
                    p2 = end;
                }
                n++;
            }
            fclose(f);
            qemu_log_mask(LOG_UNIMP,
                          "FR-EXPEED: 已装载 replay 表 %s（%u 条）\n",
                          s->replay_file, n);
        }
    }

    memory_region_init_io(&s->iomem, OBJECT(s), &expeed_ops, s,
                          "d300.expeed", 0x10);
    memory_region_add_subregion_overlap(get_system_memory(), D300_EXPEED_BASE,
                                        &s->iomem, 1);

    qemu_log_mask(LOG_UNIMP,
                  "FR-EXPEED: %08x 已建模（CS=+02 bit2 / CLK=+0a bit1 / "
                  "DATA=+0a bit2，命令 = reg|0x80，LSB 先行）\n",
                  (unsigned)D300_EXPEED_BASE);
}

static Property expeed_props[] = {
    DEFINE_PROP_STRING("replay", D300Expeed, replay_file),
    DEFINE_PROP_END_OF_LIST(),
};

static void expeed_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    device_class_set_props(dc, expeed_props);
    dc->realize = expeed_realize;
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo expeed_info = {
    .name = TYPE_D300_EXPEED,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(D300Expeed),
    .class_init = expeed_class_init,
};

static void expeed_register_types(void)
{
    type_register_static(&expeed_info);
}

type_init(expeed_register_types)

void d300_add_expeed(MachineState *machine, uint32_t base)
{
    DeviceState *dev = qdev_new(TYPE_D300_EXPEED);

    /* SysBusDevice 必须挂在默认 sysbus 上，否则 qdev_realize 会断言 */
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
}
