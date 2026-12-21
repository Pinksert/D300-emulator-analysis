/*
 * d300_expeed.c —— 0x70000000 窗口：两个位串行从机 + 端口锁存
 *
 * ## 这块到底是什么（2026-12-14 全镜像扫描的更正）
 *
 * `0x7000_0000` 不是一个"EXPEED 寄存器块"，而是一个 **8 个 16 位端口的 GPIO 组**
 * （+0x00/+0x02/…/+0x0E，奇数偏移是高字节）。boot 阶段 `0x402F0–0x40350` 把 8 个
 * 端口逐条写成 16 位方向/上拉配置，之后固件在这些引脚上**软件位敲**出三条链路：
 *
 *   通道 A（本文件原有，verify 过）：CS=+0x02 bit2，CLK=+0x0A bit1，DATA=+0x0A bit2
 *                                   命令 = reg|0x80，**LSB 先**，8 位
 *   通道 B（本次新增）：             使能=+0x0D bit3，CLK=+0x0D bit4，DATA=+0x0D bit5
 *                                   **MSB 先**，8 位或 16 位（无帧头，靠使能窗口切帧）
 *   第三条（只读为主）：              +0x08 bit5 / +0x0F bit7 / +0x0C bit7 状态
 *
 * 证据（`results/analysis/expeed_7000.md` §2）：
 *   * `0x19EF0C bandl #0xD` 清 bit1、`0x19EF2A borl #2` 拉高 —— A 的 CLK
 *   * `0x19EF18 borl #4` 置位、`0x19EF5E btstl #4` 采样 —— A 的 DATA（双向）
 *   * `0x19E900 borl #4` 在每条命令前、`0x19E90A bandl #0xB` 在命令后 —— A 的 CS 是 +0x02
 *   * `0x12613E bandl #7` 清 bit3、`0x12616E borl #8` 收尾置位 —— B 的使能
 *   * `0x12615A borh #1` / `0x126164 bandh #0xE` —— B 的 CLK（bit4）
 *   * `0x12614E borh #2` / `0x1262C6 btsth #2` —— B 的 DATA（bit5，双向）
 *
 * ⚠️ 对 `docs/expeed-link.md` §1 的更正：该节把 +0x0D 记成"数据/时钟"、把 +0x0A
 * 记成"片选/状态"，并且断言 B 通路"只发不收"。实测三者都不对：
 * 两条链的引脚是分开的、CS 在 +0x02、且两条链都能收（`0x1262A6` / `0x19EF3C`）。
 * 详见 docs/expeed-link.md §14。
 *
 * ## 与 oracle 的关系
 *
 * 通道 A 的行为照 `emu/frbox/dev_expeed.py`（35/35 闸门的参考实现）：
 *   * DATA 是**粘滞**的：`val & 4` → 置 1；(val & 0x0A) == 0 → 清 0；
 *     只写 CLK 位（0x02）时 DATA 保持不变。
 *   * 读命令（bit7=1）→ 立刻把 read_len(5) 字节的应答位入队，并切到数据相位。
 *   * 寄存器内容无实证：默认全 0，read_len 只决定驱动多少位。
 *   * 其余偏移：读 0、写忽略（与 oracle 一致）。0x40310 的初始化写是"写进空气"。
 *
 * 通道 B 是**本次新增**，没有 oracle 可抄，按实测引脚建模，并且**只解码不猜语义**：
 *   * 使能下降沿 = 一帧开始；上升沿 = 一帧结束（`0x1260DC` 的空脉冲帧会被跳过）。
 *   * 每个 CLK 上升沿移入 1 位（MSB 先），每满 8 位打一条字节日志。
 *   * 器件侧 DATA 默认 0（没有真机抓包），`D300_EXPEED_B_REPLY` 可给 16 位应答。
 *
 * 默认不建（会改变客户机读 0x70000000 的结果），D300_EXPEED=1 才建；
 * D300_EXPEED_LOG=1 逐命令打日志；D300_EXPEED_PORTS=1 才把 +0x08/+0x0B/+0x0C/+0x0D
 * 的锁存值读回去（默认读 0，保持 A/B 中立 —— 打开后 A/B 会变，见结构体注释）。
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
#include "d300_env.h"

/* 反查"谁在发这条命令"要靠 PC —— 与 d300_iolog.c 同一取法 */
#include "cpu.h"

static uint32_t expeed_pc(void)
{
    CPUState *cs = qemu_get_cpu(0);

    return cs == NULL ? 0 : cpu_env(cs)->pc;
}

/* ---- 通道 A：+0x02 片选 / +0x0A 总线 ---- */
#define EXP_CS_OFF    0x02
#define EXP_BUS_OFF   0x0A
#define EXP_CS_BIT    0x04      /* +0x02 bit2 */
#define EXP_CLK_BIT   0x02      /* +0x0A bit1 */
#define EXP_DAT_BIT   0x04      /* +0x0A bit2 */
#define EXP_READ_FLAG 0x80
#define EXP_READ_LEN  5         /* 应答字节数（与 oracle 同值；无手册依据） */
#define EXP_TX_MAX    (8 * EXP_READ_LEN)
#define EXP_CMD_LOG   24        /* 前若干条命令逐条打，之后每 64 条一条 */

/* ---- 通道 B：+0x0D（端口 0x0C 的高字节） ---- */
#define EXP_B_OFF     0x0D
#define EXP_B_EN      0x08      /* bit3：事务使能（低=进行中） */
#define EXP_B_CLK     0x10      /* bit4：时钟 */
#define EXP_B_DAT     0x20      /* bit5：数据（双向） */

/* ---- 其余端口的锁存（不是"读回写入值"，是把每条指令的真实 RMW 语义补齐） ---- */
#define EXP_PORT08    0x08
#define EXP_PORT0B    0x0B
#define EXP_PORT0C    0x0C
#define EXP_PORT0F    0x0F

struct D300Expeed {
    SysBusDevice parent_obj;

    MemoryRegion iomem;

    /* 通道 A 总线状态 */
    bool cs;
    bool clk;
    bool dout;                  /* 主机驱动的 DATA（粘滞） */
    bool din;                   /* 器件驱动的 DATA */

    /* 通道 A 收：命令/载荷相位 */
    bool collect;
    uint8_t shift;
    unsigned nbits;
    bool have_payload;
    uint8_t cmd_reg;            /* 当前写命令的寄存器号 */
    /*
     * 帧开始时（CS 拉低）的 PC。日志里要的是"谁发起了这次事务"，
     * 而 finish_byte 时的 pc 一定落在 0x19EF2A 那个移位循环里 —— 没用。
     */
    uint32_t frame_pc;

    /* 通道 A 发：读命令的应答位 */
    uint8_t tx[EXP_TX_MAX];
    unsigned tx_len;
    unsigned tx_pos;

    /* 通道 B */
    bool b_en;
    bool b_clk;
    bool b_dout;                /* 主机写的 bit5 */
    bool b_din;                 /* 器件驱动的 bit5 */
    uint8_t b_other;            /* bit3/4/5 之外被写进来的位 */
    uint32_t b_shift;           /* 帧内已收的位（最多 32，够 16 位字+整字节） */
    unsigned b_nbits;           /* 当前帧已收位数 */
    unsigned b_frame;           /* 帧号 */
    uint16_t b_reply;           /* 器件侧应答（可选） */
    bool b_reply_valid;
    unsigned b_reply_pos;

    /* 端口锁存：0x7000_0000..0x7000_000F 的字节影子（大端：偶地址是高字节） */
    uint8_t lat[16];

    /* 统计 */
    uint32_t cmd_count;
    uint32_t read_cmds;
    uint32_t write_cmds;
    uint32_t bits_in;
    uint32_t bits_out;
    uint32_t b_frames;
    uint32_t b_bits;
    uint32_t b_rx_samples;
    bool log_all;
    bool port_log;              /* D300_EXPEED_PORTLOG=1：逐字节端口读写日志 */
    /*
     * 端口锁存/B 总线的读回是否生效。默认 **关**：A/B（expeed_ab.sh）实测，
     * 读回 +0x08/+0x0C/+0x0D 的锁存值会让固件走到另一条路（PC 9404→5282、
     * 派发 391→143、池初始化 900→0）。所以建模代码保留，但必须显式打开：
     *   D300_EXPEED_PORTS=1
     * 这样"设备默认行为中立"这条纪律不被破坏。
     */
    bool ports_on;
    bool bus_other_on;          /* D300_EXPEED_BUS_OTHER=1：+0A 除 CLK/DATA 外的位也锁存 */
    uint8_t bus_other;

    /*
     * 应答表（expeed-replay 属性，可选）：把真机抓到的读应答回放进模型。
     * 文件是文本，每行 `寄存器号 字节0 字节1 …`（十六进制，最多 EXP_READ_LEN 个），
     * 例如：  6 A5 00 00 00 00
     * 没有对应行的寄存器仍然回 0（当前默认行为）。
     */
    char *replay_file;
    uint8_t replay[128][EXP_READ_LEN];
    bool replay_has[128];
};

static uint64_t expeed_read(void *opaque, hwaddr off, unsigned size)
{
    D300Expeed *s = opaque;
    uint64_t v;

    if (off >= 0x10) {
        return 0;
    }
    switch (off) {
    case EXP_BUS_OFF:
        v = (uint64_t)((s->clk ? EXP_CLK_BIT : 0) |
                       (s->din ? EXP_DAT_BIT : 0) |
                       (s->bus_other_on ? s->bus_other : 0));
        break;
    case EXP_CS_OFF:
        v = s->cs ? EXP_CS_BIT : 0;
        break;
    case EXP_B_OFF:
        /*
         * 读侧 = 主机能看到的总线状态：使能 + 时钟 + 数据位。
         * DATA(bit5) 是双向引脚：主机自己写的 b_dout 也必须回读，否则
         * 固件的字节 RMW（0x12613E bandl / 0x12614E borh / 0x12615A borh）
         * 会在下一笔读-改-写里把 DATA 冲掉（bit5 变成 b_din=0）。
         */
        if (!s->ports_on) {
            v = 0;
        } else {
            v = (uint64_t)((s->b_en ? EXP_B_EN : 0) |
                           (s->b_clk ? EXP_B_CLK : 0) |
                           ((s->b_din || s->b_dout) ? EXP_B_DAT : 0) |
                           s->b_other);
        }
        break;
    default:
        /*
         * 其余端口字节：bit7（+0x0C）是固件的输入位（0x1391A4 等读它），
         * 写入时已屏蔽为 0。+0x08/+0x09 是一个 16 位端口的两个字节
         * （0x178CD6 用 lduh 读 +0x08）；QEMU 已把 2/4 字节访问按大端
         * 拆成字节回调，这里只要按地址返回对应字节即可。
         */
        v = s->ports_on ? s->lat[off] : 0;
        break;
    }
    if (s->port_log) {
        qemu_log_mask(LOG_UNIMP, "FR-EXPEED-PORT: R +%02x = 0x%02x size=%u\n",
                      (unsigned)off, (unsigned)(v & 0xFF), size);
    }
    return v;
}

/* ------------------------------------------------------------------ 通道 A */

static void expeed_begin_frame(D300Expeed *s)
{
    if (s->tx_pos < s->tx_len) {
        return;                 /* 应答还没发完：这个窗口是数据相位，继续发 */
    }
    s->shift = 0;
    s->nbits = 0;
    s->have_payload = false;
    s->collect = true;
    s->frame_pc = expeed_pc();   /* 这一帧的发起者 */
}

static void expeed_finish_byte(D300Expeed *s, uint8_t b)
{
    s->shift = 0;
    s->nbits = 0;

    if (s->have_payload) {
        s->have_payload = false;
        s->collect = false;
        s->cmd_count++;
        s->write_cmds++;
        if (s->log_all || s->cmd_count <= EXP_CMD_LOG ||
            (s->cmd_count % 64) == 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-EXPEED: 写命令 reg=%u 载荷=0x%02X（第 %u 条） pc=%08x\n",
                          s->cmd_reg, b, s->cmd_count, s->frame_pc);
        }
        return;
    }

    if (b & EXP_READ_FLAG) {
        unsigned reg = b & 0x7F;
        unsigned i;

        s->read_cmds++;
        s->cmd_count++;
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
                          "FR-EXPEED: 读命令 reg=%u（第 %u 条，应答 %u 字节%s） pc=%08x\n",
                          reg, s->cmd_count, EXP_READ_LEN,
                          (reg < 128 && s->replay_has[reg]) ? "，来自 replay" : "全 0",
                          s->frame_pc);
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

/* ------------------------------------------------------------------ 通道 B */

static void expeed_b_frame_end(D300Expeed *s)
{
    if (s->b_nbits == 0) {
        return;                 /* 空脉冲帧（0x1260DC 的上电时序） */
    }
    s->b_frames++;
    qemu_log_mask(LOG_UNIMP,
                  "FR-EXPEED-B: 帧 %u 结束，%u 位 = 0x%0*X\n",
                  s->b_frame, s->b_nbits,
                  (s->b_nbits + 3) / 4, s->b_shift);
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-EXPEED-B: （累计 %u 帧 / %u 位）\n",
                      s->b_frames, s->b_bits);
    }
    s->b_frame++;
    s->b_shift = 0;
    s->b_nbits = 0;
    s->b_reply_pos = 0;
}

static void expeed_b_clk_rise(D300Expeed *s)
{
    unsigned bit;

    /* 调用方已保证当前 EN=0（事务窗口内）；这里只做移位/应答。 */
    /*
     * 主机视角先按"它在驱动"解码（这是本项目最关心的方向：
     * 0x14CBDE 把 38 个半字推给显示控制器）。器件侧应答只在
     * `D300_EXPEED_B_REPLY` 给了值时才参与驱动。
     */
    bit = s->b_dout ? 1u : 0u;
    s->b_shift = (s->b_shift << 1) | bit;
    s->b_bits++;
    s->b_nbits++;
    if ((s->b_nbits % 8) == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-EXPEED-B: 帧 %u 第 %u 字节 = 0x%02X\n",
                      s->b_frame, s->b_nbits / 8,
                      (unsigned)(s->b_shift & 0xFF));
    }
    if (s->b_nbits >= 32) {
        s->b_shift = 0;
        s->b_nbits = 0;
    }

    /* 器件侧：把应答位摆到 bit5（默认 0） */
    if (s->b_reply_valid && s->b_reply_pos < 16) {
        s->b_din = (s->b_reply >> (15 - s->b_reply_pos)) & 1;
        s->b_reply_pos++;
    } else {
        s->b_din = false;
    }
}

/* ------------------------------------------------------------------ 总线 */

static void expeed_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Expeed *s = opaque;
    uint8_t b = (uint8_t)(val & 0xFF);

    if (off >= 0x10) {
        return;
    }
    if (s->port_log) {
        qemu_log_mask(LOG_UNIMP, "FR-EXPEED-PORT: W +%02x = 0x%02x size=%u\n",
                      (unsigned)off, b, size);
    }
    switch (off) {
    case EXP_CS_OFF: {
        bool cs = (b & EXP_CS_BIT) != 0;

        if (cs && !s->cs) {
            expeed_begin_frame(s);
        }
        s->cs = cs;
        return;
    }
    case EXP_BUS_OFF: {
        bool clk = (b & EXP_CLK_BIT) != 0;

        if (s->bus_other_on) {
            s->bus_other = (uint8_t)(b & ~(EXP_CLK_BIT | EXP_DAT_BIT));
        }

        /*
         * DATA 粘滞（dev_expeed.py 的 V27 结论）：置 1 看 bit2，(CLK|DATA) 全 0
         * 才清 0；只写 CLK 位时 DATA 保持不变。
         */
        if (b & EXP_DAT_BIT) {
            s->dout = true;
        } else if ((b & (EXP_CLK_BIT | EXP_DAT_BIT)) == 0) {
            s->dout = false;
        }
        if (clk && !s->clk) {
            expeed_on_clk_rise(s);
        }
        s->clk = clk;
        return;
    }
    case EXP_PORT0C:
        /*
         * bit7 是固件的**输入**位（0x1391A4 ldub; lsr #7 读它再查表 0x1C0244），
         * 写入的 bit7 不保留，读回恒 0。
         */
        s->lat[off] = (uint8_t)(b & 0x7F);
        return;
    case EXP_B_OFF: {
        bool en = (b & EXP_B_EN) != 0;
        bool clk = (b & EXP_B_CLK) != 0;
        bool old_en = s->b_en;
        bool old_clk = s->b_clk;

        s->b_dout = (b & EXP_B_DAT) != 0;
        s->b_other = (uint8_t)(b & ~(EXP_B_EN | EXP_B_CLK | EXP_B_DAT));

        if (!en && old_en) {
            /* 使能下降沿：新一帧开始（EN 低=事务进行中） */
            s->b_shift = 0;
            s->b_nbits = 0;
            s->b_reply_pos = 0;
        }
        /*
         * 时钟只在**新 EN=0（事务窗口内）**采样。旧判定放在 clk_rise 里写
         * `if (!s->b_en) return`，与「EN 低=进行中」正好相反 —— 整个位循环里
         * b_en=false，结果一位都采不到；而且 boot 的 16 位写（0x31FA）同时把
         * CLK/EN 拉高时也不该算第一拍。
         */
        if (clk && !old_clk && !en) {
            expeed_b_clk_rise(s);
        }
        if (en && !old_en) {
            /* 上升沿：一帧结束（0 位则忽略） */
            expeed_b_frame_end(s);
        }
        s->b_en = en;
        s->b_clk = clk;
        return;
    }
    default:
        s->lat[off] = b;
        return;
    }
}

static const MemoryRegionOps expeed_ops = {
    .read = expeed_read,
    .write = expeed_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    /*
     * impl 限 1 字节：QEMU 把固件的所有 2/4 字节访问（boot 的 8 条 sth、
     * 0x178CD6 的 lduh）按大端拆成逐字节回调。否则 off=0x0C 的 sth 0x31FA
     * 会拿整字 val 去取低位位，0x0D 的通道 B 拿到的是 0x31 而不是 0xFA；
     * off=0x08 的字节 RMW 也会把 16 位端口的另一半冲掉。
     */
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static void expeed_realize(DeviceState *dev, Error **errp)
{
    D300Expeed *s = D300_EXPEED(dev);
    const char *lg = getenv("D300_EXPEED_LOG");
    const char *pl = getenv("D300_EXPEED_PORTLOG");
    const char *br = getenv("D300_EXPEED_B_REPLY");
    const char *po = getenv("D300_EXPEED_PORTS");

    s->log_all = lg != NULL && *lg != '\0' && *lg != '0';
    s->port_log = pl != NULL && *pl != '\0' && *pl != '0';
    s->ports_on = po != NULL && *po != '\0' && *po != '0';
    s->bus_other_on = d300_env_on("D300_EXPEED_BUS_OTHER");

    if (br != NULL && *br != '\0') {
        s->b_reply = (uint16_t)strtoul(br, NULL, 16);
        s->b_reply_valid = true;
    }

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
                  "FR-EXPEED: %08x 已建模（端口读回=%s；A: CS=+02.2 / CLK=+0a.1 / DATA=+0a.2，"
                  "reg|0x80，LSB 先；B: EN=+0d.3 / CLK=+0d.4 / DATA=+0d.5，MSB 先）\n",
                  (unsigned)D300_EXPEED_BASE, s->ports_on ? "on" : "off");
}

static Property expeed_props[] = {
    DEFINE_PROP_STRING("replay", D300Expeed, replay_file),
    DEFINE_PROP_END_OF_LIST(),
};

/* 复位：清运行态/影子/统计，保留 realize 从环境变量解析的开关与 replay 表 */
static void expeed_reset(DeviceState *dev)
{
    D300Expeed *s = D300_EXPEED(dev);
    bool dirty = s->cs || s->clk || s->dout || s->din || s->b_en ||
                 s->b_clk || s->b_dout || s->b_din || s->b_other ||
                 s->bus_other ||
                 s->collect || s->have_payload || s->nbits || s->b_nbits ||
                 s->cmd_count || s->read_cmds || s->write_cmds ||
                 s->bits_in || s->bits_out || s->b_frames || s->b_bits ||
                 s->b_frame || s->frame_pc || s->cmd_reg || s->tx_len ||
                 s->tx_pos;
    unsigned i;

    for (i = 0; i < 16; i++) {
        if (s->lat[i]) {
            dirty = true;
        }
    }

    s->cs = false;
    s->clk = false;
    s->dout = false;
    s->din = false;
    s->collect = false;
    s->shift = 0;
    s->nbits = 0;
    s->have_payload = false;
    s->cmd_reg = 0;
    s->frame_pc = 0;
    memset(s->tx, 0, sizeof(s->tx));
    s->tx_len = 0;
    s->tx_pos = 0;

    s->b_en = false;
    s->b_clk = false;
    s->b_dout = false;
    s->b_din = false;
    s->b_other = 0;
    s->bus_other = 0;
    s->b_shift = 0;
    s->b_nbits = 0;
    s->b_frame = 0;
    s->b_reply_pos = 0;

    memset(s->lat, 0, sizeof(s->lat));
    s->cmd_count = 0;
    s->read_cmds = 0;
    s->write_cmds = 0;
    s->bits_in = 0;
    s->bits_out = 0;
    s->b_frames = 0;
    s->b_bits = 0;
    s->b_rx_samples = 0;

    if (dirty) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-EXPEED: reset（运行态/端口影子/统计归零，ports_on=%s）\n",
                      s->ports_on ? "on" : "off");
    }
}

static void expeed_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    device_class_set_props(dc, expeed_props);
    dc->realize = expeed_realize;
    dc->reset = expeed_reset;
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
