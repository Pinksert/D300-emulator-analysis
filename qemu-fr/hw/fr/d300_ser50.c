/*
 * D300 板级：0x50000000 三通道位串行口（EXPEED 方向）
 *
 * 为什么需要它：QEMU 早先**完全没有**这块地址，固件往 0x50000000 的每一笔写
 * 都落到 unassigned（`Invalid write ... rejected`）。frbox 侧有 `dev_ctrl50`
 * 模型（V45 逐寄存器拆过），所以 QEMU 这边的读回值与 oracle 不一致 ——
 * 只是一直没被 35 字段的快照抓到而已。
 *
 * 本文件按 `emu/frbox/dev_ctrl50.py` 逐条对齐：
 *
 *   0x0000–0x000E  全局配置（boot 写 0x0001 / 0x7377 / 0x3C37 / 0x2000 …）
 *   +0x100/+0x200/+0x300  三通道，步长 0x100
 *       +04  配置 / 状态（读：bit1、bit6 由器件驱动，默认 0）
 *       +05  数据：bit3 = 出（CPU→器件）、bit1 = 入（器件→CPU）
 *       +06  时钟：bit1 = CLK；bit2 = 传输使能
 *
 * 位映射来自固件反汇编（不是猜的）：
 *   TX 0x125812 用 borl #0x8 写 +05（bit3 = 数据）、borh #0x2 作用于 +05 半字
 *   → 字节 +06 bit1（CLK）；RX 0x12588A 用 btstl #0x2 读 +05 bit1（数据入）。
 *   早先按 "+05 bit5 = CLK" 建模，永远等不到上升沿 —— 实测 0 帧。
 *
 * 位串行口径（与 frbox 一致，来自固件 0x125812 那段循环）：
 *   CS 拉高后的**第一个** CLK 上升沿是起始位，不计数据；之后 16 个上升沿
 *   按 MSB-first 拼成一个 16 位字。整场实测只发过 1 个字（0x2000，
 *   第 292,909 步，display init 里），所以这里以"记录 + 可观测"为主。
 *
 * 握手位（TXE/RXNE/BSY）：frbox 默认把状态位恒置 0，固件也不轮询它们；
 * 为了不改变 35 字段基线，这里同样默认 0，只把 `handshake` 作为可选行为
 * （见 d300_ser50_set_handshake），打开后才在 +05 的 bit6/bit7 上反映
 * "发送空/收到新字"。默认关闭 = 与 oracle 逐位一致。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "cpu.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "exec/address-spaces.h"
#include "exec/memattrs.h"
#include "sysemu/reset.h"

#include "d300_ser50.h"
#include "d300_env.h"

#define SER50_SIZE      0x400
#define SER50_CH_BASE   0x100
#define SER50_CH_STRIDE 0x100
#define SER50_CH_COUNT  3

#define R_RDY  0x01
#define R_CFG  0x04
#define R_SER  0x05     /* bit3 = 数据出，bit1 = 数据入，bit5 = CLK（实测） */
#define R_CS   0x06     /* bit2 = 片选 */
#define R_STS7 0x07     /* bit7 = "这一路有事件"（vec 0x17 用，§54.1） */
#define R_STS4 0x04     /* bit4/bit5：vec 0x1E / 0x1F 的门槛（§55.1） */
#define R_STS0 0x00     /* 任务 21 0x1A36DA 的就绪判据：((x>>2)&3)==3（§85） */

#define DATA_OUT_BIT 0x08
#define DATA_IN_BIT  0x02
#define CLK_BIT      0x20
#define CS_BIT       0x04
#define RDY_BIT      0x01

/* 发(0x125812)/收(0x12588A) 两个例程都在开头写 [0x50000014] = 0x14 */
#define TXN_START    0x14
/*
 * 另一支发送例程（0x125500）用的不是"写偏移 0x14"，而是**把值 0x14 写到
 * 偏移 0x305**，收尾写 0x3C。两者语义一样、落点不同，见
 * docs/realos-dispatch.md §22。
 *
 * TXN_START 的判据当年是照"绝对地址 0x50000014"记的，对这支例程永不命中；
 * 实测那一帧能成纯属 CS 上升顺带触发（§22.2）。这里加一个 env 开关做 A/B，
 * **不默认打开** —— 硬件到底是"CS 上升"还是"写值 0x14"开事务，还没定。
 *
 *   D300_SER50_TXNBYVAL=1  → 另外把「0x305 写值 0x14」也当成事务起点
 */
#define TXN_CMD_OFF   0x305
#define TXN_START_VAL 0x14
#define TXN_END_VAL   0x3C
#define CFG_STATUS 0x42
#define SER_STATUS 0xC0
#define BITS_PER_WORD 16

/* 握手位（可选）：+05 的 bit6 = RXNE（收到新字）、bit7 = TXE（可发下一字） */
#define HSK_RXNE 0x40
#define HSK_TXE  0x80

/*
 * ---- vec 0x2C 出口（默认关，D300_SER50_IRQ=1）----
 *
 * ISR 0x42E72 唯一读的门字节。全镜像只有 1 个读者（0x42E82 就是它自己）、
 * 0 个静态写点，所以这个值只能由设备给。见 results/analysis/ser_irq.md §2。
 */
#define SER50_EVT_ADDR 0x6B000034u
#define SER50_EVT_VEC  0x2C
/*
 * §97/§98：中断级别**必须小于 ILM** —— 仲裁判据是 `level >= ilm` 就跳过
 * （`helper.c:258-262`），数值越小优先级越高。
 *
 * 实测（1M 步，`D300_SER50_IRQ=1`）：
 *   level 0x00 / 0x04 / 0x08 → `受理中断 vec=0x2C` **1 次** ✓
 *   level 0x0E / 0x10 / 0x11 / 0x12 → **0 次**（全被 ILM 挡）
 * ⇒ ILM 落在 0x08–0x0E 之间。原来写 0x12（与 tick/evt 同级）是错的，
 *   一开就被挡，看起来像"中断没发出去"。0x08 是实测能通过的最大值。
 */
#define SER50_EVT_LVL  0x08

/*
 * ---- 0x50000104 bit4/bit5 边沿 → vec 0x1E/0x1F（默认关，STUB 刺激）----
 *
 * 固件事实（results/analysis/r3_b_flag6.md §2.1/§2.2，KNOWN_ISSUES §一.6）：
 *   vec 0x1E → ISR 0x12D710：跟踪 0x104 bit4(0x10)，上升沿锁存
 *     0x9F58C61C bit3(0x08)，sys_set_flg(5,0x04)；
 *   vec 0x1F → ISR 0x12D7E6：跟踪 0x104 bit5(0x20)，上升沿累加
 *     0x9F58C610，sys_set_flg(5,0x02)。
 *
 * 真机上把这两位拉起的外部智能体（EXPEED 应答 / 前端状态线）在模型内未建模；
 * 本模型唯一的边沿刺激是 env 武装的 QEMU 虚拟时钟定时器（STUB），不是自然
 * 启动事件。默认关时下面这套字段不参与读回/中断，基线逐位不变。
 *
 * 边界（本轮实测确认）：gdbstub/helper 对 MMIO 的写走 address_space_write_rom，
 * 只取访问宽度、**不回调设备 ops->write**，所以 poke/guest 写 0x104 触发不了
 * 本设备；边沿只能由模型内定时器翻转。ISR 次级判据（C61C bit5/bit7、C747、
 * C610 等）仍未由器件侧写出来，本轮不声称 flag6 已被置位/任务已被唤醒。
 */
#define SER50_STS104_BIT4 0x10
#define SER50_STS104_BIT5 0x20
#define SER50_EDGE_VEC_1E 0x1E
#define SER50_EDGE_VEC_1F 0x1F
#define SER50_EDGE_LVL    0x08

static uint8_t ser50_env_u8(const char *name, uint8_t dflt)
{
    const char *v = getenv(name);

    if (v == NULL || *v == '\0') {
        return dflt;
    }
    return (uint8_t)strtoul(v, NULL, 0);
}

/* 临时调试：D300_SER50_TRACE=1 时逐字节打印写/读（定位位映射用） */
static int ser50_txn_by_val(void)
{
    static int cached = -1;

    if (cached < 0) {
        const char *e = getenv("D300_SER50_TXNBYVAL");

        cached = (e && *e && *e != '0');
    }
    return cached;
}

static int ser50_trace_enabled(void)
{
    static int cached = -1;

    if (cached < 0) {
        const char *e = getenv("D300_SER50_TRACE");

        cached = (e && *e && *e != '0');
    }
    return cached;
}

static int ser50_channel(hwaddr off)
{
    if (off >= SER50_CH_BASE &&
        off < SER50_CH_BASE + SER50_CH_STRIDE * SER50_CH_COUNT) {
        return (off - SER50_CH_BASE) / SER50_CH_STRIDE;
    }
    return -1;
}

/*
 * ---- 波特率位时序模型（D300_SER50_BAUD=1 才启用；默认关）----
 *
 * 口径与证据边界见 d300_ser50.h 字段注释：bit 周期是模型旋钮（STUB/SPEC），
 * 不代表真机硅级波形/电气特性。默认关时下面的定时器不武装、状态位不进读回。
 */
static uint64_t ser50_env_u64(const char *name, uint64_t dflt)
{
    const char *v = getenv(name);

    if (v == NULL || *v == '\0') {
        return dflt;
    }
    return strtoull(v, NULL, 0);
}

static void ser50_timing_start(D300Ser50State *s, int ch)
{
    int64_t now;

    if (!s->timing_on) {
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    s->frame_start_ns[ch] = now;
    s->frame_end_ns[ch] = 0;
    s->frame_edges[ch] = 0;
    s->tx_bits_sent[ch] = 0;
    s->rx_samples[ch] = 0;
    s->stall_latched[ch] = 0;
    s->last_edge_ns[ch] = 0;
    s->last_edge_period_ns[ch] = 0;
    if (s->reply_on) {
        s->tx_busy[ch] = 1;
        s->tx_empty[ch] = 0;
        s->tx_busy_edges[ch]++;
        timer_mod(s->timing[ch].stall_timer,
                  now + (int64_t)s->stall_bits * (int64_t)s->bit_period_ns);
        qemu_log_mask(LOG_UNIMP,
                      "FR-SER50-T ch%d BUSY start_ns=%" PRId64 " bits=0\n",
                      ch, now);
    }
}

static void ser50_timing_edge(D300Ser50State *s, int ch)
{
    int64_t now;

    if (!s->timing_on) {
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    if (s->last_edge_ns[ch] != 0) {
        s->last_edge_period_ns[ch] = (uint64_t)(now - s->last_edge_ns[ch]);
    }
    s->last_edge_ns[ch] = now;
    s->frame_edges[ch]++;
}

/* 客户机方向一帧收完：撤掉停滞看门狗 */
static void ser50_timing_frame_done(D300Ser50State *s, int ch)
{
    if (!s->timing_on) {
        return;
    }
    timer_del(s->timing[ch].stall_timer);
}

/* 应答字移出一位（设备→CPU；沿客户机 CLK 上升沿走，与既有应答流一致） */
static void ser50_timing_reply_bit(D300Ser50State *s, int ch)
{
    if (!s->timing_on) {
        return;
    }
    s->tx_bits_sent[ch]++;
}

/* 应答字整字移完：busy → empty 边沿，撤看门狗，记帧完成时刻 */
static void ser50_timing_reply_done(D300Ser50State *s, int ch)
{
    int64_t now;

    if (!s->timing_on) {
        return;
    }
    timer_del(s->timing[ch].stall_timer);
    if (!s->tx_busy[ch]) {
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    s->frame_end_ns[ch] = now;
    s->tx_busy[ch] = 0;
    s->tx_empty[ch] = 1;
    s->tx_empty_edges[ch]++;
    qemu_log_mask(LOG_UNIMP,
                  "FR-SER50-T ch%d EMPTY start_ns=%" PRId64 " end_ns=%" PRId64
                  " dur_ns=%" PRId64 " bits=%u edges=%" PRIu64 "\n",
                  ch, s->frame_start_ns[ch], now,
                  now - s->frame_start_ns[ch],
                  s->tx_bits_sent[ch], s->frame_edges[ch]);
}

static void ser50_stall_timer_cb(void *opaque)
{
    D300Ser50Timing *t = opaque;
    D300Ser50State *s = t->s;
    int ch = t->ch;

    if (!s->tx_busy[ch]) {
        return;
    }
    s->stall_errors[ch]++;
    s->stall_latched[ch] = 1;
    qemu_log_mask(LOG_UNIMP,
                  "FR-SER50-T ch%d STALL errors=%" PRIu64 " bits=%u\n",
                  ch, s->stall_errors[ch], s->tx_bits_sent[ch]);
}

static void ser50_new_txn(D300Ser50State *s, int ch)
{
    /*
     * 只复位位引擎状态；**不动 s->cs[ch]**：它是 +06 的引脚锁存（与
     * regs[0x106] 同步），不是事务状态。事务起点若来自 CS 上升沿，调用者
     * 随后会写 cs[ch]=1；若来自 TXN_START/TXNBYVAL，清掉 cs 反而会让紧随
     * 其后的 CS=1 再触发一次 new_txn。Oracle dev_ctrl50 也没有独立 cs 字段。
     */
    s->clk[ch] = 0;
    s->shift[ch] = 0;
    s->nbits[ch] = 0;
    s->armed[ch] = true;
    s->start_pending[ch] = true;   /* 片选后第一个上升沿是起始位 */
    s->rx_bit = 0;
    s->rx_shift = s->reply_on ? s->reply[s->reply_pos] : 0;
    ser50_timing_start(s, ch);
}

/*
 * 一帧收完 = 该通道真的有一笔事件（位串行口里唯一的"事件"定义）。
 *
 * 只在该位 0→1 的那一次请求中断。理由：fr_request_irq 本身就是"锁存"的，
 * 重复请求同一向量只会让 ISR 在每次 reti 之后重跑一遍；而 0x6B000034 的位
 * 是"取走即清"（见 ser50_evt_read），重跑也读不到东西。
 *
 * D300_SER50_IRQ 没开时这里只写 evt_latch，不建映射、不发中断 —— 客户机
 * 读 0x6B000034 仍然落未映射区，35/35 基线不受影响。
 */
static void ser50_post_event(D300Ser50State *s, int ch)
{
    uint8_t bit = (uint8_t)(1u << ch);

    if (s->evt_latch & bit) {
        return;                 /* 上一笔还没被取走：不重复请求 */
    }
    s->evt_latch |= bit;
    if (!s->irq_on) {
        return;
    }
    s->irq_count++;
    qemu_log_mask(LOG_UNIMP,
                  "FR-SER50: ch%d 事件 → 锁存 u8[0x%08X] |= 0x%02X（现 0x%02X），"
                  "请求 vec 0x%02X 级 0x%02X（第 %u 次）\n",
                  ch, SER50_EVT_ADDR, bit, s->evt_latch,
                  s->irq_vec, s->irq_level, s->irq_count);
    if (s->env) {
        fr_request_irq(s->env, s->irq_vec, s->irq_level);
    }
}

/*
 * 0x50000104 bit4/bit5 边沿 → vec 0x1E/0x1F。
 *
 * 0→1（上升沿）：fr_request_irq 对应向量；1→0（下降沿）：fr_cancel_irq 撤销。
 * 与 ser50_post_event 同一口径：fr_request_irq 本身按向量锁存，重复请求只会让
 * ISR 在每次 reti 后重跑；这里只在电平变化的那一次动作。
 *
 * s->edge_irq_on 为假时只记录模型电平，不碰 CPUState、不发中断 —— 默认基线不变。
 */
static void ser50_edge_update(D300Ser50State *s, uint8_t new_level)
{
    uint8_t mask = SER50_STS104_BIT4 | SER50_STS104_BIT5;
    uint8_t old = s->edge_level;
    uint8_t changed = old ^ (new_level & mask);

    if (!changed) {
        return;
    }
    s->edge_level = new_level & mask;

    if (!s->edge_irq_on) {
        return;
    }

    if (changed & SER50_STS104_BIT4) {
        bool rising = !!(s->edge_level & SER50_STS104_BIT4);

        if (rising) {
            s->edge_pend_1e = true;
            s->edge_irq_count_1e++;
            qemu_log_mask(LOG_UNIMP,
                          "FR-SER50-EDGE: bit4(0x10) 0→1 → 请求 vec 0x%02X "
                          "级 0x%02X（第 %u 次）\n",
                          SER50_EDGE_VEC_1E, s->edge_lvl, s->edge_irq_count_1e);
            if (s->env) {
                fr_request_irq(s->env, SER50_EDGE_VEC_1E, s->edge_lvl);
            }
        } else {
            s->edge_pend_1e = false;
            qemu_log_mask(LOG_UNIMP,
                          "FR-SER50-EDGE: bit4(0x10) 1→0 → 撤销 vec 0x%02X\n",
                          SER50_EDGE_VEC_1E);
            if (s->env) {
                fr_cancel_irq(s->env, SER50_EDGE_VEC_1E);
            }
        }
    }

    if (changed & SER50_STS104_BIT5) {
        bool rising = !!(s->edge_level & SER50_STS104_BIT5);

        if (rising) {
            s->edge_pend_1f = true;
            s->edge_irq_count_1f++;
            qemu_log_mask(LOG_UNIMP,
                          "FR-SER50-EDGE: bit5(0x20) 0→1 → 请求 vec 0x%02X "
                          "级 0x%02X（第 %u 次）\n",
                          SER50_EDGE_VEC_1F, s->edge_lvl, s->edge_irq_count_1f);
            if (s->env) {
                fr_request_irq(s->env, SER50_EDGE_VEC_1F, s->edge_lvl);
            }
        } else {
            s->edge_pend_1f = false;
            qemu_log_mask(LOG_UNIMP,
                          "FR-SER50-EDGE: bit5(0x20) 1→0 → 撤销 vec 0x%02X\n",
                          SER50_EDGE_VEC_1F);
            if (s->env) {
                fr_cancel_irq(s->env, SER50_EDGE_VEC_1F);
            }
        }
    }
}

/*
 * 模型边沿定时器（STUB 刺激源）：一次性触发 —— 到点把 edge_bit 选定位翻转一次，
 * 由 ser50_edge_update 判 0→1 / 1→0；回调里**不**自我重装。真机侧的事件源未
 * 建模，见文件头注释边界。一个 boot 只给一次刺激，不模拟周期性外部事件。
 */
static void ser50_edge_timer_cb(void *opaque)
{
    D300Ser50State *s = opaque;

    if (!s->edge_period_ns || !s->edge_bit) {
        return;
    }
    ser50_edge_update(s, s->edge_level ^ s->edge_bit);
}

/*
 * 时钟上升沿做两件事：
 *   1. 把应答字当前位摆到数据输入线（+05 bit1）—— CPU 拉高 CLK 之后立刻读它，
 *      所以必须在这里先摆好；
 *   2. 采样数据输出线（+05 bit3），MSB-first 拼 16 位。
 * 两个方向共用同一组时钟，所以一次上升沿既推应答也收命令。
 */
static void ser50_clock_rise(D300Ser50State *s, int ch)
{
    hwaddr data_off = SER50_CH_BASE + ch * SER50_CH_STRIDE + R_SER;

    s->clocks[ch]++;
    ser50_timing_edge(s, ch);

    if (s->reply_on && s->n_reply) {
        if (s->rx_shift & 0x8000) {
            s->regs[data_off] |= DATA_IN_BIT;
        } else {
            s->regs[data_off] &= ~DATA_IN_BIT;
        }
        s->rx_samples[ch]++;
        ser50_timing_reply_bit(s, ch);
        s->rx_shift = (uint16_t)(s->rx_shift << 1);
        if (++s->rx_bit >= BITS_PER_WORD) {
            uint16_t sent = s->rx_shift;

            s->rx_bit = 0;
            s->replies++;
            s->reply_pos = (s->reply_pos + 1) % s->n_reply;
            s->rx_shift = s->reply[s->reply_pos];
            ser50_timing_reply_done(s, ch);
            qemu_log_mask(LOG_UNIMP, "FR-SER50: ch%d 应答完一轮（第 %"
                          PRIu64 " 次，收尾移位 0x%04X）\n", ch, s->replies, sent);
        }
    }

    if (ser50_trace_enabled()) {
        /*
         * 逐位日志：每次上升沿采到什么都记下来。
         * 用来判定帧对齐 —— 多一个前导 0 就会让 0x2000 变成 0x1000，
         * 光看最终字分不出是"前导多采"还是"MSB 漏采"，必须看序列。
         */
        qemu_log_mask(LOG_UNIMP,
                      "FR-SER50-B ch%d n=%-2d clk#%-3" PRIu64
                      " ser=0x%02X data=%d armed=%d cs=%d\n",
                      ch, s->nbits[ch], s->clocks[ch], s->regs[data_off],
                      !!(s->regs[data_off] & DATA_OUT_BIT),
                      (int)s->armed[ch], s->cs[ch]);
    }

    if (!s->armed[ch]) {
        return;
    }

    /*
     * 起始位：片选后第一个上升沿不算数据。
     * 实测（FR-SER50-B 逐位日志）：一次事务共 17 个上升沿 ——
     *   clk#1 = 起始位（DATA 尚未建立，恒 0）
     *   clk#2..#17 = b15..b0
     * 早先把起始位也采进来，整个字右移一位，0x2000 被解成 0x1000。
     */
    if (s->start_pending[ch]) {
        s->start_pending[ch] = false;
        s->start_bits[ch]++;
        if (s->regs[data_off] & DATA_OUT_BIT) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "FR-SER50: ch%d 起始位为 1（DATA=0x%02X）\n",
                          ch, s->regs[data_off]);
        }
        return;
    }

    s->shift[ch] = (uint16_t)((s->shift[ch] << 1) |
                              !!(s->regs[data_off] & DATA_OUT_BIT));
    if (++s->nbits[ch] >= BITS_PER_WORD) {
        uint16_t word = s->shift[ch];

        s->frames[ch]++;
        ser50_timing_frame_done(s, ch);
        ser50_post_event(s, ch);    /* vec 0x2C：锁存 + 请求（默认关） */
        s->last_frame[ch] = word;
        s->txe[ch] = 0;
        s->rxne[ch] = 1;
        qemu_log_mask(LOG_UNIMP,
                      "FR-SER50: ch%d 收到 16 位字 0x%04X"
                      "（第 %" PRIu64 " 帧，累计 %" PRIu64 " 时钟）\n",
                      ch, word, s->frames[ch], s->clocks[ch]);
        s->shift[ch] = 0;
        s->nbits[ch] = 0;
    }
}

static void ser50_write_byte(D300Ser50State *s, hwaddr off, uint8_t b)
{
    int ch = ser50_channel(off);
    int local = ch < 0 ? -1 : (int)((off - SER50_CH_BASE) % SER50_CH_STRIDE);

    if (off == TXN_START) {
        int i;

        for (i = 0; i < SER50_CH_COUNT; i++) {
            ser50_new_txn(s, i);
        }
        s->regs[off] = b;
        return;
    }

    /*
     * 另一支发送例程的"写值开事务"（env 开关，见 TXN_CMD_OFF 的注释）。
     * 只认 0x14；0x3C 是收尾，落到下面按普通寄存器存掉即可。
     */
    if (ser50_txn_by_val() && off == TXN_CMD_OFF && b == TXN_START_VAL) {
        int i;

        for (i = 0; i < SER50_CH_COUNT; i++) {
            ser50_new_txn(s, i);
        }
        s->regs[off] = b;
        qemu_log_mask(LOG_UNIMP,
                      "FR-SER50: 按值开事务（[0x%03X]=0x14）\n", (unsigned)off);
        return;
    }

    if (ch >= 0 && local == R_CS) {
        int cs = !!(b & CS_BIT);

        if (cs && !s->cs[ch]) {
            ser50_new_txn(s, ch);        /* 片选上升 = 新的一次传输 */
        }
        s->cs[ch] = cs;
        s->regs[off] = b;
        return;
    }

    if (ch >= 0 && local == R_SER) {
        int clk = !!(b & CLK_BIT);

        if (clk && !s->clk[ch]) {
            ser50_clock_rise(s, ch);     /* 里面会把器件应答位写进 regs[off] */
        }
        s->clk[ch] = clk;
        /*
         * 客户机这笔写只驱动它自己的位（数据出 bit3 / 时钟 bit5）；
         * **bit1(DATA_IN) 是器件驱动的输入位，必须保留**。
         * 旧实现直接 `regs[off] = b`，把 ser50_clock_rise() 刚写进去的应答位
         * 覆盖成 0 —— 固件 `btstl #0x2`（读 +05 bit1）恒 0，应答 100% 不可观测，
         * 而日志照打"应答完一轮"，是典型的"日志说发过、固件没收到"。
         */
        s->regs[off] = (uint8_t)((b & ~DATA_IN_BIT) |
                                 (s->regs[off] & DATA_IN_BIT));
        return;
    }

    s->regs[off] = b;
}

static uint64_t ser50_read_byte(D300Ser50State *s, hwaddr off)
{
    int ch = ser50_channel(off);
    int local = ch < 0 ? -1 : (int)((off - SER50_CH_BASE) % SER50_CH_STRIDE);

    if (off == R_RDY) {
        return (s->regs[off] & ~RDY_BIT) | s->status_rdy;
    }
    if (off == 0x107 && s->rdy7) {
        static int n;
        if (n++ < 6) {
            qemu_log_mask(LOG_UNIMP, "FR-SER50: 读 0x107 -> 0x%02x（rdy7=%d）\n",
                          (unsigned)((s->regs[off] & ~0x80u) |
                                     (s->rdy7 ? 0x80u : 0)), s->rdy7);
        }
    }
    if (ch >= 0 && local == R_STS4 && s->fw_dev) {
        uint8_t r = (s->regs[off] & ~s->sts104) | s->sts104;

        /*
         * D300_FW_DEV=1：固件升级收尾（SDRAM 例程 0x28143C..0x28147C）
         * 在 0x50000104 上等 bit6（0x40）与 0x7000000A bit4（0x10）握手：
         *   - 清 0x7000000A bit4 -> 等 0x50000104 bit6 == 1
         *   - 置 0x7000000A bit4 -> 等 0x50000104 bit6 == 0
         * 默认关闭保持既有闸门逐位一致（sts104==0 继续落到 R_CFG 分支）。
         */
        uint8_t gpio = address_space_ldub(&address_space_memory,
                                          0x7000000Au,
                                          MEMTXATTRS_UNSPECIFIED, NULL);
        if (!(gpio & 0x10)) {
            r |= 0x40;
        } else {
            r &= (uint8_t)~0x40;
        }
        return r;
    }
    if (ch >= 0 && local == R_STS4 && s->sts104) {
        return (s->regs[off] & ~s->sts104) | s->sts104;
    }
    /*
     * 边沿模型打开时：bit4/bit5 读回取自模型电平（edge_level），其余位维持
     * regs 影子 + sts104 / fw_dev 既有口径。edge_irq_on 默认 false，走不到这里。
     */
    if (ch >= 0 && local == R_STS4 && s->edge_irq_on) {
        uint8_t r = (s->regs[off] & ~s->sts104) | s->sts104;

        if (s->fw_dev) {
            uint8_t gpio = address_space_ldub(&address_space_memory,
                                              0x7000000Au,
                                              MEMTXATTRS_UNSPECIFIED, NULL);
            if (!(gpio & 0x10)) {
                r |= 0x40;
            } else {
                r &= (uint8_t)~0x40;
            }
        }
        r = (r & ~(SER50_STS104_BIT4 | SER50_STS104_BIT5)) |
            (s->edge_level & (SER50_STS104_BIT4 | SER50_STS104_BIT5));
        return r;
    }
    /*
     * §85：通道 +0x00 的"器件就绪位"。任务 21 的 0x1A36DA(ch) 判
     * ((u8[0x50000100] >> 2) & 3) == 3，为真才走"有事件"分支（0x15CBB2 就在那里）。
     * 固件从不写这个字节（静态只有读点），所以只能由模型驱动。
     */
    if (ch >= 0 && local == R_STS0 && s->sts100) {
        return (s->regs[off] & ~s->sts100) | s->sts100;
    }
    if (ch >= 0 && local == R_CFG) {
        return (s->regs[off] & ~CFG_STATUS) | s->status_cfg;
    }
    /*
     * btsth #0x8 是**字节**读 + 掩码 0x80（fr_bit_test：MO_UB + (u4<<4)&0xFF），
     * 所以这里是"0x50000107 这个字节的 bit7"，不是半字的 bit11。
     */
    /*
     * §85：同一个 +0x07 字节上有两个位要驱动 —— bit7（rdy7，vec 0x17 用）
     * 与 bit3（sts107，记录链 0x198686 `btstl #0x8` 的总闸）。
     * 必须**合并**成一次返回：早先写成两个独立 if，rdy7 那条先 return，
     * 把 bit3 永远挡住了（实测返回 0x92，bit3 恒 0，0x19878C 因此 0 次）。
     */
    if (ch >= 0 && local == R_STS7 && (s->rdy7 || s->sts107)) {
        uint8_t m = (s->rdy7 ? 0x80u : 0x00u) | s->sts107;
        static int n107;
        if (n107++ < 6) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-SER50: 读 0x%03x -> 0x%02x（rdy7=%d sts107=0x%02x）\n",
                          (unsigned)off,
                          (unsigned)((s->regs[off] & ~m) | m),
                          s->rdy7, s->sts107);
        }
        return (s->regs[off] & ~m) | m;
    }
    if (ch >= 0 && local == R_SER) {
        uint8_t v = (s->regs[off] & ~SER_STATUS) | s->status_cmd;

        if (s->handshake) {
            /* 只有打开握手时才驱动 bit6/bit7；默认与 oracle 一样恒 0 */
            v &= ~(HSK_RXNE | HSK_TXE);
            if (s->rxne[ch]) {
                v |= HSK_RXNE;
            }
            if (s->txe[ch]) {
                v |= HSK_TXE;
            }
        }
        if (s->timing_on) {
            /* 模型位（STUB）：bit2 = TX busy，bit4 = 停滞/超时锁存；默认关不进读回 */
            if (s->tx_busy[ch]) {
                v |= 0x02u;
            }
            if (s->stall_latched[ch]) {
                v |= 0x10u;
            }
        }
        return v;
    }
    return s->regs[off];
}

static uint64_t d300_ser50_read(void *opaque, hwaddr off, unsigned size)
{
    D300Ser50State *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off >= SER50_SIZE) {
        return 0;
    }
    if (size == 1) {
        return ser50_read_byte(s, off);
    }
    /* 多字节：按大端拼（与 frbox 的 read 口径一致） */
    for (i = 0; i < size; i++) {
        v = (v << 8) | (ser50_read_byte(s, off + i) & 0xFF);
    }
    return v;
}

static void d300_ser50_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    D300Ser50State *s = opaque;
    unsigned i;

    if (off >= SER50_SIZE) {
        return;
    }
    if (ser50_trace_enabled()) {
        /*
         * 带上 PC：找"到底是谁在写这个寄存器"最快的手段。
         * 反汇编只能给出候选，PC 才是证据（§22.4 的教训）。
         * env->pc 是 TB 起点，可能比这条指令略早，用来定位函数够了。
         */
        CPUState *cs = qemu_get_cpu(0);
        uint32_t pc0 = cs ? cpu_env(cs)->pc : 0;

        qemu_log_mask(LOG_UNIMP, "FR-SER50-W off=0x%03X val=0x%0*" PRIX64
                      " size=%u pc=0x%08x\n", (unsigned)off,
                      (int)(size * 2), val, size, pc0);
    }
    if (size == 1) {
        ser50_write_byte(s, off, val & 0xFF);
        return;
    }
    for (i = 0; i < size; i++) {
        ser50_write_byte(s, off + i, (val >> (8 * (size - 1 - i))) & 0xFF);
    }
}

/*
 * 0x6B000034：vec 0x2C ISR 的门字节（4 字节窗口，只做 offset 0）。
 *
 * 只有设备能给这个值 —— 全镜像 0 个静态写点、1 个读者（0x42E82）。
 * 读即取走该通道的事件位（读清），把"一帧一次中断"落成边沿语义：
 * ISR 只读一次（0x42E88 的 ld 之后 0x42E8C 的 ldub 读的是栈帧副本），
 * 读到的 bit0/bit1 决定它调 0x1A4902(0) 还是 (1)。
 *
 * 想改成"电平保持"（不清，每次进来都重跑）只需删掉后面的清零那一行。
 *
 * 这一段只在 D300_SER50_IRQ 打开时才建（见 d300_add_serial50），所以默认
 * 配置下客户机读 0x6B000034 与改动前一样：落未映射区、读回 0。
 */
static uint64_t ser50_evt_read(void *opaque, hwaddr off, unsigned size)
{
    D300Ser50State *s = opaque;
    uint8_t buf[4] = { 0, 0, 0, 0 };
    uint64_t v = 0;
    unsigned i;

    if (off + size > 4) {
        return 0;
    }
    bool pinned = s->evt_pin_on && s->env &&
                  s->env->insn_count >= s->evt_pin_step;

    buf[0] = pinned ? s->evt_pin_val : s->evt_latch;
    for (i = 0; i < size; i++) {
        v = (v << 8) | buf[off + i];
    }
    if (off == 0) {
        s->evt_reads++;
        if (s->evt_reads <= 8 || (s->evt_reads % 64) == 0 ||
            pinned) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-SER50: 读事件字节 0x%08X -> 0x%02X（第 %u 次%s）\n",
                          SER50_EVT_ADDR, buf[0], s->evt_reads,
                          pinned ? "，PIN" : "");
        }
        if (!pinned) {
            s->evt_latch = 0;   /* 取走即清（边沿语义；删这行 = 电平保持） */
        }
    }
    return v;
}

static void ser50_evt_write(void *opaque, hwaddr off, uint64_t val,
                            unsigned size)
{
    D300Ser50State *s = opaque;

    /*
     * 测试开关（D300_SER50_EVT_WR，默认关）：允许 poke/guest 写 off==0，
     * 直接把首字节写进 evt_latch。默认关时下面的忽略逻辑与改动前逐位一致。
     */
    if (s->evt_writable && off == 0 && size >= 1) {
        uint8_t b = (uint8_t)((val >> (8 * (size - 1))) & 0xFF);

        s->evt_latch = b;
        qemu_log_mask(LOG_UNIMP,
                      "FR-SER50: [EVT_WR] 写事件字节 0x%08X <- 0x%02X"
                      "（现 0x%02X）\n", SER50_EVT_ADDR, b, s->evt_latch);
        return;
    }

    /*
     * 固件不写这个字节（全镜像 0 个静态写点）。真写了只留痕：事件位归设备，
     * 客户机写不进来 —— 与 d300_evt.c 对 0x60 的 bit5..7 的处理同一口径。
     */
    qemu_log_mask(LOG_GUEST_ERROR,
                  "FR-SER50: 写事件字节 0x%08X off=0x%X val=0x%0*" PRIX64
                  "（忽略）\n", SER50_EVT_ADDR, (unsigned)off,
                  (int)(size * 2), val);
}

static const MemoryRegionOps ser50_evt_ops = {
    .read = ser50_evt_read,
    .write = ser50_evt_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static const MemoryRegionOps d300_ser50_ops = {
    .read = d300_ser50_read,
    .write = d300_ser50_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void d300_ser50_reset(void *opaque)
{
    D300Ser50State *s = opaque;
    int i;

    memset(s->regs, 0, sizeof(s->regs));
    memset(s->clk, 0, sizeof(s->clk));
    memset(s->cs, 0, sizeof(s->cs));
    memset(s->start_pending, 0, sizeof(s->start_pending));
    memset(s->armed, 0, sizeof(s->armed));
    memset(s->shift, 0, sizeof(s->shift));
    memset(s->nbits, 0, sizeof(s->nbits));
    memset(s->clocks, 0, sizeof(s->clocks));
    memset(s->start_bits, 0, sizeof(s->start_bits));
    memset(s->cs_edges, 0, sizeof(s->cs_edges));
    memset(s->frames, 0, sizeof(s->frames));
    memset(s->last_frame, 0, sizeof(s->last_frame));
    memset(s->rxne, 0, sizeof(s->rxne));
    memset(s->tx_busy, 0, sizeof(s->tx_busy));
    memset(s->tx_empty, 0, sizeof(s->tx_empty));
    memset(s->tx_busy_edges, 0, sizeof(s->tx_busy_edges));
    memset(s->tx_empty_edges, 0, sizeof(s->tx_empty_edges));
    memset(s->tx_bits_sent, 0, sizeof(s->tx_bits_sent));
    memset(s->rx_samples, 0, sizeof(s->rx_samples));
    memset(s->stall_errors, 0, sizeof(s->stall_errors));
    memset(s->stall_latched, 0, sizeof(s->stall_latched));
    memset(s->frame_start_ns, 0, sizeof(s->frame_start_ns));
    memset(s->frame_end_ns, 0, sizeof(s->frame_end_ns));
    memset(s->frame_edges, 0, sizeof(s->frame_edges));
    memset(s->last_edge_ns, 0, sizeof(s->last_edge_ns));
    memset(s->last_edge_period_ns, 0, sizeof(s->last_edge_period_ns));
    if (s->timing) {
        for (i = 0; i < SER50_CH_COUNT; i++) {
            timer_del(s->timing[i].stall_timer);
        }
    }
    for (i = 0; i < SER50_CH_COUNT; i++) {
        s->txe[i] = 1;
    }
    s->status_cfg = 0;
    s->status_cmd = 0;
    s->status_rdy = 0;
    s->reply_pos = 0;
    s->rx_shift = 0;
    s->rx_bit = 0;
    s->replies = 0;
    s->evt_latch = 0;
    s->irq_count = 0;
    s->evt_reads = 0;
    if (s->irq_on && s->env) {
        fr_cancel_irq(s->env, s->irq_vec);
    }
    /*
     * 边沿模型复位清理：清模型电平/挂起位/计数，撤销 vec 0x1E/0x1F，不留残留
     * IRQ。STUB 定时器是一次性的（回调不自我重装），reset 这里不 timer_del 也
     * 不重装：构造时武装的那一拍到点即触发一次，复位后不会再产生新边沿。默认
     * 关时 edge_irq_on 为假，cancel 不触发，基线不变。
     */
    s->edge_level = 0;
    s->edge_pend_1e = false;
    s->edge_pend_1f = false;
    s->edge_irq_count_1e = 0;
    s->edge_irq_count_1f = 0;
    if (s->edge_irq_on && s->env) {
        fr_cancel_irq(s->env, SER50_EDGE_VEC_1E);
        fr_cancel_irq(s->env, SER50_EDGE_VEC_1F);
    }
}

D300Ser50State *d300_add_serial50(MachineState *machine, hwaddr base)
{
    D300Ser50State *s = g_new0(D300Ser50State, 1);

    /* §53.4：0x50000107 的 bit7 状态位（默认关，保持与 oracle 一致） */
    s->rdy7 = d300_env_on("D300_SER50_RDY7");
    /* §56.3：0x50000104 的器件驱动位（默认 0；0x30 = bit4|bit5） */
    {
        const char *v = getenv("D300_SER50_STS104");

        s->sts104 = v ? (uint8_t)strtoul(v, NULL, 0) : 0;
    }
    /*
     * 0x50000104 bit4/bit5 边沿 → vec 0x1E/0x1F（默认关，STUB 刺激）。
     *
     *   D300_SER50_STS104_IRQ=1           打开边沿→中断模型
     *   D300_SER50_STS104_EDGE_BIT=0x10  定时器翻转 bit4（0x20 = bit5）；0 = 不翻转
     *   D300_SER50_STS104_EDGE_MS=<ms>    虚拟时钟翻转周期；0 = 不武装定时器
     *   D300_SER50_STS104_LVL=0x08        vec 0x1E/0x1F 中断级别（默认 0x08）
     *
     * 真机上把这两位拉起的外部智能体未建模；这里的翻转是模型刺激（STUB），
     * 不代表自然启动事件。默认关时下面这套字段不参与读回/中断。
     */
    s->edge_irq_on = d300_env_on("D300_SER50_STS104_IRQ");
    s->edge_bit = ser50_env_u8("D300_SER50_STS104_EDGE_BIT", 0) &
                  (SER50_STS104_BIT4 | SER50_STS104_BIT5);
    s->edge_lvl = ser50_env_u8("D300_SER50_STS104_LVL", SER50_EDGE_LVL);
    {
        const char *ms = getenv("D300_SER50_STS104_EDGE_MS");
        uint64_t period_ms = (ms && *ms) ? strtoull(ms, NULL, 0) : 0;

        s->edge_period_ns = period_ms ? period_ms * 1000000ULL : 0;
    }
    if (s->edge_period_ns && s->edge_bit) {
        s->edge_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, ser50_edge_timer_cb, s);
        timer_mod(s->edge_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  (int64_t)s->edge_period_ns);
    }
    s->fw_dev = d300_env_on("D300_FW_DEV");
    /*
     * §85：0x50000100 的器件就绪位（任务 21 的 0x1A36DA 判 ((x>>2)&3)==3）
     * 与 0x50000107 的 bit3（记录链 0x198686 的总闸）。默认 0，与 oracle 一致。
     *
     * ⚠️ 更正（results/analysis/ser_irq.md §4.2）：0x1A36DA 读的是
     * u8[0x60000100]（0x8400 表的基址是 0x60000000），不是这里驱动的
     * 0x50000100 —— 所以 D300_SER50_STS100 对那条链是**死旋钮**，
     * 全镜像 0x50000100 也 0 个立即数引用。保留它只是为了 A/B 对照。
     */
    {
        const char *v = getenv("D300_SER50_STS100");

        s->sts100 = v ? (uint8_t)strtoul(v, NULL, 0) : 0;
        v = getenv("D300_SER50_STS107");
        s->sts107 = v ? (uint8_t)strtoul(v, NULL, 0) : 0;
    }
    /*
     * vec 0x2C 出口（results/analysis/ser_irq.md §4）。默认全关：
     * 不设 D300_SER50_IRQ 时下面那段 memory_region 也不建，客户机对
     * 0x6B000034 的读仍然落到未映射区，35/35 基线一个字节都不变。
     *
     *   D300_SER50_IRQ=1     收满一帧 → 请求 vec 0x2C
     *   D300_SER50_VEC=0xNN  向量号，默认 0x2C
     *   D300_SER50_LEVEL=0xNN 中断级别，默认 0x08（见 SER50_EVT_LVL）
     */
    {
        const char *v = getenv("D300_SER50_IRQ");

        s->irq_on = (v && *v && *v != '0');
        s->evt_writable = d300_env_on("D300_SER50_EVT_WR");
        {
            const char *pin = getenv("D300_SER50_EVT_PIN");

            if (pin && *pin) {
                char *end = NULL;
                unsigned long long st = strtoull(pin, &end, 16);

                if (end && *end == ':') {
                    char *end2 = NULL;
                    unsigned long bv = strtoul(end + 1, &end2, 16);

                    if (end2 != end + 1) {
                        s->evt_pin_on = true;
                        s->evt_pin_step = (uint64_t)st;
                        s->evt_pin_val = (uint8_t)bv;
                    }
                }
            }
        }
        s->irq_vec = ser50_env_u8("D300_SER50_VEC", SER50_EVT_VEC);
        s->irq_level = ser50_env_u8("D300_SER50_LEVEL", SER50_EVT_LVL);
    }
    int i;

    memory_region_init_io(&s->iomem, NULL, &d300_ser50_ops, s,
                          "d300-b.ser50", SER50_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);

    if (s->irq_on) {
        memory_region_init_io(&s->evt_iomem, NULL, &ser50_evt_ops, s,
                              "d300-b.ser50.evt", 4);
        memory_region_add_subregion(get_system_memory(), SER50_EVT_ADDR,
                                    &s->evt_iomem);
        qemu_log_mask(LOG_UNIMP,
                      "FR-SER50: vec 0x%02X 出口已建（事件字节 0x%08X，级 0x%02X）\n",
                      s->irq_vec, SER50_EVT_ADDR, s->irq_level);
    }

    /* 复位后发送器是空的（可选握手位），与真实器件的初始态一致 */
    for (i = 0; i < SER50_CH_COUNT; i++) {
        s->txe[i] = 1;
    }
    qemu_register_reset(d300_ser50_reset, s);

    /*
     * 应答队列：D300_SER50_REPLY="0x1A20,0x40" 之类，按帧依次回。
     * 不给就不回 —— 默认行为与 oracle 逐位一致（35 字段基线不变）。
     */
    {
        const char *env = getenv("D300_SER50_REPLY");

        if (env && *env) {
            const char *p = env;

            while (*p && s->n_reply < (int)ARRAY_SIZE(s->reply)) {
                char *end;
                unsigned long v = strtoul(p, &end, 0);

                if (end == p) {
                    break;
                }
                s->reply[s->n_reply++] = (uint16_t)v;
                p = (*end == ',') ? end + 1 : end;
                while (*p == ' ') {
                    p++;
                }
            }
            s->reply_on = s->n_reply > 0;
        }
    }

    /*
     * 波特率位时序模型（D300_SER50_BAUD=1，默认关）。bit 周期由
     * D300_SER50_BAUD_HZ 推导（默认 115200），是模型旋钮；真机位周期
     * 未见可对照寄存器，不声称硅级波形。
     */
    s->timing_on = d300_env_on("D300_SER50_BAUD");
    if (s->timing_on) {
        const char *bv = getenv("D300_SER50_BAUD_HZ");
        unsigned long baud = (bv && *bv) ? strtoul(bv, NULL, 0) : 115200UL;

        if (baud == 0) {
            baud = 115200UL;
        }
        s->bit_period_ns = 1000000000ULL / baud;
        s->stall_bits = ser50_env_u64("D300_SER50_STALL_BITS", 20);
        s->timing = g_new0(D300Ser50Timing, SER50_CH_COUNT);
        for (i = 0; i < SER50_CH_COUNT; i++) {
            s->timing[i].s = s;
            s->timing[i].ch = i;
            s->timing[i].stall_timer =
                timer_new_ns(QEMU_CLOCK_VIRTUAL, ser50_stall_timer_cb,
                             &s->timing[i]);
        }
    }
    return s;
}

void d300_ser50_set_handshake(D300Ser50State *s, bool on)
{
    s->handshake = on;
    s->rdy7 = d300_env_on("D300_SER50_RDY7");
}

/*
 * 注入 CPUArchState（vec 0x2C 出口用）。
 *
 * 为什么不在 d300_add_serial50 里直接拿 env：那块设备在 d300_b_init 里是
 * **早于** d300_create_cpu() 建的，而挪动它的建点会改变 MemoryRegion 的
 * 加入顺序（本板多处依赖"后加入者优先"，见 d300_setup_watch 的注释）。
 * 所以保持建点不动，只补一个 env 注入。
 */
void d300_ser50_post_event(D300Ser50State *s, int ch)
{
    if (s) {
        ser50_post_event(s, ch);
    }
}

void d300_ser50_set_irq_env(D300Ser50State *s, CPUArchState *env)
{
    if (s) {
        s->env = env;
    }
}

uint16_t d300_ser50_last_frame(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->last_frame[ch] : 0;
}

uint64_t d300_ser50_frames(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->frames[ch] : 0;
}

uint64_t d300_ser50_replies(D300Ser50State *s)
{
    return s ? s->replies : 0;
}

uint64_t d300_ser50_timing_tx_busy(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->tx_busy[ch] : 0;
}

uint64_t d300_ser50_timing_tx_empty_edges(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->tx_empty_edges[ch] : 0;
}

uint64_t d300_ser50_timing_stall_errors(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->stall_errors[ch] : 0;
}

uint64_t d300_ser50_timing_rx_samples(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->rx_samples[ch] : 0;
}
