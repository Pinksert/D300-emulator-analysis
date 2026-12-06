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
 *       +05  串口：bit5 = CLK、bit3 = DATA、bit6-7 状态（读时回显控制位）
 *       +06  控制：bit2 = 片选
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
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "exec/memattrs.h"

#include "d300_ser50.h"

#define SER50_SIZE      0x400
#define SER50_CH_BASE   0x100
#define SER50_CH_STRIDE 0x100
#define SER50_CH_COUNT  3

#define R_RDY  0x01
#define R_CFG  0x04
#define R_SER  0x05
#define R_CS   0x06

#define DATA_BIT 0x08
#define CLK_BIT  0x20
#define CS_BIT   0x04
#define RDY_BIT  0x01
#define CFG_STATUS 0x42
#define SER_STATUS 0xC0
#define BITS_PER_WORD 16

/* 握手位（可选）：+05 的 bit6 = RXNE（收到新字）、bit7 = TXE（可发下一字） */
#define HSK_RXNE 0x40
#define HSK_TXE  0x80

static int ser50_channel(hwaddr off)
{
    if (off >= SER50_CH_BASE &&
        off < SER50_CH_BASE + SER50_CH_STRIDE * SER50_CH_COUNT) {
        return (off - SER50_CH_BASE) / SER50_CH_STRIDE;
    }
    return -1;
}

static void ser50_write_byte(D300Ser50State *s, hwaddr off, uint8_t b)
{
    int ch = ser50_channel(off);
    int local = ch < 0 ? -1 : (int)((off - SER50_CH_BASE) % SER50_CH_STRIDE);

    if (ch >= 0 && local == R_SER) {
        int clk = !!(b & CLK_BIT);
        int data = !!(b & DATA_BIT);

        if (clk && !s->clk[ch]) {
            s->clocks[ch]++;
            if (s->armed[ch]) {
                /* 起始位：不计数据 */
                s->armed[ch] = false;
                s->start_bits[ch]++;
            } else {
                s->shift[ch] = ((s->shift[ch] << 1) | data) & 0xFFFF;
                if (++s->nbits[ch] >= BITS_PER_WORD) {
                    uint16_t word = s->shift[ch];

                    s->frames[ch]++;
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
        }
        s->clk[ch] = clk;
        s->regs[off] = b;
        return;
    }

    if (ch >= 0 && local == R_CS) {
        uint8_t old = s->regs[off];

        if ((old ^ b) & CS_BIT) {
            s->cs_edges[ch]++;
            if (b & CS_BIT) {
                /* 片选拉高 = 新窗口：清移位器，等起始位 */
                s->armed[ch] = true;
                s->shift[ch] = 0;
                s->nbits[ch] = 0;
            }
        }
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
    if (ch >= 0 && local == R_CFG) {
        return (s->regs[off] & ~CFG_STATUS) | s->status_cfg;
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
    if (size == 1) {
        ser50_write_byte(s, off, val & 0xFF);
        return;
    }
    for (i = 0; i < size; i++) {
        ser50_write_byte(s, off + i, (val >> (8 * (size - 1 - i))) & 0xFF);
    }
}

static const MemoryRegionOps d300_ser50_ops = {
    .read = d300_ser50_read,
    .write = d300_ser50_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

D300Ser50State *d300_add_serial50(MachineState *machine, hwaddr base)
{
    D300Ser50State *s = g_new0(D300Ser50State, 1);
    int i;

    memory_region_init_io(&s->iomem, NULL, &d300_ser50_ops, s,
                          "d300-b.ser50", SER50_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);

    /* 复位后发送器是空的（可选握手位），与真实器件的初始态一致 */
    for (i = 0; i < SER50_CH_COUNT; i++) {
        s->txe[i] = 1;
    }
    return s;
}

void d300_ser50_set_handshake(D300Ser50State *s, bool on)
{
    s->handshake = on;
}

uint16_t d300_ser50_last_frame(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->last_frame[ch] : 0;
}

uint64_t d300_ser50_frames(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->frames[ch] : 0;
}
