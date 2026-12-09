/*
 * 0x50000000 三通道位串行口（板级设备）—— 对外接口。
 *
 * 只有 d300-b 有这块；d300-a 的对应窗口是 0x480–0x48F 的时钟寄存器组
 * （见 nikon_d300.c 的 d300_clk_*），两者不是同一个东西。
 */
#ifndef HW_FR_D300_SER50_H
#define HW_FR_D300_SER50_H

#include "hw/boards.h"
#include "exec/memory.h"

#define D300_SER50_BASE 0x50000000
#define D300_SER50_CHANNELS 3

typedef struct D300Ser50State {
    MemoryRegion iomem;
    uint8_t regs[0x400];

    int clk[D300_SER50_CHANNELS];
    int cs[D300_SER50_CHANNELS];
    bool start_pending[D300_SER50_CHANNELS];  /* 片选后第一个上升沿 = 起始位，不算数据 */
    bool armed[D300_SER50_CHANNELS];
    uint16_t shift[D300_SER50_CHANNELS];
    int nbits[D300_SER50_CHANNELS];

    uint64_t clocks[D300_SER50_CHANNELS];
    uint64_t start_bits[D300_SER50_CHANNELS];
    uint64_t cs_edges[D300_SER50_CHANNELS];
    uint64_t frames[D300_SER50_CHANNELS];
    uint16_t last_frame[D300_SER50_CHANNELS];

    /* 可选握手位（默认关闭 = 与 frbox/oracle 逐位一致） */
    bool handshake;
    uint8_t txe[D300_SER50_CHANNELS];
    uint8_t rxne[D300_SER50_CHANNELS];

    uint8_t status_cfg;
    uint8_t status_cmd;
    uint8_t status_rdy;
    /*
     * 通道内 +0x07（= 0x50000107）的 bit11：vec 0x17 的 ISR 用它判"这一路有
     * 事件"（0x12D6B0 `btsth #0x8, r4`，r4 = 0x50000000+0x107），为真才
     * `set_flg(5, 0x8)`（docs §53.4）。默认关，保持与 oracle 逐位一致。
     */
    bool rdy7;
    /*
     * 通道内 +0x04（= 0x50000104）的"器件驱动位"位图：vec 0x1E 判 bit4、
     * vec 0x1F 判 bit5（§55.1）。默认 0（与 oracle 一致），
     * `D300_SER50_STS104=0x30` 可以把这两位一起打开。
     */
    uint8_t sts104;

    /*
     * 应答（器件 → CPU）。D300_SER50_REPLY 给出若干 16 位值，按帧依次回；
     * 默认空 = 不回（与 oracle 逐位一致）。位映射见 .c 顶部注释。
     */
    uint16_t reply[64];
    int n_reply;
    int reply_pos;
    bool reply_on;
    uint16_t rx_shift;
    int rx_bit;
    uint64_t replies;
} D300Ser50State;

D300Ser50State *d300_add_serial50(MachineState *machine, hwaddr base);
void d300_ser50_set_handshake(D300Ser50State *s, bool on);
uint16_t d300_ser50_last_frame(D300Ser50State *s, int ch);
uint64_t d300_ser50_frames(D300Ser50State *s, int ch);
uint64_t d300_ser50_replies(D300Ser50State *s);

#endif /* HW_FR_D300_SER50_H */
