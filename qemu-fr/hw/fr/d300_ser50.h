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
#include "qemu/timer.h"
#include "cpu.h"                /* CPUArchState：vec 0x2C 出口要往 CPU 注入 */

#define D300_SER50_BASE 0x50000000
#define D300_SER50_CHANNELS 3

typedef struct D300Ser50Timing D300Ser50Timing;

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
    bool fw_dev;                    /* D300_FW_DEV=1：升级收尾握手对端替身 */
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
     * 通道内 +0x00（= 0x50000100）的"器件就绪位"位图：任务 21 的 0x1A36DA(ch)
     * 只看 ((u8[0x50000100] >> 2) & 3) == 3，为真才走"有事件"分支去执行
     * 0x15CBB2（置 u8[0x84A2]=1，是显示管理器门 3 的两个输入之一）。
     * 默认 0（与 oracle 一致）；`D300_SER50_STS100=0x0C` 打开。
     */
    uint8_t sts100;
    /*
     * 通道内 +0x07（= 0x50000107）的**bit3**（0x08）：记录链的总就绪闸。
     * 0x198686 用 `btstl #0x8` 判它，为假则 0x198670 恒早退，
     * 整条"记录 → 显示 → 任务 24"的链在 ROM 里根本进不去。
     * 与 rdy7（bit7）是同一个字节的不同位，互不影响。
     */
    uint8_t sts107;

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

    /*
     * ---- vec 0x2C 的"通道事件 → CPU"出口（默认关，D300_SER50_IRQ=1）----
     *
     * 固件链路（分析见 results/analysis/ser_irq.md）：
     *   vec 0x2C → ISR 0x42E72 读 u8[0x6B000034]
     *            → bit0=1 → 0x1A4902(ch=0)；bit1=1 → 0x1A4902(ch=1)
     * 也就是说 ISR 判的是**外部那个字节**，不是 SER50 自己的任何寄存器
     * （全镜像对 0x6B000034 只有 1 个读者 0x42E82、0 个静态写点，见
     * tools/xref.py）。所以本设备在"自己收满一帧"时既锁存事件位，
     * 也把这个字节做出来 —— 两者同源。
     *
     * 默认 irq_on = false：那时下面 evt_iomem **不建**，客户机读 0x6B000034
     * 仍然落到未映射区，35/35 基线与改动前逐位一致。
     */
    bool irq_on;                /* D300_SER50_IRQ：总开关，默认 false */
    /*
     * D300_SER50_EVT_WR：测试开关，默认 false。
     * 真机上 0x6B000034 的事件字节只有器件能写（全镜像 0 个静态写点），
     * 客户机写应被忽略。但要用 poke 在指定时刻摆出 bit0=1 来验证
     * 「vec 0x2C 受理后 ISR 能不能走到 set_flg(7,0x80000000)」时，
     * poke 走的就是 guest 写路径 —— 所以留这个默认关的旋钮，
     * 打开后才接受 off==0 的写并直接改 evt_latch（见 ser50_evt_write）。
     */
    bool evt_writable;
    uint8_t irq_vec;            /* D300_SER50_VEC，默认 0x2C */
    uint8_t irq_level;          /* D300_SER50_LEVEL，默认 0x08 */
    uint8_t evt_latch;          /* bit ch = 该通道有未取走的事件 */
    /*
     * 测试开关 D300_SER50_EVT_PIN="HEXSTEP:HEXBYTE"，默认关。
     * 到 insn_count >= step 之后，0x6B000034 的事件字节恒读为该值（不读清）。
     * 用途：验证「gate1 打开后的 vec 0x2C 能否走到 set_flg(7,0x80000000)」，
     * 而不必对设备 MMIO 做 poke（helper 对 MMIO 做 cpu_stw_data 会触发
     * cpu_io_recompile fatal）。
     */
    bool evt_pin_on;
    uint64_t evt_pin_step;
    uint8_t evt_pin_val;
    CPUArchState *env;          /* 板级在 create_cpu 之后注入；NULL = 只锁存不发中断 */
    MemoryRegion evt_iomem;     /* 0x6B000034 那 4 字节（只在 irq_on 时建） */
    uint32_t irq_count;
    uint32_t evt_reads;

    /*
     * ---- 波特率位时序模型（D300_SER50_BAUD=1 才启用，默认关）----
     *
     * 现有位边沿机器是「客户机拉高 CLK → 采一位」的同步模型，设备侧应答位也
     * 搭同一根上升沿走；没有位周期/时间戳概念。这一组字段是本轮补的**模型级**
     * 节拍：按 D300_SER50_BAUD_HZ 推 bit 周期（默认 115200），用 QEMU 虚拟时钟
     * 记录每沿/帧时间戳，沿既有上升沿流记 busy/empty 边沿、按位推进计数、RX 采样
     * 点与停滞/超时看门狗计数。TX/RX 移位本身不脱离客户机 CLK 自主推进。
     *
     * 证据边界（见 results/analysis/ser50_baud_timing.md）：SER50 是位串并行口，
     * 真机位周期由其内部时钟/分频决定，固件镜像里没有可对照的波特率寄存器；
     * 这里的 bit 周期是模型旋钮（STUB/SPEC），**不是硅级波形/电气特性**。
     * 默认关时下面所有字段不参与读回/中断，35/35 基线逐位不变。
     */
    bool timing_on;
    uint64_t bit_period_ns;     /* 模型 bit 周期 = 1e9 / baud_hz */
    uint64_t stall_bits;        /* 多少个 bit 周期无沿即记停滞（D300_SER50_STALL_BITS） */
    D300Ser50Timing *timing;    /* 每通道定时器/上下文数组 */

    uint8_t  tx_busy[D300_SER50_CHANNELS];      /* 设备→CPU 移位进行中 */
    uint8_t  tx_empty[D300_SER50_CHANNELS];     /* 上一帧已发完（empty 边沿锁存） */
    uint64_t tx_busy_edges[D300_SER50_CHANNELS];
    uint64_t tx_empty_edges[D300_SER50_CHANNELS];
    uint8_t  tx_bits_sent[D300_SER50_CHANNELS]; /* 当前帧已移出的应答位 */
    uint64_t rx_samples[D300_SER50_CHANNELS];  /* 上升沿上采样到的应答位次数 */
    uint64_t stall_errors[D300_SER50_CHANNELS];
    uint8_t  stall_latched[D300_SER50_CHANNELS];
    int64_t  frame_start_ns[D300_SER50_CHANNELS];
    int64_t  frame_end_ns[D300_SER50_CHANNELS];
    uint64_t frame_edges[D300_SER50_CHANNELS];
    int64_t  last_edge_ns[D300_SER50_CHANNELS];
    uint64_t last_edge_period_ns[D300_SER50_CHANNELS];

    /*
     * ---- 0x50000104 bit4/bit5 边沿 → vec 0x1E/0x1F（默认关，STUB 刺激）----
     *
     * 固件事实（results/analysis/r3_b_flag6.md §2.1/§2.2，KNOWN_ISSUES §一.6）：
     *   vec 0x1E → ISR 0x12D710：跟踪 0x104 bit4(0x10)，上升沿锁存
     *     0x9F58C61C bit3(0x08)，sys_set_flg(5,0x04)；
     *   vec 0x1F → ISR 0x12D7E6：跟踪 0x104 bit5(0x20)，上升沿累加
     *     0x9F58C610，sys_set_flg(5,0x02)。
     *
     * 真机上把这两位拉起的外部智能体（EXPEED 应答 / 前端状态线）在模型内未
     * 建模；本模型唯一的边沿刺激是 env 武装的 QEMU 虚拟时钟定时器（STUB），
     * **不是自然启动事件**。默认关时下面所有字段不参与读回/中断，基线逐位不变。
     */
    bool edge_irq_on;            /* D300_SER50_STS104_IRQ=1 */
    uint8_t edge_level;          /* 模型侧电平：bit4=0x10 / bit5=0x20，基线 0 */
    uint8_t edge_bit;            /* 定时器翻转的位（掩码 0x30；0 = 不翻转） */
    uint8_t edge_lvl;            /* vec 0x1E/0x1F 中断级别，默认 0x08 */
    uint64_t edge_period_ns;      /* 定时器周期；0 = 不武装定时器 */
    QEMUTimer *edge_timer;
    bool edge_pend_1e;           /* vec 0x1E 当前挂起（未撤销） */
    bool edge_pend_1f;           /* vec 0x1F 当前挂起（未撤销） */
    uint32_t edge_irq_count_1e;  /* 0→1 已请求 vec 0x1E 次数 */
    uint32_t edge_irq_count_1f;  /* 0→1 已请求 vec 0x1F 次数 */
} D300Ser50State;

struct D300Ser50Timing {
    D300Ser50State *s;
    int ch;
    QEMUTimer *stall_timer;      /* 帧停滞/超时看门狗 */
};

D300Ser50State *d300_add_serial50(MachineState *machine, hwaddr base);
void d300_ser50_set_irq_env(D300Ser50State *s, CPUArchState *env);
void d300_ser50_post_event(D300Ser50State *s, int ch);
void d300_ser50_set_handshake(D300Ser50State *s, bool on);
uint16_t d300_ser50_last_frame(D300Ser50State *s, int ch);
uint64_t d300_ser50_frames(D300Ser50State *s, int ch);
uint64_t d300_ser50_replies(D300Ser50State *s);
uint64_t d300_ser50_timing_tx_busy(D300Ser50State *s, int ch);
uint64_t d300_ser50_timing_tx_empty_edges(D300Ser50State *s, int ch);
uint64_t d300_ser50_timing_stall_errors(D300Ser50State *s, int ch);
uint64_t d300_ser50_timing_rx_samples(D300Ser50State *s, int ch);

#endif /* HW_FR_D300_SER50_H */
