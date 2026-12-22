/*
 * d300_lcd —— 显示控制器 / DMA 块的寄存器模型。说明见 d300_lcd.h。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/sysbus.h"
#include "hw/qdev-properties.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"

#include "d300_lcd.h"
#include "d300_env.h"

/* 与 d300_iolog.c 同一取法：拿到当前 PC / 步数 */
#include "cpu.h"

struct D300LCDState {
    SysBusDevice parent_obj;

    MemoryRegion disp;
    MemoryRegion dma;

    uint8_t regs_disp[D300_LCD_DISP_SIZE];
    uint8_t regs_dma[D300_LCD_DMA_SIZE];

    bool log_all;
    uint64_t n_write;
    uint32_t last_w;        /* 上次已报告的几何，避免刷屏 */
    uint32_t last_h;
};

/* 供 d300_ui.c 查询（进程内单实例；与 d300_add_* 的用法一致） */
static D300LCDState *g_lcd;

static uint64_t lcd_step(void)
{
    CPUState *cs = qemu_get_cpu(0);

    return cs == NULL ? 0 : cpu_env(cs)->insn_count;
}

static uint32_t lcd_pc(void)
{
    CPUState *cs = qemu_get_cpu(0);

    return cs == NULL ? 0 : cpu_env(cs)->pc;
}

static uint16_t lcd_be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

/* 主窗口几何：+0x14 宽、+0x16 高（大端 16 位） */
uint32_t d300_lcd_width(void)
{
    return g_lcd == NULL ? 0 : lcd_be16(&g_lcd->regs_disp[D300_LCD_REG_W]);
}

uint32_t d300_lcd_height(void)
{
    return g_lcd == NULL ? 0 : lcd_be16(&g_lcd->regs_disp[D300_LCD_REG_H]);
}

const char *d300_lcd_mode(void)
{
    static char buf[64];
    uint32_t w, h, rw, rh;

    if (g_lcd == NULL) {
        return "";
    }
    w = d300_lcd_width();
    h = d300_lcd_height();
    rw = lcd_be16(&g_lcd->regs_disp[D300_LCD_REG_ROT_W]);
    rh = lcd_be16(&g_lcd->regs_disp[D300_LCD_REG_ROT_H]);

    if (w == 0 || h == 0) {
        return "";
    }
    if (rh != 0 && rw != 0 && rh > rw) {
        snprintf(buf, sizeof(buf), "portrait %ux%u", rw, rh);
    } else if (lcd_be16(&g_lcd->regs_disp[D300_LCD_REG_720_W]) == 720) {
        snprintf(buf, sizeof(buf), "720 mode %ux%u", w, h);
    } else {
        snprintf(buf, sizeof(buf), "landscape %ux%u", w, h);
    }
    return buf;
}

static void lcd_report_geometry(D300LCDState *s)
{
    uint32_t w = d300_lcd_width();
    uint32_t h = d300_lcd_height();

    if (w == 0 || h == 0 || (w == s->last_w && h == s->last_h)) {
        return;
    }
    s->last_w = w;
    s->last_h = h;
    qemu_log_mask(LOG_UNIMP, "FR-LCD: 固件编程几何 %ux%u（%s）step=%" PRIu64 "\n",
                  w, h, d300_lcd_mode(), lcd_step());
}

/* ------------------------------- 显示控制器窗口 ------------------------------- */

static uint64_t disp_read(void *opaque, hwaddr off, unsigned size)
{
    D300LCDState *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (size > D300_LCD_DISP_SIZE || off > D300_LCD_DISP_SIZE - size) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs_disp[off + i];
    }
    return v;
}

static void disp_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300LCDState *s = opaque;
    unsigned i;

    if (size > D300_LCD_DISP_SIZE || off > D300_LCD_DISP_SIZE - size) {
        return;
    }
    s->n_write++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-LCD: W %08x = 0x%0*" PRIx64 " size=%u step=%" PRIu64
                      " pc=%08x\n",
                      (unsigned)(D300_LCD_DISP_BASE + off), size * 2, val,
                      size, lcd_step(), lcd_pc());
    }
    for (i = 0; i < size; i++) {
        s->regs_disp[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
    }
    /*
     * 只在**高度寄存器写完整**之后再报告：
     * 固件是逐字节写的（实测 0x40040014=02 / 15=80 / 16=01 / 17=E0），
     * 若在 +0x14 或 +0x16 的第一个字节就报告，会抓到 640×256 这种半成品。
     * 所以判据是：字节写到了 +0x17，或者一次 2 字节写落在 +0x16。
     */
    if (off == D300_LCD_REG_H + 1 ||
        (size >= 2 && off == D300_LCD_REG_H)) {
        lcd_report_geometry(s);
    }
}

/* ---------------------------------- DMA 块 ---------------------------------- */

static uint64_t dma_read(void *opaque, hwaddr off, unsigned size)
{
    D300LCDState *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (size > D300_LCD_DMA_SIZE || off > D300_LCD_DMA_SIZE - size) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs_dma[off + i];
    }
    return v;
}

static void dma_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300LCDState *s = opaque;
    unsigned i;

    if (size > D300_LCD_DMA_SIZE || off > D300_LCD_DMA_SIZE - size) {
        return;
    }
    s->n_write++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-LCD: W %08x = 0x%0*" PRIx64 " size=%u step=%" PRIu64
                      " pc=%08x\n",
                      (unsigned)(D300_LCD_DMA_BASE + off), size * 2, val,
                      size, lcd_step(), lcd_pc());
    }
    for (i = 0; i < size; i++) {
        s->regs_dma[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
    }
}

static const MemoryRegionOps disp_ops = {
    .read = disp_read,
    .write = disp_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static const MemoryRegionOps dma_ops = {
    .read = dma_read,
    .write = dma_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static void lcd_realize(DeviceState *dev, Error **errp)
{
    D300LCDState *s = D300_LCD(dev);
    const char *lg = getenv("D300_LCD_LOG");

    s->log_all = lg != NULL && *lg != '\0' && *lg != '0';

    memory_region_init_io(&s->disp, OBJECT(s), &disp_ops, s,
                          "d300.lcd.disp", D300_LCD_DISP_SIZE);
    memory_region_init_io(&s->dma, OBJECT(s), &dma_ops, s,
                          "d300.lcd.dma", D300_LCD_DMA_SIZE);
    /*
     * overlap 优先级 1：与 d300_iolog 的窗口重合时后建者胜。
     * 两者都是取证/建模设施，同时开没有意义，但挂法保持一致以便对照。
     */
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_LCD_DISP_BASE, &s->disp, 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_LCD_DMA_BASE, &s->dma, 1);

    g_lcd = s;

    qemu_log_mask(LOG_UNIMP,
                  "FR-LCD: 显示控制器 %08x+%x / DMA %08x+%x（寄存器模型，"
                  "不产生像素；写日志=%s）\n",
                  D300_LCD_DISP_BASE, D300_LCD_DISP_SIZE,
                  D300_LCD_DMA_BASE, D300_LCD_DMA_SIZE,
                  s->log_all ? "on" : "off");
}

/* 复位：清寄存器影子/几何缓存/写计数，保留 log_all 与 g_lcd 单实例指针 */
static void lcd_reset(DeviceState *dev)
{
    D300LCDState *s = D300_LCD(dev);
    bool dirty = s->n_write != 0;

    memset(s->regs_disp, 0, sizeof(s->regs_disp));
    memset(s->regs_dma, 0, sizeof(s->regs_dma));
    s->n_write = 0;
    s->last_w = 0;
    s->last_h = 0;
    if (dirty) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-LCD: reset（寄存器影子与几何缓存归零，log_all=%s）\n",
                      s->log_all ? "on" : "off");
    }
}

static void lcd_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = lcd_realize;
    dc->reset = lcd_reset;
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo lcd_info = {
    .name = TYPE_D300_LCD,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(D300LCDState),
    .class_init = lcd_class_init,
};

static void lcd_register_types(void)
{
    type_register_static(&lcd_info);
}

type_init(lcd_register_types)

bool d300_add_lcd(MachineState *machine)
{
    const char *on = getenv("D300_LCD");
    DeviceState *dev;

    if (on == NULL || *on == '\0' || *on == '0') {
        return false;
    }
    dev = qdev_new(TYPE_D300_LCD);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    return true;
}

/* ==========================================================================
 * 0x40060000 显示/OSD/EDMA 引擎块：完成事件 → vec 0x25（默认关）
 *
 * 背景（results/analysis/ac50_vec25_natural_entry.md，静态链）：
 *   UI 动作回调 0x21CB2C / 0x248D66 在调用 0x17AC50 之前要画帧：
 *     0x1489C4 → 0x1333AC：写 0x4006008C/8E/90/92/94/98 几何与帧缓冲指针，
 *                          clr_flg(4,0xDFFFFFFF)，
 *                          sth 0x4600 → 0x40060080，然后
 *                          wai_flg(4, 0x20000000, mode=2)（0x13341E）。
 *     0x1616F0 → 0x161802：同样配置几何/帧缓冲，把 0x4700|b 写到 0x40060080
 *                          （共 3 次 kick，每次后 wai_flg(4,0x20000000,2)），
 *                          最后写 0 → 0x40060080 停机。
 *     0x14AAxx/0x1449xx/0x19F6xx 也走同一协议（命令 0x2800/0x4300/0x6800 等）。
 *   另一个命令寄存器 0x400600180（+0x180）写 0x4000/0x4004 后
 *   清 flag4 除 bit31 外所有位并 wai_flg(4,0x80000000,2)（0x146D38/0x146D5A）。
 *   两块命令共同的"完成"出口就是 vec 0x25 的 ISR（ROM 0x042AD2）：
 *      r6 = u16[0x40060032]
 *      bit 0x20 → 写回 r6 到 +0x32（应答），set_flg(4, 0x20000000)
 *      bit 0x08 → set_flg(4, 0x40000000)
 *      bit 0x04 → set_flg(4, 0x80000000)
 *   固件从未自己写 +0x32 的完成位，完成位由硬件置位；固件只写回读到的值。
 *   当前 QEMU 没建这块（写进未映射、读回 0），所以：
 *     - 不发 vec 0x25（isr_runtime.md：vec 0x25 全程 0 次受理）
 *     - ISR 不执行 → flag4 bit29 永不置位 → wai_flg 永久阻塞。
 *
 * 最小硬件语义（模型）：
 *   +0x00..+0x1FF  寄存器影子（大端字节存，读回上次写入值，含 +0x12/+0x14 时序、
 *                  +0x80..+0x98 命令/几何/帧缓冲指针、+0x180 命令）
 *   +0x80 写命令：写 0 = 停机（清完成位 0x20 并撤销 vec 0x25）；写非 0 = 启动
 *                  一笔传输 → 置 status bit 0x20 并经 fr_request_irq 请求 vec 0x25。
 *   +0x180 写命令：写非 0（0x4000/0x4004）→ 置 status bit 0x04 并请求 vec 0x25；
 *                  写 0 = 清 bit 0x04。
 *   +0x32 读（u16）：返回 status（bit 0x20/0x08/0x04）；+0x32 写：按写入位做
 *                  W1C 应答（固件写回刚读到的 r6），status 清 0 时撤销 vec 0x25。
 *   复位：清全部寄存器影子/status/计数并撤销 vec 0x25（不让旧的挂起活过 reset）。
 *
 * 模型假设（真机时序未导出）：
 *   1. "完成"在命令写入的瞬间发生（零延迟）。真机应是帧/EDMA 传输完成后置状态；
 *      零延迟与"先等再完成"在这个固件里等价——固件都是 kick 后立刻 wai_flg，
 *      ISR 先跑就把 flag 置好让 wai_flg 立即返回，后跑就唤醒等待，两种都会被
 *      真实的 wai_flg 服务消费，不改任何固件状态机。
 *   2. 级号默认 0x17：来自固件初始化循环 0x120B0E..0x120B1E 对 ICR 0x455 的写值
 *      （ldub/mask 0xE0/or 0x17/stb；同一循环中 tick vec 0x18 的 ICR 0x448 跳过，
 *      由 0x040456 单独写 0x12）。可用 D300_DISP_DONE_LVL 覆盖做 A/B。
 *   3. 0x40060000 块按 0x400 窗口建模（固件写到的最高偏移是 +0x192）。
 *   4. 命令字的具体编码不解释：除 0（停机）外任何非 0 值都视为"启动一笔"。
 * ========================================================================== */

#define OSD_CMD80_OFF   0x80
#define OSD_CMD180_OFF  0x180
#define OSD_STATUS_OFF  0x32
#define OSD_ST_DONE20   0x0020
#define OSD_ST_DONE04   0x0004

/* DMA 块 0x40020000+0x2000 的完成事件（0x146710 绘图/搬运函数等待 flag4 bit19）：
 *   固件在 0x146710 里配置 0x40020000/0x40021000 → clr_flg(4,0xFFF7FFFF)
 *   （只保留 bit19=0x80000）→ orh #0x8000,@0x40021FFC → 写 0x40021000/0x40020000
 *   → wai_flg(4,0x80000,2)（0x146876）。完成由 ISR 0x042C9E（倒序向量表
 *   TBR=0xEFC00：槽 = TBR+(255-vec)*4，vec 0x27 槽 0xEFF60 → 0x042C9E；
 *   固件 ICR 0x457=0x17，见 0x120B32..0x120B42）给出：
 *     r0 = u16[0x40021FFE]（0x40021000 + 0xFFE）
 *     bit 0x8000 → 写回 0x8000（W1C 应答）→ set_flg(4, 0x80000)
 * 延迟：D300_DISP_DMA_DELAY_US>0 时启动写只把完成排到 QEMU_CLOCK_VIRTUAL 定时器
 * （默认 0 = 启动写即完成，与前一版完全一致）。
 * 其它 DMA 通道（0x400F0000/0x401F0000/0x400B0000）见文件下方“辅助通道”。 */
#define D300_DISP_DMA_BASE 0x40020000
#define D300_DISP_DMA_SIZE 0x00002000
#define DMA_ARM_OFF        0x1FFC
#define DMA_ARM_BIT        0x8000
#define DMA_STATUS_OFF     0x1FFE
#define DMA_ST_DONE        0x8000

/* 辅助 DMA 通道块（vec 0x27 ISR 0x042C9E 里除主通道 0x40021FFE 之外还检查的三块）：
 *   ISR 0x042C9E（反汇编 0x042CA2..0x042D46）：
 *     r6=0x400F0000, r7=0x401F0000, r4=0x40021000, r2=0x400B0000
 *     u16[0x40021FFE] bit0x8000 → W1C 0x8000 → set_flg(4,0x80000)
 *     u16[0x400F000A] bit0x8000 → W1C 0x8000 → set_flg(4,0x100000)
 *     u16[0x401F000A] bit0x8000 → W1C 0x8000 → set_flg(4,0x200000)
 *     u16[0x400B0006] bit0x0080 → W1C 0x0080 → set_flg(6,0x20000)
 *   ⚠ 旧笔记把第三块写成 0x400B000A；反汇编 0x042D28 是 `ldi:8 #6,r13` +
 *     `lduh r2,r0` / `sth r2,r0`，真实地址 = 0x400B0000+0x6 = 0x400B0006。
 *
 *   固件写者（B3000112.bin 静态反汇编，详见 results/analysis/aux_dma_writers.md
 *   与 aux_dma_semantics.md）：
 *   · 启动期复位序列 0x120CD4：向三块 +0x00 各写 0（停机/取消语义；模型写 0 不触发）。
 *   · aux3 0x400B0000 真实 DMA 配置函数 0x150DCE（调用者 0x158FE6/0x15B720）与
 *     0x150F66（调用者 0x141F38←0x142E8C）：从描述符 RAM 0x9E6C4900 填表后
 *     clr_flg(6,~0x20000) → +0x06=0x8080 → +0x02=0x4020/0x40A0 →
 *     wai_flg(6,0x20000,2) → 完成后 +0x02=0x20。
 *     aux3 寄存器映射（反汇编逐笔核对，宽度按固件写指令）：
 *       +0x08 ← desc+0x1C（u16 符号扩展）；+0x0A ← desc+0x1E（u16 符号扩展）
 *       +0x10 ← base+0x11000（u32 缓冲指针）；+0x14 ← desc+0x18（u16）
 *       +0x20 ← base+0x19800（u32 缓冲指针）；+0x24 ← desc+0x18（u16）
 *       +0x30 ← base+0x22000（u32 缓冲指针）；+0x34 ← desc+0x18（u16）
 *       +0x1E ← desc+0x04（u16 符号扩展）；+0x22 ← desc+0x04（u16 符号扩展）
 *       +0x40 ← 调用参数 r11（u32）；+0x44=0；+0x48=0x2C00（u16）
 *     三缓冲指针的源/目的/长度归属未在仿真内闭环（边界，见报告）。
 *   · aux1 0x400F0000 / aux2 0x401F0000 经通用通道助手 0x132986/0x132B4A 配置：
 *     通道基址表 0x1BC804（索引 0=0x400F0000，1=0x401F0000）；调用链
 *     0x13075C ← 0x130E16/0x131956/0x131C86/0x132364/0x14DDE6。助手写
 *     +0x0A=0x8000 武装、+0x08=0、+0x02=0x4004/0x4000 命令（分支位来自描述符）。
 *
 *   位级语义（已确证 / 推断分列）：
 *     确证：aux3 完成位 = +0x06 bit 0x0080（ISR 读回 + W1C，探针 C 组回归）；
 *       aux1/aux2 完成位 = +0x0A bit 0x8000（ISR 同口径）。
 *     推断：+0x06 bit 0x8000 武装/启动使能（对齐主通道 arm 0x8000 @0x1FFC）；
 *       +0x02 为通道命令字（aux3 0x4020/0x40A0、完成回 0x20；aux1/2 0x4004/0x4000），
 *       0x20/0x40/0x80 各比特的字段含义未解码。
 *
 *   模型（取证/建模设施，默认关）：每个通道一个 0x100 窗口；真实固件序列 +0x02
 *   (bit 0x4000 GO；aux3 需先 +0x06 bit 0x8000 武装) = 触发一笔完成 → 置状态位并经
 *   vec 0x27 请求中断；状态寄存器支持读回与 W1C 应答（写状态位清对应位）。+0x00 非 0
 *   写为兼容旧探针的回退入口；三通道与主通道共享 vec27；只有全部状态位（含主通道）
 *   都清 0 才撤销挂起请求。 */
#define D300_DMA_AUX_SIZE   0x100
#define D300_DMA_AUX_TRIG   0x00
#define D300_DMA_AUX_F_BASE  0x400F0000u
#define D300_DMA_AUX_1F_BASE 0x401F0000u
#define D300_DMA_AUX_B_BASE  0x400B0000u
#define D300_DMA_AUX_F_STOFF  0x0A
#define D300_DMA_AUX_F_STBIT  0x8000
#define D300_DMA_AUX_1F_STOFF 0x0A
#define D300_DMA_AUX_1F_STBIT 0x8000
#define D300_DMA_AUX_B_STOFF  0x06
#define D300_DMA_AUX_B_STBIT  0x0080
#define D300_DMA_AUX_B_ARM    0x8000
#define D300_DMA_AUX_B_CMDOFF 0x02
#define D300_DMA_AUX_B_GO     0x4000

typedef struct D300DispDone D300DispDone;

typedef struct D300DmaAux {
    MemoryRegion iomem;
    D300DispDone *parent;
    uint8_t regs[D300_DMA_AUX_SIZE];
    uint16_t status;
    bool armed;             /* aux3 +0x06 bit0x8000 武装位（0x150DCE/0x150F66） */
    uint16_t status_bit;
    uint16_t status_off;
    uint32_t base;
    const char *name;
    uint8_t flag_id;        /* 仅用于启动日志说明 ISR 会置哪个 flag */
    uint32_t flag_bit;
    uint32_t kicks;
    uint32_t acks;
    uint32_t status_reads;
    uint32_t n_write;
} D300DmaAux;

struct D300DispDone {
    MemoryRegion iomem;
    MemoryRegion dma_iomem;
    CPUArchState *env;
    uint8_t regs[D300_DISP_DONE_SIZE];
    uint16_t status;
    bool active;
    bool log_all;
    uint8_t vec;
    uint8_t level;
    uint32_t kicks;
    uint32_t acks;
    uint32_t status_reads;
    uint32_t n_write;
    /* 显示完成延迟（QEMU_CLOCK_VIRTUAL；0 = 写命令即完成） */
    int64_t disp_delay_ns;
    uint16_t disp_pending;      /* 延迟中尚未置入 status 的完成位 */
    int64_t disp_arm_ns;        /* 本次定时器装载时刻（用于日志实际等待） */
    QEMUTimer *disp_timer;
    /* DMA 块 0x40020000+0x2000 */
    uint8_t dma_regs[D300_DISP_DMA_SIZE];
    uint16_t dma_status;
    bool dma_armed;
    uint8_t dma_vec;
    uint8_t dma_level;
    uint32_t dma_kicks;
    uint32_t dma_acks;
    uint32_t dma_status_reads;
    uint32_t n_dma_write;
    /* DMA 完成延迟（0 = 启动写即完成） */
    int64_t dma_delay_ns;
    bool dma_pending;
    uint16_t dma_pending_cmd;
    int64_t dma_arm_ns;
    QEMUTimer *dma_timer;
    /* 其它 DMA 通道块（与主通道共用 vec 0x27） */
    D300DmaAux *aux[3];
};

static void dispdma_request(D300DispDone *s);
static void dispdma_maybe_cancel(D300DispDone *s);
static void dispdma_status_sync(D300DispDone *s);

static uint8_t osd_env_u8(const char *name, uint8_t dflt)
{
    const char *v = getenv(name);

    if (v == NULL || *v == '\0') {
        return dflt;
    }
    return (uint8_t)strtoul(v, NULL, 0);
}

/* 微秒级延迟配置 → 纳秒；默认 0（保持原零延迟行为）。上限 1 小时防溢出。 */
static int64_t osd_env_delay_ns(const char *name)
{
    const char *v = getenv(name);
    unsigned long long us;

    if (v == NULL || *v == '\0') {
        return 0;
    }
    if (*v == '-') {
        return 0;
    }
    us = strtoull(v, NULL, 0);
    if (us > 3600ULL * 1000000ULL) {
        us = 3600ULL * 1000000ULL;
    }
    return (int64_t)(us * 1000ULL);
}

static uint16_t osd_reg16(const D300DispDone *s, hwaddr off)
{
    return (uint16_t)((s->regs[off] << 8) | s->regs[off + 1]);
}

/* 显示延迟定时器到期：把延迟期间累积的完成位一次性置入 status 并请求 vec。 */
static void dispdone_delay_expire(void *opaque)
{
    D300DispDone *s = opaque;
    uint16_t bits = s->disp_pending;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t elapsed_ns = s->disp_arm_ns > 0 && now > s->disp_arm_ns
                          ? (uint64_t)(now - s->disp_arm_ns) : 0;

    if (bits == 0) {
        return;
    }
    s->disp_pending = 0;
    s->status |= bits;
    s->regs[OSD_STATUS_OFF] = (uint8_t)(s->status >> 8);
    s->regs[OSD_STATUS_OFF + 1] = (uint8_t)(s->status & 0xFF);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DISPDONE: 延迟完成（完成位 0x%04x，现 status 0x%04x，"
                  "请求延迟 %" PRIu64 "us，实际等待 %" PRIu64 "ns，step=%" PRIu64
                  " pc=%08x），请求 vec 0x%02x 级 0x%02x\n",
                  bits, s->status, (uint64_t)(s->disp_delay_ns / 1000),
                  elapsed_ns, lcd_step(), lcd_pc(), s->vec, s->level);
    if (s->env) {
        fr_request_irq(s->env, s->vec, s->level);
    }
}

static uint64_t dispdone_read(void *opaque, hwaddr off, unsigned size)
{
    D300DispDone *s = opaque;
    uint8_t buf[8];
    uint64_t v = 0;
    unsigned i;

    if (size > sizeof(buf) || off + size > D300_DISP_DONE_SIZE) {
        return 0;
    }
    memcpy(buf, s->regs + off, size);
    /* +0x32 状态字由设备持有：覆盖影子里的值 */
    for (i = 0; i < size; i++) {
        hwaddr a = off + i;

        if (a == OSD_STATUS_OFF) {
            buf[i] = (uint8_t)(s->status >> 8);
        } else if (a == OSD_STATUS_OFF + 1) {
            buf[i] = (uint8_t)(s->status & 0xFF);
        }
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | buf[i];
    }
    if (off <= OSD_STATUS_OFF && off + size > OSD_STATUS_OFF) {
        s->status_reads++;
        if (s->log_all || s->status_reads <= 4) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: 读状态 #%u -> 0x%04x（step=%" PRIu64
                          " pc=%08x）\n", s->status_reads, s->status,
                          lcd_step(), lcd_pc());
        }
    }
    return v;
}

/* 一次写里覆盖 +0x32 的字节 → 组成 16 位 W1C 掩码/值 */
static void osd_status_write(D300DispDone *s, hwaddr off, uint64_t val,
                             unsigned size)
{
    uint16_t wval = 0;
    uint16_t wmask = 0;
    uint16_t old = s->status;
    unsigned i;

    for (i = 0; i < size; i++) {
        hwaddr a = off + i;
        uint8_t b = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);

        if (a == OSD_STATUS_OFF) {
            wval |= (uint16_t)b << 8;
            wmask |= 0xFF00;
        } else if (a == OSD_STATUS_OFF + 1) {
            wval |= (uint16_t)b;
            wmask |= 0x00FF;
        }
    }
    if (wmask == 0) {
        return;
    }
    /* 固件把刚读到的 r6 原样写回：W1C 清掉已应答的位 */
    s->status &= (uint16_t)~(wval & wmask);
    s->regs[OSD_STATUS_OFF] = (uint8_t)(s->status >> 8);
    s->regs[OSD_STATUS_OFF + 1] = (uint8_t)(s->status & 0xFF);
    s->acks++;
    qemu_log_mask(LOG_UNIMP,
                  "FR-DISPDONE: 应答 #%u（写 0x%04x，mask 0x%04x）status 0x%04x"
                  " -> 0x%04x（step=%" PRIu64 " pc=%08x）\n",
                  s->acks, wval, wmask, old, s->status, lcd_step(), lcd_pc());
    if (s->status == 0 && s->env) {
        fr_cancel_irq(s->env, s->vec);
    }
}

static void osd_cmd_write(D300DispDone *s, hwaddr off, uint16_t cmd)
{
    uint16_t bit;
    const char *what;

    if (off == OSD_CMD80_OFF) {
        bit = OSD_ST_DONE20;
        what = "+0x80";
    } else {
        bit = OSD_ST_DONE04;
        what = "+0x180";
    }
    if (cmd != 0) {
        s->active = true;
        s->kicks++;
        if (s->disp_delay_ns > 0 && s->disp_timer != NULL) {
            /*
             * 非零延迟：命令先排入定时器，到期才置 status 并请求中断。
             * 忙期间（已有 pending）再次写非 0 命令：累加完成位并**重新装载**
             * 定时器（以最新命令写时刻 + 完整延迟为准，合并为一次到期完成）；
             * 写 0 停机只撤销对应命令位，若该命令位在 pending 中则同时取消
             * 对应位（全部取消时 timer_del），已在 status 中的位照旧清除。
             */
            bool busy = s->disp_pending != 0;
            int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

            s->disp_pending |= bit;
            s->disp_arm_ns = now;
            timer_mod(s->disp_timer, now + s->disp_delay_ns);
            if (s->log_all || s->kicks <= 8 || (s->kicks % 64) == 0) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-DISPDONE: 命令 #%u（%s <- 0x%04x）→ 延迟 %"
                              PRIu64 "us 后 status |= 0x%02x（忙中重装=%u，"
                              "pending 0x%04x），vec 0x%02x 级 0x%02x（step=%"
                              PRIu64 " pc=%08x）\n",
                              s->kicks, what, cmd,
                              (uint64_t)(s->disp_delay_ns / 1000), bit,
                              busy ? 1u : 0u, s->disp_pending, s->vec,
                              s->level, lcd_step(), lcd_pc());
            }
            return;
        }
        s->status |= bit;
        if (s->log_all || s->kicks <= 8 || (s->kicks % 64) == 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: 命令 #%u（%s <- 0x%04x）→ status |= 0x%02x"
                          "（现 0x%04x），请求 vec 0x%02x 级 0x%02x（step=%" PRIu64
                          " pc=%08x）\n",
                          s->kicks, what, cmd, bit, s->status, s->vec, s->level,
                          lcd_step(), lcd_pc());
        }
        if (s->env) {
            fr_request_irq(s->env, s->vec, s->level);
        }
    } else {
        bool was = s->active;
        bool pend_clr = (s->disp_pending & bit) != 0;

        s->active = false;
        if (pend_clr) {
            s->disp_pending &= (uint16_t)~bit;
            if (s->disp_pending == 0 && s->disp_timer != NULL) {
                timer_del(s->disp_timer);
            }
        }
        if (s->status & bit) {
            s->status &= (uint16_t)~bit;
            s->regs[OSD_STATUS_OFF] = (uint8_t)(s->status >> 8);
            s->regs[OSD_STATUS_OFF + 1] = (uint8_t)(s->status & 0xFF);
        }
        if (s->status == 0 && s->env) {
            fr_cancel_irq(s->env, s->vec);
        }
        if (s->log_all || was) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: 停机（%s <- 0），status 清 0x%02x（现 0x%04x）\n",
                          what, bit, s->status);
        }
        if (pend_clr) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: 停机取消延迟中的完成位 0x%02x（剩余 pending 0x%04x）\n",
                          bit, s->disp_pending);
        }
    }
}

static void dispdone_write(void *opaque, hwaddr off, uint64_t val,
                           unsigned size)
{
    D300DispDone *s = opaque;
    unsigned i;

    if (size > 4 || off + size > D300_DISP_DONE_SIZE) {
        return;
    }
    s->n_write++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DISPDONE: W %08x = 0x%0*" PRIx64 " size=%u step=%"
                      PRIu64 " pc=%08x\n",
                      (unsigned)(D300_DISP_DONE_BASE + off), size * 2, val,
                      size, lcd_step(), lcd_pc());
    }
    for (i = 0; i < size; i++) {
        s->regs[off + i] = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
    }
    /* 状态寄存器应答（W1C） */
    if (off <= OSD_STATUS_OFF + 1 && off + size > OSD_STATUS_OFF) {
        osd_status_write(s, off, val, size);
    }
    /* 命令寄存器：等写覆盖到"低字节"时用 16 位组合值触发（兼容 sth 整写
     * 以及极端情况下拆成两次 1 字节写） */
    if (off <= OSD_CMD80_OFF + 1 && off + size > OSD_CMD80_OFF + 1) {
        osd_cmd_write(s, OSD_CMD80_OFF, osd_reg16(s, OSD_CMD80_OFF));
    }
    if (off <= OSD_CMD180_OFF + 1 && off + size > OSD_CMD180_OFF + 1) {
        osd_cmd_write(s, OSD_CMD180_OFF, osd_reg16(s, OSD_CMD180_OFF));
    }
}

static const MemoryRegionOps dispdone_ops = {
    .read = dispdone_read,
    .write = dispdone_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

/* ---------------------- DMA 块 0x40020000 完成事件 ---------------------- */

static uint16_t dma_reg16(const D300DispDone *s, hwaddr off)
{
    return (uint16_t)((s->dma_regs[off] << 8) | s->dma_regs[off + 1]);
}

static void dispdma_status_sync(D300DispDone *s)
{
    s->dma_regs[DMA_STATUS_OFF] = (uint8_t)(s->dma_status >> 8);
    s->dma_regs[DMA_STATUS_OFF + 1] = (uint8_t)(s->dma_status & 0xFF);
}

static void dispdma_request(D300DispDone *s)
{
    if (s->env) {
        fr_request_irq(s->env, s->dma_vec, s->dma_level);
    }
}

/* 主通道与三块辅助通道共享 vec 0x27；仅当所有状态位都为 0 才撤销挂起请求 */
static bool dispdma_all_idle(const D300DispDone *s)
{
    int i;

    if (s->dma_status != 0) {
        return false;
    }
    for (i = 0; i < 3; i++) {
        if (s->aux[i] != NULL && s->aux[i]->status != 0) {
            return false;
        }
    }
    return true;
}

static void dispdma_maybe_cancel(D300DispDone *s)
{
    if (dispdma_all_idle(s) && s->env) {
        fr_cancel_irq(s->env, s->dma_vec);
    }
}

static void dispdma_complete(D300DispDone *s, uint16_t cmd)
{
    s->dma_armed = false;
    s->dma_status |= DMA_ST_DONE;
    dispdma_status_sync(s);
    s->dma_kicks++;
    if (s->log_all || s->dma_kicks <= 8 || (s->dma_kicks % 64) == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DISPDONE: DMA 命令 #%u（0x40020000 <- 0x%04x）→ "
                      "status |= 0x%04x（现 0x%04x），请求 vec 0x%02x 级 0x%02x"
                      "（step=%" PRIu64 " pc=%08x）\n",
                      s->dma_kicks, cmd, DMA_ST_DONE, s->dma_status,
                      s->dma_vec, s->dma_level, lcd_step(), lcd_pc());
    }
    dispdma_request(s);
}

/* 非零延迟：启动写只把完成排入 QEMU_CLOCK_VIRTUAL 定时器；忙中再次启动写
 * （重新武装后写 0x40020000+0）则重装定时器并合并为一次到期完成。 */
static void dispdma_schedule(D300DispDone *s, uint16_t cmd)
{
    bool busy = s->dma_pending;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    s->dma_armed = false;
    s->dma_pending = true;
    s->dma_pending_cmd = cmd;
    s->dma_kicks++;
    s->dma_arm_ns = now;
    timer_mod(s->dma_timer, now + s->dma_delay_ns);
    if (s->log_all || s->dma_kicks <= 8 || (s->dma_kicks % 64) == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DISPDONE: DMA 命令 #%u（0x40020000 <- 0x%04x）→ "
                      "延迟 %" PRIu64 "us 后 status |= 0x%04x（忙中重装=%u），"
                      "vec 0x%02x 级 0x%02x（step=%" PRIu64 " pc=%08x）\n",
                      s->dma_kicks, cmd,
                      (uint64_t)(s->dma_delay_ns / 1000), DMA_ST_DONE,
                      busy ? 1u : 0u, s->dma_vec, s->dma_level,
                      lcd_step(), lcd_pc());
    }
}

static void dispdma_delay_expire(void *opaque)
{
    D300DispDone *s = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t elapsed_ns = s->dma_arm_ns > 0 && now > s->dma_arm_ns
                          ? (uint64_t)(now - s->dma_arm_ns) : 0;

    if (!s->dma_pending) {
        return;
    }
    s->dma_pending = false;
    s->dma_status |= DMA_ST_DONE;
    dispdma_status_sync(s);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DISPDONE: DMA 延迟完成 #%u（0x40020000 <- 0x%04x）→ "
                  "status |= 0x%04x（现 0x%04x，请求延迟 %" PRIu64 "us，"
                  "实际等待 %" PRIu64 "ns，step=%" PRIu64 " pc=%08x），"
                  "请求 vec 0x%02x 级 0x%02x\n",
                  s->dma_kicks, s->dma_pending_cmd, DMA_ST_DONE,
                  s->dma_status, (uint64_t)(s->dma_delay_ns / 1000),
                  elapsed_ns, lcd_step(), lcd_pc(), s->dma_vec, s->dma_level);
    dispdma_request(s);
}

static uint64_t dispdma_read(void *opaque, hwaddr off, unsigned size)
{
    D300DispDone *s = opaque;
    uint8_t buf[8];
    uint64_t v = 0;
    unsigned i;

    if (size > sizeof(buf) || off + size > D300_DISP_DMA_SIZE) {
        return 0;
    }
    memcpy(buf, s->dma_regs + off, size);
    for (i = 0; i < size; i++) {
        hwaddr a = off + i;

        if (a == DMA_STATUS_OFF) {
            buf[i] = (uint8_t)(s->dma_status >> 8);
        } else if (a == DMA_STATUS_OFF + 1) {
            buf[i] = (uint8_t)(s->dma_status & 0xFF);
        }
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | buf[i];
    }
    if (off < DMA_STATUS_OFF + 2 && off + size > DMA_STATUS_OFF) {
        s->dma_status_reads++;
        if (s->log_all || s->dma_status_reads <= 4) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: DMA 读状态 #%u -> 0x%04x（step=%" PRIu64
                          " pc=%08x）\n", s->dma_status_reads, s->dma_status,
                          lcd_step(), lcd_pc());
        }
    }
    return v;
}

static void dispdma_write(void *opaque, hwaddr off, uint64_t val,
                          unsigned size)
{
    D300DispDone *s = opaque;
    unsigned i;

    if (size > 4 || off + size > D300_DISP_DMA_SIZE) {
        return;
    }
    s->n_dma_write++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DISPDONE: Wd %08x = 0x%0*" PRIx64 " size=%u step=%"
                      PRIu64 " pc=%08x\n",
                      (unsigned)(D300_DISP_DMA_BASE + off), size * 2, val,
                      size, lcd_step(), lcd_pc());
    }
    for (i = 0; i < size; i++) {
        s->dma_regs[off + i] = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
    }
    /* 0x40021FFE：完成状态位 0x8000，固件写回 0x8000 做 W1C 应答 */
    if (off < DMA_STATUS_OFF + 2 && off + size > DMA_STATUS_OFF) {
        uint16_t wval = 0;
        uint16_t wmask = 0;
        uint16_t old = s->dma_status;

        for (i = 0; i < size; i++) {
            hwaddr a = off + i;
            uint8_t b = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);

            if (a == DMA_STATUS_OFF) {
                wval |= (uint16_t)b << 8;
                wmask |= 0xFF00;
            } else if (a == DMA_STATUS_OFF + 1) {
                wval |= (uint16_t)b;
                wmask |= 0x00FF;
            }
        }
        if (wmask != 0) {
            s->dma_status &= (uint16_t)~(wval & wmask);
            dispdma_status_sync(s);
            s->dma_acks++;
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: DMA 应答 #%u（写 0x%04x，mask 0x%04x）"
                          "status 0x%04x -> 0x%04x（step=%" PRIu64 " pc=%08x）\n",
                          s->dma_acks, wval, wmask, old, s->dma_status,
                          lcd_step(), lcd_pc());
            dispdma_maybe_cancel(s);
        }
    }
    /* 0x40021FFC：orh #0x8000 置位 → 武装下一次启动写 */
    if (off < DMA_ARM_OFF + 2 && off + size > DMA_ARM_OFF) {
        uint16_t aval = 0;

        for (i = 0; i < size; i++) {
            hwaddr a = off + i;
            uint8_t b = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);

            if (a == DMA_ARM_OFF) {
                aval |= (uint16_t)b << 8;
            } else if (a == DMA_ARM_OFF + 1) {
                aval |= (uint16_t)b;
            }
        }
        if (aval & DMA_ARM_BIT) {
            s->dma_armed = true;
        }
    }
    /* 启动写：armed 后写 0x40020000+0（非 0）→ 一笔 DMA 完成（可延迟） */
    if (s->dma_armed && off <= 1 && off + size > 0) {
        uint16_t cmd = dma_reg16(s, 0);

        if (cmd != 0) {
            if (s->dma_delay_ns > 0 && s->dma_timer != NULL) {
                dispdma_schedule(s, cmd);
            } else {
                dispdma_complete(s, cmd);
            }
        }
    }
}

static const MemoryRegionOps dispdma_ops = {
    .read = dispdma_read,
    .write = dispdma_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

/* ---------------------- 其它 DMA 通道块（vec 0x27 共享） ---------------------- */

static void dma_aux_status_sync(D300DmaAux *a)
{
    a->regs[a->status_off] = (uint8_t)(a->status >> 8);
    a->regs[a->status_off + 1] = (uint8_t)(a->status & 0xFF);
}

static uint64_t dispdma_aux_read(void *opaque, hwaddr off, unsigned size)
{
    D300DmaAux *a = opaque;
    uint8_t buf[8];
    uint64_t v = 0;
    unsigned i;

    if (size > sizeof(buf) || off + size > D300_DMA_AUX_SIZE) {
        return 0;
    }
    memcpy(buf, a->regs + off, size);
    for (i = 0; i < size; i++) {
        hwaddr x = off + i;

        if (x == a->status_off) {
            buf[i] = (uint8_t)(a->status >> 8);
        } else if (x == a->status_off + 1) {
            buf[i] = (uint8_t)(a->status & 0xFF);
        }
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | buf[i];
    }
    if (off < a->status_off + 2 && off + size > a->status_off) {
        a->status_reads++;
        if (a->parent->log_all || a->status_reads <= 4) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: DMA 辅助读状态 %s #%u（+0x%02x）-> "
                          "0x%04x（step=%" PRIu64 " pc=%08x）\n",
                          a->name, a->status_reads, a->status_off, a->status,
                          lcd_step(), lcd_pc());
        }
    }
    return v;
}

static void dispdma_aux_write(void *opaque, hwaddr off, uint64_t val,
                              unsigned size)
{
    D300DmaAux *a = opaque;
    D300DispDone *s = a->parent;
    unsigned i;

    if (size > 4 || off + size > D300_DMA_AUX_SIZE) {
        return;
    }
    a->n_write++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DISPDONE: Wa %08x = 0x%0*" PRIx64 " size=%u step=%"
                      PRIu64 " pc=%08x\n",
                      (unsigned)(a->base + off), size * 2, val, size,
                      lcd_step(), lcd_pc());
    }
    for (i = 0; i < size; i++) {
        a->regs[off + i] = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
    }
    /* 状态寄存器 W1C 应答（ISR 读回 0x8000/0x80 后写回同一地址） */
    if (off < a->status_off + 2 && off + size > a->status_off) {
        uint16_t wval = 0;
        uint16_t wmask = 0;
        uint16_t old = a->status;

        for (i = 0; i < size; i++) {
            hwaddr x = off + i;
            uint8_t b = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);

            if (x == a->status_off) {
                wval |= (uint16_t)b << 8;
                wmask |= 0xFF00;
            } else if (x == a->status_off + 1) {
                wval |= (uint16_t)b;
                wmask |= 0x00FF;
            }
        }
        if (wmask != 0) {
            a->status &= (uint16_t)~(wval & wmask);
            if (a->base == D300_DMA_AUX_B_BASE && (wmask & D300_DMA_AUX_B_ARM)) {
                a->armed = (wval & D300_DMA_AUX_B_ARM) != 0;
            }
            dma_aux_status_sync(a);
            a->acks++;
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: DMA 辅助应答 %s #%u（+0x%02x 写 "
                          "0x%04x，mask 0x%04x）status 0x%04x -> 0x%04x"
                          "（armed=%d step=%" PRIu64 " pc=%08x）\n",
                          a->name, a->acks, a->status_off, wval, wmask, old,
                          a->status, (int)a->armed, lcd_step(), lcd_pc());
            dispdma_maybe_cancel(s);
        }
    }
    /* 真实固件启动寄存器 +0x02 (bit 0x4000 GO)：
     *   - aux1/aux2 (0x400F0000/0x401F0000)：由表 0x1BC804/0x1BC7FC 间接访问
     *     （0x132990/0x132B4A），clr_flg(4,~mask) → +0x02 <- 0x4000/0x4004 →
     *     wai_flg(4,mask,2) → +0x02 <- 0x0000。
     *   - aux3 (0x400B0000)：0x150DCE/0x150F66，需先 +0x06 <- 0x8080 武装
     *     (armed=true)，再 +0x02 <- 0x4020/0x40A0 触发，完成后 +0x02 <- 0x0020。 */
    if (off < D300_DMA_AUX_B_CMDOFF + 2 && off + size > D300_DMA_AUX_B_CMDOFF) {
        uint16_t cval = 0, cmask = 0;

        for (i = 0; i < size; i++) {
            hwaddr x = off + i;
            uint8_t b = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);

            if (x == D300_DMA_AUX_B_CMDOFF) {
                cval |= (uint16_t)b << 8;
                cmask |= 0xFF00;
            } else if (x == D300_DMA_AUX_B_CMDOFF + 1) {
                cval |= (uint16_t)b;
                cmask |= 0x00FF;
            }
        }
        bool need_arm = (a->base == D300_DMA_AUX_B_BASE);
        if ((cmask & D300_DMA_AUX_B_GO) && (cval & D300_DMA_AUX_B_GO) &&
            (!need_arm || a->armed)) {
            if (need_arm) {
                a->armed = false;
            }
            a->status |= a->status_bit;
            dma_aux_status_sync(a);
            a->kicks++;
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: DMA %s 真实序列触发 #%u（+0x02 <- "
                          "0x%04x）→ status@+0x%02x=0x%04x，请求 vec 0x%02x "
                          "级 0x%02x（ISR 置 flag%u 0x%x，step=%" PRIu64
                          " pc=%08x）\n",
                          a->name, a->kicks, cval, a->status_off, a->status,
                          s->dma_vec, s->dma_level, a->flag_id, a->flag_bit,
                          lcd_step(), lcd_pc());
            dispdma_request(s);
        }
    }
    /* 兼容回退：保留 +0x00 非 0 触发以兼容尚未迁移的旧探针（如 probe_vec25_delay_dma.py） */
    if (off == D300_DMA_AUX_TRIG && val != 0) {
        a->status |= a->status_bit;
        dma_aux_status_sync(a);
        a->kicks++;
        if (s->log_all || a->kicks <= 8 || (a->kicks % 64) == 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DISPDONE: DMA 辅助命令 %s #%u（0x%08x +0x00 <- "
                          "0x%0*" PRIx64 "）→ status@+0x%02x |= 0x%04x"
                          "（现 0x%04x），请求 vec 0x%02x 级 0x%02x"
                          "（ISR 置 flag%u 0x%x，step=%" PRIu64 " pc=%08x）\n",
                          a->name, a->kicks, (unsigned)a->base, size * 2, val,
                          a->status_off, a->status_bit, a->status, s->dma_vec,
                          s->dma_level, a->flag_id, a->flag_bit,
                          lcd_step(), lcd_pc());
        }
        dispdma_request(s);
    }
}

static const MemoryRegionOps dispdma_aux_ops = {
    .read = dispdma_aux_read,
    .write = dispdma_aux_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static D300DmaAux *dma_aux_create(D300DispDone *s, const char *name,
                                  uint32_t base, uint16_t status_off,
                                  uint16_t status_bit, uint8_t flag_id,
                                  uint32_t flag_bit)
{
    D300DmaAux *a = g_new0(D300DmaAux, 1);

    a->parent = s;
    a->name = name;
    a->base = base;
    a->status_off = status_off;
    a->status_bit = status_bit;
    a->flag_id = flag_id;
    a->flag_bit = flag_bit;
    memory_region_init_io(&a->iomem, NULL, &dispdma_aux_ops, a,
                          "d300.dispdma.aux", D300_DMA_AUX_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(), base, &a->iomem, 1);
    return a;
}

static void d300_dispdone_reset(void *opaque)
{
    D300DispDone *s = opaque;
    int i;
    bool dirty = s->n_write != 0 || s->status != 0 || s->disp_pending != 0 ||
                 s->n_dma_write != 0 || s->dma_status != 0 || s->dma_pending;

    for (i = 0; i < 3; i++) {
        if (s->aux[i] != NULL && (s->aux[i]->status != 0 ||
                                  s->aux[i]->n_write != 0)) {
            dirty = true;
        }
    }
    /* QOM/系统 reset：先取消尚未到期的两个延迟定时器，再清所有状态 */
    if (s->disp_timer != NULL) {
        timer_del(s->disp_timer);
    }
    if (s->dma_timer != NULL) {
        timer_del(s->dma_timer);
    }
    memset(s->regs, 0, sizeof(s->regs));
    s->status = 0;
    s->active = false;
    s->kicks = 0;
    s->acks = 0;
    s->status_reads = 0;
    s->n_write = 0;
    s->disp_pending = 0;
    s->disp_arm_ns = 0;
    memset(s->dma_regs, 0, sizeof(s->dma_regs));
    s->dma_status = 0;
    s->dma_armed = false;
    s->dma_pending = false;
    s->dma_pending_cmd = 0;
    s->dma_arm_ns = 0;
    s->dma_kicks = 0;
    s->dma_acks = 0;
    s->dma_status_reads = 0;
    s->n_dma_write = 0;
    for (i = 0; i < 3; i++) {
        D300DmaAux *a = s->aux[i];

        if (a == NULL) {
            continue;
        }
        memset(a->regs, 0, sizeof(a->regs));
        a->status = 0;
        a->armed = false;
        a->kicks = 0;
        a->acks = 0;
        a->status_reads = 0;
        a->n_write = 0;
    }
    if (s->env) {
        fr_cancel_irq(s->env, s->vec);
        fr_cancel_irq(s->env, s->dma_vec);
    }
    if (dirty) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DISPDONE: reset（定时器取消、寄存器影子/状态/计数清零，"
                      "撤销 vec 0x%02x/0x%02x）\n", s->vec, s->dma_vec);
    }
}

void d300_add_dispdone(MachineState *machine, CPUArchState *env)
{
    D300DispDone *s = g_new0(D300DispDone, 1);
    int i;

    s->env = env;
    s->vec = osd_env_u8("D300_DISP_DONE_VEC", 0x25);
    s->level = osd_env_u8("D300_DISP_DONE_LVL", 0x17);
    s->dma_vec = osd_env_u8("D300_DISP_DMA_VEC", 0x27);
    s->dma_level = osd_env_u8("D300_DISP_DMA_LVL", 0x17);
    s->disp_delay_ns = osd_env_delay_ns("D300_DISP_DONE_DELAY_US");
    s->dma_delay_ns = osd_env_delay_ns("D300_DISP_DMA_DELAY_US");
    s->log_all = d300_env_on("D300_DISP_DONE_LOG");
    /* 定时器先于 reset 注册与窗口创建，保证任何 reset 都能 timer_del */
    s->disp_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, dispdone_delay_expire, s);
    s->dma_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, dispdma_delay_expire, s);
    qemu_register_reset(d300_dispdone_reset, s);

    memory_region_init_io(&s->iomem, NULL, &dispdone_ops, s, "d300.dispdone",
                          D300_DISP_DONE_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_DISP_DONE_BASE, &s->iomem, 1);
    memory_region_init_io(&s->dma_iomem, NULL, &dispdma_ops, s, "d300.dispdma",
                          D300_DISP_DMA_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_DISP_DMA_BASE, &s->dma_iomem, 1);
    s->aux[0] = dma_aux_create(s, "0x400F0000", D300_DMA_AUX_F_BASE,
                               D300_DMA_AUX_F_STOFF, D300_DMA_AUX_F_STBIT,
                               4, 0x00100000);
    s->aux[1] = dma_aux_create(s, "0x401F0000", D300_DMA_AUX_1F_BASE,
                               D300_DMA_AUX_1F_STOFF, D300_DMA_AUX_1F_STBIT,
                               4, 0x00200000);
    s->aux[2] = dma_aux_create(s, "0x400B0000", D300_DMA_AUX_B_BASE,
                               D300_DMA_AUX_B_STOFF, D300_DMA_AUX_B_STBIT,
                               6, 0x00020000);

    qemu_log_mask(LOG_UNIMP,
                  "FR-DISPDONE: 0x%08x +0x%x 已建模（命令 +0x80→完成 0x20 / "
                  "+0x180→完成 0x04，+0x32 写回 W1C，vec 0x%02x 级 0x%02x；"
                  "显示完成延迟=%" PRIu64 "us（0=写命令即完成）；写日志=%s）\n",
                  D300_DISP_DONE_BASE, D300_DISP_DONE_SIZE, s->vec, s->level,
                  (uint64_t)(s->disp_delay_ns / 1000),
                  s->log_all ? "on" : "off");
    qemu_log_mask(LOG_UNIMP,
                  "FR-DISPDONE: DMA 0x%08x +0x%x 已建模（+0x%x orh 0x%04x 武装，"
                  "+0x0 写非 0 启动 → +0x%x 状态 0x%04x，vec 0x%02x 级 0x%02x；"
                  "DMA 完成延迟=%" PRIu64 "us（0=启动写即完成））\n",
                  D300_DISP_DMA_BASE, D300_DISP_DMA_SIZE,
                  DMA_ARM_OFF, DMA_ARM_BIT, DMA_STATUS_OFF, DMA_ST_DONE,
                  s->dma_vec, s->dma_level,
                  (uint64_t)(s->dma_delay_ns / 1000));
    for (i = 0; i < 3; i++) {
        D300DmaAux *a = s->aux[i];

        qemu_log_mask(LOG_UNIMP,
                      "FR-DISPDONE: DMA 辅助通道 %s +0x%x 已建模（+0x00 写非 0 "
                      "触发 → +0x%02x 状态位 0x%04x，写回 W1C；vec 0x%02x 级 "
                      "0x%02x，ISR 0x042C9E 置 flag%u 0x%x）\n",
                      a->name, D300_DMA_AUX_SIZE, a->status_off, a->status_bit,
                      s->dma_vec, s->dma_level, a->flag_id, a->flag_bit);
    }
}
