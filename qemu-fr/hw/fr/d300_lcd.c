/*
 * d300_lcd —— 显示控制器 / DMA 块的寄存器模型。说明见 d300_lcd.h。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "hw/sysbus.h"
#include "hw/qdev-properties.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "exec/address-spaces.h"

#include "d300_lcd.h"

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
