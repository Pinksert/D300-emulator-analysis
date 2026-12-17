/*
 * d300_iolog.c —— 0x4002_0000 / 0x4004_0000 的"只记录"窗口。说明见 .h。
 *
 * 实现要点：
 *   1. `impl.min_access_size = 1`：QEMU 把任何宽度拆成字节回调，端序问题消失
 *      （FR 是大端、宿主是小端，走 value 语义容易拧）。
 *   2. 读回"上次写入的字节"：只为让客户机的读-改-写（0x14C1B6、0x14C23A）
 *      路径完整；真实器件语义未知，不做任何解释。
 *   3. PC 取 `env->pc`（TB 起点），**不是**精确指令 PC —— 精确归属靠
 *      `-global fr-cpu.trace-insn` 的 step 轨迹，日志里的 step 就是桥。
 *   4. 日志走 `qemu_log_mask(LOG_UNIMP)`，与项目其它设备一致：
 *      `-d unimp -D file` 就能落盘。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "hw/sysbus.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "exec/address-spaces.h"

#include "d300_iolog.h"

/* NEED_CPU_H 由构建系统给出；这里拿的是 target/fr/cpu.h */
#include "cpu.h"

#define IOLOG_MAX_LOG 20000        /* 超过就只记计数，避免把磁盘写爆 */

struct D300IoLogState {
    SysBusDevice parent_obj;

    MemoryRegion dma;
    MemoryRegion disp;
    uint8_t shadow_dma[D300_IOLOG_DMA_SIZE];
    uint8_t shadow_disp[D300_IOLOG_DISP_SIZE];

    bool log_reads;
    uint64_t n_write;
    uint64_t n_read;
};

static uint64_t iolog_step(void)
{
    CPUState *cs = qemu_get_cpu(0);

    return cs == NULL ? 0 : cpu_env(cs)->insn_count;
}

static uint64_t iolog_pc(void)
{
    CPUState *cs = qemu_get_cpu(0);

    return cs == NULL ? 0 : (uint64_t)cpu_env(cs)->pc;
}

#define IOLOG_DEFINE(NAME, BASE, SIZE, SHADOW)                              \
static uint64_t NAME##_read(void *opaque, hwaddr off, unsigned size)        \
{                                                                           \
    D300IoLogState *s = opaque;                                             \
    uint64_t v = 0;                                                         \
    unsigned i;                                                             \
                                                                            \
    if (size > (SIZE) || off > (SIZE) - size) {                                              \
        return 0;                                                           \
    }                                                                       \
    for (i = 0; i < size; i++) {                                            \
        v = (v << 8) | s->SHADOW[off + i];                                  \
    }                                                                       \
    s->n_read++;                                                            \
    if (s->log_reads && s->n_write + s->n_read <= IOLOG_MAX_LOG) {          \
        qemu_log_mask(LOG_UNIMP,                                            \
                      "FR-IOLOG: R %08x = 0x%0*" PRIx64 " size=%u"          \
                      " step=%" PRIu64 " pc=%08x\n",                        \
                      (unsigned)((BASE) + off), size * 2, v, size,          \
                      iolog_step(), (unsigned)iolog_pc());                  \
    }                                                                       \
    return v;                                                               \
}                                                                           \
                                                                            \
static void NAME##_write(void *opaque, hwaddr off, uint64_t val,            \
                         unsigned size)                                     \
{                                                                           \
    D300IoLogState *s = opaque;                                             \
    unsigned i;                                                             \
                                                                            \
    if (size > (SIZE) || off > (SIZE) - size) {                                              \
        return;                                                             \
    }                                                                       \
    s->n_write++;                                                           \
    if (s->n_write + s->n_read <= IOLOG_MAX_LOG) {                          \
        qemu_log_mask(LOG_UNIMP,                                            \
                      "FR-IOLOG: W %08x = 0x%0*" PRIx64 " size=%u"          \
                      " step=%" PRIu64 " pc=%08x\n",                        \
                      (unsigned)((BASE) + off), size * 2, val, size,        \
                      iolog_step(), (unsigned)iolog_pc());                  \
    } else if ((s->n_write % 4096) == 0) {                                  \
        qemu_log_mask(LOG_UNIMP,                                            \
                      "FR-IOLOG: …已写 %" PRIu64 " 笔（后续只计数）\n",     \
                      s->n_write);                                          \
    }                                                                       \
    for (i = 0; i < size; i++) {                                            \
        s->SHADOW[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));        \
    }                                                                       \
}

IOLOG_DEFINE(dma, D300_IOLOG_DMA_BASE, D300_IOLOG_DMA_SIZE, shadow_dma)
IOLOG_DEFINE(disp, D300_IOLOG_DISP_BASE, D300_IOLOG_DISP_SIZE, shadow_disp)

static const MemoryRegionOps dma_ops = {
    .read = dma_read,
    .write = dma_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static const MemoryRegionOps disp_ops = {
    .read = disp_read,
    .write = disp_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static void iolog_realize(DeviceState *dev, Error **errp)
{
    D300IoLogState *s = D300_IOLOG(dev);
    const char *rd = getenv("D300_EXPEED_TRACE_R");

    s->log_reads = rd != NULL && *rd != '\0' && *rd != '0';

    memory_region_init_io(&s->dma, OBJECT(s), &dma_ops, s,
                          "d300.iolog.dma", D300_IOLOG_DMA_SIZE);
    memory_region_init_io(&s->disp, OBJECT(s), &disp_ops, s,
                          "d300.iolog.disp", D300_IOLOG_DISP_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_IOLOG_DMA_BASE, &s->dma, 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_IOLOG_DISP_BASE, &s->disp, 1);

    qemu_log_mask(LOG_UNIMP,
                  "FR-IOLOG: 记录窗口 %08x+%x / %08x+%x（读回上次写入值，"
                  "不模拟行为；读日志=%s）\n",
                  D300_IOLOG_DMA_BASE, D300_IOLOG_DMA_SIZE,
                  D300_IOLOG_DISP_BASE, D300_IOLOG_DISP_SIZE,
                  s->log_reads ? "on" : "off");
}

/* 复位：清影子与计数，保留 realize 配的 log_reads（环境变量开关） */
static void iolog_reset(DeviceState *dev)
{
    D300IoLogState *s = D300_IOLOG(dev);
    bool dirty = s->n_write != 0 || s->n_read != 0;

    memset(s->shadow_dma, 0, sizeof(s->shadow_dma));
    memset(s->shadow_disp, 0, sizeof(s->shadow_disp));
    s->n_write = 0;
    s->n_read = 0;
    if (dirty) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-IOLOG: reset（影子与读写计数归零，log_reads=%s）\n",
                      s->log_reads ? "on" : "off");
    }
}

static void iolog_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = iolog_realize;
    dc->reset = iolog_reset;
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo iolog_info = {
    .name = TYPE_D300_IOLOG,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(D300IoLogState),
    .class_init = iolog_class_init,
};

static void iolog_register_types(void)
{
    type_register_static(&iolog_info);
}

type_init(iolog_register_types)

bool d300_add_iolog(MachineState *machine)
{
    const char *on = getenv("D300_EXPEED_TRACE");
    DeviceState *dev;

    if (on == NULL || *on == '\0' || *on == '0') {
        return false;
    }
    dev = qdev_new(TYPE_D300_IOLOG);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    return true;
}
