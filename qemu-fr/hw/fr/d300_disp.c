/*
 * d300_disp.c —— 两个"调度相关"的硬件寄存器替身（docs §49）
 *
 * 这两块不是我们发明的语义，是从 frbox 已有的三条证据链搬过来的
 * （docs/03-frbox.md §7.7 "原生调度"）：frbox 在 Python 侧把这两块建出来之后，
 * 任务才第一次真正换起来；我们 QEMU 侧一直没有，所以内核的调度器读到的
 * "最高优先级"永远是错的。
 *
 * ① 直接页 0x44：**请求调度**寄存器（只写不读）
 *      内核要换任务时：ldi:8 #1,r13 / dmovb @0x44（普通内存写，不是 int）
 *      固件从不读它 ⇒ 只能是硬件：写非 0 = 挂一条 vec 0x3F。
 *      写 0 = 撤销（旧版 frbox 只置不清，结果撤销掉的请求会在下一次开中断时
 *      被当成真请求受理，见 dev_dispatch.py 的 V40 注释）。
 *      向量级别取固件自己写进 ICR 的值 0x1E（48 个 ICR 里最低，调度器本该最低）。
 *
 * ② 0x3F4 写位图 / 0x3FC 读优先级号：**硬件优先级编码器**
 *      调度器 0x40E18 那类代码：把就绪位图写到 0x3F4，再从 0x3FC 读回一个号，
 *      乘 8 当就绪队列数组（13 条 × 8 字节）的下标。
 *      所以读回值必须是"最高优先级号" = 前导零个数 = 32 − bit_length(位图)。
 *      实测：0x50800000 → 1、0x80000000 → 0、0x00000001 → 31、0 → 32。
 *      少了这一环，调度器读回的是自己写进去的位图（一个天文数字）→ 下标越界。
 *
 * 默认**不建**（D300_DISPATCH=1 才建）：建了会改客户机读 0x3FC 的结果，
 * 既有 35/35 闸门必须保持不动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "cpu.h"

#include "d300_disp.h"

#define DISP_VEC   0x3F
#define DISP_LEVEL 0x1E

typedef struct D300Disp {
    MemoryRegion req_iomem;     /* 0x44 */
    MemoryRegion prio_iomem;    /* 0x3F4..0x3FF */
    CPUArchState *env;
    uint8_t latch;              /* 请求锁存 */
    uint8_t bmp[4];             /* 位图（大端） */
    uint32_t req_count;
    uint32_t prio_lookups;
} D300Disp;

/* ---- 0x44 ---- */

static uint64_t d300_disp_req_read(void *opaque, hwaddr off, unsigned size)
{
    D300Disp *s = opaque;

    return s->latch;
}

static void d300_disp_req_write(void *opaque, hwaddr off, uint64_t val,
                                unsigned size)
{
    D300Disp *s = opaque;

    if (val & 0xFF) {
        s->latch = 1;
        s->req_count++;
        /* 真硬件语义：锁存 + 请求；能不能受理由 ILM 决定（见 fr_request_irq） */
        if (s->env) {
            fr_request_irq(s->env, DISP_VEC, DISP_LEVEL);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-DISP: 请求调度 #%u（写 0x44=%u）\n",
                      s->req_count, (unsigned)(val & 0xFF));
    } else {
        s->latch = 0;           /* 撤销，别再让旧请求活到下一次开中断 */
        if (s->env) {
            fr_cancel_irq(s->env, DISP_VEC);
        }
        qemu_log_mask(LOG_UNIMP, "FR-DISP: 撤销调度请求\n");
    }
}

static const MemoryRegionOps d300_disp_req_ops = {
    .read = d300_disp_req_read,
    .write = d300_disp_req_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

/* ---- 0x3F4 / 0x3FC ---- */

static uint32_t d300_prio_of(const uint8_t bmp[4])
{
    uint32_t w = ((uint32_t)bmp[0] << 24) | ((uint32_t)bmp[1] << 16) |
                 ((uint32_t)bmp[2] << 8) | bmp[3];

    /*
     * 调度器要的是**前导零个数**（0x40E18 拿它 ×8 当就绪队列下标）。
     * 旧写法 `32 - clz32(w)` 是"最高位位置"（bit_length），两边差得很远：
     * 0x50800000 期望 1 实得 31、0x00000001 期望 31 实得 1，
     * 只有 w=0 和 w=0x8000 两个点碰巧相同。clz32(0) 本来就返回 32，无需特判。
     */
    return (uint32_t)clz32(w);
}

static uint64_t d300_disp_prio_read(void *opaque, hwaddr off, unsigned size)
{
    D300Disp *s = opaque;
    uint32_t prio = d300_prio_of(s->bmp);
    uint8_t b[4];
    uint64_t v = 0;
    unsigned i;

    b[0] = prio >> 24; b[1] = prio >> 16; b[2] = prio >> 8; b[3] = prio;

    /*
     * 窗口 12 字节：0..3 = 32 位就绪位图、4..7 = 空洞、8..11 = 优先级回读（0x3FC）。
     * 位图只有 bmp[4]，**读也要边界检查**：旧实现 `off < 8` 直接 bmp[off+i]，
     * 客户机 `ld @0x3F8`（off=4,size=4）会读到紧邻的 req_count/prio_lookups，
     * 把模型内部计数当成寄存器值返回。写路径一直有守卫，读路径漏了。
     */
    if (off + size > 12) {
        return 0;
    }
    if (off < 4) {
        if (off + size > 4) {
            return 0;
        }
        for (i = 0; i < size; i++) {
            v = (v << 8) | s->bmp[off + i];
        }
        return v;
    }
    if (off < 8) {
        return 0;                   /* 空洞：读回 0 */
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | b[off - 8 + i];
    }
    s->prio_lookups++;
    qemu_log_mask(LOG_UNIMP,
                  "FR-DISP: 优先级查询 #%u：位图 0x%02x%02x%02x%02x → %u\n",
                  s->prio_lookups, s->bmp[0], s->bmp[1], s->bmp[2], s->bmp[3],
                  prio);
    return v;
}

static void d300_disp_prio_write(void *opaque, hwaddr off, uint64_t val,
                                 unsigned size)
{
    D300Disp *s = opaque;
    unsigned i;

    /*
     * 只接受位图那 4 个字节。旧守卫是 `off + size > 8`，于是客户机写 0x3F8
     * （off=4,size=4）会写 bmp[4..7] —— **越界写**紧邻的 req_count/prio_lookups。
     */
    if (off + size > 4) {
        return;
    }
    for (i = 0; i < size; i++) {
        s->bmp[off + size - 1 - i] = (val >> (8 * i)) & 0xFF;
    }
}

static const MemoryRegionOps d300_disp_prio_ops = {
    .read = d300_disp_prio_read,
    .write = d300_disp_prio_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void d300_disp_reset(void *opaque)
{
    D300Disp *s = opaque;

    s->latch = 0;
    memset(s->bmp, 0, sizeof(s->bmp));
    s->req_count = 0;
    s->prio_lookups = 0;
    if (s->env) {
        fr_cancel_irq(s->env, DISP_VEC);
    }
}

void d300_add_disp(MachineState *machine, CPUArchState *env)
{
    D300Disp *s = g_new0(D300Disp, 1);

    s->env = env;
    qemu_register_reset(d300_disp_reset, s);

    memory_region_init_io(&s->req_iomem, NULL, &d300_disp_req_ops, s,
                          "d300.disp.req", 1);
    memory_region_add_subregion(get_system_memory(), D300_DISP_REQ, &s->req_iomem);

    memory_region_init_io(&s->prio_iomem, NULL, &d300_disp_prio_ops, s,
                          "d300.disp.prio", 12);
    memory_region_add_subregion(get_system_memory(), D300_DISP_PRIO,
                                &s->prio_iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-DISP: 0x%03x（请求调度）+ 0x%03x（优先级编码器）已建模\n",
                  D300_DISP_REQ, D300_DISP_PRIO);
}
