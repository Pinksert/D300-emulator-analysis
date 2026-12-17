/*
 * d300_dev5c.c —— 0x5C002000 / 0x5C003000 这块"器件窗口"的最小从机
 *
 * 为什么建它（docs/realos-dispatch.md §69.6/§70）：
 *
 *   任务 17 走到 0x138432 → 0x1A4B42 → 0x1A4B88 之后卡住，那里是
 *       wai_sem(34) → clr_flg(17,0xFD) → twai_flg(17, ptn=2, mode=2, timeout)
 *   而 set_flg(17, 0x2) 全 ROM 只有 5 处、全在 0x1A4Bxx/0x1A4Cxx 这一个模块里，
 *   其中 0x1A4C7A / 0x1A4CAC 就在 **vec 0x33 的 ISR（0x1A4C3E）** 里
 *   （tools/isr_map.py 输出：`0x33  0x1A4C3E`）。
 *
 *   ⇒ 这条"互斥 + 完成"配对的完成事件，真机上应当由 0x5C002000 这块器件的
 *     中断给出。QEMU 侧这块地址一直在映射空气（写进未映射区），所以任务 17
 *     永远等不到那一位，`sta_tsk(24)`（全 ROM 唯一站点 0x1985B2）也就永远走不到。
 *
 * 语义（**替身**，不是真器件手册）：
 *
 *   0x5C002000  +0  命令寄存器（只写）：写 **0x52** = 门铃 → 请求 vec 0x33
 *                    读回是**状态字**（不是命令回声），默认 0x08（bit3）
 *                +1  状态字节（读）：默认 0x30（bit4|bit5）
 *                +9/+0xA 等参数，跟 RAM 一样存着
 *   0x5C003000  整块按 RAM 处理（ISR 会读 +0x34 那类寄存器）
 *
 *   窗口整体是"RAM 背影 + 一个门铃钩子"：客户机读回自己写的值，不会读空气。
 *
 * 为什么 +1 默认 0x30、+0 默认 0x08（都是**猜的**，但猜得有依据）：
 *   ISR 在 0x1A4C62 判 `btsth #0x8, [0x5C002000]`（bit3 = 这一笔完成了没有）；
 *   在 0x1A4C92 判 `u8[0x5C002001] & 0x30`，为 0 就走"没结果"分支、
 *   非 0 才走 0x1A4CAC 那条 `set_flg(17,0x2)`。
 *   A/B 实测（§70.3）：STAT=0x00 时 ISR 一次 set_flg 都不发（0x1A4CAC = 0）；
 *   STAT=0x30 时 23 次进 ISR、21 次 set_flg。所以默认取 0x30。
 *
 * 默认**不建**（D300_DEV5C=1 才建）：建了会改客户机读 0x5C00xxxx 的结果，
 * 既有 35/35 闸门只在默认配置下成立。
 *
 * 可调（用于 A/B，都在环境变量里，不设就是默认）：
 *   D300_DEV5C_VEC    中断向量，默认 0x33（= ISR 0x1A4C3E）
 *   D300_DEV5C_LEVEL  中断级号，默认 0x12（与系统节拍同一个级号）
 *   D300_DEV5C_CMD    门铃命令值，默认 0x52
 *   D300_DEV5C_STAT   +1 读回的状态字节，默认 0x30（bit4|bit5，见下）
 *   D300_DEV5C_ACK    非 0 时：写 0 到 +0 视为"应答"，重新武装门铃
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "cpu.h"

#include "d300_dev5c.h"
#include "d300_env.h"

/*
 * 只占 0x5C002000..0x5C002FFF。**不能**顺手做成 0x2000：
 * 0x5C003000 已经有 d300_ctr5c（0x5C003034 那个"随指令数递增"的计数器，
 * 应用在忙等它）。第一版用了 0x2000，把它整个盖掉，计数器永远不变 →
 * 整机走偏：任务 17 根本没起来，0x1A4B88 一次都没跑。这是**静默**的，
 * 只有对照 120 万步的 PC 计数才看得出来。
 */
#define DEV5C_SIZE  0x1000      /* 0x5C002000 .. 0x5C002FFF */
#define DEV5C_CMD   0x0         /* 门铃/命令（只写） */
#define DEV5C_STAT0 0x0         /* +0 的读回：状态字（设备持有） */
#define DEV5C_STAT  0x1         /* +1 状态字节（设备持有） */

typedef struct D300Dev5C {
    MemoryRegion iomem;
    CPUArchState *env;
    uint8_t ram[DEV5C_SIZE];
    uint8_t cmd;                /* 期望的门铃值 */
    uint8_t stat0;              /* +0 读回（设备持有，位含义未定，见文件头） */
    uint8_t stat;               /* +1 读回值（设备持有） */
    uint8_t vec;
    uint8_t level;
    bool oneshot;               /* true = 响一次就不再武装（A/B 对照） */
    bool armed;
    uint32_t doorbell_count;
    uint32_t stat_reads;
} D300Dev5C;

static uint8_t env_u8(const char *name, uint8_t dflt)
{
    const char *v = getenv(name);

    if (v == NULL || *v == '\0') {
        return dflt;
    }
    return (uint8_t)strtoul(v, NULL, 0);
}

static uint64_t dev5c_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dev5C *s = opaque;
    uint8_t buf[8];
    uint64_t v = 0;
    unsigned i;

    if (off + size > DEV5C_SIZE) {
        return 0;
    }
    memcpy(buf, s->ram + off, size);
    /*
     * +0 的读回与写入解耦：写进去的是命令（0x52），读回来是状态字。
     * 为什么必须分开：vec 0x33 的 ISR 在 0x1A4C62 做 `btsth #0x8, r4`
     * （测试 u16[0x5C002000] 的 bit3）判"这一笔完成没有"。第一版让 +0 回声
     * 写入值 0x52，bit3=0，ISR 于是走进"没完成"的分支，一次 set_flg 都不发。
     */
    if (off <= DEV5C_STAT0 && off + size > DEV5C_STAT0) {
        buf[DEV5C_STAT0 - off] = s->stat0;
    }
    /* +1 那一位归设备：客户机写了也不算 */
    if (off <= DEV5C_STAT && off + size > DEV5C_STAT) {
        buf[DEV5C_STAT - off] = s->stat;
        s->stat_reads++;
        if (s->stat_reads <= 8 || (s->stat_reads % 64) == 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DEV5C: 状态读 #%u（+1 = 0x%02x，门铃 %u 次）\n",
                          s->stat_reads, s->stat, s->doorbell_count);
        }
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | buf[i];
    }
    return v;
}

static void dev5c_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Dev5C *s = opaque;
    unsigned i;

    if (off + size > DEV5C_SIZE) {
        return;
    }
    for (i = 0; i < size; i++) {
        s->ram[off + size - 1 - i] = (val >> (8 * i)) & 0xFF;
    }

    /*
     * 门铃字节按大端口径取：off==0 的 1/2/4 字节写里，偏移 0 的字节是
     * val 的最高字节（固件实测是 stb，但总线宽度不该成为语义门限）。
     */
    if (off == DEV5C_CMD && size >= 1) {
        uint8_t b = (uint8_t)((val >> (8 * (size - 1))) & 0xFF);

        if (b == s->cmd && s->armed) {
            /* 默认"器件总是能用"：响完继续武装，下一次门铃还会完成。
             * D300_DEV5C_ONESHOT=1 才恢复"只响一次"，用来做 A/B。
             * 实测（§70）：只响一次时任务 17 第一次过闸门、之后再写 0x52
             * 就没人应答，于是又回到"卡在 twai_flg"的老样子。 */
            if (s->oneshot) {
                s->armed = false;
            }
            s->doorbell_count++;
            qemu_log_mask(LOG_UNIMP,
                          "FR-DEV5C: 门铃 #%u（+0 <- 0x%02x）→ 请求 vec 0x%02x"
                          " 级 0x%02x\n",
                          s->doorbell_count, b, s->vec, s->level);
            if (s->env) {
                fr_request_irq(s->env, s->vec, s->level);
            }
        } else if (b == 0) {
            /* 应答/清命令：真器件在这里清中断，这里只留痕 */
            qemu_log_mask(LOG_UNIMP, "FR-DEV5C: +0 <- 0（清命令）\n");
        } else {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DEV5C: +0 <- 0x%02x（不是门铃值 0x%02x）\n",
                          b, s->cmd);
        }
    }
}

static const MemoryRegionOps dev5c_ops = {
    .read = dev5c_read,
    .write = dev5c_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void d300_dev5c_reset(void *opaque)
{
    D300Dev5C *s = opaque;

    memset(s->ram, 0, sizeof(s->ram));
    s->armed = true;
    s->doorbell_count = 0;
    s->stat_reads = 0;
    if (s->env) {
        fr_cancel_irq(s->env, s->vec);
    }
}

void d300_add_dev5c(MachineState *machine, hwaddr base, CPUArchState *env)
{
    D300Dev5C *s = g_new0(D300Dev5C, 1);

    s->env = env;
    s->cmd = env_u8("D300_DEV5C_CMD", 0x52);
    s->stat0 = env_u8("D300_DEV5C_STAT0", 0x08);
    s->stat = env_u8("D300_DEV5C_STAT", 0x30);
    s->vec = env_u8("D300_DEV5C_VEC", 0x33);
    s->level = env_u8("D300_DEV5C_LEVEL", 0x12);
    s->oneshot = d300_env_on("D300_DEV5C_ONESHOT");
    s->armed = true;
    qemu_register_reset(d300_dev5c_reset, s);

    memory_region_init_io(&s->iomem, NULL, &dev5c_ops, s, "d300.dev5c",
                          DEV5C_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-DEV5C: 0x%08" HWADDR_PRIx " +0x%X 已建模"
                  "（门铃 0x%02x → vec 0x%02x/级 0x%02x，+0 读 0x%02x +1 读 0x%02x，%s）\n",
                  base, DEV5C_SIZE, s->cmd, s->vec, s->level, s->stat0, s->stat,
                  s->oneshot ? "只响一次" : "每次门铃都完成");
}
