/*
 * d300_watch —— 字节级内存写入监视器。实现说明见 d300_watch.h。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"

#include "d300_watch.h"

/* NEED_CPU_H 由构建系统给出；这里拿的是 target/fr/cpu.h */
#include "cpu.h"

typedef struct D300WatchState {
    MemoryRegion iomem;
    uint8_t *shadow;          /* 这 len 个字节的真值就存在这里 */
    hwaddr base;
    hwaddr len;
    FILE *fp;
    bool log_reads;
    bool own_fp;

    uint64_t n_write;
    uint64_t n_read;
    uint64_t n_write_same;    /* 写入值与旧值相同的次数（初始化清零时很多） */
} D300WatchState;

/*
 * 拿当前步数。insn_count 在 translate.c 里每条指令**执行完之后**自增，
 * 所以回调里读到的就是"已完成的指令数"，写这条指令的编号 = 该值 + 1。
 */
static uint64_t d300_watch_step(void)
{
    CPUState *cs = qemu_get_cpu(0);

    if (cs == NULL) {
        return 0;
    }
    /* QEMU 8.2 的 CPUArchState 紧跟 CPUState 分配，取法是 cpu_env() */
    return cpu_env(cs)->insn_count;
}

/*
 * 当前 env->pc。MMIO 回调里 env->pc 通常是所在 TB 的起点（不是写指令本身），
 * 与步数一起记录：步数用于对 trace 轨迹定位，pc 用于快速圈定写入函数。
 */
static uint32_t d300_watch_pc(void)
{
    CPUState *cs = qemu_get_cpu(0);

    if (cs == NULL) {
        return 0;
    }
    return cpu_env(cs)->pc;
}

static uint64_t d300_watch_read(void *opaque, hwaddr offset, unsigned size)
{
    D300WatchState *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (size > s->len || offset > s->len - size) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "d300-watch: 越界读 off=0x%" HWADDR_PRIx " size=%u\n",
                      offset, size);
        return 0;
    }
    for (i = 0; i < size; i++) {
        v |= (uint64_t)s->shadow[offset + i] << (8 * (size - 1 - i));
    }
    s->n_read++;
    if (s->log_reads && s->fp) {
        fprintf(s->fp, "R step=%" PRIu64 " addr=0x%" HWADDR_PRIx
                " size=%u val=0x%0*" PRIx64 " pc=0x%08X\n",
                d300_watch_step(), s->base + offset, size, size * 2, v,
                d300_watch_pc());
    }
    return v;
}

static void d300_watch_write(void *opaque, hwaddr offset, uint64_t value,
                             unsigned size)
{
    D300WatchState *s = opaque;
    unsigned i;

    if (size > s->len || offset > s->len - size) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "d300-watch: 越界写 off=0x%" HWADDR_PRIx " size=%u\n",
                      offset, size);
        return;
    }
    s->n_write++;
    if (s->fp) {
        bool same = true;

        for (i = 0; i < size; i++) {
            uint8_t nv = (uint8_t)(value >> (8 * (size - 1 - i)));
            if (s->shadow[offset + i] != nv) {
                same = false;
            }
        }
        if (same) {
            s->n_write_same++;
        }
        /*
         * 新旧值都打：只打新值看不出"从 0 到 0"的重复初始化，而重复初始化
         * 恰恰是区分"结构体清零"和"真的置位"的关键。
         */
        fprintf(s->fp, "W step=%" PRIu64 " addr=0x%" HWADDR_PRIx
                " size=%u old=", d300_watch_step(),
                s->base + offset, size);
        for (i = 0; i < size; i++) {
            fprintf(s->fp, "%02x", s->shadow[offset + i]);
        }
        fprintf(s->fp, " new=%0*" PRIx64 "%s pc=0x%08X\n",
                size * 2, value, same ? " (同值)" : "",
                d300_watch_pc());
        fflush(s->fp);
    }
    for (i = 0; i < size; i++) {
        s->shadow[offset + i] = (uint8_t)(value >> (8 * (size - 1 - i)));
    }
}

static const MemoryRegionOps d300_watch_ops = {
    .read = d300_watch_read,
    .write = d300_watch_write,
    /*
     * 强制拆成字节访问：既绕开端序（FR 大端 / x86 宿主小端），
     * 又让日志的 addr 精确到字节。
     */
    .impl = {
        .min_access_size = 1,
        .max_access_size = 1,
    },
    .endianness = DEVICE_NATIVE_ENDIAN,
    /*
     * valid 与 impl 是两件事：
     *   impl.max = 1  → 驱动只会收到 1 字节，日志地址精确到字节（要的）
     *   valid.max = 4 → **客户机允许做 2/4 字节访问**，QEMU 会先按 impl 拆成
     *                   4 次字节调用再转给我们。
     *
     * 这里原本写的是 valid.max = 1，后果很严重（2026-12-14 实测）：
     * 任何 2/4 字节访问都会被 memory_region_access_valid() 判非法，
     * 走 unassigned_mem_write() **静默丢弃**。于是：
     *   - 监视 0x40040000 时看到"0 笔写"，而固件其实在做 16 位写；
     *   - 监视 SDRAM 时，2/4 字节的写全被吞，扫描结果不可信。
     * 症状还特别像"固件没跑那段"，因为读回值也跟着不对。
     */
    .valid = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
};

static void d300_watch_reset(void *opaque)
{
    D300WatchState *s = opaque;

    memset(s->shadow, 0, s->len);
    s->n_write = 0;
    s->n_read = 0;
    s->n_write_same = 0;
}

/* 多个监视窗口共享同一个日志文件：首个非空 log_path 打开者持有，其余复用。 */
static FILE *g_watch_fp;

bool d300_add_watch(hwaddr base, hwaddr len,
                    const char *log_path, bool log_reads)
{
    D300WatchState *s;

    if (len == 0) {
        len = 4;
    }
    s = g_new0(D300WatchState, 1);
    s->base = base;
    s->len = len;
    s->shadow = g_new0(uint8_t, len);
    s->log_reads = log_reads;
    qemu_register_reset(d300_watch_reset, s);

    if (log_path && *log_path) {
        if (g_watch_fp == NULL) {
            g_watch_fp = fopen(log_path, "w");
            if (g_watch_fp == NULL) {
                warn_report("d300-watch: 打不开日志 %s，改写到 stderr", log_path);
            }
        }
        s->fp = g_watch_fp;
    }
    if (s->fp == NULL) {
        s->fp = stderr;
    }

    memory_region_init_io(&s->iomem, NULL, &d300_watch_ops, s,
                          "d300.watch", len);
    /* 后加入者优先：盖在 SDRAM 之上，只抢这 len 个字节 */
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);

    fprintf(s->fp, "# d300-watch base=0x%" HWADDR_PRIx " len=%" HWADDR_PRIu
            " (write 记录；步数=已执行指令数，写指令 = 步数+1)\n", base, len);
    fflush(s->fp);
    return true;
}
