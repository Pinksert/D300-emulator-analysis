/*
 * d300_cf.c -- Nikon D300 CF/IDE (CompactFlash/ATA) controller model
 *
 * Combines:
 *   1) Slot control/status window (+0x00..+0x0F, +0x100..+0x167) compatible
 *      with d300_dual60.c (RMW readback, +0x100 ready status 0x2C).
 *      D300 has a single physical CF card slot; the second MMIO window
 *      (0x61000000) exists in the controller map but is unpopulated/unwired
 *      and always reports empty (present=false, +0x100 = 0x80).
 *   2) ATA/CF PIO taskfile at +0x2000..+0x2007 / +0x200E (Memory mode) with
 *      I/O-mode alias +0x0200..+0x0207 / +0x020E, backed by
 *      an optional raw disk image (D300_CF_IMG), supporting:
 *        0xEC  IDENTIFY DEVICE (synthesized CF geometry matching image size)
 *        0x20  READ SECTORS (0x21 no-retry alias)
 *        0x30  WRITE SECTORS (0x31 no-retry alias; requires D300_CF_RW=1)
 *        0xEF  SET FEATURES
 *        0x91  INITIALIZE DEVICE PARAMETERS
 *        0xE7  FLUSH CACHE
 *        0xE0/0xE1  STANDBY / IDLE
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "exec/address-spaces.h"
#include "exec/cpu-common.h"
#include "sysemu/reset.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "d300_cf.h"
#include "d300_ser50.h"
#include "d300_env.h"

static D300Ser50State *g_cf_ser50;

void d300_cf_set_ser50(D300Ser50State *ser50)
{
    g_cf_ser50 = ser50;
}

#define CF_MMIO_SIZE      0x4000
#define CF_SECTOR_SIZE    512

/* Slot control/status offsets (verified from B3000111.bin @ 0x1A359C..0x1A425C) */
#define CF_R_SLOT_STATUS  0x100
#define CF_R_IRQ_CLR      0x103
#define CF_R_DMA_TRIG     0x104
#define CF_R_SLOT_RST     0x109
#define CF_DMA_BASE       0x400
/* Real FR30 on-chip DMAC channels (verified from B3000112.bin @ 0x1A4632..0x1A4716) */
#define CF_DMAC_BASE_A    0x00000DC0u
#define CF_DMAC_BASE_B    0x00000DE0u
#define CF_DMAC_SIZE      0x20

/* ATA taskfile register offsets (0x1A422A passes r5=0x27, r6=0x50) */
#define CF_ATA_DATA       0x2000
#define CF_ATA_ERR_FEAT   0x2001
#define CF_ATA_SECCNT     0x2002
#define CF_ATA_LBA0       0x2003
#define CF_ATA_LBA1       0x2004
#define CF_ATA_LBA2       0x2005
#define CF_ATA_DEVHEAD    0x2006
#define CF_ATA_CMD_STAT   0x2007
#define CF_ATA_ALT_CTL    0x200E

/* ATA Status bits */
#define ATA_SR_ERR        0x01
#define ATA_SR_DRQ        0x08
#define ATA_SR_DSC        0x10
#define ATA_SR_DRDY       0x40
#define ATA_SR_BSY        0x80

/* ATA Error bits */
#define ATA_ER_ABRT       0x04

typedef struct D300CFState {
    MemoryRegion iomem;
    int ch;
    bool present;
    bool rw;
    bool verbose;
    uint8_t slot_status;
    int fd;
    uint64_t total_sectors;

    /* On-chip DMAC channel (0x0DC0 for the CF slot, 0x0DE0 for the unused channel 1) */
    MemoryRegion dmac_iomem;
    uint8_t dmac_regs[CF_DMAC_SIZE];

    /* Raw register backing store (for RMW compatibility across 0x0000..0x3FFF) */
    uint8_t regs[CF_MMIO_SIZE];

    /* ATA taskfile state */
    uint8_t ata_err;
    uint8_t ata_feat;
    uint8_t ata_seccnt;
    uint8_t ata_lba0;
    uint8_t ata_lba1;
    uint8_t ata_lba2;
    uint8_t ata_devhead;
    uint8_t ata_status;
    uint8_t ata_devctl;

    /* Active PIO transfer state */
    uint8_t active_cmd;
    uint64_t xfer_lba;
    uint32_t xfer_secs_left;
    uint32_t buf_pos;
    uint8_t buf[CF_SECTOR_SIZE];

    /* Async IRQ timers & fault injection */
    bool async_irq;
    int64_t irq_delay_ns;
    QEMUTimer *cmd_irq_timer;
    QEMUTimer *tick_timer;
    bool tick_on;
    unsigned tick_vec;
    unsigned tick_lvl;
    int64_t tick_ns;
    int tick_count;
    int tick_max;
    int tick_kick;
    unsigned tick_inject_vec;
    int tick_inject_at;
    QEMUTimer *dma_irq_timer;
    uint32_t err_on_write;
    uint32_t write_cmd_count;
    uint32_t err_on_read;
    uint32_t read_cmd_count;
    bool last_dma_err;

    /* Stats */
    uint32_t reads;
    uint32_t writes;
    uint32_t cmd_count;
    uint32_t read_sectors;
    uint32_t write_sectors;
} D300CFState;

static void cf_cmd_irq_cb(void *opaque)
{
    D300CFState *s = opaque;
    if (g_cf_ser50) {
        d300_ser50_post_event(g_cf_ser50, s->ch);
    }
}

static void cf_dma_irq_cb(void *opaque)
{
    D300CFState *s = opaque;
    if (!g_cf_ser50) {
        return;
    }
    if (s->last_dma_err) {
        s->regs[CF_R_IRQ_CLR] |= 0x01; /* error bit for 0x001A48BC */
        s->ata_status = ATA_SR_DRDY | ATA_SR_DSC | ATA_SR_ERR;
        s->ata_err = ATA_ER_ABRT;
    } else {
        s->regs[CF_R_IRQ_CLR] |= 0x20; /* DMA OK bit for 0x001A48BC */
        s->ata_status = ATA_SR_DRDY | ATA_SR_DSC;
    }
    d300_ser50_post_event(g_cf_ser50, s->ch);
    if (g_cf_ser50->env) {
        fr_request_irq(g_cf_ser50->env, 0x3Cu + (unsigned)s->ch, 0x08u);
    }
}

static void cf_tick_cb(void *opaque)
{
    D300CFState *s = opaque;

    if (!s->tick_on || !g_cf_ser50 || !g_cf_ser50->env) {
        return;
    }
    if (s->tick_max > 0 && s->tick_count >= s->tick_max) {
        return;
    }
    s->tick_count++;
    {
        unsigned vec = (s->tick_kick > 0 && s->tick_count <= s->tick_kick)
                       ? 0x3Fu : s->tick_vec;
        if (s->tick_inject_at > 0 && s->tick_count == s->tick_inject_at &&
            s->tick_inject_vec > 0) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-TICK-INJECT: vec=0x%02X lvl=%u (#%d)\n",
                          s->tick_inject_vec, s->tick_lvl, s->tick_count);
            vec = s->tick_inject_vec;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-TICK: vec=0x%02X lvl=%u (#%d)\n",
                      vec, s->tick_lvl, s->tick_count);
        if (s->tick_count == 10 && d300_env_on("D300_TEST_PWR")) {
            uint8_t pwr = 0x80;
            cpu_physical_memory_write(0x9F58D09Bu, &pwr, 1);
            qemu_log_mask(LOG_UNIMP, "FR-TEST-PWR: set 0x9F58D09B = 0x80 at tick #10\n");
        }
        {
            const char *ipc50_s = getenv("D300_TEST_IPC50");
            if (ipc50_s && ipc50_s[0] && strcmp(ipc50_s, "0") != 0) {
                int at = (int)strtol(ipc50_s, NULL, 0);
                if (at <= 0) {
                    at = 1;
                }
                if (s->tick_count == at) {
                    uint8_t b98 = 0x80;
                    uint8_t b8f = 0x01;
                    uint8_t b73 = 0x00;
                    cpu_physical_memory_write(0x9F58D098u, &b98, 1);
                    cpu_physical_memory_write(0x9F58D08Fu, &b8f, 1);
                    cpu_physical_memory_read(0x9F58D873u, &b73, 1);
                    b73 |= 0x10u;
                    cpu_physical_memory_write(0x9F58D873u, &b73, 1);
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-TEST-IPC50: set 0x9F58D098=0x80 0x9F58D08F=0x01 0x9F58D873=0x%02x at tick #%d\n",
                                  b73, s->tick_count);
                }
            }
        }
        fr_request_irq(g_cf_ser50->env, vec, s->tick_lvl);
    }
    if (s->tick_timer && (s->tick_max <= 0 || s->tick_count < s->tick_max)) {
        int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        timer_mod(s->tick_timer, now + s->tick_ns);
    }
}

static void cf_schedule_cmd_irq(D300CFState *s)
{
    if (!g_cf_ser50) {
        return;
    }
    if (s->async_irq && s->cmd_irq_timer) {
        int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        timer_mod(s->cmd_irq_timer, now + s->irq_delay_ns);
    } else {
        d300_ser50_post_event(g_cf_ser50, s->ch);
    }
}

static void cf_schedule_dma_irq(D300CFState *s)
{
    if (!g_cf_ser50) {
        return;
    }
    if (s->async_irq && s->dma_irq_timer) {
        int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        timer_mod(s->dma_irq_timer, now + s->irq_delay_ns);
    } else {
        cf_dma_irq_cb(s);
    }
}

static void ata_put_str(uint8_t *dst, int word_off, int words, const char *s)
{
    size_t len = strlen(s);
    int i;

    for (i = 0; i < words; i++) {
        uint8_t c0 = (i * 2 < (int)len) ? (uint8_t)s[i * 2] : ' ';
        uint8_t c1 = (i * 2 + 1 < (int)len) ? (uint8_t)s[i * 2 + 1] : ' ';
        int o = (word_off + i) * 2;
        /* ATA IDENTIFY strings are byte-swapped per 16-bit word */
        dst[o]     = c1;
        dst[o + 1] = c0;
    }
}

static void ata_put_u16(uint8_t *dst, int word_off, uint16_t v)
{
    int o = word_off * 2;
    dst[o]     = (uint8_t)(v & 0xFF);
    dst[o + 1] = (uint8_t)((v >> 8) & 0xFF);
}

static void ata_build_identify(D300CFState *s)
{
    uint64_t secs = s->total_sectors ? s->total_sectors : (64ull * 1024 * 2);
    uint32_t lba28 = (secs > 0x0FFFFFFFull) ? 0x0FFFFFFFu : (uint32_t)secs;

    memset(s->buf, 0, sizeof(s->buf));
    /* Word 0: CompactFlash signature */
    ata_put_u16(s->buf, 0, 0x848A);
    /* Default CHS geometry (nominal) */
    ata_put_u16(s->buf, 1, (uint16_t)(secs > 16383 * 16 * 63 ? 16383 : (secs / (16 * 63) + 1)));
    ata_put_u16(s->buf, 3, 16);
    ata_put_u16(s->buf, 6, 63);
    /* Serial (10-19), Firmware (23-26), Model (27-46) */
    ata_put_str(s->buf, 10, 10, "QEMU-D300-CF00001");
    ata_put_str(s->buf, 23, 4, "1.12");
    ata_put_str(s->buf, 27, 20, "NIKON D300 QEMU CF");
    /* Capabilities: LBA supported (bit 9) */
    ata_put_u16(s->buf, 49, 0x0200);
    /* LBA28 total sectors (words 60-61) */
    ata_put_u16(s->buf, 60, (uint16_t)(lba28 & 0xFFFF));
    ata_put_u16(s->buf, 61, (uint16_t)((lba28 >> 16) & 0xFFFF));
    /* LBA48 supported (word 83 bit 10) + total sectors (words 100-103) */
    ata_put_u16(s->buf, 83, 0x4400);
    ata_put_u16(s->buf, 100, (uint16_t)(secs & 0xFFFF));
    ata_put_u16(s->buf, 101, (uint16_t)((secs >> 16) & 0xFFFF));
    ata_put_u16(s->buf, 102, (uint16_t)((secs >> 32) & 0xFFFF));
    ata_put_u16(s->buf, 103, (uint16_t)((secs >> 48) & 0xFFFF));
}

static uint64_t cf_current_lba(const D300CFState *s)
{
    uint64_t lba = ((uint64_t)(s->ata_devhead & 0x0F) << 24) |
                   ((uint64_t)s->ata_lba2 << 16) |
                   ((uint64_t)s->ata_lba1 << 8) |
                   (uint64_t)s->ata_lba0;
    return lba;
}

static void cf_load_sector(D300CFState *s, uint64_t lba)
{
    memset(s->buf, 0, sizeof(s->buf));
    if (s->fd >= 0 && lba < s->total_sectors) {
        off_t off = (off_t)lba * CF_SECTOR_SIZE;
        ssize_t n = pread(s->fd, s->buf, CF_SECTOR_SIZE, off);
        (void)n;
    }
    s->buf_pos = 0;
}

static void cf_store_sector(D300CFState *s, uint64_t lba)
{
    if (s->fd >= 0 && s->rw && lba < s->total_sectors) {
        off_t off = (off_t)lba * CF_SECTOR_SIZE;
        ssize_t n = pwrite(s->fd, s->buf, CF_SECTOR_SIZE, off);
        (void)n;
    }
    s->buf_pos = 0;
}

static uint16_t dmac_read_be16(const D300CFState *s, hwaddr off);
static void cf_run_dma_if_armed(D300CFState *s);

static void cf_exec_cmd(D300CFState *s, uint8_t cmd)
{
    uint32_t cnt = s->ata_seccnt ? s->ata_seccnt : 256;
    uint64_t lba = cf_current_lba(s);

    s->cmd_count++;
    s->active_cmd = cmd;
    s->ata_err = 0;
    /* 新命令清掉上一笔 DMA 错误锁存（否则写保护/写注入失败后的 DMA 读会被误判为错误） */
    s->last_dma_err = false;

    if (!s->present) {
        s->ata_err = ATA_ER_ABRT;
        s->ata_status = ATA_SR_ERR;
        return;
    }

    if (s->verbose) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-CF: ch%d CMD=0x%02X LBA=%" PRIu64 " CNT=%u\n",
                      s->ch, cmd, lba, cnt);
    }

    switch (cmd) {
    case 0xEC: /* IDENTIFY DEVICE */
        ata_build_identify(s);
        s->xfer_secs_left = 1;
        s->buf_pos = 0;
        s->ata_status = ATA_SR_DRDY | ATA_SR_DSC | ATA_SR_DRQ;
        s->regs[CF_R_IRQ_CLR] |= 0x04;
        break;
    case 0xC8: /* READ DMA */
    case 0x20: /* READ SECTORS */
    case 0x21: /* READ SECTORS (no retry) */
        s->read_cmd_count++;
        if (s->err_on_read != 0 && s->read_cmd_count == s->err_on_read) {
            s->last_dma_err = true;
            s->ata_status = ATA_SR_DRDY | ATA_SR_DSC | ATA_SR_ERR;
            s->ata_err = ATA_ER_ABRT;
            s->active_cmd = 0;
            s->regs[CF_R_IRQ_CLR] |= 0x04 | 0x01;
            if (dmac_read_be16(s, 0x04) & 0x8000u) {
                s->dmac_regs[0x04] &= ~0x80;
                s->dmac_regs[0x02] = 0x00;
                s->dmac_regs[0x03] = 0x00;
            }
            qemu_log_mask(LOG_UNIMP,
                          "FR-CF: ch%d INJECT ERR on read #%u lba=%" PRIu64 " cnt=%u -> ERR/ABRT\n",
                          s->ch, s->read_cmd_count, lba, cnt);
            break;
        }
        s->last_dma_err = false;
        s->xfer_lba = lba;
        s->xfer_secs_left = cnt;
        cf_load_sector(s, lba);
        s->ata_status = ATA_SR_DRDY | ATA_SR_DSC | ATA_SR_DRQ;
        s->regs[CF_R_IRQ_CLR] |= 0x04;
        if (dmac_read_be16(s, 0x04) & 0x8000u) {
            cf_run_dma_if_armed(s);
        }
        break;
    case 0xCA: /* WRITE DMA */
    case 0x30: /* WRITE SECTORS */
    case 0x31: /* WRITE SECTORS (no retry) */
        s->write_cmd_count++;
        if (!s->rw) {
            s->last_dma_err = true;
            s->ata_status = ATA_SR_DRDY | ATA_SR_DSC | ATA_SR_ERR;
            s->ata_err = ATA_ER_ABRT;
            s->active_cmd = 0;
            s->regs[CF_R_IRQ_CLR] |= 0x04 | 0x01;
            if (dmac_read_be16(s, 0x04) & 0x8000u) {
                s->dmac_regs[0x04] &= ~0x80;
                s->dmac_regs[0x02] = 0x00;
                s->dmac_regs[0x03] = 0x00;
            }
            qemu_log_mask(LOG_UNIMP,
                          "FR-CF: ch%d WRITE PROTECTED (rw=0) lba=%" PRIu64 " cnt=%u -> ERR/ABRT\n",
                          s->ch, lba, cnt);
            break;
        }
        if (s->err_on_write != 0 && s->write_cmd_count == s->err_on_write) {
            s->last_dma_err = true;
            s->ata_status = ATA_SR_DRDY | ATA_SR_DSC | ATA_SR_ERR;
            s->ata_err = ATA_ER_ABRT;
            s->active_cmd = 0;
            s->regs[CF_R_IRQ_CLR] |= 0x04 | 0x01;
            if (dmac_read_be16(s, 0x04) & 0x8000u) {
                s->dmac_regs[0x04] &= ~0x80;
                s->dmac_regs[0x02] = 0x00;
                s->dmac_regs[0x03] = 0x00;
            }
            qemu_log_mask(LOG_UNIMP,
                          "FR-CF: ch%d INJECT ERR on write #%u lba=%" PRIu64 " cnt=%u -> ERR/ABRT\n",
                          s->ch, s->write_cmd_count, lba, cnt);
            break;
        }
        s->last_dma_err = false;
        s->xfer_lba = lba;
        s->xfer_secs_left = cnt;
        s->buf_pos = 0;
        s->ata_status = ATA_SR_DRDY | ATA_SR_DSC | ATA_SR_DRQ;
        s->regs[CF_R_IRQ_CLR] |= 0x04;
        if (dmac_read_be16(s, 0x04) & 0x8000u) {
            cf_run_dma_if_armed(s);
        }
        break;
    case 0xEF: /* SET FEATURES */
    case 0x91: /* INITIALIZE DEVICE PARAMETERS */
    case 0xE7: /* FLUSH CACHE */
    case 0xE0: /* STANDBY IMMEDIATE */
    case 0xE1: /* IDLE IMMEDIATE */
        s->xfer_secs_left = 0;
        s->ata_status = ATA_SR_DRDY | ATA_SR_DSC;
        break;
    default:
        s->xfer_secs_left = 0;
        s->ata_err = ATA_ER_ABRT;
        s->ata_status = ATA_SR_DRDY | ATA_SR_ERR;
        qemu_log_mask(LOG_UNIMP,
                      "FR-CF: ch%d unsupported ATA CMD=0x%02X -> ABRT\n",
                      s->ch, cmd);
        break;
    }
}

static uint8_t cf_data_read_byte(D300CFState *s)
{
    uint8_t b = 0;

    if (!(s->ata_status & ATA_SR_DRQ)) {
        return 0;
    }
    b = s->buf[s->buf_pos++];
    if (s->buf_pos >= CF_SECTOR_SIZE) {
        if (s->active_cmd == 0x20 || s->active_cmd == 0x21) {
            s->read_sectors++;
        }
        if (s->xfer_secs_left > 0) {
            s->xfer_secs_left--;
        }
        if (s->xfer_secs_left > 0 &&
            (s->active_cmd == 0x20 || s->active_cmd == 0x21)) {
            s->xfer_lba++;
            cf_load_sector(s, s->xfer_lba);
        } else {
            s->ata_status = ATA_SR_DRDY | ATA_SR_DSC;
            s->active_cmd = 0;
        }
    }
    return b;
}

static void cf_data_write_byte(D300CFState *s, uint8_t b)
{
    if (!(s->ata_status & ATA_SR_DRQ)) {
        return;
    }
    s->buf[s->buf_pos++] = b;
    if (s->buf_pos >= CF_SECTOR_SIZE) {
        if (s->active_cmd == 0x30 || s->active_cmd == 0x31) {
            cf_store_sector(s, s->xfer_lba);
            s->write_sectors++;
            s->xfer_lba++;
        }
        if (s->xfer_secs_left > 0) {
            s->xfer_secs_left--;
        }
        if (s->xfer_secs_left == 0) {
            s->ata_status = ATA_SR_DRDY | ATA_SR_DSC;
            s->active_cmd = 0;
        }
    }
}

static inline hwaddr cf_norm_ata_off(hwaddr off)
{
    /* I/O mode (COR=0x41) maps ATA taskfile at +0x0200..+0x0207 / +0x020E,
     * Memory mode (COR=0x40) maps it at +0x2000..+0x2007 / +0x200E. */
    if ((off >= 0x0200 && off <= 0x0207) || off == 0x020E) {
        return 0x2000 + (off - 0x0200);
    }
    return off;
}

static uint64_t d300_cf_read(void *opaque, hwaddr off, unsigned size)
{
    D300CFState *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > CF_MMIO_SIZE) {
        return 0;
    }
    s->reads++;

    /* Special-case PIO data port reads (16-bit or 32-bit burst) */
    if (cf_norm_ata_off(off) == CF_ATA_DATA && (s->ata_status & ATA_SR_DRQ)) {
        for (i = 0; i < size; i++) {
            v = (v << 8) | cf_data_read_byte(s);
        }
        return v;
    }

    for (i = 0; i < size; i++) {
        hwaddr a = off + i;
        hwaddr na = cf_norm_ata_off(a);
        uint8_t b;

        switch (na) {
        case CF_R_SLOT_STATUS:
            b = s->slot_status;
            break;
        case CF_ATA_ERR_FEAT:
            b = s->ata_err;
            break;
        case CF_ATA_SECCNT:
            b = s->ata_seccnt;
            break;
        case CF_ATA_LBA0:
            b = s->ata_lba0;
            break;
        case CF_ATA_LBA1:
            b = s->ata_lba1;
            break;
        case CF_ATA_LBA2:
            b = s->ata_lba2;
            break;
        case CF_ATA_DEVHEAD:
            b = s->ata_devhead;
            break;
        case CF_ATA_CMD_STAT:
        case CF_ATA_ALT_CTL:
            b = s->ata_status;
            break;
        default:
            b = s->regs[a];
            break;
        }
        v = (v << 8) | b;
    }
    if (s->verbose && (s->reads <= 200 || (off >= 0x0100 && off <= 0x010F) ||
                       off == 0x70 || (off >= 0x0200 && off <= 0x020E) || (off >= 0x2000 && off <= 0x200E)) &&
        s->reads <= 1000) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-CF: ch%d R +0x%04" HWADDR_PRIx " sz=%u -> 0x%" PRIx64 "\n",
                      s->ch, off, size, v);
    }
    return v;
}

static uint32_t cf_read_be32(const D300CFState *s, hwaddr off)
{
    if (off + 4 > CF_MMIO_SIZE) {
        return 0;
    }
    return ((uint32_t)s->regs[off] << 24) |
           ((uint32_t)s->regs[off + 1] << 16) |
           ((uint32_t)s->regs[off + 2] << 8) |
           (uint32_t)s->regs[off + 3];
}

static uint32_t dmac_read_be32(const D300CFState *s, hwaddr off)
{
    if (off + 4 > CF_DMAC_SIZE) {
        return 0;
    }
    return ((uint32_t)s->dmac_regs[off] << 24) |
           ((uint32_t)s->dmac_regs[off + 1] << 16) |
           ((uint32_t)s->dmac_regs[off + 2] << 8) |
           (uint32_t)s->dmac_regs[off + 3];
}

static uint16_t dmac_read_be16(const D300CFState *s, hwaddr off)
{
    if (off + 2 > CF_DMAC_SIZE) {
        return 0;
    }
    return ((uint16_t)s->dmac_regs[off] << 8) |
           (uint16_t)s->dmac_regs[off + 1];
}

static uint64_t d300_dmac_read(void *opaque, hwaddr off, unsigned size)
{
    D300CFState *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > CF_DMAC_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->dmac_regs[off + i];
    }
    return v;
}

static void d300_dmac_write(void *opaque, hwaddr off, uint64_t val,
                            unsigned size)
{
    D300CFState *s = opaque;
    unsigned i;

    if (off + size > CF_DMAC_SIZE) {
        return;
    }
    for (i = 0; i < size; i++) {
        s->dmac_regs[off + i] =
            (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
    }
    if (s->verbose && off == 0x04 && (val & 0x8000u)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-CF: ch%d DMAC ARM cfg=0x%04" PRIx64 " addr=0x%08X cnt=%u\n",
                      s->ch, val, dmac_read_be32(s, 0x0C),
                      dmac_read_be32(s, 0x18));
    }
}

static const MemoryRegionOps d300_dmac_ops = {
    .read = d300_dmac_read,
    .write = d300_dmac_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void cf_run_dma_if_armed(D300CFState *s)
{
    /*
     * Verified from B3000112.bin @ 0x001A4632..0x001A46A2 & 0x001A4260..0x001A4298:
     *   Real DMA engine is FR30 on-chip DMAC @ 0x0DC0 (CF slot) / 0x0DE0 (unused channel 1):
     *     +0x00 (u16): 0x0123 (CF->SDRAM read) / 0x0213 (SDRAM->CF write)
     *     +0x04 (u16): 0x01A5 / 0x50AD | 0x8000 (enable/start bit 15)
     *     +0x08 (u32): peripheral FIFO port (0x60000400)
     *     +0x0C (u32): SDRAM buffer address
     *     +0x14 (u32): end address (write only)
     *     +0x18 (u32): byte count
     * Falls back to legacy base+0x404/+0x408 only when DMAC bit 15 is clear.
     */
    uint16_t dmac_cfg = dmac_read_be16(s, 0x04);
    bool use_dmac = (dmac_cfg & 0x8000u) != 0;
    uint32_t dst_addr = use_dmac ? dmac_read_be32(s, 0x0C)
                                 : cf_read_be32(s, CF_DMA_BASE + 0x04);
    uint32_t byte_cnt = use_dmac ? dmac_read_be32(s, 0x18)
                                 : cf_read_be32(s, CF_DMA_BASE + 0x08);
    uint64_t lba = cf_current_lba(s);

    if (!s->present || s->fd < 0 || byte_cnt == 0 || dst_addr == 0) {
        return;
    }
    if (byte_cnt > 16 * 1024 * 1024) {
        byte_cnt = 16 * 1024 * 1024;
    }
    if (s->active_cmd == 0x20 || s->active_cmd == 0x21 ||
        s->active_cmd == 0xC8) {
        uint8_t *tmp = g_malloc0(byte_cnt);
        off_t off = (off_t)lba * CF_SECTOR_SIZE;
        ssize_t n = pread(s->fd, tmp, byte_cnt, off);
        if (n > 0) {
            cpu_physical_memory_write(dst_addr, tmp, (hwaddr)n);
            s->read_sectors += (uint32_t)((n + CF_SECTOR_SIZE - 1) / CF_SECTOR_SIZE);
        }
        g_free(tmp);
        if (use_dmac) {
            s->dmac_regs[0x04] &= ~0x80;
            /* 0x001A4790 requires DMAC +0x02 u16 bit 13 (0x2000) for TC OK (r4=0) */
            s->dmac_regs[0x02] = 0x20;
            s->dmac_regs[0x03] = 0x00;
        }
        /* B3000112.bin @ 0x001A4320 polls ATA status == 0x58 (DRDY|DSC|DRQ) after twai_flg(7) */
        s->ata_status = ATA_SR_DRDY | ATA_SR_DSC | ATA_SR_DRQ;
        s->active_cmd = 0;
        s->regs[CF_R_IRQ_CLR] |= 0x04;
        if (s->verbose) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-CF: ch%d DMA READ lba=%" PRIu64 " -> 0x%08X (%u B)\n",
                          s->ch, lba, dst_addr, byte_cnt);
        }
    } else if ((s->active_cmd == 0x30 || s->active_cmd == 0x31 ||
                s->active_cmd == 0xCA) && s->rw) {
        /* For SDRAM->CF write (DMAC +0x00 = 0x0213), DMAC +0x08 is SDRAM src and +0x0C is FIFO */
        uint32_t src_addr = use_dmac ? dmac_read_be32(s, 0x08) : dst_addr;
        uint8_t *tmp = g_malloc0(byte_cnt);
        off_t off = (off_t)lba * CF_SECTOR_SIZE;
        cpu_physical_memory_read(src_addr, tmp, byte_cnt);
        ssize_t n = pwrite(s->fd, tmp, byte_cnt, off);
        (void)n;
        g_free(tmp);
        s->write_sectors += (uint32_t)((byte_cnt + CF_SECTOR_SIZE - 1) / CF_SECTOR_SIZE);
        if (use_dmac) {
            s->dmac_regs[0x04] &= ~0x80;
            /* 0x001A4790 requires DMAC +0x02 u16 bit 13 (0x2000) for TC OK (r4=0) */
            s->dmac_regs[0x02] = 0x20;
            s->dmac_regs[0x03] = 0x00;
        }
        /* Keep ATA_SR_DRQ until firmware writes +0x0117, matching READ path */
        s->ata_status = ATA_SR_DRDY | ATA_SR_DSC | ATA_SR_DRQ;
        s->active_cmd = 0;
        s->regs[CF_R_IRQ_CLR] |= 0x04;
        if (s->verbose) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-CF: ch%d DMA WRITE 0x%08X -> lba=%" PRIu64 " (%u B)\n",
                          s->ch, src_addr, lba, byte_cnt);
        }
    }
}

static void d300_cf_write(void *opaque, hwaddr off, uint64_t val,
                          unsigned size)
{
    D300CFState *s = opaque;
    unsigned i;

    if (off + size > CF_MMIO_SIZE) {
        return;
    }
    s->writes++;

    if (s->verbose && s->writes <= 500) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-CF: ch%d W +0x%04" HWADDR_PRIx " sz=%u <- 0x%" PRIx64 "\n",
                      s->ch, off, size, val);
    }

    if (cf_norm_ata_off(off) == CF_ATA_DATA && (s->ata_status & ATA_SR_DRQ)) {
        for (i = 0; i < size; i++) {
            uint8_t b = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
            cf_data_write_byte(s, b);
        }
        return;
    }

    for (i = 0; i < size; i++) {
        hwaddr a = off + i;
        hwaddr na = cf_norm_ata_off(a);
        uint8_t b = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);

        switch (na) {
        case CF_R_SLOT_STATUS:
            /* Read-only slot status */
            break;
        case 0x0102: {
            uint8_t prev = s->regs[a];
            s->regs[a] = b;
            /* Card-detect IRQ enable (0x40) with card present: delay CD IRQ via D300_CF_CD_DELAY_MS */
            if ((b & 0x40) && !(prev & 0x40) &&
                s->present && d300_env_on("D300_CF_CD_IRQ") && g_cf_ser50) {
                s->regs[CF_R_IRQ_CLR] |= 0x08;
                if (s->cmd_irq_timer) {
                    const char *cd_ms = getenv("D300_CF_CD_DELAY_MS");
                    int64_t ms = (cd_ms && cd_ms[0]) ? strtoll(cd_ms, NULL, 0) : 15;
                    if (ms < 1) {
                        ms = 1;
                    }
                    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                    timer_mod(s->cmd_irq_timer, now + ms * 1000000LL);
                } else {
                    cf_schedule_cmd_irq(s);
                }
            }
            break;
        }
        case CF_R_IRQ_CLR:
            /* Real W1C IRQ status: bit 3 (0x08)=CD change, bit 2 (0x04)=cmd/DMA done */
            s->regs[a] &= ~b;
            break;
        case CF_R_DMA_TRIG: {
            uint8_t prev = s->regs[a];
            s->regs[a] = b;
            /* Only trigger DMA on a rising edge of bit 2 while a command is active */
            if ((b & 0x04) && !(prev & 0x04) && s->active_cmd != 0) {
                cf_run_dma_if_armed(s);
                s->regs[a] &= ~0x04;
            }
            break;
        }
        case 0x010A:
            s->regs[a] = b;
            /* Raise vec=0x2C once firmware arms CF IRQ wait right before twai_flg(7) */
            if ((b & 0x01) && (s->regs[CF_R_IRQ_CLR] & 0x04) && g_cf_ser50) {
                cf_schedule_cmd_irq(s);
            }
            break;
        case 0x0117:
            s->regs[a] = b;
            /* Firmware writes +0x0117 right before twai_flg(7, 0x20000000) for DMA done (bit 0/0xE3) */
            if ((b != 0 || (s->ata_status & ATA_SR_DRQ) || s->last_dma_err) && g_cf_ser50) {
                cf_schedule_dma_irq(s);
            }
            break;
        case CF_R_SLOT_RST:
            s->regs[a] = b;
            if (b & 0x80) {
                s->ata_status = s->present ? (ATA_SR_DRDY | ATA_SR_DSC) : 0;
                s->ata_err = 0;
                s->active_cmd = 0;
            }
            break;
        case CF_ATA_ERR_FEAT:
            s->ata_feat = b;
            break;
        case CF_ATA_SECCNT:
            s->ata_seccnt = b;
            break;
        case CF_ATA_LBA0:
            s->ata_lba0 = b;
            break;
        case CF_ATA_LBA1:
            s->ata_lba1 = b;
            break;
        case CF_ATA_LBA2:
            s->ata_lba2 = b;
            break;
        case CF_ATA_DEVHEAD:
            s->ata_devhead = b;
            break;
        case CF_ATA_CMD_STAT:
            cf_exec_cmd(s, b);
            break;
        case CF_ATA_ALT_CTL:
            if ((b & 0x04) && !(s->ata_devctl & 0x04)) {
                /* Software reset rising edge */
                s->ata_status = s->present ? (ATA_SR_DRDY | ATA_SR_DSC) : 0;
                s->ata_err = 0;
                s->xfer_secs_left = 0;
                s->active_cmd = 0;
            }
            s->ata_devctl = b;
            break;
        default:
            s->regs[a] = b;
            break;
        }
    }
}

static const MemoryRegionOps d300_cf_ops = {
    .read = d300_cf_read,
    .write = d300_cf_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

/*
 * Populate a minimal valid CompactFlash CIS (Card Information Structure)
 * in Attribute Memory (base + 0x1000, even-byte stride: +0x1000, +0x1002, ...).
 * B3000112.bin reads +0x1000..+0x1076 during card detection after gate1 opens.
 *
 * Optional CISTPL_FUNCE (0x22) tuple — DEFAULT OFF (D300_CF_CIS22 unset/""/"0"):
 *   The default CIS below ends with CISTPL_END (0xFF) at offset 0x72
 *   (even-address byte index 57, address base+0x1072).  D300_CF_CIS22=1
 *   replaces that END tuple with a valid CISTPL_FUNCE tuple followed by a
 *   new END:
 *       22 02 02 04  FF 00
 *     = CISTPL_FUNCE(0x22), len=2, data {0x02, 0x04}, then CISTPL_END,len=0
 *   Firmware CIS traversal (0x1A1C16 -> 0x1A1D28, even stride 2) advances
 *   past the 0x22 tuple to the new END at base+0x107A.
 *
 *   Hardware boundary: this switch is a *configurable external-card stand-in*
 *   for a CF card whose Attribute Memory CIS carries CISTPL_FUNCE(0x22).
 *   Whether the real CF card(s) used by a Nikon D300 contain this tuple has
 *   NOT been verified on hardware.  Keep default OFF to preserve the existing
 *   default CIS byte-for-byte.
 *
 *   Spec note: CISTPL_FUNCE (0x22) is the PCMCIA/CF "Function Extension"
 *   tuple; CF vendor CIS tables commonly list 0x22 entries such as type 0x02
 *   (Basic PCMCIA-ATA extension; e.g. SanDisk CF manuals show
 *   22 03 02 0C 0F, where data0=0x02 and (data1 & 0x04)!=0).  Firmware's
 *   condition data0==2 && (data1 & 4)!=0 matches that class of tuple; the
 *   model uses the shorter len=2 payload 02 04 accepted by firmware.
 */
static void cf_build_cis(D300CFState *s)
{
    static const uint8_t cis[] = {
        /* CISTPL_DEVICE (0x01): DTYPE_FUNCSPEC, 2KB */
        0x01, 0x04, 0xDF, 0x4A, 0x01, 0xFF,
        /* CISTPL_VERS_1 (0x15): level 4.1, "Nikon", "D300 CF 64GB" */
        0x15, 0x16, 0x04, 0x01,
        'N','i','k','o','n', 0x00,
        'D','3','0','0',' ','C','F',' ','6','4','G','B', 0x00,
        0xFF,
        /* CISTPL_MANFID (0x20): vendor 0x0000, card 0x0000 */
        0x20, 0x04, 0x00, 0x00, 0x00, 0x00,
        /* CISTPL_FUNCID (0x21): Fixed Disk (0x04), POST/ROM init */
        0x21, 0x02, 0x04, 0x01,
        /* CISTPL_CONFIG (0x1A): config reg base = 0x0200, last idx = 0x03 */
        0x1A, 0x05, 0x01, 0x03, 0x00, 0x02, 0x0F,
        /* CISTPL_CFTABLE_ENTRY (0x1B): idx 0xC0 (memory mode) */
        0x1B, 0x08, 0xC0, 0xC0, 0xA1, 0x01, 0x55, 0x08, 0x00, 0x20,
        /* CISTPL_END (0xFF) at byte index 57 -> attribute offset 0x72 */
        0xFF,
    };
    size_t i;

    for (i = 0; i < sizeof(cis) && (0x1000 + i * 2) < CF_MMIO_SIZE; i++) {
        s->regs[0x1000 + i * 2] = cis[i];
    }

    if (d300_env_on("D300_CF_CIS22")) {
        /* Replace the END tuple at 0x1072 with CISTPL_FUNCE(0x22) + END. */
        static const uint8_t funce_end[] = {
            0x22, 0x02, 0x02, 0x04, 0xFF, 0x00,
        };
        hwaddr base = 0x1000 + (sizeof(cis) - 1) * 2; /* 0x1072 */

        for (i = 0; i < sizeof(funce_end); i++) {
            if (base + i * 2 < CF_MMIO_SIZE) {
                s->regs[base + i * 2] = funce_end[i];
            }
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-CF: ch%d D300_CF_CIS22=1 CISTPL_FUNCE(0x22) @+0x%04"
                      HWADDR_PRIx " = 22 02 02 04 FF 00 (default OFF)\n",
                      s->ch, base);
    }
}

static void d300_cf_reset(void *opaque)
{
    D300CFState *s = opaque;

    /*
     * 取消跨复位的异步命令/CD/DMA 定时器：否则复位后旧回调仍会发
     * IRQ/事件或改写新固件刚刚初始化的 ATA 状态。present/CD_IRQ
     * 分支会在下面重新 timer_mod，属于干净的重新装载。
     */
    if (s->cmd_irq_timer) {
        timer_del(s->cmd_irq_timer);
    }
    if (s->dma_irq_timer) {
        timer_del(s->dma_irq_timer);
    }

    memset(s->regs, 0, sizeof(s->regs));
    memset(s->dmac_regs, 0, sizeof(s->dmac_regs));
    s->tick_count = 0;
    s->last_dma_err = false;
    s->write_cmd_count = 0;
    s->read_cmd_count = 0;
    s->xfer_lba = 0;
    memset(s->buf, 0, sizeof(s->buf));
    if (s->tick_on && s->tick_timer) {
        int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        timer_mod(s->tick_timer, now + s->tick_ns);
    }
    if (s->present) {
        cf_build_cis(s);
        if (d300_env_on("D300_CF_CD_IRQ")) {
            /* +0x103 bit3 (0x08): CF card-detect IRQ checked by 0x001A4902 */
            s->regs[CF_R_IRQ_CLR] |= 0x08;
            if (s->cmd_irq_timer) {
                const char *cd_ms = getenv("D300_CF_CD_DELAY_MS");
                int64_t ms = (cd_ms && cd_ms[0]) ? strtoll(cd_ms, NULL, 0) : 2;
                if (ms < 1) {
                    ms = 1;
                }
                int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                timer_mod(s->cmd_irq_timer, now + ms * 1000000LL);
            }
        }
    }
    s->ata_err = 0;
    s->ata_feat = 0;
    s->ata_seccnt = 1;
    s->ata_lba0 = 1;
    s->ata_lba1 = 0;
    s->ata_lba2 = 0;
    s->ata_devhead = 0xE0;
    s->ata_devctl = 0;
    s->ata_status = s->present ? (ATA_SR_DRDY | ATA_SR_DSC) : 0;
    s->active_cmd = 0;
    s->xfer_secs_left = 0;
    s->buf_pos = 0;
    s->reads = 0;
    s->writes = 0;
    s->cmd_count = 0;
    s->read_sectors = 0;
    s->write_sectors = 0;
}

static void d300_cf_one(MachineState *machine, hwaddr base, int ch,
                        const char *img_path, bool rw, uint8_t status)
{
    D300CFState *s = g_new0(D300CFState, 1);
    char name[32];

    s->ch = ch;
    s->fd = -1;
    s->rw = rw;
    s->verbose = d300_env_on("D300_CF_LOG");
    s->async_irq = d300_env_on("D300_CF_ASYNC");
    {
        const char *d = getenv("D300_CF_DELAY_US");
        int64_t us = (d && d[0]) ? strtoll(d, NULL, 0) : 50;
        if (us < 1) {
            us = 1;
        }
        s->irq_delay_ns = us * 1000LL;
        const char *ew = getenv("D300_CF_ERR_ON_WRITE");
        s->err_on_write = (ew && ew[0]) ? (uint32_t)strtoul(ew, NULL, 0) : 0;
        const char *er = getenv("D300_CF_ERR_ON_READ");
        s->err_on_read = (er && er[0]) ? (uint32_t)strtoul(er, NULL, 0) : 0;
    }
    s->cmd_irq_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, cf_cmd_irq_cb, s);
    s->tick_on = (ch == 0) && d300_env_on("D300_TIMER_TICK");
    if (s->tick_on) {
        const char *ms_s = getenv("D300_TIMER_MS");
        const char *vec_s = getenv("D300_TIMER_VEC");
        const char *lvl_s = getenv("D300_TIMER_LVL");
        const char *max_s = getenv("D300_TIMER_MAX");
        int64_t ms = (ms_s && ms_s[0]) ? strtoll(ms_s, NULL, 0) : 5;
        if (ms < 1) {
            ms = 1;
        }
        s->tick_ns = ms * 1000000LL;
        s->tick_vec = (vec_s && vec_s[0]) ? (unsigned)strtoul(vec_s, NULL, 0) : 0x18u;
        s->tick_lvl = (lvl_s && lvl_s[0]) ? (unsigned)strtoul(lvl_s, NULL, 0) : 0x08u;
        s->tick_max = (max_s && max_s[0]) ? (int)strtol(max_s, NULL, 0) : 20;
        {
            const char *kick_s = getenv("D300_TIMER_KICK");
            const char *inj_s = getenv("D300_TICK_INJECT");
            s->tick_kick = (kick_s && kick_s[0]) ? (int)strtol(kick_s, NULL, 0) : 0;
            s->tick_inject_vec = 0;
            s->tick_inject_at = 0;
            if (inj_s && inj_s[0]) {
                char *at = strchr(inj_s, '@');
                if (at) {
                    s->tick_inject_vec = (unsigned)strtoul(inj_s, NULL, 0);
                    s->tick_inject_at = (int)strtol(at + 1, NULL, 0);
                }
            }
        }
        s->tick_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, cf_tick_cb, s);
    }
    s->dma_irq_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, cf_dma_irq_cb, s);

    if (ch == 0 && img_path && img_path[0]) {
        int flags = rw ? O_RDWR : O_RDONLY;
        s->fd = open(img_path, flags);
        if (s->fd >= 0) {
            struct stat st;
            if (fstat(s->fd, &st) == 0) {
                s->total_sectors = (uint64_t)st.st_size / CF_SECTOR_SIZE;
            }
            s->present = true;
            {
            const char *st_s = (ch == 0) ? getenv("D300_CF_STATUS") : NULL;
            s->slot_status = (st_s && st_s[0]) ? (uint8_t)strtoul(st_s, NULL, 0) : status;
        }
        } else {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "FR-CF: ch%d failed to open image '%s': %s\n",
                          ch, img_path, strerror(errno));
            s->present = false;
            s->slot_status = 0x80;
        }
    } else if (ch == 0) {
        s->present = true;
        {
            const char *st_s = (ch == 0) ? getenv("D300_CF_STATUS") : NULL;
            s->slot_status = (st_s && st_s[0]) ? (uint8_t)strtoul(st_s, NULL, 0) : status;
        }
        s->total_sectors = 0;
    } else {
        /* D300 只有一个物理 CF 卡槽：0x61000000 第二通道不挂卡，恒空槽 */
        s->present = false;
        s->slot_status = 0x80;
    }

    qemu_register_reset(d300_cf_reset, s);
    snprintf(name, sizeof(name), "d300-b.cf.%d", ch);
    memory_region_init_io(&s->iomem, NULL, &d300_cf_ops, s, name, CF_MMIO_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);

    {
        char dmac_name[32];
        hwaddr dmac_base = (ch == 0) ? CF_DMAC_BASE_A : CF_DMAC_BASE_B;
        snprintf(dmac_name, sizeof(dmac_name), "d300-cf-dmac%d", ch);
        memory_region_init_io(&s->dmac_iomem, NULL, &d300_dmac_ops, s,
                              dmac_name, CF_DMAC_SIZE);
        memory_region_add_subregion_overlap(get_system_memory(), dmac_base,
                                            &s->dmac_iomem, 1);
    }

    qemu_log_mask(LOG_UNIMP,
                  "FR-CF: ch%d @0x%08" HWADDR_PRIx
                  " present=%d status=0x%02X sectors=%" PRIu64 " rw=%d\n",
                  ch, base, s->present ? 1 : 0, s->slot_status,
                  s->total_sectors, s->rw ? 1 : 0);
}

void d300_add_cf(MachineState *machine, hwaddr base_a, hwaddr base_b,
                 const char *img_path, bool rw, uint8_t status)
{
    d300_cf_one(machine, base_a, 0, img_path, rw, status);
    if (base_b) {
        d300_cf_one(machine, base_b, 1, NULL, false, 0x80);
    }
}
