/*
 * d300_flash.c —— D300 B 段 7MB NOR flash 命令模型（默认关闭）
 *
 * 背景：固件升级代码（复制到 SDRAM 0x9F58BCF2 的例程，源在 ROM 0x28124E）
 * 通过写 flash 地址范围内的解锁/命令序列直接驱动 SST39VF 风格 NOR flash：
 *
 *   - 读 ID：0xAA@base+0xAAAA, 0x55@base+0x5554, 0x90@base+0xAAAA；
 *            随后 32 位读 base 得 0x00BFxxxx（高 16 位厂商 ID 0x00BF）
 *   - 扇区擦除：AA,55,80,AA,55,30@sector（扇区 4KB，0x1000）
 *   - 字编程：AA,55,A0, then halfword data -> target
 *   - 复位：0xF0@base+0xAAA（或 base+0xAAAA）
 *   另有一套半地址解锁（base+0xAAA / base+0x554）作为 ID 检查失败分支，
 *   统一按地址对匹配。
 *
 * QEMU 原先把 0x40000..0x740000 建为只读 ROM（memory_region_init_rom），
 * 客户机写全部被拒、状态轮询永远读回固件旧值，升级例程因此卡在擦写
 * 轮询循环。本文件在该区域铺可写 RAM，但通过 target/fr 的写后钩子
 * （fr_flash_store_cb，见 target/fr/helper.c）截获每一次半字/字节写：
 * 命令写到解锁/命令地址时先执行命令状态机，再把 RAM 中被命令覆盖的
 * 字节从 shadow 复原；编程/擦除则同步更新 shadow 与 RAM，让固件的
 * DQ7 轮询立刻看到完成后的数据。
 *
 * 性能：钩子只在 D300_FLASH=1 的机器上由 translate 期生成的 helper 调用
 * （fr_flash_store_cb 非空才发），默认关闭时零开销。命令路径直接改
 * RAM host 指针，不逐笔走 address_space。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "hw/boards.h"

#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include "d300_flash.h"
#include "d300_env.h"

/* target/fr/helper.c 里定义并由 translate 期检查的写后钩子 */
extern void (*fr_flash_store_cb)(uint32_t pc, uint32_t addr, uint32_t val, unsigned size);

#define FLASH_ID_MFG   0x00BF
#define FLASH_ID_DEV   0x234A
#define FLASH_SECTOR   0x1000

enum {
    FS_IDLE = 0,
    FS_UNLOCK1,
    FS_UNLOCK2,
    FS_ERASE1,
    FS_ERASE2,
    FS_ERASE_READY,
    FS_PROG,
};

struct D300Flash {
    hwaddr base;
    hwaddr size;
    uint8_t *shadow;        /* 真实 flash 内容（命令地址写入不影响这里） */
    uint8_t *ram;           /* memory_region_get_ram_ptr，客户机可见副本 */
    uint8_t *map;           /* D300_FLASH_IMG 的 mmap（可空） */
    int map_fd;
    bool log;

    int state;
    int unlock_kind;        /* 0: base+AAAA/5554；1: base+AAA/554 */
    bool id_mode;           /* 0x90 读 ID 模式 */
    uint64_t cmd_count;
    uint64_t prog_count;
    uint64_t erase_count;
    uint32_t ignore_log;
};

static D300Flash *g_flash;

static inline bool in_range(D300Flash *s, uint32_t addr, unsigned size)
{
    return addr >= s->base && (uint64_t)addr + size <= (uint64_t)s->base + s->size;
}

static void flash_restore(D300Flash *s, uint32_t addr, unsigned size)
{
    uint32_t off = addr - (uint32_t)s->base;
    memcpy(s->ram + off, s->shadow + off, size);
}

static void flash_id_enter(D300Flash *s)
{
    s->id_mode = true;
    s->ram[0] = (FLASH_ID_MFG >> 8) & 0xFF;
    s->ram[1] = FLASH_ID_MFG & 0xFF;
    s->ram[2] = (FLASH_ID_DEV >> 8) & 0xFF;
    s->ram[3] = FLASH_ID_DEV & 0xFF;
    if (s->log) {
        qemu_log_mask(LOG_UNIMP, "FR-FLASH: 读 ID 模式 (mfg=%04x dev=%04x)\n",
                      FLASH_ID_MFG, FLASH_ID_DEV);
    }
}

static void flash_id_exit(D300Flash *s)
{
    if (!s->id_mode) {
        return;
    }
    s->id_mode = false;
    memcpy(s->ram, s->shadow, 4);
}

static void flash_erase_sector(D300Flash *s, uint32_t addr)
{
    uint32_t off = addr - (uint32_t)s->base;

    off &= ~(uint32_t)(FLASH_SECTOR - 1);
    if (off + FLASH_SECTOR > s->size) {
        return;
    }
    memset(s->shadow + off, 0xFF, FLASH_SECTOR);
    memset(s->ram + off, 0xFF, FLASH_SECTOR);
    if (s->map) {
        memset(s->map + off, 0xFF, FLASH_SECTOR);
    }
    s->erase_count++;
    if (s->log && (s->erase_count <= 16 || (s->erase_count % 256) == 0)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 擦除扇区 0x%08x（第 %" PRIu64 " 次）\n",
                      (uint32_t)s->base + off, s->erase_count);
    }
}

static void flash_program(D300Flash *s, uint32_t addr, uint8_t *bytes,
                          unsigned size)
{
    uint32_t off = addr - (uint32_t)s->base;
    unsigned i;

    for (i = 0; i < size; i++) {
        uint8_t nv = s->shadow[off + i] & bytes[i];   /* NOR: 只能 1->0 */
        s->shadow[off + i] = nv;
        s->ram[off + i] = nv;
        if (s->map) {
            s->map[off + i] = nv;
        }
    }
    s->prog_count++;
    if (s->log && (s->prog_count <= 16 || (s->prog_count % 65536) == 0)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 编程 0x%08x=%0*x（第 %" PRIu64 " 次）\n",
                      addr, (int)size * 2,
                      size == 1 ? bytes[0] :
                      (size == 2 ? ((bytes[0] << 8) | bytes[1]) :
                       ((bytes[0] << 24) | (bytes[1] << 16) |
                        (bytes[2] << 8) | bytes[3])),
                      s->prog_count);
    }
}

static void flash_store_cb(uint32_t pc, uint32_t addr, uint32_t val, unsigned size)
{
    D300Flash *s = g_flash;
    uint8_t b[4];
    unsigned i;
    bool is_u1a, is_u2a, is_u1b, is_u2b;

    if (s == NULL || size == 0 || size > 4 || !in_range(s, addr, size)) {
        return;
    }
    for (i = 0; i < size; i++) {
        b[i] = (val >> (8 * (size - 1 - i))) & 0xFF;
    }
    s->cmd_count++;
    if (s->log && s->cmd_count <= 24) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: store #%" PRIu64 " pc=0x%08x addr=0x%08x val=0x%x size=%u state=%d\n",
                      s->cmd_count, pc, addr, val, size, s->state);
    }

    if (s->state == FS_PROG) {
        flash_program(s, addr, b, size);
        s->state = FS_IDLE;
        return;
    }
    if (s->id_mode) {
        if ((size == 2 && val == 0x00F0) || (size == 1 && val == 0xF0)) {
            flash_id_exit(s);
        }
        flash_restore(s, addr, size);
        return;
    }

    is_u1a = (addr == (uint32_t)s->base + 0xAAAA);
    is_u2a = (addr == (uint32_t)s->base + 0x5554);
    is_u1b = (addr == (uint32_t)s->base + 0x0AAA);
    is_u2b = (addr == (uint32_t)s->base + 0x0554);

    /* 复位命令 0xF0 在任意状态都回 IDLE */
    if ((size == 2 && val == 0x00F0) || (size == 1 && val == 0xF0)) {
        if (s->state != FS_ERASE_READY) {
            s->state = FS_IDLE;
            flash_restore(s, addr, size);
            return;
        }
    }

    switch (s->state) {
    case FS_IDLE:
        if (val == 0xAA && (is_u1a || is_u1b)) {
            s->state = FS_UNLOCK1;
            s->unlock_kind = is_u1a ? 0 : 1;
            flash_restore(s, addr, size);
        } else if (s->log && s->ignore_log < 8) {
            s->ignore_log++;
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 忽略非命令写 pc=0x%08x addr=0x%08x val=0x%x size=%u\n",
                          pc, addr, val, size);
        }
        return;

    case FS_UNLOCK1:
        if (val == 0x55 &&
            ((s->unlock_kind == 0 && is_u2a) ||
             (s->unlock_kind == 1 && is_u2b))) {
            s->state = FS_UNLOCK2;
        } else {
            s->state = FS_IDLE;
        }
        flash_restore(s, addr, size);
        return;

    case FS_UNLOCK2:
        if ((s->unlock_kind == 0 && is_u1a) ||
            (s->unlock_kind == 1 && is_u1b)) {
            if (val == 0x90) {
                flash_restore(s, addr, size);
                flash_id_enter(s);
                s->state = FS_IDLE;
                return;
            } else if (val == 0x80) {
                s->state = FS_ERASE1;
            } else if (val == 0xA0) {
                s->state = FS_PROG;
            } else {
                s->state = FS_IDLE;
            }
        } else {
            s->state = FS_IDLE;
        }
        flash_restore(s, addr, size);
        return;

    case FS_ERASE1:
        if (val == 0xAA && ((s->unlock_kind == 0 && is_u1a) ||
                            (s->unlock_kind == 1 && is_u1b))) {
            s->state = FS_ERASE2;
        } else {
            s->state = FS_IDLE;
        }
        flash_restore(s, addr, size);
        return;

    case FS_ERASE2:
        if (val == 0x55 && ((s->unlock_kind == 0 && is_u2a) ||
                            (s->unlock_kind == 1 && is_u2b))) {
            s->state = FS_ERASE_READY;
        } else {
            s->state = FS_IDLE;
        }
        flash_restore(s, addr, size);
        return;

    case FS_ERASE_READY:
        if ((size == 2 && val == 0x0030) || (size == 1 && val == 0x30)) {
            flash_erase_sector(s, addr);
        } else if ((size == 2 && val == 0x0010) || (size == 1 && val == 0x10)) {
            uint32_t off = 0;
            /* chip/block erase 未在升级例程中用到；保守全片擦除 */
            memset(s->shadow, 0xFF, s->size);
            memset(s->ram, 0xFF, s->size);
            if (s->map) {
                memset(s->map, 0xFF, s->size);
            }
            s->erase_count++;
            (void)off;
        } else {
            flash_restore(s, addr, size);
        }
        s->state = FS_IDLE;
        return;

    default:
        s->state = FS_IDLE;
        flash_restore(s, addr, size);
        return;
    }
}

/*
 * 复位（含 monitor system_reset / 固件写 0xCF9 复位）时把 flash 命令状态归零，
 * 并用 shadow 复原客户机可见 RAM。D300_FLASH_IMG 的 mmap 在写时已同步，
 * 因此断电/复位后内容仍是最近一次编程/擦除后的镜像。
 */
static void flash_reset(void *opaque)
{
    D300Flash *s = opaque;

    s->state = FS_IDLE;
    s->unlock_kind = 0;
    s->id_mode = false;
    if (s->shadow != NULL && s->ram != NULL) {
        memcpy(s->ram, s->shadow, s->size);
    }
}

D300Flash *d300_flash_create(MachineState *machine, hwaddr base, hwaddr size)
{
    D300Flash *s = g_new0(D300Flash, 1);
    MemoryRegion *mr = g_new(MemoryRegion, 1);

    (void)machine;
    s->base = base;
    s->size = size;
    s->map_fd = -1;
    s->log = d300_env_on("D300_FLASH_LOG");

    memory_region_init_ram_nomigrate(mr, NULL, "d300-b.flashram", size,
                                     &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
    s->ram = memory_region_get_ram_ptr(mr);
    qemu_register_reset(flash_reset, s);
    g_flash = s;
    return s;
}

void d300_flash_attach(D300Flash *s, const char *img_path)
{
    if (s == NULL) {
        return;
    }
    s->shadow = g_malloc(s->size);
    memcpy(s->shadow, s->ram, s->size);

    if (img_path && *img_path) {
        struct stat st;
        int fd = open(img_path, O_RDWR | O_CREAT, 0644);
        if (fd < 0) {
            error_report("D300_FLASH_IMG 打开失败: %s", img_path);
            exit(1);
        }
        if (fstat(fd, &st) == 0 && st.st_size == (off_t)s->size) {
            /* 已有有效镜像：作为本次启动的初始 flash 内容（重启持久化） */
            if (pread(fd, s->shadow, s->size, 0) == (ssize_t)s->size) {
                memcpy(s->ram, s->shadow, s->size);
            }
        } else {
            if (ftruncate(fd, (off_t)s->size) != 0) {
                error_report("D300_FLASH_IMG ftruncate 失败: %s", img_path);
                close(fd);
                exit(1);
            }
            if (pwrite(fd, s->shadow, s->size, 0) != (ssize_t)s->size) {
                error_report("D300_FLASH_IMG 初始写失败: %s", img_path);
                close(fd);
                exit(1);
            }
        }
        s->map = mmap(NULL, s->size, PROT_READ | PROT_WRITE, MAP_SHARED,
                      fd, 0);
        if (s->map == MAP_FAILED) {
            error_report("D300_FLASH_IMG mmap 失败: %s", img_path);
            s->map = NULL;
            close(fd);
            fd = -1;
        } else {
            s->map_fd = fd;
        }
    }
    fr_flash_store_cb = flash_store_cb;
    if (s->log) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 模型启用 base=0x%08x size=0x%x img=%s\n",
                      (uint32_t)s->base, (uint32_t)s->size,
                      img_path ? img_path : "(none)");
    }
}
