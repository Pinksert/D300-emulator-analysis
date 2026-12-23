/*
 * d300_flash.c —— D300 B 段 8MB NOR flash 命令模型（默认关闭）
 *
 * 背景：固件升级代码（复制到 SDRAM 0x9F58BCF2 的例程，源在 ROM 0x28124E）
 * 通过写 flash 地址范围内的解锁/命令序列直接驱动 SST39VF 风格 NOR flash：
 *
 *   - 读 ID：0xAA@base+0xAAAA, 0x55@base+0x5554, 0x90@base+0xAAAA；
 *            随后 32 位读 base 得 0x00BFxxxx（高 16 位厂商 ID 0x00BF）
 *   - CFI 查询：AA,55,98@unlock1 进入；偏移 0x10 起返回 JEDEC CFI 字节表；
 *            写 0xF0（或兼容 0x90/0x70）退出（见下）
 *   - 扇区擦除：AA,55,80,AA,55,30@sector（扇区 4KB，0x1000）
 *   - 字编程：AA,55,A0, then halfword data -> target
 *   - 字节编程：AA,55,B0, then 1-byte data -> target（扩展）
 *   - 状态读：AA,55,70（扩展，读 base 得 0x80 就绪 / 0x00 忙；
 *            失败锁存时并置 DQ5=0x20 → 0xA0）
 *   - 块擦除：AA,55,80,AA,55,50@block（4KB 粒度扩展，可跟一个 0x30）
 *   - 芯片擦除：AA,55,60（扩展，可跟一个 0x30）或 AA,55,80,AA,55,10
 *   - 清状态/错误锁存：单字节 0x50（含 AA,55,50 序列，模型扩展）
 *   - 复位/退出模式：0xF0@base+0xAAA（或 base+0xAAAA）
 *   另有一套半地址解锁（base+0xAAA / base+0x554）作为 ID 检查失败分支，
 *   统一按地址对匹配。
 *
 * 覆盖范围是整颗 8MB 芯片：0x40000..0x840000（低 7MB 固件区 0x40000..
 * 0x740000 + 上 1MB 记录区 0x740000..0x840000，同一命令状态机）。记录区
 * 由 0x1203CC → 0x14E8F2/0x14FFB0 → 0x14E5F0/0x14E602（SDRAM 0x9F58BF8A/
 * 0x9F58C012）经同一组命令地址 0x4AAAA/0x45554/0x40AAA 擦写到 0x740000/
 * 0x750000 两个 64KB 块；模型建立时整区初始化为擦除态 0xFF。
 *
 * QEMU 原先把 0x40000..0x740000 建为只读 ROM（memory_region_init_rom），
 * 客户机写全部被拒、状态轮询永远读回固件旧值，升级例程因此卡在擦写
 * 轮询循环。本文件在该区域铺可写 RAM，但通过 target/fr 的写后钩子
 * （fr_flash_store_cb，见 target/fr/helper.c）截获每一次半字/字节写：
 * 命令写到解锁/命令地址时先执行命令状态机，再把 RAM 中被命令覆盖的
 * 字节从 shadow 复原；编程/擦除则同步更新 shadow 与 RAM，让固件的
 * DQ7 轮询立刻看到完成后的数据（默认不开 D300_FLASH_TIMING 时行为不变）。
 *
 * 可选扩展（全部默认关闭，默认路径零变化）：
 *   D300_FLASH_TIMING=1 + D300_FLASH_ERASE_US/D300_FLASH_PROG_US：
 *     用 QEMU_CLOCK_VIRTUAL 定时器模拟擦/写 busy 窗口。busy 期间把被操作
 *     区域与 base 前 4 字节在 RAM 中置 0（DQ7 data# polling = 0），定时器
 *     到期再从 shadow 恢复真实内容（擦除为 0xFF，编程为新数据）。读后钩子
 *     在同一 busy 窗口内可按需提供 DQ6/DQ2/DQ3/DQ5 状态位（见下）。
 *     细分时长：D300_FLASH_SECTOR_ERASE_US（4KB 0x30 扇区擦除）、
 *     D300_FLASH_BLOCK_ERASE_US（0x50 块擦除）、D300_FLASH_CHIP_ERASE_US
 *     （整片擦除）优先于 D300_FLASH_ERASE_US；D300_FLASH_TIMING_PROFILE=
 *     datasheet 按 SST39VF6401B 手册典型值取 4K=18ms/64K=18ms/整片=40ms/
 *     字编程=7us（详见 d300_flash.h 与 results/analysis/flash_dq2_dq3_badblock.md）。
 *     D300_FLASH_BLOCK64K=1 时 0x50 块擦除按手册擦 64KB 对齐块（默认仍沿用
 *     既有的 4KB 粒度扩展，保持旧探针逐字节行为）。
 *   D300_FLASH_DQ6=1：忙时 base/状态区（base..base+3）读 DQ7=0 且 DQ6 在连续
 *     读间翻转（编程与擦除均翻转，手册 Toggle Bit I）。
 *   D300_FLASH_DQ2=1：忙时 base/状态区读在擦除（扇区/块/整片）期间 DQ2 连续读
 *     翻转（Toggle Bit II，手册语义：仅擦除期间翻转；编程期间不翻转=0）。
 *   D300_FLASH_DQ3=1：扇区擦除（0x30）后 DQ3 在计时窗口内=0、超时后=1
 *     （手册 Sector Erase Timer；默认超时 50us，D300_FLASH_DQ3_US 可调）；
 *     块/整片擦除期间 DQ3=1（计时器不适用），编程期间 DQ3=0。
 *   D300_FLASH_BAD_BLOCKS=<start:size[,start:size...]>：相对 flash base 的
 *     偏移（可 0x），被标坏区间在擦除（扇区/块/整片）或编程时失败并走既有
 *     DQ5 锁存失败路径，shadow/镜像不被改写且 RAM 恢复读回旧内容。
 *   D300_FLASH_PROFILE=spansion_gl064a（默认 sst）：对齐实板 Spansion
 *     S29GL064A90BFIR3（R3 top boot）的 ID/CFI/命令集/扇区布局；不设时默认
 *     SST 模型与日志逐字节不变。该 profile 下 0x30 擦除低区 64KB、顶部
 *     0x7F0000..0x800000 为 8KB boot 扇区，0x98 CFI 为单周期 @word 0x55；
 *     时序见 D300_FLASH_TIMING_PROFILE=spansion（详见 d300_flash.h）。
 *   D300_FLASH_PROTECT=<start>:<size>（偏移相对 flash base，可 0x）或 =1：
 *     写保护区间读-only，保护内的编程/擦除忽略并计数、整片擦除跳过保护扇区。
 *   D300_FLASH_STATS=1（需 D300_FLASH_LOG=1）：每次复位打一行累计统计。
 *
 * 性能：钩子只在 D300_FLASH=1 的机器上由 translate 期生成的 helper 调用
 * （fr_flash_store_cb 非空才发），默认关闭时零开销。命令路径直接改
 * RAM host 指针，不逐笔走 address_space。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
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

/* target/fr/helper.c 里定义并由 translate 期检查的写后/读后钩子 */
extern void (*fr_flash_store_cb)(uint32_t pc, uint32_t addr, uint32_t val, unsigned size);
extern uint32_t (*fr_flash_load_cb)(uint32_t pc, uint32_t addr, uint32_t val, unsigned size);

#define FLASH_ID_MFG       0x00BF
#define FLASH_ID_DEV       0x234A
#define FLASH_SECTOR       0x1000
#define FLASH_BLOCK        0x10000
#define FLASH_MAX_BAD      16

/*
 * D300_FLASH_PROFILE 器件 profile（默认关闭时保持 SST 模型逐字节不变）：
 *   sst（默认）        Microchip/SST SST39VF6401B/6402B 风格：mfg=0x00BF，
 *                      dev=0x234A，4KB 扇区，SST 解锁地址 0xAAAA/0x5554。
 *   spansion_gl064a    Spansion S29GL064A90BFIR3（丝印 GL64A90BFIR3，型号
 *                      R3：x8/x16、3.0-3.6V、Top Boot、48-ball fine-pitch
 *                      BGA、Pb-Free、Industrial）。ID 按数据手册 Table 7.12：
 *                      mfg=0x0001 (X00)，Device ID Cycle1=0x227E (X01)，
 *                      Cycle2=0x2210 (X0E，R3/R4)，Cycle3=0x2201 (X0F，R3
 *                      top boot)；base 32-bit 读得 0x0001227E，故固件
 *                      0x28117C 的 "(read & 0xFFFF0000)==0x00BF0000" 判断
 *                      结果为 0，转入 AMD/Spansion 解锁地址与 DQ5 轮询分支。
 *                      CFI/命令/扇区布局见下方 flash_cfi_spansion 与注释；
 *                      0x30 扇区擦除：低 7MB 为 64KB 扇区，顶部 0x7F0000..
 *                      0x800000 为 8 个 8KB boot 扇区（R3 Top Boot）。
 */
enum {
    FLASH_PROFILE_SST = 0,
    FLASH_PROFILE_SPANSION_GL064A,
};

enum {
    FLASH_TIMING_PROFILE_NONE = 0,
    FLASH_TIMING_PROFILE_DATASHEET,   /* SST39VF6401B/6402B 典型值 */
    FLASH_TIMING_PROFILE_SPANSION,    /* S29GL064A 典型值 */
};

#define FLASH_SPN_ID_MFG       0x0001
#define FLASH_SPN_ID_DEV1      0x227E
#define FLASH_SPN_ID_DEV2_R3   0x2210
#define FLASH_SPN_ID_DEV3_R3   0x2201
#define FLASH_SPN_BOOT_BASE    0x7F0000   /* R3 top boot 8KB 扇区起始偏移 */
#define FLASH_SPN_BOOT_SECTOR  0x2000     /* 8KB boot 扇区 */
#define FLASH_SPN_SECTOR       0x10000    /* 64KB 主扇区 */
#define FLASH_SPN_UNLOCK1_OFF  0x0AAA     /* x16 word 0x555 */
#define FLASH_SPN_UNLOCK2_OFF  0x0554     /* x16 word 0x2AA */
#define FLASH_SPN_CFI_OFF      0x00AA     /* CFI Query 0x98 @ word 0x55 */

/* 状态位：DQ7=Data# Polling（忙 0/就绪 1）、DQ6=Toggle Bit I、
 * DQ5=错误锁存（模型扩展）、DQ3=Sector Erase Timer、DQ2=Toggle Bit II */
#define FLASH_STATUS_DQ7   0x80
#define FLASH_STATUS_DQ6   0x40
#define FLASH_STATUS_DQ5   0x20
#define FLASH_STATUS_DQ3   0x08
#define FLASH_STATUS_DQ2   0x04
#define FLASH_STATUS_READY FLASH_STATUS_DQ7
#define FLASH_STATUS_BUSY  0x00

/* busy 操作类型（用于区分 DQ2/DQ3 语义与 profile 时长） */
enum {
    FLASH_BUSY_NONE = 0,
    FLASH_BUSY_PROG,
    FLASH_BUSY_SECTOR_ERASE,  /* 0x30 4KB 扇区擦除 */
    FLASH_BUSY_BLOCK_ERASE,   /* 0x50 块擦除（默认 4KB 扩展 / BLOCK64K 64KB） */
    FLASH_BUSY_CHIP_ERASE,    /* 0x60/0x10 整片擦除 */
};
#define FLASH_CFI_SIZE     0x100

/*
 * JEDEC CFI 查询表（字节流，按 flash 偏移索引；CSV 摘自 Microchip/SST
 * SST39VF6401B/SST39VF6402B 数据手册 DS20005008B/C (2006 S71288-02-000)
 * Table 7/8/9）：
 *   0x10..0x12 : 0x51 0x52 0x59 = "QRY"
 *   0x13..0x14 : Primary OEM Command Set = 0x0002（little-endian，Table 7）
 *   0x15..0x16 : Primary Extended Table addr = 0x0000
 *   0x17..0x18 : Alternate OEM Command Set = 0x0000
 *   0x19..0x1A : Alternate Extended Table addr = 0x0000
 *   0x1B..0x1C : VDD min/max = 0x27 / 0x36 (2.7V..3.6V)
 *   0x1D..0x1E : VPP min/max = 0x0000
 *   0x1F..0x22 : typical timeouts 0x03/0x00/0x04/0x05
 *   0x23..0x26 : max timeouts 0x01/0x00/0x01/0x01
 *   0x27       : device size 2^N = 0x17 → 2^23 = 8 MiB（与模型 0x800000 窗口一致）
 *   0x28..0x29 : interface = 0x0001 (x16-only asynchronous)
 *   0x2A..0x2B : max multi-byte write = 0x0000（不支持）
 *   0x2C       : number of erase regions = 0x02
 *   0x2D..0x30 : region0: 2048 个 4 KiB 扇区（count-1=0x07FF, size=0x0010*256）
 *   0x31..0x34 : region1: 128 个 64 KiB 块（count-1=0x007F, size=0x0100*256）
 * 0x00..0x03 是模型扩展：按大端 16-bit 字镜像 0x90 读 ID 的 0x00BF/0x234A
 * （0x90 ID 行为保持不变；真实 6401B 数据手册 Table 3 器件 ID 为 0x236D，
 *  而本模型沿用既有 FLASH_ID_DEV=0x234A；CFI 仅镜像模型 ID，不另造数值）。
 * 该表所有值均 ≤0xFF，因此按偏移逐字节存放；字节/半字/字读取由读后钩子
 * 按大端组合同一字节流，不复制/写入 RAM 或 shadow。
 */
static const uint8_t flash_cfi_table[FLASH_CFI_SIZE] = {
    [0x00] = 0x00, [0x01] = 0xBF, [0x02] = 0x23, [0x03] = 0x4A,
    [0x10] = 0x51, [0x11] = 0x52, [0x12] = 0x59,
    [0x13] = 0x02, [0x14] = 0x00,
    [0x15] = 0x00, [0x16] = 0x00,
    [0x17] = 0x00, [0x18] = 0x00,
    [0x19] = 0x00, [0x1A] = 0x00,
    [0x1B] = 0x27, [0x1C] = 0x36, [0x1D] = 0x00, [0x1E] = 0x00,
    [0x1F] = 0x03, [0x20] = 0x00, [0x21] = 0x04, [0x22] = 0x05,
    [0x23] = 0x01, [0x24] = 0x00, [0x25] = 0x01, [0x26] = 0x01,
    [0x27] = 0x17, [0x28] = 0x01, [0x29] = 0x00, [0x2A] = 0x00,
    [0x2B] = 0x00, [0x2C] = 0x02,
    [0x2D] = 0xFF, [0x2E] = 0x07, [0x2F] = 0x10, [0x30] = 0x00,
    [0x31] = 0x7F, [0x32] = 0x00, [0x33] = 0x00, [0x34] = 0x01,
};

/*
 * Spansion S29GL064A90BFIR3（R3 top boot，x8/x16）CFI 表，摘自
 * Spansion S29GL-A 数据手册 Publication S29GL-A_00 Rev A Amendment 11
 * (2007-09-10) Table 8.1/8.2/8.3/8.4（x16 地址 + Data 列），沿用本模型既有
 * 字节流约定：每个 CFI 字段从偏移 = 其 x16 地址处开始、16-bit 数值按
 * little-endian 存放（与默认 SST 表同一读法，供探针按 base+偏移 读取）：
 *   0x00..0x03 : 模型扩展，镜像 0x90 读 ID：00 01 22 7E
 *                （mfg=0001h, Device ID Cycle1=227Eh；32-bit 读=0x0001227E）
 *   0x10..0x12 : 51 52 59 "QRY"
 *   0x13..0x14 : 02 00 Primary OEM Command Set = 0002h
 *   0x15..0x16 : 40 00 Primary Extended Table addr = 0040h
 *   0x17..0x1A : 00 （无 Alternate OEM Command Set/table）
 *   0x1B/0x1C  : 27 / 36 (VCC 2.7..3.6V)；0x1D/0x1E = 0 (无 VPP 引脚)
 *   0x1F..0x22 : 07 / 07 / 0A / 00（typical timeouts：1F=0007h 保留；
 *                20h=0007h buffer write 2^7us；21h=000Ah block erase
 *                2^10ms；22h=0000h 不支持整片擦除超时）
 *   0x23..0x26 : 01 / 05 / 04 / 00（max timeouts：23h=0001h 保留；
 *                24h=0005h；25h=0004h；26h=0000h）
 *   0x27       : 17h → 2^23 = 8MiB (64Mb)
 *   0x28..0x29 : 02 00 → x8/x16 bus device
 *   0x2A..0x2B : 05 00 → max multi-byte write = 2^5 = 32 bytes (16 words)
 *   0x2C       : 02h → boot sector device（2 个 erase block region）
 *   0x2D..0x30 : 07 00 20 00 → region1: 8 × 8KB boot sectors
 *   0x31..0x34 : 7E 00 00 01 → region2: 127 × 64KB sectors
 *   0x40..0x50 : Primary Vendor-Specific Extended Query（Table 8.4）：
 *                0x40..0x42 = 50 52 49 "PRI"；0x43/0x44 = 31/33 ('1','3')；
 *                0x45=08h（address sensitive unlock + 200nm MirrorBit）；
 *                0x46=02h（Erase Suspend read&write）；0x47=01h；0x48=01h；
 *                0x49=04h（Standard sector protect/unprotect）；0x4A=00h；
 *                0x4B=00h；0x4C=01h（4-word page）；0x4D=B5h/0x4E=C5h（ACC）；
 *                0x4F=03h（R3 Top Boot Device）；0x50=01h（Program Suspend）。
 * 注：真实 x16 模式读 CFI 时 CPU 字节偏移为 CFI x16 地址的 2 倍；本模型沿用
 * 默认 SST 表的“偏移=CFI 地址”简化约定以保持探针口径一致，属已记录的模型
 * 简化边界（固件升级流程不读 CFI）。
 */
static const uint8_t flash_cfi_spansion[FLASH_CFI_SIZE] = {
    [0x00] = 0x00, [0x01] = 0x01, [0x02] = 0x22, [0x03] = 0x7E,
    [0x10] = 0x51, [0x11] = 0x52, [0x12] = 0x59,
    [0x13] = 0x02, [0x14] = 0x00,
    [0x15] = 0x40, [0x16] = 0x00,
    [0x17] = 0x00, [0x18] = 0x00,
    [0x19] = 0x00, [0x1A] = 0x00,
    [0x1B] = 0x27, [0x1C] = 0x36, [0x1D] = 0x00, [0x1E] = 0x00,
    [0x1F] = 0x07, [0x20] = 0x07, [0x21] = 0x0A, [0x22] = 0x00,
    [0x23] = 0x01, [0x24] = 0x05, [0x25] = 0x04, [0x26] = 0x00,
    [0x27] = 0x17, [0x28] = 0x02, [0x29] = 0x00,
    [0x2A] = 0x05, [0x2B] = 0x00, [0x2C] = 0x02,
    [0x2D] = 0x07, [0x2E] = 0x00, [0x2F] = 0x20, [0x30] = 0x00,
    [0x31] = 0x7E, [0x32] = 0x00, [0x33] = 0x00, [0x34] = 0x01,
    [0x40] = 0x50, [0x41] = 0x52, [0x42] = 0x49,
    [0x43] = 0x31, [0x44] = 0x33, [0x45] = 0x08,
    [0x46] = 0x02, [0x47] = 0x01, [0x48] = 0x01, [0x49] = 0x04,
    [0x4A] = 0x00, [0x4B] = 0x00, [0x4C] = 0x01,
    [0x4D] = 0xB5, [0x4E] = 0xC5, [0x4F] = 0x03, [0x50] = 0x01,
};

enum {
    FS_IDLE = 0,
    FS_UNLOCK1,
    FS_UNLOCK2,
    FS_ERASE1,
    FS_ERASE2,
    FS_ERASE_READY,
    FS_PROG,
    FS_PROG_BYTE,
    FS_BLOCK_ACK,       /* 0x50 已按 4KB 擦除，吸收可选的后续 0x30 */
    FS_CHIP_ACK,        /* 0x60 已整片擦除，吸收可选的后续 0x30 */
};

struct D300Flash {
    hwaddr base;
    hwaddr size;
    uint8_t *shadow;        /* 真实 flash 内容（命令地址写入不影响这里） */
    uint8_t *ram;           /* memory_region_get_ram_ptr，客户机可见副本 */
    uint8_t *map;           /* D300_FLASH_IMG 的 mmap（可空） */
    int map_fd;
    bool log;
    bool stats;

    /* 可选忙时序（默认关） */
    bool timing;
    bool timing_profile;    /* 任一 D300_FLASH_TIMING_PROFILE 生效 */
    int timing_profile_id;  /* FLASH_TIMING_PROFILE_* */
    int profile;            /* FLASH_PROFILE_*（默认 SST） */
    bool timing_ext;        /* 新时长/env 生效时额外打 busy start 日志 */
    bool block64k;          /* D300_FLASH_BLOCK64K：0x50 擦 64KB 对齐块 */
    uint64_t prog_ns;
    uint64_t sector_ns;
    uint64_t block_ns;
    uint64_t chip_ns;
    QEMUTimer *busy_timer;
    bool busy;
    int busy_op;
    uint64_t busy_start_ns;
    uint32_t busy_off;
    uint32_t busy_len;
    uint64_t busy_polls;    /* 当前 busy 窗口内读 flash 窗口的次数 */
    bool dq6;               /* D300_FLASH_DQ6：忙时 base 读 DQ6 翻转 */
    bool dq6_phase;
    bool dq2;               /* D300_FLASH_DQ2：擦除忙时 DQ2 翻转 */
    bool dq2_phase;
    bool dq3;               /* D300_FLASH_DQ3：扇区擦除计时位 */
    uint64_t dq3_ns;

    /* 0x70 状态读模式 */
    bool status_mode;

    /* 写保护区间（最多两个：显式区间 或 =1 的头/尾扇区） */
    uint32_t prot_start[2];
    uint32_t prot_len[2];
    int nprot;

    /* 坏块/失效区间（D300_FLASH_BAD_BLOCKS，最多 FLASH_MAX_BAD 段） */
    uint32_t bad_start[FLASH_MAX_BAD];
    uint32_t bad_len[FLASH_MAX_BAD];
    int nbad;

    int state;
    int unlock_kind;        /* 0: base+AAAA/5554；1: base+AAA/554 */
    bool id_mode;           /* 0x90 读 ID 模式 */
    bool cfi_mode;          /* 0x98 CFI 查询模式 */
    bool err_latched;       /* DQ5 Erase/Program Error 锁存（失败注入） */
    uint64_t cmd_count;
    uint64_t prog_count;
    uint64_t erase_count;
    uint64_t ignored_count;
    uint64_t busy_ignore_count;
    uint64_t protect_count;
    uint32_t ignore_log;
    uint32_t protect_log;
    uint32_t chip_erase_log;
    uint64_t poweroff_at_erase;
    uint64_t erase_fail_at;
    uint64_t prog_fail_at;
};

static D300Flash *g_flash;

static inline bool in_range(D300Flash *s, uint32_t addr, unsigned size)
{
    return addr >= s->base && (uint64_t)addr + size <= (uint64_t)s->base + s->size;
}

static bool flash_is_protected(const D300Flash *s, uint32_t off, uint32_t len)
{
    int i;

    if (len == 0) {
        return false;
    }
    for (i = 0; i < s->nprot; i++) {
        uint64_t p0 = s->prot_start[i];
        uint64_t p1 = p0 + s->prot_len[i];
        uint64_t r0 = off;
        uint64_t r1 = (uint64_t)off + len;

        if (r0 < p1 && p0 < r1) {
            return true;
        }
    }
    return false;
}

static bool flash_is_bad(const D300Flash *s, uint32_t off, uint32_t len)
{
    int i;

    if (len == 0) {
        return false;
    }
    for (i = 0; i < s->nbad; i++) {
        uint64_t p0 = s->bad_start[i];
        uint64_t p1 = p0 + s->bad_len[i];
        uint64_t r0 = off;
        uint64_t r1 = (uint64_t)off + len;

        if (r0 < p1 && p0 < r1) {
            return true;
        }
    }
    return false;
}

static void flash_protect_log(D300Flash *s, const char *what,
                              uint32_t addr, unsigned size)
{
    s->protect_count++;
    if (s->log && s->protect_log < 8) {
        s->protect_log++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 写保护忽略 %s addr=0x%08x size=%u（第 %" PRIu64 " 次）\n",
                      what, addr, size, s->protect_count);
    }
}

static void flash_restore(D300Flash *s, uint32_t addr, unsigned size)
{
    uint32_t off = addr - (uint32_t)s->base;
    memcpy(s->ram + off, s->shadow + off, size);
}

static uint8_t flash_status_value(const D300Flash *s)
{
    uint8_t st = s->busy ? FLASH_STATUS_BUSY : FLASH_STATUS_READY;

    if (s->err_latched) {
        st |= FLASH_STATUS_DQ5;
    }
    return st;
}

static uint32_t flash_status_replicate(uint8_t st, unsigned size)
{
    uint32_t out = 0;
    unsigned i;

    for (i = 0; i < size; i++) {
        out = (out << 8) | st;
    }
    return out;
}

static void flash_apply_status_ram(D300Flash *s)
{
    uint8_t st = flash_status_value(s);

    s->ram[0] = st;
    s->ram[1] = st;
    s->ram[2] = st;
    s->ram[3] = st;
}

/* busy 期间按 JEDEC Data# Polling 呈现忙态：
 * - 擦除终值为 0xFF (DQ7=1)，忙期置 0x00 (DQ7#=0)。
 * - 字编程 (FLASH_BUSY_PROG) 忙期目标字节呈现 DQ7 取反值 (~target & 0x80)，
 *   避免目标 bit7==0 时固件轮询提前误判完成而丢字节/竞态。 */
static void flash_busy_apply(D300Flash *s)
{
    uint32_t i;

    if (!s->busy) {
        return;
    }
    if (s->busy_op == FLASH_BUSY_PROG && s->busy_len != 0) {
        for (i = 0; i < s->busy_len; i++) {
            uint8_t tv = s->shadow[s->busy_off + i];
            s->ram[s->busy_off + i] = (uint8_t)((~tv) & FLASH_STATUS_DQ7);
        }
        if (s->busy_off >= 4) {
            memset(s->ram, 0, 4);
        }
    } else {
        memset(s->ram, 0, 4);
        if (s->busy_len != 0) {
            memset(s->ram + s->busy_off, 0, s->busy_len);
        }
    }
}

static void flash_busy_restore(D300Flash *s)
{
    if (s->status_mode) {
        flash_apply_status_ram(s);
    } else if (!s->id_mode) {
        memcpy(s->ram, s->shadow, 4);
    }
    if (s->busy_len != 0) {
        memcpy(s->ram + s->busy_off, s->shadow + s->busy_off, s->busy_len);
    }
}

static const char *flash_busy_op_name(int op)
{
    switch (op) {
    case FLASH_BUSY_PROG:
        return "prog";
    case FLASH_BUSY_SECTOR_ERASE:
        return "sector";
    case FLASH_BUSY_BLOCK_ERASE:
        return "block";
    case FLASH_BUSY_CHIP_ERASE:
        return "chip";
    default:
        return "none";
    }
}

static bool flash_busy_start(D300Flash *s, uint32_t off, uint32_t len,
                             uint64_t ns, int op)
{
    int64_t now;

    if (!s->timing || ns == 0 || s->busy_timer == NULL) {
        return false;
    }
    if (ns > (uint64_t)INT64_MAX / 2) {
        ns = (uint64_t)INT64_MAX / 2;
    }
    if (s->busy) {
        /* 防止上一笔 busy 未到期时被覆盖而导致 RAM 残留忙态字节 */
        flash_busy_restore(s);
    }
    s->busy = true;
    s->busy_op = op;
    s->busy_off = off;
    s->busy_len = len;
    s->busy_polls = 0;
    s->dq6_phase = false;
    s->dq2_phase = false;
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    s->busy_start_ns = (uint64_t)now;
    flash_busy_apply(s);
    if (s->log && (s->timing_ext || s->timing_profile)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: busy start op=%s dur_us=%" PRIu64
                      " off=0x%x len=0x%x\n",
                      flash_busy_op_name(op), ns / 1000, off, len);
    }
    timer_mod(s->busy_timer, now + (int64_t)ns);
    return true;
}

static void flash_busy_done(void *opaque)
{
    D300Flash *s = opaque;
    uint64_t polls;
    uint64_t virt_elapsed;

    if (!s->busy) {
        return;
    }
    polls = s->busy_polls;
    /* 虚拟时钟实际经过时间（ns），供时序探针核对 busy 窗口是否按虚拟时间
     * 而非真实 sleep 到期；不改变命令模型语义。 */
    virt_elapsed = (uint64_t)qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) -
                   s->busy_start_ns;
    s->busy = false;
    s->busy_op = FLASH_BUSY_NONE;
    flash_busy_restore(s);
    if (s->log) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: busy done off=0x%x len=0x%x polls=%" PRIu64
                      " virt_us=%" PRIu64 "\n",
                      s->busy_off, s->busy_len, polls, virt_elapsed / 1000);
    }
}

static void flash_id_enter(D300Flash *s)
{
    s->id_mode = true;
    if (s->profile == FLASH_PROFILE_SPANSION_GL064A) {
        /* Table 7.12：X00=0001h, X01=227Eh, X0E=2210h (R3/R4),
         * X0F=2201h (R3 top boot)。x16 word 偏移 0x0E/0x0F 对应字节偏移
         * 0x1C/0x1E；退出时从 shadow 恢复这 8 字节。 */
        s->ram[0x00] = (FLASH_SPN_ID_MFG >> 8) & 0xFF;
        s->ram[0x01] = FLASH_SPN_ID_MFG & 0xFF;
        s->ram[0x02] = (FLASH_SPN_ID_DEV1 >> 8) & 0xFF;
        s->ram[0x03] = FLASH_SPN_ID_DEV1 & 0xFF;
        s->ram[0x1C] = (FLASH_SPN_ID_DEV2_R3 >> 8) & 0xFF;
        s->ram[0x1D] = FLASH_SPN_ID_DEV2_R3 & 0xFF;
        s->ram[0x1E] = (FLASH_SPN_ID_DEV3_R3 >> 8) & 0xFF;
        s->ram[0x1F] = FLASH_SPN_ID_DEV3_R3 & 0xFF;
        if (s->log) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 读 ID 模式 (Spansion mfg=%04x dev=%04x/%04x/%04x)\n",
                          FLASH_SPN_ID_MFG, FLASH_SPN_ID_DEV1,
                          FLASH_SPN_ID_DEV2_R3, FLASH_SPN_ID_DEV3_R3);
        }
        return;
    }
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
    if (s->profile == FLASH_PROFILE_SPANSION_GL064A) {
        memcpy(s->ram + 0x1C, s->shadow + 0x1C, 4);
    }
}

static void flash_cfi_enter(D300Flash *s)
{
    s->cfi_mode = true;
    if (s->profile == FLASH_PROFILE_SPANSION_GL064A) {
        if (s->log) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: CFI 查询模式 (Spansion 单周期 0x98@0x%x, "
                          "器件 ID=0001/227E)\n",
                          (uint32_t)s->base + FLASH_SPN_CFI_OFF);
        }
        return;
    }
    if (s->log) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: CFI 查询模式 (0x98, 器件 ID=0x%04x/0x%04x)\n",
                      FLASH_ID_MFG, FLASH_ID_DEV);
    }
}

static void flash_status_enter(D300Flash *s)
{
    s->status_mode = true;
    flash_apply_status_ram(s);
    if (s->log) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 状态读模式 (DQ7=%d DQ6=0 DQ5=%d)\n",
                      s->busy ? 0 : 1, s->err_latched ? 1 : 0);
    }
}

static void flash_status_exit(D300Flash *s)
{
    if (!s->status_mode) {
        return;
    }
    s->status_mode = false;
    if (!s->busy) {
        memcpy(s->ram, s->shadow, 4);
    } else {
        flash_busy_apply(s);
    }
}

static void flash_erase_sector(D300Flash *s, uint32_t addr, bool block_cmd)
{
    uint32_t off = addr - (uint32_t)s->base;
    uint32_t len;
    uint64_t ns;
    int op;
    bool is_64k = block_cmd && s->block64k;
    bool defer;

    s->err_latched = false;     /* 新擦除命令开始清上一次错误锁存 */
    if (s->profile == FLASH_PROFILE_SPANSION_GL064A) {
        /*
         * S29GL064A R3（top boot）：0x30 擦除包含 addr 的扇区。
         * 0x000000..0x7F0000 为 127 个 64KB 扇区；0x7F0000..0x800000
         * 为 8 个 8KB boot 扇区。模型把 8KB/64KB 都计入 sector_ns。
         */
        if (block_cmd) {
            return;     /* 0x50 非 Spansion 命令，store 状态机已拒绝 */
        }
        if (off >= FLASH_SPN_BOOT_BASE) {
            len = FLASH_SPN_BOOT_SECTOR;
            off &= ~(uint32_t)(FLASH_SPN_BOOT_SECTOR - 1);
        } else {
            len = FLASH_SPN_SECTOR;
            off &= ~(uint32_t)(FLASH_SPN_SECTOR - 1);
        }
        ns = s->sector_ns;
        op = FLASH_BUSY_SECTOR_ERASE;
    } else if (is_64k) {
        len = FLASH_BLOCK;
        off &= ~(uint32_t)(FLASH_BLOCK - 1);
        ns = s->block_ns;
        op = FLASH_BUSY_BLOCK_ERASE;
    } else {
        len = FLASH_SECTOR;
        off &= ~(uint32_t)(FLASH_SECTOR - 1);
        if (block_cmd) {
            ns = s->block_ns;
            op = FLASH_BUSY_BLOCK_ERASE;
        } else {
            ns = s->sector_ns;
            op = FLASH_BUSY_SECTOR_ERASE;
        }
    }
    if (off + len > s->size) {
        return;
    }
    if (flash_is_protected(s, off, len)) {
        flash_protect_log(s, is_64k ? "擦除块" : "擦除扇区",
                          (uint32_t)s->base + off, len);
        return;
    }
    if (flash_is_bad(s, off, len)) {
        s->err_latched = true;  /* DQ5 Erase Error 锁存（坏区） */
        s->erase_count++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 坏区擦除失败 0x%08x len=0x%x（第 %" PRIu64
                      " 次，锁存 DQ5=1）\n",
                      (uint32_t)s->base + off, len, s->erase_count);
        return;
    }
    if (s->poweroff_at_erase && (s->erase_count + 1) == s->poweroff_at_erase) {
        if (s->map) {
            msync(s->map, s->size, MS_SYNC);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 模拟掉电（第 %" PRIu64 " 次%s擦除 0x%08x 前）\n",
                      s->erase_count + 1, is_64k ? "块" : "扇区",
                      (uint32_t)s->base + off);
        _exit(42);
    }
    if (s->erase_fail_at && (s->erase_count + 1) == s->erase_fail_at) {
        s->err_latched = true;  /* DQ5 Erase Error 锁存（模型扩展） */
        s->erase_count++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 注入擦除失败 0x%08x（第 %" PRIu64 " 次，锁存 DQ5=1）\n",
                      (uint32_t)s->base + off, s->erase_count);
        return;
    }
    memset(s->shadow + off, 0xFF, len);
    if (s->map) {
        memset(s->map + off, 0xFF, len);
    }
    defer = (s->timing && ns > 0 && s->busy_timer != NULL);
    if (!defer) {
        memset(s->ram + off, 0xFF, len);
    } else {
        /* 忙窗口期间整扇区/块在 RAM 中显示 0（busy），到期由 shadow 恢复 0xFF */
        flash_busy_start(s, off, len, ns, op);
    }
    s->erase_count++;
    if (s->log && (s->erase_count <= 16 || (s->erase_count % 256) == 0)) {
        if (s->profile == FLASH_PROFILE_SPANSION_GL064A) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 擦除扇区 0x%08x len=0x%x（Spansion，第 %"
                          PRIu64 " 次）\n",
                          (uint32_t)s->base + off, len, s->erase_count);
        } else if (is_64k) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 擦除块 0x%08x len=0x%x（第 %" PRIu64 " 次）\n",
                          (uint32_t)s->base + off, len, s->erase_count);
        } else {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 擦除扇区 0x%08x（第 %" PRIu64 " 次）\n",
                          (uint32_t)s->base + off, s->erase_count);
        }
    }
}

static void flash_erase_chip(D300Flash *s)
{
    uint32_t off;
    bool skipped = false;
    bool defer;

    s->err_latched = false;     /* 新擦除命令开始清上一次错误锁存 */
    if (s->nbad > 0) {
        s->err_latched = true;  /* DQ5 Erase Error 锁存（坏区） */
        s->erase_count++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 坏区整片擦除失败（第 %" PRIu64 " 次，锁存 DQ5=1）\n",
                      s->erase_count);
        return;
    }
    if (s->nprot == 0) {
        memset(s->shadow, 0xFF, s->size);
        if (s->map) {
            memset(s->map, 0xFF, s->size);
        }
    } else {
        for (off = 0; off + FLASH_SECTOR <= s->size; off += FLASH_SECTOR) {
            if (flash_is_protected(s, off, FLASH_SECTOR)) {
                skipped = true;
                continue;
            }
            memset(s->shadow + off, 0xFF, FLASH_SECTOR);
            if (s->map) {
                memset(s->map + off, 0xFF, FLASH_SECTOR);
            }
        }
        if (skipped) {
            s->protect_count++;
            if (s->log && s->protect_log < 8) {
                s->protect_log++;
                qemu_log_mask(LOG_UNIMP,
                              "FR-FLASH: 写保护忽略 整片擦除跳过受保护扇区（第 %" PRIu64 " 次）\n",
                              s->protect_count);
            }
        }
    }
    defer = (s->timing && s->chip_ns > 0 && s->busy_timer != NULL);
    if (!defer) {
        memcpy(s->ram, s->shadow, s->size);
    } else {
        flash_busy_start(s, 0, (uint32_t)s->size, s->chip_ns,
                         FLASH_BUSY_CHIP_ERASE);
    }
    s->erase_count++;
    if (s->log && s->chip_erase_log < 4) {
        s->chip_erase_log++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 整片擦除 0x%08x size=0x%x（第 %" PRIu64 " 次）\n",
                      (uint32_t)s->base, (uint32_t)s->size, s->erase_count);
    }
}

static void flash_program(D300Flash *s, uint32_t addr, uint8_t *bytes,
                          unsigned size)
{
    uint32_t off = addr - (uint32_t)s->base;
    bool defer;
    unsigned i;

    s->err_latched = false;     /* 新编程命令开始清上一次错误锁存 */
    if (flash_is_protected(s, off, size)) {
        /* 被保护写不落盘也不改客户机可见 RAM */
        memcpy(s->ram + off, s->shadow + off, size);
        flash_protect_log(s, "编程", addr, size);
        return;
    }
    if (flash_is_bad(s, off, size)) {
        s->err_latched = true;  /* DQ5 Program Error 锁存（坏区） */
        s->prog_count++;
        flash_restore(s, addr, size);   /* 丢弃已写进 RAM 的数据，读回旧值 */
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 坏区编程失败 0x%08x size=%u（第 %" PRIu64
                      " 次，锁存 DQ5=1）\n",
                      addr, size, s->prog_count);
        return;
    }
    if (s->prog_fail_at && (s->prog_count + 1) == s->prog_fail_at) {
        s->err_latched = true;  /* DQ5 Program Error 锁存（模型扩展） */
        s->prog_count++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 注入编程失败 0x%08x（第 %" PRIu64 " 次，锁存 DQ5=1）\n",
                      addr, s->prog_count);
        return;
    }
    defer = (s->timing && s->prog_ns > 0 && s->busy_timer != NULL);
    for (i = 0; i < size; i++) {
        uint8_t nv = s->shadow[off + i] & bytes[i];   /* NOR: 只能 1->0 */
        s->shadow[off + i] = nv;
        if (s->map) {
            s->map[off + i] = nv;
        }
        if (!defer) {
            s->ram[off + i] = nv;
        }
    }
    if (defer) {
        /* 忙期间目标字节与 base 在 RAM 中显示 0，到期由 shadow 恢复新数据 */
        flash_busy_start(s, off, size, s->prog_ns, FLASH_BUSY_PROG);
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

/*
 * 读后钩子（由 target/fr/helper.c 的 HELPER(fr_flash_load) 调用）：
 *   - CFI 查询模式：按 flash 偏移从 flash_cfi_table 返回字节（大端按请求宽度
 *     组合；越界补 0），不读写 RAM/shadow/mmap，退出后原数据自然恢复；
 *   - 失败锁存（DQ5=1）：非忙时对 base..base+3 的读返回状态位
 *     DQ7=1/DQ6=0/DQ5=1 = 0xA0（与 0x70 状态读一致，按 size 复制到各字节），
 *     不修改 RAM/shadow；
 *   - 统计 busy 期间对 flash 窗口的读次数（busy_polls，结束打 busy done 日志）；
 *   - D300_FLASH_DQ6=1 时，busy 期间对 base/状态区读返回 DQ7=0 且 DQ6 在连续
 *     读间翻转（0x00 / 0x40 交替；手册 Toggle Bit I：编程与擦除均翻转）；
 *   - D300_FLASH_DQ2=1 时，仅擦除（扇区/块/整片）忙时 base 状态读使 DQ2 在
 *     连续读间翻转（0x00/0x04 交替；手册 Toggle Bit II：仅标识擦除进行中，
 *     编程期间不翻转）；与 DQ6 同时开启时两 bit 各自独立并置（如 0x00/0x44）；
 *   - D300_FLASH_DQ3=1 时，扇区擦除（0x30）忙时 base 状态读返回 DQ3：
 *     命令后计时窗（默认 50us，D300_FLASH_DQ3_US）内=0（DQ3 尚未超时，擦除
 *     尚未真正开始），超时后=1；块/整片擦除期间=1（计时器不适用），编程期间=0。
 *     其他忙时读仍沿用 RAM 中已置 0 的 busy 值（与既有 D300_FLASH_TIMING
 *     语义一致；toggle/计时位只在 base..base+3 状态窗口返回，不影响客户机对
 *     被操作地址的 DQ7 轮询）。
 *   - 非 busy/非失败/CFI 模式或窗口外原样返回 val，不改变任何既有行为。
 */
static uint8_t flash_busy_dq3_bit(const D300Flash *s)
{
    uint64_t now;
    uint64_t elapsed;

    if (!s->dq3) {
        return 0;
    }
    switch (s->busy_op) {
    case FLASH_BUSY_SECTOR_ERASE:
        now = (uint64_t)qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        elapsed = now >= s->busy_start_ns ? now - s->busy_start_ns : 0;
        return elapsed >= s->dq3_ns ? FLASH_STATUS_DQ3 : 0;
    case FLASH_BUSY_BLOCK_ERASE:
    case FLASH_BUSY_CHIP_ERASE:
        /* 数据手册：Sector Erase Timer 只适用于 0x30 扇区擦除命令 */
        return FLASH_STATUS_DQ3;
    default:
        return 0;
    }
}

static uint32_t flash_load_cb(uint32_t pc, uint32_t addr, uint32_t val,
                              unsigned size)
{
    D300Flash *s = g_flash;
    bool is_status;
    unsigned i;

    (void)pc;
    if (s == NULL || size == 0 || size > 4 || !in_range(s, addr, size)) {
        return val;
    }
    if (s->cfi_mode) {
        uint32_t off = addr - (uint32_t)s->base;
        uint32_t out = 0;
        const uint8_t *tbl = (s->profile == FLASH_PROFILE_SPANSION_GL064A)
                             ? flash_cfi_spansion : flash_cfi_table;

        for (i = 0; i < size; i++) {
            uint32_t idx = off + i;
            uint8_t b = idx < FLASH_CFI_SIZE ? tbl[idx] : 0;

            out = (out << 8) | b;
        }
        return out;
    }
    is_status = addr >= (uint32_t)s->base &&
                (uint64_t)addr < (uint64_t)s->base + 4;
    if (!s->busy) {
        if (s->err_latched && is_status) {
            return flash_status_replicate(flash_status_value(s), size);
        }
        return val;
    }
    s->busy_polls++;
    if (is_status &&
        (s->dq6 || s->dq2 || s->dq3 || s->err_latched)) {
        uint8_t st = 0;

        if (s->dq6) {
            if (s->dq6_phase) {
                st |= FLASH_STATUS_DQ6;
            }
            s->dq6_phase = !s->dq6_phase;
        }
        if (s->dq2 && s->busy_op != FLASH_BUSY_PROG &&
            s->busy_op != FLASH_BUSY_NONE) {
            if (s->dq2_phase) {
                st |= FLASH_STATUS_DQ2;
            }
            s->dq2_phase = !s->dq2_phase;
        }
        if (s->dq3) {
            st |= flash_busy_dq3_bit(s);
        }
        if (s->err_latched) {
            st |= FLASH_STATUS_DQ5;
        }
        return flash_status_replicate(st, size);
    }
    if (s->err_latched && is_status) {
        return flash_status_replicate(flash_status_value(s), size);
    }
    return val;
}

static void flash_store_cb(uint32_t pc, uint32_t addr, uint32_t val, unsigned size)
{
    D300Flash *s = g_flash;
    uint8_t b[4];
    unsigned i;
    bool is_u1a, is_u2a, is_u1b, is_u2b;
    bool is_spn;
    uint32_t off;
    bool is_cfi_addr;

    if (s == NULL || size == 0 || size > 4 || !in_range(s, addr, size)) {
        return;
    }
    off = addr - (uint32_t)s->base;
    is_spn = (s->profile == FLASH_PROFILE_SPANSION_GL064A);
    /* Spansion 数据手册 Note 4：解锁/命令周期中 A11 及以上地址位为 Don't care，
     * 只有 A10..A0 参与匹配（555h / 2AAh）。因此 SST 字节地址 0xAAAA/0x5554
     * （字地址 0x5555/0x2AAA，A12/A11 置位）与 AMD/Spansion 字地址 0x555/0x2AA
     * 在真实器件上等价（按低 11 位字地址掩码 0x7FF 匹配）。
     * CFI Query 单周期命令地址为 word 0x55（字节偏移 0xAA）。 */
    if (is_spn) {
        is_u1a = is_u1b = (((off >> 1) & 0x7FF) == 0x555);
        is_u2a = is_u2b = (((off >> 1) & 0x7FF) == 0x2AA);
    } else {
        is_u1a = (off == 0xAAAA);
        is_u2a = (off == 0x5554);
        is_u1b = (off == 0x0AAA);
        is_u2b = (off == 0x0554);
    }
    is_cfi_addr = is_spn && (((off >> 1) & 0x7FF) == 0x55);
    for (i = 0; i < size; i++) {
        b[i] = (val >> (8 * (size - 1 - i))) & 0xFF;
    }
    s->cmd_count++;
    if (s->log && s->cmd_count <= 24) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: store #%" PRIu64 " pc=0x%08x addr=0x%08x val=0x%x size=%u state=%d\n",
                      s->cmd_count, pc, addr, val, size, s->state);
    }

    /* 忙窗口期间忽略一切写命令（保持 busy 显示，不被写覆盖掉） */
    if (s->busy) {
        s->busy_ignore_count++;
        s->ignored_count++;
        flash_restore(s, addr, size);
        flash_busy_apply(s);
        if (s->log && s->busy_ignore_count <= 4) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 忙时写忽略 pc=0x%08x addr=0x%08x val=0x%x size=%u（第 %" PRIu64 " 次）\n",
                          pc, addr, val, size, s->busy_ignore_count);
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: WARNING store while busy pc=0x%08x addr=0x%08x val=0x%x size=%u（第 %" PRIu64 " 次）\n",
                          pc, addr, val, size, s->busy_ignore_count);
        }
        return;
    }

    /* 0x70 软件状态读模式：0xF0 退出（并清错），0x50 清错，其余写忽略 */
    if (s->status_mode) {
        if (val == 0xF0) {
            s->err_latched = false;
            flash_status_exit(s);
        } else if (val == 0x50) {
            s->err_latched = false;
            flash_restore(s, addr, size);
            flash_apply_status_ram(s);
            if (s->log) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-FLASH: 清状态寄存器 (0x50) 错误锁存\n");
            }
        } else {
            s->ignored_count++;
            flash_restore(s, addr, size);
            flash_apply_status_ram(s);
        }
        return;
    }

    /* CFI 查询模式：SST 扩展 0xF0/0x90/0x70 退出；Spansion 仅 Reset 0xF0 退出
     * （0x98 单周期命令在 IDLE/autoselect 进入 CFI，其余写忽略且不落盘） */
    if (s->cfi_mode) {
        bool exit_cfi = (val == 0xF0) ||
                        (!is_spn && (val == 0x90 || val == 0x70));

        flash_restore(s, addr, size);
        if (exit_cfi) {
            if (val == 0xF0) {
                s->err_latched = false;
            }
            s->cfi_mode = false;
            if (s->log) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-FLASH: 退出 CFI 查询模式 (val=0x%x)\n", val);
            }
        } else {
            s->ignored_count++;
        }
        return;
    }

    /* 0xA0 字编程 / 0xB0 字节编程：紧随其后的写是数据周期 */
    if (s->state == FS_PROG || s->state == FS_PROG_BYTE) {
        if (s->state == FS_PROG) {
            flash_program(s, addr, b, size);
        } else if (size == 1) {
            flash_program(s, addr, b, 1);
        } else {
            s->ignored_count++;
        }
        s->state = FS_IDLE;
        return;
    }

    if (s->id_mode) {
        if (val == 0xF0) {
            s->err_latched = false;
            flash_id_exit(s);
            flash_restore(s, addr, size);
        } else if (is_spn && val == 0x98 && is_cfi_addr) {
            /* 数据手册 Table 10.2 Note 18：autoselect 中允许 CFI 查询命令 */
            flash_restore(s, addr, size);
            flash_id_exit(s);
            flash_cfi_enter(s);
        } else {
            s->ignored_count++;
            flash_restore(s, addr, size);
        }
        return;
    }

    /* 复位命令 0xF0 在任意状态都回 IDLE，并清除 DQ5 错误锁存 */
    if (val == 0xF0) {
        s->err_latched = false;
        if (s->state != FS_ERASE_READY) {
            s->state = FS_IDLE;
            flash_restore(s, addr, size);
            return;
        }
    }

    /* 0x50 / 0x60 立即擦除后吸收可选的后续 0x30；其他写按 IDLE 处理 */
    if (s->state == FS_BLOCK_ACK || s->state == FS_CHIP_ACK) {
        s->state = FS_IDLE;
        if (val == 0x30) {
            flash_restore(s, addr, size);
            return;
        }
    }

    switch (s->state) {
    case FS_IDLE:
        if (is_spn && val == 0x98 && is_cfi_addr) {
            /* Spansion Table 10.2：单周期 CFI Query（word 0x55 写 0x98） */
            flash_restore(s, addr, size);
            flash_cfi_enter(s);
        } else if (val == 0x50 && !is_spn) {
            /* 模型扩展：单周期 0x50 清状态/错误锁存（SST 手册无 CSR 命令，
             * 0x50 在 6401B 为 Sector-Erase 末周期，本模型保留既有擦除路径，
             * 仅在 IDLE 解释为清状态）；Spansion 下 0x50 非有效命令，忽略 */
            s->err_latched = false;
            flash_restore(s, addr, size);
            if (s->log) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-FLASH: 清状态寄存器 (0x50) 错误锁存\n");
            }
        } else if (val == 0xAA && (is_u1a || is_u1b)) {
            s->state = FS_UNLOCK1;
            s->unlock_kind = is_u1a ? 0 : 1;
            flash_restore(s, addr, size);
        } else {
            s->ignored_count++;
            flash_restore(s, addr, size);
            if (s->log && s->ignore_log < 8) {
                s->ignore_log++;
                qemu_log_mask(LOG_UNIMP,
                              "FR-FLASH: 忽略非命令写 pc=0x%08x addr=0x%08x val=0x%x size=%u\n",
                              pc, addr, val, size);
            }
        }
        return;

    case FS_UNLOCK1:
        if (val == 0x55 &&
            ((s->unlock_kind == 0 && is_u2a) ||
             (s->unlock_kind == 1 && is_u2b))) {
            s->state = FS_UNLOCK2;
        } else {
            s->state = FS_IDLE;
            s->ignored_count++;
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
            } else if (val == 0x98 && !is_spn) {
                flash_restore(s, addr, size);
                flash_cfi_enter(s);
                s->state = FS_IDLE;
                return;
            } else if (val == 0x80) {
                s->err_latched = false;
                s->state = FS_ERASE1;
            } else if (val == 0xA0) {
                s->err_latched = false;
                s->state = FS_PROG;
            } else if (val == 0xB0 && !is_spn) {
                s->err_latched = false;
                s->state = FS_PROG_BYTE;
            } else if (val == 0x70 && !is_spn) {
                flash_restore(s, addr, size);
                flash_status_enter(s);
                s->state = FS_IDLE;
                return;
            } else if (val == 0x50 && !is_spn) {
                /* 模型扩展：AA 55 50 清状态/错误锁存（兼容 Unlock 序列） */
                s->err_latched = false;
                s->state = FS_IDLE;
                flash_restore(s, addr, size);
                if (s->log) {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-FLASH: 清状态寄存器 (AA 55 50) 错误锁存\n");
                }
                return;
            } else if (val == 0x60 && !is_spn) {
                flash_restore(s, addr, size);
                flash_erase_chip(s);
                s->state = FS_CHIP_ACK;
                return;
            } else {
                s->state = FS_IDLE;
                s->ignored_count++;
            }
        } else {
            s->state = FS_IDLE;
            s->ignored_count++;
        }
        flash_restore(s, addr, size);
        return;

    case FS_ERASE1:
        if (val == 0xAA && ((s->unlock_kind == 0 && is_u1a) ||
                            (s->unlock_kind == 1 && is_u1b))) {
            s->state = FS_ERASE2;
        } else {
            s->state = FS_IDLE;
            s->ignored_count++;
        }
        flash_restore(s, addr, size);
        return;

    case FS_ERASE2:
        if (val == 0x55 && ((s->unlock_kind == 0 && is_u2a) ||
                            (s->unlock_kind == 1 && is_u2b))) {
            s->state = FS_ERASE_READY;
        } else {
            s->state = FS_IDLE;
            s->ignored_count++;
        }
        flash_restore(s, addr, size);
        return;

    case FS_ERASE_READY:
        if (val == 0x30) {
            /* 先复原命令周期写入的 RAM 字节；若被保护则保持原值 */
            flash_restore(s, addr, size);
            flash_erase_sector(s, addr, false);
            s->state = FS_IDLE;
            return;
        } else if (val == 0x50 && !is_spn) {
            /* 块擦除：默认沿用 4KB 粒度扩展；D300_FLASH_BLOCK64K=1 时擦 64KB */
            flash_restore(s, addr, size);
            flash_erase_sector(s, addr, true);
            s->state = FS_BLOCK_ACK;
            return;
        } else if (val == 0x10 || (val == 0x60 && !is_spn)) {
            flash_restore(s, addr, size);
            flash_erase_chip(s);
            s->state = (val == 0x60) ? FS_CHIP_ACK : FS_IDLE;
            return;
        } else {
            s->ignored_count++;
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
    bool had_err = s->err_latched;

    s->state = FS_IDLE;
    s->unlock_kind = 0;
    s->id_mode = false;
    s->status_mode = false;
    s->cfi_mode = false;
    s->err_latched = false;
    if (s->busy_timer != NULL) {
        timer_del(s->busy_timer);
    }
    s->busy = false;
    s->busy_op = FLASH_BUSY_NONE;
    if (s->shadow != NULL && s->ram != NULL) {
        memcpy(s->ram, s->shadow, s->size);
    }
    if (s->log && had_err) {
        qemu_log_mask(LOG_UNIMP, "FR-FLASH: 复位清除 DQ5 错误锁存\n");
    }
    if (s->log && s->stats) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 复位统计 命令=%" PRIu64 " 编程=%" PRIu64
                      " 擦除=%" PRIu64 " 忽略=%" PRIu64 " 忙时忽略=%" PRIu64
                      " 保护忽略=%" PRIu64 "\n",
                      s->cmd_count, s->prog_count, s->erase_count,
                      s->ignored_count, s->busy_ignore_count,
                      s->protect_count);
    }
}

static void flash_add_protect(D300Flash *s, uint64_t start, uint64_t len)
{
    if (len == 0 || start >= s->size || s->nprot >= 2) {
        return;
    }
    if (len > (uint64_t)s->size - start) {
        len = (uint64_t)s->size - start;
    }
    s->prot_start[s->nprot] = (uint32_t)start;
    s->prot_len[s->nprot] = (uint32_t)len;
    s->nprot++;
}

static void flash_parse_protect(D300Flash *s)
{
    const char *pv = getenv("D300_FLASH_PROTECT");
    const char *colon;

    if (pv == NULL || *pv == '\0') {
        return;
    }
    colon = strchr(pv, ':');
    if (colon != NULL) {
        char *end = NULL;
        uint64_t start = strtoull(pv, &end, 0);

        if (end == colon) {
            uint64_t len = strtoull(colon + 1, NULL, 0);
            flash_add_protect(s, start, len);
        }
    } else if (d300_env_on("D300_FLASH_PROTECT")) {
        /* =1：保护最前与最后各一个 4KB 扇区 */
        flash_add_protect(s, 0, FLASH_SECTOR);
        if (s->size >= 2 * FLASH_SECTOR) {
            flash_add_protect(s, (uint64_t)s->size - FLASH_SECTOR, FLASH_SECTOR);
        }
    }
}

static void flash_add_bad(D300Flash *s, uint64_t start, uint64_t len)
{
    if (len == 0 || start >= s->size || s->nbad >= FLASH_MAX_BAD) {
        return;
    }
    if (len > (uint64_t)s->size - start) {
        len = (uint64_t)s->size - start;
    }
    s->bad_start[s->nbad] = (uint32_t)start;
    s->bad_len[s->nbad] = (uint32_t)len;
    s->nbad++;
}

/* D300_FLASH_BAD_BLOCKS=<start:size[,start:size...]>（相对 flash base 偏移） */
static void flash_parse_bad_blocks(D300Flash *s)
{
    const char *p = getenv("D300_FLASH_BAD_BLOCKS");

    if (p == NULL || *p == '\0') {
        return;
    }
    while (*p != '\0' && s->nbad < FLASH_MAX_BAD) {
        char *end1 = NULL;
        char *end2 = NULL;
        uint64_t start = strtoull(p, &end1, 0);
        uint64_t len;

        if (end1 == p || *end1 != ':') {
            break;
        }
        len = strtoull(end1 + 1, &end2, 0);
        if (end2 == end1 + 1) {
            break;
        }
        flash_add_bad(s, start, len);
        p = end2;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == ',') {
            p++;
            continue;
        }
        break;
    }
}

static bool flash_env_set(const char *name)
{
    const char *v = getenv(name);

    return v != NULL && *v != '\0';
}

static void flash_parse_profile(D300Flash *s)
{
    const char *v = getenv("D300_FLASH_PROFILE");

    if (v == NULL || *v == '\0') {
        s->profile = FLASH_PROFILE_SST;
        return;
    }
    if (strcmp(v, "sst") == 0 || strcmp(v, "sst39vf6401b") == 0 ||
        strcmp(v, "sst39vf6402b") == 0) {
        s->profile = FLASH_PROFILE_SST;
    } else if (strcmp(v, "spansion_gl064a") == 0 ||
               strcmp(v, "spansion") == 0 ||
               strcmp(v, "s29gl064a") == 0 ||
               strcmp(v, "s29gl064a90bfir3") == 0) {
        s->profile = FLASH_PROFILE_SPANSION_GL064A;
    } else {
        s->profile = FLASH_PROFILE_SST;
        if (s->log) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 未知 D300_FLASH_PROFILE=%s（回退默认 SST 模型）\n",
                          v);
        }
    }
}

static const char *flash_timing_profile_name(const D300Flash *s)
{
    switch (s->timing_profile_id) {
    case FLASH_TIMING_PROFILE_DATASHEET:
        return "datasheet";
    case FLASH_TIMING_PROFILE_SPANSION:
        return "spansion_gl064a";
    default:
        return "custom";
    }
}

static void flash_parse_timing(D300Flash *s)
{
    const char *v;
    const char *prof = getenv("D300_FLASH_TIMING_PROFILE");
    bool prof_data = prof != NULL && strcmp(prof, "datasheet") == 0;
    bool prof_spn = prof != NULL &&
                    (strcmp(prof, "spansion") == 0 ||
                     strcmp(prof, "spansion_gl064a") == 0 ||
                     strcmp(prof, "s29gl064a") == 0);
    uint64_t erase_us = 1000;
    uint64_t prog_us = 10;
    uint64_t sector_us;
    uint64_t block_us;
    uint64_t chip_us;

    s->dq3_ns = 50 * 1000ULL;   /* 手册 Sector Erase Timer 典型 50us */
    v = getenv("D300_FLASH_DQ3_US");
    if (v != NULL && *v != '\0') {
        s->dq3_ns = strtoull(v, NULL, 0) * 1000ULL;
    }
    s->timing_profile_id = prof_data ? FLASH_TIMING_PROFILE_DATASHEET :
                           (prof_spn ? FLASH_TIMING_PROFILE_SPANSION :
                                       FLASH_TIMING_PROFILE_NONE);
    s->timing_profile = prof_data || prof_spn;
    s->timing = d300_env_on("D300_FLASH_TIMING") || s->timing_profile;
    if (!s->timing) {
        return;
    }
    if (s->timing_profile_id == FLASH_TIMING_PROFILE_NONE &&
        s->profile == FLASH_PROFILE_SPANSION_GL064A) {
        /*
         * D300_FLASH_PROFILE=spansion_gl064a 且 D300_FLASH_TIMING=1 但未显式
         * 指定 D300_FLASH_TIMING_PROFILE 时，自动采用 S29GL064A 典型值；
         * 显式 D300_FLASH_TIMING_PROFILE=datasheet 仍然优先（覆盖器件默认）。
         */
        s->timing_profile_id = FLASH_TIMING_PROFILE_SPANSION;
        s->timing_profile = true;
    }
    if (s->timing_profile_id == FLASH_TIMING_PROFILE_DATASHEET) {
        sector_us = 18000;      /* 4KB Sector-Erase Time: 18 ms typical */
        block_us = 18000;       /* 64KB Block-Erase Time: 18 ms typical */
        chip_us = 40000;        /* Chip-Erase Time: 40 ms typical */
        prog_us = 7;            /* Word-Program Time: 7 us typical */
    } else if (s->timing_profile_id == FLASH_TIMING_PROFILE_SPANSION) {
        /* S29GL-A_00 Rev A Amd 11：Sector Erase typ 0.5 s（8KB/64KB 同表
         * Table 17），Chip Erase typ 64 s，Single Word Program typ 60 us */
        sector_us = 500000;
        block_us = 500000;
        chip_us = 64000000;
        prog_us = 60;
    } else {
        sector_us = erase_us;
        block_us = erase_us;
        chip_us = erase_us;
    }
    /* 旧的 D300_FLASH_ERASE_US 仍统一覆盖三类擦除的忙时长（零回归） */
    if (flash_env_set("D300_FLASH_ERASE_US")) {
        erase_us = strtoull(getenv("D300_FLASH_ERASE_US"), NULL, 0);
        sector_us = erase_us;
        block_us = erase_us;
        chip_us = erase_us;
    }
    if (flash_env_set("D300_FLASH_SECTOR_ERASE_US")) {
        sector_us = strtoull(getenv("D300_FLASH_SECTOR_ERASE_US"), NULL, 0);
    }
    if (flash_env_set("D300_FLASH_BLOCK_ERASE_US")) {
        block_us = strtoull(getenv("D300_FLASH_BLOCK_ERASE_US"), NULL, 0);
    }
    if (flash_env_set("D300_FLASH_CHIP_ERASE_US")) {
        chip_us = strtoull(getenv("D300_FLASH_CHIP_ERASE_US"), NULL, 0);
    }
    if (flash_env_set("D300_FLASH_PROG_US")) {
        prog_us = strtoull(getenv("D300_FLASH_PROG_US"), NULL, 0);
    }
    s->sector_ns = sector_us * 1000ULL;
    s->block_ns = block_us * 1000ULL;
    s->chip_ns = chip_us * 1000ULL;
    s->prog_ns = prog_us * 1000ULL;
    s->timing_ext = s->timing_profile
                    || flash_env_set("D300_FLASH_SECTOR_ERASE_US")
                    || flash_env_set("D300_FLASH_BLOCK_ERASE_US")
                    || flash_env_set("D300_FLASH_CHIP_ERASE_US");
    s->busy_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, flash_busy_done, s);
    if (s->log && prof != NULL && *prof != '\0' &&
        !prof_data && !prof_spn) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 未知 D300_FLASH_TIMING_PROFILE=%s（已忽略）\n",
                      prof);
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
    s->stats = d300_env_on("D300_FLASH_STATS");
    s->dq6 = d300_env_on("D300_FLASH_DQ6");
    s->dq2 = d300_env_on("D300_FLASH_DQ2");
    s->dq3 = d300_env_on("D300_FLASH_DQ3");
    s->block64k = d300_env_on("D300_FLASH_BLOCK64K");
    flash_parse_profile(s);
    flash_parse_timing(s);
    flash_parse_protect(s);
    flash_parse_bad_blocks(s);

    memory_region_init_ram_nomigrate(mr, NULL, "d300-b.flashram", size,
                                     &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
    s->ram = memory_region_get_ram_ptr(mr);
    /*
     * 整颗芯片上电为擦除态 0xFF；随后 d300_load_firmware 只覆盖低 7MB
     * 固件区，上 1MB 记录区（0x740000..0x840000）保持 0xFF，d300_flash_attach
     * 从 RAM 复制到 shadow 时一并带入。
     */
    memset(s->ram, 0xFF, size);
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
        /* 旧版 7MB 镜像（只有固件区）：载入低 7MB，记录区 1MB 为擦除态 0xFF */
        const off_t legacy_7m = 0x700000;
        struct stat st;
        int fd = open(img_path, O_RDWR | O_CREAT, 0644);
        bool valid = false;
        bool migrated = false;

        if (fd < 0) {
            error_report("D300_FLASH_IMG 打开失败: %s", img_path);
            exit(1);
        }
        if (fstat(fd, &st) == 0 && st.st_size == (off_t)s->size) {
            /* 已有有效镜像：作为本次启动的初始 flash 内容（重启持久化） */
            if (pread(fd, s->shadow, s->size, 0) == (ssize_t)s->size) {
                memcpy(s->ram, s->shadow, s->size);
                valid = true;
            }
        } else if (fstat(fd, &st) == 0 && st.st_size == legacy_7m &&
                   (uint64_t)legacy_7m < s->size) {
            if (pread(fd, s->shadow, legacy_7m, 0) == (ssize_t)legacy_7m) {
                memset(s->shadow + legacy_7m, 0xFF, s->size - legacy_7m);
                memcpy(s->ram, s->shadow, s->size);
                valid = true;
                migrated = true;
            }
        }
        if (!valid) {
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
        } else if (migrated) {
            if (ftruncate(fd, (off_t)s->size) != 0 ||
                pwrite(fd, s->shadow, s->size, 0) != (ssize_t)s->size) {
                error_report("D300_FLASH_IMG 7MB→8MB 迁移写失败: %s", img_path);
                close(fd);
                exit(1);
            }
            if (s->log) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-FLASH: 旧 7MB 镜像已迁移为 8MB（记录区补 0xFF）: %s\n",
                              img_path);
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
    {
        const char *po = getenv("D300_FLASH_POWEROFF_AT_ERASE");
        const char *ef = getenv("D300_FLASH_ERASE_FAIL_AT");
        const char *pf = getenv("D300_FLASH_PROG_FAIL_AT");
        if (po && *po) {
            s->poweroff_at_erase = strtoull(po, NULL, 0);
        }
        if (ef && *ef) {
            s->erase_fail_at = strtoull(ef, NULL, 0);
        }
        if (pf && *pf) {
            s->prog_fail_at = strtoull(pf, NULL, 0);
        }
    }
    fr_flash_store_cb = flash_store_cb;
    fr_flash_load_cb = flash_load_cb;
    if (s->log) {
        int i;

        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 模型启用 base=0x%08x size=0x%x img=%s\n",
                      (uint32_t)s->base, (uint32_t)s->size,
                      img_path ? img_path : "(none)");
        if (s->profile == FLASH_PROFILE_SPANSION_GL064A) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 器件 profile=spansion_gl064a"
                          "（S29GL064A R3 top boot，ID=0001/227E/2210/2201，"
                          "解锁 0x40AAA/0x40554，0x30 扇区=64KB+顶部8x8KB，"
                          "CFI 单周期 0x98@0x%x）\n",
                          (uint32_t)s->base + FLASH_SPN_CFI_OFF);
        }
        if (s->timing) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 忙时序 擦除=%" PRIu64 "us 编程=%" PRIu64 "us\n",
                          s->sector_ns / 1000, s->prog_ns / 1000);
        }
        if (s->timing && (s->timing_profile || s->timing_ext)) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 忙时序明细 profile=%s 4K扇区=%" PRIu64
                          "us 64K块=%" PRIu64 "us 整片=%" PRIu64
                          "us 字编程=%" PRIu64 "us DQ3超时=%" PRIu64 "us\n",
                          flash_timing_profile_name(s),
                          s->sector_ns / 1000, s->block_ns / 1000,
                          s->chip_ns / 1000, s->prog_ns / 1000,
                          s->dq3_ns / 1000);
        }
        if (s->dq6) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: DQ6 忙时翻转启用（DQ7=0 DQ6=0x40/0x00 交替）\n");
        }
        if (s->dq2 && s->timing) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: DQ2 忙时翻转启用（仅擦除，DQ2=0x04/0x00 交替）\n");
        }
        if (s->dq3 && s->timing) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: DQ3 扇区擦除计时位启用（超时=%" PRIu64 "us）\n",
                          s->dq3_ns / 1000);
        }
        for (i = 0; i < s->nprot; i++) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 写保护 0x%08x..0x%08x（偏移 0x%x..0x%x）\n",
                          (uint32_t)s->base + s->prot_start[i],
                          (uint32_t)s->base + s->prot_start[i] + s->prot_len[i],
                          s->prot_start[i],
                          s->prot_start[i] + s->prot_len[i]);
        }
        for (i = 0; i < s->nbad; i++) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 坏区 0x%08x..0x%08x（偏移 0x%x..0x%x）\n",
                          (uint32_t)s->base + s->bad_start[i],
                          (uint32_t)s->base + s->bad_start[i] + s->bad_len[i],
                          s->bad_start[i],
                          s->bad_start[i] + s->bad_len[i]);
        }
    }
}
