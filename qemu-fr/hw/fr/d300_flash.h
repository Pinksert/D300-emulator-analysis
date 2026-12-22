#ifndef D300_FLASH_H
#define D300_FLASH_H

#include "hw/boards.h"

/*
 * D300 B 段 8MB NOR flash（SST39VF 风格 x16 命令集）的可写命令模型。
 * 覆盖 0x40000..0x840000 整颗芯片：低 7MB 固件区 0x40000..0x740000 +
 * 上 1MB 记录区 0x740000..0x840000（同一命令状态机，上电均初始化为 0xFF）。
 * 仅在 D300_FLASH=1 时建立（默认不建，保持既有 ROM 只读语义与 35/35 闸门）。
 *
 * 覆盖命令（默认同步完成，原有升级流程语义不变）：
 *   0xAA@unlock1, 0x55@unlock2, 0x90 (读 ID), 0x98 (CFI Query), 0x80 (擦除准备),
 *   0xAA, 0x55, 0x30@sector (4KB 扇区擦除),
 *   0xAA, 0x55, 0x80, 0xAA, 0x55, 0x10 (整片擦除，原有行为),
 *   0xAA, 0x55, 0x80, 0xAA, 0x55, 0x50@block (4KB 块擦除，与扇区同粒度；
 *       后随的一个 0x30 作为兼容确认周期吸收),
 *   0xAA, 0x55, 0x60 (整片擦除；后随的一个 0x30 吸收；也接受
 *       0xAA, 0x55, 0x80, 0xAA, 0x55, 0x60),
 *   0xAA, 0x55, 0xA0, then halfword data -> target,
 *   0xAA, 0x55, 0xB0, then 1-byte data -> target (字节编程),
 *   0xAA, 0x55, 0x70 (状态读模式：读 base 返回 0x80=就绪 / 0x00=忙；
 *       失败锁存时并置 DQ5=0x20 → 0xA0),
 *   0xAA, 0x55, 0x90 (读 ID 模式) / 0xF0 (退出 ID/状态/CFI 模式并复位命令态、
 *       清除 DQ5 错误锁存)
 *   0x50 (模型扩展：单周期或 AA,55,50 清状态/错误锁存；状态读模式下 0x50 同样
 *       清错并保持状态读；注意既有 0x80+0x50 擦除路径不受影响)
 *
 * CFI Query（0x98）：
 *   解锁序列 AA@unlock1, 55@unlock2, 98@unlock1 进入；返回 JEDEC CFI 字节表
 *   （flash 偏移 0x10 起 "Q R Y"）。表值依据 Microchip/SST SST39VF6401B/
 *   SST39VF6402B 数据手册 DS20005008B/C (2006 S71288-02-000) Table 7/8/9：
 *     0x10..0x12 = 51 52 59；0x13..0x14 = 02 00 (Primary OEM command set 0002h)
 *     0x15..0x1A = 0；0x1B=27h, 0x1C=36h (VDD 2.7..3.6V)；
 *     0x1F=03h, 0x20=00h, 0x21=04h, 0x22=05h, 0x23=01h,0x24=00h,0x25=01h,0x26=01h；
 *     0x27=17h (device size 2^23 = 8MiB，与模型 0x800000 窗口一致)，
 *     0x28..0x29=01 00 (x16 async)，
 *     0x2C=02h (2 erase regions)；
 *     region0: 0x2D..0x30 = FF 07 10 00 → 2048×4KB sectors；
 *     region1: 0x31..0x34 = 7F 00 00 01 → 128×64KB blocks。
 *   0x00..0x03 是模型扩展字段，按大端 16 位字镜像既有 0x90 ID：
 *   00 BF 23 4A（FLASH_ID_MFG=00BFh、FLASH_ID_DEV=234Ah；真实 6401B 手册
 *   Table 3 Device ID 为 236Dh，但为不破坏既有 0x90 读 ID 行为，CFI 只镜像
 *   模型 ID 而并非另造 ID）。
 *   读路径由 fr_flash_load_cb 在 CFI 模式按地址返回表字节并支持字节/半字/
 *   字读取（大端组合），不写入/复制到 RAM 或 shadow；写 0xF0（兼容 0x90/0x70）
 *   退出恢复原数据，未解锁的 0x98 按未知命令忽略并计数。
 *
 * DQ5 / Erase-Error / Program-Error（模型扩展，需说明）：
 *   实测 SST39VF6401B 数据手册定义 DQ7 Data# Polling、DQ6 Toggle Bit I
 *   （编程与擦除忙时均翻转）、DQ2 Toggle Bit II（仅擦除忙时翻转，用于区分
 *   擦除与编程/擦除挂起）、DQ3 Sector Erase Timer（0x30 扇区擦除命令后
 *   DQ3=0 约 50us 超时窗口，超时后 DQ3=1 表示擦除已开始；整片擦除不适用），
 *   没有 DQ5 或 Clear Status Register 命令（Table 6 中 50h 为 Sector-Erase
 *   第六周期命令）。为满足故障注入编排，本模型沿用 JEDEC/AMD 风格位定义：
 *     DQ5 (bit5=0x20)：1=Timing/Erase/Program Error（失败锁存）
 *   正常操作 DQ5=0；D300_FLASH_ERASE_FAIL_AT=<n>/D300_FLASH_PROG_FAIL_AT=<n>
 *   注入的擦/写失败会锁存 DQ5=1，且操作同步中止：
 *     - 0x70 状态读与失败后非忙 base 读经读后钩子返回
 *       DQ7=1(就绪)/DQ6=0(未忙不翻转)/DQ5=1 = 0xA0（按读宽度复制，不污染
 *       RAM/shadow/mmap）；未开 D300_FLASH_DQ6=1 时 DQ6 恒 0，开启后仅在
 *       busy 窗口内翻转，语义保持。
 *   清错路径：flash_reset；新擦除/编程命令开始（0x80/0xA0/0xB0 及实际
 *   erase/program 入口）；写 0x50（单周期或 AA,55,50；状态读模式下也接受）；
 *   写 0xF0（退出/复位）。失败注入计数与日志保持原样。
 *
 * 环境变量：
 *   D300_FLASH=1           启用可写 flash 模型（机器 init 时建，整颗 8MB）
 *   D300_FLASH_PROFILE=sst（默认）| spansion_gl064a | spansion | s29gl064a
 *                          器件 profile，默认/不设=sst，保持既有 SST39VF6401B
 *                          风格模型逐字节不变。设 spansion_gl064a 时对齐实板
 *                          Spansion S29GL064A90BFIR3（BGA 丝印 GL64A90BFIR3，
 *                          型号后缀 R3：x8/x16、3.0-3.6V、90ns、Top Boot、
 *                          48-ball fine-pitch BGA、Pb-Free、Industrial；
 *                          数据手册 S29GL-A_00 Rev A Amendment 11,
 *                          2007-09-10，Table 7.12/8.1-8.4/10.2/17）：
 *                            - JEDEC 读 ID：mfg=0001h (X00)，Device ID
 *                              Cycle1=227Eh (X01)，Cycle2=2210h (X0E, R3/R4)，
 *                              Cycle3=2201h (X0F, R3 top boot)；32 位读
 *                              base=0x0001227E。固件 0x28117C 的
 *                              0x00BF0000 判断得到 0，转入 0x40AAA/0x40554
 *                              解锁与 DQ5 轮询分支（见
 *                              results/analysis/spansion_flash_alignment.md）。
 *                            - 命令集（Table 10.2 x16）：解锁/命令地址 word
 *                              0x555/0x2AA（字节偏移 0xAAA/0x554），Note 4
 *                              规定 A11 以上地址位无关，故 SST 地址
 *                              0xAAAA/0x5554 亦等价接受（按低 11 位字地址
 *                              A10..A0 掩码 0x7FF 匹配）；0x98 CFI Query 为单周期命令
 *                              0x98@word 0x55（字节偏移 0xAA），autoselect
 *                              中也可发 0x98；仅 Reset 0xF0 退出 CFI（0x90/
 *                              0x70 不再作为兼容退出）；0x30 扇区擦除、
 *                              0x10 整片擦除（AA 55 80 AA 55 10）、0xA0 字
 *                              编程、0x90 读 ID、0xF0 复位；SST 扩展 0xB0
 *                              字节编程/0x70 状态读/0x50 清状态或块擦除/
 *                              0x60 整片擦除在该 profile 下按未知命令忽略。
 *                            - 扇区布局（R3 top boot）：低 7MB 为 127 个
 *                              64KB 扇区，顶部 0x7F0000..0x800000 为 8 个
 *                              8KB boot 扇区；0x30 擦除按包含地址的扇区
 *                              对齐（64KB 或顶部 8KB），不受 BLOCK64K 影响。
 *                            - CFI 表见 flash_cfi_spansion：0x00..0x03 镜像
 *                              0001/227E；0x13..0x14=02 00 (0002h)；
 *                              0x15..0x16=40 00 (扩展表地址 0040h)；
 *                              0x1B/1C=27/36；0x1F..0x26=07 07 0A 00 / 01 05
 *                              04 00；0x27=17；0x28..0x29=02 00 (x8/x16)；
 *                              0x2A..0x2B=05 00 (32 字节多字写)；0x2C=02；
 *                              region1 0x2D..0x30=07 00 20 00 (8×8KB)；
 *                              region2 0x31..0x34=7E 00 00 01 (127×64KB)；
 *                              0x40..0x50 厂商扩展表 "PRI"/31/33/08/02/01/
 *                              01/04/00/00/01/B5/C5/03/01。沿用既有模型
 *                              “偏移=CFI 地址”的简化约定（真实 x16 字节
 *                              偏移为 CFI 地址 2 倍，属已记录简化边界）。
 *                            - 时序：设该 profile 且 D300_FLASH_TIMING=1 但
 *                              未显式指定 D300_FLASH_TIMING_PROFILE 时，自动
 *                              采用 S29GL064A 典型值（扇区擦除 0.5s、块擦除
 *                              0.5s、整片擦除 64s、字编程 60us，Table 16.5/
 *                              17）；显式 TIMING_PROFILE=datasheet 仍优先
 *                              （覆盖器件默认），显式 TIMING_PROFILE=spansion
 *                              可在 sst 器件 profile 下单独选用该时序；显式
 *                              ERASE_US/SECTOR/BLOCK/CHIP/PROG_US 仍逐项覆盖。
 *                            - 未建模：WP#/ACC 硬件写保护引脚、Secured
 *                              Silicon Sector、Unlock Bypass、Write Buffer、
 *                              Erase/Program Suspend、RY/BY#、硬件 RESET#、
 *                              最大擦写时间、逐扇区擦除次数差异。
 *   D300_FLASH_IMG=<path>  持久化镜像（8MB）：存在则作为初始内容加载，之后
 *                          每次编程/擦除同步写回（mmap MAP_SHARED）；旧版
 *                          7MB 镜像自动迁移为 8MB（上 1MB 记录区补 0xFF）
 *   D300_FLASH_LOG=1       打命令/编程/擦除摘要日志
 *   D300_FLASH_BOOT=1      （配合 D300_FLASH=1）不传 -bios，直接从现有
 *                          D300_FLASH_IMG 8MB 镜像装载固件启动；复位时模型
 *                          清命令状态并从 shadow 复原 RAM（镜像持久化不变）
 *
 * 以下开关默认关闭，开启后才改变行为：
 *   D300_FLASH_TIMING=1    可选忙时序：擦除/编程后在 QEMU_CLOCK_VIRTUAL 上
 *                          挂 busy 窗口，期间客户机读被操作区/base 返回 0
 *                          （DQ7=0 busy），窗口结束后从 shadow 恢复真实内容。
 *                          默认时长 擦除 1000us / 编程 10us，可配：
 *   D300_FLASH_ERASE_US=N  统一擦除忙时长（微秒；0 表示同步），同时作为
 *                          4K 扇区/64K 块/整片擦除默认值（旧语义）
 *   D300_FLASH_PROG_US=N   编程忙时长（微秒；0 表示同步）
 *   D300_FLASH_SECTOR_ERASE_US=N / D300_FLASH_BLOCK_ERASE_US=N /
 *   D300_FLASH_CHIP_ERASE_US=N
 *                          分别覆盖 4KB 扇区擦除 / 64KB 块擦除 / 整片擦除
 *                          忙时长（微秒）；优先级高于 ERASE_US
 *   D300_FLASH_TIMING_PROFILE=datasheet
 *                          采用 SST39VF6401B 数据手册典型值（DS20005008B/C
 *                          2006 S71288-02-000；亦可由多家 datasheet 镜像印证）：
 *                          4KB Sector-Erase 18ms、64KB Block-Erase 18ms、
 *                          Chip-Erase 40ms、Word-Program 7us；隐含开启 TIMING，
 *                          显式 *_US 环境变量可再单独覆盖。未识别的 profile 打
 *                          日志并忽略。
 *   D300_FLASH_TIMING_PROFILE=spansion | spansion_gl064a
 *                          采用 Spansion S29GL064A 数据手册典型值：扇区/块
 *                          擦除 0.5s、整片擦除 64s、单字编程 60us；隐含开启
 *                          TIMING，显式 *_US 可再覆盖；与器件 profile 独立，
 *                          但器件 profile=spansion_gl064a 且未显式指定本项时，
 *                          开启 D300_FLASH_TIMING=1 会自动选用本时序数据集。
 *   D300_FLASH_BLOCK64K=1  使 0x50 块擦除按 64KB 对齐块执行（真实手册语义，
 *                          日志 `擦除块`）；默认关闭保持既有 4KB 扩展语义。
 *   D300_FLASH_DQ6=1       忙时 base 状态读返回 DQ7=0 且 DQ6 在连续读间翻转
 *                          （0x00/0x40 交替；需配合 D300_FLASH_TIMING=1）；
 *                          编程和擦除忙时均翻转（Toggle Bit I）。
 *   D300_FLASH_DQ2=1       忙时 base 状态读返回 DQ2 在连续读间翻转
 *                          （Toggle Bit II，DQ2=0x04/0x00 交替）；仅擦除忙时
 *                          翻转，编程忙时不翻转，用于与 DQ6 区分；需配合
 *                          D300_FLASH_TIMING=1。与 DQ6 同时开启时两位独立翻转。
 *   D300_FLASH_DQ3=1       忙时 base 状态读返回 DQ3 Sector Erase Timer：
 *                          4KB 扇区擦除命令后 DQ3=0（计时窗口），经过
 *                          D300_FLASH_DQ3_US（默认 50us）后置 1；64KB 块擦除
 *                          与整片擦除直接视为 1，编程忙时 DQ3=0；需配合
 *                          D300_FLASH_TIMING=1。
 *   D300_FLASH_DQ3_US=N    DQ3 计时窗口长度（微秒，默认 50）
 *   DQ2/DQ3/DQ6 仅作用于状态读窗口（base..base+3），忙时操作区仍读 0 以保持
 *   DQ7 Data# Polling 兼容；默认关闭时忙时 base 读仍为 0。
 *   busy 结束且 D300_FLASH_LOG=1 时输出 `FR-FLASH: busy done ... polls=N`；
 *   忙时收到写输出 `FR-FLASH: WARNING store while busy ...`（限前 4 次）；
 *   启用 profile/分项时长时另打 `busy start op=... dur_us=...` 明细。
 *   D300_FLASH_PROTECT=<start>:<size>
 *                          写保护读-only 区间；start/size 是相对 flash base
 *                          (0x40000) 的字节偏移，可写 0x 前缀。也可设
 *                          D300_FLASH_PROTECT=1 保护最前与最后 4KB 扇区。
 *                          保护的编程/扇区擦除被忽略并计数；整片擦除跳过
 *                          受保护扇区。
 *   D300_FLASH_BAD_BLOCKS=<start:size[,start:size...]>
 *                          制造坏块/失效区间，start/size 同样为相对 flash base
 *                          的字节偏移（十进制或 0x 前缀，最多 16 段，越界裁剪，
 *                          0 长/无效项忽略）。命中坏区间的擦除/编程直接失败并
 *                          锁存 DQ5=1（走既有状态读路径返回 0xA0），不修改
 *                          shadow/RAM/mmap，读回保持原已擦/已编程内容；整片
 *                          擦除在存在任一坏区间时整体失败；好区间行为不变。
 *   D300_FLASH_STATS=1     配合 D300_FLASH_LOG=1，在每次 flash_reset 打一行
 *                          累计统计（命令/编程/擦除/忽略/忙时忽略/保护忽略）。
 *   D300_FLASH_ERASE_FAIL_AT=<n> / D300_FLASH_PROG_FAIL_AT=<n>
 *                          第 n 次擦除/编程注入失败并锁存 DQ5=1（不修改
 *                          shadow/mmap），供故障回归探针使用。
 */
typedef struct D300Flash D300Flash;

D300Flash *d300_flash_create(MachineState *machine, hwaddr base, hwaddr size);
void d300_flash_attach(D300Flash *s, const char *img_path);

#endif
