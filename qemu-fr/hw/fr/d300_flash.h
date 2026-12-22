#ifndef D300_FLASH_H
#define D300_FLASH_H

#include "hw/boards.h"

/*
 * D300 B 段 7MB NOR flash（SST39VF 风格 x16 命令集）的可写命令模型。
 * 仅在 D300_FLASH=1 时建立（默认不建，保持既有 ROM 只读语义与 35/35 闸门）。
 *
 * 覆盖命令（默认同步完成，原有升级流程语义不变）：
 *   0xAA@unlock1, 0x55@unlock2, 0x90 (读 ID), 0x80 (擦除准备),
 *   0xAA, 0x55, 0x30@sector (4KB 扇区擦除),
 *   0xAA, 0x55, 0x80, 0xAA, 0x55, 0x10 (整片擦除，原有行为),
 *   0xAA, 0x55, 0x80, 0xAA, 0x55, 0x50@block (4KB 块擦除，与扇区同粒度；
 *       后随的一个 0x30 作为兼容确认周期吸收),
 *   0xAA, 0x55, 0x60 (整片擦除；后随的一个 0x30 吸收；也接受
 *       0xAA, 0x55, 0x80, 0xAA, 0x55, 0x60),
 *   0xAA, 0x55, 0xA0, then halfword data -> target,
 *   0xAA, 0x55, 0xB0, then 1-byte data -> target (字节编程),
 *   0xAA, 0x55, 0x70 (状态读模式：读 base 返回 0x80=就绪 / 0x00=忙),
 *   0xAA, 0x55, 0x90 (读 ID 模式) / 0xF0 (退出 ID/状态模式并复位命令态)
 *
 * 未实现 CFI 0x98：避免凭记忆伪造 SST39VF6401B CFI 表项（数据手册表值未
 * 在仓库内验证），0x98 仍按未知命令忽略并计数。0x70 状态读只建模 DQ7
 * （忙 0/就绪 1）；DQ6 toggle 默认关闭，可选 D300_FLASH_DQ6=1 开启（由
 * target/fr 的读后钩子 fr_flash_load_cb 覆盖 busy 期间 base 读的返回值：
 * DQ7=0 且 DQ6 在连续读间 0x00/0x40 交替）；DQ5/Erase-Error 固定 0。
 *
 * 环境变量：
 *   D300_FLASH=1           启用可写 flash 模型（机器 init 时建）
 *   D300_FLASH_IMG=<path>  持久化镜像：存在则作为初始内容加载，之后
 *                          每次编程/擦除同步写回（mmap MAP_SHARED）
 *   D300_FLASH_LOG=1       打命令/编程/擦除摘要日志
 *   D300_FLASH_BOOT=1      （配合 D300_FLASH=1）不传 -bios，直接从现有
 *                          D300_FLASH_IMG 7MB 镜像装载固件启动；复位时模型
 *                          清命令状态并从 shadow 复原 RAM（镜像持久化不变）
 *
 * 以下开关默认关闭，开启后才改变行为：
 *   D300_FLASH_TIMING=1    可选忙时序：擦除/编程后在 QEMU_CLOCK_VIRTUAL 上
 *                          挂 busy 窗口，期间客户机读被操作区/base 返回 0
 *                          （DQ7=0 busy），窗口结束后从 shadow 恢复真实内容。
 *                          默认时长 擦除 1000us / 编程 10us，可配：
 *   D300_FLASH_ERASE_US=N  擦除忙时长（微秒；0 表示同步）
 *   D300_FLASH_PROG_US=N   编程忙时长（微秒；0 表示同步）
 *   D300_FLASH_DQ6=1       忙时 base 读返回 DQ7=0 且 DQ6 在连续读间翻转
 *                          （0x00/0x40 交替；需配合 D300_FLASH_TIMING=1）
 *                          默认关闭，关闭时忙时 base/操作区仍读回 0。
 *   busy 结束且 D300_FLASH_LOG=1 时输出 `FR-FLASH: busy done ... polls=N`；
 *   忙时收到写输出 `FR-FLASH: WARNING store while busy ...`（限前 4 次）。
 *   D300_FLASH_PROTECT=<start>:<size>
 *                          写保护读-only 区间；start/size 是相对 flash base
 *                          (0x40000) 的字节偏移，可写 0x 前缀。也可设
 *                          D300_FLASH_PROTECT=1 保护最前与最后 4KB 扇区。
 *                          保护的编程/扇区擦除被忽略并计数；整片擦除跳过
 *                          受保护扇区。
 *   D300_FLASH_STATS=1     配合 D300_FLASH_LOG=1，在每次 flash_reset 打一行
 *                          累计统计（命令/编程/擦除/忽略/忙时忽略/保护忽略）。
 */
typedef struct D300Flash D300Flash;

D300Flash *d300_flash_create(MachineState *machine, hwaddr base, hwaddr size);
void d300_flash_attach(D300Flash *s, const char *img_path);

#endif
