#ifndef D300_FLASH_H
#define D300_FLASH_H

#include "hw/boards.h"

/*
 * D300 B 段 7MB NOR flash（SST39VF 风格 x16 命令集）的可写命令模型。
 * 仅在 D300_FLASH=1 时建立（默认不建，保持既有 ROM 只读语义与 35/35 闸门）。
 *
 * 覆盖范围只到固件升级代码实际用到的命令：
 *   0xAA@unlock1, 0x55@unlock2, 0x90 (读 ID), 0x80 (擦除准备),
 *   0xAA, 0x55, 0x30@sector (4KB 扇区擦除), 0xA0 (字编程), 0xF0 (复位)
 *
 * 环境变量：
 *   D300_FLASH=1           启用可写 flash 模型（机器 init 时建）
 *   D300_FLASH_IMG=<path>  持久化镜像：存在则作为初始内容加载，之后
 *                          每次编程/擦除同步写回（mmap MAP_SHARED）
 *   D300_FLASH_LOG=1       打命令/编程/擦除摘要日志
 *   D300_FLASH_BOOT=1      （配合 D300_FLASH=1）不传 -bios，直接从现有
 *                          D300_FLASH_IMG 7MB 镜像装载固件启动；复位时模型
 *                          清命令状态并从 shadow 复原 RAM（镜像持久化不变）
 */
typedef struct D300Flash D300Flash;

D300Flash *d300_flash_create(MachineState *machine, hwaddr base, hwaddr size);
void d300_flash_attach(D300Flash *s, const char *img_path);

#endif
