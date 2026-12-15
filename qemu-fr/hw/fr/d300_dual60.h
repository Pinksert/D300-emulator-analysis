#ifndef D300_DUAL60_H
#define D300_DUAL60_H

#include "hw/boards.h"

/*
 * 0x60000000 / 0x61000000 双通道控制器（与 oracle emu/frbox/dev_dual60.py 同口径）。
 * 只在 D300_DUAL60_DEV=1 时由机器 init 调用，默认不建 —— 保证既有闸门不受影响。
 *
 * 单通道寄存器面（docs §87 / §107）：
 *   +0x02 / +0x03 / +0x04 / +0x06：固件写的控制/配置字节（原样回读）
 *   +0x100：只读状态字节（固件从不写）；bits[3:2]==3 = 就绪（0x1A36DA 判）。
 *           bit7=1 是 0x1A3706 的第二个判据（btsth #0x8），也影响 tick 能否退出
 *           忙等（§102 / §107）⇒ 用 0x8C 才走通全链路。
 *
 * 环境变量：
 *   D300_DUAL60_DEV=1       建这两个通道的器件模型
 *   D300_DUAL60_STATUS=0x8C 状态字节 +0x100 的读数（十六进制，默认 0）
 */
#define D300_DUAL60_BASE_A 0x60000000u
#define D300_DUAL60_BASE_B 0x61000000u

void d300_add_dual60(MachineState *machine, hwaddr base_a, hwaddr base_b,
                     uint8_t status);

#endif
