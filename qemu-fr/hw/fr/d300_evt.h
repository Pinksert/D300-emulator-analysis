#ifndef D300_EVT_H
#define D300_EVT_H

#include "hw/boards.h"

/*
 * 0x60/0x61/0x62 "事件通道"寄存器替身（语义见 d300_evt.c 文件头）。
 * 只在 D300_EVT=1 时由机器 init 调用，默认不建 —— 保证既有闸门不受影响。
 */
#define D300_EVT_BASE 0x00000060

void d300_add_evt(MachineState *machine, hwaddr base);

#endif
