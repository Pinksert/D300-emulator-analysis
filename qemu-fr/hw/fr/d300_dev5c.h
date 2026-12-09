#ifndef D300_DEV5C_H
#define D300_DEV5C_H

#include "hw/boards.h"
#include "cpu.h"

/*
 * 0x5C002000 / 0x5C003000 器件窗口的最小从机（语义见 d300_dev5c.c 文件头）。
 * 只在 D300_DEV5C=1 时由机器 init 调用，默认不建 —— 保证既有 35/35 闸门不受影响。
 *
 * 门铃：写 0x52 到 +0 → 请求 vec 0x33（ISR 0x1A4C3E，它自己 set_flg(17,0x2)）。
 */
#define D300_DEV5C_BASE 0x5C002000

/* env 允许为 NULL（早期 init 阶段还没有 CPU 时也能建，只是不发中断） */
void d300_add_dev5c(MachineState *machine, hwaddr base, CPUArchState *env);

#endif
