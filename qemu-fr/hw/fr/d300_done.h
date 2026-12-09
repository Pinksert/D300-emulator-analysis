#ifndef D300_DONE_H
#define D300_DONE_H

#include "hw/boards.h"

/*
 * 0x401C0000 块里的"完成位"寄存器（真正被读的是 +0x78，见 d300_done.c 文件头）。
 * 只在 D300_DONE=1 时由机器 init 调用，默认不建 —— 保证既有闸门不受影响。
 */
#define D300_DONE_BASE 0x401C0000

void d300_add_done(MachineState *machine, hwaddr base);

#endif
