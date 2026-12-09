#ifndef D300_DISP_H
#define D300_DISP_H

#include "hw/boards.h"
#include "cpu.h"

/*
 * 两个调度相关寄存器的替身（语义来源见 d300_disp.c 文件头）：
 *   0x044  请求调度（写 1 → 挂 vec 0x3F；写 0 → 撤销）
 *   0x3F4  写就绪位图；0x3FC 读回"最高优先级号"（前导零个数）
 *
 * 只在 D300_DISPATCH=1 时由机器 init 调用 —— 默认不建，闸门不受影响。
 */
#define D300_DISP_REQ  0x00000044
#define D300_DISP_PRIO 0x000003F4

void d300_add_disp(MachineState *machine, CPUArchState *env);

#endif
