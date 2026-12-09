/*
 * d300_expeed.h —— EXPEED 寄存器块（0x70000000）最小模型的对外接口。
 *
 * 只建 b 段（d300-a 是 IO 协处理器，没有屏）。默认不建，见 .c 顶部注释。
 */
#ifndef HW_FR_D300_EXPEED_H
#define HW_FR_D300_EXPEED_H

#include "hw/boards.h"
#include "hw/qdev-core.h"

#define TYPE_D300_EXPEED "d300-expeed"
OBJECT_DECLARE_SIMPLE_TYPE(D300Expeed, D300_EXPEED)

#define D300_EXPEED_BASE 0x70000000

void d300_add_expeed(MachineState *machine, uint32_t base);

#endif /* HW_FR_D300_EXPEED_H */
