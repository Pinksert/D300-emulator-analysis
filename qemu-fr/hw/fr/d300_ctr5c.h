/*
 * 0x5C003000 区块（板级设备）—— 对外接口。
 * 目前只实现被轮询的计数器 0x5C003034，语义见 .c 顶部注释。
 */
#ifndef HW_FR_D300_CTR5C_H
#define HW_FR_D300_CTR5C_H

#include "hw/boards.h"
#include "exec/memory.h"

#define D300_CTR5C_BASE 0x5C003000

typedef struct D300Ctr5CState {
    MemoryRegion iomem;
} D300Ctr5CState;

void d300_add_ctr5c(MachineState *machine, hwaddr base);

#endif /* HW_FR_D300_CTR5C_H */
