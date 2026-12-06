/*
 * D300 屏显设备（结构化重建）的对外接口。
 *
 * 只有 d300-b 有界面：描述符表在 0x001BC020（70 条 × 16B）、
 * 文案池在 0x003A7FC0–0x003AD000，两者都在固件 ROM 里。
 * d300-a 是 IO 协处理器，没有界面数据，不建这个设备。
 */
#ifndef HW_FR_D300_UI_H
#define HW_FR_D300_UI_H

#include "hw/boards.h"

#define TYPE_D300_UI "d300-ui"

void d300_ui_create(MachineState *machine, uint32_t desc_base,
                    uint32_t pool_base, uint32_t pool_end);

#endif /* HW_FR_D300_UI_H */
