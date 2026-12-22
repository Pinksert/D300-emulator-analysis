#ifndef D300_EVT_H
#define D300_EVT_H

#include <stdbool.h>
#include <stdint.h>
#include "hw/boards.h"

/*
 * 0x60/0x61/0x62 "事件通道"寄存器替身（语义见 d300_evt.c 文件头）。
 * 只在 D300_EVT=1 时由机器 init 调用，默认不建 —— 保证既有闸门不受影响。
 */
#define D300_EVT_BASE 0x00000060

void d300_add_evt(MachineState *machine, hwaddr base);

/* Optional hook for d300_ctr5c.c real byte-mode IPC RX (no-op if d300_evt not registered). */
bool d300_evt_is_registered(void);
void d300_evt_set_rx_byte(uint8_t byte);
uint8_t d300_evt_get_tx_byte(void);

#endif
