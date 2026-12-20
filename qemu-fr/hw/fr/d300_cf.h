#ifndef D300_CF_H
#define D300_CF_H

#include "hw/boards.h"

/*
 * d300_cf.h -- Nikon D300 CF/IDE (CompactFlash/ATA) controller model
 *
 * Maps the real D300 dual-window CF controller discovered at:
 *   Slot 0 (CF):   0x60000000 (0x4000 B)
 *   Slot 1 (none): 0x61000000 (0x4000 B)
 *
 * Controlled strictly by environment variables (default OFF so existing
 * d300-b golden boot 35/35 and D300_DUAL60_DEV=1 baselines are unaffected):
 *   D300_CF=1                Enable CF/IDE controller (takes precedence over
 *                            D300_DUAL60_DEV / D300_DUAL60_RAM)
 *   D300_CF_IMG=<path>       Optional raw disk image (MBR/FAT32 CF card)
 *   D300_CF_RW=1             Allow WRITE SECTORS to modify D300_CF_IMG
 *   D300_CF_STATUS=<hex>     Override +0x100 card-status byte (default 0x8C)
 *   D300_CF_LOG=1            Log every ATA command and key register access
 */
#define D300_CF_BASE_A 0x60000000u
#define D300_CF_BASE_B 0x61000000u

void d300_add_cf(MachineState *machine, hwaddr base_a, hwaddr base_b,
                 const char *img_path, bool rw, uint8_t status);

#endif
