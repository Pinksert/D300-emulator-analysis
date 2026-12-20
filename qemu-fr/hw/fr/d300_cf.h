#ifndef D300_CF_H
#define D300_CF_H

#include "hw/boards.h"

/*
 * d300_cf.h -- Nikon D300 CF/IDE (CompactFlash/ATA) controller model
 *
 * NOTE: the real D300 has only ONE CompactFlash card slot (Type I/II).
 * The controller exposes two MMIO windows, but only the first carries the
 * physical CF slot; the second window is unwired/unpopulated on D300:
 *   CF slot (physical card): 0x60000000 (0x4000 B) -- accepts D300_CF_IMG
 *   Channel 1 (no card):     0x61000000 (0x4000 B) -- always empty (0x80)
 *
 * Controlled strictly by environment variables (default OFF so existing
 * d300-b golden boot 35/35 and D300_DUAL60_DEV=1 baselines are unaffected):
 *   D300_CF=1                Enable CF/IDE controller (takes precedence over
 *                            D300_DUAL60_DEV / D300_DUAL60_RAM)
 *   D300_CF_IMG=<path>       Optional raw disk image (MBR/FAT32 CF card)
 *   D300_CF_RW=1             Allow WRITE SECTORS to modify D300_CF_IMG
 *   D300_CF_STATUS=<hex>     Override +0x100 card-status byte (default 0x2C)
 *   D300_CF_LOG=1            Log every ATA command and key register access
 */
#define D300_CF_BASE_A 0x60000000u
#define D300_CF_BASE_B 0x61000000u

void d300_add_cf(MachineState *machine, hwaddr base_a, hwaddr base_b,
                 const char *img_path, bool rw, uint8_t status);
struct D300Ser50State;
void d300_cf_set_ser50(struct D300Ser50State *ser50);

#endif
