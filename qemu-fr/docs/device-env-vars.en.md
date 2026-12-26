# Peripheral environment variables and debug properties (all default off, keeping the 35/35 golden path unchanged)

> Full reference tables moved out of the root [`README.en.md`](../../README.en.md) ("Natural boot and peripheral switches"). `tools/audit_boundaries.py` scans this directory, so the variable-inventory counts are unchanged.

## Flash model and firmware upgrade

| Variable | Purpose |
| --- | --- |
| `D300_FLASH=1` / `D300_FLASH_IMG=<path>` / `D300_FLASH_BOOT=1` / `D300_FLASH_LOG=1` | Whole 8MB chip SST39VF-style writable flash command model (lower 7MB firmware area `0x40000..0x740000` + upper 1MB record area `0x740000..0x840000`, same command state machine, both 0xFF at power-on; ID/4KB sector and block erase/chip erase/halfword and byte program/status read 0x70/**CFI query 0x98**/reset 0xF0) / 8MB persistent image (old 7MB image auto-migrates with 0xFF padding) / cold boot directly from 8MB image without `-bios` / summary log (reset clears command state and restores shadow) |
| `D300_FLASH_TIMING=1` / `D300_FLASH_ERASE_US=N` / `D300_FLASH_PROG_US=N` / `D300_FLASH_DQ6=1` / `D300_FLASH_PROTECT=<start>:<size>\|1` / `D300_FLASH_STATS=1` | Optional busy timing (default off; 0 = synchronous), DQ6 toggling while busy (requires read hook, base consecutive reads `0x00/0x40`), write-protect range (offset from base or `1` protects first/last 4KB sectors), cumulative reset stats; log `busy done polls=N` / `WARNING store while busy` |
| `D300_FLASH_DQ2=1` / `D300_FLASH_DQ3=1` / `D300_FLASH_DQ3_US=N` / `D300_FLASH_BAD_BLOCKS=<start:size[,...]>` | Default off (requires `D300_FLASH_TIMING=1`): DQ2 toggles during erase busy (not program), sector-erase DQ3 timing bit (default 50us window 0→1), bad/invalid blocks (erase/write failure latches DQ5 and does not change shadow/image, up to 16 ranges) |
| `D300_FLASH_SECTOR_ERASE_US` / `D300_FLASH_BLOCK_ERASE_US` / `D300_FLASH_CHIP_ERASE_US` / `D300_FLASH_TIMING_PROFILE=datasheet` / `D300_FLASH_BLOCK64K=1` | Per-operation erase durations (override `ERASE_US`), datasheet typical profile (4K/64K=18ms, chip=40ms, word program=7us, per SST39VF6401B datasheet, default off), `0x50` erases 64KB-aligned block (default remains 4KB extension) |
| `D300_FLASH_PROFILE=spansion_gl064a` (or `spansion`/`s29gl064a`) / `D300_FLASH_TIMING_PROFILE=spansion` | Default off (unset = SST-style model bit-for-bit unchanged): Spansion S29GL064A90BFIR3 (board marking `GL64A90BFIR3`, R3 top boot) device profile — read ID `0001/227E/2210/2201` (32-bit `0x0001227E`), Spansion CFI table, x16 word-address unlock `555h/2AAh` (A11+ ignored, low 11-bit mask `0x7FF`, equivalent to SST `0xAAAA/0x5554` aliases), `0x30` sector erase (127×64KB + top 8×8KB boot), `0x10` chip erase, `0x98` single-cycle CFI (exit only via `0xF0`), SST extensions `0xB0/0x50/0x60/0x70` ignored; timing profile 0.5s/0.5s/64s/60us (auto-selected with device profile + `D300_FLASH_TIMING=1` unless explicitly overridden; `datasheet`/`*_US` still override; CFI offsets keep the simplified "offset = CFI address" convention) |
| `D300_FLASH_ERASE_FAIL_AT=<n>` / `D300_FLASH_PROG_FAIL_AT=<n>` / `D300_FLASH_POWEROFF_AT_ERASE=<n>` | Fault injection (default off): the nth sector erase/program fails silently (does not change shadow/image; **latches DQ5=1, status/base reads return `0xA0`**; `0x50`/`0xF0`/new command/reset clear the error); before the nth erase, after `msync`, `_exit(42)` simulates power loss |
| `D300_FW_STAGE=1` | Maps 8MiB staging RAM at 0x80000000 (upgrade reads whole package B3000112.BIN) |
| `D300_FW_PEER=1` / `D300_FW_DEV=1` | Upgrade-handshake peer stand-ins (D44E bit7→D44B bit7; 0x50000104 bit6 follows 0x7000000A bit4) |

## Display, DMA and completion events

| Variable | Purpose |
| --- | --- |
| `D300_LCD=1` / `D300_LCD_LOG=1` | `0x40040000` / `0x40020000` display-controller register model and write log (`d300_ui` footer shows `fw 640x480`) |
| `D300_DISP_DONE_IRQ=1` / `D300_DISP_DONE_LOG=1` / `D300_DISP_DONE_VEC`/`_LVL` / `D300_DISP_DMA_VEC`/`_LVL` | Default off: display completion block `0x40060000` + DMA completion block `0x40020000` deliver real vec `0x25` (default level `0x17`, ISR `0x042AD2` → `set_flg(4,0x20000000)`) and vec `0x27` (default level `0x17`, ISR `0x042C9E` → `set_flg(4,0x80000)`) via `fr_request_irq`; mutually exclusive with `D300_LCD`/`D300_EXPEED_TRACE` |
| `D300_DISP_DONE_DELAY_US=<n>` / `D300_DISP_DMA_DELAY_US=<n>` | Default 0 (write command completes immediately): display block/DMA main block completion delay (virtual clock us; `QEMU_CLOCK_VIRTUAL` timer; rewrite while busy merges pending and reloads, writing 0 stops and cancels pending, reset cancels timer). When `D300_DISP_DONE_IRQ=1`, also models the three auxiliary DMA blocks sharing vec `0x27`: `0x400F0000` +0x0A bit0x8000→flag4 0x100000, `0x401F0000` +0x0A bit0x8000→flag4 0x200000, `0x400B0000` +0x06 bit0x80→flag6 0x20000 (triggered by non-zero write to +0x00, status readable and W1C) |
| `D300_AUX_DESC_RAM=1` | Default off: §1.3 auxiliary DMA descriptor-buffer forensic observation window, maps `0x9E6C4000+0x24000`, `0x91F56000+0x10000`, `0x977E8000+0x20000` (covering `0x9E6C4900..+0x22100` and `0x91F56B00/0x977E8900/0x97801B00`; not a confirmed hardware SDRAM boundary) |
| `D300_B_STAT6500=1` | Default off: B-side `0x65000000` state-block read-only forensic observation window (plain RAM `0x65000000+0x190`, covering ISR `0x172ECA` offset `0x184` and max disp `0xFF`; no device semantics or interrupts) |
| `D300_DISPATCH=1` / `D300_A_DISPATCH=1` | Scheduler stand-in (`0x044` request + `0x3F4/0x3FC` priority encoder); B-side / A-side each default off, A-side wired in `d300_a_init` after `d300_create_cpu()` |
| `D300_EVT=1` / `D300_DONE=1` | Event acknowledge / completion acknowledge |

## CF card, DMAC and card detect

| Variable | Purpose |
| --- | --- |
| `D300_CF=1` | CF/IDE controller model: single CF slot window `0x60000000` (`0x61000000` is controller channel 2, always `0x80` with no card on D300) + FR30 on-chip DMAC `0x0DC0`/`0x0DE0` (takes precedence over `D300_DUAL60_*`) |
| `D300_CF_IMG=<path>` / `D300_CF_RW=1` | Attach raw CF card image; `RW=1` permits `WRITE SECTORS`/DMAC writes to disk (read-only protected by default) |
| `D300_CF_STATUS=<hex>` / `D300_CF_LOG=1` | Override `+0x100` card status byte (default `0x2C`); print ATA commands and key register accesses |
| `D300_CF_ASYNC=1` / `D300_CF_DELAY_US=<n>` | Deliver CF IRQ with virtual-clock delay (`D300_CF_DELAY_US` default `50`); synchronous by default |
| `D300_CF_ERR_ON_WRITE=<n>` | (with `RW=1`) inject `ERR\|ABRT` on the nth write command, set `+0x103` bit0 error, image unchanged |
| `D300_CF_ERR_ON_READ=<n>` | Inject `ERR\|ABRT` (status 0x51) on the nth read command (0x20/0x21/0xC8), clear DMAC, set `+0x103` error bit; next read recovers; reset clears `read_cmd_count` |
| `D300_CF_CIS22=1` | Default off: CF attribute memory from `0x60001072` exposes a legal `CISTPL_FUNCE` tuple `22 02 02 04 FF 00`, simulating a CF card with that tuple (whether a real D300 card has this tuple is not hardware-confirmed) |
| `D300_DUAL60_DEV=1` / `D300_DUAL60_STATUS` | `0x60000000` dual-channel device model and status byte (recommended `0x8C`); or `D300_DUAL60_RAM=1` maps only 4KB RAM |
| `D300_SER50_IRQ=1` | `vec 0x2C` channel completion interrupt (default level `0x08`, must be lower than ILM) |

## Serial and EXPEED

| Variable | Purpose |
| --- | --- |
| `D300_EXPEED=1` / `D300_EXPEED_LOG=1` | `0x70000000` bit-serial GPIO (channels A/B) and per-command log |
| `D300_EXPEED_TRACE=1` | `0x40020000` / `0x40040000` record-only forensic window |
| `D300_EXPEED_PORTS=1` | Port latch readback (**changes A/B bit-serial results; do not use for baseline captures**) |
| `D300_EXPEED_BUS_OTHER=1` | Bits of 0x7000000A other than CLK/DATA are also latched (for upgrade-end handshake, default off) |
| `D300_A_UART=1` / `D300_A_UART_SOCK=<path>` / `D300_A_UART1=1` / `D300_A_UART1_SOCK=<path>` / `D300_A_UART1_IRQ=1` | A-section UART0 (`0x60..67`, DR `+7`) and UART1 (`0x80..8F`, TDR/RDR `+6/+7`) register model; optional AF_UNIX peer I/O, UART1 optional FIFO RX threshold IRQ (vec `0x23` lvl 1, default off) |
| `D300_A_UART3=1` / `D300_A_UART3_SOCK=<path>` / `D300_A_UART3_IRQ=1` | A-section UART3 (`0x90..97`): SSR.TDRE always 1, BGR `0x0031`, optional FIFO RX 4-byte byte-by-byte IRQ (vec `0x24` lvl 1, default off) |
| `D300_SER50_BAUD=1` / `D300_SER50_BAUD_HZ=<n>` / `D300_SER50_STALL_BITS=<n>` | Default off: SER50 model-level bit timing layer (model bit period, stall watchdog), records busy/empty edges, `tx_bits_sent`/`rx_samples`, virtual-clock frame timestamps; still not autonomous bit-level waveforms (see `results/analysis/ser50_baud_timing.md`) |
| `D300_SER50_STS104_IRQ=1` / `_EDGE_BIT=0x10\|0x20` / `_EDGE_MS=<ms>` / `_LVL=0x08` | Default off: `0x50000104` bit4/bit5 edge → vec `0x1E`/`0x1F` (one-shot virtual-clock STUB toggle, rising edge `fr_request_irq`, falling edge withdraws, reset clears level and withdraws both vectors); **STUB stimulus is not a natural event**, flag6 upstream not connected (see `results/analysis/r4_ser50_edge.md`) |

## Keys, reset and other models

| Variable | Purpose |
| --- | --- |
| `D300_KEY=1` / `D300_KEY_LOG=1` | Default off: physical key input-line model, covering 7 active-low input lines `0x70000008..09` and `0x7000000C` bits7:6; control port `0x70000020` (+0 keys/+1 mode2/+2 expected DEE1/+3 latch, +4..+7 readback) lets a testbench drive pins; firmware naturally runs `0x137BE2→0x138A2C` producing `DEE1`/event word (keycode table ROM `0x26F56C` bit mapping in `results/analysis/key_matrix_full.md`) |
| `D300_COLD_RESET=1` / `D300_COLD_RESET_LOG=1` | Clear registered RAM regions on system reset (d300-b 7/8 blocks; d300-a 2 mmio/ram blocks), simulating power-loss clearing while preserving flash shadow; with FR CPU legacy reset callback, cold-reset restart within the same process; A-section TICK/UART timers cancel and re-arm on reset |
| `D300_A_ADC=1` / `D300_A_CLZ=1` / `D300_A_AF=1` / `D300_A_D592=1` | A-section peripheral models: `0x00174` ADC (write bit1 starts → read bit6 completes), `0x003F4` value + `0x003FC` `clz` (0→32), `0x000AF` AF (write bit1→bit7 completes), `0x590..0x59F` D592 mini-device (after firmware writes `0x592\|=3` and sets `0x595` bit4, 0.2ms later sets `0x595` bit0 and requests vec `0x1E`; default off) |
| `D300_A_XFER524=1` / `D300_A_XFER534=1` | Default off: A-section isomorphic handshake mode-approximation devices, 1-byte mapped at `0x000524` / `0x000534`, write bit1(`0x02`) then read back completion bit6(`0x40`); follows the `0xAF/0x174` polling pattern and frbox `dev_xfer` approximation, no interrupt, not silicon-level peripheral identity confirmation (see `results/analysis/r18_task1_xfer.md`) |
| `D300_A_TICK=1` / `D300_TIMER_VEC` / `D300_TIMER_LVL` / `D300_TIMER_MS` / `D300_TIMER_MAX` | A-section periodic interrupt stand-in (default vec `0x18` / lvl `0x12` / 5ms; `MAX=0` unlimited) |
| `D300_A_RLT50=1` / `D300_A_RLT50_VEC` / `D300_A_RLT50_LVL` / `D300_A_RLT50_DELAY_US` / `D300_A_RLT50_LOG=1` | Default off: minimal A-side `0x0050..0x0057` 16-bit reload-timer stand-in (TMRLR `0x50..0x51`, TMCSR `0x56..0x57`, default vec `0x19` / lvl `0x10`; writing TRG bit0=1 with CNTE=1 arms one-shot, TRG self-clears, `delay=(TMRLR+1)*1000ns`; `_DELAY_US` fixed microsecond override, `_LOG=1` per-access log; diagnostic stimulus only, see [`r24_rlt50.md`](../../results/analysis/r24_rlt50.md)) |
| `D300_WATCH=0xADDR` (with `_LEN`/`_LOG`/`_READ`, comma-separated multi-address shared log records `pc=`) | Byte-level read/write monitor (logs old/new values and callback PC) |
| `D300_BOOT_STUB=1` | Boot stub stand-in that skips the 512KB Bootloader area |
| `D300_CLK_DEBUG` / `D300_CTR5C_IRQ_LVL` / `D300_DEV5C_CMD` / `D300_DEV5C_STAT0` / `D300_DEV5C_STAT` / `D300_DEV5C_LEVEL` / `D300_EXPEED_B_REPLY` / `D300_EXPEED_TRACE_R` | Observation/fixture tuning entries: debug and trace log switches, CTR5C/DEV5C/EXPEED-B default overrides (inventoried by `audit_boundaries.py`; none changes baselines) |

