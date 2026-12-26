# Nikon D300 Firmware Emulator · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-README-lightgrey?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-current-blue?style=for-the-badge" alt="English"></a>
</p>

> **The only runtime is QEMU 8.2+ `fr-softmmu` (`qemu-system-fr`)**, supporting both Nikon D300 A/B big-endian firmware sections (`-M d300-a` / `-M d300-b`). The early pure-Python implementation `emu/frbox` is kept only as a **read-only Oracle** for generating golden snapshots and verification baselines.

| Area | Status (2026-12-24) |
| --- | --- |
| Instructions & semantics | 168/168 encodings covered; A/B golden snapshots **35/35 bit-exact**; checkpoints **13/13**; zero difference in per-instruction PC sequences |
| Firmware upgrade chain | Full chain runs without ROM substitutes (`0x17AC50` → record area written → main upgrade → image rewritten); fault/power-off/negative-path/timing profiles all covered by regression |
| Display & operation | 180 real firmware contexts rendered as 640×480 8bpp screens; Web console + live-cmd menu mapping (71 states / 768 bindings); [screen gallery](results/analysis/ui_gallery.html) |
| Full acceptance | `qemu-fr/tools/gate_all.sh` **71/71 dimensions pass, 0 SKIP, 0 FAIL** (`SPEC=37 PARITY=8 BASELINE=5 STUB=21`); `audit_assertions.py` audits **211 tools: 0 FAIL / 75 existing WARN** |

## Contents

1. [Project scope](#project-scope)
2. [Current status and recent progress](#current-status-and-recent-progress)
3. [Quick start](#quick-start)
4. [Machine models and directory layout](#machine-models-and-directory-layout)
5. [Porting stages and measured status](#porting-stages-and-measured-status)
6. [Natural boot and peripheral switches](#natural-boot-and-peripheral-switches)
7. [Tool inventory (`qemu-fr/tools/`)](#tool-inventory-qemu-frtools)
8. [Key reverse-engineering findings](#key-reverse-engineering-findings)
9. [Documentation index](#documentation-index)
10. [Compliance and further reading](#compliance-and-further-reading)

**Documentation entry points**: [`qemu-fr/docs/`](qemu-fr/docs/README.md) (engineering handover and reverse-engineering topics) · [`results/analysis/`](results/analysis/README.md) (topic reports) · [screen gallery](results/analysis/ui_gallery.html) · [`docs/`](docs/README.md) (stage archives) · [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) (open issues) · [`docs/progress-log.md`](docs/progress-log.md) (Round 2–31 progress log)

## Project scope

| Item | Content |
| --- | --- |
| Target architecture | Fujitsu FR30/FR60, **big-endian**, 16/32/48-bit variable-length instructions |
| Runtime | QEMU 8.2.x + `--target-list=fr-softmmu` (artifact `qemu-system-fr`) |
| Machine models | `d300-a` (IO coprocessor, 512KB+2), `d300-b` (main controller, 7MB firmware; with `D300_FLASH=1` the whole 8MB flash is modeled as writable) |
| Decoding & semantics | `tools/gen_decodetree.py` converts GNU binutils `fr30.cpu` into 16/32/48 decodetrees; checked instruction-by-instruction against the Oracle `fr_emu` |
| Engineering boundary | **`qemu-fr/` is the product, `emu/` is the measuring instrument, `tests/golden/` is the scale** (QEMU core is not modified; changes are injected idempotently by scripts) |

Three hard rules (effective since 2026-12-06):

1. **QEMU is the only runtime**: a test passes only when `qemu-system-fr` reaches the same PC and **all 35 fields are bit-exact**.
2. **Golden data comes from the Oracle**: `emu/frbox` only generates `qemu-fr/tests/golden/*.json` and is not part of end-user functionality.
3. **Do not intrude into QEMU core**: all changes stay in `qemu-fr/target/fr/`, `qemu-fr/hw/fr/`, and `qemu-fr/configs/`.

> **Evidence boundary (do not confuse "consistent" with "correct")**: the Oracle and QEMU are not independent in every detail — several times in history both sides were fixed to the same manual interpretation (e.g. 5 instruction semantics), and a few device details were aligned from the Oracle to QEMU (reset values / byte-wise real-time encoding of `PrioEncoder`, `dev_serial` SSR reset 0x00; see `qemu-fr/docs/device-acceptance.md` §5.5 and the `*` markers in `disp_regs_diff.py`). For these points, `35/35` or all-green diffs only prove "the two sides agree" (a common-mode contract), not independent specification evidence; independent evidence comes from manual-directed tests (`oracle_sem_test.py`, etc.) and device gates with negative controls. Golden snapshots are a regression scale, not a proof of specification; `D300_TIMER_TICK`, `D300_TICK_INJECT`, `evtat-set`, etc. are emulation test stubs. All new probes pass the tautology audit (`audit_assertions.py`): observations are classified as INFO, hard assertions need independent criteria; `gate_all.sh` counts results by tier `SPEC/PARITY/BASELINE/STUB`.

## Current status and recent progress

**Latest commit**: Round 27 (2026-12-25) — three read-only lines + one default-off observation window: R27-A confirmed the `0x0AD112` dispatch index formula (`[0x41A5E]`×12→`0xE6908`→b3×4→`0x3F15C`, cmd1=`0x082572`) and the source of frame header `0x41A66..68=FE 00 00` (`0x0AD700` byte-copies from RX buffer `0x41952` inside `0x0AD030`), failure/success paths go `set_flg(9,0x4000)`/`set_flg(9,0x2000)` (correcting R26 `0x0825BC` as the success-path bra); R27-C closed the flag9 `0x8000` counter callback chain (`0x417F8=8` decremented to zero → `0x0822F2`→`0x08231A set_flg(9,0x8000)`), long window reproduces zeroing and wakes Task1; R27-B broadened the dispatcher census (still unlocated), validated `watch 0x4F` equivalence and located the restore writers `0x404A8/0x4047A`, and landed the `0x65000000` state-block observation window as default-off `D300_B_STAT6500` (`0x190`B; open-window compare state word is anchor `0x9F59EF70`, state==2 report `0x172D12` reachable but downstream not dispatched, state==3 not reproduced).

| Round | Topic | Main results | Entry |
| --- | --- | --- | --- |
| **R26** | A-side gate2 counterfactual pass / B-side DEV700 dispatch chain correction / aux DMA cross-model isomorphism | R26-A (33 PASS/0 FAIL/26 INFO): diagnostic helpers run after instruction execution; gate2 `0x0ACC8C` is the real blocker, poking bit3 clear at `0x0ACC84` lets `0x0ACC90→0x0AD030→0x0ACC9A→0x0ACC9C→0x0AD112→0x082572` all hit; new blocker is the cmd1 three-byte `0xAA` header check (`FE 00 00`). R26-B (42 PASS/0 FAIL/311 INFO+5 STATIC): helper `0x4049E` exits early when natural `0x4F=0x1A` bit1=1; write block `0x404AC` is an independent entry; `0x1706C4 btstl #1` is bit0; dispatcher still unlocated. R26-C (33 PASS/0 FAIL/22 INFO, static): five B modules isomorphic on six aux-DMA structures; A-section negative control 0 hits; peripheral identity still undetermined | [`r26_task8_gate.md`](results/analysis/r26_task8_gate.md), [`r26_dev700_dispatch.md`](results/analysis/r26_dev700_dispatch.md), [`r26_aux_cross.md`](results/analysis/r26_aux_cross.md) |
| **R27** | A-side Task8 dispatch index formula and frame-header source / flag9 `0x8000` counter callback chain / B-side DEV700 upstream and `D300_B_STAT6500` observation window | R27-A (42 PASS/0 FAIL/55 INFO, 10 traces 36.0–40.0M steps complete): dispatcher `0x0AD112` index formula confirmed (`[0x41A5E]`×12→`0xE6908`, entry b3×4→handler table `0x3F15C`, filled at runtime by `0x0AD144`, cmd1 slot `0x082572`); frame header `0x41A66..68=FE 00 00` comes from `0x0AD700` (`stb@0x0AD716`) byte-copying RX buffer `0x41952` inside `0x0AD030` (FE from UART3 frame `01 00 FE`); `0x082572` three-byte `0xAA` compare failure goes `0x0825BE`→`0x0825C4` clear+`0x0825D4 set_flg(9,0x4000)`, success goes `0x0825BA set_flg(9,0x2000)` (correcting R26: `0x0825BC` is the success-path bra); natural pass example fails (`flg4000=1`), `cf_aa` diagnostic counterfactual hits success (`flg2000=1`, diagnostic only). R27-C (13 PASS/0 FAIL/24 INFO, five traces 22.7–40.0M steps complete): flag9 `0x8000` counter callback chain closed statically (init `0x081514→0x081858` writes `0x417F8=8`, slot `0x417F4=0x0822F2`, gate `0x3F40D` bit2; sole decrement `0x0822D8`; zero → slot call `0x0822F2`→`0x08231A set_flg(9,0x8000)`); long window `diag_full_long` (~40M steps) reproduces zeroing, flag9=`0x00048704`, Task1 `ret_e000=1`; earlier "not set" was short-window truncation sensitivity; `diag_pregate` count=7 excludes a second writer. R27-B (45 PASS/0 FAIL/510 INFO+16 STATIC, off/on/watch 14,997,492 steps complete): dispatcher census still unlocated (u32 direct pointers, relative branches, grouped-table handlers excluded; halfword/base+offset entries and 1,187 unresolved indirect calls remain boundaries); `watch 0x4F` equivalence control passed, natural `0x4F` only `00→1B@0x40460` and `1B→1A@0x4047A`, after poke clear the restore writers are `0x404A8/0x4047A` (not the write block `0x404AC`); state block `0x65000000` window landed as default-off `D300_B_STAT6500` (size `0x190`); with window open the compared state word is anchor `0x9F59EF70`, poke `0x9F59EF72:0002`+inject vec37 hits `0x172D12` and `0x172ECA` but downstream `0x170672/0x170866/0x170A64` stay 0 and TCB stays dormant; value 3 does not trigger `0x172BEA` (compare width/inner gate not closed) | [`r27_task8_cmd1.md`](results/analysis/r27_task8_cmd1.md), [`r27_flag9_8000.md`](results/analysis/r27_flag9_8000.md), [`r27_dev700_upstream.md`](results/analysis/r27_dev700_upstream.md) |
| **R25** | A-side Task8 dispatch blocker after return / B-side DEV700 injection-chain break / cross-model peripheral comparison | R25-A (21 PASS/0 FAIL/19 INFO; full 36.0M / second_frame 40.0M / long 35.3M steps, none truncated): `entry8=1/ret8=1/u3_isr=3/wup8=3`; after returning to `0x0ACC72`, two gates test `[0x41A56]` bit3=1 (terminal `0x0C`, reglog `r8=0x41A56 r10=0x41A5E r12=0xAD5EA`) → path_b `0x0ACD58` → second-sleep wrapper `0x0ACFEA`→`slp_tsk 0x0AD028`; `0x0AD030/0x0ACC9A/0x0AD112/0x082572` all 0; dispatcher only called from `0x0ACC9C`, command table `0xE6908`→`0x3F15C`, cmd1 frame header `0x41A66..68` has no writer, command number `0x41A5E` written only at `0x0ACC4E/0x0ACED8`; a second frame / 6s extension does not advance it. R25-B (31 PASS/0 FAIL/122 INFO+1 STATIC; idle 14,997,492 steps, not truncated): helper `0x404A2 btstl #2 [0x4F]` exits early when bit1=1; direct writers/9 polling sites identified; natural baseline all 0; after injecting vec 0x37/0x38, ISR `0x172E9E/0x172F2A` each 1, helper 2, ISR chain `0x172E42/0x172E70` each 1, but `0x170672`/`sta_tsk(8)@0x170866`/tid8 `0x170A64`/GP loop all 0, TCB `0x68000270` still `0x10`, EE68=0, gate5AB0=0x09 (bit1=0); break is after ISR and before tid8 dispatch. R25-C (23 PASS/0 FAIL/14 INFO, pure static): 5 B modules share the same helper trio + `0x4F` bit1 gate + init table (D3X differs in 4 initial values); 4 clean A modules co-occur in RLT50 constants and `0x56/0x57`, `0x41/0x43` clusters; `0x560/0x562/0x563` site counts 11/18/8 agree; D700 A-section decode misaligned, candidate only | [`r25_task8_dispatch.md`](results/analysis/r25_task8_dispatch.md), [`r25_dev700_chain.md`](results/analysis/r25_dev700_chain.md), [`r25_cross_model.md`](results/analysis/r25_cross_model.md) |
| **R24** | A-side RLT50 (`0x0050..0x0057`) default-off model / Task8 diagnostic bring-up and UART3 wake chain | Added `D300_A_RLT50` (TMRLR `0x0050..0x0051`, TMCSR `0x0056..0x0057`, default vec 0x19 / lvl 0x10, `delay=(TMRLR+1)*1000ns`, TRG bit0 self-clears; knobs `VEC/LVL/DELAY_US/LOG`). Default off: 0 RLT50 log lines, Task8 TCB `0x10`/stack all 0, `0x50..0x57=186900000000000b`; RLT50 alone: 157 arm/156 fire, vec 0x19 accepted 156, CB_A 156 hits, `TMCSR` final `0x0A`; with TICK2 (vec 0x13, 2400ms), at `0x0ACE84` read-only observation `0x45980=0x45B30`, TCB+8 `0x10→0`, SP field `0→0x4699C`, 29/64 non-zero stack words; after UART3 feeds `01 00 FE`, `u3_isr=3/wup8=3/acc72=1`, flag9 `0x00048704` (bit15=0x8000 set), `0x08231A/0x0815C8/0x0815E0/0x081622` each 1 hit, `0x0AD112/0x082572` still 0; all dynamic conclusions are within diagnostic-stimulus boundaries. Static: registrars directly called 9/7 sites (plus ldi 5/6), init tail three calls and four reload constants rechecked; B-side `0x0404A2 btstl #2` + `0x0404A4 bne→0x0404AA` polarity corrected (bit1=1 exits early, skipping the `+0x12=0xC0` write block) | [`r24_rlt50.md`](results/analysis/r24_rlt50.md) |
| **R23** | B-side `0x40070000` default-off model / A-side Task8 trigger channel / A106B=2 writer | R23-B: static recheck of vec 0x37/0x38 (`0x172E9E/0x172F2A`), helper `0x4049E`, 19-entry init table, 29 `0x4007xxxx` sites, `+0x12` bit7/bit15 busy bits; `nikon_d300.c` adds `d300_add_dev700`: only when `D300_B_DEV700=1`, maps a `0x40070000/0x100` halfword shadow window; busy-bit rising edge arms a timer, expiration clears bit and calls `fr_request_irq(vec 0x37/0x38, lvl 0x18)`, knobs `VEC/LVL/DELAY/LOG`; default-off idle 14,997,492 steps match R22-B bit-for-bit; default-on init table reads back consistently but `0x4F` bit1=0 so no busy-bit trigger (ISR→tid8 not closed). R23-A: vec 0x13/0x14/0x19/0x1A have no raise source in oracle/QEMU (`dev_bits.py` is a synthetic stub); `0x41A56` is a 16-bit word (idle `0x41A56=0x00/0x41A57=0x20`, gate bits6/7=0); port `0x41/0x43/0x56/0x57` RMW only recovers to mask level, no device model. R23-C: A106B writers only 0/1/0 (including dynamic `0x170A52` clear), no value 2; two gates `0x168092`/`0x1961F6` and enum semantics (0 idle/1 transition/2 ready) decoded; 194,580 indirect stores cannot be localized; idle and cf_populated_rw runs not truncated, all 0 hits | [`r23_dev700.md`](results/analysis/r23_dev700.md), [`r23_a_task8_trigger.md`](results/analysis/r23_a_task8_trigger.md), [`r23_a106b.md`](results/analysis/r23_a106b.md) |
| **R22** | A-side Task8 creation chain / T7 tid8 activation chain and `0x40070000` gap / Task6 low-4K peripheral recheck | A-side task descriptor table `0xFE010` (header `0xFE00C`=`0x000C001C`, 12 application tasks + idle, 7 words/entry), Task8 record `0xFE0D4` (tid 8, entry `0x0ACC32`, **real TCB `0x45B30`**, stack block `0x4699C` — correcting the earlier mistake of taking the stack block as TCB); TCB is boot-initialized but stays at `0x10` dormant, stack block all 0; two creation callbacks `0x0ACAFE` (vec 0x19/0x1A slots `0x3F040/0x3F044`)/`0x0ACBDA` (vec 0x13/0x14 slots `0x3F028/0x3F02C`) gated by `0x41A56` bit7/bit6; slots prefilled at boot, 0 dynamic hits; `0x41/0x43/0x56/0x57` have no model mapping. B-side tid8 only `sta_tsk(8,0)`@`0x170866` (`0x170672`), `ter_tsk(8)`@`0x1708F6` (`0x170882`), no `wup/rsm_tsk(8)`; EE68 only conditional set site `0x1706D2` (gate `0x9F595AB0` bit1); A106B direct writers only 0/1 and idle watch sees same-value 0 only (plus `0x170A52` clear), value 2 still unlocated; vec 0x37/0x38 ISR `0x172E9E/0x172F2A` + helper `0x4049E` write `0x40070012/0E`, model has no such device; idle snapshot tid8 `0x10`, EE68/A106B/anchor block=0, `0x170882`/`0x4049E` each 1 hit. Task6: oracle lacks low-4K control device (`dev_ctrl40.py` is the `0x40000000` high window), model lacks vec 0x11/0x12/0x25/0x26 request sources, 66/66 sites agree, 0 dynamic hits, insufficient evidence so no model added | [`r22_task8_create.md`](results/analysis/r22_task8_create.md), [`r22_key_flag12.md`](results/analysis/r22_key_flag12.md), [`r22_flag4_560.md`](results/analysis/r22_flag4_560.md) |
| **R21** | Task1 `0x40100` bit sources / Task6 cluster and high-block copies / T7 frame-receive source / aux descriptor table | The wait at `0x08159A` is actually `0x40000|0x100` (correcting R20's `0x10000` mislabel): `0x40000`←`0x08298E`, `0x100`←`0x082774` (both set before waiting; after the wait self-clear `0x100`, `0x082AE2` sets it again); `0x41A66` has zero writers across images and dynamic `00 00 00`; `0x570..0x57F` belong to a separate vec 0x26 cluster, `0xF37CA/0xF87D6/0xFB7CA/0xF8678` are high-block clear-slot copies inside the A image (correcting "another core"), low-4K candidate bytes have no model IO overlay; GP loop launched by tid8 entry `0x170A64` (TCB `0x68000270`), vec 0x37/0x38 ISR/`0x65000000` reference shape and A106B direct writers only 0/1 rechecked; aux `0x1C4000` table `0x1C4360..0x1C4C80`, 146 × 16B entries, `0x1BCE48` dimension word `(width<<16)|height` (160×120 etc.) | [`r21_task1_40100.md`](results/analysis/r21_task1_40100.md), [`r21_flag4_560.md`](results/analysis/r21_flag4_560.md), [`r21_key_flag12.md`](results/analysis/r21_key_flag12.md), [`r21_aux_desc3.md`](results/analysis/r21_aux_desc3.md) |
| **R20** | Task1 handler table/dispatcher / `[0x560]` cluster / GP command-frame receive chain / aux DMA writer attribution | `0x3F15C` 25 entries filled by `0x0AD144` (20 non-empty); sole dispatcher `0x0AD112` called only by Task8 entry `0x0ACC32`→`0x0ACC9C`, `0x0825BA/0x0825D4` inside table idx1 handler `0x82572`, `0x08231A` in `0x417F4` counter callback `0x822F2` (count 8→3), Task8 TCB still all 0; `[0x560]` cluster 5-function read/write table recovered, bit3 still has no firmware setter, vec 0x11/0x25 are generic slot dispatches, gaps `0x80/0x100/0x200` all inside `0x3F0E4` state-machine RAM gates, STUB diagnostics hit filled slots but gaps still 0; GP receive chain `0x1641C4→0x16F2F2→0x16F020→0x16BDA8→table 0x1CA028` (18 entries, `0x100C→0x167EC0`) closed, model has no GP command-frame entry (CTR5C belongs to another IPC cluster), break vec 0x37/0x38 and `A106B=0x00` (expected 2); aux3 caller `0x158FE4` registered in callback table `0x1C46C4` (tag `0x980007`), `0x04` bit=frame slot bit24, three-buffer window/watch/vec27 still 0 | [`r20_task1_flag9.md`](results/analysis/r20_task1_flag9.md), [`r20_flag4_560.md`](results/analysis/r20_flag4_560.md), [`r20_key_flag12.md`](results/analysis/r20_key_flag12.md), [`r20_aux_desc2.md`](results/analysis/r20_aux_desc2.md) |
| **R19** | Task1 new flag9 wait / T7 flag12 bit source / `[0x560]` source / aux DMA descriptor | `0x0CAA9C` non-loop, `0x0CA83A` two bounded loops; Task1 enters `wai_flg(9,0xE000,2)`@`0x0815C6` (sentinel `0x45CB8`=flag9, return point 0 hits), three-bit writers `0x08231A/0x0825BA/0x0825D4` all 0 hits, Task8 TCB still all 0; B-side 24 `set_flg(12)` sites / no flag12 set in ISRs, long windows 39.98M/32.87M steps still all 0, T7 still WAITING; `[0x560]` bit3 has no firmware/model writer, model has no vec 0x11/0x25 request source; aux DMA command words `0x4000`=GO, `0x8000`=arm, descriptor role unresolved, three scenarios still 0 hits | [`r19_task1_after534.md`](results/analysis/r19_task1_after534.md), [`r19_key_flag12_src.md`](results/analysis/r19_key_flag12_src.md), [`r19_flag4_560.md`](results/analysis/r19_flag4_560.md), [`r19_aux_desc.md`](results/analysis/r19_aux_desc.md) |
| **R18** | `0x524/0x534` handshake release / Task6 flag4 recheck / key natural baseline and auxiliary DMA | Added default-off `D300_A_XFER524`/`D300_A_XFER534` (write bit1→bit6, mode approximation, not silicon-confirmed): base stuck at `0x0CE136`, enabling XFER524 passes 0x524 then stuck at `0x534`, enabling both releases Task1 into `0x0CA8F2/0x0CAABC` loop (terminal `0x0CAA9C`), Task8 TCB still all 0; R18-B three 40M traces confirm vec 0x11/0x25 still 0 hits, Task6 still WAITING; after key natural-boot fix T7 enters `0x175270` wait (flag12 bitmap `0x1`, bit5 not set), T19/T22 dormant; auxiliary DMA natural trigger still 0 hits | [`r18_task1_xfer.md`](results/analysis/r18_task1_xfer.md), [`r18_flag4_source.md`](results/analysis/r18_flag4_source.md), [`r18_key_flag12.md`](results/analysis/r18_key_flag12.md), [`r18_aux_dma.md`](results/analysis/r18_aux_dma.md) |
| **R17** | Task1 post-wake resume correction + AF/`0x524` blocker location | 40M trace proves Task1 is woken by `set_flg(3,0x2000)`, enters priority-3 ready queue and is scheduled back to `0x081492` (correcting R16's 10M truncated-trace misjudgment); new blockers `0x0DCD2C/30/32` poll `[0xAF]` bit7 (`D300_A_AF=1` bypasses), then `0x0CE134/136` poll `[0x524]` bit6 (no device model); Task8 TCB still all 0 | [`r17_task1_resume.md`](results/analysis/r17_task1_resume.md) |
| **R16** | Task1 return-point gates / Task6 two callback-slot writers | `0x08148C..0x08151C` gate chain, `0x40000..0x4005F` reference census; slot `0x3F07C`(vec 0x25) only 2 writers, `0x3F020`(vec 0x11) 6 writers; `[0x560]` bit3 no low-byte setter (dynamic conclusion corrected in R17) | [`r16_task1_gates.md`](results/analysis/r16_task1_gates.md), [`r16_flag4_src.md`](results/analysis/r16_flag4_src.md) |
| **R15** | Task1 IPC boundary / Task6 flag4 static chain / A vec 0x25 | Under natural chain, after flag3=0x2000 Task1 did not resume (corrected by R17); flag4 four bit sites/slots/vector mapping; vec 0x25 gate is actually low-4K `[0x560]` bit3 (correcting R14); committed `D300_A_D592` source | [`r15_task1_ipc.md`](results/analysis/r15_task1_ipc.md), [`r15_flag4_chain.md`](results/analysis/r15_flag4_chain.md), [`r15_a_vec25.md`](results/analysis/r15_a_vec25.md) |
| **R13–R14** | D592 natural vec 0x1E closure; Task6 flag4 static localization | `D300_A_D592=1` 7 real RX IRQs + 7 vec 0x1E → `0x3FF99=0x80` → flag3=0x2000; Task6 waits `wai_flg(4,0x780)`, A vec 0x25 slot `0x3F07C=0xA93AE` | [`r13_d592_natural.md`](results/analysis/r13_d592_natural.md), [`r14_flag4_sites.md`](results/analysis/r14_flag4_sites.md) |
| **R3–R12** | Task1/Task5/Task6 chains and earlier UART/D592 localization | flag3 object/bitmap, Task5 seven-round state machine, UART1 `0x86`/`0x3FF98` shadow, `0xA64EA`/vec 0x1E second wait, etc. | [`docs/progress-log.md`](docs/progress-log.md) |

Open issues and next-round candidates follow [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md); current focus: A-side Task8 has its descriptor table (real TCB `0x45B30`) but remains dormant; creation callbacks `0x0ACAFE`/`0x0ACBDA` must be triggered by an A-side peripheral channel able to raise vec `0x13/0x14/0x19/0x1A` (`0x41/0x43/0x56/0x57`, `0x41A56` bit6/7; R23-A proves no existing oracle/QEMU raise source and port bit semantics lack corroboration; R24 added default-off stand-in `D300_A_RLT50`, which only under diagnostic stimulus brings up Task8 and the UART3 `sys_wup_tsk(8)`→flag9 `0x8000` chain, still not a natural boot; R25-A further locates that after the diagnostic wake returns to `0x0ACC72`, it is steered by the `0x41A56` bit3 gate to path_b `0x0ACD58` for a second sleep, forward checks/dispatcher `0x0AD112`/cmd1 handler `0x082572` all 0 hits, and neither the bit3 clearer nor the frame header `0x41A66..68` filler is closed; R25-C proves RLT50 constant table/port clusters are isomorphic in D3/D3X/D300S but peripheral names are undetermined); B-side tid8 sole start point `0x170866` (`0x170672`), the `0x40070000` device (vec 0x37/0x38) already has default-off stand-in `D300_B_DEV700` (enabled with `D300_B_DEV700=1`; R25-B after vec 0x37/0x38 injection the ISR→helper advances but `0x170672` dispatch table is unlocated and `0x4F` bit1 has no static writer → tid8 still dormant; R25-C confirms this register surface is isomorphic across 5 B modules); `A106B=2` write path still unlocated; Task6 `[0x560]` cluster/low-4K ports still lack peripheral identity evidence (R25-C identical site counts across four A modules only candidate-grade corroboration; insufficient evidence, no model added).

## Quick start

### 1. Build (WSL2 / Linux, ext4 recommended)

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # shallow-clones v8.2.0 when ~/qemu is missing, injects target and builds with ninja -Werror
bash tools/wsl_smoke.sh           # A-section smoke test
```

> When calling `wsl.exe` from Windows Git Bash, first run `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1`. Build pitfalls and equivalent manual steps are in [qemu-fr/README.md](qemu-fr/README.md).

### 2. Launch the interactive Web UI

**Windows one-click**: double-click [start-d300.bat](start-d300.bat) in the repo root (automatically starts a `d300-b` VNC + live-cmd session in WSL and opens `http://127.0.0.1:8765/` in the browser):

```bat
start-d300.bat          :: display 1 -> VNC 5901 / Web 8765
start-d300.bat 2        :: display 2 -> VNC 5902 / Web 8766
start-d300.bat stop     :: stop sessions started by this script (/tmp/d300_ui_N.pid)
```

**Manual launch (two terminals)**:

```bash
# Terminal 1 (WSL): real firmware + VNC + live-cmd control channel
bash qemu-fr/tools/run-ui.sh --op --n 1

# Terminal 2 (Windows or WSL; browser mode does not require Pillow)
python qemu-fr/tools/d300_view.py --op --port 5901
# open http://127.0.0.1:8765/ in a browser
```

- **Operating the firmware's real menu screens (per manual PDF p.24–28)**: `playlist` → press `MENU` → **camera menu root** `0x9F5BF230` (5 rows: playback / shooting / custom / setup / retouch, default highlight "shooting menu") → use `↑/↓` to select and `OK`/`▶` to enter: playback menu (9 items, `menu0..menu8`, auto two-page paging), shooting menu (`shoot0..7`), custom menu (`custom0..7`), setup menu (`setup0..6` first 7 rows; `PAGEDOWN` reaches row 20 `setupver` firmware version → `OK` enters `firmware` screen 266), retouch menu (`retouch0..6`); `BACK`/`◀`/`MENU` exits to `playlist`. Mapping rules are in `qemu-fr/tools/op_keymap.json` (71 states / 768 bindings), injected atomically through `fr-cpu.live-cmd-file` at `0x138CA0` (only in the UI wait-wrapper RP range); verification in [`results/analysis/menu_pdf_check.md`](results/analysis/menu_pdf_check.md).
  - **Mechanism note (to avoid misunderstanding)**: keys are `SCREEN` pseudo-commands (zero framebuffer + write context `C`/cursor row/redraw flag) that switch the firmware's real menu context and trigger firmware redraw — they are **not** physical key events injected into firmware; pixels are generated by the firmware's own drawing functions, not reconstructed images.
- **Camera & lens simulation HUD**: click **"Camera HUD"** in the toolbar, press `Tab`, or open `?hud=1` to overlay a 30-key camera/lens panel on the live picture (including `--op` framebuffer mirroring): exposure triangle, EV100, white balance, AF, flash, Live View, 4 lens presets, focal length/depth of field and shutter count. HUD uses the `/ui` raw QEMU key channel and does not write live-cmd; when closed, firmware pixels are unchanged.
- **Menu layout fixes**: playback menu `C=0x9F5B6C30` has layout `0x9F5BFDD8` (x=35 compact 8 rows) plus 9 visible items, causing overlap; `op_keymap.json` changes it to rich-menu layout `0x9F5BFDF0` (8 visible rows, paging tables `0x9F5B6C50` / `0x9F5B6C60`) before each redraw; shooting menu `0x9F5BFA50` / setup menu `0x9F5BF3C0` original visible rows 19/21 also overlap, so they are set to 8/7 before redraw.

### 3. Run acceptance

```bash
cd qemu-fr
bash tools/parity_run.sh            # A/B golden snapshots 35/35 bit-exact
bash tools/parity_checkpoints.sh    # 13 checkpoint regression
bash tools/parity_mnem.sh           # instruction distribution acceptance (A 45/45, B 55/55)
bash tools/parity_audit.sh          # unmapped-read / unimplemented-instruction audit
bash tools/gate_all.sh              # 71-dimension full acceptance; exits non-zero on any rc!=0 or FAIL
python3 tools/audit_assertions.py tools  # static audit for tautological probe assertions
```

## Machine models and directory layout

| Item | `d300-a` | `d300-b` |
| --- | --- | --- |
| Role | IO coprocessor | Main controller |
| Firmware | `A3000111.bin` (524,290 bytes) | `B3000111.bin` (7MB; repo also includes modified 1.12B `B3000112.bin`) |
| ROM | 512KB+2 starting at `0x00080000` | 7MB starting at `0x00040000` (`D300_FLASH=1`: same chip 8MB writable model, including upper 1MB record area `0x740000..0x840000`) |
| RAM | `0x00001000–0x0007FFFF` | `0x00001000–0x0003FFFF` |
| Extra windows | — | `0x68000000` kernel object area, `0x9F800000` task stack area, `0x9F580000` 2.5MB SDRAM |
| TBR / SSP | `0x000FFC00` / `0x0007F000` | `0x000EFC00` / `0x0003F000` |
| Reset entry | `0x000FC000` | `0x00040000` |
| Golden baseline | 43,445 steps @ `0x000FE50C` | 191,519 steps @ `0x000407D8` |

```text
D300-emulator-analysis/
├── qemu-fr/                 # Core: QEMU fr-softmmu target (the only runtime)
│   ├── target/fr/           # CPU / TCG translation / helpers / generated decodetree
│   ├── hw/fr/               # nikon_d300.c and peripheral models (ui/cam/lcd/expeed/ser50/dual60/disp, etc.)
│   ├── configs/             # targets and devices configuration
│   ├── tools/               # build, diff, probe, UI and Web console scripts
│   ├── tests/golden/        # Oracle-produced golden snapshots (d300-a / d300-b)
│   └── docs/                # engineering and reverse-engineering docs (index in qemu-fr/docs/README.md)
├── emu/                     # legacy prototype / read-only Oracle (fr30.cpu, fr_emu.py, frbox/)
├── data/                    # firmware images and materials (see data/README.md; modified 1.12B B3000112.bin in release d300-112b-v3; firmware-archive/ holds all D300 firmware versions v1.02–v1.11)
├── docs/                    # stage docs, upgrade-chain archive and progress log (docs/progress-log.md)
├── results/                 # analysis reports, screen gallery and probe artifacts
│   ├── analysis/            # 168 topic reports *.md + ui_gallery.html + screens/ (243 PNG) + artifacts/
│   ├── ptp/                 # real-device PTP probe reports and raw responses/scans
│   ├── realos/              # RealOS active-task statistics (alive_report.md/.log)
│   ├── legacy/              # early EXPEED burst captures (historical reference)
│   ├── frbox/               # archived historical frbox raw output
│   └── round2_logs/         # Round 2 Flash/upgrade probe raw logs
├── start-d300.bat           # Windows one-click launcher
├── KNOWN_ISSUES.md          # known issues list
└── BUILD.md                 # current build entry + early Python-line history
```

## Porting stages and measured status

| Stage | Content | Status |
| --- | --- | --- |
| **1 Skeleton** | `fr-softmmu` target, register model, three decodetrees, `-M d300-a/b` mappings, `-Werror` build | **Done** (Debian 13 / gcc 14.2.0 / QEMU 8.2.0, zero warnings) |
| **2 Semantics** | Delay slots, CCR, stack switching, EIT and all 168 encodings | **Done**: A 43,445 steps, B 191,519 steps **35/35 bit-exact**; checkpoints **13/13**; instruction distribution A **45/45**, B **55/55**; zero difference in per-PC sequences; coverage ledger **168/168 (100.0%)** |
| **3 Peripherals** | ROM read-only, IRQ injection, scheduler, serial, dual60, CF/IDE controller + FR30 on-chip DMAC, EXPEED bit-serial, LCD registers, Flash model | **In progress**: main chains have targeted regression (details below); `gate_all.sh` **71/71 green (0 SKIP / 0 FAIL)** |
| **4 Display** | `d300-ui` menu reconstruction and help table + `vram` real framebuffer mirror + Web console + camera HUD | **Done**: 6/6 menu texts zero-diff vs Oracle; 79 firmware help links; `0x1FB206` rendered and verified for **180 real contexts** at 640×480 8bpp; live-cmd end-to-end menu operation and camera HUD regressions all green |

**Stage 3 peripheral measured details**

| Category | Assertions / metrics |
| --- | --- |
| Basic | IRQ injection **12/12**; unmapped reads **0** (A/B); unimplemented instructions **0**; under the natural-boot combination RealOS runs **18/29 tasks** (17 waiting + idle Task 29); `gate_all.sh` **71/71 green (0 SKIP / 0 FAIL)** |
| CF / storage | CF/IDE controller and DMAC **52 items**; natural boot mounting FAT32 CF volume **64 items**; full firmware upgrade flow **12 items**; upgrade faults/power-off **5 items**; upgrade negative paths **80 items**; Flash model commands/timing **98 items** |
| Upgrade / display chains | Full `0x17AC50` task context **27 items** (no ROM substitute under 8MB model); Spansion upgrade flow **15 items**, `0x17AC50` under Spansion **28 items**; vec 0x25/0x27 natural entry **33 items**; screen 261 callback `0x248D66` natural entry **29 items**; display/DMA completion delay + auxiliary DMA channels **56 items**; auxiliary DMA writer evidence **13 assertions + 2 INFO observations**; auxiliary DMA semantics completion **9 assertions + 10 observations**; B-CPU IPC/EVT **17 items**; Spansion faults/power-off **5 items**, Spansion negative paths **80 items**; D442 event 22 natural chain **28 items** |
| Keys / reset / serial | Physical key input lines + full key matrix **84 items**; physical-key menu navigation chain evidence **18 assertions + 15 observations**; navigation blocker tracing **15 items**; A-CPU reset **27 items**; A-CPU UART **7 items** |

Performance reference: with `-d` / `trace-insn` off, B-section runs at about **4M steps/s** (the earlier "3–4M step ceiling" came only from log write overhead).

## Natural boot and peripheral switches

### Recommended natural-boot combination (`d300-b`, 18/29 tasks)

```bash
D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
~/qemu/build-fr/qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.tick-every=10000
```

Within 10M steps, verify with `qemu-fr/tools/probe_natural_boot_18.sh`: `FR-SER50` ch0 receives `0x2000` and reads back event byte `0x6B000034→0x01`; `FR-DUAL60` initializes both channels with `+0x100→0x8C`; `FR-DISP` dispatches ≥1100 times (measured 1,133); 18 tasks are active in kernel RAM.

### Common debug properties (without modifying QEMU core)

```bash
-global fr-cpu.dump-at=0x000fe50c        # dump 35-field snapshot and exit on reaching PC
-global fr-cpu.dump-at-step=20000        # stop after N executed instructions
-global fr-cpu.trace-insn=2000           # emit per-instruction "step pc" trace
-global fr-cpu.trace-file=/tmp/trace.txt
-global fr-cpu.call-after-step=200000   # call-on-pc fires only after >= N executed steps
-global fr-cpu.call2-target=0x001A4000 # second call target after first call-on-pc
-global fr-cpu.call2-after-step=250000 # second call requires >= N executed steps
-global fr-cpu.call-seq="0x1A4000:0:0:0:0;0x1A5000:r0:0:0:0"  # multi-step sequential calls (;-separated, r0/r4 reused)
```

### Peripheral environment variables (all default off, keeping the 35/35 golden path unchanged)

#### Flash model and firmware upgrade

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

#### Display, DMA and completion events

| Variable | Purpose |
| --- | --- |
| `D300_LCD=1` / `D300_LCD_LOG=1` | `0x40040000` / `0x40020000` display-controller register model and write log (`d300_ui` footer shows `fw 640x480`) |
| `D300_DISP_DONE_IRQ=1` / `D300_DISP_DONE_LOG=1` / `D300_DISP_DONE_VEC`/`_LVL` / `D300_DISP_DMA_VEC`/`_LVL` | Default off: display completion block `0x40060000` + DMA completion block `0x40020000` deliver real vec `0x25` (default level `0x17`, ISR `0x042AD2` → `set_flg(4,0x20000000)`) and vec `0x27` (default level `0x17`, ISR `0x042C9E` → `set_flg(4,0x80000)`) via `fr_request_irq`; mutually exclusive with `D300_LCD`/`D300_EXPEED_TRACE` |
| `D300_DISP_DONE_DELAY_US=<n>` / `D300_DISP_DMA_DELAY_US=<n>` | Default 0 (write command completes immediately): display block/DMA main block completion delay (virtual clock us; `QEMU_CLOCK_VIRTUAL` timer; rewrite while busy merges pending and reloads, writing 0 stops and cancels pending, reset cancels timer). When `D300_DISP_DONE_IRQ=1`, also models the three auxiliary DMA blocks sharing vec `0x27`: `0x400F0000` +0x0A bit0x8000→flag4 0x100000, `0x401F0000` +0x0A bit0x8000→flag4 0x200000, `0x400B0000` +0x06 bit0x80→flag6 0x20000 (triggered by non-zero write to +0x00, status readable and W1C) |
| `D300_AUX_DESC_RAM=1` | Default off: §1.3 auxiliary DMA descriptor-buffer forensic observation window, maps `0x9E6C4000+0x24000`, `0x91F56000+0x10000`, `0x977E8000+0x20000` (covering `0x9E6C4900..+0x22100` and `0x91F56B00/0x977E8900/0x97801B00`; not a confirmed hardware SDRAM boundary) |
| `D300_B_STAT6500=1` | Default off: B-side `0x65000000` state-block read-only forensic observation window (plain RAM `0x65000000+0x190`, covering ISR `0x172ECA` offset `0x184` and max disp `0xFF`; no device semantics or interrupts) |
| `D300_DISPATCH=1` / `D300_A_DISPATCH=1` | Scheduler stand-in (`0x044` request + `0x3F4/0x3FC` priority encoder); B-side / A-side each default off, A-side wired in `d300_a_init` after `d300_create_cpu()` |
| `D300_EVT=1` / `D300_DONE=1` | Event acknowledge / completion acknowledge |

#### CF card, DMAC and card detect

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

#### Serial and EXPEED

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

#### Keys, reset and other models

| Variable | Purpose |
| --- | --- |
| `D300_KEY=1` / `D300_KEY_LOG=1` | Default off: physical key input-line model, covering 7 active-low input lines `0x70000008..09` and `0x7000000C` bits7:6; control port `0x70000020` (+0 keys/+1 mode2/+2 expected DEE1/+3 latch, +4..+7 readback) lets a testbench drive pins; firmware naturally runs `0x137BE2→0x138A2C` producing `DEE1`/event word (keycode table ROM `0x26F56C` bit mapping in `results/analysis/key_matrix_full.md`) |
| `D300_COLD_RESET=1` / `D300_COLD_RESET_LOG=1` | Clear registered RAM regions on system reset (d300-b 7/8 blocks; d300-a 2 mmio/ram blocks), simulating power-loss clearing while preserving flash shadow; with FR CPU legacy reset callback, cold-reset restart within the same process; A-section TICK/UART timers cancel and re-arm on reset |
| `D300_A_ADC=1` / `D300_A_CLZ=1` / `D300_A_AF=1` / `D300_A_D592=1` | A-section peripheral models: `0x00174` ADC (write bit1 starts → read bit6 completes), `0x003F4` value + `0x003FC` `clz` (0→32), `0x000AF` AF (write bit1→bit7 completes), `0x590..0x59F` D592 mini-device (after firmware writes `0x592\|=3` and sets `0x595` bit4, 0.2ms later sets `0x595` bit0 and requests vec `0x1E`; default off) |
| `D300_A_XFER524=1` / `D300_A_XFER534=1` | Default off: A-section isomorphic handshake mode-approximation devices, 1-byte mapped at `0x000524` / `0x000534`, write bit1(`0x02`) then read back completion bit6(`0x40`); follows the `0xAF/0x174` polling pattern and frbox `dev_xfer` approximation, no interrupt, not silicon-level peripheral identity confirmation (see `results/analysis/r18_task1_xfer.md`) |
| `D300_A_TICK=1` / `D300_TIMER_VEC` / `D300_TIMER_LVL` / `D300_TIMER_MS` / `D300_TIMER_MAX` | A-section periodic interrupt stand-in (default vec `0x18` / lvl `0x12` / 5ms; `MAX=0` unlimited) |
| `D300_A_RLT50=1` / `D300_A_RLT50_VEC` / `D300_A_RLT50_LVL` / `D300_A_RLT50_DELAY_US` / `D300_A_RLT50_LOG=1` | Default off: minimal A-side `0x0050..0x0057` 16-bit reload-timer stand-in (TMRLR `0x50..0x51`, TMCSR `0x56..0x57`, default vec `0x19` / lvl `0x10`; writing TRG bit0=1 with CNTE=1 arms one-shot, TRG self-clears, `delay=(TMRLR+1)*1000ns`; `_DELAY_US` fixed microsecond override, `_LOG=1` per-access log; diagnostic stimulus only, see [`r24_rlt50.md`](results/analysis/r24_rlt50.md)) |
| `D300_WATCH=0xADDR` (with `_LEN`/`_LOG`/`_READ`, comma-separated multi-address shared log records `pc=`) | Byte-level read/write monitor (logs old/new values and callback PC) |
| `D300_BOOT_STUB=1` | Boot stub stand-in that skips the 512KB Bootloader area |
| `D300_CLK_DEBUG` / `D300_CTR5C_IRQ_LVL` / `D300_DEV5C_CMD` / `D300_DEV5C_STAT0` / `D300_DEV5C_STAT` / `D300_DEV5C_LEVEL` / `D300_EXPEED_B_REPLY` / `D300_EXPEED_TRACE_R` | Observation/fixture tuning entries: debug and trace log switches, CTR5C/DEV5C/EXPEED-B default overrides (inventoried by `audit_boundaries.py`; none changes baselines) |

## Tool inventory (`qemu-fr/tools/`)

### Build and basic acceptance

| Tool | Purpose |
| --- | --- |
| `gen_decodetree.py` | `fr30.cpu` → `insns{16,32,48}.decode` (with triple validation) |
| `install_into_qemu.py` | Idempotently inject into QEMU source tree and register `QEMU_ARCH_FR` |
| `wsl_build.sh` / `rebuild.sh` / `wsl_smoke.sh` / `wsl_probe.sh` | One-click build, incremental rebuild, smoke test and environment check |
| `check_phase1.py` | Static self-check without QEMU source tree |
| `parity_baseline.py` / `parity_run.sh` / `parity_diff.py` | Oracle golden snapshot generation and 35-field bit-exact comparison |
| `parity_checkpoints.py` / `parity_checkpoints.sh` | 13-checkpoint regression gate |
| `parity_mnem.sh` / `mnem_parity.py` / `mnem_hist.py` | Instruction-distribution histogram acceptance and statistics |
| `parity_seq.py` / `parity_pcs.py` / `parity_steps.py` / `parity_stepcmp.sh` | Per-PC sequence alignment and bisection |
| `parity_boot.sh` / `parity_audit.sh` / `parity_irq.sh` / `irq_baseline.py` | Boot stub, unmapped audit and 12-item IRQ injection regression |
| `gate_all.sh` | 71-dimension full acceptance entry (`TIER=SPEC/PARITY/BASELINE/STUB` tiers, `GATE_STRICT=1` treats SKIP as fail) |

### Semantic diff and coverage ledger

| Tool | Purpose |
| --- | --- |
| `coverage_ledger.py` | Aggregate golden execution and differential-test coverage (currently **168/168**) |
| `insn_diff.py` / `insn_diff.sh` / `insn_diff_negctl.sh` | Single-instruction diff (covers **82/111** firmware-unexecuted instructions, 82 × 32 = **2,624 groups** field-exact) and negative controls |
| `branch_diff.py` / `ctrl4_diff.py` / `cop_diff.py` | Conditional branch (**320/320 groups**, 21/21 instructions), four control-flow instructions (`jmpd/callr/callrd/inte`, 64/64 groups), four coprocessor instructions (32/32 groups) diffs |
| `div_semantics_test.py` / `oracle_sem_test.py` / `oracle_infra_test.py` | Division host test (12,006 groups), manual semantic directed test (341/341), Oracle machine/device-layer directed test (108/108) |
| `audit_assertions.py` / `audit_assertions_selftest.py` / `audit_boundaries.py` | AST static scan for tautological/fake-evidence conditions plus broad-except WARN (currently `qemu-fr/tools` **178 `.py` tools PASS, 75 existing WARN**); negative-control self-test 13 bad/7 good samples; `audit_boundaries.py` inventories `D300_*` device variables and cross-checks docs (currently `device_vars=147`, `undocumented_device=10`, observation mode, `--strict` fails) |
| `hw_edge_test.py` / `disp_regs_diff.py` | hw device boundary and probe safety (23 items), `d300_disp` register micro-diff (13/13) |

### Display and Web console

| Tool | Purpose |
| --- | --- |
| `run-ui.sh` / `ui_session.sh` / `launcher_selftest.py` | Window/VNC launch, `--vram` and `--op` modes, WSL session management and launcher self-test (23/23) |
| `d300_view.py` / `d300_console.html` / `op_keymap.json` | Web console (RFB 3.8 + live-cmd + 30-key camera HUD + stateful menu mapping: 71 states / 768 bindings, MENU→camera menu root, Setup row 20 version → screen 266) |
| `parity_ui.sh` / `parity_ui.py` / `ui_shots.sh` | 6/6 menu texts aligned with Oracle, 5-state pixel gate |
| `gen_help.py` / `gen_font.py` | Generate `d300_help.h` (79 help links) and `font7x12.h` |
| `probe_ui_fb.sh` / `probe_vram_window.sh` / `probe_vram_vnc.sh` | Framebuffer `0x9F3E2B20` drawing, window mirror and VNC end-to-end assertions |
| `probe_ui_ctx.sh` / `probe_ui_fb_src.sh` / `ui_gallery_pages.py` / `ui_contact_sheet.py` | 180-context real-screen regression, FB1/FB2 magnified display, trilingual HTML gallery and contact sheet (outputs in `results/analysis/screens/` and `artifacts/`) |
| `live_op_selftest.py` / `live_ui_selftest.py` / `test_d300_cam_qmp.py` | Live menu operation, Web console + camera HUD, QMP reset regressions |
| `op_sim.py` / `op_selftest.sh` / `lang_blocks.py` / `probe_lang.sh` | Offline operation simulation, 15 UI language table inventory and switching probes |

### Peripheral, firmware-upgrade and key probes

| Tool | Purpose |
| --- | --- |
| `probe_cf.py` | `d300_cf` single-slot CF/IDE controller + on-chip DMAC assertions (gdbstub 52 items: IDENTIFY/PIO read-write/read-only write rejection/soft reset/IRQ W1C and SER50 event/write-error injection/DMAC read-write and TC OK/`+0x117` DMA complete/default-off control) |
| `probe_natural_fat32.py` | Natural boot 800-tick FAT32 CF image mount assertions (64 items: minimal required switches, 4GB read-only/writable/`0x20` negative control, 64GB large capacity, original B3000111 padding/`free16` defect control, idempotent mount of initialized card, DISPATCH/SER50-off failure controls and `0x84A2` non-mount criterion counterexample) |
| `probe_fw_update_full.py` | Live full firmware-upgrade regression (12 items; `--flash-profile spansion_gl064a` adds 6s1–6s3 for 15 items; covers D300_FLASH, D300_FLASH_BOOT, D300_COLD_RESET, D300_FW_PEER, D300_FW_DEV, D300_FW_STAGE) |
| `probe_flash_model.py` | Flash model command/timing regression (**98 items**: CFI query table/DQ5 failure latch/upper 1MB record area/old 7MB image migration + DQ2/DQ6/DQ3/bad blocks/datasheet timing/22 Spansion profile items) |
| `probe_fw_update_negative.py` / `probe_fw_update_faults.py` | Firmware-upgrade negative paths **80 items** / faults and power-off **5 items**; both support `--flash-profile spansion_gl064a` |
| `probe_fw_update_ac50.py` | Real UI Task 7 context executing `0x17AC50` end to end (**27 items**; **28 items** under Spansion profile); record area written, lower 7MB equals modified source, `D300_FLASH_BOOT=1` cold-boot recheck |
| `probe_ac50_vec25.py` / `probe_ac50_screen261.py` | vec 0x25/0x27 completion-event natural entry **33 items**; screen 261 callback `0x248D66` natural entry **29 items** |
| `probe_vec25_delay_dma.py` | Display/DMA completion delay + auxiliary DMA channels **56 items** (full delayed chain, rewrite-while-busy/stop-cancel/reset, four vec27 channels each acknowledged) |
| `probe_d442_event22_chain.py` | D442 bit5 natural-set chain **28 items** (`D300_CF_CIS22=1` → card-detect writes `0x843E=1` → D442 bit5 `0x42→0x62` → screen 266 precheck cond5 passes) |
| `probe_key_matrix.py` / `probe_key_nav.py` / `probe_key_nav2.py` | Physical key input lines + full key matrix **84 items**; menu navigation chain **18 items + 15 INFO**; blocker tracing **15 items** |
| `probe_aux_dma_writers.py` / `probe_aux_dma_semantics.py` | Auxiliary DMA writer/reader evidence **13 items + 2 INFO**; semantics completion **9 items + 10 INFO** |
| `probe_ui266_entry.py` / `probe_acpu_reset.py` / `probe_acpu_uarts.py` / `probe_reset_cpu.py` / `probe_reset_devices.py` | Screen 266 entry **102 items**; A-CPU reset **27 items**, UART **7 items**; CPU reset **16 items**; device reset cleanup **26 items** |
| `d300_ab_bridge.py` / `probe_ctr5c_ipc.py` | Dual-CPU AF_UNIX frame-bridge skeleton (`--byte-mode` returns rc=2 with no real traffic); B-CPU CTR5C IPC frame port/byte-wise RX/TX **17 items** |
| `probe_r13_d592_natural.py` / `probe_r14_flag4_sites.py` | R13 D592 natural vec 0x1E closure **8 PASS**; R14 Task6 flag4 site/slot static localization **10 PASS** |
| `probe_r15_task1_ipc.py` / `probe_r15_flag4_chain.py` / `probe_r15_a_vec25.py` | R15 Task1 post-flag3 boundary **18 PASS**; flag4 static chain **37 PASS**; A vec 0x25 and `[0x560]` bit3 attribution **10 PASS** |
| `probe_r16_task1_sched.py` / `probe_r16_task1_gates.py` / `probe_r16_flag4_src.py` | R16 Task1 scheduler snapshot **18 PASS** (conclusion later corrected by R17); return-point gate chain (static 37 + dynamic 11); flag4 two-slot writer census **48 PASS** |
| `probe_r17_task1_resume.py` | R17 40M-trace long-window control groups (`af_off`/`af_on`): **24 PASS / 0 FAIL / 32 INFO**; evidence and report in [`r17_task1_resume.md`](results/analysis/r17_task1_resume.md) |
| `probe_r18_task1_xfer.py` | R18 three control groups (base/xfer524/xfer_both): **22 PASS / 0 FAIL / 82 INFO**; after `D300_A_XFER524/534` release, Task1 enters `0x0CA8F2/0x0CAABC` loop, Task8 TCB still all 0; see [`r18_task1_xfer.md`](results/analysis/r18_task1_xfer.md) |
| `probe_r18_flag4_source.py` | R18 Task6 flag4/vec 0x11/0x25 three-group recheck (base×2 + xfer_on): **44 PASS / 0 FAIL / 38 INFO**, all 40M traces complete, zero hits unchanged; see [`r18_flag4_source.md`](results/analysis/r18_flag4_source.md) |
| `probe_r18_key_flag12.py` | R18 key-chain natural-boot baseline (idle/press): **23 PASS / 0 FAIL / 120 INFO**, T7 enters `0x175270` wait, flag12 bitmap `0x1`, T19/T22 dormant; see [`r18_key_flag12.md`](results/analysis/r18_key_flag12.md) |
| `probe_r18_aux_dma.py` | R18 auxiliary DMA three-scenario recheck: **8 PASS / 0 FAIL / 21 INFO**, natural trigger still 0 hits; see [`r18_aux_dma.md`](results/analysis/r18_aux_dma.md) |
| `probe_r19_task1_after534.py` | R19 Task1 post-0x534 three-group control (base/xfer524/xfer_both, limit 80M): **21 PASS / 0 FAIL / 119 INFO**; locates new wait `wai_flg(9,0xE000,2)`@`0x0815C6` and three `0xE000`-bit writers, Task8 TCB still all 0; see [`r19_task1_after534.md`](results/analysis/r19_task1_after534.md) |
| `probe_r19_key_flag12_src.py` | R19 key-chain static full table + long window (idle/press): **22 PASS / 0 FAIL / 178 INFO**; 24 `set_flg(12)` sites / no flag12 set inside ISRs, two runs with 0 hits, flag12 remains `0x1`; see [`r19_key_flag12_src.md`](results/analysis/r19_key_flag12_src.md) |
| `probe_r19_flag4_560.py` | R19 Task6 `[0x560]`/vec 0x11/0x25 six control groups: **71 PASS / 0 FAIL / 58 INFO**; `[0x560]` bit3 has no firmware/model writer, low 4K has no IO overlay, model has no vec 0x11/0x25 request source; see [`r19_flag4_560.md`](results/analysis/r19_flag4_560.md) |
| `probe_r19_aux_desc.py` | R19 auxiliary DMA descriptor/command-word static decode + three-scenario observation: **6 PASS / 0 FAIL / 13 INFO**; field offsets/source classes tabulated, `0x4000`=GO/`0x8000`=arm, semantic role unresolved, natural trigger still 0 hits; see [`r19_aux_desc.md`](results/analysis/r19_aux_desc.md) |
| `probe_r20_task1_flag9.py` | R20 A-side `0x3F15C` handler-table/dispatcher closure (base/xfer_both, limit 80M): **23 PASS / 0 FAIL / 89 INFO**; table filled 20 entries by `0x0AD144`, sole dispatcher `0x0AD112` only called from Task8 entry, `0x0825xx` writer attribution, Task8 TCB still all 0; see [`r20_task1_flag9.md`](results/analysis/r20_task1_flag9.md) |
| `probe_r20_flag4_560.py` | R20 Task6 `[0x560]` cluster static semantics + four groups (base/xfer_on + 2 STUB diagnostics): **60 PASS / 0 FAIL / 36 INFO**; 0x560 cluster writer/vec 0x11/0x25 slot dispatch recheck, bit3 has no firmware setter, gap bits have no bypass path; see [`r20_flag4_560.md`](results/analysis/r20_flag4_560.md) |
| `probe_r20_key_flag12.py` | R20 B-side GP command-frame receive-chain static decode + four runs (idle/press/stub_frame/stub_byte): **42 PASS / 0 FAIL / 260 INFO**; receive chain and command table confirmed, existing model has no GP command-frame entry, breakpoint vec 0x37/0x38/semaphore/`A106B`; see [`r20_key_flag12.md`](results/analysis/r20_key_flag12.md) |
| `probe_r20_aux_desc2.py` | R20 auxiliary DMA descriptor writer/gate/attribution recheck + three scenarios: **8 PASS / 0 FAIL / 23 INFO**; aux3 caller `0x158FE4` in callback table `0x1C46C4`, `0x04` bit=frame slot bit24, buffer/watch/vec27 still 0; see [`r20_aux_desc2.md`](results/analysis/r20_aux_desc2.md) |
| `probe_r22_task8_create.py` | R22-A A-side Task8 creation chain (base/xfer_both): **22 PASS / 0 FAIL / 8 INFO**; task descriptor table `0xFE010`, record `0xFE0D4`, real TCB `0x45B30` (`0x4699C` is stack block), callback slots prefilled and `0x41A56` bit6/7 gates; see [`r22_task8_create.md`](results/analysis/r22_task8_create.md) |
| `probe_r22_key_flag12.py` | R22-B T7 tid8 activation chain/EE68/A106B=2/vec 0x37-0x38 (static + WSL idle read-only): **23 PASS / 0 FAIL / 23 INFO + 2 STATIC**; sole `sta_tsk(8)`@`0x170866`, EE68 conditional write `0x1706D2` (gate `0x9F595AB0` bit1), idle snapshot tid8 `0x10` + all 0, `0x40070000` device gap; see [`r22_key_flag12.md`](results/analysis/r22_key_flag12.md) |
| `probe_r22_flag4_560.py` | R22-C Task6 low-4K port/`0x560` cluster peripheral identity recheck (base/xfer_on): **27 PASS / 0 FAIL / 18 INFO**; oracle lacks low-4K device, model lacks vec 0x11/0x12/0x25/0x26 request source, 66/66 sites agree, insufficient evidence so no model added; see [`r22_flag4_560.md`](results/analysis/r22_flag4_560.md) |
| `probe_r23_dev700.py` | R23-B B-side `0x40070000` device (vec 0x37/0x38) default-off minimal model: **20 PASS / 0 FAIL / 48 INFO + 1 STATIC**; static 29 sites + 19-entry init table, default-off matches R22-B bit-for-bit, `D300_B_DEV700=1` window/readback agree but idle `0x4F` bit1=0 so no busy-bit trigger; see [`r23_dev700.md`](results/analysis/r23_dev700.md) |
| `probe_r23_a_task8_trigger.py` | R23-A A-side Task8 trigger channel and low-4K ports: **36 PASS / 0 FAIL / 11 INFO**; vec 0x13/0x14/0x19/0x1A have no raise source, `0x41A56` 16-bit word (idle `0x00/0x20`), port RMW masks and 0x57 compare constant, base/xfer_both 19.998M steps; see [`r23_a_task8_trigger.md`](results/analysis/r23_a_task8_trigger.md) |
| `probe_r23_a106b.py` | R23-C A106B=2 writer full taint: **12 PASS / 0 FAIL / 33 INFO + 6 STATIC**; writers only 0/1/0 (including `0x170A52` clear), two gates `0x168092`/`0x1961F6` and enum semantics decoded, idle and cf_populated_rw both complete, value 2 never appears; see [`r23_a106b.md`](results/analysis/r23_a106b.md) |
| `probe_r24_rlt50.py` | R24 A-side `0x0050..0x0057` RLT50 default-off model validation: **71 PASS / 0 FAIL / 22 INFO**; default off 0 RLT50 log lines, Task8 still `0x10`; RLT50 alone cycles 157 arm/156 fire/vec 0x19 accepted 156, `TMCSR` TRG self-clear `0x0A`; RLT50+TICK2 observes at `0x0ACE84` `0x45980=0x45B30`, TCB+8 `0x10→0`, SP `0x4699C`, final stack 29/64 non-zero; after UART3 frame `wup8=3/ret8=1`, flag9 `0x00048704`, `0x08231A/0x0815C8/0x0815E0/0x081622` each 1 hit; see [`r24_rlt50.md`](results/analysis/r24_rlt50.md) |
| `probe_r25_task8_dispatch.py` | R25-A A-side Task8 dispatch blocker after wakeup returns to `0x0ACC72`: **21 PASS / 0 FAIL / 19 INFO**; two `btstl #8` test `[0x41A56]` bit3=1 → path_b `0x0ACD58` → second sleep, `0x0AD030/0x0AD112/0x082572` all 0; command table `0xE6908`/handler table `0x3F15C` and frame header `0x41A66..68` have no writer; three traces 35.3–40.0M steps complete; see [`r25_task8_dispatch.md`](results/analysis/r25_task8_dispatch.md) |
| `probe_r25_dev700_chain.py` | R25-B B-side `0x40070000` (vec 0x37/0x38) interrupt→ISR→tid8 chain blocker: **31 PASS / 0 FAIL / 122 INFO + 1 STATIC**; helper `0x404A2 btstl #2 [0x4F]` exits early when bit1=1, direct writers and 9 polling sites located; natural baseline 14,997,492 steps all 0; after diagnostic vec 0x37/0x38 injection ISR/helper/ISR chain hit but `0x170672`/tid8/GP loop all 0, TCB still `0x10`, EE68=0, `0x4F` bit1=0; see [`r25_dev700_chain.md`](results/analysis/r25_dev700_chain.md) |
| `probe_r25_cross_model.py` | R25-C cross-model peripheral static comparison: **23 PASS / 0 FAIL / 14 INFO**; 5 B modules `0x40070000` helper/init table isomorphism confirmed (D3X 4 initial-value differences); 4 A modules RLT50 constants `0x04E1/0x1869/0x61A7/0xC34F` isomorphic; `0x560` cluster sites 11/18/8 candidate-grade corroboration; D700 A decode misaligned; see [`r25_cross_model.md`](results/analysis/r25_cross_model.md) |
| `probe_r27_task8_cmd1.py` | R27-A A-side Task8 cmd1 dispatch index and frame-header source: **42 PASS / 0 FAIL / 55 INFO**; index formula `[0x41A5E]`×12→`0xE6908`→b3×4→`0x3F15C` (cmd1=`0x082572`), `0x41A66..68=FE 00 00` byte-copied by `0x0AD700` from RX buffer `0x41952`, failure `0x0825BE→0x0825C4 set_flg(9,0x4000)`/success `0x0825BA set_flg(9,0x2000)` (correcting R26 `0x0825BC`); 10 traces 36.0–40.0M steps complete; see [`r27_task8_cmd1.md`](results/analysis/r27_task8_cmd1.md) |
| `probe_r27_flag9_8000.py` | R27-C flag9 `0x8000` counter callback chain: **13 PASS / 0 FAIL / 24 INFO**; counter `0x417F8=8`, sole decrement `0x0822D8`, zero → slot `0x0822F2`→`0x08231A set_flg(9,0x8000)`; long window reproduces zeroing, flag9=`0x00048704`, Task1 `ret_e000=1`; five traces 22.7–40.0M steps complete; see [`r27_flag9_8000.md`](results/analysis/r27_flag9_8000.md) |
| `probe_r27_dev700_upstream.py` | R27-B B-side DEV700 upstream and `D300_B_STAT6500` observation: **45 PASS / 0 FAIL / 510 INFO + 16 STATIC**; dispatcher census still unlocated, `watch 0x4F` equivalence control passed, restore writers `0x404A8/0x4047A`; open-window compare state word `0x9F59EF70`, poke+inject hits `0x172D12/0x172ECA` but downstream not dispatched, ==3 not triggered; see [`r27_dev700_upstream.md`](results/analysis/r27_dev700_upstream.md) |

> Earlier per-round probes (`probe_r3_*`–`probe_r12_*`, and historical peripheral/key/auxiliary scripts other than `probe_ctr5c_ipc.py`) remain in `qemu-fr/tools/`; their purposes, assertion counts and results are in [`docs/progress-log.md`](docs/progress-log.md) and the topic reports.

## Key reverse-engineering findings

### Display subsystem and framebuffer (`0x40040000` / `0x9F3E2B20`)

- **No frame drawn during early boot**: within 10M steps of natural boot (without calling UI drawing functions), the CPU never writes a 640×480 framebuffer to SDRAM or `0x9F3E2B20`; `0x40020000` (DMA) receives only four zeros.
- **Calling the UI entry renders real pixels**: calling `0x1FB206` with real context `C` (e.g. `0x9F5BDD30`, `0x9F5B6ED0`, and **180 scanned contexts**) for 12M steps makes firmware write real 640×480 8bpp menu images to **`0x9F3E2B20`**; `d300-ui`'s `vram` mode mirrors and displays them with live operation.
- **Display-controller init**: `0x14C07E` writes 270 transactions / 266 addresses to `0x40040000` (`+0x14/+0x16` = 640×480, `+0x24/+0x26` = 640×320, `+0x8C4/+0x8C6` = 720×480, `+0x11C/+0x11E` = 480×640 portrait). `d300_lcd.c` logs and reads these back when `D300_LCD=1`; footer shows `fw 640x480`.
- **Bit-serial paths**: `0x70000000` (EXPEED channels A/B) and `0x50000000` are both command channels; `reg 0x26` was tried with 7 response behaviors, all identical — a heartbeat query.
- **Pitfall**: `reglog` only outputs with `-d unimp -D`; `d300_watch` was fixed to `valid.max_access_size=4` (2/4-byte accesses used to be silently dropped).

### CF/IDE controller and FR30 on-chip DMAC (`0x60000000` / `0x61000000` + `0x0DC0` / `0x0DE0`)

- **Single CF slot**: the D300 actually has only **one** CompactFlash slot (Type I/II) at `0x60000000` (`0x4000` B, can attach `D300_CF_IMG`); `0x61000000` is the controller's second MMIO window, not wired on D300 and has no second slot — the model always reports an empty slot (`+0x100` reads `0x80`, does not accept an image). Slot control/status is compatible with `dual60`: `+0x100` card status default `0x2C`, `+0x103` CF IRQ status (**W1C**: bit2 `0x04`=command/DMA complete, bit3 `0x08`=CD change), `+0x104` DMA trigger, `+0x109` slot reset, `+0x10A` bit0 CF IRQ enable (→ `d300_ser50_post_event(ch)` → `vec 0x2C`, event byte `0x6B000034`).
- **ATA taskfile**: Memory mode `+0x2000..+0x2007` (DATA/ERR/SECCNT/LBA0-2/DEVHEAD/CMD-STAT) and `+0x200E` (AltStatus/DevCtl), I/O-mode aliases `+0x0200..+0x0207` / `+0x020E`; supports `0xEC` IDENTIFY, `0x20/0x21` READ SECTORS, `0x30/0x31` WRITE SECTORS, `0xEF/0x91/0xE7/0xE0/0xE1`, etc.; unknown commands return `ERR|ABRT`, `AltStatus` bit2 rising edge performs soft reset. In read-only mode (`D300_CF_RW=0`), write commands immediately return `ERR|ABRT` (status `0x51`) and set `+0x103` bit0 error; every new ATA command clears the previous DMA error latch.
- **Write-error injection**: `D300_CF_ERR_ON_WRITE=n` (with `D300_CF_RW=1`) makes the nth write command return `ERR|ABRT`, set `+0x103` bit0, and not write to disk; later writes recover.
- **FR30 on-chip DMAC**: `0x0DC0` (card slot) / `0x0DE0` (unwired second channel), each `0x20` B: `+0x00` direction/mode (`0x0123` read / `0x0213` write), `+0x04` control+start (bit15 enable, auto-clears on completion: `0x81A5→0x01A5` / `0xD0AD→0x50AD`), `+0x08` peripheral port, `+0x0C` SDRAM address, `+0x18` byte count; on DMA completion `+0x02` u16 sets `0x2000` (bit13 TC OK, polled by firmware `0x1A4790`); for `0x0123` read, `+0x08` is peripheral port and `+0x0C` SDRAM destination; for `0x0213` write, `+0x08` is SDRAM source and `+0x0C` peripheral FIFO; ATA status after read/write completion is `0x58` (polled by firmware `0x1A4320`); writing non-zero to `+0x117` (or DRQ still set / previous DMA error) → success sets `+0x103` bit5 `0x20` (DMA OK), status returns to `0x50`; failure sets bit0 `0x01` + `ERR`; also SER50 event + FR30 DMAC TC IRQ `vec 0x3C`/`0x3D` (level `0x08`). With `D300_CF_ASYNC=1` these IRQs are delivered via virtual timer after `D300_CF_DELAY_US`.
- **Safe defaults**: `D300_CF` default off (does not affect 35/35 golden path); `D300_CF_IMG` read-only by default, disk writes require `D300_CF_RW=1`; `D300_CF_ASYNC`/`D300_CF_ERR_ON_WRITE` default off.

### Real-device PTP probing (Bootloader boundary)

Full probing on a real D300 (V1.10) is in [results/ptp/ptp_probe_report.md](results/ptp/ptp_probe_report.md):

- The device uses PTP 1.0 (PIMA 15740:2000) numbering and reports **44 commands / 13 events / 21 properties** (identical in order to the constructor `0x16BC7E` traversing `0x1CA028`/`0x1C9F78`/`0x1C9F50`).
- Static table `0x1CADB0` (`0x90E8–0x90F8`, 16 entries) is outside the capability table and the real transport layer directly stalls; no read-memory command was found anywhere, so the Bootloader at `0x00000000–0x0003FFFF` cannot be read over USB-PTP.
- Details and the permission gate `0x9F59EE68` trace are in [qemu-fr/docs/gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md).

## Documentation index

| Location | Contents | Where to start |
| --- | --- | --- |
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | Engineering handover and reverse-engineering topics: display controller, EXPEED paths, instruction coverage, device acceptance, RealOS scheduling long-form | [`code-review-handover.md`](qemu-fr/docs/code-review-handover.md) §9 per-round handover · [`realos-dispatch.md`](qemu-fr/docs/realos-dispatch.md) |
| [`docs/`](docs/README.md) | Stage docs and upgrade-chain archive: CF file I/O and upgrade detection chain, natural boot to CF card detect, `B3000112` diff audit, early frbox long-form, [`progress-log.md`](docs/progress-log.md) (Round 2–31 progress log) | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) |
| [`results/analysis/`](results/analysis/README.md) | **168 topic reports** (`*.md`, main index in its README) + **screen gallery** [`ui_gallery.html`](results/analysis/ui_gallery.html) (180 real firmware screens, trilingual) + `screens/` (243 PNG) + `artifacts/` (JSON/logs) | [`results/analysis/README.md`](results/analysis/README.md) topic index |
| [`results/`](results/README.md) | Real-device PTP probes ([`ptp/`](results/ptp/ptp_probe_report.md)), RealOS active stats ([`realos/`](results/realos/alive_report.md)), archived historical `frbox/` and early `legacy/` data | [`results/README.md`](results/README.md) |
| Repository root | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) open issues · [`BUILD.md`](BUILD.md) current build entry + early history · [`data/README.md`](data/README.md) firmware notes · [`emu/NOTICE.md`](emu/NOTICE.md) license | — |

> Reports mentioning screenshots/JSON use the new paths: `results/analysis/screens/<name>.png`, `results/analysis/artifacts/<name>.json` (default output locations of `ui_gallery_pages.py` / `ui_contact_sheet.py` / `live_op_selftest.py` / `live_ui_selftest.py` / `launcher_selftest.py` / `lang_blocks.py` have been updated accordingly).

## Compliance and further reading

- `data/B3000112.bin` is **modified D300 1.12B firmware** (64GB FAT32 patch v3, SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`); release and download at **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**; file notes in [data/README.md](data/README.md).
- `data/A3000111.bin` and `data/B3000111.bin` are Nikon firmware images (already present in repository history, commit 8cdb101), used only for compatibility analysis; remove them before any external distribution. `emu/fr30.cpu` and `emu/fr30-opc.c` come from GNU binutils (GPLv3, see [emu/NOTICE.md](emu/NOTICE.md)). `data/*.bin` (including modified `B3000112`) are only for local QEMU probes and regression research; no distribution-license guarantee is provided, and compliance is the user's responsibility.
- Further docs: [qemu-fr/README.md](qemu-fr/README.md) (stage 1/2 engineering details) · [qemu-fr/docs/README.md](qemu-fr/docs/README.md) (engineering topic index) · [qemu-fr/docs/display-controller.md](qemu-fr/docs/display-controller.md) (display-controller archive) · [qemu-fr/docs/gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [results/README.md](results/README.md) · [results/analysis/ui_gallery.html](results/analysis/ui_gallery.html) (screen gallery) · [results/ptp/ptp_probe_report.md](results/ptp/ptp_probe_report.md) · [docs/README.md](docs/README.md) · [docs/progress-log.md](docs/progress-log.md) · [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [`BUILD.md`](BUILD.md) (build entry and history).

## Round 28 (2026-12-25)

Three read-only investigation tracks (no C/H changes, no rebuild): new probes `probe_r28_task8_cmd1aa.py` (44 PASS/0 FAIL/19 INFO), `probe_r28_flag9_upstream.py` (10 PASS/0 FAIL/20 INFO/5 STATIC), `probe_r28_dev700_state3.py` (static-only 18 PASS/0 FAIL/9 STATIC; 4 dynamic cases not run); reports `results/analysis/r28_*.md` (157 topic reports incl. README); `audit_assertions.py` 166 tools 0 FAIL / 75 WARN; clean-environment `gate_all.sh` 71/71 (`gate_r28.log`). See the Round 28 addendum in `KNOWN_ISSUES.md` for conclusions and boundaries.

## Round 29 (2026-12-25)

Four read-only investigation tracks (no C/H changes, no rebuild): new probes `probe_r29_dev700_state3_dyn.py` (38 PASS/0 FAIL/171 INFO/8 STATIC), `probe_r29_task8_cmd1validate.py` (26 PASS/0 FAIL/30 INFO), `probe_r29_flag9_upstream.py` (13 PASS/0 FAIL/20 INFO/9 STATIC), `probe_r29_aux_gate.py` (13 PASS/0 FAIL/24 INFO); reports `results/analysis/r29_*.md` (160 topic reports plus README); `audit_assertions.py` 170 tools 0 FAIL / 75 WARN; clean-environment `gate_all.sh` 71/71 (`gate_r29.log`). Key results: dev700 state==3 fields corrected to `EF78/EFA4` (`0x172BEA/0x172DAA` reachable, tid8 still not dispatched); Task8 validation five checks and manual UART3 `01 00 AA AA AA` through the real copy/validate/handler chain reach the success path (diagnostic stimulus); `0x3F40D` bit2 writer closure and `0x3F407` bit7 independent chain; auxiliary-DMA break located at the `0x1A1B08` object-state gate and the 253-entry `0x1C4000` table. See the Round 29 addendum in `KNOWN_ISSUES.md` for conclusions and boundaries.

## Round 30 (2026-12-25)

Four read-only investigation tracks (no C/H changes, no rebuild): new probes `probe_r30_dev700_gate_writers.py` (5 PASS/0 FAIL/14 INFO/15 STATIC), `probe_r30_task8_nextgate.py` (21 PASS/0 FAIL/38 INFO/3 STATIC), `probe_r30_flag9_tail_bit7.py` (10 PASS/0 FAIL/17 INFO/9 STATIC), `probe_r30_aux_obj_release.py` (22 PASS/0 FAIL/0 INFO/5 STATIC); reports `results/analysis/r30_*.md` (164 topic reports plus README); `audit_assertions.py` 174 tools 0 FAIL / 75 WARN; clean-environment `gate_all.sh` 71/71 (`gate_r30.log`). Key results: the `0x3F8D0` bit1 setter is located at generic bit-set helper `0x0AD0B0` (`0x0AD0C8 orb`, caller `0x0AD0A6`); multi-frame blocking narrowed to two passes of the task body (second pass takes path_b to a second sleep); `0x0A156C` is reached via inline `r12` dispatch `0x09898C→0x098990`; flag9 long-window extra decrements are not proxy-driven but natural vec `0x2B` accumulation (window-length effect), with `0x458FF` countdown and `0x3F407` bit7 6 set/6 clear sites plus pointer table `0x0E6CC8/CCC/CE0` resolved; dev700 anchor-block fields have no direct writers and `0x6500` state block has 13 writes/26 reads (BEA leaf also writes 2); aux gate corrected to `desc+0x100` bits3..2 OR `[0x84A2]`, the natural gate branch is already taken, the counterfactual set does not open the arm chain, and the next blocker is `0x1A3D68` bits7:6==27. See the Round 30 addendum in `KNOWN_ISSUES.md` for conclusions and boundaries.

## Round 31 (2026-12-25)

Four read-only tracks (no C/H changes, no rebuild): new probes `probe_r31_task8_tail.py` (9 PASS/0 FAIL/1379 INFO/4 STATIC), `probe_r31_dev700_entry.py` (5 PASS/0 FAIL/30 INFO/14 STATIC), `probe_r31_flag9_dispatch.py` (5 PASS/0 FAIL/12 INFO/8 STATIC), `probe_r31_aux_state.py` (22 PASS/0 FAIL/3 INFO/6 STATIC); reports `results/analysis/r31_*.md` (168 topic reports plus README); `audit_assertions.py` 184 tools 0 FAIL / 75 WARN; clean-environment `gate_all.sh` 70/71 (the VNC dimension failed because system-held port 5948 was unavailable; single-dimension rerun with `VDISPLAY2=49` passes, equivalent 71/71; `gate_r31.log`). Key results: Task8 second-pass gate1 sees `0x41A56=0x20` (falls through) while gate2 sees `0x2C` (bit3=1) and takes path_b; helper `0x0AD0B0` bit index argument is `R4=1` (upstream source still open); `0x0988DE` cluster is an early-boot autonomous path unrelated to Task8; only bitmap `0x3F8C6` bit2 is rewritten; `0x0AD7BE` is really `0x0AD7C0` reached via `0x0AD752 call:d`, the event-code table has 18 entries (correcting 12), index is `0x3F4CA−0x20`, and the sole natural source of `0x3F407` bit7 is one `0x0AD7FC` hit; `0x17827E` is the `enter #7` continuation after `0x17827A`, gate5AB0 is naturally `0x09` (bit0=1, ledger corrected), `0x21A228` writes back AB0 and sets bit3; aux correction to R30: `0x1A3D68` extracts bit5 and 27 is a stack-frame displacement, `desc+0x100` is read-only device status and `[0x84A1]` has no ROM writer. See the Round 31 addendum in `KNOWN_ISSUES.md`.

## Round 32 (2026-12-25)

Light read-only round (no C/H changes, no rebuild): after the wide first wave ran out of budget, three narrowed single-question tracks landed 3 probes / 3 reports / 3 artifacts (`probe_r32_task8_frame2.py` 21 PASS / 0 FAIL, `probe_r32_flag9_eventmap.py` 9 STATIC, `probe_r32_aux_84a1.py` 6 PASS / 0 FAIL) plus the coordinator note `results/analysis/r32_static_tables.md`. Key results: the Task8 second-frame divergence is pinned to PC `0x0ACC8C` (gate2 bit3: first pass `0x41A56=0x24` -> `0x0ACC90 call 0x0AD030` validation consumes; second pass `0x2C` -> `0x0ACD58` path_b); the setter is `0x0AD442`, `0x0ACC50 bandl #0xF0` clears only before gate1, the first-pass bit3 was cleared by a diagnostic poke at `0x0ACC84`, and no firmware clear site exists in that interval on later passes; proto `0x4184A` high byte is never reloaded. The 18 handlers are mapped statically (no catalogued MMIO, no vec ISR entry references) and `0x3F407` bit7 is judged an internal event/state flag (peripheral not named). `[0x84A1]` has no direct ROM writer (sole direct reference is reader `0x1A3656`), ends at 0 naturally, cleared by `D300_COLD_RESET` memset plus `PC=0x403AE`. `audit_assertions.py` audits 181 probes with 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` **71/71** (`gate_r32.log`, `env -u QEMU VDISPLAY=47 VDISPLAY2=49`). See the Round 32 addendum in `KNOWN_ISSUES.md`.

## Round 33 (2026-12-25)

Three narrowed single-question tracks (no C/H changes, no rebuild): new probes `probe_r33_task8_ad5ea.py` (14 PASS / 0 FAIL / 6 INFO / 1 STATIC, 0 new QEMU runs), `probe_r33_dev700_walker.py` (10 PASS / 0 FAIL / 4 INFO / 4 STATIC, 0 new runs), `probe_r33_aux_84a1_cf.py` (7 PASS / 0 FAIL / 8 INFO / 2 STATIC, 1 poke counterfactual at 10,417,495 steps, not truncated); reports `results/analysis/r33_*.md` (174 topic reports plus README); `audit_assertions.py` 184 probes 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` 71/71 (`gate_r33.log`). Key results: the Task8 helper `0x0AD5EA` body never touches `0x41A56` (it does not clear bit3), so the uncleared bit3 on the second pass means no firmware clear site exists between gate1 and gate2; the dev700 candidate walker segment #1 has stride 8 with `0x1792DC call r0` as a candidate dispatch point (not closed, `proven_walker=false`) while segment #2 strides 0xC (neighbour table); forcing `[0x84A1]=1` takes the `==1` branch but aux still never arms or starts (blocked at device-ready state / downstream dispatch). See the Round 33 addendum in `KNOWN_ISSUES.md`.

## Round 34 (2026-12-25)

Three narrowed single-question tracks (no C/H changes, no rebuild): new probes `probe_r34_aux_downstream.py` (8 PASS / 0 FAIL / 14 INFO / 2 STATIC, 1 poke counterfactual at 11,029,506 steps, not truncated), `probe_r34_task8_ad430.py` (20 PASS / 0 FAIL / 5 INFO / 2 STATIC, 0 new QEMU runs, replay of R31 repro_base), `probe_r34_dev700_walker_dyn.py` (2 PASS / 0 FAIL / 16 INFO / 3 STATIC, 1 natural run at 14,997,492 steps, not truncated); reports `results/analysis/r34_*.md` (177 topic reports plus README); `audit_assertions.py` 187 probes 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` 71/71 (`gate_r34.log`). Key results: in the aux poke case the only unreached chain site is `0x1A3898` (desc write-function entry), guarded by `0x1A1B9A cmp r0,#1` / `0x1A1B9C bne:d` (field `[r10]`, `r10=r4+0x8400`), and aux still never arms or starts with device state 0x2C/0x80 unchanged; `0x0AD442` (func `0x0AD430`, unconditional `borl #0xC` at entry) fires once per pass, cleared on the first pass only by the diagnostic poke at `0x0ACC84` and retained on the second (step 27,340,602), with no other firmware write to `0x41A56` between gate1 and gate2, and `0x0AD430` is registered into slot `0x3F040` via `0x0AD424 ldi R4` -> `0x0AD67C` (indirect dispatch site not located); both dev700 candidate walkers have 0 hits on natural boot (`0x1CA768` key `0xFCFF0000` handler `0x17926C`). See the Round 34 addendum in `KNOWN_ISSUES.md`.

## Round 35 (2026-12-25)

Three narrowed single-question tracks (no C/H changes, no rebuild): new probes `probe_r35_aux_gate.py` (5 PASS / 0 FAIL / 8 INFO / 3 STATIC, 1 poke counterfactual at 10,635,038 steps, not truncated), `probe_r35_slot3f040.py` (10 PASS / 0 FAIL / 4 INFO / 1 STATIC, 0 new QEMU runs, replay of R31 repro_base), `probe_r35_walker_table.py` (14 PASS / 0 FAIL / 2 INFO / 6 STATIC, static plus artifact replay); reports `results/analysis/r35_*.md` (180 topic reports plus README); `audit_assertions.py` 190 probes 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` 71/71 (`gate_r35.log`). Key results: the aux guard chain is `0x1A1B98 ldub r0,[r10]` / `0x1A1B9A cmp r0,#1` / `0x1A1B9C bne:d`, the poke flips only `0x84A1` (natural 0 -> poke 1), and the poke case misses `0x1A3898` while the natural case reaches all 9 chain sites; slot `0x3F040` has three writers (`0x0AD69C` register, `0x0AD6EA`/`0x0AD6FE` clear), readers `0x080B8C/0x080B92`, and the sole static indirect-dispatch candidate `0x080B94 call @R0` (not confirmed dynamically); the table `0x1CA570..0x1CA770` is a read-only constant inlined in the B image (no runtime guest filler), its base is loaded by `ldi:32` only at the two read-walkers `0x1792A8`/`0x178FE4`, and `0x17926C` has no reference other than table slot `0x1CA76C`. See the Round 35 addendum in `KNOWN_ISSUES.md`.

## Round 36 (2026-12-25)

Three narrowed single-question tracks (no C/H changes, no rebuild): new probes `probe_r36_aux_guard.py` (8 PASS / 0 FAIL / 8 INFO / 3 STATIC, 1 poke counterfactual at 10,509,314 steps, not truncated), `probe_r36_dispatch_entry.py` (15 PASS / 0 FAIL / 7 INFO / 2 STATIC, 0 new QEMU runs, replay of R31 repro_base), `probe_r36_proto4184a.py` (5 PASS / 0 FAIL / 68 INFO / 4 STATIC, 0 new QEMU runs, replay of R31 artifact); reports `results/analysis/r36_*.md` (183 topic reports plus README); `audit_assertions.py` 193 probes 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` 71/71 (`gate_r36.log`). Key results: **correction to R35-A** — the reglog parser was off by one (`ps` was taken as r0); after the fix the guard `0x1A1B98` effective address is `r13+r10` = `0x8424` with byte `0x01` (`0x84A1` is only a poke side effect); the slot `0x3F040` dispatch routine is the vec 0x19 ISR stub at `0x080B78` (A-side TBR reverse slot `0x000FFF98`, `0x080B94 call @R0`), with vec 0x19 accepted 1139 times in repro_base and 0 in natural_long; the proto `0x4184A` window has no static reload-to-1 site (only `0x0ACE5E` clear and `0x0AD360` increment) and the high byte stays 00 throughout repro_base. See the Round 36 addendum in `KNOWN_ISSUES.md`.

## Round 37 (2026-12-25)

Three narrowed single-question tracks (no C/H changes, no rebuild): new probes `probe_r37_aux_guard_writer.py` (5 PASS / 0 FAIL / 8 INFO / 5 STATIC, 1 read-only natural-boot sample at 10,826,069 steps, not truncated), `probe_r37_vec19_stub.py` (6 PASS / 0 FAIL / 9 INFO / 0 STATIC, 1 repro_base-formula diagnostic run at 14,999,941 steps, not truncated), `probe_r37_proto_window_fullwatch.py` (6 PASS / 0 FAIL / 105 INFO / 3 STATIC, R31 artifact replay plus 1 full-window watch run at 14,998,768 steps, not truncated); reports `results/analysis/r37_*.md` (186 topic reports plus README); `audit_assertions.py` 196 probes 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` 71/71 (`gate_r37.log`). Key results: in the natural-boot case the guard byte `0x8424` is `0x00` (the `0x01` in R36-A's poke case is a stimulus artifact); direct-immediate-base write sites covering `0x8424` are 0 in both A and B, and the fixed-address writer that sets it to 1 is still unlocated; within 15M steps the vec 0x19 stub `0x080B78` and `0x080B94 call @R0` are not reached (vec 0x19 accepted 0, RLT50 arms/fires=0, slot `0x3F040`=0, stopped before first-pass gate1 at 15,107,153); R36-C's anomalous records are corrected as genuine tail writes of the same repro_base run (gated by `trace_limit=40,000,000`, not a stitching bug), and the full-window watch run hits `0x41849`<-`0x0ACFF4`=02, `0x4184E`<-`0x0ACE44`=02, `0x4184F`<-`0x0ACF2A`=06 for the first time. See the Round 37 addendum in `KNOWN_ISSUES.md`.

## Round 38 (2026-12-26)

Three narrowed single-question tracks (no C/H changes, no rebuild): new probes `probe_r38_vec19_closure.py` (6 PASS / 0 FAIL / 10 INFO / 0 STATIC, 1 controlled run at 14,999,981 steps, not truncated, `inject-vec 0x19` @step 1,500,000 plus slot `0x3F040` preset to 0x0AD430 as diagnostic counterfactual), `probe_r38_proto_byte06.py` (12 PASS / 0 FAIL / 14 INFO / 8 STATIC, pure static plus R37-C artifact replay, 0 new QEMU runs), `probe_r38_aux_row_layout.py` (11 PASS / 0 FAIL / 1 INFO / 7 STATIC, pure static, 0 new QEMU runs); reports `results/analysis/r38_*.md` (189 topic reports plus README); `audit_assertions.py` 199 probes 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` 71/71 (`gate_r38.log`). Key results: the dispatch chain is closed dynamically — `0x080B78` -> slot `0x3F040=0x0AD430` -> `0x080B94 call @R0` -> `0x0AD430` -> `0x0AD442 borl #0xC R8` (bitmap `0x41A56` bit8) -> `0x0AD4CA ret` -> `0x080BA4 reti` (injection/preset are diagnostic-stimulus bounded); at `0x0ACF2A` r10 comes from `0x0ACEF8 ldi r10=0x4184E` plus `0x0ACF28 ldi r13=1`, giving EA `0x4184F`, and the written `06` is loaded at runtime by `0x0ACF26 ldub r0,[r4]` with r4=`0x3F5CD`; the aux row base is `0x8400+orig_r4*0x50` with the row index taken from entry r9 (not r3), and direct write sites covering `0x8424` and the three neighbours are 0 in both A and B. See the Round 38 addendum in `KNOWN_ISSUES.md`.

## Round 39 (2026-12-26)

Three narrowed single-question tracks (no C/H changes, no rebuild, 0 new QEMU runs; source reading plus firmware static analysis plus existing-artifact replay): new probes `probe_r39_vec19_source.py` (7 PASS / 0 FAIL / 20 INFO / 6 STATIC), `probe_r39_byte06_src.py` (11 PASS / 0 FAIL / 15 INFO / 10 STATIC), `probe_r39_aux_fields_rw.py` (11 PASS / 0 FAIL / 1 INFO / 5 STATIC); reports `results/analysis/r39_*.md` (192 topic reports plus README); `audit_assertions.py` 202 probes 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` 71/71 (`gate_r39.log`). Key results: among the 18 `fr_request_irq` call sites in `hw/fr`, the only one that raises vec 0x19 by default is the minimal RLT50 stand-in (`nikon_d300.c` callback line 441, default vec 0x19 lvl 0x10, `D300_A_RLT50` off by default); the other 17 all target other vectors and no call site passes literal 0x19 directly, so the silicon-level peripheral identity cannot be closed; `0x3F5CD` belongs to a runtime low-RAM structure and `06` is the payload-length byte of the cmd 0x20 variable-length frame, with `0x4184F` the length field of the TX descriptor; the aux-row fill writer block `0x1A3C6A..0x1A3CA2` is recovered statically — `0x1A3C8E` writes `row+0x25=0x30` and `0x1A3C96` writes `row+0x26=0x20` (not dynamically closed). See the Round 39 addendum in `KNOWN_ISSUES.md`.

## Round 40 (2026-12-26)

Three narrowed single-question tracks (no C/H changes, no rebuild): new probes `probe_r40_3f5cd_writer.py` (9 PASS / 0 FAIL / 35 INFO / 8 STATIC, 1 controlled run at 14,998,761 steps, not truncated, stopped by a 3s duration, watching `0x3F5CD`), `probe_r40_8423_writer.py` (9 PASS / 0 FAIL / 2 INFO / 6 STATIC, pure static, 0 new QEMU runs), `probe_r40_slot3f040_vals.py` (13 PASS / 0 FAIL / 12 INFO / 6 STATIC, pure static plus replay, 0 new QEMU runs); reports `results/analysis/r40_*.md` (195 topic reports plus README); `audit_assertions.py` 205 probes 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` 71/71 (`gate_r40.log`). Key results: `0x3F5CD` has 15 recoverable writers (10 write immediates 1/2/3, 5 non-immediate candidates) and the run showed no value-changing write, so the writer of `06` is still open; `0x8423=0x98` has no recoverable fixed write site (A=0/B=0), and the fill block's only statically recovered caller is `0x1A221E call:d @r12` (loader `0x1A2218 ldi:32 r12=0x1A3C6C`, skipped when `r10!=0`), with no direct natural-entry evidence; slot `0x3F040` has no fourth writer and both `0x0AD4F4` and `0x0ACAFE` register through `0xAD67C`, with the R38 replay showing R0=`0xAD430`x1, `0xAD4F4`x1, `0xACAFE`x30. See the Round 40 addendum in `KNOWN_ISSUES.md`.

## Round 41 (2026-12-26)

Three narrowed single-question tracks (no C/H changes, no rebuild; R41-A 0 new QEMU runs, R41-B/C 1 QEMU run each): new probes `probe_r41_3f5cd_candidates.py` (18 PASS / 0 FAIL / 18 INFO / 13 STATIC, static plus existing-artifact replay), `probe_r41_1a221e_trigger.py` (7 PASS / 0 FAIL / 9 INFO / 4 STATIC, one natural-boot run of 11,042,134 steps, not truncated), `probe_r41_slot3f040_watch.py` (6 PASS / 0 FAIL / 13 INFO / 2 STATIC, one controlled watch run of 14,999,919 steps, not truncated); reports `results/analysis/r41_*.md` (198 topic reports plus README); `audit_assertions.py` 208 probes 0 FAIL / 75 existing WARN; clean-environment `gate_all.sh` 71/71 (`gate_r41.log`). Key results: the five non-immediate candidates for `0x3F5CD=06` are all `stb` (3 loaded from the `0x3F4C8` payload buffer, 1 read-modify-write, 1 computed) and have no static or direct-call intersection with the TX reader chain; no dynamic hit in existing artifacts, so the writer of `06` remains open; the fill-block natural trigger is now dynamically closed — the frame at `0x1A1E80` runs once, r10=0 at `0x1A2214` falls through to `0x1A221E call:d @r12` → `0x1A3C6C`, and the guards plus `0x1A3C8E`/`0x1A3C96` each hit once, leaving `0x8423=0x98 / 0x8425=0x30 / 0x8426=0x20` after boot; per-write watch attribution for slot `0x3F040` shows W1 `0x0AD69C` 317 hits, W2 `0x0AD6EA` 2 hits and W3 `0x0AD6FE` 0 hits, with the sequence preset `0xAD430` → clear → `0xAD4F4` → clear → `0xACAFE` repeatedly re-registered, final value `0xACAFE`, `0xAD4F4` entry=1 and `0xACAFE` entry=316, and the only fourth candidate is the early-boot same-value zeroing at `0x080516` (old=new=0). See the Round 41 addendum in `KNOWN_ISSUES.md`.

## Round 42 (2026-12-26)

Three narrowed single-question tracks (no C/H changes, no rebuild; all three 0 new QEMU runs, static plus existing-artifact replay): new probes `probe_r42_a_ipc.py` (29 PASS / 0 FAIL / 2 INFO / 9 STATIC), `probe_r42_b_1a2d82.py` (8 PASS / 0 FAIL / 6 INFO / 3 STATIC), `probe_r42_c_gate5ab0.py` (25 PASS / 0 FAIL / 7 INFO / 6 STATIC); see [`results/analysis/r42_a_ipc.md`](results/analysis/r42_a_ipc.md), [`r42_b_1a2d82.md`](results/analysis/r42_b_1a2d82.md), [`r42_c_gate5ab0.md`](results/analysis/r42_c_gate5ab0.md). R42-A decoded descriptor table `0x0E3C5C` (AR→`0x089E6E`, AU→`0x089F0A`) and slot `0x3F048` / vec `0x1B` trampoline `0x080BD4`→`0x089CF2`, confirming `0x08AEB0←0x08AE78←0x08AE2C`; dispatch entry is statically closed, but the actual trigger for the three candidates writing `06` remains OPEN. R42-B statically closed `0x1A2D82` (row base `0x8400+ch*0x50`, reads `entry+0x3E` / reads-writes `entry+0x28`, r4==0 lets the fill block run); a B-side cross-width store census found no writer covering `0x8423`. R42-C statically closed gate5AB0 bit0 setting to the two stations `0x1204AC`/`0x14E6E2` called from task 2 entry `0x1200AC` (plus candidate `0x21ABC4` / clear site `0x21AB9A`), correcting that `0x1706C4` tests bit0. Verification: `audit_assertions.py` **211 probes 0 FAIL / 75 existing WARN**; clean `gate_all.sh` **70/71** (sole failure PARITY `Flash long-busy timing` LB2 virtual-time window jitter; isolated clean rerun of `probe_flash_longbusy.py` passed **13/13** with `done=(6164,92)`), recorded as-is in `gate_r42.log` and to be re-run next round.

## Round 43 (2026-12-26)

Three narrowed static questions on the same probe (no C/H changes, no rebuild, **0 new QEMU runs**, static plus existing-artifact replay): new probe `probe_r43_triple_static.py` (**18 PASS / 0 FAIL / 3 INFO / 3 STATIC**), report [`results/analysis/r43_triple_static.md`](results/analysis/r43_triple_static.md). R43-A decodes all 12 entries of the A-side second descriptor table `0x0E3E30` (MA/MB/MC/MD/MI/MO share handler `0x08AE2C`; SS/QQ/UQ/US/UU/qa point to `0x08B036..0x08B100`), and a literal census shows zero 4-byte literal references to the table base, `0x08AEB0`, `0x08AEB4` or `0x08AE78` in the A image (the six `0x08AE2C` hits are the table's own ptr fields), so the table reader and the `0x08AEB4` entry remain OPEN. R43-B: `0x9F58F4A4` has exactly one literal reference (`0x14E624 ldi:32`, inside function `0x14E622`, same function as the R42-C read site `0x14E6C6 ldub`); `0x50000104` has five literal references, all `ldi:32`: `0x40248` is followed by `ldi:8 #0x7F` + `stb` (early write candidate, operand semantics unconfirmed) and four conditional reads (`0x1204A6`/`0x1751FE btstl u4=2`, `0x17ABA2`/`0x17AC2E btsth u4=4`). R43-C disassembles `0x0ACAFE..0x0ACB2E` (24 instructions, matching the R41-C `pcs_hit`), finding two `int #0x40` traps (`0x0ACB16` with `r12=0xEC, r5=8`; `0x0ACB2C` with `r4=8, r5=0, r12=0xE9=sys_sta_tsk(8,0)`), and replays the R41-C controlled watch artifact confirming both trap PCs were hit — yet Task 8 TCB remains all-zero in natural boots and the reason stays OPEN. Verification: `audit_assertions.py` **212 probes 0 FAIL / 75 existing WARN**; clean `gate_all.sh` **71/71 all green (0 SKIP, 0 FAIL)** (`gate_r43.log`, `GATE_EXIT=0`).

## Round 44 (2026-12-26)

Three narrowed single-question tracks (no C/H changes, no rebuild; R44-A one B natural-boot QEMU run, R44-B/C pure static, 0 new QEMU runs): new probes `probe_r44_a_bdyn.py` (7 PASS / 0 FAIL / 5 INFO / 2 STATIC; one natural boot of 10,855,765 steps, not truncated, tick=800) and `probe_r44_bc_static.py` (24 PASS / 0 FAIL / 1 INFO / 4 STATIC); reports [`results/analysis/r44_a_bdyn.md`](results/analysis/r44_a_bdyn.md) and [`r44_bc_static.md`](results/analysis/r44_bc_static.md). R44-A: `0x40250 stb` hits once (step 166, r0=0x50000104, r1=0x7F; end readback `0x7F` with `gpio 0x7000000A=0x0A`); `0x1204A6 btstl u4=2` hits once with bit1=1, so `0x1204AC` is skipped (0 hits); `0x14E6E2 borl #1` hits once because `u8[0x9F58F4A4]=1`; the `0x9F58F4A4` watch logs two writes — same-value zero init at `0x40384`, and `0x14E6B4` writing `00→01` inside function `0x14E622` after `ldi:8 #1`; `0x1751FE` hits once while `0x17ABA2/0x17AC2E` hit 0. R44-B: `0x0E3E30` is entry 39 of the contiguous 51-entry descriptor table starting at `0x0E3C5C` (`0x0E3E30=0x0E3C5C+39×12`; MA..MO→`0x08AE2C`, SS..qa→`0x08B036..0x08B100`), both readers `0x0898AA`/`0x089AD2` use `ldi:20 0x0E3C5C` as base, and all five `0x08AE2C` call sites are followed by `call/call:d @r12`. R44-C: A-side vec 0x40 slot `0xFFEFC`→`0x0FE3C0`, svc table base `0x0FE3B8`, 0xE9→`0x0FEA38` (sys_sta_tsk), 0xEC→`0x0FEC28` (sys_ref_tsk), 0xE8→`0x0FEC08` (sys_get_tid), default stubs `0x0FE3B8/0x0FE3BC=ret:d`; `0x0FEA38`/`0x0FEC28` are instruction-level isomorphic to B `0x414C8`/`0x417EC` (constants A `0x45980/0x459F1` ↔ B `0x68000000/0x68000131`). See the Round 44 addendum in `KNOWN_ISSUES.md`.
