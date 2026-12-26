# Tool inventory (`qemu-fr/tools/`)

> Full reference tables moved out of the root [`README.en.md`](../../README.en.md) ("Tool inventory"); the master acceptance entry point is [`gate_all.sh`](../tools/gate_all.sh).

## Build and basic acceptance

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

## Semantic diff and coverage ledger

| Tool | Purpose |
| --- | --- |
| `coverage_ledger.py` | Aggregate golden execution and differential-test coverage (currently **168/168**) |
| `insn_diff.py` / `insn_diff.sh` / `insn_diff_negctl.sh` | Single-instruction diff (covers **82/111** firmware-unexecuted instructions, 82 × 32 = **2,624 groups** field-exact) and negative controls |
| `branch_diff.py` / `ctrl4_diff.py` / `cop_diff.py` | Conditional branch (**320/320 groups**, 21/21 instructions), four control-flow instructions (`jmpd/callr/callrd/inte`, 64/64 groups), four coprocessor instructions (32/32 groups) diffs |
| `div_semantics_test.py` / `oracle_sem_test.py` / `oracle_infra_test.py` | Division host test (12,006 groups), manual semantic directed test (341/341), Oracle machine/device-layer directed test (108/108) |
| `audit_assertions.py` / `audit_assertions_selftest.py` / `audit_boundaries.py` | AST static scan for tautological/fake-evidence conditions plus broad-except WARN (currently `qemu-fr/tools` **221 `.py` probes PASS, 75 existing WARN**); negative-control self-test 13 bad/7 good samples; `audit_boundaries.py` inventories `D300_*` device variables and cross-checks docs (currently `device_vars=180`, `undocumented_device=31`, observation mode, `--strict` fails) |
| `hw_edge_test.py` / `disp_regs_diff.py` | hw device boundary and probe safety (23 items), `d300_disp` register micro-diff (13/13) |

## Display and Web console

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

## Peripheral, firmware-upgrade and key probes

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
| `probe_r17_task1_resume.py` | R17 40M-trace long-window control groups (`af_off`/`af_on`): **24 PASS / 0 FAIL / 32 INFO**; evidence and report in [`r17_task1_resume.md`](../../results/analysis/r17_task1_resume.md) |
| `probe_r18_task1_xfer.py` | R18 three control groups (base/xfer524/xfer_both): **22 PASS / 0 FAIL / 82 INFO**; after `D300_A_XFER524/534` release, Task1 enters `0x0CA8F2/0x0CAABC` loop, Task8 TCB still all 0; see [`r18_task1_xfer.md`](../../results/analysis/r18_task1_xfer.md) |
| `probe_r18_flag4_source.py` | R18 Task6 flag4/vec 0x11/0x25 three-group recheck (base×2 + xfer_on): **44 PASS / 0 FAIL / 38 INFO**, all 40M traces complete, zero hits unchanged; see [`r18_flag4_source.md`](../../results/analysis/r18_flag4_source.md) |
| `probe_r18_key_flag12.py` | R18 key-chain natural-boot baseline (idle/press): **23 PASS / 0 FAIL / 120 INFO**, T7 enters `0x175270` wait, flag12 bitmap `0x1`, T19/T22 dormant; see [`r18_key_flag12.md`](../../results/analysis/r18_key_flag12.md) |
| `probe_r18_aux_dma.py` | R18 auxiliary DMA three-scenario recheck: **8 PASS / 0 FAIL / 21 INFO**, natural trigger still 0 hits; see [`r18_aux_dma.md`](../../results/analysis/r18_aux_dma.md) |
| `probe_r19_task1_after534.py` | R19 Task1 post-0x534 three-group control (base/xfer524/xfer_both, limit 80M): **21 PASS / 0 FAIL / 119 INFO**; locates new wait `wai_flg(9,0xE000,2)`@`0x0815C6` and three `0xE000`-bit writers, Task8 TCB still all 0; see [`r19_task1_after534.md`](../../results/analysis/r19_task1_after534.md) |
| `probe_r19_key_flag12_src.py` | R19 key-chain static full table + long window (idle/press): **22 PASS / 0 FAIL / 178 INFO**; 24 `set_flg(12)` sites / no flag12 set inside ISRs, two runs with 0 hits, flag12 remains `0x1`; see [`r19_key_flag12_src.md`](../../results/analysis/r19_key_flag12_src.md) |
| `probe_r19_flag4_560.py` | R19 Task6 `[0x560]`/vec 0x11/0x25 six control groups: **71 PASS / 0 FAIL / 58 INFO**; `[0x560]` bit3 has no firmware/model writer, low 4K has no IO overlay, model has no vec 0x11/0x25 request source; see [`r19_flag4_560.md`](../../results/analysis/r19_flag4_560.md) |
| `probe_r19_aux_desc.py` | R19 auxiliary DMA descriptor/command-word static decode + three-scenario observation: **6 PASS / 0 FAIL / 13 INFO**; field offsets/source classes tabulated, `0x4000`=GO/`0x8000`=arm, semantic role unresolved, natural trigger still 0 hits; see [`r19_aux_desc.md`](../../results/analysis/r19_aux_desc.md) |
| `probe_r20_task1_flag9.py` | R20 A-side `0x3F15C` handler-table/dispatcher closure (base/xfer_both, limit 80M): **23 PASS / 0 FAIL / 89 INFO**; table filled 20 entries by `0x0AD144`, sole dispatcher `0x0AD112` only called from Task8 entry, `0x0825xx` writer attribution, Task8 TCB still all 0; see [`r20_task1_flag9.md`](../../results/analysis/r20_task1_flag9.md) |
| `probe_r20_flag4_560.py` | R20 Task6 `[0x560]` cluster static semantics + four groups (base/xfer_on + 2 STUB diagnostics): **60 PASS / 0 FAIL / 36 INFO**; 0x560 cluster writer/vec 0x11/0x25 slot dispatch recheck, bit3 has no firmware setter, gap bits have no bypass path; see [`r20_flag4_560.md`](../../results/analysis/r20_flag4_560.md) |
| `probe_r20_key_flag12.py` | R20 B-side GP command-frame receive-chain static decode + four runs (idle/press/stub_frame/stub_byte): **42 PASS / 0 FAIL / 260 INFO**; receive chain and command table confirmed, existing model has no GP command-frame entry, breakpoint vec 0x37/0x38/semaphore/`A106B`; see [`r20_key_flag12.md`](../../results/analysis/r20_key_flag12.md) |
| `probe_r20_aux_desc2.py` | R20 auxiliary DMA descriptor writer/gate/attribution recheck + three scenarios: **8 PASS / 0 FAIL / 23 INFO**; aux3 caller `0x158FE4` in callback table `0x1C46C4`, `0x04` bit=frame slot bit24, buffer/watch/vec27 still 0; see [`r20_aux_desc2.md`](../../results/analysis/r20_aux_desc2.md) |
| `probe_r22_task8_create.py` | R22-A A-side Task8 creation chain (base/xfer_both): **22 PASS / 0 FAIL / 8 INFO**; task descriptor table `0xFE010`, record `0xFE0D4`, real TCB `0x45B30` (`0x4699C` is stack block), callback slots prefilled and `0x41A56` bit6/7 gates; see [`r22_task8_create.md`](../../results/analysis/r22_task8_create.md) |
| `probe_r22_key_flag12.py` | R22-B T7 tid8 activation chain/EE68/A106B=2/vec 0x37-0x38 (static + WSL idle read-only): **23 PASS / 0 FAIL / 23 INFO + 2 STATIC**; sole `sta_tsk(8)`@`0x170866`, EE68 conditional write `0x1706D2` (gate `0x9F595AB0` bit1), idle snapshot tid8 `0x10` + all 0, `0x40070000` device gap; see [`r22_key_flag12.md`](../../results/analysis/r22_key_flag12.md) |
| `probe_r22_flag4_560.py` | R22-C Task6 low-4K port/`0x560` cluster peripheral identity recheck (base/xfer_on): **27 PASS / 0 FAIL / 18 INFO**; oracle lacks low-4K device, model lacks vec 0x11/0x12/0x25/0x26 request source, 66/66 sites agree, insufficient evidence so no model added; see [`r22_flag4_560.md`](../../results/analysis/r22_flag4_560.md) |
| `probe_r23_dev700.py` | R23-B B-side `0x40070000` device (vec 0x37/0x38) default-off minimal model: **20 PASS / 0 FAIL / 48 INFO + 1 STATIC**; static 29 sites + 19-entry init table, default-off matches R22-B bit-for-bit, `D300_B_DEV700=1` window/readback agree but idle `0x4F` bit1=0 so no busy-bit trigger; see [`r23_dev700.md`](../../results/analysis/r23_dev700.md) |
| `probe_r23_a_task8_trigger.py` | R23-A A-side Task8 trigger channel and low-4K ports: **36 PASS / 0 FAIL / 11 INFO**; vec 0x13/0x14/0x19/0x1A have no raise source, `0x41A56` 16-bit word (idle `0x00/0x20`), port RMW masks and 0x57 compare constant, base/xfer_both 19.998M steps; see [`r23_a_task8_trigger.md`](../../results/analysis/r23_a_task8_trigger.md) |
| `probe_r23_a106b.py` | R23-C A106B=2 writer full taint: **12 PASS / 0 FAIL / 33 INFO + 6 STATIC**; writers only 0/1/0 (including `0x170A52` clear), two gates `0x168092`/`0x1961F6` and enum semantics decoded, idle and cf_populated_rw both complete, value 2 never appears; see [`r23_a106b.md`](../../results/analysis/r23_a106b.md) |
| `probe_r24_rlt50.py` | R24 A-side `0x0050..0x0057` RLT50 default-off model validation: **71 PASS / 0 FAIL / 22 INFO**; default off 0 RLT50 log lines, Task8 still `0x10`; RLT50 alone cycles 157 arm/156 fire/vec 0x19 accepted 156, `TMCSR` TRG self-clear `0x0A`; RLT50+TICK2 observes at `0x0ACE84` `0x45980=0x45B30`, TCB+8 `0x10→0`, SP `0x4699C`, final stack 29/64 non-zero; after UART3 frame `wup8=3/ret8=1`, flag9 `0x00048704`, `0x08231A/0x0815C8/0x0815E0/0x081622` each 1 hit; see [`r24_rlt50.md`](../../results/analysis/r24_rlt50.md) |
| `probe_r25_task8_dispatch.py` | R25-A A-side Task8 dispatch blocker after wakeup returns to `0x0ACC72`: **21 PASS / 0 FAIL / 19 INFO**; two `btstl #8` test `[0x41A56]` bit3=1 → path_b `0x0ACD58` → second sleep, `0x0AD030/0x0AD112/0x082572` all 0; command table `0xE6908`/handler table `0x3F15C` and frame header `0x41A66..68` have no writer; three traces 35.3–40.0M steps complete; see [`r25_task8_dispatch.md`](../../results/analysis/r25_task8_dispatch.md) |
| `probe_r25_dev700_chain.py` | R25-B B-side `0x40070000` (vec 0x37/0x38) interrupt→ISR→tid8 chain blocker: **31 PASS / 0 FAIL / 122 INFO + 1 STATIC**; helper `0x404A2 btstl #2 [0x4F]` exits early when bit1=1, direct writers and 9 polling sites located; natural baseline 14,997,492 steps all 0; after diagnostic vec 0x37/0x38 injection ISR/helper/ISR chain hit but `0x170672`/tid8/GP loop all 0, TCB still `0x10`, EE68=0, `0x4F` bit1=0; see [`r25_dev700_chain.md`](../../results/analysis/r25_dev700_chain.md) |
| `probe_r25_cross_model.py` | R25-C cross-model peripheral static comparison: **23 PASS / 0 FAIL / 14 INFO**; 5 B modules `0x40070000` helper/init table isomorphism confirmed (D3X 4 initial-value differences); 4 A modules RLT50 constants `0x04E1/0x1869/0x61A7/0xC34F` isomorphic; `0x560` cluster sites 11/18/8 candidate-grade corroboration; D700 A decode misaligned; see [`r25_cross_model.md`](../../results/analysis/r25_cross_model.md) |
| `probe_r27_task8_cmd1.py` | R27-A A-side Task8 cmd1 dispatch index and frame-header source: **42 PASS / 0 FAIL / 55 INFO**; index formula `[0x41A5E]`×12→`0xE6908`→b3×4→`0x3F15C` (cmd1=`0x082572`), `0x41A66..68=FE 00 00` byte-copied by `0x0AD700` from RX buffer `0x41952`, failure `0x0825BE→0x0825C4 set_flg(9,0x4000)`/success `0x0825BA set_flg(9,0x2000)` (correcting R26 `0x0825BC`); 10 traces 36.0–40.0M steps complete; see [`r27_task8_cmd1.md`](../../results/analysis/r27_task8_cmd1.md) |
| `probe_r27_flag9_8000.py` | R27-C flag9 `0x8000` counter callback chain: **13 PASS / 0 FAIL / 24 INFO**; counter `0x417F8=8`, sole decrement `0x0822D8`, zero → slot `0x0822F2`→`0x08231A set_flg(9,0x8000)`; long window reproduces zeroing, flag9=`0x00048704`, Task1 `ret_e000=1`; five traces 22.7–40.0M steps complete; see [`r27_flag9_8000.md`](../../results/analysis/r27_flag9_8000.md) |
| `probe_r27_dev700_upstream.py` | R27-B B-side DEV700 upstream and `D300_B_STAT6500` observation: **45 PASS / 0 FAIL / 510 INFO + 16 STATIC**; dispatcher census still unlocated, `watch 0x4F` equivalence control passed, restore writers `0x404A8/0x4047A`; open-window compare state word `0x9F59EF70`, poke+inject hits `0x172D12/0x172ECA` but downstream not dispatched, ==3 not triggered; see [`r27_dev700_upstream.md`](../../results/analysis/r27_dev700_upstream.md) |

> Earlier per-round probes (`probe_r3_*`–`probe_r12_*`, and historical peripheral/key/auxiliary scripts other than `probe_ctr5c_ipc.py`) remain in `qemu-fr/tools/`; their purposes, assertion counts and results are in [`docs/progress-log.md`](../../docs/progress-log.md) and the topic reports.

