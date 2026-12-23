# r5_ser50_bit3 证据目录

- `isr_disasm_12D710_12D8C0.txt`：vec 0x1E ISR `0x12D710` / vec 0x1F ISR `0x12D7E6`
  长度感知静态反汇编（固件 `data/B3000111.bin`，基址 `0x40000`）。
- `results.json`：Windows WSL 本地既有 `build-fr/qemu-system-fr` 实跑生成（默认 `EDGE_MS=151`）：
  A 负对照无受理；C bit4→vec 0x1E 受理、ISR `0x12D710`、`C61C=0x08`；D bit5→vec 0x1F 受理、
  ISR `0x12D7E6`、`C61C=0x04`；9 PASS 0 FAIL。
- 运行期日志：`A_negcontrol.log` / `C_bit4_edge.log` / `D_bit5_edge.log`（含 `.log.err`）。
- 复跑：`QEMU=<qemu-system-fr 路径> python3 qemu-fr/tools/probe_r5_ser50_bit3.py`；
  注意保持 `EDGE_MS` 避开 `D300_TIMER_MS` 的 tick 整点（默认 151 而非 150），否则同级 tick
  抢占会造成偶发假阴性（详见 `results/analysis/r5_ser50_bit3.md` §2.3）。