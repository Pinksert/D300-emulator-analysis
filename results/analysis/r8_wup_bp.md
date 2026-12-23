# R8：断点确认 vec 0x23 ISR→回调槽 `0x3F074`→`wup_tsk(5)@0xA6960`，Task5 被唤醒后仍不到 `set_flg(3)`

- 基线：Round 7（commit `7656ca4`）；固件 `data/A3000111.bin`；动态复用 WSL 既有 `/home/poohfch/qemu/build-fr/qemu-system-fr`，未改模型/未重编译。
- 探针：`qemu-fr/tools/probe_r8_wup_bp.py`（**9 PASS 0 FAIL 2 INFO**，gdbstub Z0 断点）；产物 `results/analysis/artifacts/r8_wup_bp/`。

## 1. 结论先行（含对 R7 推测的修正）

1. **断点实证链**：`D300_A_UART1=1 D300_A_UART1_IRQ=1` + 注入 9 字节后，Z0 断点顺序命中 **`0x080D8A`（vec 0x23 ISR）→ `0x0A6960`（`wup_tsk(5)` 系统调用站点）**。
2. **修正 R7 槽值观察**：在 `0x080D8A` 停点时 `0x3F074 = 0x000A6938`（不是 R7 采样到的 `0x000A687A`——那是 Task5 被唤醒后重新注册的值）。`0x0A6938` 处理函数无前置条件分支，顺序执行写 `0x3FF98` 并在 `0x0A6960` 调 `wup_tsk(5)`。**R7 关于「槽指向 0xA687A 且被 `0xA6892 btstl` 挡住」的猜测不是本次 UART1 IRQ 的实际路径，已撤回。**
3. **Task5 确实被唤醒，但仍走不到 `set_flg(3)`**：唤醒返回点 `0x0A6812 → 0x0A64C8`；该处 `btstl` 检查 `0x3FF98` bit0（运行时最终 `0x3FF98=0xAA`，bit0=0）并返回/回环；之后 Task5 重新注册回调槽（最终 `0x3F074=0x000A687A`）并再次进入等待。`set_flg(3)` 两站点 `0x0A63AC/0x0A63E2` 未命中，`0x45C60` 仍 0。
4. **终态（唤醒 1s 后采样）**：Task5 TCB `0x45AAC`=`00045990 … 00010004 …`（WAITING，`0x00010004`）；Task1 `0x459FC` WAITING 等 `0x2000`；Task6 `0x45AD8` WAITING 等 `0x780`；flag4 位模式 0；PC=`0xFE510` idle。
5. **状态区观察**：`0x3FF98=0xAA`、`0x3FF99=0x20`（bit5）；R7 候选「`0x3FF99` bit7」未在本次出现。下一步应追 `0x3FF98` 各位语义及 `0xA64C8` 分支条件，而不是继续假设 bit7。
6. **Task6 上游**：覆盖 `0x780` 的 `set_flg(4)` 八站点仍 zero-hit，本轮无新变化；`wup_tsk(5)` 成功但未解锁 Task5→set_flg(3)，也未触发 flag4。

## 2. 关键证据

| 项 | 值 |
|---|---|
| ISR 断点 | `0x080D8A` 命中；此时 `0x3F074=0x000A6938` |
| wup 断点 | `0x0A6960` 命中（`wup_tsk(5)`，svc 0xD9） |
| 处理函数 | `0x0A6938`：写 `0x3FF98` 相关字节后无条件 `wup_tsk(5)` |
| 唤醒返回 | `0x0A6812 → 0x0A64C8`；`0xA64C8 btstl` 测 `0x3FF98` bit0；最终 `0x3FF98=0xAA`（bit0=0） |
| 终态 | flag3 `0x45C60=0`；flag4 `0x45C70=0`；T1 wait `0x2000`；T6 wait `0x780`；T5 WAITING；PC `0xFE510` |
| 探针结果 | `PASS=9 FAIL=0 INFO=2` |

## 3. 复现

```bash
cd qemu-fr && python3 tools/probe_r8_wup_bp.py
```

## 4. 未闭环与下一步

1. 追 `0x3FF98`（最终 `0xAA`）各 bit 的写入者/语义，以及 `0xA64C8` 处 `btstl bit0` 之后的两个分支（`0xA64CC call` / `0xA64E8 ret`）在正常完成事件下应满足哪条。
2. 确认 `wup_tsk(5)` 之后 Task5 是「正常完成但结果分支走错」还是「UART1 RX 事件类型不匹配导致的早醒」；需要找真正置位 `0x3FF98` bit0 的完成源（可能与 Task6 flag4 0x780 同源）。
3. Task6 `set_flg(4)` 八站点（`0xA9474/0xA953E/0xA93A6/0xA9612/0xA9636/0xA9652/0xA93FA/0xA9444`）调用者/同表回调槽继续追。
4. A 侧 vec 0x13/14/19/1A 回调槽、T7 flag12→T19/T22、辅助 DMA 观测回填、SER50 边界维持 R5/R6/R7 实证口径。