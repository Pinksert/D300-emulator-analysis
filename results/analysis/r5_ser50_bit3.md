# R5：SER50 0x104 bit4 → vec 0x1E → C61C bit3 校准确认（原「未锁存」不成立）

**日期**：2026-12-23。**环境**：本地 Windows WSL，既有 `/home/poohfch/qemu/build-fr/qemu-system-fr`（bb326f7 状态）。
**改动**：仅新增/修正探针 `qemu-fr/tools/probe_r5_ser50_bit3.py` 与本报告、artifacts；**未改 `d300_ser50.c/.h` 等任何模型源码**。
**固件**：`data/B3000111.bin`（B 段基址 `0x40000`，大端）。静态反汇编见 `artifacts/r5_ser50_bit3/isr_disasm_12D710_12D8C0.txt`。

---

## 0. 结论先行

1. **R4 正文「bit4 路径 C61C 仍 0x00、bit3 未置位」是笔误，已撤回**：核对 R4 归档
   `results/analysis/artifacts/r4_ser50_edge/results.json` 可见 `C_bit4_edge.gates.C61C = "0x08"`、
   `D_bit5_edge.gates.C61C = "0x04"`（两条都置位）。R4 正文把复位后/中途读数误写成了终态。
2. **R5 实跑复核（Windows WSL，既有 build-fr）**：
   - 复跑 `probe_r4_ser50_edge.py`：**15 PASS 0 FAIL**，C=`0x08`、D=`0x04`、E 复位后归 0、无残留 IRQ。
   - 新探针 `probe_r5_ser50_bit3.py`（`EDGE_MS=151` 避开 tick 网格）：**9 PASS 0 FAIL**——
     A 负对照无受理；C：vec `0x1E` 受理 1、ISR `0x12D710` 命中、终态 `STS104=0x5F`、`C61C=0x08`（bit3 置位）；
     D：vec `0x1F` 受理 1、ISR `0x12D7E6` 命中、终态 `STS104=0x6F`、`C61C=0x04`（bit2 置位）。
3. **静态两条 ISR 对称成立**（§1）：`vec 0x1E`→`0x12D710`：G1 `0x12D742 btsth #0x1,@r5`（r5=`0x50000104`，掩码 `0x10`）→ 真则 `0x12D746 borl #0x8,@r6` 置 C61C bit3；`vec 0x1F`→`0x12D7E6`：G1 `0x12D81E btsth #0x2,@r4`（掩码 `0x20`）→ 真则 `0x12D83E borl #0x4,@r8` 置 C61C bit2。模型读回/边沿层对两路对称，**无需改模型**。
4. **发现一个测量层的时序竞态（解释 R4 偶发 0x00）**：当 `D300_SER50_STS104_EDGE_MS=150` 恰好落在
   `D300_TIMER_MS=2` 的 tick 网格（150ms）上时，SER50 边沿向量（级 8）与 tick 同刻竞争；实测 D 或 C
   会出现「目标 vec 已受理、ISR 入口已命中，但 ISR 体尚未执行到锁存就被同级 tick 抢占/拖入 tick 风暴，
   采样时 C61C 仍为 0」——同一环境两次跑会分别出现 C=0 或 D=0。把 `EDGE_MS` 改为 `151`（错开整点）
   并给 20 个 tick 落盘窗口后，C/D 均稳定锁存。**这是探针刺激时刻的竞态，不是 bit3 锁存逻辑缺陷**；
   后续探针/回归请勿把 EDGE_MS 设在 tick 整点上。
5. **口径边界（保留）**：以上仍是模型内虚拟时钟 STUB 刺激（`D300_SER50_STS104_IRQ=1`），不是自然
   启动/真机事件；`set_flg(5,0x04)` 之后的 flag6 任务唤醒链未在本轮验证；`0x38/0x3A` 是 ISR 内按绝对
   地址读写的中断口（ACK/控口），不是 `0x50000104` 通道内偏移。

---

## 1. 静态拆解摘要（PARITY，完整见 artifacts 反汇编）

- `btsth #u4, @Ri`：内存位测试，掩码 `u4<<4`；`add Rj, Ri`：目标=末操作数。两处 `add r12,r5/r4` 后
  `r5/r4 = 0x50000104`。
- **vec 0x1E → 0x12D710**：序言 `r6=0x9F58C61C`；G0 `btstl #0x8,r6` 已置位走下降沿分支；
  G1 `0x12D742 btsth #0x1,@r5`（bit4=0x10）为 0 → 退出；为 1 → **`0x12D746 borl #0x8,@r6`（C61C bit3）**
  → `[0x3A]|=0x03`、`[0x38]←0xFE` → `set_flg(5,0x04)` → 次级 G2（C61C bit5+C747）→ `set_flg(6,0x4000)` 等。
- **vec 0x1F → 0x12D7E6**：`r8=0x9F58C61C`；G1 `0x12D81E btsth #0x2,@r4`（bit5=0x20）为 0 → 退出；
  为 1 且过 `0x12D822` 的 C61C bit5+C747 分流 → **`0x12D83E borl #0x4,@r8`（C61C bit2）** →
  `[0x3A]|=0x0C`、`[0x38]←0xFD`、C610 累加、`set_flg(5,0x02)`。
- 两条 ISR 锁存都只在 G1 判真后第一条写位指令；非对称点（ISR2 多一道次级分流）只会让 ISR2 更难锁存，
  不能解释 bit4 失败——实跑也证明 bit4 正常锁存。

## 2. 动态实跑（Windows WSL，build-fr）

### 2.1 `probe_r4_ser50_edge.py`（回归）

| 案例 | vec 受理 | ISR 入口 | STS104 | C61C |
|---|---|---|---|---|
| A 负对照（关边沿模型） | 0 / 0 | — | 0x3D | 0x00 |
| B 开模型无刺激 | 0 / 0 | — | 0x4F | 0x00 |
| C bit4（EDGE_BIT=0x10，150ms） | `1E`×1 | `0x12D710` | 0x5F | **0x08** |
| D bit5（EDGE_BIT=0x20，150ms） | `1F`×1 | `0x12D7E6` | 0x6F | **0x04** |
| E 复位残留（C 后 system_reset） | 复位后增量 0 | PC 回 0x40000 | bit4/5 清 0 | 0x00 |

断言 **15 PASS 0 FAIL**（证据 `artifacts/r4_ser50_edge/`）。

### 2.2 `probe_r5_ser50_bit3.py`（本探针）

- 用例：A 负对照、C bit4→vec 0x1E、D bit5→vec 0x1F；`D300_TIMER_MAX=400`、`D300_TIMER_MS=2`、
  `EDGE_MS` 默认 **151**、等 tick≥受理 tick+20 再采样。
- 结果（默认参数）：**9 PASS 0 FAIL 15 INFO**，证据 `artifacts/r5_ser50_bit3/results.json` 与 C/D `.log`：
  - C：受理 `1E`=1、`1F`=0；ISR 入口 `0x12D710`；终态 `C61C=0x08`、`STS104=0x5F`；
  - D：受理 `1F`=1、`1E`=0；ISR 入口 `0x12D7E6`；终态 `C61C=0x04`、`STS104=0x6F`；
  - A：`1E/1F` 均 0，门控 `C61C=0xC747=C610=0x00`。
- 可选断点诊断模式（`R5_SER50_BP=1`，默认关）：gdbstub `Z0` 实测可用；C 命中序列
  `0x12D710 → 0x12D742(G1) → 0x12D746(锁存)`，D 命中 `0x12D7E6 → 0x12D81E → 0x12D83E`，
  G1 时 `STS104` 读到 `0x5F`/`0x6F`（对应 bit 已为 1）。但 gdb 单步越过断点会扰动 D 路径终态
  （实测 D 终态变 0x00），故默认关闭，终态断言以无断点跑为准。

### 2.3 时序竞态复现（EDGE_MS=150）

`EDGE_MS=150` 与 `D300_TIMER_MS=2` 的第 75 个 tick 同刻：同一探针连跑可见
`C=0x08/D=0x00` 或 `C=0x00/D=0x04` 交替；日志显示被抢的一方「受理中断 vec 已打印，但紧接着
tick 0x18 受理、ISR 体尚未执行锁存」。将 EDGE_MS 设为 151 后两次运行均稳定 `C=0x08/D=0x04`。
→ R4 正文的 `C61C=0x00` 最可能来自这类早停采样/笔误组合；R4 results.json 归档值本身是对的。

## 3. 模型与口径

- **不改 `d300_ser50.c/.h`**：bit4/bit5 两路均实测锁存，没有「bit3 被挡」的证据。
- KNOWN_ISSUES §一.6：保留两条 ISR 归属与锁存结论；补充：① STUB 刺激下 C/D 均实测锁存（R4 正文
  「bit3 未置位」为笔误，已更正）；② `0x38/0x3A` 是 ISR 内绝对地址中断口，不是 `0x50000104` 偏移；
  ③ 探针/回归的 `EDGE_MS` 避开 tick 整点（如用 151 而非 150），否则同级 tick 抢占会造成假阴性。

## 4. 回归清单

| 探针 | 本轮状态 |
|---|---|
| `probe_r4_ser50_edge.py` | ✅ 15 PASS（本次实跑） |
| `probe_r5_ser50_bit3.py` | ✅ 9 PASS（本次实跑，默认 EDGE_MS=151） |
| `probe_ser50_baud_timing.py` | 本轮未复跑（留待全量闸门） |
| `probe_ctr5c_ipc.py` | 本轮未复跑（留待全量闸门） |
| `audit_assertions.py qemu-fr/tools` | 见仓库总审计结果（本探针无恒真断言） |

## 5. 证据清单

- `qemu-fr/tools/probe_r5_ser50_bit3.py`（`QEMU`/`D300_QEMU` 可覆盖；无 QEMU 退出码 2）
- `results/analysis/artifacts/r5_ser50_bit3/results.json`、`{A_negcontrol,C_bit4_edge,D_bit5_edge}.log`、
  `isr_disasm_12D710_12D8C0.txt`
- `results/analysis/artifacts/r4_ser50_edge/results.json`（原始归档，C61C=0x08/0x04）
- `results/analysis/r4_ser50_edge.md`（正文笔误处以此报告与 results.json 为准）