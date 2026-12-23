# SER50 0x50000104 bit4/bit5 边沿 → vec 0x1E/0x1F 中断模型（R4）

**日期**：2026-12-23。**范围**：只补 `qemu-fr/hw/fr/d300_ser50.c` /
`d300_ser50.h` 的边沿模型与探针 `qemu-fr/tools/probe_r4_ser50_edge.py`；未改
`KNOWN_ISSUES.md`、`README.md`、`results/analysis/README.md`、`gate_all.sh`，未
`git commit/push/checkout/reset/stash`，未跑全量 `gate_all.sh`。

**固件**：`data/B3000111.bin`（B 段基址 `0x40000`，大端；文件偏移 = VA − `0x40000`）。
**QEMU**：`/home/poohfch/qemu/build-fr/qemu-system-fr`（源码树 `/home/poohfch/qemu`，
构建目录 `build-fr`）。并行 worker 使用快照二进制 `/home/poohfch/d300work/qemu-system-fr-r3`，
不与本轮构建冲突。

**证据分级**：SPEC（系统调用表 / 寄存器约定）、PARITY（静态反汇编交叉核对）、
BASELINE（运行期快照）、STUB（模型替身 / 旋钮）、INFO（推断或未定）。

---

## 0. 结论先行

1. **边沿模型已补齐，默认关闭**：`0x50000104` bit4(`0x10`) / bit5(`0x20`) 发生
   0→1 / 1→0 边沿时，按电平向 vec `0x1E` / vec `0x1F` 调 `fr_request_irq`；下降沿
   `fr_cancel_irq`；复位清电平/挂起/计数并撤销两个向量。env 全不设时基线逐位不变
   （A 负对照、B 无刺激两案例实证）。

2. **ISR 入口已实证到**：
   - C（bit4 边沿）：vec `0x1E` 受理 **1** 次，ISR 入口 `0x12D710` 命中；vec `0x1F`
     受理 **0** 次（未误触发）。
   - D（bit5 边沿）：vec `0x1F` 受理 **1** 次，ISR 入口 `0x12D7E6` 命中；vec `0x1E`
     受理 **0** 次（未误触发）。
   - E（复位残留）：`system_reset` 后 PC 回 `0x40000`，`0x104` bit4/bit5 清 0，跟进窗口
     内 `0x1E/0x1F` 受理增量均为 **0**（无残留 IRQ 再入）。

3. **下游锁存位未闭环（INFO，不越界声称）**：本轮只实证到「边沿 → vec 受理 → ISR 入口」。
   门控字节实测：D 案例 `0x9F58C61C=0x04`（bit2 观察到置位）；C/E 案例 `C61C=0x00`，
   **bit3(`0x08`) 本轮未稳定观察到翻转**。`C61C` bit5/bit7、`0x9F58C747`、`0x9F58C610`
   等 ISR 次级判据字节仍未由器件侧写出（ROM 内无静态写点）。**不声称 flag6 已被置位、
   任务已被唤醒。**

---

## 1. 改动点

| 文件 | 改动 |
|------|------|
| `qemu-fr/hw/fr/d300_ser50.c` | 新增边沿模型常量 `SER50_STS104_BIT4/BIT5`、`SER50_EDGE_VEC_1E/1F`、`SER50_EDGE_LVL=0x08`；`ser50_edge_update()`（边沿判 0→1/1→0、请求/撤销、计数/挂起）；`ser50_edge_timer_cb()`（一次性 STUB 定时器回调）；读路径 `R_STS4` 分支用 `edge_level` 替换 bit4/bit5；`reset` 清理与两向量撤销；env 解析与定时器武装。 |
| `qemu-fr/hw/fr/d300_ser50.h` | `D300Ser50State` 新增 `edge_irq_on / edge_level / edge_bit / edge_lvl / edge_period_ns / edge_timer / edge_pend_1e / edge_pend_1f / edge_irq_count_1e / edge_irq_count_1f` 字段。 |
| `qemu-fr/tools/probe_r4_ser50_edge.py` | 五案例探针（A 负对照 / B 无刺激 / C bit4 / D bit5 / E 复位残留），受理计数、ISR 入口 PC、门控字节、EDGE 事件落盘到 `results/analysis/artifacts/r4_ser50_edge/`。 |

**未改动**：既有 vec `0x2C` 出口（`d300_ser50_post_event` / `evt_latch`）、波特率时序模型、
其它设备文件。

### 1.1 模型行为口径

- **上升沿 0→1**：对应位置位 `edge_level`，`fr_request_irq(env, vec, edge_lvl)`，
  记挂起位与请求计数。
- **下降沿 1→0**：`fr_cancel_irq(env, vec)`，清挂起位。
- **读回**：`R_STS4`（`off=0x104`）在 `edge_irq_on` 时，bit4/bit5 取自 `edge_level`，
  其余位维持 `regs` 影子 + `sts104` / `fw_dev` 既有口径。
- **复位**：`edge_level=0`、挂起位/计数清零；`edge_irq_on && env` 时撤销 vec `0x1E`/`0x1F`。
  STUB 定时器为**一次性**：回调不自我重装，reset 不 `timer_del` 也不重装；构造时武装的那一拍
  到点触发一次，复位后不再产生新边沿。

---

## 2. env 旋钮语义（默认全关）

| env | 默认 | 语义 |
|-----|------|------|
| `D300_SER50_STS104_IRQ` | 0/关 | `=1` 打开 bit4/bit5 边沿→vec `0x1E/0x1F` 模型；关时下方字段不参与读回/中断。 |
| `D300_SER50_STS104_EDGE_BIT` | 0 | 定时器翻转的位掩码：`0x10`=bit4、`0x20`=bit5；`0`=不翻转。仅保留 `0x30` 位。 |
| `D300_SER50_STS104_EDGE_MS` | 0 | 虚拟时钟翻转周期（ms）；`0`=不武装定时器。 |
| `D300_SER50_STS104_LVL` | `0x08` | vec `0x1E/0x1F` 中断级别；沿用既有 vec `0x2C` 实测可过的最大值 `0x08`（ILM 落在 0x08–0x0E）。 |

> **STUB 口径**：把 bit4/bit5 拉起的真机外部智能体（EXPEED 应答 / 前端状态线 / A↔B IPC）
> 在模型内**未建模**；本轮唯一的边沿刺激是 env 武装的 QEMU 虚拟时钟定时器，**不是自然启动
> 事件**，不得表述为自然唤醒。

### 2.1 为什么边沿只能由模型内定时器翻转（边界事实）

gdbstub / helper 对 MMIO 的写走 `address_space_write_rom`，只取访问宽度，**不回调设备
`ops->write`**；因此 poke / guest 写 `0x104` 触发不了本设备。可读路径正常回调，读回
`edge_level` 位。客户机侧无法直接翻转这两位；最小且诚实的方案是模型内定时器一次性刺激，
并在本报告标注为 STUB。

---

## 3. 实测数据表

探针 `probe_r4_ser50_edge.py`，400 tick 窗口；证据文件
`results/analysis/artifacts/r4_ser50_edge/results.json` + 各案例 `.log` / `.log.err`。

| 案例 | env 关键旋钮 | vec 受理 `1E/1F` | ISR 入口 PC | `C61C` | `C747` | `C610` | `STS104` | EDGE 事件 |
|------|--------------|------------------|-------------|--------|--------|--------|----------|-----------|
| A `A_negcontrol` | 模型关（不设 `STS104_IRQ`） | `0 / 0` | 无 | `0x00` | `0x00` | `0x00` | `0x3D` | 0 |
| B `B_no_stimulus` | `IRQ=1`，`EDGE_BIT=0`，`EDGE_MS=0` | `0 / 0` | 无 | `0x00` | `0x00` | `0x00` | `0x4F` | 0 |
| C `C_bit4_edge` | `IRQ=1`，`EDGE_BIT=0x10`，`EDGE_MS=150` | `1 / 0` | `1E → 0x12D710` | `0x00` | `0x00` | `0x00` | `0x5F` | 1 |
| D `D_bit5_edge` | `IRQ=1`，`EDGE_BIT=0x20`，`EDGE_MS=150` | `0 / 1` | `1F → 0x12D7E6` | `0x04` | `0x00` | `0x00` | `0x6F` | 1 |
| E `E_reset_residue` | 同 C（`EDGE_BIT=0x10`） | 复位前 `1 / 0`；复位后增量 `0 / 0` | `1E → 0x12D710` | `0x00` | `0x00` | `0x00` | 复位前 `0x5F` / 复位后 `0x4F` | 1 |

补充观测（INFO，非断言）：

- `STS104` 读回：C `0x5F = 0x4F | 0x10`、D `0x6F = 0x4F | 0x20`，模型电平位正确进入读回。
- E 复位后：PC=`0x40000`，`STS104 & 0x30 == 0`，`Δ1E=0 Δ1F=0`。

**探针断言**（均可被未来模型改动证伪，非恒真）：

```
PASS  C_bit4_edge 目标 vec 0x1E 受理 ≥1
PASS  C_bit4_edge 另一向量 0x1F 未被误触发
PASS  C_bit4_edge ISR 入口 0x12D710 命中
PASS  D_bit5_edge 目标 vec 0x1F 受理 ≥1
PASS  D_bit5_edge 另一向量 0x1E 未被误触发
PASS  D_bit5_edge ISR 入口 0x12D7E6 命中
PASS  E_reset_residue 复位前 vec 0x1E 已挂起
PASS  E_reset_residue system_reset 后 PC 回到 0x40000
PASS  E_reset_residue 复位后 0x104 bit4/bit5 清 0
PASS  E_reset_residue 复位后无残留 IRQ 再入（0x1E/0x1F 增量=0）
...（A/B 负对照各 1 条）
断言：PASS=15 FAIL=0  INFO=22
```

> C61C bit3/bit2 的翻转本轮**未写成可失败 check()**：`0x1F` 路径 bit2 观察到置位（`0x04`），
> `0x1E` 路径 bit3 未稳定复现，记为 INFO；不据此推断 ISR 次级判据已满足。

---

## 4. 既有回归复核（未跑全量 gate_all.sh）

| 回归探针 | 结果 |
|----------|------|
| `probe_ser50_baud_timing.py` | **8/8 PASS**（busy≥1、empty 位序/区间、帧跨度单调、应答字、位周期二分、停滞边沿、停滞计数）。 |
| `probe_ctr5c_ipc.py` | **PASS=17 FAIL=0**（STUB/SPEC/NATIVE/BYTE-STUB 全项）。 |
| `probe_r3_b_flag6.py`（基线快照对照） | **PASS=3 FAIL=0 / INFO=15**；基线 `STS104=0x3D`，`1E/1F/27` 受理均 0，未被本轮模型改动。 |

恒真断言审计：`python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` →
**PASS：105 个探针文件未发现恒真断言；58 条 WARN 待人工复核（不阻断）**，本轮新探针未被
标为 V4/W1 新增问题。

---

## 5. 边界与未闭环

1. **`0x1E` 路径 `C61C` bit3 锁存位未稳定复现**：ISR `0x12D710` 已进入，但 bit3(`0x08`)
   本轮多次快照为 `0x00`；与 `0x1F` 路径 bit2 观察到置位（`0x04`）不对称。可能原因（INFO，
   未钉死）：ISR 体内判据读取的源字节/寄存器与模型侧 `0x104` bit4 口径未对齐；或次级
   判据尚未由器件侧写出。后续需在 ISR 体分支点做寄存器级跟踪，复核反汇编位测试的寄存器
   与掩码归属（现有解码器对 `btsth/btstl` 操作数标签需留意，见 `bits.py` 掩码口径）。

2. **次级判据字节未建模**：`C61C` bit5/bit7、`0x9F58C747`、`0x9F58C610`、`0x9F58C614`
   在 ROM 内 0 静态写点（见 `r3_b_flag6.md` §3）；要让 ISR 走到 `set_flg(6,0x4000)`，
   需要器件应答路径把这些字节按协议写出来，不能只拉高 `0x104` 位。

3. **STUB 一次性刺激**：定时器到点翻转一次，不模拟周期性外部事件；复位后不自动重装。
   真实器件事件源（显示/采集通道就绪、EXPEED 应答、前端状态线）本轮未建模。

4. **未做注入式伪唤醒**：未写任务状态 / flag、未 poke 外设 MMIO 制造"自然唤醒"；未改既有
   C/H 与闸门文档。

---

## 6. 复现命令

```bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis

# 同步 repo qemu-fr → /home/poohfch/qemu 并重建
python3 qemu-fr/tools/install_into_qemu.py /home/poohfch/qemu
ninja -C /home/poohfch/qemu/build-fr qemu-system-fr

# R4 边沿探针
QEMU=/home/poohfch/qemu/build-fr/qemu-system-fr \
    python3 qemu-fr/tools/probe_r4_ser50_edge.py

# 既有回归
python3 qemu-fr/tools/probe_ser50_baud_timing.py
python3 qemu-fr/tools/probe_ctr5c_ipc.py
python3 qemu-fr/tools/probe_r3_b_flag6.py

# 恒真断言审计
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

证据目录：`results/analysis/artifacts/r4_ser50_edge/`（`results.json` + 五案例 `.log` /
`.log.err`）。
