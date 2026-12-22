# B-CPU CTR5C IPC 帧口、逐字节 RX 与 v8 改进合入

日期：2026-12-22（第八轮收尾）　基线：`main@d2aae07`（合入用户上传 `d300-emulator-a437f3e-all-improvements-v8.patch`）
固件：`data/B3000111.bin`（B-CPU，基址 `0x40000`，向量表基 `0xEFFFC`）、`data/B3000112.bin`（A-CPU）
QEMU：`/home/poohfch/qemu/build-fr/qemu-system-fr`（合入后重建）

---

## 1. 结论摘要

1. **CTR5C 新增可选 Unix Socket IPC 帧口**（`D300_CTR5C_SOCK`，默认关闭保持旧计数器替身行为）。
   旧整帧模式：kick 写 `0x5C003000+0x00 <- 0x000B` 触发 TX；RX 整帧写 `0x9F58D87C`；默认不挂中断。
2. **逐字节模式**（`D300_CTR5C_BYTE_MODE=1`，建议同时 `D300_EVT=1`）：RX 字节进 FIFO，经 1ms
   虚拟定时器节拍逐字节喂 `d300_evt_set_rx_byte()`；默认 IRQ vec `0x1B`（B3000111 向量表
   `0xEFF90 -> 0x12FDB4`），可由 `D300_CTR5C_IRQ_VEC/LVL` 覆盖。ISR 写 `+0x00=0x0000`
   清 `rx_in_flight` 并 200us 后喂下一字节；写 `+0x00=0x000B` 取 `d300_evt_get_tx_byte()`
   发 1 字节。
3. **`d300_evt.c/.h` 增加独立 RX/TX 字节锁存**：`d300_evt_is_registered()`、
   `d300_evt_set_rx_byte()`、`d300_evt_get_tx_byte()`；`rx_mode` 下读 `0x61` 返回 RX 字节、
   `0x60 & 0xE0 == 0`；未进入 `rx_mode` 时既有默认行为不变。
4. **辅助 DMA 模型补上真实固件序列触发**：`d300_lcd.c` 中 aux3 需先写 `+0x06` bit `0x8000`
   武装，再写 `+0x02` bit `0x4000` GO（`0x4020/0x40A0`）置完成位；aux1/aux2 写 `+0x02`
   `0x4000/0x4004` 直接触发；保留 `+0x00` 非 0 写回退以兼容旧探针（`probe_vec25_delay_dma.py`
   等）。仍为零延迟完成模型，命令字 `0x20/0x40/0x80` 等字段未解码（见 §4）。
5. **新增/更新探针与桥接**：
   - 新增 `probe_ctr5c_ipc.py`：**15 PASS / 0 FAIL**（帧口整帧 TX/RX、负对照、向量表、原生
     `0x12FDB4` 状态机 3 例、byte-mode RX→EVT `0x60/0x61` 3 例）。
   - `probe_aux_dma_writers.py`：**13 PASS + 2 观测 INFO**（D 段替换为真实 `+0x06/+0x02`
     序列断言）。
   - `probe_aux_dma_semantics.py`：**9 PASS + 10 INFO**（C.1 改为验证真实序列置 `0x0080`；
     C.2–C.4 验证 `+0x00` 回退仍闭环）。
   - `probe_vec25_delay_dma.py`：**56 PASS / 0 FAIL**（应答日志解析兼容新增 `armed=` 字段）。
   - `probe_acpu_uarts.py`：**7/7 PASS**（等待 5s/轮询至多 4.5s，降低固定等待抖动）。
   - `d300_ab_bridge.py`：默认 smoke 输出 `[CODEC/SKELETON]` 并验证 `0x0ACFA0` 帧编解码与坏校验
     负对照；`--byte-mode` 在窗口内未捕到真实 A→B 转发字节/B 端 vec 0x1B RX 时返回 **rc=2
     `INCOMPLETE [NO_REAL_AB_TRAFFIC]`**，不冒充通过。
6. **全量闸门扩充到 63 维**：保留上一轮 62 维（含 5 个 R2/审计维度与 TIER 分层），新增
   `B-CPU IPC帧口/逐字节RX` 一维（STUB）。实跑结果见 §5。

---

## 2. 验证结果（本轮实跑）

| 探针 | 结果 | 说明 |
|---|---|---|
| `probe_ctr5c_ipc.py` | **PASS=15 FAIL=0** | 整帧 TX `a50402dead`/RX `0400fb -> 0x9f58d87c`；非 0x000B kick 留痕；vec 0x1B/0x20/0x2D 对照；原生状态机好帧/坏校验/逐字节回发校验和 `0xFF`；byte-mode RX `0x5a` -> EVT `0x60=0x00`/`0x61=0x5a` 读回与日志 |
| `probe_aux_dma_writers.py` | **PASS=13 FAIL=0，INFO=2** | D 段：未武装/仅武装写 `+0x02` 不触发；`+0x06=0x8080 -> +0x02=0x4020/0x40A0` 触发并置 `0x0080`、vec27/flag6 `0x20000`/W1C；aux1/2 `+0x02=0x4000/0x4004` 各自置 `0x8000`、flag4 位、W1C |
| `probe_aux_dma_semantics.py` | **PASS=9 FAIL=0，INFO=10** | 自然启动只读/A/B 观测不变；C.1 验证 `+0x02` 真实序列置位；`+0x00` 回退触发→vec27→flag6→W1C 仍通 |
| `probe_vec25_delay_dma.py` | **PASS=56 FAIL=0** | 延迟/忙中重装/取消/reset 与辅助块回归 |
| `probe_acpu_uarts.py` | **PASS 7/7** | 3s/2.5s 等待放宽为 5s/5s，QMP stop 前轮询日志达 IRQ 门限 |
| `d300_ab_bridge.py --smoke-secs 1.2` | **rc=0 PASS [CODEC/SKELETON]** | 双 CPU 并行启动；`0x0ACFA0` 好帧 `04 00 FB -> FRAME_OK`、坏校验 `FRAME_BAD_CKSUM`；UART3 4 字节参考帧 `04 00 00` 校验 `0xFB` |
| `d300_ab_bridge.py ... --byte-mode` | **rc=2 INCOMPLETE [NO_REAL_AB_TRAFFIC]** | 诚实未完成：窗口内 `forwarded=0`、B 端 vec 0x1B RX 命中 0；未将未接通说成通过 |
| `audit_assertions.py` | **PASS：88 个探针文件** | 新增 `probe_ctr5c_ipc.py` 纳入扫描，无恒真断言 |

---

## 3. 实现要点与证据边界

### 3.1 CTR5C Socket 帧口（`qemu-fr/hw/fr/d300_ctr5c.c`）

- 仅在设置 `D300_CTR5C_SOCK` 时连接；默认 `fd=-1`，旧计数器替身（`0x5C003034` 计数读）不变。
- 整帧模式：保留 `IPC_TX_HDR 0x9F58DA7C / CMD 0x9F58DA7D / LEN 0x9F58DA7F / PTR 0x9F58D854`
  兼容路径；RX 写 `0x9F58D87C`；默认 IRQ vec 0（不挂中断），`D300_CTR5C_IRQ_VEC` 可覆盖。
- 逐字节模式：1ms virtual timer 轮询 socket，RX 推入 256B FIFO；`rx_in_flight` 时暂停喂字节，
  ISR 写 `+0x00=0x0000` 清旗并 200us 后再喂下一字节；`D300_EVT` 未注册时回退写 RAM `0x9F58D87C`。
- exec reset 回调清 FIFO/计数/in-flight；`SYSTEM_RESET` 后不会残留半包状态。
- **边界**：逐字节 TX（写 EVT `0x61` -> `+0x00=0x000B` 发 1 字节）已实现但本轮探针未做
  TX 字节端到端断言（仅覆盖 RX 喂入与 0x60/0x61 读回）；真实固件 A↔B 双向 IPC 流量尚未自然跑通
  （`d300_ab_bridge.py --byte-mode` 显式返回 rc=2）。

### 3.2 EVT 字节锁存（`qemu-fr/hw/fr/d300_evt.c/.h`）

- 新增 `rx_mode/rx_byte/tx_byte/rx_read_count`；`d300_evt_set_rx_byte()` 置
  `rx_mode=true, pending=false, rx_byte=b`；读 `0x61` 在 `rx_mode` 下返回 `rx_byte`；写 `0x61`
  进独立 `tx_byte`；`rx_mode` 下写 `0x62` 应答不重装 `pending`；reset 清该类状态。
- 本轮顺手修正诊断日志：`FR-EVT: RX 读取 0x61` 与 `ISR 看到事件` 改打印实际 `buf[1]`/`rx_byte`，
  避免日志打印旧 `reg[1]` 与读回值不一致（探针 15 依赖该日志）。
- 未设 `rx_mode` 的默认路径逐条保持原语义，既有 `D300_EVT` 相关门禁由全量闸门回归。

### 3.3 辅助 DMA 真实序列（`qemu-fr/hw/fr/d300_lcd.c`）

- 新增 `D300_DMA_AUX_B_ARM 0x8000`、`D300_DMA_AUX_B_CMDOFF 0x02`、`D300_DMA_AUX_B_GO 0x4000`。
  写 `+0x06` 带 `0x8000` 更新 aux3 `armed`；写 `+0x02` 带 GO 且（aux1/aux2 或 aux3 已 armed）
  清 aux3 armed、置 status_bit、`kicks++`、请求 vec 0x27 并撤销主通道共享 pending 的条件保持。
- 保留 `+0x00` 非 0 写触发回退（旧探针 `probe_vec25_delay_dma.py`、`probe_aux_dma_semantics.py`
  C.2–C.4 仍用）；保留 r2-2 详细寄存器映射注释，并更新“模型已支持 +0x02 真实序列”的说明。
- **仍属模型**：触发即完成（零延迟）；aux3 外设身份、描述符字段归属、命令字 `0x20/0x40/0x80`
  位级含义未闭环；详见 `aux_dma_semantics.md` §5。

### 3.4 A/B 桥接与 A-CPU UART（`d300_ab_bridge.py`、`probe_acpu_uarts.py`）

- 新增 `ab_checksum(body) = (0xFF - sum(body)) & 0xFF`、`encode_ab_frame`/`decode_ab_frame`；
  `IpcBus` 多 client 转发与 `FRAME_OK:<cmd><len>`/`FRAME_BAD_CKSUM` 回包。
- 默认 smoke 从仅双核启动改为附带 codec 正/负对照；`--byte-mode` 配置 B 端
  `D300_CTR5C_BYTE_MODE=1` 并检查真实转发和 B 端日志，未出现即 rc=2 报未完成。
- 本补丁对 `probe_fw_update_faults.py` 的 SST 收紧已在上一轮 `d2aae07` 中具备（且保留 Spansion
  profile 参数化），未回退；`oracle_infra_test.py`、`probe_fw_update_ac50.py`、`wsl_smoke.sh`
  与当前仓库一致未改。

---

## 4. 未决问题与下一步

1. **逐字节 TX 端到端未断言**：需构造读取 EVT `0x61` 后写 kick 的最小桩，或在原生 ISR 回发
   状态机（已有 native 例 12 的 `0x61` 写回校验和 `0xFF`）基础上接通 QEMU `ctr5c` socket 捕获。
2. **真实 A→B 固件 IPC 流量未接通**：`d300_ab_bridge.py --byte-mode` rc=2；本轮只验证 codec
   与人工注入帧，需要把 A-CPU UART3 发送链与 B-CPU 状态机自然流量跑起来（或明确标为下一阶段）。
3. **辅助 DMA 模型仍非硬件周期精确**：延迟/忙中重装只在主通道与设备级入口验证；aux3/aux1/2
   运行期自然流程仍 0 命中（`aux_dma_semantics.md` §5）。
4. **`ab_checksum` 帧长口径**：socket 测试帧 `04 00 FB`（3B）与真机 UART3 4 字节参考
   `04 00 00 FB` 的校验规则一致，但长度字段/pad 语义未完全统一；若后续接真固件帧需按
   `0x0ACFA0` 反汇编再核对。