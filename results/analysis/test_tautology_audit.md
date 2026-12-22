# 「射箭画靶子」审计：哪些 PASS 是自证 / 恒真 / 共模契约

日期：2026-12-22　范围：`qemu-fr/tools/` 全部 Python 工具（文件数以 `audit_assertions.py` 输出为准）、`qemu-fr/tools/*.sh` 探针、`gate_all.sh` 的通过口径、`results/analysis/` 报告中的证据声明。

审计问题：仓库里有没有"先射箭再画靶"——即断言条件恒真、期望值从被测模型自身反推、模型自定义约定再自测、或用人工刺激值把路径"扶到"通过，却按普通 PASS 计入绿灯。

## 1. 结论摘要

| 等级 | 发现 | 位置 | 处置 |
| --- | --- | --- | --- |
| **高（已修）** | `probe_key_nav.py` 把 15 条恒真取证写成 `check(..., True, ...)`，使「33 PASS」里有 15 条不可能失败 | `probe_key_nav.py:355/365/370/375/378`（旧版行号） | 改为 `info()` 观测记录，不计入 PASS/FAIL；重跑 **18 PASS + 15 INFO / 0 FAIL** |
| **高（已修）** | `probe_aux_dma_writers.py` 把 2 条"0 命中记录"写成 `check(..., True, ...)`，使「9/9 PASS」里 2 条恒真 | `probe_aux_dma_writers.py:182`（旧版行号） | 改为 `info()`；重跑 **7 PASS + 2 INFO / 0 FAIL** |
| **高（仍存，已标注）** | 辅助 DMA 模型（aux1/2/3）的"写 `+0x00` 非 0 触发完成"是**模型自定的测试入口约定**；真机配置序列其实是 `+0x06=0x8080 → +0x02=0x4020/0x40A0 → wai_flg(6,0x20000,2)`，真机触发寄存器编码并未导出。`probe_aux_dma_writers.py` D 段与 `probe_vec25_delay_dma.py` E 段直接向 `+0x00` 写 1 再断言模型按自己约定出状态位/flag，只能证明"模型内部自洽 + 真实 ISR/W1C 消费链可用"，不能证明固件会这样触发 aux 通道 | `d300_lcd.c` 辅助通道注释（约 360–395 行，自述"+0x00 触发是测试入口简写…真机触发寄存器编码未完全导出"）；`probe_aux_dma_writers.py` D.1–D.3（`write16(base, 0x0001)`）；`probe_vec25_delay_dma.py` E 段（`write16(g, base, 0x0001)`，625–627 行附近） | 报告/文档按"模型自洽 + ISR 语义"限定；真机语义待下一轮按 `+0x06/+0x02` 追证后再建模，不得计入"固件行为已验证" |
| **中（已披露）** | Oracle↔QEMU 35/35 是"两侧一致"而非独立规格：Oracle 是参考量具；历史上有 5 处指令语义两边一起按手册改、`PrioEncoder` 复位值/编码与 `dev_serial` SSR 复位 0x00 以 Oracle 对齐 QEMU | README「证据边界」；`qemu-fr/docs/device-acceptance.md` §5.5；`disp_regs_diff.py` 13/13 中明确标出 2/2 共模契约 `*` | 已在 README/gate 输出披露；建议绿灯统计把"独立规格断言"与"共模契约"分列（现状仅 disp 一项已分列） |
| **中（已披露）** | UI 屏幕 golden 期望来自本模拟器自身实测：`probe_ui_ctx.sh` 的 180 项 `fb0非零期望` 与 `ui_gallery_manifest.json` 都是本 QEMU 跑出来的像素计数/哈希；md5 互异只证明"180 张互不相同" | `probe_ui_ctx.sh` ITEMS 表；`ui_fb_src`/`parity_ui.sh` 的既有期望 | 属回归基线（锁住画面不回退），不能当"画面与真机一致"的规格证据；文档维持"真实固件屏幕"表述时不要延伸成"与真机像素一致" |
| **低（已披露/有负对照）** | 合成刺激值把链路"扶过门"：`D300_DUAL60_STATUS=0x8C`、`D300_SER50_STS104=0x30`、`D300_DISPATCH=1`、`evtat-set` 注入；升级链路用 `D300_FW_PEER=1`/`D300_FW_DEV=1` 握手替身；D442 事件 22 用合成 CIS tuple `22 02 02 04 FF 00`；`probe_ui266_entry.py` 的 cond5 归因用 `D300_SER50_STS107=0x00` + `setflg-on-pc` 隔离替身 | `probe_dual60.sh`（含 STATUS=0x00 反向对照，设计良好）；`probe_fw_update_ac50.py`；`probe_d442_event22_chain.py`（含默认关与坏 payload 负对照）；`probe_ui266_entry.py` 文件头与隔离轮说明 | 不算假断言，但结论只在外加条件下成立；报告已写边界（真机 CF CIS tuple 未确认等），继续保持条件限定 |

**未发现的问题类型（通过审计）**：

- `oracle_sem_test.py` 判据来自 Fujitsu 手册与 CGEN `fr30.cpu` 定义；`oracle_infra_test.py` 按总线大端/区域邻接/快照隔离语义独立计算，且其 F8 专门断言 Oracle 源码里不能出现恒真 `or True`；`div_semantics_test.py` 与 `branch_diff/ctrl4_diff/cop_diff` 为独立期望或 QEMU↔Oracle 差分。
- `probe_flash_model.py`（98 项）等探针的期望为手写规格常量（数据手册 ID/CFI/时序），不是从模型读回值反推；`probe_cf.py`、`probe_key_matrix.py`（对照固件 ROM 键码表 `0x26F56C`）同样有外部独立来源。
- AST 扫描全部 Python 工具（文件数以 `audit_assertions.py` 输出为准）：除上面 6 处已修外，无其他 `check(..., True)` / `assert True` / `or True` 恒真断言；Shell 探针未见无条件 `echo PASS`（`op_selftest.sh`、`probe_disp.sh`、`wsl_smoke.sh` 的 PASS 均在条件分支内）。

## 2. 已完成的整改

1. **探针计数诚实化**
   - `qemu-fr/tools/probe_key_nav.py`：新增 `info()`（打印 `INFO` 并单独计数，不计入 PASS/FAIL）；B2/B3/B4/B5×11/B6 共 15 条观测记录改用 `info()`。重跑结果：`断言：PASS=18 FAIL=0 观测记录(INFO)=15`（硬断言 = A1 + 7 键×2 + B1 + C1 + C2）。
   - `qemu-fr/tools/probe_aux_dma_writers.py`：B.1/C.1 两条 reglog 命中记录改用 `info()`。重跑结果：`断言：PASS=7 FAIL=0 观测记录(INFO)=2`。
2. **新增防线脚本** `qemu-fr/tools/audit_assertions.py`：AST 扫描 `check/chk/ok/verify/expect` 的字面量 `True` 条件、`or True` 短路、恒真 `assert`；对当前工具目录输出 PASS，对改前旧版两个探针能准确报出全部 6 处 FAIL。建议后续接入 `gate_all.sh` 作为独立一维。
3. **报告与索引同步**：`key_physical_nav.md`、`aux_dma_writers.md`、README、`results/analysis/README.md`、handover §9.40、`realos-dispatch.md` §159 的 PASS 计数改为"硬断言 + 观测记录"口径；`aux_dma_writers.md` 增补"模型自定触发约定"限定说明。

## 3. 判定口径建议（后续沿用）

- **硬断言（PASS/FAIL）**：条件必须能失败，且期望值来自独立来源（手册/数据手册/固件 ROM 表/外部文件/负对照），或来自明确的差分对象（Oracle）。
- **共模契约**：QEMU 与 Oracle 共同对齐的约定单独标 `*`，不计入独立规格证据；gate 输出分列"独立期望 vs 共模契约"。
- **回归基线（golden）**：画面像素计数、md5、快照只用于防回退，不作为"正确"的独立证明；文档使用"回归基线"措辞。
- **替身/合成刺激**：涉及 `D300_FW_PEER/DEV`、`D300_CF_CIS22`、`D300_DUAL60_STATUS`、`setflg-on-pc`/`poke-set`、`D300_DISP_DONE_IRQ` 的结论一律带条件限定，并保留反向对照。
- **事实观测**：0 命中、采样值、状态快照走 `info()`/正文记录，不进 PASS 计数（已由 `audit_assertions.py` 静态防回归）。
- **模型自证禁令**：探针不得只向模型自定义的触发寄存器写值再断言模型响应；要么给出固件写者证据（PC/指令/日志），要么在报告里明确标注"模型自洽性 sanity，非固件行为验证"（aux DMA 当前即属此类，待按 `+0x06/+0x02` 补证）。

## 4. 2026-12-22 补充：R2 新探针复扫

- 接入 `gate_all.sh` 后，审计对 R2 两个新探针拦下 2 处 `check(..., True)`：
  - `probe_aux_dma_semantics.py:208`：B.1 循环内 10 条 reglog 命中统计写成恒真断言 → 改为 `info()` 观测；重跑 **9 PASS + 10 INFO**。
  - `probe_key_nav2.py:308`：R2 只打印 flg12 位模式 → 改为可失败断言 `pattern == 0x00000001`；重跑 **15 PASS / 0 FAIL**。
- 同期审计分层补丁：`probe_aux_dma_writers.py` D.1–D.3 标 `[MODEL-STUB +0x00]`；`oracle_infra_test.py` F14 恒真布尔改精确计数 1；`probe_fw_update_faults.py` 擦除失败/CF 错误断言收紧（Spansion 保留升级库 PC 区间）；`probe_fw_update_ac50.py` S1.5 去掉“或正常终态”；`d300_ab_bridge.py` 明示 `LOOPBACK ONLY`；`wsl_smoke.sh` 非预期未实现指令改 FAIL；`gate_all.sh` 分 `SPEC/PARITY/BASELINE/STUB` 四层并加 `GATE_STRICT`。
