# R6：Task5 处理链卡点定位（`0xA6810 slp_tsk` / `wup_tsk(5)` 未到达）与闸门 QEMU 环境修复

- 基线：Round 5（commit `8b4b807`）；固件 `data/A3000111.bin`（A 段基址 `0x80000`，大端）。
- 探针：`qemu-fr/tools/probe_r6_task5_wait.py`（Windows WSL 既有 `/home/poohfch/qemu/build-fr/qemu-system-fr` 实跑，**未重编译 QEMU**）。
- 证据：`results/analysis/artifacts/r6_task5_wait/{r6_task5_wait.json,r6_task5_wait.log}`。

## 1. 结论先行

1. **R5 遗留卡点已定性（推翻「路径超 4M 步」的猜测）**：Task5 在收到 Task1 消息并执行处理链后，于 **`0x0A6810` 执行 `svc 0xDA = slp_tsk`** 进入睡眠；TCB `0x45AAC` 状态 `0x00010004`（低状态码 `0x4` WAITING），栈帧保存的返回 PC 为 **`0x0A6812`**，调用链栈 `0x4667C=0x0A64C8` / `0x46680=0x0A6812`。`set_flg(3)` 两站点因此不会被执行；并非处理链耗时超过 4M 步。
2. **唤醒源未到达**：A 镜像中 `wup_tsk(5)`（svc 0xD9，r4=5）静态共 **6 个站点** `0x0A68AC / 0x0A690E / 0x0A6960 / 0x0A698E / 0x0A69D0 / 0x0A6A2C`；2.6M 步自然 trace 中**全部命中 0**。1.5s/3s/5s/8s 多次采样 Task5 TCB 逐字不变，无人唤醒。
3. **Task6 已运行但自身也阻塞**：任务表 `0xFE0A0` 入口 `0x0A6A30`（TCB `0x45AD8`）在 trace 中命中 1 次（步 908001，紧接 Task5 睡眠后），终态 `0x00100004`、等待引用 `+0x14=0x780`（`wai_flg` 掩码 `0x780`），同样 WAITING。Task1 TCB `0x459FC` 仍 `0x00100004`、等待 `0x2000`；`0x45C60=0`；终态 PC `0xFE510`（idle）。
4. **闸门环境依赖已修**：`gate_all.sh` 在入口解析 `QEMU`（显式 → 本仓库并列/常见源码树 `build-fr` → PATH）并 `export`；`probe_ctr5c_ipc.py` 自身也做同口径回退（不再依赖 `QEMU=qemu-system-fr` 在 PATH）。在 `env -u QEMU` 下实跑该探针 **17 PASS 0 FAIL**。

## 2. 静态与动态证据

| 项 | 地址/值 | 说明 |
|---|---|---|
| Task5 任务表项 | `0xFE090`: entry `0x0A62FE`, stack `0x466B4`, TCB 后链 `0x45AD8` | 8×u32 记录 |
| Task5 TCB | `0x45AAC` | 采样 `00045990 00045990 00010004 00020000 FFFF0000 FFFFFFFF 00046680 FFFFFFFF FFD20000 000FE080` |
| T5 睡眠点 | `0x0A6810` `ldi:8 0xDA,r12; int #0x40` | `0xDA = sys_slp_tsk`（`data/realos-systemcalls.properties`） |
| T5 保存 PC / 返回 | `0x0A6812` / `0x0A64C8` | 栈 `0x4667C..0x46680` |
| `wup_tsk(5)` 站点 | `0x0A68AC`, `0x0A690E`, `0x0A6960`, `0x0A698E`, `0x0A69D0`, `0x0A6A2C` | 全镜像仅此 6 处 r4=5；trace 命中 0 |
| Task6 入口/TCB | `0x0A6A30` / `0x45AD8` | TCB `00045C68 00045C68 00100004 00040002 00000000 00000780 0004676C FFFFFFFF FFD20000 000FE09C` |
| 其它 `slp_tsk` 站点 | `0x0A652A/0x0A659A/0x0A667A/0x0A6758/0x0A67B6/0x0A686E` | 同区域睡眠分流点，trace 未命中 |
| 探针断言 | **10 PASS 0 FAIL 2 INFO** | `probe_r6_task5_wait.py` |

运行命令（无 QEMU 环境变量也可）：

```bash
cd qemu-fr && env -u QEMU python3 tools/probe_r6_task5_wait.py
```

## 3. 闸门 QEMU 环境修复

- `qemu-fr/tools/gate_all.sh`：在 `cd` 后尝试显式 `$QEMU` → `$PWD/build-fr/qemu-system-fr`、`$PWD/../build-fr/…`、`$PWD/../qemu/build-fr/…`、`$PWD/../../qemu/build-fr/…`、`/home/poohfch/qemu/build-fr/qemu-system-fr` → `command -v qemu-system-fr`，找到即 `export QEMU` 并打印 `[gate_all] QEMU=…`。
- `qemu-fr/tools/probe_ctr5c_ipc.py`：`_resolve_qemu()` 同口径回退（`QEMU` 环境变量 → 相对仓库 `build-fr`/`../qemu/build-fr` 等 → PATH），避免单独运行或从任意 cwd 启动时 `FileNotFoundError: 'qemu-system-fr'`。
- 验证：`env -u QEMU python3 tools/probe_ctr5c_ipc.py` → `RESULT: PASS=17 FAIL=0`。
- 全量 `gate_all.sh`（`env -u QEMU`，日志 `/home/poohfch/d300work/gate_r6.log`）：**71 维中 71 通过，0 SKIP，0 失败**（`GATE_TIERS: SPEC=37 PARITY=8 BASELINE=5 STUB=21`）；`B-CPU IPC帧口/逐字节RX` 维度在无 `QEMU` 环境变量下正常通过；`audit_assertions.py qemu-fr/tools` **PASS**（111 个探针文件，58 条既有 WARN）。

## 4. 其它 Round 6 口径

- **A 侧 vec 0x13/0x14/0x19/0x1A 空槽**：R5 已实证四向量可受理、跳板命中、落默认桩；回调槽 `0x3F028/2C/40/44` 仍全 0，注册只能由 Task8 体 `0x0ACC32`/待准入初始化 `0x081400` 填充。Task5 睡眠点位于 Task1 门控下游之前，当前未解锁，**维持 R5 结论，不新增伪结论**。
- **T7 flag12→T19/T22**：R5 静态链与动态「T7 未进入/位图 0」结论不变；R6 无新证据不接受新断言。
- **辅助 DMA**：R5 静态链与 `0x1A5436` 读 `0x401C0000+0x78` 纠正不变；`probe_r5_aux_dma.py` 的 5 场景观测回填仍未接线（只在 Windows WSL 拉起会话），列 P3 待办。
- **SER50**：R5 `EDGE_MS=151` 校准（C `0x08`/D `0x04`）与 tick 竞态说明不变，模型 `d300_ser50.c/.h` 未改。

## 5. 下一步

1. 追 `wup_tsk(5)` 六站点的调用者/条件（静态调用图 + 动态断点），以及 Task6 `wai_flg` 掩码 `0x780` 的上游置位者；解开后 Task5 应从 `0x0A6812` 续跑回 `0x0A64C8` 并走到 `set_flg(3)`。
2. 若 Task6 的阻塞属于外设事件链，优先把事件源落到模型寄存器级，而非注入伪唤醒。
3. 辅助 DMA 回填观测（五块 Wa / vec27 / ISR 命中 / flag4/6 / 描述符 RAM）接线后重跑 `probe_r5_aux_dma.py`。