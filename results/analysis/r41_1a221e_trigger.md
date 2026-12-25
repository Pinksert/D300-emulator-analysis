# R41-B —— 填充块唯一调用帧 `0x1A1E80..0x1A2238` 与 `0x1A221E` 自然触发动态闭环

- 轮次：Round 41-B（窄单问，承接 R39-C 静态定位 / R40-B 调用者统计）
- 日期：2026-12-26
- 固件：`data/B3000112.bin`（B 段基址 0x40000，`Ver.1.12`，只读；A 段对照 `data/A3000111.bin` 基址 0x80000）
- 探针：`qemu-fr/tools/probe_r41_1a221e_trigger.py`（纯静态反汇编 + 既有工件回放 + 1 例自然启动 QEMU 被动采样）
- 工件：`results/analysis/artifacts/r41_1a221e_trigger/r41_1a221e_trigger.json`
- 计数：**7 PASS / 0 FAIL / 9 INFO / 4 STATIC**，QEMU **1 例**（自然启动，无 RAM watch，trace 上限 15,000,000 步）
- 边界：自然启动例是仿真回放（`D300_CF` 模型镜像 + 补丁 CRC 0xA4A1→0xD3A6），不等同真机；不改 C/H、不重建 QEMU、不下载、不刷真机。

## 1. 结论先行

### 1.1 动态闭环（自然启动 1 例：boot tick=800，11,042,134 步，`truncated=False`）

1. **填充块被自然执行**：帧入口 `0x1A1E80` 首次 step 1,564,546 → `enter 0x1A1E84` 1,564,548 → 条件点 `0x1A2214 cmp r10,#0` step 1,577,150；reglog 采样 **`r10=0x00000000`、`r4=0x00000000`、`ps=0x001F0034`**（r3=23、r5=256、r13=40）。r10==0 → `0x1A2216 bne:d` 不取（命中 1 次即顺序落入）→ loader `0x1A2218 ldi:32 r12=0x1A3C6C`（1,577,960）→ `0x1A221E call:d @r12`（1,577,961）→ **填充块入口 `0x1A3C6C`**（1,577,963）。
2. **填充块两条写入与守卫全部命中**：`0x1A3C8E stb`（row+0x25=0x30）step 1,577,978、`0x1A3C96 stb`（row+0x26=0x20）step 1,577,982；守卫 `0x1A3C7E`/`0x1A3C86` 各 1 次；`ret:d 0x1A3C68` 命中 1 次（1,577,983），返回后 `mov r10,r4`（1,577,985）→ 再次 `cmp r10,#0`（1,577,986）→ `mov r4,r10`（1,577,988）→ `leave 0x1A2232`（1,577,989）。全帧链路每个锚点命中计数均为 **1**（无循环重复）。
3. **自然末态旁证一致**：boot 后 gdb 读 `0x8423=0x98(152)`、`0x8425=0x30(48)`、`0x8426=0x20(32)`——与 R37 自然例 reader/post 数值一致，且本轮在同一自然例中动态观测到 `0x1A3C8E/0x1A3C96` 执行。**R39-C 填充写者至此动态闭环**（`0x8425=0x30`、`0x8426=0x20` 来源 = 填充块 0x1A3C8E/0x1A3C96，经 `0x1A221E call:d @r12` 自然进入）；`0x8423=0x98` 不属本块，写者仍未定位。

### 1.2 静态（可证）

1. **条件语义**：抵达 `0x1A2214` 的 r10 由前一条 `0x1A2212 mov r10,r4` 定值（帧内其它 r10 写：`0x1A1EC8 mov r10,r0` 为失败出口，经 `jmp 0x1A2232` 不抵达条件点；`0x1A21F8/0x1A2222` 为状态回拷）；静态不可回收的 r4 来自前序兄弟调用 `0x1A2D82` 的返回。**r10==0 顺序落入 `0x1A2218/0x1A221E` 调用填充块；r10!=0 经 `bne:d` 跳到 `0x1A2224` 跳过**。
2. **帧结构**：入口 `0x1A1E80 stm1`（保存 r8/r9/r10/r11）→ `0x1A1E82 st dr1` → `0x1A1E84 enter #576`（0x90×4 字节帧）；出口 `0x1A2232 leave` → `0x1A2234 ld dr1` → `0x1A2236 ldm1` → `0x1A2238 ret`。
3. **调用者链**：帧入口 `0x1A1E80` 唯一直接调用 `0x1A1BB2 call:d`（无间接回收、无字面量）；读者帧 `0x1A1B08` 经两处间接 `call:d @r12` 进入（`0x14F06C`，loader `0x14F066` 载入 `0x001A1B08`；`0x1A454C`，loader `0x1A4546`），无直接 rel 调用；两处字面量 `0x14F068`/`0x1A4548` 值均为 `0x001A1B08`。
4. **既有工件覆盖度**：R37 `r37_nat`（10,826,069 步）与 R31 四个自然例的监控清单均不含 `0x1A1E84/1A2214/1A2216/1A2218/1A221E/1A3C6C/1A3C8E/1A3C96`（仅 1 个帧内 PC 被监控），所以 R40-B 之前只有数值旁证；本轮用 15M 步自然例补齐 trace 锚点 + reglog，才形成直接动态证据。

### 1.3 遗留（未闭环）

1. `r4` 在 `0x1A2212 mov r10,r4` 处的取值来源只定位到兄弟调用 `0x1A2D82` 的返回，返回时 r4 由什么状态决定（r10==0 vs ≠0 的分支条件）未静态还原；本轮只观测到 0 值分支一次。
2. `0x8423=0x98` 写者仍未定位（不在填充块内；R40-B 已证可回收定点写者 A=0/B=0）。
3. 填充块守卫 `row+0x41==0`、`row+0x28==1` 的字段来源和位段语义（0x98/0x30/0x20）未闭环；行号选择（orig_r4）本轮由动态链路间证，但未对 r9 值单独 reglog。
4. 自然例使用 `D300_CF` 模型补丁镜像（CRC 0xA4A1→0xD3A6）与既有自然启动开关，不等同真机时序。

## 2. 复现

```bash
cd <repo>
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r41_1a221e_trigger.py            # 静态 + 1 例自然 QEMU
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r41_1a221e_trigger.py --no-qemu   # 仅静态
```

输出末行 `PASS=7 FAIL=0 INFO=9 STATIC=4 QEMU=1 JSON=...`，退出码 0；临时工作目录 `/home/poohfch/d300work/r41_1a221e_trigger` 运行后自动删除。

## 3. 本轮修复说明

- 组织阶段探针 `run_natural()` 中 `pnf.base_env(...)` 返回值按三元组解包导致 `UnboundLocalError: img`，本轮按 `probe_r37_aux_guard_writer.py::_natural_env` 口径修正为先在 `workdir` 建 `img`/`flash` 路径、`env = pnf.base_env(...)`，随后自然例一次跑通。
- 并发运行曾导致 `--no-qemu` 写出的 JSON（`local_qemu_runs=0`）覆盖动态结果；最终工件已由单一自然例重新生成（`local_qemu_runs=1`、含 `dynamic` 段）。

## 4. 清理说明

- 自然例工作目录 `~/d300work/r41_1a221e_trigger` 由探针自动删除；`_r41_run_*.sh` 临时启动脚本与 `/mnt/c/.../Temp/r41_*.out` 由收尾清理删除；保留 `B3000112.bin`、`ctx_*`、`gate_*.log`。