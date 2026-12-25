# R41-C —— 槽 `0x3F040` 逐笔写 watch 动态归因（1 例受控运行，已闭环）

- 轮次：Round 41-C（窄单问，承接 R38-A 动态闭合 / R40-C 静态普查）
- 日期：2026-12-26
- 固件：`data/A3000111.bin`（A 段基址 0x80000，大端，只读）；夹具 `data/B3000112.bin`（B 段基址 0x40000，只读）
- 探针：`qemu-fr/tools/probe_r41_slot3f040_watch.py`（只读取证 + 诊断激励；未改既有 C/H、未重建 QEMU、未下载）
- 工件：`results/analysis/artifacts/r41_slot3f040_watch/r41_slot3f040_watch.json`
- 计数：**6 PASS / 0 FAIL / 13 INFO / 2 STATIC**；QEMU **1 例**（R38-A 受控配方：`inject-vec 0x19` @ step 1,500,000 + 槽 `0x3F040` 半字 OR 反事实预置 `0x0AD430`）
- 动态运行：`stopped_by=wall_clock`，`total_steps=14,999,919`，`truncated=False`；watch 原始字节记录 1,284 条 → 重放写入 **321 笔**（落盘列表保留前 50 笔用于逐笔归因）
- 边界：`inject-vec` + 槽预置属**诊断激励 / 内存反事实**，不等同硅级外设自然时序、自然启动或真机行为；未刷写机身固件。

## 1. 五点结论（动态已闭环）

1. **写者动态归因**：trace 锚点命中 `W1 0x0AD69C`（`st [R6],R4`，注册写）**317 次**、`W2 0x0AD6EA`（`st [R6],R0`，清槽写）**2 次**、`W3 0x0AD6FE`（`st [R12],R0`）**0 次**；watch 逐笔重放把写槽站点钉在 `insn_pc=0x0AD69A / watch_pc=0x000AD69C`（W1）与 `insn_pc=0x0AD6E8 / watch_pc=0x000AD6EA`（W2）。前 50 笔归因计数：W1 46、W2 2、inject 预置 1、boot 早期同值写 1。**W3 在本窗口未执行**。
2. **槽值写入序列**（重放首笔→后续，单位 step）：
   - `9802` `0x00000000→0x00000000` 同值写，`insn_pc=0x080516 / watch_pc=0x00080518`（**唯一第四处候选**，boot 早期零化，old=new=0，非新值写者）；
   - `1500000` `0x00000000→0x000AD430`（inject 预置，`insn_pc=0x0FE510`，反事实）；
   - `1500045 0x000AD430→0x00000000`（W2 清槽）；
   - `1500195 0x00000000→0x000AD4F4`（W1 注册 `0xAD4F4`）；
   - `1802685 0x000AD4F4→0x00000000`（W2 清槽）；
   - `1802752 0x00000000→0x000ACAFE`（W1 注册 `0xACAFE`）；
   - 之后 W1 继续以同值 `0x000ACAFE` 反复注册（如 1,842,405 …），终值 watch=`0x000ACAFE`，gdb 回读=`0x000ACAFE`（一致）。
   - 判读时点：`0x080B8C`（step 1,500,010）dumpmem 槽字节 `00 0a d4 30` = `0x0AD430`，与 R38-A 一致。
3. **`0x0AD4F4` / `0x0ACAFE` 函数体确实执行**：
   - `0x0AD4F4` 入口命中 **1 次**，体段 PC `0x0AD4F4..0x0AD530` 29 个地址各命中 1 次（`called_by_call_site=true`，reglog `0x080B94` 采样 R0=`0x0AD4F4` 1 次）；
   - `0x0ACAFE` 入口命中 **316 次**，体段 `0x0ACAFE..0x0ACB2E` 24 个地址全部命中（含 `0x0ACB28` 1 次），call 站点采样 R0 序列 `0xAD430×1 → 0xAD4F4×1 → 0xACAFE×30`（采样上限 32 条），R4 全=`0x0003F040`、R5 全=`0x00000000`。
4. **第四写者排除范围**：本窗口内唯一非三处静态写者的写槽记录是 boot 早期同值零化 `0x080516`（old=new=`0x00000000`），**无变值第四写者**；W3 未执行。窗口外 RAM 内指针表 / 帧相对寻址等间接写面静态不可界定，不排除。
5. **truncated 与步数窗口边界**：`total_steps=14,999,919`，`truncated=False`，`stopped_by=wall_clock`（探针停止条件为实际耗时/步数软上限，trace 行数 < 15,000,000）；stub/RLT50 链：vec `0x19` 受理 318、`RLT50 arms=317 / fires=317 / underflow=0`、`2B=147829 / 3F=9 / 13=124`；`stub_entry/ldi_r4/ld_r0/call/reti` 各 318，`callback 0x0AD430` 入口/返回各 1。

## 2. 静态证据（探针断言对应项，6 PASS）

| 检查项 | 实测（A 段解码） | 探针断言 |
|---|---|---|
| W1 注册写者 | `0x0AD69C st [R6],R4`（rj=6, ri=4） | check |
| W2 清槽写者 | `0x0AD6EA st [R6],R0`（rj=6, ri=0） | check |
| W3 清槽写者 | `0x0AD6FE st [R12],R0`（rj=12, ri=0） | check |
| W1 前置约束 | `0xAD694 cmp R5,0`→`0xAD696 beq`；`0xAD698 cmp R4,0`→`0xAD69A beq`（R5≠0 且 R4≠0 才写） | check |
| 槽常量载入 | `0x080B82 ldi:20 R4=0x3F040`；`0xAD67C ldi:20 R6=0x3F040`；`0xAD6F8 ldi:20 R12=0x3F040` | check |
| helper 调用点 | `0xAD20A`（R4=0xACAFE）、`0xAD4EC`（R4=0xAD4F4）、`0xAD53E`/`0xAD548`（R4=0xACAFE）均解析到 `0xAD67C` | check |
| 函数头 | `0xAD4F4 st` 序言；`0xACAFE st R8` 序言；`0xACB04 ldi:20 R8=0x41A56` | check |
| 写槽站点普查 | immediate 可达写者恰为三处，载入点三处，B 段 0 处 | check |

## 3. 复现

```bash
cd <repo>
PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r41_slot3f040_watch.py
```

末行 `PASS=6 FAIL=0 INFO=13 STATIC=2 -> <工件 JSON>`，退出码 0；工作目录 `/home/poohfch/d300work/r41_slot3f040_watch` 运行结束后由探针删除。

## 4. 遗留项

1. `0xAD4F4` / `0xACAFE` 回调完整业务语义与上层 R5 subtype 实时值未闭环（本轮采样 R5 全 0 仅为该受控配方窗口）。
2. 窗口外（RAM 内指针表 / 帧相对寻址）是否存在间接写槽者不排除。
3. 硅级物理事件源到 vec 0x19 的直接映射仍未闭环（R39 遗留，RLT50 仅替身）。
4. `0x080516` boot 早期同值写槽的指令语义（为何零化 `0x3F040`）未单独归属到函数。

## 5. 清理说明

- 受控例临时目录已由探针删除（`rm -rf /home/poohfch/d300work/r41_slot3f040_watch`）；`_r41_run_*.sh` 临时包装脚本与 `/mnt/c/.../Temp/r41_*.out` 已删除；保留 `B3000112.bin`、`ctx_*`、`gate_*.log`。
- 本轮运行期间曾出现同探针重复实例并发（旧 JSON 被覆盖），已结束全部实例后以单实例重跑，本报告与 JSON 均为单实例最终结果（`counts=6/0/13/2`、`total_steps=14,999,919`、`truncated=False`）。