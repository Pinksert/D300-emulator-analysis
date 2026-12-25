# R38-B — 站点 0x0ACF2A（写 0x4184F=06）静态回溯闭环

- 轮次：Round 38-B（窄单问，承接 R37-C 遗留）
- 日期：2026-12-25
- 探针：`qemu-fr/tools/probe_r38_proto_byte06.py`
- 工件：`results/analysis/artifacts/r38_proto_byte06/r38_proto_byte06.json`
- QEMU 动态运行：**0 例**（纯静态反汇编 + R37-C 工件回放；未新起仿真）

## 1. 结论（先行）

1. **站点指令与寻址形式已静态定位**：`0x0ACF2A` = `stb r0, @(r13, r10)`
   （FR30 `stb $Ri,@(R13,Rj)`，op2=2；源 r0，基址 r10，偏移 r13）。
2. **指针链已静态回收，有效地址与动态命中一致**：
   - `r10 = 0x4184E`，来自 `0x0ACEF8` `ldi:20 r10, 268366 (0x4184E)`；
   - `r13 = 1`，来自 `0x0ACF28` `ldi:8 r13, 1`；
   - 有效地址 = `r13 + r10 = 1 + 0x4184E = 0x4184F`，与 R37-C watch 命中的
     目标字节 `0x4184F` 完全对上（探针断言 PASS）。
3. **`06` 的来源未闭环**：r0 的最后生产者是 `0x0ACF26` `ldub r0, [r4]`，
   r4 = `0x3F5CD`（`ldi:20@0xACF08`，i20=259533）；即 r0 是运行期从
   RAM/MMIO `0x3F5CD` 类地址加载的字节，**06 不是固件内立即数**。其字段语义
   （枚举 / 索引 / 位图 / 状态码）纯静态不可定性，记遗留，需 reglog/断点实证。
4. **所属函数与调用上下文**：站点位于函数体 `0x0ACEF2 .. 0x0ACF98`
   （序言 `stm1@0xACEF2` / `st@0xACEF4` / `enter@0xACEF6`，收尾 `leave@0xACF98`），
   该函数构建 RAM `0x4184x` 描述符块。直接 `call` 调用点在 A/B 固件中均为 0，
   32 位字面量函数指针在 A/B 固件中均为 0；**入口经间接调度（向量/表）进入，
   静态不可回收**。

## 2. 背景与锚点

- R37-C 全窗 watch（1 例受控实跑，trace_limit=15,000,000，`truncated=False`，
  `stopped_by=duration`）记录 `0x4184F` 共 4 笔，其中变值写仅 1 笔：
  `00→06 @step 153,295,156`，`watch_pc=0x000ACF2A`，`insn_pc=None`
  （step 超 trace_limit，trace.tr 无映射，口径同 R37-C §6.2）。
- 静态口径：`data/A3000111.bin`（A 段基址 `0x80000`）、`data/B3000112.bin`
  （B 段基址 `0x40000`），解码器复用 `emu/fr_emu.py` 的 `InsnTable`。
- 同描述符块兄弟字节动态取值（R37-C 工件）：`0x41848/9`=u16 2（`0x0ACFF4`）、
  `0x4184C/D`=u16（`0x0ACE56`/`0x0AD004`）、`0x4184E`=02（`0x0ACE44`）、
  `0x4184F`=06（`0x0ACF2A`）。

## 3. 静态回溯（函数体 0xACEF2..0xACF98）

### 3.1 站点前后关键指令

| PC | 指令 | 语义 / 中间值 |
|---|---|---|
| `0x0ACEF8` | `ldi:20 r10, 0x4184E` | r10 = 268366 = 0x4184E |
| `0x0ACEFC` | `ldi:20 r8, 0x41A61` | r8 = 268897（描述符兄弟字段） |
| `0x0ACF00` | `ldi:20 r11, 0xE6908` | r11 = 944392（源缓冲/表地址） |
| `0x0ACF04` | `ldi:20 r9, 0x41A5E` | r9 = 268894（描述符兄弟字段） |
| `0x0ACF08` | `ldi:20 r4, 0x3F5CD` | r4 = 259533（ldub 源基址） |
| `0x0ACF0C` | `ldub r0, [r9]` | r0 候选生产者（分支路径 A） |
| `0x0ACF1C` | `ldub r0, [r11]` | r0 候选生产者（分支路径 B） |
| `0x0ACF22` | `ldub r0, [r4]` | r0 候选生产者 |
| `0x0ACF26` | `ldub r0, [r4]` | **r0 最后生产者（站点前）** |
| `0x0ACF28` | `ldi:8 r13, 1` | r13 = 1（寄存器+寄存器寻址偏移） |
| `0x0ACF2A` | `stb r0, @(r13, r10)` | 有效地址 `r13+r10 = 0x4184F` |

### 3.2 地址链核对（探针断言）

- 站点指令 mn=`stb`、op2=2（`@(R13,Rj)`）、ri=0（源 r0）、rj=10（基址 r10）；
- r10 生产者立即数解码为 `0x4184E`，r13 生产者立即数解码为 `1`；
- 有效地址 `(r13 + r10) & 0xFFFFFFFF = 0x4184F`，与动态命中字节一致 → PASS。

### 3.3 r0 与 `06` 字段语义

- 站点前 r0 生产者序列共 9 条（含 `ldub`/`cmp`/`mul`/`stb` 旁路写），最近一条
  为 `0x0ACF26 ldub r0,[r4]`；r4 = `0x3F5CD`。
- `06` 是该 ldub 从运行期内存读出的字节，固件镜像内无对应 `ldi:8/20/32` 常量；
  函数内同时存在 `mul r0,[r9]*12`、按 32/12 比较分支等多路拼装，说明该字节由
  源缓冲字段换算/复制而来。**本轮不能把 06 定性为枚举、索引、位图或状态码**；
  与同块 `0x4184E=02` 一样，属描述符块内的运行期字段值。

### 3.4 调用上下文

- 函数序言 `stm1@0xACEF2`（保存 r4..r11）、`st@0xACEF4`、`enter@0xACEF6`；
  函数内多次 `call:d` 调用子过程（`0xACF42/0xACF64/0xACF7A/0xACF82/0xACF94`），
  并向 `0x41844`、`0x4184E`、`0x4184F`、`0x41A5E`、`0x41A61` 等 RAM 描述符
  字段写值。
- 静态查找：A/B 固件直接 `call`/`call:d` 到本函数（`0xACEF2`）的调用点 n=0；
  A/B 固件中存储 `0xACEF2` 的 32 位字面量函数指针 n=0。入口疑经调度表/向量
  间接进入，本轮未回收调用者。

## 4. R37-C 工件回放（0x4184F，4 笔）

| step | old→new | same | watch_pc | insn_pc |
|---|---|---|---|---|
| 22,617 | `00→00` | 是 | `0x00080518` | `0x080516`（boot 早期 32 位同值） |
| 56,266,343 | `00→00` | 是 | `0x000ACF2A` | None |
| 153,295,156 | `00→06` | **否** | `0x000ACF2A` | None |
| 287,340,705 | `06→06` | 是 | `0x000ACF2A` | None |

- 变值写仅 1 笔，new=`06`，站点 `0x0ACF2A`，与静态回溯一致。
- 同遍次（~153.29M 步）内写序：`0x4184E=02 @153,290,172` →
  `0x4184F=06 @153,295,156` → `0x41848/9=2 @153,295,649`，符合同一次描述符
  构建序列的写法。

## 5. 方法与边界

- 静态：A/B 固件只读反汇编，解码器口径同 R31/R36/R37；未改 C/H、未重建、未下载。
- 回放：`results/analysis/artifacts/r37_proto_window_fullwatch/r37_proto_window_fullwatch.json`。
- 边界：诊断激励（RLT50/TICK2/手工 UART3/poke/影子区）下的观测；不等同自然启动、
  真机时序或真机行为；未刷写机身固件。

## 6. 遗留（未闭环，不编造）

1. **r0=06 的字段语义**：需在 `0x0ACF2A` 挂 reglog/断点抓 r0..r15 与源地址
   `0x3F5CD` 内容，确认 06 是枚举、索引、位图还是状态码。
2. **函数调用者**：直接 call 与字面量指针均未命中，需追间接调度表/向量入口。
3. **ldub 源地址 `0x3F5CD`**（及 `0xE6908`/`0x3F4C8`）的运行期内容本轮未观测。
4. 实跑 `insn_pc=None`（step 超 trace_limit），静态函数定位仅依据 watch_pc 与
   反汇编，未与 trace.tr 交叉核对。

## 7. 计数与产物

- 探针：`PASS=12 FAIL=0 INFO=14 STATIC=8`；`py_compile` 通过；真实运行退出 0。
- QEMU 例数：**0**；仿真步数：0。
- 工件 14.7 KB（≤1MB）；函数体反汇编前 50 条入 JSON，全函数 74 条。

### 交付路径（WSL 绝对路径）

- `/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r38_proto_byte06.py`
- `/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r38_proto_byte06.md`
- `/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r38_proto_byte06/r38_proto_byte06.json`

## 8. 清理情况

- 探针临时工作目录 `/home/poohfch/d300work/r38_scratch` 由本轮人工脚本使用，
  结束后删除；`qemu-fr/tools/__pycache__/` 下本轮 `.pyc` 已移除。
- 未触碰 `B3000112.bin`、`ctx_*.raw`、`gate_*.log` 及其他轮次既有工件；未改动
  任何 C/H，未重建 QEMU，未做 git add/commit/push。
