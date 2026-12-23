# R7：Task6 `wai_flg(4,0x780)` 上游与 `wup_tsk(5)` 回调槽（`0x3F074`）定位

- 基线：Round 6（commit `7f19ae3`）；固件 `data/A3000111.bin`；QEMU 复用本地 WSL 既有 `/home/poohfch/qemu/build-fr/qemu-system-fr`，未改模型/未重编译。
- 探针：`qemu-fr/tools/probe_r7_task6_callback.py`（**9 PASS 0 FAIL 1 INFO**）；产物 `results/analysis/artifacts/r7_task6_callback/`。

## 1. 结论先行

1. **Task6 等待点已定位**：Task6（入口 `0x0A6A30`，TCB `0x45AD8`）在 **`0x0A7FC6` 执行 `wai_flg(flag=4, mask=0x780, mode=2)`**；flag4 对象 `0x45C68` 位模式字 `+0x08=0x00000000`，等待队列指针链指向 Task6 TCB（`0x45AD8`），与 TCB `+0x14=0x780` 一致。
2. **Task6 上游置位者（覆盖 0x780 = bit7/8/9/10 = 0x80/0x100/0x200/0x400）**：A 镜像 `set_flg(4, …)` 立即数站点中覆盖这些位的为
   - bit7 `0x80`：`0x0A9474`、`0x0A953E`
   - bit8 `0x100`：`0x0A93A6`
   - bit9 `0x200`：`0x0A9612`、`0x0A9636`、`0x0A9652`（另有 `0x0A8158` 等）
   - bit10 `0x400`：`0x0A93FA`、`0x0A9444`
   1.2M 步自然 trace 中上述站点**命中全 0**，flag4 终态位模式 0；即 Task6 等待的事件从未发生。
3. **`wup_tsk(5)` 六站点的调用者/条件**：六站点位于共享回调处理函数 `0xA687A` / `0xA6964` 等（`0xA68AC/0xA690E/0xA6960/0xA698E/0xA69D0/0xA6A2C`）。这些入口被作为函数指针写入 **回调槽 `0x3F074`**（注册点 `0xA655C/0xA65EE/0xA66CC/0xA6786/0xA683E` → `st` 到 `0x3F074`）。Task5 当前运行路径在 `0xA66CC→0xA66D4` 写入 `0x000A687A`；采样槽值 `0x3F074=0x000A687A`。相邻槽 `0x3F07C=0x000A93AE`（正是一个 `set_flg(4,0x400)` 站点 `0x0A93FA` 所在函数）。
4. **vec 0x23（UART1 RX）是槽 `0x3F074` 的调用者之一**：向量表 `0x0FFF70` 指向 ISR `0x080D8A`；该 ISR 读取 `0x3F074`，非 0 则 `call [slot]`（同槽在 `0x08E76C/0x08E944/0x08EC26/0x08ECE8/0x0F8660` 等 ISR 也被引用）。动态开启 `D300_A_UART1=1 D300_A_UART1_IRQ=1` 并注入 9 字节后：
   - 日志出现 `raise RX IRQ vec=0x23 lvl=1 (cnt=9 thresh=2)` 与 `受理中断 vec=0x23 lvl=1 ret=0x000fe510 -> 0x00080d8a`（D1/D2 PASS）；
   - 但采样 `0x3F074` 仍为 `0x0A687A`，Task5/Task6/Task1 TCB 仍 WAITING，`flag3`/`flag4` 位模式仍 0（D3~D8 PASS）。
   - 静态解释（候选，待断点确认）：`0xA687A` 开头 `btstl` 检查状态区 bit（候选字节 `0x3FF99` bit7），未置位则跳过 `wup_tsk(5)` 分支直接返回；UART1 RX 事件不满足该事件位，因此回调虽可能被调用却不唤醒 Task5。
5. **R6→R7 因果串联**：Task5 睡眠等待 `wup_tsk(5)` 的事件位；Task6 等待 flag4 位 7~10；两者都没有对应外设/事件回调实际发生；下一步应追 **谁写状态字 `0x3FF99` bit7** 与 **谁调用 `set_flg(4, 0x80/0x100/0x200/0x400)` 站点**（可能来自同一事件回调表其它槽）。

## 2. 关键地址表

| 项 | 值 |
|---|---|
| Task6 入口 / TCB | `0x0A6A30` / `0x45AD8` |
| Task6 等待点 | `0x0A7FC6` `wai_flg(flag4, mask 0x780, mode 2)` |
| flag4 对象 | `0x45C68`（模式字 `0x45C70`，等待队列头→`0x45AD8`） |
| `wup_tsk(5)` 六站点 | `0x0A68AC, 0x0A690E, 0x0A6960, 0x0A698E, 0x0A69D0, 0x0A6A2C` |
| 回调槽 | `0x3F074`（当前 `0x000A687A`）；相邻 `0x3F07C`=`0x000A93AE` |
| 槽调用 ISR | `0x080D8A`（vec 0x23，向量表 `0x0FFF70`） |
| UART1 IRQ 动态结果 | `vec=0x23 lvl=1` 受理→`0x080D8A`，但 T5/T6/T1 仍 WAITING，flag3/4=0 |

## 3. 复现

```bash
cd qemu-fr && python3 tools/probe_r7_task6_callback.py
```

## 4. 未闭环与下一步

1. 用断点/短 trace 确认 `0x080D8A` 是否实际 `call 0xA687A`，以及 `0xA6892 btstl` 的精确字节地址与位号。
2. 找状态位（候选 `0x3FF99` bit7）的置位站点/ISR；找 `set_flg(4)` 站点 `0x0A93A6/0x0A93FA/0x0A9444/0x0A9474/0x0A953E/0x0A9612/0x0A9636/0x0A9652` 的调用者或回调槽（与 `0x3F074` 同表）。
3. A 侧 vec 0x13/14/19/1A 回调槽、T7 flag12→T19/T22、辅助 DMA 观测回填、SER50 边界维持 R5/R6 口径，本轮无新伪结论。