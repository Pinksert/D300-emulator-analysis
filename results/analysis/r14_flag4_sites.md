# R14：Task6 `flag4=0x780` 置位站点与 vec 0x25 回调槽 `0x3F07C → 0xA93AE` 静态定位

日期：2026-12-23 夜（Round 14）
探针：`qemu-fr/tools/probe_r14_flag4_sites.py`（静态，10 PASS）
基线：Round 13 `451cba8`

## 结论

1. **A 侧 vec 0x25 派发器 `0x080DDA` 读回调槽 `0x3F07C`**（`0x080DE2 ldi 0x3F07C; 0x080DE6 st`），向量表 `vec 0x25 → 0x080DDA`。
2. **槽 `0x3F07C = 0xA93AE`**，注册点 `0xA8218..0xA8220`；同一初始化块还把 `0xA9560` 写入槽 `0x3F020`（`0xA8222..0xA822A`）。
3. **`0xA93AE` 是 `set_flg(4, 0x400)` 站点**：开头将槽 `0x3F0E4` 清 0（`0xA93DE st [r3]`），读状态 `0x45658` 的 bit3（`0xA93EA btstl #8`），条件成立时 `borh #8` → `0xA93F2 ldi 0x400` → `0xA93F6 ldi 0xD0` → `0xA93FA int`（svc `set_flg(4,0x400)`）。
4. **槽 `0x3F0E4` 状态机**：`0xA92E8` 自切换到 `0xA9616` 并写回槽（`0xA9318..0xA931C`）；两副本分别含 `set_flg(4,0x100)`（`0xA93A6`）与 `0xA9636` 分支。
5. **Task6 仍不会被上一链唤醒**：`0xA7FC6` 为 `wai_flg`（svc 0xD0，`0xA7FC4 extsb`），掩码 `0x780 = 0x080|0x100|0x200|0x400`。R13 自然链 `D300_A_D592=1` 只置 `flag3=0x2000`，`flag4=0`；且 `0xA93AE` 单站只给 `0x400`，其余三位需其他站点补齐，故 Task6 仍未闭环。
6. **下一步**：追 `0x45658` bit3 的置位条件（决定 vec 0x25 → `0xA93AE` 是否能自然触发）、以及 `0x3F020=0xA9560` 与 `0x3F0E4` 两副本对应 `0x80/0x100/0x200` 的触发事件；确认 A 侧 vec 0x25 的模型事件源（目前 `D300_DISP_DONE_IRQ` 走 B 侧 0x042AD2，A 侧尚无自然投递路径）。

## 边界

- 本轮为静态解码断言，未改动 QEMU 源码（无新环境开关）；动态行为仍以 R13 自然长跑 `results/analysis/artifacts/r13_d592/r13_d592_natural.json` 为准。
- `0xA93AE` 的 `0x45658` bit3 语义、`set_flg(4,0x400)` 是否能满足 Task6 的 AND 等待均未动态验证，留待 Round 15。