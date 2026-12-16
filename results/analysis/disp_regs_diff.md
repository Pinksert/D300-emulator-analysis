# d300_disp 寄存器微差分与 Oracle PrioEncoder 修复

日期：2026-12-16 晚
基线：`562c203`（cop* 陷阱）之后

## 1. 背景

`device-acceptance.md` §6 记录：`d300_disp` 的 `0x3F4`（位图写）/`0x3FC`（最高优先级读）
硬件编码器在固件黄金窗口与 300k–2.4M 步配置里 `FR-DISP: 优先级查询` 恒为 0 ——
固件路径没有观测点，现有 `probe_disp.sh` 只覆盖了 `0x44` 请求/撤销半边。

## 2. 新增 `qemu-fr/tools/disp_regs_diff.py`

用自制 FR 程序直接访问设备寄存器（不依赖固件执行到）：

```
setup: ldi32 r0..r15 = 0（拉齐 QEMU boot stub 入口残留寄存器与 Oracle 复位全 0）
ldi32 r0,#val ; ldi32 r1,#0x3F4 ; st r0,@r1 ; ldi32 r1,#0x3FC ; ld @r1,r2 ; bra .
```

QEMU：`D300_BOOT_STUB=1` + `D300_DISPATCH=1`，`-bios <stub>` + `dump-at=<loop>`；
Oracle：`frbox.machine.create('d300-b', dispatch=True)` + `load(<stub>)`，
`cpu.pc=0x40000`、`dr[0]=TBR`、`run(stop_addrs=[loop])`。
每组比较 34 字段（`insn_diff` 同一口径）并断言结果寄存器。

### 用例与结果：13/13 PASS

| 用例 | 期望 |
|---|---|
| 字写 `FFFFFFFF` / `80000000` / `50800000` / `00000001` / `00000000` / `00000002` / `00000004` / `00010000` → 读 `0x3FC` | `clz32(v)` = 0 / 0 / 1 / 31 / **32** / 30 / 29 / 15 |
| 逐字节写 `50 00 80 00` 到 `0x3F4..0x3F7` → 读 `0x3F4` 与 `0x3FC` | `0x50008000` / 1 |
| 只写字节 2（`0x80` 到 `0x3F6`）后立刻读 `0x3FC`（中途读） | 16（实时按当前位图编码） |
| 写 `0x3F8`=FFFFFFFF（空洞）→ 读 `0x3F8`/`0x3F4`/`0x3FC` | 0 / 0x80000000（原值不被污染）/ 0 |
| 复位后直接读 `0x3F4`/`0x3FC` | 0 / **32** |
| `0x44` 写字节 1 → 读回 1；写 0 → 读回 0 | 1 / 0 |

## 3. 发现并修复 Oracle 模型 bug

`emu/frbox/dev_prio.py`（Oracle `PrioEncoder`）：

1. **复位值错**：`__init__` / `reset()` 把 `last_out = 0`；空位图（全 0）前导零个数是
   **32**（本模块自己的注释与 `0x00000000 → 32` 用例都这么写）。复位后未写就读 `0x3FC`
   会得到 0，而 QEMU `d300_prio_of(0) = clz32(0) = 32`。→ 改 `last_out = 32`。
2. **只在写完第 4 个字节时刷新**：`write` 仅当 `off==3` 才重算 `last_out`，`read` 返回缓存。
   逐字节写中途读会读到旧值（如只写 `0x3F6=0x80` → 旧值 0，应 16）。→ 新增 `_value()`
   按当前 `buf` 实时 `clz`，`read` 直接返回实时编码（与 QEMU 模型一致）。
   `lookups` 计数仍保持"写完第 4 字节 +1"不变（`frbox_selftest.test_sched` 的
   `查询累计 5 次` 断言保持通过）。

## 4. Gate 接入

`probe_disp.sh` 保留原固件 A/B/C 断言与"优先级查询=0"观察打印；脚本末尾调用
`disp_regs_diff.py`，`fw_rc` 与 `reg_rc` 都为 0 才 PASS。`gate_all.sh` 仍 **32 行**。

验证：
- `python3 tools/disp_regs_diff.py` → **13/13 PASS**
- `bash tools/probe_disp.sh` → 固件 A/B/C + 微差分全 PASS
- `frbox_selftest.test_sched` → 全 OK
- `bash tools/gate_all.sh` → **32 行全绿**（`~/d300work/gate_35.log`）
