# 条件分支差分测试（QEMU vs Oracle）

> 目标：给 Nikon D300 的 FR-V 模拟器补上 `tools/insn_diff.py` 唯一做不了的一类
> —— **20 条条件分支指令**。参考实现仍是 `emu/fr_emu.py`（Oracle）。
> 工装：`qemu-fr/tools/branch_diff.py`（新文件，复用 `insn_diff.py` 的 stub/QEMU/Oracle/比对机制；
> 未改任何现有源码或工具）。日期：2026-12-15。**实证**与**推断**分开标注。

## 0. 三条结论

1. **覆盖：20 / 20 条条件分支，38 / 40 个方向条目，默认 304 组（taken 144 组 + not-taken 160 组）
   全部一致，差异 0 组。**〔实证〕
   20 条里有 10 条延迟分支（`:d`：`bcd beqd bged bhid bled blsd bncd bnod bnvd bvd`）和
   10 条非延迟分支（`bgt bhi ble bls blt bn bno bnv bp bv`）。
   每个方向默认 8 组；`--cases 32` 加密跑 1,216 组、换种子 `424242` 再跑 304 组，
   **合计 1,824 组全部逐字段一致**。
   没做的只有 2 个方向条目：`bno:taken`、`bnod:taken` —— 条件码 `no` 在 Oracle 与 QEMU
   里都定义为**恒假**，taken 方向语义上不可达（§5）。
2. **QEMU 与 Oracle 差异：0 条指令、0 组失配。**〔实证〕
   所有用例的 34 个字段（pc + r0..r15 + PS 的 c/v/z/n/i/s/t/d0/d1/ilm/word +
   DR 的 tbr/rp/ssp/usp/mdh/mdl）逐项相等；延迟分支的延迟槽里放了真实的 `addn r6,r8`
   （`0xA268`，取自固件），两侧都执行了它（`r8: FFFFFFFF → FFFFFFFE`），
   且 taken / not-taken 两个方向的落点 PC 都正确。
3. **工装具有区分力**：`--negctl beqd` 故意把“预期下一条 PC”写成另一方向的地址，
   **2/2 组 FAIL**（QEMU 在 `dump-at` 处没命中 → 超时）：
   ```
   --- beqd/taken 真实预期=0x00040088，故意按 0x0004007E 判：
       FAIL（符合预期）：qemu 超时（dump-at 没命中？）
   --- beqd/not-taken 真实预期=0x0004007E，故意按 0x00040098 判：
       FAIL（符合预期）：qemu 超时（dump-at 没命中？）
   结果：2/2 组按预期 FAIL
   区分力自测 PASS：写错预期 PC 方向必然 FAIL
   ```
   〔实证〕另外，stub 在**非预期方向的落点也放了 `bra .` 护栏**（见 §1），走错方向会卡在
   护栏自环上、永远到不了 `dump-at`，不会出现“沿填充 nop 顺路滑到目标”的假通过。

---

## 1. 语义核对（先按 `fr_emu.py` 实证，不照手册猜）

### 1.1 目标 PC 与延迟槽（`emu/fr_emu.py`）

* **分支目标**（`fr_emu.py:850`）：`tgt = (pc + 2 + sx(rel9, 8) * 2) & M32`
  —— `rel9` 是 **8 位有符号字段**（`TABLE.decode` 返回的键名是 `rel9`，不是 `label9`），
  按 2 字节缩放；基准是 `branch_pc + 2`（延迟槽地址），**不是 `branch_pc + 4`**。
* **非延迟分支**（`bgt/bhi/ble/bls/blt/bn/bno/bnv/bp/bv`，`fr_emu.py:851-855`）：
  - `cond` 真：`self.pc = tgt`；`cond` 假：`_exec_one` 预置的 `pc = branch_pc + 2` 保留。
  - 即 **taken → tgt；not-taken → branch_pc + 2**（没有延迟槽）。
* **延迟分支**（`:d`，`fr_emu.py:363-368, 852-853`）：
  - 分支只设 `self.delay = tgt`（仅 taken 时），下一条仍先执行 `branch_pc + 2` 的延迟槽；
  - 延迟槽执行完后 `step()` 把 `pc` 置为 `tgt`（taken）或自然落到 `branch_pc + 4`（not-taken）。
  - 即 **taken → tgt；not-taken → branch_pc + 4**。
* **条件字典**（`fr_emu.py:841-847`）：`no` 恒为 `False`；`eq=Z`、`ne=!Z`、`c=C`、`nc=!C`、
  `n=N`、`p=!N`、`v=V`、`nv=!V`、`lt=V^N`、`ge=!(V^N)`、`le=(V^N)|Z`、
  `gt=!((V^N)|Z)`、`ls=C|Z`、`hi=!(C|Z)`。

> 核对结论：**团队交底里写的“not-taken 之后 PC = 分支地址 + 4”只对延迟分支成立；
> 10 条非延迟分支的 not-taken 是 `branch_pc + 2`。** 本工装按 `fr_emu.py` 的实际实现分层处理，
> 并通过全量差分反证了这一点（若按 +4 写非延迟分支的预期 PC，10 条非延迟分支的
> not-taken 都会 dump 不到而 FAIL）。〔实证 + 源码阅读〕
>
> QEMU 侧源码同式：`insns-impl.c:519-522` 的 `FR_COND_BRANCH` 用
> `pc_next + 2 + fr_sx(label9, 8) * 2`；延迟在 `fr_branch()`（`insns-impl.c:136-161`）
> 通过 `pending_pc/pending_valid` 在下一个 TB（延迟槽）收尾时还账。属于源码阅读，
> 运行时一致性由 §2/§3 的逐字段比对给出实证。

### 1.2 stub 布局与判据

stub（每个方向一份）按以下顺序生成：

```
[ldi:32 + mov 写 PS / MDH / MDL]
[16 × ldi:32 设 r0..r15]
[固件真实 cmpi #u4,Ri 一条]        ← 用 R[i] 初值决定 C/Z/N/V
[固件真实条件分支一条]            ← 取固件字节，只重定位（相对位移不变）
(仅 :d) [固件真实 addn r6,r8]      ← 延迟槽，不改标志但改 r8，验证确实执行
[预期下一条 PC：bra . 自环 = dump-at 停机点]
[另一方向落点：bra . 护栏；中间用 nop 填充]
```

* 标志状态只用 4 种由单条 `cmpi #u4,Ri`（`u4 >= 1`，固件实例）必可达的形态：
  `pos=(C0,Z0,N0,V0)`（`Ri=u4+1`）、`zero=(0,1,0,0)`（`Ri=u4`）、
  `neg=(1,0,1,0)`（`Ri=u4-1`）、`ovf=(0,0,0,1)`（`Ri=0x80000000`）。
  工装在造用例前用 `fr_emu._sub` 同式对派生标志做断言自检。
* **只用位移为正且 `tgt > fallthrough` 的固件实例**：否则两个方向落到同一 PC，方向不可分。
  在 `Firmware.instances`（每个助记符上限 256 个实例）里，20 条分支各自可用实例数为
  25（`bnod`）~253（`ble`），无一条缺实例。
* 目标分支、`cmpi`、`addn`、`nop` 均来自 `data/B3000111.bin` 扫描出的真实字节并回读校验；
  不手写机器码。唯一 `encode(...)` 的是 setup（与 `insn_diff.py` 相同的 `ldi:32/mov`）
  和 `bra .` 自环。
* **判据（三层）**：
  a. QEMU 有 dump 文件、非超时、快照 `steps > 0`；
  b. QEMU dump 的 `pc == 预期下一条 PC`；
  c. QEMU 快照与 Oracle（`frbox.machine.create('d300-b')` + 同一 stub +
  `run(stop_addrs=[预期 PC])`）的 **34 字段全等**。
* 每次启动都带 **`D300_BOOT_STUB=1`**（`insn_diff.qemu_state` 内部已设置），
  不启用任何 `D300_*` 设备开关。

---

## 2. 最小闭环证据（`beqd` 两个方向各 1 组）

命令（WSL 里）：

```bash
python3 qemu-fr/tools/branch_diff.py --demo beqd
```

两侧执行同一份 138 字节 stub。`beqd` 是延迟分支（`beq:d`）：

### 2.1 taken 用例

* 目标指令（固件真实字节）：`0xF206  beq:d {op1:15, cc:2, rel9:6}`（固件偏移 `0x1822`）
* 标志：`cmpi #8,r3`（`0xA883`，固件偏移 `0xB04`），`r3=8` → `Z=1`（`C0 Z1 N0 V0`）
* 分支 PC = `0x0004007A`，`tgt = 0x4007A + 2 + 6*2 = 0x00040088`
* stub 尾部（前面 0x40000..0x40078 为 PS/MDH/MDL/r0..r15 装载，逐条回读校验通过）：

```
@0x00040078  0xA883  cmp #8,r3      ; cmpi #8,r3
@0x0004007A  0xF206  beq:d rel9=6   ; BRANCH
@0x0004007C  0xA268  addn r6,r8     ; DELAY(addn r6,r8)
@0x0004007E  0xE0FF  bra .          ; GUARD(not-taken)  ← 若错误地不跳会卡这里
@0x00040080..0x40086  0x9FA0 ×4     ; PAD
@0x00040088  0xE0FF  bra .          ; LOOP(expected)    ← dump-at
```

QEMU 命令（`--demo` 原样打印）：

```bash
D300_BOOT_STUB=1 /home/poohfch/qemu/build-fr/qemu-system-fr -M d300-b \
  -bios /home/poohfch/d300work/branch_diff/stubs/beqd_taken_00.bin \
  -display none -serial none -monitor none \
  -global fr-cpu.dump-at=0x40088 \
  -global fr-cpu.dump-file=/home/poohfch/d300work/branch_diff/stubs/beqd_taken_00.json
```

QEMU 快照 `pc=0x00040088 steps=29`；Oracle `stop_addrs=[0x00040088]` 到达同一 PC。
两侧 34 个字段一致（`diff_states = []`），见 §2.3 表。
其中 `r8: 0xFFFFFFFF → 0xFFFFFFFE`（`addn r6+r8`，`r6=FFFFFFFF`），说明延迟槽确实执行；
`ps.word: 0x001F070F → 0x001F0704`（`cmpi` 把 Z 置 1、清 C/V/N），说明标志设置生效。

### 2.2 not-taken 用例

* 目标指令（固件真实字节）：`0xF20E  beq:d {op1:15, cc:2, rel9:14}`（固件偏移 `0xFFCA`）
* 标志：`cmpi #1,r4`（`0xA814`，固件偏移 `0x335E`），`r4=2` → `C0 Z0 N0 V0`
* 分支 PC = `0x0004007A`，预期下一条 PC（延迟槽之后）= `0x0004007E`；
  `tgt = 0x4007A + 2 + 14*2 = 0x00040098`（在另一方向，放护栏自环）

```
@0x00040078  0xA814  cmp #1,r4      ; cmpi #1,r4
@0x0004007A  0xF20E  beq:d rel9=14  ; BRANCH
@0x0004007C  0xA268  addn r6,r8     ; DELAY(addn r6,r8)
@0x0004007E  0xE0FF  bra .          ; LOOP(expected)    ← dump-at
@0x00040080..0x40096  0x9FA0 ×12    ; PAD
@0x00040098  0xE0FF  bra .          ; GUARD(taken)      ← 若错误地跳会卡这里
```

QEMU 命令：

```bash
D300_BOOT_STUB=1 /home/poohfch/qemu/build-fr/qemu-system-fr -M d300-b \
  -bios /home/poohfch/d300work/branch_diff/stubs/beqd_nottaken_00.bin \
  -display none -serial none -monitor none \
  -global fr-cpu.dump-at=0x4007E \
  -global fr-cpu.dump-file=/home/poohfch/d300work/branch_diff/stubs/beqd_nottaken_00.json
```

QEMU 快照 `pc=0x0004007E steps=29`；Oracle `stop_addrs=[0x0004007E]` 到达同一 PC。
延迟槽同样执行（`r8: 0xFFFFFFFF → 0xFFFFFFFE`），但分支不成立、落到 `0x4007E`。

### 2.3 两侧输出（34 字段）

| 字段 | taken QEMU | taken Oracle | not-taken QEMU | not-taken Oracle |
|---|---|---|---|---|
| pc | 0x00040088 | 0x00040088 | 0x0004007E | 0x0004007E |
| r0 | 0xFFFFFFFF | 同 | 0xFFFFFFFF | 同 |
| r1 | 0xFFFFFFFF | 同 | 0xFFFFFFFF | 同 |
| r2 | 0xFFFFFFFF | 同 | 0xFFFFFFFF | 同 |
| r3 | 0x00000008 | 同 | 0xFFFFFFFF | 同 |
| r4 | 0xFFFFFFFF | 同 | 0x00000002 | 同 |
| r5 | 0xFFFFFFFF | 同 | 0xFFFFFFFF | 同 |
| r6 | 0xFFFFFFFF | 同 | 0xFFFFFFFF | 同 |
| r7 | 0xFFFFFFFF | 同 | 0xFFFFFFFF | 同 |
| r8 | 0xFFFFFFFE | 同 | 0xFFFFFFFE | 同 |
| r9..r15 | 0xFFFFFFFF | 同 | 0xFFFFFFFF | 同 |
| ps.c | 0 | 同 | 0 | 同 |
| ps.v | 0 | 同 | 0 | 同 |
| ps.z | 1 | 同 | 0 | 同 |
| ps.n | 0 | 同 | 0 | 同 |
| ps.i | 0 | 同 | 0 | 同 |
| ps.s | 0 | 同 | 0 | 同 |
| ps.t | 1 | 同 | 1 | 同 |
| ps.d0 | 1 | 同 | 1 | 同 |
| ps.d1 | 1 | 同 | 1 | 同 |
| ps.ilm | 31 | 同 | 31 | 同 |
| ps.word | 0x001F0704 | 同 | 0x001F0700 | 同 |
| dr.tbr | 0x000EFC00 | 同 | 0x000EFC00 | 同 |
| dr.rp | 0 | 同 | 0 | 同 |
| dr.ssp | 0x0003F000 | 同 | 0x0003F000 | 同 |
| dr.usp | 0 | 同 | 0 | 同 |
| dr.mdh | 0xFFFFFFFF | 同 | 0xFFFFFFFF | 同 |
| dr.mdl | 0xFFFFFFFF | 同 | 0xFFFFFFFF | 同 |

> 上表即 `branch_diff.py --demo beqd` 输出中两侧 JSON 快照的逐字段对照；
> 表中 r9..r15 合并为一行（共 7 个寄存器，两侧也逐项相等），r0..r15 合计 16 个字段全部覆盖。
> Oracle 侧未比 `steps`（QEMU `steps` 只用来验证“真的 dump 到了”这一层判据，
> 两次都是 29 > 0；Oracle 的 `run` 以 `stop_addrs` 命中为到达判据）。

---

## 3. 全量覆盖表（20 条分支 × 两个方向）

可用实例数 = `Firmware.instances` 前 256 个里满足 `tgt > fallthrough` 的固件真实实例数
（默认 8 组/方向时从中轮换选取，taken/not-taken 取不同位移段）。

| 助记符 | 形态 | 条件 | 可用实例 | taken（8 组/方向） | not-taken（8 组/方向） |
|---|---|---|---:|---|---|
| bcd | `bc:d` 延迟 | `C` | 26 | 8/8 PASS | 8/8 PASS |
| beqd | `beq:d` 延迟 | `Z` | 249 | 8/8 PASS | 8/8 PASS |
| bged | `bge:d` 延迟 | `!(V^N)` | 187 | 8/8 PASS | 8/8 PASS |
| bgt | `bgt` 非延迟 | `!((V^N)\|Z)` | 227 | 8/8 PASS | 8/8 PASS |
| bhi | `bhi` 非延迟 | `!(C\|Z)` | 156 | 8/8 PASS | 8/8 PASS |
| bhid | `bhi:d` 延迟 | `!(C\|Z)` | 91 | 8/8 PASS | 8/8 PASS |
| ble | `ble` 非延迟 | `(V^N)\|Z` | 253 | 8/8 PASS | 8/8 PASS |
| bled | `ble:d` 延迟 | `(V^N)\|Z` | 180 | 8/8 PASS | 8/8 PASS |
| bls | `bls` 非延迟 | `C\|Z` | 230 | 8/8 PASS | 8/8 PASS |
| blsd | `bls:d` 延迟 | `C\|Z` | 140 | 8/8 PASS | 8/8 PASS |
| blt | `blt` 非延迟 | `V^N` | 185 | 8/8 PASS | 8/8 PASS |
| bn | `bn` 非延迟 | `N` | 45 | 8/8 PASS | 8/8 PASS |
| bncd | `bnc:d` 延迟 | `!C` | 174 | 8/8 PASS | 8/8 PASS |
| bno | `bno` 非延迟 | 恒假 | 45 | —（不可达，§5） | 8/8 PASS |
| bnod | `bno:d` 延迟 | 恒假 | 25 | —（不可达，§5） | 8/8 PASS |
| bnv | `bnv` 非延迟 | `!V` | 134 | 8/8 PASS | 8/8 PASS |
| bnvd | `bnv:d` 延迟 | `!V` | 84 | 8/8 PASS | 8/8 PASS |
| bp | `bp` 非延迟 | `!N` | 138 | 8/8 PASS | 8/8 PASS |
| bv | `bv` 非延迟 | `V` | 125 | 8/8 PASS | 8/8 PASS |
| bvd | `bv:d` 延迟 | `V` | 64 | 8/8 PASS | 8/8 PASS |

保存的三次运行：

| 运行 | 参数 | 用例数 | 结果 | 耗时（实测） |
|---|---|---:|---|---:|
| 主跑 | 默认（`--cases 8 --seed 20261215`） | 38 方向条 × 8 = **304**（taken 144 + not-taken 160） | **304/304 一致** | 1.1 s |
| 加密 | `--cases 32` | 38 × 32 = **1,216**（taken 576 + not-taken 640） | **1216/1216 一致** | 3.3 s |
| 换种子 | `--cases 8 --seed 424242` | **304** | **304/304 一致** | 1.1 s |
| 合计 | | **1,824 组** | **全部一致，0 组失配** | |

原始输出在 WSL `~/d300work/branch_diff/`：
`report_8.txt`、`report_32.txt`、`report_seed424242.txt`、`demo_beqd.txt`、`negctl_beqd.txt`。
默认运行的头部：

```
用例：20 条助记符，38 个方向条，共 304 组；并发 10；耗时 1.1s
种子 seed=20261215；固件 B3000111.bin；D300_BOOT_STUB=1；cmpi 实例 14 种；nop=0x9FA0；延迟槽 addn=0xA268 (r8+=r6)
...
未做用例 / 跳过的方向：
  bno:taken          条件码 no 恒为假，方向不可达
  bnod:taken         条件码 no 恒为假，方向不可达

合计：304/304 组一致
PASS：所有方向用例都与 Oracle 逐字段一致
```

### 3.1 差异项

**无。** 1,824 组里没有任何一组的任一字段出现 QEMU ≠ Oracle。〔实证〕
这包括 delayed taken/not-taken 的落点 PC、延迟槽 `addn` 的寄存器副作用、
`cmpi` 后的 N/Z/V/C 标志位、以及未参与条件判断的 T/D0/D1/ILM/DR 等字段。
根据本轮用例，**没有发现条件分支（或其延迟槽/目标计算）在 QEMU 与 Oracle 之间的语义差异**。〔实证〕

---

## 4. 区分力自测（`--negctl beqd`）

做法：stub 与正常用例完全相同，只把“预期 PC”故意换成**另一方向的落点**，再拿它去
`dump-at` 和 Oracle `stop_addrs`。QEMU 在错误 PC 上永远等不到执行，必然 FAIL。

```bash
python3 qemu-fr/tools/branch_diff.py --negctl beqd
```

实际输出：

```
=== 区分力自测（--negctl beqd）：故意把预期 PC 写成另一方向 ===
--- beqd/taken 真实预期=0x00040088，故意按 0x0004007E 判：
    FAIL（符合预期）：qemu 超时（dump-at 没命中？）
--- beqd/not-taken 真实预期=0x0004007E，故意按 0x00040098 判：
    FAIL（符合预期）：qemu 超时（dump-at 没命中？）
结果：2/2 组按预期 FAIL
区分力自测 PASS：写错预期 PC 方向必然 FAIL
```

（`--negctl` 对超时用 2 s 上限；退出码 0 表示“确实按预期 FAIL”。）〔实证〕
另一个保障是护栏自环：即使不靠超时，走错方向也会被 `GUARD` 的 `bra .` 卡住，
不可能到达 `LOOP(expected)` 产生假通过。

---

## 5. 未做成用例的分支 / 方向，以及原因

| 项 | 为什么没做 |
|---|---|
| `bno:taken`、`bnod:taken` | 条件码 `no` 恒假。Oracle：`emu/fr_emu.py:841` 的 cond 字典 `"no": False`；QEMU：`qemu-fr/target/fr/insns-impl.c:55-56` 的 `case FR_CC_NO: tcg_gen_movi_i32(d, 0)`，`insns-impl.c:554-555` 的 `FR_COND_BRANCH(bno/bnod, FR_CC_NO, ...)`。两个方向里 taken 在语义上不可能发生；本轮只测了 not-taken（各 8 组，均一致）。【源码实证】 |
| `callr` / `callrd` / `jmpd` / `inte` | 不在本任务的 20 条条件分支范围内（团队交底里也写明可顺带、非必须）。本工装未覆盖，仍留给后续。 |
| 负位移 / 位移为 0 或 1 的固件实例 | 工装只取 `tgt > fallthrough` 的实例（否则两方向同 PC，方向不可分，或目标落在分支前）。这是**实例筛选**，不是分支种类缺失；每条分支都有 ≥25 个可用实例。 |

### 局限（避免高估）

1. 只比较 34 个架构字段，不比较内存内容和 `steps`（QEMU 侧多出 boot stub 的步数；
   本工装的 setup/分支/`addn`/`nop` 都不写内存，所以内存本就不作为判据）。
2. `steps` 只用于判据 a（>0 且非超时），不参与 QEMU/Oracle 对齐。
3. 初始 PS 的 S、I 固定为 0（沿用 `insn_diff.py` 的 `rand_state`），不注入中断；
   条件判断只依赖 C/Z/N/V，与 S/I/T/D0/D1/ILM 无关。
4. 分支指令的重定位：固件实例只保留原相对位移，分支被搬到 stub 的固定位置
   （`branch_pc` 约 `0x4007A`）；不依赖固件原有绝对地址。
5. 覆盖的是固件里实际出现过的位移范围（前 256 个实例内的正位移），不是全部 8 位有符号位移值；
   负位移目标路径未做（会被筛选掉）。〔推断：目标公式 `pc+2+2*rel9` 对负位移是同一算术式，
   但本轮没有为负位移单独造用例。〕

---

## 6. 复现

```bash
# 在 WSL 里；仓库根 = D300-emulator-analysis
cd qemu-fr

# 最小闭环（beqd 两个方向各 1 组；打印命令、stub 布局、两侧 34 字段）
python3 tools/branch_diff.py --demo beqd

# 主跑（20 条 × 双向，每方向 8 组；约 1 s）
python3 tools/branch_diff.py

# 加密 / 换种子 / 单条
python3 tools/branch_diff.py --cases 32
python3 tools/branch_diff.py --cases 8 --seed 424242
python3 tools/branch_diff.py --only beqd,bgt --cases 4

# 区分力自测（写错方向必须 FAIL）
python3 tools/branch_diff.py --negctl beqd
```

依赖：`qemu-system-fr`（默认 `~/qemu/build-fr/qemu-system-fr`，可用 `QEMU=` 覆盖）、
`data/B3000111.bin`、`emu/`（Oracle）。临时文件在 `$HOME/d300work/branch_diff`
（可用 `BRANCH_DIFF_WORK` 覆盖）。本工装**只读**现有源码与固件，未改任何既有文件。
