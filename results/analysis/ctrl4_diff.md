# 控制流四条（jmpd / callr / callrd / inte）差分测试（QEMU vs Oracle）

> 目标：给 FR-V 里最后 4 条没有自动化验收的控制流指令补差分用例：
> `jmpd`、`callr`、`callrd`、`inte`。参考实现仍是 `emu/fr_emu.py`（Oracle），
> 判据仍以 Oracle 的 `_do` 实际分支为准，不照手册猜。
> 工装：`qemu-fr/tools/ctrl4_diff.py`（新增文件；复用 `insn_diff.py` 的
> 固件扫描/stub/QEMU/Oracle/34 字段比对与 `branch_diff.py` 的 `run_qemu`；
> 未改任何既有源码或工具，未 commit，未跑 `parity_run.sh` / `ninja install`）。
> 日期：2026-12-15。〔实证〕与〔源码阅读/推断〕分开标注。

## 0. 三条结论

1. **覆盖：4 条里做成了 3 条（`jmpd`、`callr`、`callrd`），`inte` 未做成（0 组）。**
   这 3 条是**无条件**控制流（跳转/调用），**不存在 taken/not-taken 两条方向**，
   只有“唯一路径（taken）”；每条实际验收组数如下（默认 16 组/条 +
   `--cases 32 --seed 424242` + `--cases 48 --seed 7`，共 96 组/条）：

   | 指令 | 唯一路径（taken） | not-taken 路径 | 合计一致 | 固件真实实例覆盖的 `Ri` |
   |---|---|---|---|---|
   | `jmpd` | 96/96 | 0（无条件，不存在） | 96/96 | `r12,r14`（2 种 word） |
   | `callr` | 96/96 | 0（无条件，不存在） | 96/96 | `r0,r3,r5,r6,r7,r8,r11,r12,r13,r14`（10 种 word） |
   | `callrd` | 96/96 | 0（无条件，不存在） | 96/96 | `r0,r8,r10,r12`（4 种 word） |
   | `inte` | 未做（0 组） | — | — | 无法套三层判据，见 §5 |

   **合计 288/288 组一致（每条 96 组），0 组失配。** 另每条各跑了 1 组
   `--demo` 最小闭环（3/3 一致），见 §2。〔实证〕
   每条都额外做了返回地址/延迟槽/栈指针的显式语义核验（§2.1、§4）。
2. **QEMU 与 Oracle 差异：已做的 3 条指令、288 组中 0 条指令、0 组失配。**
   34 个字段（pc + r0..r15 + PS 11 位 + DR 6 项）逐组全等；`callr`/`callrd`
   两侧都把返回地址写进 **RP（dr1）**（分别是 `指令PC+2` / `指令PC+4`），
   **没有压栈**（SSP 保持 `0x0003F000`、R15 初值不变），两侧一致；
   `jmpd`/`callrd` 的延迟槽 `addn r6,r8` 两侧都确实执行（例如
   `r8: 0xFFFFFFFF → 0xFFFFFFFE`），且最终 PC 都是 `R[Ri]` 的值。没有需要逐条
   列出的失配项（`diff_states = []`）。〔实证〕
3. **区分力自测：预期 PC 写错、护栏位置写错都必然 FAIL，且护栏在运行期确有作用。**
   三条指令各跑：
   ```
   --negctl       结果：1/1 组按预期 FAIL / 区分力自测 PASS：写错预期 PC 必然 FAIL
   --negctl-guard FAIL（符合预期）：护栏位置不对：预期护栏在 0x0004007E，实际 bra 自环在 ['0x0004007C']
                  区分力自测 PASS：护栏位置写错必然 FAIL
   --guard-test   护栏在位：QEMU FAIL（超时）、Oracle FAIL；护栏换成 nop：QEMU 顺路滑到预期 PC 并 dump 成功
                  → 护栏自测 PASS（没有护栏就会假通过）
   ```
   〔实证，完整输出见 §4〕

---

## 1. 语义核对（先按 `fr_emu.py` 实际分支，不照手册猜）

### 1.1 四条指令在 Oracle 与 QEMU 的真实实现

| 指令（name / mnemonic） | Oracle `emu/fr_emu.py` | QEMU `qemu-fr/target/fr/` | 结论 |
|---|---|---|---|
| `jmpd`（`jmp:d @Ri`） | `_do`：`if mn == "jmp:d": self.delay = r[g("ri")]`（`fr_emu.py:803-805`）；`step()` 先执行 `pc+2` 延迟槽，再把 `pc = self.delay`（`fr_emu.py:363-368`） | `trans_jmpd` 调 `fr_jump_to(ctx, cpu_r[a->ri], true)`（`insns-impl.c:463-467`）；`fr_jump_to` 把目标写 `pending_pc/pending_valid` 结束 TB（`insns-impl.c:164-174`）；延迟槽在下个 TB 执行，TB 尾按 `pending_pc` 跳走（`translate.c:319-327`） | 目标取 `R[Ri]` 原值；延迟槽先跑，然后 `pc = R[Ri]` |
| `callr`（`call @Ri`） | `_do`：`mn in ("call","call:d")` 且 `"rel12" not in v` 时 `tgt = r[g("ri")]`；`self._set_dr(1, pc + 2)`；`mn=="call"` 则 `self.pc = tgt`（`fr_emu.py:806-819`） | `trans_callr`：`tcg_gen_movi_i32(cpu_rp, ctx->base.pc_next + 2)` + `fr_jump_to(ctx, cpu_r[a->ri], false)`（`insns-impl.c:490-495`） | **返回地址写 RP(dr1)，不压栈**；`pc = R[Ri]` |
| `callrd`（`call:d @Ri`） | `_do`：同分支取 `tgt = r[g("ri")]`；`self._set_dr(1, pc + 4)`；`self.delay = tgt`（`fr_emu.py:806-819`），延迟槽 `pc+2` 后跳目标 | `trans_callrd`：`cpu_rp = pc_next + 4` + `fr_jump_to(ctx, cpu_r[a->ri], true)`（`insns-impl.c:497-502`） | **返回地址写 RP(dr1)**（值 = 指令 PC+4，即延迟槽之后）；延迟槽先跑，再 `pc = R[Ri]` |
| `inte` | `_do`：`if mn == "inte": self.unimpl_seen["inte"] += 1; self.halted = True; self.halt_reason = "inte 断点 @..."`（`fr_emu.py:894-899`） | `trans_inte` 调 `gen_helper_fr_illegal`（`insns-impl.c:1467-1473`）；`HELPER(fr_illegal)` 置 `cs->halted=1, exception_index=EXCP_HLT, cpu_loop_exit`（`helper.c:20-30`） | **两侧都是调试断点停机**：不走向量表、不压 PS/PC、不碰 TBR/SSP |

> **重要修正（交接描述 vs 源码事实）**：交接材料里按手册推测 `inte` 会“走陷阱向量
> （TBR 表）并压栈 PS/PC”。实际读 Oracle 与 QEMU 实现，**两侧都把它当调试断点
> 直接停机**，根本没有向量入口，也没有压栈（`fr_emu.py` 的 `eit()/vector_addr()`
> 是 `int` 和硬件中断走的，`inte` 分支在它之前就 `halted=True` 了）。因此不存在
> “在 stub 里放陷阱处理器 / 写 TBR” 的路线；详见 §5。〔源码阅读 + 实证〕
>
> 另外，`callr`/`callrd` 的返回地址在 QEMU 侧用 `ctx->base.pc_next`：在
> `fr_tr_translate_insn` 里 `pc = ctx->base.pc_next` 取的是**本条指令 PC**，
> `pc_next` 要等 `trans_*` 返回后（`translate.c:280`）才推进成 `pc+len`；所以
> `pc_next+2` / `pc_next+4` 与 Oracle 的 `pc+2` / `pc+4` 同值。运行时实证见 §2.1
> （若按误读的“pc_next 已推进”算，`callr` 的 RP 会差 2，34 字段会立刻报失配）。〔源码阅读 + 实证〕

### 1.2 stub 机制与判据

stub（每条指令每种初态一份）完全沿用 `insn_diff.py` 的 setup（`ldi:32` + `mov`，
逐条回读校验），目标指令字节与 `nop`（`0x9FA0`）、延迟槽 `addn`（`0xA268`，
`r8 += r6`）均从 `data/B3000111.bin` 扫真实实例，不手写目标机器码。
唯一 `encode(...)` 的是 setup 与 `bra .` 自环（与既有两套工装同写法）。

```
setup（120 字节：写 PS/MDH/MDL + r0..r15；其中目标寄存器 R[Ri] 被改写为 T）
<目标指令 @ B=0x40078>（固件真实字节）

jmpd : B+2 addn（延迟槽）; B+4 bra .【护栏=真实 fall-through】; B+6 nop(pad);
       T=B+8 bra .【dump-at 预期 PC】
callr: B+2 bra .【护栏=真实 fall-through=预期 RP】; B+4/B+6 nop(pad);
       T=B+8 nop（目标第一条，Oracle 会执行它）; T+2=B+10 bra .【dump-at 预期 PC】
callrd: B+2 addn（延迟槽）; B+4 bra .【护栏=真实 fall-through=预期 RP】; B+6 nop(pad);
       T=B+8 nop; T+2=B+10 bra .【dump-at 预期 PC】
```

* **护栏放在真实 fall-through**：`jmpd` 与 `callrd` 是 `B+4`（延迟槽之后），
  `callr` 是 `B+2`（无延迟槽）。目标 `T` 放在护栏之后 `B+8`。
  若跳转没发生或落错到 fall-through，执行会卡在护栏 `bra .` 自环上，永远到不了
  `dump-at` ⇒ QEMU 超时 FAIL、Oracle `stop_addrs` 到不了 ⇒ FAIL；**不会**顺着
  pad `nop` 滑到 `T` 假通过（§4.3 的 `--guard-test` 用“把护栏换成 nop”反证了这一点）。
* 目标 `T` 对 `callr`/`callrd` 先放一条 `nop`，`dump-at` 指 `T+2`：这样快照同时
  覆盖“已跳到 `R[Ri]`”“目标第一条已执行”“RP/SSP 等 34 字段”；Oracle 用
  `run(stop_addrs=[T+2])` 在同一条**之前**停，口径与 QEMU `dump-at` 一致。
* 每次启动 QEMU 都带 `D300_BOOT_STUB=1`；Oracle 用
  `frbox.machine.create('d300-b') + load(同一 stub) + c.pc=0x40000 + c.dr[0]=TBR + run(stop_addrs)`。
* **三层判据缺一不可**：
  a. QEMU 有 dump 文件、非超时、`steps > 0`（`branch_diff.run_qemu`）；
  b. dump 的 `pc == 预期 PC`；
  c. 与 Oracle 同 stub 的 **34 字段**（pc + r0..r15 + PS 的 c/v/z/n/i/s/t/d0/d1/ilm/word +
     DR 的 tbr/rp/ssp/usp/mdh/mdl）全等（`insn_diff.diff_states`）。
* 额外语义自检（不替代 34 字段，只是把“要证的语义”显式断言）：
  `callr`/`callrd` 的 `dr.rp == 指令PC+2/+4`、`dr.ssp == 0x3F000`、`r15` 初值不变；
  PC 等于预期。任一不满足也记 FAIL。
* 布局自检 `check_layout`：`fall-through` 处必须正好是 `GUARD` 的 `bra .`，
  预期 PC 处必须是 `bra .` 自环；每次建 stub 都跑，`--negctl-guard` 靠它拦住写错的护栏位置。
* **注意固件扫描上限**：`insn_diff.Firmware` 的索引对每个 `(mnemonic, base)` 最多
  留 `cap=256` 条实例。本报告里的“实例 256”是**该上限内的索引样本数**，不是固件里
  该指令出现总次数；`jmpd` 样本中只有 `r12/r14` 两种 word，`callr` 10 种 word
  （10 个不同 `Ri`），`callrd` 4 种 word（4 个不同 `Ri`），`inte` 49 条（同一 word）。
  因硬要求“目标指令字节从固件扫真实实例、不手写机器码”，未出现的 `Ri` 编码没有
  自造补测——这是覆盖范围，不是失配。〔实证 + 源码阅读〕

---

## 2. 最小闭环（`jmpd`）

命令（WSL）：

```bash
cd qemu-fr
python3 tools/ctrl4_diff.py --demo jmpd
```

关键输出（原样）：目标指令 `0x9F0E  jmp:d {ri:14}`（固件真实字节）；
`stub = ~/d300work/ctrl4_diff/stubs/jmpd_00.bin (130 字节)`；分支 PC `0x00040078`，
目标 `T=0x00040080`，护栏 `0x0004007C`；初态 `r14=0x00040080`（即 T），
`PS=0x001F070F, MDH=MDL=0xFFFFFFFF`（第一组为全 1 初态，便于观察延迟槽副作用）。

stub 尾部布局（逐条回读校验）：

```
@0x00040078  0x9F0E  jmp:d {ri:14}          ; TARGET
@0x0004007A  0xA268  addn {rj:6, ri:8}      ; DELAY(addn r6,r8)
@0x0004007C  0xE0FF  bra {label9:255}       ; GUARD(fallthrough)
@0x0004007E  0x9FA0  nop                    ; PAD
@0x00040080  0xE0FF  bra {label9:255}       ; LOOP(expected)=TARGET
```

QEMU 命令：

```bash
D300_BOOT_STUB=1 /home/poohfch/qemu/build-fr/qemu-system-fr -M d300-b \
  -bios /home/poohfch/d300work/ctrl4_diff/stubs/jmpd_00.bin \
  -display none -serial none -monitor none \
  -global fr-cpu.dump-at=0x40080 \
  -global fr-cpu.dump-file=/home/poohfch/d300work/ctrl4_diff/stubs/jmpd_00.json
```

QEMU 快照（`pc=0x00040080`, `steps=28`）与 Oracle 状态
（`stop_addrs=[0x00040080]`）——**两侧 34 字段逐项如下（完全相同）**：

```json
{
  "pc": 262272,
  "r": [
    4294967295, 4294967295, 4294967295, 4294967295,
    4294967295, 4294967295, 4294967295, 4294967295,
    4294967294, 4294967295, 4294967295, 4294967295,
    4294967295, 4294967295, 262272, 4294967295
  ],
  "ps": {
    "c": 1, "v": 1, "z": 1, "n": 1, "i": 0, "s": 0,
    "t": 1, "d0": 1, "d1": 1, "ilm": 31, "word": 2033423
  },
  "dr": {
    "tbr": 982016, "rp": 0, "ssp": 258048, "usp": 0,
    "mdh": 4294967295, "mdl": 4294967295
  }
}
```

（QEMU 与 Oracle 两份 JSON 除本段未列出的 `firmware` 等外壳字段外，34 个字段值
逐一相同；`insn_diff.diff_states(qemu_norm, oracle) == []`。）
逐字段比对行：`逐字段比对：一致（34 字段全等）`；延迟槽行：
`延迟槽副作用：r8 初态 0xFFFFFFFF → qemu=0xFFFFFFFE oracle=0xFFFFFFFE`；
`语义自检：PASS`；`最小闭环结果：1/1 一致`。〔实证〕

### 2.1 `callr` / `callrd` / `jmpd` 最小闭环的 34 字段对照

三条指令各 1 组 `--demo` 的完整 34 字段（QEMU 与 Oracle 对每组均完全相同；下表
G 与 O 合并写作“两侧值”）：

| 字段 | `jmpd` demo | `callr` demo | `callrd` demo |
|---|---|---|---|
| 目标指令 | `0x9F0E jmp:d ri=r14` | `0x9717 call ri=r7` | `0x9F1A call:d ri=r10` |
| 分支 PC / T | `0x40078` / `0x40080` | `0x40078` / `0x40080` | `0x40078` / `0x40080` |
| 预期 PC（dump-at） | `0x40080` | `0x40082`（T+2） | `0x40082`（T+2） |
| 护栏 PC / fall-through | `0x4007C` / `0x4007C` | `0x4007A` / `0x4007A` | `0x4007C` / `0x4007C` |
| `pc` | `0x00040080` | `0x00040082` | `0x00040082` |
| `r0..r7` | 全 `0xFFFFFFFF` | 全 `0xFFFFFFFF` 除 `r7=0x00040080` | 全 `0xFFFFFFFF`（`r8=0xFFFFFFFE` 见下） |
| `r8` | `0xFFFFFFFE` | `0xFFFFFFFF` | `0xFFFFFFFE` |
| `r9..r15` | `r14=0x00040080`，其余全 `0xFFFFFFFF` | 全 `0xFFFFFFFF` | `r10=0x00040080`，其余全 `0xFFFFFFFF` |
| `ps.c/v/z/n/i/s` | `1/1/1/1/0/0` | `1/1/1/1/0/0` | `1/1/1/1/0/0` |
| `ps.t/d0/d1/ilm` | `1/1/1/31` | `1/1/1/31` | `1/1/1/31` |
| `ps.word` | `0x001F070F` | `0x001F070F` | `0x001F070F` |
| `dr.tbr` | `0x000EFC00` | `0x000EFC00` | `0x000EFC00` |
| `dr.rp` | `0x00000000`（未调用） | `0x0004007A`（=B+2） | `0x0004007C`（=B+4） |
| `dr.ssp` | `0x0003F000`（未变） | `0x0003F000`（未压栈） | `0x0003F000`（未压栈） |
| `dr.usp/mdh/mdl` | `0 / 0xFFFFFFFF / 0xFFFFFFFF` | 同左 | 同左 |
| 两侧 diff | `[]` | `[]` | `[]` |
| 显式语义自检 | 延迟槽执行 `r8-1` | `rp==B+2`、SSP/r15 未变 | `rp==B+4`、延迟槽执行 `r8-1` |

`callr`/`callrd` 的 QEMU/Oracle 两侧返回地址语义打印（原样）：

```
返回地址语义：预期 dr.rp=0x0004007A；qemu=0x0004007A oracle=0x0004007A；ssp qemu=0x0003F000 oracle=0x0003F000（未压栈）
返回地址语义：预期 dr.rp=0x0004007C；qemu=0x0004007C oracle=0x0004007C；ssp qemu=0x0003F000 oracle=0x0003F000（未压栈）
```

〔实证〕结论：`callr`/`callrd` 的返回地址在**专用寄存器 RP（dr1）**而不是栈；
`callr` 存 `指令 PC+2`，`callrd` 存 `指令 PC+4`；QEMU 与 Oracle 一致。

---

## 3. 全量结果（3 条 × 3 组种子）

实际跑的三轮（均 `D300_BOOT_STUB=1`、固件 `B3000111.bin`、nop=0x9FA0、
延迟槽 addn=0xA268）：

| 轮次 | 命令 | jmpd | callr | callrd | 合计 |
|---|---|---|---|---|---|
| 默认 | `python3 tools/ctrl4_diff.py` | 16/16 | 16/16 | 16/16 | 48/48 |
| 换种子加密 | `python3 tools/ctrl4_diff.py --cases 32 --seed 424242` | 32/32 | 32/32 | 32/32 | 96/96 |
| 换种子加密 | `python3 tools/ctrl4_diff.py --cases 48 --seed 7` | 48/48 | 48/48 | 48/48 | 144/144 |

合计：每条 **96/96** 组一致，总计 **288/288** 组一致，差异 0 组。
每条覆盖的 `Ri` 与 word 种类见 §0 表（受固件真实实例与索引 cap=256 限制）。
（`--demo` 另跑 3 组各 1/1 一致，未重复计入 288。）

### 3.1 初态覆盖

`--cases` 每组按 `insn_diff.rand_state` 生成：第 0 组全 1、第 1 组全 0、
之后轮换 `0x7FFFFFFF/0x80000000`、`0/1` 与随机（PS 的 S=0、I=0 固定，
ILM 随机；MDH/MDL 随机）；再把目标寄存器 `R[Ri]` 改写为 `T=0x40080`。
延迟槽 `addn r6,r8` 在 `jmpd`/`callrd` 中每条都执行，且 `callrd` 有 `Ri=r8`
的真实实例（此时延迟槽写 `r8`，但跳转目标在 `callrd` 执行时已捕获旧值）——
两侧都一致（覆盖了“延迟槽写目标寄存器”的时序）。〔实证〕

### 3.2 逐字段核对口径

* 34 字段 = 1(pc) + 16(r0..r15) + 11(PS: c/v/z/n/i/s/t/d0/d1/ilm/word) + 6(DR: tbr/rp/ssp/usp/mdh/mdl)，
  与 `insn_diff.count_fields()` 同口径；`steps` 不参与对齐（只判 `>0`）。
* Oracle 侧每例都新建 `d300-b` 机器；`c.pc=0x40000`（跳过 boot stub 直接跑 stub 头），
  `c.dr[0]=0xEFC00`。
* QEMU 侧不注入中断、不挂设备开关；`dump-at` 在目标状态那条**翻译之前**触发
  （`helper.c:fr_dump` 写 35 字段 JSON 后 `exit(0)`）。

---

## 4. 区分力自测（原样输出）

### 4.1 `--negctl`：故意把预期 PC 写成护栏/fall-through 地址

```
=== 区分力自测（--negctl jmpd）：故意把预期 PC 写成护栏/fall-through 地址 ===
--- jmpd 真实预期=0x00040080，故意按 0x0004007C（护栏地址）判：
    护栏 PC=0x0004007C fall-through=0x0004007C 目标 T=0x00040080
    FAIL（符合预期）：qemu 超时（dump-at 没命中？）
结果：1/1 组按预期 FAIL
区分力自测 PASS：写错预期 PC 必然 FAIL
```

```
=== 区分力自测（--negctl callr）：故意把预期 PC 写成护栏/fall-through 地址 ===
--- callr 真实预期=0x00040082，故意按 0x0004007A（护栏地址）判：
    护栏 PC=0x0004007A fall-through=0x0004007A 目标 T=0x00040080
    FAIL（符合预期）：qemu 超时（dump-at 没命中？）
结果：1/1 组按预期 FAIL
区分力自测 PASS：写错预期 PC 必然 FAIL
```

```
=== 区分力自测（--negctl callrd）：故意把预期 PC 写成护栏/fall-through 地址 ===
--- callrd 真实预期=0x00040082，故意按 0x0004007C（护栏地址）判：
    护栏 PC=0x0004007C fall-through=0x0004007C 目标 T=0x00040080
    FAIL（符合预期）：qemu 超时（dump-at 没命中？）
结果：1/1 组按预期 FAIL
区分力自测 PASS：写错预期 PC 必然 FAIL
```

（`--negctl` 故意把预期 PC 换成护栏地址，QEMU 实际跳去 `T`、永远等不到 dump-at，
2 秒上限内超时 → FAIL；Oracle 同样到不了错误预期。三条退出码均为 0，表示
“确实按预期 FAIL”。）〔实证〕

### 4.2 `--negctl-guard`：故意把护栏位置写错

```
=== 区分力自测（--negctl-guard jmpd）：故意把护栏位置写错 ===
真实护栏/fall-through=0x0004007C；故意写成 0x0004007E
    FAIL（符合预期）：护栏位置不对：预期护栏在 0x0004007E，实际 bra 自环在 ['0x0004007C']
结果：布局自检拦住了写错的护栏位置
区分力自测 PASS：护栏位置写错必然 FAIL
```

`callr`（真实 `0x4007A`，写成 `0x4007C`）与 `callrd`（真实 `0x4007C`，写成
`0x4007E`）同样按预期 FAIL，输出格式同上，退出码 0。〔实证〕

### 4.3 `--guard-test`：护栏运行期确有作用（没有护栏会假通过）

```
=== 护栏运行期自测（--guard-test jmpd）===
正常预期 PC=0x00040080；故意把 r14 指向 fall-through/护栏 0x0004007C
--- 护栏在位：
    QEMU FAIL（符合预期）：qemu 超时（dump-at 没命中？）
    Oracle：FAIL（符合预期）：Oracle 没到自环：pc=0x0004007C reason=
--- 对照：把 0x0004007C 的 bra . 换成 nop（无护栏）：
    QEMU 从 fall-through 顺路滑到 0x00040080 并 dump 成功（steps=30）→ 没有护栏就会假通过
    Oracle 对照：也到达 0x00040080
结论：护栏在位必 FAIL；护栏位置写错/缺失则会假通过 → 护栏与布局自检必要
护栏自测 PASS
```

`callr`（`r13→0x4007A`，无护栏时滑到 `0x40082` dump 成功 steps=31）与
`callrd`（`r12→0x4007C`，无护栏时滑到 `0x40082` dump 成功 steps=31）同样
`护栏自测 PASS`，退出码 0。〔实证〕
这证明：**护栏不是装饰**——没有它，走错落到 fall-through 会沿 pad nop 滑到预期
PC 产生假通过；而 `--negctl-guard` 的布局自检保证工装不会把护栏放错位置。

---

## 5. 未做成：`inte`（如实记账）

### 5.1 为什么没做成

1. **Oracle 的 `inte` 语义是停机，不是走向量表/压栈**〔源码阅读〕：
   `emu/fr_emu.py:894-899`：
   ```python
   if mn == "inte":
       # CGEN 注释：inte = "interrupt for emulator"，即调试器断点指令
       self.unimpl_seen["inte"] = self.unimpl_seen.get("inte", 0) + 1
       self.halted = True
       self.halt_reason = f"inte 断点 @0x{pc:08X}"
       return
   ```
   它没有调用 `self.eit(...)`，没有读 TBR/向量槽，没有写 SSP/栈。
2. **QEMU 也是停机**〔源码阅读〕：`target/fr/insns-impl.c:1467-1473`
   `trans_inte` → `gen_helper_fr_illegal` → `helper.c:20-30` 置 `cs->halted=1,
   exception_index=EXCP_HLT, cpu_loop_exit`（也不走向量表、不压栈）。
3. **没有“下一条可取指的 PC”可做 dump-at**：`dump-at` 探针插在下一条指令的翻译
   路径上（`translate.c:234-241`），CPU 已 `halted`，QEMU 不会再翻译/执行下一条，
   dump 文件不会生成；Oracle 在 `pc = 指令PC+2` 处 `halted=True` 也不会到
   `stop_addrs` 的 bra 自环。因此三层判据的 (a)/(b)/(c) 全部没有落点，硬造会导致
   把“没跑到”当成“没命中”的假阴性（本仓库已知陷阱）。
4. 交接里建议的“stub 覆盖 `0xEFC00` 放陷阱处理器 / 在两侧写 TBR 寄存器”不适用：
   两侧 `inte` 都不查 TBR；且 TBR 由 `D300_BOOT_STUB=1` / Oracle reset 设为
   `0xEFC00` 只是板级默认值，与 `inte` 执行路径无关。按“返回地址与陷阱入口必须
   以 `fr_emu.py` 的实现为准，不要照手册猜”的要求，不硬来、不放宽判据。

### 5.2 实际取证（`python3 tools/ctrl4_diff.py --probe-inte`）

```
inte 指令：0x9F30 inte {'op1': 9, 'op2': 15, 'op3': 3, 'op4': 0}（固件真实字节 0x9F30）；stub 回读校验：OK
stub 布局：setup(120B) + inte@0x00040078 + bra .@0x0004007A

Oracle（frbox d300-b，同 stub，stop_addrs=[0x0004007A]）：
  pc=0x0004007A steps=23 halted=True halt_reason='inte 断点 @0x00040078' unimpl={'inte': 1}

QEMU 命令：
  D300_BOOT_STUB=1 /home/poohfch/qemu/build-fr/qemu-system-fr -M d300-b -bios /home/poohfch/d300work/ctrl4_diff/probe_inte_tmp.bin -display none -serial none -monitor none -global fr-cpu.dump-at=0x4007A -global fr-cpu.dump-file=/home/poohfch/d300work/ctrl4_diff/probe_inte.json -d guest_errors -D /home/poohfch/d300work/ctrl4_diff/probe_inte.log
  （3s 上限；QEMU 停机后不会退出，故预期超时）
  rc=None timed_out=True dump文件=不存在
  guest_errors 日志：FR: 未实现/非法指令 @0x00040000（阶段 1 骨架，语义在阶段 2 补齐）

结论：两侧都停在 inte 上（不跳向量、不压栈），没有“下一条可取指 PC”，dump-at 无法生成快照 ⇒ 34 字段三层判据无法成立，记为未做成。
      （Oracle pc=0x0004007A 是 _exec_one 先自增 pc+2 后置 halted；QEMU helper 不改 env->pc，日志里的地址还是 TB 起点。）
```

〔实证〕补充读数：
* Oracle `steps=23` 包含 setup 的 22 条 + `inte` 1 条；`halted=True`，
  `halt_reason='inte 断点 @0x00040078'`，`unimpl={'inte': 1}`，`pc=0x4007A`（`_exec_one`
  先 `pc += 2` 再执行 `_do`）。
* QEMU 在 `inte` 处停机不退出，`dump-at` 永远不命中；`-d guest_errors` 日志只有
  `FR: 未实现/非法指令 @0x00040000`（QEMU 的 `env->pc` 在 TB 内还是 TB 起点，
  不是具体指令 PC，且该 helper 与“未实现指令”共用），**无法从 QEMU 侧导出停机瞬间
  的 34 字段**。
* 这不算“已证实指令语义差异”：Oracle/QEMU 都停了、都没有走向量与压栈；只是
  QEMU 停机路径的 `env->pc` 刷新/日志地址与 Oracle 的 `pc+2` 不一致且没有 dump 可
  比，所以按硬要求记为**未做成（0 组）**，不把它算进 40/34 字段验收。

### 5.3 其他缺口/局限（避免高估）

1. **无条件控制流没有 not-taken 方向**：`jmpd`/`callr`/`callrd` 没有条件码，
   只有唯一路径；“走错路径”用 `--negctl`、`--negctl-guard`、`--guard-test`
   负向自测覆盖，不计入正向验收组数。
2. **`Ri` 覆盖只到固件真实实例**：`jmpd` 样本只有 `r12,r14`；`callr` 10 个不同
   `Ri`；`callrd` 4 个不同 `Ri`（见 §0）。未出现的 `Ri` 没有手写机器码补测
   （遵守“指令字节从固件扫真实实例”）。目标地址 `T` 固定为 stub 内 `0x40080`；
   未测其它合法目标地址（如 RAM）——两侧都只依赖 `R[Ri]` 的值，`T` 只是坐标；
   但这是覆盖范围，不是已排除风险的全集。
3. **不比较内存与 `steps`**：本工装只比 34 个架构字段，不比较 RAM/ROM 内容；
   `callr`/`callrd` 的“未压栈”由 `dr.ssp` 不变、`r15` 初值不变以及 Oracle/QEMU
   源码（写 RP、无内存写）支撑；`steps` 只判 `>0`（QEMU 侧含 boot stub 步数）。
4. **`inte` 没有 34 字段验收**：见 §5.1/§5.2；若将来允许改 QEMU/Oracle 加入
   停机状态导出（例如在 `fr_illegal` 前后 dump 或加语义选项），可以再补，但本轮
   遵守“不改既有源码/工具、不放宽判据”。

---

## 6. 交付与复现

新增文件（仅此两项在仓库内；其余运行产物在 `$HOME/d300work/ctrl4_diff`）：
* `qemu-fr/tools/ctrl4_diff.py`
* `results/analysis/ctrl4_diff.md`（本报告）

```bash
# 在 WSL 里；仓库根 = D300-emulator-analysis
cd qemu-fr

# 最小闭环（三条各 1 组；打印命令、stub 布局、两侧 34 字段）
python3 tools/ctrl4_diff.py --demo jmpd
python3 tools/ctrl4_diff.py --demo callr
python3 tools/ctrl4_diff.py --demo callrd

# 默认全量：jmpd/callr/callrd 各 16 组 + inte 记缺口
python3 tools/ctrl4_diff.py

# 换种子加密
python3 tools/ctrl4_diff.py --cases 32 --seed 424242
python3 tools/ctrl4_diff.py --cases 48 --seed 7

# 区分力自测（预期 PC 写错 / 护栏位置写错 / 护栏运行期自测）
python3 tools/ctrl4_diff.py --negctl jmpd
python3 tools/ctrl4_diff.py --negctl callr
python3 tools/ctrl4_diff.py --negctl callrd
python3 tools/ctrl4_diff.py --negctl-guard jmpd
python3 tools/ctrl4_diff.py --guard-test jmpd

# inte 取证（明确标注：不是 34 字段验收）
python3 tools/ctrl4_diff.py --probe-inte
```

退出码约定：0 = 全部一致（或负向自测按预期 FAIL / `--probe-inte` 完成）；
1 = 有失配或自测失败；2 = 用法/环境错误。依赖
`~/qemu/build-fr/qemu-system-fr`（可用 `QEMU=` 覆盖）、`data/B3000111.bin`、
`emu/`（Oracle）。本工装只读现有源码与固件，未改任何既有文件。


---

## 6. 2026-12-16 更新：`inte` 已按手册实现真陷阱并纳入差分

- 手册 §7.92 p190 / §4.5.2 p46：`INTE` 无操作数（0x9F30）；`SSP-=8`（先压 PS，再压
  PC+2，栈顶=PC+2）；`ILM=4`；`S=0`；`I 不变`；`PC=(TBR+0x3D8)`（倒序向量 #9）；无延迟槽。
- 两侧已改：Oracle `eit(..., keep_i=True)` + `inte → eit(9, 4, keep_i=True)`；
  QEMU `fr_eit_ex(clear_i)` + `HELPER(fr_op_inte)` + `trans_inte`（`pc+2`、`DISAS_JUMP`）。
- `ctrl4_diff.py`：`inte` 改为 16 组真用例（setup 用 `mov r0,DR0` 设 TBR 指向 stub 内
  向量槽；handler 用 `ld @(0,R15),r0` / `ld @(4,R15),r1` 读回栈顶 ret_pc 与栈上旧 PS）；
  全量 **64/64 PASS**（jmpd/callr/callrd/inte 各 16/16）。
- 区分力：`--negctl inte` 超时 FAIL；`--negctl-guard inte` 布局自检 FAIL。
- `oracle_sem_test.py` 新增 A8（33 项手册判据），**300/300 PASS**；
  `coverage_ledger.py` → **168/168（100.0%）**。
