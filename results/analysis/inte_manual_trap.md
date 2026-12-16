# INTE 真陷阱实现（手册 §7.92）与覆盖总账 168/168

日期：2026-12-16 下午
提交基线：`805cae8` 之后（本轮改动见 `git log -1`）

## 1. 手册判据（CM71-00101-5E §7.92 p190 / §4.5.2 p46）

- 汇编格式 `INTE`，**无操作数**，编码 `0x9F30`（手册没有 `INTE #u4`）。
- 调试用软件陷阱（供仿真器/调试器用），操作：

```
SSP - 4 -> SSP ; PS    -> (SSP)       ; 先压 PS
SSP - 4 -> SSP ; PC+2  -> (SSP)       ; 再压返回地址（栈顶=PC+2）
ILM <- 4 ; S <- 0 ; I 不变
PC  <- (TBR + 3D8H)                   ; 倒序向量 #9：TBR + (255-9)*4
```

- 标志：S 清 0；**I / N / Z / V / C 均不变**；无延迟槽。
- 旧实现两侧都把它当"调试断点停机"（Oracle `halted`，QEMU `fr_illegal →
  EXCP_HLT`），不压栈、不查 TBR —— 是双方共同的简化，不是硬件行为。
  本轮在 **QEMU 与 Oracle 两侧同时**按手册实现真陷阱。

## 2. 代码改动

| 侧 | 文件 | 改动 |
|---|---|---|
| Oracle | `emu/fr_emu.py` | `eit(vec, level=None, keep_i=False)` 增 `keep_i`；`inte` 从停机改为 `self.eit(9, 4, keep_i=True)`（此时 `_exec_one` 已把 `self.pc` 推进到 PC+2，压栈即 PC+2；`keep_i=True` 保 I 不变；`level=4` 置 ILM=4；`eit` 内切 S=0/系统栈并读 `vector_addr(9)=TBR+0x3D8`）。删除 `unimpl_seen["inte"]` |
| QEMU | `target/fr/fr_ops.h` | `fr_eit` 拆为 `fr_eit_ex(..., bool clear_i)`；原 `fr_eit` 保持 `clear_i=true` 包装，不改其它 EIT 入口 |
| QEMU | `target/fr/helper.c` | 新增 `HELPER(fr_op_inte)(env, ret_pc)` → `fr_eit_ex(env, 9, 4, ret_pc, false)`（唯一差别：I 位不清零） |
| QEMU | `target/fr/helper.h` | `DEF_HELPER_2(fr_op_inte, void, env, i32)` |
| QEMU | `target/fr/insns-impl.c` | `trans_inte` 从 `fr_illegal/NORETURN` 改为 `gen_helper_fr_op_inte(tcg_env, pc_next + 2)` + `DISAS_JUMP`（与 `trans_int` 同口径：翻译时 `pc_next` 仍是本条地址） |

## 3. 验收

### 3.1 Oracle 手册判据定向 `oracle_sem_test.py`（新增 A8，33 项）

- 编码 `0x9F30`；4 组 `(S,I,ILM,flags)`：`(0,0,0x1F,0000)` / `(1,1,0x00,1010)` /
  `(0,1,0x0A,0101)` / `(1,0,0x04,1111)`；每组断言 8 项：PC、PS（S=0/ILM=4/I 保持/
  N/Z/V/C 保持）、SSP、r15=SSP、`[SSP]=PC+2`、`[SSP+4]=旧 PS`、USP 保持、无延迟槽。
- 结果：**300/300 PASS**（原 267 + 33）。

### 3.2 控制流差分 `ctrl4_diff.py`（`inte` 16/16，全量 64/64）

- `inte` 从"跳过"改为真用例；16 组轮转 `S=0/1`、`I=0/1`、
  `ILM=0/0x1F/4/0x0A`；`S=0` 时给 RAM 内对齐的合法 SSP，`S=1` 时 USP 存 dr.usp。
- stub 布局（脚本自检 + 回读校验）：
  - setup 先 `ldi:32 #TBR, r0 ; mov r0, DR0` 把 TBR 设为 stub 内相对值；
  - `B: inte`（0x9F30）
  - `B+2: bra .`（**护栏 = 压栈的 PC+2 = 返回地址**）
  - `T=B+4: ld @(0,R15),r0`（栈顶 ret_pc）; `T+2: ld @(4,R15),r1`（栈上旧 PS）
  - `B+8: bra .`（dump-at / stop_addrs）
  - `B+10: nop` pad；`B+12: 4 字节大端 T`（即向量槽 `TBR+0x3D8` 所在地）
- 三层判据：QEMU 有 dump 且 pc 正确；Oracle 同 stub 到同一 PC；34 字段全等。
  额外语义自检：PS（S=0/ILM=4/I 不变）、r15/SSP/USP、栈顶 r0=PC+2、
  栈上 r1=旧 PS、dr.tbr=设定值。
- 结果：**64/64 PASS**（jmpd/callr/callrd/inte 各 16）。
- 区分力：
  - `--negctl inte`（预期 PC 写成护栏 B+2）→ QEMU 超时无 dump，**按预期 FAIL**；
  - `--negctl-guard inte`（护栏位置故意写错）→ 布局自检拦下，**按预期 FAIL**。

### 3.3 覆盖总账

`coverage_ledger.py`：已实现 **168** = 黄金窗口 57 + 差分 111
（insn_diff 82 + branch_diff 21 + ctrl4_diff 4 + cop_diff 4）
→ **168/168（100.0%），剩余 0**。

### 3.4 全量闸门

`bash tools/gate_all.sh` **32 行全绿**（见 `~/d300work/gate_33.log`），含：
`oracle_sem_test 300/300`、`控制流四条差分 64/64`、`覆盖总账 168/168`、
35 字段/13 检查点/中断注入 12/12/boot stub/指令分布与序列等全部通过。

## 4. 文档同步

- `qemu-fr/docs/insn-coverage.md`：§7.1.2 改为 4/4 做成；§5.2 账面 168/168；
  删除旧 `--probe-inte` 说法。
- `qemu-fr/docs/code-review-handover.md`：总表更新 + §9.12 本轮记录。
- `qemu-fr/docs/realos-dispatch.md`：§131。
- `README.md`：`ctrl4_diff.py` / `coverage_ledger.py` / `oracle_sem_test.py` 三行更新。
- `results/analysis/ctrl4_diff.md`：顶部与末尾追加 2026-12-16 修订说明。
