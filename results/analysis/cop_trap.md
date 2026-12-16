# cop* 未找到协处理器陷阱实现（手册 §4.5.4）与 Oracle A9

日期：2026-12-16 下午
基线：`aabd8a0`（INTE 真陷阱 + 覆盖 168/168）之后

## 1. 手册判据（CM71-00101-5E §7.116-7.119 p229-236 / §4.5.4 p48）

D300 没有协处理器；四条协处理器指令在 `#u4` 指定的协处理器不存在时触发
**coprocessor-not-found trap**：

```
SSP - 4 -> SSP ; 旧 PS    -> (SSP)
SSP - 4 -> SSP ; next PC  -> (SSP)       ; 4 字节指令，next PC = PC + 4
S <- 0 ;（手册未提 I / ILM 改写 → 保持）；N / Z / V / C 不变
PC <- TBR + 3E0H                         ; 倒序向量 #7：TBR + (255-7)*4
```

- **COPST/COPSV**：陷阱激活前把**未定义值**写入 Ri（手册只列 R0–R14）。
  本实现约定未定义值写 **0**，且 `Ric == 15` 时不写（保持栈指针）。
- **COPOP/COPLD**：不写通用寄存器。
- 无延迟槽。
- 旧实现两侧都是 NOP stub（Oracle `unimpl_seen[mn] += 1` 后返回；QEMU
  `trans_cop*` 直接 `return true`），本轮两侧同时改为真陷阱。

## 2. 代码改动

| 侧 | 文件 | 改动 |
|---|---|---|
| Oracle | `emu/fr_emu.py` | `copst/copsv` 先 `r[ric]=0`（`ric<=14`），四条均 `self.eit(7, None, keep_i=True)`（ILM 保持 `level=None`、I 保持、S 清 0、SSP-=8、读 `vector_addr(7)=TBR+0x3E0`、压 `self.pc=PC+4`）；删 `unimpl_seen` 计数 |
| QEMU | `target/fr/helper.c` | 新增 `HELPER(fr_cop_trap)(env, ret_pc)` → `fr_eit_ex(env, 7, -1, ret_pc, false)`（level=-1 不改 ILM；clear_i=false 不动 I） |
| QEMU | `target/fr/helper.h` | `DEF_HELPER_2(fr_cop_trap, void, env, i32)` |
| QEMU | `target/fr/insns-impl.c` | `trans_copop/copld/copst/copsv`：`gen_helper_fr_cop_trap(pc_next+4)` + `DISAS_JUMP`；`copst/copsv` 先 `if (a->ric < 15) tcg_gen_movi_i32(cpu_r[a->ric], 0)` |

## 3. 验收

### 3.1 Oracle 手册判据定向 `oracle_sem_test.py` A9

- 编码回读：`copst` 32 位编码、4 字节、字段 `u4c/ccc/crj/ric` 与 `op1/op2/op3=9/15/E`。
- 四条指令各 11 项（S=1,I=1,ILM=0x0A,flags=1010）：PC 跳到 `TBR+0x3E0` 槽、
  PS(仅 S 清 0)/SSP/r15/`[SSP]=PC+4`/`[SSP+4]=旧 PS`/USP 保持、C0PST/COPSV
  `Ri=0`（初值 0xDEADBEEF）、COPOP/COPLD 不动 GPR、无延迟槽。
- `COPST Ric=15`（S=0,I=0,ILM=0x1F）：不清 r15，陷阱后 `r15=旧SSP-8`、PS 不变、
  栈帧 `[SSP]=PC+4`、`[SSP+4]=旧 PS` 四项。
- 结果：**341/341 PASS**（原 300 + 41）。

### 3.2 差分 `cop_diff.py`（重写为陷阱差分，32/32 PASS）

- 固件无 cop* 真实例 → 继续按字段布局手工编码（32 位 4 字节），`TABLE.decode`
  回读 mnem/base/4 字段。
- 每用例 stub（setup 含 `ldi32 #TBR,r0 ; mov r0,DR0`）：
  ```
  B   : cop*（4）
  B+4 : bra .            ; 护栏 = fall-through = 压栈 ret_pc = PC+4
  B+6 : nop pad
  T=B+8 : ld @(0,R15),rA ; 栈顶 ret_pc
  B+10  : ld @(4,R15),rB ; 栈上旧 PS
  B+12  : bra .          ; dump-at / stop_addrs
  B+14  : nop pad
  B+16  : 4 字节大端 T   ; 向量 #7 槽（TBR = B+16 - 0x3E0）
  ```
  rA/rB 自动避开 Ric，使 COPST/COPSV 陷阱前写入的 `Ri=0` 保留在 34 字段快照里。
- 每组断言：QEMU 有 dump 且 pc 正确；Oracle 同 stub 到同一 PC；34 字段全等；
  语义自检（PS 仅清 S、I/ILM/flags 保持、r15/SSP/USP、栈顶 ret_pc 与旧 PS、
  COPST/COPSV 的 Ri=0、COPOP/COPLD 非 handler 寄存器全部不变、dr.tbr）。
- 用例轮转 S=0/1、I=0/1、ILM=0/0x1F/0x0A/0x04 与字段池（含 ric=0/1/2/3/4/7/8/12/15）。
- 结果：**32/32 PASS**（copop/copld/copst/copsv 各 8/8）。

### 3.3 覆盖总账与闸门

- `coverage_ledger.py`：**168/168（100.0%）**，仍无剩余。
- `gate_all.sh` **32 行全绿**（详见 `gate_34.log`）。

## 4. 文档同步

- `README.md`：`cop_diff.py` / `oracle_sem_test.py` 两行更新（A9、341/341）。
- `qemu-fr/docs/insn-coverage.md`：§5.2 协处理器补齐方式改为"陷阱 #7 差分 32/32"。
- `qemu-fr/docs/code-review-handover.md`：§9.13；并补回上轮误被覆盖的 §9.12。
- `qemu-fr/docs/realos-dispatch.md`：§132。
- `results/analysis/helper_safety_and_manual2.md`：注明 cop* 已升级为真陷阱。
