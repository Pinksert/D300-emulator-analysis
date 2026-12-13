# `set_flg` 命中 `twai_flg` 等待者之后的收尾：ROM 实读 vs 我们的 QEMU

> 结论先行。证据分三档标注：**【实证】**= 反汇编/内存直接读出、可复核；**【推断】**= 由实证推演、缺运行时确认；**【未定】**= 没把握。
>
> 分析对象：`data/B3000111.bin`，基址 0x40000，大端。
> 服务号→handler 用 `qemu-fr/tools/svc_table.py` 解出（表基 0x40660，16 位有符号偏移）。

---

## 0. 三条结论

### 结论一：卡在哪 —— 卡在「唤醒之后的派发请求」这一步，不在 kernel 的收尾

【实证】任务 7 确实阻塞在 flag 12 的等待链上（`0x1756C2` 执行 1 次、`0x1756DA` 0 次 ⇒ 它没有从 `twai_flg` 返回过，
而 `twai_flg` 的三条出口里只有「阻塞」这一条不会立刻返回）。`set_flg(12, 0x80800000)` 的匹配条件也成立
（mode=2 = OR，`0x80800000 & 0x80800000 != 0`）。

【实证】ROM 的唤醒收尾**是完整的**：它把等待者从**超时队列 0x68000128 摘掉**（`0x41AB8 → 0x40CFC`），
从**等待链摘掉并重新置就绪位**（`0x41ABA → 0x41E9A → 0x4185C`）。

【实证】而 `0x4185C`（重新置就绪）**收尾就是一条 `dmovb` 打向直接页 0x44**
（`0x41886 dmovb #68` → 地址 0x44；`0x41888` 再把 0x44 读回 r13）。
0x44 是「请求调度」寄存器，只有写非 0 才会挂一条 `vec 0x3F`。
我们这边 `hw/fr/d300_disp.c`（0x44 + 0x3F4/0x3FC）**默认不建，要 `D300_DISPATCH=1` 才建**
（该文件头部注释第 24 行：「默认**不建**（`D300_DISPATCH=1` 才建）」）。

⇒ **任务被置成就绪了，但没有任何东西去请求一次派发**，派发器（`vec 0x3F` → `0x40D32`）从不运行，
任务永远停在 `0x1756DA` 之前。这和「投 `0x80000000` 也一样不醒」完全一致（卡的是派发，不是匹配）。

### 结论二：漏了什么 —— 不是「漏摘超时队列」，是探针本身畸形 + 0x44 没建模

【实证】`set_flg` / `twai_flg` 在我们的 QEMU 里**没有第二份实现**。全仓库（`target/fr`、`hw/fr`）grep 不到
`twai_flg`/`wai_flg` 的建模代码；`helper.c` 的 `fr_set_flg` / `fr_evtat` 都只是**穿上参数后调 `fr_eit(0x40)`，
让固件自己的内核代码去跑**。所以「我们的 set_flg 只处理等待队列、没处理超时队列」这个假设**不成立** ——
超时队列那段就是 ROM 里的 `0x40CFC`，它一样在 QEMU 里执行。

真正缺的是三处，按严重度：

1. **`evtat` 探针没有终止 TB。**【实证，代码级】`translate.c:361-365` 的 evtat 分支只
   `gen_helper_fr_evtat(...)` 就完了；而同样会 `fr_eit` 的 `setflg-on-pc` 分支（`translate.c:198-206`）后面有
   `tcg_gen_exit_tb(NULL, 0); ctx->base.pc_next = pc + len; ctx->base.is_jmp = DISAS_NORETURN; return;`。
   缺了这一段，`fr_eit` 写进 `env->pc = 0x40668`（系统调用入口）**会被同一条 TB 后面的 TCG 直接忽略**，
   内核入口那 11 条指令一条都不执行；注入压上去的 PS/PC 帧留在系统栈上，最后被**外层**系统调用的 `reti` 吃掉。
2. **注入点 0x4068A 在系统调用入口内部。**【实证】`vec 0x40 → 0x40668`（向量表实读），
   0x4068A 是入口里的 `orccr #0x10`，位于「弹出 r14 之后、`stm0/stm1` 保存 r0–r15 **之前**」。
   探针在这一点改写 r4/r5/r12，等于把**正在执行的那个系统调用**改成 `set_flg(12, 0x80800000)`，
   原系统调用被吞掉。
3. **0x44 未建模（默认关）。** 见结论一。

### 结论三：怎么修

1. `D300_DISPATCH=1`（先验证假设，零代码改动）；
2. 给 `evtat` 补上条件式 TB 终止（helper 返回「有没有投」，translate 侧据此 `exit_tb`）；
3. 把 `evtat-on-pc` 从 0x4068A 挪到 `0x407DC`（空转自环）或 `0x407AA`（派发器恢复点），别停在内核入口内部；
4. （可选、更保守）把 `setflg-on-pc` 那条路加上「同一步只投一次」的闸门，用它替代 evtat，绕开 2/3。

具体到行的补丁在 §5。

---

## 1. ROM 里 `set_flg` 的收尾序列（逐 PC）

入口：`svc 0xD0` → 表项 0x40600 → **handler 0x41A48**（`sys_set_flg`）。参数：R4 = flag_id，R5 = set_pattern，R12 = err。

### 1.1 对象表已核实

【实证】`0x41840` = 按 id 查对象：`u16[base]` = 条数、`u16[base+2]` = 步长、
`obj = base + 4 + stride*(id-1)`，失败置 `r12 = 0xDD`。`set_flg` 传的 base = **0x551B0**：

```
u16[0x551B0] = 17      u16[0x551B2] = 16
id 12 → entry 0x55264 → u32 = 0x68000968     ← 与已知事实「flag 对象 0x68000968」对上了
```

`0x41A56` 的 `r4 = [obj]` 取的就是这个 `sentinel = 0x68000968`，随后
`r7 = [sentinel+8]` = **`0x68000970` 的标志字** —— 与已知事实「位模式字在 +8 = 0x68000970」一致。
**这张表把整条读法自证了一遍。**

### 1.2 收尾序列

| PC | 指令语义（已按 `fr_emu` 的真实方向读，不是 dis 的文本序） | 判定 |
|---|---|---|
| 0x41A48 | `st dr1`（push dr1） | 前导 |
| 0x41A4A–0x41A50 | `r14 = 0x551B0`；`call 0x41840`（按 id 查对象） | — |
| 0x41A52–0x41A54 | `r12 != 0` → `0x419FA` 出错返回 | — |
| 0x41A56 | `r4 = [obj]` = **sentinel（0x68000968）** | — |
| 0x41A58 / 0x41A62 / 0x41A64 | `andccr #0xEF`（关 I） / `orccr #0x10`（开 I） / 再关 | 临界区 |
| 0x41A5C | `r7 = [sentinel+8]`（当前标志字） | — |
| 0x41A5E | `r5 = r5 OR r7`（pattern ∪ flags） | — |
| **0x41A60** | `[sentinel+8] = r5` | **只置位。不 clr 掉被等待的位。** |
| 0x41A66–0x41A6C | `r0 = 0x68000132`；`bandh #7, r0`（清低 3 位） | — |
| 0x41A6E–0x41A72 | `r14 = sentinel`；`r5 = [sentinel+8]`（合并后的字）；`r14 = [sentinel]` = 首个等待者 | 等待链是循环链，head==sentinel 为空 |
| 0x41A74–0x41A76 | `cmp`：head == sentinel → `0x41AD8`（无等待者，快路径） | — |
| 0x41A78 | `r7 = [node+20]` = **wai_pattern** | 等待者就是 TCB 本体 |
| 0x41A7A–0x41A80 | `r6 = u16[node+14]`（mode）；mode.bit1=1 → OR 支路（`0x41A8E`） | — |
| 0x41A82–0x41A8A | AND 支路：`~flags & pattern != 0` → 下一位等待者（`0x41AC4`） | — |
| 0x41A8C | 命中 → `0x41A92` | — |
| 0x41A8E–0x41A90 | OR 支路：`pattern & flags == 0` → 下一位等待者 | — |
| 0x41A92–0x41A9C | `[0x68000000]`（当前 TCB，由派发器 `0x407B8` 写入）== node ? | **自唤醒特例**（未定，见 §6） |
| 0x41A9E–0x41AA4 | 相等才做：`u16[0x68000130] \|= 1` | — |
| 0x41AAA–0x41AAE | `[[node+24] + 72] = 合并后的标志字` | **把 flag_pattern 交给被唤醒任务** |
| **0x41AB2–0x41AB8** | `r8 = 0x40CFC`；`call r8`，入参 r14 = node | **← 从超时队列摘除（重点）** |
| **0x41ABA** | `call 0x41E9A`，入参 r14 = node | **← 从等待链摘除 + 重新置就绪** |
| 0x41ABC–0x41AC2 | `mode.bit0`（TWF_CLR）→ `0x41AD2` | — |
| 0x41AD2–0x41AD6 | `r5 = 0`；`[sentinel+8] = r5` | **只有 mode bit0 才整字清零**（本例 mode=2，不走） |
| 0x41AD8 | `u16[0x68000132] \|= 8`（队列变更位） | — |
| 0x41ADC–0x41ADE | `ld dr1`；`ret:d`；延迟槽 `r12 = 0` | **返回码在 R12，不在 R4** |
| 0x41AC4–0x41AD0 | 下一位等待者：开中断窗口 → `btsth #8, r0`（0x68000132 bit3）→ 决定是否从头重扫 | — |

### 1.3 两个被调例程

**`0x40CFC` = 超时队列摘除**（【实证】）

```
0x40CFC  r13 = node
0x40CFE  r14 = [node+40]            ; 超时项指针；-1 = 没挂超时
0x40D00/0x40D02  == -1 → 0x40D2E (直接 ret)
0x40D04  r11 = [ [node+40] + 8 ]    ; 本项剩余时间；-1 → 也直接 ret
0x40D0A  r8  = 0x68000128           ; ← 超时队列头
0x40D10  r9  = [[node+40]+0]        ; next
0x40D12  r10 = [[node+40]+4]        ; prev
0x40D14/0x40D16  next == 0x68000128（本项是尾）→ 跳过 delta 回补
0x40D18..0x40D1E  else: next->剩余 += 本项剩余      ; delta 链表，摘中间项要回补
0x40D20  [prev]   = next
0x40D22/0x40D24  next+4 ← prev
0x40D26/0x40D2C  u16[0x68000132] |= 4
0x40D2E  r14 = node ; ret
```

**`0x41E9A` = 等待链摘除（并按状态决定是否重新置就绪）**（【实证】摘链部分；置就绪的条件见 §6）

```
0x41E9C  r9 = [node+0]      ; next
0x41E9E  r2 = [node+4]      ; prev
0x41EA0  [r2] = r9          ; prev->next = next
0x41EA2/0x41EA4  r9 += 4 ; [r9] = r2    ; next->prev = prev
0x41EA6  r8 = 0xCF8FFFFB
0x41EAC/0x41EAE/0x41EB0  (state & 0xCF8FFFFB) != 0 → 跳过 0x4185C
0x41EB2  (延迟槽) [node+8] = state & 0xCF8FFFFB
0x41EB4  call 0x4185C       ; ← 重新置就绪
0x41EB6/0x41EB8  ld dr1 ; ret
```

**`0x4185C` = 重新置就绪（这就是"插就绪队列"那一步）**（【实证】）

```
0x4185C  r8 = u16[node+12]        ; 优先级
0x4185E  r9 = 0x68000004          ; ← 就绪位图
0x41864..0x4186E  按 prio 找到就绪链头（0x68000004 + prio*8 - 4）并把 node 挂到链首
0x41876  r12 = 1 ; r11 = prio-2
0x4187C/0x4187E/0x41880  r12 = (1<<15) >> (prio-2) >> 1 = 1 << (16-prio)   ; 与 §30.2 一致
0x41882  [0x68000004] |= r12       ; 置就绪位
0x41884  r13 = 1
0x41886  dmovb  0x44  ← r13       ; ★ 请求调度（写直接页 0x44）
0x41888  dmovb  r13 ← 0x44        ; 读回（保持 r13）
0x4188A  ret:d
```

**`0x4188E` 是它的反向**（摘就绪链 + `[0x68000004] &= ~bit` + 同样写 0x44），
调用者是派发器和 `0x41EBA`（阻塞例程），与本次问题无关但可作为对称性佐证。

### 1.4 一句话回答任务书里的四问

| 问题 | 答案 |
|---|---|
| 是否 `clr_flg` 掉等待的位？ | **否**。只有等待者的 mode.bit0（`TWF_CLR`）置了才把**整个标志字清零**（`0x41AD2–0x41AD6`）。本例 mode=2，不清。 |
| 是否从**等待队列**摘除？ | **是**。`0x41ABA → 0x41E9A`。 |
| 是否从**超时队列**摘除？ | **是**。`0x41AB2/0x41AB8 → 0x40CFC`，还要把剩余时间回补给后继项。 |
| 是否置就绪位 / 插就绪队列？ | **是**，但**有条件**：`0x41E9A` 里 `(state & 0xCF8FFFFB) == 0` 才 `call 0x4185C`（置 `0x68000004` 位 + 挂就绪链 + **写 0x44**）。条件不满足时只摘链、不置就绪。 |
| `r4` 返回值怎么给？ | **R4 不承担返回值**。`sys_set_flg` 的返回码在 **R12**（`0x41ADE` 的延迟槽 `0x41AE0: r12 = 0`）。被唤醒任务的 `twai_flg` 返回码也是 R12 = 0，`flag_pattern` 由 `0x41AAE`（`[[node+24]+72] = flags`）交付，最终落到 R13。 |

---

## 2. `twai_flg` 的等待者登记（挂在哪些队列上）

入口：`svc 0x56`（0xFFFFFF56）→ 表项 0x4050C → **handler 0x41BEA**。
参数：R5 = flag_id，R6 = wai_pattern，R7 = mode，R13 = timeout，R12 = err / R13 = flag_pattern(OUT)。

| PC | 语义 | 队列副作用 |
|---|---|---|
| 0x41BEA | `st dr1` | — |
| 0x41BF4–0x41BFC | `pattern == 0` 或 `mode & 0xFC != 0` → `0x41B88`（E_PAR） | — |
| 0x41BFE | `r13 = [frame+52]` → 取回调用者的 R13 = **timeout（本例 600）** | — |
| 0x41C00–0x41C06 | `r14 = [0x68000000]` = **当前 TCB** | — |
| 0x41C08–0x41C0C | `[TCB+40] == -1` → `0x41CA2`（超时项槽位已被占，err 0xAB/0xEF 路径） | — |
| 0x41C0E–0x41C10 | `timeout < 0 且 != -1` → `0x41B88` | — |
| 0x41C12–0x41C1A | `r4 = flag_id`；`r14 = 0x551B0`；`call 0x41840` 查对象 | — |
| 0x41C20 | `r14 = [obj]` = sentinel | 拿到等待链头 |
| 0x41C24–0x41C28 | `timeout == 0` → `0x41BB6`（轮询语义）；`< 0` → `0x41B86` | — |
| **0x41C2A–0x41C30** | `r8 = 0x40CBE`；`call:d r8`（r13=timeout, r14=TCB） | **挂超时队列 0x68000128**（delta 有序插入；`borl #4` → `[0x68000132] OR 4`） |
| 0x41C32–0x41C4C | 挂队前先判一次 `flags & pattern`（OR 有任一 / AND 全中）→ `0x41C86` 直接成功返回 | — |
| 0x41C4E–0x41C5A | `[TCB+20] = wai_pattern`；`u16[TCB+14] = mode` | — |
| **0x41C5E–0x41C64** | `r8 = 0x100004`（等待态）；`call:d 0x41EBA`（入参 r14 = TCB） | **阻塞**：摘就绪链 + 清 `0x68000004` 位 + 写 TCB 状态 + 挂对象等待链 + **`dmovb 0x44` 请求调度** |
| 0x41C66–0x41C84 | 任务被重新调度回来后才从这里继续：与 `0x68000128` 比对、摘链、收尾 | 超时/唤醒后的收尾 |
| 0x41C92–0x41C96 | `orccr #0x10`；`ld dr1`；`ret:d`；延迟槽 `r12 = 0` | 返回成功 |

### 2.1 队列头地址汇总

| 队列 / 全局 | 地址 | 谁写 | 备注 |
|---|---|---|---|
| 当前 TCB 指针 | `[0x68000000]` | 派发器 `0x407B8`（`[0x68000000] = 下一个 TCB`） | 【实证】 |
| 事件标志对象表 | `0x551B0`（u16 count=17 / u16 stride=16） | ROM | 【实证】 |
| flag 12 sentinel / 标志字 | `0x68000968` / +8 = `0x68000970` | 内核 | 【实证】与已知事实一致 |
| flag 12 等待链头 | `[sentinel+0] = [0x68000968]` | 内核 | 循环链，空时 head == sentinel |
| **超时队列** | `0x68000128`（head），节点 `[TCB+40]`，剩余时间 `+8` | `0x40CBE` 插入 / `0x40CFC` 摘除 | 【实证】delta 有序链 |
| 超时队列变更位 | `u16[0x68000132]` bit2（插入/摘除都置） | 同上 | 【实证】 |
| 就绪位图 | `u32[0x68000004]`，bit = `16 - prio` | `0x4185C` 置 / `0x4188E` 清 | 【实证】与 §30.2 一致 |
| 每优先级就绪链头 | `0x68000004 + prio*8 - 4` | 同上 | 【推断】（链头字段的相对位置） |
| 派发待办位图 | `u16[0x68000130]` bit0（"唤醒了当前任务"） | `set_flg` 0x41AA4 | 【实证】 |
| **请求调度寄存器** | **直接页 `0x44`**（写非 0 → `vec 0x3F`） | `0x4185C` / `0x4188E` 收尾 | 【实证】 |

⇒ `twai_flg` 的等待者**同时挂在两个地方**：对象的等待链（`[sentinel+0]`）+ **超时队列 0x68000128**。
摘除也必须两边都摘 —— ROM 的 `set_flg` 两边都摘了。

---

## 3. ROM 实现 vs 我们的实现：逐条对照

因为没有第二份实现，对照表的左列是 ROM 的步骤，右列是「我们在 QEMU 里这一步由谁执行 / 有没有漏」。

| # | ROM 步骤（PC） | 我们的 QEMU 由谁做 | 结论 |
|---|---|---|---|
| 0 | 进内核：`int #0x40` → `vec 0x40` → 0x40668 | `fr_eit(env, 0x40, -1, ret_pc)`（`fr_ops.h:116`） | 结构一致（压 PS/PC、切系统栈、关 I、跳向量） |
| 1 | 查对象 0x41840 | 固件代码，QEMU 照跑 | OK |
| 2 | 标志字 |= pattern（0x41A5C–0x41A60） | 同上 | OK |
| 3 | 扫描等待链 + pattern/mode 匹配（0x41A72–0x41A90） | 同上 | OK（mode=2 → OR，匹配成立） |
| 4 | 超时队列摘除 0x40CFC | 同上 | **OK —— 这一步不是缺口** |
| 5 | 等待链摘除 + 置就绪 0x41E9A→0x4185C | 同上 | 置就绪部分 **OK** |
| 6 | **请求调度：`dmovb 0x44`（0x41886/0x41888）** | **没有任何东西**（0x44 默认不建模） | **← 缺口 A：这是真正断链的一步** |
| 7 | 返回 R12=0（0x41AE0） | 同上 | OK |
| 8 | 派发器跑起来、把该任务 `reti` 回去（`vec 0x3F` → 0x40D32 → 0x407AA） | 需要 0x44 / 0x3F4 设备 + `fr_irq_recheck`（§51.2 已实现） | 依赖缺口 A |
| P1 | （探针）从任务上下文投事件 | `fr_set_flg`（`helper.c:696`）——**有** `exit_tb` | 结构正确 |
| P2 | （探针）按步号投事件 | `fr_evtat`（`helper.c:725`）+ `translate.c:361`——**没有** `exit_tb` | **← 缺口 B：注入的 EIT 被同 TB 吞掉** |
| P3 | （探针）注入点 | `evtat-on-pc=0x4068A`，在 `vec 0x40` 入口内部 | **← 缺口 C：污染在飞的系统调用** |

---

## 4. 三个缺口的证据与后果

### 缺口 A：0x44 未建模（**最可能是"任务不醒"的直接原因**）

【实证】
* `0x4185C`（重新置就绪）末尾：`0x41884 r13=1` → `0x41886 dmovb #68`（= 写 0x44）→ `0x41888 dmovb #68`（= 读回 0x44）。
* `0x4188E`（摘就绪）末尾 `0x418B8/0x418BA` 同样两条 —— 说明**阻塞和唤醒都要请求一次调度**，这是硬件握手，不是内存位。
* `hw/fr/d300_disp.c` 头部：`0x44` 语义 = 「写非 0 → `fr_request_irq(vec 0x3F, lvl 0x1E)`」；并且**默认不建**。
* 派发器恢复点 `0x407AA`–`0x407B8` 才写 `[0x68000000]`（当前 TCB）；不跑派发器，就永远不换任务。

【推断】所以：`set_flg` 把任务 7 放进就绪队列、置上 `0x68000004` 位，然后没人请求派发；
如果此时系统停在空转自环 `0x407DC`（`bra -2` 自跳），它会一直停在那里。
**这与「内核收到事件、任务却不返回」的现象完全吻合。**

两点补充（都会让"只补 0x44"还不够或还不够快）：

* **0x44 一次带两件事。** 同一个 `d300_disp.c` 里还有 **0x3F4 写位图 / 0x3FC 读优先级号**
  这一个"硬件优先级编码器"。它的注释写得很直白：少了这一环，调度器读回的是自己写进去的位图，
  下标记成了一个天文数字 → 越界。所以 `D300_DISPATCH=1` 是**一个包**，不是只补一个 0x44。
* **级别匹配的时序。** `fr_request_irq(0x3F, 0x1E)` 在 ILM=0x1E 的内核上下文里**不受理**
  （`fr_cpu_exec_interrupt` 的判据是 `level < ILM`）。它要等到某次 `reti` 把 PS 还成任务态
  （ILM=0x1F）才会被受理 —— 这正是 §51.2 补进 `fr_reti()` 的 `fr_irq_recheck()`。
  所以如果注入点是"内核里"（0x4068A 就是），0x44 的请求会**挂起到下一次 reti**；
  这也是建议把注入点挪到 `0x407DC`/`0x407AA` 的另一个理由。

> 验证成本极低：同一份 evtat 配置加 `-global D300_DISPATCH=1` 再跑一次，看 `0x1756DA` 是否非 0。
> 如果非 0，缺口 A 就是唯一根因，B/C 只是"探针不干净"。

### 缺口 B：`evtat` 没有终止 TB（**代码级确证**）

【实证】`translate.c`：

```c
198:    if (unlikely(ctx->env->setflg_on_pc != 0 &&
199:                 pc == ctx->env->setflg_on_pc)) {
200:        gen_helper_fr_set_flg(tcg_env, tcg_constant_i32(pc));
201:        /* helper 已经把 env->pc 设成向量入口，这里只退出 TB，不要覆盖 pc */
202:        tcg_gen_exit_tb(NULL, 0);
203:        ctx->base.pc_next = pc + len;
204:        ctx->base.is_jmp = DISAS_NORETURN;
205:        return;
206:    }
...
361:    if (unlikely(ctx->env->evtat_on_pc != 0 &&
362:                 pc == ctx->env->evtat_on_pc &&
363:                 ctx->env->evtat_set != NULL)) {
364:        gen_helper_fr_evtat(tcg_env, tcg_constant_i32(pc));
365:    }           /* ← 没有 exit_tb / return */
```

`fr_eit` 只写 `env->pc`（`fr_ops.h:141`）；TCG 里 PC 走 `cpu_pc` 这个全局，
TB 不退出就没人把 `env->pc` 读回来。⇒ **那条注入的 EIT 从来没有"进内核"**，
`FR-EVTAT: 投 set_flg(...)` 只是 helper 自己打的日志，不能当作"内核收到了"的证据
（这一点建议同时修正 `docs/realos-dispatch.md` §79.1/§79.2 的措辞）。

链条上的副作用（【推断】，但每一步都能对到代码）：
1. `fr_eit` 压上去的 PS/PC 留在系统栈上；
2. 同一 TB 继续执行 0x4068C…0x406B2，用**被改写的 r4/r5/r12** 去派发 ——
   于是"我们的 set_flg 其实是以**当前那个系统调用**的身份跑掉的"，原系统调用被吞；
3. 那个"外层"系统调用的 `reti`（0x406E2）弹出的是我们压的帧 → 回到 **0x4068A**，
   且 PS 是被 `fr_eit` 清过 I 的；
4. 于是入口又跑一遍（此时 r12 已被 `0x41AE0` 清成 0 → svc 0 → `0x40660` 的 `ret:d` 桩），
   再 `reti` 才弹回真正的外层调用者。

也就是说：**这次运行里 set_flg 到底有没有真的命中等待者，是不可证的**——
`r4/r5` 在 TB 内部被改，后续是否被谁复原取决于外层调用；建议重跑时同时打开
`-d cpu` 或 `reglog-on-pc=0x41A48` / `0x41A5C` 直接看内核有没有看到 `0x80800000`。

### 缺口 C：注入点 0x4068A 在内核入口内部

【实证】向量表实读：`vec 0x40 → 0x40668`。入口 0x40668–0x406E2：

```
0x40668 st r14           ; push 调用者 r14
0x4066A st dr1
0x4066C/0x40672 r14=0x404E2 ; call   ← 实为 ret 桩
0x40674 ld dr1
0x40676..0x4067E  r14 = r15+9 ; btstl #0xF ; bne → 0x40686
0x40680 stilm #0x1E
0x40682/0x40684   lsl/lsr #1, r12        ; 只清符号位
0x40686 beorl #0xF, r14
0x40688 ld r14            ; pop 调用者 r14
0x4068A orccr #0x10       ; ★ 注入点：I=1，此时 r0–r15 还没保存
0x4068C..0x40694 st dr4/st dr5/st dr1/stm1/stm0   ; 保存 15 个寄存器
0x40696..0x406A0 (延时/填充：往 0x46F 写 0x1E 再读回)
0x406A2 r14 = r15         ; 内核栈帧基址 → handler 靠它读自己的入参
0x406A4..0x406B0 lsl r12 / 查 0x40660 表 / extsh / add
0x406B2 call r12          ; 派发
0x406B4 nop
0x406B6..0x406E2 收尾 ; reti
```

【推断】0x4068A 位于"保存 r0–r15 **之前**"。在这里改写 r4/r5/r12，
外层系统调用已经输掉了它的入参，`ret:d` 回去之后也没人再恢复它们。

---

## 5. 可执行的修法（保守，默认行为不变）

### 5.1 先做零代码验证（不改任何文件）

```bash
# 同一份 evtat 配置，只加 D300_DISPATCH=1
-global D300_DISPATCH=1
-global fr-cpu.evtat-on-pc=0x4068A \
-global fr-cpu.evtat-set=<STEP>:C:80800000
# 判据：0x1756DA / 0x1756E6 / 0x175714 / 0x1961E0 是否非 0
```

* 若 `0x1756DA` 变为非 0 → 缺口 A 是根因，B/C 只是探针不干净；
* 若仍为 0 → 继续查 `0x41E9A` 那个 `(state & 0xCF8FFFFB) == 0` 的条件（见 §6 未定项 1）。

### 5.2 补丁 1：`evtat` 改成条件式 TB 终止

`target/fr/helper.h:73`

```c
-DEF_HELPER_2(fr_evtat, void, env, i32)      /* 到点投一次 set_flg（evtat-set） */
+DEF_HELPER_2(fr_evtat, i32, env, i32)       /* 返回 1 = 本次真的投了，TB 必须退出 */
```

`target/fr/helper.c:725`（函数头与两处 return）

```c
-void HELPER(fr_evtat)(CPUArchState *env, uint32_t pc)
+uint32_t HELPER(fr_evtat)(CPUArchState *env, uint32_t pc)
 ...
-    for (i = 0; i < n_ev; i++) {
+    for (i = 0; i < n_ev; i++) {
         if (ev_done[i] || env->insn_count < ev_step[i]) {
             continue;
         }
         ...
-        return;                         /* 一次只投一条，投完让 TB 回主循环 */
+        return 1;                       /* 一次只投一条；调用方据此退出 TB */
     }
+    return 0;
```

`target/fr/translate.c:361-365`

```c
     if (unlikely(ctx->env->evtat_on_pc != 0 &&
                  pc == ctx->env->evtat_on_pc &&
                  ctx->env->evtat_set != NULL)) {
-        gen_helper_fr_evtat(tcg_env, tcg_constant_i32(pc));
+        TCGLabel *cont = gen_new_label();
+        TCGv_i32 fired = tcg_temp_new_i32();
+
+        gen_helper_fr_evtat(fired, tcg_env, tcg_constant_i32(pc));
+        tcg_gen_brcondi_i32(TCG_COND_EQ, fired, 0, cont);
+        /* 与 setflg-on-pc 同口径：env->pc 已被 fr_eit 设成向量入口，
+         * 只退出 TB，不要用 pc_next 覆盖它 */
+        tcg_gen_exit_tb(NULL, 0);
+        set_label(cont);
     }
```

要点：
* **不能**无条件 `tcg_gen_movi_i32(cpu_pc, pc_next)`（会覆盖 `fr_eit` 写好的向量入口）；
* **不能**设 `ctx->base.is_jmp = DISAS_NORETURN`（没投的时候还要继续走后续指令）；
* `pc_next` 由外层循环正常推进（`translate.c:268`），不需要在这里动。

### 5.3 补丁 2：把注入点挪出内核入口

```bash
# 推荐（空转自环，无在飞系统调用，r4/r5/r12 都空闲）
-global fr-cpu.evtat-on-pc=0x407DC
# 备选（派发器恢复点，[0x68000000] 刚被写好）
-global fr-cpu.evtat-on-pc=0x407AA
```

【实证】`0x407DC` = `bra -2`（自跳死循环）= 空转点；`0x407AA`–`0x407B8` = 派发器写当前 TCB 指针的地方。
两处都不在 `int #0x40` 的入口序列里，注入不会吃掉别人的入参。

⚠️ 注意：注入点若落在**永远不再执行**的 PC 上（比如系统已经卡在某处），evtat 就不会触发 ——
改成 `0x407DC` 后先确认该 PC 在这份配置里仍被命中（§9/§15 的空转点就是它，通常没问题）。

### 5.4 补丁 3（可选、最保守）：不碰 translate，改用 `setflg-on-pc`

`setflg-on-pc` 那条路的 TB 处理是**对的**，只缺「同一步只投一次」。
若不想动 translate.c，可以：

* 用一个"只出现一次的 PC"当火焰点（例如某个只在启动早期执行一次的内核指令），
* 或者给 `fr_set_flg` 加一个 `static int done` 闸门（与 evtat 的 `ev_done` 同构）。

代价是：`setflg-on-pc` 现有的语义是"每次命中都投"，加闸门会改变旧实验的可复现性，
所以建议**优先走 5.2 + 5.3**，而不是改 `fr_set_flg`。

### 5.5 与 35 字段闸门的关系

* 5.2 只在 `evtat_on_pc != 0 && evtat_set != NULL` 时生效，默认两者都为空 ⇒ **翻译出来的 TB 一模一样**；
* 5.3 是命令行参数；5.1 是环境变量开关；
* 所以三条改动都**不会动默认行为**，闸门应当仍然 35/35。

---

## 6. 未定项（不装懂）

1. **`0x41E9A` 里那个置就绪的条件到底什么时候成立。**
   `0x41EA6 r8 = 0xCF8FFFFB`、`0x41EAE r8 &= [node+8]`、`0x41EB0 bne:d → 0x41EB6`（跳过 `0x4185C`）。
   因为 `0xCF8FFFFB` 几乎全是 1，"结果 != 0"等于"`[node+8]` 里有任何一位不在 `{2,20,21,22,28,29}` 里"。
   我没能确定 `[TCB+8]` 各 bit 的含义，**所以不能排除"这个条件不成立、于是只摘链不置就绪"这条分支**。
   验证办法：在 `0x41EB0` 上挂 `reglog`（`-global fr-cpu.reglog-on-pc=0x41eb0 -global fr-cpu.reglog-max=8`），
   看 r8/r9 与 CCR 的 Z 位；同时 dump `0x68000004` 前后对比。

2. **`0x41A9A` 的"自唤醒特例"语义。** `r8 = [0x68000000]`（当前 TCB，已由 `0x407B8` 证实）
   与等待者 node 相等 —— 被阻塞的任务不可能是当前任务，所以我判断这条分支在正常路径上**不会成立**。
   但它成立时会置 `u16[0x68000130] bit0`（"要重新派发"），说明设计者认为它有可能发生。
   具体在什么场景（ISR 上下文？`wup_tsk` 的变体？）**未定**。

3. **`[[node+24] + 72] = flags` 的落点。** `node+24` 取出来是一个指针，`+72` 处写合并后的标志字。
   我推测这是"被唤醒任务的保存上下文里 R13（flag_pattern）的槽位"，但**没有**把内核栈帧布局
   （`0x40694 stm0` / `0x40692 stm1` 的压栈次序 + PS/PC）对齐算过，标**未定**。

4. **`twai_flg` 尾段 `0x41C66–0x41C84` 的职责。** 它和被唤醒/超时后的收尾有关
   （和 `0x68000128` 比对后摘链），但哪条路径走哪一支我没读透，标**未定**。

5. **这次 evtat 运行里 `set_flg` 是否真的看到了等待者。** 因为缺口 B 会让 `r4/r5/r12`
   在 TB 内部被改写，日志无法证明"内核看到了 `set_flg(12,0x80800000)`"。
   建议重跑时加 `-global fr-cpu.reglog-on-pc=0x41a48`（handler 入口看 r4/r5）与
   `=0x41a92`（命中唤醒的那一条），这是最直接的判据。

---

## 7. 复核命令

```bash
# 服务号 → handler
cd qemu-fr && python3 tools/svc_table.py ../data/B3000111.bin --svc 0xD0 0x56 0xD2

# set_flg 全文（0x41A48–0x41B0A）
cd emu && python3 fr_dis.py 0x41A48 0x41B0A

# 收尾三件套
cd emu && python3 fr_dis.py 0x40CFC 0x40D32     # 超时队列摘除
cd emu && python3 fr_dis.py 0x41E9A 0x41EBA     # 等待链摘除 + 重新置就绪
cd emu && python3 fr_dis.py 0x4185C 0x4188E     # 置就绪位 + dmovb 0x44

# twai_flg 全文
cd emu && python3 fr_dis.py 0x41BEA 0x41CA8

# 对象表自证（flag 12 → 0x68000968）
python3 - <<'EOF'
d=open('data/B3000111.bin','rb').read()
u16=lambda a:int.from_bytes(d[a-0x40000:a-0x40000+2],'big')
u32=lambda a:int.from_bytes(d[a-0x40000:a-0x40000+4],'big')
print(u16(0x551B0),u16(0x551B2),hex(u32(0x551B4+16*11)))
EOF
# → 17 16 0x68000968

# 向量表：vec 0x40 → 0x40668
cd qemu-fr && python3 tools/vector_table.py | grep -E "0x3F|0x40"
```

---

## 附：本次分析产生的临时文件

`emu/_ann_tmp.py` —— 一个把 `fr_dis` 的文本序改写成「目标寄存器在前」的语义序的小脚本
（因为 `fr_dis.py` 的输出是 `(rj, ri)` 序、且不标 `r14` 基址，容易把 `st r5, @(r14,8)` 读反）。
只为读码用，不属于分析产物，可以随手删掉。
