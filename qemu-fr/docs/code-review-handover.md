# D300 QEMU 模拟器代码审查交接文档

> 2026-12-15 · 面向后续（DeepSeek 或其他）继续完善 `qemu-fr` 的交接材料。
> 审查范围：`qemu-fr/target/fr/`（9797 行 C 中的 CPU 部分）+ `qemu-fr/hw/fr/`（12 个设备）。
> 方法：静态审查 + Oracle（`emu/fr_emu.py`）交叉核对 + QEMU 8.2 源码核对 + 实测。

---

## 0. 一分钟速览

**基线是健康的**（实测）：`parity_run` A/B 两段 35/35、`parity_checkpoints` 13/13
（跑到 30 万步仍逐位一致）、`parity_irq` 中断注入 12/12。内存映射无重叠、
hw 侧边界检查完备、11 种条件码判断全部正确。

**但 68% 的指令从未被执行过**（实测）：`-d in_asm` 抓 A/B 各 30 万步，
用 Oracle `TABLE.decode` 反汇编统计，**并集只覆盖 58/168 条编码**。
全部除法、全部乘法、进位链、20 条条件分支变体都在未覆盖区。
README §133 写"实际已扩到全部 168 条编码"并把阶段 2 判为已完成 ——
那是**写完了，不是验证过**。已发现的两处除法 bug 正好落在未覆盖区。

**已修 2 条**（本次）：A4 `evtat` 事件白投、B1 `setflg` 探针活锁。
**确证未修 8 条**：见 §2。
**撤回 1 条**：`d300_watch.c:122` 端序，**勿改**（见 §4.1）。

---

## 1. 本次已修（A4 + B1），含验证方法

### 1.1 为什么必须先修这两条

它们让 `docs/realos-dispatch.md` §79/§80 的结论很可能是**假象**：

- §79.2 实测"事件投到了（451158），但任务没从 `twai_flg` 里醒过来"，
  `0x1756DA`（`int #0x40` 之后）命中 **0**。
- §80.3 写"内核收到了（`FR-EVTAT` 有日志），但 `0x1756DA` **一直没执行**"。
- §79.3 推测"这次 `fr_eit` 是 helper 合成的帧，PS/栈与真实中断不同"——
  **方向对了但没到根因**。
- §79.4 / §80.4 把下一步指向"查内核 `twai_flg` 收尾 / `set_flg` 对等待者的唤醒"——
  **研究方向被带偏**。

真实根因在探针本身。`k19.sh`–`k21.sh` **至少 10 个实验脚本**都建立在同一条链上。

### 1.2 A4 — `evtat` 做了完整 EIT 却不结束 TB

`translate.c` 的 evtat 探针原来只插 helper，**既不 `exit_tb` 也不改 `is_jmp`**。
helper 里 `fr_eit(env, 0x40, -1, pc)` 把 `env->pc` 设成 0x40 向量入口，
但 TB 收尾的 `tcg_gen_movi_i32(cpu_pc, dcbase->pc_next)` 会**覆盖它**。

⇒ 事件永远送不进内核，但副作用全留下：PS.I 被清、栈上多压一帧假 PS/PC、
`insn_count` +1。典型的"看起来跑通了其实状态已脏"。

### 1.3 B1 — `setflg` 探针活锁

`translate.c:206` 的 `return` 发生在 **decode 之前**，所以探针指向的那条指令
在属性置位期间**从来没有被翻译进任何 TB**（不只是"没执行"）。
内核 `reti` 回到同一条 pc 后又命中**同一个已缓存的 TB**（探针条件在翻译期
已固化），helper 再投一次 → 无限重投。

### 1.4 修法：两者都必须用**运行期条件** exit

helper 返回"本次是否真投了"，翻译层据此决定 exit：

```c
TCGv_i32 fired = tcg_temp_new_i32();
TCGLabel *no_fire = gen_new_label();

gen_helper_fr_XXX(fired, tcg_env, tcg_constant_i32(pc));
tcg_gen_brcondi_i32(TCG_COND_EQ, fired, 0, no_fire);
tcg_gen_exit_tb(NULL, 0);     /* 投了：env->pc 已是向量入口，绝不能写 cpu_pc */
gen_set_label(no_fire);
/* 不 return、不设 DISAS_NORETURN：本条指令必须照常翻译进这个 TB */
```

**不能无条件 `exit_tb` + `DISAS_NORETURN`**：`fr_tr_tb_stop` 的
`case DISAS_NORETURN: break;` **不写 `cpu_pc`**，于是没投事件的那一次
（`env->pc` 不变）会让主循环再次取到同一条 pc → **零条指令的原地死循环**，
`insn_count` 不涨，比原症状更隐蔽。

`setflg` 用**自复位** latch（投则置 1 返回 1；拒绝投那次**清 0** 返回 0）。
**不能做永久 one-shot**：§79 那种"先清后等"的等待循环每圈都要一个事件
先于 `clr_flg` 到，one-shot 会让第二圈起 `clr_flg` 清完就没人再置位，
那个等待点**永久挂住**。

`cpu.h:385` 的注释"**每**执行到这条 PC，就先投一次事件再继续"
**本来是对的，错的是实现** —— 修复时**不要改这行注释**。

latch 放在 `end_reset_fields` 之后 → 必须在 `fr_cpu_reset_hold` 里显式清
（`memset(env, 0, offsetof(..., end_reset_fields))` 盖不到），否则
monitor 里 `system_reset` 之后探针**静默失效**。
`setflg-on-pc/-id/-bits` 是 property，只清 latch、不动这三个。

### 1.5 验证方法（可复现）

```bash
# B1：活锁消失，步数正常递增
D300 跑 50 万步，-global fr-cpu.setflg-on-pc=0x4068A \
  -global fr-cpu.setflg-id=12 -global fr-cpu.setflg-bits=0x80800000
# 实测：投事件 3590 次，steps 191293→191379→191465（间隔 86 步 = 内核主循环一圈）
# 修复前会是无限重投、步数几乎不涨

# A4：事件真正进内核（对比基线）
基线：0x40668（0x40 向量入口）命中 1 次（固件自己的 syscall，r12=0xffffffad）
evtat：命中 2 次 —— 第 2 次带 r4=0x0000000c / r5=0x80800000 / r12=0xffffffd0
      终点 PC 从 0x000407dc 变成 0x0003e8b6
```

---

## 2. 确证但未修的 8 条

> 每条都给了精确位置和修法。**建议按这个顺序修**，并**每修一条都补定向用例**
> （否则 35/35 仍然测不出来，见 §3）。

### 2.1 A1 — `div0s` 掩码漏清 PS.D1（除法结果整体错乱）

`target/fr/helper.c:429`：

```c
env->ps = (env->ps & ~(0x2u << 8))      /* D1:D0 = PS[10:9] */
        | ((d0 ^ ((d >> 31) & 1u)) << 10)
        | (d0 << 9);
```

`~(0x2u << 8)` = `~0x200`，**只清了 bit9(D0)，没清 bit10(D1)**。
bit10 是"只 OR 不清"：当旧 D1=1、本次新 D1=0 时，D1 仍留在 1。
同文件的 `div0u`（`helper.c:437`）写的是 `& ~(0x3u << 9)` —— **两处自相矛盾**。
Oracle（`emu/fr_emu.py:617-621`）是 `self.d1 = ...` 直接赋值，能覆盖。

- **触发**：任何"上一次除法异号（D1=1）、本次同号（D1=0）"的有符号除法序列。
- **后果**：`div1` 全程走错分支，商与余数全错，无告警。
- **实证**：4 组构造输入里 3 组与 Oracle 不一致。
- **修法**：掩码改成 `~(0x3u << 9)`（与 `div0u` 一致）。

### 2.2 A2 — `div1`/`div2` 减法分支误用有符号借位

`target/fr/helper.c:454`（div1）、`:478`（div2）：

```c
} else {
    int64_t s = (int64_t)(int32_t)env->mdh - (int64_t)(int32_t)d;
    res = (uint32_t)s;
    c = s < 0 ? 1u : 0u;
}
```

Oracle（`fr_emu.py:634-637`）是 `mdh`、`d` 都按**无符号 32 位**做减法，
借位 = 无符号比较。这里把两个操作数都先符号扩展成 int64，
于是"借位"变成了有符号比较。两者在 `mdh` 与 `d` 符号位不同时结论相反。

- **触发**：`div0u`（无符号除）路径下除数 >= 0x80000000；或不按标准序列用 `div1`。
- **后果**：c 参与 `d0^d1^c`，决定要不要 `mdh=res; mdl|=1` ⇒ **商位会错**。
- **实证**：6 组里 5 组与 Oracle 不一致。例：`mdh=0x80000000, d=1`
  → QEMU c=1 / Oracle c=0。
- **修法**：`uint64_t s = (uint64_t)env->mdh - (uint64_t)d; res = (uint32_t)s;
  c = (env->mdh < d) ? 1u : 0u;`（div2 同样处理）。

### 2.3 A3 — 注入探针把"下一条地址"当成中断返回地址

`target/fr/translate.c:455` 无条件传 `ctx->base.pc_next` 给 `fr_raise_irq`，
而 `helper.c:301` 的 `fr_cpu_exec_interrupt` **优先**用 `env->inject_ret_pc`。

`translate.c:322-323` 的注释说"已经结束 TB 的指令…返回地址天然是跳转目标"，
但实现与注释相反。

- **触发**：`inject-at` / `inject-every` / `inject-on-pc` 恰好落在一条**已成立的分支**上。
- **后果**：(a) 非延迟条件分支被取时，`cpu_pc` 已是跳转目标，但中断帧返回地址是
  pc+2（fall-through）→ **分支丢失**；(b) `:d` 分支：延迟槽跑完、pending 清掉后
  中断才被受理，返回地址仍是延迟槽 → **延迟槽被重跑一遍**且分支丢失。
- **修法**：只在 `ctx->base.is_jmp == DISAS_NEXT` 时传 `pc_next`，否则传 0
  （`helper.c:301` 已有 `inject_ret_pc ? : env->pc` 的回退）。

### 2.4 B2 — 延迟槽里放控制转移 → `pending_valid` 永久残留

`target/fr/translate.c:301`：

```c
if (ctx->base.pc_first == pc && ctx->base.is_jmp == DISAS_NEXT) {
```

还账代码要求延迟槽指令是"顺序执行"的。如果延迟槽本身是分支/跳转/`:d`/reti/int
（`is_jmp` = JUMP / TB_EXIT / NORETURN），检查被跳过，`env->pending_valid` 永远停在 1。

- **后果**（两条同时发生）：(1) `helper.c:224` 的守卫让 `fr_cpu_exec_interrupt`
  之后**永远返回 false**，所有中断（含 tick/设备）再也无法受理；
  (2) 下一个 TB 的首条指令命中残留的 `pending_pc`，PC 被甩到陈旧目标。
- **触发**：固件把分支放进延迟槽（FR 手册禁止，但汇编器/编译器有时会生成）。
  低概率，但一旦发生就是**全局性静默错**。
- **修法**：把条件放宽成"TB 首条指令"时无条件插入还账。

### 2.5 hw2 — `ser50` 器件应答位被同一笔 CPU 写覆盖

`hw/fr/d300_ser50.c:328`：`ser50_clock_rise()`（`:205-222`）刚把器件应答位写进
`s->regs[data_off]`（`|= DATA_IN_BIT`），写路径紧接着执行 `s->regs[off] = b`
—— 而 `data_off == off`（都是 `SER50_CH_BASE + ch*STRIDE + R_SER`）。

- **后果**：`0x12588A btstl #0x2`（读 +05 bit1）恒 0，**应答 100% 不可观测**。
  但日志照打 `"FR-SER50: ch%d 应答完一轮"`、`s->replies` 照涨 ——
  **日志说发过、固件没收到**。
- **修法**：`s->regs[off] = b & ~DATA_IN_BIT;`（保留器件位），
  或把 `s->regs[off] = b` 挪到 `ser50_clock_rise()` **之前**。

### 2.6 hw3 — 优先级编码器公式反了

`hw/fr/d300_disp.c:92`：

```c
return w ? (uint32_t)(32 - clz32(w)) : 32u;   /* 这是 bit_length，不是 clz */
```

要求的是**前导零个数** = `clz32(w)`。对照 `emu/frbox_selftest.py:816-820` 的硬判据：

| 输入 | 期望 | 代码实际 |
|---|---|---|
| 0x50800000 | 1 | 31 ✗ |
| 0x80000000 | 0 | 32 ✗ |
| 0x00000001 | 31 | 1 ✗ |
| 0x00000000 | 32 | 32 ✓ |
| 0x00008000 | 16 | 16 ✓ |

除两个巧合点外全错。调度器 `0x40E18` 把这个数 ×8 当就绪队列（13×8B）下标
→ 客户机数组越界、选错 TCB。当前 B 段 60 万步 0 次查询（docs §49.2），是**潜伏**；
但 `tools/k19*.sh` / `dbg_wait500.sh` / `capture_disp_init.sh` / `evt_ab.sh` /
`expeed_ab.sh` 全都开 `D300_DISPATCH=1`。

- **修法**：`return (uint32_t)clz32(w);`（QEMU 的 `clz32(0)` 已返回 32，特判可删）。

### 2.7 hw4 — 9 处 `getenv(...) != NULL` 判"开"

`nikon_d300.c:492` `D300_DUAL60_RAM`、`:510` `D300_EVT`、`:559` `D300_DISPATCH`、
`:567` `D300_DONE`；`d300_ser50.c:528` `D300_SER50_RDY7`；
`d300_evt.c:137` `D300_EVT_ONESHOT`；`d300_done.c:117` `D300_DONE_ONESHOT`；
`d300_dev5c.c:184` `D300_DEV5C_ONESHOT`。

**空串和 `"0"` 都会打开设备**。`nikon_d300.c:584` 的正确写法是
`xp != NULL && *xp != '\0' && *xp != '0'`，注释里写了"A/B 脚本会传空值"
（`tools/expeed_ab.sh:40` 正是 `D300_EXPEED="$expeed"`，off 轮为空串）——
**作者知道这个坑，但只修了 5 处**。

- **后果**：`D300_EVT=0` 会真建事件通道并让 vec 0x1B 的 ISR 走"有事件"那条路；
  `D300_DISPATCH=` 会挂 vec 0x3F/级 0x1E；`D300_DUAL60_RAM=` 会把 0x60000000
  变成可写 RAM —— **全部静默改变 35/35 基线**。
- **修法**：抽 `static bool d300_env_on(const char *n){const char*v=getenv(n);
  return v && *v && *v != '0';}` 全仓统一。

### 2.8 hw11 — `disp` 读路径缺边界检查（越界读）

`hw/fr/d300_disp.c:106-110`：`if (off < 8)` 分支直接 `s->bmp[off + i]`，
而 `bmp` 只有 **4 字节**。窗口 12 字节 → `off ∈ [4,8)` 且 `size > 8-off`
（如 `off=4, size=4`，即客户机 `ld @0x3F8`）会越界读 `bmp[4..7]`，
实际读到结构体里紧邻的 `req_count`/`prio_lookups`，**返回垃圾**。

**写路径 `:129` 有 `off + size > 8` 守卫，读路径没有。**

- **修法**：读路径同样 `if (off + size > 8) return 0;`。

### 2.9 未逐一核实但逻辑可信的 9 条（hw 侧）

第 5–9、12、13 条（`d300_iolog`/`d300_lcd` 同优先级重叠致 LCD 遮住 iolog、
`d300_expeed` 端口奇数偏移与 size 分流、`d300_expeed_read` 丢 `dout`、
`d300_dev5c` 门铃只认 `size==1`、`ser50_new_txn` 重置不碰 `cs[]`、
三个 SysBusDevice 缺 reset 回调、`d300_ui` 浮层把 `sel` 当描述符槽位）。
**这些需要实测确认**，不要直接按推测改。

---

## 3. 覆盖度盲区（最重要的一条）

### 3.1 实测数据

`-d in_asm` 抓 A/B 各 30 万步的 TB，用 Oracle `TABLE.decode` 反汇编统计：

| 段 | 指令实例 | 不同助记符 |
|---|---|---|
| A | 3075 | 46 |
| B | 3794 | 56 |
| **A∪B 覆盖已实现指令** | — | **58 / 168** |

**110 条（65%）从未被翻译过**，包括全部除法（div0s/div0u/div1/div2/div3/div4s）、
全部乘法（mul/mulu/mulh/muluh）、进位链（addc/addn/addn2/addni/subc/subn/cmp2）、
20 条条件分支变体、12 条 DMOV 变体、协处理器 4 条、srch\*/ldres/stres。
**A1/A2 正好落在未覆盖区 —— 这不是巧合。**

### 3.2 盲区的根因

`tools/parity_diff.py` 的 `SCALARS` 只有 19 标量 + 16 寄存器 = 35，
**不比对 `mnemonics` / `halted` / `halt_reason`**。
而 QEMU 侧 `target/fr/helper.c:74` 把 `mnemonics` 硬编码成 `{}` ——
因为 **FR target 没注册 `print_insn` 回调**，`target_disas` 退化成
`OBJD-T:` hex dump，`-d in_asm` 根本拿不到助记符。
13 个 checkpoints 黄金的 `mnemonics` 也全是 `{}`。

⇒ **"35/35" 从来没覆盖过指令分布这一维度。**

### 3.3 建议

补 `print_insn` 回调（让 `-d in_asm` 出助记符），或让 dump 产出助记符直方图，
然后把 `mnemonics` 纳入 `parity_diff.py`。这能一次性把"盲区藏 bug"变成
"用例能测出来"。

---

## 4. 关键教训（避免重复踩坑）

### 4.1 端序：一条被撤回的 P0 —— **不要改 `d300_watch.c`**

审查中曾报 `hw/fr/d300_watch.c:122` 的 `DEVICE_NATIVE_ENDIAN` 会导致
2/4 字节访问字节序镜像。**实测推翻，是误报。**

- **实测**：临时把 `impl.max` 1→4 重新编译，156 笔 `size=2` / 544 笔 `size=4`
  的写，全部二次写的 `old` 都等于上次 `new`（如 `68000008`），**没有颠倒**。
- **根因**：`DEVICE_NATIVE_ENDIAN` 是枚举**第 0 项**，
  `DEVICE_HOST_ENDIAN` 是宏 = `DEVICE_LITTLE_ENDIAN` = **2**，**两者不等**。
  于是 `devend_memop()` 在 `HOST_BIG_ENDIAN != TARGET_BIG_ENDIAN`（x86 宿主 0
  ≠ FR 目标 1）时走 `return (end == DEVICE_HOST_ENDIAN) ? 0 : MO_BSWAP;`，
  **对 NATIVE 和 BIG 都返回 `MO_BSWAP`**，行为完全一致。
- 另外 QEMU 8.2 的 MMIO 路径用的是 `MO_BE`/`MO_LE`（`accel/tcg/cputlb.c` 的
  `int_ld_mmio_beN` / `int_st_mmio_leN`），**不是 `MO_TE`**。

**教训**：判断 QEMU 内部行为要查源码，不要凭记忆。枚举值和宏值不是一回事。

### 4.2 探针改 `env->pc` 就必须配条件 exit

凡是 helper 会改 `env->pc` 的探针（`fr_set_flg` / `fr_evtat` / `fr_op_int` /
`fr_op_reti`），翻译层必须正确处理 TB 边界：

- 改了 `env->pc` → **不能**让 TB 收尾写 `cpu_pc`（会覆盖）。
- 但**无条件** `DISAS_NORETURN` 会导致 `fr_tr_tb_stop` 不写 `cpu_pc`
  → helper 没改 pc 的那条路径变成原地死循环。
- ⇒ 必须用**运行期条件** exit，helper 返回"本次是否真改了 pc"。

`fr_op_int` / `fr_op_reti` 走 `DISAS_JUMP`（干净），`fr_tick`/`fr_evt`/`fr_evt2`
只 `fr_request_irq`、不改 `env->pc`（干净）。

### 4.3 `setflg` 是调试注入器，不是客户机的 `set_flg`

- **`fr_set_flg`**（`helper.c:706`）= `-global fr-cpu.setflg-on-pc=` **注入器**。
- **客户机真 `set_flg`** 走 `int #0x40` → `trans_int`（`insns-impl.c:1449-1458`，
  `DISAS_JUMP`，`ret_pc = pc+2`）→ `fr_op_int`（`helper.c:536-539`）—— **干净**。

hw/fr 里**没有一个设备调 `fr_eit`**，全部走 `fr_request_irq`
（`d300_done` / `ser50:188` / `dev5c:153` / `disp:66`）。
⇒ A4/B1 是纯 target 侧修复，hw 侧 13 条零影响。

### 4.4 回归验收别用坏掉的注入器

修完回归验证时，**用 `inject-vec` / `inject-every` / `tick-every` / `evt-every` /
`evt2-every`**（全走 `fr_request_irq`，干净），
**不要用 `evtat-on-pc` / `setflg-on-pc`** —— 拿坏掉的注入器验证会得到与修复无关的假失败。

### 4.5 "探针报 0"已经出了四次事故

历史记录：`reglog-on-pc2` 属性不存在、`reglog` 缺 `-d unimp`、
`d300_watch` 的 `valid.max_access_size=1` 静默丢弃 2/4 字节访问、
本次的 A4（事件白投但日志照打）。
**凡是"探针说没有"的结论，先确认探针本身是对的，再下结论。**
`parity_diff.py` 缺字段直接判失败是个好设计，但 `mnemonics` 这类字段
"有但是空"骗过了它（见 §3.2）。

---

## 5. 仓库与环境

### 5.1 目录

| 路径 | 用途 |
|---|---|
| `qemu-fr/` | **产品**：QEMU `fr-softmmu` 目标（唯一运行时） |
| `emu/` | **量具**：只读 Oracle（`fr_emu.py`），产出 `tests/golden/` |
| `qemu-fr/tests/golden/` | **刻度**：验收基准（Oracle 产出） |
| `qemu-fr/tests/actual/` | QEMU 导出（`.gitignore`，不入库） |
| `qemu-fr/tools/` | 生成器与验收工装（80+ 个脚本） |

### 5.2 构建与验收

```bash
# WSL2 里（必须在 ext4 上编译，别放 /mnt/d）
bash qemu-fr/tools/wsl_build.sh --clone
bash qemu-fr/tools/parity_run.sh          # A/B 两段 35/35
bash qemu-fr/tools/parity_checkpoints.sh  # 13 个检查点
bash qemu-fr/tools/parity_irq.sh          # 12 个中断注入用例

# 从 Windows 侧调 wsl.exe 时，Git Bash 会改写以 / 开头的参数：
export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1
```

### 5.3 已知环境坑

- **WSL 的 `/tmp` 会在两次调用之间被清空** —— 需要跨调用保留的日志/备份放 `~/d300work/`。
  （本次审查中 `/tmp/d300_watch.c.bak` 就是这样丢的。）
- 不开 `-d`/trace 时约 **4M 步/秒**（2M 步 0.3 秒）；"单次上限 3–4M 步"是写盘开销，不是步数限制。
- 仓库与已安装的 QEMU 树（`~/qemu`）需保持一致，改完 `qemu-fr/target/fr/*` 后要同步过去再 `ninja`。

### 5.4 仓库卫生（低优先）

- `qemu-fr-phase1/`（工作区根的另一目录）**不在 git 里**，是阶段 1 的历史快照
  （其 README 自述"阶段 2、3 继续在 `qemu-fr/` 累加，不另开目录"），已被主仓库取代。
  里面还有个误命名的 `.txt`（内容其实是 UI 重建状态输出）。
- `KNOWN_ISSUES.md` 6697 行，章节号在"五十六"之后又出现"二十五、V98"，编号已乱。

---

## 6. 建议的修复顺序

1. **A1 / A2**（除法）—— 两行改动，但**必须同时补除法定向用例**，否则下次仍测不出来。
2. **A3 / B2**（注入路径正确性）—— 影响中断注入与延迟槽。
3. **hw2 / hw3 / hw4 / hw11** —— 都是小改动。
4. **补 `print_insn` 或让 dump 产出助记符直方图** —— 堵住 §3 覆盖度盲区的根因。
5. 实测确认 §2.9 的 9 条。

**每修一条都要**：改 `qemu-fr/` → 同步到 `~/qemu` → `ninja` → 跑三个 parity 脚本确认零回归
→ 补定向用例 → 提交。
