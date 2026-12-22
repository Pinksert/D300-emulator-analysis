# D300 QEMU 模拟器代码审查交接文档

> 2026-12-15 · 面向后续（DeepSeek 或其他）继续完善 `qemu-fr` 的交接材料。
> 审查范围：`qemu-fr/target/fr/`（9797 行 C 中的 CPU 部分）+ `qemu-fr/hw/fr/`（12 个设备）。
> 方法：静态审查 + Oracle（`emu/fr_emu.py`）交叉核对 + QEMU 8.2 源码核对 + 实测。

---

## 0. 一分钟速览

**基线是健康的**（实测）：`parity_run` A/B 两段 35/35、`parity_checkpoints` 13/13
（跑到 30 万步仍逐位一致）、`parity_irq` 中断注入 12/12。内存映射无重叠、
hw 侧边界检查完备、11 种条件码判断全部正确。

**但 64% 的指令从未被执行过**（实测，见 §3）：`tools/mnem_hist.py` 统计 A/B 各 30 万步的
**执行分布**，**并集只覆盖 60/168 条编码，108 条从未执行**。
全部除法、3/4 乘法、进位链、协处理器、20+ 条件分支变体都在未覆盖区。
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

用 `tools/mnem_hist.py`（见 §3.3）统计**执行分布**（A/B 各 30 万步）：

| 段 | 覆盖 | 未执行 |
|---|---|---|
| A | 47 / 168 | 121 |
| B | 56 / 168 | 112 |
| **A∪B** | **60 / 168** | **108** |

**108 条（64%）从未被执行过**，包括全部除法（div0s/div0u/div1/div2/div3/div4s）、
mulh/mulu/muluh、进位链（addc/addn/addn2/addni/subc/subn/cmp2）、
协处理器 4 条（copld/copop/copst/copsv）、srch\*/ldres/stres、
20+ 条件分支变体、12 条 DMOV 变体。**A1/A2 正好落在未覆盖区 —— 这不是巧合。**

（只跑 5 万步时覆盖更少：13 个助记符、155/168 未执行。覆盖度随步数增长，
但 30 万步仍只到 60/168 —— 剩下的要靠"构造用例"而不是"跑更久"。）

### 3.2 盲区的根因

`tools/parity_diff.py` 的 `SCALARS` 只有 19 标量 + 16 寄存器 = 35，
**不比对 `mnemonics` / `halted` / `halt_reason`**。
而 QEMU 侧 `target/fr/helper.c:74` 把 `mnemonics` 硬编码成 `{}` ——
因为 **FR target 没注册 `print_insn` 回调**，`target_disas` 退化成
`OBJD-T:` hex dump，`-d in_asm` 根本拿不到助记符。
13 个 checkpoints 黄金的 `mnemonics` 也全是 `{}`。

⇒ **"35/35" 从来没覆盖过指令分布这一维度。**

### 3.3 已提供的工具：`tools/mnem_hist.py`

三个方案里选了这个（**不改 QEMU**）：

| 方案 | 代价 | 产出 |
|---|---|---|
| A. 补 `print_insn` 回调 | 要给 168 条编码写反汇编器 | 只让 `-d in_asm` 可读，**不产出可进 parity 的直方图** |
| B. 让 dump 产出直方图 | 要在 translate 插运行期计数器；decodetree 不给助记符名（`decode_insn16()` 只返回 `trans_xxx()` 的 bool），除非改 `gen_decodetree.py` 或给 138 个 trans_ 逐个插桩 | 可进 parity |
| **C. `mnem_hist.py`（本工具）** | 零 QEMU 改动 | 直方图 + 未覆盖清单，且与 Oracle 同源 |

它复用 Oracle（`emu/fr_emu.py` 的 `TABLE.decode`，与出黄金快照的是**同一张解码表**）
反解 `-d in_asm` 的 hex，配 `-d exec` 的 `Trace` 行得到执行次数。

```bash
qemu-system-fr -M d300-b -bios B3000111.bin \
    -global fr-cpu.dump-at-step=300000 -global fr-cpu.dump-file=/tmp/x.json \
    -display none -serial none -monitor none \
    -d in_asm,exec,nochain -D ~/d300work/mnem.log

python3 tools/mnem_hist.py ~/d300work/mnem.log --out /tmp/hist.json
```

输出 JSON 的 `mnemonics` 字段与 `tests/golden/*.json` **同格式**，
可直接喂 `parity_diff.py` 的后续改造；另附 `uncovered` 清单。

**注意 `-d exec` 必须配 `nochain`**，否则同 TB 连续执行会被合并成一条 Trace，
计数偏小。

### 3.4 后续建议

把 `mnemonics` 纳入 `parity_diff.py`（`mnem_hist.py` 的输出已经同格式），
这样"新实现一条指令"或"改坏一条指令语义"才会在验收里露出来。
**同时要注意**：Oracle 的 `mnemonics` 是执行分布，`mnem_hist.py` 也是，
两者可比；但 TB 边界切分不同（QEMU 按 TB、Oracle 按指令流），
首次对比可能有个别计数差异，需要先在几条已知稳定的指令上校准。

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

### 4.6 三个"日志读法"陷阱（本次复现 §79 时踩到的）

1. **火焰点可能已经不活跃。** `0x4068A` 在 §79 记录里是活跃的
   （`@pc=0x0004068a ... 实际 451158`），但实测 300 万步内**只执行 1 次**；
   内核主循环实际在 `0x407DC`（100 万次）。
   ⇒ **用探针之前先用 `reglog-on-pc` + `reglog-max` 统计候选 PC 的执行次数**，
   别默认文档里的火焰点还有效。

2. **`fr_poke` 只在值改变时打日志**（`helper.c:997`：`if (hit != 0 || poke_count == 1)`）。
   "poke 日志只有 1 条"**不代表只执行了 1 次** —— 实际执行 100 万次，
   但第 1 次置上 bit4 后固件没再清它，`hit` 恒为 0。
   ⇒ 别把"日志少"读成"探针没生效"，要看 `poke_count`。

3. **`reglog` 默认只记 16 条**（`cpu.c:243` `reglog-max` 默认 16）。
   统计执行次数必须显式 `-global fr-cpu.reglog-max=<大值>`，
   否则"只看到 1 条"是上限不是事实。

### 4.7 `poke` + `D300_WATCH` 会让 QEMU 崩溃（既有 bug）

```
qemu: fatal: cpu_io_recompile: could not find TB for pc=(nil)
  PC=00040686  PS=00100010 (N0 Z0 V0 C0 I1 S0 ILM16)
```

分离变量确认：单独 poke → rc=0；单独 watch → rc=0；**poke + watch → rc=134**。
本次实验没用到 `setflg`/`evtat`（探针条件为假），**与 A4/B1 修复无关**。
机理应是 `d300_watch` 把 `0x68000968` 那段 RAM 变成 MMIO，而 `fr_poke` 用
`cpu_lduw_data`/`cpu_stw_data` 访问它，`cpu_io_recompile` 在 MMIO 重编译路径上
找不到 TB。**这是第 14 条 hw 侧待查项**（本次审查未覆盖，因为没试过这个组合）。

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

---

## 7. §79/§80 重判："事件投到了但任务不醒"

### 7.1 结论：很可能是 A4 假象，但**未获正面复现证据**

`docs/realos-dispatch.md` 的记录：

- §79.2：事件投到了（451158），但任务没从 `twai_flg` 里醒过来；
  `0x1756DA`（`int #0x40` 之后）命中 **0**。
- §80.3："内核收到了（`FR-EVTAT` 有日志），但 `0x1756DA` **一直没执行**"。
- §79.3 推测"这次 `fr_eit` 是 helper 合成的帧，PS/栈与真实中断不同"——
  **方向对了但没到根因**。
- §79.4 / §80.4 把下一步指向"查内核 `twai_flg` 收尾 / `set_flg` 对等待者的唤醒"。

**A4 的机制完全解释这些现象**：evtat 投事件时 `fr_eit` 把 `env->pc` 设成 0x40
向量入口，但翻译层不 `exit_tb` ⇒ TB 收尾覆盖 `env->pc` ⇒ **内核根本没执行**。
日志照打（helper 跑了）、`insn_count` 照涨、PS.I 被清、栈上多一帧假 PS/PC ——
"看起来投到了，其实没进内核"。`0x1756DA` 命中 0 正是这条链的指纹：
真进了内核的话 PC 该出现在 0x40 向量，而不是原地继续。

**修复后的决定性证据**（`evtat` 排程步 0，对比基线）：

| | `0x40668`（0x40 向量入口）命中 | 终点 PC |
|---|---|---|
| 基线 | 1 次（191280 步，固件自己的 syscall，`r12=0xffffffad`） | `0x000407dc` |
| evtat | **2 次** —— 第 2 次在 191295 步，**`r4=0x0000000c` / `r5=0x80800000` / `r12=0xffffffd0`** | `0x0003e8b6` |

第 2 次命中带着 `flag_id=12` / `bits=0x80800000` / `sys_set_flg` 服务号，
且执行路径改变。**修复前 `env->pc` 被覆盖，只会有 1 次命中。**

### 7.2 为什么没能正面复现（三个坑，都值得记）

**坑 1：`0x4068A` 在当前模拟器状态下只执行 1 次。** §79.1 的日志显示
`FR-EVTAT: 投 set_flg(...) @pc=0x0004068a（排程步 448800，实际 451158）`，
说明当时 `0x4068A` 是活跃火焰点。实测（300 万步内）：

| PC | 执行次数 |
|---|---|
| `0x4068A` | **1 次**（191293 步） |
| `0x407DC` | **100 万次**（内核主循环实际在这里转） |

⇒ `evtat-on-pc=0x4068A` / `poke-on-pc=0x4068A` 在当前状态下**几乎不触发**，
排程步 448800 永远等不到。**复现 §79 必须先确认火焰点是否还活跃。**

**坑 2：`fr_poke` 只在值改变时打日志。** `helper.c:997` 的条件是
`if (hit != 0 || env->poke_count == 1)`。所以"poke 日志只有 1 条"
**不代表只执行了 1 次** —— 实际执行了 100 万次，但第 1 次置上 bit4 之后
固件没再清它，`hit` 恒为 0。读日志时别把这个当成"poke 没生效"。

**坑 3：`poke` + `D300_WATCH` 组合会让 QEMU 崩溃（既有 bug，与 A4/B1 无关）。**

```
qemu: fatal: cpu_io_recompile: could not find TB for pc=(nil)
  PC=00040686  PS=00100010 (N0 Z0 V0 C0 I1 S0 ILM16)
```

分离变量确认：单独 poke → rc=0；单独 watch → rc=0；**poke + watch → rc=134（Aborted）**。
这次实验没用到 `setflg`/`evtat`（探针条件为假，我的修改在运行期不生效），
所以与本次修复无关。机理应是 `d300_watch` 把 `0x68000968` 那段 RAM 变成 MMIO，
而 `fr_poke` 又用 `cpu_lduw_data`/`cpu_stw_data` 访问它，
`cpu_io_recompile` 在 MMIO 重编译路径上找不到 TB。
**这是第 14 条 hw 侧待查项**（本次审查未覆盖，因为没试过这个组合）。

### 7.3 复现 §79 需要的完整步骤

1. **先确认火焰点**：`reglog-on-pc` + `reglog-max=1000000` 统计候选 PC 的执行次数，
   用活跃的那个（当前是 `0x407DC`，不是 `0x4068A`）。
2. **让 bit4 门通过**：`poke-set=68000972:0010`（置 flag12 bit4）
   + `68000970:!8000`（清 bit31，否则轮询头先吃 bit31）。
   注意 §77.5 提醒"要求**同一轮**的位组合，单点 poke 不够"。
3. **投完成位**：`evtat-set=<步号>:C:80800000`，步号要在 `twai_flg` 进入之后。
4. **观察**：`0x1756DA`（`int #0x40` 的下一条）是否被执行 ——
   修复前 0 次，修复后应该 > 0。

### 7.4 建议

**先不要按 §79.4/§80.4 去查内核 `twai_flg` 收尾**——那个方向很可能是被 A4 带偏的。
正确的下一步是按 §7.3 复现，确认 `0x1756DA` 在修复后能执行；
如果能，`docs/realos-dispatch.md` §79/§80 的结论需要修订
（"内核唤醒路径待查"→"探针 bug，已修"）。

`k19.sh`–`k21.sh` 至少 10 个脚本建立在同一条链上，它们的结论也要跟着复核。

---

## 7. 修复落地记录（2026-12-15，本轮）

按 §6 的顺序做了 7 条；**B2 撤回**（实测与 Oracle 分歧，见 §7.8）。

### 7.1 A1 — `div0s` 的 D1 掩码

`target/fr/helper.c` 的 `fr_op_div0s` 原来 `env->ps & ~(0x2u << 8)`（只清 bit9），
改成 `~(0x3u << 9)`（bit9+bit10 一起清），并抽进 `target/fr/fr_div.h` 的
`fr_div0s_ps()` 以便直接测。

### 7.2 A2 — `div1`/`div2` 的无符号借位

原实现把 `mdh`、`d` 先符号扩展成 `int64` 再相减，于是"借位"变成有符号比较；
Oracle（`emu/fr_emu.py:626-652`）是**无符号**减法、`s < 0` 判借位。
改为 `fr_div_step()`：`uint64_t s = (uint64_t)mdh - (uint64_t)d; c = (mdh < d)`。

### 7.3 定向用例（这是 A1/A2 唯一的验收方式）

新增 `tools/div_semantics_test.py`：生成一个 `#include "fr_div.h"` 的 C 宿主，
用 Python 按 Oracle 语义算期望值，逐条比对。

```
用例 12006 组，失配 0 组
PASS：div0s 的 D1:D0 掩码与 div1/div2 的无符号借位都与 Oracle 一致
```

**阳性对照**（防"测试自证"）：把两处旧写法临时放回去，同一测试报
**1927 / 12006 失配**，说明它真的能抓到这两类错。

> 为什么必须这样测：A/B 两段固件 30 万步内**一条除法都不执行**（§3.1），
> 35/35 与 13 个检查点对它们零覆盖。

### 7.4 A3 — 注入中断的返回地址

`translate.c` 的 `gen_helper_fr_raise_irq` 原来无条件传 `pc_next`。
改为：`is_jmp == DISAS_NEXT ? pc_next : 0` —— 传 0 时 helper 用 `env->pc`
（`cpu_pc` 是它的全局别名，分支/reti 已写好目标），
非延迟条件分支与 `:d` 分支就不会再被返回地址带回 fall-through。

`parity_irq.sh` 12/12 通过（现有用例没有"注入点恰好落在被取分支上"这一格，
见 §7.7）。

### 7.5 hw2 — `ser50` 应答位被客户机写覆盖

`d300_ser50.c` 的 `R_SER` 写路径原来 `s->regs[off] = b`，把
`ser50_clock_rise()` 刚写进去的 `DATA_IN(bit1)` 冲掉，于是固件
`btstl #0x2` 恒 0、应答 100% 不可观测（日志照打"应答完一轮"）。
改为保留器件位：`(b & ~DATA_IN_BIT) | (regs[off] & DATA_IN_BIT)`。

> Oracle（`emu/frbox/dev_ctrl50.py:12`）里 `+05` 只有 `bit5 CLK / bit3 DATA / bit6-7 状态`，
> **bit1 是 QEMU 侧为"应答"扩展出来的**，所以保留它不会与 Oracle 冲突。
> **未做运行验证**（原因已查明并更正，见 **§10**）：不是"凑不满 16 个时钟"——
> 实测 493 个时钟沿、30 轮完整 16 位应答，真正原因是**固件的读函数从未被调用**。

### 7.6 hw3 — 优先级编码器公式

`d300_disp.c` 的 `d300_prio_of` 原来 `32 - clz32(w)`（bit_length），改成 `clz32(w)`。
对照 §2.6 的表：`0x50800000→1`、`0x80000000→0`、`1→31`、`0→32`、`0x8000→16`，
全部命中；QEMU 的 `clz32(0)` 本就返回 32（`include/qemu/host-utils.h:166`），特判已删。

### 7.7 hw4 / hw11 — 环境变量判开 + `disp` 窗口边界

* 新增 `hw/fr/d300_env.h` 的 `d300_env_on()`：**未设置 / 空串 / "0" 都是关**。
  9 处 `getenv(...) != NULL` 全部替换（`DUAL60_RAM`/`EVT`/`DISPATCH`/`DONE`/`DEV5C`/
  `SER50_RDY7`×2/`EVT_ONESHOT`/`DONE_ONESHOT`/`DEV5C_ONESHOT`，另加 `CLK_DEBUG`）。
* `d300_disp.c`：`bmp` 只有 **4 字节**，而读写都按 `off < 8` 放行 ——
  **写路径会越界写进 `req_count`/`prio_lookups`**（比 §2.8 说的更糟）。
  现在：写只认 `off + size <= 4`；读分三段（0..3 位图 / 4..7 空洞读 0 / 8..11 优先级），
  且都做 `off + size` 检查。

### 7.8 B2 **撤回**：放宽 pending 检查会打穿黄金基线（实测）

按 §2.4 把条件改成 `if (ctx->base.pc_first == pc)`（去掉 `is_jmp == DISAS_NEXT`），
编译后跑闸门：

```
DIFF  steps  golden=191519  actual=191515
34/35 字段一致，差异 1
多点检查失败：5/13 个点有差异或没跑到
```

改回原条件立刻恢复 `35/35 + 13/13`。⇒ **该"修法"在本固件上与 Oracle 分歧，
不采纳**。理论上"延迟槽里放控制转移"确实会让 `pending_valid` 残留，
但按现有实证，放宽检查会让正常路径多走一次还账分支 —— 要动它必须先构造出
"延迟槽是分支"的真实用例并让两端同时对上，否则就是拿基线换一个未证实的假想 bug。

（`docs/` §4.2 的教训在这里再次应验：**探针/修法都要先证明它能不改变已知正确的结果**。）

### 7.9 回归（全绿）

```
div_semantics_test  12006 组 0 失配（阳性对照 1927 失配）
parity_run          35/35 字段一致，差异 0
parity_checkpoints  13/13 个检查点 35/35
parity_irq          12/12 个用例 35/35
parity_audit        无未映射读、无未实现指令
```

### 7.10 还没做的（下一轮直接可接）

1. ~~给 A3 补一格用例~~ —— **已补，见 §8**；
2. **§3 覆盖度**：把 `mnem_hist.py` 的 `mnemonics` 接进 `parity_diff.py`，
   让"指令分布"进验收；再按未覆盖清单（108 条）逐条补构造用例；
3. hw2 的运行验证：凑一套能让 ser50 真正收满 16 拍的开关组合（`STS104` 那组）；
4. §2.9 的 9 条"逻辑可信但未核实"，逐条实测后再改。


---

## 8. A3 的用例补上了（2026-12-15 追加）

§7.10 第 1 条。`tools/probe_a3_branch.py` 现在是可执行判据，不是描述。

### 8.1 选点过程（每一步都踩过坑，记下来省时间）

| 尝试 | 结果 | 原因 |
|---|---|---|
| `0x40382 bne`（第 254 条） | 注入后轨迹**逐条相同** | 开机早期 `PS.I=0`，中断只挂起 |
| 191k 窗口内所有条件分支 | 同上 | 全在 `0x40xxxx` 内核区 |
| 拉到 195k 再比 | 仍逐条相同 | 同上 |
| `0x1A4DF8 bne`（应用区，第 191621 条） | **受理了** | 应用区 `I=1` |

两个隐藏前提（都会造成假阴性）：

* **轨迹第 1 列才是 `insn_count`**：`b300.tr` 里 `0x1A4DF8` 在第 191620 **行**、
  第 1 列是 **191621**。按行号注入会差一条，注入点落到前一条指令。
* **必须带同一组 `D300_*` 环境**：`a3_accept.sh` 最初没带，生成的基线与
  轨迹来源不是同一指令流，`0x1A4DF8` 在基线里根本不存在。

### 8.2 判据与结果

```
基线：0x001A4DF8 -> 0x001A4DFA -> 0x001A4E00  OK
注入：分支后序列 1A4DF8 1A4DFA 4046E 40470 40472   ← 4046E 起是 vec 0x18 处理器
reti 之后第一条 = 0x001A4E00；延迟槽执行 1 次
PASS：中断返回到**分支目标**，延迟槽没有重跑（A3 生效）
```

**反向对照**（`tools/a3_negctl.sh`：临时把 A3 改回无条件 `pc_next`、重编译、
跑完自动还原）：

```
旧写法：reti 之后第一条 = 0x001A4DFA，延迟槽 0x1A4DFA 执行 3 次
符合预期：旧写法把延迟槽当返回地址（分支被吞）
```

⇒ 这个用例**有区分力**：修复前后结果相反，不是"怎么改都过"。

### 8.3 新工具

| 工具 | 作用 |
|---|---|
| `find_taken_branch.py` | 从轨迹里找"被执行且被取"的条件分支（判据用 **i+2**，FR 有延迟槽） |
| `a3_accept.sh` | 判定注入**是否被受理**：同窗口跑 baseline/注入，比 PC 集合；附带 `D300_*` 环境 |
| `probe_a3_branch.py` | A3 的正式用例：注入到 `0x1A4DF8`，断言 `reti` 落点 = 分支目标且延迟槽只跑 1 次 |
| `a3_negctl.sh` | 反向对照：改回旧写法必须 FAIL，跑完自动还原并重编译 |

### 8.4 状态

```
probe_a3_branch       PASS（reti -> 0x1A4E00，延迟槽 1 次）
a3_negctl             旧写法 reti -> 0x1A4DFA，延迟槽 3 次（符合预期）
div_semantics_test    12006 组 0 失配
parity_run            35/35
parity_checkpoints    13/13
parity_irq            12/12
```

---

## 9. 第二维验收：指令分布（2026-12-15 追加）

§7.10 第 2 条（"把 `mnem_hist` 的 mnemonics 接进 `parity_diff`"）的落地版本。
完整数据与推理见 **[`insn-coverage.md`](insn-coverage.md)**，这里只记结论与状态。

### 9.1 关键发现：那份 Oracle 一直在，只是没人比

`tests/golden/*.json` 里**已经带着**助记符直方图（`parity_baseline.py` 写的
`Counter(t[3] for t in cpu.trace)`）：

| 用例 | steps | 种类 | 次数总和 |
|---|---|---|---|
| d300-a | 43,445 | 45 | 43,445（== steps） |
| d300-b | 191,519 | 55 | 191,519（== steps） |

而 `parity_diff.py` 的 SCALARS 只有 35 个字段、QEMU dump 的 `mnemonics` 是硬编码 `{}`。
⇒ 不需要动 QEMU：用 `trace-insn` 抓 PC，再用 Oracle 解码表反解即可。

### 9.2 结果

```
bash tools/parity_mnem.sh
== d300-a ==  45/45 助记符、43445 次执行全部对上    PASS
== d300-b ==  55/55 助记符、191519 次执行全部对上    PASS
```

反向对照（`--negctl`，自动跑）：

| 对照 | 结果 |
|---|---|
| 轨迹截掉尾部 100 条 | **FAIL**（比对严格） |
| A 的轨迹喂给 B 的黄金 | **FAIL**（认得出内容不对） |

### 9.3 一个必须记住的坑：ROM 基址不同，且错基址**不报错**

`d300-a` 在 `0x00080000`、`d300-b` 在 `0x00040000`（`nikon_d300.c:50/56`）。
用错基址不会报错，只会静默解出另一批助记符：

* A 用 0x40000：7,388 条解码失败、8 项与黄金不符；
* **B 用基址 0：0 条解码失败**（PC `0x40000` 落在 7 MB 镜像内部）、但 66 项不符。

⇒ **"挑解码失败最少的基址"判据不成立**。基址必须从模型源码读，不能由测试结果反推（否则自证）。

### 9.4 覆盖度：57 / 168，且"跑久一点"无效

| 口径 | 数字 |
|---|---|
| `implemented.txt` 声明 | 168 |
| A / B / 并集 被执行 | 43 / 53 / **57** |
| 从未被执行 | **111** |

Oracle 连续跑 90 万步：A 45→**46**、B 55→**55**。⇒ 固件在后面 70 万步里空转，
扩张窗口拿不到覆盖。这与 `display-controller.md` §7 的 QEMU 侧结论（1000 万步只周期心跳）
是两条独立证据。

**未执行的重灾区**：乘除（10）、算术进位链（10）、移位（5）、块搬移 r13/r14/r15 族（36）、
分支变体（24）、协处理器（4）。清单见 `insn-coverage.md` §5。

### 9.5 下一个验收维度（进行中）

`tools/insn_diff.py`（成员 `insn-diff`）：用固件里**真实存在的指令字节**造小 ROM，
让 QEMU 与 Oracle 在**同一初始状态**下各执行一条指令，比全部字段。
不需要手工写期望值，也不受"固件走不到"限制 —— 这是覆盖那 111 条的唯一可行路径。

**纪律不变**：新工装必须先证明能 FAIL（旧 `div0s` 掩码是现成的正对照）。

### 9.6 追加第三维：逐条 PC 序列（比分布更强）

分布只保证"各助记符次数相同"；不同控制流可能凑出同样次数。所以再加一层
`tools/parity_seq.py`：Oracle 现场跑 `frbox`（`cpu.trace_on = True`）拿逐条 PC，
与 QEMU 的 `trace-insn` 逐条比。

```
d300-a  Oracle 43445  条 / QEMU 43445  条   逐条一致
d300-b  Oracle 191519 条 / QEMU 191519 条   逐条一致
```

含**延迟槽顺序与每次分支方向**都相同 ⇒ 三个阶段（终态 / 分布 / 控制流）现在都不再是盲区。
反向对照 3：A 的轨迹喂给 B 的序列比对 → **FAIL**。

`bash tools/parity_mnem.sh` 现在一次跑完 分布 + 序列 两层判据（`--negctl` 跑三项对照）。

---

## 10. hw2 的运行验证：找到了可观测点，但**读函数从未被调用**（并更正两条旧记录）

§7.5 说 hw2 "未做运行验证"，理由是"300 万步内 `0x50000000` 只有 25 笔访问、凑不满 16 个时钟"。
**这个理由错了**。本轮把 ser50 的位敲击链反汇编清楚，并逐点实测：

### 10.1 链路（反汇编实证，`data/B3000111.bin` 基址 0x40000 时有效）

| 地址 | 角色 | 关键指令 |
|---|---|---|
| `0x12545C` | **写**函数（发 16 位） | `ldi:32 #0x50000000,r6`；逐位 `bandh #0xD`（清）+ `borl #0x8`/`bandl #0x7`（数据 bit3）+ `borh #0x2`（**拉高 CLK = bit5**） |
| `0x12548E` | **读**函数（变体一） | `0x1254A4 btstl #0x2, r0` 读 `u8[0x50000105]` 的 **bit1** |
| `0x1254C0` | **读**函数（变体二） | `0x1254D6 borh #0x2`（拉 CLK）→ `0x1254DE btstl #0x2` 读同一字节 bit1 → `or` 进 r5 → `lsl #1`，出口 `0x1254EE ret:d` |

⇒ **hw2 的可观测点就是 `0x1254A4` / `0x1254DE`**（读 `+0x05` bit1），
`r5` 累加出来的就是应答字 —— 只要这两处执行，`REPLY=0xFFFF` 与 `0x0000` 必然给出不同的 `r5`。

### 10.2 实测（3M 步，`D300_SER50_REPLY` + 常规开关组）

| 指标 | `REPLY=0xFFFF` | `REPLY=0x0000` |
|---|---|---|
| 时钟上升沿 | **493** | 493 |
| 完整 16 位应答轮次 | **30** | 30 |
| `0x12545C`（写函数） | **3 次** | 3 |
| `0x12548E` / `0x1254C0`（读函数） | **0 / 0** | 0 / 0 |
| `0x1254A4` / `0x1254EE`（读点） | **0 / 0** | 0 / 0 |
| 结束 steps / pc | 3,000,000 / `0x40E90` | 完全相同 |

阳性对照：同一探针下 `0x1200AC`（主任务入口）= **1 次** ⇒ 探针本身没问题。

**⇒ 结论：器件侧应答确实在跑（30 轮），但固件在这套配置下"只发不收"——
两个读函数一次都没被调用。所以 hw2 的修复（保留 `DATA_IN` bit1）在当前所有可复现配置里
都无法被观测，状态仍是"代码正确、运行未验证"。**

### 10.3 顺带更正一条错记录

旧笔记（`expeed-link` 那份）把 `0x1262A6` 当成"ser50 从 `+0x05` 收 8 位"的读者。
反汇编 `0x1262A6` 是 `ldi:32 #0x70000000, r5` —— **它在 `0x7000` 段（EXPEED 通道），与 ser50 无关**。
实测 `0x1262A6` 在本配置下也是 0 次。

### 10.4 要让 hw2 可观测，需要什么

必须先有一条路径**调用 `0x12548E` 或 `0x1254C0`**。目前不知道哪条子系统会调（写函数有 3 次调用，
读函数 0 次，说明这套握手是"发完就走"，或者读回路径在更晚的任务里）。
在找到之前，不要把 `D300_SER50_REPLY` 的任何"无变化"当成"修复无效"。

### 10.5 新工具

| 工具 | 作用 |
|---|---|
| `tools/probe_ser50_hw2.sh` | 两种 `REPLY` 下比时钟沿 / 完整轮次 / 结束状态 |
| `tools/probe_ser50_hw2b.sh` | 在 `0x1254EE` 用 `reglog` 直接取 `r5`（应答字）——**可观测点的正式探针** |
| `tools/probe_read_pcs.sh` | 批量数一组 PC 的执行次数，**末尾必须带阳性对照** |

> ⚠️ 脚本里 `grep -c` 在 0 命中时**仍会打印 `0` 但退出码为 1**；
> 写成 `$(grep -c ... || echo 0)` 会多打一行 `0`，把输出读成两个数。本轮踩了一次。

---

## 11. 单指令差分：把 111 条"从未执行"补到 82 条（2026-12-15 收尾）

### 11.1 机制（不手写机器码）

`tools/insn_diff.py`：**目标指令的字节从固件里扫真实实例**（2 字节步进 + `TABLE.decode`，
每条最多取 256 个），设置指令（`ldi:32`/`mov`）也取固件同 `(助记符, base)` 的实例、
只改立即数/寄存器字段并用 `decode` 回读校验。然后造一个 124 字节的 stub：

```
ldi:32 #ps,r0 / mov r0,PS   ×3      ; 设 PS
ldi:32 #imm, rN             ×16     ; 设寄存器
<目标指令>                           ; 原样取自固件
bra .                               ; 停机点
```

QEMU：`D300_BOOT_STUB=1 qemu-system-fr -bios stub.bin -global fr-cpu.dump-at=<bra 的地址>`
（⚠️ **必须带 `D300_BOOT_STUB=1`**：`-bios` 确实装到 0x40000，但 d300-b 复位向量在
`0xEFFFC`，小 stub 盖不到 —— 只给 `-bios` 会 PC=0、steps=0，这是本轮最容易咬人的一条）。
Oracle：同一 stub 交给 `frbox` 跑到同一 PC。两侧比 34 字段。

### 11.2 结果

| 项 | 数字 |
|---|---|
| 覆盖"此前从未执行"的指令 | **82 / 111** |
| 每条组数 | ≥32（0/1/0x7FFFFFFF/0x80000000/0xFFFFFFFF/异号/同号…） |
| 合计 | **18,368 组，全部一致** |
| 指令语义差异 | **0 条** |

没做成用例的 29 条：**25 条分支/调用/陷阱**（机制定义不了"执行完之后的下一条 PC"）、
**4 条 `cop*`**（B 段固件里 0 个实例）。

自测：`python3 tools/insn_diff.py --selftest` → 基线无差异；注入 `r[2]^=1`、`ps.z^=1` 精确报出这两项。

### 11.3 正对照（我独立复跑过）

```
bash tools/insn_diff_negctl.sh
→ div0s #1 / #7 失配：ps.d1 qemu=1 oracle=0，ps.word qemu=0x001F070F oracle=0x001F030F
→ 合计 6/8 一致，FAIL
→ [negctl] 已还原 fr_div.h 并重编译
```

掩码实际在 **`target/fr/fr_div.h::fr_div0s_ps`**（`helper.c` 只是调用它），§7 里写"helper.c"是粗口径。
还原后重跑通用闸门：**35/35、13/13、div 12006/0** 全绿。

### 11.4 暴露的一处模型差异：`0x60` 两侧不是同一个设备

`@dir` 绝对短地址指向 `0x60` 时，Oracle 读回 `0x2000`、QEMU 读回 0：

* Oracle：**UART 的 SSR**（`emu/frbox/dev_serial.py`，bit5 = TDRE 发送就绪，故 16 位读 = 0x2000）；
* QEMU：**`d300_evt` 的事件通道**（`hw/fr/d300_evt.c`，bit5..7 由 pending 决定）。

**同一个字节 bit5 两种语义**。35 字段看不见（黄金窗口不读 0x60），但 `dmov @dir` 落到这里就分叉。
工装按"两侧读回值是否相同"过滤实例（3 个 dmov 变体各丢 3/256），没放宽判据。
**这条要单独裁**：是 Oracle 的 UART 模型对、还是 QEMU 的事件通道对，或者两者都对
（`0x60` 在不同机器状态下含义不同）。建议下一步先查 `0x12FDB4` 的 vec 0x1B ISR 在两侧的实际行为。

### 11.5 `0x60` 那条差异已有结论并修掉了 Oracle 侧

裁定与证据见 `insn-coverage.md` §7.1（含四方对照表）。一句话：

* **固件**：`0x12FDB4`（vec 0x1B 的 ISR）是**全镜像唯一**碰直接页 `0x60–0x67` 的代码点；
  它只做"读 `u8[0x60]` 判 `&0xE0` → `bandl #0xB @0x62` 应答 → `set_flg(3,0x20)`"，
  **没有任何收发数据通路**，`0x61` 的读值还被立刻丢弃 ⇒ `0x60` 是**事件状态字节**。
* **QEMU**：`d300_evt` 语义正确（默认关，开了才让 ISR 走"有事件"）。
* **Oracle**：`dev_serial.py` 的 UART 布局属误模；其中 `self.ssr` 复位值 `TDRE(0x20)`
  让 ISR **永远**判"有事件"，模型表示不出空闲态 —— **已改成 `0x00`**（`_tick` 里发送完成后仍置 TDRE）。
* **反证**：`push_rx(0x41)` 之后 Oracle 仍走"有事件"支，说明不是把它改成永远空闲。

复现：`bash tools/probe_vec1b.sh`（200k 步量级，三种 QEMU 配置 + 两种 Oracle 状态）。

---

## 12. 验收矩阵（2026-12-15 总账）

`bash tools/gate_all.sh` 一次跑完全部维度，每维一行。当天实测：

| 维度 | 工具 | 结果 |
|---|---|---|
| 35 字段（中段） | `parity_run.sh` | **35/35 一致** |
| 13 检查点 | `parity_checkpoints.sh` | **13/13** |
| 中断注入 | `parity_irq.sh` | **12/12 用例 35/35** |
| boot stub | `parity_boot.sh` | **34/34，步数 +4 可解释** |
| 未映射审计 | `parity_audit.sh` | 无未映射读、无未实现指令 |
| 除法定向 | `div_semantics_test.py` | **12,006 组 0 失配**（正对照 1927 失配） |
| A3 定向 | `probe_a3_branch.py` | `reti → 0x1A4E00`，延迟槽 1 次（旧写法 3 次） |
| 指令分布 + PC 序列 | `parity_mnem.sh` | A **45/45**、B **55/55**；序列 **43,445 / 191,519 条一条不差** |
| 单指令差分 | `insn_diff.sh` | **82/111 条、2,624 组一致**（正对照 2/8 FAIL） |
| 条件分支差分 | `branch_diff.py` | **21/21 条、320 组一致**（`--negctl` 两方向必 FAIL） |
| 控制流差分 | `ctrl4_diff.py` | `jmpd`/`callr`/`callrd`/`inte` **各 16/16（64/64）**；`inte` 已按手册 §7.92 真陷阱实现（压 PS/PC+2、ILM=4、S=0、I 不变、向量 #9），详见 §9.12 |
| 覆盖总账 | `coverage_ledger.py` | **168 / 168（100.0%）**，无剩余（`cop*` 由 `cop_diff.py`、`inte` 由 `ctrl4_diff.py` 补上） |

**这些维度的共性**：每一维都配了**能 FAIL 的对照**，而不是只有"全绿"三个字。
今天三次踩到的"探针假阴性"（`reglog-on-pc2` 不存在 / `reglog` 缺 `-d unimp` /
`d300_watch` 的 `valid.max_access_size=1`）都是因为没有先证明"这个闸门会响"。


---

## 13. 设备模型：「35/35 看不见谁」的实测矩阵（2026-12-15）

完整内容见 **[`device-acceptance.md`](device-acceptance.md)**，这里只记结论。

1. **35/35 只覆盖启动路径**（加 `D300_DISPATCH=1` 指令分布一字不变），所以设备模型的回归它抓不到。
2. `tools/device_sensitivity.py` 用"执行过的 PC + 解码出的立即数"判定，实测：**6 个敏感、4 个盲**。
   盲的四个是 `d300_disp`(0x044/0x3F4)、`d300_done`(0x401C0000)、`d300_dev5c`(0x5C002000)、
   `dual60`(0x60000000/0x61000000)；`d300_evt` 存疑（唯一命中是 `ldi:8 #0x64`，可能是常量巧合）。
3. **"实验脚本用过 ≠ 有 gate"**：那 4 个盲设备各有 11–40 个 `k*.sh` 用过，但都只打印日志、无断言。
4. 本轮补了 `probe_lcd.sh`（`d300_lcd` 此前只有截图）：开/关两次同配置跑 700k 步，
   断言 `FR-LCD: 固件编程几何 640x480` 只在开时出现 —— **反向对照用的就是"关掉设备"**，两次步数相同。

**剩下的活**：4 个盲设备各写一个断言型 gate，规矩照 §13.4（反向对照 + 防"没跑=没命中" + 断在可观测副作用上）。

---

## 14. 补完最后 3 个盲设备的断言型 gate（2026-12-15）

§13 留下的"4 个盲设备各写一个断言型 gate"：`lcd` / `done` 已在上轮补，
本轮把剩下的 `dual60` / `dev5c` / `disp` 三个补上，并接进 `gate_all.sh`（现 18 行）。

| 新 gate | 设备 | 断言要点 | 反向对照 |
|---|---|---|---|
| `probe_dual60.sh` | `d300_dual60`（0x60000000/0x61000000） | STATUS=0x8C：`0x15C8DC`=2、`0x15CBB2`=2、`0x17339C`=1；+0x100 读回值=STATUS | 只改 STATUS=0x00：`0x15C8DC` 仍 2，但 `0x15CBB2`/`0x17339C` == 0 |
| `probe_dev5c.sh` | `d300_dev5c`（0x5C002000 门铃） | 开：vec 0x33 ISR `0x1A4C3E`=579、`set_flg` `0x1A4CAC`=560 | 关：两边都到 `0x1A4B88`（259/579），ISR/set_flg == 0 |
| `probe_disp.sh` | `d300_disp`（0x44 调度请求） | 开：请求 20 / 撤销 17；跑满 300k 步 | 关：跑满步数且 FR-DISP 全 0 |

**如实记两处**：

1. `d300_disp` 的优先级编码器半边（0x3F4/0x3FC）**没有观测点** —— `FR-DISP: 优先级查询` 在
   300k–2.4M 的各种配置里都是 0（`0x40E18` 跑了 1573 次但没读 0x3FC）。gate 只覆盖 0x44 半边，
   并把该计数打印出来，不藏。
2. `probe_dev5c.sh` 顺带测到：开器件后任务 17 的等待点从 259 次变 579 次 —— 器件驱动的是
   "完成→醒来→再要下一笔"的循环，不是一次性事件。

**全部 5 个设备 gate 实测 PASS，`gate_all.sh` 18 行全绿**（35/35、13/13、指令级四维、覆盖总账 163/168 不变）。

### 14.1 追加：记录链第一道门自然打开

`tools/probe_record_chain.sh`：自然链路（dual60 0x8C + 两次 evtat）加
`D300_SER50_STS107=0x08` → `0x198692`（过门1）96 次；不设时 0 次（而门1 判 116 次都到了）。
门2 仍需 poke `9F5A1068:8000`，之后 `0x1986A4`=53、`0x198728`=53，停在 `u8[0x9F5A310B]` 硬门。
`gate_all.sh` 现 19 行全绿。


---

## 15. 首次拿到固件画的帧缓冲：VRAM 映射 + memdump + 对话框（2026-12-15）

* **VRAM 缺口**：`0x9F370000–0x9F54FFFF` 1.875MB 此前未映射。`call-on-pc` 调 `0x1FB472`
  跑进 `0x1629E4` 绘制后，`-d guest_errors` 数出 **100,102 笔**未映射访问
  （0x9F3E2B20..0x9F44805C，4 字节读写为主）。QEMU 加 `d300-b.vram`，
  Oracle 同步 `ram-vram`；修后该窗口 invalid = 0，`gate_all.sh` 20 行全绿。
* **`call-noint=1`**：劫持时清 PS.I 屏蔽节拍；`0x1629E4` 从"永远跑不完"变成
  **192,484 步正常返回**，链走到 `0x1FB4C6`（set_flg 17,8）/`0x1FB4CA`（tslp）/
  `0x1FB50C` → `0x24A4E6` → `0x23973A(0x60D6)` → 整屏重绘。
* **`memdump-*`**：快照时可选 dump 一段客户机内存（默认关）。`probe_call_ui_fb.sh`
  把 FB0（640×480）、FB1/FB2（320×240）转 PNG；4.3M 步画面 = OK 图标 + 白面板 +
  「ワイヤレストランスミッターが接続されていません。」（`results/analysis/screens/ui_dialog_fb0.png`）。
* **新 gate** `probe_ui_fb.sh`（第 20 行）：A 劫持 fb0 非零 53,395/白 50,027、
  B 不劫持同 4.3M 步全 0、两次 steps 都到 4,300,000 → A/B/C PASS。
* **更正**：§111 的"tick 抢占后未返回"改成"没跑完"；`display-controller.md` §7 加更正注
  （SDRAM 没画帧仍对，但帧缓冲在 0x9F3E2B20 且被 CPU 绘制）；图片与明细见
  `results/analysis/ui_framebuffer.md`。


---

## 16. 真入口 `0x1FB206` 调出完整屏幕（2026-12-15 续）

* `probe_call_ui_fb.sh` 支持 `TARGET/FRAME`；用 `TARGET=0x1FB206 FRAME=0`（真函数入口）
  调 12M 步 → FB0 画出完整屏幕「-- 未登録 [OK]」（`results/analysis/screens/ui_screen_fb0.png`），
  **9M 与 12M 逐字节相同**，证明绘制稳定完成。
* `0x161CE4` 背景三缓冲填充耗时 **909,663 步**（1,437,599→2,347,262）；之后
  `0x1FB2A4` 跑屏幕 `+4` 钩子 `0x2167BA`、`0x1FB2C6` 画标题/按钮。
* 开 `D300_LCD=1 D300_LCD_LOG=1`：270 笔显示控制器写全部是启动期（step 574,987–576,266），
  **UI 阶段 >1M 步后 0 笔**；渲染只写 0x9F3E2B20 帧缓冲。
* `probe_ui_fb.sh` 增加 S 断言（入口 0x1FB206 12M 步：fb0 非零 136,361 / 暗面板29 113,632 /
  亮像素≥200 16,381），`gate_all.sh` 20 行仍全绿。


---

## 17. 固件帧缓冲进 QEMU 显示表面（2026-12-15 续）

* `d300_ui.c` 加 **vram 模式**（`D300_UI_VRAM=1` / `-global d300-ui.vram=on`，默认关，
  重建模式不变）：每次刷新从客户机 `0x9F3E2B20` 读 640×480 8bpp FB0 → 值→灰写
  QEMU 显示表面；键盘在 vram 模式忽略。`d300_ui.h` 声明 `d300_ui_vram_on_stop()`，
  `fr_dump` 里弱符号调用（停机前同步；`D300_UI_PPM` 导出**显示表面** PPM）。
* 新 gate `probe_vram_window.sh`（**gate_all 第 21 行**）：A 劫持 `0x1FB206` 12M 步 →
  显示表面逐像素 == FB0（0 差异、非零 136,361）；B 不劫持全黑；C steps 核对。
  `gate_all.sh` 21 行全绿。
* 新 `tools/rebuild.sh`：WSL 增量重编译入口（规避 `wsl.exe bash -lc` 吞变量）。
* 更正 `d300_lcd.h` / `d300_ui.c` 头注释的事实边界：自然 10M 窗口没画帧成立，
  但 UI 绘制代码被走到后会写 0x9F3E2B20 帧缓冲。明细见
  `results/analysis/ui_framebuffer.md` §七、`realos-dispatch.md` §114。


---

## 18. 设备/语义闸门补齐到 23 行（2026-12-15 续 2）

* `probe_vec1b.sh` 从"打印四方对照"升级为断言闸门：QEMU 无EVT=无事件 / EVT=有事件 /
  Oracle 空闲=无事件（SSR 复位已修）/ Oracle 有数据=有事件，四者 ISR 入口=1、轨迹 229,999；
  自动定位 `SRC`（之前依赖未 export 的环境变量会 KeyError）。接入 gate_all #22。
* 新增 `probe_expeed.sh`（gate_all #23）：关设备 FR-EXPEED 读/写=0，开设备建模行=1 且
  11 读/1 写、steps=2,000,000 轨迹非空。
* `gate_all.sh` 23 行全绿（~78s）。
* 更正 ui_framebuffer §六 "0x406xx 卡死"：0x1FB206 是屏幕 step 事件循环；0x406A0..0x406E2
  是公共异常入口跳转表分发 + reti；12M+200 步 PC 已回 `0x138CE0`。


---

## 19. 真实显示端到端 VNC 断言 + run-ui --vram（2026-12-15 续 3）

* 新 `tools/probe_vram_vnc.sh`（**gate_all #24**）：真起 QEMU `-display none -vnc :47`
  + 探针配置，纯 Python RFB 客户端抓帧 → 640×480 全灰度、非零 136,361 / 值29 113,632 /
  亮≥200 16,381，抓帧时进程存活；证明显示链路（固件帧缓冲→d300_ui 表面→VNC 客户端）端到端通。
* `run-ui.sh` 加 `--vram` 交互看真实帧。
* 坑：RFB SetEncodings 的 encoding 是 i32 不是 i16，写错会握手成功后取帧超时。
* gate_all 24 行全绿。


---

## 20. 多上下文真实屏幕画廊（2026-12-15 续 4）

* `probe_call_ui_fb.sh` 加第 6 参 `CTX`（默认 `0x9F5BDD30`）→ poke C 到其它屏幕上下文，
  同一 `0x1FB206` 画出五张真实固件界面：播放入口 / 自拍定时菜单 / 再開菜单 / 删除确认 /
  開始·间隔设置（FB0 非零 136,361 / 109,736 / 81,003 / 37,603 / 53,374）。
* 新 `probe_ui_ctx.sh`（**gate_all #25**）：五上下文 12M 步，非零像素精确匹配 + FB1 全满 +
  md5 互异；PNG 存 `results/analysis/screens/ui_ctx_*_fb0.png`。
* gate_all 25 行全绿。


---

## 21. 屏幕画廊扩到 11 张（2026-12-15 晚）

* 第二批 6 张完整固件界面：`0x9F5B6ED0`（設定終了 4 项选项）、`0x9F5B6BC0`（2 项选项）、
  `0x9F5B6E00`（する/しない）、`0x9F5B6E40`（帧前进方式带图标）、`0x9F5B6F80`（解除隐藏项确认）、
  `0x9F5B6B10`（解除打印标记确认）。PNG 存 `results/analysis/screens/ui_ctx_*_fb0.png`。
* `probe_ui_ctx.sh` 扩到 11 上下文；FB1 断言改 ≥75,000（两张确认对话框 75,712）；11 张 md5 互异；
  gate_all 25 行全绿。明细 ui_framebuffer §十一、realos §118。


---

## 22. 画面输出并行完善（2026-12-15 晚 2）

* `d300_ui.c` vram 模式加 `fb-w`/`fb-h`（默认 640/480）最近邻放大；新
  `probe_ui_fb_src.sh`（gate_all #26）验证 FB1/FB2 320×240 → 640×480 逐像素 0 差异。
* `run-ui.sh --vram --ctx <hex>`；`probe_vram_vnc.sh` 追加 ctx=0x9F5B6ED0 端到端断言
  （非零精确 191,972）。
* 新 `ui_contact_sheet.py` + `results/analysis/screens/ui_gallery_contact_sheet.png`（11 张总览）。
* 新 `fb_color_analysis.py` + `results/analysis/fb_color_mapping.md`：无 256 调色板；
  FB1≠FB2、FB0→FB1 无固定查表（更正 §二）；灰度直读为近似。
* gate_all 26 行全绿。


---

## 23. 屏幕画廊扩到 15 张（2026-12-15 深夜）

* 扫 ROM 中段候选（0x9F5B6500–6AFF 共 57 个对齐指针，并行 timeout 4s），新增 4 张完整界面：
  `0x9F5B66D0` 修图菜单（7 项带图标，206,085）、`0x9F5B6790` スカイライト/ウォームトーン
  （55,261）、`0x9F5B6830` 白黒/セピア/クール（85,725）、`0x9F5B6690` はい/いいえ
  （54,046）。PNG：`results/analysis/screens/ui_ctx_{retouch,sky_tone,bw_tone,yesno2}_fb0.png`。
* `probe_ui_ctx.sh` 扩到 15 上下文（非零精确匹配、FB1>=75000、md5 互异）PASS；
  `ui_contact_sheet.py` 重生成 1320×1000 总览图。gate_all 26 行全绿。


---

## 24. 屏幕画廊扩到 26 张（2026-12-15 深夜 2）

* 高段（0x9F5B70xx–8Fxx）新增 11 张完整界面：文件夹选择/删除全部确认/删除张数确认/
  快速调整/轮廓滤镜调整/槽位列表 C8..C1/文件夹条目列表/ISO 列表×2/快门速度菜单/01 未登録。
  PNG：`results/analysis/ui_ctx_{folder_select,delete_all,delete_count,quick_adjust,
  sharpness,slot_list,folder_list,iso1,iso2,shutter,mymenu}_fb0.png`。
* `probe_ui_ctx.sh` 扩到 26 上下文（非零精确匹配、FB1>=75000、md5 互异）PASS；
  `ui_contact_sheet.py` 重生成 1320×1744 总览（26 格）。
* 注意：高段并行扫描用 P6 曾触发 WSL 重启，已改为建议并发≤4；已完 41 个候选足够新增。
  gate_all 26 行全绿。


---

## 25. 全量真实屏幕画廊 174 张（2026-12-16 凌晨）

* 四个并行小队因 timeout 不杀 qemu 子进程产生孤儿 QEMU 导致 WSL 两次重启，已终止并
  改为安全扫描器 `sweep_ctx.py`（进程组 killpg、断点续扫）；`probe_call_ui_fb.sh`
  的 timeout 改为 `--foreground`。
* 运行期 RAM 64KB dump + 上下文结构模板命中 257 个候选，实跑 191 个（184 非零），
  汇总得 212 个唯一画面；9 张总览页目检选出 130 张完整界面并入原 44 张 → **174 张**。
* `probe_ui_ctx.sh` 174 条断言全 PASS；PNG 174 张 `results/analysis/screens/ui_ctx_*_fb0.png`；
  manifest `ui_gallery_manifest.json`；总览 `ui_gallery_contact_sheet.png`（1334×2778，
  8 列 1/4 缩放）。
* 新增 `sweep_ctx.py`；更新 `ui_contact_sheet.py` 自适应缩放；README/docs 同步。
* gate_all 26 行全绿（画廊行耗时增长到约 2 分钟）。


---

## 26. 画廊 180 张 + 屏幕表 353 项 + HTML 分页（2026-12-16 凌晨 2）

* 替代模板补 4 张（u7bc0/u7c40 空列表、u9150 选择条、u9280 图像风格）；屏幕方法表解析为 353 项/130 step；其它 step 出 2 张新屏（idx9 `0x216870` start_pause、idx51 `0x227A62` char_input）。
* `probe_ui_ctx.sh` ITEMS 支持可选 `style? step/fb1_min`；180 项断言 PASS（2 其它 step 的 fb1_min=40000）；manifest/总览更新（180 格 1334×2904）；`ui_contact_sheet.py` 解析可选字段。
* 新 `ui_gallery_pages.py` → 9 张分页图 + pages.json + `ui_gallery.html`（搜索/过滤/放大）；`partial_recovery.md` 记录 38 张局部/过渡画面 poke 结论（无一恢复）。gate_all 26 行全绿。


---

## 27. 三语画廊 + 固件语言资源/切换机制（2026-12-16 凌晨 3）

* `ui_gallery_pages.py` 升级三语（中/EN/日本語，43 key×3），`ui_gallery.html` 59,944 B；分页/总览不变，重生成字节一致。
* 新 `tools/lang_blocks.py` → `language_blocks.json/.md`：15 语言槽（Polski..한국어）各 4 张字符串表；
  装载器 `0x19C3A4`（跳表 `0x1CFAB0`）、包装 `0x21A228`、设置字节 `0x9F595AB0` bits3..6、
  映射表 `0x1C8934`、写入口 `0x178B8A`；当前生效表=槽13 日本語。
* 新 `tools/probe_lang.sh` → `language_switch.json/.md`：ARG4=13 复现基线；11/12 中文 `未登□`；
  0/3/14 缺字框（表已换）。开放项：拉丁/韩文字体/编码模式切换未定位。
* 证据图：`lang_probe_idx3_tofu_fb0.png`、`lang_probe_idx12_cn_fb0.png`；gate_all 26 行全绿。


---

## 28. 操作模拟：从“看画面”到“能操作”（2026-12-16 凌晨 4）

* 四队：opfront（QEMU `fr-cpu.live-cmd-*` 运行时命令通道 + run-ui --op/d300_view --op）、
  opsim（op_sim.py 离线操作，10/10 PASS + op_selftest.sh）、keyevt（事件回退槽注入实测，
  `0x00400000` 切播放菜单）、keysrc（未交付，取消；按键矩阵逆向仍开放）。
* 重编译 QEMU 并修 live-cmd 两处：`plen=width`（入/出参，初版 0 全拒）+ RCU 读锁；
  `run-ui --op` `call-ret=0x1FB206` 重入重绘；默认 keymap 仅 MENU 已实测。
* `live_op_selftest.py` PASS（播放列表 136,361/`88b08e86f9d4` → 播放菜单 222,976/`2569c1470806`）；
  gate_all 加 2 行（实时操作事件/固件操作模拟）→ 28 行。
* 文档：live_operation.md、key_event_injection.md、operation_sim.md、interactive_ops_design.md §5、
  ui_framebuffer §十八、realos §125、README 工具表。边界：实时方向/OK/返回事件码未定。


---

## 29. 交互导航：MENU + UP/DOWN + 状态化 keymap（2026-12-16 凌晨 5）

* live-cmd 加 ADD/SUB/INC(MAX)/DEC(MIN) 8/16/32；OpChannel 支持 initial_state/states/goto 状态机，
  `op_keymap.json` 改为 playlist(MENU→goto menu) / menu(UP/DOWN 改 0x9F5B6C3C 后重发 0x400000 重绘)。
* 实时 VNC 实测链：88b08e86f9d4 → 2569c1470806 → DOWN 3cbf21b1d7b4 → UP 2569c1470806；
  `live_op_selftest.py` 4 步 PASS；`test_live_cmd.py` 5 项 PASS；gate_all 28 行。
* 播放菜单 17 项（0..16）；超界 20 会画非法项，故用饱和 INC/DEC。
* 文档：live_operation §5、interactive_ops_design §6、ui_framebuffer §十九、realos §126、README 两行。


---

## 30. 交互操作补 OK/返回（2026-12-16 凌晨 6）

* `0x04000000` = 菜单确认键：项1 打开播放文件夹子菜单（214,079/`ed9bc2753d66`），项0 变暗；MENU 事件关闭子菜单保留光标。
* `op_keymap.json` menu 增 OK/MENU；`live_op_selftest.py` 6 步 PASS（新增 `live_op_after_ok_submenu_fb0.png`、`live_op_after_back_fb0.png`）。
* 事件扫描：0x100000/0x200000 其它视图；0x80000/0x800000 冷启挂起。
* 同步 live_operation §6、interactive_ops_design §7、ui_framebuffer §二十、realos §127、README 两行；gate_all 28 行。


* **live-cmd 竞态修复**：命中点改 `0x139082`（事件等待循环内、call 0x138CA0 前）+ `live-cmd-every=0`；
  旧 `0x407DC`+4096 步会落在 `0x138CE0`（出队延迟槽）吞事件；改后 6 步自检 8/8 PASS。

---

## 9. Oracle 侧审查（2026-12-16）：量具本身有 bug

> 审查范围：`emu/fr_emu.py`（942 行指令语义）+ `emu/frbox/`（4 万行机器/设备层）
> + `emu/frbox_selftest.py`（11270 行自检）。方法：逐条对照 `emu/fr30.cpu` 的 CGEN 定义
> + 实际运行验证。

### 9.0 最重要的一条：35/35 只能证明"两边一致"，不能证明"两边都对"

**Oracle 的 5 处语义错误全部是 Oracle 与 QEMU 同错** —— 因为 QEMU 是照 Oracle 实现的。
所以下面这些验收**全都测不出来**：

- `parity_run.sh` 35/35 字段逐位一致
- `parity_seq.py` 逐条 PC 序列（43,445 / 191,519 条**一条不差**）
- `insn_diff.py` 单指令差分（2624/2624 组）
- `branch_diff.py` 条件分支差分（320/320 组）

它们只能证明"两边一致"。**正确性需要独立来源**（FR 手册 / CGEN 定义 / 真机行为），
而目前 Oracle 的部分判据是**自证的**——`emu/fr_selftest.py:156` 把
"XCHB 后 R0（高 24 位保留）"硬编码成判据，这是在拿 Oracle 验 Oracle。

**另一个量化事实**：这些错误涉及的指令在黄金窗口里**全部 0 次执行**
（实测 B 段到 191519 步、A 段到 43445 步，`div*`/`mul*`/`xchb`/`andh`/`andb`/
`eorh`/`eorb`/`srch*`/`cop*`/`ldres`/`stres`/`inte` 计数全是 0）。
所以它们是**潜伏**的——当前黄金快照碰巧不受影响，但一旦扩充覆盖，
**QEMU 就会照着错的目标对齐**。

### 9.1 `fr_emu.py` 的 5 处语义错误

**A1 — `andh/orh/eorh/andb/orb/eorb` 六变体不设标志位** ✅已实跑复现

CGEN `emu/fr30.cpu:659-671` 的 `binary-logical-op-m` 宏对**全部 9 个变体**统一
`(set-z-and-n tmp)`（实例在 `:673-681`）。Oracle `fr_emu.py:503-514` 只给 WI 形式
（andm/orm/eorm，`:493-501`）补了 `_set_zn`，**h/b 六个变体漏了**。

- **不是有意简化**：`emu/frbox/fix97.py:43-45` 的 P1-2 记录显示 V97 审计按 CGEN
  给 reg/reg 和 reg/mem(WI) 补过 set-z-and-n，h/b 是**同一次修改的遗漏**。
- **实测**：`orh r1,@r0`（r1=0xF0、mem=0）→ Oracle `z=0 n=0`，CGEN 应为 `z=1`。
- **当前黄金快照碰巧不变**：改成 CGEN 语义后重跑 B 段，191519 步及 6 个检查点的
  pc/ps/r 逐字段相同——因为 `0x40D4A orb` 后紧跟 `0x40D4C lsl2` 会重设 N/Z。
- **修法**：`m.wr(...)` 后按宽度设，V/C 不动 ——
  h 形式 `z=(t==0); n=(t>>15)&1`，b 形式 `z=(t==0); n=(t>>7)&1`
  （CGEN 的 `tmp` 是 HI/QI **有符号**，所以 N 取最高位）。
- **QEMU 侧同错**：`qemu-fr/target/fr/insns-impl.c:1141-1203`。

**A4 — `st Ri,@-R15` 在 Ri==R15 时存的是减 4 之后的值** ✅已实跑复现

CGEN `emu/fr30.cpu:1182-1192`（str15gr）明确
`(set tmp Ri) ; save in case it's r15` → `R15 -= 4` → `mem[R15] = tmp`。
Oracle `fr_emu.py:721-723` **先减 4** 再 `a = r[15]`，随后 `m.wr` 读 `r[g("ri")]`
时若 Ri==R15 就拿到减后的值。

- **实测**：`st r15,@-r15`（r15=0x40000）→ Oracle 存 `0x0003FFFC`，应存 `0x00040000`。
- **是漏改不是简化**：Oracle 在 `stm1`（`:778-786`）**已修过完全同类的问题**，
  注释写着"原实现先减后取 r[reg]，reg=15 时存错"。
- **触发**：编码 `0x170F`，启动过程 0 次执行。
- **修法**：`elif base == 0x1700:` 里先 `_tmp = r[g("ri")]` 再减 4，
  并把后面的 `m.wr` 改成用 `_tmp`。
- **QEMU 侧同错**：`qemu-fr/target/fr/insns-impl.c:430-439`
  （`fr_do_st` 在 `subi` 之后读 `cpu_r[a->ri]`）。

**A2 — `div1` 的 Z 标志取自 `tmp` 而不是更新后的 MDH**

`fr_emu.py:638` 的 `self.z = 1 if res == 0 else 0` 在条件更新**之前**算；
CGEN `:870-874` 是**更新之后**才 `(set zbit (eq (reg h-dr 4) (const 0)))`——
Z 反映的是**更新后的 MDH**。

- **触发面极宽**：无符号除法第一步（`div0u` 后 MDH=0、被除数 bit31=0、除数≠0）
  → 条件不成立、MDH 保持 0 → CGEN 给 `z=1`，Oracle 给 `z=0`。**几乎每条除法都命中**。
- **实测**：`div0u` + `div1`（MDL=0x10、R2=7）→ Oracle `z=0`，CGEN 应为 `z=1`。
- **除法数值路径本身确认无误**：div0s/div0u/div2/div3/div4s 逐条一致，
  div1 的移位顺序、试算加减、借位判定、商位置位条件都对；九组自检全过。
  **只有 Z 标志有问题。**
- **需手册确认**：CGEN 的写法像照抄手册 "Z ← (MDH = 0)"，也可能是 CGEN 转写错。
- **QEMU 侧同错**：`helper.c:486-502`（`res == 0`）、`fr_div.h:48-61`。

**A3 — `mulh` / `muluh` 的 Z 按 CGEN 字面 `(ge MDL 0)` 实现**

CGEN `:810` 与 `:823` 字面是 `(set zbit (ge (reg h-dr 5) (const 0)))`。
**零标志写成"结果 ≥ 0"语义上不成立**——意味着只要乘积非负就置 Z。
`fr30.cpu` 这里几乎确定是转写错误（应为 `(eq MDL 0)`）。

Oracle 的注释（`:608-609`）已把它列为 KI 开放项，但**实现仍然照抄**，
QEMU 侧 `helper.c:452-467` 也照抄并加了同样注释。
**这条如果一直不动，会被 parity 固化成"正确行为"。**

- **建议**：不要按 CGEN 字面实现，改 `z = (mdl == 0)`；至少在覆盖率账本里单列为
  "已知偏离 CGEN 字面"，**别让 35/35 把它洗白**。

**A5 — `xchb @Rj,Ri` 保留 Ri 高 24 位**（需运行验证）

CGEN `:1853-1863` 是 `(set Ri (mem UQI Rj))`——Ri 被**整个**替换成零扩展的字节。
Oracle `:512-518` 只换低字节、高 24 位保留。

- **静态证据不足**：固件 `0x40D40 xchb r12,r13` 的前一条是 `ldi:8 #0,r13`，
  高 24 位本来就是 0，两种语义不可分辨。
- **自证问题**：`emu/fr_selftest.py:156` 把这条硬编码成判据，不构成独立核对。
- **验证方法**：动态定位执行前 Ri 高 24 位非零、之后整字被使用的 `xchb`；
  或查 FR 手册 XCHB 的操作定义。
- **QEMU 侧同实现**：`insns-impl.c:1205-1220`。

### 9.2 ⚠️ 不要向 CGEN 对齐的两条（Oracle 更可能对）

**B1 — `enter #u10` 的帧大小**

- Oracle（`:788-793`）：`R15 = orig - 4 - u10*4`
- CGEN 字面（`:1829-1840`）：`R15 = orig - u10*4`

**判定 Oracle 对**：CGEN 字面下 `enter #0` 会让 SP 落在保存的 R14 **之上**
（R14=orig-4，SP=orig），此后任何 `@-R15` 压栈都会踩掉保存的 R14 ——
**不可能是硬件行为**。Oracle 的读法（u10 = 局部字数，R14-R15 = u10*4）自洽，
且与 `leave`（`R15 = R14+4`）配对。

**当前不影响黄金快照**（改成 CGEN 字面后重跑 B 段，191519 步的 pc/ps/r 不变，
那次 enter 的 u10 恰好不触及差异）。

**⇒ 别因为"和 fr30.cpu 不一致"把它当 bug 修掉。** 同一类 CGEN 转写错还有 A3。

> **【2026-12-16 中午修订】此判断被 Fujitsu 手册推翻，见 §9.11**：
> 手册 §7.133 原文 `R14→(R15-4); R15-4→R14; R15-extu(u8*4)→R15`，示例
> `ENTER #0CH`(0x0F03, u8=3) → R15 7FFFFFF8→7FFFFFEC、R14=7FFFFFF4；
> CGEN `f-u10` 字段带 `(sll value 2)`，语义恰是 `old - raw*4`。
> Oracle/QEMU 旧实现多减 4，已修（`fr_emu.py` / `insns-impl.c`）。

### 9.3 ⚠️ 向量槽公式是实测反推，没有 CGEN 背书

Oracle 用 `TBR + (255 - vec) * 4`（**倒序**），注释写"实测自 D300 两段固件"
（`fr_emu.py:306-308`）。CGEN 的 `int` 语义把跳转委托给 C 函数 `fr30_int`（`:1368`），
**`.cpu` 文件里没有向量公式**。

三处口径一致（`fr_emu.py:308`、`emu/fr_irq.py:54`、QEMU 侧），且 `fr_irq.py` 的
向量表测绘自洽（"非兜底向量 = 真接线的中断"分布合理）。

**⇒ 建议查 FR 手册确认**是 `TBR + vec*4` 还是 `TBR + (255-vec)*4`。
**若手册是前者，整张向量表映射全反，QEMU 侧会一起错。**

### 9.4 Oracle 机器/设备层（`emu/frbox/`）的三条 P0

**F1 — 串口/定时器的中断线从未接线，`vec 0x1B` 永远拉不起来** ✅已核实

`emu/frbox/machine.py:260-261` 只设了 `self.serial.irq_line = 0x1B`，
**没设 `self.serial.irq`**。`Device.__init__` 把 `self.irq` 置 None，
`Device.raise_irq()` 是 `if self.irq is not None: self.irq(line)` —— **静默 no-op**。

- **实测**：`push_rx(0x41)` 后 `icu.total_raised=0 icu.pending={}`。
- **自检为何没抓到**：`frbox_selftest.py:134` **手工**接了
  `ser.irq = lambda line: irq_log.append(line)`，测的是真实机器里不存在的路径。
  所以"串口能拉中断"这条判据在真实机器上恒为假而自检全绿。
- `dev_serial.py:45` 那张「四方对照表」第 4 行"本模型 push_rx 后 → 有事件支 1"也不成立。
- **修法**：`_build()` 里补 `self.serial.irq = self.icu.raise_line`（timer 同理，
  或显式留 None 并在文档写明不接）。

**F2 — Oracle 缺 framebuffer RAM，与 QEMU 侧分歧** ✅已核实

`emu/frbox/machine.py:1029-1053` 的 `extra_ram` 里，1030-1033 行的注释**明写**
framebuffer `0x9F370000–0x9F54FFFF`"此前没建，100k+ 笔读写被未映射吞掉
（**与 QEMU 侧 nikon_d300.c 同步补**）"——但**没有对应的元组**，注释直接接上了
ram-nodes。QEMU 侧有 `D300B_VRAM_BASE 0x9F370000 / SIZE 0x001E0000`。

- **影响**：B 段 boot 30 万步**不碰**这块（现有 golden 不受影响），
  但任何跑绘制路径的对拍（`bpix` / `disp_preview` / `d300_ui`）两边必然对不上。
- **修法**：`extra_ram` 补 `(0x9F370000, 0x001E0000, "ram-vram")`
  （注意与 ram-nodes 的 `0x9F550000` 起点相接，勿越界 —— 见 F6）。

**F3 — dual60 双通道快照名字冲突，ch0 状态被 ch1 覆盖** ✅已核实

`dev_dual60.py:64` 的 `name = "dual60"` 是**类属性**；`attach()`（`:155`）只给
**总线区域**起了唯一名（`"%s%d" % (dev.name, i)` → `dual600`/`dual601`），
**没改实例 name**。`snapshot.py:110` 用 `{d.name: _dev_snap(d) for d in machine.devices}`
→ 两实例同键，ch0 被 ch1 覆盖；`:141` 的 `meta["devices"].get(d.name)` 让两个实例
都拿到 ch1 的快照。

- **实测**：ch0 写 0x80 / ch1 写 0x11 → save → load → **ch0 变成 0x11**。
- **后果**：`monitor savevm/loadvm`、以及所有"跑到位存快照 → 从同一点试不同假设"
  的探针，在 B 段上会**静默**把通道 0 的寄存器面换成通道 1 的。
  **这是 frbox 探针体系的核心机制，坏在这里等于所有基于快照的 B 段结论都不可信。**
- **修法**：键改用 `(d.name, index)`，或给每个实例唯一 `name`（照抄 `attach()` 里
  给总线区域起名的写法）。

### 9.5 frbox 另 12 条

- **F4** `reset()` 不清 `blocked`/`exited`/`task_boot`（`machine.py:264-294`）
  → 复位后 `run()`（`:512` 的 `if self.blocked is not None: break`）**静默返回 0 步**，
  无任何报错。修法：`reset()` 补 `self.blocked = None; self.exited = None; self.task_boot = None`。
- **F5** ctrl50/ctrl40 被 append 两次（`machine.py:232`、`:238`，而
  `dev_ctrl50.py:238` / `dev_ctrl40.py:176` 的 `attach()` 已 append 过）。
  目前无害（`tick()` 是空实现），**一旦给它们加 `tick()` 就会双倍触发**。
- **F6** 总线重叠检测**只查前一个区域**（`bus.py:95-108` 的 `_insert` 只检查
  `self.regions[i-1].end > r.base`，没检查 `r.end > self.regions[i].base`）。
  实测 `map_ram(0x40000,0x100)` 后 `map_ram(0x1000,0x80000)` **不报错**。
  **这是 KNOWN_ISSUES #394（dev5c 盖住 ctr5c）的同族缺陷** —— 守卫只防住了
  "后插的盖住先插的"这一半。**补 F2 的 vram 元组时若 size 多写一字节就会静默重叠。**
- **F7** 定时器/串口的 16 位寄存器**字节序与总线大端拼装相反**。
  `bus.py:185-186` 逐字节调用 `self.rd(a+i, 1)` 再大端拼装，而
  `dev_timer.py:93-105` / `dev_serial.py:185-208` 把 `off` 当**寄存器号**
  直接返回 16 位值。实测 `TMRLR=0x1234 → dp.read(0x10,2) = 0x3400`（应 `0x1234`）。
  当前固件只做单字节访问，**latent**；一旦有 16 位访问，黄金基准直接错。
  对照：`dev_ctrl40.py:138` / `dev_ctrl50.py:155` / `dev_dual60.py:109`
  **自己**做了逐字节拼装 —— 说明这几个设备意识到了，`dev_timer`/`dev_serial` 没有。
- **F8** `frbox_selftest.py:780-781` 断言恒真：
  `check("这些陷阱进的是固件内核那几段", all(...) or True, True)` ——
  `hit` 在 `:756` 初始化为 `[]` 且全函数再无 append，`all([])` 本就 True，
  再 `or True` 双重保险。
- **F9** `frbox_selftest.py:5567`：`check("TCB 状态字节偏移", 0x0B, 0x0B)` ——
  字面量自比较，零信息量。
- **F10** `test_disp_infra`（`:11150-11156`）缺 Pillow 保护，
  缺 Pillow 时整条自检在最后一步抛异常中止，**永远打印不出 `合计 N/M 通过`**
  —— V95 修过的同类事故的残留（`test_bdisp` 已用 `skip()` 保护）。
  附带：这条判据 `os.path.getsize(out_png) > 0` 只验"没崩"，全黑 PNG 也能过；
  `bdisp.render()` **根本不读 framebuffer**，对 F2 的 vram 空洞毫无检出能力。
- **F11** `dev_ctrl50.py:52` docstring 与实现相反（代码对、文档错）：
  docstring 说"+05 **不回读**写入的时钟/数据位"，代码（`:166-169`）是回读，
  QEMU 侧 `d300_ser50.c:396-397` 也是回读 → **两边一致，代码对**。
  但 docstring 的证据 #3（写序列 `20 00 00 20 … 08 20`）只有在"不回读"下才成立。
  **后来者照 docstring 改回去就会把载荷解成全 0。**
- **F13** `icu.py:48-49` 注释与 `fr_emu.py:353` 的受理规则相反：
  注释说"硬编码 8 会被 ILM=0x10 掩掉"，实际是 `if lvl >= self.ilm: return False`，
  即 `8 < 0x10` → **会被受理**。后果：`monitor.py:292` 的 `irq raise 0x1B`
  与 `irq fire 0x1B` **同一条向量两个级别口径**。
- **F14** `reset()` 不清总线审计计数与 RAM（`machine.py:264-294`、`bus.py:68-77`）。
  复用同一个 Machine 对象重新 `load()` 得到的起始 RAM 与全新 `create()` 不同
  —— **黄金快照若用复用对象生成就不可复现**。
- **F15** `mailbox.py:151` / `callback.py:196` / `isr2b.py:268` 不进 `devices`
  且**没有 `reset()` 方法**（对比 `dev_bits.py:97` 等都 append 了），
  持有状态跨 reset 泄漏。与 QEMU 侧"三个 SysBusDevice 都缺 reset 回调"
  是同一类问题、方向相反。

**已核实不是问题**：Oracle 侧内存映射无重叠（两台机器 14/3 个区域全核过，
唯一空洞就是 F2 的 vram）；固件装载基址与大小完全匹配
（524,290 = `0x80002`、7,340,032 = `0x700000`），CRC16 两段都通过；
"器件驱动的输入位被 CPU 写覆盖"在 Oracle 侧不存在（读时覆盖、写不覆盖）。

### 9.6 selftest 判据质量（量化）

| 指标 | 数值 |
|---|---|
| `check()` 调用总数 | 5037 |
| `test_*` 函数定义 / 未被 `main()` 调用 | 103 / **0** |
| **结构性恒真（永不 FAIL）** | **2 条**（F8 `or True`+死变量、F9 字面量自比较） |
| got 是 frbox 分析模块常量 vs 硬编码字面量 | 1146 条（23%） |
| got 是运行时对象（机器/CPU/设备/总线） | 263 条 |

**结论**：
1. **判据不是空壳**。5037 条里只有 2 条结构性恒真，103 个测试函数全部被调用，
   `main()` 返回 `0 if OK == TOTAL else 1`。
2. 但**判据的性质是「黄金值回归」而非「正确性验证」**：5037 条几乎全是
   "跑一遍 → 断言某个数等于硬编码值"。它能检出**任何行为改变**
   （这正是它抓到 QEMU `32 - clz32` 那类 bug 的机制），但**检不出「两边都错」**。
3. **23%（1146 条）是纯常量钉死**：`check("…", bstatic.SET_FLG, -48)` 这类，
   比较的是分析模块里的常量与字面量，**不含任何仿真运行**。
   它们防的是"有人改了这个常量"，不是"模型算错了"。
4. **没有系统性的阳性对照（mutation test）**：全篇只有 3 处 try/except 式阳性对照，
   没有"故意改坏模型 → 确认自检 FAIL"的机制。
   **任何一条判据的实际检出能力都没有被反向验证过** ——
   **F1 就是活证据**：`test_devices` 手工接了 `ser.irq`，于是"串口能拉中断"
   这条判据在真实机器上恒为假而自检全绿。

### 9.7 修复优先级

1. **A1 / A4** —— 两个都是"同族已修、这一条漏改"（V97 已给 WI 形式补过
   `set-z-and-n`；`stm1` 已修过 `str15gr` 的同类），改法明确、已实跑复现。
2. **F1 / F2 / F3** —— Oracle 侧基础设施，会让快照机制与设备断言失真。
3. **A2 / A3 先查 FR 手册再动手** —— 两条都是"Oracle 照抄 CGEN，但 CGEN 本身可疑"，
   需区分"CGEN 转写错"与"Oracle 抄错"。**B1 不要动**（Oracle 更对）。
4. **向量槽公式查手册** —— 若反了，整张向量表和 QEMU 侧一起错。
5. **补定向单测** —— 在 `tools/div_semantics_test.py` 之外加一组针对
   `andh/orb/str15gr/mulh/div1-Z` 的定向用例，判据**要来自 CGEN 或手册，
   不能来自 Oracle 自身**（否则是自证）。

**每修一条都要**：改 Oracle 与 QEMU 两侧（它们同错）→ 跑 `gate_all.sh` 确认
零回归 → **补一条判据来源独立于 Oracle 的定向用例** → 提交。


### 9.8 修复落地（2026-12-16 上午）

**指令语义（§9.1）**
- **A1**：`fr_emu.py:502-520` 与 `insns-impl.c:1144-1176` 对 `andh/orh/eorh/andb/orb/eorb`
  按 CGEN `fr30.cpu:659-671` 统一 `set-z-and-n`（h: Z=低16位为0、N=bit15；b: Z=低8位为0、
  N=bit7；V/C 不动）。QEMU 复用 `fr_op_zn`（h/b 结果左移到 bit31 后按 32 位判 N/Z）。
- **A4**：`fr_emu.py:721-737` 与 `insns-impl.c:430-442` 对 `st Ri,@-R15` 先保存 Ri
  （Ri==R15 时即减 4 前的原值），再 R15-=4，再写目标端序 store。
- 新增 `qemu-fr/tools/oracle_sem_test.py`（判据独立按 CGEN 写，不抄 Oracle 输出）：
  A1 6 变体 × 结果/邻字节保留/Z/N/V/C + A4 两例，**110/110 PASS**（修复前 31 项 FAIL）；
  末尾附 A5 信息探针记录现状。已加入 `gate_all.sh`。
- **A2 / A3 / A5 未改语义**（按 §9.7"先查手册再动手"）：
  A2 div1 的 Z 取自更新前 MDH（`fr_emu.py:638` vs CGEN :870-874）；
  A3 mulh/muluh 的 Z 按 CGEN 字面 `(ge MDL 0)`（疑似 CGEN 转写错，Oracle :608-609 已列开放项）；
  A5 xchb 保留 Ri 高 24 位 vs CGEN :1853-1863 整字替换（需真机/手册裁定）。
  对应 QEMU 位置：`helper.c:452-467,486-502`、`insns-impl.c:1205+`。`div_semantics_test.py` 仍 12006/0。
- 回归：`insn_diff.sh` 2624/2624、`branch_diff.py` 320/320、`ctrl4_diff.py` 48/48、
  `parity_run.sh` 35/35；`emu/fr_selftest.py` 全部通过。

**Oracle 机器/设备层（§9.4/§9.5）** — 新增 `qemu-fr/tools/oracle_infra_test.py`
（**修复前 28/68 → 修复后 68/68 PASS**，已加入 `gate_all.sh`）：
- **F1**：`machine.py` 补 `serial.irq = icu.raise_line`（line 0x1B → vec 0x1B）；timer 无实证
  保持不接线（`irq_line=None`、`irq` 为 None，欠载静默 no-op）。
- **F2**：`D300B.extra_ram` 补 `(0x9F370000, 0x001E0000, "ram-vram")`，与
  `ram-nodes@0x9F550000`、`ram-sdram@0x9F580000` 首尾相接不重叠。
- **F3**：`DualCtrl60` 每通道唯一实例名 `dual600`/`dual601`，快照键不再互相覆盖。
- **F4**：`reset()` 清 `blocked`/`exited`/`task_boot`。
- **F5**：去掉 `machine.py` 对 ctrl40/ctrl50 的重复 `devices.append`（attach 内已 append）。
- **F6**：`bus._insert` 补后向重叠检查（双向）。
- **F7**：timer/serial 多字节读写按大端逐字节（与 `bus.py` 逐字节拼装口径一致；
  timer 偶偏移=高字节/奇偏移=低字节，ST 读后自清用低字节 latch）。
- **F8/F9/F10**：`frbox_selftest.py` 去恒真断言（改用 `seen` 的真实内核区命中）、
  `0x0B==0x0B` 改 `bready.TCB_STATE`、`test_disp_infra` 缺 Pillow 记 SKIP 不打断整条自检。
- **F11/F13**：`dev_ctrl50.py`/`icu.py`/`monitor.py` 注释改成与实现一致（`+05` 回读；
  `level < ILM` 才受理，硬编码 8 在 ILM=0x10 下会被受理）。
- **F14**：`reset()` 调 `bus.reset_audit()` 并清零 RAM（随后重放 `pokes`）。
- **F15**（mailbox/callback/isr2b 不是 `Device` 子类、`tick` 语义冲突）不改，留待后续。
- 自检：`emu/frbox_selftest.py` → **合计 5838/5838 通过，跳过 3 条（可选依赖缺失），退出码 0**
  （修复前在 `test_disp_infra` 缺 Pillow 抛 `ModuleNotFoundError` 中止、无汇总行）。
  注：自检 v83+ 多段直接读取 `results/frbox/*.txt` 历史断言输入；`343a870` 清理后这些文件
  缺失会导致 `FileNotFoundError`。本次按 `343a870^` 恢复 137 个文件并入库作为自检 fixture。
- `probe_vec1b.sh` 适配 F1：Oracle D 只 `push_rx`（串口自己经 `icu.raise_line` 请求 vec 0x1B），
  不再手工二次 `raise_irq`；四方裁定 4/4 PASS。

**操作通道稳定性（同轮）**：`live-cmd` 新增 `live-cmd-rp-lo/hi`（按 RP=dr1 过滤调用者，
0/0 关闭）；`--op` 改用 `pc=0x138CA0` + RP∈[0x138D4C,0x139130)（UI 等待包装器调用点），
避免共享出队入口被其它任务抢先消费事件（无过滤时约 1/8 偶发吞 OK 事件）；
6 次连续实时自检 6/6 PASS；非默认屏 `folder_select` 连发事件 3/3 生效。

**验收**：`bash tools/gate_all.sh` → **30 行全绿**（3m31s；新增两条 Oracle 定向行）。


### 9.9 手册裁定与落地（2026-12-16 中午）：A2/A3/A5 + 向量公式

来源（独立于本仓库 Oracle）：**Fujitsu FR Family 32-bit Microcontroller Instruction
Manual CM71-00101-5E**（archive.org `manualsbase-id-412454`；ManualsLib
`Fujitsu-Fr-Family`）与 **MB91F109 FR30 Hardware Manual §2.8.6**。

| 项 | 手册原文/语义 | 结论 | 改动 |
|---|---|---|---|
| **A2** DIV1 的 Z | §7.40：`Z: Set when the result of step division is "0" ... Set according to remainder of division results, not according to quotient.` 条件 `(D0 eor D1 eor C)==0` 才 `temp→MDH` | Oracle/QEMU 旧实现按被丢弃的试算 `res==0`；按手册应为**条件提交后的 MDH==0**（CGEN :870-874 正确） | `emu/fr_emu.py` div1、`target/fr/helper.c` `fr_op_div1` 移到条件块后判 `env->mdh==0`；DIV2 不变（`z=temp==0`，一致） |
| **A3** MULH/MULUH 的 Z | §7.36/§7.37：`N: MDL MSB`，`Z: Set when the "MDL" of the operation result is "0"`，V/C Unchanged | 旧实现照抄 CGEN `:810/:823` 的 `(ge MDL 0)`（MDL<0x80000000 即置 Z）错误 | Oracle 与 QEMU 改为 `z = (mdl == 0)`；N 不变 |
| **A5** XCHB @Rj,Ri | §7.135：`Ri 低 8 位→(Rj)；extu((Rj))→Ri`："extended with zeros and transferred to Ri" | 高 24 位保留错误；应为**零扩展整字替换**、N/Z/V/C Unchanged（CGEN :1853-1863 正确） | Oracle `fr_emu.py` xchb、QEMU `insns-impl.c` `trans_xchb`（`tcg_gen_mov_i32(cpu_r[ri], old)`）；同步反转 `emu/fr_selftest.py:156` 旧判据 |
| 向量公式 | §2.1.2 Figure 2.1-3（FFh→+000h … 00h→+3FCh）；MB91F109 §2.8.6 `vctadr = TBR + (3FC_H - 4 x vct)` | 现状倒序 `TBR+(255-vec)*4` **正确**（非实测反推，手册确认）；脚注：TBR 改写时复位向量固定在 000FFFFCh（当前固件不改 TBR） | 仅更新 `fr_emu.py` 注释引用；逻辑不动 |
| A1 / A4 复核 | §7.16/17/20/21/25/26 与 §7.73 原文 | 与刚改的一致（h/b N/Z 按宽度、V/C 不动；`ST Ri,@-R15` Ri=R15 用减前值） | 无需改 |

- 注意**未改**的 DIV0S/DIV0U（N/Z/V/C 全 Unchanged）与 DIV2，与手册一致。
- `qemu-fr/tools/oracle_sem_test.py` 扩到 **200/200 PASS**（新增 A2 8 组×4 字段、A3 8 组×5、
  A5 3 组×6；全部判据按手册独立计算）；`div_semantics_test.py` 12006/0；`insn_diff.sh`
  2624/2624（含 div1/mulh/muluh/xchb）；`emu/fr_selftest.py` 全过；黄金快照未改。
- 证据与引用清单亦见 `results/analysis/manual_and_hw_fixes.md`。

### 9.10 §2.9 设备层核实 + §4.7 poke/watch 修复（2026-12-16 中午）

新增 `qemu-fr/tools/hw_edge_test.py`（**5.1s，ALL PASS 17 项**，已入 `gate_all.sh`）：

- **iolog/lcd 同优先级重叠（是 bug，已修）**：两窗口常量完全重合且都 priority 1，后 add 的
  LCD 静默遮住 iolog。`nikon_d300.c:626-637` 检测两 env 同时开时 `error_report` + `exit(1)`（单开正常）。
- **d300_expeed 奇数偏移/size 分流（是 bug，已修）**：旧 `impl` 1..4 让 `sth` 整字进
  `switch(off)`，boot `sth 0x31FA` 把 `0x31` 错当 +0x0D；+0x08 字节写覆盖整个 16 位锁存。
  改为 `impl.max_access_size=1`（QEMU 按大端拆字节）+ 端口影子 `uint8_t lat[16]`；实测 boot：
  `+0c=31 +0d=fa +08=57 +09=ff +0a=3e +0b=0a`（均 size=1）。
- **expeed B 端口读丢 `dout`（是 bug，已修）**：`EXP_B_OFF` 读回 bit5 加 `b_dout`（RMW 不再冲掉 DATA）；
  A 端口与 Oracle 一致不动；默认 `ports_on=0` 读 0 保持 35/35 中立；新增调试 env `D300_EXPEED_PORTLOG=1`。
- **同族 expeed 通道 B EN/CLK 极性（已修）**：旧 `if (!s->b_en) return` 与"EN 低=事务进行中"相反；
  改 `clk && !old_clk && !en` 采样。可复核：`call 0x126124(0x1234)` 解出 `16 位 = 0x1234`；
  不开 `D300_EXPEED_PORTS` 反向对照不出 0x1234。
- **dev5c 门铃只认 size==1（固件只 stb，已健壮性修）**：改 `off==DEV5C_CMD && size>=1`，取大端最高字节；
  gdbstub 写 2 字节 0x5200 实测触发门铃。
- **ser50_new_txn 不碰 `cs[]`（不是 bug，不修）**：Oracle `dev_ctrl50` 无独立 cs 字段；清 cs 会
  让紧随 CS=1 重复 new_txn；仅补注释。
- **三个 SysBusDevice 缺 reset（是 bug，已修）**：`d300_expeed`/`d300_iolog`/`d300_lcd` 注册
  `dc->reset`（清寄存器影子/运行态/统计/几何，保留 env 开关）；monitor `system_reset` 实测触发。
- **d300_ui 浮层用 sel 索引描述符（是 bug，已修，仅重建层）**：描述符表 70 条按固件游标槽位号索引，
  与文案池切出的 items 无对应；删除 `desc_type/desc_fn`，浮层改显示 `row/总行 + desc table 规模`；
  `--vram` 路径未动。
- **§4.7 poke + D300_WATCH 同址 fatal（已修）**：根因 `fr_poke` 用无 `_ra` 的 `cpu_lduw_data/cpu_stw_data`
  （retaddr 固定 0），落在 watch MMIO 时 `cpu_io_recompile(cpu, 0)` → `tcg_tb_lookup(0)` none →
  `pc=(nil)` abort。改为 `address_space_lduw_be/stw_be`（奇地址保持原字节拆分语义）。
  实测 `poke-on-pc=0x407DC + poke-set=9F59EE68:0001 + D300_WATCH=0x9F59EE68`：rc=0，
  `FR: poke-set ... steps=191521` 且 watch 日志 `addr=0x9f59ee69 ... new=01`（修复前 rc=134）。
- 回归：`probe_lcd/disp/dev5c/dual60/expeed` 全 PASS；`gate_all.sh` **31 行全绿**（新增 `hw 设备边界定向`）。




### 9.12 第四轮：INTE 真陷阱（两侧）+ 覆盖总账 168/168（2026-12-16 下午）

- **手册 §7.92 p190 / §4.5.2 p46**：INTE 无操作数（0x9F30），调试用软件陷阱：
  `SSP-4→SSP; PS→(SSP); SSP-4→SSP; PC+2→(SSP); ILM←4; S←0; I 不变; PC←(TBR+3D8H)`
  （倒序向量 #9），N/Z/V/C 不变、无延迟槽。**旧实现两侧都当调试断点停机，不是硬件行为。**
- **Oracle**：`emu/fr_emu.py` 的 `eit(..., keep_i=False)` 新增 `keep_i` 参数，
  `inte` 改调 `self.eit(9, 4, keep_i=True)`；删除 `unimpl_seen["inte"]`/停机分支。
  `oracle_sem_test.py` 新增 **A8**（手册判据 33 项：编码 0x9F30 + S/I/ILM/flags 4 组合
  × 8 字段），现 **300/300 PASS**。
- **QEMU**：`fr_ops.h` 拆出 `fr_eit_ex(..., bool clear_i)`（`fr_eit` 保持清 I 包装）；
  `helper.c` 新增 `HELPER(fr_op_inte)` → `fr_eit_ex(env, 9, 4, ret_pc, false)`；
  `trans_inte` 从 `fr_illegal/NORETURN` 改为传 `pc_next+2` + `DISAS_JUMP`。
- **差分**：`ctrl4_diff.py` 的 `inte` 从跳过改为真用例（16 组）：setup 写 `DR0(TBR)`
  令 `TBR+0x3D8` 指向 stub 内 handler；布局 `B:inte | B+2:bra .(ret_pc/护栏) |
  B+4: ld @(0,R15),r0 | B+6: ld @(4,R15),r1 | B+8:bra .(dump-at) | B+12:向量槽`；
  语义自检断言 PS(S=0/ILM=4/I 保持)、r15/SSP/USP、栈顶 `PC+2` 与栈上旧 PS。
  **64/64 PASS**（jmpd/callr/callrd/inte 各 16）；`--negctl inte` 必 FAIL、
  `--negctl-guard inte` 必被拦；删除旧 `--probe-inte`。
- **覆盖总账**：**168/168（100.0%）**：黄金窗口 57 + 差分 111（insn 82 + branch 21 +
  ctrl4 4 + cop 4）。`gate_all.sh` 32 行全绿。

### 9.13 第五轮：cop* 未找到协处理器陷阱（两侧）+ Oracle A9（2026-12-16 下午）

- **手册 §7.116-7.119 / §4.5.4 p48**：D300 无协处理器，执行 `copop/copld/copst/copsv`
  触发 coprocessor-not-found trap：旧 PS、**PC+4**（4 字节指令的 next PC）入系统栈
  （SSP-=8）、`S=0`（手册未提 I/ILM → 保持）、N/Z/V/C 不变，
  `PC <- TBR + (255-7)*4 = TBR + 0x3E0`（倒序向量 #7）。
  **COPST/COPSV** 在陷阱前把未定义值写入 Ri（手册只列 R0–R14；本实现约定写 0，
  Ri=15 不动栈指针）；COPOP/COPLD 不写通用寄存器。旧两侧 NOP stub 属简化。
- **Oracle** `fr_emu.py`：`copst/copsv` 先写 `r[ric]=0`（ric<=14），再
  `eit(7, None, keep_i=True)`（ILM 不改、S 清 0）；删 `unimpl_seen` 计数。
  `oracle_sem_test.py` 新增 **A9**（编码回读 + 4 条 × 11 项 + COPST Ri=15 四项），
  现 **341/341 PASS**。
- **QEMU**：`trans_copop/copld` 与 `trans_copst/copsv` 不再 `return true`，
  改 `gen_helper_fr_cop_trap(pc_next+4)` + `DISAS_JUMP`；`copst/copsv` 先
  `movi cpu_r[ric]=0`（ric<15）。`helper.c` 新增 `HELPER(fr_cop_trap)` →
  `fr_eit_ex(env, 7, -1, ret_pc, false)`。
- **差分** `cop_diff.py` 重写：从"断言 NOP"改为"断言陷阱 #7"——setup 写 TBR 让
  `TBR+0x3E0` 指向 stub 内 handler；布局 `B:cop*(4) | B+4:bra .(ret_pc=PC+4/护栏) |
  B+8:ld @(0,R15),rA | B+10:ld @(4,R15),rB | B+12:bra .(dump-at) | B+16:向量槽`；
  rA/rB 自动避开 Ric 以观测陷阱前的 Ri=0；32/32 PASS，34 字段一致 + 语义自检。
- **覆盖**：仍 **168/168（100.0%）**；`gate_all.sh` 32 行全绿（`oracle_sem 341/341`、
  `cop_diff 32/32`）。至此手册已知指令偏离全部关闭（INTE + cop* 均为真陷阱）。


### 9.14 第六轮：d300_disp 编码器微差分 + Oracle 复位值修复（2026-12-16 晚）

- **补齐已知未覆盖点**：`device-acceptance.md` §6 记的"`0x3F4/0x3FC` 优先级编码器在固件路径
  无观测点"——新增 `qemu-fr/tools/disp_regs_diff.py`：自制 FR 程序（`ldi32/st/stb/ld/ldub/bra .`）
  直接访问 `0x3F4`、`0x3FC`、`0x44`，QEMU（`D300_DISPATCH=1`）与 Oracle（`dispatch=True`）
  各跑同一 stub，34 字段全等 + 期望值断言 **13/13 PASS**：
  8 组字写位图→clz32（含 0→32、1→31、0x50800000→1）、逐字节写 `50 00 80 00`→`0x50008000`、
  中途读（只写字节 2=0x80 → 读回 16）、0x3F8 空洞写被忽略/读回 0 且不污染位图、复位空位图读 32、
  0x44 锁存写 1 读 1 / 写 0 读 0。
- **发现并修 Oracle bug**：`emu/frbox/dev_prio.py` 的 `PrioEncoder.reset()/__init__` 把
  `last_out` 设为 **0**，空位图（全 0）读 `0x3FC` 应回 **32**；且 `read` 只返回最后一次
  `off==3` 写入算出的缓存值（逐字节写中途读会读到旧值）。改为 `last_out=32` + `read` 按
  当前 `buf` 实时 `clz`（与 QEMU `d300_prio_of` 一致）；`lookups` 计数仍在写完第 4 字节时 +1，
  `frbox_selftest.test_sched` 全过。
- **接入 gate**：`probe_disp.sh` 在原有固件 A/B/C 断言（保留"优先级查询=0"观察输出）后
  调用 `disp_regs_diff.py`，两者都 0 才 PASS；`gate_all.sh` 仍 32 行。`frbox_selftest.test_sched`
  通过；全量 32 行闸门全绿（`gate_35.log`）。


### 9.15 第七轮：可操作 Web 控制台（实时画面 + 虚拟相机按键 + /op API）+ 端到端自检（2026-12-16 深夜）

- **需求**：用户要"可操作的界面"。原先 `d300_view.py` 的 web 页面只是键盘转发 +
  静态画面；本轮改为完整的 Nikon D300 风格 Web 控制台（`d300_console.html`）。
- **后端** `qemu-fr/tools/d300_view.py`：
  - `OpChannel` 新增 `press_token(token)`（返回 ok/mapped/state/prev_state/goto/cmds/reason）、
    `available_tokens()`、`snapshot()`、`reload_keymap()`；`on_key()` 改走 `press_token`。
  - Web 服务新增：`GET /status`（op/state/available/mapped_by_state/keymap/live_cmd/vnc）、
    `POST /op`（token -> live-cmd；未映射不写文件）、`POST /reload`（重载 keymap 保留状态）、
    保留 `/key`、`/version`、`/frame`。
  - **浏览器模式去掉 Pillow 依赖**：新增 `blit_rgb()` 直接把 VNC Raw rect（32bpp RGBX
    小端）拼进 RGB bytearray；`Image` 改为可选，仅 `--grab`/`--tk` 需要 Pillow。
- **前端** `qemu-fr/tools/d300_console.html`：深色相机面板布局 —— 640×480 实时 LCD、
  状态徽标（连接/模式/状态/VNC）、相机按键（MENU/PLAY/DEL/INFO/THUMB/BACK + 方向盘/OK）、
  可用键高亮 + 未映射键变暗提示、操作日志（token/命令/状态切换）、截图/全屏/重载 keymap；
  支持鼠标点击与键盘快捷键（`M/P/D/I/T`、方向键、Enter/Esc、PgUp/PgDn）。
  `--op` 时按钮走 `/op`；无 `--op` 时回落 `/key` VNC 转发（重建界面模式）。
- **自检**：新增 `qemu-fr/tools/live_ui_selftest.py`（入 `gate_all.sh`，第 33 行
  "可操作界面"）：起真实 QEMU + `d300_view.py --op`，HTTP 校验 `/` 页面、`/status`、
  `/frame` 指纹；`POST /op` 依次 MENU→DOWN→OK→MENU→UP 验证 6 个画面指纹；未映射 LEFT
  不写 live-cmd；`/reload` 状态保留；自动 killpg + 无残留 QEMU。实测全 PASS。
  `test_live_cmd.py` 扩到 6 项（新增 press_token/snapshot/reload 单测 + console 静态检查）。
- 预览截图 `results/analysis/screens/ui_console_preview.png`（无头 Edge 实拍，playlist 初始态）。
- `gate_all.sh` 32 → **33 行全绿**（`gate_36.log`）；README §3.1 增加两分钟上手。


### 9.16 第八轮：Windows 一键启动 `start-d300.bat` + `ui_session.sh` + 启动自检（2026-12-17 凌晨）

- **需求**：把"可操作界面"做成一键启动的 Windows bat。
- **`start-d300.bat`**（仓库根）：双击 → `[1/3]` WSL 起 QEMU（`run-ui.sh --op --n N`，VNC 5900+N）
  → `[2/3]` 等 VNC 端口就绪 → `[3/3]` Windows 侧 `python qemu-fr\tools\d300_view.py --op
  --port 5900+N --http-port 8764+N` 并自动开浏览器 `http://127.0.0.1:8765/`。退出/Ctrl+C 自动
  `ui_session.sh stop N` 清理本次启动的 QEMU；检测到端口已监听则复用已有会话（退出不杀）。
  支持 `start-d300.bat [N]`（换显示号）、`start-d300.bat stop`（`stop-all`）、测试用环境变量
  `D300_NO_BROWSER=1` / `D300_UI_SECONDS=n` / `D300_KEYMAP=path`。bat 纯 ASCII + CRLF +
  `chcp 65001`，中文项目路径经 `%~dp0`→`%CD%` 传给 `wsl.exe --cd "%ROOT%"`（实测中文路径正常）。
- **`qemu-fr/tools/ui_session.sh`**：会话逻辑放 WSL 侧，bat 只传简单参数。原因：实测
  **cmd.exe 把 `wsl.exe bash -c "带 | && $(...) 的命令串"` 传给 WSL 时会被二次转义**
  （报 `bash: -c: line 2: syntax error near unexpected token '2'`），复杂 shell 一行式不可靠。
  - `start N [timeout=20]`：`ss -ltn` 判 `:5900+N ` 已监听 → `REUSED` 退出码 **3**；否则清理旧
    pid，用 `setsid bash -c 'echo $$ > pid; shift; exec bash run-ui.sh --op --n N'` 脱离
    `wsl.exe` 会话后台启动（PID 全程不变直到 `run-ui.sh` exec QEMU）；每 0.1s 轮询端口，
    进程提前退出/超时 → 退出码 1。
  - `stop N` / `stop-all`：只对 `ps -p PID -o comm=` == `qemu-system-fr` 的 PID 发 TERM（30×0.1s
    后仍在则 KILL），防 PID 复用误杀；`logtail N [lines]`、`status N`。
  - 实测：`start` 跨 `wsl.exe` 调用后台 QEMU 存活；`stop-all` 清空；`start-d300.bat stop`
    运行中停掉 QEMU（viewer 报"连接被对端关闭"正常退出）。
- **Python→WSL live-cmd 写竞态修复**（`d300_view.py` `OpChannel._write`）：一键流程里
  Windows Python 写 `op_live_cmd.txt`、WSL QEMU 轮询读，QEMU 恰好打开目标文件时
  `os.replace(tmp, live)` 偶发 `[WinError 5] 拒绝访问`（实测自检第一次 17/19，仅 OK 一步失败）。
  改为写 tmp 后 `os.replace` 最多重试 **50×5ms**（QEMU 读完即关），仍失败才报错。
- **端到端自检** `qemu-fr/tools/launcher_selftest.py`（Windows Python 运行）：用**显示号 7**
  （VNC 5907 / HTTP 8771）避免干扰默认会话；`D300_NO_BROWSER=1 D300_UI_SECONDS=30` 起
  `start-d300.bat 7`；断言 `/status`（op=true、VNC 640×480、初始 playlist、可用键 [MENU]）、
  `/frame` 921,600 字节；`POST /op`：MENU→菜单画面变（`1d1a8b9e→4bc7aad4`、可用键
  DOWN/MENU/OK/UP）、LEFT 未映射不伪造、DOWN→画面变（`f5295de9`）、OK→画面变
  （`58e8016c`，子菜单）、MENU→画面变回（`f5295de9`）；viewer 到点退出 rc=0、日志含
  `[cleanup]` + `STOPPED: display :7`、`ui_session.sh status 7` 为 NOT_RUNNING；**19/19 PASS**
  （36.4s，`results/analysis/artifacts/launcher_selftest.json`）；日志落
  `qemu-fr/tests/actual/launcher_selftest.log`（已忽略）。
- 实测另两种路径：复用（已有 :1 会话 → bat 输出 `reusing running session`，退出后会话仍在，
  `stop-all` 清理）；运行中 `start-d300.bat stop` → `STOPPED: 1 session(s)`、pid 文件消失、
  launcher 正常退出 0。


### 9.17 第九轮：播放菜单错乱根因与修复（上下文布局/越界 + keymap 分页，2026-12-17 凌晨）

- **现象**：Web 控制台 MENU 进入播放菜单（固件 `C=0x9F5B6C30`）后文字大面积重叠：
  左侧图标压住首字（撮/削/縦/非等），第 2 行出现缩进的「プリント指定(DPOF)」，
  正确位置应为「再生フォルダー設定」。旧自检只比整屏指纹 `2569c1470806`（错乱画面），
  未人工核对图像。
- **根因（读上下文 + 对照 `ufc00` 干净模板）**：
  1. 固件 boot（step ~146k）写入 `+0x18=0x9F5BFDD8`：布局头 `{count=8, ptr=0x9F5C010C}`，
     8 行 x=35（像素 x=70）；而该菜单有左侧图标/值列（x≈56..107）→ 标签从 x=70 起与图标叠字。
     `ufc00`（idx=317 模板）用 `0x9F5BFDF0`（x=73 → 标签 x≈146）即干净三列布局。
  2. `+0x0A=9`（可见行=9）但布局只有 8 个坐标：第 9 项读越界坐标（下一段 `(73,61)`→(146,122)），
     于是第 9 项 DPOF 画到第 2 行并与原行叠画。
  3. 该菜单实为 **9 项**（0 削除 / 1 再生フォルダー設定 / 2 非表示設定 / 3 再生画面設定 /
     4 撮影直後の画像確認 / 5 削除後の次再生画像 / 6 縦位置自動回転 / 7 スライドショー /
     8 プリント指定(DPOF)）；旧文档"17 项"为 `+0x0A=9` 误记。
- **修复（仅 live-cmd 写上下文，不改 QEMU/固件代码）**：每次切页/重绘前写
  `+0x18=0x9F5BFDF0`、`+0x0A=8`、`+0x1C=记录表基址`、`+0x0C=行 0..7`、`+0x0E=0`，
  清 DEA0 写 DEA4=`0x00400000` 重绘。分页：page1 `0x9F5B6C50`（项 0..7，行=项）、
  page2 `0x9F5B6C60`（项 1..8，行=项-1；标签/图标/值/动作索引都随 `S=行` 对齐，OK 动作正常）。
- **keymap**：`op_keymap.json` 由 `playlist`/`menu` 扩为 `playlist` + `menu0..menu8`：
  `playlist.MENU`→`menu0`；`menu_i` 的 UP/DOWN→目标项状态（写入目标页/行参数后重绘，首尾饱和）、
  OK 写 `0x04000000`（状态保持）、MENU 重写当前页/行 + `0x00400000`（关子菜单/重绘）。
  `live_op_selftest.py` 同步改为每步写页参数；`test_live_cmd.py` 白名单同步。
- **新指纹**（干净画面）：playlist `136,361/88b08e86f9d4`；MENU(page1) `222,976/03df06ecba40`；
  DOWN(page2 项1 高亮) `222,976/2149dfcf13a4`；OK(文件夹子菜单) `214,079/6d99da34d467`；
  MENU 返回 page2 `2149dfcf13a4`；UP 回 page1 `03df06ecba40`；DPOF 高亮 `222,976/0f140df808ce`。
- **验收**：`test_live_cmd.py` 6/6；`live_ui_selftest.py` PASS；`live_op_selftest.py` PASS
  （FR-LIVE 成功 7/成功 2 失败 0）；`launcher_selftest.py` 19/19 PASS；Web keymap 连续
  DOWN×9 遍历 `menu0..menu8`（menu8=DPOF 干净、边界饱和）+ UP×8 回 `menu0`。
  另修两个自检的"残留 QEMU"判定：只统计本次自检 VNC 显示号（`qemu-system-fr.*-vnc :N`），
  不再把用户自己运行的 `:1` 会话算作残留。
- 证据/报告：`results/analysis/menu_cleanup.md`，图 `menu_before_garbled.png` /
  `menu_after_clean_page1.png` / `menu_after_clean_page2.png` / `menu_after_clean_page2_dpof.png` /
  `menu_after_submenu_folder.png`。历史指纹仅保留在 2026-12-16 旧记录中。


### 9.18 第十轮：Gemini 分析补丁合入（81 文件）+ 相机 HUD 接入 Web 控制台（2026-12-17）

- **来源**：用户用 Gemini 分析了项目，给出 4 个分组 patch（`01-target-fr-fixes`、
  `02-hw-fr-fixes`、`03-d300-ui-cam`、`04-tools-portability`）与合并版
  `qemu-fr-fixes.patch`（81 文件，+1573/-154，git apply --check 全部干净）。
- **target/fr**：TLB/IRQ/EVT 调试环境变量改一次性缓存（`fr_env_on`）；新增
  `fr_cancel_irq()` 并在 `d300_disp` 撤销请求与各设备 reset 时调用；
  `fr_callprobe` 的 `call_frame` 改与 `trans_enter` 同口径（`R14→[R15-4]` 大端压栈、
  `R14=R15-4`）并警告 `u32[0x9F5A3118]==0`；`fr_raise_irq` 日志改用 `irq_vec/irq_level`；
  `fr_branch` 记录条件分支目标、TB 出口直接 `goto_tb`（无条件/条件两向）；新增
  `fr_needs_exact_insn()`：无逐指令探针时在 TB 出口一次累加 `num_insns`；`regset-set`
  仅在 PC 命中时插 helper；取指 ≥0xFFFF0000 直接 illegal 防 TB 抖动；
  `FR_TB_DEBUG` 缓存。
- **hw/fr**：`off + size > SIZE` 越界判断改为防无符号回绕写法（iolog/lcd/watch）；
  `d300_disp/dev5c/evt/done/dual60/ser50/watch/clk` 注册 `qemu_register_reset`
  复位回调；`d300_expeed` 读命令日志区分 replay；`d300_dual60` 增加 `ctrl_writes`
  统计；`ser50` 注释修正（默认级别 0x08，行为不变）。
- **相机模拟**（`hw/fr/d300_cam.h` + `d300_ui.c`）：新增机身按键与 F 卡口镜头模型
  （4 支镜头、曝光三要素/曝光补偿、EV100、景深/超焦距、快门计数、VR、AF/LV 等），
  Tab 开关 HUD，`-global d300-ui.cam/lens/mode/focal/iso/shutter/aperture/vr` 预设；
  帧缓冲渲染加 `fb_prev` 脏帧跳过与 1:1/2x 快速路径；文本裁剪；`dc->reset` +
  `qemu_register_reset` 使 `system_reset` 恢复干净画面。
- **tools 可移植性**：`/home/poohfch/...` 硬编码改 `$HOME` / 脚本相对路径 / 临时锁；
  `gate_all.sh` 用 `bash --norc --noprofile` 调子脚本；“多上下文真实屏幕”需
  `$HOME/d300work/ctx_*.raw`（缺则 SKIP，`GATE_REQUIRE_CTX=1` 强制）；新增
  `test_d300_cam_qmp.py` 与 `probe_natural_boot_18.sh`，`gate_all.sh` 变 **35 行**。
- **本轮额外集成（让相机 HUD 在 Web 控制台可用）**：
  - 原 Gemini 版在 `s->vram`（`--op` 默认）下 `d300_ui_kbd` 直接 return 且
    gfx_update 只画帧缓冲 → Web 控制台无法看到/操作 HUD。本轮把 HUD 绘制抽成
    `d300_ui_draw_cam_hud(sf, s)`，新增 `d300_ui_cam_key()` / `d300_ui_repaint()`：
    vram 模式下只放行相机键（Tab/Esc/机身镜头键），重绘时先重画固件帧缓冲再叠加
    HUD；其它键仍不碰固件画面。`gfx_update` 在固件帧变化时同步重叠 HUD。
  - `d300_view.py` 新增 `POST /ui`（原始 VNC keysym，绕过 keymap、不写 live-cmd）。
  - `d300_console.html` 增「相机 HUD」工具栏按钮、`?hud=1` 自动展开、30 键 HUD 面板；
    HUD 开时物理键盘字母/标点直达 `/ui`，Esc 关 HUD，Tab 开关。
  - `live_ui_selftest.py` 新增步骤：`/ui` Tab 开 HUD → `g`+`Space` 画面再变 →
    Tab 关恢复 `menu0` 原指纹（`03df06ecba40`），且 live-cmd 文件未被改写。
- **验收**：`rebuild.sh` 编译通过；`check_phase1.py` 通过；`test_d300_cam_qmp.py` PASS；
  `test_live_cmd.py` 6/6；`live_ui_selftest.py` PASS（含 HUD 三步）；
  `launcher_selftest.py` 19/19；`gate_all.sh` **35 行全绿**（`gate_gemini*.log`，
  live_op/live_ui 指纹与旧基线一致，新增 相机 HUD 与复位 / 自然启动 18 任务两行）。
  证据图：`results/analysis/screens/cam_hud_web_open.png`、`cam_hud_web_op.png`、
  `ui_console_cam_preview.png`；报告 `results/analysis/gemini_integration.md`。


### 9.19 第十一轮：控制台"很多功能不能用"→ 全按键可用（41 状态 / 431 绑定，2026-12-17）

- **现象/根因**：旧 keymap 只有 `playlist` + `menu0..8`；`playlist` 只映射 MENU，
  PLAY/DELETE/INFO/THUMB/BACK/←/→/↑/↓/OK 全部未映射（前端变暗、点击无反应）；
  `menu*` OK 部分项进入暗屏卡死；BACK 未映射；HUD 正常但与固件控制台无关。
- **QEMU 改动**：`helper.c fr_live_apply_line()` 新增 `ZERO <addr> <len>`
  （4 字节对齐、只写可写 RAM、256B 分块；用于切屏前清 FB0 `0x9F3E2B20` `0x4B000`）。
- **切屏配方**：`ZERO FB0` + `W32 0x9F5A3118 ctx` + 可选 `W16 ctx+0x0C row` +
  `W32 0x9F7EFFE0 1`（1FB206 帧内局部“需重绘”标志 FP-8）+ 清 DEA0/DEA2 +
  `DEA4=0x08000000`（1FB3C8 直接重入 1FB24E）→ 状态机用新 C 重绘。实测：
  任意上下文切屏干净无旧屏残留；切回 playlist 精确 `88b08e86f9d4`。
  已逐行验证 `playback`(0..2)、`start`(0..1)、`display_opts`(0..4)、`retouch`(0..6)
  的 `C+0x0C` 光标行；`timer/slot_list/yesno` 等光标字段非 `+0x0C` 的屏不做假光标，
  `する/しない` 用 `yesno_opt_yes`(0x9F5B8440) / `yesno_opt_no`(0x9F5B8060) 两上下文切换高亮。
- **viewer**：`d300_view.py` `OpChannel.expand_cmds()` 展开伪命令
  `SCREEN <ctx> [row]` 为上述 live-cmd；`/op` 返回仍保留宏命令。
- **keymap**：新增生成器 `op_keymap_build.py` → `op_keymap.json` **41 状态 / 431 绑定**：
  playlist、menu0..8、playback0..2、start0..1、timer、disp0..4、delall、foldersel、
  clearhidden、clearprint、frame_adv、yn4_/yn6_（suru/shinai）、slots、folders、
  retouch0..6、skytone、bwtone。每个状态 9 核心键（LEFT/RIGHT/OK/BACK/MENU/PLAY/
  DELETE/INFO/THUMB），列表屏另有 UP/DOWN；顶层 11 键全亮。
  `menu_i.OK` 不再走会暗屏的原生事件，改为切到对应干净屏（delall/foldersel/
  clearhidden/disp0/yn4/frame_adv/yn6/start0/clearprint）。
- **测试更新**：`test_live_cmd.py` 6/6（keymap 与生成器逐字节一致 + SCREEN 展开 +
  ZERO/SCREEN 解析）；`live_ui_selftest.py` 重写为全键走查（每步 state/fp 断言 +
  /ui HUD + 未映射 PAGEUP）**PASS**；`launcher_selftest.py` 19/19 PASS（更新 flow）；
  `gate_all.sh` 35 行全绿（`gate_buttons.log`）。
- 报告 `results/analysis/all_buttons_working.md`；截图
  `ui_console_allbuttons_preview.png` / `ui_console_playback_preview.png`；
  README §3.1/工具表、`web_console_ui.md` 同步。


### 9.20 第十二轮：CF/IDE 控制器 + FR30 片上 DMAC 模型合入（2026-12-20）

- **来源**：用户补丁包 `D300_qemu_cf_model(1).zip`（`d300_cf.c/.h`、`meson.build`、
  `nikon_d300.c`、`README_d300_cf.md`）。按原包合入，模型逻辑不改；`-Wall -Werror`
  编译零警告。
- **模型**：
  - 单一 CF 卡槽（D300 只有 1 个 CompactFlash 槽）：`0x60000000` 为物理卡槽窗口，
    `0x61000000` 为控制器第二通道（无卡，恒 `0x80`）；兼容 `dual60` 槽状态：
    `+0x100` 状态（卡槽默认 `0x8C`）、`+0x103/+0x104/+0x109`，
    `+0x1000` 起最小 CF CIS。
  - ATA taskfile `+0x20..+0x27` / `+0x2E`：`0xEC` IDENTIFY、`0x20/0x21` 读、
    `0x30/0x31` 写（默认只读保护，`D300_CF_RW=1` 才落盘）、`0xEF/0x91/0xE7/0xE0/0xE1`；
    未知命令 `ERR|ABRT`；`AltStatus` bit2 软复位。
  - FR30 片上 DMAC `0x0DC0` / `0x0DE0`（`0x20` B/通道）：`+0x00` 模式、`+0x04` 控制
    （bit15 使能，完成后自动清零）、`+0x08` 外设端口、`+0x0C` SDRAM 地址、`+0x18` 字节数。
  - 环境变量：`D300_CF=1`（优先于 `D300_DUAL60_DEV/RAM`）、`D300_CF_IMG`、
    `D300_CF_RW`、`D300_CF_STATUS`（默认 `0x8C`）、`D300_CF_LOG`。
- **新增断言**：`tools/probe_cf.py`（gdbstub 物理内存模式 `Qqemu.PhyMemMode:1`，
  31 项：槽状态、IDENTIFY、PIO 单/多扇区读、只读保护、未知命令+软复位、空槽、
  RW 落盘、DMAC 读写与 bit15 清零、默认关闭反向对照）。
- **验收**：`ninja` 过；`check_phase1.py` 过；`parity_run.sh` A/B 35/35；
  `probe_cf.py` 31/31；`gate_all.sh` 增行至 **36 维**（结果见 `results/analysis/artifacts/gate_cf.log`）。
- 报告 `results/analysis/cf_model_integration.md`；README 已同步（环境变量、工具表、
  阶段表、关键逆向结论、36 维总入口）。

### 9.21 对照说明书修正 MENU 按钮：打开相机菜单根屏而非相册菜单（2026-12-20）

- **依据**：`D300_NT(Sc)04.pdf`（中文 D300 说明书）PDF p.50–54 / 印刷 p.24–28：
  MENU（G）显示相机菜单（6 选项卡：播放/拍摄/个人设定/设定/润饰/我的菜单），
  操作顺序为「MENU 显示菜单 → ▲/▼ 选菜单 → ▶ 定位 → ▲/▼ 选菜单项 → ▶ 显示选项 → OK」。
- **原问题**：`playlist`（未登录播放列表对话框）按 MENU 直接 `SCREEN 0x9F5B6C30`（播放/相册菜单），
  缺相机菜单选择一级且默认落到相册菜单。
- **修正**（`op_keymap_build.py` 生成 69 状态 / 739 绑定）：
  - 全局 MENU/RIGHT（含 playlist）→ `menuroot1`：固件真实相机菜单根屏 `0x9F5BF230`
    （再生メニュー / 撮影メニュー / カスタムメニュー / セットアップメニュー / 画像編集メニュー），
    默认高亮「撮影メニュー」；C+0x0C 光标 0..4 有效。
  - 根屏 OK/▶：0→menu0（再生 9 项）、1→shoot0..7（`0x9F5BFA50`，可见行置 8）、
    2→custom0..7（`0x9F5BF530`）、3→setup0..6（`0x9F5BF3C0`，可见行置 7）、
    4→retouch0；BACK/◀/MENU 回 playlist。
  - 列表 UP/DOWN 移动行高亮，BACK/◀ 回根屏，MENU 退出到 playlist。
- **实测指纹**（Web 控制台真实 VNC 画面）：menuroot1 `136,129/df714d85b669`；menuroot0
  `136,536/0a61dc5e0630`；menuroot2 `136,543/7c42a6f41c7f`；shoot0 `217,367/f6cadca3af2a`；
  custom0 `217,708/b9a5d393c030`；原 playlist/menu0/menu1/foldersel 指纹不变。
- **验收**：`test_live_cmd.py` 6/6；`live_ui_selftest.py` PASS（新流程）；`launcher_selftest.py`
  23/23；`gate_all.sh` 36 维（34 直接 PASS，2 项末尾进程计数受外部已有 VNC :1 会话影响）。报告 `results/analysis/menu_pdf_check.md`，截图
  `menu_pdf_root_shoot.png` / `menu_pdf_shoot_menu.png` / `menu_pdf_custom_menu.png`。

### 9.22 CF 模型 v2 更新（2026-12-20 11:20）

- **来源**：用户再次更新 `D300_qemu_cf_model.zip`（含 `d300_cf.c/.h`、`d300_ser50.c/.h`、
  `nikon_d300.c`，无 README）。合入时保留单卡槽口径注释，清理 `d300_cf.c` include 顺序。
- **变化**：
  - ATA taskfile：Memory 模式 `+0x2000..+0x2007` / `+0x200E`，I/O 模式别名
    `+0x0200..+0x0207` / `+0x020E`（`cf_norm_ata_off`）；旧 `+0x20..` 不再响应。
  - `+0x100` 状态默认 `0x2C`（原 `0x8C`）；CIS 模板长度字节修正 `0x15→0x16`。
  - `+0x103` 改 W1C：命令完成置 `0x04`，写清除；`+0x10A` bit0 使能 →
    `d300_ser50_post_event(ch)` 锁存 `0x6B000034` 并请求 `vec 0x2C`。
  - `d300_ser50.c/.h` 导出 `d300_ser50_post_event`；`nikon_d300.c` 在 `D300_CF=1`
    分支回调 `d300_cf_set_ser50(ser50)`。
- **验收**：`ninja -Werror` 编译通过；`probe_cf.py` 扩到 **37 项全 PASS**
  （新增 I/O 别名、W1CD 清零、`+0x10A`→SER50 事件字节=1/取走即清、日志断言）。
  说明：机器上仍运行用户 VNC `:1` 会话，`gate_all` 收尾全局 `pgrep` 相关两项会报残留，
  逻辑断言通过。

### 9.23 CF 模型 v3 更新 + call-after-step（2026-12-20 11:29）

- **来源**：`D300_qemu_cf_model(1).zip`（含 `d300_cf.c/.h`、`d300_ser50.*`、`nikon_d300.c`、
  `target/fr/{cpu.h,cpu.c,helper.c}`）。
- **选择性合入**：
  - `d300_cf.c`：DMAC 读完成状态改 `0x58`（DRDY|DSC|DRQ，`B3000112 @0x1A4320` 轮询）；
    新增 `+0x117` 写非 0 → `+0x103 |= 0x20`（bit5 DMA OK）、ATA 状态 `0x50`、
    SER50 事件 `ch`、并 `fr_request_irq(env, 0x3C + ch, 0x08)`（槽 0 `vec 0x3C`）。
  - `target/fr`：新增 `call-after-step` 属性，`fr_callprobe` 仅在 `insn_count >= call_after_step`
    后触发（默认 0）；`cpu.h` 字段 / `cpu.c` 属性 / `helper.c` 判定三处。
  - **未采用** zip 内旧版 `target/fr/helper.c` 全文（会删掉 live-cmd `ZERO`）；
    保留原 `ZERO` 并补 `check_phase1.py` 静态检查 `call-after-step` 与 `ZERO`。
  - 保留单卡槽口径注释与 `d300_cf.c` include 顺序。
- **验收**：`ninja -Werror` 通过；`check_phase1.py` 通过；`parity_run.sh` 35/35；
  `probe_cf.py` **43/43 PASS**（新增 `+0x117` bit5/状态 0x50/SER50 事件字节断言）。


### 9.24 CF 模型 v4 同步 + call2/call-seq（2026-12-20 23:32，`D300_github_sync_v2_bundle.zip`）

- **来源**：`D300_github_sync_v2_bundle.zip` 的 `D300-emulator-analysis/qemu-fr` 部分。
- **`d300_cf.c`**：新增异步 IRQ（`D300_CF_ASYNC` / `D300_CF_DELAY_US` 默认 50us）、
  写错误注入（`D300_CF_ERR_ON_WRITE=n`）；只读写命令直接 `ERR|ABRT`（`0x51`，`+0x103` bit0）；
  DMAC 完成置 `+0x02=0x2000`（bit13 TC OK，`0x1A4790`）；`0x0213` 写方向 `+0x08`=SDRAM 源、
  `+0x0C`=FIFO；写完成保持 DRQ 至 `+0x117`；`+0x117` 走统一 DMA 完成回调（成功 bit5 `0x20`，
  失败 bit0/`ERR`，SER50 事件 + `fr_request_irq(0x3C+ch, 8)`）。保留单卡槽注释与 include 顺序。
- **本仓库修正**：新 ATA 命令入口清 `last_dma_err`（否则写保护/注入失败后的 DMA 读在 `+0x117`
  被误判错误）。`probe_cf.py` 相应更新并扩到 **52 项全 PASS**。
- **`target/fr`**：`cpu.h/cpu.c/helper.c` 新增 `call2-target`、`call2-after-step`、`call-seq`
  （多步串行调用，`r0` 复用上次返回值）；仍**未整体覆盖**包内旧版 `helper.c`（缺 `ZERO`），
  保留 live-cmd `ZERO` 与 `call-after-step`；`check_phase1.py` 增 `call-seq` 检查。
- **验收**：`ninja -Werror` 通过；`check_phase1.py` 通过；`parity_run.sh` 35/35；
  `test_live_cmd.py` 6/6；`probe_cf.py` 52/52。

### 9.25 自然启动挂载 FAT32 CF 镜像完成 + 新探针（2026-12-21）

- **结果**：在 `7a574ad` 上以 `D300_CF=1 D300_CF_STATUS=0x2C D300_CF_CD_IRQ=1 D300_SER50_IRQ=1
  D300_DEV5C=1 D300_DISPATCH=1 D300_EXPEED=1 D300_EXPEED_PORTS=1 D300_TIMER_TICK=1（⚠ 见 §9.28：
  DEV5C/EXPEED/CF_CD_IRQ 后续 A/B 证明非必需，最小集不含它们）
  D300_TIMER_KICK=6 D300_TIMER_VEC=0x18 D300_TIMER_MS=2 D300_TIMER_MAX=800` 自然启动
  `B3000112.bin`，固件完成 `A:` 卷挂载：
  - `g_volumes[0]` = FAT32：`fs=3 spc=64 nfats=2 bps=512 eps=128 fatsec=1056
    totsec=8388608 fatstart=32 datastart=2144 fatents=131039`；`0x84A2=1`。
  - `D300_CF_RW=1`：48 条 ATA 命令（`0xEC`、`0x20` 读 MBR/VBR/FSInfo/根目录/FAT、`0x30` 写
    `NIKON001.DSC`/FAT1/FAT2/FSInfo/根目录/`DCIM`）；根目录生成 `NIKON001.DSC`（attr 0x22,
    clus 3, 512 B）与 `DCIM`（attr 0x10, clus 4），`DCIM` 含 `.`/`..`，FAT[2..4]=0x0FFFFFFF，
    FSInfo `free=0x1FFDB next=5`，`9F58D442=0xC0000000`；改动扇区 `2049/2080/3136/4192/4320`。
  - `D300_CF_RW=0`：卷表仍识别 FAT32，但 `0x30 LBA=4256` 被拒（`WRITE PROTECTED -> ERR/ABRT`），
    镜像零改动，`9F58D442=0x42000000`。
  - `D300_CF_STATUS=0x20` 负对照：`84A2=0`、卷表全 0、无 ATA 命令、`9F58D442=0x80000000`；
    确认 `0x001A36DA` 以 `(status & 0x0C)==0x0C` 判卡在位（0x2C 才放行）。
- **新工具**：`qemu-fr/tools/probe_natural_fat32.py`（自建 4 GiB 稀疏 FAT32 镜像，gdbstub
  tick #800 停止取快照）三组 A/B/C 共 **36 项断言全 PASS**。
- **gate_all**：新增第 37 维「自然启动 FAT32 挂载」；文档 `docs/natural-boot-cf-trace.md §7`。


### 9.26 64 GB FAT32 端到端验证（B3000112 vs 原版 B3000111）（2026-12-21）

- `probe_natural_fat32.py` 增加 `GEOM64` 零填充 64 GB 稀疏镜像（tot_sec=125,056,862，FATSz32=15263，根目录 LBA 32606，DCIM 32734，FAT2 17343）及原版 `data/B3000111.bin` 对照：
  - 4 GB padded：B3000112 `free16=0x0FFED800`；B3000111 `0x107ED800`（多算 0x800000 个 16B 单位 = 32 个 padding FAT 扇区 = 128 MiB）。
  - 64 GB：B3000112 挂载成功、493 条 ATA 命令、`free16=0x3FFFFFFF`（16 GiB 钳位）、`9F58D442=0xC0000002`、`DCIM`/`NIKON001.DSC` 落地、FSInfo `free=1,953,533`；B3000111 `free16=0xEE77E800`（有符号 -294,131,712，`FULL` 根因）、`9F58D442=0xC0000000`。
- 断言 36 → **52 项全 PASS**；文档 `docs/natural-boot-cf-trace.md §7.5`。


### 9.27 已初始化 FAT32 卡幂等挂载（2026-12-21）

- `probe_natural_fat32.py` 新增 G 组：预置 `NIKON001.DSC` / `DCIM/100NCD30` / `DSC_0001.JPG`
  的 4 GB FAT32 镜像在自然启动 800 tick 下挂载：只读扫描目录 4192→4320→4384、不读文件簇 4448、
  零写命令（镜像不变）；`free16=0x0FFEC800`（131,033 空闲簇 × 2048；空卡 0x0FFED800）。
- 断言 52 → **59 项全 PASS**；文档 `docs/natural-boot-cf-trace.md §7.6`。


### 9.28 自查“射箭画靶子”：开关必要性 A/B 与两处文档撤回（2026-12-21）

- **撤回 1**：trace doc §7.1 初版写“`D300_DEV5C=1` 必须开启 / 否则 tid=17 发不出挂载请求”。
  实测逐项关闭：`D300_DEV5C=0` 仍完成 48 条 ATA + 10 次 DMA 写 + 完整挂载；`D300_EXPEED=0`、
  `D300_CF_CD_IRQ=0` 同样不影响。已把探针改为**最小必需开关**（CF + 0x2C + SER50_IRQ +
  DISPATCH + TIMER_TICK 测试桩），并新增 H 组验证关 `D300_DISPATCH` / `D300_SER50_IRQ` 必须失败。
  （⚠ 见 §9.29：`0x2C`/`KICK`/`VEC`/`MS` 实为默认值或加速项，已在探针中移除最小集。）
- **撤回 2**：trace doc §2.2 曾把 `0x001A36DA` 返回值 1 解释为“无卡”、0x20 才“有卡”。
  反汇编 `0x001A36EC..F6` 确认：bits[3:2]==3 → 返回 `1<<ch`，否则 0；`0x0015CB76` 调用点用
  `bne` 对非 0 放行。自然启动 A/B：0x2C(return 1) 完整挂载、0x20(return 0) 无挂载（84A2=0、
  0 条 ATA、卷表全 0）。不同调用点极性可不同，已改写 §2.2 并标注早期误读。
- **回归数值均有独立算式/反向对照**：free16 三个值可由簇数公式复算，4 GB padded 差值精确等于
  32 个 padding FAT 扇区；64 GB 原版负数 vs 补丁 0x3FFFFFFF 已双固件对照。
- 证据边界：`D300_TIMER_TICK` 是测试桩，仿真结论不代表真机；800 tick 为回归窗口。
- `probe_natural_fat32.py` 断言 59 → **62 项全 PASS**；`gate_all` 37 维全绿。


### 9.29 第二轮“射箭画靶子”自查：84A2 语义、残余冗余开关、幂等逐字节（2026-12-21）

- **修正 `0x84A2` 误称**：它唯一置 1 点 `0x15CBB2` 在卡识别函数 `0x15CB52` 内、早于 `A:` 卷挂载。
  A/B 反例：关 `D300_SER50_IRQ` 时 `84A2=1` 但 `fs=0`、仅 2 条 ATA、无写盘；无定时器 tick 时
  `84A2=1` 但 `fs=0`、0 ATA。探针标签改为“卡检测早期标志”，新增 **H4** 固化反例；
  挂载完成改以 `g_volumes[0].fs=3` + 根目录/FAT/FSInfo 落盘为准。
- **继续裁剪最小开关集**：最小配置下省略 `D300_CF_STATUS`(默认 0x2C)、`D300_TIMER_KICK`(默认 0)、
  `D300_TIMER_VEC`(默认 0x18)、`D300_TIMER_MS`(默认 5) 或显式 `KICK=0` 均仍 48 ATA / 10 DMA 写 /
  完整挂载；探针移除 KICK/VEC/显式 STATUS，`TIMER_MS=2` 仅作加速；`STATUS=0x20` 仅负对照传入。
- **F2 说明修正**（B 组并未断言 free16）；**G 幂等新增逐字节证据**：运行前后镜像前 5000 扇区
  SHA-256 一致（`340cf66a4eb6…`，G8），与日志互证。
- 更新 §7.4 陈旧计数为 A–H 共 **64 项全 PASS**；最小配置 A/B：关 DISPATCH → 84A2=0/fs=0/0 ATA；
  关 SER50 → 84A2=1/fs=0/2 ATA（`EC`+`20 LBA0`）；关 DEV5C/EXPEED/CD_IRQ → 仍完整挂载。
- 证据边界补充：关闭 `D300_TIMER_TICK` 实测 `cur_tcb=0x6800060c`（idle tid=29）、`ready=0`、
  0 ATA/0 DMA，确认 tick 为仿真测试桩。


### 9.30 全仓“射箭画靶子”审计（2026-12-21）：gate 退出码、共模 Oracle、菜单机制边界

- **`gate_all.sh` 此前永远退出 0**：`run()` 只取 `tail -2` 打印、不检查子命令退出码，所以
  `GATE_RC=0` 只代表脚本自己跑完，不代表 37 维通过（此前“全绿”靠人工 grep FAIL）。
  现改为捕获每条命令 rc 与 `^FAIL`/`^[FAIL]` 输出，失败计数并打印
  `GATE_SUMMARY: N 维中 P 通过，S SKIP，F 失败`，有失败时 `exit 1`；多上下文缺夹具记为
  `SKIP` 单独计数。
- **Oracle 与 QEMU 共模点被当成独立微差分证据**：
  - `emu/frbox/dev_prio.py` 的 `PrioEncoder` 在 2026-12-16 为对齐 QEMU 把 `last_out` 改 32、
    `read` 改为按当前位图实时编码；`disp_regs_diff.py` 的 `partial byte live encode` 与
    `reset values`(r3=32) 两组因此是**共模契约**，不是独立 Oracle 证据。现以 `*` 标记、
    输出分开计数（独立期望 11/11 + 共模契约 2/2）；`device-acceptance.md` §5.5 同步注明，
    固件只观测到“先写位图再读 0x3FC”，复位读值未被固件路径证实。
  - `emu/frbox/dev_serial.py` SSR 复位 0x20→0x00 为对齐 QEMU 默认；`probe_vec1b.sh` 的
    C/D 是共模契约，不是 0x60 复位真值的独立裁定（A/B 的 QEMU 设备开关仍是因果对照）；
    header 已改写证据边界。
- **`probe_natural_fat32.py`**：找不到 `BIOS111` 原版对照固件时不再静默跳过 E/F 组
  （`return 2`，断言数不会悄悄缩水）；D6 的 0xC0000002 不再称“大容量卷标志”（只记相对
  4G 多 bit1、语义未定）；E2 注明 FULL 根因对应 D700 分析 §9。另核对 `B3000112` 与
  `B3000111` 仅差 246 B（同一 7MB 基线的受控补丁对照）。
- **探针说明与代码对齐**：`probe_dual60.sh` header D 原写“日志只在开器件时出现”，
  实际断言是 `+0x100` 读回等于所设 STATUS，已改准确；`test_d300_cam_qmp.py` 缺
  QEMU/BIOS 由“SKIP 且 return 0”改为 `FAIL + return 2`，避免闸门假绿。
- **菜单操作机制边界**：`SCREEN` 伪命令通过写固件上下文/光标/重绘标志并清帧缓冲来切屏，
  画面由固件真实绘制函数生成，但**不是物理按键事件注入**；README/`op_keymap_build.py`
  docstring/`menu_pdf_check.md` 已写明，避免把“真实画面”误读为“真实输入链路”。
- **仍属共模/仿真边界（未改，如实列出）**：`35/35` 的 Oracle 基准对若干两侧同修的指令语义
  不独立（以 `oracle_sem_test.py` 手册定向为独立证据）；黄金快照是回归刻度；`evtat-set`、
  `D300_TICK_INJECT`/`D300_TEST_*` 等注入与 `D300_TIMER_TICK` 定时器为测试桩；`0x60`/`0x3FC` 复位真值未由真机
  或固件路径证实；设备模型验收依赖模型约定处均以“共模契约”处理。


### 9.31 固件升级全流程 QEMU 模型与回归（2026-12-21）

- **前置检查定位**：`0x0017A71A` 6 项条件中自然启动挂载后仅 `u8[0x9F58D442] & 0x20`（bit5）
  不满足；探针 OR 0x20 后 `0x17A60E=1`、`0x9F59F8B8=1`、路径 `A:////B3000112.BIN`。
- **新增模型（全部默认关闭）**：`d300_flash.c/.h`（7MB SST39VF 命令+mmap 持久化，仅经
  `target/fr` `fr_do_st` 写后钩子生效）、`d300_fwpeer.c/.h`（握手对端定时器）、`D300_FW_STAGE`
  8MiB@0x80000000、`D300_FW_DEV`（SER50 0x104 bit6 跟随 0x7000000A bit4）、
  `D300_EXPEED_BUS_OTHER`（+0x0A 位锁存）、`D300_EXPEED`。
- **关键硬件语义**：升级例程开头 `sys_loc_cpu` 置 ILM=0x10，测试节拍须用 `D300_TIMER_LVL=0x12`
  且 `D300_TIMER_MAX=800`；否则擦除含 TBR 向量表的 `0xE0000..0xEFFFF` 后仍会被 lvl=8 节拍打断跑飞。
- **新探针 `tools/probe_fw_update_full.py`（12/12 PASS）**：修改版固件（Ver.1.13 + CRC 重算）升级到
  `D300_FLASH_IMG` 后与源逐字节一致，PC 停在 SDRAM `0x9F58BF88` 终端自旋，新镜像 `-bios` 可启动；
  新增 `D300_FLASH_BOOT=1`：不传 `-bios` 由 flash 模型装入持久化镜像，复位 PC 等于镜像
  `0xEFFFC` 向量 `0x40000`、版本读回 `Ver.1.13`。`d300_flash.c` 注册复位处理清命令态并复原 shadow。
- **FR CPU 接入 `system_reset`**：`target/fr/cpu.c` 参考 i386/s390 注册 legacy
  `fr_cpu_machine_reset_cb -> cpu_reset()`；此前 QEMU 只复位 sysbus 树，CPU 挂在 machine 下，
  monitor `system_reset` 后 PC/寄存器不归零。新增 `D300_COLD_RESET=1`：复位时清 8 块 RAM
  （flash shadow 保留），同进程 `system_reset` 后从 `Ver.1.13` 新镜像重启到 `0x407dc`。
- **gate**：新增「固件升级全流程」「复位 CPU/冷复位」「设备复位清理」「UI266 菜单入口」维
  （`probe_reset_cpu.py` 16/16、`probe_reset_devices.py` 26/26、`probe_ui266_entry.py` 102/102、
  `probe_flash_model.py` 25/25），**42 维全绿**；原 `probe_fw_update.py` 8/8 与
  `probe_fw_update_inject.py` 9/9 回归通过。
- **设备复位审计落地（2026-12-22）**：`d300_cf_reset` 取消挂起的 cmd/dma 定时器并清 `last_dma_err/write_cmd_count/xfer_lba/buf`；`fr_cpu_reset_hold` 清 `inject_armed/call_count/call_seq_idx/poke_count` 并调用 `fr_helpers_reset()` 清 evtat/evt2/alt 相位/logw/dumpmem/live_cmd 节流态（保留配置解析缓存）；`expeed_reset` 清 `bus_other` 并纳入 reset dirty 判定；`d300_fwpeer` 增复位回调；`D300_DUAL60_RAM` 改走 `d300_map_ram` 纳入冷复位。独立探针 `probe_reset_cpu.py` 16/16、`probe_reset_devices.py` 26/26 PASS；详见 `results/analysis/device_reset_audit.md`。
- **D442 bit5 复核（2026-12-22）**：`0x1266EA`→`0x9F69CF48`、`0x12D52C`→`0x9F58C61C`，均非 D442；菜单回调入口实为 `0x21C1D8`（屏幕方法表 idx266 `+4`，外壳 `0x1FB206` 调用）；`probe_ui266_entry.py` 78/78 PASS 验证入口链、`DEBB` bit5 置位、忠实配置 cond1 先阻断与隔离轮 D442 bit5 单独阻断 cond5；D442 bit5 自然置位者仍未定位，详见 `results/analysis/d442_bit5_entry_analysis.md`。
- **边界**：未走 `0x21C1F6` 菜单 UI / 未在 UI 任务上下文跑 `0x17AC50`（注入 tid1 下调用
  `0x1203CC` 会触发 UI/信号量并造成双升级流交错，实测改调 `0x17AC50` 停在 `0x9F58C2D6` 且
  flash 写点 `0x9F58BC3E/0x9F58C1DE` 交错，故探针按状态 1 成功路径顺序直接调用
  `0x17A60E→0x17AE04→0x125A42→0x17AE82→0x14E614`）；bit5 未定位自然置位点；对端替身不是真
  A-CPU/EXPEED；flash 模型为无延迟命令子集；冷复位是清 RAM+读 flash 向量的板级模型，
  不等于真机 Mask Boot ROM 上电。详见 `docs/cf-fw-update-chain.md §6`。


### 9.32 多智能体第三轮：Flash 时序/命令、固件版本屏键图、D442 bit5 深挖（2026-12-22）

- **Flash 模型扩展（默认关）**：`d300_flash.c/.h` 新增 4KB 块擦除 0x50、整片擦除 0x60/0x10、字节编程 0xB0、
  状态读 0x70（DQ7 忙/就绪）、未解密写不污染 RAM；`D300_FLASH_TIMING=1` 虚拟时钟忙窗口
  （`D300_FLASH_ERASE_US=1000` / `D300_FLASH_PROG_US=10` 默认，0 同步），`D300_FLASH_PROTECT=<start>:<size>|1`
  写保护，`D300_FLASH_STATS=1` 复位统计行；CFI 0x98 未实现（不伪造表项）。新探针
  `tools/probe_flash_model.py` 25/25 PASS；`probe_fw_update_full.py` 12/12 回归（含忙时序
  `PROG_US=0` 全流程）。
- **固件版本屏键图**：`op_keymap_build.py` / `op_keymap.json` 从 69 状态/739 绑定扩为 **71 状态 / 768 绑定**：
  `setup0..6` 额外 `PAGEDOWN → setupver`（Setup 第 20 行 ファームウェアバージョン，0-based row 20），
  `OK → firmware`（`SCREEN 0x9F5BCF60` 屏幕 266），既有状态命令与指纹不变；`live_ui_selftest.py`
  新增 Setup→版本行→屏幕 266 走查并记录指纹（`setup0 05feee11432d`、`setupver ffd99af91e10`、
  `firmware e3eb680546fe` / 24515 B）。仍为显示层模拟，不是物理按键扫描。
- **UI266 探针扩展**：`probe_ui266_entry.py` 78→**102/102 PASS**，新增 step `0x21C224` 渲染断言
  （FB0 非零 25,818 / 白像素 2,391）与自然 800 tick + 屏幕 266 同配置复测（cond1..4 通过、
  `0x17A772` 失败分支、cond6 未求值，cond5 唯一失败；零 `0x17B52E`/升级 ATA）。
- **D442 bit5 追查**：新报告 `results/analysis/d442_bit5_dynamic_hunt.md` 定位直接置位/清除点
  （`0x15CA04`/`0x15CE38`/`0x15CD3A`，清 `0x15CA08`/`0x15CE3C`/`0x15CD44`/`0x15CBAE`），
  上游唯一开关 `u8[0x843E]`（静态写者 `0x1A1CD8` 需事件 0x22）；自然基线走 `0x15CE3C` 清位，
  36 组配置/15M 步/71 状态菜单遍历均无 bit5 置位；反事实 `0x843E=1` 使 `0x15CE38` 将
  `0x40→0x60`。自然置位仍未发生，仍保留探针 OR 0x20 的注入替身标注。
- **gate**：新增「Flash 模型命令/时序」维，**42 维全绿**；`test_live_cmd` 6/6、`live_ui_selftest` PASS。


### 9.33 A-CPU v4 外设/故障注入补丁（2026-12-22）

- 应用外部补丁 `d300-emulator-fc75b1f-acpu-v4.patch`（基于 `fc75b1f`）：
  - `nikon_d300.c`：`D300_A_ADC`（0x174）、`D300_A_CLZ`（0x3F4/0x3FC）、`D300_A_AF`（0xAF）、
    `D300_A_UART`/`D300_A_UART1`（可选 AF_UNIX socket 收发与 UART1 FIFO RX IRQ vec 0x23 lvl 1）、
    `D300_A_TICK`（A 段周期中断替身）全部默认关闭；`d300_a_init` 改为保留 `cpu` 以挂接 UART1 IRQ/TICK。
  - `d300_cf.c`：新增 `D300_CF_ERR_ON_READ=<n>` 第 n 次读命令注入 ERR/ABRT（0x51）+ 清 DMAC +
    `+0x103` 错误位，下次读恢复；`d300_cf_reset` 补清 `read_cmd_count=0`。
  - `d300_flash.c`：新增 `D300_FLASH_ERASE_FAIL_AT=<n>`、`D300_FLASH_PROG_FAIL_AT=<n>`（第 n 次静默失败）、
    `D300_FLASH_POWEROFF_AT_ERASE=<n>`（擦除前 msync 后 `_exit(42)` 模拟掉电）。
  - `parity_run.sh`：`QEMU` 路径支持 `D300_QEMU` 覆盖。
- 验证：WSL 重建通过；A 段 ADC/CLZ/AF/UART 冒烟 11/11 PASS；`gate_all.sh` **42 维 42 通过，
  0 SKIP，0 失败，`GATE_RC=0`**（所有新开关默认关闭，既有基线不变）。


### 9.34 A-CPU v9 bundle：UART3/vec 0x24、UART 布局修正与双 CPU 桥接（2026-12-22）

- 应用 `d300-emulator-fc75b1f-acpu-v9-bundle.zip`（基于 `fc75b1f` 的增量，落在 `89fb635`
  之上并保留 `d300_cf_reset` 的 `read_cmd_count=0`）：
  - UART0 改为 `0x60..67` / DR 偏移 `+7`（8 字节窗口）；UART1/3 写 IRQ 触发/清零与阈值重装细节修正。
  - 新增 `D300_A_UART3=1`（`0x90..97`，TDRE 常 1、BGR `0x0031`、ISR `0x3F078=0x000AD28E`）与
    `D300_A_UART3_IRQ=1`（FIFO RX 逐字节 vec `0x24` lvl 1；初始注入 `04 00 00 FB` 4 次 IRQ）。
  - 新增工具：`d300_ab_bridge.py`（双 CPU 双进程 + AF_UNIX 帧总线桥接骨架）、
    `probe_acpu_uarts.py`（7/7 PASS）、`probe_fw_update_faults.py`（5/5 PASS：忙时序完整升级、
    擦除中断电 exit 42、单字写失败 diff 2B、首扇区擦除失败、CF 读错误 #3 不崩溃）。
  - `gate_all.sh` 增加「A-CPU UART 模型」「升级故障/掉电注入」「A/B 双 CPU 桥接」三维，
    总计 **45 维全绿**；`probe_fw_update_full.py` 12/12、`probe_flash_model.py` 25/25 回归通过。


### 9.35 多智能体第四轮：Flash 读后钩子/DQ6、D442 自然链、A-CPU 复位与升级负路径（2026-12-22）

- **Flash 读后钩子**：`target/fr` 新增 `fr_flash_load_cb` 与 `HELPER(fr_flash_load)`，仅当 translate 期
  回调非空才生成 helper（默认关闭不改变 35/35 TCG）；`d300_flash.c` 统计 `busy_polls`（`busy done ... polls=N`）、
  忙时写告警 `WARNING store while busy`、`D300_FLASH_DQ6=1` 忙时 base 读 DQ7=0/DQ6 `0x00/0x40` 翻转。
  `probe_flash_model.py` 25→**28/28 PASS**；`probe_fw_update_faults.py` 5/5（首项 `max_polls=154`）；
  `probe_fw_update_full.py` 12/12；`insn_diff` 2624/2624。
- **D442 bit5 自然链**：纠正 `0x9F5A36DC` 为 CF Attribute Memory CIS tuple 暂存区（非事件队列），
  tuple `0x22=CISTPL_FUNCE`，实测条件 `data0==2 && (data1&4)!=0`；新探针
  `probe_d442_event22_chain.py` **28/28 PASS**：CF 属性内存注入 `22 02 02 04 FF 00` → 固件自然
  `0x1A1B08→0x1A1C16→0x1A1CD8` 写 `0x843E=1` → 卡检 `0x15CD2C/0x15CD3A` 置 `D442 bit5`
  (`0x42→0x62→0xE0`) → 屏幕266 `0x17A71A=1`（cond5 通过）。报告 `results/analysis/d442_event22_chain.md`。
- **A-CPU 复位生命周期**：`nikon_d300.c` 为 `D300_A_TICK`/UART 定时器注册 `d300_a_reset`（timer_del +
  `fr_cancel_irq` + FIFO/寄存器复位 + 重新武装），`D300_COLD_RESET=1` 也清 d300-a 2 块 RAM；
  新探针 `probe_acpu_reset.py` **27/27 PASS**；`probe_acpu_uarts.py` 7/7、bridge PASS。
- **升级负路径**：新探针 `probe_fw_update_negative.py` **80/80 PASS**（缺文件/小写/坏大小/坏签名/
  坏 CRC `0x125A42=0x879d`/预检失败全零擦写 diff=0）；发现 `B3000111.BIN` 可被通配接受与
  `Ver.9.99 ` 重算 CRC 可通过（降级/无语义版本校验边界）。报告 `results/analysis/fw_update_negative_paths.md`。
- **gate**：新增「A-CPU 复位生命周期」「D442 事件22自然链」「固件升级负路径」3 维，**48 维全绿**。


### 9.36 多智能体第五轮：CFI/DQ5、CIS22 模型、按键输入线、整体 0x17AC50（2026-12-22）

- **Flash CFI/DQ5**：`d300_flash.c` 新增 `0x98` CFI Query（DS20005008B Table 7/8/9：QRY、
  2^23=8MiB、2048×4KB + 128×64KB、镜像模型 ID `0x00BF/0x234A`；经读后钩子按偏移返回表字节，
  不污染 shadow/mmap；`0xF0`/`0x90`/`0x70` 退出）与 DQ5=0x20 失败锁存（失败注入后 `0x70`/
  base 读回 `0xA0`；`0x50`/`0xF0`/新命令/`flash_reset` 清错）。`probe_flash_model.py` 28→**48/48**；
  `probe_fw_update_faults.py` 5/5、`probe_fw_update_full.py` 12/12。
- **CF CIS22**：`d300_cf.c` 新增默认关 `D300_CF_CIS22=1`，在 `cf_build_cis()` 的 `0x60001072`
  放 `22 02 02 04 FF 00` + 新 END；`probe_d442_event22_chain.py` 改为模型提供 tuple（保留
  默认关/坏 payload 负对照）仍 **28/28**；`probe_cf.py` 52/52、`probe_ui266_entry.py` 102/102。
  规范依据 SanDisk CF 手册/`csx_Parse_CISTPL_FUNCE(9F)`；真机卡是否含该 tuple 未硬件确认。
- **物理按键输入线**：`d300_key.c/.h`（`D300_KEY=1`，7 根输入线 + 2 位 mode2 + 测试台控制口）、
  `meson.build`/`nikon_d300.c` 接入；`probe_key_matrix.py` **23/23**（`DEE1`/`DEA4` 由
  `0x137BE2`/`0x138A2C` 生成，watch 证明固件写入），报告 `results/analysis/key_scan_matrix.md`。
- **整体 `0x17AC50`**：`probe_fw_update_ac50.py` **22/22**，报告 `fw_update_ac50_context.md`：真实
  UI 任务 7 上下文整体跑通，纠正旧"0x1203CC 是 UI/PTP 并发流"误判，定位上 1MB 记录区 flash
  (`0x740000..0x840000`) 无模型为无替身运行的最后阻塞。
- **gate**：新增「物理按键输入线」「整体0x17AC50任务上下文」2 维，**50 维全绿**。


### 9.37 整颗 8MB flash 模型：上 1MB 记录区缺口关闭，无替身整体 0x17AC50（2026-12-22）

- **模型**：`d300_flash.c/.h` 窗口 7MB→**整颗 8MB**（`0x40000..0x840000`），上 1MB 记录区
  `0x740000..0x840000` 与低 7MB 共享同一命令状态机（ID/CFI/扇区/块/整片擦除/半字/字节编程/
  状态读/写保护/忙时序/故障注入/统计）；`nikon_d300.c` `D300B_FLASH_FULL_SIZE=0x800000`、
  `D300_FLASH_BOOT` 尺寸校验 8MB、flash 存在时不再映射只读 0xFF 上界区；`D300_FLASH_PROTECT=1`
  末扇区迁至 `0x83F000`；`D300_FLASH_IMG` 8MB，旧 7MB 镜像在 `d300_flash_attach` 自动迁移
  （补 1MB 0xFF，日志 `FR-FLASH: 旧 7MB 镜像已迁移为 8MB`）。
- **探针**：`probe_flash_model.py` 48→**54/54**（新增 I 上 1MB 记录区 5 项：擦/写/芯片末扇区/
  状态读/持久化与低 7MB 不变；J 旧 7MB 镜像迁移 1 项）；`probe_fw_update_full.py` 12/12
  （8MB 镜像低 7MB 逐字节等于修改版源、上 1MB 全 0xFF；`-bios` 重启用低 7MB，`D300_FLASH_BOOT`
  用整 8MB）；`probe_fw_update_faults.py` 5/5（8MB 镜像断言）；`probe_fw_update_ac50.py`
  22→**27/27**，删除全部 ROM 替身（`0x14E5F0/0x14E602` 不再改写）与基线缺口轮：断言包装函数
  机器码与原版一致、命中 `0x17AC50` 1 次、PC 停 `0x9F58BF88`、任务 7 TCB/SP 不变、8MB 镜像
  低 7MB 等于修改版源、上 1MB 记录块 A/B（偏移 `0x700000/0x710000`，各 `0x5E44` 字节、24100
  非 0xFF、末尾 `aa550001`/`aa550002`）与 24 字节索引表（flash `0x760000/0x770000`;镜像
  `0x720000/0x730000`）、存储点 PC/命令序列（24 条存储头、16 条擦除日志、编程日志与
  `0x13447A` 65536 计数）、以及 `D300_FLASH_BOOT=1` 从该 8MB 镜像冷启动读回 `Ver.1.13`/记录区。
- **文档**：`README.md`（机器/ROM 行、阶段状态、`D300_FLASH` 环境变量、工具行）、
  `docs/cf-fw-update-chain.md`（§6.3/§6.4/§6.5 措辞、§6.7 更新、新增 §6.8）、
  `results/analysis/fw_update_ac50_context.md`（文首更新注 + §5.2/§6 标注，历史正文保留）。
- **gate**：仍 50 维（未增维），全量 `gate_all.sh` 复核通过。
- **剩余边界**：`vec 0x25` 显示完成事件（`0x21CB2C`/`0x248D66` → `0x17AC50` 自然入口）、
  真实 CF 卡 CIS 硬件确认、完整按键矩阵、DQ2/DQ3/坏块与真实擦写时延。


### 9.38 多智能体轮：Flash DQ2/DQ3/坏块/时序 profile、完整按键矩阵、vec 0x25/0x27 自然入口（2026-12-22）

- **Flash（默认关，`results/analysis/flash_dq2_dq3_badblock.md`）**：`D300_FLASH_DQ2=1`（需
  `D300_FLASH_TIMING=1`；擦除忙 base/状态读 DQ2 `0x00/0x04`，编程忙 DQ2=0；配 DQ6 擦 `0x00/0x44`、
  编程 `0x00/0x40`）、`D300_FLASH_DQ3=1` + `D300_FLASH_DQ3_US`（默认 50us，4K `0x30` 扇区擦除
  计时窗内 0 窗后 1，块/整片擦 1，编程 0，仅 base..base+3 可见）、
  `D300_FLASH_BAD_BLOCKS=<start:size[,...]>`（相对 base，最多 16 段；相交擦写失败锁存 DQ5=`0xA0`
  且不改 shadow/镜像；整片擦除遇坏块整体失败）、分项时长 `D300_FLASH_SECTOR_ERASE_US`/
  `BLOCK`/`CHIP`、`D300_FLASH_TIMING_PROFILE=datasheet`（SST39VF6401B/6402B DS20005008B/C
  典型值 4K/64K=18ms、整片=40ms、字编程=7us）、`D300_FLASH_BLOCK64K=1`（`0x50` 擦 64KB 对齐块，
  默认仍 4KB 扩展）。固件只核对高 16 位厂商 ID `0x00BF`，真实芯片型号未确认；DQ5/`0x50` 仍为
  模型扩展。`probe_flash_model.py` 54→**76/76**（+K1-K6 DQ2/DQ6、L1-L3 DQ3、M1-M7 坏块/统计、
  N1-N6 profile/时长/BLOCK64K/负对照）；`probe_fw_update_full.py` 12/12、
  `probe_fw_update_faults.py` 5/5、`probe_fw_update_negative.py` 80/80 保持通过。
- **完整按键矩阵（默认关，`results/analysis/key_matrix_full.md`）**：键码表 `0x9F5AF810` 来源闭合
  到 ROM `0x26F56C`（boot `0x403C2` 复制 ROM `0x26F534..0x28117C` 长度 `0x11C48` →
  RAM `0x9F5AF7D8..0x9F5C1420`，+0x38 即表）。7 根低有效输入线（port `0x70000008` bits
  15,9,8,7,6,5,4，掩码 `0x83F0`）→ `0x137BE2` `DEE1=(keys<<1)&0xFE`；`0x138A2C` 打包 `DEA4`
  字节 `[DEE1, T', FP2, state[8]&0xE0]`，默认事件字 `DEE1<<24`；单帧比较 `DEE0/DEE1`、镜像
  `D44A`；mode2 `0x7000000C` bits7:6 三采样去抖（ROM `0x1C0244` `{0,2,1,3}` →
  `0x9F58D452` bits1:0），不影响 `DEA4`。模型控制口 `0x70000020` 增 `+4..+7` 回读。
  `probe_key_matrix.py` 23→**84/84**（~66s；保留原 23 项，新增 61 项逐线位/mode2/多键/键码表
  逐项对照/控制口回读）。仅 `keys` bit1（`0x02`→`DEE1 0x04`→事件 `0x04000000`）有 OK/确认/动作
  证据；其余物理键名与 mode2 语义标“未定”，未做物理按键到菜单屏导航断言。
- **vec 0x25/0x27 完成事件自然入口（默认关，`results/analysis/ac50_vec25_natural_entry.md`）**：
  `D300_DISP_DONE_IRQ=1` 时 `d300_lcd.c` 建显示块 `0x40060000`（+0x80 命令 `0x4600/0x4700/0x4780`
  触发完成，u16 状态 +0x32 bits 0x20/0x08/0x04，ISR W1C；+0x180 命令 `0x4000/0x4004` → 状态
  0x04）与 DMA 块 `0x40020000`/`0x40021000`（状态 `0x40021FFE` bit 0x8000），经 `fr_request_irq`
  真实投递 vec `0x25`（TBR=0xEFC00 反向槽 `0xEFF68` → ISR `0x042AD2` `set_flg(4,0x20000000)`）
  与 vec `0x27`（槽 `0xEFF60` → ISR `0x042C9E` `set_flg(4,0x80000)`）；默认 lvl `0x17`，
  `D300_DISP_DONE_VEC/_LVL`、`D300_DISP_DMA_VEC/_LVL`、`D300_DISP_DONE_LOG` 可调；与
  `D300_LCD`/`D300_EXPEED_TRACE` 互斥（重叠即报错退出）；FR 未建模 ICR，设备按向量号+等级
  显式投递（此前误判 vec 0x23/lvl 0x16 已纠正）。`probe_ac50_vec25.py` **33/33**：16 次显示 kick
  →16 次 vec25 受理→16 次 W1C，12 次 DMA kick→12 次 vec27 受理→12 次应答；`0x042AD2`/
  `0x042C9E`/`0x1333AC`/`0x161802`/`0x146710`/`0x21CB2C`/`0x1203CC`/`0x14E614`/`0x17AC50` 命中，
  UI 回调自然跑完整条绘制/DMA 链并 call `0x17AC50`，停 `0x9F58BF88`，8MB 镜像低 7MB 等于修改版
  且记录区/索引表落盘、ROM 未改、任务 7 TCB/SP 保持；默认关仍阻塞 `wai_flg(4,0x20000000)` 且
  镜像原版。边界：零延迟完成是模型假设；屏幕 261（`0x248D66`）路径未单独跑；其余 DMA 通道未建模。
- **合并后主构建复核**：`probe_ac50_vec25.py` 33/33、`probe_fw_update_ac50.py` 27/27、
  `probe_ui266_entry.py` PASS、`probe_key_matrix.py` 84/84、`probe_cf.py` 52/52、
  `probe_flash_model.py` 76/76、`probe_fw_update_full.py` 12/12、`probe_fw_update_faults.py` 5/5、
  `probe_fw_update_negative.py` 80/80。
- **gate/docs**：`gate_all.sh` 新增第 51 维「0x17AC50自然入口(vec25)」（51 维）；README 最新进展/
  环境表/工具表计数、`docs/cf-fw-update-chain.md` §6.3/§6.4/§6.5/§6.9、`realos-dispatch.md` §157
  同步；`key_scan_matrix.md` §5 加新报告指针。
- **剩余边界**：真实 D300 CF 卡 CIS 硬件确认（本地无法做）、未证实物理键名/mode2 语义与物理按键
  到菜单屏的导航、屏幕 261 路径、其余 DMA 通道、显示完成零延迟假设、真实硅芯片型号确认。

## 9.39 显示/DMA 完成延迟、vec 0x27 辅助 DMA 通道、屏 261 路径与 Spansion profile（2026-12-22）

> 详细报告：`results/analysis/vec25_delay_aux_screen261.md`、`results/analysis/spansion_flash_alignment.md`；
> 日志与逐项断言见对应探针输出（本轮探针均为全 PASS）。

- **屏 261 回调 `0x248D66` 自然入口（`probe_ac50_screen261.py` 29/29）**：屏 261 上下文
  `C=0x9F5BDA50`（row0 指针 `0x9F5BDA70`），任务 7 真实栈帧进入回调；回调自发的 16 次显示命令/
  12 次 DMA 命令被真实 vec25/vec27 ISR 应答，`0x248E20→0x1616F0` 绘制、`0x14CD16/0x14CD54→0x146710`
  DMA 正常；`0x248E06 ldi #0x17AC50; 0x248E0C call r12` 自然 call `0x17AC50` → `0x1203CC` 记录区落盘
  → `0x14E614` 主升级 → 停 `0x9F58BF88`（阶段 2 约 2.26s），8MB 镜像低 7MB=修改版、记录块 A/B 各 24100B、
  ROM 未改、任务 7 TCB/SP 保持；默认关对照仍阻塞 `wai_flg(4,0x20000000)`、镜像原版。
- **完成延迟（默认 0 = 原零延迟，`probe_vec25_delay_dma.py` 56/56）**：`D300_DISP_DONE_DELAY_US` /
  `D300_DISP_DMA_DELAY_US` 用 `QEMU_CLOCK_VIRTUAL` 定时器把完成位+`fr_request_irq` 推迟到到期时刻；
  忙中重写命令累加 pending 并重装、写 0 停机撤销 pending、`d300_dispdone_reset` 取消两定时器并清状态。
  实测：500us/100us 整链仍自然到 `0x9F58BF88`；500us 等待链证明固件先进入 `wai_flg`（`0x13341E`）再被
  延迟 ISR 唤醒、每条命令都在上一条完成后发出；0us 回归无延迟日志；100ms 设备级测忙中合并
  （`0x20→0x24`，实际等待 100.015ms）、DMA 合并一次完成、写 0 取消 pending、reset 取消定时器。
- **vec 0x27 辅助 DMA 通道块**：`D300_DISP_DONE_IRQ=1` 时建三块 0x100 窗口：`0x400F0000`（+0x0A
  bit0x8000→flag4 0x100000）、`0x401F0000`（+0x0A bit0x8000→flag4 0x200000）、`0x400B0000`
  （**+0x06** bit0x0080→flag6 0x20000，旧笔记 +0x0A 按 ISR `0x042C9E`/`0x042D28` 反汇编纠正）；
  `+0x00` 写非 0 触发完成并置状态位、经 vec 0x27 请求；状态读回+W1C，全部清零才 `fr_cancel_irq(vec27)`。
  E 段逐通道：状态互斥、真实 vec27 受理/ISR 命中各 4 次、flag 位仅本通道新增；默认关对照零变化。
- **Spansion S29GL064A90BFIR3 profile（默认关，`probe_flash_model.py` 76→98/98）**：
  - `D300_FLASH_PROFILE=spansion_gl064a`：读 ID `0001/227E/2210/2201`（32 位 `0x0001227E`）；Spansion
    CFI 表（QRY/0002h/0040h/size 17h/x8x16/2^5 多字写/8×8KB+127×64KB/厂商扩展）；解锁按 A11+ Don't care
    取低 11 位掩码 `0x7FF`（`0xAAAA/0x5554` 与 `0xAAA/0x554` 等价）；`0x98@word55` 单周期 CFI、仅
    `0xF0` 退出；`0x30` 按地址对齐 64KB（`<0x7F0000`）或 8KB boot 扇区（顶部）；`0x10` 整片擦全 8MB；
    SST 扩展 `0xB0/0x50/0x60/0x70` 忽略（O1–O16）。
  - `D300_FLASH_TIMING_PROFILE=spansion`：0.5s/0.5s/64s/60us；器件 profile+`D300_FLASH_TIMING=1` 未显式
    指定时自动选用，显式 `datasheet`/`*_US` 覆盖（O17–O20）。默认关负对照 O21/O22 保持 SST `0x00BF234A`。
- **合并后主构建复核**：`probe_flash_model.py` 98/98、`probe_ac50_screen261.py` 29/29、
  `probe_vec25_delay_dma.py` 56/56、`probe_ac50_vec25.py` 33/33；全量 53 维见 README / `gate_all.sh`。
- **gate/docs**：`gate_all.sh` 新增第 52 维「屏261回调自然入口」、第 53 维「显示/DMA延迟+辅助通道」
  （51→53 维）；README 最新进展/环境表/工具表计数、`docs/cf-fw-update-chain.md` §6.10、
  `realos-dispatch.md` §158 同步。
- **剩余边界**：真实 D300 CF 卡 CIS 硬件确认（本地无法做）、未证实物理键名/mode2 语义与按键到
  菜单屏的物理导航、Spansion profile 下固件升级实跑（固件 `0x28117C` 判 `0x00BF` 为假后转
  `0x40AAA/0x40554` 通用分支属静态推断）、显示/DMA 延迟仅虚拟时钟近似、辅助 DMA 通道只做
  “写 +0x00 触发→状态位→W1C”简化（未追到固件写者）。

---

## 9.40 多智能体第六轮：Spansion 升级实跑、物理按键链路取证、辅助 DMA 写者追踪（2026-12-22）

> 详细报告：`results/analysis/spansion_fw_update_run.md`、`results/analysis/key_physical_nav.md`、`results/analysis/aux_dma_writers.md`；
> 三条并行工作流各自在独立 worktree/构建树完成，合并后主构建复核通过。

- **Spansion profile 固件升级实跑（`probe_fw_update_full.py --flash-profile spansion_gl064a` 15 项 PASS、`probe_fw_update_ac50.py --flash-profile spansion_gl064a` 28/28 PASS）**：
  `probe_fw_update.py` 新增 `--flash-profile`/`D300_FLASH_PROFILE` 支持（默认 sst 不传变量）；`probe_fw_update_full.py` 增 6s1–6s3、`probe_fw_update_ac50.py` 按 profile 切换期望并增 S1.16；`d300_flash.c/.h` 未改（既有模型已覆盖 Spansion 路径：低 11 位字地址别名解锁、`0x30` 64KB 扇区布局、DQ7/DQ5 轮询）。固件读 ID `0x0001227E` 判假 → 转 `0x40AAA/0x40554` 通用解锁；记录区 4×64KB、主升级 109×64KB；8MB 镜像低 7MB=修改版源（Ver.1.13 CRC 0xd3a6）、记录块 A/B 各 24100B、索引表匹配、ROM 未改。SST 默认回归：full PASS、ac50 27/27、flash_model 98/98、fw_update 8/8。边界：未做 Spansion 下 `D300_FLASH_TIMING=1` 整流程实跑；faults/negative 未按 profile 参数化。
- **物理按键菜单导航取证（`probe_key_nav.py` 18 PASS / 0 FAIL + 15 条观测 INFO，23 轮自然启动会话；回归 `probe_key_matrix.py` 84/84）**：
  7 根输入线经任务 17 主循环 `0x137B12` → `0x138A2C` 打包 → `DEE1/DEA4` 逐键复算一致（打包 29 次、变化回调 `0x12E6F8` 4 次）；但事件环状态机 `0x137ED4`/`0x1382BE`、入队 `0x138C72`、出队 `0x138CA0`、等待 `0x139076`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽全 0、`C=0`、FB0 全零 md5 不变——**未观察到界面变化**。边界：事件状态机门控字节调度者、sem14 创建点/等待者、112 TCB 字段偏移待标定。
- **辅助 DMA 块写者/读者追踪（`probe_aux_dma_writers.py` 7 PASS + 2 条观测 INFO；回归 `probe_ac50_vec25.py` 33/33、`probe_vec25_delay_dma.py` 56/56）**：
  `d300_lcd.c` 仅补注释无行为变更；ISR `0x042C9E` 读者/W1C 语义与模型一致；启动复位 `0x120CD4` 两轮零写已留痕；aux3 `0x400B0000` 真实配置函数 `0x150DCE`（调用者 `0x158FE6`/`0x15B720`）与 `0x150F66`（`0x141F38←0x142E8C`），寄存器序列 `+0x06=0x8080` → `+0x02=0x4020/0x40A0` → `wai_flg(6,0x20000,2)` → 完成后 `+0x02=0x20`；运行期自然启动/升级流程未触达（0 命中、三块状态位均 0）；设备级 aux3 触发→状态 0x0080→vec27→flag6 0x20000→W1C 一致。边界：aux1/aux2 kick 站点未追到（可能未使用或经 RAM 描述符间接配置）、aux3 外设身份未定、`+0x02/+0x06` 写未映射为中断触发。
- **gate/docs**：`gate_all.sh` 新增 4 维（Spansion升级全流程 / 物理按键菜单导航 / Spansion升级(ac50) / 辅助DMA写者取证）→ **57 维**；README、`docs/cf-fw-update-chain.md` §6.11、`realos-dispatch.md` §159、`results/analysis/README.md` 同步。

---

## 9.41 多智能体第七轮：按键阻塞溯源、辅助 DMA 语义补全、Spansion 故障/负路径 + 断言分层审计（2026-12-22）

> 报告：`results/analysis/key_physical_nav_r2.md`、`results/analysis/aux_dma_semantics.md`、`results/analysis/spansion_fw_update_faults.md`、`results/analysis/test_tautology_audit.md`；
> 分支 `agent-r2-1/2/3` 合并，另合入 `audit-tiers` 补丁（分层计数/断言收紧/恒真审计入闸门）。

- **按键导航阻塞溯源（`probe_key_nav2.py` 15/15 PASS；回归 key_matrix 84/84、key_nav 18 PASS + 15 INFO）**：sem14 对象已由 boot 循环 `0x408F4` 建好（`self=0x68000708`、空等待队列、count=0），内核 sem 入口 `0x41978` 8 轮命中 0 次（旧 `-17` 是固件局部暂存值，非内核错误码）；任务 7 `TCB+0x14=0xA2A05E1C` 为 flag12 等待位模式 waiptn（`+0x0E=2` OR 等待、`+0x18` 保存 SP、`+0x20` 保存 R13，内核存储点 `0x41B54/56/62`）；状态机门控字节 `C61C/D4DC/9F595AAE` 无直接写站点，置位者未定位；按 OK 仍环全 0、`C=0`、FB0 不变。下一步追门控置位链，不注入伪 sem/DEA4。
- **辅助 DMA 语义补全（`probe_aux_dma_semantics.py` 9 PASS + 10 条观测 INFO；`d300_lcd.c` 仅注释）**：aux1/aux2 经通用助手 `0x132986`/`0x132B4A` 与基址表 `0x1BC804` 间接配置（`+0x0A=0x8000` 武装、`+0x02=0x4004/0x4000`）；aux3 描述符 `0x9E6C4900` 填 `+0x08/+0x0A/+0x10/...`，完成位 aux3 `+0x06` bit `0x0080`、aux1/2 `+0x0A` bit `0x8000` 由 ISR 确证，武装位/命令字仍属推断；自然启动含 FAT32 CF 挂载 aux 链 10 个 PC reglog 全 0、描述符 RAM 非零字 0 条，证据不足不改 `+0x00` 测试入口与触发语义。
- **Spansion 故障/负路径补全（faults Spansion 5/5、SST 5/5；negative Spansion 80/80、SST 80/80）**：faults/negative 支持 `--flash-profile`（默认 sst 不传变量）；Spansion 掉电已落盘 64KB 扇区全 0xFF、擦除失败停升级库区间且镜像 diff=0；SST 断言收紧为擦除失败达 `HALT_PC` 且 diff=0、CF 读错须返回 0x51 且 fs=3。边界：失败上报/回滚未建模、datasheet 量级长忙时序端到端未跑、底部 8KB 引导扇区掉电未命中。
- **断言诚实性与分层审计**：`probe_key_nav` 15 条 / `probe_aux_dma_writers` 2 条恒真 `check(..., True)` 改 `info()`（18 PASS+15 INFO / 7 PASS+2 INFO）；`probe_aux_dma_semantics` B.1 10 条观测改 INFO、`probe_key_nav2` R2 收紧为 `pattern==0x00000001`；新增 `audit_assertions.py` 静态防线并接入 gate；`probe_aux_dma_writers` D.1–D.3 标 `[MODEL-STUB +0x00]`、`oracle_infra_test.py` F14 改精确计数 1、`d300_ab_bridge.py` 明示 `LOOPBACK ONLY`、`wsl_smoke.sh` 非预期未实现指令改 FAIL；`gate_all.sh` 增 TIER 分层（SPEC/PARITY/BASELINE/STUB）与 `GATE_STRICT`。
- **gate/docs**：`gate_all.sh` 新增 5 维（恒真断言审计、按键导航阻塞溯源、辅助DMA语义补全、Spansion升级故障、Spansion升级负路径）→ **62 维**；README、`docs/cf-fw-update-chain.md` §6.12、`realos-dispatch.md` §160、`results/analysis/README.md`（82 篇）同步。

## 9.42 多智能体第八轮：B-CPU CTR5C IPC 帧口/逐字节 RX、辅助 DMA 真实序列触发（v8 合入，2026-12-22）

- **合入用户上传 `d300-emulator-a437f3e-all-improvements-v8.patch`**（基于 `a437f3e`，手工融合到 `d2aae07`）：保留 r2-2 的 `d300_lcd.c` 详细注释与 Spansion `probe_fw_update_faults.py` 参数化版本；`gate_all.sh` 保留已有 62 维并新增 `B-CPU IPC帧口/逐字节RX` 一维。
- **CTR5C IPC 帧口**（`d300_ctr5c.c`）：`D300_CTR5C_SOCK` 可选 Unix Socket；整帧模式默认 RX 写 `0x9F58D87C`、默认不挂 IRQ；`D300_CTR5C_BYTE_MODE=1`（建议 `D300_EVT=1`）逐字节 RX FIFO 喂 `d300_evt_set_rx_byte()`，默认 vec `0x1B`（B3000111 `0xEFF90 -> 0x12FDB4`），1ms 定时器节拍、ISR 写 `+0x00=0` 清 in-flight 后 200us 喂下一字节。
- **EVT 字节锁存**（`d300_evt.c/.h`）：新增 `d300_evt_is_registered()` / `d300_evt_set_rx_byte()` / `d300_evt_get_tx_byte()`，`rx_mode` 下读 `0x61` 返回 RX 字节、`0x60 & 0xE0 == 0`；默认路径不变；修正 `FR-EVT: RX 读取 0x61` 日志打印实际 `rx_byte`。
- **aux DMA 真实序列**（`d300_lcd.c`）：aux3 `+0x06` bit `0x8000` 武装 + `+0x02` GO（`0x4020/0x40A0`）触发；aux1/2 `+0x02` `0x4000/0x4004` 触发；保留 `+0x00` 非 0 写兼容回退。仍为零延迟完成模型，命令字位级含义未解码。
- **探针/桥接**：新增 `probe_ctr5c_ipc.py` **15/15 PASS**（含 byte-mode RX `0x5A` -> EVT `0x60/0x61`）；`probe_aux_dma_writers.py` **13 PASS + 2 INFO**；`probe_aux_dma_semantics.py` **9 PASS + 10 INFO**；`probe_vec25_delay_dma.py` **56 PASS**（日志解析兼容 `armed=`）；`probe_acpu_uarts.py` **7/7**（等待/轮询放宽）；`d300_ab_bridge.py` 默认 smoke 加 codec 正/负校验，`--byte-mode` 无真实流量时诚实返回 rc=2 `INCOMPLETE [NO_REAL_AB_TRAFFIC]`。
- **文档/闸门**：新增 `results/analysis/ctr5c_ipc_byte_mode.md`，更新 `aux_dma_semantics.md` 与 README 索引（**83 篇**）；`gate_all.sh` **63 维**（STUB +1），`audit_assertions.py` 扫 88 个探针文件 PASS；全量闸门实跑 **63/63 通过，0 SKIP，0 失败**（日志 `~/d300work/gate_63.log`）。

## 9.43 A↔B IPC 静态审计归档与 KNOWN_ISSUES 整理（2026-12-22）

- 新增 `results/analysis/d300_ab_ipc_static_audit.md`（全程静态反汇编）：A-CPU UART3 RX 状态机/组帧校验定位；B 命令表 `0x1BC020` 70 项 vs A 表 `0x0E6908` 80 项（`0x46..0x4F` 空占位）；方向 B→A 24、A→B 41、空/特殊 5；完全匹配 **59/70（84.3%）**，差异/特殊 11 项（`0x0a/0x11/0x1f/0x20/0x22/0x23/0x28/0x3a/0x41/0x42/0x44`），其中 `0x11/0x22/0x41` 尾部字节语义未证实；报告不含动态帧往返。
- `KNOWN_ISSUES.md` 整理为当前活跃问题/边界/高频陷阱台账：完整合并本次静态审计结论与上一轮 CTR5C/aux DMA 状态；旧版 KI#1–#422 全文归档至 `docs/archive/known-issues-history.md`（保留旧编号，旧文档引用均指向该归档）。
- README 同步：修正辅助 DMA 旧计数（writers 13 PASS + 2 INFO，语义补全已支持真实序列触发），新增 A/B IPC 与静态审计小节、`probe_ctr5c_ipc.py` 工具条目；专题报告计数 **84 篇**；`docs/README.md`、`results/README.md`、`BUILD.md` 旧引用同步。
