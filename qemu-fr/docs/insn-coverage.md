# 指令分布与执行覆盖度（2026-12-15）

> 本文补的是 `35/35` 之外的**第二个验收维度**：不只看"状态对不对"，还看"走的是不是同一条指令序列"。
> 数据全部来自本轮实测；推断处已标注。

## 0. 三条结论

1. **黄金快照里一直带着完整的助记符直方图**，而且是对得上的：
   `d300-a` 45 种 / 43,445 次、`d300-b` 55 种 / 191,519 次，**次数总和恰好等于 `steps`**
   （`tools/parity_baseline.py` 的 `Counter(t[3] for t in cpu.trace)`）。
   但 `parity_diff.py` 的 SCALARS 只有 19 标量 + 16 寄存器 = 35 个字段，**从来不比它**；
   同时 QEMU 侧 dump 把 `"mnemonics": {}` 硬编码成空（FR target 没注册 `print_insn`，
   `target_disas` 退化成 hex dump）。**⇒ 这份 Oracle 建好之后一直空转。**

2. **新增两个维度并两段全过**：
   * `tools/mnem_parity.py`（指令**分布**）：`d300-a` 45/45、`d300-b` 55/55，次数一笔不差；
   * `tools/parity_seq.py`（**逐条 PC 序列**）：43,445 / 191,519 条**一条不差**，
     含延迟槽顺序与每次分支方向 —— 这证明的是**控制流相同**，比分布更强。

   `bash tools/parity_mnem.sh --negctl` 会跑三项反向对照（截断 / 张冠李戴 ×2），**都能 FAIL**。

3. **执行覆盖度只有 57/168**（A 段 43、B 段 53、并集 57），**111 条已实现指令从未被执行**。
   而且**扩张窗口没有用**：Oracle 连续跑 90 万步，助记符种类 A 只 45→46、B 仍 55
   —— 固件在等待环里空转（与 QEMU 侧"1000 万步只有周期心跳"是两条独立证据指向同一结论）。
   ⇒ 这 111 条只能靠**定向用例 / 单指令差分**，不能靠"跑得更久"。

---

## 1. 为什么 35 个字段不够

`35/35` 说的是"跑到同一个 PC 时，PC/步数/R0-R15/PS 每一位/TBR/RP/SSP/USP/MDH/MDL 全一样"。
它能证明**最终状态**一致，但不能证明**过程**一致：

* 寄存器可以被后续指令覆盖回同一个值，而中间走的是另一条路；
* 更直接的一条：**没有被执行的指令，35 个字段对它零覆盖**。

已发现的除法 bug 正好落在盲区里，这不是巧合 —— `div0s` 的 D1:D0 掩码、
`div1/div2` 的有符号借位，两处都是 A/B 两段 30 万步内**一条除法都不执行**。
它们是被 `tools/div_semantics_test.py`（手工写期望值的定向用例）抓到的，
不是被 35/35 抓到的。

同理：假如 `mul` 系列的进位/高位语义写错了，只要固件这段没跑到 `mul`，
35/35 会一路绿灯。

---

## 2. 机制：不需要改 QEMU 的 dump

```
QEMU:  -global fr-cpu.trace-insn=N -global fr-cpu.trace-file=F
       → 逐条执行的 PC（每行 `insn_count pc env->pc seq`）
       → 用 Oracle 的解码表（emu/fr_emu.py 的 TABLE，与出黄金同源）反解每条 PC
       → QEMU 侧直方图
Oracle: tests/golden/*.json 的 mnemonics（frbox 实测，同一张表）
       → 逐项比对
```

两个前提都被实测钉住：

| 前提 | 证据 |
|---|---|
| `trace-insn=N` 行数恰好 = N | `d300-b`：191,519 行 / `steps=191,519` |
| 两侧停在同一位置 | `dump-at` 探针在 `insn_count` 自增**之前**（`parity_run.sh` 头注释），且 35/35 的 `steps` 相等 |

⇒ 正常路径下两侧直方图**必须逐项相等**。任何一项不等 = QEMU 执行的指令流与 Oracle 不同。

### 2.1 更强的一维：逐条 PC 序列

直方图只保证"各助记符次数相同"，不同控制流完全可能凑出同样的次数。
所以再加一层：**逐条比对 PC 序列**（`tools/parity_seq.py`）。

| 维度 | 比什么 | 能发现 |
|---|---|---|
| 35 字段（`parity_run.sh`） | 停在同一 PC 时的**终态** | 状态错 |
| 指令分布（`mnem_parity.py`） | 各助记符**次数** | 指令实现错、少走一段 |
| **PC 序列（`parity_seq.py`）** | **逐条 PC** | **控制流不同**：跳错目标、延迟槽顺序、分支方向 |

实测：

```
d300-a  Oracle 43445 条 / QEMU 43445 条   逐条一致
d300-b  Oracle 191519 条 / QEMU 191519 条  逐条一致
```

Oracle 侧直接跑 `frbox`（`cpu.trace_on = True`，每个元素 `(pc, w, size, mnem, vals)`），
QEMU 侧用同一条 `trace-insn` 产出，口径天然对齐（都不含被 `dump-at` 拦住的那条）。

---

## 3. 一个会静默出错的坑：ROM 基址（本轮踩了）

两台机器的固件装载基址**不同**：

```
hw/fr/nikon_d300.c:50   #define D300A_ROM_BASE 0x00080000
hw/fr/nikon_d300.c:56   #define D300B_ROM_BASE 0x00040000
```

按 PC 反解必须先减去正确基址，而**用错基址不会报错，只会解出另一批助记符**：

| 用例 | 基址 | 解码失败 | 种类 | 与黄金差异 |
|---|---|---|---|---|
| d300-a | 0x40000（错） | **7,388** | 49 | 8 项（`add` 黄金 6817 / QEMU 3） |
| d300-a | **0x80000（对）** | 0 | 45 | **0** |
| d300-b | 0x80000（错） | 190,932 | — | — |
| d300-b | **0x40000（对）** | 0 | 55 | **0** |
| d300-b | 0（错，但**0 条解码失败**） | **0** | 48 | **66 项**（`bhi:d 190936`） |

**最后一行是要紧的**：`d300-b` 用基址 0 时 PC `0x40000` 落在 7 MB 镜像内部，
照样"解得动"，解码失败数是 0 —— 所以**"挑解码失败最少的基址"这个判据不成立**。

⇒ 基址从**模型源码**的 `D300A_ROM_BASE` / `D300B_ROM_BASE` 读，与黄金快照无关。
否则就变成"用测试结果反推测试参数"，是自证。

（这也是本轮第二次踩"探针看起来在工作、其实在看错东西"：
第一次是 `d300_watch` 的 `valid.max_access_size=1`。）

---

## 4. 结果

### 4.1 两段全过（实测）

| 用例 | 黄金种类 | QEMU 种类 | 执行次数 | 差异 |
|---|---|---|---|---|
| `d300-a` | 45 | 45 | 43,445 | **0** |
| `d300-b` | 55 | 55 | 191,519 | **0** |

```
== d300-a ==  stop=0x000fe50c steps=43445 轨迹行=43445
  ROM 基址 0x80000（来源：hw/fr/nikon_d300.c 的 D300A_ROM_BASE）
  助记符种类 45，次数总和 43445（黄金 45 / 43445）
指令分布逐项一致：45 种助记符、43445 次执行全部对上。
PASS

== d300-b ==  stop=0x000407d8 steps=191519 轨迹行=191519
  ROM 基址 0x40000（来源：hw/fr/nikon_d300.c 的 D300B_ROM_BASE）
  助记符种类 55，次数总和 191519（黄金 55 / 191519）
指令分布逐项一致：55 种助记符、191519 次执行全部对上。
PASS
```

### 4.2 三项反向对照（都必须 FAIL）

| 对照 | 做法 | 结果 |
|---|---|---|
| 严格性 | 轨迹截掉尾部 100 条 | **FAIL** ✓ |
| 认内容（分布） | 把 A 段轨迹喂给 B 段黄金 | **FAIL** ✓ |
| 认内容（序列） | 把 A 段轨迹喂给 B 段的序列比对 | **FAIL** ✓ |

`bash tools/parity_mnem.sh --negctl` 会自动跑这三项。

### 4.3 顺手测出来的一个事实：黄金窗口对设备配置不敏感

同配置只加 `D300_DISPATCH=1` 重跑，**两段的指令分布都不变**：

```
d300-a：指令分布不变
d300-b：指令分布不变
```

⇒ 这 43,445 / 191,519 步是**纯启动路径**，还没走到调度器/设备交互。
它解释了历史上"改了设备模型，35/35 还能过"——不是闸门失灵，是**窗口内根本没用到那些设备**。
设备模型的行为差异只会在更晚的步数（或别的配置）上体现。

---

## 5. 执行覆盖度：57 / 168

| 口径 | 数字 |
|---|---|
| `target/fr/implemented.txt` 声明已实现语义 | **168** 条 |
| `d300-a` 窗口内被执行 | **43** |
| `d300-b` 窗口内被执行 | **53** |
| 两段并集被执行 | **57** |
| **从未被执行** | **111** |

未执行的 **111** 条（清单是实测，逐条来自 `--cov --cov-list`；分组是我按功能归的）：

| 类别 | 条数 | 助记符 |
|---|---|---|
| 算术 / 进位链 | 10 | `addi` `addc` `addn` `addn2` `addni` `addsp` `subc` `subn` `cmp2` `cmpi` |
| 乘除 | 10 | `mul` `mulh` `mulu` `muluh` `div0s` `div0u` `div1` `div2` `div3` `div4s` |
| 移位 | 5 | `asr` `asr2` `asri` `lsli` `lsri` |
| 逻辑 / 位 RMW | 12 | `andb` `andh` `andm` `orm` `eor` `eorb` `eorh` `eorm` `bandl` `borl` `borh` `beorh` |
| BCD / 搜索 / 交换 | 5 | `bcd` `srch0` `srch1` `srchc` `xchb` |
| 块搬移（r13/r14/r15 基址族） | 36 | `dmovr13`(+`b`/`h`/`pi`/`pib`/`pih`) `dmov2r13`(+同 5 变体) `dmovr15pi` `dmov2r15pd`；`ldr13`(+`ub`/`uh`) `ldr14`(+`ub`/`uh`) `ldr15`(+`dr`/`gr`/`ps`) `ldres`；`str13`(+`b`/`h`) `str14`(+`b`/`h`) `str15`(+`dr`/`gr`/`ps`) `stres` |
| 分支 / 调用 / 陷阱变体 | 24 | `bge` `bgt` `bhi` `ble` `bls` `blt` `bn` `bp` `bv` `bno` `bnc` `bnv` 及其 `:d` / `:d`+`n` 变体 `beqd` `bged` `bhid` `bled` `blsd` `bncd` `bnod` `bnvd` `bvd`；`jmpd` `callr` `callrd` `inte` |
| 协处理器 | 4 | `copld` `copop` `copst` `copsv` |
| 状态传送 / 扩展 | 5 | `movdr` `mov2dr` `movps` `mov2ps` `extuh` |

### 5.1 再分一层：这 111 条里有一半**固件根本不用**

线性扫一遍 B 镜像（每 2 字节试解一次，统计每个助记符在镜像里出现几次）：

| 分类 | 条数 | 含义 |
|---|---|---|
| 镜像里**0 次**命中 | **49** | QEMU 实现了，但**这颗固件根本不使用这种编码** ⇒ 可以降优先级 |
| 镜像里存在、但没被执行 | **62** | **真盲区**：代码在那儿，只是这次没走到 |

49 条"固件不用"的（可靠结论：0 命中不受伪命中影响）：

```
addi addni andm asri callr callrd cmpi dmov2r13 dmov2r13b dmov2r13h
dmov2r13pi dmov2r13pib dmov2r13pih dmov2r15pd dmovr13 dmovr13b dmovr13h
dmovr13pi dmovr13pib dmovr13pih dmovr15pi eorm ldr13 ldr13ub ldr13uh
ldr14 ldr14ub ldr14uh ldr15 ldr15dr ldr15gr ldr15ps lsli lsri mov2dr
mov2ps movdr movps orm str13 str13b str13h str14 str14b str14h str15
str15dr str15gr str15ps
```

> **为什么 `addi`/`cmpi` 会 0 次**：这颗工具链生成的是 `add #imm, rN`（反汇编显示 `add #0xD, r0`）
> 与 `cmp #imm, rN`，那是**另一条编码**，不是 `addi`/`cmpi`。同理 r13/r14/r15 基址的
> `dmov*/ldr*/str*` 族整族没被用（编译器用的是 `ld`/`st` + 指针）。
> ⇒ 这些"实现了但无人用"的条目**不该占用测试预算**。

62 条"存在但没执行"里，出现次数最多的（**注意：线性扫会把数据区解成伪指令**，
`bhid` 一百五十多万次就是典型伪命中，所以这半边只能当"存在性"用，不能当热度）：

```
bhid bandl blsd bled bvd addn mul eor asr beqd mulu bged jmpd borl
eorh eorb subn subc cmp2 borh
```

**⇒ 真要投测试预算，优先这 62 条里"手写语义容易错"的**：`mul`/`mulu`、
`subc`/`addn`/`subn`、`asr`、`bandl`/`borl`/`eor*`。这与 §5 的排序一致。

**为什么它们没被执行**（推断，两条依据）：

1. 这段是启动 + 自检 + 早期初始化，用不到乘除/块搬移；
2. 应用层代码（用到 `mul`/`div`/`dmovr13` 的那部分）要等任务被事件唤醒才进
   —— 而固件此时在等待环里空转（见 §6）。

**这几条谁最容易有 bug**（推断，按"手写语义容易错 + 状态影响面大"排序）：

1. `addc`/`subc`/`addn`/`subn` —— 进位链，`div1/div2` 的 bug 同源；
2. `mulh`/`muluh`/`mulu` —— 有符号/无符号 + 高低半，`div` 的教训直接适用；
3. `dmovr13*`/`ldr13*`/`str13*` —— 自动增减/回写的副作用语义（`dmovr13pi` 的 post-increment）；
4. `bandl`/`borl`/`beorh` —— 位 RMW 的**字节序语义**（`realos-dispatch.md` 已记：
   这些是 `[Ri]` 的字节读写，不是寄存器位操作）；
5. `bcd` —— 十进制调整，几乎必然手写错。

---

## 6. 扩张窗口无效（实测，不是推断）

跑 Oracle（frbox）90 万步，不设断点：

| 用例 | 43k/191k 时的种类 | 900k 步时的种类 | 增量 |
|---|---|---|---|
| `d300-a` | 45 | **46** | +1 |
| `d300-b` | 55 | **55** | 0 |

⇒ 后面 70 万步基本在重复同一小段（等待环）。**"多跑跑就有了"这个假设不成立。**

这与 `display-controller.md` §7 的 QEMU 侧实测（1000 万步 SDRAM 只有 57,765 非零字节、
`0x4004` 只被初始化写 270 笔、通道 A 只剩 `reg 0x26` 心跳）**是两条独立证据指向同一结论**：
固件在等待外部事件，不是在算东西。

---

## 7. 所以覆盖只能靠定向 / 差分

| 手段 | 状态 | 说明 |
|---|---|---|
| 手工定向用例 | 已有 | `tools/div_semantics_test.py`：12,006 组，抓到 **2 个真 bug**（A1/A2） |
| 单指令差分 | **已完成**，见 §7.1 | `tools/insn_diff.py`：用固件里真实存在的指令字节造小 ROM，让 QEMU 与 Oracle 在**同一初始状态**下各执行一条指令，比全部字段 —— 不需要手工写期望值 |
| 场景推进（投事件/开设备） | 历史上试过 | 能让固件走得更远，但会**偏离黄金快照**（Oracle 的外设模型与 QEMU 不同），不适合当验收判据 |

### 7.1 单指令差分的结果：82 / 111 覆盖，**0 条语义差异**

`qemu-fr/tools/insn_diff.py`（`insn_diff.sh` 包装、`insn_diff_negctl.sh` 正对照）：
目标指令字节**按 2 字节步进扫固件、用 `TABLE.decode` 取真实实例**，设置指令也从固件里取
同 (助记符, base) 的实例、只改立即数/寄存器字段，再用 `decode` 回读校验 —— **完全不手写机器码**。

| 项 | 数字 |
|---|---|
| 覆盖的"此前从未执行"指令 | **82 / 111** |
| 每条用例组数 | ≥32（边界值池：0 / 1 / 0x7FFFFFFF / 0x80000000 / 0xFFFFFFFF / 异号 / 同号…） |
| 三次运行合计 | **18,368 组，全部一致** |
| 指令语义差异 | **0 条** |

29 条没做成用例，原因如实记着：**25 条是分支/调用/陷阱**（本机制定义不了"执行完之后的下一条 PC"）、
**4 条 `cop*` 在 B 段固件里一个实例都搜不到**。

**正对照成立**：把 `target/fr/fr_div.h::fr_div0s_ps` 的掩码临时改回 `~(0x2u << 8)` 重编译后，
同一套用例 **6/8 通过、2/8 FAIL**，并精确报出 `ps.d1` 与 `ps.word`；随后自动还原重编译，8/8 恢复。
（我独立复跑过一次：`--selftest` 注入 `r[2]^=1`、`ps.z^=1` 能精确报出这两个字段。）

**顺带暴露一处真模型差异（不是指令 bug）**：绝对短地址 `@dir` 指向 **`0x60`** 时，

| 侧 | `0x60` 是什么 | 16 位读回 |
|---|---|---|
| Oracle | **UART 的 SSR**（`emu/frbox/dev_serial.py`：bit5=TDRE 发送就绪） | `0x2000`（即 byte 0x20） |
| QEMU | **`d300_evt` 的事件通道**（`hw/fr/d300_evt.c`：bit5..7 由 pending 决定） | `0x0000` |

⇒ **同一个字节的 bit5，两侧给了两种语义**。35 字段验收看不见（黄金窗口不读 `0x60`），
但任何 `dmov @dir` 落到这里都会分叉。工装的处理是**按"两侧读回值是否相同"过滤实例**
（3 个 `dmov` 变体各丢 3/256），**没有放宽判据**。

#### 裁定（2026-12-15，以固件为准）：`0x60` 是**事件状态字节**，不是 UART

反汇编 `0x12FDB4`（vec 0x1B 的 ISR）+ 穷举全镜像对直接页 `0x60–0x67` 的访问：

```
0x12FDD0  dmovb #96            ; r13 = u8[0x60]        ← 读状态
0x12FDD4  ldi:8 #0xE0, r1
0x12FDD6  and r1, r0
0x12FDD8  beq  → 0x12FDEE      ; (v & 0xE0)==0 ⇒ 无事件
  有事件支：
0x12FDDA  ldi:20 #0x62, r0
0x12FDDE  bandl #0xB, @r0      ; AND 0xB ⇒ **清 0x62 的 bit2**（应答）
0x12FDE0  int #0x40            ; set_flg(3, 0x20) —— 任务 5 等的就是它
  无事件支：
0x12FDEE  dmovb #97            ; 读 u8[0x61]（**值被丢弃**，只要这次读的副作用）
0x12FDF2  ldi:32 #0x9F58DA86   ; 派发索引其实来自 **RAM**，不是 0x61
0x12FDF8  ldub → lsl #2 → ld [0x1BC490 + 4*i] → call
```

**三条判据**：

1. **全镜像只有这一个代码点碰 `0x60–0x67`**（`ldi:20 #0x62` 只出现 1 次，就在 `0x12FDDA`；
   其余 `0A 6x` 命中是数据表或 `#0xA60` 这类立即数伪命中）⇒ **没有第二个使用者**；
2. **没有任何收发数据通路**：没有"写数据 → 轮询 TDRE → 写下一个"的循环，也没有把 `0x62`
   当接收字节流的消费者（它只被 `bandl #0xB` 清 bit2）；
3. `0x61` 那次读的**结果被立刻丢弃**（`0x12FDF8` 用 RAM 索引覆盖了 `r0`）——
   这是典型的"读一次以清/弹"的副作用读，不是取数据。

⇒ **QEMU 的 `d300_evt`（0x60 bit5..7 = 挂起事件、0x62 bit2 = 应答）方向是对的**（它是替身，
但语义与固件一致）；**frbox 的 `dev_serial.py`（0x60–0x67 = UART 的 SSR/TDR/RDR…）是误模**——
它的头注释自己也写着"寄存器布局**属推断**，厂商未公开"，而且它把 `0x60` 的复位值设成
`0x20`（TDRE=1）更是**凭空**：真设备在无事件时 bits5..7 应当为 0，否则 ISR 每次进都判"有事件"。

**因此**：`insn_diff` 对 `0x60` 实例的过滤是对的（Oracle 那侧的值是伪影，不该拿去比）；
**不要按 frbox 的 UART 布局去给 QEMU 补设备**；`D300_EVT` 保持默认关即可。

**纪律（本轮第三次确认）**：任何新增用例都必须先证明它**能 FAIL**。
`div_semantics_test.py` 有（旧写法 1927/12006 失配）、`probe_a3_branch.py` 有（旧写法延迟槽跑 3 次）、
`parity_mnem.sh` 有（两项反向对照）。没有正对照的"通过"不算证据。

---

## 8. 怎么用

```bash
# 指令分布验收（两段），带覆盖度
bash tools/parity_mnem.sh

# 只跑一段 / 附带反向对照
bash tools/parity_mnem.sh d300-b
bash tools/parity_mnem.sh --negctl

# 手工比一对：golden + 轨迹
python3 tools/mnem_parity.py tests/golden/d300-b.000407d8.json /path/to/trace.tr --cov --cov-list

# 逐条 PC 序列（需要 Oracle 现场跑一遍，191k 步约 3 秒）
python3 tools/parity_seq.py d300-b --trace /path/to/trace.tr

# 也可以用 `-d in_asm,exec,nochain` 的日志（复用 mnem_hist 的解析）
python3 tools/mnem_parity.py tests/golden/d300-b.000407d8.json --log mnem.log
```

> ⚠️ **列序**：`trace-file` 的格式是 `insn_count pc env->pc seq` —— 第 1 列是**步号**、
> 第 2 列才是 PC。别把**行号**当 `insn_count`：本轮有一次按行号注入，结果差一条指令
> （该分支在第 191620 行，但第 1 列是 191621）。读之前先 `head -2` 确认。
