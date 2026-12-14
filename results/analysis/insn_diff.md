# 单指令差分测试（QEMU vs Oracle）

> 目标：把「35 字段验收 + 指令分布验收」都碰不到的 111 条已实现指令，用**不需要手工写期望值**
> 的办法逐条验证。参考实现就是 `emu/fr_emu.py`（Oracle，与黄金快照同源）。
> 工装：`qemu-fr/tools/insn_diff.py`（+ `insn_diff.sh` 包装、`insn_diff_negctl.sh` 正对照）。
> 日期：2026-12-15。**实证**与**推断**分开标注。

## 0. 三条结论

1. **覆盖：82 / 111 条此前固件从未执行过的指令，各被执行并逐字段比对 ≥32 次。**
   18,368 组用例（三次运行合计）**全部一致，没有发现任何一条指令的语义差异**。
   剩下 29 条没能做成用例：25 条是分支/调用/陷阱（本机制无法定义"执行完之后"），
   4 条 `cop*` 在 B 段固件里一个实例都搜不到（见 §6）。〔实证〕
2. **差异：0 条指令语义差异；1 处“外设模型”差异**——Oracle 的直接页 `0x60` 读回
   `0x2000`，QEMU 的同地址是普通 RAM（读回 0）。它不是指令 bug，但会让
   `dmov @dir,R13` 这类**绝对短地址**指令在两侧拿到不同初始内存，所以工装按
   “两侧读回值是否相同”过滤实例（3 个 dmov 变体各丢 3/256 个实例）。〔实证〕
3. **工装有区分力**：把 `fr_div0s_ps` 的掩码临时改回旧写法 `~(0x2u << 8)` 后重编译，
   同一套用例 **6/8 通过、2/8 FAIL**，报出 `ps.d1` 与 `ps.word`；随后自动还原并重编译，
   还原后又 8/8 通过。〔实证〕
   > 注：题目写的是「`target/fr/helper.c` 里 `div0s` 的掩码」。实际掩码已抽到
   > `target/fr/fr_div.h::fr_div0s_ps`（helper.c 只调用它），正对照按**实际位置**改与还原。

---

## 1. 最小闭环证据（1 条指令、1 组初始状态）

目标指令的字节**原样取自固件**：`data/B3000111.bin` 偏移 `0x…` 处解出
`addn r0,r12`（`0xA20C`，`addn $Rj,$Ri`，16 位）。

造出的 stub（124 字节）：

```
9f80001f0204 0710            ldi:32 #0x001F0204,r0 ; mov r0,PS
9f8000010000 b340            ldi:32 #0x00010000,r0 ; mov r0,MDH
9f8012345678 b350            ldi:32 #0x12345678,r0 ; mov r0,MDL
9f8003bdeda8                 ldi:32 #0x03BDEDA8,r0
9f81ffffffff                 ldi:32 #0xFFFFFFFF,r1
...（r2..r15 同形，各 6 字节）...
9f8d00002c6a                 ldi:32 #0x00002C6A,r13
9f8e0000233a                 ldi:32 #0x0000233A,r14
9f8f0000228e                 ldi:32 #0x0000228E,r15
a20c                         addn  r0,r12          ← 目标指令 @0x00040078
e0ff                         bra   .               ← 自环 @0x0004007A（dump-at）
```

两边**执行同一份 stub**；QEMU 停在第 0x4007A 那条 `bra` 的**执行前**
（= 目标指令执行完之后），Oracle 用 `run(stop_addrs=[0x4007A])` 停在同一个位置。

QEMU 命令（`--demo` 原样打印）：

```bash
D300_BOOT_STUB=1 ~/qemu/build-fr/qemu-system-fr -M d300-b \
  -bios ~/d300work/insn_diff/stubs/addn_05.bin \
  -display none -serial none -monitor none \
  -global fr-cpu.dump-at=0x4007A \
  -global fr-cpu.dump-file=~/d300work/insn_diff/stubs/addn_05.json
```

> 为什么要 `D300_BOOT_STUB=1`：`-bios` 把 stub 装到 d300-b 的 ROM 基址 0x40000 是**对的**，
> 但 d300-b 的复位向量在 `TBR+0x3FC = 0xEFFFC`，小 stub 盖不到那里，`-bios` 单独用时
> PC 会被设成 0（实测：`FR: 取指地址 0x00000000 … steps=0`）。板子自带的 boot stub
> 做「复位 → 桩 → jmp 0x40000」，并把 TBR 设成 0xEFC00（与 Oracle 默认值相同），
> 所以两侧的 `dr.tbr` 也是同一份。

两侧输出（QEMU 的 34 个字段，Oracle 逐字段相同）：

| 字段 | 初态 | QEMU | Oracle |
|---|---|---|---|
| pc | — | `0x0004007A` | `0x0004007A` |
| r0 | `0x03BDEDA8` | `0x03BDEDA8` | 同 |
| r12 | `0x50A6C792` | **`0x5464B53A`** | **同** |
| r13/r14/r15 | `0x2C6A/0x233A/0x228E` | 不变 | 同 |
| ps.word | `0x001F0204` | `0x001F0204`（addn 不改标志） | 同 |
| ps 各位 | c0 v0 z0 n0 i0 s0 t0 d0=1 d1=0 ilm=31 | 同 | 同 |
| dr | tbr=`0xEFC00` rp=0 ssp=`0x3F000` usp=0 mdh=`0x10000` mdl=`0x12345678` | 同 | 同 |

`0x50A6C792 + 0x03BDEDA8 = 0x5464B53A` —— 目标指令**确实执行了**，而且 dump 取到的是
**执行之后**的状态。这一条由正对照（§5）进一步交叉证明：旧 `div0s` 掩码的差异会出现在
dump 出来的 `ps.d1` 上；若 dump 发生在目标之前，`div0s` 不可能影响它。

---

## 2. 用例规模与种子

| 项目 | 值 |
|---|---|
| 参考实现 | `emu/fr_emu.py` + `emu/frbox/machine.py`（`create('d300-b')`） |
| 固件 / 机器 | `data/B3000111.bin`，d300-b（ROM 0x40000、TBR 0xEFC00、SSP 0x3F000） |
| 目标指令来源 | 固件按 2 字节步进用 `TABLE.decode` 扫出的**真实实例**，每条最多取 256 个不同实例 |
| 初始状态 | **固定种子伪随机**：`--seed 20261215`（默认）/ `424242`（第二组） |
| 边界值池 | `0 1 0x7FFFFFFF 0x80000000 0xFFFFFFFF 2 0xFFFFFFFE 0x10000 0xFFFF 0x8000 0x10 0xFFFFFFF0 0x40000000 0xC0000000 0x12345678 0xDEADBEEF` |
| 前 4 组固定形态 | 全 0 / 全 1 / 交替 `±max`（异号）/ 交替 0,1（同号小值） |
| PS | 每一位随机，但 **S 固定 0、I 固定 0**；ILM 随机 |
| mdh/mdl | 边界值或随机 |
| 内存族 | 16 个寄存器都压在 `0x2000..0x3000`（普通 RAM，两侧全 0），避免地址落进设备窗 |
| 比对字段 | **34 个**：pc + r0..r15 + PS 的 c/v/z/n/i/s/t/d0/d1/ilm/word + DR 的 tbr/rp/ssp/usp/mdh/mdl |
| 不比 | `steps`（QEMU 侧多 4 条 boot stub）、内存内容 |

三次实测运行：

| 运行 | 参数 | 用例数 | 结果 | 耗时 |
|---|---|---|---|---|
| 主跑 | `bash tools/insn_diff.sh`（32 组/指令，seed 20261215，并发 10） | 82×32 = **2,624** | **2624/2624 一致** | 7.2 s |
| 加密 | `--cases 128`（同种子） | 82×128 = **10,496** | **10496/10496 一致** | 29.2 s |
| 换种子 | `--cases 64 --seed 424242` | 82×64 = **5,248** | **5248/5248 一致** | 15.8 s |

“覆盖集合”的口径与 `tools/mnem_parity.py::coverage` 完全一致（`implemented.txt` 的名字去掉
`:` `_` 后与 Oracle 的助记符字符串比），`168 - 57 = 111` 与
`qemu-fr/docs/insn-coverage.md` §5 的数字对得上。覆盖集合算一次后缓存在
`$HOME/d300work/insn_diff/covered.json`（换固件要删掉它重算）。

---

## 3. 逐助记符通过表（主跑，32 组/指令）

```
用例：82 条助记符 × 32 组 = 2624 组；并发 10；耗时 7.2s
种子 seed=20261215；固件 B3000111.bin；初始 PS.S=0、PS.I=0；内存族寄存器压在 RAM 0x2000..0x3E000

addc 32/32  addi 32/32  addn 32/32  addn2 32/32  addni 32/32  addsp 32/32
andb 32/32  andh 32/32  andm 32/32  asr 32/32  asr2 32/32  asri 32/32
bandl 32/32  beorh 32/32  borh 32/32  borl 32/32  cmp2 32/32  cmpi 32/32
div0s 32/32  div0u 32/32  div1 32/32  div2 32/32  div3 32/32  div4s 32/32
dmov2r13 32/32  dmov2r13b 32/32  dmov2r13h 32/32
dmov2r13pi 32/32  dmov2r13pib 32/32  dmov2r13pih 32/32  dmov2r15pd 32/32
dmovr13 32/32  dmovr13b 32/32  dmovr13h 32/32
dmovr13pi 32/32  dmovr13pib 32/32  dmovr13pih 32/32  dmovr15pi 32/32
eor 32/32  eorb 32/32  eorh 32/32  eorm 32/32  extuh 32/32
ldr13 32/32  ldr13ub 32/32  ldr13uh 32/32  ldr14 32/32  ldr14ub 32/32  ldr14uh 32/32
ldr15 32/32  ldr15dr 32/32  ldr15gr 32/32  ldr15ps 32/32  ldres 32/32
lsli 32/32  lsri 32/32  mov2dr 32/32  mov2ps 32/32  movdr 32/32  movps 32/32
mul 32/32  mulh 32/32  mulu 32/32  muluh 32/32  orm 32/32
srch0 32/32  srch1 32/32  srchc 32/32
str13 32/32  str13b 32/32  str13h 32/32  str14 32/32  str14b 32/32  str14h 32/32
str15 32/32  str15dr 32/32  str15gr 32/32  str15ps 32/32  stres 32/32
subc 32/32  subn 32/32  xchb 32/32

合计：2624/2624 组一致
PASS：所有可比对的指令都与 Oracle 逐字段一致
```

（原始输出存 `~/d300work/insn_diff/report_32.txt`。128 组与换种子两次的明细表同形，全部 32/32。）

---

## 4. 失败项归因

### 4.1 指令语义：没有失配

三次运行 18,368 组里，**没有任何一条指令出现寄存器/PS/DR 差异**。〔实证〕
按 `insn-coverage.md` §5 的“最可能有 bug”排序复核：

| 高危类 | 本轮结果 |
|---|---|
| `addc/subc/addn/subn` 进位链 | 各 32/32、64/64、128/128 一致 |
| `mul/mulh/mulu/muluh` | 一致（MDH/MDL 与 NZV 都比了） |
| `dmovr13*/ldr13*/str13*` 自动增减 | 一致（含 `pi` 的 post-increment） |
| `bandl/borl/beorh` 位 RMW | 一致（两侧都从 0 读、写回结果只影响标志/不回读） |
| `bcd`（十进制调整） | **没测**：它是 `bc:d`，属分支（见 §6） |

> 推断：这 82 条此前没被执行，但它们的语义是照 CGEN 表逐条手写的，且存量 35/35 与
> 指令分布验收已经覆盖了同一批 helper（`fr_add/fr_sub/fr_div` 等）；本轮把剩下那些
> **只差没被固件走到**的指令补齐后仍然一致，说明“未覆盖”主要不是“实现错”，而是
> “窗口太浅”。这是推断，不是结论——它只对 **B 段固件字节里出现的那些操作数形态** 成立。

### 4.2 唯一一次真实失配：外设模型不同（不是指令语义）

第一次全量跑（未过滤 `@dir` 实例）时出现 1 组失配，值得记下来：

```
--- dmov2r13h #15  指令 0x0930 dmovh {'op1': 0, 'op2': 9, 'dir9': 48}
    初态 r=[000028E0 00002320 ... ] ps=0x0014030A mdh=0x829CE170 mdl=0xF6E2127A
    r[13]      qemu=0x00000000 oracle=0x00002000
```

反汇编：`dmovh @$dir9,$R13`，`dir9=48 → 地址 48*2 = 96 = 0x60`。〔实证〕

* Oracle：`bus.rd(0x60,2) = 0x2000`（0x60 在 frbox 的“直接页”里是**设备**，
  实测整个直接页 2048 个 2 字节读里**只有 0x60 一处非 0**，4 字节读是 `0x20000000`）。
* QEMU：`-M d300-b` 的 `0x0..0xFFF` 是普通 RAM（`d300-b.mmio`），读回 0。

⇒ 两侧的**初始内存**不是同一份，这属于外设模型差异，不是 `dmovh` 的语义差异；按纪律
**不放宽判据**，而是不给这类指令用这种实例：`Firmware.dir_plain()` 逐实例算
`@dir`，丢掉 `bus.rd(addr, width) != 0` 的（3 个 dmov 变体各丢 3/256）。过滤后
`dmov2r13*` 也是 32/32，但那 3 个落点（0x60）**没有**被比较 —— 报告如实标注。

> 这条差异本身值得编排层注意：QEMU 与 Oracle 对直接页 0x60 的建模不同，
> 任何走真设备路径的用例都可能受影响（本轮不修，也不建议在本轮修）。

---

## 5. 正对照：旧 `div0s` 掩码必须 FAIL

```
[negctl] 已把 fr_div0s_ps 的掩码临时改回旧写法 ~(0x2u << 8)
[negctl] 旧写法下跑 div0s 用例（期望 FAIL）：
用例：1 条助记符 × 8 组 = 8 组；并发 1；耗时 0.2s

逐助记符通过表：
  div0s         6/8   FAIL

失配明细（前 2 组）：
--- div0s #1  指令 0x9740 div0s {'op1': 9, 'op2': 7, 'op3': 4, 'ri': 0}
    初态 r=[FFFFFFFF …] ps=0x001F070F mdh=0xFFFFFFFF mdl=0xFFFFFFFF
    ps.d1      qemu=0x00000001 oracle=0x00000000
    ps.word    qemu=0x001F070F oracle=0x001F030F
--- div0s #7  指令 0x9748 div0s {'op1': 9, 'op2': 7, 'op3': 4, 'ri': 8}
    初态 r=[775500FC …] ps=0x00180602 mdh=0xC0000000 mdl=0x9B1AED80
    ps.d1      qemu=0x00000001 oracle=0x00000000
    ps.word    qemu=0x00180602 oracle=0x00180202

合计：6/8 组一致
FAIL：有失配（见上）
[negctl] insn_diff 退出码 = 1
[negctl] 正对照成立：工装能对上「旧 div0s 掩码」这个真回归
[negctl] 已还原 fr_div.h 并重编译
```

还原后复查：

```
  div0s         8/8   PASS
合计：8/8 组一致
```

（`grep '0x3u << 9' qemu-fr/target/fr/fr_div.h ~/qemu/target/fr/fr_div.h` 两处都是新写法。）
脚本：`qemu-fr/tools/insn_diff_negctl.sh`（备份 → 改 → `install_into_qemu.py` → `ninja` →
跑 → `trap` 还原 → 重编译；实测全流程 6.2 s）。

**附：比较器自测**（不依赖源码改动，验证 `diff_states` 本身有分辨力）：

```
$ python3 tools/insn_diff.py --selftest --cases 2
基线差异：无
注入 r[2]^=1、ps.z^=1 后报出的字段：['r[2]', 'ps.z']
比较器自测：PASS
```

---

## 6. 没做成用例的助记符（如实清单）

共 **29 / 111** 条：

| 原因 | 条数 | 助记符 |
|---|---|---|
| 控制流：本机制定义不了“执行完之后”的唯一下一条 PC（改 PC、延迟槽、陷阱、断点） | 25 | `beqd bged bgt bhi bhid ble bled bls blsd blt bn bncd bno bnod bnv bnvd bp bv bvd bcd`（`bcd`=`bc:d`）、`callr callrd jmpd`、`inte` |
| 固件里搜不到实例：B 段固件里 `0x9FC/0x9FD/0x9FE/0x9FF` 开头的 32 位协处理编码**一个都没有** | 4 | `copop copld copst copsv` |

补充两条**口径**说明（容易误读）：

* `dmov2r13 / dmov2r13b / dmov2r13h` 能测，但每个变体有 3 个实例的 `@dir` 落在 0x60
  被过滤（§4.2），所以这三个助记符的“全部实例”并未 100% 覆盖。
* 覆盖度按**助记符字符串**算，所以 `dmovr13b` 之类即使固件执行过 `dmov`（基础型）
  也仍算“未覆盖”；这是 `mnem_parity.py` 的既有口径，本轮沿用、没有改。

### 其它局限（都在判据以内，写明以免高估）

1. **PS.S 固定 0**：换栈路径（S 位）不在本工装内；`mov Ri,PS` 若写 S=1 会同时换 R15，
   会把 r15/ssp/usp 三者的口径搅在一起，本轮刻意避开。
2. **内存内容恒为 0**（内存族寄存器压在清零的 RAM 小段）：验证的是**地址计算、
   宽度、自动增减、写回**，不是“非零数据的搬移”。`ldr15ps` 之类因此只测了“装 0 进 PS”。
3. **不注入中断**（PS.I=0）：`div1/div2` 的逐步除法链是在手工给定的 D0/D1/MDH/MDL 下逐条
   验的，没有验“被中断打断后继续”。
4. 目标指令只取 **≤256 个固件实例**（按地址升序），不是全量；`--cases 128` 时每条最多
   128 个不同实例。82 条里只有 `ldr15ps`（16 个实例）和 `str15ps`（3 个实例）凑不满 32 个
   不同编码，这 32 组的差异全部来自**初始状态**（寄存器内容/PS/MDH/MDL）而不是编码。
5. 比的是**一条指令之后的完整架构状态**；对“内存里落了什么”不作判据（两侧内存都可能是
   写 ROM/写未映射，语义不同）。

---

## 7. 复现

```bash
# 在 WSL 里；仓库根 = D300-emulator-analysis
cd qemu-fr

# 1) 主跑（82 条 × 32 组，约 8 s）
bash tools/insn_diff.sh

# 2) 最小闭环（打印完整命令 + 两侧 34 个字段）
bash tools/insn_diff.sh --demo addn --case-index 5

# 3) 只跑几条 / 换种子 / 加密
bash tools/insn_diff.sh --only div0s,div1,mul --cases 8
bash tools/insn_diff.sh --cases 64 --seed 424242

# 4) 比较器自测
python3 tools/insn_diff.py --selftest

# 5) 正对照（会临时改 fr_div.h 并重编译，跑完自动还原）
bash tools/insn_diff_negctl.sh
```

依赖：`qemu-system-fr`（默认 `~/qemu/build-fr/qemu-system-fr`，可 `QEMU=` 覆盖）、
`data/B3000111.bin`、`emu/`（Oracle）。临时文件在 `$HOME/d300work/insn_diff`
（WSL 的 `/tmp` 会在两次独立调用之间被清空，所以不用它）。
脚本只读 `fr_emu.py` / `insn-meta.json` / 固件，**不改任何 QEMU 源码**（正对照那处例外，且自动还原）。
