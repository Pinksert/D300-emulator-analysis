# REALOS 调度：QEMU 走到哪一步了（2026-12-08）

> 结论先行，三条，都可复核：
>
> 1. **两个实现到第 191521 步为止逐条一致**，随后固件把自己停在
>    `0x407DC` 的 `bra *-2` 上空转 —— 那就是空闲任务。此前"qemu 卡在
>    0x407DC / frbox 卡在 0x407DC 是分歧"的说法是错的，两边一样。
> 2. **只有中断能把它从空转里拽出来**。`-global fr-cpu.inject-every=1000`
>    之后，REALOS 真的派发了一次任务（第 191503 步），应用代码从
>    `0x1200AC` 跑起来 —— 这一条推翻了 `docs/transition-plan.md` 里
>    "191k 步全在启动段"的旧记载。
> 3. **终点是 PC=0**：第 250526 步，`0x14E832` 的 `ret` 弹出 RP=0。之后
>    QEMU 会从 0 开始每 2 字节取一条，把 TB 缓存打爆，看起来像"卡死"。
>    新增 `-global fr-cpu.pc0-stop=1` 把这段变成 102 ms 的一句诊断。

---

## 1. `svc 0xD1` 是什么：`sys_clr_flg`

主循环 `0x120166` 那条 `int #0x40` 的 r12 是 `0xFFFFFFD1`。查
`data/realos-systemcalls.properties`：

```
0xffffffd1 = sys_clr_flg(R4 flag_id, R5 clr_pattern)   /* Clear Eventflag */
```

调用现场 `r4=3, r5=0xFFDFFFFF` ⇒ **清事件标志 3 的低 21 位以外的全部位**
（保留 bit21）。这是"先清再等"的标准写法，不是阻塞点 —— 所以之前把它
当成调度卡点是误判。

服务号到名字的完整对应表就在那个 properties 里，全部 58 条：
`0xE9 sta_tsk` / `0xE5 chg_pri` / `0xD0 set_flg` / `0xD1 clr_flg` /
`0xD2 wai_flg` / `0xBB ret_int` / `0xA3 ret_tmr` ……

## 2. 谁写 `[0x68000000]`：派发器 `0x407AA`

```
0x407AA  ldi:32 #0x54F10, r0
0x407B0  ld     r0, r14        ; r14 = [0x54F10]   ← 被选中的任务上下文
0x407B2  ldi:32 #0x68000000, r0
0x407B8  st     r0, r14        ; [0x68000000] = r14 ← 当前任务上下文
0x407BA  ...                   ; 从 r14 起弹 r0..r15 / dr1 / dr4 / dr5
0x407D8  reti
```

所以 `[0x68000000]` 不是"当前任务指针"意义上的 TCB，而是**当前上下文
（保存区）的地址**，由 `[0x54F10]` 这个"下一个"变量喂进来。

实测（`D300_WATCH=0x68000000`，跑 3,000,000 步）：

| 步数 | 写入 | 说明 |
|---|---|---|
| 185405 | `0x00000000` | 内核 BSS 清零（同值写） |
| **191503** | **`0x6800060C`** | **唯一一次真派发**，之后 300 万步再无一次 |

也就是说：**派发发生了，但只发生一次。** 剩下的 28 条任务不是"调度器
不工作"，是**没有任何事件把它们变成就绪**（见 §4）。

## 3. 中断：I=1 才受理，这条已经写死在 `fr_cpu_exec_interrupt`

不给开关时，`inject-every=1000` 的注入**一次都没被受理**：
`0x404DE`（256 个向量共同的入口，`0x404F8` 只做 `jmp 0x404DE`）
在 192k 步的逐指令 trace 里出现 **0 次**。

原因是 I 位：固件跑在 `I=0`，而 `fr_cpu_exec_interrupt` 判的是
`I=1 才放行`。加上 `-global fr-cpu.inject-force=1` 后，50k 步内受理
33 次 —— 但退回地址**永远是 `0x40384`**，说明注入点在第 1373 步就开始
打断初始化（`0x40384` 是启动段那个 `st r1,r0` 清零循环）。**强制注入
只证明了仲裁路径通，证明不了能跑起来。**

## 4. 空转点 `0x407DC`：两个实现完全一致

不给注入时，逐条对齐（两边都是"executed N instructions"口径）：

| 步数 | QEMU `pc` | frbox `PC` | r15 | PS |
|---|---|---|---|---|
| 191519 | `000407D8` | `000407D8` | `000083F8` | `00100000` |
| 191520 | `000407DC` | `000407DC` | `68000BE8` | `001F0030` |
| 191530 | `000407DC` | — | — | — |
| 250000 | `000407DC` | `000407DC` | — | — |

`0x407D8` 是金快照 `tests/golden/d300-b.000407d8.json`（35/35 字段一致），
`0x407DC` 是 `bra *-2`：**bra 到自己的下一轮**，即 `bra -1` 原地停机。
两边 `reti` 弹出的 PC / PS 逐位相同 —— 分歧不存在。

这条也解释了 `emu/frbox/machine.py:761` 那句老结论："正常启动一定在
main 返回后 reti 弹 PC=0"。同一个形状，只是这次弹出来的不是 0 而是
空闲任务的 `bra -1`。

## 5. 有中断之后：派发 → 应用 → PC=0

`inject-every=1000` 的 trace（`trace-insn`）读出这条链：

```
191503  0x407B8  [0x68000000] = 0x6800060C      ← 派发
191520  0x407D8  reti → 0x40D32                 ← 落进 REALOS 出口
191528  0x40D44  beq → 0x40E18                  ← 内核派发核心
191599  0x40EB6  reti → 0x1200AC                ← 第一个任务体
191609  0x1200D0 → call 0x1A4DD2                ← 应用代码
...
250526  0x14E832 ret → PC=0                     ← 启动链走到头
```

`0x14E832` 是 `ret`（不是 `reti`），弹出来的是 RP=0 —— 一个普通函数
返回到了 0，说明这条应用路径**本来就是"跑完就结束"**，不是崩溃。

它也解释了一个容易误判的现象：**第 250526 步之后 QEMU 会变得极慢。**

| 步数 | 耗时 | 说明 |
|---|---|---|
| 260,000 | 3.9 s | 正常 |
| 270,000 | > 12 s | 已进入 0x0000 起的取指 |
| 400,000 | > 60 s | —— |
| 3,000,000 | 跑到但 PC=`0xFFFFFFF0` | 早就不在代码里了 |

原因不是死循环，是**翻译抖动**：`0x0000` 解成 `ld r0,r0`（2 字节），
每条都在新地址上，TB 缓存瞬间被打爆。`0x407DC` 那种 `bra -1` 反而很便宜
（一个 TB 反复执行），所以"卡在 0x407DC"和"跑到 25 万步变慢"是两件事。

## 6. 新增：`pc0-stop`

```
-global fr-cpu.pc0-stop=1 -global fr-cpu.dump-file=<path>
```

首次取指到 `0x00000000` 时写标准 35 字段快照并退出。

* 探针插在"翻译到 pc==0 的那个 TB"里，**只在翻译时判一次**，运行期零开销；
* 默认 `0`：只记一条 `-d guest_errors` 日志，运行路径与既有闸门逐位不变
  （`parity_run.sh` 实测仍 A/B 都是 35/35）；
* 打开后实测 **102 ms** 出结论：

```
FR: 取指地址 0x00000000（ret/reti 弹出的 PC 是 0，启动链到头）steps=250526
     —— 之后每 2 字节取一条，会打爆 TB 缓存
steps=250526 pc=00000000 rp=00000000 sp=0x8420
```

用法：`bash tools/pc0_probe.sh`（见下）。

## 7. 还没解决的（按可判定性排序）

1. **为什么只有 1 条任务被激活**：29 条记录里 28 条状态 0。上面 §5 的链
   说明"派发 + 跑任务"是通的，缺的是**把任务变就绪的事件源**——
   定时器 tick、串口收、邮箱，一个都还没建模。这不是调度器的问题。
2. **注入在空闲态根本不被仲裁**（新，见 §9）：加了门槛之后，注入请求
   一条都没被受理，固件永远停在 `0x407DC`。这是 QEMU 侧的悬案，
   已经不是"固件不给中断"能解释的了。
3. **`0x54F10` 谁在写**：它决定"下一个任务是谁"。现在只知道 `0x407AA`
   读它，还没定位写它的地方（`0x4185C` 那段在动 `0x68000004+idx*8` 的
   就绪队列，是候选）。

## 8. 复核命令

```bash
# 35 字段闸门（必须仍全绿）
bash tools/parity_run.sh

# 空转点：两条都该是 000407DC
bash tools/pc0_probe.sh                      # QEMU，不加注入
python -m frbox -M d300-b -c "fast 191530; info registers"

# 派发：应看到唯一一次写 0x68000000，值 0x6800060C
D300_WATCH=0x68000000 D300_WATCH_LOG=/tmp/ctx.log \
  ./qemu-system-fr -M d300-b -bios <B3000111.bin> \
  -global fr-cpu.inject-every=1000 -global fr-cpu.dump-at-step=200000 \
  -global fr-cpu.dump-file=/tmp/d.json -display none -serial none

# 终点：steps=250526 / pc=0
-global fr-cpu.pc0-stop=1 -global fr-cpu.dump-file=/tmp/pc0.json
```

## 9. 注入门槛 + 一个新悬案：请求置上了，仲裁从不发生

### 9.1 门槛（已实现）

加了两个 property，都是诊断口，默认不设：

| property | 含义 |
|---|---|
| `inject-after=N` | `insn_count >= N` 之后才允许注入（按步数） |
| `inject-arm-pc=ADDR` | guest **执行到**这条 PC 之后才允许注入（按状态） |

`inject-arm-pc=0x407aa` 就是"等 REALOS 派发器跑过一次再打"。实测
`steps=191500` 处打出 `FR: 注入门槛打开`，随后每 1000 步一次
`FR: 注入请求`，3,000,000 步共 **2809 次**。

> 第一版把门槛写成"读 `0x68000000` 非 0"，和 `D300_WATCH` 一起用会炸：
> `qemu: fatal: cpu_io_recompile: could not find TB for pc=(nil)`。
> 原因是 watch 区把那个地址变成 MMIO，helper 里做 MMIO 读会被要求回编
> 当前 TB，而那时 `env->pc` 不在指令边界上。改成"执行到某条 PC"就只动
> env，不碰地址空间。这条坑写进 `cpu.h` 的注释里了。

### 9.2 悬案：一条都没被受理

带门槛跑 3,000,000 步：`注入请求` 2809 条，`受理中断` **0 条**。
guest 从头到尾停在 `0x407DC`，快照是：

```
steps=3000000  pc=000407dc  r15=68000be8  ps=001f0030   (I=1, ILM=31)
```

一条单次注入也能复现（`inject-at-step=210000`，不设门槛）：

```
FR: 注入请求 vec=0x3F lvl=0x1E steps=210000
    （req=0x2 pending=1 cflags_next_tb=0xffffffff）
```

`req=0x2` 就是 `CPU_INTERRUPT_HARD`，`pending=1`，`cflags_next_tb=-1`
（因此不会走 `CF_NOIRQ` 的早退）。也就是说**请求位确实置在真正的
CPUState 上**（实测 `env_cpu(env) == qemu_get_cpu(0)`），但
`fr_cpu_exec_interrupt` 从来没被调用 —— 加了 `D300_IRQ_DEBUG=1` 的
入口打印，前 8 次一条都没出来。

已经排除的：

| 猜测 | 怎么排除的 |
|---|---|
| TB 直连自环导致主循环不回来 | 同样实验加 `-accel tcg,one-insn-per-tb=on`，仍然 0 次 |
| `-d nochain` 能救 | 试过，仍然 0 次 |
| 请求位落在错的 CPUState 上 | `cs` 与 `qemu_get_cpu(0)` 指针相同 |
| `CF_NOIRQ` 早退 | `cflags_next_tb=0xffffffff`（= -1） |

对照：**不设门槛**时（注入从第 1373 步开打）是能受理的 ——
`inject-force=1` 下 50k 步受理 33 次，但退回地址恒 `0x40384`
（初始化期的清零循环）。所以仲裁路径本身是通的，只是**一旦 guest 停
在 `0x407DC` 这个单指令自环里，就再也不仲裁了**。

下一步该查的地方（按可能性）：`cpu_handle_interrupt` 里
`if (unlikely(qatomic_read(&cpu->interrupt_request)))` 之前还有一层
`cpu->cflags_next_tb != -1 && & CF_NOIRQ` 的早退；`replay_mode` 分支；
以及 `cpu_exec_loop` 是否在别处被内联成了不带仲裁的循环。
判据很简单：在 `accel/tcg/cpu-exec.c` 的 `cpu_handle_interrupt` 入口加
一条计数打印，看它在 `0x407DC` 自环期间是否被调用。

**在这条查清之前，"给个中断把系统叫醒"这条路走不通**；`inject-every`
能看到应用代码（§5），靠的是初始化期某一次恰好落在开中断窗口里的注入，
不是可控手段。
