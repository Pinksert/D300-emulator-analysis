/*
 * FR30/FR60 目标定义（QEMU 8.2，大端序）
 *
 * 寄存器模型逐位对齐 emu/fr_emu.py 的 class Fr：
 *
 *   r[0..15]         通用寄存器
 *   ps               整字保存，布局 = (ILM << 16) | (SCR << 8) | CCR
 *                       CCR: C0 V1 Z2 N3 I4 S5
 *                       SCR: T0 D0(1) D1(2)
 *   tbr / rp / mdh / mdl   dr[0] / dr[1] / dr[4] / dr[5]
 *   ssp / usp         dr[2] / dr[3]，**权威值**
 *
 * 关键不变量（fr_emu.py:201、fr_emu.py:242-252）：
 *   R15 永远等于 S 位选中的那一支；SSP/USP 里存的是另一支和被换下的旧值。
 *   任何修改 PS.S 的路径都必须走 fr_set_ps()，否则 R15 会留在错误的栈上
 *   —— fr_emu 的注释把这条列为 V10 之前"任务起不来"的根因。
 *
 * 包含顺序（QEMU 8.2 硬性要求，写错就是本轮那三条报错）：
 *   1. "cpu-param.h"    定义 TARGET_LONG_BITS / TARGET_PAGE_BITS
 *   2. "exec/cpu-defs.h" 由它引入 target_ulong、TARGET_LONG_SIZE，
 *                        并校验上面两个宏（缺一个就 #error）
 *   3. 定义 struct CPUArchState
 *   4. "exec/cpu-all.h" 最后引入：它直接用 TARGET_LONG_SIZE /
 *                        TARGET_PAGE_BITS / TARGET_PAGE_MASK，必须等 1、2 完成
 */

#ifndef FR_CPU_H
#define FR_CPU_H

#include "cpu-param.h"

#include "exec/cpu-defs.h"

#include "cpu-qom.h"

/* ---- PS 位域（与 fr_emu.py:227-252 完全同构） ---- */
#define FR_PS_C(ps)     ((ps) & 1u)
#define FR_PS_V(ps)     (((ps) >> 1) & 1u)
#define FR_PS_Z(ps)     (((ps) >> 2) & 1u)
#define FR_PS_N(ps)     (((ps) >> 3) & 1u)
#define FR_PS_I(ps)     (((ps) >> 4) & 1u)
#define FR_PS_S(ps)     (((ps) >> 5) & 1u)
#define FR_PS_T(ps)     (((ps) >> 8) & 1u)
#define FR_PS_D0(ps)    (((ps) >> 9) & 1u)
#define FR_PS_D1(ps)    (((ps) >> 10) & 1u)
#define FR_PS_ILM(ps)   (((ps) >> 16) & 0x1Fu)
#define FR_PS_MASK      0x001F073Fu

/*
 * 与其它 target 一致：struct 的 tag 固定叫 CPUArchState
 * （qemu/typedefs.h 里已有 typedef struct CPUArchState CPUArchState），
 * 这里给出完整定义并把 typedef 名字定为 FRCPUState。
 */
typedef struct CPUArchState {
    uint32_t r[16];
    uint32_t pc;
    uint32_t ps;        /* ILM[20:16] | SCR[10:8] | CCR[5:0] */

    uint32_t rp;        /* dr1 */
    uint32_t mdh;       /* dr4 */
    uint32_t mdl;       /* dr5 */
    uint32_t usp;       /* dr3 */

    /*
     * 延迟槽的"欠账"：:d 分支把目标写进 pending_pc 并置 pending_valid，
     * 自己在 TB 尾部结束；下一条指令（延迟槽）在**下一个 TB** 里执行，
     * 执行完再按 pending 跳走。
     *
     * 状态必须放在 env 而不是 DisasContext：QEMU 的 softmmu 遇到 MMIO/TLB
     * 缺失会中途退出 TB 并从**同一条指令**重放，DisasContext 里的状态会丢
     * ——实测表现为 ret:d 的延迟槽丢失跳转、落到 fall-through。
     */
    uint32_t pending_pc;
    uint32_t pending_valid;

    /* 已执行指令数。放在复位清零区内：每次 cpu_reset 从 0 重新计数，
     * 这样「跑到某个 PC 时的步数」与 frbox 的 cpu.steps 同口径。 */
    uint64_t insn_count;

    /* Fields up to this point are cleared by a CPU reset.
     * fr_cpu_reset_hold() 用 offsetof(FRCPUState, end_reset_fields) 做
     * memset，所以板级配置（tbr/ssp）必须放在它后面，否则 -M 传进来的
     * 值会被复位清零。 */
    struct {} end_reset_fields;

    uint32_t tbr;       /* dr0，由板级 property 给出 */
    uint32_t ssp;       /* dr2，由板级 property 给出 */

    /* 快照探针：dump_at 非 0 时，翻译到 pc == dump_at 那条指令就调用
     * fr_dump()，把 35 个字段写成 JSON 并退出。放在 end_reset_fields 之后，
     * 同样是为了不被复位清掉。 */
    uint32_t dump_at;   /* property dump-at（-global fr-cpu.dump-at=0xfe50c） */
    uint64_t dump_step; /* property dump-at-step：按已执行指令数停机（调试/二分用） */
    uint64_t trace_limit;  /* property trace-insn：逐指令 trace 到第 N 条 */

    /*
     * 中断注入（阶段 3 的调试口，也是 L2「让界面动起来」的入口）。
     * inject_at 非 0 时，执行完第 inject_at 条指令后请求一次
     * vec=inject_vec / level=inject_level 的硬件中断，走真实的
     * fr_cpu_exec_interrupt 仲裁（I 位 + ILM 阈值），不是直接跳转。
     * 三个字段放在 end_reset_fields 之后，否则会被复位 memset 清掉。
     */
    uint64_t inject_at;
    uint64_t inject_every;  /* 每 N 条指令注入一次（0 = 关）；让固件持续被"叫醒" */
    uint64_t inject_next;   /* 旧口径：下次触发点（已不再使用，留字段兼容） */
    /*
     * 周期注入的剩余预算（条）。每执行一条指令减 1，减到 <= 0 就触发一次
     * 并重置为 inject_every。比起"insn_count == inject_next"，预算法不会
     * 因为某次检查被跳过而永久错过。
     */
    uint64_t inject_budget;
    /*
     * 系统节拍（诊断/建模用，默认 0 = 关）：每 tick_every 条指令请求一次
     * vec 0x18。这是 B 段内核真正的 tick 入口 —— frbox V54 静态复核过：
     *   向量槽 0xEFF9C → 0x04046E（stm 全套 + `dmovh #78`/直接页 0x4E 应答）
     *   → `ldi:32 #0x040A44, r12; call r12` → 0x68000110 计数 +1、延时队列递减
     *   → 到期摘链并写 0x44 请求派发。
     * 所以"tick 计数 0x40A44 从来没跑过"的原因只有一个：没人拉 vec 0x18。
     *
     * 为什么按**指令数**而不是 QEMU timer：本机没有 icount，虚拟时钟是实时
     * 时钟，跑起来事频不可复现；按指令数才有确定的判据（和注入探针同口径）。
     * tick_every=0 时这条路径一条指令都不多执行。
     */
    uint64_t tick_every;
    uint64_t tick_after;    /* 第几条指令之后才开始打拍（0 = 立刻） */
    uint64_t tick_budget;
    uint32_t tick_count;
    /*
     * 设备事件（同上口径，默认关）：每 evt_every 条指令请求一次 vec 0x1B。
     * 0x1B 是串口那类"通道有事件"的向量（ISR 0x12FDB4，见 §47.5）——它自己
     * 会读 0x60 判事件、再 `set_flg(3, 0x20)`。和 tick 分开是因为它是**设备**
     * 事件，不是系统节拍，频率与相位都要能单独调。
     */
    uint64_t evt_every;
    uint64_t evt_after;
    uint64_t evt_budget;
    uint32_t evt_count;
    /*
     * 第二路设备事件线（同上口径，默认关）：vec 由 evt2_vec 指定（默认 0x29）。
     * 起因是 §51.6 的停机快照：flag 6 卡着 7 条任务，而它的唯一来源是 vec 0x29
     * —— 那个 ISR 只读 u16[0x401C0000] 的 bit15。单独一路是为了和 0x1B 的相位
     * 分开调（两路同帧会互相遮住对方的观测）。
     */
    uint64_t evt2_every;
    uint64_t evt2_after;
    uint64_t evt2_budget;
    uint32_t evt2_count;
    uint32_t evt2_vec;
    /*
     * evt2 的**轮转向量列表**（`evt2-vecs=0x15,0x16,0x17,…`，逗号分隔）。
     * 单向量版只能一次点通一条路；§56 的结论是"任务 3 要整条串口流水线跑一轮"，
     * 所以这里按顺序轮着投，把六路串口事件（0x15/0x16/0x17/0x1E/0x1F/0x21/0x23/0x2F）
     * 都拉起来。列表非空时覆盖 evt2_vec。
     */
    char *evt2_vecs;
    uint32_t inject_vec;
    uint32_t inject_level;
    /*
     * 诊断开关（默认 0）：1 = 注入时绕过 I 位与 ILM 仲裁。
     * 只为回答"多给几次中断，任务会不会起来"，**不是**真实硬件行为；
     * 默认关闭时与 oracle 逐位一致。
     */
    uint32_t inject_force;
    /*
     * 注入门槛（诊断用，默认 0 = 不设门槛）。
     *
     * 为什么需要：周期注入从第 1373 步就开打，那时候 REALOS 还没初始化完，
     * 强制注入的退回地址恒为 0x40384（启动段的清零循环）—— 只证明了仲裁
     * 路径通，证明不了能把系统推起来。加门槛之后可以让注入"等到系统真的
     * 起来"才开始：
     *   inject_after    ：insn_count >= 该值之后才允许注入（按步数）
     *   inject_arm_pc   ：guest 执行过这条 PC 之后才允许注入（按状态）
     * 传 0x407AA 就是"等 REALOS 派发器跑过一次再打"—— 那是派发器入口
     * （docs/realos-dispatch.md §2）。
     *
     * 注意这里是**执行到某条 PC**，不是"读某个内存地址非 0"。第一版按内存
     * 写成了读 0x68000000，结果和 D300_WATCH 一起用时会炸：
     *   qemu: fatal: cpu_io_recompile: could not find TB for pc=(nil)
     * 因为 watch 区把 0x68000000 变成 MMIO，helper 里做 MMIO 读会被要求
     * 回编当前 TB，而那时候 env->pc 不在指令边界上。改成"执行到 PC"就只
     * 动 env，不碰地址空间。
     */
    uint64_t inject_after;
    uint32_t inject_arm_pc;
    uint32_t inject_armed;   /* 门槛 latch：执行过 inject_arm_pc 就置 1 */
    /*
     * 让注入"带着一个事件"进来（诊断用，默认都是 0）。
     *
     * 背景：D300 的 REALOS 把"有待处理中断"记在内核 RAM 的位图
     * 0x68000130（半字）里，中断入口 0x40D32 是**先读这张位图**：
     *   xchb @0x68000130 -> r13     ; 原子读-清
     *   cmp #0, r13 / beq 0x40E18   ; 全 0 就只做一次派发，不跑任何 handler
     * 所以光注入 vec=0x3F 只是"戳一下调度器"，真正的设备 handler 需要
     * 位图里有一位。这两个 property 就是让注入同时置上那一位：
     *   inject-set-addr ：位图地址（传 0x68000130）
     *   inject-set-mask ：要 OR 进去的位（半字）。实测固件自己用
     *                     0x8000（0x4154E 的 `sth`）和 0x0100（0x41AA4
     *                     `borh #0x1`）两种，见 docs/realos-dispatch.md §12。
     *
     * 只写 guest RAM，不碰 MMIO —— 和 D300_WATCH 一起用会踩到
     * cpu_io_recompile 的那个坑，所以别混用。
     */
    uint32_t inject_set_addr;
    uint32_t inject_set_mask;
    /*
     * 第二处"带着进来"的写（诊断用，默认 0 = 关）。
     *
     * 为什么需要两处：入口 0x40D32 取到非 0 的位之后，走哪条路还要看
     * **当前 TCB 的 +8 状态字**（0x40D64 `and #0x3070` / 0x40D6A `bne`
     * → 只有那几位非 0 才会 `call 0x40CFC`，而 0x40CFC 里的 `0x40D2C
     * borl #0x4` 是唯一能放行 0x40CEE 自旋的路径，见 §46）。
     * 所以要验证"这条链能不能通"必须同时改两处：位图 + TCB 状态字。
     */
    uint32_t inject_set2_addr;
    uint32_t inject_set2_mask;
    /*
     * 按 PC 触发（property inject-on-pc，默认 0 = 关）：每执行一次这条指令
     * 就注入一次。用来把事件对齐到固件"开中断"的那一条
     * （实测最热 0x4068A = `orccr #0x10`，60 万步执行 4223 次）。
     * 触发点在指令本体**之后**，所以那时 I 位已经被打开了。
     */
    uint32_t inject_on_pc;
    /*
     * 交替注入的第二个向量（诊断用，默认 0 = 关）。
     *
     * 为什么要它：REALOS 的派发只能由 `vec 0x3F`（系统调用闸口）触发，而设备
     * ISR 走自己的向量（向量表里 48 个真实项，见 docs §42）。只投 0x3F 时
     * 设备侧永远拿不到中断；只投设备向量时系统起不来。所以让两次注入交替用
     * `inject_vec` 和 `inject_vec_alt`，等价于"外部设备在正常报事件"。
     */
    uint32_t inject_vec_alt;
    /*
     * `inject-on-pc` 这一路专用的向量（默认 0 = 沿用 inject_vec）。
     *
     * 为什么要单独一个：周期注入被 `inject-lo/hi` 限制在应用区（防止把中断打进
     * 内核，§39.5），可一旦系统在内核里等（`0x40CD2` 那圈自旋），应用区就不再
     * 执行，周期注入等于停摆。这一路挂在**内核等待点**上，用设备向量去喂它，
     * 才能测出"设备 ISR 能不能把等待队列放行"（§42）。
     */
    uint32_t inject_on_pc_vec;
    /*
     * 注入中断的返回地址（诊断口，默认 0 = 用 env->pc）。
     *
     * 为什么单独存：探针发射在本条指令的 TCG 之后（"指令已执行完"才轮到它），
     * 而 env->pc 在 TB 边界上可能是上一个 TB 的陈旧值 —— 实测因此出现过
     * "帧里 PC 是应用地址（0x12005A）、PS 却是内核的 0x1E"这种荒唐组合（§35）。
     * 所以翻译期就把 **pc_next** 传进来（指令已执行 → 返回下一条），受理时用它建帧。
     */
    uint32_t inject_ret_pc;
    /*
     * 注入的地址区间 [lo, hi)（诊断口，hi==0 表示不限）。
     *
     * 为什么需要：实测把中断注入到内核系统调用内部（0x4068A）会让中断帧带上
     * 内核的 PS=0x1E，收尾时把任务的 ILM 永久降级，之后所有等待类服务都被
     * §32 那条闸门挡掉（docs §33/§35）。把注入限制在**应用地址区间**内，
     * 就等价于"外部事件只在用户代码里到达"，PS 不再被污染（docs §36）。
     *
     * 只作用于 inject_every / inject_on_pc；inject_at（一次性踢一脚）不受限。
     */
    uint32_t inject_lo;
    uint32_t inject_hi;
    /*
     * 采样一个 32 位内核变量随时间的取值（诊断用，默认 0 = 关）。
     *
     * 为什么不用 D300_WATCH：把 0x68000004（就绪位图字）那一小段变 MMIO 之后，
     * 只要 TB 里那次访问被重放，QEMU 就要回编当前 TB，而本 target 在那条路上
     * 直接炸 `qemu: fatal: cpu_io_recompile: could not find TB for pc=(nil)`
     * （实测 190,11x 步必崩）。改成"每条 logw_on_pc 执行时读一次 RAM"，
     * 全程不碰地址空间、不动 TLB，天然没有那个问题。
     *
     *   logw_on_pc ：在这个 PC 上采样（传 0x4068A —— 内核服务循环每圈都过，
     *                且此时调度器已经读过位图）
     *   logw_addr  ：要观察的地址（传 0x68000004）
     *
     * 只在值变化时打一行，所以十万次采样也只出几十行。
     */
    uint32_t logw_on_pc;
    uint32_t logw_addr;
    /*
     * 一次性内存转储（诊断用，默认全 0 = 关）。
     *
     * 为什么需要：logw 只能看 4 个字节，而"派发把哪个 PS 存进了任务上下文"
     * 这类问题要看一整块（一个 TCB 44 字节）。用 CPU 侧探针读 RAM 而不是把
     * 地址变成 MMIO，是为了避开本 target 在"TB 内 MMIO 回编"那条路上的
     * fatal（§30.1 记过）。
     *
     *   dumpmem_on_pc  执行到这条 PC 时转储（一般给派发段里的某条）
     *   dumpmem_after  insn_count >= 该值之后才允许转储（把早期启动段滤掉）
     *   dumpmem_addr   起始地址
     *   dumpmem_len    字节数（上限 128）
     */
    uint32_t dumpmem_on_pc;
    uint64_t dumpmem_after;
    uint32_t dumpmem_addr;
    uint32_t dumpmem_len;
    /*
     * PS 变化日志（诊断用，默认 0 = 关）。
     *
     * 为什么单独做：PS 不在内存里（TCB 44 字节里没有 PS 字段，实测见
     * docs §33.2），所以 logw/dumpmem 都看不到它，只能从 CPU 侧打印。
     * 挂在一条高频 PC 上（例如系统调用出口的 reti 0x406E2），只在值变化时
     * 打一行 —— 这是"ILM 什么时候从 0x1F 掉到 0x1E"唯一直接的观测手段。
     */
    uint32_t pslog_on_pc;
    /*
     * SP + 栈顶两字采样（诊断用，默认 0 = 关）。
     *
     * 为什么单独做：`-d cpu` 的寄存器组在 TB 边界上是**滞后**的（PC= 那一行
     * 常常还写着上一条块的首址），所以"reti 之前 SP 到底是多少"抓不准；
     * 而 reti 弹的是 [SP]=PC、[SP+4]=PS，这三样正好要一起看。挂在 reti 那条
     * PC 上，每次执行打一行（上限 splog_max 条，默认 32）。
     *
     * 实测用途：§44.3 两个"跑飞"点都发生在 reti，弹出的却是数据地址
     * （0x68000120 队列头 / 0x68000168 任务 2 的 TCB），要回答"SP 为什么
     * 落在那儿"就得先有这个采样。
     */
    uint32_t splog_on_pc;
    uint32_t splog_max;
    /*
     * 寄存器采样（reglog-on-pc / reglog-max，默认关）：在指定 PC 上打
     * r0..r7 + ps。`-d cpu` 的寄存器组在 TB 边界上有一块滞后，读 ISR 的
     * 操作数时经常对不上 —— 这个探针是"这条指令执行时寄存器到底是什么"的
     * 唯一可靠来源（§52 就是靠它定死 lduh/sth 的地址与数据寄存器）。
     */
    uint32_t reglog_on_pc;
    uint32_t reglog_max;
    /*
     * 寄存器反事实（诊断用，默认 0 = 关）。
     *
     * 用途：某道闸门 `cmp #1, r4` 看起来永远不成立时，直接把 r4 改成 1，
     * 看下游会不会真的走 —— 这比继续猜寄存器来源快得多（§70.5）。
     * 只在该 PC 上改一次，poke-max 语义借用 regset-count。
     */
    uint32_t regset_on_pc;
    uint32_t regset_reg;        /* 0..15 */
    uint32_t regset_val;
    uint32_t regset_max;
    /*
     * 多组形式（regset-set="PC:REG:VAL,PC:REG:VAL,…"，十六进制）。
     * 为什么要多组：显示管理器那串门是"阶梯"（t19 状态 → t22 状态 → flag 10），
     * 一次只改一个寄存器的话，第一道门打开后立刻撞第二道，看不到终点。
     * 逗号分隔、最多 8 组；与单组属性互斥（这份非空时以它为准）。
     */
    char *regset_set;
    /*
     * 有序事件源（`evtat-at` 指定火焰点 PC，默认 0）：
     *   evtat-set="STEP:FLGID:BITS,STEP:FLGID:BITS,…"   （十六进制）
     * 到点后用**真正的 sys_set_flg** 投递（走 fr_eit，会把等待队列上的任务搬回就绪），
     * 而不是像 poke 那样只改内存位。为什么要"按步号"：§78 的链要求先投 bit4、
     * 过若干步再投 bit31 —— poke 只能表达"一直为 1"或"这一刻为 1"。
     */
    char *evtat_set;
    uint32_t evtat_on_pc;
    /*
     * 内存按位 OR（poke-on-pc / poke-addr / poke-mask / poke-max，默认关）：
     * 在指定 PC 上把 `[poke_addr] |= poke_mask`（16 位，大端）。
     *
     * 为什么不用 setflg-on-pc：那条路走 fr_eit 进内核 set_flg，在任务上下文里
     * 高频注入会把内核状态打乱（实测派发塌成 1）。而"置一个事件标志位"本质
     * 就是改 RAM 里的标志字 —— 直接从外部改，不经过内核，语义上等价于
     * "设备/别的任务已经置过这一位"，也不会破坏调度器状态。
     */
    uint32_t poke_on_pc;
    uint32_t poke_addr;
    uint32_t poke_mask;
    uint32_t poke_max;
    uint32_t poke_count;
    /*
     * 多组位一次性保持（`poke-set=ADDR:MASK,ADDR:MASK,…`，最多 8 组，十六进制）。
     * 非空时覆盖 poke-addr/poke-mask。
     *
     * 为什么需要：单组 poke 一次只能喂一条链，而实测有些位会在等待者到来之前
     * 被 `clr_flg` 清掉（§67：flag 17 只 poke 4 次完全无效，持续 poke 才有效果）。
     * 组合实验还得同时保持多条链 —— 所以做成列表。
     */
    char *poke_set;
    /*
     * 用固件自己的 sys_set_flg 投一个外部事件（诊断用，默认全 0 = 关）。
     *
     * 为什么不是直接改内存：事件标志在内核里是一张带等待队列的控制块，
     * 手写内存要同时改 pattern 和把等它的任务搬回就绪队列 —— 那是复刻一遍
     * 内核。改成"替外部中断调一次 svc 0xD0"，语义就是真机上 ISR 干的事
     * （frbox 的 `wake FLAG BITS` 也是这么做的）。
     *
     * setflg_on_pc  非 0 时：每执行到这条 PC，就先投一次事件再继续。
     *               放在指令**之前**，所以"先清后等"那两处（docs §18）
     *               可以先被置位、再被 clr_flg 的清掩码放过去。
     * setflg_id     flag_id（R4）
     * setflg_bits   要置的位（R5）
     */
    uint32_t setflg_on_pc;
    uint32_t setflg_id;
    uint32_t setflg_bits;
    /*
     * setflg 探针的**自复位** latch（复位时清，见 cpu.c 的 fr_cpu_reset_hold）。
     *
     * 为什么必须自复位、不能做一次性：探针插在指令**之前**且 ret_pc = pc，
     * 所以事件投出、内核 reti 回来之后会**第二次**到达同一条 pc。这一次
     * 不能再投（否则无限重投），但**必须把 latch 清掉** —— guest 绕回这个
     * pc 的下一圈还要再投。docs §79 那种"先清后等"的等待循环，每一圈都要
     * 一个事件先于 clr_flg 到。做成永久 one-shot 的话，第二圈起 clr_flg
     * 清完就没人再置位，那个等待点会永久挂住（比活锁更隐蔽）。
     *
     * 已知边角（不为此再加状态机）：若事件投出后内核切了任务、没回到 pc，
     * latch 停在 1，下一次到达 pc 那一圈会少投一次。
     */
    uint32_t setflg_fired;
    /*
     * 调用注入探针（call-on-pc / call-target / call-arg4 / call-ret / call-max，默认关）：
     * 执行到 call_on_pc 这一条之前，替"外部"做一次伪 call：r4=arg4、RP=call_ret
     * （默认 pc+len）、PC=call_target，然后结束本 TB。目标函数 ret 后回到 call_ret，
     * 原指令在下一圈照常执行（call_max 限制次数）。用途：从空闲态/等待态直接
     * 验证某个函数的副作用（ui_events.md §3.2 的 0x1FB472、§3.3 的回调等），
     * 不依赖能否从固件事件链走到那里。
     */
    uint32_t call_on_pc;
    uint32_t call_target;
    uint32_t call_arg4;
    uint32_t call_ret;
    uint32_t call_max;
    uint32_t call_count;
    uint32_t call_frame;   /* 非 0：劫持时先做 enter #call_frame（r14=old SP, r15-=frame*4） */
    uint32_t call_sp;      /* 非 0：劫持前把 r15 换成该值（用安全栈） */
    uint32_t call_noint;   /* 非 0：劫持时清 PS.I（屏蔽外部节拍中断，让被调块一口气跑完） */
    uint64_t call_after_step; /* 非 0：insn_count >= call_after_step 才触发 call-on-pc */
    uint32_t call2_target;    /* 可选第二次调用目标（复用 call-on-pc） */
    uint64_t call2_after_step; /* 非 0：insn_count >= call2_after_step 才触发 call2 */
    char *call_seq;           /* 多步串行调用: target:r4:r5:r6:r7;... (值 r0 表示复用上次返回值) */
    uint32_t call_seq_idx;
    /*
     * pc == 0 停机制（property pc0-stop，默认 0 = 只记一条日志）。
     *
     * 为什么要它：启动链走到头时 `ret` / `reti` 会把 PC 弹成 0（frbox 侧
     * 早已记下这条结论 —— "正常启动一定在 main 返回后 reti 弹 PC=0"）。
     * 之前 QEMU 会继续从 0 往下**每 2 字节一条**地取指（0x0000 解成
     * `ld r0,r0`），每个地址都是新 TB，TB 缓存被打爆：实测第 260k 步
     * 3.9 s、第 270k 步已经 >12 s，看起来像"卡住"，其实是翻译抖动。
     * 打开这个开关就在首次取指到 0 的那一刻写快照并退出，把"卡住"变成
     * 一句可判定的话。默认关，保证既有闸门的运行路径逐位不变。
     */
    uint32_t pc0_stop;
    uint32_t irq_fired;    /* 一次性：注入已发出（复位时清） */
    uint32_t irq_pending;  /* 注入探针：已请求、待受理（不可受理就丢弃） */
    uint32_t irq_vec;
    uint32_t irq_level;
    /*
     * 设备请求的**锁存位图**（多个源可以同时挂起，docs §51）。
     *
     * 原来只有一个 irq_pending/irq_vec 槽：谁后请求谁盖掉前面的。实测代价很直接
     * —— 0x44 派发请求（vec 0x3F/lvl 0x1E）在 boot 期会被挡住几十步，这期间任何
     * 设备请求都会把它顶掉；反过来 tick 也会顶掉设备事件，于是"请求 27 次、受理
     * 11 次"这种数字怎么都对不上。真硬件是一个向量一个 pending 位，仲裁时挑
     * 优先级最高（级别号最小）且当前 ILM 允许的那一个。
     */
    uint8_t irq_pend[256];
    uint8_t irq_lvl[256];
    char *trace_file;      /* property trace-file */
    char *dump_file;    /* property dump-file */
    /*
     * 快照时顺带 dump 一段客户机内存（默认关）：memdump-file / memdump-addr /
     * memdump-len。用途：call-on-pc 跑完 UI 绘制后把 0x9F3E2B20 的 640×480
     * 帧缓冲取出来看（2026-12-15 新增的 VRAM 区）。
     */
    char *memdump_file;    /* property memdump-file（空=不 dump） */
    uint32_t memdump_addr; /* property memdump-addr */
    uint32_t memdump_len;  /* property memdump-len */

    /*
     * 运行时操作通道（interactive ops，默认关；见 results/analysis/interactive_ops_design.md）：
     *   live_cmd_file     ：命令文件路径（NULL/空 = 关；翻译期就不插 helper，零开销）
     *   live_cmd_pc       ：命中该 PC 时检查命令（默认 0x407DC = 空闲任务 `bra -1` 自旋点；
     *                       传 0 关掉按 PC 触发）
     *   live_cmd_rp_lo/hi ：可选的调用者过滤（按 RP=dr1 即 call 压入的返回地址）：仅当
     *                       lo <= RP < hi 时才应用命令；两者都为 0 时不过滤（默认）。
     *                       用于把共享出队函数 0x138CA0 上的注入限定在 UI 等待包装器
     *                       (0x138D4C..0x139130) 的调用点，避免其它任务抢先消费事件。
     *   live_cmd_every    ：>0 时每 N 条指令也检查一次（预算递减，0 = 只按 PC）
     *   live_cmd_poll_ms  ：两次读命令文件的最小间隔（毫秒；0 = 每次命中都读；默认 20）
     *   live_cmd_budget   ：live_cmd_every 的剩余预算（运行态，复位时重置）
     *
     * 命令文件由前端（qemu-fr/tools/run-ui.sh --op + d300_view.py --op）维护；
     * helper 读文件并直接写客户机 RAM（只写可写 RAM、大端、自然对齐），不碰
     * MMIO、不改 PC/寄存器，所以不需要 exit_tb。文件内容不变则跳过；前端每次
     * 更新都写递增 seq/ts 注释，保证同一键连按也能被识别为新内容。
     */
    char *live_cmd_file;
    uint32_t live_cmd_pc;
    uint32_t live_cmd_rp_lo;  /* 仅当命中 PC 时 RP(dr1) 落在 [lo,hi) 才应用（0/0 = 不过滤） */
    uint32_t live_cmd_rp_hi;
    uint64_t live_cmd_every;
    uint32_t live_cmd_poll_ms;
    uint64_t live_cmd_budget;
} FRCPUState;

static inline uint32_t fr_get_ps(const CPUArchState *env)
{
    return env->ps & FR_PS_MASK;
}

/*
 * 写 PS：S 位变化时在 SSP/USP 之间换栈。
 * 与 fr_emu.py 的 @ps.setter 逐句一致：
 *   旧 S=0 → dr[2] = R15；旧 S=1 → dr[3] = R15
 *   新 S=1 → R15 = dr[3]；新 S=0 → R15 = dr[2]
 */
static inline void fr_set_ps(CPUArchState *env, uint32_t v)
{
    unsigned old_s = FR_PS_S(env->ps);
    unsigned new_s = FR_PS_S(v);

    if (new_s != old_s) {
        if (old_s == 0) {
            env->ssp = env->r[15];
        } else {
            env->usp = env->r[15];
        }
        env->r[15] = new_s ? env->usp : env->ssp;
    }
    env->ps = v & FR_PS_MASK;
}

void fr_request_irq(CPUArchState *env, unsigned vec, unsigned level);
void fr_cancel_irq(CPUArchState *env, unsigned vec);
/*
 * 从 ISR 返回（reti）之后重新拉一次中断线（docs §51）。
 *
 * 为什么必须有这一条：guest 停在单指令自环里时 TB 之间是直连的，主循环根本
 * 不回来 —— 一个"在 ISR 期间挂起"的设备请求只能等到下一次 cpu_exit 才有机会
 * 被仲裁，而那一刻可能在一万步之后。实测 vec 0x1B 在 793593 挂起后，到 80 万
 * 步结束都没被看过一眼（pending 位一直挂着）。硬件的行为是"每条指令边界都看
 * 一眼中断线"，reti 恢复 PS 正是那个边界。
 */
void fr_irq_recheck(CPUArchState *env);

/* bank: 0 = SSP, 1 = USP（fr_emu.py:255-267） */
static inline uint32_t fr_get_sp(const CPUArchState *env, int bank)
{
    if ((int)FR_PS_S(env->ps) == bank) {
        return env->r[15];
    }
    return bank ? env->usp : env->ssp;
}

static inline void fr_set_sp(CPUArchState *env, int bank, uint32_t val)
{
    if ((int)FR_PS_S(env->ps) == bank) {
        env->r[15] = val;
    } else if (bank == 0) {
        env->ssp = val;
    } else {
        env->usp = val;
    }
}

/*
 * FRCPU:
 * @env: #FRCPUState
 */
struct ArchCPU {
    CPUState parent_obj;

    FRCPUState env;
};

struct FRCPUClass {
    CPUClass parent_class;

    DeviceRealize parent_realize;
    ResettablePhases parent_phases;
};

#define CPU_RESOLVING_TYPE TYPE_FR_CPU

/*
 * TB 起始状态（QEMU 8.2 要求每个 target 在 cpu.h 里提供）。
 * 少这一个内联函数，accel/tcg/cpu-exec.c 与 translate-all.c 会报
 * implicit declaration of 'cpu_get_tb_cpu_state'（加 -Werror 后直接失败）。
 *
 * 现在没有需要参与 TB 键的 CPU 状态位：PC 是 16 位对齐的字节地址，
 * 无 MMU、无用户态、无 FPU 上下文。阶段 2 引入延迟槽时，如果要把
 * "当前处于延迟槽"写进 flags，改这里并在 translate.c 里读 dc->base.flags。
 */
static inline void cpu_get_tb_cpu_state(CPUArchState *env, vaddr *pc,
                                        uint64_t *cs_base, uint32_t *flags)
{
    *pc = env->pc;
    *cs_base = 0;
    *flags = 0;
}

/*
 * 无 MMU：cputlb.c 的 get_page_addr_code_hostp() 会调 cpu_mmu_index(env, true)。
 * 返回 0 表示永远走"物理地址即虚拟地址"的内核态路径。
 */
static inline int cpu_mmu_index(CPUArchState *env, bool ifetch)
{
    return 0;
}

/* ---- TCG 侧接口（translate.c 提供） ---- */
void fr_translate_init(void);
void fr_restore_state_to_opc(CPUState *cs, const TranslationBlock *tb,
                             const uint64_t *data);

/* ---- CPU 侧接口（cpu.c 提供） ---- */
void fr_cpu_dump_state(CPUState *cs, FILE *f, int flags);
void fr_cpu_list(void);

#ifndef CONFIG_USER_ONLY
/* ---- 异常与中断（helper.c 提供） ---- */
void fr_cpu_do_interrupt(CPUState *cs);
bool fr_cpu_exec_interrupt(CPUState *cs, int int_req);
hwaddr fr_cpu_get_phys_page_debug(CPUState *cs, vaddr addr);
#endif

#define cpu_list fr_cpu_list

/*
 * 必须最后包含：cpu-all.h 直接使用 TARGET_LONG_SIZE / TARGET_PAGE_BITS。
 */
#include "exec/cpu-all.h"

#endif /* FR_CPU_H */
