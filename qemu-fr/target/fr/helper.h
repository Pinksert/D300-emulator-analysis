/*
 * FR30/FR60 TCG helpers
 *
 * 这个文件会被 QEMU 的 helper 框架展开三次：
 *   1. exec/helper-proto.h  → 生成 helper_xxx() 原型
 *   2. exec/helper-gen.h    → 生成 gen_helper_xxx() 内联
 *   3. exec/helper-info.c.inc → 生成 TCGHelperInfo 表项
 *
 * 因此这里**只能**是纯 DEF_HELPER_* 列表：
 *   - 不能加 #ifndef 防重包含宏（否则第 2、3 次展开会被跳过，
 *     直接表现为 "implicit declaration of function 'gen_helper_fr_illegal'"）
 *   - 不能 #include "exec/helper-proto.h"（会与上层的 HELPER_H 定义互相打断，
 *     表现为 helper-info.c.inc:86 "#include expects FILENAME"）
 *
 * 上层（translate.c）负责：
 *     #define HELPER_H "helper.h"
 *     #include "exec/helper-info.c.inc"
 *     #undef HELPER_H
 */

/* 非法/未实现指令：记录日志并停机。noreturn 由 helper-head.h 映射为
 * G_NORETURN void + TCG_CALL_NO_RETURN。 */
DEF_HELPER_1(fr_illegal, noreturn, env)

/* 快照探针：把 R0-R15/PC/PS/6 个专用寄存器写成 JSON 后退出。
 * 由 translate.c 在 pc == env->dump_at 那条指令前插入。 */
DEF_HELPER_2(fr_dump, noreturn, env, i32)   /* env, 本条指令的 pc */
DEF_HELPER_2(fr_trace, void, env, i32)      /* 逐指令 trace：pc */
DEF_HELPER_2(fr_pc0, void, env, i32)        /* 取指到 0：记一条；pc0-stop 时写快照退出 */
DEF_HELPER_1(fr_arm_irq, void, env)         /* 注入门槛 latch（执行到 arm-pc 即置位） */
DEF_HELPER_2(fr_set_flg, i32, env, i32)    /* 用固件自己的 sys_set_flg 投一个事件；返回本次是否真投了 */
DEF_HELPER_3(fr_raise_irq, void, env, i32, i32)   /* pc = 探针地址；vec = 0 时用 inject_vec */       /* 请求一条硬件中断（不跳转） */

/* ---- 阶段 2：语义原语（fr_ops.h 的 C 实现在 helper 里包一层） ----
 * 加/减必须改 CCR，而 CCR 在 env->ps 里（cpu_ps 是同一块内存），
 * 交给 helper 做比在 TCG 里拼进位/溢出判定可靠。
 */
DEF_HELPER_4(fr_op_add, i32, env, i32, i32, i32)
DEF_HELPER_4(fr_op_sub, i32, env, i32, i32, i32)
DEF_HELPER_4(fr_op_cmp, void, env, i32, i32, i32)

/* btstl/btsth：只有 Z、N 变，C/V 保留（fr_emu.py:545-550） */
DEF_HELPER_2(fr_op_btst, void, env, i32)

/* mov 专用寄存器：dr2/dr3 要按当前 S 位选 SSP/USP */
DEF_HELPER_2(fr_get_dr, i32, env, i32)
DEF_HELPER_3(fr_set_dr, void, env, i32, i32)

/* mov PS：写 PS 必须走 fr_set_ps（S 位变化要换栈） */
DEF_HELPER_1(fr_get_ps, i32, env)
DEF_HELPER_2(fr_set_ps, void, env, i32)

/* ---- 阶段 2 第二批：逻辑/移位/乘除/CCR/检索 ---- */
DEF_HELPER_2(fr_op_zn, i32, env, i32)              /* 只置 N/Z，返回 v */
DEF_HELPER_4(fr_op_shift, i32, env, i32, i32, i32) /* x, amt, kind(0 lsl,1 lsr,2 asr) */
DEF_HELPER_4(fr_op_mul, void, env, i32, i32, i32)  /* 0 mul,1 mulu,2 mulh,3 muluh */
DEF_HELPER_2(fr_op_div0s, void, env, i32)
DEF_HELPER_1(fr_op_div0u, void, env)
DEF_HELPER_2(fr_op_div1, void, env, i32)
DEF_HELPER_2(fr_op_div2, void, env, i32)
DEF_HELPER_1(fr_op_div3, void, env)
DEF_HELPER_1(fr_op_div4s, void, env)
DEF_HELPER_3(fr_op_ccr, void, env, i32, i32)       /* u8, and=1 / or=0 */
DEF_HELPER_3(fr_op_srch, i32, env, i32, i32)       /* v, kind(0 srch0,1 srch1,2 srchc) */
DEF_HELPER_3(fr_op_int, void, env, i32, i32)       /* vec, ret_pc */
DEF_HELPER_2(fr_op_inte, void, env, i32)          /* ret_pc（INTE 无操作数） */
DEF_HELPER_2(fr_cop_trap, void, env, i32)         /* ret_pc（cop* 无协处理器陷阱 #7） */
DEF_HELPER_1(fr_op_reti, void, env)
DEF_HELPER_2(fr_logw, void, env, i32)       /* 采样一个 32 位内核变量（只读 RAM） */
DEF_HELPER_2(fr_dumpmem, void, env, i32)    /* 一次性转储一段 RAM（只读，不碰地址空间） */
DEF_HELPER_2(fr_pslog, void, env, i32)      /* PS 变化日志（PS 不在内存里，只能这样看） */
DEF_HELPER_2(fr_splog, void, env, i32)      /* SP + [SP]/[SP+4] 采样（reti 弹帧前） */
DEF_HELPER_2(fr_reglog, void, env, i32)     /* r0..r7 + ps 采样（reglog-on-pc） */
DEF_HELPER_2(fr_regset, void, env, i32)     /* 改一个寄存器（regset-on-pc，反事实） */
DEF_HELPER_3(fr_callprobe, i32, env, i32, i32)  /* 伪 call 注入（call-on-pc）；返回本次是否真劫持了 */
DEF_HELPER_2(fr_evtat, i32, env, i32)      /* 到点投一次 set_flg（evtat-set）；返回本次是否真投了 */
DEF_HELPER_2(fr_poke, void, env, i32)       /* [poke-addr] |= poke-mask（不碰内核） */
DEF_HELPER_2(fr_live_cmd, void, env, i32)   /* 运行时操作通道：读 live-cmd 文件写 RAM */
DEF_HELPER_4(fr_flash_store, void, env, i32, i32, i32) /* D300_FLASH 写后钩子：addr,val,size */
DEF_HELPER_4(fr_flash_load, i32, env, i32, i32, i32)  /* D300_FLASH 读后钩子：addr,val,size -> 覆盖值 */
DEF_HELPER_2(fr_tick, void, env, i32)       /* 系统节拍：每 tick-every 条指令拉 vec 0x18 */
DEF_HELPER_2(fr_evt, void, env, i32)        /* 设备事件：每 evt-every 条指令拉 vec 0x1B */
DEF_HELPER_2(fr_evt2, void, env, i32)       /* 第二路设备事件：vec 由 evt2-vec 指定 */
DEF_HELPER_1(fr_psnote, void, env)          /* ILM 任何来源的变化都记一条（D300_PSDBG） */
DEF_HELPER_2(fr_intnote, void, env, i32)     /* 每次 int #n 记一条 PS（D300_PSDBG，前 80 条） */

