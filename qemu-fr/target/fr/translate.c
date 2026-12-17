/*
 * FR30/FR60 TCG 翻译前端（阶段 1：骨架 + 自动生成的解码器接入）
 *
 * 8.2 适配要点：
 *   1. helper 三件套的顺序必须是
 *          exec/helper-proto.h   (原型)
 *          exec/helper-gen.h     (gen_helper_*)
 *          #define HELPER_H "helper.h"
 *          exec/helper-info.c.inc (TCGHelperInfo 表)
 *          #undef  HELPER_H
 *      且 helper.h 本身不能有 include guard / 不能回头包含 helper-proto.h。
 *   2. gen_intermediate_code() 的 pc 参数类型是 target_ulong（8.2 的
 *      translator.h 原型），**不是** vaddr —— 8.2 起 vaddr 是 uint64_t，
 *      写成 vaddr 会与头文件原型冲突，gcc 就报 "no previous prototype"。
 *      translator.h 已经提供了原型，这里不要再声明一遍，否则会触发
 *      -Wredundant-decls（QEMU 默认开启且 -Werror）。
 *   3. decode_insn16/32/48 由 meson 的 --static-decode 生成 static 函数，
 *      所以不存在 -Wmissing-prototypes。
 */

#ifndef NEED_CPU_H
#define NEED_CPU_H
#endif

#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/exec-all.h"
#include "tcg/tcg-op.h"
#include "exec/cpu_ldst.h"
#include "exec/helper-proto.h"
#include "exec/helper-gen.h"
#include "exec/translator.h"
#include "exec/log.h"

#define HELPER_H "helper.h"
#include "exec/helper-info.c.inc"
#undef HELPER_H

#include "insn-width.h"

enum {
    DISAS_TB_EXIT = DISAS_TARGET_0,  /* 结束 TB，下一条指令从 pc_next 继续 */
    DISAS_JUMP,                      /* 结束 TB，cpu_pc 已就绪，goto_ptr */
    DISAS_UPDATE,
    DISAS_EXIT,
};

typedef struct DisasContext {
    DisasContextBase base;
    CPUArchState *env;
    bool has_cond_branch;
    uint32_t branch_target;
    uint32_t branch_fallthrough;
    TCGv_i32 branch_cond; /* NULL 表示无条件 bra */

} DisasContext;

static TCGv_i32 cpu_r[16];
static TCGv_i32 cpu_pc;
static TCGv_i32 cpu_ps;
static TCGv_i32 cpu_tbr;
static TCGv_i32 cpu_rp;
static TCGv_i32 cpu_ssp;
static TCGv_i32 cpu_usp;
static TCGv_i32 cpu_mdh;
static TCGv_i32 cpu_mdl;
static TCGv_i64 cpu_insn;   /* 已执行指令数，快照里的 steps */
static TCGv_i64 cpu_inject_budget; /* 周期注入剩余预算（运行期读写） */
static TCGv_i64 cpu_tick_budget;   /* 系统节拍剩余预算 */
static TCGv_i64 cpu_evt_budget;    /* 设备事件剩余预算 */
static TCGv_i64 cpu_evt2_budget;   /* 第二路设备事件剩余预算 */
static TCGv_i64 cpu_live_cmd_budget; /* 运行时操作通道按步轮询剩余预算 */
static TCGv_i32 cpu_pending_pc;      /* 延迟槽欠账：跳转目标 */
static TCGv_i32 cpu_pending_valid;   /* 0/1：条件分支不成立时为 0 */

void fr_translate_init(void)
{
    static const char *const regnames[16] = {
        "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7",
        "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"
    };
    int i;

    for (i = 0; i < 16; i++) {
        cpu_r[i] = tcg_global_mem_new_i32(tcg_env,
                                          offsetof(CPUArchState, r[i]),
                                          regnames[i]);
    }
    cpu_pc = tcg_global_mem_new_i32(tcg_env, offsetof(CPUArchState, pc), "PC");
    cpu_ps = tcg_global_mem_new_i32(tcg_env, offsetof(CPUArchState, ps), "PS");
    cpu_tbr = tcg_global_mem_new_i32(tcg_env, offsetof(CPUArchState, tbr), "TBR");
    cpu_rp = tcg_global_mem_new_i32(tcg_env, offsetof(CPUArchState, rp), "RP");
    cpu_ssp = tcg_global_mem_new_i32(tcg_env, offsetof(CPUArchState, ssp), "SSP");
    cpu_usp = tcg_global_mem_new_i32(tcg_env, offsetof(CPUArchState, usp), "USP");
    cpu_mdh = tcg_global_mem_new_i32(tcg_env, offsetof(CPUArchState, mdh), "MDH");
    cpu_mdl = tcg_global_mem_new_i32(tcg_env, offsetof(CPUArchState, mdl), "MDL");
    cpu_insn = tcg_global_mem_new_i64(tcg_env,
                                      offsetof(CPUArchState, insn_count),
                                      "insn_count");
    cpu_inject_budget = tcg_global_mem_new_i64(
        tcg_env, offsetof(CPUArchState, inject_budget), "inject_budget");
    cpu_tick_budget = tcg_global_mem_new_i64(
        tcg_env, offsetof(CPUArchState, tick_budget), "tick_budget");
    cpu_evt_budget = tcg_global_mem_new_i64(
        tcg_env, offsetof(CPUArchState, evt_budget), "evt_budget");
    cpu_evt2_budget = tcg_global_mem_new_i64(
        tcg_env, offsetof(CPUArchState, evt2_budget), "evt2_budget");
    cpu_live_cmd_budget = tcg_global_mem_new_i64(
        tcg_env, offsetof(CPUArchState, live_cmd_budget), "live_cmd_budget");
    cpu_pending_pc = tcg_global_mem_new_i32(tcg_env,
                                            offsetof(CPUArchState, pending_pc),
                                            "pending_pc");
    cpu_pending_valid = tcg_global_mem_new_i32(
        tcg_env, offsetof(CPUArchState, pending_valid), "pending_valid");
}

/*
 * decodetree 为 48 位窗口生成的 decode_insn48_load() 会调用本函数：
 *   decode_insn48_load_bytes(ctx, insn, 0, 6)
 * 只读 6 字节，按大端塞进 uint64_t 高 48 位（低 16 位留 0），
 * 与 fr_emu.py 的 int.from_bytes(..., "big") 口径一致。
 */
static uint64_t decode_insn48_load_bytes(DisasContext *ctx, uint64_t insn,
                                         int ofs, int len)
{
    int i;

    for (i = ofs; i + 2 <= len; i += 2) {
        uint16_t h = translator_lduw(ctx->env, &ctx->base,
                                     ctx->base.pc_next + i);
        insn |= (uint64_t)h << (64 - (i + 2) * 8);
    }
    return insn;
}

#include "decode-insns16.c.inc"
#include "decode-insns32.c.inc"
#include "decode-insns48.c.inc"

/*
 * 兜底：168 条编码现在都有手写语义，这个函数暂时没有调用者。
 * 保留它是为了「某个编码漏实现」时的降级路径——生成器只要有一条不在
 * implemented.txt 里，就会重新产占位并调用它。加 G_GNUC_UNUSED 是因为
 * QEMU 默认 -Werror=unused-function。
 */
static bool G_GNUC_UNUSED fr_trans_unimplemented(DisasContext *ctx, void *a,
                                                 const char *mnemonic, int width)
{
    (void)a;
    qemu_log_mask(LOG_GUEST_ERROR,
                  "FR: %s（%d 位）尚未实现 @0x%08x\n",
                  mnemonic, width, (uint32_t)ctx->base.pc_next);
    gen_helper_fr_illegal(tcg_env);
    ctx->base.is_jmp = DISAS_NORETURN;
    return true;
}

#include "insns-stubs.h"

/* 阶段 2 的手写语义。必须在 insns-stubs.h 之后：这里的 trans_* 与占位
 * 同名，生成器按 implemented.txt 跳过占位，两不冲突。 */
#include "insns-impl.c"

static void fr_tr_init_disas_context(DisasContextBase *dcbase, CPUState *cs)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);

    ctx->env = cpu_env(cs);
    ctx->has_cond_branch = false;
    ctx->branch_target = 0;
    ctx->branch_fallthrough = 0;
    ctx->branch_cond = NULL;
}

static void fr_tr_tb_start(DisasContextBase *dcbase, CPUState *cs)
{
}

static void fr_tr_insn_start(DisasContextBase *dcbase, CPUState *cs)
{
    /* 8.2 的 tcg_gen_insn_start() 直接吃 target_ulong，不需要 TCGv，
     * 也不用 container_of()，因此不存在"ctx 未使用"的 -Werror。 */
    tcg_gen_insn_start(dcbase->pc_next);
}

/* 翻译期解析 regset-set（格式 PC:REG:VAL,...），仅在命中 PC 时插 helper */
/* 当未开启任何按步精确探针/周期中断时，可在 TB 出口批量累加 cpu_insn */
static inline bool fr_needs_exact_insn(const CPUArchState *env)
{
    return env->dump_at != 0 ||
           env->dump_step != 0 ||
           env->trace_limit != 0 ||
           env->inject_at != 0 ||
           env->inject_every != 0 ||
           env->tick_every != 0 ||
           env->evt_every != 0 ||
           env->evt2_every != 0 ||
           (env->live_cmd_every != 0 && env->live_cmd_file != NULL &&
            *env->live_cmd_file != '\0');
}

static bool fr_regset_pc_match(const char *s, uint32_t pc)
{
    static const char *cached_s;
    static uint32_t pcs[8];
    static unsigned n_pcs;
    unsigned i;

    if (unlikely(cached_s != s)) {
        const char *p = s;

        cached_s = s;
        n_pcs = 0;
        while (p != NULL && *p != '\0' && n_pcs < 8) {
            char *end = NULL;
            unsigned long a = strtoul(p, &end, 16);

            if (end == p) {
                break;
            }
            pcs[n_pcs++] = (uint32_t)a;
            /* 跳到下一组逗号之后 */
            p = strchr(end, ',');
            if (p == NULL) {
                break;
            }
            p++;
        }
    }
    for (i = 0; i < n_pcs; i++) {
        if (pcs[i] == pc) {
            return true;
        }
    }
    return false;
}

static void fr_tr_translate_insn(DisasContextBase *dcbase, CPUState *cs)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);
    uint32_t pc = ctx->base.pc_next;
    uint16_t half;

    /*
     * 防止跑飞到未映射高地址（如 0xFFFFFF90..0xFFFFFFFE）时，每次取指都
     * 穿透 unassigned_mem 并引发单条 TB 反复重译（实测退化 ~640x）。
     * Nikon D300 在 0xFFFF0000..0xFFFFFFFF 无可执行镜像。
     */
    if (unlikely(pc >= 0xFFFF0000u)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "FR: 取指越界到未映射高地址 @0x%08x（已停机防止 TB 抖动）\n",
                      pc);
        tcg_gen_movi_i32(cpu_pc, pc);
        gen_helper_fr_illegal(tcg_env);
        ctx->base.pc_next = pc + 2;
        ctx->base.is_jmp = DISAS_NORETURN;
        return;
    }

    half = translator_lduw(ctx->env, &ctx->base, pc);
    unsigned len = fr_insn_width[half >> 4];
    bool ok = false;

    /*
     * pc == 0 探针：`ret` / `reti` 把 PC 弹成 0 是启动链走到头的指纹
     * （frbox 侧结论：正常启动在 main 返回后 reti 弹 PC=0）。插在 TB 里，
     * 只在翻译这个 TB 时判一次，运行期零开销；行为见 helper.c 的 fr_pc0。
     */
    if (unlikely(pc == 0)) {
        gen_helper_fr_pc0(tcg_env, tcg_constant_i32(pc));
    }

    /*
     * 投事件：执行到 setflg-on-pc 这一条时，先替"外部中断"调一次
     * sys_set_flg，再继续执行本条指令。放在指令**之前**是有意的 ——
     * 固件那两处"先 clr_flg 再等"的清掩码只保留目标位，所以事件必须
     * 在 clear 之前到，才不会被自己清掉（见 docs/realos-dispatch.md §18）。
     *
     * 2026-12-15 修（B1 活锁）：原来这里无条件 exit_tb + DISAS_NORETURN
     * + return —— return 发生在 decode **之前**，所以探针指向的那条指令
     * 在属性置位期间**从来没有被翻译进任何 TB**；而内核 reti 回到同一条
     * pc 后又命中同一个已缓存的 TB，helper 再投一次 → 无限重投。
     *
     * 现在改成**运行期条件** exit：helper 返回"本次是否真投了"，只有真投
     * 才 exit（此时 env->pc 已是向量入口，绝不能写 cpu_pc 覆盖它）；内核
     * reti 回来那一次 latch 挡住（返回 0）→ 不 exit → 本条指令终于被翻译
     * 并执行。latch 自复位，所以下一圈绕回来还能再投。
     */
    if (unlikely(ctx->env->setflg_on_pc != 0 &&
                 pc == ctx->env->setflg_on_pc)) {
        TCGv_i32 fired = tcg_temp_new_i32();
        TCGLabel *no_fire = gen_new_label();

        gen_helper_fr_set_flg(fired, tcg_env, tcg_constant_i32(pc));
        tcg_gen_brcondi_i32(TCG_COND_EQ, fired, 0, no_fire);
        tcg_gen_exit_tb(NULL, 0);     /* 投了：env->pc 已是向量入口，别覆盖 */
        gen_set_label(no_fire);
        /* 不 return、不设 NORETURN：本条指令必须照常翻译进这个 TB。 */
    }

    /*
     * 注入门槛：翻译到 inject-arm-pc 那一条时插一个纯 env 的 helper，
     * 之后周期注入才开始真正请求中断（cpu.h 里写了为什么不用"读内存非 0"）。
     */
    if (unlikely(ctx->env->inject_arm_pc != 0 &&
                 pc == ctx->env->inject_arm_pc)) {
        gen_helper_fr_arm_irq(tcg_env);
    }

    /*
     * 快照探针：翻译到「目标 PC 那一条」时插入 fr_dump()。
     * 探针在 trans_* 之前，快照里的 steps = 已经提交的指令数
     * （insn_count 在每条指令**执行完之后**才自增，见本函数末尾）。
     */
    if (unlikely(ctx->env->dump_at != 0 && pc == ctx->env->dump_at)) {
        gen_helper_fr_dump(tcg_env, tcg_constant_i32(pc));
        /* 必须推进 pc_next：translate-all.c 会断言 tb->size != 0。
         * helper 本身 noreturn，这个值不会被真正用到。 */
        ctx->base.pc_next = pc + len;
        ctx->base.is_jmp = DISAS_NORETURN;
        return;
    }

    /*
     * 按「已执行指令数」停机，调试用：PC 在循环里会重访，dump-at 只能给
     * 「首次执行到某条」，没法逐指令对齐；这个按步数对齐两边状态最直接。
     * dump_step = N 表示「执行完 N 条之后」的那一刻，与 frbox 的 steps 同口径。
     */
    if (unlikely(ctx->env->dump_step != 0)) {
        TCGLabel *skip = gen_new_label();

        tcg_gen_brcondi_i64(TCG_COND_NE, cpu_insn,
                            (int64_t)ctx->env->dump_step, skip);
        gen_helper_fr_dump(tcg_env, tcg_constant_i32(pc));
        gen_set_label(skip);
    }

    switch (len) {
    case 2:
        ok = decode_insn16(ctx, half);
        break;
    case 4:
        ok = decode_insn32(ctx, translator_ldl(ctx->env, &ctx->base, pc));
        break;
    case 6:
        /* 48 位窗口：必须先由生成的 loader 取出 6 字节，再交给解码树。
         * 直接传 0 会永远落到 return false。 */
        ok = decode_insn48(ctx, decode_insn48_load(ctx));
        break;
    default:
        break;
    }

    if (!ok) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "FR: 无法解码 0x%04x @0x%08x\n", half, pc);
        gen_helper_fr_illegal(tcg_env);
        ctx->base.is_jmp = DISAS_NORETURN;
        len = 2;
    }
    ctx->base.pc_next = pc + len;

    /*
     * 指令"提交"后才计数。
     *
     * 原因（2026-12-06 实测）：QEMU 的 softmmu 快路径遇到 MMIO/TLB 缺失时，
     * 会先退出 TB、再由主循环从**同一条指令**重新进来执行（第一次只是探路，
     * 设备回调还没被调用）。计数若放在指令前面，每条 MMIO 指令就会多记一次
     * ——A 段实测正好多 597 条，把 PLL 的 tick 时刻整体推后。
     * 放在这里之后，只有真正执行完的那一次才 +1；副作用是"执行第 k 条时
     * insn_count == k-1"，与 frbox 的 step_count（step 之后才自增）完全同口径。
     */
    if (fr_needs_exact_insn(ctx->env)) {
        tcg_gen_addi_i64(cpu_insn, cpu_insn, 1);
    }

    if (unlikely(ctx->env->trace_limit != 0)) {
        gen_helper_fr_trace(tcg_env, tcg_constant_i32(pc));
    }


    /*
     * 延迟槽收尾：本条（延迟槽指令）已经翻译完，现在跳目标。
     * 条件分支用 movcond 选「目标 / 下一条」，无条件直接搬。
     * 注意必须走 DISAS_JUMP：cpu_pc 此时已有值，tb_stop 会 lookup_and_goto_ptr。
     */
    /*
     * 延迟槽"还账"：如果本条是某个 :d 分支的延迟槽，执行完必须跳到
     * pending_pc。状态在 env 里，所以即使 TB 因为 MMIO/TLB 缺失中途退出、
     * 这条指令被重放，欠账也还在（这正是旧实现丢跳转的原因）。
     *
     * 只在 TB 的第一条指令后面插检查：按约定 :d 分支一定会结束自己的 TB，
     * 所以延迟槽永远是某个 TB 的首条指令。pending 为 0 时什么都不做，
     * 正常指令只多一条 brcond。
     *
     * ⚠ 曾试过"去掉 is_jmp == DISAS_NEXT 无条件插"（想覆盖"延迟槽里放分支"
     * 这个理论上非法却可能被汇编器生成的形态）。实测**打穿黄金基线**：
     * B 段 steps 191519 → 191515、13 个检查点里 5 个失配。
     * 所以条件保留原样；要再动，先构造出真实用例让两端同时对上
     * （见 docs/code-review-handover.md §7.8）。
     */
    if (ctx->base.pc_first == pc && ctx->base.is_jmp == DISAS_NEXT) {
        TCGLabel *no_pending = gen_new_label();

        tcg_gen_brcondi_i32(TCG_COND_EQ, cpu_pending_valid, 0, no_pending);
        tcg_gen_mov_i32(cpu_pc, cpu_pending_pc);
        tcg_gen_movi_i32(cpu_pending_valid, 0);
        tcg_gen_exit_tb(NULL, 0);
        gen_set_label(no_pending);
    }

    /*
     * 中断注入（阶段 3 调试口 / L2 界面驱动）：执行完第 inject_at 条指令后
     * 请求一次中断，走真实的 fr_cpu_exec_interrupt 仲裁（I 位 + ILM）。
     *
     * 放在函数最末尾，因为必须已经知道这条指令自己有没有跳转：
     *   - reti / jmp / 分支已经算好 cpu_pc（或 env->pc）时，**不能**再写 pc，
     *     否则会把它覆盖掉。实测：0x0407D8 是 reti，弹栈到 0x0407DC，
     *     注入点若写 pc+len 就变成 0x0407DA，返回地址差 2，往后 36 步
     *     才在一条 ld 上暴露；
     *   - 只有"顺序执行"的指令才需要主动结束 TB（pc 写成本条的下一条），
     *     目的是让主循环在**下一条之前**检查中断。
     *   - 已经结束 TB 的指令（DISAS_JUMP/TB_EXIT/NORETURN）只需置中断位，
     *     主循环下一次迭代就会仲裁，返回地址天然是跳转目标。
     */
    /*
     * 变量采样：翻译到 logw_on_pc 时插一次只读 RAM 的采样（不退出 TB、
     * 不碰地址空间，所以能和注入块共存）。
     */
    if (unlikely(ctx->env->logw_on_pc != 0 && pc == ctx->env->logw_on_pc)) {
        gen_helper_fr_logw(tcg_env, tcg_constant_i32(pc));
    }

    /*
     * 一次性内存转储（dumpmem-*）：同样只读 RAM、不退出 TB。
     * done 标志和 insn_count 门槛都在 helper 里判，翻译期只插一次调用。
     */
    if (unlikely(ctx->env->dumpmem_on_pc != 0 &&
                 pc == ctx->env->dumpmem_on_pc)) {
        gen_helper_fr_dumpmem(tcg_env, tcg_constant_i32(pc));
    }

    /* PS 变化日志：PS 不在内存里，只能从 CPU 侧打 */
    if (unlikely(ctx->env->pslog_on_pc != 0 && pc == ctx->env->pslog_on_pc)) {
        gen_helper_fr_pslog(tcg_env, tcg_constant_i32(pc));
    }

    /* SP + [SP]/[SP+4] 采样：reti 弹的就是这两个字（docs §44.3） */
    if (unlikely(ctx->env->splog_on_pc != 0 && pc == ctx->env->splog_on_pc)) {
        gen_helper_fr_splog(tcg_env, tcg_constant_i32(pc));
    }
    if (unlikely(ctx->env->reglog_on_pc != 0 && pc == ctx->env->reglog_on_pc)) {
        gen_helper_fr_reglog(tcg_env, tcg_constant_i32(pc));
    }
    if (unlikely(ctx->env->poke_on_pc != 0 && pc == ctx->env->poke_on_pc)) {
        gen_helper_fr_poke(tcg_env, tcg_constant_i32(pc));
    }
    /*
     * 运行时操作通道（live-cmd-file / live-cmd-pc，默认关）：命中 PC 时读前端
     * 维护的命令文件并写 RAM。只在属性非空时翻译进 TB，默认零开销；helper
     * 内部按 live-cmd-poll-ms 节流、按文件内容变化才执行，且只改 RAM，
     * 不碰 PC/寄存器，所以回来继续执行本条指令即可，不需要 exit_tb。
     */
    if (unlikely(ctx->env->live_cmd_file != NULL &&
                 *ctx->env->live_cmd_file != '\0' &&
                 ctx->env->live_cmd_pc != 0 &&
                 pc == ctx->env->live_cmd_pc)) {
        if (ctx->env->live_cmd_rp_lo != 0 || ctx->env->live_cmd_rp_hi != 0) {
            /* 调用者过滤：只在 RP（call 设置的返回地址）落入 [lo,hi) 时应用。
             * 运行期判 cpu_rp，避免把其它任务对共享出队函数的调用也算进来。 */
            TCGLabel *skip = gen_new_label();

            tcg_gen_brcondi_i32(TCG_COND_LTU, cpu_rp,
                                (int32_t)ctx->env->live_cmd_rp_lo, skip);
            tcg_gen_brcondi_i32(TCG_COND_GEU, cpu_rp,
                                (int32_t)ctx->env->live_cmd_rp_hi, skip);
            gen_helper_fr_live_cmd(tcg_env, tcg_constant_i32(pc));
            gen_set_label(skip);
        } else {
            gen_helper_fr_live_cmd(tcg_env, tcg_constant_i32(pc));
        }
    }
    /*
     * 有序事件源（§79）：只在火焰点 PC 上挂一次；evtat-set 为空时条件不成立。
     * 用途：按步号投 set_flg（走真内核服务），表达"先 A 后 B"的事件序列。
     *
     * 2026-12-15 修（A4 白投）：原来只插 helper、既不 exit_tb 也不改 is_jmp，
     * 于是 helper 里 fr_eit 设好的 env->pc（向量入口）会被 TB 收尾的
     * `tcg_gen_movi_i32(cpu_pc, dcbase->pc_next)` 覆盖 —— 事件永远送不进
     * 内核，但 PS.I 被清、栈上多压一帧假 PS/PC、insn_count +1 全都留下了
     * （docs §79 的"事件投到了但任务不醒"很可能就是这个，不是内核问题）。
     *
     * 必须用**运行期条件** exit，不能无条件 exit_tb + DISAS_NORETURN：
     * 没有事件到点时 helper 什么都不做、env->pc 不变，而 NORETURN 会让
     * fr_tr_tb_stop 不写 cpu_pc → 主循环再次取到同一条 pc → 零条指令的
     * 原地死循环。
     */
    if (unlikely(ctx->env->evtat_on_pc != 0 &&
                 pc == ctx->env->evtat_on_pc &&
                 ctx->env->evtat_set != NULL)) {
        TCGv_i32 fired = tcg_temp_new_i32();
        TCGLabel *no_fire = gen_new_label();

        gen_helper_fr_evtat(fired, tcg_env, tcg_constant_i32(pc));
        tcg_gen_brcondi_i32(TCG_COND_EQ, fired, 0, no_fire);
        tcg_gen_exit_tb(NULL, 0);
        gen_set_label(no_fire);
    }

    /*
     * 伪 call 注入（call-on-pc）：执行到该 PC 之前，若 helper 返回 1（本次真劫持了），
     * env->pc 已是 call_target，exit_tb 交给主循环从新 PC 取指；返回 0 时照常执行原指令。
     */
    if (unlikely(ctx->env->call_on_pc != 0 &&
                 pc == ctx->env->call_on_pc)) {
        TCGv_i32 fired = tcg_temp_new_i32();
        TCGLabel *no_fire = gen_new_label();

        gen_helper_fr_callprobe(fired, tcg_env, tcg_constant_i32(pc),
                                tcg_constant_i32(pc + len));
        tcg_gen_brcondi_i32(TCG_COND_EQ, fired, 0, no_fire);
        tcg_gen_exit_tb(NULL, 0);
        gen_set_label(no_fire);
    }

    /*
     * 寄存器反事实（§70.5 / §73）：
     *   单组：regset-on-pc + regset-reg + regset-val；
     *   多组：regset-set="PC:REG:VAL,…" —— 这种情况**每条指令都插**，由 helper
     *        内部按 PC 表匹配（调试用，慢一倍左右；比在 translate 里再写一份
     *        解析器更不容易出错）。
     */
    if (unlikely(ctx->env->regset_on_pc != 0 &&
                 pc == ctx->env->regset_on_pc)) {
        gen_helper_fr_regset(tcg_env, tcg_constant_i32(pc));
    } else if (unlikely(ctx->env->regset_set != NULL &&
                        *ctx->env->regset_set != '\0' &&
                        fr_regset_pc_match(ctx->env->regset_set, pc))) {
        gen_helper_fr_regset(tcg_env, tcg_constant_i32(pc));
    }

    if (unlikely(ctx->env->inject_at != 0 || ctx->env->inject_every != 0 ||
                 ctx->env->inject_on_pc != 0)) {
        TCGLabel *fire = gen_new_label();
        TCGLabel *no_inject = gen_new_label();

        /*
         * 按 PC 触发：每执行一次这条指令就注入一次。
         *
         * 用途：把事件精确对齐到固件"开中断"的那一条（实测最热的是
         * 0x4068A 的 `orccr #0x10`，60 万步里执行 4223 次）。用周期注入
         * 去碰这个窗口，命中率只有 4/382；挂在这条 PC 上就不靠运气了。
         * 放在函数末尾（指令本体翻译完之后）才判，所以触发时 I 位已经
         * 被这条指令打开了 —— 这正是我们要的时序。
         */
        /*
         * 地址区间过滤：翻译期就能判定（pc 是常数），运行期零开销。
         * 用来把"外部事件"限制在应用代码里，别打进系统调用内部（§36.1）。
         */
        /*
         * 区间过滤要求"本条和下一条都在应用区"：
         *   - 只判本条不够 —— 应用代码 `call`/`int` 进内核时，本条的 pc 还在
         *     应用区，可中断会在内核那侧被受理，帧里就带上内核的 PS=0x1E；
         *   - 加上 pc_next 之后，进入内核的那一步被排除，注入只落在"连续在
         *     应用区执行"的地方（docs §37）。
         */
        bool in_range = (ctx->env->inject_hi == 0) ||
                        ((pc >= ctx->env->inject_lo && pc < ctx->env->inject_hi) &&
                         (ctx->base.pc_next >= ctx->env->inject_lo &&
                          ctx->base.pc_next < ctx->env->inject_hi));

        /*
         * 按 PC 触发是否命中（翻译期常量）。
         *
         * 显式指定 `inject-on-pc-vec` 时**不受区间限制** —— 这一路就是用来
         * 喂内核等待点（如 0x40CD2）的，见 cpu.h 里 inject_on_pc_vec 的注释。
         */
        bool on_pc_hit = ctx->env->inject_on_pc != 0 &&
                         pc == ctx->env->inject_on_pc &&
                         (in_range || ctx->env->inject_on_pc_vec != 0);

        if (on_pc_hit) {
            tcg_gen_br(fire);       /* 翻译期就知道命中，直接跳 */
        }

        /* 一次性注入：insn_count == inject_at */
        if (ctx->env->inject_at != 0) {
            tcg_gen_brcondi_i64(TCG_COND_EQ, cpu_insn,
                                (int64_t)ctx->env->inject_at, fire);
        }
        /*
         * 周期注入：预算递减法。
         *
         * 每执行一条指令把 inject_budget 减 1，减到 <= 0 就触发，helper 里
         * 重置回 inject_every。
         *
         * 为什么不用 "insn_count == inject_next"：
         *   - 相等比较一旦被跨过（有些指令提前结束 TB、不经过注入块），
         *     之后**永远**不再相等 —— 实测 400k 步只触发 2 次；
         *   - 改成 >= 又会反复重燃 —— 实测 101k 次 / 400k 步（约每 4 步一次）。
         * 预算法两种毛病都没有：跳过几次只是少减几下，下一拍照样越过 0。
         */
        if (in_range && ctx->env->inject_every != 0) {
            tcg_gen_subi_i64(cpu_inject_budget, cpu_inject_budget, 1);
            tcg_gen_brcondi_i64(TCG_COND_LE, cpu_inject_budget, 0, fire);
        }
        tcg_gen_br(no_inject);

        gen_set_label(fire);
        /*
         * 中断帧的返回地址：**只有本条指令是"顺序执行"时才用 pc_next**。
         *
         * 旧实现无条件传 pc_next，于是：
         *   - 条件分支被取（is_jmp=DISAS_JUMP）时，cpu_pc 已是跳转目标，
         *     而中断帧却返回 pc+len（fall-through）→ **分支被吞掉**；
         *   - `:d` 分支在延迟槽执行完、pending 清掉后才受理中断，返回地址
         *     仍是延迟槽 → 延迟槽被重跑一遍，分支同样丢失。
         * 传 0 时 helper 回退到 env->pc（cpu_pc 是它的全局别名，已由本条
         * 指令写好）；helper.c 的 `inject_ret_pc ? : env->pc` 就是为此留的。
         */
        gen_helper_fr_raise_irq(tcg_env,
                                tcg_constant_i32(ctx->base.is_jmp == DISAS_NEXT ?
                                                 ctx->base.pc_next : 0),
                                tcg_constant_i32(on_pc_hit ?
                                                 ctx->env->inject_on_pc_vec : 0));
        if (ctx->base.is_jmp == DISAS_NEXT) {
            tcg_gen_movi_i32(cpu_pc, ctx->base.pc_next);
            tcg_gen_exit_tb(NULL, 0);
        }
        gen_set_label(no_inject);
    }

    /*
     * 系统节拍：每 tick_every 条指令请求一次 vec 0x18（默认关，见 cpu.h）。
     *
     * 和注入块用同一套"预算递减"口径：某条指令提前结束 TB 时不减，只少算
     * 一次，下一拍照样越过 0 —— 不会像"insn_count == N"那样永久错过。
     * 这里走 fr_request_irq（**锁存**），不是注入的"不可受理就丢"：
     * 节拍是硬件，掉了就少一拍，绝不能因为此刻在内核里就丢掉。
     */
    if (unlikely(ctx->env->tick_every != 0)) {
        TCGLabel *no_tick = gen_new_label();

        tcg_gen_subi_i64(cpu_tick_budget, cpu_tick_budget, 1);
        tcg_gen_brcondi_i64(TCG_COND_GT, cpu_tick_budget, 0, no_tick);

        gen_helper_fr_tick(tcg_env, tcg_constant_i32(ctx->base.pc_next));
        if (ctx->base.is_jmp == DISAS_NEXT) {
            tcg_gen_movi_i32(cpu_pc, ctx->base.pc_next);
            tcg_gen_exit_tb(NULL, 0);
        }
        gen_set_label(no_tick);
    }

    /* 设备事件：每 evt_every 条指令请求一次 vec 0x1B（默认关） */
    if (unlikely(ctx->env->evt_every != 0)) {
        TCGLabel *no_evt = gen_new_label();

        tcg_gen_subi_i64(cpu_evt_budget, cpu_evt_budget, 1);
        tcg_gen_brcondi_i64(TCG_COND_GT, cpu_evt_budget, 0, no_evt);

        gen_helper_fr_evt(tcg_env, tcg_constant_i32(ctx->base.pc_next));
        if (ctx->base.is_jmp == DISAS_NEXT) {
            tcg_gen_movi_i32(cpu_pc, ctx->base.pc_next);
            tcg_gen_exit_tb(NULL, 0);
        }
        gen_set_label(no_evt);
    }

    /* 第二路设备事件（evt2-every 门控，默认关；vec 默认 0x29） */
    if (unlikely(ctx->env->evt2_every != 0)) {
        TCGLabel *no_evt2 = gen_new_label();

        tcg_gen_subi_i64(cpu_evt2_budget, cpu_evt2_budget, 1);
        tcg_gen_brcondi_i64(TCG_COND_GT, cpu_evt2_budget, 0, no_evt2);

        gen_helper_fr_evt2(tcg_env, tcg_constant_i32(ctx->base.pc_next));
        if (ctx->base.is_jmp == DISAS_NEXT) {
            tcg_gen_movi_i32(cpu_pc, ctx->base.pc_next);
            tcg_gen_exit_tb(NULL, 0);
        }
        gen_set_label(no_evt2);
    }

    /*
     * 运行时操作通道按步轮询（live-cmd-every，默认 0 = 关；需同时设 live-cmd-file）。
     * 作为按 PC 触发的兜底：固件停在别的循环里时也能在 N 条指令内看到命令。
     * helper 只写 RAM，不改 PC/寄存器，所以不用 exit_tb。
     */
    if (unlikely(ctx->env->live_cmd_every != 0 &&
                 ctx->env->live_cmd_file != NULL &&
                 *ctx->env->live_cmd_file != '\0')) {
        TCGLabel *no_live = gen_new_label();

        tcg_gen_subi_i64(cpu_live_cmd_budget, cpu_live_cmd_budget, 1);
        tcg_gen_brcondi_i64(TCG_COND_GT, cpu_live_cmd_budget, 0, no_live);

        gen_helper_fr_live_cmd(tcg_env, tcg_constant_i32(ctx->base.pc_next));
        gen_set_label(no_live);
    }
}

static void fr_tr_tb_stop(DisasContextBase *dcbase, CPUState *cs)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);

    static int tb_dbg = -1;

    if (unlikely(tb_dbg < 0)) {
        const char *v = getenv("FR_TB_DEBUG");
        tb_dbg = v != NULL && *v != '\0' && *v != '0';
    }
    if (unlikely(tb_dbg)) {
        fprintf(stderr, "TBSTOP tb=%06x is_jmp=%d pc_next=%06x\n",
                (unsigned)dcbase->tb->pc, (int)dcbase->is_jmp,
                (unsigned)dcbase->pc_next);
    }

    /* 纯交互模式：在 TB 出口一次性提交本 TB 指令数（零逐指令 RMW 开销） */
    if (!fr_needs_exact_insn(ctx->env) && ctx->base.num_insns > 0) {
        tcg_gen_addi_i64(cpu_insn, cpu_insn, ctx->base.num_insns);
    }

    switch (ctx->base.is_jmp) {
    case DISAS_NEXT:
    case DISAS_TOO_MANY:
        if (translator_use_goto_tb(&ctx->base, dcbase->pc_next)) {
            tcg_gen_goto_tb(0);
            tcg_gen_movi_i32(cpu_pc, dcbase->pc_next);
            tcg_gen_exit_tb(dcbase->tb, 0);
            break;
        }
        /* fall through */
    case DISAS_TB_EXIT:
        tcg_gen_movi_i32(cpu_pc, dcbase->pc_next);
        tcg_gen_exit_tb(NULL, 0);
        break;
    case DISAS_JUMP:
        if (ctx->has_cond_branch &&
            (translator_use_goto_tb(&ctx->base, ctx->branch_target) ||
             (ctx->branch_cond != NULL &&
              translator_use_goto_tb(&ctx->base, ctx->branch_fallthrough)))) {
            if (ctx->branch_cond == NULL) {
                if (translator_use_goto_tb(&ctx->base, ctx->branch_target)) {
                    tcg_gen_goto_tb(0);
                    tcg_gen_movi_i32(cpu_pc, ctx->branch_target);
                    tcg_gen_exit_tb(dcbase->tb, 0);
                    break;
                }
            } else {
                TCGLabel *taken = gen_new_label();

                tcg_gen_brcondi_i32(TCG_COND_NE, ctx->branch_cond, 0, taken);
                /* 未跳转 -> 槽位 1 */
                if (translator_use_goto_tb(&ctx->base, ctx->branch_fallthrough)) {
                    tcg_gen_goto_tb(1);
                    tcg_gen_movi_i32(cpu_pc, ctx->branch_fallthrough);
                    tcg_gen_exit_tb(dcbase->tb, 1);
                } else {
                    tcg_gen_movi_i32(cpu_pc, ctx->branch_fallthrough);
                    tcg_gen_lookup_and_goto_ptr();
                }
                gen_set_label(taken);
                /* 跳转 -> 槽位 0 */
                if (translator_use_goto_tb(&ctx->base, ctx->branch_target)) {
                    tcg_gen_goto_tb(0);
                    tcg_gen_movi_i32(cpu_pc, ctx->branch_target);
                    tcg_gen_exit_tb(dcbase->tb, 0);
                } else {
                    tcg_gen_movi_i32(cpu_pc, ctx->branch_target);
                    tcg_gen_lookup_and_goto_ptr();
                }
                break;
            }
        }
        tcg_gen_lookup_and_goto_ptr();
        break;
    case DISAS_UPDATE:
        tcg_gen_movi_i32(cpu_pc, dcbase->pc_next);
        /* fall through */
    case DISAS_EXIT:
        tcg_gen_exit_tb(NULL, 0);
        break;
    case DISAS_NORETURN:
        break;
    default:
        g_assert_not_reached();
    }
}

static void fr_tr_disas_log(const DisasContextBase *dcbase,
                            CPUState *cs, FILE *logfile)
{
    fprintf(logfile, "IN: %s\n", lookup_symbol(dcbase->pc_first));
    target_disas(logfile, cs, dcbase->pc_first, dcbase->tb->size);
}

static const TranslatorOps fr_tr_ops = {
    .init_disas_context = fr_tr_init_disas_context,
    .tb_start           = fr_tr_tb_start,
    .insn_start         = fr_tr_insn_start,
    .translate_insn     = fr_tr_translate_insn,
    .tb_stop            = fr_tr_tb_stop,
    .disas_log          = fr_tr_disas_log,
};

/*
 * 原型在 exec/translator.h（8.2）：
 *   void gen_intermediate_code(CPUState *cpu, TranslationBlock *tb,
 *                              int *max_insns, target_ulong pc, void *host_pc);
 * 参数类型必须写成 target_ulong，不能写 vaddr。
 */
void gen_intermediate_code(CPUState *cs, TranslationBlock *tb, int *max_insns,
                           target_ulong pc, void *host_pc)
{
    DisasContext dc;

    translator_loop(cs, tb, max_insns, pc, host_pc, &fr_tr_ops, &dc.base);
}

/*
 * TCGCPUOps.restore_state_to_opc 的实体（cpu.c 只引用，不定义）。
 * cpu.h 里已有非 static 声明，因此不会触发 -Wmissing-prototypes。
 * data[0] 来自 fr_tr_insn_start() 压入的 pc_next。
 */
void fr_restore_state_to_opc(CPUState *cs, const TranslationBlock *tb,
                             const uint64_t *data)
{
    CPUArchState *env = cpu_env(cs);

    (void)tb;
    env->pc = (uint32_t)data[0];
}
