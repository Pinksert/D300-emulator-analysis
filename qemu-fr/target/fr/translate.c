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
    DISAS_JUMP = DISAS_TARGET_0,
    DISAS_UPDATE,
    DISAS_EXIT,
};

typedef struct DisasContext {
    DisasContextBase base;
    CPUArchState *env;

    /*
     * 延迟槽（fr_emu.step 的 self.delay）：
     *   :d 分支在翻译时不发跳转，只把目标写进 delay_tgt（条件存 delay_cond），
     *   并置 in_delay；紧接着翻译的那条指令就是延迟槽，它执行完之后由
     *   fr_tr_translate_insn 统一收尾：pc = 条件成立 ? delay_tgt : 下一条。
     *
     * 这样"延迟槽照常执行"是结构性成立的——不需要把分支指令拆成两个 TB。
     */
    TCGv_i32 delay_tgt;
    TCGv_i32 delay_cond;    /* NULL 表示无条件跳转 */
    bool in_delay;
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
    ctx->delay_tgt = tcg_temp_new_i32();
    ctx->delay_cond = NULL;
    ctx->in_delay = false;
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

static void fr_tr_translate_insn(DisasContextBase *dcbase, CPUState *cs)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);
    uint32_t pc = ctx->base.pc_next;
    uint16_t half = translator_lduw(ctx->env, &ctx->base, pc);
    unsigned len = fr_insn_width[half >> 4];
    bool ok = false;

    /*
     * 快照探针：翻译到「目标 PC 那一条」时插入 fr_dump()。
     * 探针在自增 insn_count 之前、在 trans_* 之前，所以快照里的 steps
     * 等于「执行到这条之前已经执行过的指令数」，与 frbox 的
     * Machine.run(stop_pcs=...) 口径完全一致。
     * dump_at 在启动时由 -global 设好，翻译期读它即可（TB 只翻译一次）。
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
     * dump_step 为 0 时一条指令都不生成。
     */
    if (unlikely(ctx->env->dump_step != 0)) {
        TCGLabel *skip = gen_new_label();

        tcg_gen_brcondi_i64(TCG_COND_NE, cpu_insn,
                            (int64_t)ctx->env->dump_step, skip);
        gen_helper_fr_dump(tcg_env, tcg_constant_i32(pc));
        gen_set_label(skip);
    }

    tcg_gen_addi_i64(cpu_insn, cpu_insn, 1);

    if (unlikely(ctx->env->trace_limit != 0)) {
        gen_helper_fr_trace(tcg_env, tcg_constant_i32(pc));
    }

    /* 上一条是 :d 分支 → 本条是延迟槽。先记下来，等本条翻译完再收尾。 */
    bool was_delay = ctx->in_delay;
    TCGv_i32 delay_cond = ctx->delay_cond;
    ctx->in_delay = false;
    ctx->delay_cond = NULL;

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
     * 延迟槽收尾：本条（延迟槽指令）已经翻译完，现在跳目标。
     * 条件分支用 movcond 选「目标 / 下一条」，无条件直接搬。
     * 注意必须走 DISAS_JUMP：cpu_pc 此时已有值，tb_stop 会 lookup_and_goto_ptr。
     */
    if (was_delay) {
        if (delay_cond != NULL) {
            tcg_gen_movcond_i32(TCG_COND_NE, cpu_pc, delay_cond,
                                tcg_constant_i32(0), ctx->delay_tgt,
                                tcg_constant_i32(ctx->base.pc_next));
        } else {
            tcg_gen_mov_i32(cpu_pc, ctx->delay_tgt);
        }
        ctx->base.is_jmp = DISAS_JUMP;
    }
}

static void fr_tr_tb_stop(DisasContextBase *dcbase, CPUState *cs)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);

    switch (ctx->base.is_jmp) {
    case DISAS_NEXT:
    case DISAS_TOO_MANY:
        tcg_gen_movi_i32(cpu_pc, dcbase->pc_next);
        tcg_gen_exit_tb(NULL, 0);
        break;
    case DISAS_JUMP:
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
