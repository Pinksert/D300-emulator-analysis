/*
 * FR30/FR60 异常与中断
 *
 * 压栈顺序严格照 emu/fr_emu.py:305-333（Fr.eit）：
 *   旧 PS 先入系统栈，然后 PC；栈顶是 PC，reti 先弹 PC 再弹 PS。
 *   向量槽 = TBR + (255 - vec) * 4（倒序表，实测自 D300 两段固件）。
 *   进中断一律切到 SSP（S=0），并把原 USP 存回 dr[3]。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "cpu.h"
#include "fr_ops.h"
#include "exec/exec-all.h"
#include "exec/cpu_ldst.h"
#include "exec/helper-proto.h"

void HELPER(fr_illegal)(CPUArchState *env)
{
    CPUState *cs = env_cpu(env);

    qemu_log_mask(LOG_GUEST_ERROR,
                  "FR: 未实现/非法指令 @0x%08x（阶段 1 骨架，语义在阶段 2 补齐）\n",
                  env->pc);
    cs->halted = 1;
    cs->exception_index = EXCP_HLT;
    cpu_loop_exit(cs);
}

/*
 * 快照导出：字段与 tools/parity_baseline.py 的 snapshot() 一一对应，
 * 这样 tools/parity_diff.py 可以直接拿两份 JSON 逐字段比。
 *
 * steps 用的是 insn_count（translate.c 每条指令自增），语义等价于
 * frbox 的 cpu.steps；探针插在自增之前，所以不含目标那条指令本身。
 */
void HELPER(fr_dump)(CPUArchState *env, uint32_t pc)
{
    const char *path = env->dump_file;
    FILE *f = path ? fopen(path, "w") : stderr;
    uint32_t ps = env->ps;
    int i;

    if (!f) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "FR: 打不开快照文件 %s，改写到 stderr\n", path);
        f = stderr;
    }

    fprintf(f, "{\n");
    fprintf(f, "  \"firmware\": \"qemu-system-fr\",\n");
    fprintf(f, "  \"stop_pc\": %" PRIu32 ",\n", env->dump_at);
    fprintf(f, "  \"steps\": %" PRIu64 ",\n", env->insn_count);
    fprintf(f, "  \"pc\": %" PRIu32 ",\n", pc);
    fprintf(f, "  \"r\": [");
    for (i = 0; i < 16; i++) {
        fprintf(f, "%s%" PRIu32, i ? ", " : "", env->r[i]);
    }
    fprintf(f, "],\n");
    fprintf(f, "  \"ps\": {\"c\": %u, \"v\": %u, \"z\": %u, \"n\": %u, "
               "\"i\": %u, \"s\": %u, \"t\": %u, \"d0\": %u, \"d1\": %u, "
               "\"ilm\": %u, \"word\": %" PRIu32 "},\n",
            ps & 1u, (ps >> 1) & 1u, (ps >> 2) & 1u, (ps >> 3) & 1u,
            (ps >> 4) & 1u, (ps >> 5) & 1u, (ps >> 8) & 1u,
            (ps >> 9) & 1u, (ps >> 10) & 1u, (ps >> 16) & 0x1Fu,
            ps & 0xFFFFFFFFu);
    fprintf(f, "  \"dr\": {\"tbr\": %" PRIu32 ", \"rp\": %" PRIu32 ", "
               "\"ssp\": %" PRIu32 ", \"usp\": %" PRIu32 ", "
               "\"mdh\": %" PRIu32 ", \"mdl\": %" PRIu32 "},\n",
            env->tbr, env->rp, env->ssp, env->usp, env->mdh, env->mdl);
    fprintf(f, "  \"halted\": false,\n");
    fprintf(f, "  \"halt_reason\": null,\n");
    fprintf(f, "  \"mnemonics\": {}\n");
    fprintf(f, "}\n");

    if (f != stderr) {
        fclose(f);
    } else {
        fflush(f);
    }

    qemu_log_mask(LOG_UNIMP, "FR: 快照已写出（pc=0x%08x, steps=%" PRIu64 "）\n",
                  pc, env->insn_count);
    exit(0);
}

#ifndef CONFIG_USER_ONLY

uint32_t HELPER(fr_op_add)(CPUArchState *env, uint32_t a, uint32_t b,
                           uint32_t cin)
{
    return fr_add(env, a, b, cin);
}

uint32_t HELPER(fr_op_sub)(CPUArchState *env, uint32_t a, uint32_t b,
                           uint32_t bin)
{
    return fr_sub(env, a, b, bin);
}

void HELPER(fr_op_cmp)(CPUArchState *env, uint32_t a, uint32_t b, uint32_t bin)
{
    /* cmp 只留标志位，结果丢弃 */
    (void)fr_sub(env, a, b, bin);
}

void HELPER(fr_op_btst)(CPUArchState *env, uint32_t t)
{
    /* fr_emu: z = (t == 0)，n = 结果 bit7，C/V 不动 */
    env->ps = (env->ps & ~0x0Cu)
            | ((t & 0x80u) ? 0x08u : 0u)
            | (t == 0 ? 0x04u : 0u);
}

uint32_t HELPER(fr_get_dr)(CPUArchState *env, uint32_t i)
{
    return fr_get_dr(env, i);
}

void HELPER(fr_set_dr)(CPUArchState *env, uint32_t i, uint32_t v)
{
    fr_set_dr(env, i, v);
}

uint32_t HELPER(fr_get_ps)(CPUArchState *env)
{
    return fr_get_ps(env);
}

void HELPER(fr_set_ps)(CPUArchState *env, uint32_t v)
{
    fr_set_ps(env, v);
}

bool fr_cpu_exec_interrupt(CPUState *cs, int interrupt_request)
{
    /* 阶段 3 接 ICU（等级/ILM 仲裁）后在这里受理；
     * 现在没有任何中断源，直接返回 false。 */
    return false;
}

void fr_cpu_do_interrupt(CPUState *cs)
{
    CPUArchState *env = cpu_env(cs);
    unsigned vec = (unsigned)cs->exception_index & 0xFFu;

    /*
     * 硬件中断在 TB 边界受理，此时 env->pc 已经是下一条待执行指令，
     * 与 fr_emu 的 IRQ 路径（step() 里 pc 未推进就 eit）同口径。
     * 软件 int #n 在阶段 2 由 helper 直接调 fr_eit(..., pc + size)。
     *
     * level = -1：ILM 不改。中断级别来自 ICR，阶段 3 由 hw/intc/fr_icu.c 提供。
     */
    fr_eit(env, vec, -1, env->pc);
}

hwaddr fr_cpu_get_phys_page_debug(CPUState *cs, vaddr addr)
{
    return addr & TARGET_PAGE_MASK;
}

#endif /* !CONFIG_USER_ONLY */

/* ---------------------- 阶段 2 第二批：语义 helper ---------------------- */

uint32_t HELPER(fr_op_zn)(CPUArchState *env, uint32_t v)
{
    return fr_set_zn(env, v);
}

/*
 * 移位：fr_emu.py:559-587
 *   amt == 0 → 只置 N/Z，且 C 被清 0（不是保持）
 *   lsl: C = 移出的最高位；lsr/asr: C = 最后移出的那位
 * 寄存器型 amt 先 & 0x1F；"2" 型是 u4 + 16。
 */
uint32_t HELPER(fr_op_shift)(CPUArchState *env, uint32_t x, uint32_t amt,
                             uint32_t kind)
{
    uint32_t res;
    uint32_t c;

    if (amt == 0) {
        fr_set_zn(env, x);
        fr_set_c(env, 0);
        return x;
    }
    switch (kind) {
    case 0:                                     /* lsl */
        res = x << amt;
        c = (x >> (32 - amt)) & 1u;
        break;
    case 1:                                     /* lsr */
        res = x >> amt;
        c = (x >> (amt - 1)) & 1u;
        break;
    default:                                    /* asr */
        res = (uint32_t)((int32_t)x >> amt);
        c = (x >> (amt - 1)) & 1u;
        break;
    }
    fr_set_c(env, c);
    return fr_set_zn(env, res);
}

void HELPER(fr_op_mul)(CPUArchState *env, uint32_t a, uint32_t b, uint32_t kind)
{
    switch (kind) {
    case 0: {                                   /* mul：有符号 64 位积 */
        int64_t t = (int64_t)(int32_t)a * (int64_t)(int32_t)b;

        env->mdh = (uint32_t)((uint64_t)t >> 32);
        env->mdl = (uint32_t)t;
        env->ps = (env->ps & ~0x0Cu)
                | ((env->mdl & 0x80000000u) ? 0x08u : 0u)
                | (t == 0 ? 0x04u : 0u);
        env->ps = (env->ps & ~2u)
                | ((t > 0x7FFFFFFFLL || t < -0x80000000LL) ? 2u : 0u);
        return;
    }
    case 1: {                                   /* mulu：无符号 64 位积 */
        uint64_t t = (uint64_t)a * (uint64_t)b;

        env->mdh = (uint32_t)(t >> 32);
        env->mdl = (uint32_t)t;
        env->ps = (env->ps & ~0x0Cu)
                | ((env->mdh & 0x80000000u) ? 0x08u : 0u)
                | (env->mdl == 0 ? 0x04u : 0u);
        env->ps = (env->ps & ~2u) | (env->mdh != 0 ? 2u : 0u);
        return;
    }
    case 2: {                                   /* mulh：低 16 位有符号积 */
        int64_t t = (int64_t)(int16_t)(a & 0xFFFF) * (int64_t)(int16_t)(b & 0xFFFF);

        env->mdl = (uint32_t)t;
        env->ps = (env->ps & ~0x0Cu)
                | ((env->mdl & 0x80000000u) ? 0x08u : 0u)
                /* CGEN 字面是 (ge MDL 0)，非直觉，照抄 */
                | (env->mdl < 0x80000000u ? 0x04u : 0u);
        return;
    }
    default:                                    /* muluh：低 16 位无符号积 */
        env->mdl = (uint32_t)((a & 0xFFFFu) * (b & 0xFFFFu));
        env->ps = (env->ps & ~0x0Cu)
                | ((env->mdl & 0x80000000u) ? 0x08u : 0u)
                | (env->mdl < 0x80000000u ? 0x04u : 0u);
        return;
    }
}

void HELPER(fr_op_div0s)(CPUArchState *env, uint32_t d)
{
    uint32_t d0 = (env->mdl >> 31) & 1u;

    env->ps = (env->ps & ~(0x2u << 8))      /* D1:D0 = PS[10:9] */
            | ((d0 ^ ((d >> 31) & 1u)) << 10)
            | (d0 << 9);
    env->mdh = d0 ? 0xFFFFFFFFu : 0u;
}

void HELPER(fr_op_div0u)(CPUArchState *env)
{
    env->ps = env->ps & ~(0x3u << 9);
    env->mdh = 0;
}

void HELPER(fr_op_div1)(CPUArchState *env, uint32_t d)
{
    uint32_t d0 = (env->ps >> 9) & 1u;
    uint32_t d1 = (env->ps >> 10) & 1u;
    uint32_t res, c;

    env->mdh = (env->mdh << 1) | ((env->mdl >> 31) & 1u);
    env->mdl = env->mdl << 1;
    if (d1) {
        uint64_t s = (uint64_t)env->mdh + d;
        res = (uint32_t)s;
        c = s > 0xFFFFFFFFu ? 1u : 0u;
    } else {
        int64_t s = (int64_t)(int32_t)env->mdh - (int64_t)(int32_t)d;
        res = (uint32_t)s;
        c = s < 0 ? 1u : 0u;
    }
    fr_set_c(env, c);
    env->ps = (env->ps & ~0x04u) | (res == 0 ? 0x04u : 0u);
    if ((d0 ^ d1 ^ c) == 0) {
        env->mdh = res;
        env->mdl |= 1;
    }
}

void HELPER(fr_op_div2)(CPUArchState *env, uint32_t d)
{
    uint32_t d1 = (env->ps >> 10) & 1u;
    uint32_t res, c, z;

    /* d1 走无符号相加（可能 > 0xFFFFFFFF），否则走有符号相减（可能 < 0） */
    if (d1) {
        uint64_t s = (uint64_t)env->mdh + d;

        res = (uint32_t)s;
        c = s > 0xFFFFFFFFu ? 1u : 0u;
    } else {
        int64_t s = (int64_t)(int32_t)env->mdh - (int64_t)(int32_t)d;

        res = (uint32_t)s;
        c = s < 0 ? 1u : 0u;
    }
    z = res == 0 ? 1u : 0u;
    fr_set_c(env, c);
    env->ps = (env->ps & ~0x04u) | (z ? 0x04u : 0u);
    if (z) {
        env->mdh = 0;
    }
}

void HELPER(fr_op_div3)(CPUArchState *env)
{
    if (env->ps & 0x04u) {
        env->mdl = env->mdl + 1;
    }
}

void HELPER(fr_op_div4s)(CPUArchState *env)
{
    if ((env->ps >> 10) & 1u) {
        env->mdl = (uint32_t)(-(int32_t)env->mdl);
    }
}

void HELPER(fr_op_ccr)(CPUArchState *env, uint32_t v8, uint32_t is_and)
{
    uint32_t ccr = env->ps & 0x3Fu;

    ccr = is_and ? (ccr & v8) : (ccr | v8);
    /* 必须走 fr_set_ps：S 位变化要换栈（fr_emu 的注释专门强调了这条） */
    fr_set_ps(env, (env->ps & ~0xFFu) | ccr);
}

uint32_t HELPER(fr_op_srch)(CPUArchState *env, uint32_t v, uint32_t kind)
{
    uint32_t probe, pos = 32, mask = 0x80000000u;
    int i;

    if (kind == 0) {
        probe = ~v;
    } else if (kind == 1) {
        probe = v;
    } else {
        probe = (v & 0x80000000u) ? ~v : v;
    }
    for (i = 0; i < 32; i++) {
        if (probe & mask) {
            pos = i;
            break;
        }
        mask >>= 1;
    }
    return pos;
}

void HELPER(fr_op_int)(CPUArchState *env, uint32_t vec, uint32_t ret_pc)
{
    fr_eit(env, vec, -1, ret_pc);
}

void HELPER(fr_op_reti)(CPUArchState *env)
{
    fr_reti(env);
}

/*
 * 逐指令 trace：把 "step pc" 写进 trace_file，到 trace_limit 条为止。
 * 用来和 frbox 的 (steps, pc) 序列直接 diff —— 找第一处分歧最快的手段。
 */
void HELPER(fr_trace)(CPUArchState *env, uint32_t pc)
{
    static FILE *fp;
    static uint64_t opened_for;

    if (env->trace_limit == 0 || env->insn_count > env->trace_limit) {
        return;
    }
    if (!fp || opened_for != env->trace_limit) {
        if (fp) {
            fclose(fp);
        }
        fp = env->trace_file ? fopen(env->trace_file, "w") : stderr;
        opened_for = env->trace_limit;
    }
    if (fp) {
        static uint64_t seq;
        /* 第 3 列是 helper 调用瞬间的 env->pc（TB 起点），第 4 列是调用序号：
         * 用来区分「同一条指令真执行了两次」和「TB 被从起点重放」。 */
        fprintf(fp, "%" PRIu64 " %08x %08x %" PRIu64 "\n",
                env->insn_count, pc, env->pc, ++seq);
    }
}

