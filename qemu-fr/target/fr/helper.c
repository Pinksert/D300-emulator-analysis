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
void HELPER(fr_dump)(CPUArchState *env)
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
    fprintf(f, "  \"pc\": %" PRIu32 ",\n", env->pc & 0xFFFFFFFFu);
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
                  env->pc, env->insn_count);
    exit(0);
}

#ifndef CONFIG_USER_ONLY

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
