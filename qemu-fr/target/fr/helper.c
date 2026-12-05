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
