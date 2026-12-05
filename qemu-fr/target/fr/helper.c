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
    int vec = cs->exception_index & 0xFF;
    uint32_t old_ps = fr_get_ps(env);
    uint32_t sp = fr_get_sp(env, 0);

    /* PS 先、PC 后（fr_emu.py:318-320） */
    sp -= 4;
    cpu_stl_data(env, sp, old_ps);
    sp -= 4;
    cpu_stl_data(env, sp, env->pc + 2);
    fr_set_sp(env, 0, sp);

    if (FR_PS_S(env->ps)) {
        /* 从用户栈进中断：把 USP 存回 dr[3]，然后切到 SSP */
        env->usp = env->r[15];
        env->ps &= ~(1u << 5);
        env->r[15] = env->ssp;
    }

    /* 中断允许位清零（与 REALOS 入口一致，fr_emu.py:328） */
    env->ps &= ~(1u << 4);

    /*
     * ILM 取中断级别：fr_emu 的 eit() 用调用方给的 level；
     * 硬件中断的级别来自 ICR，阶段 3 由 hw/intc/fr_icu.c 提供。
     * 这里先保留 ILM 不动（软件 int #n 在 fr_emu 里 level=None）。
     */

    env->pc = cpu_ldl_data(env, env->tbr + (255 - (vec & 0xFF)) * 4);
}

hwaddr fr_cpu_get_phys_page_debug(CPUState *cs, vaddr addr)
{
    return addr & TARGET_PAGE_MASK;
}

#endif /* !CONFIG_USER_ONLY */
