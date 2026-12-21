/*
 * QEMU FR30 CPU
 *
 * 复位语义对齐 emu/frbox/machine.py:264-290（Machine.reset）：
 *   TBR / SSP 由板级给出；S=0、I=0、ILM=0x1F（复位默认屏蔽全部中断，
 *   等固件自己 stilm 放开）；R15 = SSP；PC = 向量 0 号槽
 *   （TBR + (255 - 0) * 4 = TBR + 0x3FC，倒序向量表）。
 *
 * 本文件的三个 8.2 适配点：
 *   1. struct TCGCPUOps 定义在 "hw/core/tcg-cpu-ops.h"，不包含它就只有
 *      "variable 'fr_tcg_ops' has initializer but incomplete type"
 *   2. fr_restore_state_to_opc 的**定义**在 translate.c（那里才有 TCG 上下文），
 *      这里只引用；cpu.h 里给出非 static 声明，避免
 *      "static declaration follows non-static declaration"
 *   3. fr_cpu_props 必须在本文件里真实存在，否则 device_class_set_props()
 *      拿不到符号
 */

#include "qemu/osdep.h"
#include "qemu/qemu-print.h"
#include "qapi/error.h"
#include "cpu.h"
#include "hw/qdev-core.h"
#include "hw/qdev-properties.h"
#include "hw/core/cpu.h"
#include "hw/core/tcg-cpu-ops.h"
#ifndef CONFIG_USER_ONLY
#include "hw/core/sysemu-cpu-ops.h"
#endif
#include "exec/exec-all.h"
#include "exec/address-spaces.h"
#include "exec/cpu-common.h"
#include "sysemu/reset.h"

/* 定义在 helper.c：清理 helper 内部跨 CPU 复位的运行态 static（保留配置解析缓存） */
void fr_helpers_reset(void);

static void fr_cpu_set_pc(CPUState *cs, vaddr value)
{
    FRCPU *cpu = FR_CPU(cs);

    cpu->env.pc = (uint32_t)value;
}

static vaddr fr_cpu_get_pc(CPUState *cs)
{
    FRCPU *cpu = FR_CPU(cs);

    return cpu->env.pc;
}

static bool fr_cpu_has_work(CPUState *cs)
{
    return cs->interrupt_request & CPU_INTERRUPT_HARD;
}

static void fr_cpu_reset_hold(Object *obj)
{
    FRCPU *cpu = FR_CPU(obj);
    FRCPUClass *fcc = FR_CPU_GET_CLASS(cpu);
    FRCPUState *env = &cpu->env;

    if (fcc->parent_phases.hold) {
        fcc->parent_phases.hold(obj);
    }

    /* 与 target/rx/cpu.c:78 同一手法：只清到 end_reset_fields 为止，
     * tbr / ssp 在标记之后，属于板级配置，复位不动。 */
    memset(env, 0, offsetof(FRCPUState, end_reset_fields));

    env->ps = 0x001F0000u;          /* ILM = 0x1F, S = 0, I = 0 */
    env->r[15] = env->ssp;          /* S=0 → R15 走 SSP */

    /* 中断注入的运行态归零；inject_at/vec/level 是板级/命令行配置，复位不清 */
    env->irq_fired = 0;
    env->irq_pending = 0;
    env->irq_vec = 0;
    env->irq_level = 0;
    memset(env->irq_pend, 0, sizeof(env->irq_pend));
    memset(env->irq_lvl, 0, sizeof(env->irq_lvl));

    /*
     * setflg 探针的自复位 latch 必须在这里显式清：它在 end_reset_fields
     * 之后，上面的 memset 盖不到。不清的话 monitor 里 system_reset 之后
     * latch 还挂着，探针会静默失效 —— 正是本项目最怕的那类假阴性。
     * setflg_on_pc/id/bits 是 property（命令行配置），复位不动。
     */
    env->setflg_fired = 0;

    /*
     * 注入/调用/poke 的一次性门槛与计数也要归零：否则 system_reset 后
     * inject_armed 仍为 1 绕过门槛，或 call_count/poke_count 已达上限
     * 导致探针在复位后的新启动里静默失效。
     */
    env->inject_armed = 0;
    env->call_count = 0;
    env->call_seq_idx = 0;
    env->poke_count = 0;

    /* 周期注入从第 inject_every 条开始；inject_every 是板级配置，复位不清 */
    env->inject_next = env->inject_every;
    env->inject_budget = env->inject_every;
    env->tick_budget = env->tick_every;
    env->tick_count = 0;
    env->evt_budget = env->evt_every;
    env->evt_count = 0;
    env->evt2_budget = env->evt2_every;
    env->evt2_count = 0;
    env->live_cmd_budget = env->live_cmd_every;

    /* helper 内部 static 运行态（evtat 已投递标记、evt2 轮转相位、alt 交替相位、
     * logw 去重缓存、dumpmem 一次性标记、live_cmd 节流状态）复位；配置解析缓存保留 */
    fr_helpers_reset();

#ifndef CONFIG_USER_ONLY
    {
        MemTxResult res;
        uint32_t entry = address_space_ldl_be(&address_space_memory,
                                              env->tbr + 0x3FC,
                                              MEMTXATTRS_UNSPECIFIED, &res);
        if (res == MEMTX_OK) {
            env->pc = entry;
        }
    }
#endif
}

/*
 * monitor/QMP system_reset 的 CPU 复位入口。
 *
 * QEMU 8.2 的 qemu_devices_reset() 只显式复位 sysbus 设备树；CPU 不是
 * sysbus 子设备（d300 把它挂在 machine 下），没有这个 legacy reset 回调就
 * 会像 i386/s390 的 TODO 注释那样「system_reset 后 CPU 仍停在旧 PC/旧状态」。
 * 回调在 qemu_system_reset() 的 cpu_synchronize_all_states() 之后运行，
 * 这里调用 cpu_reset() 走 resettable 的 fr_cpu_reset_hold()（重读复位向量）。
 */
static void fr_cpu_machine_reset_cb(void *opaque)
{
    FRCPU *cpu = opaque;

    cpu_reset(CPU(cpu));
}

static void fr_cpu_realize(DeviceState *dev, Error **errp)
{
    FRCPUClass *fcc = FR_CPU_GET_CLASS(dev);
    CPUState *cs = CPU(dev);
    Error *local_err = NULL;

    cpu_exec_realizefn(cs, &local_err);
    if (local_err != NULL) {
        error_propagate(errp, local_err);
        return;
    }

    qemu_init_vcpu(cs);
    cpu_reset(cs);
    qemu_register_reset(fr_cpu_machine_reset_cb, dev);

    fcc->parent_realize(dev, errp);
}

void fr_cpu_dump_state(CPUState *cs, FILE *f, int flags)
{
    CPUArchState *env = cpu_env(cs);
    int i;

    for (i = 0; i < 16; i += 4) {
        qemu_fprintf(f, "  r%d=%08x  r%d=%08x  r%d=%08x  r%d=%08x\n",
                     i, env->r[i], i + 1, env->r[i + 1],
                     i + 2, env->r[i + 2], i + 3, env->r[i + 3]);
    }
    qemu_fprintf(f, "  PC=%08x  PS=%08x (N%u Z%u V%u C%u I%u S%u ILM%u)\n",
                 env->pc, fr_get_ps(env),
                 FR_PS_N(env->ps), FR_PS_Z(env->ps), FR_PS_V(env->ps),
                 FR_PS_C(env->ps), FR_PS_I(env->ps), FR_PS_S(env->ps),
                 FR_PS_ILM(env->ps));
    qemu_fprintf(f, "  TBR=%08x RP=%08x SSP=%08x USP=%08x MDH=%08x MDL=%08x\n",
                 env->tbr, env->rp, fr_get_sp(env, 0), fr_get_sp(env, 1),
                 env->mdh, env->mdl);
}

#ifndef CONFIG_USER_ONLY
static bool fr_cpu_tlb_fill(CPUState *cs, vaddr address, int size,
                            MMUAccessType access_type, int mmu_idx,
                            bool probe, uintptr_t retaddr)
{
    int prot = PAGE_READ | PAGE_WRITE;

    /* D300 没有 MMU：虚拟地址即物理地址，按页建恒等映射 */
    if (access_type == MMU_INST_FETCH) {
        prot |= PAGE_EXEC;
    }
    /*
     * 诊断（D300_TLBLOG=1，前 8 条高位页 ≥0x40000000）：这台机器没有 MMU，
     * tlb_fill 是唯一
     * 决定"这一页归谁管"的地方。建在未映射高地址上的设备如果读不进来，就在
     * 这里看 section->mr 到底是谁（§52 的 0x401C0000 就是这么查的）。
     */
    static int tlblog = -1;

    if (unlikely(tlblog < 0)) {
        const char *v = getenv("D300_TLBLOG");
        tlblog = v != NULL && *v != '\0' && *v != '0';
    }
    if (unlikely(tlblog) && address >= 0x40000000u) {
        static int n;
        hwaddr xlat = 0, plen = 0;
        MemoryRegion *mr = address_space_translate(
            &address_space_memory, address & TARGET_PAGE_MASK, &xlat, &plen,
            access_type == MMU_DATA_STORE, MEMTXATTRS_UNSPECIFIED);

        if (n++ < 8) {
            fprintf(stderr, "TLBDBG addr=0x%08" VADDR_PRIx " mr=%s ram=%d"
                    " xlat=0x%" HWADDR_PRIx " len=0x%" HWADDR_PRIx
                    " prot=0x%x\n",
                    address, mr ? mr->name : "(null)",
                    mr ? memory_region_is_ram(mr) : -1, xlat, plen, prot);
        }
    }
    tlb_set_page(cs, address & TARGET_PAGE_MASK, address & TARGET_PAGE_MASK,
                 prot, mmu_idx, TARGET_PAGE_SIZE);
    return true;
}
#endif

static const struct TCGCPUOps fr_tcg_ops = {
    .initialize = fr_translate_init,
    .restore_state_to_opc = fr_restore_state_to_opc,

#ifndef CONFIG_USER_ONLY
    .tlb_fill = fr_cpu_tlb_fill,
    .cpu_exec_interrupt = fr_cpu_exec_interrupt,
    .do_interrupt = fr_cpu_do_interrupt,
#endif
};

#ifndef CONFIG_USER_ONLY
static const struct SysemuCPUOps fr_sysemu_ops = {
    .get_phys_page_debug = fr_cpu_get_phys_page_debug,
};
#endif

static Property fr_cpu_props[] = {
    DEFINE_PROP_UINT32("tbr", FRCPU, env.tbr, 0),
    DEFINE_PROP_UINT32("ssp", FRCPU, env.ssp, 0),
    DEFINE_PROP_UINT32("dump-at", FRCPU, env.dump_at, 0),
    DEFINE_PROP_UINT64("dump-at-step", FRCPU, env.dump_step, 0),
    DEFINE_PROP_UINT64("trace-insn", FRCPU, env.trace_limit, 0),
    DEFINE_PROP_STRING("trace-file", FRCPU, env.trace_file),
    DEFINE_PROP_UINT64("inject-at-step", FRCPU, env.inject_at, 0),
    DEFINE_PROP_UINT64("inject-every", FRCPU, env.inject_every, 0),
    DEFINE_PROP_UINT32("inject-vec", FRCPU, env.inject_vec, 0x3F),
    DEFINE_PROP_UINT64("tick-every", FRCPU, env.tick_every, 0),
    DEFINE_PROP_UINT64("tick-after", FRCPU, env.tick_after, 0),
    DEFINE_PROP_UINT64("evt-every", FRCPU, env.evt_every, 0),
    DEFINE_PROP_UINT64("evt-after", FRCPU, env.evt_after, 0),
    DEFINE_PROP_UINT64("evt2-every", FRCPU, env.evt2_every, 0),
    DEFINE_PROP_UINT64("evt2-after", FRCPU, env.evt2_after, 0),
    DEFINE_PROP_UINT32("evt2-vec", FRCPU, env.evt2_vec, 0x29),
    DEFINE_PROP_STRING("evt2-vecs", FRCPU, env.evt2_vecs),
    DEFINE_PROP_UINT32("inject-level", FRCPU, env.inject_level, 0x1E),
    DEFINE_PROP_UINT32("inject-force", FRCPU, env.inject_force, 0),
    DEFINE_PROP_UINT64("inject-after", FRCPU, env.inject_after, 0),
    DEFINE_PROP_UINT32("inject-arm-pc", FRCPU, env.inject_arm_pc, 0),
    DEFINE_PROP_UINT32("inject-set-addr", FRCPU, env.inject_set_addr, 0),
    DEFINE_PROP_UINT32("inject-set-mask", FRCPU, env.inject_set_mask, 0),
    DEFINE_PROP_UINT32("inject-set2-addr", FRCPU, env.inject_set2_addr, 0),
    DEFINE_PROP_UINT32("inject-set2-mask", FRCPU, env.inject_set2_mask, 0),
    DEFINE_PROP_UINT32("inject-on-pc", FRCPU, env.inject_on_pc, 0),
    DEFINE_PROP_UINT32("inject-vec-alt", FRCPU, env.inject_vec_alt, 0),
    DEFINE_PROP_UINT32("inject-on-pc-vec", FRCPU, env.inject_on_pc_vec, 0),
    DEFINE_PROP_UINT32("inject-lo", FRCPU, env.inject_lo, 0),
    DEFINE_PROP_UINT32("inject-hi", FRCPU, env.inject_hi, 0),
    DEFINE_PROP_UINT32("logw-on-pc", FRCPU, env.logw_on_pc, 0),
    DEFINE_PROP_UINT32("logw-addr", FRCPU, env.logw_addr, 0),
    DEFINE_PROP_UINT32("dumpmem-on-pc", FRCPU, env.dumpmem_on_pc, 0),
    DEFINE_PROP_UINT64("dumpmem-after", FRCPU, env.dumpmem_after, 0),
    DEFINE_PROP_UINT32("dumpmem-addr", FRCPU, env.dumpmem_addr, 0),
    DEFINE_PROP_UINT32("dumpmem-len", FRCPU, env.dumpmem_len, 0),
    DEFINE_PROP_UINT32("pslog-on-pc", FRCPU, env.pslog_on_pc, 0),
    DEFINE_PROP_UINT32("splog-on-pc", FRCPU, env.splog_on_pc, 0),
    DEFINE_PROP_UINT32("splog-max", FRCPU, env.splog_max, 32),
    DEFINE_PROP_UINT32("reglog-on-pc", FRCPU, env.reglog_on_pc, 0),
    DEFINE_PROP_UINT32("reglog-max", FRCPU, env.reglog_max, 16),
    DEFINE_PROP_UINT32("regset-on-pc", FRCPU, env.regset_on_pc, 0),
    DEFINE_PROP_UINT32("regset-reg", FRCPU, env.regset_reg, 0),
    DEFINE_PROP_UINT32("regset-val", FRCPU, env.regset_val, 0),
    DEFINE_PROP_UINT32("regset-max", FRCPU, env.regset_max, 4),
    DEFINE_PROP_STRING("regset-set", FRCPU, env.regset_set),
    DEFINE_PROP_STRING("evtat-set", FRCPU, env.evtat_set),
    DEFINE_PROP_UINT32("evtat-on-pc", FRCPU, env.evtat_on_pc, 0),
    DEFINE_PROP_UINT32("poke-on-pc", FRCPU, env.poke_on_pc, 0),
    DEFINE_PROP_UINT32("poke-addr", FRCPU, env.poke_addr, 0),
    DEFINE_PROP_UINT32("poke-mask", FRCPU, env.poke_mask, 0),
    DEFINE_PROP_UINT32("poke-max", FRCPU, env.poke_max, 32),
    DEFINE_PROP_STRING("poke-set", FRCPU, env.poke_set),
    DEFINE_PROP_UINT32("setflg-on-pc", FRCPU, env.setflg_on_pc, 0),
    DEFINE_PROP_UINT32("setflg-id", FRCPU, env.setflg_id, 0),
    DEFINE_PROP_UINT32("setflg-bits", FRCPU, env.setflg_bits, 0),
    DEFINE_PROP_UINT32("call-on-pc", FRCPU, env.call_on_pc, 0),
    DEFINE_PROP_UINT32("call-target", FRCPU, env.call_target, 0),
    DEFINE_PROP_UINT32("call-arg4", FRCPU, env.call_arg4, 0),
    DEFINE_PROP_UINT32("call-ret", FRCPU, env.call_ret, 0),
    DEFINE_PROP_UINT32("call-max", FRCPU, env.call_max, 1),
    DEFINE_PROP_UINT32("call-frame", FRCPU, env.call_frame, 0),
    DEFINE_PROP_UINT32("call-sp", FRCPU, env.call_sp, 0),
    DEFINE_PROP_UINT32("call-noint", FRCPU, env.call_noint, 0),
    DEFINE_PROP_UINT64("call-after-step", FRCPU, env.call_after_step, 0),
    DEFINE_PROP_UINT32("call2-target", FRCPU, env.call2_target, 0),
    DEFINE_PROP_UINT64("call2-after-step", FRCPU, env.call2_after_step, 0),
    DEFINE_PROP_STRING("call-seq", FRCPU, env.call_seq),
    DEFINE_PROP_UINT32("pc0-stop", FRCPU, env.pc0_stop, 0),
    DEFINE_PROP_STRING("dump-file", FRCPU, env.dump_file),
    DEFINE_PROP_STRING("memdump-file", FRCPU, env.memdump_file),
    DEFINE_PROP_UINT32("memdump-addr", FRCPU, env.memdump_addr, 0),
    DEFINE_PROP_UINT32("memdump-len", FRCPU, env.memdump_len, 0),
    /* 运行时操作通道（默认关；见 cpu.h 与 interactive_ops_design.md） */
    DEFINE_PROP_STRING("live-cmd-file", FRCPU, env.live_cmd_file),
    DEFINE_PROP_UINT32("live-cmd-pc", FRCPU, env.live_cmd_pc, 0x407DC),
    DEFINE_PROP_UINT32("live-cmd-rp-lo", FRCPU, env.live_cmd_rp_lo, 0),
    DEFINE_PROP_UINT32("live-cmd-rp-hi", FRCPU, env.live_cmd_rp_hi, 0),
    DEFINE_PROP_UINT64("live-cmd-every", FRCPU, env.live_cmd_every, 0),
    DEFINE_PROP_UINT32("live-cmd-poll-ms", FRCPU, env.live_cmd_poll_ms, 20),
    DEFINE_PROP_END_OF_LIST(),
};

static void fr_cpu_init(Object *obj)
{
    CPUState *cs = CPU(obj);

    cs->exception_index = -1;
}

static void fr_cpu_class_init(ObjectClass *oc, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);
    CPUClass *cc = CPU_CLASS(oc);
    FRCPUClass *fcc = FR_CPU_CLASS(oc);
    ResettableClass *rc = RESETTABLE_CLASS(oc);

    device_class_set_props(dc, fr_cpu_props);
    device_class_set_parent_realize(dc, fr_cpu_realize, &fcc->parent_realize);
    resettable_class_set_parent_phases(rc, NULL, fr_cpu_reset_hold, NULL,
                                       &fcc->parent_phases);

    cc->has_work = fr_cpu_has_work;
    cc->dump_state = fr_cpu_dump_state;
    cc->set_pc = fr_cpu_set_pc;
    cc->get_pc = fr_cpu_get_pc;
    cc->tcg_ops = &fr_tcg_ops;
#ifndef CONFIG_USER_ONLY
    cc->sysemu_ops = &fr_sysemu_ops;
#endif
}

static void fr_cpu_list_entry(gpointer data, gpointer user_data)
{
    ObjectClass *oc = data;

    qemu_printf("  %s\n", object_class_get_name(oc));
}

void fr_cpu_list(void)
{
    GSList *list = object_class_get_list_sorted(TYPE_FR_CPU, false);

    qemu_printf("Available CPUs:\n");
    g_slist_foreach(list, fr_cpu_list_entry, NULL);
    g_slist_free(list);
}

static const TypeInfo fr_cpu_type_info = {
    .name = TYPE_FR_CPU,
    .parent = TYPE_CPU,
    .instance_size = sizeof(FRCPU),
    .instance_init = fr_cpu_init,
    .class_size = sizeof(FRCPUClass),
    .class_init = fr_cpu_class_init,
};

static void fr_cpu_register_types(void)
{
    type_register_static(&fr_cpu_type_info);
}

type_init(fr_cpu_register_types)
