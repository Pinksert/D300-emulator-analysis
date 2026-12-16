/*
 * FR30 语义原语（逐句对照 emu/fr_emu.py）
 *
 * 这里只放「不依赖 TCG、只操作 CPUArchState」的东西：CCR 四位、PS 换栈、
 * 通用寄存器与专用寄存器的读写、EIT 入栈。阶段 2 的每一条 trans_* 都建立
 * 在这些原语上，不再各自重算标志位。
 *
 * 对照表（fr_emu.py）：
 *   _set_zn             : 317-320
 *   _add / _sub         : 322-335
 *   _dr / _set_dr       : 402-414
 *   ps.setter           : 241-262      → cpu.h 的 fr_set_ps
 *   eit                 : 306-333
 *
 * 注意：fr_emu 的 C 是**借位**（a<b 时为 1），且 _sub 用
 *   s = a + (b ^ M32) + (1 - bin)
 * 而不是 a - b，这一写法决定了进位判定的边界，照抄不改。
 */

#ifndef FR_OPS_H
#define FR_OPS_H

#include "cpu.h"
#include "exec/cpu_ldst.h"
#include "exec/address-spaces.h"
#include "exec/memory.h"

#define FR_M32 0xFFFFFFFFu

/*
 * EIT/reti 的栈与向量表 32 位大端读写：直接访问 address_space_memory，
 * 不走 CPU TLB。cpu_stl_data/cpu_ldl_data 是无 _ra 包装（retaddr=0），
 * 栈地址一旦被 D300_WATCH 盖成 MMIO，在 helper 里会走 cpu_io_recompile
 * 那条路并 abort（与 §4.7 poke 的 fatal 同源）；address_space_* 照常回调
 * MemoryRegion 且不需要回编 TB。未 4 字节对齐时按大端拆字节，避免未置
 * valid.unaligned 的 MMIO 丢弃访问。
 */
static inline uint32_t fr_ops_ldl_be(uint32_t addr)
{
    uint32_t v = 0;
    int i;

    if ((addr & 3u) == 0) {
        return address_space_ldl_be(&address_space_memory, addr,
                                    MEMTXATTRS_UNSPECIFIED, NULL);
    }
    for (i = 0; i < 4; i++) {
        v = (v << 8) | address_space_ldub(&address_space_memory, addr + i,
                                          MEMTXATTRS_UNSPECIFIED, NULL);
    }
    return v;
}

static inline void fr_ops_stl_be(uint32_t addr, uint32_t val)
{
    int i;

    if ((addr & 3u) == 0) {
        address_space_stl_be(&address_space_memory, addr, val,
                             MEMTXATTRS_UNSPECIFIED, NULL);
        return;
    }
    for (i = 0; i < 4; i++) {
        address_space_stb(&address_space_memory, addr + i,
                          (uint8_t)(val >> (24 - 8 * i)),
                          MEMTXATTRS_UNSPECIFIED, NULL);
    }
}

/* ---- CCR ---- */
static inline uint32_t fr_set_zn(CPUArchState *env, uint32_t v)
{
    /* 只动 N/Z，V/C 保留（fr_emu._set_zn） */
    env->ps = (env->ps & ~0x0Cu)
            | (uint32_t)((v & 0x80000000u) ? 0x08u : 0)
            | (uint32_t)(v == 0 ? 0x04u : 0);
    return v;
}

static inline uint32_t fr_set_c(CPUArchState *env, uint32_t c)
{
    env->ps = (env->ps & ~1u) | (c & 1u);
    return c & 1u;
}

static inline uint32_t fr_set_v(CPUArchState *env, uint32_t v)
{
    env->ps = (env->ps & ~2u) | ((v & 1u) << 1);
    return v & 1u;
}

/* a + b + cin，返回 32 位结果，更新 V/C/N/Z（fr_emu._add） */
static inline uint32_t fr_add(CPUArchState *env, uint32_t a, uint32_t b,
                              uint32_t cin)
{
    uint64_t s = (uint64_t)a + (uint64_t)b + (uint64_t)cin;
    uint32_t r = (uint32_t)s;
    uint32_t c = (s > (uint64_t)FR_M32) ? 1u : 0u;
    uint32_t v = (((a ^ r) & (b ^ r) & 0x80000000u) != 0) ? 1u : 0u;

    fr_set_c(env, c);
    fr_set_v(env, v);
    return fr_set_zn(env, r);
}

/* a - b - bin，返回 32 位结果，更新 V/C(借位)/N/Z（fr_emu._sub） */
static inline uint32_t fr_sub(CPUArchState *env, uint32_t a, uint32_t b,
                              uint32_t bin)
{
    uint64_t s = (uint64_t)a + (uint64_t)(b ^ FR_M32) + (uint64_t)(1u - bin);
    uint32_t r = (uint32_t)s;
    uint32_t c = (s > (uint64_t)FR_M32) ? 0u : 1u;      /* 借位 */
    uint32_t v = (((a ^ b) & (a ^ r) & 0x80000000u) != 0) ? 1u : 0u;

    fr_set_c(env, c);
    fr_set_v(env, v);
    return fr_set_zn(env, r);
}

/* ---- 专用寄存器 dr0..dr5（dr2/dr3 即 SSP/USP，绑到当前 S 位） ---- */
static inline uint32_t fr_get_dr(CPUArchState *env, unsigned i)
{
    switch (i) {
    case 0:  return env->tbr;
    case 1:  return env->rp;
    case 2:  return fr_get_sp(env, 0);
    case 3:  return fr_get_sp(env, 1);
    case 4:  return env->mdh;
    case 5:  return env->mdl;
    default: return 0;
    }
}

static inline void fr_set_dr(CPUArchState *env, unsigned i, uint32_t v)
{
    switch (i) {
    case 0:  env->tbr = v; break;
    case 1:  env->rp = v; break;
    case 2:  fr_set_sp(env, 0, v); break;
    case 3:  fr_set_sp(env, 1, v); break;
    case 4:  env->mdh = v; break;
    case 5:  env->mdl = v; break;
    default: break;
    }
}

/*
 * EIT：异常 / 中断 / 陷阱。
 *
 * 压栈顺序严格照 fr_emu.eit：旧 PS 先入系统栈，然后 PC；栈顶是 PC，
 * 所以 reti 先弹 PC 再弹 PS。
 *   ret_pc : 要压入的返回地址。软件 int #n 传「本条之后」的地址（fr_emu 里
 *            _exec_one 已经先 pc += size），硬件中断传当前 env->pc。
 *   level  : <0 表示不改进 ILM（软件 int 走这条，fr_emu 的 level=None）。
 *
 * 一律切到系统栈：若原本在 USP 支上，先把 R15 存回 dr3 再切 dr2。
 */
static inline uint32_t fr_eit_ex(CPUArchState *env, unsigned vec, int level,
                                 uint32_t ret_pc, bool clear_i)
{
    uint32_t old_ps = fr_get_ps(env);
    uint32_t sp = fr_get_sp(env, 0);

    sp -= 4;
    fr_ops_stl_be(sp, old_ps);
    sp -= 4;
    fr_ops_stl_be(sp, ret_pc);
    fr_set_sp(env, 0, sp);

    if (FR_PS_S(env->ps)) {
        env->usp = env->r[15];
        env->ps &= ~(1u << 5);
        env->r[15] = env->ssp;
    }

    if (level >= 0) {
        env->ps = (env->ps & ~0x001F0000u)
                | ((uint32_t)(level & 0x1F) << 16);
    }

    if (clear_i) {
        env->ps &= ~(1u << 4);      /* 进 EIT 先关中断（INTE 例外，I 不变） */
    }

    env->pc = fr_ops_ldl_be(env->tbr + (255 - (vec & 0xFFu)) * 4u);
    return env->pc;
}

static inline uint32_t fr_eit(CPUArchState *env, unsigned vec, int level,
                              uint32_t ret_pc)
{
    return fr_eit_ex(env, vec, level, ret_pc, true);
}

/* reti：从系统栈弹 PC、PS（fr_emu._do 的 reti 分支） */
static inline void fr_reti(CPUArchState *env)
{
    uint32_t sp = fr_get_sp(env, 0);
    uint32_t tgt = fr_ops_ldl_be(sp);

    sp += 4;
    uint32_t new_ps = fr_ops_ldl_be(sp);
    sp += 4;
    fr_set_sp(env, 0, sp);
    fr_set_ps(env, new_ps);         /* 可能切回 USP 支 */
    env->pc = tgt;

    /*
     * 回到任务上下文 = 一个"指令边界"，硬件会在这里看一眼中断线。
     * 没有这一句，ISR 期间挂起的设备请求在 TB 直连的空闲自环里永远等不到
     * 仲裁（docs §51 的实测）。
     */
    fr_irq_recheck(env);
}

#endif /* FR_OPS_H */
