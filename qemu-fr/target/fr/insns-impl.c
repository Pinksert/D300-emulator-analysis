/*
 * FR30 指令语义（阶段 2，第一批）
 *
 * 这个文件由 translate.c 在 insns-stubs.h 之后 #include，所以：
 *   - decodetree 生成的 .inc 已经给出全部 trans_* 原型，这里只管写函数体；
 *   - 名字出现在 target/fr/implemented.txt 里的指令，生成器不会产占位，
 *     两条定义不会打架；没写进来的仍然走 fr_trans_unimplemented。
 *
 * 语义一律逐句对照 emu/fr_emu.py 的 _do()：
 *   ldi/mov/stilm    : 422-446、529-532
 *   add/cmp          : 447-484
 *   extub            : 665-667
 *   ld/ldub          : 676-708
 *   st               : 710-736
 *   jmp/call/ret     : 799-830
 *   条件分支         : 833-855
 *
 * 延迟槽的状态放在 CPUArchState（pending_pc / pending_valid）：:d 指令
 * 只把目标与条件写成 env 字段并结束自己的 TB，延迟槽在下一个 TB 里执行完
 * 再还账——这样 MMIO 引起的中途退出/重放也不会丢跳转。
 */

/* ---------------------------------- 小工具 --------------------------------- */

/* 符号扩展：fr_emu 里一律写成 sx(v, bits) */
static inline int32_t fr_sx(int32_t v, int bits)
{
    int32_t m = 1 << (bits - 1);

    return (int32_t)((uint32_t)(v ^ m) - (uint32_t)m);
}

/* PS 的某一位 → TCGv（0/1） */
static void fr_ps_bit(TCGv_i32 d, int bit)
{
    tcg_gen_shri_i32(d, cpu_ps, bit);
    tcg_gen_andi_i32(d, d, 1);
}

enum {
    FR_CC_RA, FR_CC_NO, FR_CC_EQ, FR_CC_NE, FR_CC_C, FR_CC_NC,
    FR_CC_N, FR_CC_P, FR_CC_V, FR_CC_NV, FR_CC_LT, FR_CC_GE,
    FR_CC_LE, FR_CC_GT, FR_CC_LS, FR_CC_HI,
};

/* fr_emu.py:836-845 的 cond 字典，逐条照搬 */
static void fr_gen_cond(TCGv_i32 d, int cc)
{
    TCGv_i32 t = tcg_temp_new_i32();

    switch (cc) {
    case FR_CC_RA:
        tcg_gen_movi_i32(d, 1);
        return;
    case FR_CC_NO:
        tcg_gen_movi_i32(d, 0);
        return;
    case FR_CC_EQ:                                  /* Z */
        fr_ps_bit(d, 2);
        return;
    case FR_CC_NE:
        fr_ps_bit(d, 2);
        tcg_gen_xori_i32(d, d, 1);
        return;
    case FR_CC_C:
        fr_ps_bit(d, 0);
        return;
    case FR_CC_NC:
        fr_ps_bit(d, 0);
        tcg_gen_xori_i32(d, d, 1);
        return;
    case FR_CC_N:
        fr_ps_bit(d, 3);
        return;
    case FR_CC_P:
        fr_ps_bit(d, 3);
        tcg_gen_xori_i32(d, d, 1);
        return;
    case FR_CC_V:
        fr_ps_bit(d, 1);
        return;
    case FR_CC_NV:
        fr_ps_bit(d, 1);
        tcg_gen_xori_i32(d, d, 1);
        return;
    case FR_CC_LT:                                  /* V ^ N */
        fr_ps_bit(d, 1);
        fr_ps_bit(t, 3);
        tcg_gen_xor_i32(d, d, t);
        return;
    case FR_CC_GE:                                  /* !(V ^ N) */
        fr_ps_bit(d, 1);
        fr_ps_bit(t, 3);
        tcg_gen_xor_i32(d, d, t);
        tcg_gen_xori_i32(d, d, 1);
        return;
    case FR_CC_LE:                                  /* Z | (V ^ N) */
        fr_ps_bit(d, 1);
        fr_ps_bit(t, 3);
        tcg_gen_xor_i32(d, d, t);
        fr_ps_bit(t, 2);
        tcg_gen_or_i32(d, d, t);
        return;
    case FR_CC_GT:                                  /* !(Z | (V ^ N)) */
        fr_ps_bit(d, 1);
        fr_ps_bit(t, 3);
        tcg_gen_xor_i32(d, d, t);
        fr_ps_bit(t, 2);
        tcg_gen_or_i32(d, d, t);
        tcg_gen_xori_i32(d, d, 1);
        return;
    case FR_CC_LS:                                  /* C | Z */
        fr_ps_bit(d, 0);
        fr_ps_bit(t, 2);
        tcg_gen_or_i32(d, d, t);
        return;
    case FR_CC_HI:                                  /* !(C | Z) */
        fr_ps_bit(d, 0);
        fr_ps_bit(t, 2);
        tcg_gen_or_i32(d, d, t);
        tcg_gen_xori_i32(d, d, 1);
        return;
    default:
        tcg_gen_movi_i32(d, 0);
        return;
    }
}

/*
 * 跳转落地。
 * 非延迟：条件成立就 pc=target，否则 pc=pc+2（分支自身长度）；
 *         两者都写进 cpu_pc，TB 以 DISAS_JUMP 结束。
 * 延迟：目标写进 env->pending_pc、条件写进 env->pending_valid，
 *       本条结束 TB；延迟槽在下一个 TB 的首条指令处执行完再跳。
 */
static void fr_branch(DisasContext *ctx, int cc, uint32_t target, bool delay)
{
    TCGv_i32 c = tcg_temp_new_i32();

    fr_gen_cond(c, cc);

    if (delay) {
        /*
         * 延迟槽放在**下一个 TB**：目标写进 env->pending_pc，条件写进
         * env->pending_valid（不成立就是 0，等价于"不跳"），本条结束 TB。
         * 这样 MMIO/TLB 导致的中途退出与重放都不会丢状态。
         */
        tcg_gen_movi_i32(cpu_pending_pc, target);
        if (cc == FR_CC_RA) {
            tcg_gen_movi_i32(cpu_pending_valid, 1);
        } else {
            tcg_gen_mov_i32(cpu_pending_valid, c);
        }
        ctx->base.is_jmp = DISAS_TB_EXIT;
    } else {
        tcg_gen_movcond_i32(TCG_COND_NE, cpu_pc, c, tcg_constant_i32(0),
                            tcg_constant_i32(target),
                            tcg_constant_i32(ctx->base.pc_next + 2));
        ctx->has_cond_branch = true;
        ctx->branch_target = target;
        ctx->branch_fallthrough = ctx->base.pc_next + 2;
        ctx->branch_cond = (cc == FR_CC_RA) ? NULL : c;
        ctx->base.is_jmp = DISAS_JUMP;
    }
}

/* 无条件跳转（bra / jmp / ret / call 的目标） */
static void fr_jump_to(DisasContext *ctx, TCGv_i32 tgt, bool delay)
{
    if (delay) {
        tcg_gen_mov_i32(cpu_pending_pc, tgt);
        tcg_gen_movi_i32(cpu_pending_valid, 1);
        ctx->base.is_jmp = DISAS_TB_EXIT;
    } else {
        tcg_gen_mov_i32(cpu_pc, tgt);
        ctx->base.is_jmp = DISAS_JUMP;
    }
}

extern uint32_t (*fr_flash_load_cb)(uint32_t pc, uint32_t addr, uint32_t val, unsigned size);
extern void (*fr_flash_store_cb)(uint32_t pc, uint32_t addr, uint32_t val, unsigned size);

/*
 * 访存：mo 由元素宽度决定，一律目标端序（TARGET_BIG_ENDIAN）。
 * 读后钩子仅在 D300_FLASH=1 且 d300_flash_attach() 注册回调后（translate 期
 * fr_flash_load_cb 非空）才生成 helper 调用；默认关闭时不新增任何 TCG 指令，
 * 保持既有 35/35 指令差分基线逐位不变。qemu_ld 的 MO_TEUW/MO_TEUL/MO_UB
 * 均为无符号零扩展，val 按 size 已归一化，helper 返回覆盖值后写回目标。
 */
static void fr_do_ld_to(TCGv_i32 dst, int size, TCGv_i32 addr)
{
    /* 1 字节不需要端序，8.2 也没有 MO_TEUB，用 MO_UB */
    MemOp mo = size == 4 ? MO_TEUL : (size == 2 ? MO_TEUW : MO_UB);

    tcg_gen_qemu_ld_i32(dst, addr, 0, mo);
    if (fr_flash_load_cb != NULL) {
        TCGv_i32 t = tcg_temp_new_i32();

        gen_helper_fr_flash_load(t, tcg_env, addr, dst,
                                 tcg_constant_i32(size));
        tcg_gen_mov_i32(dst, t);
    }
}

static void fr_do_ld(int size, TCGv_i32 addr, int ri)
{
    fr_do_ld_to(cpu_r[ri], size, addr);
}

static void fr_do_st(int size, TCGv_i32 addr, int ri)
{
    /* 1 字节不需要端序，8.2 也没有 MO_TEUB，用 MO_UB */
    MemOp mo = size == 4 ? MO_TEUL : (size == 2 ? MO_TEUW : MO_UB);

    tcg_gen_qemu_st_i32(cpu_r[ri], addr, 0, mo);
    if (fr_flash_store_cb != NULL) {
        gen_helper_fr_flash_store(tcg_env, addr, cpu_r[ri],
                                  tcg_constant_i32(size));
    }
}

/* ---------------------------------- 立即数 --------------------------------- */

static bool trans_ldi8(DisasContext *ctx, arg_ldi8 *a)
{
    tcg_gen_movi_i32(cpu_r[a->ri], a->i8 & 0xFF);
    return true;
}

static bool trans_ldi20(DisasContext *ctx, arg_ldi20 *a)
{
    uint32_t v = ((uint32_t)a->i20h << 16) | (uint32_t)(a->i20l & 0xFFFF);

    tcg_gen_movi_i32(cpu_r[a->ri], v);
    return true;
}

static bool trans_ldi32(DisasContext *ctx, arg_ldi32 *a)
{
    tcg_gen_movi_i32(cpu_r[a->ri], a->i32);
    return true;
}

static bool trans_stilm(DisasContext *ctx, arg_stilm *a)
{
    /* fr_emu: self.ilm = u8 & 0x1F，只动 PS[20:16] */
    tcg_gen_andi_i32(cpu_ps, cpu_ps, (int32_t)~0x001F0000u);
    tcg_gen_ori_i32(cpu_ps, cpu_ps, (uint32_t)(a->u8 & 0x1F) << 16);
    /* D300_PSDBG 的 ILM 变化记录（默认关，helper 自己门控，开销可忽略） */
    gen_helper_fr_psnote(tcg_env);
    return true;
}

/* ---------------------------------- 传送 ---------------------------------- */

static bool trans_mov(DisasContext *ctx, arg_mov *a)
{
    tcg_gen_mov_i32(cpu_r[a->ri], cpu_r[a->rj]);
    return true;
}

static bool trans_movdr(DisasContext *ctx, arg_movdr *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    gen_helper_fr_get_dr(t, tcg_env, tcg_constant_i32(a->rs1));
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_mov2dr(DisasContext *ctx, arg_mov2dr *a)
{
    gen_helper_fr_set_dr(tcg_env, tcg_constant_i32(a->rs1), cpu_r[a->ri]);
    return true;
}

static bool trans_movps(DisasContext *ctx, arg_movps *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    gen_helper_fr_get_ps(t, tcg_env);
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_mov2ps(DisasContext *ctx, arg_mov2ps *a)
{
    /* 写 PS 必须走 fr_set_ps：S 位变化要换栈 */
    gen_helper_fr_set_ps(tcg_env, cpu_r[a->ri]);
    return true;
}

static bool trans_nop(DisasContext *ctx, arg_nop *a)
{
    return true;
}

/* ------------------------------- 算术 / 比较 ------------------------------- */

static bool trans_add(DisasContext *ctx, arg_add *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    gen_helper_fr_op_add(t, tcg_env, cpu_r[a->ri], cpu_r[a->rj],
                         tcg_constant_i32(0));
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_addi(DisasContext *ctx, arg_addi *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    gen_helper_fr_op_add(t, tcg_env, cpu_r[a->ri], tcg_constant_i32(a->u4),
                         tcg_constant_i32(0));
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_cmp(DisasContext *ctx, arg_cmp *a)
{
    /* cmp 只要标志位，不写回 */
    gen_helper_fr_op_cmp(tcg_env, cpu_r[a->ri], cpu_r[a->rj],
                         tcg_constant_i32(0));
    return true;
}

static bool trans_cmpi(DisasContext *ctx, arg_cmpi *a)
{
    gen_helper_fr_op_cmp(tcg_env, cpu_r[a->ri], tcg_constant_i32(a->u4),
                         tcg_constant_i32(0));
    return true;
}

static bool trans_extub(DisasContext *ctx, arg_extub *a)
{
    /* 只取值，不动 NZVC（fr_emu.py:665-667） */
    tcg_gen_andi_i32(cpu_r[a->ri], cpu_r[a->ri], 0xFF);
    return true;
}

/* ---------------------------------- 取数 ---------------------------------- */

static bool trans_ld(DisasContext *ctx, arg_ld *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[a->rj]);
    fr_do_ld(4, addr, a->ri);
    return true;
}

static bool trans_ldub(DisasContext *ctx, arg_ldub *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[a->rj]);
    fr_do_ld(1, addr, a->ri);
    return true;
}

static bool trans_ldr13(DisasContext *ctx, arg_ldr13 *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_add_i32(addr, cpu_r[13], cpu_r[a->rj]);
    fr_do_ld(4, addr, a->ri);
    return true;
}

static bool trans_ldr13ub(DisasContext *ctx, arg_ldr13ub *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_add_i32(addr, cpu_r[13], cpu_r[a->rj]);
    fr_do_ld(1, addr, a->ri);
    return true;
}

static bool trans_ldr14(DisasContext *ctx, arg_ldr14 *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    /* fr_emu: sx(disp10, 8) * 4 */
    tcg_gen_addi_i32(addr, cpu_r[14], fr_sx(a->disp10, 8) * 4);
    fr_do_ld(4, addr, a->ri);
    return true;
}

static bool trans_ldr14ub(DisasContext *ctx, arg_ldr14ub *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_addi_i32(addr, cpu_r[14], fr_sx(a->disp8, 8));
    fr_do_ld(1, addr, a->ri);
    return true;
}

static bool trans_ldr15(DisasContext *ctx, arg_ldr15 *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_addi_i32(addr, cpu_r[15], (int32_t)a->udisp6 * 4);
    fr_do_ld(4, addr, a->ri);
    return true;
}

static bool trans_ldr15gr(DisasContext *ctx, arg_ldr15gr *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[15]);
    /* ld @R15+,Ri：ri == 15 时不后增（fr_emu.py:690 的 if ri != 15） */
    if (a->ri != 15) {
        tcg_gen_addi_i32(cpu_r[15], cpu_r[15], 4);
    }
    fr_do_ld(4, addr, a->ri);
    return true;
}

/* ---------------------------------- 存数 ---------------------------------- */

static bool trans_st(DisasContext *ctx, arg_st *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[a->rj]);
    fr_do_st(4, addr, a->ri);
    return true;
}

static bool trans_str13(DisasContext *ctx, arg_str13 *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_add_i32(addr, cpu_r[13], cpu_r[a->rj]);
    fr_do_st(4, addr, a->ri);
    return true;
}

static bool trans_str14(DisasContext *ctx, arg_str14 *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_addi_i32(addr, cpu_r[14], fr_sx(a->disp10, 8) * 4);
    fr_do_st(4, addr, a->ri);
    return true;
}

static bool trans_str15(DisasContext *ctx, arg_str15 *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_addi_i32(addr, cpu_r[15], (int32_t)a->udisp6 * 4);
    fr_do_st(4, addr, a->ri);
    return true;
}

static bool trans_str15gr(DisasContext *ctx, arg_str15gr *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 val = tcg_temp_new_i32();

    /* CGEN fr30.cpu:1182-1192：先保存 Ri（Ri==R15 时存减 4 之前的值），
     * 再 R15 -= 4，再按目标端序写入 */
    tcg_gen_mov_i32(val, cpu_r[a->ri]);
    tcg_gen_subi_i32(cpu_r[15], cpu_r[15], 4);
    tcg_gen_mov_i32(addr, cpu_r[15]);
    tcg_gen_qemu_st_i32(val, addr, 0, MO_TEUL);
    return true;
}

/* -------------------------------- 跳转 / 调用 ------------------------------- */

static bool trans_bra(DisasContext *ctx, arg_bra *a)
{
    fr_branch(ctx, FR_CC_RA, ctx->base.pc_next + 2 + fr_sx(a->label9, 8) * 2,
              false);
    return true;
}

static bool trans_brad(DisasContext *ctx, arg_brad *a)
{
    fr_branch(ctx, FR_CC_RA, ctx->base.pc_next + 2 + fr_sx(a->label9, 8) * 2,
              true);
    return true;
}

static bool trans_jmp(DisasContext *ctx, arg_jmp *a)
{
    fr_jump_to(ctx, cpu_r[a->ri], false);
    return true;
}

static bool trans_jmpd(DisasContext *ctx, arg_jmpd *a)
{
    fr_jump_to(ctx, cpu_r[a->ri], true);
    return true;
}

static bool trans_call(DisasContext *ctx, arg_call *a)
{
    uint32_t pc = ctx->base.pc_next;
    uint32_t target = pc + 2 + fr_sx(a->label12, 11) * 2;

    /* FR 的返回地址在 RP(dr1)，不压栈（fr_emu.py:810） */
    tcg_gen_movi_i32(cpu_rp, pc + 2);
    fr_jump_to(ctx, tcg_constant_i32(target), false);
    return true;
}

static bool trans_calld(DisasContext *ctx, arg_calld *a)
{
    uint32_t pc = ctx->base.pc_next;
    uint32_t target = pc + 2 + fr_sx(a->label12, 11) * 2;

    tcg_gen_movi_i32(cpu_rp, pc + 4);
    fr_jump_to(ctx, tcg_constant_i32(target), true);
    return true;
}

static bool trans_callr(DisasContext *ctx, arg_callr *a)
{
    tcg_gen_movi_i32(cpu_rp, ctx->base.pc_next + 2);
    fr_jump_to(ctx, cpu_r[a->ri], false);
    return true;
}

static bool trans_callrd(DisasContext *ctx, arg_callrd *a)
{
    tcg_gen_movi_i32(cpu_rp, ctx->base.pc_next + 4);
    fr_jump_to(ctx, cpu_r[a->ri], true);
    return true;
}

static bool trans_ret(DisasContext *ctx, arg_ret *a)
{
    fr_jump_to(ctx, cpu_rp, false);
    return true;
}

static bool trans_ret_d(DisasContext *ctx, arg_ret_d *a)
{
    fr_jump_to(ctx, cpu_rp, true);
    return true;
}

/* -------------------------------- 条件分支 --------------------------------- */

#define FR_COND_BRANCH(name, cc, delay)                                \
    static bool trans_##name(DisasContext *ctx, arg_##name *a)         \
    {                                                                  \
        fr_branch(ctx, cc, ctx->base.pc_next + 2                      \
                  + fr_sx(a->label9, 8) * 2, delay);                   \
        return true;                                                   \
    }

FR_COND_BRANCH(beq,  FR_CC_EQ, false)
FR_COND_BRANCH(beqd, FR_CC_EQ, true)
FR_COND_BRANCH(bne,  FR_CC_NE, false)
FR_COND_BRANCH(bned, FR_CC_NE, true)
FR_COND_BRANCH(bc,   FR_CC_C,  false)
FR_COND_BRANCH(bcd,  FR_CC_C,  true)
FR_COND_BRANCH(bnc,  FR_CC_NC, false)
FR_COND_BRANCH(bncd, FR_CC_NC, true)
FR_COND_BRANCH(bn,   FR_CC_N,  false)
FR_COND_BRANCH(bnd,  FR_CC_N,  true)
FR_COND_BRANCH(bp,   FR_CC_P,  false)
FR_COND_BRANCH(bpd,  FR_CC_P,  true)
FR_COND_BRANCH(bv,   FR_CC_V,  false)
FR_COND_BRANCH(bvd,  FR_CC_V,  true)
FR_COND_BRANCH(bnv,  FR_CC_NV, false)
FR_COND_BRANCH(bnvd, FR_CC_NV, true)
FR_COND_BRANCH(blt,  FR_CC_LT, false)
FR_COND_BRANCH(bltd, FR_CC_LT, true)
FR_COND_BRANCH(bge,  FR_CC_GE, false)
FR_COND_BRANCH(bged, FR_CC_GE, true)
FR_COND_BRANCH(ble,  FR_CC_LE, false)
FR_COND_BRANCH(bled, FR_CC_LE, true)
FR_COND_BRANCH(bgt,  FR_CC_GT, false)
FR_COND_BRANCH(bgtd, FR_CC_GT, true)
FR_COND_BRANCH(bls,  FR_CC_LS, false)
FR_COND_BRANCH(blsd, FR_CC_LS, true)
FR_COND_BRANCH(bhi,  FR_CC_HI, false)
FR_COND_BRANCH(bhid, FR_CC_HI, true)
FR_COND_BRANCH(bno,  FR_CC_NO, false)
FR_COND_BRANCH(bnod, FR_CC_NO, true)

/* ------------------------- 访存家族的其余变体（半字/字节/专用寄存器） ------------------------- */

static bool trans_lduh(DisasContext *ctx, arg_lduh *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[a->rj]);
    fr_do_ld(2, addr, a->ri);
    return true;
}

static bool trans_ldr13uh(DisasContext *ctx, arg_ldr13uh *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_add_i32(addr, cpu_r[13], cpu_r[a->rj]);
    fr_do_ld(2, addr, a->ri);
    return true;
}

static bool trans_ldr14uh(DisasContext *ctx, arg_ldr14uh *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_addi_i32(addr, cpu_r[14], fr_sx(a->disp9, 8) * 2);
    fr_do_ld(2, addr, a->ri);
    return true;
}

static bool trans_ldr15dr(DisasContext *ctx, arg_ldr15dr *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 t = tcg_temp_new_i32();

    /* ld @R15+,Rs2：先按 R15 取值，再 R15+=4，最后写专用寄存器 */
    tcg_gen_mov_i32(addr, cpu_r[15]);
    tcg_gen_addi_i32(cpu_r[15], cpu_r[15], 4);
    fr_do_ld_to(t, 4, addr);
    gen_helper_fr_set_dr(tcg_env, tcg_constant_i32(a->rs2), t);
    return true;
}

static bool trans_ldr15ps(DisasContext *ctx, arg_ldr15ps *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 t = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[15]);
    tcg_gen_addi_i32(cpu_r[15], cpu_r[15], 4);
    fr_do_ld_to(t, 4, addr);
    gen_helper_fr_set_ps(tcg_env, t);
    return true;
}

static bool trans_sth(DisasContext *ctx, arg_sth *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[a->rj]);
    fr_do_st(2, addr, a->ri);
    return true;
}

static bool trans_stb(DisasContext *ctx, arg_stb *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[a->rj]);
    fr_do_st(1, addr, a->ri);
    return true;
}

static bool trans_str13h(DisasContext *ctx, arg_str13h *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_add_i32(addr, cpu_r[13], cpu_r[a->rj]);
    fr_do_st(2, addr, a->ri);
    return true;
}

static bool trans_str13b(DisasContext *ctx, arg_str13b *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_add_i32(addr, cpu_r[13], cpu_r[a->rj]);
    fr_do_st(1, addr, a->ri);
    return true;
}

static bool trans_str14h(DisasContext *ctx, arg_str14h *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_addi_i32(addr, cpu_r[14], fr_sx(a->disp9, 8) * 2);
    fr_do_st(2, addr, a->ri);
    return true;
}

static bool trans_str14b(DisasContext *ctx, arg_str14b *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    tcg_gen_addi_i32(addr, cpu_r[14], fr_sx(a->disp8, 8));
    fr_do_st(1, addr, a->ri);
    return true;
}

static bool trans_str15dr(DisasContext *ctx, arg_str15dr *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 t = tcg_temp_new_i32();

    /* st Rs2,@-R15 */
    tcg_gen_subi_i32(cpu_r[15], cpu_r[15], 4);
    tcg_gen_mov_i32(addr, cpu_r[15]);
    gen_helper_fr_get_dr(t, tcg_env, tcg_constant_i32(a->rs2));
    tcg_gen_qemu_st_i32(t, addr, 0, MO_TEUL);
    return true;
}

static bool trans_str15ps(DisasContext *ctx, arg_str15ps *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 t = tcg_temp_new_i32();

    tcg_gen_subi_i32(cpu_r[15], cpu_r[15], 4);
    tcg_gen_mov_i32(addr, cpu_r[15]);
    gen_helper_fr_get_ps(t, tcg_env);
    tcg_gen_qemu_st_i32(t, addr, 0, MO_TEUL);
    return true;
}

/* ------------------------------ 位操作（掩码族） ------------------------------ */

/*
 * fr_emu.py:534-558
 *   bandl : mask = u4 | 0xF0        （保住高半字节）
 *   bandh : mask = (u4 << 4) | 0x0F （保住低半字节）
 *   其余 h: mask = u4 << 4
 *   其余 l: mask = u4
 * 地址是 @Ri（寄存器内容就是地址，不是偏移）。
 * band/bor/beor 不回写标志位；btstl/btsth 只动 Z、N（N 取 bit7）。
 */
static void fr_bit_rmw(DisasContext *ctx, int ri, uint32_t mask, int op)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 t = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[ri]);
    fr_do_ld_to(t, 1, addr);
    switch (op) {
    case 0:  tcg_gen_andi_i32(t, t, mask); break;
    case 1:  tcg_gen_ori_i32(t, t, mask); break;
    default: tcg_gen_xori_i32(t, t, mask); break;
    }
    tcg_gen_qemu_st_i32(t, addr, 0, MO_UB);
}

static void fr_bit_test(DisasContext *ctx, int ri, uint32_t mask)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 t = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[ri]);
    fr_do_ld_to(t, 1, addr);
    tcg_gen_andi_i32(t, t, mask);
    gen_helper_fr_op_btst(tcg_env, t);
}

static bool trans_bandl(DisasContext *ctx, arg_bandl *a)
{
    fr_bit_rmw(ctx, a->ri, (uint32_t)(a->u4 | 0xF0), 0);
    return true;
}

static bool trans_bandh(DisasContext *ctx, arg_bandh *a)
{
    fr_bit_rmw(ctx, a->ri, (uint32_t)((a->u4 << 4) | 0x0F), 0);
    return true;
}

static bool trans_borl(DisasContext *ctx, arg_borl *a)
{
    fr_bit_rmw(ctx, a->ri, (uint32_t)a->u4, 1);
    return true;
}

static bool trans_borh(DisasContext *ctx, arg_borh *a)
{
    fr_bit_rmw(ctx, a->ri, (uint32_t)((a->u4 << 4) & 0xFF), 1);
    return true;
}

static bool trans_beorl(DisasContext *ctx, arg_beorl *a)
{
    fr_bit_rmw(ctx, a->ri, (uint32_t)a->u4, 2);
    return true;
}

static bool trans_beorh(DisasContext *ctx, arg_beorh *a)
{
    fr_bit_rmw(ctx, a->ri, (uint32_t)((a->u4 << 4) & 0xFF), 2);
    return true;
}

static bool trans_btstl(DisasContext *ctx, arg_btstl *a)
{
    fr_bit_test(ctx, a->ri, (uint32_t)a->u4);
    return true;
}

static bool trans_btsth(DisasContext *ctx, arg_btsth *a)
{
    fr_bit_test(ctx, a->ri, (uint32_t)((a->u4 << 4) & 0xFF));
    return true;
}

/* ------------------------------ 直接寻址传送 dmov ------------------------------ */

/*
 * fr_emu.py:738-761。六种寻址方向 × 三种宽度，直接地址是
 * 「dir 字段 × 元素宽度」（dir10→*4、dir9→*2、dir8→*1）。
 * 0x1780 那族是 st Rs2,@-R15，与 dmov 无关，别混。
 */
static void fr_dmov_ld(TCGv_i32 dst, uint32_t addr, int size)
{
    fr_do_ld_to(dst, size, tcg_constant_i32(addr));
}

static void fr_dmov_st(uint32_t addr, TCGv_i32 v, int size)
{
    tcg_gen_qemu_st_i32(v, tcg_constant_i32(addr), 0,
                        size == 4 ? MO_TEUL : (size == 2 ? MO_TEUW : MO_UB));
}

static bool trans_dmov2r13(DisasContext *ctx, arg_dmov2r13 *a)
{
    fr_dmov_ld(cpu_r[13], (uint32_t)a->dir10 * 4, 4);
    return true;
}

static bool trans_dmov2r13h(DisasContext *ctx, arg_dmov2r13h *a)
{
    fr_dmov_ld(cpu_r[13], (uint32_t)a->dir9 * 2, 2);
    return true;
}

static bool trans_dmov2r13b(DisasContext *ctx, arg_dmov2r13b *a)
{
    fr_dmov_ld(cpu_r[13], (uint32_t)a->dir8, 1);
    return true;
}

static bool trans_dmov2r13pi(DisasContext *ctx, arg_dmov2r13pi *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    fr_dmov_ld(t, (uint32_t)a->dir10 * 4, 4);
    tcg_gen_qemu_st_i32(t, cpu_r[13], 0, MO_TEUL);
    tcg_gen_addi_i32(cpu_r[13], cpu_r[13], 4);
    return true;
}

static bool trans_dmov2r13pih(DisasContext *ctx, arg_dmov2r13pih *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    fr_dmov_ld(t, (uint32_t)a->dir9 * 2, 2);
    tcg_gen_qemu_st_i32(t, cpu_r[13], 0, MO_TEUW);
    tcg_gen_addi_i32(cpu_r[13], cpu_r[13], 2);
    return true;
}

static bool trans_dmov2r13pib(DisasContext *ctx, arg_dmov2r13pib *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    fr_dmov_ld(t, (uint32_t)a->dir8, 1);
    tcg_gen_qemu_st_i32(t, cpu_r[13], 0, MO_UB);
    tcg_gen_addi_i32(cpu_r[13], cpu_r[13], 1);
    return true;
}

static bool trans_dmov2r15pd(DisasContext *ctx, arg_dmov2r15pd *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    /* @dir -> @-R15（先减 4，再按元素宽度写） */
    fr_dmov_ld(t, (uint32_t)a->dir10 * 4, 4);
    tcg_gen_subi_i32(cpu_r[15], cpu_r[15], 4);
    tcg_gen_qemu_st_i32(t, cpu_r[15], 0, MO_TEUL);
    return true;
}

static bool trans_dmovr13(DisasContext *ctx, arg_dmovr13 *a)
{
    fr_dmov_st((uint32_t)a->dir10 * 4, cpu_r[13], 4);
    return true;
}

static bool trans_dmovr13h(DisasContext *ctx, arg_dmovr13h *a)
{
    fr_dmov_st((uint32_t)a->dir9 * 2, cpu_r[13], 2);
    return true;
}

static bool trans_dmovr13b(DisasContext *ctx, arg_dmovr13b *a)
{
    fr_dmov_st((uint32_t)a->dir8, cpu_r[13], 1);
    return true;
}

static bool trans_dmovr13pi(DisasContext *ctx, arg_dmovr13pi *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    fr_do_ld_to(t, 4, cpu_r[13]);
    fr_dmov_st((uint32_t)a->dir10 * 4, t, 4);
    tcg_gen_addi_i32(cpu_r[13], cpu_r[13], 4);
    return true;
}

static bool trans_dmovr13pih(DisasContext *ctx, arg_dmovr13pih *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    fr_do_ld_to(t, 2, cpu_r[13]);
    fr_dmov_st((uint32_t)a->dir9 * 2, t, 2);
    tcg_gen_addi_i32(cpu_r[13], cpu_r[13], 2);
    return true;
}

static bool trans_dmovr13pib(DisasContext *ctx, arg_dmovr13pib *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    fr_do_ld_to(t, 1, cpu_r[13]);
    fr_dmov_st((uint32_t)a->dir8, t, 1);
    tcg_gen_addi_i32(cpu_r[13], cpu_r[13], 1);
    return true;
}

static bool trans_dmovr15pi(DisasContext *ctx, arg_dmovr15pi *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    fr_do_ld_to(t, 4, cpu_r[15]);
    fr_dmov_st((uint32_t)a->dir10 * 4, t, 4);
    tcg_gen_addi_i32(cpu_r[15], cpu_r[15], 4);
    return true;
}

/* -------------------------------- 多寄存器 -------------------------------- */

/*
 * ldm0/ldm1：按 reglist 从 @R15 顺序取；ldm1 的 bit7（R15）是
 * 「R15 = mem[R15]」且不后增（fr_emu.py:764-773）。
 * stm0/stm1：逆序压栈，先存旧值再减 4（reg=15 也压减之前的值）。
 */
static bool trans_ldm0(DisasContext *ctx, arg_ldm0 *a)
{
    int i;

    for (i = 0; i < 8; i++) {
        if (!(a->reglistlowld >> i & 1)) {
            continue;
        }
        fr_do_ld_to(cpu_r[i], 4, cpu_r[15]);
        tcg_gen_addi_i32(cpu_r[15], cpu_r[15], 4);
    }
    return true;
}

static bool trans_ldm1(DisasContext *ctx, arg_ldm1 *a)
{
    int i;

    for (i = 0; i < 8; i++) {
        int reg = i + 8;

        if (!(a->reglisthild >> i & 1)) {
            continue;
        }
        fr_do_ld_to(cpu_r[reg], 4, cpu_r[15]);
        if (reg != 15) {                    /* R15 那条是 R15=mem[R15]，不后增 */
            tcg_gen_addi_i32(cpu_r[15], cpu_r[15], 4);
        }
    }
    return true;
}

static bool trans_stm0(DisasContext *ctx, arg_stm0 *a)
{
    int i;

    for (i = 0; i < 8; i++) {
        int reg = 7 - i;
        TCGv_i32 t = tcg_temp_new_i32();

        if (!(a->reglistlowst >> i & 1)) {
            continue;
        }
        tcg_gen_mov_i32(t, cpu_r[reg]);      /* 先取旧值，再压栈 */
        tcg_gen_subi_i32(cpu_r[15], cpu_r[15], 4);
        tcg_gen_qemu_st_i32(t, cpu_r[15], 0, MO_TEUL);
    }
    return true;
}

static bool trans_stm1(DisasContext *ctx, arg_stm1 *a)
{
    int i;

    for (i = 0; i < 8; i++) {
        int reg = 15 - i;
        TCGv_i32 t = tcg_temp_new_i32();

        if (!(a->reglisthist >> i & 1)) {
            continue;
        }
        tcg_gen_mov_i32(t, cpu_r[reg]);
        tcg_gen_subi_i32(cpu_r[15], cpu_r[15], 4);
        tcg_gen_qemu_st_i32(t, cpu_r[15], 0, MO_TEUL);
    }
    return true;
}

/* --------------------------- 算术补充（不进位的变体） --------------------------- */

/* add2/addn2/cmp2 的立即数是 4 位补码：m4 - 16 */
static inline int32_t fr_m4(int m4)
{
    return m4 - 16;
}

static bool trans_add2(DisasContext *ctx, arg_add2 *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    gen_helper_fr_op_add(t, tcg_env, cpu_r[a->ri], tcg_constant_i32(fr_m4(a->m4)),
                         tcg_constant_i32(0));
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_addc(DisasContext *ctx, arg_addc *a)
{
    TCGv_i32 t = tcg_temp_new_i32();
    TCGv_i32 cin = tcg_temp_new_i32();

    tcg_gen_andi_i32(cin, cpu_ps, 1);            /* 进位当输入 */
    gen_helper_fr_op_add(t, tcg_env, cpu_r[a->ri], cpu_r[a->rj], cin);
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_addn(DisasContext *ctx, arg_addn *a)
{
    /* 不进位、不动标志 */
    tcg_gen_add_i32(cpu_r[a->ri], cpu_r[a->ri], cpu_r[a->rj]);
    return true;
}

static bool trans_addni(DisasContext *ctx, arg_addni *a)
{
    tcg_gen_addi_i32(cpu_r[a->ri], cpu_r[a->ri], a->u4);
    return true;
}

static bool trans_addn2(DisasContext *ctx, arg_addn2 *a)
{
    tcg_gen_addi_i32(cpu_r[a->ri], cpu_r[a->ri], fr_m4(a->m4));
    return true;
}

static bool trans_sub(DisasContext *ctx, arg_sub *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    gen_helper_fr_op_sub(t, tcg_env, cpu_r[a->ri], cpu_r[a->rj],
                         tcg_constant_i32(0));
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_subc(DisasContext *ctx, arg_subc *a)
{
    TCGv_i32 t = tcg_temp_new_i32();
    TCGv_i32 bin = tcg_temp_new_i32();

    tcg_gen_andi_i32(bin, cpu_ps, 1);
    gen_helper_fr_op_sub(t, tcg_env, cpu_r[a->ri], cpu_r[a->rj], bin);
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_subn(DisasContext *ctx, arg_subn *a)
{
    tcg_gen_sub_i32(cpu_r[a->ri], cpu_r[a->ri], cpu_r[a->rj]);
    return true;
}

static bool trans_cmp2(DisasContext *ctx, arg_cmp2 *a)
{
    gen_helper_fr_op_cmp(tcg_env, cpu_r[a->ri],
                         tcg_constant_i32(fr_m4(a->m4)), tcg_constant_i32(0));
    return true;
}

static bool trans_addsp(DisasContext *ctx, arg_addsp *a)
{
    /* r15 += sx(s10, 8) * 4 */
    tcg_gen_addi_i32(cpu_r[15], cpu_r[15], fr_sx(a->s10, 8) * 4);
    return true;
}

/* ------------------------------- 逻辑（寄存器/内存） ------------------------------ */

static void fr_logic_reg(DisasContext *ctx, int ri, int rj, int op)
{
    TCGv_i32 t = tcg_temp_new_i32();

    switch (op) {
    case 0:  tcg_gen_and_i32(t, cpu_r[ri], cpu_r[rj]); break;
    case 1:  tcg_gen_or_i32(t, cpu_r[ri], cpu_r[rj]); break;
    default: tcg_gen_xor_i32(t, cpu_r[ri], cpu_r[rj]); break;
    }
    gen_helper_fr_op_zn(cpu_r[ri], tcg_env, t);
}

static void fr_logic_mem(DisasContext *ctx, int ri, int rj, int op)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 t = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[ri]);
    fr_do_ld_to(t, 4, addr);
    switch (op) {
    case 0:  tcg_gen_and_i32(t, t, cpu_r[rj]); break;
    case 1:  tcg_gen_or_i32(t, t, cpu_r[rj]); break;
    default: tcg_gen_xor_i32(t, t, cpu_r[rj]); break;
    }
    tcg_gen_qemu_st_i32(t, addr, 0, MO_TEUL);
    gen_helper_fr_op_zn(t, tcg_env, t);
}

static bool trans_and(DisasContext *ctx, arg_and *a)
{
    fr_logic_reg(ctx, a->ri, a->rj, 0);
    return true;
}

static bool trans_or(DisasContext *ctx, arg_or *a)
{
    fr_logic_reg(ctx, a->ri, a->rj, 1);
    return true;
}

static bool trans_eor(DisasContext *ctx, arg_eor *a)
{
    fr_logic_reg(ctx, a->ri, a->rj, 2);
    return true;
}

static bool trans_andm(DisasContext *ctx, arg_andm *a)
{
    fr_logic_mem(ctx, a->ri, a->rj, 0);
    return true;
}

static bool trans_orm(DisasContext *ctx, arg_orm *a)
{
    fr_logic_mem(ctx, a->ri, a->rj, 1);
    return true;
}

static bool trans_eorm(DisasContext *ctx, arg_eorm *a)
{
    fr_logic_mem(ctx, a->ri, a->rj, 2);
    return true;
}

/* andh/orh/eorh、andb/orb/eorb：RMW，按 h/b 宽度 set-z-and-n（V/C 不动）
 * CGEN fr30.cpu:659-671：tmp 为 HI/QI 有符号，N=bit15/bit7，Z=结果为 0 */
static void fr_logic_rmw(DisasContext *ctx, int ri, int rj, int op, int size)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 t = tcg_temp_new_i32();
    TCGv_i32 f = tcg_temp_new_i32();

    tcg_gen_mov_i32(addr, cpu_r[ri]);
    fr_do_ld_to(t, size, addr);
    if (size == 2) {
        tcg_gen_andi_i32(t, t, 0xFFFF);
        switch (op) {
        case 0:  tcg_gen_and_i32(t, t, cpu_r[rj]); break;
        case 1:  tcg_gen_or_i32(t, t, cpu_r[rj]); break;
        default: tcg_gen_xor_i32(t, t, cpu_r[rj]); break;
        }
        tcg_gen_andi_i32(t, t, 0xFFFF);
    } else {
        tcg_gen_andi_i32(t, t, 0xFF);
        switch (op) {
        case 0:  tcg_gen_and_i32(t, t, cpu_r[rj]); break;
        case 1:  tcg_gen_or_i32(t, t, cpu_r[rj]); break;
        default: tcg_gen_xor_i32(t, t, cpu_r[rj]); break;
        }
        tcg_gen_andi_i32(t, t, 0xFF);
    }
    tcg_gen_qemu_st_i32(t, addr, 0, size == 2 ? MO_TEUW : MO_UB);
    /* fr_set_zn 按 32 位判 N(bit31)/Z(全 0)：把 HI/QI 结果左移到位后复用
     * 同一 helper（h: bit15→bit31，b: bit7→bit31），只动 Z/N、V/C 保留 */
    tcg_gen_shli_i32(f, t, size == 2 ? 16 : 24);
    gen_helper_fr_op_zn(t, tcg_env, f);
}

static bool trans_andh(DisasContext *ctx, arg_andh *a)
{
    fr_logic_rmw(ctx, a->ri, a->rj, 0, 2);
    return true;
}

static bool trans_orh(DisasContext *ctx, arg_orh *a)
{
    fr_logic_rmw(ctx, a->ri, a->rj, 1, 2);
    return true;
}

static bool trans_eorh(DisasContext *ctx, arg_eorh *a)
{
    fr_logic_rmw(ctx, a->ri, a->rj, 2, 2);
    return true;
}

static bool trans_andb(DisasContext *ctx, arg_andb *a)
{
    fr_logic_rmw(ctx, a->ri, a->rj, 0, 1);
    return true;
}

static bool trans_orb(DisasContext *ctx, arg_orb *a)
{
    fr_logic_rmw(ctx, a->ri, a->rj, 1, 1);
    return true;
}

static bool trans_eorb(DisasContext *ctx, arg_eorb *a)
{
    fr_logic_rmw(ctx, a->ri, a->rj, 2, 1);
    return true;
}

static bool trans_xchb(DisasContext *ctx, arg_xchb *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();
    TCGv_i32 old = tcg_temp_new_i32();
    TCGv_i32 low = tcg_temp_new_i32();

    /* 手册 CM71-00101-5E §7.135 XCHB @Rj,Ri：Ri 低 8 位 → 内存；
     * 内存字节零扩展后整字写回 Ri（高 24 位清零），N/Z/V/C 不变。 */
    tcg_gen_mov_i32(addr, cpu_r[a->rj]);
    fr_do_ld_to(old, 1, addr);
    tcg_gen_andi_i32(low, cpu_r[a->ri], 0xFF);
    tcg_gen_mov_i32(cpu_r[a->ri], old);
    tcg_gen_qemu_st_i32(low, addr, 0, MO_UB);
    return true;
}

static bool trans_andccr(DisasContext *ctx, arg_andccr *a)
{
    gen_helper_fr_op_ccr(tcg_env, tcg_constant_i32(a->u8),
                         tcg_constant_i32(1));
    return true;
}

static bool trans_orccr(DisasContext *ctx, arg_orccr *a)
{
    gen_helper_fr_op_ccr(tcg_env, tcg_constant_i32(a->u8),
                         tcg_constant_i32(0));
    return true;
}

/* --------------------------------- 移位 --------------------------------- */

static void fr_shift(DisasContext *ctx, int ri, TCGv_i32 amt, int kind)
{
    TCGv_i32 t = tcg_temp_new_i32();

    gen_helper_fr_op_shift(t, tcg_env, cpu_r[ri], amt,
                           tcg_constant_i32(kind));
    tcg_gen_mov_i32(cpu_r[ri], t);
}

static bool trans_lsl(DisasContext *ctx, arg_lsl *a)
{
    TCGv_i32 amt = tcg_temp_new_i32();

    tcg_gen_andi_i32(amt, cpu_r[a->rj], 0x1F);
    fr_shift(ctx, a->ri, amt, 0);
    return true;
}

static bool trans_lsli(DisasContext *ctx, arg_lsli *a)
{
    fr_shift(ctx, a->ri, tcg_constant_i32(a->u4), 0);
    return true;
}

static bool trans_lsl2(DisasContext *ctx, arg_lsl2 *a)
{
    fr_shift(ctx, a->ri, tcg_constant_i32(a->u4 + 16), 0);
    return true;
}

static bool trans_lsr(DisasContext *ctx, arg_lsr *a)
{
    TCGv_i32 amt = tcg_temp_new_i32();

    tcg_gen_andi_i32(amt, cpu_r[a->rj], 0x1F);
    fr_shift(ctx, a->ri, amt, 1);
    return true;
}

static bool trans_lsri(DisasContext *ctx, arg_lsri *a)
{
    fr_shift(ctx, a->ri, tcg_constant_i32(a->u4), 1);
    return true;
}

static bool trans_lsr2(DisasContext *ctx, arg_lsr2 *a)
{
    fr_shift(ctx, a->ri, tcg_constant_i32(a->u4 + 16), 1);
    return true;
}

static bool trans_asr(DisasContext *ctx, arg_asr *a)
{
    TCGv_i32 amt = tcg_temp_new_i32();

    tcg_gen_andi_i32(amt, cpu_r[a->rj], 0x1F);
    fr_shift(ctx, a->ri, amt, 2);
    return true;
}

static bool trans_asri(DisasContext *ctx, arg_asri *a)
{
    fr_shift(ctx, a->ri, tcg_constant_i32(a->u4), 2);
    return true;
}

static bool trans_asr2(DisasContext *ctx, arg_asr2 *a)
{
    fr_shift(ctx, a->ri, tcg_constant_i32(a->u4 + 16), 2);
    return true;
}

/* --------------------------------- 乘除 --------------------------------- */

static bool trans_mul(DisasContext *ctx, arg_mul *a)
{
    gen_helper_fr_op_mul(tcg_env, cpu_r[a->ri], cpu_r[a->rj],
                         tcg_constant_i32(0));
    return true;
}

static bool trans_mulu(DisasContext *ctx, arg_mulu *a)
{
    gen_helper_fr_op_mul(tcg_env, cpu_r[a->ri], cpu_r[a->rj],
                         tcg_constant_i32(1));
    return true;
}

static bool trans_mulh(DisasContext *ctx, arg_mulh *a)
{
    gen_helper_fr_op_mul(tcg_env, cpu_r[a->ri], cpu_r[a->rj],
                         tcg_constant_i32(2));
    return true;
}

static bool trans_muluh(DisasContext *ctx, arg_muluh *a)
{
    gen_helper_fr_op_mul(tcg_env, cpu_r[a->ri], cpu_r[a->rj],
                         tcg_constant_i32(3));
    return true;
}

static bool trans_div0s(DisasContext *ctx, arg_div0s *a)
{
    gen_helper_fr_op_div0s(tcg_env, cpu_r[a->ri]);
    return true;
}

static bool trans_div0u(DisasContext *ctx, arg_div0u *a)
{
    gen_helper_fr_op_div0u(tcg_env);
    return true;
}

static bool trans_div1(DisasContext *ctx, arg_div1 *a)
{
    gen_helper_fr_op_div1(tcg_env, cpu_r[a->ri]);
    return true;
}

static bool trans_div2(DisasContext *ctx, arg_div2 *a)
{
    gen_helper_fr_op_div2(tcg_env, cpu_r[a->ri]);
    return true;
}

static bool trans_div3(DisasContext *ctx, arg_div3 *a)
{
    gen_helper_fr_op_div3(tcg_env);
    return true;
}

static bool trans_div4s(DisasContext *ctx, arg_div4s *a)
{
    gen_helper_fr_op_div4s(tcg_env);
    return true;
}

/* ------------------------------ 扩展 / 检索 ------------------------------ */

static bool trans_extsb(DisasContext *ctx, arg_extsb *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    tcg_gen_ext8s_i32(t, cpu_r[a->ri]);
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_extsh(DisasContext *ctx, arg_extsh *a)
{
    TCGv_i32 t = tcg_temp_new_i32();

    tcg_gen_ext16s_i32(t, cpu_r[a->ri]);
    tcg_gen_mov_i32(cpu_r[a->ri], t);
    return true;
}

static bool trans_extuh(DisasContext *ctx, arg_extuh *a)
{
    tcg_gen_andi_i32(cpu_r[a->ri], cpu_r[a->ri], 0xFFFF);
    return true;
}

static bool trans_srch0(DisasContext *ctx, arg_srch0 *a)
{
    gen_helper_fr_op_srch(cpu_r[a->ri], tcg_env, cpu_r[a->ri],
                          tcg_constant_i32(0));
    return true;
}

static bool trans_srch1(DisasContext *ctx, arg_srch1 *a)
{
    gen_helper_fr_op_srch(cpu_r[a->ri], tcg_env, cpu_r[a->ri],
                          tcg_constant_i32(1));
    return true;
}

static bool trans_srchc(DisasContext *ctx, arg_srchc *a)
{
    gen_helper_fr_op_srch(cpu_r[a->ri], tcg_env, cpu_r[a->ri],
                          tcg_constant_i32(2));
    return true;
}

/* ------------------------------ 栈帧 / 系统 ------------------------------ */

static bool trans_enter(DisasContext *ctx, arg_enter *a)
{
    TCGv_i32 old_sp = tcg_temp_new_i32();
    TCGv_i32 r14_slot = tcg_temp_new_i32();

    /* 手册 CM71-00101-5E §7.133 ENTER：R14→(R15-4)；R15-4→R14；
     * R15 - extu(u8*4) → R15（u8=raw a->u10，汇编 #u10=raw*4）。
     * 旧实现多减了 4（先 R15-=4 再减 u10*4）。 */
    tcg_gen_mov_i32(old_sp, cpu_r[15]);
    tcg_gen_subi_i32(r14_slot, old_sp, 4);
    tcg_gen_qemu_st_i32(cpu_r[14], r14_slot, 0, MO_TEUL);
    tcg_gen_mov_i32(cpu_r[14], r14_slot);
    tcg_gen_subi_i32(cpu_r[15], old_sp, (int32_t)a->u10 * 4);
    return true;
}

static bool trans_leave(DisasContext *ctx, arg_leave *a)
{
    TCGv_i32 addr = tcg_temp_new_i32();

    /* R15 = R14 + 4；R14 = mem[R15-4] */
    tcg_gen_addi_i32(cpu_r[15], cpu_r[14], 4);
    tcg_gen_addi_i32(addr, cpu_r[15], -4);
    fr_do_ld_to(cpu_r[14], 4, addr);
    return true;
}

static bool trans_int(DisasContext *ctx, arg_int *a)
{
    /* D300_PSDBG：进内核之前把 PS 记一条（默认关） */
    gen_helper_fr_intnote(tcg_env, tcg_constant_i32(ctx->base.pc_next - 2));
    /* fr_emu: 软件 int 不改 ILM，返回地址是本条之后 */
    gen_helper_fr_op_int(tcg_env, tcg_constant_i32(a->u8 & 0xFF),
                         tcg_constant_i32(ctx->base.pc_next + 2));
    ctx->base.is_jmp = DISAS_JUMP;
    return true;
}

static bool trans_reti(DisasContext *ctx, arg_reti *a)
{
    gen_helper_fr_op_reti(tcg_env);
    ctx->base.is_jmp = DISAS_JUMP;
    return true;
}

static bool trans_inte(DisasContext *ctx, arg_inte *a)
{
    /* 手册 §7.92：压 PS、PC+2（本条之后），ILM=4、S=0、I 不变，
     * 跳向量 #9。此时 ctx->base.pc_next 仍是本条地址（见 trans_int 同口径）。 */
    gen_helper_fr_op_inte(tcg_env, tcg_constant_i32(ctx->base.pc_next + 2));
    ctx->base.is_jmp = DISAS_JUMP;
    return true;
}

static bool trans_ldres(DisasContext *ctx, arg_ldres *a)
{
    tcg_gen_addi_i32(cpu_r[a->ri], cpu_r[a->ri], 4);
    return true;
}

static bool trans_stres(DisasContext *ctx, arg_stres *a)
{
    tcg_gen_addi_i32(cpu_r[a->ri], cpu_r[a->ri], 4);
    return true;
}

static bool trans_copop(DisasContext *ctx, arg_copop *a)
{
    /* 手册 §4.5.4：无对应协处理器 → coprocessor-not-found trap（向量 #7） */
    gen_helper_fr_cop_trap(tcg_env, tcg_constant_i32(ctx->base.pc_next + 4));
    ctx->base.is_jmp = DISAS_JUMP;
    return true;
}

static bool trans_copld(DisasContext *ctx, arg_copld *a)
{
    gen_helper_fr_cop_trap(tcg_env, tcg_constant_i32(ctx->base.pc_next + 4));
    ctx->base.is_jmp = DISAS_JUMP;
    return true;
}

static bool trans_copst(DisasContext *ctx, arg_copst *a)
{
    /* 手册：COPST 在陷阱前把未定义值写入 Ri（只列 R0-R14）；约定写 0 */
    if (a->ric < 15) {
        tcg_gen_movi_i32(cpu_r[a->ric], 0);
    }
    gen_helper_fr_cop_trap(tcg_env, tcg_constant_i32(ctx->base.pc_next + 4));
    ctx->base.is_jmp = DISAS_JUMP;
    return true;
}

static bool trans_copsv(DisasContext *ctx, arg_copsv *a)
{
    /* 同 COPST：未定义值写 Ri 后陷阱（无协处理器 → 总是 not-found） */
    if (a->ric < 15) {
        tcg_gen_movi_i32(cpu_r[a->ric], 0);
    }
    gen_helper_fr_cop_trap(tcg_env, tcg_constant_i32(ctx->base.pc_next + 4));
    ctx->base.is_jmp = DISAS_JUMP;
    return true;
}
