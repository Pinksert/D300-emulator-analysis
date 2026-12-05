/* 阶段 1 占位：由 tools/gen_decodetree.py 自动生成。
 * 阶段 2 会用手写语义替换这些函数体，函数名/签名保持不变。 */
#ifndef FR_INSNS_STUBS_H
#define FR_INSNS_STUBS_H

static bool trans_add(DisasContext *ctx, arg_add *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "add", 16);
}

static bool trans_addi(DisasContext *ctx, arg_addi *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "add", 16);
}

static bool trans_add2(DisasContext *ctx, arg_add2 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "add2", 16);
}

static bool trans_addc(DisasContext *ctx, arg_addc *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "addc", 16);
}

static bool trans_addn(DisasContext *ctx, arg_addn *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "addn", 16);
}

static bool trans_addni(DisasContext *ctx, arg_addni *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "addn", 16);
}

static bool trans_addn2(DisasContext *ctx, arg_addn2 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "addn2", 16);
}

static bool trans_sub(DisasContext *ctx, arg_sub *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "sub", 16);
}

static bool trans_subc(DisasContext *ctx, arg_subc *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "subc", 16);
}

static bool trans_subn(DisasContext *ctx, arg_subn *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "subn", 16);
}

static bool trans_cmp(DisasContext *ctx, arg_cmp *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "cmp", 16);
}

static bool trans_cmpi(DisasContext *ctx, arg_cmpi *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "cmp", 16);
}

static bool trans_cmp2(DisasContext *ctx, arg_cmp2 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "cmp2", 16);
}

static bool trans_and(DisasContext *ctx, arg_and *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "and", 16);
}

static bool trans_or(DisasContext *ctx, arg_or *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "or", 16);
}

static bool trans_eor(DisasContext *ctx, arg_eor *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "eor", 16);
}

static bool trans_andm(DisasContext *ctx, arg_andm *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "and", 16);
}

static bool trans_andh(DisasContext *ctx, arg_andh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "andh", 16);
}

static bool trans_andb(DisasContext *ctx, arg_andb *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "andb", 16);
}

static bool trans_orm(DisasContext *ctx, arg_orm *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "or", 16);
}

static bool trans_orh(DisasContext *ctx, arg_orh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "orh", 16);
}

static bool trans_orb(DisasContext *ctx, arg_orb *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "orb", 16);
}

static bool trans_eorm(DisasContext *ctx, arg_eorm *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "eor", 16);
}

static bool trans_eorh(DisasContext *ctx, arg_eorh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "eorh", 16);
}

static bool trans_eorb(DisasContext *ctx, arg_eorb *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "eorb", 16);
}

static bool trans_bandl(DisasContext *ctx, arg_bandl *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bandl", 16);
}

static bool trans_borl(DisasContext *ctx, arg_borl *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "borl", 16);
}

static bool trans_beorl(DisasContext *ctx, arg_beorl *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "beorl", 16);
}

static bool trans_bandh(DisasContext *ctx, arg_bandh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bandh", 16);
}

static bool trans_borh(DisasContext *ctx, arg_borh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "borh", 16);
}

static bool trans_beorh(DisasContext *ctx, arg_beorh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "beorh", 16);
}

static bool trans_btstl(DisasContext *ctx, arg_btstl *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "btstl", 16);
}

static bool trans_btsth(DisasContext *ctx, arg_btsth *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "btsth", 16);
}

static bool trans_mul(DisasContext *ctx, arg_mul *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "mul", 16);
}

static bool trans_mulu(DisasContext *ctx, arg_mulu *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "mulu", 16);
}

static bool trans_mulh(DisasContext *ctx, arg_mulh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "mulh", 16);
}

static bool trans_muluh(DisasContext *ctx, arg_muluh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "muluh", 16);
}

static bool trans_div0s(DisasContext *ctx, arg_div0s *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "div0s", 16);
}

static bool trans_div0u(DisasContext *ctx, arg_div0u *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "div0u", 16);
}

static bool trans_div1(DisasContext *ctx, arg_div1 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "div1", 16);
}

static bool trans_div2(DisasContext *ctx, arg_div2 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "div2", 16);
}

static bool trans_div3(DisasContext *ctx, arg_div3 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "div3", 16);
}

static bool trans_div4s(DisasContext *ctx, arg_div4s *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "div4s", 16);
}

static bool trans_lsl(DisasContext *ctx, arg_lsl *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "lsl", 16);
}

static bool trans_lsli(DisasContext *ctx, arg_lsli *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "lsl", 16);
}

static bool trans_lsl2(DisasContext *ctx, arg_lsl2 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "lsl2", 16);
}

static bool trans_lsr(DisasContext *ctx, arg_lsr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "lsr", 16);
}

static bool trans_lsri(DisasContext *ctx, arg_lsri *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "lsr", 16);
}

static bool trans_lsr2(DisasContext *ctx, arg_lsr2 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "lsr2", 16);
}

static bool trans_asr(DisasContext *ctx, arg_asr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "asr", 16);
}

static bool trans_asri(DisasContext *ctx, arg_asri *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "asr", 16);
}

static bool trans_asr2(DisasContext *ctx, arg_asr2 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "asr2", 16);
}

static bool trans_ldi8(DisasContext *ctx, arg_ldi8 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ldi:8", 16);
}

static bool trans_ld(DisasContext *ctx, arg_ld *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ld", 16);
}

static bool trans_lduh(DisasContext *ctx, arg_lduh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "lduh", 16);
}

static bool trans_ldub(DisasContext *ctx, arg_ldub *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ldub", 16);
}

static bool trans_ldr13(DisasContext *ctx, arg_ldr13 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ld", 16);
}

static bool trans_ldr13uh(DisasContext *ctx, arg_ldr13uh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "lduh", 16);
}

static bool trans_ldr13ub(DisasContext *ctx, arg_ldr13ub *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ldub", 16);
}

static bool trans_ldr14(DisasContext *ctx, arg_ldr14 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ld", 16);
}

static bool trans_ldr14uh(DisasContext *ctx, arg_ldr14uh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "lduh", 16);
}

static bool trans_ldr14ub(DisasContext *ctx, arg_ldr14ub *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ldub", 16);
}

static bool trans_ldr15(DisasContext *ctx, arg_ldr15 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ld", 16);
}

static bool trans_ldr15gr(DisasContext *ctx, arg_ldr15gr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ld", 16);
}

static bool trans_ldr15dr(DisasContext *ctx, arg_ldr15dr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ld", 16);
}

static bool trans_ldr15ps(DisasContext *ctx, arg_ldr15ps *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ld", 16);
}

static bool trans_st(DisasContext *ctx, arg_st *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "st", 16);
}

static bool trans_sth(DisasContext *ctx, arg_sth *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "sth", 16);
}

static bool trans_stb(DisasContext *ctx, arg_stb *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "stb", 16);
}

static bool trans_str13(DisasContext *ctx, arg_str13 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "st", 16);
}

static bool trans_str13h(DisasContext *ctx, arg_str13h *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "sth", 16);
}

static bool trans_str13b(DisasContext *ctx, arg_str13b *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "stb", 16);
}

static bool trans_str14(DisasContext *ctx, arg_str14 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "st", 16);
}

static bool trans_str14h(DisasContext *ctx, arg_str14h *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "sth", 16);
}

static bool trans_str14b(DisasContext *ctx, arg_str14b *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "stb", 16);
}

static bool trans_str15(DisasContext *ctx, arg_str15 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "st", 16);
}

static bool trans_str15gr(DisasContext *ctx, arg_str15gr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "st", 16);
}

static bool trans_str15dr(DisasContext *ctx, arg_str15dr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "st", 16);
}

static bool trans_str15ps(DisasContext *ctx, arg_str15ps *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "st", 16);
}

static bool trans_mov(DisasContext *ctx, arg_mov *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "mov", 16);
}

static bool trans_movdr(DisasContext *ctx, arg_movdr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "mov", 16);
}

static bool trans_movps(DisasContext *ctx, arg_movps *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "mov", 16);
}

static bool trans_mov2dr(DisasContext *ctx, arg_mov2dr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "mov", 16);
}

static bool trans_mov2ps(DisasContext *ctx, arg_mov2ps *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "mov", 16);
}

static bool trans_jmp(DisasContext *ctx, arg_jmp *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "jmp", 16);
}

static bool trans_jmpd(DisasContext *ctx, arg_jmpd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "jmp:d", 16);
}

static bool trans_callr(DisasContext *ctx, arg_callr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "call", 16);
}

static bool trans_callrd(DisasContext *ctx, arg_callrd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "call:d", 16);
}

static bool trans_call(DisasContext *ctx, arg_call *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "call", 16);
}

static bool trans_calld(DisasContext *ctx, arg_calld *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "call:d", 16);
}

static bool trans_ret(DisasContext *ctx, arg_ret *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ret", 16);
}

static bool trans_ret_d(DisasContext *ctx, arg_ret_d *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ret:d", 16);
}

static bool trans_int(DisasContext *ctx, arg_int *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "int", 16);
}

static bool trans_inte(DisasContext *ctx, arg_inte *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "inte", 16);
}

static bool trans_reti(DisasContext *ctx, arg_reti *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "reti", 16);
}

static bool trans_brad(DisasContext *ctx, arg_brad *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bra:d", 16);
}

static bool trans_bra(DisasContext *ctx, arg_bra *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bra", 16);
}

static bool trans_bnod(DisasContext *ctx, arg_bnod *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bno:d", 16);
}

static bool trans_bno(DisasContext *ctx, arg_bno *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bno", 16);
}

static bool trans_beqd(DisasContext *ctx, arg_beqd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "beq:d", 16);
}

static bool trans_beq(DisasContext *ctx, arg_beq *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "beq", 16);
}

static bool trans_bned(DisasContext *ctx, arg_bned *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bne:d", 16);
}

static bool trans_bne(DisasContext *ctx, arg_bne *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bne", 16);
}

static bool trans_bcd(DisasContext *ctx, arg_bcd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bc:d", 16);
}

static bool trans_bc(DisasContext *ctx, arg_bc *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bc", 16);
}

static bool trans_bncd(DisasContext *ctx, arg_bncd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bnc:d", 16);
}

static bool trans_bnc(DisasContext *ctx, arg_bnc *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bnc", 16);
}

static bool trans_bnd(DisasContext *ctx, arg_bnd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bn:d", 16);
}

static bool trans_bn(DisasContext *ctx, arg_bn *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bn", 16);
}

static bool trans_bpd(DisasContext *ctx, arg_bpd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bp:d", 16);
}

static bool trans_bp(DisasContext *ctx, arg_bp *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bp", 16);
}

static bool trans_bvd(DisasContext *ctx, arg_bvd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bv:d", 16);
}

static bool trans_bv(DisasContext *ctx, arg_bv *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bv", 16);
}

static bool trans_bnvd(DisasContext *ctx, arg_bnvd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bnv:d", 16);
}

static bool trans_bnv(DisasContext *ctx, arg_bnv *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bnv", 16);
}

static bool trans_bltd(DisasContext *ctx, arg_bltd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "blt:d", 16);
}

static bool trans_blt(DisasContext *ctx, arg_blt *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "blt", 16);
}

static bool trans_bged(DisasContext *ctx, arg_bged *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bge:d", 16);
}

static bool trans_bge(DisasContext *ctx, arg_bge *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bge", 16);
}

static bool trans_bled(DisasContext *ctx, arg_bled *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ble:d", 16);
}

static bool trans_ble(DisasContext *ctx, arg_ble *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ble", 16);
}

static bool trans_bgtd(DisasContext *ctx, arg_bgtd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bgt:d", 16);
}

static bool trans_bgt(DisasContext *ctx, arg_bgt *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bgt", 16);
}

static bool trans_blsd(DisasContext *ctx, arg_blsd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bls:d", 16);
}

static bool trans_bls(DisasContext *ctx, arg_bls *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bls", 16);
}

static bool trans_bhid(DisasContext *ctx, arg_bhid *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bhi:d", 16);
}

static bool trans_bhi(DisasContext *ctx, arg_bhi *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "bhi", 16);
}

static bool trans_dmovr13(DisasContext *ctx, arg_dmovr13 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmov", 16);
}

static bool trans_dmovr13h(DisasContext *ctx, arg_dmovr13h *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmovh", 16);
}

static bool trans_dmovr13b(DisasContext *ctx, arg_dmovr13b *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmovb", 16);
}

static bool trans_dmovr13pi(DisasContext *ctx, arg_dmovr13pi *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmov", 16);
}

static bool trans_dmovr13pih(DisasContext *ctx, arg_dmovr13pih *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmovh", 16);
}

static bool trans_dmovr13pib(DisasContext *ctx, arg_dmovr13pib *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmovb", 16);
}

static bool trans_dmovr15pi(DisasContext *ctx, arg_dmovr15pi *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmov", 16);
}

static bool trans_dmov2r13(DisasContext *ctx, arg_dmov2r13 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmov", 16);
}

static bool trans_dmov2r13h(DisasContext *ctx, arg_dmov2r13h *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmovh", 16);
}

static bool trans_dmov2r13b(DisasContext *ctx, arg_dmov2r13b *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmovb", 16);
}

static bool trans_dmov2r13pi(DisasContext *ctx, arg_dmov2r13pi *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmov", 16);
}

static bool trans_dmov2r13pih(DisasContext *ctx, arg_dmov2r13pih *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmovh", 16);
}

static bool trans_dmov2r13pib(DisasContext *ctx, arg_dmov2r13pib *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmovb", 16);
}

static bool trans_dmov2r15pd(DisasContext *ctx, arg_dmov2r15pd *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "dmov", 16);
}

static bool trans_ldres(DisasContext *ctx, arg_ldres *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ldres", 16);
}

static bool trans_stres(DisasContext *ctx, arg_stres *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "stres", 16);
}

static bool trans_nop(DisasContext *ctx, arg_nop *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "nop", 16);
}

static bool trans_andccr(DisasContext *ctx, arg_andccr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "andccr", 16);
}

static bool trans_orccr(DisasContext *ctx, arg_orccr *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "orccr", 16);
}

static bool trans_stilm(DisasContext *ctx, arg_stilm *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "stilm", 16);
}

static bool trans_addsp(DisasContext *ctx, arg_addsp *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "addsp", 16);
}

static bool trans_extsb(DisasContext *ctx, arg_extsb *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "extsb", 16);
}

static bool trans_extub(DisasContext *ctx, arg_extub *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "extub", 16);
}

static bool trans_extsh(DisasContext *ctx, arg_extsh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "extsh", 16);
}

static bool trans_extuh(DisasContext *ctx, arg_extuh *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "extuh", 16);
}

static bool trans_ldm0(DisasContext *ctx, arg_ldm0 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ldm0", 16);
}

static bool trans_ldm1(DisasContext *ctx, arg_ldm1 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ldm1", 16);
}

static bool trans_stm0(DisasContext *ctx, arg_stm0 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "stm0", 16);
}

static bool trans_stm1(DisasContext *ctx, arg_stm1 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "stm1", 16);
}

static bool trans_enter(DisasContext *ctx, arg_enter *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "enter", 16);
}

static bool trans_leave(DisasContext *ctx, arg_leave *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "leave", 16);
}

static bool trans_xchb(DisasContext *ctx, arg_xchb *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "xchb", 16);
}

static bool trans_srch0(DisasContext *ctx, arg_srch0 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "srch0", 16);
}

static bool trans_srch1(DisasContext *ctx, arg_srch1 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "srch1", 16);
}

static bool trans_srchc(DisasContext *ctx, arg_srchc *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "srchc", 16);
}

static bool trans_ldi20(DisasContext *ctx, arg_ldi20 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ldi:20", 32);
}

static bool trans_copop(DisasContext *ctx, arg_copop *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "copop", 32);
}

static bool trans_copld(DisasContext *ctx, arg_copld *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "copld", 32);
}

static bool trans_copst(DisasContext *ctx, arg_copst *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "copst", 32);
}

static bool trans_copsv(DisasContext *ctx, arg_copsv *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "copsv", 32);
}

static bool trans_ldi32(DisasContext *ctx, arg_ldi32 *a)
{
    (void)a;
    return fr_trans_unimplemented(ctx, a, "ldi:32", 48);
}

#endif /* FR_INSNS_STUBS_H */
