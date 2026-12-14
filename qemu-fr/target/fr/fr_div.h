/*
 * fr_div.h —— div0s / div1 / div2 的纯算术核心（无 CPUArchState 依赖）
 *
 * 为什么单独抽出来：这三条是 64% 未覆盖指令里最危险的一组，35/35 快照
 * 根本碰不到（见 docs/code-review-handover.md §2.1/§2.2、§3）。
 * 抽成 static inline 之后可以用 tools/div_semantics_test.py 直接对 Oracle
 * 做定向验收，不必靠"跑固件碰巧经过"。
 *
 * 语义来源：emu/fr_emu.py:617-652（Oracle，与出黄金快照的是同一份实现）。
 */
#ifndef FR_DIV_H
#define FR_DIV_H

#include <stdint.h>

/*
 * div0s：D0 = 被除数符号（MDL bit31），D1 = D0 ^ 除数符号。
 * 调用方负责把这两个位写进 PS[10:9]（**必须两位一起清** —— 旧实现只清了 bit9，
 * 于是"上次异号、本次同号"时 D1 残留为 1，整条除法链走错分支）。
 */
static inline void fr_div0s_bits(uint32_t mdl, uint32_t d,
                                 uint32_t *d0, uint32_t *d1)
{
    *d0 = (mdl >> 31) & 1u;
    *d1 = *d0 ^ ((d >> 31) & 1u);
}

/*
 * 把 D1:D0 写进 PS[10:9]。
 *
 * **两位必须一起清**：D1:D0 是相邻两位，只清 bit9 会让 bit10 变成"只 OR 不清"，
 * 于是"上一次除法异号（D1=1）、本次同号（D1=0）"时 D1 残留为 1，
 * div1 的加减分支从此反了 —— 商与余数全错且无任何告警。
 */
static inline uint32_t fr_div0s_ps(uint32_t ps, uint32_t d0, uint32_t d1)
{
    return (ps & ~(0x3u << 9)) | (d1 << 10) | (d0 << 9);
}

/*
 * div1 / div2 共用的"取一位商"试算：
 *   d1=1 → MDH + d（无符号，溢出即进位）
 *   d1=0 → MDH - d（**无符号**减法，借位 = MDH < d）
 *
 * 旧实现把 mdh 与 d 都先符号扩展成 int64 再相减，于是"借位"变成有符号比较：
 * 只要两者符号位不同（如 mdh=0x80000000、d=1）结论就反过来，商位全错。
 */
static inline uint32_t fr_div_step(uint32_t mdh, uint32_t d, uint32_t d1,
                                   uint32_t *c)
{
    uint64_t s;

    if (d1) {
        s = (uint64_t)mdh + (uint64_t)d;
        *c = (s > 0xFFFFFFFFu) ? 1u : 0u;
    } else {
        *c = (mdh < d) ? 1u : 0u;
        s = (uint64_t)mdh - (uint64_t)d;    /* 无符号回绕，取低 32 位即 res */
    }
    return (uint32_t)s;
}

#endif /* FR_DIV_H */
