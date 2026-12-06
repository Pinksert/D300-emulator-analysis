/*
 * FR30/FR60 TCG helpers
 *
 * 这个文件会被 QEMU 的 helper 框架展开三次：
 *   1. exec/helper-proto.h  → 生成 helper_xxx() 原型
 *   2. exec/helper-gen.h    → 生成 gen_helper_xxx() 内联
 *   3. exec/helper-info.c.inc → 生成 TCGHelperInfo 表项
 *
 * 因此这里**只能**是纯 DEF_HELPER_* 列表：
 *   - 不能加 #ifndef 防重包含宏（否则第 2、3 次展开会被跳过，
 *     直接表现为 "implicit declaration of function 'gen_helper_fr_illegal'"）
 *   - 不能 #include "exec/helper-proto.h"（会与上层的 HELPER_H 定义互相打断，
 *     表现为 helper-info.c.inc:86 "#include expects FILENAME"）
 *
 * 上层（translate.c）负责：
 *     #define HELPER_H "helper.h"
 *     #include "exec/helper-info.c.inc"
 *     #undef HELPER_H
 */

/* 非法/未实现指令：记录日志并停机。noreturn 由 helper-head.h 映射为
 * G_NORETURN void + TCG_CALL_NO_RETURN。 */
DEF_HELPER_1(fr_illegal, noreturn, env)

/* 快照探针：把 R0-R15/PC/PS/6 个专用寄存器写成 JSON 后退出。
 * 由 translate.c 在 pc == env->dump_at 那条指令前插入。 */
DEF_HELPER_1(fr_dump, noreturn, env)
