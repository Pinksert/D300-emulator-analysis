/*
 * FR30/FR60 target parameters (QEMU 8.2)
 *
 * 依据：
 *   - emu/fr_emu.py：地址/寄存器全是 32 位，无 MMU，无 FPU
 *   - emu/frbox/machine.py：D300-A 512KB、D300-B 7MB，全部落在 32 位物理空间
 *
 * 这个文件会被 include/exec/cpu-defs.h 以 "cpu-param.h" 的名字包含
 * （target/fr 在编译时位于 -I 列表里），所以文件名和宏名都不能改。
 */

#ifndef FR_CPU_PARAM_H
#define FR_CPU_PARAM_H

/* 32 位数据/地址长度：target_ulong == uint32_t */
#define TARGET_LONG_BITS 32

/* 4 KB 页：QEMU 的 TLB 粒度，与 D300 外设寄存器无关 */
#define TARGET_PAGE_BITS 12

/* 无 MMU：虚拟地址 == 物理地址，两者同宽 */
#define TARGET_PHYS_ADDR_SPACE_BITS 32
#define TARGET_VIRT_ADDR_SPACE_BITS 32

#endif /* FR_CPU_PARAM_H */
