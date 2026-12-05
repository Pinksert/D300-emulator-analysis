/*
 * QEMU FR30 CPU QOM header (target agnostic)
 *
 * 命名与 QEMU 其它 target 保持一致：cpu-qom.h 只放 QOM 声明，
 * cpu.h 放 CPUArchState 与目标相关的内联函数。
 */

#ifndef FR_CPU_QOM_H
#define FR_CPU_QOM_H

#include "hw/core/cpu.h"

#define TYPE_FR_CPU "fr-cpu"

OBJECT_DECLARE_CPU_TYPE(FRCPU, FRCPUClass, FR_CPU)

#define FR_CPU_TYPE_SUFFIX "-" TYPE_FR_CPU
#define FR_CPU_TYPE_NAME(model) model FR_CPU_TYPE_SUFFIX

#endif /* FR_CPU_QOM_H */
