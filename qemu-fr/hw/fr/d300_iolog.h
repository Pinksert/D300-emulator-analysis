/*
 * d300_iolog.h —— 只记录、不生效的向外设窗口（显示控制器 / DMA）
 *
 * 为什么需要它：`results/analysis/expeed_7000.md` §4.4 找到显示几何的真正来源是
 * `0x4004_0000`（窗口寄存器：640×480 / 640×320 / 480×640 / 720×480）与
 * `0x4002_0000`（DMA 通道）。这两块在本机**完全没映射**，`0x14C07E` 里那串
 * 初始化写全部落进 unassigned —— 也就是说"帧缓冲/像素格式"的答案在模拟器里
 * 根本跑不出来。
 *
 * 这个设备只做一件事：把客户机的写入（地址、值、步数、近似 PC）记进 qemu log。
 * 读回的是"上次写进去的值"（让 `0x14C1B6` 那种读-改-写能走完整条路径），
 * **不模拟任何真实硬件行为**，也不分配 RAM。
 *
 * 开关（默认关：不建 region，35/35 逐位不变）：
 *   D300_EXPEED_TRACE=1     建窗口
 *   D300_EXPEED_TRACE_R=1   连读也记
 *
 * 注意：这不是"补硬件"，是**取证设施**。任何"像素已经出来了"的说法都不能
 * 建立在它之上 —— 它只证明固件想往哪写什么。
 */
#ifndef HW_FR_D300_IOLOG_H
#define HW_FR_D300_IOLOG_H

#include "hw/boards.h"
#include "hw/qdev-core.h"

#define TYPE_D300_IOLOG "d300-iolog"
OBJECT_DECLARE_SIMPLE_TYPE(D300IoLogState, D300_IOLOG)

/* 两个窗口的基址与长度（0x40020000 覆盖到 0x40021FFF，0x146710 用到 +0x1000） */
#define D300_IOLOG_DMA_BASE   0x40020000
#define D300_IOLOG_DMA_SIZE   0x00002000
#define D300_IOLOG_DISP_BASE  0x40040000
#define D300_IOLOG_DISP_SIZE  0x00001000

/*
 * 按环境变量决定是否建。没设 D300_EXPEED_TRACE 就什么都不做。
 * 返回是否真的建了。
 */
bool d300_add_iolog(MachineState *machine);

#endif /* HW_FR_D300_IOLOG_H */
