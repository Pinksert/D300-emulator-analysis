/*
 * d300_key —— 固件真实 GPIO 按键/开关输入线（默认关，D300_KEY=1 才建）
 *
 * 逆向依据见 results/analysis/key_scan_matrix.md：
 *   B 段任务 17 在 0x137BE2 读 0x70000008 的 7 根输入线
 *   （word bits 15,9,8,7,6,5,4），打包成 0x9F58DEE1；0x138A2C 再把它
 *   拼进事件字 0x9F58DEA4 的高字节。另有 0x7000000C bits7:6 的 2 位
 *   输入由 0x139138 读取。
 *
 * 本设备只在这三个小窗口上以更高优先级覆盖原 expeed 端口模型：
 *   0x70000008..0x70000009（2 字节输入端口）
 *   0x7000000C           （1 字节，保留低 6 位，bits7:6 由模型驱动）
 *   0x70000020..0x7000002F（本模型的测试驱动口，客户机固件不访问）
 *      +0 写 keys bit0..6；+1 写 mode2 bit0..1；+2 读期望 DEE1；+3 读 lat08[0]；
 *      +4/+5 读客户机视角 0x70000008 高/低字节；+6 读客户机视角 0x7000000C；
 *      +7 读 lat0c 低 6 位锁存。
 *
 * 硬件只提供输入线与锁存；键位图比较/消抖（0x9F58DEE0/0x9F58D44A）、
 * mode2 三次采样（0x9F58DE9A → ROM 0x1C0244 表 → 0x9F58D452 bits1:0）以及
 * 事件字打包（0x138A2C）都在固件内完成，模型不写 RAM、不代劳。
 * 完整逆向见 results/analysis/key_matrix_full.md。
 */
#ifndef HW_FR_D300_KEY_H
#define HW_FR_D300_KEY_H

#include "hw/boards.h"
#include "exec/memory.h"

#define D300_KEY_IN08_BASE 0x70000008u
#define D300_KEY_IN0C_BASE 0x7000000Cu
#define D300_KEY_CTL_BASE  0x70000020u

typedef struct D300KeyState {
    MemoryRegion in08;
    MemoryRegion in0c;
    MemoryRegion ctl;
    uint8_t lat08[2];
    uint8_t lat0c;
    uint8_t keys;      /* bit0..6 → DEE1 bit1..7（对应 7 根输入线拉低） */
    uint8_t mode2;     /* bit0..1 → 0x7000000C bits7:6 */
    bool log;
} D300KeyState;

void d300_add_key(MachineState *machine);

#endif /* HW_FR_D300_KEY_H */
