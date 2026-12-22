/*
 * d300_lcd.h —— 显示控制器（0x40040000）/ DMA 块（0x40020000）的寄存器模型
 *
 * 与 `d300_iolog.c` 的区别：iolog 只是"记录 + 读回上次写入值"的取证窗口；
 * 这里是**有状态的最小模型**：
 *   * 两份 4KB/8KB 的寄存器影子，按字节大端存取（读-改-写路径完整）；
 *   * 从 `+0x14/+0x16`（主窗口）、`+0x1C/+0x1E`（转置）、`+0x8C4/+0x8C6`（720 模式）
 *     解出固件真正编程的几何，供 UI/诊断使用；
 *   * **不**产生像素、**不**做 DMA —— 依据见 docs/display-controller.md §7：
 *     自然运行的 1000 万步窗口里，这颗 CPU 没有把任何一帧写进 SDRAM/寄存器态像素；
 *     但 **UI 绘制代码被走到后**会把帧写进 0x9F3E2B20 的 640×480 8bpp 帧缓冲
 *     （0x9F370000 VRAM 窗口，见 results/analysis/ui_framebuffer.md），本设备
 *     仍不据此产生像素（那是 d300_ui vram 模式的活）。
 *
 * 实测语义来源：`0x14C07E` 在 step 574,987–576,266 写 270 笔 / 266 个地址
 * （docs/display-init-capture.txt）。寄存器全表见 docs/display-controller.md §3。
 *
 * 开关（默认关：不建 region，35/35 逐位不变）：
 *   D300_LCD=1        建这两块寄存器窗口
 *   D300_LCD_LOG=1    每次写都打一条日志（相当于 iolog 的写记录）
 */
#ifndef HW_FR_D300_LCD_H
#define HW_FR_D300_LCD_H

#include "hw/boards.h"
#include "hw/qdev-core.h"
#include "cpu.h"

#define TYPE_D300_LCD "d300-lcd"
OBJECT_DECLARE_SIMPLE_TYPE(D300LCDState, D300_LCD)

#define D300_LCD_DISP_BASE 0x40040000
#define D300_LCD_DISP_SIZE 0x00001000
#define D300_LCD_DMA_BASE  0x40020000
#define D300_LCD_DMA_SIZE  0x00002000

/* 主窗口几何寄存器（实测） */
#define D300_LCD_REG_W     0x14
#define D300_LCD_REG_H     0x16
/* 转置（竖构图）几何：+0x1C=高、+0x1E=宽 */
#define D300_LCD_REG_ROT_H 0x1C
#define D300_LCD_REG_ROT_W 0x1E
/* 720 模式 */
#define D300_LCD_REG_720_W 0x8C4
#define D300_LCD_REG_720_H 0x8C6

bool d300_add_lcd(MachineState *machine);

/*
 * 0x40060000 显示/OSD/EDMA 引擎块的最小完成事件模型（默认关）：
 *   D300_DISP_DONE_IRQ=1     建 0x40060000+0x400 与 DMA 块 0x40020000+0x2000
 *   D300_DISP_DONE_LOG=1     每次写都记日志
 *   D300_DISP_DONE_VEC=0x25  显示完成向量号（默认 0x25，ISR 0x042AD2）
 *   D300_DISP_DONE_LVL=0x17  显示完成级号（默认 0x17 = 固件 ICR 0x455 写出的值）
 *   D300_DISP_DMA_VEC=0x27   DMA 完成向量号（默认 0x27，ISR 0x042C9E）
 *   D300_DISP_DMA_LVL=0x17   DMA 完成级号（默认 0x17 = 固件 ICR 0x457 写出的值）
 * 语义与证据见 d300_lcd.c 文件尾注释与 results/analysis/ac50_vec25_natural_entry.md。
 */
#define D300_DISP_DONE_BASE 0x40060000
#define D300_DISP_DONE_SIZE 0x00000400
void d300_add_dispdone(MachineState *machine, CPUArchState *env);

/*
 * 供 d300_ui.c / 诊断用。未启用（D300_LCD 没开）或固件还没编程时返回 0。
 * 有多个窗口时返回主窗口（+0x14/+0x16）。
 */
uint32_t d300_lcd_width(void);
uint32_t d300_lcd_height(void);
/* "landscape 640x480" / "portrait 480x640" / "720x480" / ""（未启用） */
const char *d300_lcd_mode(void);

#endif /* HW_FR_D300_LCD_H */
