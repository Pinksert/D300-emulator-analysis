/*
 * d300_watch —— 字节级内存写入监视器（调试设施，不是硬件模型）
 *
 * 为什么需要它：0x9F59EE68 那个「权限门」字节在固件里有 161 处引用，其中
 * 严格静态判定只能确认 7 处是读（ldub），**一处直接写都没有** —— 说明写入
 * 走的是「基址寄存器 + 偏移」或结构体指针，静态数据流追不动。要回答
 * 「谁把它置 1、在什么条件下置」，只能在运行期抓写。
 *
 * 实现要点：
 *
 *   1. 在目标地址上盖一个 4 字节 MMIO 子区域（后加入者优先），底下仍是
 *      SDRAM。这样不改 translate.c 的任何一条 store 路径，也不影响性能。
 *
 *   2. `impl.max_access_size = 1`：QEMU 会把任何宽度的访问**拆成字节**
 *      逐个回调。这同时解决两件事 —— 端序不用管（FR 是大端，x86 宿主
 *      是小端，走 MMIO 的 value 语义会拧），而且日志能精确到字节地址。
 *
 *   3. 记录 env->insn_count（每条指令执行完后自增），配合
 *      `-global fr-cpu.trace-insn=N` 的 "step pc" 轨迹，可以把命中点
 *      精确映射回 PC。MMIO 回调里拿不到当前指令 PC（env->pc 是 TB 起点），
 *      所以走"步数 → trace 行"这条路，而不是猜。
 *
 * 开关全走环境变量，避免为调试设施加一堆 QOM 属性：
 *
 *   D300_WATCH=0x9F59EE68        监视地址（逗号分隔多个地址，不设则不建）
 *   D300_WATCH_LEN=4             监视长度，默认 4
 *   D300_WATCH_LOG=/tmp/w.log    日志文件，默认 stderr
 *   D300_WATCH_READ=1            连读也记（默认只记写）
 *
 * 每条 W/R 记录附带步数与 env->pc（TB 起点，非写指令本身）。
 */
#ifndef HW_FR_D300_WATCH_H
#define HW_FR_D300_WATCH_H

#include "exec/memory.h"

/*
 * 在 base 处盖一个 len 字节的监视窗口。len 建议 4：门是单字节，但邻近字段
 * 一起看有助于判断这是不是结构体初始化。
 *
 * 返回是否真的建了（环境变量没设就返回 false）。
 */
bool d300_add_watch(hwaddr base, hwaddr len,
                    const char *log_path, bool log_reads);

#endif /* HW_FR_D300_WATCH_H */
