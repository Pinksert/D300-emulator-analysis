/*
 * d300_fwpeer.c —— 固件升级握手对端最小替身（D300_FW_PEER=1，默认关）
 *
 * 依据（静态反汇编 B3000112.bin）：
 *   - 状态机 0x17AC50 状态 1 在校验 7MB 镜像 CRC 后调用 0x17AE82：
 *       清 0x9F58D44B..4E -> 置 0x9F58D44E bit7 -> 调 0x12E6F8(0xD) ->
 *       clr_flg(3, ~0x4000) -> 轮询 0x9F58D44B bit7（500 tick 超时）
 *   - 0x9F58D44B 是 A↔B IPC 表项（表基 0x1BC020，表项 dst=0x9F58D44B，
 *     len=3，cb=0x0012EE6A）的目标地址；真机由 A-CPU 写入 3 字节后触发
 *     回调 0x12EE6A（它再 set_flg(3,0x4000) 唤醒）。本机只跑 d300-b，
 *     没有 A-CPU 通道，所以 0x9F58D44B 永远为 0，状态机 500 tick 超时
 *     后返回 0，升级流程停在这里。
 *
 * 本替身只做最小的可观测副作用：轮询 1ms（虚拟时钟），看到
 * 0x9F58D44E bit7=1 且 0x9F58D44B bit7=0 时把 0x9F58D44B 写成 0x80。
 * 0x17AE82 的超时循环会再次检查 bit7 并返回 1，从而进入 0x14E614
 * （调用 SDRAM 中 0x9F58BCF2 的升级例程）。
 *
 * 边界：不执行 0x12EE6A 的 0x7000000A/0x9F58D87B 等其它副作用；它只是
 * "A 已应答" 的最小替身，不代表真机 A-CPU 协议。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "exec/cpu-common.h"
#include "sysemu/reset.h"

#include "d300_fwpeer.h"
#include "d300_env.h"

#define PEER_POLL_NS   100000LL    /* 0.1ms 虚拟时间 */

static QEMUTimer *peer_timer;
static bool peer_log;
static uint64_t peer_sets;

static void fw_peer_cb(void *opaque)
{
    uint8_t d44e = 0, d44b = 0;

    cpu_physical_memory_read(0x9F58D44Eu, &d44e, 1);
    cpu_physical_memory_read(0x9F58D44Bu, &d44b, 1);
    if ((d44e & 0x80) && !(d44b & 0x80)) {
        d44b = 0x80;
        cpu_physical_memory_write(0x9F58D44Bu, &d44b, 1);
        peer_sets++;
        if (peer_log) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FWPEER: 应答 0x9F58D44B=0x80（D44E=0x%02x，第 %"
                          PRIu64 " 次，t=%" PRId64 "ms）\n", d44e, peer_sets,
                          qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL));
        }
    }
    if (peer_timer != NULL) {
        timer_mod(peer_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + PEER_POLL_NS);
    }
}

static void fw_peer_reset(void *opaque)
{
    (void)opaque;
    peer_sets = 0;
    if (peer_timer != NULL) {
        timer_del(peer_timer);
        timer_mod(peer_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + PEER_POLL_NS);
    }
}

void d300_fw_peer_start(void)
{
    if (peer_timer != NULL) {
        return;
    }
    peer_log = d300_env_on("D300_FW_PEER_LOG");
    peer_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, fw_peer_cb, NULL);
    timer_mod(peer_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + PEER_POLL_NS);
    qemu_register_reset(fw_peer_reset, NULL);
    qemu_log_mask(LOG_UNIMP, "FR-FWPEER: 握手对端替身启用（D300_FW_PEER=1）\n");
}
