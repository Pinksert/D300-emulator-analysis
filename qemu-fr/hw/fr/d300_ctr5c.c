/*
 * D300 板级：0x5C003000 区块 —— 计数器替身 + 可选 Unix Socket IPC 帧口。
 *
 * ## 计数器替身 (0x5C003034)
 *
 * 加上 `-global fr-cpu.inject-every=N` 之后应用会读 0x5C003034 等差值超时。
 * 这里用 CPU 已退休指令数作明确替身（不是逆向出来的真实分频语义）。
 *
 * ## 可选 IPC 帧口 (D300_CTR5C_SOCK)
 *
 * 基于 B3000111.bin 实证 (TBR = 0x000EFC00)：
 *   - 0x12E3DC: 向 0x5C003000 (+0x00) 写 0x000B 启动 IPC 传输
 *   - 0x12FDB4 (vec 0x1B, 0xEFF90): 读 0x60 (dmovb #96)；若 & 0xE0 == 0 则读
 *     0x61 (dmovb #97) 获取字节并送入状态机 0x1BC490[u8[0x9F58DA86]]
 *   - 0x12FE54 (vec 0x20, 0xEFF7C): 分发 0x1BC480[u8[0x9F58DA85]]
 *   - 0x12FE84 (vec 0x2D, 0xEFF48): 中止/超时，set_flg(3, 0x40)
 *
 * 默认关闭：
 *   - 未设 D300_CTR5C_SOCK 时保持只读计数替身，不影响既有基线。
 *   - 设 D300_CTR5C_SOCK 且未设 D300_CTR5C_BYTE_MODE=1 时，整帧写入
 *     0x9F58D87C，D300_CTR5C_IRQ_VEC 默认 0（不挂中断）。
 *   - 设 D300_CTR5C_BYTE_MODE=1（并建议同时设 D300_EVT=1）时，RX 字节进入
 *     FIFO，逐字节喂给 d300_evt_set_rx_byte()（0x61=byte, 0x60&0xE0=0）并
 *     触发 vec 0x1B（可通过 D300_CTR5C_IRQ_VEC/LVL 覆盖）。
 */

#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/log.h"
#include "hw/boards.h"
#include "hw/qdev-properties.h"
#include "exec/memory.h"
#include "exec/address-spaces.h"
#include "qemu/cutils.h"
#include "qemu/timer.h"
#include "exec/cpu-common.h"
#include "sysemu/reset.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <errno.h>

#include "d300_ctr5c.h"
#include "d300_evt.h"
#include "d300_env.h"
#include "cpu.h"

#define CTR5C_SIZE     0x1000
#define R_COUNTER      0x34      /* 0x5C003034：被轮询的计数器 */
#define R_IPC_CMD      0x00      /* 0x5C003000：IPC kick (+0x00 <- 0x000B) */
#define IPC_TX_HDR     0x9F58DA7Cu
#define IPC_TX_CMD     0x9F58DA7Du
#define IPC_TX_LEN     0x9F58DA7Fu
#define IPC_TX_PTR     0x9F58D854u
#define IPC_RX_BUF     0x9F58D87Cu
#define IPC_MAX_PAY    64
#define IPC_RX_FIFO_SZ 256
#define IPC_VEC_RX_SM  0x1Bu     /* B3000111.bin 0xEFF90 -> 0x12FDB4 */

typedef struct Ctr5cSock {
    int fd;
    bool byte_mode;
    bool rx_in_flight;
    bool vec20_on;
    bool tx_irq_on;
    uint8_t irq_vec;
    uint8_t irq_lvl;
    uint8_t vec20_lvl;
    uint32_t tx_kicks;
    uint32_t rx_bytes;
    uint8_t rx_fifo[IPC_RX_FIFO_SZ];
    unsigned rx_head;
    unsigned rx_tail;
    unsigned rx_count;
    QEMUTimer *rx_timer;
    QEMUTimer *tx_timer;
} Ctr5cSock;

static Ctr5cSock ctr5c_sock = { .fd = -1 };

static void ctr5c_raise_irq(void)
{
    if (ctr5c_sock.irq_vec != 0) {
        CPUState *cs = qemu_get_cpu(0);
        if (cs != NULL) {
            fr_request_irq(cpu_env(cs), ctr5c_sock.irq_vec,
                           ctr5c_sock.irq_lvl);
        }
    }
}

static void ctr5c_rx_fifo_push(const uint8_t *data, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (ctr5c_sock.rx_count >= IPC_RX_FIFO_SZ) {
            break;
        }
        ctr5c_sock.rx_fifo[ctr5c_sock.rx_head] = data[i];
        ctr5c_sock.rx_head = (ctr5c_sock.rx_head + 1) % IPC_RX_FIFO_SZ;
        ctr5c_sock.rx_count++;
    }
}

static bool ctr5c_rx_fifo_pop(uint8_t *out)
{
    if (ctr5c_sock.rx_count == 0) {
        return false;
    }
    *out = ctr5c_sock.rx_fifo[ctr5c_sock.rx_tail];
    ctr5c_sock.rx_tail = (ctr5c_sock.rx_tail + 1) % IPC_RX_FIFO_SZ;
    ctr5c_sock.rx_count--;
    return true;
}

static void ctr5c_feed_next_byte(void)
{
    uint8_t b = 0;

    if (!ctr5c_sock.byte_mode || ctr5c_sock.rx_in_flight) {
        return;
    }
    if (!ctr5c_rx_fifo_pop(&b)) {
        return;
    }
    ctr5c_sock.rx_in_flight = true;
    ctr5c_sock.rx_bytes++;
    if (d300_evt_is_registered()) {
        d300_evt_set_rx_byte(b);
    } else {
        cpu_physical_memory_write(IPC_RX_BUF, &b, 1);
    }
    qemu_log_mask(LOG_UNIMP,
                  "D300-CTR5C: IPC RX byte=0x%02x (total=%u remain=%u) -> vec 0x%02x\n",
                  b, ctr5c_sock.rx_bytes, ctr5c_sock.rx_count,
                  ctr5c_sock.irq_vec);
    ctr5c_raise_irq();
}

static void ctr5c_connect_sock(const char *path)
{
    struct sockaddr_un sun;
    int fd, flags;

    if (path == NULL || *path == '\0') {
        return;
    }
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return;
    }
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, path, sizeof(sun.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
        qemu_log_mask(LOG_UNIMP,
                      "D300-CTR5C: connect(%s) failed: %s\n",
                      path, strerror(errno));
        close(fd);
        return;
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    ctr5c_sock.fd = fd;
    qemu_log_mask(LOG_UNIMP,
                  "D300-CTR5C: connected IPC socket %s (byte_mode=%d vec=0x%02x lvl=%u)\n",
                  path, ctr5c_sock.byte_mode ? 1 : 0,
                  ctr5c_sock.irq_vec, ctr5c_sock.irq_lvl);
}

static void ctr5c_tx_done_cb(void *opaque)
{
    uint8_t st = 0;
    (void)opaque;
    cpu_physical_memory_read(0x9F58DA86u, &st, 1);
    if (st >= 8 && st != 0x14) {
        ctr5c_raise_irq();
    }
}

static void ctr5c_rx_poll(void *opaque)
{
    uint8_t buf[IPC_MAX_PAY + 4];
    ssize_t n;

    (void)opaque;
    if (ctr5c_sock.fd >= 0) {
        n = recv(ctr5c_sock.fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n > 0) {
            if (ctr5c_sock.byte_mode) {
                ctr5c_rx_fifo_push(buf, (size_t)n);
            } else {
                cpu_physical_memory_write(IPC_RX_BUF, buf, (hwaddr)n);
                ctr5c_sock.rx_bytes += (uint32_t)n;
                qemu_log_mask(LOG_UNIMP,
                              "D300-CTR5C: IPC RX %zd B -> 0x%08x (total=%u)\n",
                              n, IPC_RX_BUF, ctr5c_sock.rx_bytes);
                ctr5c_raise_irq();
            }
        }
    }
    if (ctr5c_sock.byte_mode) {
        ctr5c_feed_next_byte();
    }
    if (ctr5c_sock.vec20_on) {
        uint8_t da85 = 0;
        cpu_physical_memory_read(0x9F58DA85u, &da85, 1);
        if (da85 == 1 || da85 == 3) {
            CPUState *cs = qemu_get_cpu(0);
            if (cs != NULL) {
                fr_request_irq(cpu_env(cs), 0x20u, ctr5c_sock.vec20_lvl);
            }
        }
    }
    if (ctr5c_sock.rx_timer != NULL) {
        timer_mod(ctr5c_sock.rx_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 1000000LL);
    }
}

static void ctr5c_reset(void *opaque)
{
    (void)opaque;
    ctr5c_sock.tx_kicks = 0;
    ctr5c_sock.rx_bytes = 0;
    ctr5c_sock.rx_head = 0;
    ctr5c_sock.rx_tail = 0;
    ctr5c_sock.rx_count = 0;
    ctr5c_sock.rx_in_flight = false;
}

static uint32_t d300_ctr5c_now(void)
{
    CPUState *cs = qemu_get_cpu(0);

    /* 没有 CPU 就退化成 0，行为与未建模时一致（安全默认） */
    return cs ? (uint32_t)cpu_env(cs)->insn_count : 0;
}

static uint64_t d300_ctr5c_read(void *opaque, hwaddr off, unsigned size)
{
    uint64_t v = 0;
    uint32_t now = 0;
    bool have_now = false;
    unsigned i;

    (void)opaque;
    for (i = 0; i < size; i++) {
        hwaddr o = off + i;
        uint8_t b = 0;

        if (o >= R_COUNTER && o < R_COUNTER + 4) {
            if (!have_now) {
                now = d300_ctr5c_now();
                have_now = true;
            }
            /* 大端：0x34 是最高字节 */
            b = (uint8_t)(now >> (8 * (3 - (o - R_COUNTER))));
        }
        v = (v << 8) | b;
    }
    return v;
}

static void d300_ctr5c_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    /* B3000111.bin 0x12E3DC: IPC 发送任务向 0x5C003000 (+0x00) 写 0x000B 触发传输 */
    if (off == R_IPC_CMD && size == 2) {
        ctr5c_sock.tx_kicks++;
        if (ctr5c_sock.byte_mode && val == 0x0000) {
            /* ISR 0x12FDB4 写入 0x0000 清本次字节中断，允许下一次节拍喂下一字节 */
            ctr5c_sock.rx_in_flight = false;
            if (ctr5c_sock.rx_count > 0 && ctr5c_sock.rx_timer != NULL) {
                timer_mod(ctr5c_sock.rx_timer,
                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200000LL);
            }
            return;
        }
        if (ctr5c_sock.fd >= 0 && val == 0x000B) {
            if (ctr5c_sock.byte_mode) {
                /* 真机逐字节 TX (0x12E1AA / 0x12F7C6): 读取 dmovb #97 (0x61) 发送 1 字节 */
                uint8_t txb = d300_evt_get_tx_byte();
                ssize_t sent = send(ctr5c_sock.fd, &txb, 1, MSG_DONTWAIT);
                {
                    uint8_t st = 0, sub = 0, idx = 0, cmdb = 0, c7c = 0;
                    cpu_physical_memory_read(0x9F58DA86u, &st, 1);
                    cpu_physical_memory_read(0x9F58DA85u, &sub, 1);
                    cpu_physical_memory_read(0x9F58DA7Fu, &idx, 1);
                    cpu_physical_memory_read(0x9F58DA80u, &cmdb, 1);
                    cpu_physical_memory_read(0x9F58DA7Cu, &c7c, 1);
                    qemu_log_mask(LOG_UNIMP,
                                  "D300-CTR5C: IPC TX byte #%u val=0x%02x sent=%zd st=0x%02x sub=0x%02x idx=0x%02x cmd=0x%02x c7c=0x%02x\n",
                                  ctr5c_sock.tx_kicks, txb, sent, st, sub, idx, cmdb, c7c);
                }
                if (ctr5c_sock.tx_irq_on && ctr5c_sock.tx_timer != NULL) {
                    uint8_t st = 0;
                    cpu_physical_memory_read(0x9F58DA86u, &st, 1);
                    if (st >= 8 && st != 0x14) {
                        timer_mod(ctr5c_sock.tx_timer,
                                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200000LL);
                    }
                }
                ctr5c_sock.rx_in_flight = false;
                if (ctr5c_sock.rx_count > 0 && ctr5c_sock.rx_timer != NULL) {
                    timer_mod(ctr5c_sock.rx_timer,
                              qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200000LL);
                }
                return;
            }
            {
                /* 兼容旧模式 [STUB]: 整帧读取 RAM 0x9F58DA7C/7D/7F + 0x9F58D854 */
                uint8_t hdr = 0, cmd = 0, len = 0;
                uint32_t ptr_be = 0, ptr = 0;
                uint8_t frame[3 + IPC_MAX_PAY];
                ssize_t sent;

                cpu_physical_memory_read(IPC_TX_HDR, &hdr, 1);
                cpu_physical_memory_read(IPC_TX_CMD, &cmd, 1);
                cpu_physical_memory_read(IPC_TX_LEN, &len, 1);
                cpu_physical_memory_read(IPC_TX_PTR, &ptr_be, 4);
                ptr = be32_to_cpu(ptr_be);
                if (len > IPC_MAX_PAY) {
                    len = IPC_MAX_PAY;
                }
                frame[0] = hdr;
                frame[1] = cmd;
                frame[2] = len;
                if (len > 0 && ptr != 0) {
                    cpu_physical_memory_read(ptr, frame + 3, len);
                }
                sent = send(ctr5c_sock.fd, frame, 3 + len, MSG_DONTWAIT);
                qemu_log_mask(LOG_UNIMP,
                              "D300-CTR5C: IPC TX #%u hdr=0x%02x cmd=0x%02x len=%u sent=%zd\n",
                              ctr5c_sock.tx_kicks, hdr, cmd, len, sent);
                ctr5c_raise_irq();
            }
            return;
        }
        qemu_log_mask(LOG_UNIMP,
                      "D300-CTR5C: IPC kick +0x000 = 0x%04" PRIX64 "\n", val);
        return;
    }
    /* 其余偏移仍为未建模只读/丢弃，通过 -d guest_errors 留痕 */
    qemu_log_mask(LOG_GUEST_ERROR,
                  "D300-CTR5C: 写入 0x%03X = 0x%0*" PRIX64 "（丢弃）\n",
                  (unsigned)off, (int)(size * 2), val);
}

static const MemoryRegionOps d300_ctr5c_ops = {
    .read = d300_ctr5c_read,
    .write = d300_ctr5c_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl  = { .min_access_size = 1, .max_access_size = 4 },
};

void d300_add_ctr5c(MachineState *machine, hwaddr base)
{
    D300Ctr5CState *s = g_new0(D300Ctr5CState, 1);
    const char *sock_path = getenv("D300_CTR5C_SOCK");
    const char *vec_env = getenv("D300_CTR5C_IRQ_VEC");
    const char *lvl_env = getenv("D300_CTR5C_IRQ_LVL");

    memory_region_init_io(&s->iomem, NULL, &d300_ctr5c_ops, s,
                          "d300-b.ctr5c", CTR5C_SIZE);
    memory_region_add_subregion(get_system_memory(), base, &s->iomem);
    if (sock_path != NULL && *sock_path != '\0') {
        ctr5c_sock.byte_mode = d300_env_on("D300_CTR5C_BYTE_MODE");
        if (vec_env != NULL && *vec_env != '\0') {
            ctr5c_sock.irq_vec = (uint8_t)strtoul(vec_env, NULL, 0);
        } else {
            ctr5c_sock.irq_vec = ctr5c_sock.byte_mode ? IPC_VEC_RX_SM : 0;
        }
        ctr5c_sock.irq_lvl = lvl_env ? (uint8_t)strtoul(lvl_env, NULL, 0) : 1;
        ctr5c_sock.vec20_on = d300_env_on("D300_CTR5C_VEC20");
        ctr5c_sock.tx_irq_on = d300_env_on("D300_CTR5C_TX_IRQ");
        if (ctr5c_sock.tx_irq_on && ctr5c_sock.tx_timer == NULL) {
            ctr5c_sock.tx_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                               ctr5c_tx_done_cb, NULL);
        }
        {
            const char *v20l = getenv("D300_CTR5C_VEC20_LVL");
            ctr5c_sock.vec20_lvl = v20l ? (uint8_t)strtoul(v20l, NULL, 0) : 0x08;
        }
        ctr5c_connect_sock(sock_path);
        if (ctr5c_sock.rx_timer == NULL) {
            ctr5c_sock.rx_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                               ctr5c_rx_poll, NULL);
            timer_mod(ctr5c_sock.rx_timer,
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 1000000LL);
        }
        qemu_register_reset(ctr5c_reset, NULL);
    }
}
