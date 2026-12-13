/*
 * ESP32-C3 并行 NOR 在线读取器（Nikon D300 DG 板 / 64Mb ×16 NOR）
 *
 * 架构：74HC595 ×4 串出 32 位「地址 + 控制」，74HC165 ×2 串回 16 位数据。
 *       ESP 只占 5 个 GPIO：SCK / MOSI / MISO / LATCH / LOAD。
 *
 * 32 位帧：
 *   bit0..21  A0..A21（字地址）
 *   bit22     /CE     0=选中
 *   bit23     /OE     0=输出使能
 *   bit24     /WE     1=不写
 *   bit25     /BYTE   1=字模式
 *   bit26     /RESET  1=不复位目标芯片
 *   bit27     /WP     1=不写保护
 *
 * 协议（USB-Serial-JTAG，CDC）：
 *   host → dev : 9 字节  [cmd][addr u32 LE][count u32 LE]
 *   dev  → host: 'P' → "PONG"
 *                'I' → 16 字节信息
 *                'D' → 4 字节 "NOR1" + count 字节数据（大端，高字节先发）
 */

#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/spi_master.h"
#include "driver/gpio.h"
#include "driver/usb_serial_jtag.h"
#include "esp_err.h"
#include "esp_log.h"

#define PIN_SCK   4
#define PIN_MOSI  5
#define PIN_MISO  6
#define PIN_LATCH 3    /* 595 /RCLK */
#define PIN_LOAD  10   /* 165 /PL   */

/*
 * 链时钟。第一次上板请用 10 MHz：74HC165 在 CP 上升沿换 QH，主控也在上升沿采样，
 * 余量只有十几纳秒，20 MHz（周期 50 ns）已经偏紧；确认读数对得上再往上加。
 */
#define CHAIN_HZ  10000000

/* /WE=1 /BYTE=1 /RESET=1 /WP=1，/CE 与 /OE 由地址帧决定（常态都是 0） */
#define FRAME_BASE ((1u << 24) | (1u << 25) | (1u << 26) | (1u << 27))

#define MAX_CHUNK 0x10000u          /* 单条命令最多 64 KB */
#define BUF_BYTES 4096u             /* 内部流水缓冲 */

static spi_device_handle_t g_spi;

/* ---------------- 基础工具 ---------------- */

static inline void delay_ns(uint32_t ns)
{
    /* 160 MHz 下一条 nop ≈6 ns；多给一点，宁可慢不可错 */
    volatile uint32_t n = ns / 6u + 2u;
    while (n--) {
        __asm__ volatile("nop");
    }
}

static void out(const void *buf, size_t len)
{
    usb_serial_jtag_write_bytes(buf, len, portMAX_DELAY);
}

static void out_str(const char *s)
{
    out(s, strlen(s));
}

/* ---------------- 595 / 165 操作 ---------------- */

static inline void chain_write32(uint32_t f)
{
    spi_transaction_t t = {0};
    t.length = 32;
    t.flags = SPI_TRANS_USE_TXDATA;
    t.tx_data[0] = (uint8_t)(f >> 24);
    t.tx_data[1] = (uint8_t)(f >> 16);
    t.tx_data[2] = (uint8_t)(f >> 8);
    t.tx_data[3] = (uint8_t)(f);
    ESP_ERROR_CHECK(spi_device_polling_transmit(g_spi, &t));
}

static inline uint16_t chain_read16(void)
{
    spi_transaction_t t = {0};
    t.length = 16;
    t.flags = SPI_TRANS_USE_RXDATA;
    ESP_ERROR_CHECK(spi_device_polling_transmit(g_spi, &t));
    /* 165 链：第一拍出来的是第 2 片的 QH，即 D15 */
    return ((uint16_t)t.rx_data[0] << 8) | (uint16_t)t.rx_data[1];
}

/* 读一个字（byte_addr 必须是偶数） */
static inline uint16_t nor_read_word(uint32_t byte_addr)
{
    uint32_t f = ((byte_addr >> 1) & 0x003FFFFFu) | FRAME_BASE;

    chain_write32(f);              /* 地址 + 控制落到 595 的移位寄存器 */

    gpio_set_level(PIN_LATCH, 1);  /* /RCLK 上升沿 → 输出锁存 */
    gpio_set_level(PIN_LATCH, 0);

    delay_ns(250);                 /* tAA（70–90 ns 器件给足余量） */

    gpio_set_level(PIN_LOAD, 0);   /* /PL 低 → 并行装载 16 位 */
    delay_ns(80);
    gpio_set_level(PIN_LOAD, 1);   /* 高 → 转回移位模式 */

    return chain_read16();
}

/* ---------------- 命令处理 ---------------- */

static void do_info(void)
{
    uint8_t buf[16];
    memcpy(buf, "NORI", 4);
    buf[4] = 1;                                  /* 协议版本 */
    buf[5] = (uint8_t)(CHAIN_HZ / 1000000u);     /* MHz */
    buf[6] = PIN_SCK;
    buf[7] = PIN_MOSI;
    buf[8] = PIN_MISO;
    buf[9] = PIN_LATCH;
    buf[10] = PIN_LOAD;
    buf[11] = 0;
    buf[12] = (uint8_t)(MAX_CHUNK >> 16);
    buf[13] = (uint8_t)(MAX_CHUNK >> 8);
    buf[14] = (uint8_t)MAX_CHUNK;
    buf[15] = 0;
    out(buf, sizeof(buf));
}

static void do_dump(uint32_t addr, uint32_t count)
{
    static uint8_t buf[BUF_BYTES];
    const uint8_t ack[4] = {'N', 'O', 'R', '1'};

    count &= ~1u;                                /* 按字对齐 */
    out(ack, sizeof(ack));

    uint32_t done = 0;
    while (done < count) {
        uint32_t n = count - done;
        if (n > BUF_BYTES) {
            n = BUF_BYTES;
        }
        n &= ~1u;

        uint32_t base = addr + done;
        for (uint32_t i = 0; i < n; i += 2) {
            uint16_t w = nor_read_word(base + i);
            /* 大端输出：与 FR 总线看到的 DQ15..DQ0 一致，直接可比 B3000111.bin */
            buf[i]     = (uint8_t)(w >> 8);
            buf[i + 1] = (uint8_t)(w);
        }
        out(buf, n);
        done += n;
    }
}

/* ---------------- 初始化 ---------------- */

static void chain_init(void)
{
    gpio_config_t io = {
        .pin_bit_mask = (1ULL << PIN_LATCH) | (1ULL << PIN_LOAD),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&io));
    gpio_set_level(PIN_LATCH, 0);
    gpio_set_level(PIN_LOAD, 1);

    spi_bus_config_t bus = {
        .mosi_io_num = PIN_MOSI,
        .miso_io_num = PIN_MISO,
        .sclk_io_num = PIN_SCK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = 16,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(SPI2_HOST, &bus, SPI_DMA_DISABLED));

    spi_device_interface_config_t dev = {
        .clock_speed_hz = CHAIN_HZ,
        .mode = 0,
        .spics_io_num = -1,      /* 链上没有片选 */
        .queue_size = 1,
    };
    ESP_ERROR_CHECK(spi_bus_add_device(SPI2_HOST, &dev, &g_spi));
}

void app_main(void)
{
    usb_serial_jtag_driver_config_t cfg = {
        .tx_buffer_size = 8192,
        .rx_buffer_size = 1024,
    };
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&cfg));

    chain_init();

    out_str("NOR1 reader ready: 20MHz chain, pins SCK=4 MOSI=5 MISO=6 LATCH=3 LOAD=10\r\n");

    uint8_t hdr[9];
    while (1) {
        /* 一次读满 9 字节：CDC 可能分片到达，分片不处理会当场失步 */
        size_t got = 0;
        while (got < sizeof(hdr)) {
            int n = usb_serial_jtag_read_bytes(hdr + got, sizeof(hdr) - got, portMAX_DELAY);
            if (n <= 0) {
                break;
            }
            got += (size_t)n;
        }
        if (got != sizeof(hdr)) {
            continue;
        }
        uint32_t addr = (uint32_t)hdr[1] | ((uint32_t)hdr[2] << 8) |
                        ((uint32_t)hdr[3] << 16) | ((uint32_t)hdr[4] << 24);
        uint32_t count = (uint32_t)hdr[5] | ((uint32_t)hdr[6] << 8) |
                         ((uint32_t)hdr[7] << 16) | ((uint32_t)hdr[8] << 24);

        switch (hdr[0]) {
        case 'P':
            out("PONG", 4);
            break;
        case 'I':
            do_info();
            break;
        case 'D':
            if (count > MAX_CHUNK) {
                count = MAX_CHUNK;
            }
            do_dump(addr, count);
            break;
        default:
            out("E", 1);
            break;
        }
    }
}
