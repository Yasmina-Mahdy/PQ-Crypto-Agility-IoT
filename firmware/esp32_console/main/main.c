/*
 * main.c — ESP-IDF entry point of the PQ-IoT client.
 *
 * All the logic lives in the portable client_console.c (the same source runs on
 * a PC as `./client --console`). This file only supplies the one platform
 * piece it needs: a blocking "read one byte from the UART".
 *
 * Use it over the serial port (115200 8N1), e.g. `idf.py monitor`, or drive it
 * from a PC with scripts/esp32_client.py.
 */

#include <stdio.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_err.h"
#include "driver/uart.h"
#include "sdkconfig.h"
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
#include "driver/usb_serial_jtag.h"   /* boards wired through the chip's own USB port (ESP32-S3/C3: /dev/ttyACM*) */
#endif

#include "client_console.h"
#include "net_enroll.h"
#include "trust/include/trust_anchor.h"

#define CONSOLE_UART   UART_NUM_0
#define RX_BUFFER_SIZE 8192      /* a PQ certificate pasted as hex is ~11 KB on one line */
/* ML-DSA-65 verification measured ~9 KB heap and <8 KB stack; key generation and signing
 * (keygen, csr, selftest) need more — see firmware/esp32_console/README.md for the measured high-water mark. */
#define TASK_STACK     (24 * 1024)

#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
/* Console on the built-in USB serial port: same contract as the UART functions below. A byte read while
 * waiting is the "key pressed" signal and is dropped, like uart_flush_input. */
static int uart_wait_ms(unsigned ms)
{
    for (unsigned t = 0; t < ms; t += 100) {
        uint8_t c;
        if (usb_serial_jtag_read_bytes(&c, 1, pdMS_TO_TICKS(100)) == 1) {
            while (usb_serial_jtag_read_bytes(&c, 1, 0) == 1) {}
            return 1;
        }
    }
    return 0;
}

static int uart_getch(void)
{
    uint8_t c;
    for (;;) {
        if (usb_serial_jtag_read_bytes(&c, 1, portMAX_DELAY) == 1) return c;
    }
}
#else
/* Sleeps in 100 ms slices; returns 1 (and discards the input) if a key arrives meanwhile. */
static int uart_wait_ms(unsigned ms)
{
    for (unsigned t = 0; t < ms; t += 100) {
        size_t n = 0;
        uart_get_buffered_data_len(CONSOLE_UART, &n);
        if (n > 0) { uart_flush_input(CONSOLE_UART); return 1; }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    return 0;
}

static int uart_getch(void)
{
    uint8_t c;
    for (;;) {
        if (uart_read_bytes(CONSOLE_UART, &c, 1, portMAX_DELAY) == 1) return c;
    }
}
#endif

static void console_task(void *arg)
{
    (void)arg;
    /* echo: the UART line has no terminal doing it for us (idf.py monitor sends CR on Enter) */
    static const client_io_t io = { uart_getch, 1, esp32_net_exchange, uart_wait_ms };
    trust_set_trace(stdout);   /* narrate every certificate check on the console */
    trust_set_dump(0);         /* summaries; `info full` prints keys and PEM */
    client_console_run(&io);
    vTaskDelete(NULL);
}

void app_main(void)
{
    /* The console UART is already set up by ESP-IDF for output; install the
     * driver so we can also read from it. */
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
    usb_serial_jtag_driver_config_t usb = { .rx_buffer_size = RX_BUFFER_SIZE, .tx_buffer_size = 1024 };
    ESP_ERROR_CHECK_WITHOUT_ABORT(usb_serial_jtag_driver_install(&usb));
#else
    ESP_ERROR_CHECK_WITHOUT_ABORT(uart_driver_install(CONSOLE_UART, RX_BUFFER_SIZE, 0, 0, NULL, 0));
#endif
    xTaskCreate(console_task, "pq_client", TASK_STACK, NULL, 5, NULL);
}
