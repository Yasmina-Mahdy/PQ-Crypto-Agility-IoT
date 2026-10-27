/*
 * ESP32 device: join the Kria's AP, then run the gateway's secure handshake (certificates,
 * X25519 key exchange, mutual proof of key possession, Finished MACs) and exchange AES-256-GCM
 * records with it, all inside EtherType 0x88B5 frames carried by the portable reliable stream
 * (session-management/l2_stream.c). No IP and no TCP are used for this traffic.
 *
 * RX: esp_wifi_internal_reg_rxcb() is replaced by a filter that takes 0x88B5 frames and hands
 * everything else to the normal netif (what ESP-IDF's L2 TAP does for Ethernet, but L2 TAP has
 * no WiFi hook). TX: esp_wifi_internal_tx() sends a complete 802.3 frame.
 */
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_private/wifi.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "nvs_flash.h"

#include "l2_stream.h"
#include "session-management/device_session.h"
#include "pq_bench.h"            /* no-ops unless CONFIG_PQ_BENCH */

#define WIFI_SSID "KriaAP"
#define WIFI_PASS "kria1234"
#define ETH_HLEN  14

static const char *TAG = "l2spike";

typedef struct { uint16_t len; uint8_t src[6]; uint8_t data[L2S_HDR_SIZE + L2S_MSS]; } rxitem_t;

static QueueHandle_t s_rxq;
static esp_netif_t  *s_netif;
static l2s_t         s_stream;
static uint8_t       s_my_mac[6];
static uint8_t       s_peer[6];
static int           s_peer_set;
static volatile int  s_assoc;
static unsigned      s_rx_frames, s_tx_frames, s_tx_fail;

/* WiFi task context: keep it short. */
static esp_err_t rx_filter(void *buffer, uint16_t len, void *eb)
{
    const uint8_t *p = buffer;
    if (len > ETH_HLEN && p[12] == (L2S_ETHERTYPE >> 8) && p[13] == (L2S_ETHERTYPE & 0xff)) {
        size_t n = len - ETH_HLEN;
        if (n <= sizeof(((rxitem_t *)0)->data)) {
            rxitem_t it = { .len = (uint16_t)n };
            memcpy(it.src, p + 6, 6);
            memcpy(it.data, p + ETH_HLEN, n);
            xQueueSend(s_rxq, &it, 0);
        }
        esp_wifi_internal_free_rx_buffer(eb);
        return ESP_OK;
    }
    return esp_netif_receive(s_netif, buffer, len, eb);
}

static int l2_raw_send(void *ctx, const uint8_t *pkt, size_t len)
{
    (void)ctx;
    static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    uint8_t frame[ETH_HLEN + L2S_HDR_SIZE + L2S_MSS];
    if (!s_assoc || len > sizeof(frame) - ETH_HLEN) return -1;
    memcpy(frame, s_peer_set ? s_peer : bcast, 6);
    memcpy(frame + 6, s_my_mac, 6);
    frame[12] = L2S_ETHERTYPE >> 8;
    frame[13] = L2S_ETHERTYPE & 0xff;
    memcpy(frame + ETH_HLEN, pkt, len);
    esp_err_t e = esp_wifi_internal_tx(WIFI_IF_STA, frame, (uint16_t)(ETH_HLEN + len));
    if (e == ESP_OK) s_tx_frames++; else s_tx_fail++;
    return e == ESP_OK ? 0 : -1;
}

static uint32_t now_ms(void *ctx) { (void)ctx; return (uint32_t)(esp_timer_get_time() / 1000); }

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg; (void)data;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        /* Our filter must be (re)installed after the netif attached its own. */
        esp_wifi_internal_reg_rxcb(WIFI_IF_STA, rx_filter);
        s_assoc = 1;
        ESP_LOGI(TAG, "associated with %s; L2 frame filter installed", WIFI_SSID);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        s_assoc = 0;
        ESP_LOGW(TAG, "disconnected, retrying");
        esp_wifi_connect();
    }
}


/* ── one thread drives everything: the stream is serviced whenever the session code waits ── */

static void pump_once(int wait_ms)
{
    rxitem_t it;
    TickType_t w = pdMS_TO_TICKS(wait_ms);
    while (xQueueReceive(s_rxq, &it, w) == pdTRUE) {
        w = 0;
        if (!s_peer_set) {
            memcpy(s_peer, it.src, 6);
            s_peer_set = 1;
            ESP_LOGI(TAG, "gateway %02x:%02x:%02x:%02x:%02x:%02x locked", s_peer[0], s_peer[1],
                     s_peer[2], s_peer[3], s_peer[4], s_peer[5]);
        } else if (memcmp(it.src, s_peer, 6) != 0) {
            continue;
        }
        s_rx_frames++;
        l2s_input(&s_stream, it.data, it.len);
    }
    l2s_tick(&s_stream);
}

static int io_write(void *io, const uint8_t *buf, size_t len)
{
    (void)io;
    uint32_t t0 = now_ms(NULL);
    while (len) {
        size_t n = l2s_write(&s_stream, buf, len);
        buf += n; len -= n;
        pump_once(n ? 0 : 10);
        if (s_stream.dead || now_ms(NULL) - t0 > 20000) return -1;
    }
    return 0;
}

static int io_read(void *io, uint8_t *buf, size_t len)
{
    (void)io;
    uint32_t t0 = now_ms(NULL);
    while (len) {
        size_t n = l2s_read(&s_stream, buf, len);
        buf += n; len -= n;
        if (!len) break;
        pump_once(10);
        if (s_stream.dead || now_ms(NULL) - t0 > 20000) return -1;
    }
    return 0;
}

static void io_log(void *io, const char *msg) { (void)io; ESP_LOGI(TAG, "%s", msg); }

static void stream_reset(void)
{
    l2s_init(&s_stream, l2_raw_send, now_ms, NULL, (uint16_t)esp_random());
    s_peer_set = 0;
    while (xQueueReceive(s_rxq, &(rxitem_t){0}, 0) == pdTRUE) {}
}

static void run_session(void)
{
    stream_reset();
    ESP_LOGI(TAG, "starting the handshake with the gateway ...");
    dev_io_t io = { .write = io_write, .read = io_read, .log = io_log, .io = NULL };
    dev_session_t *d = dev_new(&io);
    if (!d) { ESP_LOGE(TAG, "out of memory"); return; }

    pq_bench_hs_begin();
    int rc = dev_handshake(d);
    pq_bench_hs_end(rc);
    pq_bench_report();
    if (rc) {
        ESP_LOGE(TAG, "handshake failed: %s (%d)", dev_strerror(rc), rc);
        dev_free(d);
        return;
    }

    unsigned n = 0;
    uint32_t last = 0;
    for (;;) {
        pump_once(20);
        if (s_stream.dead || !s_assoc) { ESP_LOGW(TAG, "link lost"); break; }
        if (s_stream.rx_len > 0) {                              /* something from the gateway */
            uint8_t pt[256];
            int got = dev_recv(d, pt, sizeof(pt) - 1);
            if (got < 0) { ESP_LOGW(TAG, "bad record from the gateway - ending the session"); break; }
            pt[got] = 0;
            ESP_LOGI(TAG, "gateway says: %s", (char *)pt);
        }
        uint32_t t = now_ms(NULL);
        if (t - last >= 3000) {
            char msg[64];
            int k = snprintf(msg, sizeof(msg), "hello from the ESP32 #%u", n++);
            if (dev_send(d, (uint8_t *)msg, (size_t)k) != 0) { ESP_LOGW(TAG, "send failed"); break; }
            ESP_LOGI(TAG, "sent encrypted record: %s", msg);
            last = t;
        }
    }
    dev_free(d);
}

void app_main(void)
{
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
    pq_bench_crypto();                  /* CONFIG_PQ_BENCH only: on-device crypto timings before Wi-Fi comes up */
    s_rxq = xQueueCreate(16, sizeof(rxitem_t));
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    s_netif = esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL));
    wifi_config_t wc = { 0 };
    strcpy((char *)wc.sta.ssid, WIFI_SSID);
    strcpy((char *)wc.sta.password, WIFI_PASS);
    wc.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
    esp_read_mac(s_my_mac, ESP_MAC_WIFI_STA);
    ESP_LOGI(TAG, "STA MAC %02x:%02x:%02x:%02x:%02x:%02x, joining '%s'", s_my_mac[0], s_my_mac[1],
             s_my_mac[2], s_my_mac[3], s_my_mac[4], s_my_mac[5], WIFI_SSID);

    for (;;) {
        while (!s_assoc) vTaskDelay(pdMS_TO_TICKS(200));
        run_session();
        ESP_LOGI(TAG, "frames rx=%u tx=%u txfail=%u; retrying in 3 s", s_rx_frames, s_tx_frames, s_tx_fail);
        vTaskDelay(pdMS_TO_TICKS(3000));
    }
}
