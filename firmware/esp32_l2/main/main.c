/*
 * ESP32 device: join the Kria's AP, then run the gateway's secure handshake (certificates,
 * X25519 key exchange, mutual proof of key possession, Finished MACs) and exchange AES-256-GCM
 * records with it, all inside EtherType 0x88B5 frames carried by the portable reliable stream
 * (session-management/l2_stream.c). No IP and no TCP are used for this traffic.
 *
 * Either side can start a session. After joining the AP the device contacts the gateway itself;
 * when that ends (or nobody answered) it listens quietly for CONFIG_L2_LISTEN_S seconds, so the
 * gateway can contact it, then tries again. Whoever starts, the device sends the first handshake
 * message. It only talks to its gateway: the AP it is associated with (its BSSID), or
 * CONFIG_L2_GATEWAY_MAC. With CONFIG_L2_DEST_NAME set, every message is addressed to that server
 * (session-management/route.h) and replies from servers are printed.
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
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "nvs_flash.h"

#include "l2_stream.h"
#include "session-management/device_session.h"
#include "session-management/route.h"
#include "Crypto/include/crypto_api.h"    /* hmac_sha256, for the layer-2 frame tags */
#include "pq_bench.h"            /* no-ops unless CONFIG_PQ_BENCH */

#define WIFI_SSID "KriaAP"
#define WIFI_PASS "kria1234"
#define ETH_HLEN  14

#ifndef CONFIG_L2_GATEWAY_MAC
#define CONFIG_L2_GATEWAY_MAC ""
#endif
#ifndef CONFIG_L2_DEST_NAME
#define CONFIG_L2_DEST_NAME ""
#endif
#ifndef CONFIG_L2_LISTEN_S
#define CONFIG_L2_LISTEN_S 60
#endif
#ifndef CONFIG_L2_STREAM_TYPES
#define CONFIG_L2_STREAM_TYPES ""
#endif
#ifndef CONFIG_L2_UNDEFINED_SPEC
#define CONFIG_L2_UNDEFINED_SPEC ""
#endif
#ifndef CONFIG_L2_SEND_INTERVAL_MS
#define CONFIG_L2_SEND_INTERVAL_MS 3000
#endif

static const char *TAG = "l2spike";

typedef struct { uint16_t len; uint8_t src[6]; uint8_t data[L2S_MAX_PKT]; } rxitem_t;

static QueueHandle_t s_rxq;
static esp_netif_t  *s_netif;
static l2s_t         s_stream;
static uint8_t       s_my_mac[6];
static uint8_t       s_gw[6];             /* our gateway: the AP's BSSID, or CONFIG_L2_GATEWAY_MAC */
static volatile int  s_gw_set;
static volatile int  s_assoc;
static int           s_reset;             /* the gateway restarted during this session (sticky) */
static unsigned      s_rx_frames, s_tx_frames, s_tx_fail;

static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

/* WiFi task context: keep it short. */
static esp_err_t rx_filter(void *buffer, uint16_t len, void *eb)
{
    const uint8_t *p = buffer;
    if (len > ETH_HLEN && p[12] == (L2S_ETHERTYPE >> 8) && p[13] == (L2S_ETHERTYPE & 0xff)) {
        size_t n = len - ETH_HLEN;
        int for_us = memcmp(p, s_my_mac, 6) == 0 || memcmp(p, BCAST, 6) == 0;
        if (for_us && n <= sizeof(((rxitem_t *)0)->data)) {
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
    uint8_t frame[ETH_HLEN + L2S_MAX_PKT];
    if (!s_assoc || len > sizeof(frame) - ETH_HLEN) return -1;
    memcpy(frame, s_gw_set ? s_gw : BCAST, 6);
    memcpy(frame + 6, s_my_mac, 6);
    frame[12] = L2S_ETHERTYPE >> 8;
    frame[13] = L2S_ETHERTYPE & 0xff;
    memcpy(frame + ETH_HLEN, pkt, len);
    esp_err_t e = esp_wifi_internal_tx(WIFI_IF_STA, frame, (uint16_t)(ETH_HLEN + len));
    if (e == ESP_OK) s_tx_frames++; else s_tx_fail++;
    return e == ESP_OK ? 0 : -1;
}

static uint32_t now_ms(void *ctx) { (void)ctx; return (uint32_t)(esp_timer_get_time() / 1000); }

static int parse_mac(const char *s, uint8_t mac[6])
{
    unsigned m[6];
    if (!s || sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) return -1;
    for (int i = 0; i < 6; i++) mac[i] = (uint8_t)m[i];
    return 0;
}

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        /* Our gateway is the AP we joined, unless configured otherwise. */
        if (parse_mac(CONFIG_L2_GATEWAY_MAC, s_gw) != 0) {
            const wifi_event_sta_connected_t *ev = data;
            memcpy(s_gw, ev->bssid, 6);
        }
        s_gw_set = 1;
        /* Our filter must be (re)installed after the netif attached its own. */
        esp_wifi_internal_reg_rxcb(WIFI_IF_STA, rx_filter);
        s_assoc = 1;
        ESP_LOGI(TAG, "associated with %s; gateway %02x:%02x:%02x:%02x:%02x:%02x; L2 frame filter installed",
                 WIFI_SSID, s_gw[0], s_gw[1], s_gw[2], s_gw[3], s_gw[4], s_gw[5]);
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
        if (!s_gw_set || memcmp(it.src, s_gw, 6) != 0) continue;     /* only our gateway */
        s_rx_frames++;
        l2s_input(&s_stream, it.data, it.len);
    }
    l2s_tick(&s_stream);
    if (l2s_take_reset(&s_stream)) s_reset = 1;
}

/* The session is over: the link died, the gateway closed it, or the gateway restarted. */
static int stream_gone(void)
{
    return s_stream.dead || s_reset || !s_assoc || (s_stream.rx_fin && s_stream.rx_len == 0);
}

static int io_write(void *io, const uint8_t *buf, size_t len)
{
    (void)io;
    uint32_t t0 = now_ms(NULL);
    while (len) {
        size_t n = l2s_write(&s_stream, buf, len);
        buf += n; len -= n;
        pump_once(n ? 0 : 10);
        if (stream_gone() || now_ms(NULL) - t0 > 20000) return -1;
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
        if (stream_gone() || now_ms(NULL) - t0 > 20000) return -1;
    }
    return 0;
}

static void io_log(void *io, const char *msg) { (void)io; ESP_LOGI(TAG, "%s", msg); }

/* dev_io_t.l2_keys, right after the key exchange: from now on our frames carry a tag and, once the
 * gateway's first tagged frame arrives (its certificate at the latest), only tagged frames count --
 * a forged "the gateway restarted" frame can no longer end this session (session-management/l2_stream.h).
 * The gateway derived its keys before we read its key exchange, so tag at once. */
static void io_l2_keys(void *io, const uint8_t tx[32], const uint8_t rx[32])
{
    (void)io;
    l2s_set_auth(&s_stream, hmac_sha256, tx, rx, 1);
}

static void stream_reset(int passive)
{
    /* The gateway uses a new epoch for every session, so its epochs from earlier sessions (and
     * runs) never come back: keep dropping their late or replayed frames in the new session. */
    uint32_t old[L2S_OLD_EPOCHS + 1];
    int n_old = 0;
    for (int i = 0; i < s_stream.n_old_epoch; i++) old[n_old++] = s_stream.old_epoch[i];
    if (s_stream.peer_known) old[n_old++] = s_stream.peer_epoch;   /* last: the most recent, kept for sure */
    l2s_init(&s_stream, l2_raw_send, now_ms, NULL, esp_random());
    for (int i = 0; i < n_old; i++) l2s_add_old_epoch(&s_stream, old[i]);
    l2s_set_passive(&s_stream, passive);
    s_reset = 0;
    while (xQueueReceive(s_rxq, &(rxitem_t){0}, 0) == pdTRUE) {}
}

static void show(const uint8_t *pt, int len)
{
    route_msg_t m;
    if (route_decode(pt, (size_t)len, &m) == 0) {
        if (m.kind == ROUTE_FROM)
            ESP_LOGI(TAG, "from %s (%s hop at the sender): %.*s", m.name, m.kem == KEM_PQ ? "PQ" : "classical",
                     (int)m.data_len, (const char *)m.data);
        else if (m.kind == ROUTE_ERR)
            ESP_LOGW(TAG, "gateway: cannot deliver to %s -- %s", m.name, route_err_name(m.code));
        return;
    }
    ESP_LOGI(TAG, "gateway says: %.*s", len, (const char *)pt);
}

/*
 * One session. passive = 0: we contact the gateway. passive = 1: we wait up to listen_ms for
 * the gateway to contact us (returns at once if it does not). Either way we then send the
 * first handshake message.
 */
/* One line for tools/l2stats/esp32.py: heap now / lowest ever, and this task's unused stack. */
static void log_mem(const char *when)
{
    ESP_LOGI(TAG, "mem %s: free heap %u B, min free heap %u B, stack high water %u B", when,
             (unsigned)esp_get_free_heap_size(), (unsigned)esp_get_minimum_free_heap_size(),
             (unsigned)uxTaskGetStackHighWaterMark(NULL));
}

static void run_session(int passive, uint32_t listen_ms)
{
    stream_reset(passive);
    if (passive) {
        ESP_LOGI(TAG, "listening for the gateway for %u s ...", (unsigned)(listen_ms / 1000));
        uint32_t t0 = now_ms(NULL);
        while (!s_stream.peer_known && s_assoc && now_ms(NULL) - t0 < listen_ms) pump_once(50);
        if (!s_stream.peer_known) return;
        ESP_LOGI(TAG, "the gateway contacted us -- starting the handshake");
    } else {
        ESP_LOGI(TAG, "starting the handshake with the gateway ...");
    }
    dev_io_t io = { .write = io_write, .read = io_read, .log = io_log, .io = NULL, .l2_keys = io_l2_keys };
    dev_session_t *d = dev_new(&io);
    if (!d) { ESP_LOGE(TAG, "out of memory"); return; }

#ifdef CONFIG_L2_STREAMS
    dev_enable_streams(d);                                      /* offer the risk-v2 stream layer in our hello */
#endif
    pq_bench_hs_begin();
    int rc = dev_handshake(d);
    pq_bench_hs_end(rc);
    pq_bench_report();
    if (rc) {
        ESP_LOGE(TAG, "handshake failed: %s (%d)", dev_strerror(rc), rc);
        dev_free(d);
        return;
    }
    if (l2s_authenticated(&s_stream)) ESP_LOGI(TAG, "layer-2 frames authenticated before the handshake completed");
    log_mem("after handshake");

#ifdef CONFIG_L2_STREAMS
    {   /* open the configured streams; the gateway answers each with ACCEPT / REFUSE inside dev_recv below */
        char types[96]; snprintf(types, sizeof(types), "%s", CONFIG_L2_STREAM_TYPES);
        uint32_t sid = 1;
        for (char *save = NULL, *t = strtok_r(types, ",", &save); t && sid <= 4; t = strtok_r(NULL, ",", &save)) {
            if (dev_stream_open(d, sid, t) != 0) { ESP_LOGE(TAG, "could not open stream %s", t); dev_free(d); return; }
            ESP_LOGI(TAG, "STREAM_OPEN id=%u type=%s", (unsigned)sid++, t);
        }
        if (CONFIG_L2_UNDEFINED_SPEC[0] && sid <= 4) {
            char name[RV2_WIRE_MAX_TYPE + 1]; rv2_wire_desc desc;
            if (rv2_wire_parse_undefined_spec(CONFIG_L2_UNDEFINED_SPEC, name, sizeof(name), &desc) != 0 ||
                dev_stream_open_undefined(d, sid, name, &desc) != 0) { ESP_LOGE(TAG, "bad CONFIG_L2_UNDEFINED_SPEC"); dev_free(d); return; }
            ESP_LOGI(TAG, "STREAM_OPEN id=%u type=undefined (proposed '%s')", (unsigned)sid, name);
        }
    }
#endif
    static uint8_t pt[1501];
    static uint8_t out[1500];
    const char *dest = CONFIG_L2_DEST_NAME;
    unsigned n = 0;
    uint32_t last = 0;
    for (;;) {
        pump_once(20);
        if (stream_gone()) { ESP_LOGW(TAG, "session over (link lost, closed or gateway restarted)"); break; }
        if (s_stream.rx_len > 0) {                              /* something from the gateway */
            int got = dev_recv(d, pt, sizeof(pt) - 1);
            if (got < 0) { ESP_LOGW(TAG, "bad record from the gateway - ending the session"); break; }
            if (got > 0) show(pt, got);                         /* 0: a control message (e.g. a rekey) was handled */
        }
        uint32_t t = now_ms(NULL);
#ifdef CONFIG_L2_STREAMS
        if (t - last >= CONFIG_L2_SEND_INTERVAL_MS && dev_stream_first_accepted(d)) {   /* no data until the gateway accepted a stream */
#else
        if (t - last >= CONFIG_L2_SEND_INTERVAL_MS) {
#endif
            char msg[64];
            int k = snprintf(msg, sizeof(msg), "hello from the ESP32 #%u", n++);
            size_t len = (size_t)k;
            const uint8_t *p = (const uint8_t *)msg;
            char to[ROUTE_NAME_MAX + 1];
            route_pick_dest(dest, n - 1, to, sizeof(to));      /* a list of servers: each message to the next */
            if (to[0]) {
                len = route_encode(out, sizeof(out), ROUTE_TO, to, 0, 0, 0, msg, (size_t)k);
                p = out;
            }
#ifdef CONFIG_L2_STREAMS
            if (!len || dev_stream_send(d, dev_stream_first_accepted(d), p, len) != 0) { ESP_LOGW(TAG, "send failed"); break; }
#else
            if (!len || dev_send(d, p, len) != 0) { ESP_LOGW(TAG, "send failed"); break; }
#endif
            ESP_LOGI(TAG, "sent encrypted record%s%s: %s", to[0] ? " to " : "", to, msg);
            if (n % 20 == 0) log_mem("in session");
            last = t;
        }
    }
    dev_free(d);
    l2s_close(&s_stream);                                       /* tell the gateway we are done */
    uint32_t t0 = now_ms(NULL);
    while (!l2s_tx_done(&s_stream) && !s_stream.dead && now_ms(NULL) - t0 < 1000) pump_once(20);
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
        run_session(0, 0);                                      /* we contact the gateway */
        ESP_LOGI(TAG, "frames rx=%u tx=%u txfail=%u", s_rx_frames, s_tx_frames, s_tx_fail);
        if (s_assoc) run_session(1, CONFIG_L2_LISTEN_S * 1000u); /* then stay reachable for a while */
    }
}
