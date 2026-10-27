/*
 * net_enroll.c — Wi-Fi + one TCP exchange with the enrollment service, for the console's
 * `enroll` / `enroll-fetch`. Wi-Fi is started on first use, not at boot, so a device that is
 * only ever provisioned over the serial line never turns the radio on.
 *
 * Nothing sent or received here is secret (a certificate request and an issued certificate
 * are both public). The Wi-Fi password sits in the firmware image — see Kconfig.projbuild.
 */

#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"

#include "net_enroll.h"
#include "pq_trust_esp32.h"

#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT      BIT1
#define WIFI_MAX_RETRY     5
#define IO_TIMEOUT_S       10

static EventGroupHandle_t s_events;
static int s_retries;
static int s_wifi_up;

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg; (void)data;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        if (s_retries++ < WIFI_MAX_RETRY) esp_wifi_connect();
        else xEventGroupSetBits(s_events, WIFI_FAIL_BIT);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        s_retries = 0;
        xEventGroupSetBits(s_events, WIFI_CONNECTED_BIT);
    }
}

static int wifi_connect(void)
{
    if (s_wifi_up) return 0;
    if (CONFIG_PQ_WIFI_SSID[0] == '\0' || CONFIG_PQ_ENROLL_HOST[0] == '\0') {
        printf("network enrollment is not configured in this build — set PQ_WIFI_SSID, PQ_WIFI_PASSWORD and\n"
               "PQ_ENROLL_HOST with `idf.py menuconfig` (PQ-IoT enrollment), rebuild and reflash\n");
        return -1;
    }

    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        e = nvs_flash_init();
    }
    if (e != ESP_OK) { printf("nvs init failed (%s)\n", esp_err_to_name(e)); return -1; }

    s_events = xEventGroupCreate();
    esp_netif_init();
    esp_event_loop_create_default();
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    if (esp_wifi_init(&cfg) != ESP_OK) { printf("wifi init failed\n"); return -1; }
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL);

    wifi_config_t wc = { 0 };
    strncpy((char *)wc.sta.ssid, CONFIG_PQ_WIFI_SSID, sizeof(wc.sta.ssid) - 1);
    strncpy((char *)wc.sta.password, CONFIG_PQ_WIFI_PASSWORD, sizeof(wc.sta.password) - 1);
    wc.sta.threshold.authmode = CONFIG_PQ_WIFI_PASSWORD[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    esp_wifi_set_mode(WIFI_MODE_STA);
    esp_wifi_set_config(WIFI_IF_STA, &wc);

    /* the radio is on from here: the RNG must not use the SAR-ADC noise source (see trust_port_esp32.c) */
    pq_trust_set_rf_active(1);
    printf("joining Wi-Fi '%s' ...\n", CONFIG_PQ_WIFI_SSID);
    fflush(stdout);
    if (esp_wifi_start() != ESP_OK) { printf("wifi start failed\n"); return -1; }

    EventBits_t bits = xEventGroupWaitBits(s_events, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT,
                                           pdFALSE, pdFALSE, pdMS_TO_TICKS(30000));
    if (!(bits & WIFI_CONNECTED_BIT)) {
        printf("could not join Wi-Fi '%s' (wrong name/password, or out of range)\n", CONFIG_PQ_WIFI_SSID);
        esp_wifi_stop();
        esp_wifi_deinit();
        pq_trust_set_rf_active(0);
        return -1;
    }
    printf("Wi-Fi connected\n");
    s_wifi_up = 1;
    return 0;
}

int esp32_net_exchange(const uint8_t *req, size_t req_len,
                       uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    if (wifi_connect() != 0) return -1;

    char port[8];
    snprintf(port, sizeof(port), "%d", CONFIG_PQ_ENROLL_PORT);
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *res = NULL;
    if (getaddrinfo(CONFIG_PQ_ENROLL_HOST, port, &hints, &res) != 0 || !res) {
        printf("cannot resolve %s\n", CONFIG_PQ_ENROLL_HOST);
        return -1;
    }
    int rc = -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    struct timeval tv = { .tv_sec = IO_TIMEOUT_S };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        printf("cannot connect to %s:%s (errno %d: %s)\n", CONFIG_PQ_ENROLL_HOST, port, errno, strerror(errno));
        goto out;
    }
    for (size_t off = 0; off < req_len; ) {
        int w = send(fd, req + off, req_len - off, 0);
        if (w <= 0) { printf("send failed after %u of %u bytes (errno %d: %s)\n", (unsigned)off, (unsigned)req_len, errno, strerror(errno)); goto out; }
        off += (size_t)w;
    }
    shutdown(fd, SHUT_WR);
    size_t got = 0;
    for (;;) {
        if (got == resp_cap) { printf("reply longer than the %u-byte buffer\n", (unsigned)resp_cap); goto out; }
        int r = recv(fd, resp + got, resp_cap - got, 0);
        if (r < 0) { printf("receive failed after %u bytes (errno %d: %s)\n", (unsigned)got, errno, strerror(errno)); goto out; }
        if (r == 0) break;
        got += (size_t)r;
    }
    *resp_len = got;
    rc = 0;
out:
    close(fd);
    freeaddrinfo(res);
    return rc;
}
