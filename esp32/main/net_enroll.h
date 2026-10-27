#ifndef NET_ENROLL_H
#define NET_ENROLL_H

#include <stddef.h>
#include <stdint.h>

/* client_io_t.net_exchange for the ESP32: joins the Wi-Fi network from the build configuration on
 * first use (and keeps it up), then does one request/reply with the enrollment service
 * (trust/include/enroll_proto.h). Returns 0 on success, -1 on any failure (it says why on the console). */
int esp32_net_exchange(const uint8_t *req, size_t req_len,
                       uint8_t *resp, size_t resp_cap, size_t *resp_len);

#endif
