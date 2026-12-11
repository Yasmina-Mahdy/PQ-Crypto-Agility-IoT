/*
 * trust_port_esp32.c — keys and certificates in a dedicated flash partition,
 * randomness from the ESP32's hardware RNG. See trust/include/trust_port.h.
 *
 * The partition "pq_keys" (firmware/esp32_console/partitions.csv, data subtype 0x40, flagged
 * `encrypted`) holds four records, each in its own flash sectors:
 *
 *   0x0000  Ed25519 key   pk||sk        (4 KB)
 *   0x1000  ML-DSA key    pk||sk        (8 KB)
 *   0x3000  Ed25519 cert  DER           (4 KB)
 *   0x4000  ML-DSA cert   DER           (8 KB)
 *
 * A record is a 16-byte header {magic, length, crc32, ~magic} followed by the
 * payload. The header is written LAST, so a power loss half-way through leaves
 * an erased (= empty) or CRC-failing record, never a half-valid one.
 *
 * Nothing about the keys is protected until ESP32 flash encryption is turned on
 * (an eFuse step, not done by this firmware): before that, the partition can be
 * read with `esptool read-flash`. trust_port_keys_encrypted() reports which case
 * this device is in so the console can say so. The partition survives
 * `idf.py flash` (it only writes the bootloader, partition table and app); an
 * `erase-flash` or the console's `wipe yes` clears it.
 */

#include <stdio.h>
#include <string.h>

#include "esp_partition.h"
#include "esp_random.h"
#include "esp_rom_crc.h"
#include "esp_efuse.h"
#include "bootloader_random.h"

#include "trust/include/trust_anchor.h"
#include "trust/include/trust_port.h"
#include "pq_trust_esp32.h"

#define KEYS_LABEL    "pq_keys"
#define KEYS_SUBTYPE  ((esp_partition_subtype_t)0x40)
#define REC_MAGIC     0x31525150u          /* "PQR1" */
#define REC_HDR       16u

typedef struct { uint32_t off, size; } slot_t;
static const slot_t KEY_SLOT[2]  = { { 0x0000, 0x1000 }, { 0x1000, 0x2000 } };   /* [mode] */
static const slot_t CERT_SLOT[2] = { { 0x3000, 0x1000 }, { 0x4000, 0x2000 } };

static const esp_partition_t *keys_part(void)
{
    static const esp_partition_t *p;
    if (!p) {
        p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, KEYS_SUBTYPE, KEYS_LABEL);
        if (!p) fprintf(stderr, "  [trust] flash partition '%s' not found — is firmware/esp32_console/partitions.csv in use?\n", KEYS_LABEL);
    }
    return p;
}

typedef struct { uint32_t magic, len, crc, magic_inv; } rec_hdr_t;

/* Writes `len` bytes at offset `off` of the partition, padding the tail to the
 * 16-byte multiple flash encryption requires. */
static int write_padded(const esp_partition_t *p, uint32_t off, const uint8_t *buf, size_t len)
{
    size_t whole = len & ~(size_t)15;
    if (whole && esp_partition_write(p, off, buf, whole) != ESP_OK) return -1;
    if (len > whole) {
        uint8_t tail[16];
        memset(tail, 0xFF, sizeof(tail));
        memcpy(tail, buf + whole, len - whole);
        if (esp_partition_write(p, off + whole, tail, sizeof(tail)) != ESP_OK) return -1;
    }
    return 0;
}

/* Stores payload = a || b (b may be NULL) in `slot`: erase, payload, then header. */
static int rec_write(slot_t slot, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
    const esp_partition_t *p = keys_part();
    if (!p) return -1;
    size_t len = a_len + b_len;
    if (REC_HDR + ((len + 15) & ~(size_t)15) > slot.size) { fprintf(stderr, "  [trust] record too large for its flash slot\n"); return -1; }

    uint32_t crc = esp_rom_crc32_le(0, a, (uint32_t)a_len);
    if (b_len) crc = esp_rom_crc32_le(crc, b, (uint32_t)b_len);

    if (esp_partition_erase_range(p, slot.off, slot.size) != ESP_OK) return -1;
    /* payload starts right after the header; a_len is a 16-byte multiple whenever b is present */
    if (write_padded(p, slot.off + REC_HDR, a, a_len) != 0) return -1;
    if (b_len && write_padded(p, slot.off + REC_HDR + (uint32_t)a_len, b, b_len) != 0) return -1;

    rec_hdr_t h = { REC_MAGIC, (uint32_t)len, crc, ~REC_MAGIC };
    return esp_partition_write(p, slot.off, &h, sizeof(h)) == ESP_OK ? 0 : -1;
}

static int rec_erase(slot_t slot)
{
    const esp_partition_t *p = keys_part();
    return (p && esp_partition_erase_range(p, slot.off, slot.size) == ESP_OK) ? 0 : -1;
}

/* Reads the record's header. 0 = valid header, TRUST_PORT_NO_KEY = no valid record in the slot,
 * -1 = flash error. An erased slot reads back as 0xFF — or, once flash encryption is on, as noise;
 * a header torn by a power loss looks the same. Either way: no valid record. */
static int rec_header(slot_t slot, rec_hdr_t *h)
{
    const esp_partition_t *p = keys_part();
    if (!p) return -1;
    if (esp_partition_read(p, slot.off, h, sizeof(*h)) != ESP_OK) return -1;
    if (h->magic != REC_MAGIC || h->magic_inv != ~REC_MAGIC || h->len > slot.size - REC_HDR) return TRUST_PORT_NO_KEY;
    return 0;
}

int trust_port_load_identity(sig_mode_t mode, const char *node_name, uint8_t *pk_out, uint8_t *sk_out)
{
    (void)node_name;   /* one identity per device */
    size_t pk_len = trust_sig_pk_len(mode), sk_len = trust_sig_sk_len(mode);
    slot_t slot = KEY_SLOT[mode == SIG_PQ];
    rec_hdr_t h;
    int rc = rec_header(slot, &h);
    if (rc != 0) return rc;
    const esp_partition_t *p = keys_part();
    if (h.len != pk_len + sk_len ||
        esp_partition_read(p, slot.off + REC_HDR, pk_out, pk_len) != ESP_OK ||
        esp_partition_read(p, slot.off + REC_HDR + (uint32_t)pk_len, sk_out, sk_len) != ESP_OK) {
        fprintf(stderr, "  [trust] stored key is unreadable\n");
        return -1;
    }
    uint32_t crc = esp_rom_crc32_le(esp_rom_crc32_le(0, pk_out, (uint32_t)pk_len), sk_out, (uint32_t)sk_len);
    if (crc != h.crc) {
        fprintf(stderr, "  [trust] stored key failed its integrity check\n");
        memset(sk_out, 0, sk_len);
        return -1;
    }
    return 0;
}

int trust_port_store_identity(sig_mode_t mode, const char *node_name, const uint8_t *pk, const uint8_t *sk)
{
    (void)node_name;
    if (rec_write(KEY_SLOT[mode == SIG_PQ], pk, trust_sig_pk_len(mode), sk, trust_sig_sk_len(mode)) != 0) return -1;
    (void)rec_erase(CERT_SLOT[mode == SIG_PQ]);   /* an old cert binds the old key */
    return 0;
}

int trust_port_load_cert(sig_mode_t mode, const char *node_name, uint8_t *buf, size_t cap, size_t *len_out)
{
    (void)node_name;
    slot_t slot = CERT_SLOT[mode == SIG_PQ];
    rec_hdr_t h;
    int rc = rec_header(slot, &h);
    if (rc != 0) return rc;
    if (h.len == 0 || h.len > cap) return -1;
    if (esp_partition_read(keys_part(), slot.off + REC_HDR, buf, h.len) != ESP_OK) return -1;
    if (esp_rom_crc32_le(0, buf, h.len) != h.crc) { fprintf(stderr, "  [trust] stored certificate failed its integrity check\n"); return -1; }
    *len_out = h.len;
    return 0;
}

int trust_port_store_cert(sig_mode_t mode, const char *node_name, const uint8_t *der, size_t len)
{
    (void)node_name;
    return rec_write(CERT_SLOT[mode == SIG_PQ], der, len, NULL, 0);
}

int trust_port_erase_all(const char *node_name)
{
    (void)node_name;
    int rc = 0;
    for (int i = 0; i < 2; i++) {
        if (rec_erase(KEY_SLOT[i]) != 0) rc = -1;
        if (rec_erase(CERT_SLOT[i]) != 0) rc = -1;
    }
    return rc;
}

static volatile int g_rf_active;

void pq_trust_set_rf_active(int on) { g_rf_active = on; }

int trust_port_random(uint8_t *buf, size_t len)
{
    /* With the radio off, the hardware RNG is only a real entropy source while the SAR-ADC noise
     * source is on. With Wi-Fi running (network enrollment), the RF subsystem feeds it instead and
     * the ADC must be left alone. */
    if (g_rf_active) { esp_fill_random(buf, len); return 0; }
    bootloader_random_enable();
    esp_fill_random(buf, len);
    bootloader_random_disable();
    return 0;
}

int trust_port_keys_encrypted(void)
{
    const esp_partition_t *p = keys_part();
    return (p && p->encrypted && esp_efuse_is_flash_encryption_enabled()) ? 1 : 0;
}
