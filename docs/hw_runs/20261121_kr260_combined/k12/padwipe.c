/* padwipe.c - K12 step 3, NOT part of the repo. Padding and wipe of the HAL's AES DMA path on the hardware.
 * hal/aes_gcm_dma.c is #included UNMODIFIED; the only change in this translation unit is that its pwrite calls go to the
 * wrapper below (#define pwrite). In cached mode the HAL writes sync_for_device exactly once between filling the input area and
 * starting the DMA, so the wrapper sees the input area at the moment the job starts: it checks the padding bytes after the
 * AAD and after the message (the area was pre-filled with garbage through a second, uncached O_SYNC mapping before the call),
 * then does the real pwrite. After the call the input area is read back through the uncached mapping, i.e. as it is in DRAM
 * where the device sees it: no plaintext byte may be left. Every ciphertext and tag is checked against OpenSSL, and a SHA-256 of
 * all outputs is printed so runs with AES_GCM_DMA_CACHED=0 / =1 / unset can be compared. Holds the HAL's AES lock.
 *   gcc -O2 -Wall -pthread -I$REPO/hal -I$REPO -o padwipe padwipe.c -lcrypto       (REPO = ~/pq-cachedefault)
 *   sudo env PQ_BOARD=kr260_combined [AES_GCM_DMA_CACHED=0|1] taskset -c 2 ./padwipe */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <openssl/evp.h>
static ssize_t k12_pwrite(int fd, const void *buf, size_t n, off_t off);
#define pwrite k12_pwrite
#include "aes_gcm_dma.c"
#undef pwrite
#include "hal_flock.h"

static volatile uint8_t *g_uc;            /* uncached (O_SYNC) view of the same buffer: what is in DRAM */
static size_t g_al, g_n;
static int g_armed;                       /* 1 = the next sync_for_device write is the one before the DMA start */
static unsigned long g_pad_checks, g_pad_bad, g_syncs_seen;

static ssize_t k12_pwrite(int fd, const void *buf, size_t n, off_t off) {
    if (g_armed && fd == g_dev.fd_sync_dev) {   /* input filled, DMA not started yet: inspect what the device will read */
        g_armed = 0; g_pad_checks++;
        const uint8_t *b = g_dev.buf;
        size_t pa = PAD16(g_al);
        for (size_t i = g_al; i < pa; i++) if (b[i]) g_pad_bad++;
        for (size_t i = pa + g_n; i < pa + PAD16(g_n); i++) if (b[i]) g_pad_bad++;
    }
    if (fd == g_dev.fd_sync_dev || fd == g_dev.fd_sync_cpu) g_syncs_seen++;
    return pwrite(fd, buf, n, off);
}

static int ref_enc(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t al, const uint8_t *pt, size_t n, uint8_t *out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0;
    int ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv) && (al == 0 || EVP_EncryptUpdate(c, NULL, &l, aad, (int)al)) &&
             (n == 0 || EVP_EncryptUpdate(c, out, &l, pt, (int)n)) && EVP_EncryptFinal_ex(c, out + n, &l) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + n);
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

int main(void) {
    take_hw_lock();
    if (hal_aes_gcm_dma_init() != CRYPTO_OK) { fprintf(stderr, "DMA backend unavailable\n"); return 2; }
    printf("buffer mode in use: %s\n", g_dev.cached ? "cached" : "uncached");
    int ufd = open("/dev/udmabuf0", O_RDWR | O_CLOEXEC | O_SYNC);
    if (ufd < 0) { perror("/dev/udmabuf0"); return 2; }
    g_uc = mmap(NULL, g_dev.buf_size, PROT_READ | PROT_WRITE, MAP_SHARED, ufd, 0);
    if (g_uc == MAP_FAILED) { perror("mmap"); return 2; }

    static size_t lens[64 + 3];
    int nl = 0;
    for (size_t n = 1; n <= 64; n++) lens[nl++] = n;
    lens[nl++] = 4096; lens[nl++] = 65536; lens[nl++] = 65521;
    static const size_t aads[] = {0, 13};
    static uint8_t pt[65536], aad[16], ct[65536 + 16], ref[65536 + 16];
    session_ctx_t c; memset(&c, 0, sizeof c);
    for (int i = 0; i < 32; i++) c.aes_key_enc[i] = (uint8_t)(i * 11 + 5);
    for (int i = 0; i < 12; i++) c.iv_seed_enc[i] = (uint8_t)(0x21 + i);
    for (int i = 0; i < 16; i++) aad[i] = (uint8_t)(0xA0 + i);
    EVP_MD_CTX *h = EVP_MD_CTX_new(); EVP_DigestInit_ex(h, EVP_sha256(), NULL);
    unsigned long jobs = 0, mism = 0, left = 0, left_jobs = 0;
    uint64_t seq = 0;
    for (int a = 0; a < 2; a++)
        for (int k = 0; k < nl; k++) {
            size_t n = lens[k], al = aads[a], pa = PAD16(al), in_len = pa + PAD16(n);
            for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)((i * 31 + n + al) | 1);        /* never 0: left-overs are visible */
            for (size_t i = 0; i < in_len + 64; i++) g_uc[i] = 0xEE;                          /* garbage in DRAM, incl. the pad bytes */
            __sync_synchronize();
            if (g_dev.cached) {                                                                 /* drop any cached copy of the old data */
                char t[32]; int m = snprintf(t, sizeof t, "0x%08X%08X", 0u, (uint32_t)(((in_len + 127) & 0xFFFFFFF0u) | (2u << 2) | 1u));
                if (pwrite(g_dev.fd_sync_cpu, t, (size_t)m, 0) != m) { perror("sync_for_cpu"); return 2; }
            }
            g_al = al; g_n = n; g_armed = 1;
            c.seq_num_enc = seq++;
            size_t ol = 0;
            uint8_t iv[12]; memcpy(iv, c.iv_seed_enc, 12);
            for (int b = 0; b < 8; b++) iv[4 + b] ^= (uint8_t)(c.seq_num_enc >> (8 * b));
            int rc = hal_aes_gcm_dma_encrypt(&c, pt, n, al ? aad : NULL, al, ct, &ol);
            g_armed = 0;
            ref_enc(c.aes_key_enc, iv, aad, al, pt, n, ref);
            jobs++;
            if (rc != CRYPTO_OK || ol != n + 16 || memcmp(ct, ref, n + 16)) { mism++; printf("MISMATCH len %zu aad %zu rc %d\n", n, al, rc); }
            EVP_DigestUpdate(h, ct, n + 16);
            unsigned long l0 = left;                                                           /* DRAM view of the input area */
            for (size_t i = 0; i < in_len; i++) if (g_uc[i]) left++;
            if (left != l0) left_jobs++;
        }
    unsigned char dg[32]; unsigned dl = 0; EVP_DigestFinal_ex(h, dg, &dl); EVP_MD_CTX_free(h);
    printf("jobs %lu (message lengths 1..64, 4096, 65536, 65521; AAD 0 and 13)\n", jobs);
    printf("ciphertext+tag vs OpenSSL: %lu mismatches\n", mism);
    if (g_dev.cached)
        printf("padding at job start (seen through the sync_for_device before the DMA start): %lu jobs checked, %lu non-zero pad bytes\n", g_pad_checks, g_pad_bad);
    else
        printf("padding at job start: not observable in uncached mode (no sync write; the old code zeroes the whole input area)\n");
    printf("after the call, input area read through the uncached (DRAM) view: %lu non-zero bytes in %lu jobs\n", left, left_jobs);
    printf("sha256 of all outputs: "); for (int i = 0; i < 32; i++) printf("%02x", dg[i]); printf("\n");
    int ok = mism == 0 && left == 0 && (!g_dev.cached || (g_pad_bad == 0 && g_pad_checks == jobs));
    printf("RESULT: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
