/*
 * fake_aes_dma.h - fake AES-GCM accelerator + AXI DMA for hal/aes_gcm_dma.c built with -DAES_GCM_HW_SIM (no board).
 * The sim hooks the DMA code calls (aes_gcm_sim_*) are defined here. When the core is told to STREAM, the fake computes
 * the real AES-256-GCM result with OpenSSL (into the DMA buffer, in the layout aes_gcm_dma.c expects) and then
 * "completes" the job as the scenario says: instantly, after a delay (a thread sets the S2MM IOC status and fires the
 * fake interrupt), never (stuck), or with the interrupt left out (missed). Needs fake_uio.h.
 */
#ifndef FAKE_AES_DMA_H
#define FAKE_AES_DMA_H
#include <openssl/evp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>
#include "fake_uio.h"

#define FK_PAD16(n) (((n) + 15) & ~(size_t)15)
#define FK_CTRL_INIT   (1u << 0)
#define FK_CTRL_DEC    (1u << 3)
#define FK_CTRL_STREAM (1u << 4)
#define FK_CTRL_SRESET (1u << 5)
#define FK_STATUS_BUSY (1u << 4)

static uint8_t  fk_key[32], fk_nonce[12];
static uint32_t fk_aad_len, fk_msg_len;
static int      fk_decrypt;
static uint8_t  fk_buf[1 << 16] __attribute__((aligned(64)));
static atomic_uint fk_done;                 /* S2MM IOC status */
static atomic_uint fk_s2mm_dmacr;           /* last value written to the S2MM DMACR */
static atomic_int  fk_ioc_clears, fk_streams;
typedef struct { atomic_int delay_us, stuck, fire; fake_uio_t *uio; } fk_scn_t;
static fk_scn_t fk_scn;
/* ID / VERSION / soft reset of B's core (offsets 0x78 / 0x7C / CTRL bit 5). Default: no ID register (reads 0 = ABSENT), which is
 * what every older test expects. ID and VERSION are read-only; CTRL is write-only (reads return 0) and its commands fire on
 * the 0->1 edge of each bit; a soft reset (bit 5) clears CTRL, the result state and decrypt/stream, KEEPS key, nonce, TAG_IN,
 * BLKCFG, AAD_LEN, MSG_LEN, and STATUS.BUSY reads 1 for fk_busy_polls reads (forever when fk_sr_stuck). Event log: 'm' / 'n' =
 * DMACR reset of MM2S / S2MM, 'c' = a DMASR write, 'R' = soft reset write, 'I' = an INIT command (a job or a re-probe starts). */
static uint32_t fk_id, fk_ver;
static atomic_int  fk_busy_polls, fk_sr_stuck, fk_sr_count, fk_result_valid;
static atomic_uint fk_sr_last, fk_ctrl_prev;
static atomic_int  fk_decrypt_seen_at_stream, fk_stream_launches;
static char fk_ev[256]; static atomic_int fk_evn;
static void fk_event(char c) { int i = atomic_fetch_add(&fk_evn, 1); if (i < 255) fk_ev[i] = c; }
static void fk_ev_clear(void) { atomic_store(&fk_evn, 0); memset(fk_ev, 0, sizeof fk_ev); }
static pthread_t fk_th; static int fk_th_live;

static int fk_gcm_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *aad, size_t al, const uint8_t *in, size_t n, uint8_t *out, uint8_t *tag) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, ok;
    ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) &&
         EVP_EncryptInit_ex(c, NULL, NULL, key, iv) && (al == 0 || EVP_EncryptUpdate(c, NULL, &l, aad, (int)al)) &&
         (n == 0 || EVP_EncryptUpdate(c, out, &l, in, (int)n)) && EVP_EncryptFinal_ex(c, out + n, &l) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(c);
    return ok;
}
/* decrypt mode of the core: plaintext = AES-CTR(counter 2...) of the ciphertext; tag = GHASH tag over the CIPHERTEXT */
static int fk_gcm_decrypt_tag(const uint8_t *key, const uint8_t *iv, const uint8_t *aad, size_t al, const uint8_t *ct, size_t n, uint8_t *pt, uint8_t *tag) {
    uint8_t ctr[16], tmp[1 << 14]; memcpy(ctr, iv, 12); ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 2;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, ok;
    ok = EVP_EncryptInit_ex(c, EVP_aes_256_ctr(), NULL, key, ctr) && (n == 0 || EVP_EncryptUpdate(c, pt, &l, ct, (int)n));
    EVP_CIPHER_CTX_free(c);
    if (!ok) return 0;
    /* the GCM tag depends on the ciphertext: re-encrypt the plaintext to get the same ciphertext and the tag */
    return fk_gcm_encrypt(key, iv, aad, al, pt, n, tmp, tag);
}

static void fk_compute(void) {
    size_t al = fk_aad_len, n = fk_msg_len, pad_a = FK_PAD16(al), in_len = pad_a + FK_PAD16(n), out_off = (in_len + 63) & ~(size_t)63;
    uint8_t *out = fk_buf + out_off, *in = fk_buf + pad_a;
    memset(out, 0, FK_PAD16(n) + 16);
    if (!fk_decrypt) fk_gcm_encrypt(fk_key, fk_nonce, fk_buf, al, in, n, out, out + FK_PAD16(n));
    else             fk_gcm_decrypt_tag(fk_key, fk_nonce, fk_buf, al, in, n, out, out + FK_PAD16(n));
}

static void fk_complete_now(void) {          /* the job is done: IOC status up, interrupt raised (if the scenario has one) */
    atomic_store(&fk_done, 1);
    if (atomic_load(&fk_scn.fire)) fake_uio_fire(fk_scn.uio);
}
static void *fk_thread(void *a) { (void)a; usleep((useconds_t)atomic_load(&fk_scn.delay_us)); fk_complete_now(); return NULL; }
static void fk_join(void) { if (fk_th_live) { pthread_join(fk_th, NULL); fk_th_live = 0; } }

static void (*fk_stream_hook)(void);        /* optional: called when STREAM fires, before the fake reads the input (tests inspect the buffer) */
static void fk_launch(void) {
    fk_join();
    if (fk_stream_hook) fk_stream_hook();
    atomic_fetch_add(&fk_stream_launches, 1); atomic_store(&fk_decrypt_seen_at_stream, fk_decrypt); atomic_store(&fk_result_valid, 1);
    atomic_fetch_add(&fk_streams, 1);
    fk_compute();
    if (atomic_load(&fk_scn.stuck)) return;                 /* never completes */
    if (atomic_load(&fk_scn.delay_us) == 0) { fk_complete_now(); return; }
    pthread_create(&fk_th, NULL, fk_thread, NULL); fk_th_live = 1;
}
static void fk_reset_counters(void) { fk_join(); atomic_store(&fk_done, 0); atomic_store(&fk_ioc_clears, 0); atomic_store(&fk_streams, 0); atomic_store(&fk_s2mm_dmacr, 0); }

/* ---- the hooks aes_gcm_dma.c calls in simulation ---- */
uint32_t aes_gcm_sim_read(uint32_t off) {
    if (off == 0x44) {                                                              /* STATUS: BUSY only after a soft reset */
        if (atomic_load(&fk_sr_stuck)) return FK_STATUS_BUSY;
        if (atomic_load(&fk_busy_polls) > 0) { atomic_fetch_sub(&fk_busy_polls, 1); return FK_STATUS_BUSY; }
        return 0;
    }
    if (off == 0x78) return fk_id;
    if (off == 0x7C) return fk_ver;
    return 0;                                                                       /* CTRL is write-only; the rest reads 0 */
}
void aes_gcm_sim_write(uint32_t off, uint32_t v) {
    if (off <= 0x1C) { for (int i = 0; i < 4; i++) fk_key[off + i] = (uint8_t)(v >> (24 - 8 * i)); }
    else if (off >= 0x30 && off <= 0x38) { for (int i = 0; i < 4; i++) fk_nonce[off - 0x30 + i] = (uint8_t)(v >> (24 - 8 * i)); }
    else if (off == 0x6C) fk_aad_len = v;
    else if (off == 0x70) fk_msg_len = v;
    else if (off == 0x40) {
        if (v & FK_CTRL_SRESET) {                                                   /* soft reset: every other bit of this write is dropped */
            fk_event('R'); atomic_fetch_add(&fk_sr_count, 1); atomic_store(&fk_sr_last, v);
            fk_decrypt = 0; atomic_store(&fk_ctrl_prev, 0); atomic_store(&fk_result_valid, 0);   /* CTRL cleared, results gone; key/nonce/lengths kept */
            atomic_store(&fk_busy_polls, 5);
        } else {
            uint32_t edges = v & ~atomic_load(&fk_ctrl_prev);                       /* commands fire on a 0->1 edge */
            atomic_store(&fk_ctrl_prev, v);
            if (edges & FK_CTRL_INIT) { fk_event('I'); fk_decrypt = (v & FK_CTRL_DEC) != 0; }
            if (edges & FK_CTRL_STREAM) fk_launch();
        }
    }
}
uint32_t aes_gcm_sim_dma_read(uint32_t off) {
    if (off == 0x34) return atomic_load(&fk_done) ? ((1u << 12) | 2u) : 0;      /* S2MM DMASR */
    if (off == 0x04) return (1u << 12) | 2u;                                    /* MM2S DMASR: done */
    return 0;
}
void aes_gcm_sim_dma_write(uint32_t off, uint32_t v) {
    if (off == 0x00 && (v & 4)) fk_event('m');
    if (off == 0x30 && (v & 4)) fk_event('n');
    if (off == 0x04 || off == 0x34) fk_event('c');
    if (off == 0x30) atomic_store(&fk_s2mm_dmacr, v);
    if (off == 0x34 && (v & (1u << 12))) { atomic_store(&fk_done, 0); atomic_fetch_add(&fk_ioc_clears, 1); }
}
static uint8_t *fk_cpu_view;                 /* optional: the CPU's (cacheable) view of the buffer; the engine always uses fk_buf (DRAM) */
int aes_gcm_sim_dma_buffer(uint8_t **virt, uint64_t *phys, size_t *size) { *virt = fk_cpu_view ? fk_cpu_view : fk_buf; *phys = 0x10000000u; *size = sizeof fk_buf; return 0; }
#endif
