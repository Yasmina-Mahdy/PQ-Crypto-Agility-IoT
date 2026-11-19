/**
 * test_board_config.c - per-board config (hal/board_config.h) and what it drives, on the PC.
 * aes_gcm_hw.c / aes_gcm_dma.c are compiled with -DAES_GCM_HW_SIM: their register accesses go to the
 * recording stubs below, nothing opens /dev/mem.
 *   (a) default == the old KR260 values        (b) PYNQ-Z2 preset
 *   (c) no *_MSB DMA write at 32-bit width     (d) ID check never fails (off by default, warn-only)
 *   (e) [state file "combined": test_fpga_state]  (f) unknown PQ_BOARD is rejected
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "aes_gcm_regs.h"
#include "board_config.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- recording fake hardware ---- */
static uint32_t sim_id;                    /* what the ID register (0x78) reads as */
static unsigned id_reads;
static unsigned gcm_writes, dma_writes;
static uint32_t dma_written[256]; static unsigned n_dma_written;
static uint8_t  sim_buf[8192] __attribute__((aligned(64)));

uint32_t aes_gcm_sim_read(uint32_t off) {
    if (off == AES_REG_ID)      { id_reads++; return sim_id; }
    if (off == AES_REG_VERSION) { return sim_id; }
    if (off == AES_REG_STATUS)  return AES_STATUS_VALID | 0x4u;   /* idle, block valid, tag ready */
    return 0;
}
void aes_gcm_sim_write(uint32_t off, uint32_t v) { (void)off; (void)v; gcm_writes++; }
uint32_t aes_gcm_sim_dma_read(uint32_t off) { return (off == 0x04 || off == 0x34) ? (1u << 12) : 0; }   /* IOC always set */
void aes_gcm_sim_dma_write(uint32_t off, uint32_t v) {
    (void)v; dma_writes++;
    if (n_dma_written < 256) dma_written[n_dma_written++] = off;
}
int aes_gcm_sim_dma_buffer(uint8_t **virt, uint64_t *phys, size_t *size)
{ *virt = sim_buf; *phys = 0x10000000u; *size = sizeof sim_buf; return 0; }

static int wrote_dma(uint32_t off) { for (unsigned i = 0; i < n_dma_written; i++) if (dma_written[i] == off) return 1; return 0; }
static void clear_log(void) { n_dma_written = 0; dma_writes = gcm_writes = id_reads = 0; }

static void make_ctx(session_ctx_t *c) {
    memset(c, 0, sizeof *c);
    c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = (uint8_t)i;
}
static int dma_enc(void) { session_ctx_t c; uint8_t pt[48] = {1}, ct[80]; size_t l = 0; make_ctx(&c);
    return hal_aes_gcm_dma_encrypt(&c, pt, sizeof pt, NULL, 0, ct, &l); }
static int axi_enc(void) { session_ctx_t c; uint8_t pt[48] = {1}, ct[80]; size_t l = 0; make_ctx(&c);
    return hal_aes_gcm_hw_encrypt(&c, pt, sizeof pt, NULL, 0, ct, &l); }

int main(void) {
    printf("=== test_board_config ===\n");
    unsetenv("PQ_BOARD"); unsetenv("PQ_ID_CHECK"); unsetenv("AES_GCM_UDMABUF");
    pq_board_reset();

    printf("\n[a] default (PQ_BOARD unset) == the old KR260 values\n");
    const pq_board_t *b = pq_board_get();
    CHECK("board is kr260", b && strcmp(b->name, "kr260") == 0);
    CHECK("AES core 0xA0000000", b && b->aes_base == 0xA0000000UL);
    CHECK("DMA 0xA0010000", b && b->dma_base == 0xA0010000UL);
    CHECK("64-bit DMA", b && b->dma_addr_bits == 64);
    CHECK("AES buffer udmabuf0 (as before)", b && strcmp(b->aes_udmabuf, "udmabuf0") == 0 && strcmp(pq_aes_udmabuf(b), "udmabuf0") == 0);
    CHECK("Keccak buffer udmabuf0 (as before)", b && strcmp(b->keccak_udmabuf, "udmabuf0") == 0);
    CHECK("fclk0 100 MHz", b && b->fclk0_mhz == 100);
    CHECK("PQ_BOARD=\"\" is also the default", (setenv("PQ_BOARD", "", 1), pq_board_reset(), pq_board_get() == &PQ_BOARD_KR260));
    unsetenv("PQ_BOARD"); pq_board_reset();

    printf("\n[b] PYNQ-Z2 preset, by env var and by C call\n");
    setenv("PQ_BOARD", "pynqz2", 1); pq_board_reset();
    b = pq_board_get();
    CHECK("env PQ_BOARD=pynqz2 selects it", b == &PQ_BOARD_PYNQZ2);
    CHECK("AES core 0x40000000", b && b->aes_base == 0x40000000UL);
    CHECK("DMA 0x40400000", b && b->dma_base == 0x40400000UL);
    CHECK("32-bit DMA", b && b->dma_addr_bits == 32);
    CHECK("buffers udmabuf0 (AES) / udmabuf1 (Keccak)", b && !strcmp(b->aes_udmabuf, "udmabuf0") && !strcmp(b->keccak_udmabuf, "udmabuf1"));
    CHECK("fclk0 100 MHz", b && b->fclk0_mhz == 100);
    unsetenv("PQ_BOARD"); pq_board_reset();
    CHECK("pq_board_select(\"pynqz2\") == 0 and wins", pq_board_select("pynqz2") == 0 && pq_board_get() == &PQ_BOARD_PYNQZ2);
    CHECK("pq_board_select(\"kr260\") back", pq_board_select("kr260") == 0 && pq_board_get() == &PQ_BOARD_KR260);
    setenv("AES_GCM_UDMABUF", "udmabuf7", 1);
    CHECK("AES_GCM_UDMABUF overrides the AES buffer name", strcmp(pq_aes_udmabuf(&PQ_BOARD_KR260), "udmabuf7") == 0);
    unsetenv("AES_GCM_UDMABUF");

    printf("\n[c] DMA address width: no *_MSB register is written at 32 bits\n");
    pq_board_select("pynqz2"); clear_log();
    CHECK("PYNQ-Z2 DMA encrypt works against the fake", dma_enc() == CRYPTO_OK);
    CHECK("  ...DMA was programmed (S2MM_DA 0x48 and MM2S_SA 0x18 written)", wrote_dma(0x48) && wrote_dma(0x18));
    CHECK("  ...S2MM_DA_MSB 0x4C NOT written", !wrote_dma(0x4C));
    CHECK("  ...MM2S_SA_MSB 0x1C NOT written", !wrote_dma(0x1C));
    pq_board_select("kr260"); clear_log();
    CHECK("KR260 DMA encrypt works", dma_enc() == CRYPTO_OK);
    CHECK("  ...64-bit: both MSB registers written (unchanged behaviour)", wrote_dma(0x4C) && wrote_dma(0x1C));

    printf("\n[d] ID check: off by default, warn-only, never fails\n");
    pq_board_select("kr260");
    uint32_t ids[] = { 0u, 0xFFFFFFFFu, 0xDEADBEEFu, 0x4D434741u, 0x4147434Du };
    for (unsigned i = 0; i < sizeof ids / sizeof *ids; i++) {
        char lab[96];
        sim_id = ids[i]; clear_log(); unsetenv("PQ_ID_CHECK");
        snprintf(lab, sizeof lab, "default mode, ID reads 0x%08x: AXI-Lite and DMA still OK", ids[i]);
        CHECK(lab, axi_enc() == CRYPTO_OK && dma_enc() == CRYPTO_OK);
        CHECK("  ...and the ID register was not even read", id_reads == 0);
        setenv("PQ_ID_CHECK", "warn", 1); clear_log();
        snprintf(lab, sizeof lab, "warn mode, ID reads 0x%08x: AXI-Lite and DMA still OK", ids[i]);
        CHECK(lab, axi_enc() == CRYPTO_OK && dma_enc() == CRYPTO_OK);
        CHECK("  ...and the ID register was read", id_reads > 0);
    }
    setenv("PQ_ID_CHECK", "bogus", 1);
    CHECK("garbage PQ_ID_CHECK value: still no failure", axi_enc() == CRYPTO_OK);
    unsetenv("PQ_ID_CHECK");
    CHECK("\"AGCM\" is 0x4147434D", AES_ID_AGCM == 0x4147434Du && ('A' << 24 | 'G' << 16 | 'C' << 8 | 'M') == (int)AES_ID_AGCM);
    CHECK("classify: AGCM -> match", pq_aes_id_classify(AES_ID_AGCM) == PQ_ID_MATCH);
    CHECK("classify: 0 and 0xFFFFFFFF -> absent", pq_aes_id_classify(0) == PQ_ID_ABSENT && pq_aes_id_classify(0xFFFFFFFFu) == PQ_ID_ABSENT);
    CHECK("classify: MCGA -> byte-swapped", pq_aes_id_classify(0x4D434741u) == PQ_ID_BYTESWAPPED);
    CHECK("classify: garbage -> unknown", pq_aes_id_classify(0xDEADBEEFu) == PQ_ID_UNKNOWN);
    CHECK("soft reset constant is CTRL bit 5", AES_CTRL_SOFT_RESET == (1u << 5));

    printf("\n[f] unknown board is an error, never a fallback\n");
    pq_board_select("pynqz2");
    CHECK("pq_board_select(\"bogus\") == -1", pq_board_select("bogus") == -1);
    CHECK("  ...and the previous selection is unchanged", pq_board_get() == &PQ_BOARD_PYNQZ2);
    CHECK("names are exact: \"KR260\", \"pynq\" rejected", pq_board_select("KR260") == -1 && pq_board_select("pynq") == -1);
    setenv("PQ_BOARD", "zybo", 1); pq_board_reset();
    CHECK("env PQ_BOARD=zybo: pq_board_get() == NULL", pq_board_get() == NULL);
    clear_log();
    CHECK("  ...AXI-Lite backend refuses (CRYPTO_ERR_BACKEND)", axi_enc() == CRYPTO_ERR_BACKEND);
    CHECK("  ...DMA backend refuses (CRYPTO_ERR_BACKEND)", dma_enc() == CRYPTO_ERR_BACKEND);
    CHECK("  ...and not a single register was written", gcm_writes == 0 && dma_writes == 0);
    CHECK("  ...pq_board_select(\"kr260\") recovers", pq_board_select("kr260") == 0 && axi_enc() == CRYPTO_OK);

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
