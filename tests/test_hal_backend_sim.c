/**
 * test_hal_backend_sim.c — error paths of the AXI-Lite and DMA backends against a fake
 * register file. aes_gcm_hw.c and aes_gcm_dma.c are compiled with -DAES_GCM_HW_SIM, so their
 * register accesses and the DMA buffer come from the stubs below and nothing opens /dev/mem.
 * The stubs model only what these error paths need (a STATUS value, a stuck DMA, a buffer).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hal.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- fake hardware ---- */
static uint32_t sim_status;        /* what STATUS reads as */
static int      sim_dma_stuck;     /* DMASR never reports IOC, DMACR reset bit never clears */
static unsigned long sim_status_reads;
static uint8_t  sim_buf[4096] __attribute__((aligned(64)));

uint32_t aes_gcm_sim_read(uint32_t offset) { if (offset == 0x44) { sim_status_reads++; return sim_status; } return 0; }
void     aes_gcm_sim_write(uint32_t offset, uint32_t value) { (void)offset; (void)value; }
uint32_t aes_gcm_sim_dma_read(uint32_t offset) { return (sim_dma_stuck && offset == 0x00) ? (1u << 2) : 0; }
void     aes_gcm_sim_dma_write(uint32_t offset, uint32_t value) { (void)offset; (void)value; }
int      aes_gcm_sim_dma_buffer(uint8_t **virt, uint64_t *phys, size_t *size)
{ *virt = sim_buf; *phys = 0x10000000u; *size = sizeof sim_buf; return 0; }

#include "aes_gcm_dma.h"

static void make_ctx(session_ctx_t *c) {
    memset(c, 0, sizeof *c);
    c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = c->aes_key_dec[i] = (uint8_t)i;
}

int main(void) {
    printf("=== test_hal_backend_sim ===\n");
    session_ctx_t c; uint8_t pt[32] = {1}, ct[64]; size_t ol = 0;

    printf("\n[F6] DMA timeout is reported as CRYPTO_ERR_BACKEND, also when the reset does not complete\n");
    make_ctx(&c); sim_dma_stuck = 1; sim_status = 0;
    CHECK("DMA encrypt with a stuck engine -> CRYPTO_ERR_BACKEND, seq unchanged",
          hal_aes_gcm_dma_encrypt(&c, pt, sizeof pt, NULL, 0, ct, &ol) == CRYPTO_ERR_BACKEND && c.seq_num_enc == 0);
    sim_dma_stuck = 0;

    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
