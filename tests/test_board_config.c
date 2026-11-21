/**
 * test_board_config.c - per-board config (hal/board_config.h) and what it drives, on the PC.
 * aes_gcm_hw.c / aes_gcm_dma.c are compiled with -DAES_GCM_HW_SIM: their register accesses go to the
 * recording stubs below, nothing opens /dev/mem.
 *   (a) default == the old KR260 values        (b) PYNQ-Z2 preset
 *   (c) no *_MSB DMA write at 32-bit width     (d) ID check never fails (off by default, warn-only)
 *   (e) [state file "combined": test_fpga_state]  (f) unknown PQ_BOARD is rejected
 *   (h) per-engine UIO interrupt devices (names, DMA channel) and their env overrides
 *   (g) Keccak bases: KR260 preset, PYNQ-Z2 unset -> refusal, env overrides parse, bad ones refused
 *       (the driver-level checks, with fake registers, are in test_keccak_board)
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

/* stderr capture, to see whether the ID warning was printed */
static FILE *cap_f; static int cap_saved = -1; static char cap_txt[4096];
static void cap_start(void) { fflush(stderr); cap_saved = dup(2); cap_f = tmpfile(); dup2(fileno(cap_f), 2); }
static const char *cap_stop(void) {
    fflush(stderr); dup2(cap_saved, 2); close(cap_saved);
    rewind(cap_f); size_t n = fread(cap_txt, 1, sizeof cap_txt - 1, cap_f); cap_txt[n] = 0; fclose(cap_f);
    return cap_txt;
}
static int count_of(const char *hay, const char *needle) { int n = 0; for (const char *p = hay; (p = strstr(p, needle)); p += strlen(needle)) n++; return n; }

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
    CHECK("AES core 0x43C00000 (combined bitstream)", b && b->aes_base == 0x43C00000UL);
    CHECK("AES DMA 0x40400000", b && b->dma_base == 0x40400000UL);
    CHECK("Keccak DMA 0x40410000, Keccak core 0x43C10000", b && b->keccak_dma_base == 0x40410000UL && b->keccak_ip_base == 0x43C10000UL);
    CHECK("the retired AES-only addresses (core 0x40000000) are gone", b && b->aes_base != 0x40000000UL);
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
        CHECK(lab, axi_enc() == CRYPTO_OK && id_reads == 0 && dma_enc() == CRYPTO_OK);
        CHECK("  ...the AXI-Lite path does not read the ID with the check off; the DMA path reads it ONCE per mapping of the core (task 5: for the soft-reset gating, no warning)", id_reads == 1);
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

    printf("\n[g] Keccak bases: presets, refusal for an unset board, env overrides\n");
    unsetenv("PQ_BOARD"); unsetenv("KECCAK_DMA_BASE"); unsetenv("KECCAK_IP_BASE"); unsetenv("KECCAK_UDMABUF");
    pq_board_reset();
    unsigned long kd = 1, ki = 1; char why[300];
    CHECK("KR260 preset: DMA 0xA0000000, IP 0xA0010000 (the Keccak driver's old defaults)",
          PQ_BOARD_KR260.keccak_dma_base == 0xA0000000UL && PQ_BOARD_KR260.keccak_ip_base == 0xA0010000UL);
    /* no preset has unset Keccak addresses any more: the refusal path uses a board of its own */
    static const pq_board_t UNSET = { "unsetboard", 0x43C00000UL, 0x40400000UL, "udmabuf0", "udmabuf1", 32, 100, 0, 0, "aes_dma", "keccak_dma", 0, 0, NULL, NULL, 0, 0 };
    CHECK("PYNQ-Z2 preset: Keccak addresses set (0x40410000 / 0x43C10000)", PQ_BOARD_PYNQZ2.keccak_dma_base == 0x40410000UL && PQ_BOARD_PYNQZ2.keccak_ip_base == 0x43C10000UL);
    CHECK("kr260: pq_keccak_bases returns the preset", pq_keccak_bases(&PQ_BOARD_KR260, &kd, &ki, why, sizeof why) == 0 && kd == 0xA0000000UL && ki == 0xA0010000UL);
    kd = ki = 0x1234000UL;
    CHECK("unset board: refused", pq_keccak_bases(&UNSET, &kd, &ki, why, sizeof why) == -1);
    CHECK("  ...message says \"no Keccak addresses for pynqz2\", one line", strstr(why, "no Keccak addresses for unsetboard") && !strchr(why, '\n'));
    CHECK("  ...outputs untouched (no KR260 fallback)", kd == 0x1234000UL && ki == 0x1234000UL);
    CHECK("unknown board (NULL): refused", pq_keccak_bases(NULL, &kd, &ki, why, sizeof why) == -1);
    setenv("KECCAK_DMA_BASE", "0x43C00000", 1);
    CHECK("unset board with only DMA given: still refused", pq_keccak_bases(&UNSET, &kd, &ki, why, sizeof why) == -1);
    setenv("KECCAK_IP_BASE", "1136721920", 1);          /* decimal 0x43C10000 */
    CHECK("unset board with both (hex + decimal): accepted", pq_keccak_bases(&UNSET, &kd, &ki, why, sizeof why) == 0 && kd == 0x43C00000UL && ki == 0x43C10000UL);
    CHECK("kr260: both overridden", pq_keccak_bases(&PQ_BOARD_KR260, &kd, &ki, why, sizeof why) == 0 && kd == 0x43C00000UL && ki == 0x43C10000UL);
    unsetenv("KECCAK_IP_BASE");
    CHECK("kr260: only DMA overridden, IP stays the preset", pq_keccak_bases(&PQ_BOARD_KR260, &kd, &ki, why, sizeof why) == 0 && kd == 0x43C00000UL && ki == 0xA0010000UL);
    static const char *bad[] = { "xyz", "0x", "0", "0x43C00123", "12abc", "-4096", "0x1000000000000000000000", " 0x43C00000", "0x43C00000 " };
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
        char lbl[120]; snprintf(lbl, sizeof lbl, "bad KECCAK_DMA_BASE=\"%s\" refused with a message", bad[i]);
        setenv("KECCAK_DMA_BASE", bad[i], 1);
        int r = pq_keccak_bases(&PQ_BOARD_KR260, &kd, &ki, why, sizeof why);
        CHECK(lbl, r == -1 && strstr(why, "KECCAK_DMA_BASE") && strstr(why, "refused"));
    }
    setenv("KECCAK_DMA_BASE", "0xA0000000", 1); setenv("KECCAK_IP_BASE", "garbage", 1);
    CHECK("bad KECCAK_IP_BASE refused (names the variable)", pq_keccak_bases(&PQ_BOARD_KR260, &kd, &ki, why, sizeof why) == -1 && strstr(why, "KECCAK_IP_BASE"));
    setenv("KECCAK_DMA_BASE", "0x43C00000", 1); setenv("KECCAK_IP_BASE", "0x43C08000", 1);
    CHECK("overlapping 64 KB windows refused", pq_keccak_bases(&PQ_BOARD_PYNQZ2, &kd, &ki, why, sizeof why) == -1 && strstr(why, "overlap"));
    setenv("KECCAK_DMA_BASE", "", 1); setenv("KECCAK_IP_BASE", "", 1);
    CHECK("empty overrides are 'unset': kr260 preset", pq_keccak_bases(&PQ_BOARD_KR260, &kd, &ki, why, sizeof why) == 0 && kd == 0xA0000000UL);
    unsetenv("KECCAK_DMA_BASE"); unsetenv("KECCAK_IP_BASE");
    CHECK("udmabuf: board's name (kr260 udmabuf0, pynqz2 udmabuf1)", !strcmp(pq_keccak_udmabuf(&PQ_BOARD_KR260), "udmabuf0") && !strcmp(pq_keccak_udmabuf(&PQ_BOARD_PYNQZ2), "udmabuf1"));
    setenv("KECCAK_UDMABUF", "udmabuf7", 1);
    CHECK("udmabuf: KECCAK_UDMABUF wins", !strcmp(pq_keccak_udmabuf(&PQ_BOARD_KR260), "udmabuf7"));
    unsetenv("KECCAK_UDMABUF");

    printf("\n[h] per-engine UIO interrupt devices\n");
    unsetenv("AES_GCM_UIO"); unsetenv("KECCAK_UIO");
    CHECK("both boards name an AES and a Keccak UIO device (looked up by name in /sys/class/uio)",
          PQ_BOARD_KR260.aes_uio && PQ_BOARD_KR260.keccak_uio && PQ_BOARD_PYNQZ2.aes_uio && PQ_BOARD_PYNQZ2.keccak_uio &&
          strcmp(PQ_BOARD_KR260.aes_uio, PQ_BOARD_KR260.keccak_uio) != 0 && strcmp(PQ_BOARD_PYNQZ2.aes_uio, PQ_BOARD_PYNQZ2.keccak_uio) != 0);
    CHECK("each engine has its own entry and both wait on S2MM (channel 0)",
          PQ_BOARD_KR260.aes_irq_chan == 0 && PQ_BOARD_KR260.keccak_irq_chan == 0 && PQ_BOARD_PYNQZ2.aes_irq_chan == 0 && PQ_BOARD_PYNQZ2.keccak_irq_chan == 0);
    CHECK("pq_aes_uio / pq_keccak_uio return the board's names", !strcmp(pq_aes_uio(&PQ_BOARD_KR260), PQ_BOARD_KR260.aes_uio) && !strcmp(pq_keccak_uio(&PQ_BOARD_PYNQZ2), PQ_BOARD_PYNQZ2.keccak_uio));
    setenv("AES_GCM_UIO", "my_aes", 1); setenv("KECCAK_UIO", "my_kec", 1);
    CHECK("AES_GCM_UIO / KECCAK_UIO override per engine", !strcmp(pq_aes_uio(&PQ_BOARD_KR260), "my_aes") && !strcmp(pq_keccak_uio(&PQ_BOARD_KR260), "my_kec"));
    unsetenv("AES_GCM_UIO"); unsetenv("KECCAK_UIO");
    CHECK("the existing KR260 values are unchanged (AES core, DMA, udmabuf, 64-bit)", PQ_BOARD_KR260.aes_base == 0xA0000000UL && PQ_BOARD_KR260.dma_base == 0xA0010000UL && PQ_BOARD_KR260.dma_addr_bits == 64 && !strcmp(PQ_BOARD_KR260.aes_udmabuf, "udmabuf0"));

    printf("\n[i] combined presets: all four addresses, UIO names; single-design KR260 unchanged; selection by name\n");
    unsetenv("PQ_BOARD"); pq_board_reset();
    {
        const pq_board_t *k = &PQ_BOARD_KR260_COMBINED, *z = &PQ_BOARD_PYNQZ2, *s0 = &PQ_BOARD_KR260;
        CHECK("PQ_BOARD=kr260_combined selects the new preset (exact name)", (setenv("PQ_BOARD", "kr260_combined", 1), pq_board_reset(), pq_board_get() == k) && !strcmp(k->name, "kr260_combined"));
        unsetenv("PQ_BOARD"); pq_board_reset();
        CHECK("pq_board_select(\"kr260_combined\") == 0 and wins", pq_board_select("kr260_combined") == 0 && pq_board_get() == k);
        CHECK("  ...near names rejected (\"kr260-combined\", \"KR260_COMBINED\", \"kr260_comb\")", pq_board_select("kr260-combined") == -1 && pq_board_select("KR260_COMBINED") == -1 && pq_board_select("kr260_comb") == -1);
        pq_board_select("kr260");
        CHECK("KR260 combined: AES core 0xA0000000, AES DMA 0xA0010000", k->aes_base == 0xA0000000UL && k->dma_base == 0xA0010000UL);
        CHECK("KR260 combined: Keccak DMA 0xA0020000, Keccak core 0xA0030000", k->keccak_dma_base == 0xA0020000UL && k->keccak_ip_base == 0xA0030000UL);
        CHECK("KR260 combined: 64-bit DMA, udmabuf0 (AES) / udmabuf1 (Keccak)", k->dma_addr_bits == 64 && !strcmp(k->aes_udmabuf, "udmabuf0") && !strcmp(k->keccak_udmabuf, "udmabuf1"));
        CHECK("PYNQ-Z2 combined: AES core 0x43C00000, Keccak core 0x43C10000", z->aes_base == 0x43C00000UL && z->keccak_ip_base == 0x43C10000UL);
        CHECK("PYNQ-Z2 combined: AES DMA 0x40400000, Keccak DMA 0x40410000", z->dma_base == 0x40400000UL && z->keccak_dma_base == 0x40410000UL);
        CHECK("PYNQ-Z2 combined: 32-bit DMA", z->dma_addr_bits == 32);
        unsigned long kd2 = 0, ki2 = 0; char why2[300];
        CHECK("pq_keccak_bases returns the combined values (kr260_combined, pynqz2)",
              pq_keccak_bases(k, &kd2, &ki2, why2, sizeof why2) == 0 && kd2 == 0xA0020000UL && ki2 == 0xA0030000UL &&
              pq_keccak_bases(z, &kd2, &ki2, why2, sizeof why2) == 0 && kd2 == 0x40410000UL && ki2 == 0x43C10000UL);
        CHECK("the four windows of each preset are distinct 4 KB-aligned, non-zero",
              k->aes_base && k->dma_base && k->keccak_dma_base && k->keccak_ip_base && !((k->aes_base | k->dma_base | k->keccak_dma_base | k->keccak_ip_base) & 0xFFF) &&
              k->aes_base != k->dma_base && k->dma_base != k->keccak_dma_base && k->keccak_dma_base != k->keccak_ip_base && k->aes_base != k->keccak_ip_base &&
              z->aes_base && z->dma_base && z->keccak_dma_base && z->keccak_ip_base && !((z->aes_base | z->dma_base | z->keccak_dma_base | z->keccak_ip_base) & 0xFFF) &&
              z->aes_base != z->dma_base && z->dma_base != z->keccak_dma_base && z->keccak_dma_base != z->keccak_ip_base && z->aes_base != z->keccak_ip_base);
        CHECK("UIO names, both combined presets: aes_dma / keccak_dma (interrupts), aes_core / keccak_core (registers)",
              !strcmp(k->aes_uio, "aes_dma") && !strcmp(k->keccak_uio, "keccak_dma") && !strcmp(k->aes_core_uio, "aes_core") && !strcmp(k->keccak_core_uio, "keccak_core") &&
              !strcmp(z->aes_uio, "aes_dma") && !strcmp(z->keccak_uio, "keccak_dma") && !strcmp(z->aes_core_uio, "aes_core") && !strcmp(z->keccak_core_uio, "keccak_core"));
        CHECK("  ...both interrupt channels are S2MM (0)", k->aes_irq_chan == 0 && k->keccak_irq_chan == 0 && z->aes_irq_chan == 0 && z->keccak_irq_chan == 0);
        CHECK("single-design KR260 unchanged: AES 0xA0000000, DMA 0xA0010000, Keccak DMA 0xA0000000, Keccak IP 0xA0010000",
              s0->aes_base == 0xA0000000UL && s0->dma_base == 0xA0010000UL && s0->keccak_dma_base == 0xA0000000UL && s0->keccak_ip_base == 0xA0010000UL);
        CHECK("single-design KR260 unchanged: name, 64-bit, udmabuf0/udmabuf0, fclk0 100, UIO aes_dma/keccak_dma, S2MM, no core nodes",
              !strcmp(s0->name, "kr260") && s0->dma_addr_bits == 64 && !strcmp(s0->aes_udmabuf, "udmabuf0") && !strcmp(s0->keccak_udmabuf, "udmabuf0") && s0->fclk0_mhz == 100 &&
              !strcmp(s0->aes_uio, "aes_dma") && !strcmp(s0->keccak_uio, "keccak_dma") && s0->aes_irq_chan == 0 && s0->keccak_irq_chan == 0 && !s0->aes_core_uio && !s0->keccak_core_uio);
        CHECK("unset PQ_BOARD is still the single-design kr260 (default unchanged)", (pq_board_reset(), pq_board_get() == &PQ_BOARD_KR260));
    }

    printf("\n[j] two expected clocks per board, and the tolerance\n");
    {
        const pq_board_t *k = &PQ_BOARD_KR260_COMBINED, *z = &PQ_BOARD_PYNQZ2, *s0 = &PQ_BOARD_KR260;
        CHECK("PYNQ-Z2 combined: AES 100 MHz (FCLK0), Keccak 58.82 MHz = 58,823,529 Hz (FCLK1)", z->aes_clk_hz == 100000000UL && z->keccak_clk_hz == 58823529UL);
        CHECK("KR260 combined: AES 99,999,999 Hz (pl0_ref), Keccak 249,999,998 Hz (pl1_ref)", k->aes_clk_hz == 99999999UL && k->keccak_clk_hz == 249999998UL);
        CHECK("single-design KR260: pl_clk0 per design, AES 99,999,999 / Keccak 249,999,998 (what fpga_swap.sh always used); fclk0_mhz still 100",
              s0->aes_clk_hz == 99999999UL && s0->keccak_clk_hz == 249999998UL && s0->fclk0_mhz == 100);
        CHECK("tolerance is 1 % (10000 ppm)", PQ_CLK_TOLERANCE_PPM == 10000UL);
        CHECK("exact reading passes", pq_clock_ok(100000000UL, 100000000UL) && pq_clock_ok(58823529UL, 58823529UL));
        CHECK("in tolerance: 99,999,999 Hz for 100,000,000 passes", pq_clock_ok(100000000UL, 99999999UL));
        CHECK("in tolerance: the KR260 board's real readings pass", pq_clock_ok(k->aes_clk_hz, 99999999UL) && pq_clock_ok(k->keccak_clk_hz, 249999998UL));
        CHECK("edge: exactly 1 % off passes, one Hz more fails (100 MHz)", pq_clock_ok(100000000UL, 99000000UL) && !pq_clock_ok(100000000UL, 98999999UL) &&
              pq_clock_ok(100000000UL, 101000000UL) && !pq_clock_ok(100000000UL, 101000001UL));
        CHECK("clearly wrong rejected: 50 MHz when 100 expected, 250 MHz when 100 expected, 100 MHz when 58.82 expected",
              !pq_clock_ok(100000000UL, 50000000UL) && !pq_clock_ok(100000000UL, 250000000UL) && !pq_clock_ok(58823529UL, 100000000UL));
        CHECK("unset expected (0) or unreadable (0) never passes", !pq_clock_ok(0, 100000000UL) && !pq_clock_ok(100000000UL, 0));
        CHECK("pq_clocks_check pynqz2: match 0; AES wrong 1; Keccak wrong 2; both wrong 3",
              pq_clocks_check(z, 100000000UL, 58823529UL) == 0 && pq_clocks_check(z, 50000000UL, 58823529UL) == 1 &&
              pq_clocks_check(z, 100000000UL, 100000000UL) == 2 && pq_clocks_check(z, 50000000UL, 100000000UL) == 3);
        CHECK("PYNQ-Z2 Keccak read-back 58,823,529 and 58,823,528 Hz both pass; the old 50,000,000 Hz now fails (and so do 58,235,293 / 59,411,765, 1 Hz past 1 %)",
              pq_clocks_check(z, 100000000UL, 58823529UL) == 0 && pq_clocks_check(z, 100000000UL, 58823528UL) == 0 && pq_clocks_check(z, 100000000UL, 50000000UL) == 2 &&
              pq_clocks_check(z, 100000000UL, 58235294UL) == 0 && pq_clocks_check(z, 100000000UL, 58235293UL) == 2 &&
              pq_clocks_check(z, 100000000UL, 59411764UL) == 0 && pq_clocks_check(z, 100000000UL, 59411765UL) == 2);
        CHECK("pq_clocks_check kr260_combined: Keccak at 199,999,998 (the possible later value) is refused until the line is changed",
              pq_clocks_check(k, 99999999UL, 199999998UL) == 2 && pq_clocks_check(k, 99999999UL, 249999998UL) == 0);
        CHECK("pq_clocks_check(NULL) refuses", pq_clocks_check(NULL, 1, 1) == 3);
    }

    printf("\n[k] ID check default per preset (warn on the combined presets), explicit PQ_ID_CHECK wins, warn-only everywhere\n");
    {
        const char *names[] = { "pynqz2", "kr260_combined", "kr260" };
        int want[] = { 1, 1, 0 };
        unsetenv("PQ_ID_CHECK"); unsetenv("PQ_BOARD");
        for (int i = 0; i < 3; i++) {
            char lab[120];
            pq_board_select(names[i]);
            snprintf(lab, sizeof lab, "default mode on %s is %s", names[i], want[i] ? "warn" : "off");
            CHECK(lab, pq_id_check_mode() == want[i]);
        }
        pq_board_reset();
        CHECK("default mode with PQ_BOARD unset (single-design kr260, what pc also uses) is off", pq_id_check_mode() == 0);
        pq_board_select("kr260_combined");
        CHECK("combined preset fields: pynqz2 and kr260_combined warn, kr260 off", PQ_BOARD_PYNQZ2.id_check_warn_default == 1 && PQ_BOARD_KR260_COMBINED.id_check_warn_default == 1 && PQ_BOARD_KR260.id_check_warn_default == 0);
        setenv("PQ_ID_CHECK", "off", 1);
        CHECK("PQ_ID_CHECK=off turns the default warn OFF on a combined preset (the \"off\" value always existed)", pq_id_check_mode() == 0 && (pq_board_select("pynqz2"), pq_id_check_mode() == 0));
        setenv("PQ_ID_CHECK", "warn", 1); pq_board_select("kr260");
        CHECK("PQ_ID_CHECK=warn turns it ON on the single-design preset", pq_id_check_mode() == 1);
        setenv("PQ_ID_CHECK", "", 1); pq_board_select("pynqz2");
        CHECK("empty PQ_ID_CHECK = unset = the preset default", pq_id_check_mode() == 1);
        setenv("PQ_ID_CHECK", "bogus", 1);
        cap_start(); int bm = pq_id_check_mode(); const char *bt = cap_stop();
        CHECK("garbage value: ignored with a note, the preset default applies (warn on pynqz2)", bm == 1 && strstr(bt, "ignoring PQ_ID_CHECK") != NULL);
        unsetenv("PQ_ID_CHECK");
        pq_board_reset(); setenv("PQ_BOARD", "zybo", 1);
        cap_start(); int um = pq_id_check_mode(); cap_stop();
        CHECK("unknown board: off (and the hardware backends refuse anyway)", um == 0);
        unsetenv("PQ_BOARD"); pq_board_reset();

        /* AES (DMA path): the warning by default, once, only for a bad ID; never a refusal */
        uint32_t bad[] = { 0u, 0xFFFFFFFFu, 0x4D434741u, 0xDEADBEEFu };
        for (int i = 0; i < 3; i++) {
            for (unsigned j = 0; j < 4; j++) {
                char lab[160];
                pq_board_select(names[i]); unsetenv("PQ_ID_CHECK"); atomic_store(&pq_id_warned, 0); sim_id = bad[j];
                cap_start(); int ok = dma_enc() == CRYPTO_OK && dma_enc() == CRYPTO_OK; const char *t = cap_stop();
                int warned = count_of(t, "AES core ID register reads");
                snprintf(lab, sizeof lab, "AES, %s, bad ID 0x%08x, default: job OK (no refusal), warning %s", names[i], bad[j], want[i] ? "printed once" : "not printed");
                CHECK(lab, ok && warned == (want[i] ? 1 : 0));
            }
            char lab[160];
            pq_board_select(names[i]); unsetenv("PQ_ID_CHECK"); atomic_store(&pq_id_warned, 0); sim_id = 0x4147434Du;
            cap_start(); int ok = dma_enc() == CRYPTO_OK; const char *t = cap_stop();
            snprintf(lab, sizeof lab, "AES, %s, ID matches: no warning, job OK", names[i]);
            CHECK(lab, ok && count_of(t, "AES core ID register reads") == 0);
        }
        pq_board_select("pynqz2"); setenv("PQ_ID_CHECK", "off", 1); atomic_store(&pq_id_warned, 0); sim_id = 0;
        cap_start(); int off_ok = dma_enc() == CRYPTO_OK; const char *ot = cap_stop();
        CHECK("AES, pynqz2, bad ID, PQ_ID_CHECK=off: quiet, job OK", off_ok && count_of(ot, "AES core ID register reads") == 0);
        pq_board_select("kr260"); setenv("PQ_ID_CHECK", "warn", 1); atomic_store(&pq_id_warned, 0);
        cap_start(); int on_ok = dma_enc() == CRYPTO_OK; const char *nt = cap_stop();
        CHECK("AES, kr260, bad ID, PQ_ID_CHECK=warn: warns, job OK", on_ok && count_of(nt, "AES core ID register reads") == 1);
        unsetenv("PQ_ID_CHECK"); sim_id = 0; pq_board_select("kr260");
    }

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
