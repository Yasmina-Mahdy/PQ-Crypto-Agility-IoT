/*
 * bench_fpga_swap -- does switching the FPGA between the AES-GCM and Keccak designs pay off? (KR260, root)
 *
 *   sudo ./tools/bench_fpga_swap [swaps]        (make bench-fpga-swap; run from the repo root)
 *
 * Measures, with the real hardware:
 *   1. bitstream switch time each way (scripts/fpga_swap.sh aes|keccak, `swaps` round trips, default 5),
 *      each followed by the design's own self-test (AES-GCM known-answer probe / Keccak self-test)
 *   2. the crypto of one PQ handshake (ML-KEM-768 keypair + encaps + decaps, ML-DSA-65 sign + verify) with
 *      SHA-3/SHAKE on the Keccak FPGA vs in software
 *   3. one AES-GCM record (64, 256, 1400 bytes) on the AES-GCM FPGA vs in software
 * and prints when a Keccak batch is worth a round trip: a switch to Keccak and back costs two switch times,
 * plus the records encrypted in software while Keccak is loaded; it saves (PQ_sw - PQ_hw) per handshake.
 * Leaves the AES-GCM design loaded.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/wait.h>
#include <sodium.h>
#include "Crypto/include/crypto_api.h"
#include "session-management/protocol.h"
#include "hal/hal.h"
#include "hal/fpga_state.h"
#include "hal/fpga_setup.h"
#include "hal_keccak/hal_keccak.h"
#include "hal_keccak/oqs_sha3_hw.h"

static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }

static double swap_to(const char *d)
{
    char cmd[128];
    snprintf(cmd, sizeof cmd, "scripts/fpga_swap.sh %s", d);
    double t0 = now_ms();
    int st = system(cmd);
    double ms = now_ms() - t0;
    if (st == -1 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) { fprintf(stderr, "loading %s failed\n", d); exit(1); }
    return ms;
}

/* ms for one PQ handshake's crypto (both sides' KEM + one sign + one verify), averaged over n */
static double pq_handshake_ms(int n)
{
    session_ctx_t s;
    uint8_t sid[STUB_SESSION_ID_SIZE] = {0};
    session_init(&s, KEM_PQ, SIG_PQ, sid);
    static uint8_t pk[STUB_PK_SIZE], sk[STUB_SK_SIZE], ct[STUB_CT_SIZE], ss[32], ss2[32];
    static uint8_t spk[STUB_SIG_PK_SIZE], ssk[STUB_SIG_SK_SIZE], sig[STUB_SIG_SIZE];
    uint8_t msg[64];
    memset(msg, 7, sizeof msg);
    sig_keygen(&s, spk, ssk);
    double t0 = now_ms();
    for (int i = 0; i < n; i++) {
        size_t sl = 0;
        kem_keypair(&s, pk, sk);
        kem_encapsulate(&s, pk, ct, ss);
        kem_decapsulate(&s, ct, sk, ss2);
        sign(&s, msg, sizeof msg, ssk, sig, &sl);
        if (verify(&s, msg, sizeof msg, spk, sig, sl) != CRYPTO_OK) { fprintf(stderr, "verify failed\n"); exit(1); }
    }
    double ms = (now_ms() - t0) / n;
    session_destroy(&s);
    return ms;
}

/* us per record of `len` bytes on `backend`, averaged over n */
static double record_us(backend_t backend, size_t len, int n)
{
    session_ctx_t s;
    memset(&s, 0, sizeof s);
    randombytes_buf(s.aes_key_enc, sizeof s.aes_key_enc);
    randombytes_buf(s.iv_seed_enc, sizeof s.iv_seed_enc);
    s.backend = backend;
    static uint8_t pt[1400], out[1400 + 16];
    size_t ol;
    double t0 = now_ms();
    for (int i = 0; i < n; i++) hal_aes_gcm_encrypt(&s, pt, len, NULL, 0, out, &ol);
    return (now_ms() - t0) * 1000.0 / n;
}

int main(int argc, char **argv)
{
    int swaps = argc > 1 ? atoi(argv[1]) : 5;
    if (sodium_init() < 0) return 1;
    {   /* a combined bitstream has nothing to swap, and the swap script would load the single-design apps */
        char why[400];
        if (fpga_swap_refusal(fpga_state_is_combined(), pq_board_get(), why, sizeof why)) { fprintf(stderr, "bench_fpga_swap: %s\n", why); return 2; }
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    printf("== 1. switching (%d round trips)\n", swaps);
    double to_k = 0, to_a = 0, max = 0;
    for (int i = 0; i < swaps; i++) {
        double k = swap_to("keccak");
        if (hal_keccak_init(KECCAK_BACKEND_HW) != KECCAK_BACKEND_HW) { fprintf(stderr, "Keccak self-test failed\n"); return 1; }
        if (hal_keccak_hw_suspend() != 0) { fprintf(stderr, "Keccak still busy: not swapping to AES-GCM\n"); return 1; }
        double a = swap_to("aes");
        if (hal_aes_gcm_hw_probe() != CRYPTO_OK) { fprintf(stderr, "AES-GCM known-answer test failed\n"); return 1; }
        hal_hw_lock_try(); hal_aes_gcm_hw_detach_locked(); hal_hw_unlock();
        printf("   round %d: -> Keccak %.0f ms, -> AES-GCM %.0f ms\n", i + 1, k, a);
        to_k += k; to_a += a;
        if (k > max) max = k;
        if (a > max) max = a;
    }
    to_k /= swaps; to_a /= swaps;
    printf("   average: -> Keccak %.0f ms, -> AES-GCM %.0f ms (max %.0f ms)\n", to_k, to_a, max);

    printf("== 2. PQ handshake crypto\n");
    swap_to("keccak");
    oqs_sha3_hw_install(KECCAK_BACKEND_HW);
    hal_keccak_stats ks0, ks1;
    hal_keccak_get_stats(&ks0);
    double pq_hw = pq_handshake_ms(20);
    hal_keccak_get_stats(&ks1);
    hal_keccak_init(KECCAK_BACKEND_SW);
    double pq_sw = pq_handshake_ms(20);
    printf("   SHA-3 on the FPGA %.2f ms (%lu FPGA calls), in software %.2f ms\n", pq_hw, ks1.hw_calls - ks0.hw_calls, pq_sw);
    if (hal_keccak_hw_suspend() != 0) { fprintf(stderr, "Keccak still busy: not swapping to AES-GCM\n"); return 1; }

    printf("== 3. AES-GCM records\n");
    swap_to("aes");
    if (hal_aes_gcm_hw_probe() != CRYPTO_OK) { fprintf(stderr, "AES-GCM known-answer test failed\n"); return 1; }
    size_t lens[] = { 64, 256, 1400 };
    double hw_us[3], sw_us[3];
    for (int i = 0; i < 3; i++) {
        hal_reset_stats();
        hw_us[i] = record_us(BACKEND_HW, lens[i], 2000);
        hal_stats_t h;
        hal_get_stats(&h);
        sw_us[i] = record_us(BACKEND_SW, lens[i], 2000);
        printf("   %4zu B: FPGA %.1f us (%llu on the FPGA, %llu fell back), software %.1f us\n", lens[i], hw_us[i],
               (unsigned long long)(h.axi_enc + h.dma_enc), (unsigned long long)h.sw_fallback_enc, sw_us[i]);
    }

    printf("== verdict\n");
    double round_trip = to_k + to_a, save = pq_sw - pq_hw;
    if (save <= 0) {
        printf("   SHA-3 on the FPGA is not faster than software for a handshake: switching to Keccak never pays.\n");
    } else {
        double n = round_trip / save;
        printf("   a switch to Keccak and back costs %.0f ms and saves %.2f ms per PQ handshake:\n", round_trip, save);
        printf("   it pays only for batches of more than %.0f PQ handshakes (records meanwhile cost %+.1f us each in software).\n",
               n, sw_us[1] - hw_us[1]);
        printf("   Suggested: --fpga-dwell %.1f (at least one round trip between switches); a Keccak window shorter\n"
               "   than that, or fewer handshakes than above per window, makes the gateway slower than staying on AES-GCM.\n",
               round_trip / 1000.0);
    }
    return 0;
}
