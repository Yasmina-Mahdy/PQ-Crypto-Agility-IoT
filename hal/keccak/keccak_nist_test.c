/*
 * hal/keccak/keccak_nist_test.c
 * Runs the NIST CAVP SHA-3 / SHAKE vectors that are embedded in tb_sha3_nist.v
 * (extracted to board/nist_vectors.bin by board/extract_nist_vectors.py)
 * through the FPGA. The record decoding follows the header comment of
 * tb_sha3_nist.v word for word:
 *
 *   mem[0] records, mem[1] Monte Carlo base, mem[2] first record (4), mem[3] scratch
 *   record  W0 = {suite[63:48], index[47:32], nwords[31:16], func[15:8], last_word_bytes[7:0]}
 *           W1 = {out_lanes[63:48], bytes_in_last_out_lane[47:40]}
 *           nwords message words (little-endian, last word may be empty), out_lanes expected words
 *   Monte Carlo, per function: {func, minB, maxB, msgB}, block length, initial message words,
 *           then 100 x (output length in bytes, output words)
 *
 * Handled exactly like the testbench: vectors needing more than 127 output lanes are
 * SKIPPED (the RTL port is 7 bits). Extra here: the empty message cannot be sent by the
 * DMA (0-byte transfer), so it is checked in software and reported separately.
 *
 * Usage:  sudo ./keccak_nist_test [--vectors FILE] [--mct N] [--no-mct] [--sw] [-v]
 *   --mct N    outer Monte Carlo iterations per function (default 5; NIST full = 100,
 *              i.e. 100 x 1000 chained hashes x 6 functions)
 *   --sw       use the software sponge instead of the FPGA (validates the test itself on a PC)
 * Exit code 0 only if there were no mismatches and no FPGA errors.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "keccak_regs.h"
#include "keccak_hw.h"
#include "keccak_sw.h"

#define NSUITE 16
static const char *SUITE[NSUITE] = {
    "SHA3-224  ShortMsg", "SHA3-224  LongMsg", "SHA3-256  ShortMsg", "SHA3-256  LongMsg",
    "SHA3-384  ShortMsg", "SHA3-384  LongMsg", "SHA3-512  ShortMsg", "SHA3-512  LongMsg",
    "SHAKE128  ShortMsg", "SHAKE128  LongMsg", "SHAKE128  VariableOut",
    "SHAKE256  ShortMsg", "SHAKE256  LongMsg", "SHAKE256  VariableOut",
    "SHAKE128  squeeze sweep*", "SHAKE256  squeeze sweep*"};
static const char *FUNC[KECCAK_NUM_MODES] = {"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512",
                                             "SHAKE128", "SHAKE256"};

static int g_sw, g_verbose;
static uint64_t *mem;

static int hash(int mode, const uint8_t *in, size_t len, uint8_t *out, unsigned lanes) {
    if (g_sw) {
        keccak_sw_hash(mode, in, len, out, (size_t)lanes * 8);
        return 0;
    }
    return keccak_hw_run(mode, in, len, out, lanes);
}

static uint64_t bmask(unsigned n) { return n >= 8 ? ~0ULL : (1ULL << (8 * n)) - 1; }

/* ------------------------------------------------------------------ */
static unsigned long s_tot[NSUITE], s_skip[NSUITE], s_fail[NSUITE], s_empty[NSUITE], s_err[NSUITE];

static int run_vectors(size_t nrec) {
    size_t p = 4;
    uint8_t *msg = malloc(1 << 20), out[KECCAK_MAX_OUT_BYTES + 8], exp[KECCAK_MAX_OUT_BYTES + 8];
    for (size_t rec = 0; rec < nrec; rec++) {
        uint64_t h0 = mem[p], h1 = mem[p + 1];
        unsigned suite = h0 >> 48, idx = (h0 >> 32) & 0xFFFF, nw = (h0 >> 16) & 0xFFFF;
        unsigned func = (h0 >> 8) & 0xFF, lwb = h0 & 0xFF;
        unsigned ol = h1 >> 48, lb = (h1 >> 40) & 0xFF;
        size_t mlen = nw ? (size_t)(nw - 1) * 8 + lwb : 0;
        if (suite >= NSUITE || func >= KECCAK_NUM_MODES) { fprintf(stderr, "bad record %zu\n", rec); return -1; }

        if (ol > KECCAK_MAX_OUT_LANES) {
            s_skip[suite]++;
        } else {
            size_t obytes = (size_t)(ol - 1) * 8 + (lb ? lb : 8);
            memcpy(exp, &mem[p + 2 + nw], (size_t)ol * 8);
            if (mlen > (1u << 20)) { fprintf(stderr, "message too large for test buffer\n"); return -1; }
            memcpy(msg, &mem[p + 2], (size_t)nw * 8);
            int rc;
            if (mlen == 0) {                       /* DMA cannot send 0 bytes */
                keccak_sw_hash(func, msg, 0, out, (size_t)ol * 8);
                s_empty[suite]++;
                rc = 0;
            } else {
                rc = hash(func, msg, mlen, out, ol);
            }
            if (rc != KECCAK_OK) {
                s_err[suite]++;
                printf("  %s vector %u: FPGA error %d: %s\n", SUITE[suite], idx, rc, keccak_hw_last_error());
                if (s_err[suite] > 3) { free(msg); return -1; }
            } else {
                s_tot[suite]++;
                if (memcmp(out, exp, obytes)) {
                    s_fail[suite]++;
                    if (s_fail[suite] <= 3) {
                        printf("  MISMATCH %s vector %u (msg %zu bytes, %u lanes)\n", SUITE[suite], idx, mlen, ol);
                        printf("    got ");
                        for (size_t i = 0; i < obytes && i < 48; i++) printf("%02x", out[i]);
                        printf("\n    exp ");
                        for (size_t i = 0; i < obytes && i < 48; i++) printf("%02x", exp[i]);
                        printf("\n");
                    }
                }
            }
        }
        p += 2 + nw + ol;
    }
    free(msg);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Monte Carlo (NIST SHA3VS), mirrors run_mct of the testbench           */
static unsigned long mct_bad, mct_err;

static int run_mct(size_t base, int iters) {
    size_t p0 = base;
    for (int f = 0; f < 6; f++) {
        uint64_t h = mem[p0];
        unsigned blk = (unsigned)mem[p0 + 1];
        unsigned func = h >> 48, mnB = (h >> 32) & 0xFFFF, mxB = (h >> 16) & 0xFFFF, mB = h & 0xFFFF;
        if (func >= KECCAK_NUM_MODES) { fprintf(stderr, "bad MCT header\n"); return -1; }
        if (((mxB + 7) >> 3) > KECCAK_MAX_OUT_LANES) {
            printf("  MCT %-8s SKIPPED (needs %u lanes)\n", FUNC[func], (mxB + 7) >> 3);
            p0 += blk;
            continue;
        }
        size_t p = p0 + 2;
        uint8_t msg[2048], res[2048];
        memset(msg, 0, sizeof msg);
        memcpy(msg, &mem[p], mB);                          /* initial message, mB bytes */
        p += (mB + 7) >> 3;
        unsigned outB = mxB, rng = mxB - mnB + 1, lastB = mxB;
        unsigned long nbad = 0;
        for (int j = 0; j < iters; j++) {
            for (int it = 0; it < 1000; it++) {
                unsigned ol = (outB + 7) >> 3;
                int rc = hash(func, msg, mB, res, ol);
                if (rc != KECCAK_OK) {
                    mct_err++;
                    printf("  MCT %s: FPGA error %d at checkpoint %d iter %d: %s\n",
                           FUNC[func], rc, j, it, keccak_hw_last_error());
                    return -1;
                }
                lastB = outB;
                if (func >= 4) {                           /* SHAKE: next length from last 16 output bits */
                    unsigned rr = ((unsigned)res[outB - 2] << 8) | res[outB - 1];
                    outB = mnB + (rr % rng);
                }
                memset(msg, 0, mB + 8);                    /* next message = first mB bytes of output, zero padded */
                memcpy(msg, res, lastB < mB ? lastB : mB);
            }
            unsigned cpB = (unsigned)mem[p];
            int bad = (cpB != lastB);
            if (!bad) bad = memcmp(res, &mem[p + 1], lastB) != 0;
            p += 1 + ((cpB + 7) >> 3);
            if (bad) { nbad++; mct_bad++; printf("  MCT %s: checkpoint %d MISMATCH\n", FUNC[func], j); }
            if (g_verbose && (j + 1) % 10 == 0) printf("  MCT %s: %d/%d checkpoints\n", FUNC[func], j + 1, iters);
        }
        printf("  MCT %-8s %d checkpoints x 1000 hashes, %lu wrong\n", FUNC[func], iters, nbad);
        p0 += blk;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *vec = getenv("KECCAK_NIST_VECTORS");
    if (!vec) vec = "board/nist_vectors.bin";
    int mct_iters = 5;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--vectors") && i + 1 < argc) vec = argv[++i];
        else if (!strcmp(argv[i], "--mct") && i + 1 < argc) mct_iters = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--no-mct")) mct_iters = 0;
        else if (!strcmp(argv[i], "--sw")) g_sw = 1;
        else if (!strcmp(argv[i], "-v")) g_verbose = 1;
        else { fprintf(stderr, "usage: %s [--vectors F] [--mct N] [--no-mct] [--sw] [-v]\n", argv[0]); return 2; }
    }
    FILE *f = fopen(vec, "rb");
    if (!f) { perror(vec); return 2; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    mem = malloc(sz);
    if (!mem || fread(mem, 1, sz, f) != (size_t)sz) { fprintf(stderr, "read failed\n"); return 2; }
    fclose(f);

    if (!g_sw && keccak_hw_open() != KECCAK_OK) {
        printf("cannot open the FPGA: %s\n", keccak_hw_last_error());
        return 1;
    }
    printf("backend: %s, vectors: %s (%ld words, %llu records)\n",
           g_sw ? "software (self-check of the test)" : "FPGA", vec, sz / 8, (unsigned long long)mem[0]);

    printf("==== NIST CAVP ShortMsg / LongMsg / VariableOut ====\n");
    if (run_vectors((size_t)mem[0])) return 1;

    unsigned long tot = 0, skip = 0, fail = 0, empty = 0, err = 0;
    printf("  %-26s %6s %8s %7s %7s\n", "suite", "run", "skipped", "empty*", "failed");
    for (int s = 0; s < NSUITE; s++) {
        printf("  %-26s %6lu %8lu %7lu %7lu\n", SUITE[s], s_tot[s], s_skip[s], s_empty[s], s_fail[s]);
        tot += s_tot[s]; skip += s_skip[s]; fail += s_fail[s]; empty += s_empty[s]; err += s_err[s];
    }
    printf("  %-26s %6lu %8lu %7lu %7lu\n", "TOTAL", tot, skip, empty, fail);
    printf("  (empty* = zero-length message, computed in software; * squeeze sweep expected values come from a reference model, not NIST)\n");

    if (mct_iters > 0) {
        printf("==== NIST CAVP Monte Carlo (%d of 100 outer iterations per function) ====\n", mct_iters);
        if (run_mct((size_t)mem[1], mct_iters)) return 1;
    }

    int ok = !fail && !err && !mct_bad && !mct_err;
    printf("RESULT: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
