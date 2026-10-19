// cosim_main.cpp - run the real hal/aes_gcm_hw.c against the RTL.
//
// The HAL is compiled with -DAES_GCM_HW_SIM, which routes its register
// accesses to aes_gcm_sim_read/write below. Those drive AXI4-Lite
// transactions on the Verilator model of gcm_axi_v1_0_S00_AXI, with a
// configurable number of idle cycles before each access (CPU/interconnect
// latency model).
//
// Usage: Vgcm_axi_v1_0_S00_AXI <vectors_enc.hex> [lat] [seed] [rand]
//   lat  : idle cycles before each register access (default 0)
//   rand : 1 = uniform random gap in [0, lat]
// Expected values come from the vector file (pyca/cryptography oracle).
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <fstream>
#include <random>
#include <string>
#include <vector>
#include "Vgcm_axi_v1_0_S00_AXI.h"
#include "verilated.h"

extern "C" {
#include "hal.h"
}

static Vgcm_axi_v1_0_S00_AXI *dut;
static uint64_t cycles;
static int g_lat, g_rand;
static std::mt19937 rng;

static void tick() {
    dut->S_AXI_ACLK = 0; dut->eval();
    dut->S_AXI_ACLK = 1; dut->eval();
    cycles++;
}

static void gap() {
    int g = g_rand ? (int)(rng() % (unsigned)(g_lat + 1)) : g_lat;
    for (int i = 0; i < g; i++) tick();
}

// A handshake completes on the edge where VALID and READY are both high
// before the edge.
extern "C" void aes_gcm_sim_write(uint32_t off, uint32_t v) {
    gap();
    dut->S_AXI_AWADDR = off; dut->S_AXI_AWVALID = 1;
    dut->S_AXI_WDATA = v; dut->S_AXI_WSTRB = 0xF; dut->S_AXI_WVALID = 1;
    dut->S_AXI_BREADY = 1; dut->eval();
    bool hs;
    do { hs = dut->S_AXI_AWREADY && dut->S_AXI_WREADY; tick(); } while (!hs);
    dut->S_AXI_AWVALID = 0; dut->S_AXI_WVALID = 0; dut->eval();
    do { hs = dut->S_AXI_BVALID; tick(); } while (!hs);
    dut->S_AXI_BREADY = 0; dut->eval();
}

extern "C" uint32_t aes_gcm_sim_read(uint32_t off) {
    gap();
    dut->S_AXI_ARADDR = off; dut->S_AXI_ARVALID = 1; dut->S_AXI_RREADY = 1; dut->eval();
    bool hs;
    do { hs = dut->S_AXI_ARREADY; tick(); } while (!hs);
    dut->S_AXI_ARVALID = 0; dut->eval();
    uint32_t d = 0;
    do { hs = dut->S_AXI_RVALID; d = dut->S_AXI_RDATA; tick(); } while (!hs);
    dut->S_AXI_RREADY = 0; dut->eval();
    return d;
}

struct Vec { uint8_t key[32], iv[12], pt[16], ct[16], tag[16]; };

static void hex2bin(const std::string &h, size_t pos, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)std::stoul(h.substr(pos + 2 * i, 2), nullptr, 16);
}

static int n_pass, n_fail;
static void check(bool ok, int idx, const char *what, const char *detail = "") {
    if (ok) n_pass++; else { n_fail++; printf("  FAIL v%02d %s %s\n", idx, what, detail); }
}

// which 32-bit words differ, e.g. "CT words 0,1 wrong"
static std::string word_diff(const char *name, const uint8_t *got, const uint8_t *exp) {
    std::string s;
    for (int w = 0; w < 4; w++)
        if (memcmp(got + 4 * w, exp + 4 * w, 4)) s += (s.empty() ? "" : ",") + std::to_string(w);
    return s.empty() ? "" : std::string(name) + " words " + s + " wrong";
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    if (argc < 2) { fprintf(stderr, "usage: %s vectors.hex [lat] [seed] [rand]\n", argv[0]); return 2; }
    g_lat = argc > 2 ? atoi(argv[2]) : 0;
    unsigned seed = argc > 3 ? (unsigned)strtoul(argv[3], nullptr, 0) : 1;
    g_rand = argc > 4 ? atoi(argv[4]) : 0;
    rng.seed(seed);

    std::vector<Vec> vecs;
    std::ifstream f(argv[1]);
    for (std::string line; std::getline(f, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.size() != 184) continue;
        Vec v;
        hex2bin(line, 0, v.key, 32); hex2bin(line, 64, v.iv, 12); hex2bin(line, 88, v.pt, 16);
        hex2bin(line, 120, v.ct, 16); hex2bin(line, 152, v.tag, 16);
        vecs.push_back(v);
    }
    printf("COSIM real hal/aes_gcm_hw.c vs RTL | vectors=%zu lat=%d rand=%d seed=%u\n",
           vecs.size(), g_lat, g_rand, seed);

    dut = new Vgcm_axi_v1_0_S00_AXI;
    dut->S_AXI_ARESETN = 0;
    for (int i = 0; i < 20; i++) tick();
    dut->S_AXI_ARESETN = 1;
    for (int i = 0; i < 5; i++) tick();

    for (size_t i = 0; i < vecs.size(); i++) {
        const Vec &v = vecs[i];
        int idx = (int)i;
        session_ctx_t ctx; memset(&ctx, 0, sizeof ctx);
        ctx.backend = BACKEND_HW;
        memcpy(ctx.aes_key_enc, v.key, 32); memcpy(ctx.iv_seed_enc, v.iv, 12);
        memcpy(ctx.aes_key_dec, v.key, 32); memcpy(ctx.iv_seed_dec, v.iv, 12);

        // 1. encrypt vs oracle (seq 0 -> IV = iv_seed)
        uint8_t out[32]; size_t olen = 0;
        int r = hal_aes_gcm_hw_encrypt(&ctx, v.pt, 16, nullptr, 0, out, &olen);
        std::string d = word_diff("CT", out, v.ct) + " " + word_diff("TAG", out + 16, v.tag);
        check(r == CRYPTO_OK && olen == 32 && !memcmp(out, v.ct, 16) && !memcmp(out + 16, v.tag, 16),
              idx, "encrypt", d.c_str());
        check(ctx.seq_num_enc == 1, idx, "encrypt seq_num_enc++");

        // 2. decrypt oracle CT||TAG
        uint8_t in[32], pt[16]; size_t plen = 0;
        memcpy(in, v.ct, 16); memcpy(in + 16, v.tag, 16);
        r = hal_aes_gcm_hw_decrypt(&ctx, in, 32, nullptr, 0, pt, &plen);
        check(r == CRYPTO_OK && plen == 16 && !memcmp(pt, v.pt, 16), idx, "decrypt",
              word_diff("PT", pt, v.pt).c_str());
        check(ctx.seq_num_dec == 1, idx, "decrypt seq_num_dec++");

        // 3. tampered tag must be rejected, output untouched, seq unchanged
        ctx.seq_num_dec = 0;
        in[16 + (i % 16)] ^= (uint8_t)(1u << (i % 8));
        memset(pt, 0xA5, 16);
        r = hal_aes_gcm_hw_decrypt(&ctx, in, 32, nullptr, 0, pt, &plen);
        bool untouched = true; for (int k = 0; k < 16; k++) untouched &= (pt[k] == 0xA5);
        check(r == CRYPTO_ERR_AUTH && untouched && ctx.seq_num_dec == 0, idx, "tampered tag rejected");

        // 4. round trip with a non-zero sequence number (IV = seed ^ seq)
        ctx.seq_num_enc = ctx.seq_num_dec = 0x0102030405060708ull + i;
        r = hal_aes_gcm_hw_encrypt(&ctx, v.pt, 16, nullptr, 0, out, &olen);
        int r2 = hal_aes_gcm_hw_decrypt(&ctx, out, olen, nullptr, 0, pt, &plen);
        check(r == CRYPTO_OK && r2 == CRYPTO_OK && !memcmp(pt, v.pt, 16), idx, "round trip seq!=0");
    }

    // 5. requests the RTL cannot do are refused, not silently wrong
    {
        session_ctx_t ctx; memset(&ctx, 0, sizeof ctx);
        uint8_t buf[64] = {0}, o[64]; size_t l;
        check(hal_aes_gcm_hw_encrypt(&ctx, buf, 32, nullptr, 0, o, &l) == CRYPTO_ERR_UNSUPPORTED, -1, "32-byte PT -> UNSUPPORTED");
        check(hal_aes_gcm_hw_encrypt(&ctx, buf, 5, nullptr, 0, o, &l) == CRYPTO_ERR_UNSUPPORTED, -1, "5-byte PT -> UNSUPPORTED");
        check(hal_aes_gcm_hw_encrypt(&ctx, buf, 16, buf, 1, o, &l) == CRYPTO_ERR_UNSUPPORTED, -1, "AAD -> UNSUPPORTED");
        check(hal_aes_gcm_hw_decrypt(&ctx, buf, 48, nullptr, 0, o, &l) == CRYPTO_ERR_UNSUPPORTED, -1, "48-byte CT -> UNSUPPORTED");
        check(hal_aes_gcm_hw_decrypt(&ctx, buf, 8, nullptr, 0, o, &l) == CRYPTO_ERR_INVALID, -1, "8-byte CT -> INVALID");
    }

    printf("COSIM RESULT lat=%d rand=%d seed=%u : %d checks pass, %d fail (%llu cycles)\n",
           g_lat, g_rand, seed, n_pass, n_fail, (unsigned long long)cycles);
    dut->final();
    delete dut;
    return n_fail ? 1 : 0;
}
